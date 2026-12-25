import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from sigprobe import SCHEMES, GenericHmac, GitHub, ProbeError, Slack, build_cases, run
from sigprobe.cli import main
from sigprobe.report import FORMATS
from tests import receivers as r


def failed(report):
    return {f.case.id for f in report.failures}


def warned(report):
    return {f.case.id for f in report.warnings}


class CorrectReceivers(unittest.TestCase):
    def test_every_scheme_passes_cleanly(self):
        for name, check in r.CORRECT.items():
            with self.subTest(name), r.serve(check) as (url, seen):
                report = run(url, SCHEMES[name](), r.SECRETS.get(name, r.SECRET))
                self.assertEqual((failed(report), warned(report)), (set(), set()))
                self.assertEqual(len(seen), len(report.findings))

    def test_generic_hmac(self):
        def check(headers, body):
            return headers.get("X-Sig") == "v=" + r.mac(body).hexdigest()
        with r.serve(check) as (url, _):
            self.assertTrue(run(url, GenericHmac("X-Sig", prefix="v="), r.SECRET).ok)


class Mistakes(unittest.TestCase):
    """Each broken receiver must be caught by the case written for it, and by nothing unrelated."""

    def probe(self, check, scheme):
        with r.serve(check) as (url, _):
            return run(url, scheme, r.SECRET)

    def test_github_style(self):
        for check, expected in (
            (r.only_when_present, {"missing-signature"}),
            (r.skips_empty, {"empty-signature"}),
            (r.never_compared, {"wrong-secret", "empty-secret", "tampered-body", "reformatted-body"}),
            (r.unset_secret_allowed, {"empty-secret"}),
            (r.reserialized, {"valid-raw-body", "reformatted-body"}),
            (r.prefix_compare, {"truncated-signature"}),
            (r.accepts_sha1, set()),
        ):
            with self.subTest(check.__name__):
                report = self.probe(check, GitHub())
                self.assertEqual(failed(report) - ({"downgrade"} if check is r.only_when_present else set()), expected)
        self.assertEqual(warned(self.probe(r.accepts_sha1, GitHub())), {"downgrade"})

    def test_no_check_fails_everything_except_the_genuine_deliveries(self):
        report = self.probe(r.no_check, Slack())
        accepted = {f.case.id for f in report.findings if f.result == "pass"}
        self.assertEqual(accepted, {"valid", "valid-raw-body"})

    def test_timestamps(self):
        report = self.probe(r.ignores_age, Slack())
        self.assertEqual((failed(report), warned(report)), ({"stale-timestamp"}, {"future-timestamp"}))
        report = self.probe(r.only_rejects_old, Slack())
        self.assertEqual((failed(report), warned(report)), (set(), {"future-timestamp"}))
        self.assertEqual(failed(self.probe(r.timestamp_not_signed, Slack())), {"refreshed-timestamp"})

    def test_answer_that_reveals_the_expected_signature(self):
        def talkative(headers, body, status):
            return b"ok" if status == 200 else b"bad signature, expected " + r.mac(body).hexdigest().encode()
        with r.serve(r.github, answer=talkative) as (url, _):
            self.assertEqual(failed(run(url, GitHub(), r.SECRET)), {"secret-in-response"})

    def test_echoing_the_request_is_not_a_leak(self):
        def echo(headers, body, status):
            return str(dict(headers)).encode() + body
        with r.serve(r.github, answer=echo) as (url, _):
            self.assertTrue(run(url, GitHub(), r.SECRET).ok)


class Conclusions(unittest.TestCase):
    def test_wrong_secret_gives_no_conclusion(self):
        with r.serve(r.github) as (url, seen):
            with self.assertRaisesRegex(ProbeError, "nothing can be concluded"):
                run(url, GitHub(), "some other secret")
            self.assertEqual(len(seen), 1)

    def test_crash_redirect_and_throttling_are_warnings(self):
        for status in (302, 404, 429, 500):
            with self.subTest(status), r.serve(r.github, reject=status) as (url, seen):
                report = run(url, GitHub(), r.SECRET)
                self.assertTrue(report.ok)
                self.assertIn("missing-signature", warned(report))
                self.assertEqual(len(seen), len(report.findings), "redirects must not be followed")

    def test_unreachable(self):
        with r.serve(r.github) as (url, _):
            pass
        with self.assertRaisesRegex(ProbeError, "no answer"):
            run(url, GitHub(), r.SECRET, timeout=2)


class Targets(unittest.TestCase):
    def test_other_hosts_need_permission(self):
        with mock.patch("sigprobe.runner.send") as send:
            for url in ("https://example.com/hook", "http://127.0.0.1.example.com/", "http://10.0.0.5/", "ftp://localhost/",
                        "http://user:pw@localhost/", "localhost:8000/hook"):
                with self.subTest(url), self.assertRaises(ProbeError):
                    run(url, GitHub(), r.SECRET, allowed_hosts=["staging.example.com"])
            send.assert_not_called()

    def test_loopback_and_allowed_hosts(self):
        with mock.patch("sigprobe.runner.send", return_value=(200, b"")) as send:
            for url in ("http://localhost:1/", "http://app.localhost/", "http://127.9.9.9/", "http://[::1]:80/", "https://Staging.example.com/"):
                run(url, GitHub(), r.SECRET, allowed_hosts=["staging.EXAMPLE.com"])
            self.assertTrue(send.called)


class Requests(unittest.TestCase):
    def test_extra_header_cannot_replace_the_signature(self):
        with r.serve(r.github) as (url, seen):
            run(url, GitHub(), r.SECRET, headers={"x-hub-signature-256": "mine", "content-type": "text/plain", "X-Tenant": "7"})
        self.assertTrue(all(h.get("X-Tenant") == "7" for h, _ in seen))
        self.assertTrue(all("mine" not in h.values() for h, _ in seen))
        self.assertEqual([k for k in seen[0][0] if k.lower() == "content-type"], ["content-type"])

    def test_body_that_is_not_json_skips_the_json_cases(self):
        ids = {c.id for c in build_cases(Slack(), "s", 1_000_000, b"command=%2Fping&text=")}
        self.assertNotIn("reformatted-body", ids)
        self.assertIn("tampered-body", ids)

    def test_cases_are_distinct_and_tampering_changes_the_body(self):
        for body in (b"{}", b"[]", b"", b"a=1", b'{\n   "a": 1\n}'):
            cases = build_cases(GitHub(), "s", 1_000_000, body)
            self.assertEqual(len({c.id for c in cases}), len(cases))
            self.assertNotEqual(next(c.body for c in cases if c.id == "tampered-body"), body)


class CommandLine(unittest.TestCase):
    def call(self, *args, secret=r.SECRET):
        out, err = io.StringIO(), io.StringIO()
        environment = {"SIGPROBE_SECRET": secret} if secret else {}
        with mock.patch.dict(os.environ, environment), redirect_stdout(out), redirect_stderr(err):
            if not secret:
                os.environ.pop("SIGPROBE_SECRET", None)
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        with r.serve(r.github) as (url, _):
            self.assertEqual(self.call(url, "--scheme", "github")[0], 0)
            code, _, err = self.call(url, "--scheme", "github", secret="")
            self.assertEqual(code, 2)
            self.assertIn("SIGPROBE_SECRET", err)
            self.assertEqual(self.call(url, "--scheme", "stripe")[0], 2)
        with r.serve(r.accepts_sha1) as (url, _):
            self.assertEqual(self.call(url, "--scheme", "github")[0], 0)
            self.assertEqual(self.call(url, "--scheme", "github", "--strict")[0], 1)
        with r.serve(r.no_check) as (url, _):
            self.assertEqual(self.call(url, "--scheme", "github")[0], 1)

    def test_reports_are_valid_and_contain_no_secret(self):
        with r.serve(r.no_check) as (url, seen):
            for name in FORMATS:
                code, out, _ = self.call(url, "--scheme", "github", "--format", name)
                self.assertEqual(code, 1)
                self.assertNotIn(r.SECRET, out)
                for headers, body in seen:
                    self.assertNotIn(r.mac(body).hexdigest(), out)
                if name == "json":
                    self.assertFalse(json.loads(out)["ok"])
                if name == "junit":
                    self.assertGreater(len(ElementTree.fromstring(out).findall(".//failure")), 5)

    def test_output_file_and_custom_body(self):
        with tempfile.TemporaryDirectory() as folder, r.serve(r.github) as (url, seen):
            body, output = Path(folder, "body.json"), Path(folder, "report.xml")
            body.write_bytes(b'{"zen":"ok"}')
            self.assertEqual(self.call(url, "--scheme", "github", "--body", str(body), "--format", "junit",
                                       "--output", str(output))[0], 0)
            self.assertEqual(seen[0][1], b'{"zen":"ok"}')
            ElementTree.parse(output)
            self.assertEqual(self.call(url, "--scheme", "github", "--body", str(Path(folder, "none")))[0], 2)


if __name__ == "__main__":
    unittest.main()
