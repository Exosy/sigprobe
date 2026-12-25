"""Sends the cases and turns the answers into findings."""
import http.client
import ipaddress
import ssl
import time
from dataclasses import dataclass
from typing import Collection, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .cases import ACCEPT, DEFAULT_BODY, Case, build_cases
from .schemes import Scheme

PASS, FAIL, WARN = "pass", "fail", "warn"
MAX_RESPONSE = 64 * 1024


class ProbeError(Exception):
    """The run could not produce a meaningful result."""


@dataclass(frozen=True)
class Finding:
    case: Case
    status: int
    result: str
    detail: str


@dataclass(frozen=True)
class Report:
    url: str
    scheme: str
    findings: List[Finding]

    @property
    def failures(self) -> List[Finding]:
        return [f for f in self.findings if f.result == FAIL]

    @property
    def warnings(self) -> List[Finding]:
        return [f for f in self.findings if f.result == WARN]

    @property
    def ok(self) -> bool:
        return not self.failures


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_target(url: str, allowed_hosts: Collection[str]) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProbeError(f"not an http(s) URL: {url}")
    if parts.username or parts.password:
        raise ProbeError("credentials in the URL are not supported; use a header instead")
    if not is_loopback(parts.hostname) and parts.hostname not in {h.lower() for h in allowed_hosts}:
        raise ProbeError(
            f"{parts.hostname} is not this machine. Only test endpoints you are allowed to test; "
            f"if this is one, repeat with --allow-host {parts.hostname}")


def send(url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> Tuple[int, bytes]:
    """POST without following redirects and without honouring proxy settings."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    connection: http.client.HTTPConnection
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(host, parts.port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(host, parts.port, timeout=timeout)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    try:
        connection.request("POST", path, body=body, headers=dict(headers))
        response = connection.getresponse()
        return response.status, response.read(MAX_RESPONSE)
    finally:
        connection.close()


def judge(case: Case, status: int) -> Tuple[str, str]:
    accepted = 200 <= status < 300
    if case.expect == ACCEPT:
        return (PASS, "accepted") if accepted else (FAIL, f"rejected a genuine delivery. {case.why}")
    if accepted:
        return WARN if case.advisory else FAIL, f"accepted. {case.why}"
    if 300 <= status < 400:
        return WARN, "answered with a redirect, which most senders do not follow; test the final URL"
    if status in (404, 405, 429):
        return WARN, "this status says nothing about the signature check"
    if status >= 500:
        return WARN, "not accepted, but the handler crashed instead of rejecting the request"
    return PASS, "rejected"


def run(url: str, scheme: Scheme, secret: str, *, body: bytes = DEFAULT_BODY,
        headers: Optional[Mapping[str, str]] = None, allowed_hosts: Collection[str] = (),
        timeout: float = 10.0, now: Optional[int] = None) -> Report:
    """Probe ``url`` and return a report. Raises ProbeError when no conclusion is possible."""
    check_target(url, allowed_hosts)
    now = int(time.time()) if now is None else now
    try:
        cases = build_cases(scheme, secret, now, body, f"msg_{now}")
    except ValueError as error:
        raise ProbeError(str(error)) from None

    findings: List[Finding] = []
    leaked = False
    for case in cases:
        # Signature headers win, so an extra header cannot silently replace them.
        ours = {name.lower() for name in case.headers} | {scheme.signature_header.lower()}
        extra = {k: v for k, v in (headers or {}).items() if k.lower() not in ours}
        sent = {"Content-Type": "application/json", "User-Agent": "sigprobe"}
        sent = {k: v for k, v in sent.items() if k.lower() not in {name.lower() for name in extra}}
        try:
            status, answer = send(url, {**sent, **extra, **case.headers}, case.body, timeout)
        except (OSError, http.client.HTTPException) as error:
            raise ProbeError(f"no answer to the '{case.id}' case: {error or type(error).__name__}") from None
        result, detail = judge(case, status)
        if case.id == "valid" and result != PASS:
            raise ProbeError(
                f"the endpoint answered {status} to a correctly signed delivery, so nothing can be concluded. "
                "Check the secret, the scheme and whether the handler needs a specific --body or --header")
        findings.append(Finding(case, status, result, detail))
        leaked = leaked or _reveals(answer, secret, case)
    if leaked:
        case = Case("secret-in-response", "answers do not reveal the secret or the expected signature", "reject",
                    "An attacker can copy the expected signature from the error message and send it back.", b"", {})
        findings.append(Finding(case, 0, FAIL, f"revealed. {case.why}"))
    return Report(url, scheme.name, findings)


def _reveals(answer: bytes, secret: str, case: Case) -> bool:
    """True when the answer holds the secret, or a correct signature that was not in the request."""
    if len(secret) >= 8 and secret.encode() in answer:
        return True
    return case.expected.encode() in answer and case.expected not in " ".join(case.headers.values())
