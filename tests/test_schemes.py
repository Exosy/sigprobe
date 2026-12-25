"""The signatures are compared with the examples published by each provider."""
import base64
import hashlib
import hmac
import unittest

from sigprobe import GenericHmac, GitHub, Shopify, Slack, StandardWebhooks, Stripe


class PublishedExamples(unittest.TestCase):
    def test_github(self):
        # docs.github.com, "Testing the webhook payload validation"
        scheme = GitHub()
        self.assertEqual(
            scheme.digest(scheme.key("It's a Secret to Everybody"), b"Hello, World!", 0, ""),
            "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")

    def test_slack(self):
        # docs.slack.dev, "Verifying requests from Slack"
        body = (b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V"
                b"&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text="
                b"&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554"
                b"%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
        scheme = Slack()
        self.assertEqual(
            scheme.digest(scheme.key("8f742231b10e8888abcd99yyyzzz85a5"), body, 1531420618, ""),
            "a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503")

    def test_standard_webhooks(self):
        # Test vector of the reference libraries. Split so that secret scanners do not mistake it for a live key.
        secret = "whsec_" + "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
        scheme = StandardWebhooks()
        self.assertEqual(
            scheme.digest(scheme.key(secret), b'{"test": 2432232314}', 1614265330, "msg_p5jXN8AQM9LWM0D4loKWxJek"),
            "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")


class Layout(unittest.TestCase):
    def test_stripe_signs_timestamp_and_body(self):
        scheme = Stripe()
        expected = hmac.new(b"k", b"12.{}", hashlib.sha256).hexdigest()
        self.assertEqual(scheme.digest(b"k", b"{}", 12, ""), expected)
        self.assertEqual(scheme.headers(expected, 12, ""), {"Stripe-Signature": f"t=12,v1={expected}"})

    def test_shopify_is_base64_of_the_raw_digest(self):
        expected = base64.b64encode(hmac.new(b"k", b"{}", hashlib.sha256).digest()).decode()
        self.assertEqual(Shopify().digest(b"k", b"{}", 0, ""), expected)

    def test_standard_webhooks_rejects_a_secret_that_is_not_base64(self):
        with self.assertRaises(ValueError):
            StandardWebhooks().key("whsec_not base64!")

    def test_generic(self):
        scheme = GenericHmac("X-Sig", "sha512", "base64", "v1=")
        expected = base64.b64encode(hmac.new(b"k", b"{}", hashlib.sha512).digest()).decode()
        self.assertEqual(scheme.headers(scheme.digest(b"k", b"{}", 0, ""), 0, ""), {"X-Sig": "v1=" + expected})
        for bad in ({"algorithm": "md5"}, {"encoding": "ascii"}):
            with self.assertRaises(ValueError):
                GenericHmac(**bad)
