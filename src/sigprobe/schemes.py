"""Signature schemes. Each one knows how to sign a body and how to lay out the headers."""
import base64
import binascii
import hashlib
import hmac
from typing import Dict, Optional

Headers = Dict[str, str]


class Scheme:
    """A signing scheme.

    ``digest`` produces the bare signature, ``headers`` places it on the wire. Keeping
    the two apart is what lets the cases combine a good signature with a bad timestamp,
    a truncated signature with a good one, and so on.
    """

    name = ""
    #: Header that carries the signature; removed by the "missing signature" case.
    signature_header = ""
    #: True when the signed content covers a timestamp the receiver must check.
    timestamped = False
    #: Seconds a receiver is expected to tolerate.
    tolerance = 300

    def key(self, secret: str) -> bytes:
        return secret.encode()

    def content(self, body: bytes, timestamp: int, message_id: str) -> bytes:
        return body

    def digest(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> str:
        return hmac.new(key, self.content(body, timestamp, message_id), hashlib.sha256).hexdigest()

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        raise NotImplementedError

    def downgraded(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> Optional[Headers]:
        """Headers that offer only a legacy or unknown signature version, if the scheme has one."""
        return None


class GitHub(Scheme):
    """https://docs.github.com/webhooks/using-webhooks/validating-webhook-deliveries"""

    name = "github"
    signature_header = "X-Hub-Signature-256"

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": message_id,
            self.signature_header: "sha256=" + signature,
        }

    def downgraded(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> Optional[Headers]:
        headers = self.headers("", timestamp, message_id)
        del headers[self.signature_header]
        headers["X-Hub-Signature"] = "sha1=" + hmac.new(key, body, hashlib.sha1).hexdigest()
        return headers


class Stripe(Scheme):
    """https://docs.stripe.com/webhooks/signature"""

    name = "stripe"
    signature_header = "Stripe-Signature"
    timestamped = True

    def content(self, body: bytes, timestamp: int, message_id: str) -> bytes:
        return b"%d." % timestamp + body

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {self.signature_header: f"t={timestamp},v1={signature}"}

    def downgraded(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> Optional[Headers]:
        return {self.signature_header: f"t={timestamp},v0={self.digest(key, body, timestamp, message_id)}"}


class Slack(Scheme):
    """https://docs.slack.dev/authentication/verifying-requests-from-slack/"""

    name = "slack"
    signature_header = "X-Slack-Signature"
    timestamped = True

    def content(self, body: bytes, timestamp: int, message_id: str) -> bytes:
        return b"v0:%d:" % timestamp + body

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {"X-Slack-Request-Timestamp": str(timestamp), self.signature_header: "v0=" + signature}


class Shopify(Scheme):
    """https://shopify.dev/docs/apps/build/webhooks/subscribe/https"""

    name = "shopify"
    signature_header = "X-Shopify-Hmac-Sha256"

    def digest(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> str:
        return base64.b64encode(hmac.new(key, body, hashlib.sha256).digest()).decode()

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {
            "X-Shopify-Topic": "app/uninstalled",
            "X-Shopify-Webhook-Id": message_id,
            self.signature_header: signature,
        }


class StandardWebhooks(Scheme):
    """https://github.com/standard-webhooks/standard-webhooks (symmetric ``v1`` signatures)"""

    name = "standard"
    signature_header = "webhook-signature"
    timestamped = True

    def key(self, secret: str) -> bytes:
        encoded = secret[len("whsec_"):] if secret.startswith("whsec_") else secret
        try:
            return base64.b64decode(encoded, validate=True)
        except binascii.Error:
            raise ValueError("a Standard Webhooks secret must be base64, optionally prefixed with whsec_") from None

    def content(self, body: bytes, timestamp: int, message_id: str) -> bytes:
        return f"{message_id}.{timestamp}.".encode() + body

    def digest(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> str:
        mac = hmac.new(key, self.content(body, timestamp, message_id), hashlib.sha256)
        return base64.b64encode(mac.digest()).decode()

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {
            "webhook-id": message_id,
            "webhook-timestamp": str(timestamp),
            self.signature_header: "v1," + signature,
        }


class GenericHmac(Scheme):
    """A plain HMAC of the raw body in a header of your choice."""

    name = "hmac"
    ALGORITHMS = ("sha256", "sha384", "sha512")

    def __init__(self, header: str = "X-Signature", algorithm: str = "sha256",
                 encoding: str = "hex", prefix: str = "") -> None:
        if algorithm not in self.ALGORITHMS:
            raise ValueError("algorithm must be one of " + ", ".join(self.ALGORITHMS))
        if encoding not in ("hex", "base64"):
            raise ValueError("encoding must be hex or base64")
        self.signature_header = header
        self.algorithm = algorithm
        self.encoding = encoding
        self.prefix = prefix

    def digest(self, key: bytes, body: bytes, timestamp: int, message_id: str) -> str:
        mac = hmac.new(key, body, self.algorithm)
        return mac.hexdigest() if self.encoding == "hex" else base64.b64encode(mac.digest()).decode()

    def headers(self, signature: str, timestamp: int, message_id: str) -> Headers:
        return {self.signature_header: self.prefix + signature}


SCHEMES = {cls.name: cls for cls in (GitHub, Stripe, Slack, Shopify, StandardWebhooks, GenericHmac)}
