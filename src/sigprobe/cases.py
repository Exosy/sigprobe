"""The deliveries that are sent, and what a correct receiver does with each."""
import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .schemes import Scheme

ACCEPT = "accept"
REJECT = "reject"

DEFAULT_BODY = b'{"id":"evt_sigprobe","type":"sigprobe.test","data":{"amount":100}}'


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    expect: str
    why: str
    body: bytes
    headers: Dict[str, str] = field(repr=False)
    #: The signature a receiver would compute for this request. Never printed.
    expected: str = field(repr=False, default="")
    #: Advisory cases are reported but do not fail the run.
    advisory: bool = False


def tamper(body: bytes) -> bytes:
    """Return a different body that is still valid JSON when the original was a JSON object."""
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if isinstance(data, dict):
        data["sigprobe_tampered"] = True
        return json.dumps(data, separators=(",", ":")).encode()
    return body + b"&sigprobe_tampered=1"


def reformat(body: bytes) -> bytes:
    """Same JSON value, different bytes. Returns the body unchanged when it is not JSON."""
    try:
        data = json.loads(body)
    except ValueError:
        return body
    for candidate in (json.dumps(data, indent=3), json.dumps(data, indent=5)):
        if candidate.encode() != body:
            return candidate.encode()
    return body


def build_cases(scheme: Scheme, secret: str, now: int, body: bytes = DEFAULT_BODY,
                message_id: str = "msg_sigprobe") -> List[Case]:
    key = scheme.key(secret)
    if not key:
        raise ValueError("the signing secret is empty")
    cases: List[Case] = []

    def add(id: str, title: str, expect: str, why: str, *, sent: bytes = body, signed: bytes = body,
            using: bytes = key, stamp: int = now, signed_stamp: Optional[int] = None,
            edit: Callable[[str], str] = lambda signature: signature, advisory: bool = False) -> None:
        """Sign ``signed`` at ``signed_stamp`` with ``using``, then send ``sent`` dated ``stamp``."""
        mid = f"{message_id}_{len(cases) + 1}"
        signature = scheme.digest(using, signed, stamp if signed_stamp is None else signed_stamp, mid)
        headers = scheme.headers(edit(signature), stamp, mid)
        cases.append(Case(id, title, expect, why, sent, headers, scheme.digest(key, sent, stamp, mid), advisory))

    add("valid", "correctly signed delivery", ACCEPT,
        "The endpoint must accept a genuine delivery, otherwise the other results mean nothing.")

    pretty = reformat(body)
    if pretty != body:
        add("valid-raw-body", "correctly signed, unusual whitespace", ACCEPT,
            "The signature covers the raw bytes. Rejecting this means the body is parsed and "
            "serialized again before it is verified, which breaks on real deliveries.",
            sent=pretty, signed=pretty)
        add("reformatted-body", "body reformatted after signing", REJECT,
            "Accepting this means the signature is checked against re-serialized JSON, not the bytes received.",
            sent=pretty)

    add("missing-signature", "no signature header", REJECT,
        "Anyone who knows the URL can send events.")
    cases[-1].headers.pop(scheme.signature_header)

    add("empty-signature", "signature header without a value", REJECT,
        "An empty value must not skip verification or match an empty expected value.",
        edit=lambda signature: "")

    add("wrong-secret", "signed with another secret", REJECT,
        "The signature is read but not actually compared.",
        using=hashlib.sha256(b"sigprobe wrong key" + key).digest())

    add("empty-secret", "signed with an empty secret", REJECT,
        "Typical when the secret's environment variable is unset and defaults to an empty string: "
        "everyone can then compute valid signatures.",
        using=b"")

    add("tampered-body", "body changed after signing", REJECT,
        "The signature is not bound to the body that is processed.",
        sent=tamper(body))

    add("truncated-signature", "only the start of a valid signature", REJECT,
        "The comparison stops at the shorter value, so a signature can be guessed piece by piece.",
        edit=lambda signature: signature[:8])

    downgraded = scheme.downgraded(key, body, now, f"{message_id}_{len(cases) + 1}")
    if downgraded:
        add("downgrade", "only a legacy signature version", REJECT,
            "Accepting older or unknown signature versions lets the sender choose the weakest one.",
            advisory=True)
        cases[-1].headers.clear()
        cases[-1].headers.update(downgraded)

    if scheme.timestamped:
        stale = now - scheme.tolerance * 2
        add("stale-timestamp", f"valid signature, {scheme.tolerance * 2 // 60} minutes old", REJECT,
            "A captured delivery can be replayed at any time.", stamp=stale)

        add("refreshed-timestamp", "old signature with a new timestamp", REJECT,
            "The timestamp is checked but is not part of what the signature covers.",
            signed_stamp=stale)

        add("future-timestamp", "valid signature, one hour in the future", REJECT,
            "A delivery dated in the future stays replayable until that time has passed.",
            stamp=now + 3600, advisory=True)
    return cases
