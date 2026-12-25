"""Small receivers: a correct one per scheme, and variations that each contain one known mistake."""
import base64
import hmac
import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = "correct horse battery staple"
STANDARD_SECRET = "whsec_" + base64.b64encode(b"0123456789abcdef01234567").decode()
SECRETS = {"standard": STANDARD_SECRET}


def mac(content, key=SECRET.encode(), algorithm="sha256"):
    return hmac.new(key, content, algorithm)


def fresh(stamp, limit=300):
    return stamp.isdigit() and abs(time.time() - int(stamp)) <= limit


def github(headers, body):
    return hmac.compare_digest("sha256=" + mac(body).hexdigest(), headers.get("X-Hub-Signature-256", ""))


def stripe(headers, body):
    parts = dict(p.split("=", 1) for p in headers.get("Stripe-Signature", "").split(",") if "=" in p)
    expected = mac(parts.get("t", "").encode() + b"." + body).hexdigest()
    return fresh(parts.get("t", "")) and hmac.compare_digest(expected, parts.get("v1", ""))


def slack(headers, body):
    stamp = headers.get("X-Slack-Request-Timestamp", "")
    expected = "v0=" + mac(b"v0:" + stamp.encode() + b":" + body).hexdigest()
    return fresh(stamp) and hmac.compare_digest(expected, headers.get("X-Slack-Signature", ""))


def shopify(headers, body):
    expected = base64.b64encode(mac(body).digest()).decode()
    return hmac.compare_digest(expected, headers.get("X-Shopify-Hmac-Sha256", ""))


def standard(headers, body):
    stamp = headers.get("webhook-timestamp", "")
    content = f"{headers.get('webhook-id', '')}.{stamp}.".encode() + body
    expected = "v1," + base64.b64encode(mac(content, b"0123456789abcdef01234567").digest()).decode()
    return fresh(stamp) and any(hmac.compare_digest(expected, s) for s in headers.get("webhook-signature", "").split())


CORRECT = {"github": github, "stripe": stripe, "slack": slack, "shopify": shopify, "standard": standard}


# One mistake each.

def no_check(headers, body):
    return True


def only_when_present(headers, body):
    return "X-Hub-Signature-256" not in headers or github(headers, body)


def skips_empty(headers, body):
    value = headers.get("X-Hub-Signature-256")
    return value is not None and (value in ("", "sha256=") or github(headers, body))


def never_compared(headers, body):
    return len(headers.get("X-Hub-Signature-256", "")) == 71


def unset_secret_allowed(headers, body):
    sent = headers.get("X-Hub-Signature-256", "")
    return github(headers, body) or hmac.compare_digest("sha256=" + mac(body, b"").hexdigest(), sent)


def reserialized(headers, body):
    compact = json.dumps(json.loads(body), separators=(",", ":")).encode()
    return github(headers, compact)


def prefix_compare(headers, body):
    value = headers.get("X-Hub-Signature-256", "")
    return len(value) > 7 and ("sha256=" + mac(body).hexdigest()).startswith(value)


def accepts_sha1(headers, body):
    old = "sha1=" + mac(body, algorithm="sha1").hexdigest()
    return github(headers, body) or hmac.compare_digest(old, headers.get("X-Hub-Signature", ""))


def ignores_age(headers, body):
    stamp = headers.get("X-Slack-Request-Timestamp", "")
    expected = "v0=" + mac(b"v0:" + stamp.encode() + b":" + body).hexdigest()
    return hmac.compare_digest(expected, headers.get("X-Slack-Signature", ""))


def only_rejects_old(headers, body):
    return ignores_age(headers, body) and time.time() - int(headers["X-Slack-Request-Timestamp"]) <= 300


def timestamp_not_signed(headers, body):
    """Checks a timestamp header, but accepts a signature made for any recent-looking minute."""
    if not fresh(headers.get("X-Slack-Request-Timestamp", "")):
        return False
    now = int(headers["X-Slack-Request-Timestamp"])
    sent = headers.get("X-Slack-Signature", "")
    return any(hmac.compare_digest("v0=" + mac(b"v0:%d:" % (now - age) + body).hexdigest(), sent)
               for age in (0, 600))


@contextmanager
def serve(check, reject=403, answer=None):
    """Run ``check`` behind a local HTTP server and yield its URL and the list of requests it saw."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((dict(self.headers), body))
            status = 200 if check(self.headers, body) else reject
            content = answer(self.headers, body, status) if answer else b"ok" if status == 200 else b"no"
            self.send_response(status)
            if 300 <= status < 400:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/hook", seen
    finally:
        server.shutdown()
        server.server_close()
