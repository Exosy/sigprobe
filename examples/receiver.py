"""A minimal GitHub-style receiver that gets the checks right.

    WEBHOOK_SECRET=something-long python examples/receiver.py
"""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

# Fails at startup when the variable is unset. A default of "" would let anyone sign.
SECRET = os.environ["WEBHOOK_SECRET"].encode()
if len(SECRET) < 16:
    raise SystemExit("WEBHOOK_SECRET is too short")


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            return self.answer(413)
        body = self.rfile.read(length)  # verify these bytes, parse them afterwards
        expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        sent = self.headers.get("X-Hub-Signature-256", "")
        if not hmac.compare_digest(expected.encode(), sent.encode()):
            return self.answer(401)
        self.answer(204)

    def answer(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), Receiver).serve_forever()
