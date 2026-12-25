# Checks

Checks marked *advisory* produce a warning instead of a failure, because some official libraries behave this way.

## valid, valid-raw-body

Two genuine deliveries that must be accepted. The second one has unusual whitespace in the JSON.

**Fix:** verify the raw bytes, then parse. In Express use `express.raw({ type: "application/json" })` for the webhook route, in Flask `request.get_data()`, in Django `request.body`, in FastAPI `await request.body()`.

## reformatted-body

The body was reformatted after it was signed. If this is accepted, the handler verifies its own re-serialized copy of the JSON instead of what was received. Parsers disagree about duplicate keys and number formats, so the verified and the processed event can differ.

**Fix:** as above, use the raw bytes.

## missing-signature, empty-signature

No signature header, or one without a value. Usually caused by `if signature and not valid(signature): reject`.

**Fix:** reject first when the header is absent or empty.

## wrong-secret

Signed with a different secret. If this is accepted, the header is read but its value is not compared, or the result of the comparison is ignored.

## empty-secret

Signed with an empty key. This is accepted when the code does something like `os.getenv("WEBHOOK_SECRET", "")` and the variable is not set. sigprobe can only see it if the endpoint accepts both keys, so also make the application refuse to start without a secret.

## tampered-body

A valid signature with a different body.

## truncated-signature

The first eight characters of a valid signature. Accepted when the code uses a prefix comparison or compares only up to the shorter length. That makes signatures guessable.

**Fix:** `hmac.compare_digest`, `crypto.timingSafeEqual`, `hash_equals`, `ActiveSupport::SecurityUtils.secure_compare`.

## downgrade (advisory)

GitHub: only the old SHA-1 header `X-Hub-Signature`. Stripe: only a `v0` signature, which Stripe sends for test events and which must not be relied on.

**Fix:** accept exactly one version and ignore the rest.

## stale-timestamp

A valid delivery that is ten minutes old. Without an age limit, a delivery that leaked through a log or a proxy can be replayed forever.

**Fix:** reject when the timestamp is more than five minutes away from the current time.

GitHub and Shopify do not sign a timestamp, so this check does not apply to them. Remember `X-GitHub-Delivery` or `X-Shopify-Webhook-Id` and ignore repeats.

## refreshed-timestamp

An old signature with a new timestamp next to it. Accepted when the age is checked but the timestamp is not part of the signed content.

**Fix:** build the signed content from the same timestamp header you check.

## future-timestamp (advisory)

A valid signature dated one hour ahead. It stays replayable until that time has passed.

**Fix:** compare the absolute difference.

## secret-in-response

One of the answers contained the secret, or the correct signature for a forged request. The sender can copy it from an error message such as `expected sha256=...` and try again.

**Fix:** answer with a bare 401 and log the details on the server.

## Statuses that do not count as a rejection

A redirect, 404, 405, 429 or 5xx is reported as a warning. The forged delivery was not accepted, but not because of the signature check.
