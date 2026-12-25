# sigprobe

[![ci](https://github.com/Exosy/sigprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/Exosy/sigprobe/actions/workflows/ci.yml)

Webhook handlers are public URLs that change orders, accounts and permissions. The only thing protecting them is a signature check, and tests usually cover just the happy path: a valid delivery is accepted.

sigprobe tests the other half. It sends your endpoint forged, tampered and stale deliveries and tells you which ones it accepted.

```text
$ sigprobe http://localhost:3000/slack/events --scheme slack

http://localhost:3000/slack/events  (slack)

  ok    valid                200  correctly signed delivery
  ok    valid-raw-body       200  correctly signed, unusual whitespace
  ok    reformatted-body     401  body reformatted after signing
  ok    missing-signature    401  no signature header
  ok    empty-signature      401  signature header without a value
  ok    wrong-secret         401  signed with another secret
  ok    empty-secret         401  signed with an empty secret
  ok    tampered-body        401  body changed after signing
  ok    truncated-signature  401  only the start of a valid signature
  FAIL  stale-timestamp      200  valid signature, 10 minutes old
                                  accepted. A captured delivery can be replayed at any time.
  ok    refreshed-timestamp  401  old signature with a new timestamp
  warn  future-timestamp     200  valid signature, one hour in the future
                                  accepted. A delivery dated in the future stays replayable until that time has passed.

10 ok, 1 warning, 1 failure
```

[Türkçe](README.tr.md)

## Install

Python 3.9 or newer, no dependencies.

```bash
pip install git+https://github.com/Exosy/sigprobe.git
```

## Use

Start your application locally with a throwaway signing secret, give sigprobe the same secret and point it at the endpoint:

```bash
export SIGPROBE_SECRET=the-secret-your-app-was-started-with
sigprobe http://localhost:3000/webhooks --scheme stripe
```

In PowerShell, set it with `$env:SIGPROBE_SECRET = "..."`.

| `--scheme` | Header |
|---|---|
| `github` | `X-Hub-Signature-256` |
| `stripe` | `Stripe-Signature` |
| `slack` | `X-Slack-Signature`, `X-Slack-Request-Timestamp` |
| `shopify` | `X-Shopify-Hmac-Sha256` |
| `standard` | `webhook-signature` ([Standard Webhooks](https://www.standardwebhooks.com), used by Svix and others) |
| `hmac` | your own, see `--signature-header`, `--algorithm`, `--encoding`, `--prefix` |

If the handler needs a particular payload, pass one with `--body event.json`. Extra headers go in `--header 'Name: value'`.

Exit code 0 means every forged delivery was rejected, 1 means something was accepted that should not have been, and 2 means the run could not reach a conclusion, for example because the endpoint also rejects genuine deliveries. `--strict` turns warnings into failures.

### In CI

```yaml
- run: npm start &
  env:
    WEBHOOK_SECRET: throwaway-value
- uses: Exosy/sigprobe@main
  with:
    url: http://127.0.0.1:3000/webhooks
    scheme: github
    secret: throwaway-value
```

Pin the action to a commit hash in real projects. `--format junit --output report.xml` writes a report most CI systems can display.

### From Python tests

```python
from sigprobe import GitHub, run

def test_webhook_rejects_forgeries(live_server):
    report = run(live_server.url + "/webhooks", GitHub(), "test-secret")
    assert report.ok, report.failures
```

## What it checks

Fourteen checks, among them a missing signature, a signature made with an empty secret (what you get when the environment variable is unset), a body changed after signing, a truncated signature, an old delivery replayed, and an error message that reveals the expected signature. [docs/cases.md](docs/cases.md) explains each one and how to fix it.

The signatures are tested against examples published by GitHub, Slack and Standard Webhooks. Receivers built on the official `stripe`, `slack_sdk` and `standardwebhooks` packages pass; Stripe's gets a warning because it accepts timestamps in the future.

## What it does not check

- Whether a delivery is processed twice. Both requests are answered with 200, so the difference is not visible from outside.
- Timing attacks. Use your language's constant-time comparison.
- Handlers that always answer 200 and verify later. They look as if they accept everything.
- Asymmetric signatures such as Ed25519.

## Safety

The first two deliveries are valid, so the handler really runs. Use a development or staging environment.

Only this machine is contacted by default. Any other host has to be named with `--allow-host`, redirects are not followed, and proxy settings are ignored. The secret is read from the environment and never printed. Test only endpoints you are allowed to test.

## License

MIT
