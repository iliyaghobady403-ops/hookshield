<p align="center">
  <img src="assets/banner.svg" alt="hookshield — sign, replay and attack-test webhooks" width="100%">
</p>

<p align="center">
  <a href="https://github.com/iliyaghobady403-ops/hookshield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/iliyaghobady403-ops/hookshield/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-zero-brightgreen">
  <img alt="Rules" src="https://img.shields.io/badge/rules-10-orange">
  <img alt="SARIF" src="https://img.shields.io/badge/SARIF-2.1.0-8A2BE2">
  <img alt="Providers" src="https://img.shields.io/badge/providers-8-ff69b4">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<h3 align="center">Your webhook endpoint is a public URL that moves money. Prove it rejects forgeries.</h3>

**hookshield** is a zero-dependency CLI for the whole webhook security loop:

1. **`sign` / `send`** — generate spec-exact signed deliveries for **Stripe, GitHub, Slack, Shopify, Svix, Standard Webhooks, Twilio** or any custom HMAC, and fire them at your dev server — no provider CLI, tunnel or dashboard needed.
2. **`probe`** — attack-test **your own** endpoint with 9–10 forged deliveries (wrong secret, tampered body, truncated / empty signature, stale & future timestamps, SHA-1 downgrade, replay) and get an **A+ → F grade**.
3. **`verify`** — paste a captured request and get a *diagnosis*, not just "invalid": re-serialised JSON body, trailing newline in the secret, wrong `whsec_` handling, stale timestamp, wrong secret.
4. **`scan`** — static audit of handler code (Python, JS/TS, Go, Ruby, PHP, Java, C#, Rust) for timing-unsafe comparisons, `startsWith` checks, hashing parsed JSON, missing replay protection, hard-coded secrets and more. SARIF for Code Scanning.

<p align="center"><img src="assets/demo.svg" alt="hookshield probing a vulnerable webhook receiver" width="100%"></p>


Created by [@qyyur](https://t.me/qyyur).

## Why

Webhook verification is copy-pasted code that is almost never tested. The classic bugs — comparing with `===`, verifying `JSON.stringify(req.body)` instead of raw bytes, no timestamp tolerance, accepting any signature when the header is missing — all *look* like they work in the happy path. hookshield tests the unhappy paths.

<p align="center"><img src="assets/demo-secure.svg" alt="hookshield grading a hardened receiver A+" width="100%"></p>

## Quick start

~~~bash
pip install git+https://github.com/iliyaghobady403-ops/hookshield.git
export HOOKSHIELD_SECRET=whsec_...          # keeps the secret out of shell history

hookshield sign stripe --url http://localhost:3000/webhooks/stripe     # prints a ready-to-run curl
hookshield send github http://localhost:3000/webhooks/github --event push
hookshield probe stripe http://localhost:3000/webhooks/stripe         # attack-test + grade
hookshield verify slack --body body.txt --headers-file headers.txt     # why does it fail?
hookshield scan ./src                                                 # audit handler code
~~~

Try it end-to-end with the bundled receivers:

~~~bash
python examples/receiver.py --mode vulnerable --port 4243 &
hookshield probe stripe http://127.0.0.1:4243/webhook --secret whsec_demo_local_only   # grade F
python examples/receiver.py --mode secure --port 4242 &
hookshield probe stripe http://127.0.0.1:4242/webhook --secret whsec_demo_local_only   # grade A+
~~~

## Probe checks

| Test | Expect | Fails when your endpoint… |
|---|---|---|
| baseline | 2xx | rejects a **valid** delivery (probe stops and tells you to run `verify`) |
| missing-signature | 4xx | accepts unsigned requests |
| wrong-secret | 4xx | accepts a signature from another secret |
| tampered-body | 4xx | doesn't bind the signature to the raw body |
| truncated-signature | 4xx | compares a prefix (`startsWith` / substring) |
| empty-signature | 4xx | treats an empty value as valid |
| stale-timestamp | 4xx | has no replay window (Stripe, Slack, Svix, Standard Webhooks) |
| future-timestamp | 4xx | only checks one side of the window |
| sha1-downgrade | 4xx | falls back to GitHub's legacy SHA-1 header |
| replay | dedupe | processes the same event twice (warning — make handlers idempotent) |

A 5xx on a forged request is reported as a warning: fail closed with a clean 400/401 instead of crashing.

## Code scan rules

| ID | Severity | Rule |
|---|---|---|
| HS001 | high | timing-unsafe-compare (`==`, `===`, `.equals` on signatures) |
| HS002 | critical | prefix-compare (`startsWith`, `includes`, `in`) |
| HS003 | medium | no-constant-time-compare anywhere in an HMAC file |
| HS004 | high | parsed-body-signed (`JSON.stringify(req.body)`, `json.dumps(request.json)`) |
| HS005 | medium | missing-timestamp-check on timestamped schemes |
| HS006 | high | hardcoded-secret (`whsec_…`, `WEBHOOK_SECRET = "…"`) |
| HS007 | medium | weak-hmac (SHA-1 / MD5, Twilio excepted) |
| HS008 | high | unverified-webhook-route |
| HS009 | high | verification-bypass flags (`SKIP_SIGNATURE…`, debug short-circuits) |
| HS010 | high | raw-body-lost (`constructEvent(req.body)` after `express.json()`) |

<p align="center"><img src="assets/demo-scan.svg" alt="hookshield scanning webhook handlers" width="100%"></p>

## GitHub Action

~~~yaml
- uses: actions/checkout@v4
- uses: iliyaghobady403-ops/hookshield@v1.0.0
  with:
    path: src
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: hookshield.sarif
~~~

To gate a deploy on a live probe, start your app in CI and run `hookshield probe <provider> http://localhost:PORT/... --min-grade A`.

## Providers

| Provider | Scheme |
|---|---|
| Stripe | `Stripe-Signature: t=…,v1=` HMAC-SHA256 over `t.body`, 300 s tolerance |
| GitHub | `X-Hub-Signature-256: sha256=` HMAC-SHA256 over the raw body |
| Slack | `v0=` HMAC-SHA256 over `v0:ts:body` |
| Shopify | `X-Shopify-Hmac-Sha256` base64 HMAC-SHA256 |
| Standard Webhooks / Svix | `v1,` base64 HMAC-SHA256 over `id.ts.body` with a base64 `whsec_` key |
| Twilio | `X-Twilio-Signature` base64 HMAC-SHA1 over URL + sorted params |
| generic | `--header-name --algo sha1/sha256/sha512 --encoding hex/base64 --prefix` |

Signing is verified against the providers' **published test vectors** (GitHub, Slack, Svix) in the test suite.

## Responsible use

`probe` and `send` only target localhost / private networks by default; `--allow-remote` is required (and means *you own or are authorised to test it*). hookshield sends a handful of requests and never brute-forces.

## License

MIT © Abzarino Security — part of the [Abzarino Security Labs](https://github.com/iliyaghobady403-ops) toolset.

⭐ If hookshield caught a forgeable endpoint, a star helps other developers find it.

## Creator

Created by [@qyyur](https://t.me/qyyur) · Telegram: https://t.me/qyyur
