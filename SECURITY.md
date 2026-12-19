# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Paymos Merchant Monitor** (`io.paymos.monitor.sdPlugin`), please report it privately to `security@paymos.io` (or `support@paymos.io`) instead of opening a public issue.

Please include:
- A clear description of the issue and affected action or module.
- Reproduction steps or a minimal proof of concept.
- Your assessment of impact.

## Security Architecture

- **Single API Host & Transport Pinning:** All API requests go strictly to `https://api.paymos.io` over HTTPS. HTTP redirects (`3xx` / `opaqueredirect`) are refused via `redirect: "error"` with zero retries, response bodies are bounded to `<= 4 MiB`, and responses are decoded with fatal strict UTF-8 validation.
- **Canonical Request Signing:** Requests are signed with `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix_seconds}`. Empty request bodies sign `""` (never the SHA-256 of an empty string).
- **Least-Privilege Key Scope & Sandbox Lock:**
  - `GET /v1/balances` strictly requires a Payout key (`rk_*`).
  - `POST /v1/invoices` strictly requires a Payment key (`pk_*`).
  - **Quick Sandbox Invoice** (`io.paymos.monitor.sandbox-invoice`) and `POST /v1/sandbox/invoices/{id}/simulate-payment` strictly require a Sandbox Payment key (`pk_test_*`) and refuse `pk_live_*` keys fail-closed before any network request.
- **Hosted Checkout URL Allowlist:** Before calling `streamDeck.system.openUrl`, every `payment_url` is validated against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`, rejecting query strings, fragments, percent-encoding, dot-segments, explicit ports (`:443`), trailing dots, userinfo, control characters, and embedded secret prefixes.
- **Constant-Time Webhook Verification:** `verifyWebhookSignature` strictly requires `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`), evaluates every `(secret, v1)` pair in constant time with zero early exit, supports dual-secret rotation, and enforces replay and future-skew bounds.
- **Secret Redaction & RFC 9457 Errors:** Errors parse strictly as RFC 9457 `ProblemDetails` and pass through linear-time `O(n)` secret redaction. Stream Deck key faces only display compact, secret-free status badges.
- **Property Inspector Hardening:** Strict Content Security Policy (`default-src 'none'; script-src 'self'; style-src 'self'`), zero inline scripts or handlers, `textContent`-only DOM updates (zero `innerHTML`), and `type="password"` inputs for API secrets.

## Official Links

- [Paymos Documentation](https://paymos.io/docs/overview)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)
