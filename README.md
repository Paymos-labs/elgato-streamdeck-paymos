# Paymos Merchant Monitor — Elgato Stream Deck Plugin

Official Elgato Stream Deck SDK v2 plugin (`io.paymos.monitor.sdPlugin`, v1.0.0) for [Paymos](https://paymos.io) merchants and developers. Monitor API reachability and clock skew, track unified double-entry asset balances, and trigger Sandbox test invoices directly from Stream Deck hardware keys.

## Actions Included

### 1. API Health & Clock Skew (`io.paymos.monitor.server-time`)
- Sends an unauthenticated `GET /v1/time` reachability and clock-skew probe to `https://api.paymos.io` — works out of the box with zero API keys required.
- Displays live API reachability and local clock skew on the Stream Deck key (`API OK +0s`, `SKEW +45s`, or a secret-free `ERR` badge).
- Supports configurable background polling (`>= 30s`, default `60s`) and immediate press-to-refresh.

### 2. Merchant Balance Ticker (`io.paymos.monitor.balance`)
- Strictly requires a Payout API key (`rk_live_*` or `rk_test_*`) and refuses Payment keys (`pk_*`) fail-closed.
- Reads your unified double-entry available balance from signed `GET /v1/balances` for any supported Paymos settlement asset:
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places)
  - **1 gold-backed asset:** `XAUT` (6 invoice decimal places)
- Formats balances cleanly for 72×72 hardware keys and never exposes credentials or raw errors on key faces.

### 3. Quick Sandbox Invoice (`io.paymos.monitor.sandbox-invoice`)
- **Strictly locked to Sandbox Payment keys (`pk_test_*`)** — live keys (`pk_live_*`) and Payout keys (`rk_*`) are refused fail-closed before any network call.
- Creates a test invoice via signed `POST /v1/invoices` on `https://api.paymos.io`, validates the returned `payment_url` against the strict Paymos Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), and opens it in your default browser via `streamDeck.system.openUrl`.

## About Paymos

- **Custodial double-entry ledger:** Merchant balances are tracked separately per asset in Paymos's double-entry ledger with no reserves or forced conversion.
- **Supported assets & networks:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only). Invoices can be priced in 45 ISO 4217 fiat currencies or directly in crypto.
- **Fees:** 1.0% standard incoming processing fee per settled transfer (reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed network fee only).
- **Onboarding:** Self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up.

## Requirements

- **Elgato Stream Deck Software:** `6.5` or higher (SDK v2, Node.js `20` runtime)
- **Operating Systems:** macOS `12` or later, Windows `10` or later
- **Paymos API Credentials:** Single API host `https://api.paymos.io` (Production and Sandbox are selected strictly by key prefix `pk_live_*` / `rk_live_*` vs `pk_test_*` / `rk_test_*`).

## Setup & Configuration

1. Install **Paymos Merchant Monitor** from the Elgato Marketplace (or link `io.paymos.monitor.sdPlugin` locally for development).
2. Drag any Paymos action onto a Stream Deck key and open the Property Inspector.
3. For **Merchant Balance Ticker** and **Quick Sandbox Invoice**, enter your Paymos credentials in **Global Paymos Credentials** (stored in Stream Deck global settings, with password-masked secret fields). **API Health & Clock Skew** works immediately without credentials:
   - **Payment Key (`pk_test_*` only) + Signing Secret (`sk_test_*`)** for Quick Sandbox Invoice.
   - **Payout Key (`rk_test_*` / `rk_live_*`) + Signing Secret (`sk_test_*` / `sk_live_*`)** for Merchant Balance Ticker.
   - **Default Project ID (`prj_*`)** for Quick Sandbox Invoice.

## Development

```bash
npm ci
npm run typecheck
npm run build
npm run verify:bundle
npm test
```

The build produces a self-contained ESM bundle at `io.paymos.monitor.sdPlugin/bin/plugin.js` with zero external runtime dependencies and zero `.map` artifacts.

## Security & Wire Compliance

- **Single API Host:** Strictly pinned to `https://api.paymos.io` over HTTPS (`redirect: "error"`, 3xx refused without retry, bounded 4 MiB response cap, strict UTF-8 decoding).
- **Canonical HMAC-SHA256 Signing:** `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix_seconds}` with empty body hash `""` on body-less requests and RFC 3986 sorted query parameters.
- **Offline Webhook Verifier:** Included in `src/paymos/webhooks.ts`, implementing `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`), constant-time comparison across all `(secret, v1)` pairs with zero early exit, dual-secret rotation, replay tolerance, and future skew checks.
- **RFC 9457 Errors & Redaction:** Strict `ProblemDetails` parsing and linear-time `O(n)` secret redaction prevent credentials or raw exceptions from reaching Stream Deck key titles, logs, or UI.
- **CSP-Hardened Property Inspector:** External scripts only (zero inline scripts), safe `textContent` DOM updates (zero `innerHTML`), and `type="password"` secret fields.

## Documentation & Support

- [Paymos Overview](https://paymos.io/docs/overview)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)
- Repository: [https://github.com/Paymos-labs/elgato-streamdeck-paymos](https://github.com/Paymos-labs/elgato-streamdeck-paymos)
- Support: `support@paymos.io`

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](./LICENSE).
