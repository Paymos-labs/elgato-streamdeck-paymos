# Changelog

All notable changes to **Paymos Merchant Monitor** (`io.paymos.monitor.sdPlugin`) are documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.1] - 2026-12-19

### Changed
- Updated Stream Deck manifest runtime targets to `SDKVersion: 3`, `Nodejs.Version: "24"`, and `Software.MinimumVersion: "7.1"` to satisfy current Elgato Marketplace submission requirements.

## [1.0.0] - 2026-12-19

### Added
- Elgato Stream Deck SDK v2 plugin (`io.paymos.monitor.sdPlugin`, manifest version `1.0.0.0`) targeting Node.js 20 and Stream Deck Software 6.5+ on macOS 12+ and Windows 10+.
- **API Health & Clock Skew** action (`io.paymos.monitor.server-time`): unauthenticated `GET /v1/time` monitor displaying live reachability and clock skew (`API OK +0s` / `SKEW` / `ERR`), configurable polling (`>= 30s`), and press-to-refresh without requiring credentials.
- **Merchant Balance Ticker** action (`io.paymos.monitor.balance`): `rk_*`-scoped signed `GET /v1/balances` ticker supporting Paymos's 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
- **Quick Sandbox Invoice** action (`io.paymos.monitor.sandbox-invoice`): `pk_test_*`-locked invoice creator (`POST /v1/invoices`) with strict Hosted Checkout URL allowlist validation and browser launch via `streamDeck.system.openUrl`.
- Offline `X-Webhook-Signature` verifier supporting constant-time evaluation across all `(secret, v1)` pairs, dual-secret rotation, replay tolerance, and future skew checks.
- CSP-hardened Property Inspector UI (`ui/*.html`, `ui/inspector.js`, `ui/inspector.css`) with zero inline scripts, `textContent`-only DOM updates, `type="password"` secret inputs, and Stream Deck global settings integration.
- Paymos vector SVG icons, `@1x`/`@2x` PNG icon sets, and Elgato Marketplace `288x288` / `512x512` listing assets.
- Complete Vitest suite covering 20/20 Paymos SDK conformance vectors, client hardening, webhook verification, action lifecycles, and manifest/bundle integrity.
