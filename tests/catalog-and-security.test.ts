import { describe, expect, it } from "vitest";
import {
  CRYPTO_ASSET_INFO,
  CRYPTO_INVOICE_DECIMALS,
  FIAT_MINOR_UNITS,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TERMINAL_INVOICE_STATUSES,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosConfigurationError,
  createProblemDetails,
  isAssetSupportedOnNetwork,
  isPaymosGoldBackedAsset,
  isPaymosStablecoin,
  isSafePaymosCheckoutUrl,
  parseProblemDetails,
  redactSecrets,
  signWebhook,
  toSafeKeyErrorBadge,
  validateAmountForCurrency,
  verifyAndInspectWebhook,
  verifyWebhookSignature,
} from "../src/paymos/index.js";
import { formatCompactBalance } from "../src/settings.js";

describe("Paymos canonical catalogs", () => {
  it("separates 4 stablecoins (2dp) from gold-backed XAUT (6dp)", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toHaveLength(5);

    for (const coin of PAYMOS_STABLECOINS) {
      expect(isPaymosStablecoin(coin)).toBe(true);
      expect(isPaymosGoldBackedAsset(coin)).toBe(false);
      expect(CRYPTO_INVOICE_DECIMALS[coin]).toBe(2);
      expect(CRYPTO_ASSET_INFO[coin].category).toBe("stablecoin");
    }

    const goldAsset = PAYMOS_GOLD_BACKED_ASSETS[0];
    expect(isPaymosStablecoin(goldAsset)).toBe(false);
    expect(isPaymosGoldBackedAsset(goldAsset)).toBe(true);
    expect(CRYPTO_INVOICE_DECIMALS.XAUT).toBe(6);
    expect(CRYPTO_ASSET_INFO.XAUT.category).toBe("gold_backed");
  });

  it("matches exact 13 deposit networks and 11 withdrawal networks (NEAR, SUI deposit-only)", () => {
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);

    for (const net of PAYMOS_DEPOSIT_ONLY_NETWORKS) {
      expect(PAYMOS_DEPOSIT_NETWORKS).toContain(net);
      expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain(net);
    }

    expect(isAssetSupportedOnNetwork("USDT", "TRC20")).toBe(true);
    expect(isAssetSupportedOnNetwork("USDC", "SUI")).toBe(true);
    expect(isAssetSupportedOnNetwork("XAUT", "ERC20")).toBe(true);
    expect(isAssetSupportedOnNetwork("XAUT", "TRC20")).toBe(false);
    expect(isAssetSupportedOnNetwork("DAI", "SOL")).toBe(false);
  });

  it("matches exact 45 ISO 4217 fiats (4 zero-decimal, 2 three-decimal, 39 two-decimal)", () => {
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);

    const zeroDp = PAYMOS_FIAT_CURRENCIES.filter((c) => FIAT_MINOR_UNITS[c] === 0);
    const threeDp = PAYMOS_FIAT_CURRENCIES.filter((c) => FIAT_MINOR_UNITS[c] === 3);
    const twoDp = PAYMOS_FIAT_CURRENCIES.filter((c) => FIAT_MINOR_UNITS[c] === 2);

    expect(zeroDp.sort()).toEqual(["CLP", "JPY", "KRW", "VND"]);
    expect(threeDp.sort()).toEqual(["BHD", "KWD"]);
    expect(twoDp).toHaveLength(39);

    expect(validateAmountForCurrency("1500", "JPY").valid).toBe(true);
    expect(validateAmountForCurrency("1500.5", "JPY").valid).toBe(false);
    expect(validateAmountForCurrency("12.345", "KWD").valid).toBe(true);
    expect(validateAmountForCurrency("12.3456", "KWD").valid).toBe(false);
    expect(validateAmountForCurrency("10.50", "USD").valid).toBe(true);
    expect(validateAmountForCurrency("10.505", "USD").valid).toBe(false);
    expect(validateAmountForCurrency("0.123456", "XAUT").valid).toBe(true);
    expect(validateAmountForCurrency("0.1234567", "XAUT").valid).toBe(false);
  });

  it("matches exact 9 InvoiceStatus values and 18 webhook events", () => {
    expect(PAYMOS_INVOICE_STATUSES).toHaveLength(9);
    expect(PAYMOS_TERMINAL_INVOICE_STATUSES).toHaveLength(5);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
  });
});

describe("Hosted Checkout URL allowlist", () => {
  it("accepts only canonical checkout.paymos.io/invoice/{id} and pay.paymos.io/i/{id}", () => {
    expect(isSafePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_abc123")).toBe(true);
    expect(isSafePaymosCheckoutUrl("https://pay.paymos.io/i/inv_abc123")).toBe(true);
  });

  it.each([
    "http://checkout.paymos.io/invoice/inv_123",
    "https://checkout.paymos.io:443/invoice/inv_123",
    "https://checkout.paymos.io./invoice/inv_123",
    "https://pay.paymos.io./i/inv_123",
    "https://checkout.paymos.io/invoice/inv_123?redirect=https://evil.example",
    "https://checkout.paymos.io/invoice/inv_123#frag",
    "https://checkout.paymos.io/invoice/inv_123%2f..%2fadmin",
    "https://checkout.paymos.io/invoice/../other",
    "https://user@checkout.paymos.io/invoice/inv_123",
    "https://checkout.paymos.io/invoice/inv_123\r\n",
    "https://paymos.io",
    "https://paymos.io/docs/overview",
    "https://pay.paymos.io/wrong/inv_123",
    "https://evil.example/invoice/inv_123",
    "https://checkout.paymos.io/invoice/sk_test_leak123",
  ])("rejects unsafe checkout URL: %s", (badUrl) => {
    expect(isSafePaymosCheckoutUrl(badUrl)).toBe(false);
  });
});

describe("Linear O(n) secret redaction and RFC 9457 ProblemDetails", () => {
  it("redacts headers, signatures, prefixed credentials, and explicit secrets in linear time", () => {
    const sample =
      "Authorization: HMAC-SHA256 pk_test_alpha:abc123==; v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; key=rk_test_beta; secret=sk_test_gamma; wh=whsec_delta; masked=pk_test_****";
    const redacted = redactSecrets(sample, ["custom_secret_value"]);

    expect(redacted).not.toContain("pk_test_alpha");
    expect(redacted).not.toContain("abc123==");
    expect(redacted).not.toContain("rk_test_beta");
    expect(redacted).not.toContain("sk_test_gamma");
    expect(redacted).not.toContain("whsec_delta");
    expect(redacted).not.toContain("aaaa".repeat(16));
    expect(redacted).toContain("pk_test_****");
    expect(redacted).toContain("[REDACTED]");

    // ReDoS linear-time smoke test on 100k repeated prefix-like input
    const largeInput = "HMAC-SHA256 ".repeat(8_000) + "pk_test_endtoken";
    const t0 = performance.now();
    const out = redactSecrets(largeInput);
    const elapsedMs = performance.now() - t0;
    expect(out).not.toContain("pk_test_endtoken");
    expect(elapsedMs).toBeLessThan(500);
  });

  it("enforces RFC 9457 type URI allowlist, redaction, and prototype-pollution defense", () => {
    const valid = createProblemDetails({
      status: 401,
      code: "authentication",
      title: "Unauthorized",
      detail: "Rejected key pk_test_secret123",
    });
    expect(valid.type).toBe("https://paymos.io/docs/errors/codes#authentication");
    expect(valid.detail).not.toContain("pk_test_secret123");

    const untrustedType = parseProblemDetails(
      JSON.stringify({
        type: "https://evil.example/docs#x",
        title: "Bad Request",
        status: 400,
        detail: "Invalid payload",
        code: "validation",
      }),
    );
    expect(untrustedType?.type).toBeUndefined();
    expect(untrustedType?.code).toBe("validation");

    const protoPolluted = parseProblemDetails('{"__proto__":{"polluted":true},"code":"validation"}');
    expect(protoPolluted).toBeNull();
  });
});

describe("Webhook verifier rotation, replay, future skew, and constant-time evaluation", () => {
  const rawBody = JSON.stringify({
    event_id: "evt_rot_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_rot_1" },
  });

  it("supports dual-secret rotation and evaluates ALL (secret, v1) pairs with zero early exit", () => {
    const signed = signWebhook({
      secret: "whsec_primary_key",
      previousSecret: "whsec_previous_key",
      timestamp: 1700000000,
      rawBody,
    });

    // Primary matches first v1, still evaluates all 2 secrets x 2 v1 = 4 pairs
    const primaryRes = verifyWebhookSignature({
      rawBody,
      signatureHeader: signed.header,
      secret: "whsec_primary_key",
      previousSecret: "whsec_previous_key",
      nowSeconds: 1700000010,
    });
    expect(primaryRes.valid).toBe(true);
    if (primaryRes.valid) {
      expect(primaryRes.matchedSecret).toBe("primary");
      expect(primaryRes.evaluatedPairs).toBe(4);
    }

    // Header signed only by previous secret verifies during rotation window
    const prevOnly = signWebhook({
      secret: "whsec_previous_key",
      timestamp: 1700000000,
      rawBody,
    });
    const rotatedRes = verifyWebhookSignature({
      rawBody,
      signatureHeader: prevOnly.header,
      secret: "whsec_primary_key",
      previousSecret: "whsec_previous_key",
      nowSeconds: 1700000010,
    });
    expect(rotatedRes.valid).toBe(true);
    if (rotatedRes.valid) {
      expect(rotatedRes.matchedSecret).toBe("previous");
      expect(rotatedRes.evaluatedPairs).toBe(2);
    }
  });

  it("rejects expired replays, future skew, malformed headers, and prototype-polluting JSON", () => {
    const signed = signWebhook({
      secret: "whsec_primary_key",
      timestamp: 1700000000,
      rawBody,
    });

    const expired = verifyWebhookSignature({
      rawBody,
      signatureHeader: signed.header,
      secret: "whsec_primary_key",
      nowSeconds: 1700000301,
      toleranceSeconds: 300,
    });
    expect(expired.valid).toBe(false);
    if (!expired.valid) expect(expired.reason).toBe("timestamp_expired");

    const future = verifyWebhookSignature({
      rawBody,
      signatureHeader: signed.header,
      secret: "whsec_primary_key",
      nowSeconds: 1699999699,
      toleranceSeconds: 300,
    });
    expect(future.valid).toBe(false);
    if (!future.valid) expect(future.reason).toBe("timestamp_future");

    for (const badHeader of [
      "t=01700000000,v1=" + "a".repeat(64),
      "t=1700000000,v1=" + "A".repeat(64),
      "t=1700000000,t=1700000000,v1=" + "a".repeat(64),
      "t=1700000000, v1=" + "a".repeat(64),
      "t=1700000000,v1=" + "a".repeat(64) + "\r\n",
      "t=1700000000," + Array.from({ length: 17 }, () => "v1=" + "a".repeat(64)).join(","),
    ]) {
      const bad = verifyWebhookSignature({
        rawBody,
        signatureHeader: badHeader,
        secret: "whsec_primary_key",
        nowSeconds: 1700000000,
      });
      expect(bad.valid).toBe(false);
      if (!bad.valid) expect(bad.reason).toBe("malformed_header");
    }

    const pollutedBody = '{"__proto__":{"x":1},"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const pollutedSig = signWebhook({
      secret: "whsec_primary_key",
      timestamp: 1700000000,
      rawBody: pollutedBody,
    });
    const inspected = verifyAndInspectWebhook({
      rawBody: pollutedBody,
      signatureHeader: pollutedSig.header,
      secret: "whsec_primary_key",
      nowSeconds: 1700000000,
    });
    expect(inspected.ok).toBe(false);
    if (!inspected.ok) expect(inspected.reason).toBe("unsafe_json_payload");

    // L-1: Reject any headerName override whose ASCII-lowercase is not "x-webhook-signature"
    const rejectedAlias = verifyWebhookSignature({
      rawBody,
      headers: { "X-Custom-Signature": signed.header },
      headerName: "X-Custom-Signature",
      secret: "whsec_primary_key",
      nowSeconds: 1700000000,
    });
    expect(rejectedAlias.valid).toBe(false);
    if (!rejectedAlias.valid) expect(rejectedAlias.reason).toBe("malformed_header");

    const acceptedLower = verifyWebhookSignature({
      rawBody,
      headers: { "x-webhook-signature": signed.header },
      headerName: "x-webhook-signature",
      secret: "whsec_primary_key",
      nowSeconds: 1700000000,
    });
    expect(acceptedLower.valid).toBe(true);
  });
});

describe("Compact BigInt balance truncation (M-3) and error badges (M-2)", () => {
  it("truncates (floors) balances using BigInt without rounding up and formats dust and negative values", () => {
    expect(formatCompactBalance("999999.00", "USDT")).toBe("999.9K");
    expect(formatCompactBalance("12599.99", "USDT")).toBe("12.5K");
    expect(formatCompactBalance("10000.00", "USDT")).toBe("10K");
    expect(formatCompactBalance("999999999.99", "USDT")).toBe("999.99M");
    expect(formatCompactBalance("1000000.00", "USDT")).toBe("1M");
    expect(formatCompactBalance("12345678901234567890.99", "USDT")).toBe("12345678901.23B");

    expect(formatCompactBalance("0.004", "USDT")).toBe("<0.01");
    expect(formatCompactBalance("-0.004", "USDT")).toBe("-<0.01");
    expect(formatCompactBalance("0.00004", "XAUT")).toBe("<0.0001");
    expect(formatCompactBalance("-0.00004", "XAUT")).toBe("-<0.0001");

    expect(formatCompactBalance("0.019", "USDT")).toBe("0.01");
    expect(formatCompactBalance("-12.599", "USDT")).toBe("-12.59");
    expect(formatCompactBalance("-999999.00", "USDT")).toBe("-999.9K");
    expect(formatCompactBalance("-0.00", "USDT")).toBe("0.00");
    expect(formatCompactBalance("-0.000000", "XAUT")).toBe("0.0000");
    expect(formatCompactBalance("0.250099", "XAUT")).toBe("0.2500");
  });

  it("maps credential/scope errors to KEY ERR and other configuration errors to CFG ERR", () => {
    expect(
      toSafeKeyErrorBadge(new PaymosConfigurationError("scope", { code: "invalid_key_scope" })),
    ).toBe("KEY ERR");
    expect(
      toSafeKeyErrorBadge(new PaymosConfigurationError("sandbox", { code: "sandbox_key_required" })),
    ).toBe("KEY ERR");
    expect(
      toSafeKeyErrorBadge(new PaymosConfigurationError("creds", { code: "invalid_credentials" })),
    ).toBe("KEY ERR");
    expect(toSafeKeyErrorBadge(new PaymosConfigurationError("bad amount"))).toBe("CFG ERR");
  });
});
