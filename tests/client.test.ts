import { describe, expect, it, vi } from "vitest";
import {
  MAX_RESPONSE_BYTES_CAP,
  PAYMOS_API_ORIGIN,
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  RedirectRefusedError,
  ResponseSizeLimitError,
  fetchServerTime,
} from "../src/paymos/index.js";

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type":
        status >= 400 ? "application/problem+json; charset=utf-8" : "application/json",
      ...extraHeaders,
    },
  });
}

describe("PaymosClient wire contract and hardening", () => {
  it("enforces single API origin, credential pairing, and 4 MiB maxResponseBytes cap", () => {
    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_demo",
          apiSecret: "sk_test_demo",
          baseUrl: "https://evil.example.com",
        }),
    ).toThrow(PaymosConfigurationError);

    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_demo",
          apiSecret: "sk_test_demo",
          baseUrl: "http://api.paymos.io",
        }),
    ).toThrow(PaymosConfigurationError);

    try {
      new PaymosClient({
        apiKey: "pk_test_demo",
        apiSecret: "sk_live_short",
      });
      expect.unreachable("Expected PaymosConfigurationError");
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosConfigurationError);
      expect((err as PaymosConfigurationError).code).toBe("invalid_credentials");
    }

    expect(
      () =>
        new PaymosClient({
          apiKey: "pk_test_demo",
          apiSecret: "sk_test_demo",
          maxResponseBytes: MAX_RESPONSE_BYTES_CAP + 1,
        }),
    ).toThrow(PaymosConfigurationError);
  });

  it("H-1: fetchServerTime and PaymosClient.getServerTime call anonymous GET /v1/time with zero auth headers", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      return jsonResponse({ server_time: 1700000000 });
    });

    const standalone = await fetchServerTime({
      fetch: fetchMock,
      clock: () => 1700000005 * 1000,
    });
    expect(standalone).toEqual({
      origin: PAYMOS_API_ORIGIN,
      serverTime: 1700000000,
      localTime: 1700000005,
      skewSeconds: 5,
    });

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock,
      clock: () => 1700000005 * 1000,
    });
    const viaClient = await client.getServerTime();
    expect(viaClient).toEqual(standalone);

    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.url).toBe("https://api.paymos.io/v1/time");
      expect(call.init?.redirect).toBe("error");
      const headers = new Headers(call.init?.headers);
      expect(headers.get("Authorization")).toBeNull();
      expect(headers.get("X-Request-Timestamp")).toBeNull();
      expect(headers.get("User-Agent")).toMatch(/^paymos-/);
    }
  });

  it("M-1: getBalances enforces rk_* scope, top-level JSON array, fail-closed malformed entries, non-empty body, and signed negative balances", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse([
        { currency: "USDT", available: "1250.50" },
        { currency: "XAUT", available: "-0.250000" },
      ]),
    );

    const paymentClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock,
    });
    await expect(paymentClient.getBalances()).rejects.toThrow(PaymosConfigurationError);
    expect(fetchMock).not.toHaveBeenCalled();

    const payoutClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock,
    });
    const balances = await payoutClient.getBalances();
    expect(balances).toEqual([
      { currency: "USDT", available: "1250.50" },
      { currency: "XAUT", available: "-0.250000" },
    ]);

    // Reject 0-byte HTTP 200 body on /v1/balances
    const emptyClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: vi.fn(async () => new Response(new Uint8Array(0), { status: 200 })),
    });
    await expect(emptyClient.getBalances()).rejects.toMatchObject({
      code: "invalid_balances_payload",
    });

    // Reject non-array wrapper object on /v1/balances
    const badWrapperClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: vi.fn(async () => jsonResponse({ items: [] })),
    });
    await expect(badWrapperClient.getBalances()).rejects.toMatchObject({
      code: "invalid_balances_payload",
    });

    // Reject malformed balance record inside array (never silently skip to "0.00")
    const malformedItemClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: vi.fn(async () =>
        jsonResponse([
          { currency: "USDT", available: "10.00" },
          { currency: "USDC", available: "NaN" },
        ]),
      ),
    });
    await expect(malformedItemClient.getBalances()).rejects.toMatchObject({
      code: "invalid_balances_payload",
    });
  });

  it("enforces pk_* scope, fiat+network rejection, external_order_id rules, and checkout URL allowlist on POST /v1/invoices", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse(
        {
          invoice_id: "inv_test_123",
          project_id: "prj_demo",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_test_123",
        },
        201,
      ),
    );

    const payoutClient = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock,
    });
    await expect(
      payoutClient.createInvoice({
        projectId: "prj_demo",
        amount: "25.00",
        currency: "USD",
        externalOrderId: "order-1",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    const paymentClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock,
    });

    // Reject fiat + network
    await expect(
      paymentClient.createInvoice({
        projectId: "prj_demo",
        amount: "25.00",
        currency: "USD",
        network: "TRC20",
        externalOrderId: "order-2",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Reject reserved wgt_ prefix
    await expect(
      paymentClient.createInvoice({
        projectId: "prj_demo",
        amount: "25.00",
        currency: "USD",
        externalOrderId: "wgt_reserved",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Reject >128 char externalOrderId
    await expect(
      paymentClient.createInvoice({
        projectId: "prj_demo",
        amount: "25.00",
        currency: "USD",
        externalOrderId: "o".repeat(129),
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    expect(fetchMock).not.toHaveBeenCalled();

    // Valid invoice creation succeeds with signed headers
    const invoice = await paymentClient.createInvoice({
      projectId: "prj_demo",
      amount: "25.00",
      currency: "USD",
      externalOrderId: "order-ok-1",
    });
    expect(invoice.invoice_id).toBe("inv_test_123");
    expect(invoice.payment_url).toBe("https://checkout.paymos.io/invoice/inv_test_123");

    // Rejects malicious payment_url returned by upstream
    const evilUrlClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: vi.fn(async () =>
        jsonResponse({
          invoice_id: "inv_test_999",
          status: "awaiting_client",
          payment_url: "https://evil.example/invoice/inv_test_999",
        }),
      ),
    });
    await expect(
      evilUrlClient.createInvoice({
        projectId: "prj_demo",
        amount: "25.00",
        currency: "USD",
        externalOrderId: "order-bad-url",
      }),
    ).rejects.toThrow(PaymosError);
  });

  it("strictly requires pk_test_* for POST /v1/sandbox/invoices/{id}/simulate-payment", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        invoice_id: "inv_sbx_1",
        status: "paid",
        is_test: true,
      }),
    );

    const liveClient = new PaymosClient({
      apiKey: "pk_live_demo",
      apiSecret: "sk_live_demo",
      fetch: fetchMock,
    });
    await expect(liveClient.simulateInvoicePayment("inv_sbx_1", "paid")).rejects.toThrow(
      PaymosConfigurationError,
    );
    expect(fetchMock).not.toHaveBeenCalled();

    const sandboxClient = new PaymosClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: fetchMock,
    });
    const res = await sandboxClient.simulateInvoicePayment("inv_sbx_1", "paid");
    expect(res.status).toBe("paid");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await expect(
      sandboxClient.simulateInvoicePayment("inv_sbx_1", "invalid_stage" as never),
    ).rejects.toThrow(PaymosConfigurationError);

    const payoutClient = new PaymosClient({
      apiKey: "rk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: fetchMock,
    });
    await expect(payoutClient.simulateInvoicePayment("inv_sbx_1", "paid")).rejects.toThrow(
      PaymosConfigurationError,
    );
  });

  it("H-2: cancelInvoice requires non-empty reason (1..500 chars) and always sends JSON { reason }", async () => {
    const seen: Array<{ method: string; url: string; body: BodyInit | null | undefined }> = [];
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      seen.push({ method: init?.method ?? "GET", url, body: init?.body });
      return jsonResponse({
        invoice_id: "inv_cancel_1",
        status: init?.method === "POST" ? "cancelled" : "awaiting_client",
      });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: fetchMock,
      clock: () => 1700000000 * 1000,
    });

    await expect(client.cancelInvoice("inv_cancel_1", undefined as never)).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice("inv_cancel_1", "")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice("inv_cancel_1", "   ")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice("inv_cancel_1", "r".repeat(501))).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.cancelInvoice("inv_cancel_1", "bad\nreason")).rejects.toThrow(
      PaymosConfigurationError,
    );
    expect(fetchMock).not.toHaveBeenCalled();

    const fetched = await client.getInvoice("inv_cancel_1");
    expect(fetched.status).toBe("awaiting_client");

    const cancelled = await client.cancelInvoice("inv_cancel_1", "  Customer requested cancel  ");
    expect(cancelled.status).toBe("cancelled");
    expect(seen[1]?.method).toBe("POST");
    expect(seen[1]?.url).toBe("https://api.paymos.io/v1/invoices/inv_cancel_1/cancel");
    expect(seen[1]?.body).toBe(JSON.stringify({ reason: "Customer requested cancel" }));
  });

  it("refuses 3xx redirects without retrying, enforces size cap, and decodes strict UTF-8", async () => {
    const redirectFetch = vi.fn(async () =>
      new Response(null, { status: 302, headers: { location: "https://evil.example" } }),
    );
    await expect(
      fetchServerTime({ fetch: redirectFetch, sleep: async () => {} }),
    ).rejects.toThrow(RedirectRefusedError);
    expect(redirectFetch).toHaveBeenCalledTimes(1);

    // Oversized body refused by streaming cap
    const largeFetch = vi.fn(async () => new Response("x".repeat(2048), { status: 200 }));
    await expect(
      fetchServerTime({ maxResponseBytes: 512, fetch: largeFetch }),
    ).rejects.toThrow(ResponseSizeLimitError);

    // Invalid UTF-8 rejected fail-closed
    const badUtf8Fetch = vi.fn(async () =>
      new Response(new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]), { status: 200 }),
    );
    await expect(fetchServerTime({ fetch: badUtf8Fetch })).rejects.toThrow(PaymosError);
  });

  it("follows canonical retry policy (GET 5xx/transport, POST 429 only, never POST 5xx) and redacts ProblemDetails", async () => {
    const delays: number[] = [];
    let getAttempts = 0;
    const retryGetFetch = vi.fn(async () => {
      getAttempts += 1;
      if (getAttempts === 1) return jsonResponse({ title: "Unavailable", status: 503 }, 503);
      return jsonResponse({ server_time: 1700000000 });
    });

    const timeRes = await fetchServerTime({
      fetch: retryGetFetch,
      sleep: async (ms) => {
        delays.push(ms);
      },
      clock: () => 1700000000 * 1000,
    });
    expect(timeRes.serverTime).toBe(1700000000);
    expect(retryGetFetch).toHaveBeenCalledTimes(2);
    expect(delays).toEqual([150]);

    // POST 429 honors Retry-After; POST 500 does not retry
    let post429Attempts = 0;
    const retryPost429 = vi.fn(async () => {
      post429Attempts += 1;
      if (post429Attempts === 1) {
        return jsonResponse({ title: "Too Many Requests", status: 429, code: "rate_limit" }, 429, {
          "Retry-After": "1",
        });
      }
      return jsonResponse({
        invoice_id: "inv_retry_1",
        status: "awaiting_client",
        payment_url: "https://pay.paymos.io/i/inv_retry_1",
      });
    });

    const postDelays: number[] = [];
    const postClient = new PaymosClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: retryPost429,
      sleep: async (ms) => {
        postDelays.push(ms);
      },
    });
    const inv = await postClient.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "ord-429",
    });
    expect(inv.invoice_id).toBe("inv_retry_1");
    expect(postDelays).toEqual([1000]);

    // POST 500 must NOT retry and must redact secrets from API error
    const errFetch = vi.fn(async () =>
      jsonResponse(
        {
          type: "https://paymos.io/docs/errors/codes#server",
          title: "Server Error",
          status: 500,
          detail: "Failed while verifying pk_test_demo and sk_test_demo",
          code: "server",
        },
        500,
      ),
    );
    const errClient = new PaymosClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: errFetch,
      sleep: async () => {},
    });
    try {
      await errClient.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-500",
      });
      expect.unreachable("Expected PaymosApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      const apiErr = err as PaymosApiError;
      expect(apiErr.status).toBe(500);
      expect(apiErr.message).not.toContain("pk_test_demo");
      expect(apiErr.message).not.toContain("sk_test_demo");
      expect(apiErr.toProblemDetails().type).toBe("https://paymos.io/docs/errors/codes#server");
    }
    expect(errFetch).toHaveBeenCalledTimes(1);
  });
});
