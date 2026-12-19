import {
  ALLOWED_API_ORIGINS,
  PAYMOS_API_ORIGIN,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isAssetSupportedOnNetwork,
  isPaymosCryptoAsset,
  isPaymosSandboxSimulateStage,
  type PaymosSandboxSimulateStage,
} from "./catalog.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  RedirectRefusedError,
  ResponseSizeLimitError,
} from "./errors.js";
import {
  ASCII_METHOD_RE,
  CONTROL_OR_C1_RE,
  JsonNestingDepthError,
  MAX_UNIX_TIMESTAMP,
  UnsafeJsonKeyError,
  countUnicodeScalars,
  decodeStrictUtf8,
  encodePathSegment,
  hasUnsafeOwnKeys,
  isNonNegativeDecimal,
  isSafePaymosCheckoutUrl,
  isSignedDecimal,
  isWellFormedUtf8String,
  normalizeApiBaseUrl,
  normalizeCurrency,
  normalizeOptionalDepositNetwork,
  parseOptionalCustomerFeePercent,
  safeJsonParse,
  validateAmountForCurrency,
  validateApiKey,
  validateApiSecret,
  validateExternalOrderId,
  validateInvoiceId,
  validateProjectId,
  validateRequestPath,
  type PaymosKeyEnvironment,
  type PaymosKeyType,
  type QueryParamsInput,
} from "./security.js";
import { normalizeQueryForSigning, signPaymosRequest } from "./signing.js";

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 120_000;
export const MAX_RESPONSE_BYTES_CAP = 4 * 1024 * 1024; // Strict 4 MiB cap
export const DEFAULT_MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES_CAP;
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_BASE_DELAY_MS = 150;
export const MAX_RETRY_DELAY_MS = 30_000;

const MAX_INT32 = 2_147_483_647;
const ALLOWED_ORIGIN_SET: ReadonlySet<string> = new Set(ALLOWED_API_ORIGINS);

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface FetchServerTimeOptions {
  readonly baseUrl?: string;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly maxRetries?: number;
  readonly baseDelayMs?: number;
  readonly fetch?: FetchLike;
  readonly clock?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
}

export interface PaymosClientOptions extends FetchServerTimeOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
}

export interface ServerTimeResult {
  readonly origin: typeof PAYMOS_API_ORIGIN;
  readonly serverTime: number;
  readonly localTime: number;
  readonly skewSeconds: number;
}

export interface PaymosBalanceEntry {
  readonly currency: string;
  readonly available: string;
}

export interface CreateInvoiceProductInput {
  readonly title: string;
  readonly description?: string | null;
  readonly quantity: number;
  readonly unit_amount?: string;
  readonly unitAmount?: string;
}

export interface CreateInvoiceInput {
  readonly projectId: string;
  readonly amount: string;
  readonly currency: string;
  readonly externalOrderId: string;
  readonly network?: string | null;
  readonly customerFeePercent?: number | string | null;
  readonly products?: readonly CreateInvoiceProductInput[] | null;
  readonly title?: string | null;
  readonly description?: string | null;
}

export interface PaymosInvoice {
  readonly invoice_id: string;
  readonly project_id?: string;
  readonly status: string;
  readonly is_final?: boolean;
  readonly is_test?: boolean;
  readonly payment_url?: string;
  readonly order?: Record<string, unknown>;
  readonly payment?: Record<string, unknown>;
  readonly created_at?: number;
  readonly updated_at?: number;
  readonly [key: string]: unknown;
}

function defaultSleep(ms: number): Promise<void> {
  return ms <= 0 ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, ms));
}

function resolveFetchImpl(explicitFetch?: FetchLike): FetchLike {
  if (typeof explicitFetch === "function") {
    return (input, init) => explicitFetch(input, init);
  }
  if (typeof globalThis.fetch === "function") {
    return (input, init) => globalThis.fetch(input, init);
  }
  throw new PaymosConfigurationError("A Fetch API implementation is required.");
}

function validateTransportOptions(options: FetchServerTimeOptions): {
  baseUrl: typeof PAYMOS_API_ORIGIN;
  timeoutMs: number;
  maxResponseBytes: number;
  maxRetries: number;
  baseDelayMs: number;
  fetchImpl: FetchLike;
  clock: () => number;
  sleep: (ms: number) => Promise<void>;
} {
  let baseUrl: typeof PAYMOS_API_ORIGIN;
  try {
    baseUrl = normalizeApiBaseUrl(options.baseUrl);
  } catch (err) {
    throw new PaymosConfigurationError(
      err instanceof Error ? err.message : "Invalid API origin.",
    );
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < MIN_TIMEOUT_MS ||
    timeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new PaymosConfigurationError(
      `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }

  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_RESPONSE_BYTES_CAP
  ) {
    throw new PaymosConfigurationError(
      `maxResponseBytes must be an integer between 1 and ${MAX_RESPONSE_BYTES_CAP} bytes (4 MiB).`,
    );
  }

  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
    throw new PaymosConfigurationError("maxRetries must be an integer between 0 and 5.");
  }

  const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
    throw new PaymosConfigurationError("baseDelayMs must be a non-negative safe integer.");
  }

  return {
    baseUrl,
    timeoutMs,
    maxResponseBytes,
    maxRetries,
    baseDelayMs,
    fetchImpl: resolveFetchImpl(options.fetch),
    clock: options.clock ?? Date.now,
    sleep: options.sleep ?? defaultSleep,
  };
}

async function cancelBodySafely(
  body: { cancel?: () => Promise<void> } | null | undefined,
): Promise<void> {
  try {
    if (body && typeof body.cancel === "function") {
      await body.cancel();
    }
  } catch {
    // Ignore stream cancellation cleanup errors
  }
}

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  secrets: readonly string[],
): Promise<Uint8Array> {
  const contentLengthHeader = response.headers?.get?.("content-length") ?? null;
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelBodySafely(response.body);
      throw new ResponseSizeLimitError(
        `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await cancelBodySafely(reader);
            throw new ResponseSizeLimitError(
              `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
              { secrets },
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
      { secrets },
    );
  }
  return buffer;
}

function isIdempotentMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
}

function shouldRetryStatus(method: string, status: number): boolean {
  const upper = method.toUpperCase();
  if (status === 429) {
    return upper === "GET" || upper === "HEAD" || upper === "OPTIONS" || upper === "POST";
  }
  return status >= 500 && isIdempotentMethod(upper);
}

function parseRetryAfterMs(headerValue: string | null, nowMs: number): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, MAX_RETRY_DELAY_MS);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isNaN(dateMs)) return null;
  return Math.min(Math.max(0, dateMs - nowMs), MAX_RETRY_DELAY_MS);
}

function computeBackoffMs(baseDelayMs: number, attempt: number): number {
  return Math.min(baseDelayMs * 2 ** Math.max(0, attempt - 1), MAX_RETRY_DELAY_MS);
}

function isRedirectFetchError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const causeMsg =
    err.cause instanceof Error ? err.cause.message : typeof err.cause === "string" ? err.cause : "";
  return /redirect/i.test(err.message) || /redirect/i.test(causeMsg);
}

function classifyTransportError(err: unknown, timedOut: boolean): string {
  if (timedOut || (err instanceof Error && err.name === "AbortError")) {
    return "Paymos API request timed out.";
  }
  return `Network error while contacting ${PAYMOS_API_ORIGIN}.`;
}

function decodeAndParseJson(
  rawBytes: Uint8Array,
  secrets: readonly string[],
  options: { allowArray?: boolean } = {},
): unknown {
  let jsonText: string;
  try {
    jsonText = decodeStrictUtf8(rawBytes);
  } catch (err) {
    throw new PaymosError("Paymos API returned invalid UTF-8.", {
      cause: err,
      secrets,
      code: "invalid_utf8",
    });
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
        secrets,
        code: "unsafe_json_payload",
      });
    }
    if (err instanceof JsonNestingDepthError) {
      throw new PaymosError("Paymos API response exceeded maximum JSON nesting depth.", {
        secrets,
        code: "invalid_json",
      });
    }
    throw new PaymosError("Paymos API returned invalid JSON.", {
      cause: err,
      secrets,
      code: "invalid_json",
    });
  }

  if (parsed === null || typeof parsed !== "object") {
    throw new PaymosError("Paymos API returned a non-object JSON response.", {
      secrets,
      code: "invalid_json",
    });
  }
  if (!options.allowArray && Array.isArray(parsed)) {
    throw new PaymosError("Paymos API returned an unexpected JSON array response.", {
      secrets,
      code: "invalid_json",
    });
  }
  if (hasUnsafeOwnKeys(parsed)) {
    throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
      secrets,
      code: "unsafe_json_payload",
    });
  }
  return parsed;
}

/**
 * Unauthenticated `GET /v1/time` connectivity and clock-skew probe against `https://api.paymos.io`.
 * Sends zero `Authorization` or `X-Request-Timestamp` headers while enforcing HTTPS origin lock,
 * `redirect: "error"`, 4 MiB response cap, strict UTF-8 decoding, and canonical GET retries.
 */
export async function fetchServerTime(
  options: FetchServerTimeOptions = {},
): Promise<ServerTimeResult> {
  const {
    baseUrl,
    timeoutMs,
    maxResponseBytes,
    maxRetries,
    baseDelayMs,
    fetchImpl,
    clock,
    sleep,
  } = validateTransportOptions(options);

  const url = `${baseUrl}/v1/time`;
  const headers = new Headers({
    Accept: "application/json",
    "User-Agent": PAYMOS_USER_AGENT,
  });

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    let retryDelayMs: number | undefined;

    try {
      const response = await fetchImpl(url, {
        method: "GET",
        headers,
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        signal: controller.signal,
      });

      if (
        response.type === "opaqueredirect" ||
        (response.status >= 300 && response.status < 400)
      ) {
        await cancelBodySafely(response.body);
        throw new RedirectRefusedError(
          `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
        );
      }

      if (shouldRetryStatus("GET", response.status) && attempt < maxRetries) {
        const retryAfter = parseRetryAfterMs(
          response.headers?.get?.("retry-after") ?? null,
          clock(),
        );
        await cancelBodySafely(response.body);
        retryDelayMs = Math.max(
          computeBackoffMs(baseDelayMs, attempt + 1),
          retryAfter ?? 0,
        );
      } else {
        const rawBytes = await readBoundedResponseBytes(response, maxResponseBytes, []);
        if (!response.ok) {
          const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
          throw new PaymosApiError(response.status, text, response.headers);
        }
        if (rawBytes.byteLength === 0) {
          throw new PaymosError("Paymos /v1/time returned an empty response body.");
        }
        const decoded = decodeAndParseJson(rawBytes, []);
        if (decoded === null || typeof decoded !== "object" || Array.isArray(decoded)) {
          throw new PaymosError("Paymos /v1/time response did not contain a valid server_time.");
        }
        const serverTime = (decoded as Record<string, unknown>)["server_time"];
        if (
          typeof serverTime !== "number" ||
          !Number.isSafeInteger(serverTime) ||
          serverTime < 1 ||
          serverTime > MAX_UNIX_TIMESTAMP
        ) {
          throw new PaymosError("Paymos /v1/time response did not contain a valid server_time.");
        }
        const localTime = Math.floor(clock() / 1000);
        return {
          origin: baseUrl,
          serverTime,
          localTime,
          skewSeconds: localTime - serverTime,
        };
      }
    } catch (err) {
      if (err instanceof PaymosError) throw err;
      if (isRedirectFetchError(err)) {
        throw new RedirectRefusedError(
          "Paymos API redirect was refused by strict redirect policy.",
          { cause: err },
        );
      }
      if (attempt < maxRetries) {
        retryDelayMs = computeBackoffMs(baseDelayMs, attempt + 1);
      } else {
        throw new PaymosError(classifyTransportError(err, timedOut), {
          code: timedOut ? "timeout" : "network_error",
        });
      }
    } finally {
      clearTimeout(timer);
    }

    if (retryDelayMs !== undefined && retryDelayMs > 0) {
      await sleep(retryDelayMs);
    }
  }

  throw new PaymosError("Paymos request exhausted retry attempts.", {
    code: "retries_exhausted",
  });
}

/**
 * Signed Paymos Merchant API v1 client pinned exclusively to `https://api.paymos.io`.
 */
export class PaymosClient {
  readonly #apiKey: string;
  readonly #apiSecret: string;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #fetchImpl: FetchLike;
  readonly #clock: () => number;
  readonly #sleep: (ms: number) => Promise<void>;

  readonly keyType: PaymosKeyType;
  readonly environment: PaymosKeyEnvironment;
  readonly isSandbox: boolean;
  readonly baseUrl: typeof PAYMOS_API_ORIGIN;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }

    let parsedKey;
    let apiSecret: string;
    try {
      parsedKey = validateApiKey(options.apiKey, { allowPayment: true, allowPayout: true });
      apiSecret = validateApiSecret(options.apiSecret, parsedKey.env);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid PaymosClient credentials.",
        { code: "invalid_credentials" },
      );
    }

    const transport = validateTransportOptions(options);

    this.#apiKey = parsedKey.apiKey;
    this.#apiSecret = apiSecret;
    this.keyType = parsedKey.keyType;
    this.environment = parsedKey.env;
    this.isSandbox = parsedKey.env === "test";
    this.baseUrl = transport.baseUrl;

    this.#timeoutMs = transport.timeoutMs;
    this.#maxResponseBytes = transport.maxResponseBytes;
    this.#maxRetries = transport.maxRetries;
    this.#baseDelayMs = transport.baseDelayMs;
    this.#fetchImpl = transport.fetchImpl;
    this.#clock = transport.clock;
    this.#sleep = transport.sleep;
  }

  get #secrets(): readonly string[] {
    return [this.#apiKey, this.#apiSecret];
  }

  #requireKeyType(requiredType: PaymosKeyType, operation: string): void {
    if (this.keyType !== requiredType) {
      const msg =
        requiredType === "payment"
          ? `${operation} requires a Payment API key (pk_live_* or pk_test_*); Payout keys (rk_*) cannot access invoice endpoints.`
          : `${operation} requires a Payout API key (rk_live_* or rk_test_*); Payment keys (pk_*) cannot read balances.`;
      throw new PaymosConfigurationError(msg, { secrets: this.#secrets, code: "invalid_key_scope" });
    }
  }

  #requireSandboxPaymentKey(operation: string): void {
    this.#requireKeyType("payment", operation);
    if (!this.isSandbox) {
      throw new PaymosConfigurationError(
        `${operation} strictly requires a Sandbox Payment key (pk_test_*); live keys (pk_live_*) are refused.`,
        { secrets: this.#secrets, code: "sandbox_key_required" },
      );
    }
  }

  #assertMatchedInvoiceResponse(
    result: unknown,
    expectedId: string | null,
    operation: string,
  ): PaymosInvoice {
    if (result === null || typeof result !== "object" || Array.isArray(result)) {
      throw new PaymosError(`Paymos ${operation} returned an unexpected invoice payload.`, {
        secrets: this.#secrets,
      });
    }
    const rec = result as Record<string, unknown>;
    if (typeof rec["invoice_id"] !== "string" || typeof rec["status"] !== "string") {
      throw new PaymosError(`Paymos ${operation} returned an unexpected invoice payload.`, {
        secrets: this.#secrets,
      });
    }
    let returnedId: string;
    try {
      returnedId = validateInvoiceId(rec["invoice_id"]);
    } catch {
      throw new PaymosError(`Paymos ${operation} returned an invalid invoice_id.`, {
        secrets: this.#secrets,
      });
    }
    if (rec["invoice_id"] !== returnedId || (expectedId !== null && returnedId !== expectedId)) {
      throw new PaymosError(`Paymos ${operation} returned a mismatched invoice_id.`, {
        secrets: this.#secrets,
      });
    }
    if (rec["payment_url"] !== undefined && rec["payment_url"] !== null) {
      if (!isSafePaymosCheckoutUrl(rec["payment_url"])) {
        throw new PaymosError(
          `Paymos ${operation} returned a payment_url outside the strict Hosted Checkout allowlist.`,
          { secrets: this.#secrets, code: "unsafe_checkout_url" },
        );
      }
    }
    return rec as PaymosInvoice;
  }

  async request(
    method: string,
    path: string,
    payload?: unknown,
    query: string | QueryParamsInput = "",
    options: { allowArrayResponse?: boolean; allowEmptyResponse?: boolean } = {},
  ): Promise<unknown> {
    const upperMethod = String(method || "").toUpperCase();
    if (!ASCII_METHOD_RE.test(upperMethod)) {
      throw new PaymosConfigurationError("Invalid HTTP method.");
    }

    let cleanPath: string;
    try {
      cleanPath = validateRequestPath(path);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid API request path.",
      );
    }

    let normalizedQuery: string;
    try {
      normalizedQuery = normalizeQueryForSigning(query);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid API request query string.",
      );
    }

    const bodyText = payload === undefined ? "" : JSON.stringify(payload);
    const url = `${this.baseUrl}${cleanPath}${normalizedQuery}`;

    const parsedTarget = new URL(url);
    const parsedBase = new URL(this.baseUrl);
    if (
      parsedTarget.origin !== parsedBase.origin ||
      !ALLOWED_ORIGIN_SET.has(parsedTarget.origin)
    ) {
      throw new PaymosConfigurationError("Constructed request URL diverged from allowlisted origin.");
    }

    const canRetryTransport = isIdempotentMethod(upperMethod);
    const allowEmptyResponse = options.allowEmptyResponse ?? true;

    for (let attempt = 0; attempt <= this.#maxRetries; attempt += 1) {
      const timestamp = Math.floor(this.#clock() / 1000);
      const signed = signPaymosRequest({
        apiKey: this.#apiKey,
        apiSecret: this.#apiSecret,
        timestamp,
        method: upperMethod,
        path: cleanPath,
        query: normalizedQuery,
        body: bodyText,
      });

      const headers = new Headers({
        Authorization: signed.authorization,
        [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });
      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, this.#timeoutMs);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          redirect: "error",
          credentials: "omit",
          cache: "no-store",
          signal: controller.signal,
          ...(bodyText !== "" ? { body: bodyText } : {}),
        };

        const response = await this.#fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await cancelBodySafely(response.body);
          throw new RedirectRefusedError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
            { secrets: this.#secrets },
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers?.get?.("retry-after") ?? null,
            this.#clock(),
          );
          await cancelBodySafely(response.body);
          retryDelayMs = Math.max(
            computeBackoffMs(this.#baseDelayMs, attempt + 1),
            retryAfter ?? 0,
          );
        } else {
          const rawBytes = await readBoundedResponseBytes(
            response,
            this.#maxResponseBytes,
            this.#secrets,
          );
          if (!response.ok) {
            const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
            throw new PaymosApiError(response.status, text, response.headers, {
              secrets: this.#secrets,
            });
          }
          if (rawBytes.byteLength === 0) {
            if (!allowEmptyResponse) {
              throw new PaymosError("Paymos API returned an unexpected empty response body.", {
                secrets: this.#secrets,
                code: "empty_response",
              });
            }
            return options.allowArrayResponse ? [] : {};
          }
          return decodeAndParseJson(rawBytes, this.#secrets, {
            allowArray: Boolean(options.allowArrayResponse),
          });
        }
      } catch (err) {
        if (err instanceof PaymosError) throw err;
        if (isRedirectFetchError(err)) {
          throw new RedirectRefusedError(
            "Paymos API redirect was refused by strict redirect policy.",
            { cause: err, secrets: this.#secrets },
          );
        }
        if (canRetryTransport && attempt < this.#maxRetries) {
          retryDelayMs = computeBackoffMs(this.#baseDelayMs, attempt + 1);
        } else {
          throw new PaymosError(classifyTransportError(err, timedOut), {
            secrets: this.#secrets,
            code: timedOut ? "timeout" : "network_error",
          });
        }
      } finally {
        clearTimeout(timer);
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs);
      }
    }

    throw new PaymosError("Paymos request exhausted retry attempts.", {
      secrets: this.#secrets,
      code: "retries_exhausted",
    });
  }

  /** Anonymous `GET /v1/time` — verifies API reachability and local clock skew (no auth headers). */
  async getServerTime(): Promise<ServerTimeResult> {
    return fetchServerTime({
      baseUrl: this.baseUrl,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
      maxRetries: this.#maxRetries,
      baseDelayMs: this.#baseDelayMs,
      fetch: this.#fetchImpl,
      clock: this.#clock,
      sleep: this.#sleep,
    });
  }

  /**
   * Signed `GET /v1/balances` — requires Payout `rk_*` key, rejects empty bodies and non-arrays,
   * fails closed on any malformed entry, and supports signed negative decimal balances.
   */
  async getBalances(): Promise<PaymosBalanceEntry[]> {
    this.#requireKeyType("payout", "getBalances");
    let result: unknown;
    try {
      result = await this.request("GET", "/v1/balances", undefined, "", {
        allowArrayResponse: true,
        allowEmptyResponse: false,
      });
    } catch (err) {
      if (err instanceof PaymosError && err.code === "empty_response") {
        throw new PaymosError(
          "Paymos GET /v1/balances returned an empty response body.",
          { secrets: this.#secrets, code: "invalid_balances_payload" },
        );
      }
      throw err;
    }

    if (!Array.isArray(result)) {
      throw new PaymosError("Paymos GET /v1/balances must return a top-level JSON array.", {
        secrets: this.#secrets,
        code: "invalid_balances_payload",
      });
    }

    const entries: PaymosBalanceEntry[] = [];
    for (const item of result) {
      if (item === null || typeof item !== "object" || Array.isArray(item)) {
        throw new PaymosError("Paymos GET /v1/balances returned a malformed balance record.", {
          secrets: this.#secrets,
          code: "invalid_balances_payload",
        });
      }
      const rec = item as Record<string, unknown>;
      const rawCurrency = rec["currency"];
      const rawAvailable = rec["available"];
      if (
        typeof rawCurrency !== "string" ||
        rawCurrency.trim() === "" ||
        CONTROL_OR_C1_RE.test(rawCurrency) ||
        typeof rawAvailable !== "string" ||
        !isSignedDecimal(rawAvailable)
      ) {
        throw new PaymosError("Paymos GET /v1/balances returned a malformed balance record.", {
          secrets: this.#secrets,
          code: "invalid_balances_payload",
        });
      }
      entries.push({
        currency: rawCurrency.trim().toUpperCase(),
        available: rawAvailable.trim(),
      });
    }
    return entries;
  }

  /** Signed `POST /v1/invoices` — requires Payment `pk_*` key and validates wire invariants. */
  async createInvoice(input: CreateInvoiceInput): Promise<PaymosInvoice> {
    this.#requireKeyType("payment", "createInvoice");

    let projectId: string;
    let currency: string;
    let network: string | undefined;
    let externalOrderId: string;
    let feePercent: number | undefined;
    try {
      projectId = validateProjectId(input?.projectId);
      currency = normalizeCurrency(input?.currency);
      network = normalizeOptionalDepositNetwork(input?.network);
      externalOrderId = validateExternalOrderId(input?.externalOrderId);
      feePercent = parseOptionalCustomerFeePercent(input?.customerFeePercent);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid invoice creation parameters.",
      );
    }

    const amountValidation = validateAmountForCurrency(input?.amount, currency);
    if (!amountValidation.valid) {
      throw new PaymosConfigurationError(amountValidation.reason);
    }
    const amount = amountValidation.normalized;

    if (network !== undefined) {
      if (!isPaymosCryptoAsset(currency)) {
        throw new PaymosConfigurationError(
          `Deposit network '${network}' can only be specified for crypto-priced invoices (USDT, USDC, USD1, DAI, or XAUT), not fiat currency '${currency}'.`,
        );
      }
      if (!isAssetSupportedOnNetwork(currency, network)) {
        throw new PaymosConfigurationError(
          `Asset '${currency}' is not accepted on deposit network '${network}'.`,
        );
      }
    }

    const body: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (network !== undefined) {
      body["network"] = network;
    }
    if (feePercent !== undefined) {
      body["customer_fee_percent"] = feePercent;
    }

    if (
      input?.products !== undefined &&
      input?.products !== null &&
      !Array.isArray(input.products)
    ) {
      throw new PaymosConfigurationError("products must be an array of line items or null.");
    }

    if (Array.isArray(input?.products)) {
      if (input.products.length < 1 || input.products.length > 50) {
        throw new PaymosConfigurationError("products must contain between 1 and 50 items.");
      }
      body["products"] = input.products.map((item) => {
        if (!item || typeof item !== "object") {
          throw new PaymosConfigurationError("Each product item must be an object.");
        }
        const cleanTitle = typeof item.title === "string" ? item.title.trim() : "";
        if (
          cleanTitle === "" ||
          !isWellFormedUtf8String(cleanTitle) ||
          countUnicodeScalars(cleanTitle) > 200 ||
          CONTROL_OR_C1_RE.test(cleanTitle)
        ) {
          throw new PaymosConfigurationError(
            "Product title must be 1 to 200 valid UTF-8 characters without control characters.",
          );
        }
        if (
          !Number.isSafeInteger(item.quantity) ||
          item.quantity < 1 ||
          item.quantity > MAX_INT32
        ) {
          throw new PaymosConfigurationError(
            `Product quantity must be an integer between 1 and ${MAX_INT32}.`,
          );
        }
        const unitAmount =
          typeof item.unit_amount === "string"
            ? item.unit_amount.trim()
            : typeof item.unitAmount === "string"
              ? item.unitAmount.trim()
              : "";
        if (!isNonNegativeDecimal(unitAmount)) {
          throw new PaymosConfigurationError(
            "Product unit_amount must be a non-negative decimal string.",
          );
        }
        const product: Record<string, unknown> = {
          title: cleanTitle,
          quantity: item.quantity,
          unit_amount: unitAmount,
        };
        if (typeof item.description === "string" && item.description.trim() !== "") {
          const cleanDesc = item.description.trim();
          if (
            !isWellFormedUtf8String(cleanDesc) ||
            countUnicodeScalars(cleanDesc) > 2_000 ||
            CONTROL_OR_C1_RE.test(cleanDesc)
          ) {
            throw new PaymosConfigurationError(
              "Product description must be at most 2,000 valid UTF-8 characters without control characters.",
            );
          }
          product["description"] = cleanDesc;
        }
        return product;
      });
    } else if (input?.products !== null) {
      const hasTitle = typeof input?.title === "string" && input.title.trim() !== "";
      const hasDesc = typeof input?.description === "string" && input.description.trim() !== "";

      if (hasDesc && !hasTitle) {
        throw new PaymosConfigurationError(
          "title is required when a line-item description is provided.",
        );
      }
      if (hasTitle) {
        const cleanTitle = (input.title as string).trim();
        if (
          !isWellFormedUtf8String(cleanTitle) ||
          countUnicodeScalars(cleanTitle) > 200 ||
          CONTROL_OR_C1_RE.test(cleanTitle)
        ) {
          throw new PaymosConfigurationError(
            "title must be at most 200 valid UTF-8 characters without control characters.",
          );
        }
        const product: Record<string, unknown> = {
          title: cleanTitle,
          quantity: 1,
          unit_amount: amount,
        };
        if (hasDesc) {
          const cleanDesc = (input.description as string).trim();
          if (
            !isWellFormedUtf8String(cleanDesc) ||
            countUnicodeScalars(cleanDesc) > 2_000 ||
            CONTROL_OR_C1_RE.test(cleanDesc)
          ) {
            throw new PaymosConfigurationError(
              "description must be at most 2,000 valid UTF-8 characters without control characters.",
            );
          }
          product["description"] = cleanDesc;
        }
        body["products"] = [product];
      }
    }

    const result = await this.request("POST", "/v1/invoices", body);
    return this.#assertMatchedInvoiceResponse(result, null, "createInvoice");
  }

  /** Signed `GET /v1/invoices/{id}` — retrieves invoice status and details (`pk_*` key). */
  async getInvoice(invoiceId: string): Promise<PaymosInvoice> {
    this.#requireKeyType("payment", "getInvoice");
    let validId: string;
    try {
      validId = validateInvoiceId(invoiceId);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid invoiceId.",
      );
    }
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("GET", `/v1/invoices/${segment}`);
    return this.#assertMatchedInvoiceResponse(result, validId, "getInvoice");
  }

  /**
   * Signed `POST /v1/invoices/{id}/cancel` — requires a non-empty cancellation `reason`
   * (`1..500` UTF-16 characters, valid UTF-8, no control characters).
   */
  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoice> {
    this.#requireKeyType("payment", "cancelInvoice");
    let validId: string;
    try {
      validId = validateInvoiceId(invoiceId);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid invoiceId.",
      );
    }
    if (
      typeof reason !== "string" ||
      !isWellFormedUtf8String(reason) ||
      CONTROL_OR_C1_RE.test(reason)
    ) {
      throw new PaymosConfigurationError(
        "Cancellation reason must be 1 to 500 valid UTF-8 characters without control characters.",
      );
    }
    const trimmedReason = reason.trim();
    if (trimmedReason.length < 1 || trimmedReason.length > 500) {
      throw new PaymosConfigurationError(
        "Cancellation reason must be 1 to 500 valid UTF-8 characters without control characters.",
      );
    }
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("POST", `/v1/invoices/${segment}/cancel`, {
      reason: trimmedReason,
    });
    return this.#assertMatchedInvoiceResponse(result, validId, "cancelInvoice");
  }

  /**
   * Signed `POST /v1/sandbox/invoices/{id}/simulate-payment` — strictly requires a Sandbox
   * Payment key (`pk_test_*`) and refuses live keys (`pk_live_*`) fail-closed.
   */
  async simulateInvoicePayment(
    invoiceId: string,
    stage: PaymosSandboxSimulateStage,
  ): Promise<PaymosInvoice> {
    this.#requireSandboxPaymentKey("simulateInvoicePayment");
    let validId: string;
    try {
      validId = validateInvoiceId(invoiceId);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid invoiceId.",
      );
    }
    if (!isPaymosSandboxSimulateStage(stage)) {
      throw new PaymosConfigurationError(
        "stage must be one of: paid, overpaid, underpay, cancel, paid_late.",
      );
    }
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request(
      "POST",
      `/v1/sandbox/invoices/${segment}/simulate-payment`,
      { stage },
    );
    return this.#assertMatchedInvoiceResponse(result, validId, "simulateInvoicePayment");
  }
}
