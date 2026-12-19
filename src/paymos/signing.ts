import { createHash, createHmac } from "node:crypto";
import { PAYMOS_AUTH_SCHEME, PAYMOS_TIMESTAMP_HEADER } from "./catalog.js";
import {
  ASCII_METHOD_RE,
  CONTROL_CHARS_RE,
  FORBIDDEN_API_KEY_PREFIX_RE,
  FORBIDDEN_SECRET_PREFIX_RE,
  MAX_UNIX_TIMESTAMP,
  NON_PRINTABLE_ASCII_RE,
  POSITIVE_UNIX_TS_RE,
  buildCanonicalQuery,
  isWellFormedUtf8String,
  normalizeRawQueryString,
  toBytes,
  validateRequestPath,
  type QueryParamsInput,
} from "./security.js";

/**
 * Computes lowercase hex SHA-256 of the exact UTF-8 body bytes, or `""` when the
 * request has no body (never `sha256("")`).
 */
export function computeBodyHash(body?: string | Uint8Array | null): string {
  if (body === undefined || body === null) return "";
  if (typeof body === "string") {
    if (!isWellFormedUtf8String(body)) {
      throw new TypeError("Request body contains invalid UTF-8 (unpaired surrogate code units).");
    }
    if (body.length === 0) return "";
    return createHash("sha256").update(body, "utf8").digest("hex");
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength === 0) return "";
    return createHash("sha256").update(body).digest("hex");
  }
  throw new TypeError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeSigningTimestamp(timestamp: string | number): string {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 1 || timestamp > MAX_UNIX_TIMESTAMP) {
      throw new TypeError(
        `Request timestamp must be a positive Unix timestamp between 1 and ${MAX_UNIX_TIMESTAMP}.`,
      );
    }
    return String(timestamp);
  }
  if (typeof timestamp !== "string" || !POSITIVE_UNIX_TS_RE.test(timestamp)) {
    throw new TypeError(
      "Request timestamp must be a positive integer Unix timestamp string without leading zeros.",
    );
  }
  return timestamp;
}

export function normalizeQueryForSigning(query?: string | QueryParamsInput | null): string {
  if (query === undefined || query === null || query === "" || query === "?") return "";
  if (typeof query === "string") {
    return normalizeRawQueryString(query);
  }
  return buildCanonicalQuery(query);
}

export interface SignPaymosRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly timestamp: string | number;
  readonly method: string;
  readonly path: string;
  readonly query?: string | QueryParamsInput | null;
  readonly body?: string | Uint8Array | null;
}

export interface SignedPaymosRequest {
  readonly timestamp: string;
  readonly bodyHash: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: {
    readonly Authorization: string;
    readonly [PAYMOS_TIMESTAMP_HEADER]: string;
  };
}

/**
 * Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256:
 * - Canonical string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}`
 * - Headers: `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix_seconds}`
 */
export function signPaymosRequest(input: SignPaymosRequestInput): SignedPaymosRequest {
  if (
    !input ||
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    NON_PRINTABLE_ASCII_RE.test(input.apiKey) ||
    input.apiKey.includes(":") ||
    FORBIDDEN_API_KEY_PREFIX_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      "apiKey must be a non-empty printable ASCII Paymos key without whitespace, control chars, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== "string" ||
    input.apiSecret.trim() === "" ||
    CONTROL_CHARS_RE.test(input.apiSecret) ||
    FORBIDDEN_SECRET_PREFIX_RE.test(input.apiSecret)
  ) {
    throw new TypeError("apiSecret must be a valid non-empty Paymos signing secret.");
  }
  if (typeof input.method !== "string" || !ASCII_METHOD_RE.test(input.method)) {
    throw new TypeError("HTTP method must be a non-empty ASCII alphabetic token.");
  }

  const cleanPath = validateRequestPath(input.path);
  const timestamp = normalizeSigningTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${cleanPath}\n${query}\n${bodyHash}`;

  const signature = createHmac("sha256", toBytes(input.apiSecret))
    .update(toBytes(stringToSign))
    .digest("base64");
  const authorization = `${PAYMOS_AUTH_SCHEME} ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}
