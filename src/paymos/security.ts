import {
  ALLOWED_API_ORIGINS,
  PAYMOS_API_ORIGIN,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_DEPOSIT_NETWORKS,
  getCurrencyMaxDecimals,
  isPaymosFiatCurrency,
  isPaymosSupportedCurrency,
  isPaymosDepositNetwork,
  type PaymosCurrency,
  type PaymosDepositNetwork,
} from "./catalog.js";

export const DEFAULT_MAX_JSON_DEPTH = 64;
export const MAX_UNIX_TIMESTAMP = 999_999_999_999;
export const MAX_EXTERNAL_ORDER_ID_SCALARS = 128;

const ALLOWED_ORIGIN_SET: ReadonlySet<string> = new Set(ALLOWED_API_ORIGINS);
const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const textEncoder = new TextEncoder();
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const REDACTED = "[REDACTED]" as const;
const MIN_EXPLICIT_SECRET_LENGTH = 6;

const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const SIGNED_DECIMAL_RE = /^-?(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
export const POSITIVE_UNIX_TS_RE = /^[1-9][0-9]{0,11}$/;
export const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
export const ASCII_METHOD_RE = /^[A-Za-z]+$/;
export const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
export const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
export const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
export const NON_PRINTABLE_OR_CRLF_HEADER_RE = /[^\x20-\x7e]/;
const BAD_PERCENT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/;
const FORBIDDEN_PATH_ENCODED_RE = /%(?:2e|2f|25|5c|00|0a|0d|3f|23)/i;
const FORBIDDEN_PATH_CHARS_RE = /[?#\\"<>{}|^`]/;
const DOT_SEGMENT_RE = /(?:^|\/)\.\.?(?:\/|$)/;
export const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const RAW_ALLOWLIST_ORIGIN_RE = /^https:\/\/api\.paymos\.io\/?$/i;
const RAW_HTTPS_PREFIX_RE = /^https:\/\//i;
const CHECKOUT_INVOICE_PATH_RE = /^\/invoice\/[A-Za-z0-9_-]{1,128}$/;
const PAY_SHORT_PATH_RE = /^\/i\/[A-Za-z0-9_-]{1,128}$/;
const CHECKOUT_ID_START_SECRET_RE =
  /^(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_|(?:pk|rk|sk|rs|wgt)_)/i;
const CHECKOUT_ID_EMBEDDED_SECRET_RE =
  /(?:^|[_-])(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_)/i;

export const PAYMENT_API_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
export const PAYOUT_API_KEY_RE = /^rk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
export const API_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/;
export const FORBIDDEN_API_KEY_PREFIX_RE = /^(?:sk|rs|whsec|wgt)_/i;
export const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec|wgt)_/i;
export const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,64}$/;
export const INVOICE_ID_RE = /^inv_[A-Za-z0-9_-]{1,96}$/;
const FEE_PERCENT_INT_RE = /^(?:0|[1-9]\d?|100)$/;

/**
 * Single-pass, strictly linear O(n) secret redaction regex (zero nested quantifiers):
 * - Preserves `[REDACTED]` placeholders.
 * - Redacts `HMAC-SHA256 {key}:{sig}` tokens.
 * - Redacts `v1=<64-hex>` webhook signatures.
 * - Redacts `pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_` credentials while preserving masked
 *   placeholders like `pk_live_*` or `pk_test_****`.
 */
const SECRET_REDACT_RE =
  /(\[REDACTED\])|(HMAC-SHA256[ \t]{1,8}(?:\[REDACTED\]|[^\s:,;"'\\}\])<>]+):[^\s,;"'\\}\])<>]+)|((?<![A-Za-z0-9_])v1[ \t]*=[ \t]*[0-9a-fA-F]{64}(?![0-9a-fA-F]))|((?<![A-Za-z0-9_])(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_|(?:pk|rk|sk|rs|wgt)_)(?:[^\s,;"'\\}\])<>]+))/gi;

const TOKEN_PREFIX_ONLY_RE =
  /^(?:(?:pk|rk|sk|rs|wgt)_(?:live|test)_|whsec_|(?:pk|rk|sk|rs|wgt)_)/i;
const TRAILING_SENTENCE_PUNCT_RE = /([.!?:]+)$/;
const HAS_ALNUM_RE = /[A-Za-z0-9]/;

// ── UTF-8 & String Primitives ──

export function isWellFormedUtf8String(value: unknown): value is string {
  if (typeof value !== "string") return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return false;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export function decodeStrictUtf8(bytes: Uint8Array): string {
  return fatalUtf8Decoder.decode(bytes);
}

export function encodeUtf8(value: string): Uint8Array {
  const encoded = textEncoder.encode(value);
  const copy = new Uint8Array(encoded.byteLength);
  copy.set(encoded);
  return copy;
}

export function toBytes(input: string | Uint8Array): Uint8Array {
  if (typeof input === "string") {
    return encodeUtf8(input);
  }
  if (input instanceof Uint8Array) {
    const copy = new Uint8Array(input.byteLength);
    copy.set(input);
    return copy;
  }
  throw new TypeError("Input must be a string or Uint8Array.");
}

export function countUnicodeScalars(value: string): number {
  let count = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      }
    }
    count += 1;
  }
  return count;
}

export function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function toAsciiLowerCase(input: string): string {
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

// ── Linear-Time Secret Redaction & Control-Char Scrubbing ──

export function scrubControlChars(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  return input.replace(CONTROL_AND_LINE_SEP_RE, " ").trim();
}

function replaceExplicitSecretsLinear(input: string, secrets: readonly string[]): string {
  if (secrets.length === 0) return input;
  const variants = new Set<string>();
  for (const raw of secrets) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (trimmed.length < MIN_EXPLICIT_SECRET_LENGTH) continue;
    if (raw.length >= MIN_EXPLICIT_SECRET_LENGTH) variants.add(raw);
    variants.add(trimmed);
    const jsonEscaped = JSON.stringify(trimmed).slice(1, -1);
    if (jsonEscaped !== trimmed) variants.add(jsonEscaped);
    if (isWellFormedUtf8String(trimmed)) {
      try {
        const urlEnc = encodeURIComponent(trimmed);
        if (urlEnc !== trimmed) variants.add(urlEnc);
      } catch {
        // Ignore unencodable characters
      }
    }
  }
  if (variants.size === 0) return input;

  const sorted = [...variants].sort((a, b) => b.length - a.length);
  const spans: Array<{ start: number; end: number }> = [];
  const lowerInput = toAsciiLowerCase(input);

  for (const needle of sorted) {
    if (needle.length > input.length) continue;
    const lowerNeedle = toAsciiLowerCase(needle);
    let pos = 0;
    while (pos <= lowerInput.length - lowerNeedle.length) {
      const idx = lowerInput.indexOf(lowerNeedle, pos);
      if (idx === -1) break;
      spans.push({ start: idx, end: idx + lowerNeedle.length });
      pos = idx + lowerNeedle.length;
    }
  }

  if (spans.length === 0) return input;
  spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));

  const first = spans[0];
  if (!first) return input;
  const merged: Array<{ start: number; end: number }> = [{ start: first.start, end: first.end }];
  for (let i = 1; i < spans.length; i += 1) {
    const cur = spans[i];
    const last = merged[merged.length - 1];
    if (!cur || !last) continue;
    if (cur.start <= last.end) {
      if (cur.end > last.end) last.end = cur.end;
    } else {
      merged.push({ start: cur.start, end: cur.end });
    }
  }

  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) out += input.slice(cursor, span.start);
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) out += input.slice(cursor);
  return out;
}

/**
 * Strictly linear O(n) secret redaction safe against ReDoS.
 */
export function redactSecrets(input: string, secrets: readonly string[] = []): string {
  if (typeof input !== "string" || input.length === 0) return "";
  const explicitRedacted = replaceExplicitSecretsLinear(input, secrets);
  return explicitRedacted.replace(
    SECRET_REDACT_RE,
    (fullMatch, placeholder?: string, authHeader?: string, v1Sig?: string, prefixedToken?: string) => {
      if (placeholder !== undefined) return REDACTED;
      if (authHeader !== undefined) {
        const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(authHeader);
        const trailing = trailingMatch?.[1] ?? "";
        return `HMAC-SHA256 ${REDACTED}${trailing}`;
      }
      if (v1Sig !== undefined) return `v1=${REDACTED}`;
      if (prefixedToken !== undefined) {
        const trailingMatch = TRAILING_SENTENCE_PUNCT_RE.exec(prefixedToken);
        const trailing = trailingMatch?.[1] ?? "";
        const core = trailing ? prefixedToken.slice(0, -trailing.length) : prefixedToken;
        const suffix = core.replace(TOKEN_PREFIX_ONLY_RE, "");
        return HAS_ALNUM_RE.test(suffix) ? `${REDACTED}${trailing}` : fullMatch;
      }
      return fullMatch;
    },
  );
}

export function maskKeyId(apiKey: string): string {
  if (typeof apiKey !== "string" || apiKey.length === 0) return "****";
  const prefixes = ["pk_live_", "pk_test_", "rk_live_", "rk_test_"] as const;
  for (const prefix of prefixes) {
    if (apiKey.startsWith(prefix)) {
      return `${prefix}****`;
    }
  }
  return "****";
}

// ── Depth-Bounded, Prototype-Pollution-Safe JSON Parsing ──

export class UnsafeJsonKeyError extends Error {
  readonly forbiddenKey: string;

  constructor(key: string) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = "UnsafeJsonKeyError";
    this.forbiddenKey = key;
  }
}

export class JsonNestingDepthError extends Error {
  readonly maxDepth: number;

  constructor(maxDepth: number) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = "JsonNestingDepthError";
    this.maxDepth = maxDepth;
  }
}

export function assertSafeJsonNestingDepth(
  jsonText: string,
  maxDepth = DEFAULT_MAX_JSON_DEPTH,
): void {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        escaped = true;
      } else if (code === 0x22) {
        inString = false;
      }
      continue;
    }
    if (code === 0x22) {
      inString = true;
      continue;
    }
    if (code === 0x7b || code === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      if (depth > 0) depth -= 1;
    }
  }
}

export function safeJsonParse(jsonText: string, maxDepth = DEFAULT_MAX_JSON_DEPTH): unknown {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value: unknown) => {
    if (key !== "" && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

export function hasUnsafeOwnKeys(value: unknown, maxDepth = DEFAULT_MAX_JSON_DEPTH): boolean {
  const seen = new WeakSet<object>();

  function walk(node: unknown, depth: number): boolean {
    if (node === null || typeof node !== "object") return false;
    if (depth > maxDepth) return true;
    if (seen.has(node)) return false;
    seen.add(node);

    const record = node as Record<string, unknown>;
    const keys = Object.getOwnPropertyNames(record);
    for (const key of keys) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) return true;
      if (Array.isArray(node) && key === "length") continue;
      if (walk(record[key], depth + 1)) return true;
    }
    return false;
  }

  return walk(value, 0);
}

// ── RFC 3986 Encoding, Path/Query, Origin & Checkout URL Validation ──

export function rfc3986Encode(value: string): string {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new TypeError("Input contains invalid UTF-8 (unpaired surrogate code units).");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function validateRequestPath(path: string): string {
  if (
    typeof path !== "string" ||
    !path.startsWith("/") ||
    path.includes("//") ||
    NON_PRINTABLE_ASCII_RE.test(path) ||
    FORBIDDEN_PATH_CHARS_RE.test(path) ||
    BAD_PERCENT_ESCAPE_RE.test(path) ||
    DOT_SEGMENT_RE.test(path) ||
    FORBIDDEN_PATH_ENCODED_RE.test(path)
  ) {
    throw new TypeError(
      "Request path must start with '/' and contain only printable ASCII without dot-segments, %2e/%2f/%25 traversal, or control characters.",
    );
  }
  for (const segment of path.split("/")) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      throw new TypeError("Request path contains invalid UTF-8 percent-encoding.");
    }
    if (
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      CONTROL_OR_C1_RE.test(decoded)
    ) {
      throw new TypeError("Request path contains disallowed traversal or control characters.");
    }
  }
  return path;
}

export function encodePathSegment(value: string, label = "identifier"): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    CONTROL_OR_C1_RE.test(value) ||
    /[/?#\\]/.test(value) ||
    FORBIDDEN_PATH_ENCODED_RE.test(value)
  ) {
    throw new TypeError(
      `${label} must be a non-empty path segment without '/', '\\', '?', '#', dot-segments, %2e/%2f/%25 traversal, or control characters.`,
    );
  }
  return rfc3986Encode(value);
}

export type QueryParamValue = string | number | readonly (string | number)[] | null | undefined;
export type QueryParamsInput = URLSearchParams | Record<string, QueryParamValue>;

function normalizeQueryScalar(key: string, value: unknown): string {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query filter value for '${key}' must be a finite number.`);
    }
    return String(value);
  }
  if (typeof value !== "string") {
    throw new TypeError(`Paymos query filter value for '${key}' must be a string or finite number.`);
  }
  if (value === "" || CONTROL_OR_C1_RE.test(value)) {
    throw new TypeError(`Invalid Paymos query filter value for: ${key}`);
  }
  return value;
}

export function buildCanonicalQuery(params?: QueryParamsInput | null): string {
  const encodedPairs: Array<[string, string]> = [];

  if (params instanceof URLSearchParams) {
    for (const [key, value] of params.entries()) {
      if (key === "" || CONTROL_OR_C1_RE.test(key)) {
        throw new TypeError("Paymos query parameter key cannot be empty or contain control chars.");
      }
      if (value === "" || CONTROL_OR_C1_RE.test(value)) {
        throw new TypeError(`Invalid Paymos query filter value for: ${key}`);
      }
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(value)]);
    }
  } else if (params && typeof params === "object") {
    for (const key of Object.keys(params)) {
      const raw = params[key];
      if (raw === undefined || raw === null) continue;
      if (key === "" || CONTROL_OR_C1_RE.test(key)) {
        throw new TypeError("Paymos query parameter key cannot be empty or contain control chars.");
      }
      const encKey = rfc3986Encode(key);
      const list = Array.isArray(raw) ? raw : [raw];
      if (list.length === 0) {
        throw new TypeError(`Paymos query filter cannot be empty: ${key}`);
      }
      for (const item of list) {
        encodedPairs.push([encKey, rfc3986Encode(normalizeQueryScalar(key, item))]);
      }
    }
  } else {
    return "";
  }

  encodedPairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });

  if (encodedPairs.length === 0) return "";
  return `?${encodedPairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

export function normalizeRawQueryString(query?: string): string {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query !== "string") {
    throw new TypeError("Request query must be a string.");
  }
  if (
    NON_PRINTABLE_ASCII_RE.test(query) ||
    query.includes("#") ||
    query.startsWith("??") ||
    BAD_PERCENT_ESCAPE_RE.test(query)
  ) {
    throw new TypeError(
      "Request query must contain only printable ASCII characters without whitespace, '#', malformed '%', or leading '??'.",
    );
  }
  const body = query.startsWith("?") ? query.slice(1) : query;
  if (body.length === 0 || body.includes("?")) {
    throw new TypeError("Request query must not contain extra '?' characters.");
  }
  return `?${body}`;
}

/**
 * Returns true ONLY for the canonical Paymos Merchant API origin (`https://api.paymos.io`).
 */
export function isAllowedApiOrigin(rawUrl: unknown): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 256) {
    return false;
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_ASCII_RE.test(rawUrl)) {
    return false;
  }
  if (!RAW_ALLOWLIST_ORIGIN_RE.test(rawUrl)) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.port !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "" && parsed.pathname !== "/") return false;

  const normalizedOrigin = `https://${toAsciiLowerCase(parsed.hostname)}`;
  return ALLOWED_ORIGIN_SET.has(normalizedOrigin);
}

/**
 * Strictly validates a Paymos Hosted Checkout URL:
 * Accepts ONLY:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 * Rejects `?`, `#`, `%`, `..`, `:443`, trailing dot on host, `@` userinfo, control chars,
 * backslashes, other hosts, and embedded credential prefixes.
 */
export function isSafePaymosCheckoutUrl(rawUrl: unknown): rawUrl is string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2_048) {
    return false;
  }
  if (rawUrl !== rawUrl.trim() || !isWellFormedUtf8String(rawUrl)) {
    return false;
  }
  if (
    NON_PRINTABLE_ASCII_RE.test(rawUrl) ||
    CONTROL_OR_C1_RE.test(rawUrl) ||
    rawUrl.includes("\\") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("@") ||
    rawUrl.includes("%")
  ) {
    return false;
  }
  if (!RAW_HTTPS_PREFIX_RE.test(rawUrl)) {
    return false;
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return false;
  }
  const rawAuthority = afterScheme.slice(0, slashIdx);
  const rawPath = afterScheme.slice(slashIdx);

  if (
    rawAuthority.includes(":") ||
    rawAuthority.includes("@") ||
    rawAuthority.includes("[") ||
    rawAuthority.includes("]") ||
    rawAuthority.endsWith(".")
  ) {
    return false;
  }

  if (rawPath.includes("//") || DOT_SEGMENT_RE.test(rawPath)) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return false;
  }

  const host = toAsciiLowerCase(parsed.hostname);
  if (toAsciiLowerCase(rawAuthority) !== host) {
    return false;
  }
  if (parsed.pathname !== rawPath) {
    return false;
  }

  const idSegment = rawPath.slice(rawPath.lastIndexOf("/") + 1);
  if (
    CHECKOUT_ID_START_SECRET_RE.test(idSegment) ||
    CHECKOUT_ID_EMBEDDED_SECRET_RE.test(idSegment)
  ) {
    return false;
  }

  if (host === "checkout.paymos.io") {
    return CHECKOUT_INVOICE_PATH_RE.test(rawPath);
  }
  if (host === "pay.paymos.io") {
    return PAY_SHORT_PATH_RE.test(rawPath);
  }
  return false;
}

export function buildHostedCheckoutUrl(invoiceId: string): string {
  if (typeof invoiceId !== "string" || !INVOICE_ID_RE.test(invoiceId.trim())) {
    throw new TypeError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${encodeURIComponent(invoiceId.trim())}`;
}

// ── Amount, Currency & Domain Input Validators ──

export type AmountValidationResult =
  | { readonly valid: true; readonly normalized: string }
  | { readonly valid: false; readonly reason: string };

export function validateAmountForCurrency(amount: unknown, currency: unknown): AmountValidationResult {
  if (typeof currency !== "string") {
    return { valid: false, reason: "Currency must be a valid Paymos currency code." };
  }
  const upperCurrency = currency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upperCurrency)) {
    return {
      valid: false,
      reason: `Unsupported currency '${redactSecrets(upperCurrency)}'. Choose one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    };
  }
  if (typeof amount !== "string") {
    return { valid: false, reason: "Amount must be a positive decimal string." };
  }
  const trimmed = amount.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 40 ||
    !DECIMAL_AMOUNT_RE.test(trimmed) ||
    !NON_ZERO_DIGIT_RE.test(trimmed)
  ) {
    return {
      valid: false,
      reason:
        "Amount must be a positive decimal string (e.g. '47.00') with up to 20 integer digits.",
    };
  }
  const maxDecimals = getCurrencyMaxDecimals(upperCurrency);
  if (maxDecimals === null) {
    return { valid: false, reason: "Unsupported currency precision." };
  }
  const dotIndex = trimmed.indexOf(".");
  if (dotIndex !== -1) {
    const fractional = trimmed.slice(dotIndex + 1);
    if (fractional.length > maxDecimals) {
      const unitLabel = isPaymosFiatCurrency(upperCurrency)
        ? "ISO 4217 minor units"
        : "Paymos invoice precision";
      return {
        valid: false,
        reason: `${upperCurrency} supports at most ${maxDecimals} decimal ${maxDecimals === 1 ? "place" : "places"} (${unitLabel}).`,
      };
    }
  }
  return { valid: true, normalized: trimmed };
}

export function normalizeCurrency(currency: unknown): PaymosCurrency {
  if (typeof currency !== "string") {
    throw new TypeError(
      "currency must be one of the 45 supported ISO 4217 fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
    );
  }
  const upper = currency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upper)) {
    throw new TypeError(
      `Unsupported Paymos currency '${redactSecrets(upper)}'. Choose one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    );
  }
  return upper;
}

export function normalizeOptionalDepositNetwork(
  network: unknown,
): PaymosDepositNetwork | undefined {
  if (network === undefined || network === null) return undefined;
  if (typeof network !== "string") {
    throw new TypeError("network must be a string when provided.");
  }
  const upper = network.trim().toUpperCase();
  if (upper === "") return undefined;
  if (!isPaymosDepositNetwork(upper)) {
    const hint = upper === "TRON" ? " Use canonical code 'TRC20' for Tron." : "";
    throw new TypeError(
      `Unsupported Paymos deposit network '${redactSecrets(upper)}'.${hint} Expected one of: ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`,
    );
  }
  return upper;
}

export function parseOptionalCustomerFeePercent(raw: unknown): number | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed === "") return undefined;
    if (!FEE_PERCENT_INT_RE.test(trimmed)) {
      throw new TypeError("customerFeePercent must be a whole integer between 0 and 100.");
    }
    return Number(trimmed);
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 100) {
      throw new TypeError("customerFeePercent must be a whole integer between 0 and 100.");
    }
    return raw;
  }
  throw new TypeError("customerFeePercent must be a whole integer between 0 and 100.");
}

export function validateExternalOrderId(externalOrderId: unknown): string {
  if (
    typeof externalOrderId !== "string" ||
    externalOrderId.trim() === "" ||
    !isWellFormedUtf8String(externalOrderId) ||
    countUnicodeScalars(externalOrderId.trim()) > MAX_EXTERNAL_ORDER_ID_SCALARS ||
    CONTROL_OR_C1_RE.test(externalOrderId)
  ) {
    throw new TypeError(
      `externalOrderId must be 1 to ${MAX_EXTERNAL_ORDER_ID_SCALARS} valid UTF-8 characters without control characters.`,
    );
  }
  const trimmed = externalOrderId.trim();
  if (trimmed.startsWith("wgt_")) {
    throw new TypeError("externalOrderId cannot start with reserved prefix 'wgt_'.");
  }
  return trimmed;
}

export function validateProjectId(projectId: unknown): string {
  if (
    typeof projectId !== "string" ||
    CONTROL_OR_C1_RE.test(projectId) ||
    !PROJECT_ID_RE.test(projectId.trim())
  ) {
    throw new TypeError(
      "projectId must start with 'prj_' followed by 1 to 64 URL-safe identifier characters.",
    );
  }
  return projectId.trim();
}

export function validateInvoiceId(invoiceId: unknown): string {
  if (typeof invoiceId !== "string" || CONTROL_OR_C1_RE.test(invoiceId)) {
    throw new TypeError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  const trimmed = invoiceId.trim();
  if (
    !INVOICE_ID_RE.test(trimmed) ||
    trimmed === "." ||
    trimmed === ".." ||
    FORBIDDEN_PATH_ENCODED_RE.test(trimmed)
  ) {
    throw new TypeError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return trimmed;
}

export type PaymosKeyType = "payment" | "payout";
export type PaymosKeyEnvironment = "live" | "test";

export interface ParsedApiKey {
  readonly apiKey: string;
  readonly keyType: PaymosKeyType;
  readonly env: PaymosKeyEnvironment;
}

export function validateApiKey(
  apiKey: unknown,
  options: { allowPayout?: boolean; allowPayment?: boolean } = {},
): ParsedApiKey {
  const allowPayout = options.allowPayout ?? true;
  const allowPayment = options.allowPayment ?? true;

  if (typeof apiKey !== "string" || CONTROL_OR_C1_RE.test(apiKey) || apiKey.trim() === "") {
    throw new TypeError(
      "apiKey must be a valid Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*).",
    );
  }
  const trimmed = apiKey.trim();

  const paymentMatch = PAYMENT_API_KEY_RE.exec(trimmed);
  if (paymentMatch) {
    if (!allowPayment) {
      throw new TypeError(
        "Payment API keys (pk_*) cannot be used where a Payout API key (rk_*) is required.",
      );
    }
    return {
      apiKey: trimmed,
      keyType: "payment",
      env: paymentMatch[1] as PaymosKeyEnvironment,
    };
  }

  const payoutMatch = PAYOUT_API_KEY_RE.exec(trimmed);
  if (payoutMatch) {
    if (!allowPayout) {
      throw new TypeError(
        "Payout API keys (rk_*) cannot be used where a Payment API key (pk_*) is required.",
      );
    }
    return {
      apiKey: trimmed,
      keyType: "payout",
      env: payoutMatch[1] as PaymosKeyEnvironment,
    };
  }

  throw new TypeError(
    "apiKey must be a valid Paymos key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*) using printable ASCII without whitespace or ':'.",
  );
}

export function validateApiSecret(apiSecret: unknown, expectedEnv: PaymosKeyEnvironment): string {
  if (typeof apiSecret !== "string" || CONTROL_OR_C1_RE.test(apiSecret) || apiSecret.trim() === "") {
    throw new TypeError(
      `apiSecret must be a Paymos signing secret starting with 'sk_${expectedEnv}_'.`,
    );
  }
  const trimmed = apiSecret.trim();
  if (FORBIDDEN_SECRET_PREFIX_RE.test(trimmed)) {
    throw new TypeError(
      `apiSecret must start with 'sk_${expectedEnv}_' (do not use rs_*, pk_*, rk_*, wgt_*, or whsec_* values).`,
    );
  }
  const match = API_SECRET_RE.exec(trimmed);
  if (!match) {
    throw new TypeError(
      `apiSecret must be a valid Paymos signing secret ('sk_${expectedEnv}_*') using printable ASCII characters.`,
    );
  }
  if (match[1] !== expectedEnv) {
    throw new TypeError(
      `Credential environment mismatch: _${expectedEnv}_* apiKey cannot be paired with sk_${match[1]}_* apiSecret.`,
    );
  }
  return trimmed;
}

export function normalizeApiBaseUrl(rawUrl?: unknown): typeof PAYMOS_API_ORIGIN {
  if (rawUrl === undefined || rawUrl === null || rawUrl === "") {
    return PAYMOS_API_ORIGIN;
  }
  if (typeof rawUrl !== "string" || !isAllowedApiOrigin(rawUrl)) {
    throw new TypeError(
      `Rejected API origin. Only ${PAYMOS_API_ORIGIN} is allowed over HTTPS without credentials, custom ports, whitespace, control characters, or paths.`,
    );
  }
  return PAYMOS_API_ORIGIN;
}

export function isNonNegativeDecimal(value: unknown): value is string {
  return typeof value === "string" && DECIMAL_AMOUNT_RE.test(value.trim());
}

export function isSignedDecimal(value: unknown): value is string {
  return typeof value === "string" && SIGNED_DECIMAL_RE.test(value.trim());
}
