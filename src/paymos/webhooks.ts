import { createHmac, timingSafeEqual } from "node:crypto";
import { PAYMOS_WEBHOOK_SIGNATURE_HEADER, isPaymosWebhookEvent } from "./catalog.js";
import {
  HEX_64_LOWER_RE,
  JsonNestingDepthError,
  MAX_UNIX_TIMESTAMP,
  NON_PRINTABLE_OR_CRLF_HEADER_RE,
  POSITIVE_UNIX_TS_RE,
  RFC7230_TOKEN_RE,
  UnsafeJsonKeyError,
  decodeStrictUtf8,
  hasUnsafeOwnKeys,
  isWellFormedUtf8String,
  redactSecrets,
  safeJsonParse,
  scrubControlChars,
  toAsciiLowerCase,
  toBytes,
  utf8ByteLength,
} from "./security.js";

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const MAX_WEBHOOK_HEADER_LENGTH = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_ROTATION_SECRETS = 8;

const DUMMY_TIMING_HMAC_KEY = Buffer.from("paymos_dummy_constant_time_hmac_key_00", "utf8");

export interface ParsedWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
 * Fails closed on malformed headers, CRLF/non-ASCII, spaces, leading-zero or duplicate `t=`,
 * uppercase hex, unknown keys, `> 4096` chars, or `> 16` `v1=` signatures.
 */
export function parseWebhookSignatureHeader(header: unknown): ParsedWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_OR_CRLF_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const separator = rawPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    const key = rawPart.slice(0, separator);
    const value = rawPart.slice(separator + 1);
    if (key === "" || value === "" || value.includes("=") || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !POSITIVE_UNIX_TS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (
        !Number.isSafeInteger(parsedTimestamp) ||
        parsedTimestamp < 1 ||
        parsedTimestamp > MAX_UNIX_TIMESTAMP
      ) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

interface SecretEntry {
  readonly value: string;
  readonly label: "primary" | "previous";
}

function normalizeWebhookSecrets(
  secret: string | readonly string[] | undefined,
  previousSecret?: string | null,
): SecretEntry[] | null {
  const entries: SecretEntry[] = [];
  const seen = new Set<string>();

  if (typeof secret === "string") {
    if (secret.trim() === "" || !isWellFormedUtf8String(secret)) {
      return null;
    }
    seen.add(secret);
    entries.push({ value: secret, label: "primary" });
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
      return null;
    }
    for (let i = 0; i < secret.length; i += 1) {
      const item: unknown = secret[i];
      if (typeof item !== "string" || item.trim() === "" || !isWellFormedUtf8String(item)) {
        return null;
      }
      if (!seen.has(item)) {
        seen.add(item);
        entries.push({ value: item, label: i === 0 ? "primary" : "previous" });
      }
    }
  } else {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== "") {
    if (
      typeof previousSecret !== "string" ||
      previousSecret.trim() === "" ||
      !isWellFormedUtf8String(previousSecret)
    ) {
      return null;
    }
    if (!seen.has(previousSecret)) {
      if (entries.length >= MAX_ROTATION_SECRETS) return null;
      seen.add(previousSecret);
      entries.push({ value: previousSecret, label: "previous" });
    }
  }

  return entries.length > 0 ? entries : null;
}

function getRawBodyByteLength(rawBody: string | Uint8Array): number {
  return typeof rawBody === "string" ? utf8ByteLength(rawBody) : rawBody.byteLength;
}

export type WebhookHeadersMap = Headers | Record<string, string | readonly string[] | undefined>;

function lookupSingleHeader(
  headers: WebhookHeadersMap,
  targetHeaderName: string,
): { found: false } | { found: true; valid: true; value: string } | { found: true; valid: false; reason: "missing_signature" | "malformed_header" } {
  if (headers instanceof Headers) {
    const val = headers.get(targetHeaderName);
    if (val === null) return { found: false };
    if (val.trim() === "") return { found: true, valid: false, reason: "missing_signature" };
    return { found: true, valid: true, value: val };
  }

  const targetLower = toAsciiLowerCase(targetHeaderName);
  let foundValue: string | readonly string[] | undefined;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return { found: true, valid: false, reason: "malformed_header" };
      }
      foundValue = headers[key];
    }
  }

  if (matchCount === 0 || foundValue === undefined) {
    return { found: false };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) return { found: true, valid: false, reason: "missing_signature" };
    if (foundValue.length > 1) return { found: true, valid: false, reason: "malformed_header" };
    const single = foundValue[0];
    if (typeof single !== "string" || single.trim() === "") {
      return { found: true, valid: false, reason: "missing_signature" };
    }
    return { found: true, valid: true, value: single };
  }
  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return { found: true, valid: false, reason: "missing_signature" };
  }
  return { found: true, valid: true, value: foundValue };
}

function resolveSignatureHeader(input: VerifyWebhookSignatureInput):
  | { ok: true; value: string }
  | { ok: false; reason: "missing_signature" | "malformed_header" } {
  const headerName = input.headerName ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (
    typeof headerName !== "string" ||
    !RFC7230_TOKEN_RE.test(headerName) ||
    toAsciiLowerCase(headerName) !== "x-webhook-signature"
  ) {
    return { ok: false, reason: "malformed_header" };
  }

  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: input.signatureHeader };
  }

  if (input.headers === undefined || input.headers === null) {
    return { ok: false, reason: "missing_signature" };
  }
  if (
    !(input.headers instanceof Headers) &&
    (typeof input.headers !== "object" || Array.isArray(input.headers))
  ) {
    return { ok: false, reason: "malformed_header" };
  }

  const res = lookupSingleHeader(input.headers, headerName);
  if (!res.found) {
    return { ok: false, reason: "missing_signature" };
  }
  return res.valid ? { ok: true, value: res.value } : { ok: false, reason: res.reason };
}

export function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 1 || timestamp > MAX_UNIX_TIMESTAMP) {
    throw new TypeError("Webhook timestamp must be a valid positive Unix timestamp.");
  }
  if (typeof rawBody !== "string" && !(rawBody instanceof Uint8Array)) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new TypeError("Webhook rawBody contains invalid UTF-8 (unpaired surrogate code units).");
  }

  const prefix = Buffer.from(`${timestamp}.`, "utf8");
  const bodyBuf = Buffer.from(toBytes(rawBody));
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(Buffer.concat([prefix, bodyBuf]))
    .digest("hex");
}

export function signWebhook(input: {
  readonly secret: string;
  readonly previousSecret?: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
}): {
  readonly timestamp: number;
  readonly signature: string;
  readonly secondarySignature?: string;
  readonly header: string;
} {
  const signature = signWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let secondarySignature: string | undefined;

  if (typeof input.previousSecret === "string" && input.previousSecret.trim() !== "") {
    secondarySignature = signWebhookPayload(input.previousSecret, input.timestamp, input.rawBody);
    parts.push(`v1=${secondarySignature}`);
  }

  return secondarySignature !== undefined
    ? { timestamp: input.timestamp, signature, secondarySignature, header: parts.join(",") }
    : { timestamp: input.timestamp, signature, header: parts.join(",") };
}

export interface VerifyWebhookSignatureInput {
  readonly rawBody: string | Uint8Array;
  readonly signatureHeader?: string;
  readonly headers?: WebhookHeadersMap | null;
  readonly headerName?: string;
  readonly secret?: string | readonly string[];
  readonly previousSecret?: string | null;
  readonly toleranceSeconds?: number;
  readonly nowSeconds?: number;
  readonly maxBodyBytes?: number;
}

export type WebhookFailureReason =
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_expired"
  | "timestamp_future"
  | "empty_secret"
  | "signature_mismatch";

export type VerifyWebhookSignatureResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly matchedSecret: "primary" | "previous";
      readonly signatureCount: number;
      readonly evaluatedPairs: number;
      readonly skewSeconds: number;
      readonly deltaSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly signatureCount?: number;
      readonly evaluatedPairs?: number;
      readonly skewSeconds?: number;
      readonly deltaSeconds?: number;
    };

/**
 * Verifies a Paymos `X-Webhook-Signature` header completely offline using HMAC-SHA256
 * and constant-time comparison across ALL `(secret, v1)` pairs with zero early exit.
 */
export function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): VerifyWebhookSignatureResult {
  if (!input || (typeof input.rawBody !== "string" && !(input.rawBody instanceof Uint8Array))) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }
  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 (unpaired surrogate code units).",
    };
  }

  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "maxBodyBytes must be a positive safe integer.",
    };
  }

  if (getRawBodyByteLength(input.rawBody) > maxBodyBytes) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook rawBody exceeds the maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 1 || nowSeconds > MAX_UNIX_TIMESTAMP) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive integer.",
    };
  }

  const headerResolution = resolveSignatureHeader(input);
  if (!headerResolution.ok) {
    return {
      valid: false,
      reason: headerResolution.reason,
      message:
        headerResolution.reason === "missing_signature"
          ? `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`
          : `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parseWebhookSignatureHeader(headerResolution.value);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const deltaSeconds = nowSeconds - parsed.timestamp;
  const skewSeconds = Math.abs(deltaSeconds);
  if (skewSeconds > toleranceSeconds) {
    const isFuture = deltaSeconds < 0;
    return {
      valid: false,
      reason: isFuture ? "timestamp_future" : "timestamp_expired",
      message: isFuture
        ? `Webhook timestamp is ${skewSeconds}s in the future (exceeds ${toleranceSeconds}s tolerance).`
        : `Webhook timestamp is ${skewSeconds}s old (exceeds ${toleranceSeconds}s replay window).`,
      timestamp: parsed.timestamp,
      signatureCount: parsed.signatures.length,
      skewSeconds,
      deltaSeconds,
    };
  }

  const payloadBuffer = Buffer.concat([
    Buffer.from(`${parsed.timestamp}.`, "utf8"),
    Buffer.from(toBytes(input.rawBody)),
  ]);
  const candidateBuffers = parsed.signatures.map((hex) => Buffer.from(hex, "hex"));

  const secretEntries = normalizeWebhookSecrets(input.secret, input.previousSecret);
  if (!secretEntries) {
    const dummyDigest = createHmac("sha256", DUMMY_TIMING_HMAC_KEY).update(payloadBuffer).digest();
    for (const candidateBytes of candidateBuffers) {
      if (candidateBytes.byteLength === dummyDigest.byteLength) {
        timingSafeEqual(dummyDigest, candidateBytes);
      }
    }
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      signatureCount: parsed.signatures.length,
      skewSeconds,
      deltaSeconds,
    };
  }

  // Constant-time evaluation across EVERY (secret, v1) pair with ZERO early exit.
  let matchedIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSecret: "primary" | "previous" = "primary";
  let matchedSignature = "";
  let evaluatedPairs = 0;

  for (let secretIndex = 0; secretIndex < secretEntries.length; secretIndex += 1) {
    const entry = secretEntries[secretIndex];
    if (!entry) continue;
    const expectedDigest = createHmac("sha256", Buffer.from(entry.value, "utf8"))
      .update(payloadBuffer)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBytes = candidateBuffers[sigIndex];
      evaluatedPairs += 1;
      if (!candidateBytes || candidateBytes.byteLength !== expectedDigest.byteLength) {
        continue;
      }
      const isMatch = timingSafeEqual(expectedDigest, candidateBytes);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
        matchedSecret = entry.label;
        matchedSignature = parsed.signatures[sigIndex] ?? "";
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      matchedSecretIndex,
      matchedSecret,
      signatureCount: parsed.signatures.length,
      evaluatedPairs,
      skewSeconds,
      deltaSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    signatureCount: parsed.signatures.length,
    evaluatedPairs,
    skewSeconds,
    deltaSeconds,
  };
}

export type InspectWebhookResult =
  | {
      readonly ok: true;
      readonly verification: Extract<VerifyWebhookSignatureResult, { valid: true }>;
      readonly eventId: string;
      readonly eventType: string;
      readonly knownEventType: boolean;
      readonly version: number;
      readonly occurredAt: number;
      readonly data: Record<string, unknown>;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
      readonly verification: VerifyWebhookSignatureResult;
    };

export function verifyAndInspectWebhook(input: VerifyWebhookSignatureInput): InspectWebhookResult {
  const secretList: string[] = [];
  if (typeof input.secret === "string") secretList.push(input.secret);
  else if (Array.isArray(input.secret)) secretList.push(...input.secret);
  if (typeof input.previousSecret === "string") secretList.push(input.previousSecret);

  const verification = verifyWebhookSignature(input);
  if (!verification.valid) {
    return {
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: scrubControlChars(redactSecrets(verification.message, secretList)),
      verification,
    };
  }

  let jsonText: string;
  if (typeof input.rawBody === "string") {
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = decodeStrictUtf8(input.rawBody);
    } catch {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_utf8",
        message: "Webhook body contains invalid UTF-8 byte sequences.",
        verification,
      };
    }
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      return {
        ok: false,
        stage: "payload",
        reason: "unsafe_json_payload",
        message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
        verification,
      };
    }
    if (err instanceof JsonNestingDepthError) {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_json",
        message: "Webhook JSON payload exceeds maximum allowed nesting depth.",
        verification,
      };
    }
    return {
      ok: false,
      stage: "payload",
      reason: "invalid_json",
      message: "Webhook body is not valid JSON.",
      verification,
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      stage: "payload",
      reason: "validation_error",
      message: "Webhook JSON payload must be a JSON object.",
      verification,
    };
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return {
      ok: false,
      stage: "payload",
      reason: "unsafe_json_payload",
      message: "Webhook JSON payload contains forbidden prototype-polluting keys.",
      verification,
    };
  }

  const rec = parsed as Record<string, unknown>;
  const eventId = typeof rec["event_id"] === "string" ? rec["event_id"] : "";
  const eventType = typeof rec["event_type"] === "string" ? rec["event_type"] : "";
  const version =
    typeof rec["version"] === "number" && Number.isSafeInteger(rec["version"])
      ? rec["version"]
      : -1;
  const occurredAt =
    typeof rec["occurred_at"] === "number" &&
    Number.isSafeInteger(rec["occurred_at"]) &&
    rec["occurred_at"] >= 0 &&
    rec["occurred_at"] <= MAX_UNIX_TIMESTAMP
      ? rec["occurred_at"]
      : -1;
  const data = rec["data"];

  if (
    eventId === "" ||
    eventType === "" ||
    version < 1 ||
    occurredAt < 0 ||
    data === null ||
    typeof data !== "object" ||
    Array.isArray(data)
  ) {
    return {
      ok: false,
      stage: "payload",
      reason: "validation_error",
      message:
        "Webhook payload must include string event_id, string event_type, integer version, integer occurred_at, and object data.",
      verification,
    };
  }

  return {
    ok: true,
    verification,
    eventId: scrubControlChars(redactSecrets(eventId, secretList)),
    eventType: scrubControlChars(redactSecrets(eventType, secretList)),
    knownEventType: isPaymosWebhookEvent(eventType),
    version,
    occurredAt,
    data: data as Record<string, unknown>,
  };
}
