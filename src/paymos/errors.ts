import { PAYMOS_PROBLEM_TYPE_BASE } from "./catalog.js";
import {
  REDACTED,
  hasUnsafeOwnKeys,
  redactSecrets,
  safeJsonParse,
  scrubControlChars,
} from "./security.js";

export const MAX_PROBLEM_ERRORS = 50;
export const PROBLEM_CODE_RE = /^[a-z0-9_.-]{1,64}$/;
export const PROBLEM_TYPE_DOC_RE =
  /^https:\/\/paymos\.io\/docs\/errors\/codes#[a-z0-9_.-]{1,64}$/;

const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;

export interface ProblemErrorItem {
  readonly code: string;
  readonly field?: string | null;
  readonly message: string;
}

/**
 * RFC 9457 ProblemDetails envelope used by Paymos API v1 and plugin error reporting.
 */
export interface ProblemDetails {
  readonly type?: string;
  readonly title?: string;
  readonly status?: number;
  readonly detail?: string;
  readonly code?: string;
  readonly field?: string | null;
  readonly trace_id?: string | null;
  readonly errors?: readonly ProblemErrorItem[] | null;
}

export function isAllowedProblemTypeUri(typeUri: unknown): typeUri is string {
  if (typeof typeUri !== "string") return false;
  if (typeUri === "about:blank") return true;
  return PROBLEM_TYPE_DOC_RE.test(typeUri);
}

export function sanitizeHeaders(
  headers?: Headers | null,
  secrets: readonly string[] = [],
): Headers {
  const safe = new Headers();
  if (headers && typeof headers.forEach === "function") {
    headers.forEach((value, key) => {
      if (SENSITIVE_HEADER_RE.test(key)) {
        safe.set(key, REDACTED);
      } else {
        safe.set(key, scrubControlChars(redactSecrets(String(value), secrets)));
      }
    });
  }
  return safe;
}

export function sanitizeErrorCause(
  cause: unknown,
  secrets: readonly string[] = [],
): Error | undefined {
  if (cause === undefined || cause === null) return undefined;
  if (cause instanceof Error) {
    const safeCause = new Error(scrubControlChars(redactSecrets(cause.message, secrets)));
    safeCause.name = scrubControlChars(redactSecrets(cause.name || "Error", secrets));
    return safeCause;
  }
  let serialized: string;
  try {
    serialized = String(cause);
  } catch {
    serialized = "[Unserializable error cause]";
  }
  return new Error(scrubControlChars(redactSecrets(serialized, secrets)));
}

function normalizeProblemErrors(
  rawErrors: readonly unknown[],
  secrets: readonly string[] = [],
): ProblemErrorItem[] {
  const valid: ProblemErrorItem[] = [];
  const limit = Math.min(rawErrors.length, MAX_PROBLEM_ERRORS);
  for (let i = 0; i < limit; i += 1) {
    const item = rawErrors[i];
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const rawCode = typeof rec["code"] === "string" ? rec["code"] : "";
    const code = PROBLEM_CODE_RE.test(rawCode) ? rawCode : "";
    const message =
      typeof rec["message"] === "string"
        ? scrubControlChars(redactSecrets(rec["message"], secrets))
        : "";
    const rawField = rec["field"];
    const field =
      typeof rawField === "string"
        ? scrubControlChars(redactSecrets(rawField, secrets))
        : rawField === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export interface ParseProblemOptions {
  readonly secrets?: readonly string[];
  readonly requireErrorStatus?: boolean;
}

/**
 * Strictly parses an RFC 9457 ProblemDetails JSON payload with prototype-pollution
 * defense, depth bounds, type URI allowlisting, and linear-time secret redaction.
 */
export function parseProblemDetails(
  rawBody: string,
  options: ParseProblemOptions = {},
): ProblemDetails | null {
  const secrets = options.secrets ?? [];
  const requireErrorStatus = Boolean(options.requireErrorStatus);

  if (typeof rawBody !== "string" || rawBody.trim() === "") return null;
  let parsed: unknown;
  try {
    parsed = safeJsonParse(rawBody);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  if (hasUnsafeOwnKeys(parsed)) {
    return null;
  }

  const rec = parsed as Record<string, unknown>;
  const problem: {
    type?: string;
    title?: string;
    status?: number;
    detail?: string;
    code?: string;
    field?: string | null;
    trace_id?: string | null;
    errors?: ProblemErrorItem[] | null;
  } = {};

  if (typeof rec["type"] === "string" && isAllowedProblemTypeUri(rec["type"])) {
    problem.type = rec["type"];
  }
  if (typeof rec["title"] === "string") {
    problem.title = scrubControlChars(redactSecrets(rec["title"], secrets));
  }
  if (typeof rec["status"] === "number" && Number.isInteger(rec["status"])) {
    const minStatus = requireErrorStatus ? 400 : 100;
    if (rec["status"] >= minStatus && rec["status"] <= 599) {
      problem.status = rec["status"];
    }
  }
  if (typeof rec["detail"] === "string") {
    problem.detail = scrubControlChars(redactSecrets(rec["detail"], secrets));
  }
  if (typeof rec["code"] === "string" && PROBLEM_CODE_RE.test(rec["code"])) {
    problem.code = rec["code"];
  }
  if (typeof rec["field"] === "string") {
    problem.field = scrubControlChars(redactSecrets(rec["field"], secrets));
  } else if (rec["field"] === null) {
    problem.field = null;
  }
  if (typeof rec["trace_id"] === "string") {
    problem.trace_id = scrubControlChars(redactSecrets(rec["trace_id"], secrets));
  } else if (rec["trace_id"] === null) {
    problem.trace_id = null;
  }
  if (Array.isArray(rec["errors"])) {
    problem.errors = normalizeProblemErrors(rec["errors"], secrets);
  } else if (rec["errors"] === null) {
    problem.errors = null;
  }

  return Object.keys(problem).length > 0 ? problem : null;
}

export function mapStatusToCode(status: number): string {
  switch (status) {
    case 400:
      return "validation";
    case 401:
      return "authentication";
    case 403:
      return "permission";
    case 404:
      return "not_found";
    case 409:
      return "conflict";
    case 410:
      return "gone";
    case 429:
      return "rate_limit";
    case 503:
      return "unavailable";
    default:
      return status >= 500 ? "server" : "api_error";
  }
}

export function createProblemDetails(input: {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly field?: string | null;
  readonly secrets?: readonly string[];
}): Required<Pick<ProblemDetails, "type" | "title" | "status" | "detail" | "code">> &
  Pick<ProblemDetails, "field"> {
  const secrets = input.secrets ?? [];
  const safeCode = PROBLEM_CODE_RE.test(input.code) ? input.code : "internal_error";
  const safeStatus =
    Number.isInteger(input.status) && input.status >= 400 && input.status <= 599
      ? input.status
      : 500;
  const base = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}#${safeCode}`,
    title: scrubControlChars(redactSecrets(input.title, secrets)),
    status: safeStatus,
    detail: scrubControlChars(redactSecrets(input.detail, secrets)),
    code: safeCode,
  };
  if (input.field !== undefined) {
    return {
      ...base,
      field:
        typeof input.field === "string"
          ? scrubControlChars(redactSecrets(input.field, secrets))
          : null,
    };
  }
  return base;
}

export interface PaymosErrorOptions {
  readonly cause?: unknown;
  readonly secrets?: readonly string[];
  readonly code?: string;
}

export class PaymosError extends Error {
  readonly code: string;

  constructor(message: string, options: PaymosErrorOptions = {}) {
    const secrets = options.secrets ?? [];
    const safeMessage = scrubControlChars(redactSecrets(message, secrets));
    const safeCause = sanitizeErrorCause(options.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
    this.code = options.code && PROBLEM_CODE_RE.test(options.code) ? options.code : "paymos_error";
  }

  toProblemDetails(): ProblemDetails {
    return createProblemDetails({
      status: 500,
      code: this.code,
      title: this.name,
      detail: this.message,
    });
  }

  toJSON(): Record<string, unknown> {
    const base: Record<string, unknown> = {
      name: this.name,
      code: this.code,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base["cause"] = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }
}

export class PaymosConfigurationError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: options.code ?? "configuration_error" });
  }

  override toProblemDetails(): ProblemDetails {
    return createProblemDetails({
      status: 400,
      code: this.code,
      title: "Configuration Error",
      detail: this.message,
    });
  }
}

export class RedirectRefusedError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: "redirect_refused" });
  }

  override toProblemDetails(): ProblemDetails {
    return createProblemDetails({
      status: 502,
      code: this.code,
      title: "Redirect Refused",
      detail: this.message,
    });
  }
}

export class ResponseSizeLimitError extends PaymosError {
  constructor(message: string, options: PaymosErrorOptions = {}) {
    super(message, { ...options, code: "response_too_large" });
  }

  override toProblemDetails(): ProblemDetails {
    return createProblemDetails({
      status: 502,
      code: this.code,
      title: "Response Too Large",
      detail: this.message,
    });
  }
}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly problem: ProblemDetails | null;
  readonly headers: Headers;

  constructor(
    status: number,
    rawBody: string,
    headers?: Headers | null,
    options: PaymosErrorOptions = {},
  ) {
    const secrets = options.secrets ?? [];
    const normalizedStatus =
      Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
    const problem = parseProblemDetails(rawBody, { secrets, requireErrorStatus: true });
    const code = problem?.code ?? mapStatusToCode(normalizedStatus);
    const detail =
      problem?.detail ??
      problem?.title ??
      `Paymos API request failed with HTTP ${normalizedStatus}.`;
    super(`Paymos API error (HTTP ${normalizedStatus}, ${code}): ${detail}`, { secrets, code });
    this.status = normalizedStatus;
    this.problem = problem;
    this.headers = sanitizeHeaders(headers, secrets);
  }

  override toProblemDetails(): ProblemDetails {
    if (this.problem) {
      return {
        type: this.problem.type ?? `${PAYMOS_PROBLEM_TYPE_BASE}#${this.code}`,
        title: this.problem.title ?? "Paymos API Error",
        status: this.problem.status ?? this.status,
        detail: this.problem.detail ?? this.message,
        code: this.problem.code ?? this.code,
        ...(this.problem.field !== undefined ? { field: this.problem.field } : {}),
        ...(this.problem.errors !== undefined ? { errors: this.problem.errors } : {}),
        ...(this.problem.trace_id !== undefined ? { trace_id: this.problem.trace_id } : {}),
      };
    }
    return createProblemDetails({
      status: this.status,
      code: this.code,
      title: "Paymos API Error",
      detail: this.message,
    });
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      status: this.status,
      problem: this.problem,
    };
  }
}

const CREDENTIAL_ERROR_CODES: ReadonlySet<string> = new Set([
  "invalid_key_scope",
  "sandbox_key_required",
  "invalid_credentials",
]);

/**
 * Maps any thrown error to a compact, secret-free Stream Deck key badge.
 * Never exposes raw exception text, HTTP bodies, or credentials on hardware keys.
 */
export function toSafeKeyErrorBadge(err: unknown): string {
  if (err instanceof PaymosApiError) {
    if (err.status === 401 || err.status === 403) return "AUTH ERR";
    if (err.status === 429) return "RATE LIM";
    if (err.status >= 500) return "API ERR";
    return "ERR";
  }
  if (err instanceof PaymosConfigurationError) {
    return CREDENTIAL_ERROR_CODES.has(err.code) ? "KEY ERR" : "CFG ERR";
  }
  if (err instanceof RedirectRefusedError || err instanceof ResponseSizeLimitError) {
    return "SEC ERR";
  }
  return "ERR";
}

/**
 * Formats a safe, redacted log line for Stream Deck plugin logs without exposing secrets.
 */
export function formatRedactedLogError(
  contextLabel: string,
  err: unknown,
  secrets: readonly string[] = [],
): string {
  if (err instanceof PaymosApiError) {
    const problem = err.toProblemDetails();
    return scrubControlChars(
      redactSecrets(`${contextLabel}: HTTP ${err.status} (${problem.code ?? err.code})`, secrets),
    );
  }
  if (err instanceof PaymosError) {
    return scrubControlChars(redactSecrets(`${contextLabel}: ${err.name} (${err.code})`, secrets));
  }
  if (err instanceof Error) {
    return scrubControlChars(redactSecrets(`${contextLabel}: ${err.name}`, secrets));
  }
  return scrubControlChars(redactSecrets(`${contextLabel}: unexpected error`, secrets));
}
