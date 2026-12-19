import type { JsonObject } from "@elgato/utils";
import { isPaymosCryptoAsset, type PaymosCryptoAsset } from "./paymos/catalog.js";
import { scrubControlChars } from "./paymos/security.js";

export const PLUGIN_UUID = "io.paymos.monitor" as const;

export const ACTION_UUIDS = {
  SERVER_TIME: `${PLUGIN_UUID}.server-time`,
  BALANCE: `${PLUGIN_UUID}.balance`,
  SANDBOX_INVOICE: `${PLUGIN_UUID}.sandbox-invoice`,
} as const;

export const MIN_POLL_INTERVAL_SECONDS = 30;
export const DEFAULT_POLL_INTERVAL_SECONDS = 60;
export const MAX_POLL_INTERVAL_SECONDS = 3_600;

export const MIN_SKEW_WARNING_SECONDS = 5;
export const DEFAULT_SKEW_WARNING_SECONDS = 30;
export const MAX_SKEW_WARNING_SECONDS = 300;

export const DEFAULT_SANDBOX_AMOUNT = "25.00";
export const DEFAULT_SANDBOX_CURRENCY = "USD";
export const DEFAULT_SANDBOX_ORDER_PREFIX = "sd-sandbox";

export interface PaymosGlobalSettings extends JsonObject {
  paymentApiKey?: string;
  paymentApiSecret?: string;
  payoutApiKey?: string;
  payoutApiSecret?: string;
  defaultProjectId?: string;
}

export interface ServerTimeSettings extends JsonObject {
  pollIntervalSeconds?: number;
  skewWarningSeconds?: number;
}

export interface BalanceTickerSettings extends JsonObject {
  asset?: PaymosCryptoAsset;
  pollIntervalSeconds?: number;
}

export interface SandboxInvoiceSettings extends JsonObject {
  projectId?: string;
  amount?: string;
  currency?: string;
  network?: string;
  orderPrefix?: string;
  title?: string;
}

/**
 * Produces a deterministic canonical JSON representation of Paymos global settings
 * for change-detection without cross-action polling storms.
 */
export function canonicalGlobalSettingsJson(settings: PaymosGlobalSettings | undefined): string {
  const src = settings ?? {};
  const normalized = {
    defaultProjectId: typeof src.defaultProjectId === "string" ? src.defaultProjectId : "",
    paymentApiKey: typeof src.paymentApiKey === "string" ? src.paymentApiKey : "",
    paymentApiSecret: typeof src.paymentApiSecret === "string" ? src.paymentApiSecret : "",
    payoutApiKey: typeof src.payoutApiKey === "string" ? src.payoutApiKey : "",
    payoutApiSecret: typeof src.payoutApiSecret === "string" ? src.payoutApiSecret : "",
  };
  return JSON.stringify(normalized);
}

export function cloneGlobalSettings(settings: PaymosGlobalSettings | undefined): PaymosGlobalSettings {
  const src = settings ?? {};
  const out: PaymosGlobalSettings = {};
  if (typeof src.paymentApiKey === "string") out.paymentApiKey = src.paymentApiKey;
  if (typeof src.paymentApiSecret === "string") out.paymentApiSecret = src.paymentApiSecret;
  if (typeof src.payoutApiKey === "string") out.payoutApiKey = src.payoutApiKey;
  if (typeof src.payoutApiSecret === "string") out.payoutApiSecret = src.payoutApiSecret;
  if (typeof src.defaultProjectId === "string") out.defaultProjectId = src.defaultProjectId;
  return out;
}

export function clampPollIntervalSeconds(raw: unknown): number {
  const parsed =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim() !== ""
        ? Number(raw.trim())
        : Number.NaN;
  if (!Number.isFinite(parsed)) return DEFAULT_POLL_INTERVAL_SECONDS;
  const rounded = Math.trunc(parsed);
  if (rounded < MIN_POLL_INTERVAL_SECONDS) return MIN_POLL_INTERVAL_SECONDS;
  if (rounded > MAX_POLL_INTERVAL_SECONDS) return MAX_POLL_INTERVAL_SECONDS;
  return rounded;
}

export function clampSkewWarningSeconds(raw: unknown): number {
  const parsed =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim() !== ""
        ? Number(raw.trim())
        : Number.NaN;
  if (!Number.isFinite(parsed)) return DEFAULT_SKEW_WARNING_SECONDS;
  const rounded = Math.trunc(parsed);
  if (rounded < MIN_SKEW_WARNING_SECONDS) return MIN_SKEW_WARNING_SECONDS;
  if (rounded > MAX_SKEW_WARNING_SECONDS) return MAX_SKEW_WARNING_SECONDS;
  return rounded;
}

export function normalizeBalanceAsset(raw: unknown): PaymosCryptoAsset {
  if (typeof raw === "string") {
    const upper = raw.trim().toUpperCase();
    if (isPaymosCryptoAsset(upper)) {
      return upper;
    }
  }
  return "USDT";
}

export function formatSignedSkew(skewSeconds: number): string {
  const rounded = Math.trunc(skewSeconds);
  return rounded >= 0 ? `+${rounded}s` : `${rounded}s`;
}

function addThousandsSeparators(intPart: string): string {
  let out = "";
  let count = 0;
  for (let i = intPart.length - 1; i >= 0; i -= 1) {
    if (count > 0 && count % 3 === 0) out = `,${out}`;
    out = `${intPart[i] ?? ""}${out}`;
    count += 1;
  }
  return out;
}

function formatScaledTruncated(
  intVal: bigint,
  divisor: bigint,
  scaleDecimals: number,
  suffix: string,
  sign: string,
): string {
  const factor = 10n ** BigInt(scaleDecimals);
  const scaled = (intVal * factor) / divisor;
  const whole = scaled / factor;
  const rem = scaled % factor;
  if (rem === 0n) {
    return `${sign}${whole.toString()}${suffix}`;
  }
  const remStr = rem.toString().padStart(scaleDecimals, "0").replace(/0+$/, "");
  return `${sign}${whole.toString()}.${remStr}${suffix}`;
}

/**
 * Formats a signed decimal balance string cleanly for a 72x72 Stream Deck key face using
 * exact BigInt truncation (flooring toward zero, never rounding up) and sub-unit dust
 * indicators (`<0.01` for stablecoins, `<0.0001` for gold-backed XAUT).
 */
export function formatCompactBalance(rawAvailable: string, asset: PaymosCryptoAsset): string {
  const dp = asset === "XAUT" ? 4 : 2;
  const zeroFormatted = dp === 4 ? "0.0000" : "0.00";
  const dustLabel = dp === 4 ? "<0.0001" : "<0.01";

  const trimmed = rawAvailable.trim();
  const match = /^(-)?(\d+)(?:\.(\d+))?$/.exec(trimmed);
  if (!match) {
    return zeroFormatted;
  }

  const isNeg = match[1] === "-";
  const rawInt = (match[2] ?? "0").replace(/^0+(?=\d)/, "");
  const rawFrac = match[3] ?? "";

  const intVal = BigInt(rawInt);
  const hasNonZeroFrac = /[1-9]/.test(rawFrac);

  if (intVal === 0n && !hasNonZeroFrac) {
    return zeroFormatted;
  }

  const sign = isNeg ? "-" : "";

  if (intVal >= 1_000_000_000n) {
    return formatScaledTruncated(intVal, 1_000_000_000n, 2, "B", sign);
  }
  if (intVal >= 1_000_000n) {
    return formatScaledTruncated(intVal, 1_000_000n, 2, "M", sign);
  }
  if (intVal >= 10_000n) {
    return formatScaledTruncated(intVal, 1_000n, 1, "K", sign);
  }

  const truncatedFrac = rawFrac.padEnd(dp, "0").slice(0, dp);
  if (intVal === 0n && hasNonZeroFrac && !/[1-9]/.test(truncatedFrac)) {
    return `${sign}${dustLabel}`;
  }

  return `${sign}${addThousandsSeparators(intVal.toString())}.${truncatedFrac}`;
}

/**
 * Builds a compliant `external_order_id` (`<= 128` chars, never starting with `wgt_`).
 */
export function buildSandboxOrderId(
  rawPrefix: unknown,
  timestampSeconds: number,
  randomSuffix: string,
): string {
  const scrubbed =
    typeof rawPrefix === "string"
      ? scrubControlChars(rawPrefix).replace(/[^A-Za-z0-9._-]/g, "-")
      : "";
  let prefix = scrubbed.replace(/^-+|-+$/g, "");
  if (prefix === "" || prefix.toLowerCase().startsWith("wgt_")) {
    prefix = DEFAULT_SANDBOX_ORDER_PREFIX;
  }
  const safeSuffix = randomSuffix.replace(/[^A-Za-z0-9]/g, "").slice(0, 12) || "00000000";
  const tail = `-${timestampSeconds}-${safeSuffix}`;
  const maxPrefixLen = Math.max(1, 128 - tail.length);
  return `${prefix.slice(0, maxPrefixLen)}${tail}`;
}
