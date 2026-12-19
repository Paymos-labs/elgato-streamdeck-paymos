/**
 * Canonical Paymos Merchant API v1 constants, asset/network/fiat catalogs,
 * invoice statuses, webhook event types, and official documentation links.
 */

export const PLUGIN_VERSION = "1.0.1" as const;
export const PAYMOS_USER_AGENT = `paymos-elgato-streamdeck/${PLUGIN_VERSION}` as const;

/** Single shared Paymos Merchant API v1 origin for both Production and Sandbox keys. */
export const PAYMOS_API_ORIGIN = "https://api.paymos.io" as const;
export const ALLOWED_API_ORIGINS = [PAYMOS_API_ORIGIN] as const;

/** Canonical Paymos Hosted Checkout origins. */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;
export const PAYMOS_SHORT_CHECKOUT_ORIGIN = "https://pay.paymos.io" as const;

/** Verified official Paymos URLs. */
export const PAYMOS_HOME_URL = "https://paymos.io" as const;
export const PAYMOS_DOCS_OVERVIEW_URL = "https://paymos.io/docs/overview" as const;
export const PAYMOS_DOCS_TESTING_URL = "https://paymos.io/docs/testing" as const;
export const PAYMOS_DOCS_WEBHOOKS_VERIFY_URL = "https://paymos.io/docs/webhooks/verify" as const;
export const PAYMOS_PRIVACY_URL = "https://paymos.io/privacy" as const;
export const PAYMOS_TERMS_URL = "https://paymos.io/terms" as const;
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes" as const;
export const PAYMOS_PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8" as const;

/** Canonical wire auth and webhook headers. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/**
 * Paymos published fee model:
 * - Standard incoming processing: 1.0% per settled transfer (floored; configurable 0-100% payer pass-through).
 * - High-volume rate: reduced down to 0.3% on request.
 * - Withdrawals: 0% Paymos withdrawal commission (disclosed network fee only).
 */
export const PAYMOS_FEE_SUMMARY = Object.freeze({
  standardIncomingPercent: "1.0",
  onRequestIncomingMinPercent: "0.3",
  withdrawalCommissionPercent: "0",
});

/** Exact 4 supported Paymos stablecoins (2 invoice decimal places). */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Exact 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/** All 5 accepted Paymos settlement crypto assets: 4 stablecoins plus gold-backed XAUT. */
export const PAYMOS_CRYPTO_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosAssetCategory = "stablecoin" | "gold_backed";

/** Canonical invoice decimal precision for each supported crypto asset. */
export const CRYPTO_INVOICE_DECIMALS: Readonly<Record<PaymosCryptoAsset, number>> = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

export interface CryptoAssetMetadata {
  readonly code: PaymosCryptoAsset;
  readonly name: string;
  readonly category: PaymosAssetCategory;
  readonly invoiceDecimals: number;
}

/** Asset metadata strictly separating 4 stablecoins from gold-backed XAUT. */
export const CRYPTO_ASSET_INFO: Readonly<Record<PaymosCryptoAsset, CryptoAssetMetadata>> =
  Object.freeze({
    USDT: Object.freeze({ code: "USDT", name: "Tether USD", category: "stablecoin", invoiceDecimals: 2 }),
    USDC: Object.freeze({ code: "USDC", name: "USD Coin", category: "stablecoin", invoiceDecimals: 2 }),
    USD1: Object.freeze({ code: "USD1", name: "World Liberty USD1", category: "stablecoin", invoiceDecimals: 2 }),
    DAI: Object.freeze({ code: "DAI", name: "Dai", category: "stablecoin", invoiceDecimals: 2 }),
    XAUT: Object.freeze({ code: "XAUT", name: "Tether Gold", category: "gold_backed", invoiceDecimals: 6 }),
  });

/** Exact 13 mainnet deposit networks (canonical API wire codes; Tron uses TRC20). */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const;

/** Exact 11 mainnet withdrawal networks (NEAR and SUI are deposit-only). */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

/** Networks accepted for deposits only (withdrawals are not supported). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];

export interface NetworkMetadata {
  readonly code: PaymosDepositNetwork;
  readonly label: string;
  readonly withdrawalsSupported: boolean;
  readonly assets: readonly PaymosCryptoAsset[];
}

/** Canonical network labels, withdrawal availability, and supported assets. */
export const NETWORK_METADATA: Readonly<Record<PaymosDepositNetwork, NetworkMetadata>> =
  Object.freeze({
    TRC20: Object.freeze({
      code: "TRC20",
      label: "Tron (TRC20)",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT"] as const),
    }),
    ERC20: Object.freeze({
      code: "ERC20",
      label: "Ethereum (ERC20)",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC", "USD1", "DAI", "XAUT"] as const),
    }),
    BEP20: Object.freeze({
      code: "BEP20",
      label: "BNB Smart Chain (BEP20)",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    POLYGON: Object.freeze({
      code: "POLYGON",
      label: "Polygon",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    ARBITRUM: Object.freeze({
      code: "ARBITRUM",
      label: "Arbitrum",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    OPTIMISM: Object.freeze({
      code: "OPTIMISM",
      label: "Optimism",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    BASE: Object.freeze({
      code: "BASE",
      label: "Base",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDC"] as const),
    }),
    TON: Object.freeze({
      code: "TON",
      label: "TON",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT"] as const),
    }),
    AVAX: Object.freeze({
      code: "AVAX",
      label: "Avalanche",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    SOL: Object.freeze({
      code: "SOL",
      label: "Solana",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT", "USDC", "USD1"] as const),
    }),
    NEAR: Object.freeze({
      code: "NEAR",
      label: "NEAR (deposits only)",
      withdrawalsSupported: false,
      assets: Object.freeze(["USDT", "USDC"] as const),
    }),
    SUI: Object.freeze({
      code: "SUI",
      label: "Sui (deposits only)",
      withdrawalsSupported: false,
      assets: Object.freeze(["USDC"] as const),
    }),
    PLASMA: Object.freeze({
      code: "PLASMA",
      label: "Plasma",
      withdrawalsSupported: true,
      assets: Object.freeze(["USDT"] as const),
    }),
  });

/**
 * Exact 45 Paymos ISO 4217 fiat currencies mapped to minor-unit precision:
 * - 0 decimals (4): JPY, KRW, VND, CLP
 * - 3 decimals (2): BHD, KWD
 * - 2 decimals (39): all remaining supported fiat currencies
 */
export const FIAT_MINOR_UNITS = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  JPY: 0,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  KRW: 0,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  VND: 0,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  CLP: 0,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BHD: 3,
  BMD: 2,
  KWD: 3,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

export type PaymosFiatCurrency = keyof typeof FIAT_MINOR_UNITS;
export type PaymosCurrency = PaymosFiatCurrency | PaymosCryptoAsset;

/** Exact 45 ISO 4217 fiat invoicing currency codes. */
export const PAYMOS_FIAT_CURRENCIES = Object.freeze(
  Object.keys(FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** All 50 supported Paymos invoice pricing currencies (45 fiat + 5 crypto assets). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_FIAT_CURRENCIES,
  ...PAYMOS_CRYPTO_ASSETS,
] as PaymosCurrency[]);

/** Exact 9 canonical Paymos InvoiceStatus values. */
export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];

/** Terminal Paymos invoice statuses (5). */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = [
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];

/** Canonical invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = [
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const;

/** Canonical withdrawal webhook event types (6; also covers refunds where data.type === "refund"). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = [
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const;

/** Canonical Payment Channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const;

/** Exact 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = [
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const;

export type PaymosWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];

/** Valid stages for Sandbox invoice payment simulation (`POST /v1/sandbox/invoices/{id}/simulate-payment`). */
export const PAYMOS_SANDBOX_SIMULATE_STAGES = [
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
] as const;

export type PaymosSandboxSimulateStage = (typeof PAYMOS_SANDBOX_SIMULATE_STAGES)[number];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
const SIMULATE_STAGE_SET: ReadonlySet<string> = new Set(PAYMOS_SANDBOX_SIMULATE_STAGES);

export function isPaymosStablecoin(value: unknown): value is PaymosStablecoin {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: unknown): value is PaymosGoldBackedAsset {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: unknown): value is PaymosCryptoAsset {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: unknown): value is PaymosFiatCurrency {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosSupportedCurrency(value: unknown): value is PaymosCurrency {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: unknown): value is PaymosDepositNetwork {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: unknown): value is PaymosWithdrawalNetwork {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: unknown): value is PaymosDepositOnlyNetwork {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: unknown): value is PaymosInvoiceStatus {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(value: unknown): value is PaymosTerminalInvoiceStatus {
  return typeof value === "string" && TERMINAL_STATUS_SET.has(value);
}

export function isPaymosWebhookEvent(value: unknown): value is PaymosWebhookEventType {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

export function isPaymosSandboxSimulateStage(value: unknown): value is PaymosSandboxSimulateStage {
  return typeof value === "string" && SIMULATE_STAGE_SET.has(value);
}

export function getFiatMinorUnits(code: unknown): number | null {
  if (typeof code !== "string") return null;
  const upper = code.trim().toUpperCase();
  if (!FIAT_CURRENCY_SET.has(upper)) return null;
  return FIAT_MINOR_UNITS[upper as PaymosFiatCurrency];
}

export function getCryptoInvoiceDecimals(code: unknown): number | null {
  if (typeof code !== "string") return null;
  const upper = code.trim().toUpperCase();
  if (!CRYPTO_ASSET_SET.has(upper)) return null;
  return CRYPTO_INVOICE_DECIMALS[upper as PaymosCryptoAsset];
}

export function getCurrencyMaxDecimals(code: unknown): number | null {
  const fiat = getFiatMinorUnits(code);
  if (fiat !== null) return fiat;
  return getCryptoInvoiceDecimals(code);
}

export function getSupportedNetworksForAsset(asset: unknown): readonly PaymosDepositNetwork[] {
  if (typeof asset !== "string") return [];
  const upper = asset.trim().toUpperCase();
  if (!CRYPTO_ASSET_SET.has(upper)) return [];
  return PAYMOS_DEPOSIT_NETWORKS.filter((network) =>
    NETWORK_METADATA[network].assets.includes(upper as PaymosCryptoAsset),
  );
}

export function isAssetSupportedOnNetwork(asset: unknown, network: unknown): boolean {
  if (typeof asset !== "string" || typeof network !== "string") return false;
  const upperAsset = asset.trim().toUpperCase();
  const upperNetwork = network.trim().toUpperCase();
  if (!CRYPTO_ASSET_SET.has(upperAsset) || !DEPOSIT_NETWORK_SET.has(upperNetwork)) return false;
  return NETWORK_METADATA[upperNetwork as PaymosDepositNetwork].assets.includes(
    upperAsset as PaymosCryptoAsset,
  );
}
