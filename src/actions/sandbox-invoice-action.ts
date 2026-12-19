import {
  SingletonAction,
  type DidReceiveSettingsEvent,
  type KeyDownEvent,
  type WillAppearEvent,
  type WillDisappearEvent,
} from "@elgato/streamdeck";
import {
  isAssetSupportedOnNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosSupportedCurrency,
} from "../paymos/catalog.js";
import { formatRedactedLogError, toSafeKeyErrorBadge } from "../paymos/errors.js";
import {
  CONTROL_OR_C1_RE,
  isSafePaymosCheckoutUrl,
  validateAmountForCurrency,
  validateApiKey,
  validateApiSecret,
} from "../paymos/security.js";
import {
  ACTION_UUIDS,
  DEFAULT_SANDBOX_AMOUNT,
  DEFAULT_SANDBOX_CURRENCY,
  buildSandboxOrderId,
  type PaymosGlobalSettings,
  type SandboxInvoiceSettings,
} from "../settings.js";
import {
  createDefaultRuntime,
  type KeyActionTarget,
  type PluginRuntime,
} from "../runtime.js";

const RESET_LABEL_DELAY_MS = 2_000;

interface TrackedSandboxContext {
  action: KeyActionTarget;
  settings: SandboxInvoiceSettings;
  inFlight: boolean;
  pendingIdleRender: boolean;
  pendingGlobalSettings?: PaymosGlobalSettings;
  resetTimer?: ReturnType<typeof setTimeout>;
}

/**
 * Computes a validated, secret-free idle key title for Quick Sandbox Invoice.
 * Rejects unvalidated or malformed amount/currency values with `Sandbox\nCFG ERR`.
 */
export function formatSandboxIdleTitle(
  settings: SandboxInvoiceSettings,
  globalSettings: PaymosGlobalSettings,
): string {
  const key = globalSettings.paymentApiKey?.trim() ?? "";
  const secret = globalSettings.paymentApiSecret?.trim() ?? "";
  if (key === "" || secret === "") {
    return "Sandbox\nSetup";
  }
  if (key.startsWith("pk_live_")) {
    return "Sandbox\nLIVE BLK";
  }
  if (!key.startsWith("pk_test_")) {
    return "Sandbox\nTEST KEY";
  }

  const rawAmount = settings.amount === undefined || settings.amount.trim() === ""
    ? DEFAULT_SANDBOX_AMOUNT
    : settings.amount;
  const rawCurrency = settings.currency === undefined || settings.currency.trim() === ""
    ? DEFAULT_SANDBOX_CURRENCY
    : settings.currency;

  if (
    typeof rawAmount !== "string" ||
    typeof rawCurrency !== "string" ||
    CONTROL_OR_C1_RE.test(rawAmount) ||
    CONTROL_OR_C1_RE.test(rawCurrency)
  ) {
    return "Sandbox\nCFG ERR";
  }

  const upperCurrency = rawCurrency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upperCurrency)) {
    return "Sandbox\nCFG ERR";
  }

  const validatedAmount = validateAmountForCurrency(rawAmount, upperCurrency);
  if (!validatedAmount.valid) {
    return "Sandbox\nCFG ERR";
  }

  if (settings.network !== undefined && settings.network.trim() !== "") {
    if (CONTROL_OR_C1_RE.test(settings.network)) {
      return "Sandbox\nCFG ERR";
    }
    const upperNetwork = settings.network.trim().toUpperCase();
    if (
      !isPaymosCryptoAsset(upperCurrency) ||
      !isPaymosDepositNetwork(upperNetwork) ||
      !isAssetSupportedOnNetwork(upperCurrency, upperNetwork)
    ) {
      return "Sandbox\nCFG ERR";
    }
  }

  return `Sandbox\n${validatedAmount.normalized} ${upperCurrency}`;
}

/**
 * Stream Deck Action: **Quick Sandbox Invoice** (`io.paymos.monitor.sandbox-invoice`).
 * Strictly requires a Sandbox Payment key (`pk_test_*`) and refuses live keys (`pk_live_*`)
 * fail-closed. Creates a test invoice via `POST /v1/invoices`, validates `payment_url`
 * against the strict Hosted Checkout allowlist, and opens it via `streamDeck.system.openUrl`.
 */
export class SandboxInvoiceAction extends SingletonAction<SandboxInvoiceSettings> {
  override readonly manifestId = ACTION_UUIDS.SANDBOX_INVOICE;

  readonly #runtime: PluginRuntime;
  readonly #contexts = new Map<string, TrackedSandboxContext>();

  constructor(runtime: PluginRuntime = createDefaultRuntime()) {
    super();
    this.#runtime = runtime;
  }

  override async onWillAppear(ev: WillAppearEvent<SandboxInvoiceSettings>): Promise<void> {
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.resetTimer) {
      this.#runtime.clearTimeoutFn(existing.resetTimer);
    }
    const tracked: TrackedSandboxContext = {
      action: ev.action as unknown as KeyActionTarget,
      settings: { ...ev.payload.settings },
      inFlight: false,
      pendingIdleRender: false,
    };
    this.#contexts.set(ev.action.id, tracked);
    await this.#renderIdleTitle(ev.action.id);
  }

  override onWillDisappear(ev: WillDisappearEvent<SandboxInvoiceSettings>): void {
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.resetTimer) {
      this.#runtime.clearTimeoutFn(existing.resetTimer);
    }
    this.#contexts.delete(ev.action.id);
  }

  override async onDidReceiveSettings(
    ev: DidReceiveSettingsEvent<SandboxInvoiceSettings>,
  ): Promise<void> {
    const existing = this.#contexts.get(ev.action.id);
    if (existing) {
      if (existing.resetTimer) {
        this.#runtime.clearTimeoutFn(existing.resetTimer);
        existing.resetTimer = undefined;
      }
      existing.settings = { ...ev.payload.settings };
      if (existing.inFlight) {
        existing.pendingIdleRender = true;
        return;
      }
    } else {
      this.#contexts.set(ev.action.id, {
        action: ev.action as unknown as KeyActionTarget,
        settings: { ...ev.payload.settings },
        inFlight: false,
        pendingIdleRender: false,
      });
    }
    await this.#renderIdleTitle(ev.action.id);
  }

  override async onKeyDown(ev: KeyDownEvent<SandboxInvoiceSettings>): Promise<void> {
    const contextId = ev.action.id;
    let tracked = this.#contexts.get(contextId);
    if (!tracked) {
      tracked = {
        action: ev.action as unknown as KeyActionTarget,
        settings: { ...ev.payload.settings },
        inFlight: false,
        pendingIdleRender: false,
      };
      this.#contexts.set(contextId, tracked);
    } else {
      tracked.settings = { ...ev.payload.settings };
    }
    if (tracked.inFlight) return;
    tracked.inFlight = true;
    tracked.pendingIdleRender = false;
    tracked.pendingGlobalSettings = undefined;

    if (tracked.resetTimer) {
      this.#runtime.clearTimeoutFn(tracked.resetTimer);
      tracked.resetTimer = undefined;
    }

    let secrets: string[] = [];
    try {
      const globalSettings = await this.#runtime.getGlobalSettings();
      if (this.#contexts.get(contextId) !== tracked) return;

      const paymentKey = globalSettings.paymentApiKey?.trim() ?? "";
      const paymentSecret = globalSettings.paymentApiSecret?.trim() ?? "";

      if (paymentKey === "" || paymentSecret === "") {
        await tracked.action.setTitle("Sandbox\nSetup");
        if (this.#contexts.get(contextId) !== tracked) return;
        await tracked.action.showAlert();
        return;
      }

      secrets = [paymentKey, paymentSecret];

      // Fail-closed Sandbox lock: strictly refuse pk_live_* and non-payment keys BEFORE any HTTP call.
      let parsedKey;
      try {
        parsedKey = validateApiKey(paymentKey, { allowPayment: true, allowPayout: false });
      } catch {
        await tracked.action.setTitle("Sandbox\nKEY ERR");
        if (this.#contexts.get(contextId) !== tracked) return;
        this.#runtime.logger.warn(
          "sandbox-invoice: refused non-payment API key; pk_test_* required.",
        );
        await tracked.action.showAlert();
        return;
      }

      if (parsedKey.env !== "test") {
        await tracked.action.setTitle("Sandbox\nLIVE BLK");
        if (this.#contexts.get(contextId) !== tracked) return;
        this.#runtime.logger.warn(
          "sandbox-invoice: refused live Payment key (pk_live_*); Sandbox pk_test_* key is strictly required.",
        );
        await tracked.action.showAlert();
        return;
      }

      try {
        validateApiSecret(paymentSecret, "test");
      } catch {
        await tracked.action.setTitle("Sandbox\nKEY ERR");
        if (this.#contexts.get(contextId) !== tracked) return;
        this.#runtime.logger.warn(
          "sandbox-invoice: invalid Sandbox secret; sk_test_* required.",
        );
        await tracked.action.showAlert();
        return;
      }

      const projectId =
        tracked.settings.projectId?.trim() || globalSettings.defaultProjectId?.trim() || "";
      if (projectId === "") {
        await tracked.action.setTitle("Sandbox\nNo Prj");
        if (this.#contexts.get(contextId) !== tracked) return;
        await tracked.action.showAlert();
        return;
      }

      const amount = tracked.settings.amount?.trim() || DEFAULT_SANDBOX_AMOUNT;
      const currency = (tracked.settings.currency?.trim() || DEFAULT_SANDBOX_CURRENCY).toUpperCase();
      const network = tracked.settings.network?.trim() || undefined;
      const title = tracked.settings.title?.trim() || undefined;
      const externalOrderId = buildSandboxOrderId(
        tracked.settings.orderPrefix,
        Math.floor(this.#runtime.now() / 1_000),
        this.#runtime.randomHex(4),
      );

      await tracked.action.setTitle("Sandbox\n...");
      if (this.#contexts.get(contextId) !== tracked) return;

      const client = this.#runtime.createClient({
        apiKey: paymentKey,
        apiSecret: paymentSecret,
      });

      const invoice = await client.createInvoice({
        projectId,
        amount,
        currency,
        network,
        externalOrderId,
        title,
      });
      if (this.#contexts.get(contextId) !== tracked) return;

      if (!isSafePaymosCheckoutUrl(invoice.payment_url)) {
        await tracked.action.setTitle("Sandbox\nURL ERR");
        if (this.#contexts.get(contextId) !== tracked) return;
        this.#runtime.logger.warn(
          "sandbox-invoice: refused opening non-allowlisted payment_url.",
        );
        await tracked.action.showAlert();
        return;
      }

      await this.#runtime.openUrl(invoice.payment_url);
      if (this.#contexts.get(contextId) !== tracked) return;

      await tracked.action.setTitle("Sandbox\nOpened");
      if (this.#contexts.get(contextId) !== tracked) return;
      if (tracked.action.showOk) {
        await tracked.action.showOk();
        if (this.#contexts.get(contextId) !== tracked) return;
      }

      tracked.resetTimer = this.#runtime.setTimeoutFn(() => {
        tracked.resetTimer = undefined;
        if (this.#contexts.get(contextId) !== tracked || tracked.inFlight) return;
        void this.#renderIdleTitle(contextId);
      }, RESET_LABEL_DELAY_MS);
    } catch (err) {
      if (this.#contexts.get(contextId) !== tracked) return;
      const badge = toSafeKeyErrorBadge(err);
      await tracked.action.setTitle(`Sandbox\n${badge}`);
      if (this.#contexts.get(contextId) !== tracked) return;
      this.#runtime.logger.warn(formatRedactedLogError("sandbox-invoice", err, secrets));
      await tracked.action.showAlert();
    } finally {
      tracked.inFlight = false;
      if (
        this.#contexts.get(contextId) === tracked &&
        tracked.pendingIdleRender &&
        tracked.resetTimer === undefined
      ) {
        const nextGlobal = tracked.pendingGlobalSettings;
        tracked.pendingIdleRender = false;
        tracked.pendingGlobalSettings = undefined;
        await this.#renderIdleTitle(contextId, nextGlobal);
      }
    }
  }

  async refreshAll(globalSettings?: PaymosGlobalSettings): Promise<void> {
    const resolved = globalSettings ?? (await this.#runtime.getGlobalSettings());
    const ids = [...this.#contexts.keys()];
    await Promise.all(ids.map((id) => this.#renderIdleTitle(id, resolved)));
  }

  dispose(): void {
    for (const ctx of this.#contexts.values()) {
      if (ctx.resetTimer) {
        this.#runtime.clearTimeoutFn(ctx.resetTimer);
      }
    }
    this.#contexts.clear();
  }

  async #renderIdleTitle(
    contextId: string,
    globalSettings?: PaymosGlobalSettings,
  ): Promise<void> {
    const tracked = this.#contexts.get(contextId);
    if (!tracked) return;
    if (tracked.resetTimer) {
      this.#runtime.clearTimeoutFn(tracked.resetTimer);
      tracked.resetTimer = undefined;
    }
    if (tracked.inFlight) {
      tracked.pendingIdleRender = true;
      if (globalSettings !== undefined) {
        tracked.pendingGlobalSettings = globalSettings;
      }
      return;
    }
    const resolved = globalSettings ?? (await this.#runtime.getGlobalSettings());
    if (this.#contexts.get(contextId) !== tracked || tracked.inFlight) return;
    tracked.pendingIdleRender = false;
    tracked.pendingGlobalSettings = undefined;
    await tracked.action.setTitle(formatSandboxIdleTitle(tracked.settings, resolved));
  }
}
