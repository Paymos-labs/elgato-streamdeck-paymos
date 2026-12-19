import {
  SingletonAction,
  type DidReceiveSettingsEvent,
  type KeyDownEvent,
  type WillAppearEvent,
  type WillDisappearEvent,
} from "@elgato/streamdeck";
import { formatRedactedLogError, toSafeKeyErrorBadge } from "../paymos/errors.js";
import { validateApiKey } from "../paymos/security.js";
import {
  ACTION_UUIDS,
  clampPollIntervalSeconds,
  formatCompactBalance,
  normalizeBalanceAsset,
  type BalanceTickerSettings,
  type PaymosGlobalSettings,
} from "../settings.js";
import {
  createDefaultRuntime,
  type KeyActionTarget,
  type PluginRuntime,
} from "../runtime.js";

interface TrackedBalanceContext {
  action: KeyActionTarget;
  settings: BalanceTickerSettings;
  pollIntervalSeconds: number;
  timer?: ReturnType<typeof setInterval>;
  inFlight: boolean;
  pendingRefresh: boolean;
  pendingUserInitiated: boolean;
  pendingGlobalSettings?: PaymosGlobalSettings;
}

/**
 * Stream Deck Action: **Merchant Balance Ticker** (`io.paymos.monitor.balance`).
 * Strictly requires a Payout API key (`rk_live_*` or `rk_test_*`), calls signed
 * `GET /v1/balances`, and renders the selected asset (`USDT`, `USDC`, `USD1`, `DAI`, or `XAUT`).
 */
export class BalanceTickerAction extends SingletonAction<BalanceTickerSettings> {
  override readonly manifestId = ACTION_UUIDS.BALANCE;

  readonly #runtime: PluginRuntime;
  readonly #contexts = new Map<string, TrackedBalanceContext>();

  constructor(runtime: PluginRuntime = createDefaultRuntime()) {
    super();
    this.#runtime = runtime;
  }

  override async onWillAppear(ev: WillAppearEvent<BalanceTickerSettings>): Promise<void> {
    const pollIntervalSeconds = clampPollIntervalSeconds(ev.payload.settings.pollIntervalSeconds);
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.timer) {
      this.#runtime.clearIntervalFn(existing.timer);
    }
    const tracked: TrackedBalanceContext = {
      action: ev.action as unknown as KeyActionTarget,
      settings: { ...ev.payload.settings },
      pollIntervalSeconds,
      inFlight: false,
      pendingRefresh: false,
      pendingUserInitiated: false,
    };
    this.#contexts.set(ev.action.id, tracked);
    this.#schedulePolling(ev.action.id, tracked);
    await this.#refreshContext(ev.action.id, { userInitiated: false });
  }

  override onWillDisappear(ev: WillDisappearEvent<BalanceTickerSettings>): void {
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.timer) {
      this.#runtime.clearIntervalFn(existing.timer);
    }
    this.#contexts.delete(ev.action.id);
  }

  override async onDidReceiveSettings(
    ev: DidReceiveSettingsEvent<BalanceTickerSettings>,
  ): Promise<void> {
    const pollIntervalSeconds = clampPollIntervalSeconds(ev.payload.settings.pollIntervalSeconds);
    const existing = this.#contexts.get(ev.action.id);
    if (existing) {
      existing.settings = { ...ev.payload.settings };
      if (existing.pollIntervalSeconds !== pollIntervalSeconds) {
        existing.pollIntervalSeconds = pollIntervalSeconds;
        this.#schedulePolling(ev.action.id, existing);
      }
    } else {
      const tracked: TrackedBalanceContext = {
        action: ev.action as unknown as KeyActionTarget,
        settings: { ...ev.payload.settings },
        pollIntervalSeconds,
        inFlight: false,
        pendingRefresh: false,
        pendingUserInitiated: false,
      };
      this.#contexts.set(ev.action.id, tracked);
      this.#schedulePolling(ev.action.id, tracked);
    }
    await this.#refreshContext(ev.action.id, { userInitiated: false });
  }

  override async onKeyDown(ev: KeyDownEvent<BalanceTickerSettings>): Promise<void> {
    let tracked = this.#contexts.get(ev.action.id);
    if (!tracked) {
      const pollIntervalSeconds = clampPollIntervalSeconds(ev.payload.settings.pollIntervalSeconds);
      tracked = {
        action: ev.action as unknown as KeyActionTarget,
        settings: { ...ev.payload.settings },
        pollIntervalSeconds,
        inFlight: false,
        pendingRefresh: false,
        pendingUserInitiated: false,
      };
      this.#contexts.set(ev.action.id, tracked);
      this.#schedulePolling(ev.action.id, tracked);
    } else {
      tracked.settings = { ...ev.payload.settings };
    }
    await this.#refreshContext(ev.action.id, { userInitiated: true });
  }

  async refreshAll(globalSettings?: PaymosGlobalSettings): Promise<void> {
    const ids = [...this.#contexts.keys()];
    await Promise.all(
      ids.map((id) =>
        this.#refreshContext(id, { userInitiated: false, globalSettings }),
      ),
    );
  }

  dispose(): void {
    for (const ctx of this.#contexts.values()) {
      if (ctx.timer) {
        this.#runtime.clearIntervalFn(ctx.timer);
      }
    }
    this.#contexts.clear();
  }

  #schedulePolling(contextId: string, tracked: TrackedBalanceContext): void {
    if (tracked.timer) {
      this.#runtime.clearIntervalFn(tracked.timer);
    }
    const intervalMs = tracked.pollIntervalSeconds * 1_000;
    tracked.timer = this.#runtime.setIntervalFn(() => {
      void this.#refreshContext(contextId, { userInitiated: false });
    }, intervalMs);
  }

  async #refreshContext(
    contextId: string,
    options: { userInitiated: boolean; globalSettings?: PaymosGlobalSettings },
  ): Promise<void> {
    const tracked = this.#contexts.get(contextId);
    if (!tracked) return;
    if (tracked.inFlight) {
      tracked.pendingRefresh = true;
      tracked.pendingUserInitiated = tracked.pendingUserInitiated || options.userInitiated;
      if (options.globalSettings !== undefined) {
        tracked.pendingGlobalSettings = options.globalSettings;
      }
      return;
    }
    tracked.inFlight = true;

    const asset = normalizeBalanceAsset(tracked.settings.asset);
    let secrets: string[] = [];

    try {
      const globalSettings = options.globalSettings ?? (await this.#runtime.getGlobalSettings());
      if (this.#contexts.get(contextId) !== tracked) return;

      const payoutKey = globalSettings.payoutApiKey?.trim() ?? "";
      const payoutSecret = globalSettings.payoutApiSecret?.trim() ?? "";

      if (payoutKey === "" || payoutSecret === "") {
        await tracked.action.setTitle(`${asset}\nSetup`);
        if (this.#contexts.get(contextId) !== tracked) return;
        if (options.userInitiated) {
          await tracked.action.showAlert();
        }
        return;
      }

      secrets = [payoutKey, payoutSecret];

      // Fail-closed key-scope enforcement before constructing a request.
      try {
        validateApiKey(payoutKey, { allowPayment: false, allowPayout: true });
      } catch {
        await tracked.action.setTitle(`${asset}\nKEY ERR`);
        if (this.#contexts.get(contextId) !== tracked) return;
        this.#runtime.logger.warn(
          "balance-ticker: payout key must use rk_live_* or rk_test_* scope.",
        );
        if (options.userInitiated) {
          await tracked.action.showAlert();
        }
        return;
      }

      if (options.userInitiated) {
        await tracked.action.setTitle(`${asset}\n...`);
        if (this.#contexts.get(contextId) !== tracked) return;
      }

      const client = this.#runtime.createClient({
        apiKey: payoutKey,
        apiSecret: payoutSecret,
      });
      const balances = await client.getBalances();
      if (this.#contexts.get(contextId) !== tracked) return;

      const currentAsset = normalizeBalanceAsset(tracked.settings.asset);
      const match = balances.find((row) => row.currency.toUpperCase() === currentAsset);
      const formatted = formatCompactBalance(match?.available ?? "0", currentAsset);

      await tracked.action.setTitle(`${currentAsset}\n${formatted}`);
      if (this.#contexts.get(contextId) !== tracked) return;
      if (options.userInitiated && tracked.action.showOk) {
        await tracked.action.showOk();
      }
    } catch (err) {
      if (this.#contexts.get(contextId) !== tracked) return;
      const badge = toSafeKeyErrorBadge(err);
      await tracked.action.setTitle(`${asset}\n${badge}`);
      if (this.#contexts.get(contextId) !== tracked) return;
      this.#runtime.logger.warn(formatRedactedLogError("balance-ticker", err, secrets));
      if (options.userInitiated) {
        await tracked.action.showAlert();
      }
    } finally {
      tracked.inFlight = false;
      if (this.#contexts.get(contextId) === tracked && tracked.pendingRefresh) {
        const nextUserInitiated = tracked.pendingUserInitiated;
        const nextGlobal = tracked.pendingGlobalSettings;
        tracked.pendingRefresh = false;
        tracked.pendingUserInitiated = false;
        tracked.pendingGlobalSettings = undefined;
        await this.#refreshContext(contextId, {
          userInitiated: nextUserInitiated,
          globalSettings: nextGlobal,
        });
      }
    }
  }
}
