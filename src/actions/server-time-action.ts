import {
  SingletonAction,
  type DidReceiveSettingsEvent,
  type KeyDownEvent,
  type WillAppearEvent,
  type WillDisappearEvent,
} from "@elgato/streamdeck";
import { formatRedactedLogError, toSafeKeyErrorBadge } from "../paymos/errors.js";
import {
  ACTION_UUIDS,
  clampPollIntervalSeconds,
  clampSkewWarningSeconds,
  formatSignedSkew,
  type ServerTimeSettings,
} from "../settings.js";
import {
  createDefaultRuntime,
  type KeyActionTarget,
  type PluginRuntime,
} from "../runtime.js";

interface TrackedContext {
  action: KeyActionTarget;
  settings: ServerTimeSettings;
  pollIntervalSeconds: number;
  timer?: ReturnType<typeof setInterval>;
  inFlight: boolean;
  pendingRefresh: boolean;
  pendingUserInitiated: boolean;
}

/**
 * Stream Deck Action: **API Health & Clock Skew** (`io.paymos.monitor.server-time`).
 * Probes anonymous `GET /v1/time` on `https://api.paymos.io` (zero credentials required)
 * and renders compact reachability and clock skew (`OK +0s` / `SKEW` / `ERR`) on the key face.
 */
export class ServerTimeAction extends SingletonAction<ServerTimeSettings> {
  override readonly manifestId = ACTION_UUIDS.SERVER_TIME;

  readonly #runtime: PluginRuntime;
  readonly #contexts = new Map<string, TrackedContext>();

  constructor(runtime: PluginRuntime = createDefaultRuntime()) {
    super();
    this.#runtime = runtime;
  }

  override async onWillAppear(ev: WillAppearEvent<ServerTimeSettings>): Promise<void> {
    const pollIntervalSeconds = clampPollIntervalSeconds(ev.payload.settings.pollIntervalSeconds);
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.timer) {
      this.#runtime.clearIntervalFn(existing.timer);
    }

    const tracked: TrackedContext = {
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

  override onWillDisappear(ev: WillDisappearEvent<ServerTimeSettings>): void {
    const existing = this.#contexts.get(ev.action.id);
    if (existing?.timer) {
      this.#runtime.clearIntervalFn(existing.timer);
    }
    this.#contexts.delete(ev.action.id);
  }

  override async onDidReceiveSettings(
    ev: DidReceiveSettingsEvent<ServerTimeSettings>,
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
      const tracked: TrackedContext = {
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

  override async onKeyDown(ev: KeyDownEvent<ServerTimeSettings>): Promise<void> {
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

  dispose(): void {
    for (const ctx of this.#contexts.values()) {
      if (ctx.timer) {
        this.#runtime.clearIntervalFn(ctx.timer);
      }
    }
    this.#contexts.clear();
  }

  #schedulePolling(contextId: string, tracked: TrackedContext): void {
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
    options: { userInitiated: boolean },
  ): Promise<void> {
    const tracked = this.#contexts.get(contextId);
    if (!tracked) return;
    if (tracked.inFlight) {
      tracked.pendingRefresh = true;
      tracked.pendingUserInitiated = tracked.pendingUserInitiated || options.userInitiated;
      return;
    }
    tracked.inFlight = true;

    try {
      if (options.userInitiated) {
        await tracked.action.setTitle("API\n...");
        if (this.#contexts.get(contextId) !== tracked) return;
      }

      const result = await this.#runtime.fetchServerTime();
      if (this.#contexts.get(contextId) !== tracked) return;

      const threshold = clampSkewWarningSeconds(tracked.settings.skewWarningSeconds);
      const formattedSkew = formatSignedSkew(result.skewSeconds);

      if (Math.abs(result.skewSeconds) > threshold) {
        await tracked.action.setTitle(`SKEW\n${formattedSkew}`);
        if (this.#contexts.get(contextId) !== tracked) return;
        if (options.userInitiated) {
          await tracked.action.showAlert();
        }
      } else {
        await tracked.action.setTitle(`API\nOK ${formattedSkew}`);
        if (this.#contexts.get(contextId) !== tracked) return;
        if (options.userInitiated && tracked.action.showOk) {
          await tracked.action.showOk();
        }
      }
    } catch (err) {
      if (this.#contexts.get(contextId) !== tracked) return;
      const badge = toSafeKeyErrorBadge(err);
      await tracked.action.setTitle(`API\n${badge}`);
      if (this.#contexts.get(contextId) !== tracked) return;
      this.#runtime.logger.warn(formatRedactedLogError("server-time", err));
      if (options.userInitiated) {
        await tracked.action.showAlert();
      }
    } finally {
      tracked.inFlight = false;
      if (this.#contexts.get(contextId) === tracked && tracked.pendingRefresh) {
        const nextUserInitiated = tracked.pendingUserInitiated;
        tracked.pendingRefresh = false;
        tracked.pendingUserInitiated = false;
        await this.#refreshContext(contextId, { userInitiated: nextUserInitiated });
      }
    }
  }
}
