import { randomBytes } from "node:crypto";
import streamDeck from "@elgato/streamdeck";
import {
  PaymosClient,
  fetchServerTime,
  type FetchServerTimeOptions,
  type PaymosClientOptions,
  type ServerTimeResult,
} from "./paymos/client.js";
import {
  canonicalGlobalSettingsJson,
  cloneGlobalSettings,
  type PaymosGlobalSettings,
} from "./settings.js";

export interface PluginLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export interface KeyActionTarget {
  readonly id: string;
  setTitle(title: string): Promise<void>;
  showAlert(): Promise<void>;
  showOk?(): Promise<void>;
}

export interface GlobalSettingsCache {
  get(): PaymosGlobalSettings;
  update(next: PaymosGlobalSettings | undefined): boolean;
}

export function createGlobalSettingsCache(
  initial: PaymosGlobalSettings = {},
): GlobalSettingsCache {
  let cached = cloneGlobalSettings(initial);
  let lastCanonical = canonicalGlobalSettingsJson(cached);

  return {
    get(): PaymosGlobalSettings {
      return cloneGlobalSettings(cached);
    },
    update(next: PaymosGlobalSettings | undefined): boolean {
      const cloned = cloneGlobalSettings(next);
      const nextCanonical = canonicalGlobalSettingsJson(cloned);
      if (nextCanonical === lastCanonical) {
        return false;
      }
      cached = cloned;
      lastCanonical = nextCanonical;
      return true;
    },
  };
}

/**
 * Applies incoming global settings to the cache and notifies dependent actions ONLY
 * when the canonical JSON representation actually changed (preventing polling storms).
 */
export async function applyGlobalSettingsUpdate(
  cache: GlobalSettingsCache,
  incoming: PaymosGlobalSettings | undefined,
  targets: readonly { refreshAll(settings?: PaymosGlobalSettings): Promise<void> }[],
): Promise<boolean> {
  if (!cache.update(incoming)) {
    return false;
  }
  const latest = cache.get();
  await Promise.all(targets.map((target) => target.refreshAll(latest)));
  return true;
}

export interface PluginRuntime {
  getGlobalSettings(): Promise<PaymosGlobalSettings>;
  setGlobalSettings(settings: PaymosGlobalSettings): Promise<void>;
  fetchServerTime(options?: FetchServerTimeOptions): Promise<ServerTimeResult>;
  openUrl(url: string): Promise<void>;
  createClient(options: PaymosClientOptions): PaymosClient;
  readonly logger: PluginLogger;
  now(): number;
  randomHex(byteLength: number): string;
  setIntervalFn(fn: () => void, ms: number): ReturnType<typeof setInterval>;
  clearIntervalFn(handle: ReturnType<typeof setInterval>): void;
  setTimeoutFn(fn: () => void, ms: number): ReturnType<typeof setTimeout>;
  clearTimeoutFn(handle: ReturnType<typeof setTimeout>): void;
}

export function createDefaultRuntime(
  globalCache: GlobalSettingsCache = createGlobalSettingsCache(),
): PluginRuntime {
  return {
    getGlobalSettings: async () => globalCache.get(),
    setGlobalSettings: async (settings) => {
      globalCache.update(settings);
      await streamDeck.settings.setGlobalSettings(settings);
    },
    fetchServerTime: (options) => fetchServerTime(options),
    openUrl: (url) => streamDeck.system.openUrl(url),
    createClient: (options) => new PaymosClient(options),
    logger: {
      info: (msg) => streamDeck.logger.info(msg),
      warn: (msg) => streamDeck.logger.warn(msg),
      error: (msg) => streamDeck.logger.error(msg),
    },
    now: () => Date.now(),
    randomHex: (byteLength) => randomBytes(byteLength).toString("hex"),
    setIntervalFn: (fn, ms) => setInterval(fn, ms),
    clearIntervalFn: (handle) => clearInterval(handle),
    setTimeoutFn: (fn, ms) => setTimeout(fn, ms),
    clearTimeoutFn: (handle) => clearTimeout(handle),
  };
}
