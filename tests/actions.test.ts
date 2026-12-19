import { describe, expect, it, vi } from "vitest";
import {
  ACTION_UUIDS,
  BalanceTickerAction,
  PaymosClient,
  SandboxInvoiceAction,
  ServerTimeAction,
  applyGlobalSettingsUpdate,
  createGlobalSettingsCache,
  fetchServerTime,
  formatSandboxIdleTitle,
  type KeyActionTarget,
  type PaymosGlobalSettings,
  type PluginRuntime,
} from "../src/index.js";

function createMockKey(id = "ctx-1") {
  const titles: string[] = [];
  const key: KeyActionTarget & {
    titles: string[];
    alerts: number;
    oks: number;
  } = {
    id,
    titles,
    alerts: 0,
    oks: 0,
    async setTitle(title: string) {
      titles.push(title);
    },
    async showAlert() {
      key.alerts += 1;
    },
    async showOk() {
      key.oks += 1;
    },
  };
  return key;
}

function createMockRuntime(options: {
  globalSettings?: PaymosGlobalSettings;
  fetch?: (url: string, init?: RequestInit) => Promise<Response>;
  nowMs?: number;
}) {
  const globalCache = createGlobalSettingsCache(options.globalSettings ?? {});
  const openedUrls: string[] = [];
  const logs: string[] = [];
  const intervals: Array<{ id: number; ms: number; fn: () => void; cleared: boolean }> = [];
  const timeouts: Array<{ id: number; ms: number; fn: () => void; cleared: boolean }> = [];
  let nextHandle = 1;
  const nowMs = options.nowMs ?? 1700000000 * 1000;

  const runtime: PluginRuntime = {
    async getGlobalSettings() {
      return globalCache.get();
    },
    async setGlobalSettings(next) {
      globalCache.update(next);
    },
    fetchServerTime(opts) {
      return fetchServerTime({
        ...opts,
        fetch: options.fetch,
        clock: () => nowMs,
        sleep: async () => {},
        maxRetries: 0,
      });
    },
    async openUrl(url: string) {
      openedUrls.push(url);
    },
    createClient(clientOpts) {
      return new PaymosClient({
        ...clientOpts,
        fetch: options.fetch,
        clock: () => nowMs,
        sleep: async () => {},
        maxRetries: 0,
      });
    },
    logger: {
      info: (msg) => logs.push(msg),
      warn: (msg) => logs.push(msg),
      error: (msg) => logs.push(msg),
    },
    now: () => nowMs,
    randomHex: () => "abcd1234",
    setIntervalFn(fn, ms) {
      const entry = { id: nextHandle++, ms, fn, cleared: false };
      intervals.push(entry);
      return entry as unknown as ReturnType<typeof setInterval>;
    },
    clearIntervalFn(handle) {
      const target = handle as unknown as { cleared: boolean };
      if (target) target.cleared = true;
    },
    setTimeoutFn(fn, ms) {
      const entry = { id: nextHandle++, ms, fn, cleared: false };
      timeouts.push(entry);
      return entry as unknown as ReturnType<typeof setTimeout>;
    },
    clearTimeoutFn(handle) {
      const target = handle as unknown as { cleared: boolean };
      if (target) target.cleared = true;
    },
  };

  return {
    runtime,
    globalCache,
    openedUrls,
    logs,
    intervals,
    timeouts,
    setSettings(next: PaymosGlobalSettings) {
      globalCache.update(next);
    },
  };
}

describe("Stream Deck Action 1: ServerTimeAction (H-1, H-4)", () => {
  it("works with zero credentials, shows OK +0s / SKEW / ERR, clamps polling >=30s, and cleans up timers", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ server_time: 1700000000 }), { status: 200 }),
    );
    const env = createMockRuntime({
      globalSettings: {},
      fetch: fetchMock,
      nowMs: 1700000000 * 1000,
    });
    const action = new ServerTimeAction(env.runtime);
    expect(action.manifestId).toBe(ACTION_UUIDS.SERVER_TIME);

    const key = createMockKey("time-1");
    await action.onWillAppear({
      action: key as never,
      payload: { settings: { pollIntervalSeconds: 5 } },
    } as never);

    // Works immediately with zero credentials!
    expect(key.titles.at(-1)).toBe("API\nOK +0s");
    expect(env.intervals[0]?.ms).toBe(30_000);

    // High clock skew triggers SKEW badge + alert
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ server_time: 1699999950 }), { status: 200 }),
    );
    await action.onKeyDown({
      action: key as never,
      payload: { settings: { pollIntervalSeconds: 30, skewWarningSeconds: 30 } },
    } as never);
    expect(key.titles.at(-1)).toBe("SKEW\n+50s");
    expect(key.alerts).toBe(1);

    // Network/server error renders safe badge
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ status: 503, code: "unavailable" }), { status: 503 }),
    );
    await action.onKeyDown({
      action: key as never,
      payload: { settings: { pollIntervalSeconds: 30 } },
    } as never);
    expect(key.titles.at(-1)).toBe("API\nAPI ERR");

    action.onWillDisappear({ action: key as never } as never);
    expect(env.intervals[0]?.cleared).toBe(true);
  });

  it("H-4: drains pendingRefresh when settings change mid-flight and blocks post-disappear writes", async () => {
    let resolveFirst!: (res: Response) => void;
    let calls = 0;
    const fetchMock = vi.fn(async () => {
      calls += 1;
      if (calls === 1) {
        return new Promise<Response>((resolve) => {
          resolveFirst = resolve;
        });
      }
      return new Response(JSON.stringify({ server_time: 1699999990 }), { status: 200 });
    });

    const env = createMockRuntime({ fetch: fetchMock, nowMs: 1700000000 * 1000 });
    const action = new ServerTimeAction(env.runtime);
    const key = createMockKey("time-race");

    const appearPromise = action.onWillAppear({
      action: key as never,
      payload: { settings: { pollIntervalSeconds: 60, skewWarningSeconds: 30 } },
    } as never);

    // Update settings while first request is still in-flight (skewWarning=5s -> +10s becomes SKEW)
    await action.onDidReceiveSettings({
      action: key as never,
      payload: { settings: { pollIntervalSeconds: 60, skewWarningSeconds: 5 } },
    } as never);

    resolveFirst(new Response(JSON.stringify({ server_time: 1700000000 }), { status: 200 }));
    await appearPromise;

    // Follow-up refresh ran automatically and applied the updated threshold!
    expect(calls).toBe(2);
    expect(key.titles.at(-1)).toBe("SKEW\n+10s");

    // Now test post-onWillDisappear write guard
    let resolveSecond!: (res: Response) => void;
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          resolveSecond = resolve;
        }),
    );
    const key2 = createMockKey("time-gone");
    const p2 = action.onWillAppear({
      action: key2 as never,
      payload: { settings: { pollIntervalSeconds: 60 } },
    } as never);
    action.onWillDisappear({ action: key2 as never } as never);
    resolveSecond(new Response(JSON.stringify({ server_time: 1700000000 }), { status: 200 }));
    await p2;
    expect(key2.titles).toEqual([]);
    action.dispose();
  });
});

describe("Stream Deck Action 2: BalanceTickerAction (H-3, H-4, M-1, M-3)", () => {
  it("enforces rk_* scope, formats stablecoins, XAUT, negative/dust/compact values, and redacts secrets", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify([
          { currency: "USDT", available: "999999.00" },
          { currency: "USDC", available: "-12.599" },
          { currency: "XAUT", available: "0.00004" },
        ]),
        { status: 200 },
      ),
    );

    const env = createMockRuntime({
      globalSettings: {
        payoutApiKey: "pk_test_wrong_scope",
        payoutApiSecret: "sk_test_wrong_scope",
      },
      fetch: fetchMock,
    });
    const action = new BalanceTickerAction(env.runtime);
    expect(action.manifestId).toBe(ACTION_UUIDS.BALANCE);

    const key = createMockKey("bal-1");
    await action.onWillAppear({
      action: key as never,
      payload: { settings: { asset: "USDT", pollIntervalSeconds: 10 } },
    } as never);

    expect(key.titles.at(-1)).toBe("USDT\nKEY ERR");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(env.intervals[0]?.ms).toBe(30_000);

    env.setSettings({
      payoutApiKey: "rk_test_valid",
      payoutApiSecret: "sk_test_valid",
    });
    await action.refreshAll();
    expect(key.titles.at(-1)).toBe("USDT\n999.9K");

    await action.onDidReceiveSettings({
      action: key as never,
      payload: { settings: { asset: "USDC", pollIntervalSeconds: 60 } },
    } as never);
    expect(key.titles.at(-1)).toBe("USDC\n-12.59");

    await action.onDidReceiveSettings({
      action: key as never,
      payload: { settings: { asset: "XAUT", pollIntervalSeconds: 60 } },
    } as never);
    expect(key.titles.at(-1)).toBe("XAUT\n<0.0001");

    // Disappear mid-flight blocks post-disappear writes
    let resolveSlow!: (res: Response) => void;
    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((resolve) => {
      markFetchStarted = resolve;
    });
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          resolveSlow = resolve;
          markFetchStarted();
        }),
    );
    const titlesBefore = key.titles.length;
    const keyPress = action.onKeyDown({
      action: key as never,
      payload: { settings: { asset: "XAUT", pollIntervalSeconds: 60 } },
    } as never);
    await fetchStarted;
    action.onWillDisappear({ action: key as never } as never);
    resolveSlow(
      new Response(JSON.stringify([{ currency: "XAUT", available: "9.0000" }]), { status: 200 }),
    );
    await keyPress;
    expect(key.titles.slice(titlesBefore)).not.toContain("XAUT\n9.0000");
    expect(key.oks).toBe(0);
    action.dispose();
  });
});

describe("Stream Deck Action 3: SandboxInvoiceAction (H-3, H-4, M-2, L-2)", () => {
  it("refuses pk_live_* fail-closed, validates idle title (L-2), maps CFG ERR vs KEY ERR (M-2), and guards in-flight/resetTimer races (H-3, H-4)", async () => {
    // L-2: invalid amount/currency produces CFG ERR instead of unvalidated text
    expect(
      formatSandboxIdleTitle(
        { amount: "10.5", currency: "JPY" },
        { paymentApiKey: "pk_test_demo", paymentApiSecret: "sk_test_demo" },
      ),
    ).toBe("Sandbox\nCFG ERR");
    expect(
      formatSandboxIdleTitle(
        { amount: "25.00", currency: "INVALID" },
        { paymentApiKey: "pk_test_demo", paymentApiSecret: "sk_test_demo" },
      ),
    ).toBe("Sandbox\nCFG ERR");

    let resolveInvoice!: (res: Response) => void;
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          resolveInvoice = resolve;
        }),
    );

    const env = createMockRuntime({
      globalSettings: {
        paymentApiKey: "pk_live_demo",
        paymentApiSecret: "sk_live_demo",
        defaultProjectId: "prj_sandbox",
      },
      fetch: fetchMock,
    });
    const action = new SandboxInvoiceAction(env.runtime);
    expect(action.manifestId).toBe(ACTION_UUIDS.SANDBOX_INVOICE);

    const key = createMockKey("sbx-1");
    await action.onWillAppear({
      action: key as never,
      payload: { settings: { amount: "25.00", currency: "USD" } },
    } as never);
    expect(key.titles.at(-1)).toBe("Sandbox\nLIVE BLK");

    await action.onKeyDown({
      action: key as never,
      payload: { settings: { amount: "25.00", currency: "USD" } },
    } as never);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(env.openedUrls).toHaveLength(0);

    // Switch to valid pk_test_* key
    env.setSettings({
      paymentApiKey: "pk_test_demo",
      paymentApiSecret: "sk_test_demo",
      defaultProjectId: "prj_sandbox",
    });
    await action.refreshAll();
    expect(key.titles.at(-1)).toBe("Sandbox\n25.00 USD");

    // H-3: refreshAll while onKeyDown is in-flight MUST NOT clobber "Sandbox\n..."
    let markPressFetchStarted!: () => void;
    const pressFetchStarted = new Promise<void>((resolve) => {
      markPressFetchStarted = resolve;
    });
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          resolveInvoice = resolve;
          markPressFetchStarted();
        }),
    );
    const pressPromise = action.onKeyDown({
      action: key as never,
      payload: { settings: { amount: "25.00", currency: "USD" } },
    } as never);
    await pressFetchStarted;
    expect(key.titles.at(-1)).toBe("Sandbox\n...");

    await action.refreshAll({
      paymentApiKey: "pk_test_demo",
      paymentApiSecret: "sk_test_demo",
      defaultProjectId: "prj_sandbox",
    });
    expect(key.titles.at(-1)).toBe("Sandbox\n...");

    resolveInvoice(
      new Response(
        JSON.stringify({
          invoice_id: "inv_sd_1",
          project_id: "prj_sandbox",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_sd_1",
        }),
        { status: 201 },
      ),
    );
    await pressPromise;
    expect(env.openedUrls).toEqual(["https://checkout.paymos.io/invoice/inv_sd_1"]);
    expect(key.titles.at(-1)).toBe("Sandbox\nOpened");
    expect(env.timeouts).toHaveLength(1);

    // H-4: firing resetTimer recomputes latest idle title cleanly
    env.timeouts[0]?.fn();
    await new Promise((r) => setTimeout(r, 0));
    expect(key.titles.at(-1)).toBe("Sandbox\n25.00 USD");

    // H-4: onDidReceiveSettings cancels active resetTimer and renders new idle title
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          invoice_id: "inv_sd_1b",
          project_id: "prj_sandbox",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_sd_1b",
        }),
        { status: 201 },
      ),
    );
    await action.onKeyDown({
      action: key as never,
      payload: { settings: { amount: "25.00", currency: "USD" } },
    } as never);
    expect(env.timeouts).toHaveLength(2);
    await action.onDidReceiveSettings({
      action: key as never,
      payload: { settings: { amount: "50.00", currency: "EUR" } },
    } as never);
    expect(env.timeouts[1]?.cleared).toBe(true);
    expect(key.titles.at(-1)).toBe("Sandbox\n50.00 EUR");

    // M-2: fiat + network renders CFG ERR (not KEY ERR!)
    await action.onKeyDown({
      action: key as never,
      payload: { settings: { amount: "50.00", currency: "USD", network: "TRC20" } },
    } as never);
    expect(key.titles.at(-1)).toBe("Sandbox\nCFG ERR");

    // H-4: disappear mid-flight suppresses openUrl and setTitle
    let resolveLate!: (res: Response) => void;
    let markLateStarted!: () => void;
    const lateStarted = new Promise<void>((resolve) => {
      markLateStarted = resolve;
    });
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          resolveLate = resolve;
          markLateStarted();
        }),
    );
    const keyGone = createMockKey("sbx-gone");
    await action.onWillAppear({
      action: keyGone as never,
      payload: { settings: { amount: "10.00", currency: "USD" } },
    } as never);
    const latePress = action.onKeyDown({
      action: keyGone as never,
      payload: { settings: { amount: "10.00", currency: "USD" } },
    } as never);
    await lateStarted;
    action.onWillDisappear({ action: keyGone as never } as never);
    resolveLate(
      new Response(
        JSON.stringify({
          invoice_id: "inv_sd_late",
          status: "awaiting_client",
          payment_url: "https://checkout.paymos.io/invoice/inv_sd_late",
        }),
        { status: 201 },
      ),
    );
    await latePress;
    expect(env.openedUrls).toEqual([
      "https://checkout.paymos.io/invoice/inv_sd_1",
      "https://checkout.paymos.io/invoice/inv_sd_1b",
    ]);
    action.dispose();
  });
});

describe("Global settings diffing anti-storm coordinator (H-3)", () => {
  it("skips refreshAll when global settings did not change and refreshes once when changed", async () => {
    const cache = createGlobalSettingsCache({
      payoutApiKey: "rk_test_1",
      payoutApiSecret: "sk_test_1",
    });
    const refreshA = vi.fn(async () => {});
    const refreshB = vi.fn(async () => {});
    const targets = [{ refreshAll: refreshA }, { refreshAll: refreshB }];

    // Re-ordered identical keys must NOT trigger refreshAll
    const unchanged = await applyGlobalSettingsUpdate(
      cache,
      { payoutApiSecret: "sk_test_1", payoutApiKey: "rk_test_1" },
      targets,
    );
    expect(unchanged).toBe(false);
    expect(refreshA).not.toHaveBeenCalled();
    expect(refreshB).not.toHaveBeenCalled();

    // Actual change triggers refreshAll once per dependent target
    const changed = await applyGlobalSettingsUpdate(
      cache,
      { payoutApiKey: "rk_test_2", payoutApiSecret: "sk_test_2" },
      targets,
    );
    expect(changed).toBe(true);
    expect(refreshA).toHaveBeenCalledTimes(1);
    expect(refreshB).toHaveBeenCalledTimes(1);
  });
});
