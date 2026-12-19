import { readFileSync } from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const inspectorJsPath = path.join(
  __dirname,
  "..",
  "io.paymos.monitor.sdPlugin",
  "ui",
  "inspector.js",
);
const inspectorJsSource = readFileSync(inspectorJsPath, "utf8");

interface FakeElement {
  id: string;
  tagName: string;
  value: string;
  textContent: string;
  disabled: boolean;
  children: FakeElement[];
  readonly firstChild: FakeElement | null;
  attributes: Map<string, string>;
  listeners: Map<string, Array<() => void>>;
  getAttribute(name: string): string | null;
  setAttribute(name: string, val: string): void;
  removeAttribute(name: string): void;
  addEventListener(type: string, fn: () => void): void;
  click(): void;
  change(): void;
  appendChild(child: FakeElement): FakeElement;
  removeChild(child: FakeElement): FakeElement;
}

function makeElement(tagName: string, id = "", initialValue = "", disabled = false): FakeElement {
  const el: FakeElement = {
    id,
    tagName,
    value: initialValue,
    textContent: "",
    disabled,
    children: [],
    get firstChild() {
      return el.children[0] ?? null;
    },
    attributes: new Map(),
    listeners: new Map(),
    getAttribute(name) {
      return el.attributes.get(name) ?? null;
    },
    setAttribute(name, val) {
      el.attributes.set(name, val);
    },
    removeAttribute(name) {
      el.attributes.delete(name);
    },
    addEventListener(type, fn) {
      const list = el.listeners.get(type) ?? [];
      list.push(fn);
      el.listeners.set(type, list);
    },
    click() {
      for (const fn of el.listeners.get("click") ?? []) fn();
    },
    change() {
      for (const fn of el.listeners.get("change") ?? []) fn();
    },
    appendChild(child) {
      el.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = el.children.indexOf(child);
      if (idx !== -1) el.children.splice(idx, 1);
      return child;
    },
  };
  return el;
}

function mountInspector(actionKind: "server-time" | "balance" | "sandbox-invoice") {
  const elements = new Map<string, FakeElement>();
  const register = (el: FakeElement) => {
    elements.set(el.id, el);
    return el;
  };

  const body = makeElement("body");
  body.setAttribute("data-action", actionKind);

  register(makeElement("div", "status-message"));
  register(makeElement("button", "save-action-btn", "", true));

  if (actionKind === "server-time") {
    register(makeElement("input", "poll-interval", "60"));
    register(makeElement("input", "skew-warning", "30"));
  } else if (actionKind === "balance") {
    register(makeElement("input", "payout-api-key", ""));
    register(makeElement("input", "payout-api-secret", ""));
    register(makeElement("button", "save-global-btn", "", true));
    register(makeElement("select", "balance-asset", "USDT"));
    register(makeElement("input", "poll-interval", "60"));
  } else if (actionKind === "sandbox-invoice") {
    register(makeElement("input", "payment-api-key", ""));
    register(makeElement("input", "payment-api-secret", ""));
    register(makeElement("input", "default-project-id", ""));
    register(makeElement("button", "save-global-btn", "", true));
    register(makeElement("input", "invoice-project-id", ""));
    register(makeElement("input", "invoice-amount", "25.00"));
    register(makeElement("select", "invoice-currency", "USD"));
    register(makeElement("select", "invoice-network", "", true));
    register(makeElement("input", "invoice-order-prefix", "sd-sandbox"));
    register(makeElement("input", "invoice-title", ""));
  }

  const sentMessages: Array<Record<string, unknown>> = [];
  let activeSocket: {
    readyState: number;
    onopen: (() => void) | null;
    onclose: (() => void) | null;
    onerror: (() => void) | null;
    onmessage: ((evt: { data: string }) => void) | null;
    send: (raw: string) => void;
  } | null = null;

  class FakeWebSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSED = 3;
    readyState = FakeWebSocket.CONNECTING;
    onopen: (() => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;
    onmessage: ((evt: { data: string }) => void) | null = null;
    constructor(_url: string) {
      activeSocket = this;
    }
    send(raw: string) {
      sentMessages.push(JSON.parse(raw) as Record<string, unknown>);
    }
  }

  const sandboxWindow: Record<string, unknown> = {};
  const sandboxDocument = {
    readyState: "complete",
    body,
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => makeElement(tag),
    querySelectorAll: () => [],
    addEventListener: () => {},
  };

  vm.runInNewContext(inspectorJsSource, {
    window: sandboxWindow,
    document: sandboxDocument,
    WebSocket: FakeWebSocket,
  });

  const connect = sandboxWindow["connectElgatoStreamDeckSocket"] as (
    port: string,
    uuid: string,
    event: string,
    info: string,
    actionInfo: string,
  ) => void;

  return {
    elements,
    sentMessages,
    connect,
    openSocket() {
      if (!activeSocket) throw new Error("No WebSocket created");
      activeSocket.readyState = FakeWebSocket.OPEN;
      activeSocket.onopen?.();
    },
    closeSocket() {
      if (!activeSocket) throw new Error("No WebSocket created");
      activeSocket.readyState = FakeWebSocket.CLOSED;
      activeSocket.onclose?.();
    },
    emitMessage(payload: Record<string, unknown>) {
      if (!activeSocket) throw new Error("No WebSocket created");
      activeSocket.onmessage?.({ data: JSON.stringify(payload) });
    },
  };
}

describe("Property Inspector UI hardening (H-5, M-2)", () => {
  it("H-5: disables saves before hydration, prevents sibling credential wipe, blocks disconnected sends, and rejects pk_live_* fail-closed", () => {
    const ui = mountInspector("sandbox-invoice");
    const saveGlobalBtn = ui.elements.get("save-global-btn")!;
    const status = ui.elements.get("status-message")!;
    const payKey = ui.elements.get("payment-api-key")!;
    const paySec = ui.elements.get("payment-api-secret")!;

    expect(saveGlobalBtn.disabled).toBe(true);

    ui.connect("28196", "pi-uuid-1", "registerPropertyInspector", "{}", "{}");
    ui.openSocket();

    // Socket is open, but global settings have NOT hydrated yet -> save MUST stay blocked!
    expect(saveGlobalBtn.disabled).toBe(true);
    payKey.value = "pk_test_demo";
    paySec.value = "sk_test_demo";
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    expect(ui.sentMessages.filter((m) => m["event"] === "setGlobalSettings")).toHaveLength(0);

    // Hydrate with sibling payout credentials present
    ui.emitMessage({
      event: "didReceiveGlobalSettings",
      payload: {
        settings: {
          payoutApiKey: "rk_live_existing",
          payoutApiSecret: "sk_live_existing",
        },
      },
    });
    expect(saveGlobalBtn.disabled).toBe(false);

    // Reject pk_live_* fail-closed with err (never ok, never sends)
    payKey.value = "pk_live_blocked";
    paySec.value = "sk_live_blocked";
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    expect(ui.sentMessages.filter((m) => m["event"] === "setGlobalSettings")).toHaveLength(0);

    // Reject env mismatch (pk_test_* + sk_live_*)
    payKey.value = "pk_test_demo";
    paySec.value = "sk_live_demo";
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    expect(ui.sentMessages.filter((m) => m["event"] === "setGlobalSettings")).toHaveLength(0);

    // Reject malformed empty suffix / whitespace
    payKey.value = "pk_test_";
    paySec.value = "sk_test_demo";
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");

    // Valid Sandbox pair saves AND preserves sibling payoutApiKey/payoutApiSecret!
    payKey.value = "pk_test_valid";
    paySec.value = "sk_test_valid";
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("ok");
    const saves = ui.sentMessages.filter((m) => m["event"] === "setGlobalSettings");
    expect(saves).toHaveLength(1);
    expect(saves[0]?.["payload"]).toMatchObject({
      payoutApiKey: "rk_live_existing",
      payoutApiSecret: "sk_live_existing",
      paymentApiKey: "pk_test_valid",
      paymentApiSecret: "sk_test_valid",
    });

    // Closing socket disables save and fails closed without faking green status
    ui.closeSocket();
    expect(saveGlobalBtn.disabled).toBe(true);
    saveGlobalBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
  });

  it("M-2: enforces per-currency max decimals and dynamically filters deposit networks per selected crypto asset", () => {
    const ui = mountInspector("sandbox-invoice");
    ui.connect("28196", "pi-uuid-2", "registerPropertyInspector", "{}", "{}");
    ui.openSocket();
    ui.emitMessage({ event: "didReceiveSettings", payload: { settings: {} } });

    const currency = ui.elements.get("invoice-currency")!;
    const amount = ui.elements.get("invoice-amount")!;
    const network = ui.elements.get("invoice-network")!;
    const saveActionBtn = ui.elements.get("save-action-btn")!;
    const status = ui.elements.get("status-message")!;

    // Fiat USD disables network dropdown
    expect(network.disabled).toBe(true);
    expect(network.children.map((o) => o.value)).toEqual([""]);

    // Switching to DAI populates only Hosted Checkout + ERC20
    currency.value = "DAI";
    currency.change();
    expect(network.disabled).toBe(false);
    expect(network.children.map((o) => o.value)).toEqual(["", "ERC20"]);

    // Switching to USD1 populates Hosted Checkout + ERC20 + SOL
    currency.value = "USD1";
    currency.change();
    expect(network.children.map((o) => o.value)).toEqual(["", "ERC20", "SOL"]);

    // Switching to XAUT allows 6 decimals and only ERC20
    currency.value = "XAUT";
    currency.change();
    expect(network.children.map((o) => o.value)).toEqual(["", "ERC20"]);
    amount.value = "0.1234567";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    amount.value = "0.123456";
    network.value = "ERC20";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("ok");

    // JPY enforces 0 decimals
    currency.value = "JPY";
    currency.change();
    expect(network.disabled).toBe(true);
    amount.value = "1000.5";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    amount.value = "1000";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("ok");

    // KWD enforces 3 decimals
    currency.value = "KWD";
    currency.change();
    amount.value = "5.1234";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("err");
    amount.value = "5.123";
    saveActionBtn.click();
    expect(status.getAttribute("data-level")).toBe("ok");
  });
});
