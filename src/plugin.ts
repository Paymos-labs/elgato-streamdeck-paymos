import streamDeck from "@elgato/streamdeck";
import { BalanceTickerAction } from "./actions/balance-ticker-action.js";
import { SandboxInvoiceAction } from "./actions/sandbox-invoice-action.js";
import { ServerTimeAction } from "./actions/server-time-action.js";
import {
  applyGlobalSettingsUpdate,
  createDefaultRuntime,
  createGlobalSettingsCache,
} from "./runtime.js";
import type { PaymosGlobalSettings } from "./settings.js";

const globalCache = createGlobalSettingsCache();
const runtime = createDefaultRuntime(globalCache);

const serverTimeAction = new ServerTimeAction(runtime);
const balanceTickerAction = new BalanceTickerAction(runtime);
const sandboxInvoiceAction = new SandboxInvoiceAction(runtime);

const credentialedActions = [balanceTickerAction, sandboxInvoiceAction] as const;

streamDeck.actions.registerAction(serverTimeAction);
streamDeck.actions.registerAction(balanceTickerAction);
streamDeck.actions.registerAction(sandboxInvoiceAction);

streamDeck.settings.onDidReceiveGlobalSettings<PaymosGlobalSettings>((ev) => {
  void applyGlobalSettingsUpdate(globalCache, ev.settings, credentialedActions);
});

await streamDeck.connect();

const initialGlobalSettings =
  await streamDeck.settings.getGlobalSettings<PaymosGlobalSettings>();
await applyGlobalSettingsUpdate(globalCache, initialGlobalSettings, credentialedActions);
