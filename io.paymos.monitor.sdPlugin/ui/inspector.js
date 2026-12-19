"use strict";

(function () {
  const MIN_POLL_SECONDS = 30;
  const MAX_POLL_SECONDS = 3600;

  const PAYMENT_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
  const PAYOUT_KEY_RE = /^rk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
  const SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/;
  const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,64}$/;
  const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
  const DECIMAL_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;

  const CURRENCY_MAX_DECIMALS = Object.freeze({
    // 45 ISO 4217 fiat currencies
    USD: 2, EUR: 2, GBP: 2, CHF: 2, CAD: 2, AUD: 2, NZD: 2, JPY: 0,
    PLN: 2, CZK: 2, DKK: 2, SEK: 2, NOK: 2, HUF: 2, RUB: 2, UAH: 2,
    GEL: 2, CNY: 2, HKD: 2, KRW: 0, INR: 2, IDR: 2, MYR: 2, PHP: 2,
    THB: 2, VND: 0, PKR: 2, SGD: 2, BRL: 2, MXN: 2, ARS: 2, CLP: 0,
    TRY: 2, AED: 2, ILS: 2, NGN: 2, ZAR: 2, BDT: 2, BHD: 3, BMD: 2,
    KWD: 3, LKR: 2, MMK: 2, SAR: 2, TWD: 2,
    // 4 stablecoins (2dp) + 1 gold-backed asset XAUT (6dp)
    USDT: 2, USDC: 2, USD1: 2, DAI: 2, XAUT: 6,
  });

  const NETWORK_LABELS = Object.freeze({
    TRC20: "TRC20 — Tron",
    ERC20: "ERC20 — Ethereum",
    BEP20: "BEP20 — BNB Smart Chain",
    POLYGON: "POLYGON — Polygon",
    ARBITRUM: "ARBITRUM — Arbitrum",
    OPTIMISM: "OPTIMISM — Optimism",
    BASE: "BASE — Base",
    TON: "TON — TON",
    AVAX: "AVAX — Avalanche",
    SOL: "SOL — Solana",
    NEAR: "NEAR — NEAR (deposits only)",
    SUI: "SUI — Sui (deposits only)",
    PLASMA: "PLASMA — Plasma",
  });

  const ASSET_NETWORKS = Object.freeze({
    USDT: ["TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "TON", "AVAX", "SOL", "NEAR", "PLASMA"],
    USDC: ["ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "AVAX", "SOL", "NEAR", "SUI"],
    USD1: ["ERC20", "SOL"],
    DAI: ["ERC20"],
    XAUT: ["ERC20"],
  });

  const CRYPTO_ASSETS = new Set(Object.keys(ASSET_NETWORKS));
  const ALLOWED_DOC_URLS = new Set([
    "https://paymos.io/docs/overview",
    "https://paymos.io/docs/testing",
    "https://paymos.io/docs/webhooks/verify",
  ]);

  let websocket = null;
  let inspectorUuid = "";
  let socketOpen = false;
  let globalSettingsHydrated = false;
  let actionSettingsHydrated = false;
  let currentGlobalSettings = {};
  let currentActionSettings = {};

  const actionKind = document.body.getAttribute("data-action") || "";

  function byId(id) {
    return document.getElementById(id);
  }

  function isSocketReady() {
    return Boolean(websocket && socketOpen && websocket.readyState === WebSocket.OPEN);
  }

  function syncSaveButtons() {
    const ready = isSocketReady();
    const saveGlobalBtn = byId("save-global-btn");
    if (saveGlobalBtn) {
      saveGlobalBtn.disabled = !(ready && globalSettingsHydrated);
    }
    const saveActionBtn = byId("save-action-btn");
    if (saveActionBtn) {
      saveActionBtn.disabled = !(ready && actionSettingsHydrated);
    }
  }

  function setStatus(message, level) {
    const el = byId("status-message");
    if (!el) return;
    el.textContent = message;
    if (level) {
      el.setAttribute("data-level", level);
    } else {
      el.removeAttribute("data-level");
    }
  }

  function sendJson(payload) {
    if (!isSocketReady()) {
      return false;
    }
    try {
      websocket.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  function requestGlobalSettings() {
    return sendJson({
      event: "getGlobalSettings",
      context: inspectorUuid,
    });
  }

  function requestActionSettings() {
    return sendJson({
      event: "getSettings",
      context: inspectorUuid,
    });
  }

  function saveGlobalSettings(nextGlobal) {
    if (!isSocketReady() || !globalSettingsHydrated) {
      return false;
    }
    const merged = Object.assign({}, currentGlobalSettings, nextGlobal);
    const sent = sendJson({
      event: "setGlobalSettings",
      context: inspectorUuid,
      payload: merged,
    });
    if (sent) {
      currentGlobalSettings = merged;
    }
    return sent;
  }

  function saveActionSettings(nextAction) {
    if (!isSocketReady() || !actionSettingsHydrated) {
      return false;
    }
    const merged = Object.assign({}, currentActionSettings, nextAction);
    const sent = sendJson({
      event: "setSettings",
      context: inspectorUuid,
      payload: merged,
    });
    if (sent) {
      currentActionSettings = merged;
    }
    return sent;
  }

  function clampPoll(raw) {
    const parsed = Number.parseInt(String(raw || "60").trim(), 10);
    if (!Number.isFinite(parsed) || parsed < MIN_POLL_SECONDS) return MIN_POLL_SECONDS;
    if (parsed > MAX_POLL_SECONDS) return MAX_POLL_SECONDS;
    return parsed;
  }

  function populateGlobalInputs() {
    const map = [
      ["payment-api-key", "paymentApiKey"],
      ["payment-api-secret", "paymentApiSecret"],
      ["payout-api-key", "payoutApiKey"],
      ["payout-api-secret", "payoutApiSecret"],
      ["default-project-id", "defaultProjectId"],
    ];
    for (const [id, field] of map) {
      const el = byId(id);
      if (el && typeof currentGlobalSettings[field] === "string") {
        el.value = currentGlobalSettings[field];
      }
    }
  }

  function populateActionInputs() {
    if (actionKind === "server-time") {
      const pollEl = byId("poll-interval");
      const skewEl = byId("skew-warning");
      if (pollEl) pollEl.value = String(clampPoll(currentActionSettings.pollIntervalSeconds || 60));
      if (skewEl) skewEl.value = String(currentActionSettings.skewWarningSeconds || 30);
    } else if (actionKind === "balance") {
      const assetEl = byId("balance-asset");
      const pollEl = byId("poll-interval");
      if (assetEl) assetEl.value = currentActionSettings.asset || "USDT";
      if (pollEl) pollEl.value = String(clampPoll(currentActionSettings.pollIntervalSeconds || 60));
    } else if (actionKind === "sandbox-invoice") {
      const projectEl = byId("invoice-project-id");
      const amountEl = byId("invoice-amount");
      const currencyEl = byId("invoice-currency");
      const prefixEl = byId("invoice-order-prefix");
      const titleEl = byId("invoice-title");
      if (projectEl) projectEl.value = currentActionSettings.projectId || "";
      if (amountEl) amountEl.value = currentActionSettings.amount || "25.00";
      if (currencyEl) currencyEl.value = currentActionSettings.currency || "USD";
      if (prefixEl) prefixEl.value = currentActionSettings.orderPrefix || "sd-sandbox";
      if (titleEl) titleEl.value = currentActionSettings.title || "";
      syncNetworkOptions(currentActionSettings.network || "");
    }
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function syncNetworkOptions(preferredNetwork) {
    if (actionKind !== "sandbox-invoice") return;
    const currencyEl = byId("invoice-currency");
    const networkEl = byId("invoice-network");
    if (!currencyEl || !networkEl) return;

    const upper = String(currencyEl.value || "").trim().toUpperCase();
    const supportedNetworks = Object.prototype.hasOwnProperty.call(ASSET_NETWORKS, upper)
      ? ASSET_NETWORKS[upper]
      : null;

    const currentSelection =
      typeof preferredNetwork === "string" ? preferredNetwork.trim().toUpperCase() : String(networkEl.value || "").trim().toUpperCase();

    clearChildren(networkEl);

    const hostedOpt = document.createElement("option");
    hostedOpt.value = "";
    hostedOpt.textContent = "Hosted Checkout (payer chooses network)";
    networkEl.appendChild(hostedOpt);

    if (!supportedNetworks) {
      networkEl.disabled = true;
      networkEl.value = "";
      return;
    }

    for (const code of supportedNetworks) {
      const opt = document.createElement("option");
      opt.value = code;
      opt.textContent = NETWORK_LABELS[code] || code;
      networkEl.appendChild(opt);
    }

    networkEl.disabled = false;
    networkEl.value = supportedNetworks.includes(currentSelection) ? currentSelection : "";
  }

  function validateAmountForCurrencyUi(amount, currency) {
    if (!Object.prototype.hasOwnProperty.call(CURRENCY_MAX_DECIMALS, currency)) {
      return { valid: false, message: "Unsupported Paymos currency: " + currency + "." };
    }
    if (
      amount.length === 0 ||
      amount.length > 40 ||
      CONTROL_OR_C1_RE.test(amount) ||
      !DECIMAL_RE.test(amount) ||
      !/[1-9]/.test(amount)
    ) {
      return { valid: false, message: "Amount must be a positive decimal string (e.g. 25.00)." };
    }
    const maxDecimals = CURRENCY_MAX_DECIMALS[currency];
    const dotIndex = amount.indexOf(".");
    if (dotIndex !== -1) {
      const fractional = amount.slice(dotIndex + 1);
      if (fractional.length > maxDecimals) {
        return {
          valid: false,
          message:
            currency +
            " supports at most " +
            maxDecimals +
            " decimal " +
            (maxDecimals === 1 ? "place." : "places."),
        };
      }
    }
    return { valid: true };
  }

  function handleSaveGlobal() {
    if (!isSocketReady() || !globalSettingsHydrated) {
      setStatus("Stream Deck settings are not ready yet. Please wait and try again.", "err");
      return;
    }

    const next = {};
    const payKeyEl = byId("payment-api-key");
    const paySecEl = byId("payment-api-secret");
    const outKeyEl = byId("payout-api-key");
    const outSecEl = byId("payout-api-secret");
    const projEl = byId("default-project-id");

    let payKeyEnv = null;
    let paySecEnv = null;
    if (payKeyEl) {
      const raw = payKeyEl.value;
      const v = raw.trim();
      if (CONTROL_OR_C1_RE.test(raw)) {
        setStatus("Payment API key contains disallowed control characters.", "err");
        return;
      }
      if (v !== "") {
        const m = PAYMENT_KEY_RE.exec(v);
        if (!m) {
          setStatus(
            "Payment key must match pk_test_* or pk_live_* using printable ASCII without whitespace or ':'.",
            "err",
          );
          return;
        }
        payKeyEnv = m[1];
        if (actionKind === "sandbox-invoice" && payKeyEnv === "live") {
          setStatus(
            "Quick Sandbox Invoice strictly requires a pk_test_* Sandbox key; live keys are blocked.",
            "err",
          );
          return;
        }
      }
      next.paymentApiKey = v;
    }

    if (paySecEl) {
      const raw = paySecEl.value;
      const v = raw.trim();
      if (CONTROL_OR_C1_RE.test(raw)) {
        setStatus("Payment signing secret contains disallowed control characters.", "err");
        return;
      }
      if (v !== "") {
        const m = SECRET_RE.exec(v);
        if (!m) {
          setStatus(
            "Payment signing secret must match sk_test_* or sk_live_* using printable ASCII without whitespace.",
            "err",
          );
          return;
        }
        paySecEnv = m[1];
        if (actionKind === "sandbox-invoice" && paySecEnv === "live") {
          setStatus(
            "Quick Sandbox Invoice strictly requires an sk_test_* Sandbox secret; live secrets are blocked.",
            "err",
          );
          return;
        }
      }
      next.paymentApiSecret = v;
    }

    if (payKeyEnv && paySecEnv && payKeyEnv !== paySecEnv) {
      setStatus(
        "Credential environment mismatch: pk_" +
          payKeyEnv +
          "_* cannot be paired with sk_" +
          paySecEnv +
          "_*.",
        "err",
      );
      return;
    }

    let outKeyEnv = null;
    let outSecEnv = null;
    if (outKeyEl) {
      const raw = outKeyEl.value;
      const v = raw.trim();
      if (CONTROL_OR_C1_RE.test(raw)) {
        setStatus("Payout API key contains disallowed control characters.", "err");
        return;
      }
      if (v !== "") {
        const m = PAYOUT_KEY_RE.exec(v);
        if (!m) {
          setStatus(
            "Payout key must match rk_test_* or rk_live_* using printable ASCII without whitespace or ':'.",
            "err",
          );
          return;
        }
        outKeyEnv = m[1];
      }
      next.payoutApiKey = v;
    }

    if (outSecEl) {
      const raw = outSecEl.value;
      const v = raw.trim();
      if (CONTROL_OR_C1_RE.test(raw)) {
        setStatus("Payout signing secret contains disallowed control characters.", "err");
        return;
      }
      if (v !== "") {
        const m = SECRET_RE.exec(v);
        if (!m) {
          setStatus(
            "Payout signing secret must match sk_test_* or sk_live_* using printable ASCII without whitespace.",
            "err",
          );
          return;
        }
        outSecEnv = m[1];
      }
      next.payoutApiSecret = v;
    }

    if (outKeyEnv && outSecEnv && outKeyEnv !== outSecEnv) {
      setStatus(
        "Credential environment mismatch: rk_" +
          outKeyEnv +
          "_* cannot be paired with sk_" +
          outSecEnv +
          "_*.",
        "err",
      );
      return;
    }

    if (projEl) {
      const raw = projEl.value;
      const v = raw.trim();
      if (CONTROL_OR_C1_RE.test(raw) || (v !== "" && !PROJECT_ID_RE.test(v))) {
        setStatus("Default Project ID must start with prj_ followed by URL-safe characters.", "err");
        return;
      }
      next.defaultProjectId = v;
    }

    const ok = saveGlobalSettings(next);
    if (!ok) {
      setStatus("Failed to save credentials: Stream Deck connection is not open.", "err");
      return;
    }
    setStatus("Global Paymos credentials saved to Stream Deck.", "ok");
  }

  function handleSaveAction() {
    if (!isSocketReady() || !actionSettingsHydrated) {
      setStatus("Stream Deck settings are not ready yet. Please wait and try again.", "err");
      return;
    }

    if (actionKind === "server-time") {
      const poll = clampPoll(byId("poll-interval")?.value);
      const skewRaw = Number.parseInt(String(byId("skew-warning")?.value || "30"), 10);
      const skew = Number.isFinite(skewRaw) ? Math.min(300, Math.max(5, skewRaw)) : 30;
      const pollInput = byId("poll-interval");
      if (pollInput) pollInput.value = String(poll);
      const ok = saveActionSettings({
        pollIntervalSeconds: poll,
        skewWarningSeconds: skew,
      });
      if (!ok) {
        setStatus("Failed to save settings: Stream Deck connection is not open.", "err");
        return;
      }
      setStatus("Saved API health polling settings (" + poll + "s interval).", "ok");
      return;
    }

    if (actionKind === "balance") {
      const asset = String(byId("balance-asset")?.value || "USDT").toUpperCase();
      const poll = clampPoll(byId("poll-interval")?.value);
      const pollInput = byId("poll-interval");
      if (pollInput) pollInput.value = String(poll);
      const safeAsset = CRYPTO_ASSETS.has(asset) ? asset : "USDT";
      const ok = saveActionSettings({
        asset: safeAsset,
        pollIntervalSeconds: poll,
      });
      if (!ok) {
        setStatus("Failed to save settings: Stream Deck connection is not open.", "err");
        return;
      }
      setStatus("Saved balance ticker settings (" + safeAsset + ", " + poll + "s).", "ok");
      return;
    }

    if (actionKind === "sandbox-invoice") {
      const projectId = String(byId("invoice-project-id")?.value || "").trim();
      const amount = String(byId("invoice-amount")?.value || "25.00").trim();
      const currency = String(byId("invoice-currency")?.value || "USD").trim().toUpperCase();
      const network = String(byId("invoice-network")?.value || "").trim().toUpperCase();
      const orderPrefix = String(byId("invoice-order-prefix")?.value || "sd-sandbox").trim();
      const title = String(byId("invoice-title")?.value || "").trim();

      if (projectId !== "" && !PROJECT_ID_RE.test(projectId)) {
        setStatus("Project ID must start with prj_ followed by URL-safe characters.", "err");
        return;
      }

      const amountCheck = validateAmountForCurrencyUi(amount, currency);
      if (!amountCheck.valid) {
        setStatus(amountCheck.message, "err");
        return;
      }

      if (network !== "") {
        const allowedForAsset = Object.prototype.hasOwnProperty.call(ASSET_NETWORKS, currency)
          ? ASSET_NETWORKS[currency]
          : null;
        if (!allowedForAsset) {
          setStatus("Network can only be set for crypto-priced invoices, not fiat currencies.", "err");
          return;
        }
        if (!allowedForAsset.includes(network)) {
          setStatus("Asset " + currency + " is not supported on deposit network " + network + ".", "err");
          return;
        }
      }

      if (CONTROL_OR_C1_RE.test(orderPrefix) || orderPrefix.toLowerCase().startsWith("wgt_")) {
        setStatus("Order ID prefix cannot contain control characters or start with wgt_.", "err");
        return;
      }

      if (CONTROL_OR_C1_RE.test(title) || title.length > 200) {
        setStatus("Line item title must be at most 200 characters without control characters.", "err");
        return;
      }

      const ok = saveActionSettings({
        projectId,
        amount,
        currency,
        network: CRYPTO_ASSETS.has(currency) ? network : "",
        orderPrefix,
        title,
      });
      if (!ok) {
        setStatus("Failed to save settings: Stream Deck connection is not open.", "err");
        return;
      }
      setStatus("Saved Sandbox invoice action settings.", "ok");
    }
  }

  function wireDomEvents() {
    syncSaveButtons();
    if (actionKind === "sandbox-invoice") {
      syncNetworkOptions("");
    }
    const saveGlobalBtn = byId("save-global-btn");
    if (saveGlobalBtn) {
      saveGlobalBtn.addEventListener("click", handleSaveGlobal);
    }
    const saveActionBtn = byId("save-action-btn");
    if (saveActionBtn) {
      saveActionBtn.addEventListener("click", handleSaveAction);
    }
    const currencyEl = byId("invoice-currency");
    if (currencyEl) {
      currencyEl.addEventListener("change", function () {
        syncNetworkOptions();
      });
    }
    const docButtons = document.querySelectorAll("[data-open-url]");
    for (const btn of docButtons) {
      btn.addEventListener("click", function () {
        const targetUrl = btn.getAttribute("data-open-url") || "";
        if (!ALLOWED_DOC_URLS.has(targetUrl)) return;
        sendJson({
          event: "openUrl",
          payload: { url: targetUrl },
        });
      });
    }
  }

  window.connectElgatoStreamDeckSocket = function (
    inPort,
    inPropertyInspectorUUID,
    inRegisterEvent,
    _inInfo,
    inActionInfo,
  ) {
    inspectorUuid = String(inPropertyInspectorUUID || "");
    socketOpen = false;
    globalSettingsHydrated = false;
    actionSettingsHydrated = false;
    syncSaveButtons();

    try {
      const parsedAction = JSON.parse(String(inActionInfo || "{}"));
      if (parsedAction && parsedAction.payload && parsedAction.payload.settings) {
        currentActionSettings = parsedAction.payload.settings;
        populateActionInputs();
      }
    } catch {
      // Ignore malformed actionInfo payload
    }

    const numericPort = Number.parseInt(String(inPort), 10);
    if (!Number.isSafeInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
      setStatus("Invalid Stream Deck WebSocket port.", "err");
      return;
    }

    websocket = new WebSocket("ws://127.0.0.1:" + numericPort);
    websocket.onopen = function () {
      socketOpen = true;
      sendJson({
        event: inRegisterEvent,
        uuid: inspectorUuid,
      });
      requestGlobalSettings();
      requestActionSettings();
      syncSaveButtons();
    };
    websocket.onclose = function () {
      socketOpen = false;
      syncSaveButtons();
    };
    websocket.onerror = function () {
      socketOpen = false;
      syncSaveButtons();
    };
    websocket.onmessage = function (evt) {
      let msg;
      try {
        msg = JSON.parse(String(evt.data || "{}"));
      } catch {
        return;
      }
      if (msg.event === "didReceiveGlobalSettings") {
        currentGlobalSettings =
          msg.payload && msg.payload.settings && typeof msg.payload.settings === "object"
            ? msg.payload.settings
            : {};
        globalSettingsHydrated = true;
        populateGlobalInputs();
        syncSaveButtons();
      } else if (msg.event === "didReceiveSettings") {
        currentActionSettings =
          msg.payload && msg.payload.settings && typeof msg.payload.settings === "object"
            ? msg.payload.settings
            : {};
        actionSettingsHydrated = true;
        populateActionInputs();
        syncSaveButtons();
      }
    };
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wireDomEvents);
  } else {
    wireDomEvents();
  }
})();
