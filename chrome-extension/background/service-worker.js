// Stateless MV3 Service Worker for eNotesMgr Companion.
// Never stores mutable state in module-scope variables; uses chrome.storage and async/await.

import {
  DEFAULT_VAULT_BASE_URL,
  VAULT_URL_STORAGE_KEY,
  buildVaultLookupUrl,
  extractLookupDomain,
  isVaultTabUrl,
  normalizeVaultBaseUrl,
  resolveVaultBaseUrl,
  toOriginPattern,
} from "../lib/domain.js";

/**
 * Queries the active tab in the most recently focused normal browser window.
 * Uses chrome.tabs.query and chrome.windows.getLastFocused (valid MV3 APIs).
 *
 * @returns {Promise<chrome.tabs.Tab | null>}
 */
async function getActiveBrowserTab() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const candidate = tabs[0] || null;
  if (candidate && candidate.id != null) {
    return candidate;
  }

  try {
    const win = await chrome.windows.getLastFocused({
      populate: true,
      windowTypes: ["normal"],
    });
    const activeTab = win?.tabs?.find((t) => t.active) || null;
    return activeTab;
  } catch {
    return null;
  }
}

/**
 * Reads the configured eNotesMgr vault URL from chrome.storage.local.
 *
 * @returns {Promise<string>}
 */
async function getConfiguredVaultBaseUrl() {
  const stored = await chrome.storage.local.get(VAULT_URL_STORAGE_KEY);
  return resolveVaultBaseUrl(stored?.[VAULT_URL_STORAGE_KEY]);
}

/**
 * Builds serializable active tab metadata for popup and side panel UI surfaces.
 *
 * @param {chrome.tabs.Tab | null} tab
 */
function summarizeTab(tab) {
  const url = typeof tab?.url === "string" ? tab.url : "";
  return {
    tabId: tab?.id ?? null,
    windowId: tab?.windowId ?? null,
    url,
    title: typeof tab?.title === "string" ? tab.title : "",
    domain: extractLookupDomain(url),
    originPattern: toOriginPattern(url),
  };
}

/**
 * Opens or focuses an existing eNotesMgr tab filtered to the target domain via `#q=<domain>`.
 *
 * @param {{ domain?: string | null, vaultBaseUrl?: string | null }} payload
 */
async function handleOpenVaultForDomain(payload) {
  const configuredBase = await getConfiguredVaultBaseUrl();
  const baseUrl = payload?.vaultBaseUrl
    ? resolveVaultBaseUrl(payload.vaultBaseUrl)
    : configuredBase;

  let domain = typeof payload?.domain === "string" ? payload.domain.trim() : "";
  if (!domain && payload?.domain !== "") {
    const activeTab = await getActiveBrowserTab();
    domain = extractLookupDomain(activeTab?.url) || "";
  }

  const targetUrl = buildVaultLookupUrl(baseUrl, domain);
  if (!targetUrl) {
    return { ok: false, error: "Invalid eNotesMgr vault URL configuration." };
  }

  const allTabs = await chrome.tabs.query({});
  const existingVaultTab = allTabs.find((t) => isVaultTabUrl(t.url, baseUrl)) || null;

  if (existingVaultTab && existingVaultTab.id != null) {
    await chrome.tabs.update(existingVaultTab.id, {
      url: targetUrl,
      active: true,
    });
    if (existingVaultTab.windowId != null) {
      await chrome.windows.update(existingVaultTab.windowId, { focused: true });
    }
    return {
      ok: true,
      action: "focused",
      tabId: existingVaultTab.id,
      url: targetUrl,
    };
  }

  const createdTab = await chrome.tabs.create({
    url: targetUrl,
    active: true,
  });
  return {
    ok: true,
    action: "created",
    tabId: createdTab.id ?? null,
    url: targetUrl,
  };
}

/**
 * Injects the isolated-world autofill content script into the target tab and
 * delivers transient credentials without logging or persisting them.
 *
 * @param {{ tabId?: number | null, username?: string, password?: string }} payload
 */
async function handleInjectAutofill(payload) {
  const username = typeof payload?.username === "string" ? payload.username : "";
  const password = typeof payload?.password === "string" ? payload.password : "";

  if (!username && !password) {
    return { ok: false, error: "Enter a username or password to fill." };
  }

  let tab = null;
  if (typeof payload?.tabId === "number") {
    try {
      tab = await chrome.tabs.get(payload.tabId);
    } catch {
      tab = null;
    }
  }
  if (!tab) {
    tab = await getActiveBrowserTab();
  }

  if (!tab || tab.id == null) {
    return { ok: false, error: "No active browser tab found." };
  }

  const originPattern = toOriginPattern(tab.url);
  if (!originPattern) {
    return {
      ok: false,
      error: "Autofill is only supported on http:// and https:// pages.",
    };
  }

  const hasPermission = await chrome.permissions.contains({
    origins: [originPattern],
  });
  if (!hasPermission) {
    return {
      ok: false,
      error: "Site access permission was not granted for this origin.",
    };
  }

  await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    files: ["content/autofill.js"],
  });

  const fillResult = await chrome.tabs.sendMessage(tab.id, {
    type: "FILL_CREDENTIALS",
    username,
    password,
  });

  if (!fillResult || typeof fillResult !== "object") {
    return {
      ok: false,
      error: "No response received from the page autofill script.",
    };
  }

  return {
    ok: Boolean(fillResult.ok),
    filledCount: Number(fillResult.filledCount) || 0,
    filledUsername: Boolean(fillResult.filledUsername),
    filledPassword: Boolean(fillResult.filledPassword),
    error: fillResult.error || undefined,
  };
}

// --- Top-level synchronous MV3 event registrations ---

chrome.runtime.onInstalled.addListener(async () => {
  try {
    const existing = await chrome.storage.local.get(VAULT_URL_STORAGE_KEY);
    if (!normalizeVaultBaseUrl(existing?.[VAULT_URL_STORAGE_KEY])) {
      await chrome.storage.local.set({
        [VAULT_URL_STORAGE_KEY]: DEFAULT_VAULT_BASE_URL,
      });
    }
  } catch {
    // Non-fatal initialization guard.
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "open-side-panel") {
    return;
  }

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.windowId != null) {
      await chrome.sidePanel.open({ windowId: tab.windowId });
      return;
    }

    const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
    if (win?.id != null) {
      await chrome.sidePanel.open({ windowId: win.id });
    }
  } catch {
    // Side panel may fail to open on unsupported windows.
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "GET_ACTIVE_TAB_INFO") {
    (async () => {
      try {
        const tab = await getActiveBrowserTab();
        sendResponse({ ok: true, ...summarizeTab(tab) });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to read active tab." });
      }
    })();
    return true;
  }

  if (message.type === "OPEN_VAULT_FOR_DOMAIN") {
    (async () => {
      try {
        const result = await handleOpenVaultForDomain(message);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to open eNotesMgr." });
      }
    })();
    return true;
  }

  if (message.type === "INJECT_AUTOFILL") {
    (async () => {
      try {
        const result = await handleInjectAutofill(message);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Autofill injection failed." });
      }
    })();
    return true;
  }

  return false;
});
