// Stateless MV3 Service Worker for eNotesMgr Companion (v2.1.0).
// Never stores mutable state in module-scope variables; reads chrome.storage and live tabs on every event.
// Uses strict async/await (zero .then chains), zero timers, and zero credential persistence or logging.

import {
  DEFAULT_VAULT_BASE_URL,
  MUTED_DOMAINS_STORAGE_KEY,
  VAULT_URL_STORAGE_KEY,
  buildVaultLookupUrl,
  extractLookupDomain,
  extractOrigin,
  extractRawHostname,
  isDomainMuted,
  isMandatoryHostPermissionUrl,
  isVaultTabUrl,
  normalizeMuteDomain,
  normalizeVaultBaseUrl,
  resolveVaultBaseUrl,
  toOriginPattern,
} from "../lib/domain.js";
import { assessDomainPhishingRisk } from "../lib/phishing-guard.js";

const CONTEXT_MENU_ACTION_BY_ID = Object.freeze({
  "enotesmgr-fill-user": "fill-user",
  "enotesmgr-fill-pass": "fill-pass",
  "enotesmgr-copy-totp": "copy-totp",
  "enotesmgr-gen-pass": "gen-pass",
  "enotesmgr-insert-alias": "insert-alias",
});

/**
 * Registers the right-click eNotesMgr context menu hierarchy idempotently.
 */
async function registerContextMenus() {
  if (!chrome.contextMenus || typeof chrome.contextMenus.create !== "function") {
    return;
  }
  if (typeof chrome.contextMenus.removeAll === "function") {
    try {
      await new Promise((resolve) => {
        try {
          chrome.contextMenus.removeAll(() => resolve());
        } catch {
          resolve();
        }
      });
    } catch {
      // Non-fatal reset guard.
    }
  }

  const menuDefs = [
    { id: "enotesmgr-root", title: "eNotesMgr", contexts: ["editable", "page"] },
    { id: "enotesmgr-fill-user", parentId: "enotesmgr-root", title: "Fill Username", contexts: ["editable", "page"] },
    { id: "enotesmgr-fill-pass", parentId: "enotesmgr-root", title: "Fill Password", contexts: ["editable", "page"] },
    { id: "enotesmgr-copy-totp", parentId: "enotesmgr-root", title: "Copy 2FA Code", contexts: ["editable", "page"] },
    { id: "enotesmgr-gen-pass", parentId: "enotesmgr-root", title: "Generate Strong Password", contexts: ["editable"] },
    { id: "enotesmgr-insert-alias", parentId: "enotesmgr-root", title: "Insert +Alias Email", contexts: ["editable"] },
  ];

  for (const def of menuDefs) {
    try {
      chrome.contextMenus.create(def, () => {
        void chrome.runtime?.lastError;
      });
    } catch {
      // Ignore duplicate menu IDs during rapid SW restarts.
    }
  }
}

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
 * Reads the normalized list of muted hostnames from chrome.storage.local.
 *
 * @returns {Promise<string[]>}
 */
async function getMutedDomains() {
  const stored = await chrome.storage.local.get(MUTED_DOMAINS_STORAGE_KEY);
  const raw = stored?.[MUTED_DOMAINS_STORAGE_KEY];
  if (!Array.isArray(raw)) {
    return [];
  }
  const unique = new Set();
  for (const item of raw) {
    const normalized = normalizeMuteDomain(item);
    if (normalized) {
      unique.add(normalized);
    }
  }
  return Array.from(unique).sort();
}

/**
 * Builds serializable active tab metadata for popup and side panel UI surfaces.
 *
 * @param {chrome.tabs.Tab | null} tab
 * @param {string} vaultBaseUrl
 * @param {string[]} mutedDomains
 */
function summarizeTab(tab, vaultBaseUrl, mutedDomains) {
  const url = typeof tab?.url === "string" ? tab.url : "";
  const domain = extractLookupDomain(url);
  const hostname = extractRawHostname(url);
  return {
    tabId: tab?.id ?? null,
    windowId: tab?.windowId ?? null,
    url,
    title: typeof tab?.title === "string" ? tab.title : "",
    domain,
    hostname,
    origin: extractOrigin(url),
    originPattern: toOriginPattern(url),
    isVaultTab: isVaultTabUrl(url, vaultBaseUrl),
    isMandatoryHost: isMandatoryHostPermissionUrl(url),
    muted: isDomainMuted(hostname || domain, mutedDomains),
  };
}

/**
 * Finds open browser tabs whose URL matches the configured eNotesMgr vault base URL,
 * ordering active tabs first.
 *
 * @param {string} baseUrl
 * @returns {Promise<chrome.tabs.Tab[]>}
 */
async function findCandidateVaultTabs(baseUrl) {
  const allTabs = await chrome.tabs.query({});
  const matches = allTabs.filter((t) => t?.id != null && isVaultTabUrl(t.url, baseUrl));
  matches.sort((a, b) => Number(Boolean(b.active)) - Number(Boolean(a.active)));
  return matches;
}

/**
 * Sends a bridge message to a candidate vault tab, lazily injecting content/vault-bridge.js
 * once if the tab predated extension reload or runs on a custom self-hosted HTTPS vault URL.
 *
 * @param {chrome.tabs.Tab} vaultTab
 * @param {object} bridgeMessage
 */
async function sendVaultBridgeMessage(vaultTab, bridgeMessage) {
  try {
    const response = await chrome.tabs.sendMessage(vaultTab.id, bridgeMessage);
    if (response && typeof response === "object") {
      return response;
    }
  } catch {
    // Content script may not be attached yet (e.g., tab opened before install or custom vault URL).
  }

  const originPattern = toOriginPattern(vaultTab.url);
  if (!originPattern) {
    return { ok: false, unlocked: false, reason: "no_bridge", matches: [] };
  }

  try {
    const canInject =
      isMandatoryHostPermissionUrl(vaultTab.url) ||
      (await chrome.permissions.contains({ origins: [originPattern] }));
    if (!canInject) {
      return { ok: false, unlocked: false, reason: "no_bridge", matches: [] };
    }
    await chrome.scripting.executeScript({
      target: { tabId: vaultTab.id, allFrames: false },
      files: ["content/vault-bridge.js"],
    });
    const retryResponse = await chrome.tabs.sendMessage(vaultTab.id, bridgeMessage);
    if (retryResponse && typeof retryResponse === "object") {
      return retryResponse;
    }
  } catch {
    return { ok: false, unlocked: false, reason: "no_bridge", matches: [] };
  }

  return { ok: false, unlocked: false, reason: "no_bridge", matches: [] };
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

  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  const existingVaultTab = vaultTabs[0] || null;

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
 * Focuses an existing eNotesMgr tab without modifying its URL/hash, or opens a new vault tab.
 *
 * @param {{ vaultBaseUrl?: string | null }} payload
 */
async function handleOpenOrFocusVault(payload) {
  const configuredBase = await getConfiguredVaultBaseUrl();
  const baseUrl = payload?.vaultBaseUrl
    ? resolveVaultBaseUrl(payload.vaultBaseUrl)
    : configuredBase;

  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  const existingVaultTab = vaultTabs[0] || null;

  if (existingVaultTab && existingVaultTab.id != null) {
    await chrome.tabs.update(existingVaultTab.id, { active: true });
    if (existingVaultTab.windowId != null) {
      await chrome.windows.update(existingVaultTab.windowId, { focused: true });
    }
    return {
      ok: true,
      action: "focused",
      tabId: existingVaultTab.id,
      url: existingVaultTab.url || baseUrl,
    };
  }

  const createdTab = await chrome.tabs.create({
    url: baseUrl,
    active: true,
  });
  return {
    ok: true,
    action: "created",
    tabId: createdTab.id ?? null,
    url: baseUrl,
  };
}

/**
 * Queries the open eNotesMgr vault tab for metadata-only domain & title matches.
 * Zero passwords and zero TOTP seeds ever traverse this path.
 *
 * @param {{ hostname?: string, topOrigin?: string }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleQueryDomainMatches(payload, sender) {
  const baseUrl = await getConfiguredVaultBaseUrl();

  let hostname = typeof payload?.hostname === "string" ? payload.hostname.trim().toLowerCase() : "";
  let topOrigin = typeof payload?.topOrigin === "string" ? payload.topOrigin.trim() : "";

  if (sender?.tab) {
    if (typeof sender.frameId === "number" && sender.frameId !== 0) {
      return { ok: false, unlocked: false, reason: "subframe_rejected", matches: [] };
    }
    const senderHost = extractRawHostname(sender.tab.url);
    const senderOrigin = extractOrigin(sender.tab.url);
    if (!senderHost) {
      return { ok: false, unlocked: false, reason: "unsupported_page", matches: [] };
    }
    if (hostname && hostname.replace(/\.+$/, "") !== senderHost) {
      return { ok: false, unlocked: false, reason: "hostname_mismatch", matches: [] };
    }
    hostname = senderHost;
    topOrigin = senderOrigin || topOrigin;

    if (isVaultTabUrl(sender.tab.url, baseUrl)) {
      return { ok: true, unlocked: true, isVaultPage: true, matches: [] };
    }
  } else if (!hostname) {
    const activeTab = await getActiveBrowserTab();
    if (!activeTab?.url) {
      return { ok: false, unlocked: false, reason: "unsupported_page", matches: [] };
    }
    if (isVaultTabUrl(activeTab.url, baseUrl)) {
      return { ok: true, unlocked: true, isVaultPage: true, matches: [] };
    }
    hostname = extractRawHostname(activeTab.url) || "";
    topOrigin = extractOrigin(activeTab.url) || "";
  }

  if (!hostname) {
    return { ok: false, unlocked: false, reason: "unsupported_page", matches: [] };
  }

  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  if (vaultTabs.length === 0) {
    return { ok: false, unlocked: false, reason: "vault_closed", matches: [] };
  }

  let fallbackLockedResponse = null;

  for (const vaultTab of vaultTabs) {
    const response = await sendVaultBridgeMessage(vaultTab, {
      type: "BRIDGE_QUERY_MATCHES",
      hostname,
      topOrigin,
    });

    if (response?.reason === "no_bridge") {
      continue;
    }

    if (response?.unlocked && !response?.bridgeDisabled) {
      return {
        ok: Boolean(response.ok),
        unlocked: true,
        bridgeDisabled: false,
        reason: response.reason || undefined,
        matches: Array.isArray(response.matches) ? response.matches : [],
        vaultTabId: vaultTab.id,
      };
    }

    if (!fallbackLockedResponse) {
      fallbackLockedResponse = {
        ok: false,
        unlocked: Boolean(response?.unlocked),
        bridgeDisabled: Boolean(response?.bridgeDisabled),
        reason: response?.bridgeDisabled ? "bridge_disabled" : response?.reason || "vault_locked",
        matches: [],
        vaultTabId: vaultTab.id,
      };
    }
  }

  return (
    fallbackLockedResponse || {
      ok: false,
      unlocked: false,
      reason: "vault_closed",
      matches: [],
    }
  );
}

/**
 * Fetches one-shot credentials (username, password, live TOTP code) from a verified vault tab.
 * Never caches, logs, or persists secrets.
 *
 * @param {{ matchId?: string, hostname?: string, allowTitleMatch?: boolean, vaultTabId?: number | null }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleFetchCredential(payload, sender) {
  const matchId = typeof payload?.matchId === "string" ? payload.matchId.trim() : "";
  let hostname = typeof payload?.hostname === "string" ? payload.hostname.trim().toLowerCase() : "";
  const allowTitleMatch = Boolean(payload?.allowTitleMatch);

  if (!matchId) {
    return { ok: false, reason: "invalid_request" };
  }

  if (sender?.tab) {
    if (typeof sender.frameId === "number" && sender.frameId !== 0) {
      return { ok: false, reason: "subframe_rejected" };
    }
    const senderHost = extractRawHostname(sender.tab.url);
    if (!senderHost) {
      return { ok: false, reason: "unsupported_page" };
    }
    if (hostname && hostname.replace(/\.+$/, "") !== senderHost) {
      return { ok: false, reason: "hostname_mismatch" };
    }
    hostname = senderHost;
  }

  if (!hostname) {
    return { ok: false, reason: "invalid_hostname" };
  }

  const baseUrl = await getConfiguredVaultBaseUrl();
  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  if (vaultTabs.length === 0) {
    return { ok: false, reason: "vault_closed" };
  }

  // Prefer the requested vaultTabId ONLY if it is a verified vault tab.
  const orderedTabs = [...vaultTabs];
  if (typeof payload?.vaultTabId === "number") {
    const idx = orderedTabs.findIndex((t) => t.id === payload.vaultTabId);
    if (idx > 0) {
      const [preferred] = orderedTabs.splice(idx, 1);
      orderedTabs.unshift(preferred);
    }
  }

  let lastErrorReason = "vault_closed";

  for (const vaultTab of orderedTabs) {
    const response = await sendVaultBridgeMessage(vaultTab, {
      type: "BRIDGE_FETCH_CREDENTIAL",
      matchId,
      hostname,
      allowTitleMatch,
    });

    if (response?.reason === "no_bridge") {
      continue;
    }

    if (response?.ok) {
      return {
        ok: true,
        username: typeof response.username === "string" ? response.username : "",
        password: typeof response.password === "string" ? response.password : "",
        totpCode: typeof response.totpCode === "string" ? response.totpCode : "",
        noteTitle: typeof response.noteTitle === "string" ? response.noteTitle : "",
        label: typeof response.label === "string" ? response.label : "",
      };
    }

    lastErrorReason = response?.reason || "fetch_failed";
  }

  return { ok: false, reason: lastErrorReason };
}

/**
 * Queries non-secret extension context (unlocked state, aliasBaseEmail, savedDomainIndex)
 * from an open eNotesMgr vault tab and evaluates lookalike/phishing risk for the target host.
 *
 * @param {{ hostname?: string }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleGetExtensionContext(payload, sender) {
  const baseUrl = await getConfiguredVaultBaseUrl();
  let hostname = typeof payload?.hostname === "string" ? payload.hostname.trim().toLowerCase() : "";

  if (sender?.tab) {
    if (typeof sender.frameId === "number" && sender.frameId !== 0) {
      return {
        ok: false,
        unlocked: false,
        reason: "subframe_rejected",
        aliasBaseEmail: "",
        savedDomainIndex: [],
        phishingRisk: assessDomainPhishingRisk("", []),
      };
    }
    const senderHost = extractRawHostname(sender.tab.url);
    if (!senderHost) {
      return {
        ok: false,
        unlocked: false,
        reason: "unsupported_page",
        aliasBaseEmail: "",
        savedDomainIndex: [],
        phishingRisk: assessDomainPhishingRisk("", []),
      };
    }
    hostname = senderHost;
    if (isVaultTabUrl(sender.tab.url, baseUrl)) {
      return {
        ok: true,
        unlocked: true,
        isVaultPage: true,
        aliasBaseEmail: "",
        savedDomainIndex: [],
        phishingRisk: { level: "safe", code: "safe", reason: "", matchedNoteName: "" },
      };
    }
  } else if (!hostname) {
    const activeTab = await getActiveBrowserTab();
    hostname = extractRawHostname(activeTab?.url) || "";
  }

  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  if (vaultTabs.length === 0) {
    return {
      ok: false,
      unlocked: false,
      reason: "vault_closed",
      aliasBaseEmail: "",
      savedDomainIndex: [],
      phishingRisk: assessDomainPhishingRisk(hostname, []),
    };
  }

  let fallbackLocked = null;
  for (const vaultTab of vaultTabs) {
    const response = await sendVaultBridgeMessage(vaultTab, {
      type: "BRIDGE_GET_EXTENSION_CONTEXT",
    });

    if (response?.reason === "no_bridge") {
      continue;
    }

    if (response?.ok && response?.unlocked && !response?.bridgeDisabled) {
      const savedDomainIndex = Array.isArray(response.savedDomainIndex)
        ? response.savedDomainIndex
        : [];
      return {
        ok: true,
        unlocked: true,
        bridgeDisabled: false,
        aliasBaseEmail: typeof response.aliasBaseEmail === "string" ? response.aliasBaseEmail : "",
        savedDomainIndex,
        phishingRisk: assessDomainPhishingRisk(hostname, savedDomainIndex),
        vaultTabId: vaultTab.id,
      };
    }

    if (!fallbackLocked) {
      fallbackLocked = {
        ok: false,
        unlocked: Boolean(response?.unlocked),
        bridgeDisabled: Boolean(response?.bridgeDisabled),
        reason: response?.bridgeDisabled ? "bridge_disabled" : response?.reason || "vault_locked",
        aliasBaseEmail: "",
        savedDomainIndex: [],
        phishingRisk: assessDomainPhishingRisk(hostname, []),
      };
    }
  }

  return (
    fallbackLocked || {
      ok: false,
      unlocked: false,
      reason: "vault_closed",
      aliasBaseEmail: "",
      savedDomainIndex: [],
      phishingRisk: assessDomainPhishingRisk(hostname, []),
    }
  );
}

/**
 * Relays strong password generation to the unlocked eNotesMgr tab (zero extension storage).
 *
 * @param {object} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleGeneratePassword(payload, sender) {
  if (sender?.tab && typeof sender.frameId === "number" && sender.frameId !== 0) {
    return { ok: false, reason: "subframe_rejected", password: "" };
  }

  const baseUrl = await getConfiguredVaultBaseUrl();
  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  if (vaultTabs.length === 0) {
    return { ok: false, reason: "vault_closed", password: "" };
  }

  let lastReason = "vault_locked";
  for (const vaultTab of vaultTabs) {
    const response = await sendVaultBridgeMessage(vaultTab, {
      type: "BRIDGE_GENERATE_PASSWORD",
      length: payload?.length,
      upper: payload?.upper,
      lower: payload?.lower,
      digits: payload?.digits,
      symbols: payload?.symbols,
      excludeAmbiguous: payload?.excludeAmbiguous,
    });

    if (response?.reason === "no_bridge") {
      continue;
    }

    if (response?.ok && typeof response.password === "string" && response.password) {
      return {
        ok: true,
        password: response.password,
        entropyBits: Number(response.entropyBits) || 0,
      };
    }

    lastReason = response?.reason || "generate_failed";
  }

  return { ok: false, reason: lastReason, password: "" };
}

/**
 * Relays Save New Login / Update Password to an open, unlocked eNotesMgr tab.
 * Enforces strict top-frame + sender hostname matching and never stores secrets in the extension.
 *
 * @param {object} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleSaveOrUpdateLogin(payload, sender) {
  let hostname = typeof payload?.hostname === "string" ? payload.hostname.trim().toLowerCase() : "";
  let url = typeof payload?.url === "string" ? payload.url.trim() : "";

  if (sender?.tab) {
    if (typeof sender.frameId === "number" && sender.frameId !== 0) {
      return { ok: false, reason: "subframe_rejected" };
    }
    const senderHost = extractRawHostname(sender.tab.url);
    if (!senderHost) {
      return { ok: false, reason: "unsupported_page" };
    }
    if (hostname && hostname.replace(/\.+$/, "") !== senderHost) {
      return { ok: false, reason: "hostname_mismatch" };
    }
    hostname = senderHost;
    if (!url && typeof sender.tab.url === "string") {
      url = sender.tab.url;
    }
  }

  if (!hostname) {
    return { ok: false, reason: "invalid_hostname" };
  }

  const baseUrl = await getConfiguredVaultBaseUrl();
  const vaultTabs = await findCandidateVaultTabs(baseUrl);
  if (vaultTabs.length === 0) {
    return { ok: false, reason: "vault_closed" };
  }

  const orderedTabs = [...vaultTabs];
  if (typeof payload?.vaultTabId === "number") {
    const idx = orderedTabs.findIndex((t) => t.id === payload.vaultTabId);
    if (idx > 0) {
      const [preferred] = orderedTabs.splice(idx, 1);
      orderedTabs.unshift(preferred);
    }
  }

  let lastReason = "vault_locked";
  for (const vaultTab of orderedTabs) {
    const response = await sendVaultBridgeMessage(vaultTab, {
      type: "BRIDGE_SAVE_OR_UPDATE_LOGIN",
      hostname,
      url,
      username: typeof payload?.username === "string" ? payload.username : "",
      password: typeof payload?.password === "string" ? payload.password : "",
      title: typeof payload?.title === "string" ? payload.title : "",
      mode: payload?.mode === "update" ? "update" : "save",
      targetNoteId: typeof payload?.targetNoteId === "string" ? payload.targetNoteId : "",
    });

    if (response?.reason === "no_bridge") {
      continue;
    }

    if (response?.ok) {
      return {
        ok: true,
        mode: response.mode === "update" ? "update" : "save",
        noteId: typeof response.noteId === "string" ? response.noteId : "",
        noteName: typeof response.noteName === "string" ? response.noteName : "",
      };
    }

    lastReason = response?.reason || "save_failed";
  }

  return { ok: false, reason: lastReason };
}

/**
 * Dispatches a context menu or keyboard shortcut action to the active web tab's content script.
 * Lazily injects inline-suggest.js if the tab predated extension reload and permission exists.
 *
 * @param {chrome.tabs.Tab | null} tab
 * @param {object} actionMessage
 */
async function dispatchTabActionMessage(tab, actionMessage) {
  if (!tab || tab.id == null) return;
  const originPattern = toOriginPattern(tab.url);
  if (!originPattern) return;

  const baseUrl = await getConfiguredVaultBaseUrl();
  if (isVaultTabUrl(tab.url, baseUrl)) return;

  try {
    await chrome.tabs.sendMessage(tab.id, actionMessage);
    return;
  } catch {
    // Content script may not be attached yet (e.g., tab opened before install).
  }

  try {
    const canInject =
      isMandatoryHostPermissionUrl(tab.url) ||
      (await chrome.permissions.contains({ origins: [originPattern] }));
    if (!canInject) return;

    await chrome.scripting.executeScript({
      target: { tabId: tab.id, allFrames: false },
      files: ["content/inline-suggest.js"],
    });
    await chrome.tabs.sendMessage(tab.id, actionMessage);
  } catch {
    // Ignore tabs that disallow script injection.
  }
}

/**
 * Injects the isolated-world autofill content script into the target tab and
 * delivers transient credentials without logging or persisting them.
 *
 * @param {{ tabId?: number | null, username?: string, password?: string, totpCode?: string }} payload
 */
async function handleInjectAutofill(payload) {
  const username = typeof payload?.username === "string" ? payload.username : "";
  const password = typeof payload?.password === "string" ? payload.password : "";
  const totpCode = typeof payload?.totpCode === "string" ? payload.totpCode : "";

  if (!username && !password && !totpCode) {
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
    target: { tabId: tab.id, allFrames: false },
    files: ["content/autofill.js"],
  });

  const fillMessage = {
    type: "FILL_CREDENTIALS",
    username,
    password,
  };
  if (totpCode) {
    fillMessage.totpCode = totpCode;
  }

  const fillResult = await chrome.tabs.sendMessage(tab.id, fillMessage);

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

/**
 * Fetches one-shot credentials from the vault and injects them into the target tab
 * on explicit user click inside the Popup or Side Panel.
 *
 * @param {{ tabId?: number | null, matchId?: string, hostname?: string, allowTitleMatch?: boolean, vaultTabId?: number | null }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleFillFromPanel(payload, sender) {
  if (sender?.tab) {
    return { ok: false, error: "FILL_FROM_PANEL is restricted to extension UI surfaces." };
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

  const tabHostname = extractRawHostname(tab.url);
  if (!tabHostname) {
    return { ok: false, error: "Autofill is only supported on http:// and https:// pages." };
  }

  const requestedHost =
    typeof payload?.hostname === "string" ? payload.hostname.trim().toLowerCase().replace(/\.+$/, "") : "";
  if (requestedHost && requestedHost !== tabHostname) {
    return {
      ok: false,
      reason: "hostname_mismatch",
      error: "Active tab domain changed. Refresh matching logins and try again.",
    };
  }

  const cred = await handleFetchCredential(
    {
      matchId: payload?.matchId,
      hostname: tabHostname,
      allowTitleMatch: Boolean(payload?.allowTitleMatch),
      vaultTabId: payload?.vaultTabId,
    },
    {}
  );

  if (!cred?.ok) {
    return {
      ok: false,
      reason: cred?.reason || "vault_locked",
      error:
        cred?.reason === "vault_locked" || cred?.reason === "vault_closed"
          ? "Unlock eNotesMgr to fill this login."
          : "Could not retrieve login from eNotesMgr.",
    };
  }

  const fillOutcome = await handleInjectAutofill({
    tabId: tab.id,
    username: cred.username,
    password: cred.password,
    totpCode: cred.totpCode,
  });

  return {
    ...fillOutcome,
    totpCode: cred.totpCode || "",
    noteTitle: cred.noteTitle || "",
    label: cred.label || "",
  };
}

/**
 * Broadcasts VAULT_LOCKED to all open web tabs and extension UI surfaces so
 * cached suggestions and transient password fields wipe immediately.
 */
async function handleVaultLockedBroadcast() {
  const allTabs = await chrome.tabs.query({});
  for (const tab of allTabs) {
    if (tab?.id == null || !toOriginPattern(tab.url)) {
      continue;
    }
    try {
      await chrome.tabs.sendMessage(tab.id, { type: "VAULT_LOCKED" });
    } catch {
      // Tab may not have a content script attached.
    }
  }

  if (typeof chrome.runtime?.sendMessage === "function") {
    try {
      await chrome.runtime.sendMessage({ type: "VAULT_LOCKED" });
    } catch {
      // No popup or side panel currently open.
    }
  }

  return { ok: true };
}

/**
 * Reads mute state for a given hostname (or active tab hostname).
 *
 * @param {{ hostname?: string }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleGetMuteState(payload, sender) {
  let host = typeof payload?.hostname === "string" ? payload.hostname : "";
  if (!host && sender?.tab?.url) {
    host = extractRawHostname(sender.tab.url) || "";
  }
  if (!host) {
    const activeTab = await getActiveBrowserTab();
    host = extractRawHostname(activeTab?.url) || "";
  }

  const domain = normalizeMuteDomain(host);
  const mutedDomains = await getMutedDomains();
  return {
    ok: true,
    domain,
    muted: Boolean(domain && mutedDomains.includes(domain)),
    mutedDomains,
  };
}

/**
 * Toggles or explicitly sets inline-suggest mute state for a domain and notifies open tabs.
 *
 * @param {{ hostname?: string, muted?: boolean }} payload
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleToggleMuteDomain(payload, sender) {
  let host = typeof payload?.hostname === "string" ? payload.hostname : "";
  if (!host && sender?.tab?.url) {
    host = extractRawHostname(sender.tab.url) || "";
  }
  if (!host) {
    const activeTab = await getActiveBrowserTab();
    host = extractRawHostname(activeTab?.url) || "";
  }

  const domain = normalizeMuteDomain(host);
  if (!domain) {
    return { ok: false, error: "No valid domain to update." };
  }

  const current = new Set(await getMutedDomains());
  const nextMuted = typeof payload?.muted === "boolean" ? payload.muted : !current.has(domain);

  if (nextMuted) {
    current.add(domain);
  } else {
    current.delete(domain);
  }

  const mutedDomains = Array.from(current).sort();
  await chrome.storage.local.set({ [MUTED_DOMAINS_STORAGE_KEY]: mutedDomains });

  const allTabs = await chrome.tabs.query({});
  for (const tab of allTabs) {
    if (tab?.id == null) continue;
    const tabDomain = extractLookupDomain(tab.url);
    if (tabDomain !== domain) continue;
    try {
      await chrome.tabs.sendMessage(tab.id, {
        type: "MUTE_STATE_CHANGED",
        domain,
        muted: nextMuted,
      });
    } catch {
      // Tab may not have inline-suggest attached.
    }
  }

  return {
    ok: true,
    domain,
    muted: nextMuted,
    mutedDomains,
  };
}

// --- Top-level synchronous MV3 event registrations ---

chrome.runtime.onInstalled.addListener(async () => {
  try {
    const existing = await chrome.storage.local.get([
      VAULT_URL_STORAGE_KEY,
      MUTED_DOMAINS_STORAGE_KEY,
    ]);
    const updates = {};
    if (!normalizeVaultBaseUrl(existing?.[VAULT_URL_STORAGE_KEY])) {
      updates[VAULT_URL_STORAGE_KEY] = DEFAULT_VAULT_BASE_URL;
    }
    if (!Array.isArray(existing?.[MUTED_DOMAINS_STORAGE_KEY])) {
      updates[MUTED_DOMAINS_STORAGE_KEY] = [];
    }
    if (Object.keys(updates).length > 0) {
      await chrome.storage.local.set(updates);
    }
    await registerContextMenus();
  } catch {
    // Non-fatal initialization guard.
  }
});

if (chrome.runtime?.onStartup?.addListener) {
  chrome.runtime.onStartup.addListener(async () => {
    try {
      await registerContextMenus();
    } catch {
      // Non-fatal startup guard.
    }
  });
}

if (chrome.contextMenus?.onClicked?.addListener) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    const action = CONTEXT_MENU_ACTION_BY_ID[info?.menuItemId];
    if (!action) return;
    if (typeof info?.frameId === "number" && info.frameId !== 0) return;
    const targetTab = tab && tab.id != null ? tab : await getActiveBrowserTab();
    await dispatchTabActionMessage(targetTab, {
      type: "CONTEXT_MENU_ACTION",
      action,
    });
  });
}

chrome.commands.onCommand.addListener(async (command) => {
  if (command === "trigger-autofill") {
    try {
      const targetTab = await getActiveBrowserTab();
      await dispatchTabActionMessage(targetTab, { type: "TRIGGER_AUTOFILL_SHORTCUT" });
    } catch {
      // Non-fatal shortcut error guard.
    }
    return;
  }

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

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) {
    return false;
  }
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "GET_ACTIVE_TAB_INFO") {
    (async () => {
      try {
        const [tab, vaultBaseUrl, mutedDomains] = await Promise.all([
          getActiveBrowserTab(),
          getConfiguredVaultBaseUrl(),
          getMutedDomains(),
        ]);
        sendResponse({ ok: true, ...summarizeTab(tab, vaultBaseUrl, mutedDomains) });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to read active tab." });
      }
    })();
    return true;
  }

  if (message.type === "OPEN_VAULT_FOR_DOMAIN" || message.type === "FIND_LOGIN") {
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

  if (message.type === "OPEN_OR_FOCUS_VAULT") {
    (async () => {
      try {
        const result = await handleOpenOrFocusVault(message);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to focus eNotesMgr." });
      }
    })();
    return true;
  }

  if (message.type === "QUERY_DOMAIN_MATCHES") {
    (async () => {
      try {
        const result = await handleQueryDomainMatches(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({
          ok: false,
          unlocked: false,
          reason: err?.message || "query_failed",
          matches: [],
        });
      }
    })();
    return true;
  }

  if (message.type === "FETCH_CREDENTIAL") {
    (async () => {
      try {
        const result = await handleFetchCredential(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, reason: err?.message || "fetch_failed" });
      }
    })();
    return true;
  }

  if (message.type === "GET_EXTENSION_CONTEXT") {
    (async () => {
      try {
        const result = await handleGetExtensionContext(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({
          ok: false,
          unlocked: false,
          reason: err?.message || "context_failed",
          aliasBaseEmail: "",
          savedDomainIndex: [],
          phishingRisk: { level: "safe", code: "safe", reason: "", matchedNoteName: "" },
        });
      }
    })();
    return true;
  }

  if (message.type === "GENERATE_PASSWORD") {
    (async () => {
      try {
        const result = await handleGeneratePassword(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, reason: err?.message || "generate_failed", password: "" });
      }
    })();
    return true;
  }

  if (message.type === "SAVE_OR_UPDATE_LOGIN") {
    (async () => {
      try {
        const result = await handleSaveOrUpdateLogin(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, reason: err?.message || "save_failed" });
      }
    })();
    return true;
  }

  if (message.type === "FILL_FROM_PANEL") {
    (async () => {
      try {
        const result = await handleFillFromPanel(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Autofill failed." });
      }
    })();
    return true;
  }

  if (message.type === "VAULT_LOCKED") {
    (async () => {
      try {
        const result = await handleVaultLockedBroadcast();
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to broadcast lock." });
      }
    })();
    return true;
  }

  if (message.type === "GET_MUTE_STATE") {
    (async () => {
      try {
        const result = await handleGetMuteState(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to check mute state." });
      }
    })();
    return true;
  }

  if (message.type === "TOGGLE_MUTE_DOMAIN") {
    (async () => {
      try {
        const result = await handleToggleMuteDomain(message, sender);
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Failed to update mute state." });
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
