// Shared MV3 UI controller for eNotesMgr Companion Popup and Side Panel.
// Strictly follows MV3 CSP (no inline handlers) and synchronous user-gesture API rules.

import {
  DEFAULT_VAULT_BASE_URL,
  VAULT_URL_STORAGE_KEY,
  extractLookupDomain,
  normalizeVaultBaseUrl,
  resolveVaultBaseUrl,
  toOriginPattern,
} from "./domain.js";

/**
 * Initializes the shared companion interface for either "popup" or "sidepanel".
 *
 * @param {{ surface: "popup" | "sidepanel" }} options
 */
export function initCompanionUI({ surface }) {
  const domainValueEl = document.getElementById("active-domain");
  const permissionPillEl = document.getElementById("permission-pill");
  const lookupBtn = document.getElementById("lookup-btn");
  const openSidePanelBtn = document.getElementById("open-sidepanel-btn");
  const autofillForm = document.getElementById("autofill-form");
  const usernameInput = document.getElementById("autofill-username");
  const passwordInput = document.getElementById("autofill-password");
  const togglePasswordBtn = document.getElementById("toggle-password-btn");
  const clearInputsBtn = document.getElementById("clear-inputs-btn");
  const fillBtn = document.getElementById("fill-btn");
  const revokeBtn = document.getElementById("revoke-permission-btn");
  const statusEl = document.getElementById("status-banner");
  const settingsForm = document.getElementById("settings-form");
  const vaultUrlInput = document.getElementById("vault-url-input");
  const resetVaultUrlBtn = document.getElementById("reset-vault-url-btn");
  const settingsFeedbackEl = document.getElementById("settings-feedback");

  const state = {
    tabId: null,
    windowId: null,
    domain: null,
    originPattern: null,
    hasOriginPermission: false,
    vaultBaseUrl: DEFAULT_VAULT_BASE_URL,
  };

  function setStatus(message, tone = "info") {
    if (!statusEl) return;
    if (!message) {
      statusEl.hidden = true;
      statusEl.textContent = "";
      statusEl.dataset.tone = "";
      return;
    }
    statusEl.hidden = false;
    statusEl.dataset.tone = tone;
    statusEl.textContent = message;
  }

  function setSettingsFeedback(message, tone = "info") {
    if (!settingsFeedbackEl) return;
    if (!message) {
      settingsFeedbackEl.hidden = true;
      settingsFeedbackEl.textContent = "";
      settingsFeedbackEl.dataset.tone = "";
      return;
    }
    settingsFeedbackEl.hidden = false;
    settingsFeedbackEl.dataset.tone = tone;
    settingsFeedbackEl.textContent = message;
  }

  function resetPasswordVisibility() {
    if (!passwordInput || !togglePasswordBtn) return;
    passwordInput.type = "password";
    togglePasswordBtn.textContent = "Show";
    togglePasswordBtn.setAttribute("aria-pressed", "false");
  }

  function clearSensitiveInputs() {
    if (passwordInput) passwordInput.value = "";
    resetPasswordVisibility();
  }

  function renderTabState() {
    if (domainValueEl) {
      if (state.domain) {
        domainValueEl.textContent = state.domain;
        domainValueEl.classList.remove("is-muted");
      } else {
        domainValueEl.textContent = "No http(s) site active";
        domainValueEl.classList.add("is-muted");
      }
    }

    if (permissionPillEl) {
      if (!state.originPattern) {
        permissionPillEl.textContent = "Unsupported page";
        permissionPillEl.dataset.state = "unsupported";
      } else if (state.hasOriginPermission) {
        permissionPillEl.textContent = "Site access granted";
        permissionPillEl.dataset.state = "granted";
      } else {
        permissionPillEl.textContent = "Ask on click";
        permissionPillEl.dataset.state = "prompt";
      }
    }

    const canFill = Boolean(state.originPattern && state.tabId != null);
    if (fillBtn) {
      fillBtn.disabled = !canFill;
    }

    if (revokeBtn) {
      revokeBtn.hidden = !(state.originPattern && state.hasOriginPermission);
    }

    if (lookupBtn) {
      lookupBtn.textContent = state.domain
        ? `Look up "${state.domain}" in eNotesMgr`
        : "Open eNotesMgr Vault";
    }
  }

  async function refreshActiveTab() {
    try {
      let info = null;
      const response = await chrome.runtime.sendMessage({ type: "GET_ACTIVE_TAB_INFO" });
      if (response?.ok) {
        info = response;
      }

      if (!info || info.windowId == null) {
        const currentWindow = await chrome.windows.getCurrent({ populate: true });
        const activeTab = currentWindow?.tabs?.find((t) => t.active) || null;
        info = {
          tabId: activeTab?.id ?? null,
          windowId: currentWindow?.id ?? null,
          domain: extractLookupDomain(activeTab?.url),
          originPattern: toOriginPattern(activeTab?.url),
        };
      }

      state.tabId = info.tabId ?? null;
      state.windowId = info.windowId ?? state.windowId;
      state.domain = info.domain ?? null;
      state.originPattern = info.originPattern ?? null;

      if (state.originPattern) {
        state.hasOriginPermission = await chrome.permissions.contains({
          origins: [state.originPattern],
        });
      } else {
        state.hasOriginPermission = false;
      }

      renderTabState();
    } catch {
      renderTabState();
    }
  }

  async function loadVaultSettings() {
    try {
      const stored = await chrome.storage.local.get(VAULT_URL_STORAGE_KEY);
      state.vaultBaseUrl = resolveVaultBaseUrl(stored?.[VAULT_URL_STORAGE_KEY]);
      if (vaultUrlInput) {
        vaultUrlInput.value = state.vaultBaseUrl;
      }
    } catch {
      state.vaultBaseUrl = DEFAULT_VAULT_BASE_URL;
      if (vaultUrlInput) {
        vaultUrlInput.value = DEFAULT_VAULT_BASE_URL;
      }
    }
  }

  // --- Event Listeners (zero inline handlers) ---

  if (lookupBtn) {
    lookupBtn.addEventListener("click", async () => {
      lookupBtn.disabled = true;
      setStatus("Opening eNotesMgr…", "info");
      try {
        const res = await chrome.runtime.sendMessage({
          type: "OPEN_VAULT_FOR_DOMAIN",
          domain: state.domain || "",
        });
        if (res?.ok) {
          const verb = res.action === "focused" ? "Focused" : "Opened";
          const targetLabel = state.domain ? ` for ${state.domain}` : "";
          setStatus(`${verb} eNotesMgr${targetLabel}.`, "success");
          if (surface === "popup") {
            window.close();
          }
        } else {
          setStatus(res?.error || "Could not open eNotesMgr.", "error");
        }
      } catch (err) {
        setStatus(err?.message || "Could not open eNotesMgr.", "error");
      } finally {
        lookupBtn.disabled = false;
      }
    });
  }

  if (openSidePanelBtn) {
    openSidePanelBtn.addEventListener("click", async () => {
      const windowId = state.windowId;
      if (windowId == null) {
        setStatus("Window not ready yet. Click again to open Side Panel.", "error");
        return;
      }
      // CRITICAL MV3 USER-GESTURE RULE: invoke chrome.sidePanel.open synchronously before any await.
      const openPromise = chrome.sidePanel.open({ windowId });
      try {
        await openPromise;
        window.close();
      } catch (err) {
        setStatus(err?.message || "Could not open Side Panel.", "error");
      }
    });
  }

  if (togglePasswordBtn && passwordInput) {
    togglePasswordBtn.addEventListener("click", () => {
      const reveal = passwordInput.type === "password";
      passwordInput.type = reveal ? "text" : "password";
      togglePasswordBtn.textContent = reveal ? "Hide" : "Show";
      togglePasswordBtn.setAttribute("aria-pressed", String(reveal));
    });
  }

  if (clearInputsBtn) {
    clearInputsBtn.addEventListener("click", () => {
      if (usernameInput) usernameInput.value = "";
      clearSensitiveInputs();
      setStatus("", "info");
    });
  }

  if (autofillForm) {
    autofillForm.addEventListener("submit", async (event) => {
      event.preventDefault();

      const username = usernameInput ? usernameInput.value : "";
      const password = passwordInput ? passwordInput.value : "";
      const originPattern = state.originPattern;
      const tabId = state.tabId;
      const domainLabel = state.domain || "this site";

      if (!originPattern || tabId == null) {
        setStatus("Switch to an http:// or https:// login page to autofill.", "error");
        return;
      }

      if (!username && !password) {
        setStatus("Paste a username or password copied from eNotesMgr first.", "error");
        return;
      }

      // CRITICAL MV3 USER-GESTURE RULE:
      // Request ONLY this active tab's specific origin synchronously before ANY await.
      const permissionPromise = chrome.permissions.request({
        origins: [originPattern],
      });

      if (fillBtn) fillBtn.disabled = true;
      setStatus(`Requesting access to ${domainLabel}…`, "info");

      try {
        const granted = await permissionPromise;
        state.hasOriginPermission = Boolean(granted);
        renderTabState();

        if (!granted) {
          setStatus(`Site access was declined for ${domainLabel}.`, "error");
          return;
        }

        setStatus(`Filling login form on ${domainLabel}…`, "info");
        const response = await chrome.runtime.sendMessage({
          type: "INJECT_AUTOFILL",
          tabId,
          username,
          password,
        });

        if (response?.ok && response.filledCount > 0) {
          const filledLabel =
            response.filledUsername && response.filledPassword
              ? "Filled username & password"
              : response.filledPassword
                ? "Filled password"
                : "Filled username";
          setStatus(`${filledLabel} on ${domainLabel}.`, "success");
          if (usernameInput) usernameInput.value = "";
        } else if (response?.ok) {
          setStatus("No visible login form found on this tab.", "warn");
        } else {
          setStatus(response?.error || "Autofill failed on this tab.", "error");
        }
      } catch (err) {
        setStatus(err?.message || "Autofill failed.", "error");
      } finally {
        // Immediately wipe password from the input after every fill attempt.
        clearSensitiveInputs();
        if (fillBtn) {
          fillBtn.disabled = !Boolean(state.originPattern && state.tabId != null);
        }
      }
    });
  }

  if (revokeBtn) {
    revokeBtn.addEventListener("click", async () => {
      if (!state.originPattern) return;
      const targetDomain = state.domain || state.originPattern;
      try {
        const removed = await chrome.permissions.remove({
          origins: [state.originPattern],
        });
        if (removed) {
          state.hasOriginPermission = false;
          renderTabState();
          setStatus(`Revoked site access for ${targetDomain}.`, "info");
        }
      } catch (err) {
        setStatus(err?.message || "Could not revoke site access.", "error");
      }
    });
  }

  if (settingsForm && vaultUrlInput) {
    settingsForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const normalized = normalizeVaultBaseUrl(vaultUrlInput.value);
      if (!normalized) {
        setSettingsFeedback(
          "Enter a valid http:// or https:// eNotesMgr URL (no credentials).",
          "error"
        );
        return;
      }

      try {
        await chrome.storage.local.set({ [VAULT_URL_STORAGE_KEY]: normalized });
        state.vaultBaseUrl = normalized;
        vaultUrlInput.value = normalized;
        setSettingsFeedback("Saved eNotesMgr vault URL.", "success");
      } catch (err) {
        setSettingsFeedback(err?.message || "Could not save vault URL.", "error");
      }
    });
  }

  if (resetVaultUrlBtn && vaultUrlInput) {
    resetVaultUrlBtn.addEventListener("click", async () => {
      try {
        await chrome.storage.local.set({
          [VAULT_URL_STORAGE_KEY]: DEFAULT_VAULT_BASE_URL,
        });
        state.vaultBaseUrl = DEFAULT_VAULT_BASE_URL;
        vaultUrlInput.value = DEFAULT_VAULT_BASE_URL;
        setSettingsFeedback("Reset to default GitHub Pages URL.", "info");
      } catch (err) {
        setSettingsFeedback(err?.message || "Could not reset URL.", "error");
      }
    });
  }

  // Wipe password input whenever the popup/panel hides or closes.
  window.addEventListener("pagehide", clearSensitiveInputs);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      clearSensitiveInputs();
    }
  });

  // Live sync active tab changes (essential for persistent Side Panel).
  if (chrome.tabs?.onActivated) {
    chrome.tabs.onActivated.addListener(() => {
      refreshActiveTab();
    });
  }
  if (chrome.tabs?.onUpdated) {
    chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
      if (tab?.active && (changeInfo.url || changeInfo.status === "complete")) {
        refreshActiveTab();
      }
    });
  }
  if (chrome.windows?.onFocusChanged) {
    chrome.windows.onFocusChanged.addListener((windowId) => {
      if (windowId !== chrome.windows.WINDOW_ID_NONE) {
        refreshActiveTab();
      }
    });
  }
  if (chrome.permissions?.onAdded) {
    chrome.permissions.onAdded.addListener(() => {
      refreshActiveTab();
    });
  }
  if (chrome.permissions?.onRemoved) {
    chrome.permissions.onRemoved.addListener(() => {
      refreshActiveTab();
    });
  }
  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === "local" && changes[VAULT_URL_STORAGE_KEY]) {
        state.vaultBaseUrl = resolveVaultBaseUrl(changes[VAULT_URL_STORAGE_KEY].newValue);
        if (vaultUrlInput && document.activeElement !== vaultUrlInput) {
          vaultUrlInput.value = state.vaultBaseUrl;
        }
      }
    });
  }

  // Eagerly capture current windowId for synchronous Side Panel open on click.
  (async () => {
    try {
      const win = await chrome.windows.getCurrent();
      if (win?.id != null && state.windowId == null) {
        state.windowId = win.id;
      }
    } catch {
      // Fallback handled by refreshActiveTab.
    }
  })();

  loadVaultSettings();
  refreshActiveTab();
}
