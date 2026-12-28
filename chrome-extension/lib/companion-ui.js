// Shared MV3 v2 UI controller for eNotesMgr Companion Popup and Side Panel.
// Strictly follows MV3 CSP (no inline handlers), synchronous user-gesture API rules,
// live Matching Logins sync, 30s self-clearing 2FA clipboard guard, and instant lock wipe.

import {
  DEFAULT_VAULT_BASE_URL,
  MUTED_DOMAINS_STORAGE_KEY,
  VAULT_URL_STORAGE_KEY,
  extractLookupDomain,
  extractOrigin,
  extractRawHostname,
  isDomainMuted,
  isMandatoryHostPermissionUrl,
  isVaultTabUrl,
  normalizeVaultBaseUrl,
  resolveVaultBaseUrl,
  toOriginPattern,
} from "./domain.js";

const TOTP_CLEAR_MS = 30000;

/**
 * Initializes the shared companion interface for either "popup" or "sidepanel".
 *
 * @param {{ surface: "popup" | "sidepanel" }} options
 */
export function initCompanionUI({ surface }) {
  const domainValueEl = document.getElementById("active-domain");
  const permissionPillEl = document.getElementById("permission-pill");
  const muteToggleRow = document.getElementById("mute-toggle-row");
  const muteCheckbox = document.getElementById("mute-domain-checkbox");
  const muteLabelEl = document.getElementById("mute-domain-label");
  const matchesContainer = document.getElementById("matches-container");
  const refreshMatchesBtn = document.getElementById("refresh-matches-btn");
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
    url: "",
    domain: null,
    hostname: null,
    origin: null,
    originPattern: null,
    isVaultTab: false,
    isMandatoryHost: false,
    hasOriginPermission: false,
    muted: false,
    vaultBaseUrl: DEFAULT_VAULT_BASE_URL,
    vaultUnlocked: false,
    bridgeDisabled: false,
    vaultReason: "vault_closed",
    vaultTabId: null,
    matches: [],
    loadingMatches: false,
    querySeq: 0,
    totpClearTimer: null,
    pendingTotpCode: "",
  };

  function clearChildren(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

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

  function cancelTotpAutoClear() {
    if (state.totpClearTimer !== null) {
      clearTimeout(state.totpClearTimer);
      state.totpClearTimer = null;
    }
    state.pendingTotpCode = "";
  }

  function clearSensitiveInputs() {
    if (passwordInput) passwordInput.value = "";
    resetPasswordVisibility();
  }

  function wipeVaultViewOnLock() {
    clearSensitiveInputs();
    cancelTotpAutoClear();
    state.querySeq++;
    state.vaultUnlocked = false;
    state.bridgeDisabled = false;
    state.vaultReason = "vault_locked";
    state.vaultTabId = null;
    state.matches = [];
    state.loadingMatches = false;
    renderTabState();
    renderMatches();
  }

  async function copyTotpWithAutoClear(totpCode) {
    if (!totpCode) return false;
    let copied = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(totpCode);
        copied = true;
      }
    } catch {
      copied = false;
    }

    if (copied) {
      cancelTotpAutoClear();
      state.pendingTotpCode = totpCode;
      state.totpClearTimer = setTimeout(() => {
        state.totpClearTimer = null;
        const expected = state.pendingTotpCode;
        state.pendingTotpCode = "";
        (async () => {
          try {
            if (
              expected &&
              navigator.clipboard &&
              typeof navigator.clipboard.readText === "function" &&
              typeof navigator.clipboard.writeText === "function"
            ) {
              const current = await navigator.clipboard.readText();
              if (current === expected) {
                await navigator.clipboard.writeText("");
              }
            }
          } catch {
            // Clipboard read permission may be unavailable; never overwrite unrelated data.
          }
        })();
      }, TOTP_CLEAR_MS);
    }

    return copied;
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
      } else if (state.isVaultTab) {
        permissionPillEl.textContent = "eNotesMgr Vault";
        permissionPillEl.dataset.state = "granted";
      } else if (state.muted) {
        permissionPillEl.textContent = "Inline paused";
        permissionPillEl.dataset.state = "warn";
      } else if (state.vaultUnlocked && !state.bridgeDisabled) {
        permissionPillEl.textContent = "Vault connected";
        permissionPillEl.dataset.state = "granted";
      } else if (state.hasOriginPermission) {
        permissionPillEl.textContent = "Vault locked";
        permissionPillEl.dataset.state = "prompt";
      } else {
        permissionPillEl.textContent = "Ask on click";
        permissionPillEl.dataset.state = "prompt";
      }
    }

    if (muteToggleRow && muteCheckbox && muteLabelEl) {
      const showMute = Boolean(state.domain && state.originPattern && !state.isVaultTab);
      muteToggleRow.hidden = !showMute;
      if (showMute) {
        muteCheckbox.checked = Boolean(state.muted);
        muteLabelEl.textContent = `Pause inline icon on ${state.domain}`;
      }
    }

    const canFill = Boolean(state.originPattern && state.tabId != null && !state.isVaultTab);
    if (fillBtn) {
      fillBtn.disabled = !canFill;
    }

    if (revokeBtn) {
      revokeBtn.hidden = !(
        state.originPattern &&
        state.hasOriginPermission &&
        !state.isMandatoryHost
      );
    }

    if (lookupBtn) {
      lookupBtn.textContent = state.domain
        ? `Find "${state.domain}" in eNotesMgr`
        : "Open eNotesMgr Vault";
    }
  }

  function createMatchRow(item, isTitleMatch) {
    const row = document.createElement("div");
    row.className = isTitleMatch ? "match-row is-title-match" : "match-row";

    const meta = document.createElement("div");
    meta.className = "match-meta";

    const titleLine = document.createElement("div");
    titleLine.className = "match-title-line";

    const titleEl = document.createElement("span");
    titleEl.className = "match-title";
    const baseTitle = item.noteTitle || item.label || item.domain || "Saved login";
    titleEl.textContent =
      item.label && item.label !== baseTitle ? `${baseTitle} \u00B7 ${item.label}` : baseTitle;
    titleLine.appendChild(titleEl);

    if (item.hasTotp) {
      const badge = document.createElement("span");
      badge.className = "badge-2fa";
      badge.textContent = "2FA";
      titleLine.appendChild(badge);
    }

    const userEl = document.createElement("span");
    userEl.className = "match-user";
    userEl.textContent = item.username || "(no username)";

    meta.appendChild(titleLine);
    meta.appendChild(userEl);

    const fillItemBtn = document.createElement("button");
    fillItemBtn.type = "button";
    fillItemBtn.className = "btn btn-primary match-fill-btn";
    fillItemBtn.textContent = "Fill";
    fillItemBtn.addEventListener("click", async () => {
      const originPattern = state.originPattern;
      const tabId = state.tabId;
      const hostname = state.hostname;
      const domainLabel = state.domain || "this site";

      if (!originPattern || tabId == null || !hostname) {
        setStatus("Switch to an http:// or https:// login page to fill.", "error");
        return;
      }

      // CRITICAL MV3 USER-GESTURE RULE: request optional HTTP permission synchronously before any await.
      let permissionPromise = Promise.resolve(true);
      if (!state.hasOriginPermission) {
        permissionPromise = chrome.permissions.request({
          origins: [originPattern],
        });
      }

      fillItemBtn.disabled = true;
      setStatus(`Filling login on ${domainLabel}\u2026`, "info");

      let response = null;
      let totpCode = "";
      try {
        const granted = await permissionPromise;
        state.hasOriginPermission = Boolean(granted);
        renderTabState();

        if (!granted) {
          setStatus(`Site access was declined for ${domainLabel}.`, "error");
          return;
        }

        response = await chrome.runtime.sendMessage({
          type: "FILL_FROM_PANEL",
          tabId,
          matchId: item.matchId,
          hostname,
          allowTitleMatch: item.matchType === "title",
          vaultTabId: state.vaultTabId,
        });

        if (!response?.ok) {
          if (
            response?.reason === "vault_locked" ||
            response?.reason === "vault_closed" ||
            response?.reason === "bridge_disabled"
          ) {
            wipeVaultViewOnLock();
          }
          setStatus(response?.error || "Could not fill login on this tab.", "error");
          return;
        }

        totpCode = typeof response.totpCode === "string" ? response.totpCode : "";
        const totpCopied = totpCode ? await copyTotpWithAutoClear(totpCode) : false;

        if (response.filledCount > 0) {
          const filledLabel =
            response.filledUsername && response.filledPassword
              ? "Filled username & password"
              : response.filledPassword
                ? "Filled password"
                : "Filled username";
          setStatus(
            totpCopied
              ? `${filledLabel} & copied 2FA code (clears in 30s).`
              : `${filledLabel} on ${domainLabel}.`,
            "success"
          );
        } else if (totpCopied) {
          setStatus("No login form visible, but copied 2FA code (clears in 30s).", "warn");
        } else {
          setStatus("No visible login form found on this tab.", "warn");
        }
      } catch (err) {
        setStatus(err?.message || "Autofill failed.", "error");
      } finally {
        totpCode = "";
        if (response && typeof response === "object") {
          response.totpCode = "";
        }
        fillItemBtn.disabled = false;
      }
    });

    row.appendChild(meta);
    row.appendChild(fillItemBtn);
    return row;
  }

  function renderMatches() {
    if (!matchesContainer) return;
    clearChildren(matchesContainer);

    if (!state.originPattern || !state.hostname) {
      const msg = document.createElement("p");
      msg.className = "helper-text";
      msg.textContent = "Switch to an http:// or https:// website to view matching logins.";
      matchesContainer.appendChild(msg);
      return;
    }

    if (state.isVaultTab) {
      const msg = document.createElement("p");
      msg.className = "helper-text";
      msg.textContent =
        "You are viewing eNotesMgr. Switch to a website tab to fill saved logins.";
      matchesContainer.appendChild(msg);
      return;
    }

    if (state.loadingMatches) {
      const msg = document.createElement("p");
      msg.className = "helper-text";
      msg.textContent = "Checking eNotesMgr for matching logins\u2026";
      matchesContainer.appendChild(msg);
      return;
    }

    if (!state.vaultUnlocked || state.bridgeDisabled) {
      const msg = document.createElement("p");
      msg.className = "helper-text";
      if (state.bridgeDisabled) {
        msg.textContent = "Browser autofill bridge is turned off in eNotesMgr Settings.";
      } else if (state.vaultReason === "vault_closed") {
        msg.textContent = "Open and unlock eNotesMgr in a browser tab to see matching logins.";
      } else {
        msg.textContent = "Your eNotesMgr vault is currently locked.";
      }
      matchesContainer.appendChild(msg);

      const unlockBtn = document.createElement("button");
      unlockBtn.type = "button";
      unlockBtn.className = "btn btn-primary btn-full";
      unlockBtn.textContent = "Unlock eNotesMgr to see logins";
      unlockBtn.addEventListener("click", async () => {
        unlockBtn.disabled = true;
        try {
          const res = await chrome.runtime.sendMessage({ type: "OPEN_OR_FOCUS_VAULT" });
          if (res?.ok && surface === "popup") {
            window.close();
          }
        } catch (err) {
          setStatus(err?.message || "Could not focus eNotesMgr.", "error");
        } finally {
          unlockBtn.disabled = false;
        }
      });
      matchesContainer.appendChild(unlockBtn);
      return;
    }

    const domainMatches = state.matches.filter((m) => m.matchType === "domain");
    const titleMatches = state.matches.filter((m) => m.matchType !== "domain");

    if (domainMatches.length === 0 && titleMatches.length === 0) {
      const msg = document.createElement("p");
      msg.className = "helper-text";
      msg.textContent = `No matching logins found for ${state.domain || state.hostname}.`;
      matchesContainer.appendChild(msg);
      return;
    }

    const list = document.createElement("div");
    list.className = "match-list";

    for (const item of domainMatches) {
      list.appendChild(createMatchRow(item, false));
    }

    if (titleMatches.length > 0) {
      const warn = document.createElement("div");
      warn.className = "match-warn-header";
      warn.textContent = "\u26A0 Verify domain (title match)";
      list.appendChild(warn);

      for (const item of titleMatches) {
        list.appendChild(createMatchRow(item, true));
      }
    }

    matchesContainer.appendChild(list);
  }

  async function queryMatchingLogins() {
    if (!state.originPattern || !state.hostname || state.isVaultTab) {
      state.vaultUnlocked = false;
      state.bridgeDisabled = false;
      state.matches = [];
      state.loadingMatches = false;
      renderTabState();
      renderMatches();
      return;
    }

    const seq = ++state.querySeq;
    state.loadingMatches = true;
    renderMatches();

    try {
      const res = await chrome.runtime.sendMessage({
        type: "QUERY_DOMAIN_MATCHES",
        hostname: state.hostname,
        topOrigin: state.origin || "",
      });

      if (seq !== state.querySeq) {
        return;
      }

      state.loadingMatches = false;
      state.vaultUnlocked = Boolean(res?.unlocked);
      state.bridgeDisabled = Boolean(res?.bridgeDisabled);
      state.vaultReason = res?.reason || (state.vaultUnlocked ? "" : "vault_locked");
      state.vaultTabId = typeof res?.vaultTabId === "number" ? res.vaultTabId : null;
      state.matches =
        state.vaultUnlocked && !state.bridgeDisabled && Array.isArray(res?.matches)
          ? res.matches
          : [];
    } catch {
      if (seq !== state.querySeq) {
        return;
      }
      state.loadingMatches = false;
      state.vaultUnlocked = false;
      state.bridgeDisabled = false;
      state.vaultReason = "vault_closed";
      state.vaultTabId = null;
      state.matches = [];
    }

    renderTabState();
    renderMatches();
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
        const url = activeTab?.url || "";
        const stored = await chrome.storage.local.get([
          VAULT_URL_STORAGE_KEY,
          MUTED_DOMAINS_STORAGE_KEY,
        ]);
        const baseUrl = resolveVaultBaseUrl(stored?.[VAULT_URL_STORAGE_KEY]);
        const hostname = extractRawHostname(url);
        info = {
          tabId: activeTab?.id ?? null,
          windowId: currentWindow?.id ?? null,
          url,
          domain: extractLookupDomain(url),
          hostname,
          origin: extractOrigin(url),
          originPattern: toOriginPattern(url),
          isVaultTab: isVaultTabUrl(url, baseUrl),
          isMandatoryHost: isMandatoryHostPermissionUrl(url),
          muted: isDomainMuted(hostname, stored?.[MUTED_DOMAINS_STORAGE_KEY]),
        };
      }

      state.tabId = info.tabId ?? null;
      state.windowId = info.windowId ?? state.windowId;
      state.url = info.url || "";
      state.domain = info.domain ?? null;
      state.hostname = info.hostname ?? extractRawHostname(state.url);
      state.origin = info.origin ?? extractOrigin(state.url);
      state.originPattern = info.originPattern ?? null;
      state.isVaultTab = Boolean(info.isVaultTab);
      state.isMandatoryHost = Boolean(
        info.isMandatoryHost ?? isMandatoryHostPermissionUrl(state.url)
      );
      state.muted = Boolean(info.muted);

      if (state.originPattern) {
        state.hasOriginPermission = await chrome.permissions.contains({
          origins: [state.originPattern],
        });
      } else {
        state.hasOriginPermission = false;
      }

      renderTabState();
      await queryMatchingLogins();
    } catch {
      renderTabState();
      renderMatches();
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

  if (refreshMatchesBtn) {
    refreshMatchesBtn.addEventListener("click", () => {
      queryMatchingLogins();
    });
  }

  if (muteCheckbox) {
    muteCheckbox.addEventListener("change", async () => {
      if (!state.hostname && !state.domain) return;
      const desiredMuted = Boolean(muteCheckbox.checked);
      try {
        const res = await chrome.runtime.sendMessage({
          type: "TOGGLE_MUTE_DOMAIN",
          hostname: state.hostname || state.domain,
          muted: desiredMuted,
        });
        if (res?.ok) {
          state.muted = Boolean(res.muted);
          renderTabState();
          setStatus(
            state.muted
              ? `Paused inline icon on ${res.domain}.`
              : `Resumed inline icon on ${res.domain}.`,
            "info"
          );
        }
      } catch (err) {
        muteCheckbox.checked = Boolean(state.muted);
        setStatus(err?.message || "Could not update inline icon setting.", "error");
      }
    });
  }

  if (lookupBtn) {
    lookupBtn.addEventListener("click", async () => {
      lookupBtn.disabled = true;
      setStatus("Opening eNotesMgr\u2026", "info");
      try {
        const res = await chrome.runtime.sendMessage({
          type: "FIND_LOGIN",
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
      // Request optional per-origin HTTP permission synchronously before ANY await.
      let permissionPromise = Promise.resolve(true);
      if (!state.hasOriginPermission) {
        permissionPromise = chrome.permissions.request({
          origins: [originPattern],
        });
      }

      if (fillBtn) fillBtn.disabled = true;
      setStatus(
        state.hasOriginPermission
          ? `Filling login form on ${domainLabel}\u2026`
          : `Requesting access to ${domainLabel}\u2026`,
        "info"
      );

      try {
        const granted = await permissionPromise;
        state.hasOriginPermission = Boolean(granted);
        renderTabState();

        if (!granted) {
          setStatus(`Site access was declined for ${domainLabel}.`, "error");
          return;
        }

        setStatus(`Filling login form on ${domainLabel}\u2026`, "info");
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
          fillBtn.disabled = !Boolean(state.originPattern && state.tabId != null && !state.isVaultTab);
        }
      }
    });
  }

  if (revokeBtn) {
    revokeBtn.addEventListener("click", async () => {
      if (!state.originPattern || state.isMandatoryHost) return;
      const targetDomain = state.domain || state.originPattern;
      try {
        const removed = await chrome.permissions.remove({
          origins: [state.originPattern],
        });
        if (removed) {
          state.hasOriginPermission = false;
          renderTabState();
          setStatus(`Revoked optional HTTP access for ${targetDomain}.`, "info");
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
        await refreshActiveTab();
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
        await refreshActiveTab();
      } catch (err) {
        setSettingsFeedback(err?.message || "Could not reset URL.", "error");
      }
    });
  }

  // Wipe password input whenever the popup/panel hides or closes.
  window.addEventListener("pagehide", () => {
    clearSensitiveInputs();
    cancelTotpAutoClear();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      clearSensitiveInputs();
    }
  });

  // Instant wipe when eNotesMgr locks or logs out.
  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender) => {
      if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) {
        return false;
      }
      if (message?.type === "VAULT_LOCKED") {
        wipeVaultViewOnLock();
      }
      return false;
    });
  }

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
      if (areaName !== "local") return;
      if (changes[VAULT_URL_STORAGE_KEY]) {
        state.vaultBaseUrl = resolveVaultBaseUrl(changes[VAULT_URL_STORAGE_KEY].newValue);
        if (vaultUrlInput && document.activeElement !== vaultUrlInput) {
          vaultUrlInput.value = state.vaultBaseUrl;
        }
        refreshActiveTab();
      }
      if (changes[MUTED_DOMAINS_STORAGE_KEY]) {
        state.muted = isDomainMuted(
          state.hostname || state.domain,
          changes[MUTED_DOMAINS_STORAGE_KEY].newValue
        );
        renderTabState();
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
