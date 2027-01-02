// Isolated-world vault bridge content script for eNotesMgr Companion (MV3 v2).
// Runs strictly in the top frame of the eNotesMgr web app tab.
// Translates extension runtime messages to same-origin window.postMessage calls
// with per-session nonce handshaking and zero persistent credential storage.

(() => {
  if (window.top !== window) {
    return;
  }
  if (globalThis.__ENOTESMGR_VAULT_BRIDGE_INSTALLED__) {
    return;
  }
  globalThis.__ENOTESMGR_VAULT_BRIDGE_INSTALLED__ = true;

  const BRIDGE_CHANNEL = "enotesmgr-companion-v2";
  const HANDSHAKE_TIMEOUT_MS = 1200;
  const REQUEST_TIMEOUT_MS = 3000;
  const SAVE_TIMEOUT_MS = 10000;

  let cachedSession = null;
  let handshakeInFlight = null;
  const pendingRequests = new Map();

  function createRequestId() {
    if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
      return globalThis.crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function sanitizeMetadataMatches(rawMatches) {
    if (!Array.isArray(rawMatches)) {
      return [];
    }
    const clean = [];
    for (const item of rawMatches) {
      if (!item || typeof item !== "object") continue;
      if (typeof item.matchId !== "string" || !item.matchId) continue;
      clean.push({
        matchId: item.matchId,
        noteId: typeof item.noteId === "string" ? item.noteId : "",
        noteTitle: typeof item.noteTitle === "string" ? item.noteTitle : "",
        label: typeof item.label === "string" ? item.label : "",
        username: typeof item.username === "string" ? item.username : "",
        domain: typeof item.domain === "string" ? item.domain : "",
        matchType: item.matchType === "title" ? "title" : "domain",
        hasPassword: Boolean(item.hasPassword),
        hasTotp: Boolean(item.hasTotp),
      });
    }
    return clean;
  }

  function postAndWait(payload, expectedType, timeoutMs) {
    return new Promise((resolve) => {
      const requestId = createRequestId();
      const timer = setTimeout(() => {
        pendingRequests.delete(requestId);
        resolve({ ok: false, reason: "timeout" });
      }, timeoutMs);

      pendingRequests.set(requestId, {
        expectedType,
        timer,
        resolve,
      });

      try {
        window.postMessage(
          {
            channel: BRIDGE_CHANNEL,
            ...payload,
            requestId,
          },
          window.location.origin
        );
      } catch {
        clearTimeout(timer);
        pendingRequests.delete(requestId);
        resolve({ ok: false, reason: "post_failed" });
      }
    });
  }

  function clearPendingOnLock() {
    for (const [reqId, entry] of pendingRequests.entries()) {
      clearTimeout(entry.timer);
      pendingRequests.delete(reqId);
      entry.resolve({ ok: false, unlocked: false, reason: "vault_locked" });
    }
  }

  async function notifyServiceWorkerVaultLocked() {
    try {
      await chrome.runtime.sendMessage({ type: "VAULT_LOCKED" });
    } catch {
      // Extension context or service worker may be waking or reloading.
    }
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) {
      return;
    }
    if (event.origin !== window.location.origin) {
      return;
    }
    const data = event.data;
    if (!data || typeof data !== "object" || data.channel !== BRIDGE_CHANNEL) {
      return;
    }

    if (data.type === "ENOTESMGR_VAULT_LOCKED") {
      if (
        cachedSession?.nonce &&
        typeof data.nonce === "string" &&
        data.nonce &&
        data.nonce !== cachedSession.nonce
      ) {
        return;
      }
      cachedSession = null;
      clearPendingOnLock();
      notifyServiceWorkerVaultLocked();
      return;
    }

    const requestId = typeof data.requestId === "string" ? data.requestId : "";
    if (!requestId) {
      return;
    }
    const pending = pendingRequests.get(requestId);
    if (!pending || data.type !== pending.expectedType) {
      return;
    }

    clearTimeout(pending.timer);
    pendingRequests.delete(requestId);
    pending.resolve(data);
  });

  async function ensureHandshake(forceRefresh = false) {
    if (
      !forceRefresh &&
      cachedSession &&
      cachedSession.ok &&
      cachedSession.nonce &&
      cachedSession.unlocked &&
      !cachedSession.bridgeDisabled
    ) {
      return cachedSession;
    }

    if (handshakeInFlight && !forceRefresh) {
      return await handshakeInFlight;
    }

    const promise = (async () => {
      const ack = await postAndWait(
        { type: "ENOTESMGR_BRIDGE_HELLO" },
        "ENOTESMGR_BRIDGE_ACK",
        HANDSHAKE_TIMEOUT_MS
      );

      if (!ack || ack.type !== "ENOTESMGR_BRIDGE_ACK") {
        cachedSession = null;
        return {
          ok: false,
          reason: ack?.reason === "timeout" ? "no_bridge" : ack?.reason || "no_bridge",
          nonce: "",
          unlocked: false,
          bridgeDisabled: false,
        };
      }

      const session = {
        ok: true,
        nonce: typeof ack.nonce === "string" ? ack.nonce : "",
        unlocked: Boolean(ack.unlocked),
        bridgeDisabled: Boolean(ack.bridgeDisabled),
      };
      cachedSession = session;
      return session;
    })();

    handshakeInFlight = promise;
    try {
      return await promise;
    } finally {
      if (handshakeInFlight === promise) {
        handshakeInFlight = null;
      }
    }
  }

  async function handleQueryMatches(message) {
    const hostname = typeof message.hostname === "string" ? message.hostname.trim() : "";
    const topOrigin = typeof message.topOrigin === "string" ? message.topOrigin.trim() : "";
    if (!hostname) {
      return { ok: false, unlocked: false, reason: "invalid_hostname", matches: [] };
    }

    let session = await ensureHandshake(false);
    if (!session.ok) {
      return {
        ok: false,
        unlocked: false,
        bridgeDisabled: false,
        reason: session.reason || "no_bridge",
        matches: [],
      };
    }

    if (session.bridgeDisabled) {
      return {
        ok: false,
        unlocked: Boolean(session.unlocked),
        bridgeDisabled: true,
        reason: "bridge_disabled",
        matches: [],
      };
    }

    if (!session.unlocked || !session.nonce) {
      return {
        ok: false,
        unlocked: false,
        bridgeDisabled: false,
        reason: "vault_locked",
        matches: [],
      };
    }

    let result = await postAndWait(
      {
        type: "ENOTESMGR_QUERY_MATCHES",
        nonce: session.nonce,
        hostname,
        topOrigin,
      },
      "ENOTESMGR_QUERY_MATCHES_RESULT",
      REQUEST_TIMEOUT_MS
    );

    let resultReason =
      typeof result?.reason === "string"
        ? result.reason
        : typeof result?.error === "string"
          ? result.error
          : undefined;

    if (resultReason === "invalid_nonce") {
      cachedSession = null;
      session = await ensureHandshake(true);
      if (!session.ok || session.bridgeDisabled || !session.unlocked || !session.nonce) {
        return {
          ok: false,
          unlocked: Boolean(session.unlocked),
          bridgeDisabled: Boolean(session.bridgeDisabled),
          reason: session.bridgeDisabled
            ? "bridge_disabled"
            : session.ok
              ? "vault_locked"
              : session.reason || "no_bridge",
          matches: [],
        };
      }
      result = await postAndWait(
        {
          type: "ENOTESMGR_QUERY_MATCHES",
          nonce: session.nonce,
          hostname,
          topOrigin,
        },
        "ENOTESMGR_QUERY_MATCHES_RESULT",
        REQUEST_TIMEOUT_MS
      );
      resultReason =
        typeof result?.reason === "string"
          ? result.reason
          : typeof result?.error === "string"
            ? result.error
            : undefined;
    }

    if (!result || result.type !== "ENOTESMGR_QUERY_MATCHES_RESULT") {
      return {
        ok: false,
        unlocked: Boolean(session.unlocked),
        bridgeDisabled: Boolean(session.bridgeDisabled),
        reason: resultReason || "timeout",
        matches: [],
      };
    }

    if (cachedSession) {
      cachedSession.unlocked = Boolean(result.unlocked);
      if (typeof result.bridgeDisabled === "boolean") {
        cachedSession.bridgeDisabled = result.bridgeDisabled;
      }
    }

    return {
      ok: Boolean(result.ok),
      unlocked: Boolean(result.unlocked),
      bridgeDisabled: Boolean(result.bridgeDisabled),
      reason: resultReason,
      matches: sanitizeMetadataMatches(result.matches),
    };
  }

  async function handleFetchCredential(message) {
    const matchId = typeof message.matchId === "string" ? message.matchId.trim() : "";
    const hostname = typeof message.hostname === "string" ? message.hostname.trim() : "";
    const allowTitleMatch = Boolean(message.allowTitleMatch);

    if (!matchId || !hostname) {
      return { ok: false, reason: "invalid_request" };
    }

    let session = await ensureHandshake(false);
    if (!session.ok || !session.nonce || !session.unlocked || session.bridgeDisabled) {
      session = await ensureHandshake(true);
    }

    if (!session.ok) {
      return { ok: false, reason: session.reason || "no_bridge" };
    }
    if (session.bridgeDisabled) {
      return { ok: false, reason: "bridge_disabled" };
    }
    if (!session.unlocked || !session.nonce) {
      return { ok: false, reason: "vault_locked" };
    }

    let result = await postAndWait(
      {
        type: "ENOTESMGR_FETCH_CREDENTIAL",
        nonce: session.nonce,
        matchId,
        hostname,
        allowTitleMatch,
      },
      "ENOTESMGR_FETCH_CREDENTIAL_RESULT",
      REQUEST_TIMEOUT_MS
    );

    let resultReason =
      typeof result?.reason === "string"
        ? result.reason
        : typeof result?.error === "string"
          ? result.error
          : undefined;

    if (resultReason === "invalid_nonce") {
      cachedSession = null;
      session = await ensureHandshake(true);
      if (!session.ok || session.bridgeDisabled || !session.unlocked || !session.nonce) {
        return {
          ok: false,
          reason: session.bridgeDisabled ? "bridge_disabled" : "vault_locked",
        };
      }
      result = await postAndWait(
        {
          type: "ENOTESMGR_FETCH_CREDENTIAL",
          nonce: session.nonce,
          matchId,
          hostname,
          allowTitleMatch,
        },
        "ENOTESMGR_FETCH_CREDENTIAL_RESULT",
        REQUEST_TIMEOUT_MS
      );
      resultReason =
        typeof result?.reason === "string"
          ? result.reason
          : typeof result?.error === "string"
            ? result.error
            : undefined;
    }

    if (!result || result.type !== "ENOTESMGR_FETCH_CREDENTIAL_RESULT") {
      return { ok: false, reason: resultReason || "timeout" };
    }

    return {
      ok: Boolean(result.ok),
      reason: resultReason,
      username: typeof result.username === "string" ? result.username : "",
      password: typeof result.password === "string" ? result.password : "",
      totpCode: typeof result.totpCode === "string" ? result.totpCode : "",
      noteTitle: typeof result.noteTitle === "string" ? result.noteTitle : "",
      label: typeof result.label === "string" ? result.label : "",
    };
  }

  function sanitizeDomainIndex(rawIndex) {
    if (!Array.isArray(rawIndex)) {
      return [];
    }
    const clean = [];
    for (const item of rawIndex) {
      if (!item || typeof item !== "object") continue;
      const domains = Array.isArray(item.domains)
        ? item.domains.filter((d) => typeof d === "string" && d.trim()).map((d) => d.trim().toLowerCase())
        : [];
      if (domains.length === 0) continue;
      clean.push({
        noteId: typeof item.noteId === "string" ? item.noteId : "",
        noteName: typeof item.noteName === "string" ? item.noteName : "",
        domains,
      });
    }
    return clean;
  }

  async function sendAuthenticatedBridgeRequest(payload, expectedType, timeoutMs = REQUEST_TIMEOUT_MS) {
    let session = await ensureHandshake(false);
    if (!session.ok || !session.nonce || !session.unlocked || session.bridgeDisabled) {
      session = await ensureHandshake(true);
    }

    if (!session.ok) {
      return { ok: false, unlocked: false, bridgeDisabled: false, reason: session.reason || "no_bridge" };
    }
    if (session.bridgeDisabled) {
      return { ok: false, unlocked: Boolean(session.unlocked), bridgeDisabled: true, reason: "bridge_disabled" };
    }
    if (!session.unlocked || !session.nonce) {
      return { ok: false, unlocked: false, bridgeDisabled: false, reason: "vault_locked" };
    }

    let result = await postAndWait(
      { ...payload, nonce: session.nonce },
      expectedType,
      timeoutMs
    );

    let resultReason =
      typeof result?.reason === "string"
        ? result.reason
        : typeof result?.error === "string"
          ? result.error
          : undefined;

    if (resultReason === "invalid_nonce") {
      cachedSession = null;
      session = await ensureHandshake(true);
      if (!session.ok || session.bridgeDisabled || !session.unlocked || !session.nonce) {
        return {
          ok: false,
          unlocked: Boolean(session.unlocked),
          bridgeDisabled: Boolean(session.bridgeDisabled),
          reason: session.bridgeDisabled ? "bridge_disabled" : "vault_locked",
        };
      }
      result = await postAndWait(
        { ...payload, nonce: session.nonce },
        expectedType,
        timeoutMs
      );
      resultReason =
        typeof result?.reason === "string"
          ? result.reason
          : typeof result?.error === "string"
            ? result.error
            : undefined;
    }

    if (!result || result.type !== expectedType) {
      return {
        ok: false,
        unlocked: Boolean(session.unlocked),
        bridgeDisabled: Boolean(session.bridgeDisabled),
        reason: resultReason || "timeout",
      };
    }

    return { ...result, reason: resultReason };
  }

  async function handleGetExtensionContext() {
    const result = await sendAuthenticatedBridgeRequest(
      { type: "ENOTESMGR_GET_EXTENSION_CONTEXT" },
      "ENOTESMGR_GET_EXTENSION_CONTEXT_RESULT",
      REQUEST_TIMEOUT_MS
    );

    if (!result.ok) {
      return {
        ok: false,
        unlocked: Boolean(result.unlocked),
        bridgeDisabled: Boolean(result.bridgeDisabled),
        reason: result.reason || "vault_locked",
        aliasBaseEmail: "",
        savedDomainIndex: [],
      };
    }

    return {
      ok: true,
      unlocked: Boolean(result.unlocked),
      bridgeDisabled: false,
      aliasBaseEmail: typeof result.aliasBaseEmail === "string" ? result.aliasBaseEmail : "",
      savedDomainIndex: sanitizeDomainIndex(result.savedDomainIndex),
    };
  }

  async function handleGeneratePassword(message) {
    const result = await sendAuthenticatedBridgeRequest(
      {
        type: "ENOTESMGR_GENERATE_PASSWORD",
        length: message.length,
        upper: message.upper,
        lower: message.lower,
        digits: message.digits,
        symbols: message.symbols,
        excludeAmbiguous: message.excludeAmbiguous,
      },
      "ENOTESMGR_GENERATE_PASSWORD_RESULT",
      REQUEST_TIMEOUT_MS
    );

    if (!result.ok) {
      return {
        ok: false,
        reason: result.reason || "generate_failed",
        password: "",
      };
    }

    return {
      ok: true,
      password: typeof result.password === "string" ? result.password : "",
      entropyBits: Number(result.entropyBits) || 0,
    };
  }

  async function handleSaveOrUpdateLogin(message) {
    const result = await sendAuthenticatedBridgeRequest(
      {
        type: "ENOTESMGR_SAVE_OR_UPDATE_LOGIN",
        hostname: typeof message.hostname === "string" ? message.hostname : "",
        url: typeof message.url === "string" ? message.url : "",
        username: typeof message.username === "string" ? message.username : "",
        password: typeof message.password === "string" ? message.password : "",
        title: typeof message.title === "string" ? message.title : "",
        mode: message.mode === "update" ? "update" : "save",
        targetNoteId: typeof message.targetNoteId === "string" ? message.targetNoteId : "",
      },
      "ENOTESMGR_SAVE_OR_UPDATE_LOGIN_RESULT",
      SAVE_TIMEOUT_MS
    );

    if (!result.ok) {
      return {
        ok: false,
        reason: result.reason || "save_failed",
      };
    }

    return {
      ok: true,
      mode: result.mode === "update" ? "update" : "save",
      noteId: typeof result.noteId === "string" ? result.noteId : "",
      noteName: typeof result.noteName === "string" ? result.noteName : "",
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) {
      return false;
    }
    if (!message || typeof message.type !== "string") {
      return false;
    }

    if (message.type === "BRIDGE_QUERY_MATCHES") {
      (async () => {
        try {
          const response = await handleQueryMatches(message);
          sendResponse(response);
        } catch (err) {
          sendResponse({
            ok: false,
            unlocked: false,
            reason: err?.message || "bridge_error",
            matches: [],
          });
        }
      })();
      return true;
    }

    if (message.type === "BRIDGE_FETCH_CREDENTIAL") {
      (async () => {
        try {
          const response = await handleFetchCredential(message);
          sendResponse(response);
        } catch (err) {
          sendResponse({
            ok: false,
            reason: err?.message || "bridge_error",
          });
        }
      })();
      return true;
    }

    if (message.type === "BRIDGE_GET_EXTENSION_CONTEXT") {
      (async () => {
        try {
          const response = await handleGetExtensionContext();
          sendResponse(response);
        } catch (err) {
          sendResponse({
            ok: false,
            unlocked: false,
            reason: err?.message || "bridge_error",
            aliasBaseEmail: "",
            savedDomainIndex: [],
          });
        }
      })();
      return true;
    }

    if (message.type === "BRIDGE_GENERATE_PASSWORD") {
      (async () => {
        try {
          const response = await handleGeneratePassword(message);
          sendResponse(response);
        } catch (err) {
          sendResponse({
            ok: false,
            reason: err?.message || "bridge_error",
            password: "",
          });
        }
      })();
      return true;
    }

    if (message.type === "BRIDGE_SAVE_OR_UPDATE_LOGIN") {
      (async () => {
        try {
          const response = await handleSaveOrUpdateLogin(message);
          sendResponse(response);
        } catch (err) {
          sendResponse({
            ok: false,
            reason: err?.message || "bridge_error",
          });
        }
      })();
      return true;
    }

    return false;
  });

  // Polite initial handshake on eNotesMgr pages so the web app immediately detects the companion
  // without sending unsolicited messages on unrelated localhost pages.
  if (
    typeof document !== "undefined" &&
    (document.querySelector?.('meta[name="enotesmgr-app"]') ||
      (document.getElementById?.("app") && document.getElementById?.("overlay-root")))
  ) {
    void ensureHandshake(false);
  }
})();
