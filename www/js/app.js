// Router + bootstrap. Pages are modules exposing render(container, params).
// Navigation is purely in-memory (single page app); we never change the URL so
// the OAuth redirect/popup flow stays simple.

import { state, resetState, filePassword, DEFAULT_SETTINGS } from "./state.js";
import { hideStatus, showAlert } from "./lib/dialogs.js";
import {
    clearFileIdCache,
    setAuthRefreshHandler,
    getUserInfoWithToken,
    downloadText,
    listChildren,
} from "./drive.js";
import { decryptData } from "./crypto/crypto.js";
import { requestAccessTokenWithHint } from "./lib/google.js";
import { clearClipboardOnLogout } from "./lib/clipboard.js";
import {
    isLocalVaultSupported,
    getActiveAccountKey,
    setActiveAccountKey,
    listTrustedAccounts,
    getTrustedDeviceMeta,
    isTrustedVaultExpired,
    forgetDevice,
    clearEditDrafts,
    readDecryptedManifest,
    readCachedEntryCipher,
} from "./lib/localVault.js";
import { isSensitiveContent } from "./lib/sensitiveNote.js";
import { computeTotp } from "./lib/totp.js";
import {
    initExtensionBridge,
    notifyVaultLocked,
} from "./lib/extensionBridge.js";

import * as login from "./pages/login.js";
import * as setup from "./pages/setup.js";
import * as masterPassword from "./pages/masterPassword.js";
import * as resetMasterPassword from "./pages/resetMasterPassword.js";
import * as main from "./pages/main.js";
import * as settings from "./pages/settings.js";
import * as recoveryCodes from "./pages/recoveryCodes.js";

const routes = {
    login,
    setup,
    masterPassword,
    resetMasterPassword,
    main,
    settings,
    recoveryCodes,
};

let currentPage = null;
// Monotonic navigation/logout generation counters to drop stale async transitions.
let navGen = 0;
let logoutGen = 0;
let logoutInFlightCount = 0;

export function navigate(pageName, params = {}) {
    navGen++;
    const page = routes[pageName];
    if (!page) throw new Error(`Unknown page: ${pageName}`);

    // Pages that require an authenticated session enable the inactivity timer;
    // login/auth pages stop it.
    if (["main", "settings", "recoveryCodes"].includes(pageName)) {
        startSessionTimer();
    } else {
        stopSessionTimer();
    }

    const prevPage = currentPage;
    currentPage = null;
    if (prevPage && prevPage.teardown) {
        try {
            prevPage.teardown();
        } catch (e) {
            console.error("Page teardown error", e);
        }
    }
    hideStatus();

    applyTheme();
    applyNoteFontSize();

    const container = document.getElementById("app");
    container.innerHTML = "";
    currentPage = page;
    page.render(container, params);
}

// Reflect the Note Font Size setting on the document ("compact" | "normal" | "large").
// Resets to "normal" whenever settings are cleared (e.g. logout).
export function applyNoteFontSize() {
    const raw = String((state.settingsJson && state.settingsJson.note_font_size) || "Normal").toLowerCase();
    document.documentElement.dataset.fontSize =
        raw === "compact" || raw === "large" ? raw : "normal";
}

// Reflect the App Theme setting on the document. Driven by settings json, so it
// applies as soon as settings are loaded (login) or changed (settings save) and
// the next navigation happens; falls back to the default before login.
export function applyTheme() {
    const theme = (state.settingsJson && state.settingsJson.app_theme) || DEFAULT_SETTINGS.app_theme;
    document.documentElement.dataset.theme = theme === "Dark" ? "dark" : "light";
    applyNoteFontSize();
}

// ---- Trusted device routing helper -----------------------------------------

async function routeAfterVaultCheck(gen, fallbackNotice = "", { skipPlainLogin = false } = {}) {
    let acctKey = null;
    let meta = null;
    try {
        acctKey = await getActiveAccountKey();
        meta = await getTrustedDeviceMeta(acctKey);
        if (!meta || !meta.configCipher) {
            const accounts = await listTrustedAccounts();
            if (accounts.length > 0) {
                acctKey = accounts[0].accountKey;
                await setActiveAccountKey(acctKey);
                meta = await getTrustedDeviceMeta(acctKey);
            }
        }
    } catch (e) {
        console.error("Failed to read trusted device metadata", e);
    }
    if (gen !== navGen) return;

    if (!meta || !meta.configCipher) {
        clearSoftLockAccessToken();
        if (skipPlainLogin && !fallbackNotice) return;
        navigate("login", fallbackNotice ? { notice: fallbackNotice } : {});
        return;
    }

    if (isTrustedVaultExpired(meta)) {
        clearSoftLockAccessToken();
        const ttlDays = meta.ttlDays;
        try {
            await forgetDevice(acctKey);
        } catch (e) {
            console.error("Failed to clear expired offline vault", e);
        }
        if (gen !== navGen) return;
        navigate("login", {
            notice: `Offline access on this device expired after ${ttlDays} days without Google sign-in. Please sign in with Google.`,
        });
        return;
    }

    state.activeAccountKey = acctKey || "primary";
    navigate("masterPassword", { mode: "offline" });
}

// ---- Soft-Lock RAM-only OAuth Token Cache -----------------------------------
// Held strictly in module RAM (never localStorage, sessionStorage, or IndexedDB)
// across explicit Soft Lock / inactivity auto-lock for up to 55 minutes, bound
// to the exact (accountKey, email) pair so re-unlocking the same tab stays
// 100% silent with zero popups. Full Logout, Forget Device, Account Switch,
// Duress Wipe, Remote Revocation, or Tab Close clears it immediately.

const SOFT_LOCK_TOKEN_TTL_MS = 55 * 60 * 1000;
let softLockAuthCache = null;

export function clearSoftLockAccessToken() {
    softLockAuthCache = null;
}

export function consumeSoftLockAccessToken(accountKey, expectedEmail) {
    const entry = softLockAuthCache;
    softLockAuthCache = null;
    if (!entry || typeof entry.token !== "string" || !entry.token) {
        return null;
    }
    if (
        typeof entry.capturedAt !== "number" ||
        Date.now() - entry.capturedAt >= SOFT_LOCK_TOKEN_TTL_MS
    ) {
        return null;
    }
    if (accountKey && entry.accountKey && entry.accountKey !== accountKey) {
        return null;
    }
    const normExpected =
        typeof expectedEmail === "string" ? expectedEmail.trim().toLowerCase() : "";
    const normCached =
        typeof entry.email === "string" ? entry.email.trim().toLowerCase() : "";
    if (!normExpected || !normCached || normExpected !== normCached) {
        return null;
    }
    return entry.token;
}

// ---- Logout & Encrypted Draft Lifecycle (#23) -------------------------------

let beforeAutoLockHandler = null;

// Register a callback (used by main.js) to flush any dirty normal-note edit
// draft into encrypted IndexedDB BEFORE inactivity/background auto-lock clears
// in-RAM keys. Sensitive notes are strictly excluded by the handler.
export function setBeforeAutoLockHandler(fn) {
    beforeAutoLockHandler = typeof fn === "function" ? fn : null;
}

// Invalidate the session silently: drop the token, clear local/session storage,
// and route to offline unlock (if this device is trusted and unexpired) or login.
// Does NOT revoke the Google grant and preserves IndexedDB unless forgetDevice is true.
// By default (`purgeDrafts !== false`), explicit Lock / Logout wipes encrypted edit
// drafts for the active account BEFORE wiping in-RAM keys.
// When `purgeDrafts: false, flushDraftBeforeLock: true` (inactivity / background
// auto-lock), flushes any dirty normal-note draft BEFORE wiping in-RAM keys so edits
// survive auto-lock.
export async function logout(options = {}) {
    const opts = options || {};
    const gen = ++navGen;
    logoutGen++;
    const prevAccountKey = state.activeAccountKey;

    if (
        opts.softLock === true &&
        !opts.forceLogin &&
        !opts.forgetDevice &&
        !opts.targetAccountKey &&
        state.accessToken &&
        state.userEmail
    ) {
        softLockAuthCache = {
            token: state.accessToken,
            email: state.userEmail,
            accountKey: prevAccountKey || null,
            capturedAt: Date.now(),
        };
    } else {
        clearSoftLockAccessToken();
    }

    // Immediately notify the companion extension and purge RAM match tokens
    // synchronously BEFORE any async draft flush or key wipe so open autofill
    // popups/sidepanels clear instantaneously.
    logoutInFlightCount++;
    try {
        notifyVaultLocked();
        stopSessionTimer();

        const shouldPurgeDrafts = opts.purgeDrafts !== false && opts.flushDraftBeforeLock !== true;
        if (shouldPurgeDrafts) {
            if (isLocalVaultSupported()) {
                await clearEditDrafts(prevAccountKey).catch((e) =>
                    console.error("Failed to clear edit drafts on logout", e)
                );
            }
        } else if (opts.flushDraftBeforeLock === true && typeof beforeAutoLockHandler === "function") {
            try {
                await Promise.resolve(beforeAutoLockHandler());
            } catch (e) {
                console.error("Failed to flush unsaved draft before auto-lock", e);
            }
        }

        // Best-effort clipboard wipe if a secret countdown is active.
        clearClipboardOnLogout().catch(() => {});

        // Tear down the active page first (before clearing state) so guards such as
        // beforeunload/popstate are always removed and inactivity auto-logout is never blocked.
        const prevPage = currentPage;
        currentPage = null;
        if (prevPage && prevPage.teardown) {
            try {
                prevPage.teardown();
            } catch (e) {
                console.error("Page teardown error during logout", e);
            }
        }

        removePrivacyCurtain();
        resetState();
        state.entries = [];
        applyNoteFontSize();
        delete document.documentElement.dataset.shoulderSurfing;
        clearFileIdCache();
    } finally {
        logoutInFlightCount = Math.max(0, logoutInFlightCount - 1);
    }
    // Wipe any printable emergency recovery sheet from document.body immediately on logout.
    const printSheet = document.getElementById("print-recovery-sheet");
    if (printSheet) printSheet.remove();
    // Close any open popup / menu drawer. They live in #overlay-root, which page
    // navigation doesn't touch, so after an auto-logout e.g. the search popup
    // (listing note names) would otherwise stay on screen over the login page.
    // (The status spinner is kept: it is reused, and navigate() hides it.)
    document.querySelectorAll("#overlay-root > .modal-backdrop, #overlay-root > .drawer-backdrop")
        .forEach((el) => el.remove());
    document.querySelectorAll("dialog.modal-dialog").forEach((dlg) => {
        try {
            dlg.returnValue = "";
            if (dlg.open && typeof dlg.close === "function") dlg.close();
        } catch (_) {}
        dlg.remove();
    });
    const container = document.getElementById("app");
    if (container) container.innerHTML = "";
    hideStatus();
    try {
        localStorage.clear();
        sessionStorage.clear();
    } catch (_) {}

    if (gen !== navGen) return;

    const noticeParams = opts.notice ? { notice: opts.notice } : {};
    if (opts.forgetDevice) {
        const keyToForget = opts.accountKey || prevAccountKey;
        forgetDevice(keyToForget)
            .catch((e) => console.error("Failed to forget device on logout", e))
            .finally(() => {
                if (gen !== navGen) return;
                navigate("login", noticeParams);
            });
        return;
    }
    if (opts.targetAccountKey && isLocalVaultSupported()) {
        setActiveAccountKey(opts.targetAccountKey)
            .catch((e) => console.error("Failed to switch active account on logout", e))
            .finally(() => {
                if (gen !== navGen) return;
                if (opts.forceLogin) {
                    navigate("login", noticeParams);
                } else {
                    routeAfterVaultCheck(gen, opts.notice || "");
                }
            });
        return;
    }
    if (opts.forceLogin || !isLocalVaultSupported()) {
        navigate("login", noticeParams);
        return;
    }
    routeAfterVaultCheck(gen, opts.notice || "");
}

// ---- Privacy curtain --------------------------------------------------------

let privacyCurtainEl = null;
let hasSeenFocus = typeof document !== "undefined" && typeof document.hasFocus === "function" && document.hasFocus();

window.addEventListener("focus", () => {
    hasSeenFocus = true;
});

function ensurePrivacyCurtain() {
    if (privacyCurtainEl && privacyCurtainEl.isConnected) return privacyCurtainEl;
    const existing = document.getElementById("privacy-curtain");
    if (existing) {
        privacyCurtainEl = existing;
        return privacyCurtainEl;
    }
    const root = document.getElementById("overlay-root");
    if (!root) return null;

    const el = document.createElement("div");
    el.id = "privacy-curtain";
    el.className = "privacy-curtain";
    el.hidden = true;
    el.setAttribute("role", "presentation");
    el.setAttribute("aria-label", "eNotesMgr Protected");
    el.innerHTML = `
        <div class="privacy-curtain-card">
            <svg class="privacy-curtain-icon" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
            </svg>
            <div class="privacy-curtain-title">eNotesMgr Protected</div>
        </div>`;

    const dismissIfVisible = () => {
        if (document.visibilityState === "visible") {
            hidePrivacyCurtain();
        }
    };
    el.addEventListener("pointerdown", dismissIfVisible);
    el.addEventListener("click", dismissIfVisible);

    root.appendChild(el);
    privacyCurtainEl = el;
    return privacyCurtainEl;
}

function showPrivacyCurtain() {
    const el = ensurePrivacyCurtain();
    if (el) el.hidden = false;
}

function hidePrivacyCurtain() {
    const el = privacyCurtainEl || document.getElementById("privacy-curtain");
    if (el) el.hidden = true;
}

function removePrivacyCurtain() {
    const el = privacyCurtainEl || document.getElementById("privacy-curtain");
    if (el) {
        el.hidden = true;
        el.remove();
    }
    privacyCurtainEl = null;
}

// ---- Inactivity & background session timeout --------------------------------
//
// Measured in wall-clock time (Date.now), not just with a setTimeout: timers
// don't advance while a laptop sleeps, a phone suspends the tab, or the page sits
// in the back/forward cache, and the first mouse move / touch on return used to
// simply restart the countdown, leaving the vault unlocked indefinitely. Now any
// activity, and the page becoming visible / focused / restored again, first
// checks how long it has really been since the last activity and logs out if
// the timeout has passed.

const MIN_TIMEOUT_SECONDS = 60;
const MAX_TIMEOUT_SECONDS = 3600;

let timerId = null;
let bgLockTimerId = null;
let hiddenSince = null;
let suspendCount = 0;
let sessionActive = false;
let lastActivity = 0; // Date.now() of the last user activity
const activityEvents = ["mousemove", "mousedown", "keydown", "touchstart", "scroll", "click"];

function timeoutSeconds() {
    const s = state.settingsJson && state.settingsJson.session_timeout_seconds;
    if (typeof s === "number" && Number.isFinite(s)) {
        return Math.min(MAX_TIMEOUT_SECONDS, Math.max(MIN_TIMEOUT_SECONDS, s));
    }
    return DEFAULT_SETTINGS.session_timeout_seconds;
}

function backgroundLockSeconds() {
    const s = state.settingsJson && state.settingsJson.background_lock_seconds;
    if (typeof s === "number" && Number.isFinite(s) && s >= 0) {
        return s;
    }
    return null;
}

function clearBgLockTimer() {
    if (bgLockTimerId) clearTimeout(bgLockTimerId);
    bgLockTimerId = null;
}

function isExpired() {
    return sessionActive && suspendCount === 0 &&
        Date.now() - lastActivity >= timeoutSeconds() * 1000;
}

// (Re)arm the timer for whatever is left of the timeout since lastActivity.
function scheduleTimer() {
    if (timerId) clearTimeout(timerId);
    timerId = null;
    if (!sessionActive || suspendCount > 0) return;
    const remaining = Math.max(0, timeoutSeconds() * 1000 - (Date.now() - lastActivity));
    timerId = setTimeout(checkSession, remaining);
}

function autoLockLogout() {
    logout({ purgeDrafts: false, flushDraftBeforeLock: true, softLock: true });
}

// Timer fired, or the page woke up: log out if the timeout really has passed.
function checkSession() {
    if (isExpired()) autoLockLogout();
    else scheduleTimer();
}

function onActivity() {
    hasSeenFocus = true;
    if (isExpired()) {
        autoLockLogout();
        return;
    }
    lastActivity = Date.now();
    scheduleTimer();
}

function onWake() {
    if (document.visibilityState === "hidden") return;
    checkSession();
}

function onVisibilityChange() {
    if (!sessionActive) return;

    if (document.visibilityState === "hidden") {
        if (suspendCount > 0) return;
        showPrivacyCurtain();
        hiddenSince = Date.now();
        clearBgLockTimer();
        const bgLockSec = backgroundLockSeconds();
        if (bgLockSec === 0) {
            autoLockLogout();
            return;
        }
        if (typeof bgLockSec === "number" && bgLockSec > 0) {
            bgLockTimerId = setTimeout(() => {
                bgLockTimerId = null;
                if (sessionActive && suspendCount === 0 && document.visibilityState === "hidden") {
                    autoLockLogout();
                }
            }, bgLockSec * 1000);
        }
        return;
    }

    // Page became visible again.
    clearBgLockTimer();
    hidePrivacyCurtain();
    const elapsedHidden = hiddenSince !== null ? Date.now() - hiddenSince : null;
    hiddenSince = null;
    const bgLockSec = backgroundLockSeconds();
    if (
        elapsedHidden !== null &&
        typeof bgLockSec === "number" &&
        bgLockSec > 0 &&
        suspendCount === 0 &&
        elapsedHidden >= bgLockSec * 1000
    ) {
        autoLockLogout();
        return;
    }
    checkSession();
}

function onWindowFocus() {
    hasSeenFocus = true;
    if (document.visibilityState === "visible") {
        hidePrivacyCurtain();
    }
    onWake();
}

function onWindowBlur() {
    if (
        state.settingsJson?.blur_on_window_blur === true &&
        sessionActive &&
        suspendCount === 0 &&
        hasSeenFocus
    ) {
        showPrivacyCurtain();
    }
}

function startSessionTimer() {
    if (!sessionActive) {
        // A fresh authenticated session starts its countdown now.
        sessionActive = true;
        lastActivity = Date.now();
        hiddenSince = null;
        ensurePrivacyCurtain();
        activityEvents.forEach((ev) => document.addEventListener(ev, onActivity, { passive: true }));
        document.addEventListener("visibilitychange", onVisibilityChange);
        window.addEventListener("pageshow", onWake);
        window.addEventListener("focus", onWindowFocus);
        window.addEventListener("blur", onWindowBlur);
    } else {
        ensurePrivacyCurtain();
    }
    // Navigating between authenticated pages: re-arm (picks up a changed timeout
    // setting). An already-expired session is logged out by the timer right away.
    scheduleTimer();
}

function stopSessionTimer() {
    if (timerId) clearTimeout(timerId);
    timerId = null;
    clearBgLockTimer();
    hiddenSince = null;
    suspendCount = 0;
    sessionActive = false;
    removePrivacyCurtain();
    activityEvents.forEach((ev) => document.removeEventListener(ev, onActivity));
    document.removeEventListener("visibilitychange", onVisibilityChange);
    window.removeEventListener("pageshow", onWake);
    window.removeEventListener("focus", onWindowFocus);
    window.removeEventListener("blur", onWindowBlur);
}

// Suspend auto-logout during long operations (e.g. generating recovery codes, OAuth refresh).
export function suspendSessionTimer() {
    suspendCount++;
    if (timerId) clearTimeout(timerId);
    timerId = null;
    clearBgLockTimer();
    hiddenSince = null;
    hidePrivacyCurtain();
}

export function resumeSessionTimer() {
    suspendCount = Math.max(0, suspendCount - 1);
    if (suspendCount === 0) {
        // The long operation counts as activity: restart the full timeout.
        lastActivity = Date.now();
        scheduleTimer();
    }
}

export function isSessionSuspended() {
    return suspendCount > 0;
}

// ---- 401 OAuth token expiry recovery ---------------------------------------

function registerAuthRefreshHandler() {
    setAuthRefreshHandler(async () => {
        if (state.mode !== "online" || !state.userEmail) return false;
        const expectedEmail = state.userEmail;
        const myLogoutGen = logoutGen;

        suspendSessionTimer();
        try {
            const token = await requestAccessTokenWithHint(expectedEmail);
            if (!token) return false;
            if (myLogoutGen !== logoutGen || state.mode !== "online" || !state.userEmail) {
                return false;
            }
            const info = await getUserInfoWithToken(token);
            const returnedEmail = (info && info.emailAddress) || "";
            if (!returnedEmail || returnedEmail.toLowerCase() !== expectedEmail.toLowerCase()) {
                await showAlert(
                    `Google signed in as ${returnedEmail || "a different account"}, which does not match ${expectedEmail}. Please sign in with ${expectedEmail}.`,
                    "Account mismatch"
                );
                return false;
            }
            if (myLogoutGen !== logoutGen || state.mode !== "online") {
                return false;
            }
            state.accessToken = token;
            return true;
        } catch (err) {
            console.error("OAuth token refresh failed", err);
            return false;
        } finally {
            resumeSessionTimer();
        }
    });
}

// ---- Deep-link, Shortcut & Share Target intent parsing ----------------------

const MAX_INTENT_QUERY_LEN = 160;
const MAX_SHARE_ID_LEN = 128;

function safeDecodeURIComponent(value) {
    try {
        return decodeURIComponent(value.replace(/\+/g, " "));
    } catch (_) {
        return value;
    }
}

export function parseHashIntent(rawHash) {
    if (typeof rawHash !== "string") return null;
    const stripped = rawHash.trim().replace(/^#/, "");
    if (!stripped || !stripped.includes("=")) return null;

    const params = new Map();
    for (const part of stripped.split("&")) {
        if (!part) continue;
        const eqIdx = part.indexOf("=");
        if (eqIdx === -1) continue;
        const key = safeDecodeURIComponent(part.slice(0, eqIdx)).trim().toLowerCase();
        const val = safeDecodeURIComponent(part.slice(eqIdx + 1));
        if (key && !params.has(key)) params.set(key, val);
    }

    if (params.has("share")) {
        const shareId = String(params.get("share") || "").trim().slice(0, MAX_SHARE_ID_LEN);
        if (shareId && /^[a-zA-Z0-9._-]+$/.test(shareId)) {
            return { type: "share", shareId };
        }
        return null;
    }

    if (params.has("q")) {
        const query = String(params.get("q") || "").trim().slice(0, MAX_INTENT_QUERY_LEN);
        return { type: "search", query };
    }

    if (params.has("action")) {
        const action = String(params.get("action") || "").trim().toLowerCase();
        if (action === "search") return { type: "search", query: "" };
        if (action === "new") return { type: "new" };
        if (action === "pwgen") return { type: "pwgen" };
        if (action === "scratchpad") return { type: "scratchpad" };
    }

    return null;
}

function clearLocationHash() {
    try {
        if (window.location && window.location.hash) {
            history.replaceState(null, "", window.location.pathname + window.location.search);
        }
    } catch (_) {
        /* ignore if history API is restricted */
    }
}

function captureHashIntent({ dispatchIfMain = false } = {}) {
    const rawHash = (window.location && window.location.hash) || "";
    if (!rawHash) return null;

    const intent = parseHashIntent(rawHash);
    if (intent || /^#(q|action|share)=/i.test(rawHash)) {
        // Immediately scrub the hash from the URL bar & browser history so
        // searched domains or opaque share IDs never linger in history.
        clearLocationHash();
    }
    if (!intent) return null;

    state.pendingIntent = intent;
    if (dispatchIfMain && currentPage === main && sessionActive) {
        window.dispatchEvent(new CustomEvent("enotesmgr:intent", { detail: intent }));
    }
    return intent;
}

// ---- Live Chrome Companion Extension Bridge (Wave 8) ------------------------

const LEGACY_META_BEGIN = "[metadata begin]";
const LEGACY_META_END = "[metadata end]";
const BRIDGE_ONLINE_FETCH_MAX_ENTRIES = 150;

function stripLegacyMetaHeader(text) {
    if (typeof text !== "string") return "";
    const b = text.indexOf(LEGACY_META_BEGIN);
    const e = text.indexOf(LEGACY_META_END);
    if (b === -1 || e === -1 || e < b) return text;
    let rest = text.slice(e + LEGACY_META_END.length);
    if (rest.startsWith("\r\n")) rest = rest.slice(2);
    else if (rest.startsWith("\n")) rest = rest.slice(1);
    return rest;
}

function isBinaryEntryMeta(meta) {
    return Boolean(meta && meta.FileType && meta.FileType !== "richtext");
}

function isMarkedSensitiveMeta(meta) {
    return Boolean(meta && meta.Sensitive === "yes");
}

async function collectVaultNotesForBridge() {
    const myLogoutGen = logoutGen;
    const fp = filePassword();
    if (!fp || logoutInFlightCount > 0) return [];

    const isStillUnlocked = () =>
        myLogoutGen === logoutGen &&
        logoutInFlightCount === 0 &&
        Boolean(filePassword());

    const unlockedSens =
        typeof main.getUnlockedSensitiveNoteForBridge === "function"
            ? main.getUnlockedSensitiveNoteForBridge()
            : null;

    let entryList = Array.isArray(state.entries) && state.entries.length > 0
        ? state.entries.slice()
        : [];

    if (entryList.length === 0) {
        try {
            if (state.mode === "offline" && isLocalVaultSupported()) {
                const manifest = await readDecryptedManifest(fp, state.activeAccountKey);
                if (!isStillUnlocked()) return [];
                if (manifest && Array.isArray(manifest.entries)) {
                    entryList = manifest.entries.map((f) => ({
                        id: f.id,
                        name: f.name,
                        meta: f.appProperties || null,
                        appProperties: f.appProperties || null,
                        cached: f.cached !== false,
                        localKey: f.localKey || null,
                    }));
                }
            } else if (state.mode === "online" && state.folders && state.folders.entries) {
                const files = await listChildren(state.folders.entries);
                if (!isStillUnlocked()) return [];
                entryList = files.map((f) => ({
                    id: f.id,
                    name: f.name,
                    meta: f.appProperties || null,
                }));
            }
        } catch (_) {
            /* best-effort fallback when entries are not yet loaded */
        }
    }

    if (!isStillUnlocked()) return [];

    const trashedObj =
        state.settingsJson &&
        state.settingsJson.trashed_notes &&
        typeof state.settingsJson.trashed_notes === "object"
            ? state.settingsJson.trashed_notes
            : null;

    const activeEntries = entryList.filter(
        (e) => e && e.id && !(trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, e.id))
    );
    const allowOnlineFetch =
        state.mode === "online" && activeEntries.length <= BRIDGE_ONLINE_FETCH_MAX_ENTRIES;

    const results = [];
    const seenIds = new Set();

    for (const e of activeEntries) {
        if (!isStillUnlocked()) return [];
        const meta = e.meta || e.appProperties || null;

        // Skip binary / non-richtext notes completely.
        if (isBinaryEntryMeta(meta)) continue;

        // Sensitive Notes: ONLY expose if currently unlocked in RAM; NEVER decrypt locked ones.
        if (isMarkedSensitiveMeta(meta)) {
            if (unlockedSens && unlockedSens.id === e.id && typeof unlockedSens.html === "string") {
                results.push({
                    id: e.id,
                    name: e.name || unlockedSens.name || "",
                    html: unlockedSens.html,
                    isSensitive: true,
                    isUnlocked: true,
                });
                seenIds.add(e.id);
            }
            continue;
        }

        // 1. Check in-RAM decrypted cache first.
        if (state.ramNoteTexts && state.ramNoteTexts.has(e.id)) {
            const cachedHtml = state.ramNoteTexts.get(e.id);
            if (
                typeof cachedHtml === "string" &&
                !isSensitiveContent(cachedHtml) &&
                !cachedHtml.trimStart().startsWith("data:")
            ) {
                results.push({
                    id: e.id,
                    name: e.name || "",
                    html: cachedHtml,
                    isSensitive: false,
                    isUnlocked: true,
                });
                seenIds.add(e.id);
            }
            continue;
        }

        // 2. Check encrypted IndexedDB local cache if available.
        if (e.cached !== false && e.localKey && isLocalVaultSupported()) {
            try {
                const cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
                if (!isStillUnlocked()) return [];
                if (typeof cipher === "string") {
                    const stored = decryptData(cipher, fp);
                    if (!isSensitiveContent(stored)) {
                        const content = meta && meta.FileType ? stored : stripLegacyMetaHeader(stored);
                        if (!content.trimStart().startsWith("data:")) {
                            if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, content);
                            results.push({
                                id: e.id,
                                name: e.name || "",
                                html: content,
                                isSensitive: false,
                                isUnlocked: true,
                            });
                            seenIds.add(e.id);
                        }
                    }
                    continue;
                }
            } catch (_) {
                /* fall through or skip gracefully */
            }
        }

        // 3. Online fetch for normal text notes (capped at 150 entries to stay fast).
        if (allowOnlineFetch) {
            try {
                const cipher = await downloadText(e.id);
                if (!isStillUnlocked()) return [];
                if (typeof cipher === "string") {
                    const stored = decryptData(cipher, fp);
                    if (!isSensitiveContent(stored)) {
                        const content = meta && meta.FileType ? stored : stripLegacyMetaHeader(stored);
                        if (!content.trimStart().startsWith("data:")) {
                            if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, content);
                            results.push({
                                id: e.id,
                                name: e.name || "",
                                html: content,
                                isSensitive: false,
                                isUnlocked: true,
                            });
                            seenIds.add(e.id);
                        }
                    }
                }
            } catch (_) {
                /* skip individual Drive fetch failures gracefully */
            }
        }
    }

    if (
        isStillUnlocked() &&
        unlockedSens &&
        unlockedSens.id &&
        !seenIds.has(unlockedSens.id) &&
        typeof unlockedSens.html === "string"
    ) {
        results.push({
            id: unlockedSens.id,
            name: unlockedSens.name || "",
            html: unlockedSens.html,
            isSensitive: true,
            isUnlocked: true,
        });
    }

    return isStillUnlocked() ? results : [];
}

function startExtensionBridge() {
    initExtensionBridge({
        isUnlocked: () =>
            logoutInFlightCount === 0 &&
            Boolean(filePassword() && (state.mode === "online" || state.mode === "offline")),
        isBridgeDisabled: () => state.settingsJson?.extension_bridge_disabled === true,
        getVaultNotes: collectVaultNotesForBridge,
        getAliasBaseEmail: () =>
            (typeof state.settingsJson?.email_alias_base === "string" && state.settingsJson.email_alias_base.trim())
                ? state.settingsJson.email_alias_base.trim()
                : (typeof state.userEmail === "string" ? state.userEmail.trim() : ""),
        onSaveOrUpdateLogin: async (payload) => {
            if (typeof main.saveOrUpdateLoginFromBridge !== "function") {
                return { ok: false, error: "not_supported" };
            }
            return main.saveOrUpdateLoginFromBridge(payload);
        },
        computeLiveTotp: async (totpSpec) => {
            if (!totpSpec || typeof totpSpec.secret !== "string" || !totpSpec.secret) return "";
            return computeTotp(totpSpec.secret, {
                period: totpSpec.period,
                digits: totpSpec.digits,
                algorithm: totpSpec.algorithm,
            });
        },
        onBridgeDetected: () => {
            const badge = document.getElementById("set-ext-bridge-status");
            if (badge) {
                badge.textContent = "Connected";
                badge.classList.add("is-connected");
            }
            try {
                window.dispatchEvent(new CustomEvent("enotesmgr:bridge-detected", { detail: { detected: true } }));
            } catch (_) {
                /* ignore if CustomEvent unavailable */
            }
        },
    });
}

// ---- Boot -------------------------------------------------------------------

// Refuse to run inside another site's frame (clickjacking: a hostile page could
// overlay this app invisibly and trick clicks, e.g. on "Copy Export Token").
// GitHub Pages can't send X-Frame-Options and a <meta> CSP can't set
// frame-ancestors, so it's done here. The app is never legitimately framed.
function isFramed() {
    try {
        return window.top !== window.self;
    } catch (_) {
        return true; // cross-origin access error: we are framed
    }
}

async function boot() {
    startExtensionBridge();
    captureHashIntent({ dispatchIfMain: false });
    window.addEventListener("hashchange", () => {
        captureHashIntent({ dispatchIfMain: true });
    });

    registerAuthRefreshHandler();
    if ("serviceWorker" in navigator) {
        navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" }).catch(() => {});
    }
    navigate("login", { skipOfflineCheck: true });
    if (!isLocalVaultSupported()) return;
    const gen = navGen;
    await routeAfterVaultCheck(gen, "", { skipPlainLogin: true });
}

if (isFramed()) {
    document.body.textContent =
        "For your security, eNotesMgr can't be shown inside another website. Open it directly in its own tab.";
} else {
    boot();
}
