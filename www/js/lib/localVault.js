// Encrypted offline local vault backed by IndexedDB (v5).
// Security invariants:
// - device_meta[accountKey] NEVER stores plaintext note names, note metadata, or OAuth tokens.
// - vault_manifest[accountKey] holds only a single ciphertext blob encrypted with file_password
//   via encryptVerified(), containing note names, appProperties, sync metadata, and localKey UUIDs.
// - vault_entries[localKey] stores Drive base64 ciphertext verbatim tagged with accountKey
//   (untagged v2 entries belong to "primary"); sensitive notes stay double-encrypted.
// - device_key[accountKey] holds a per-account non-extractable AES-256-GCM WebCrypto CryptoKey
//   used to wrap device_meta configCipher/settingsCipher/duressCipher, vault_manifest cipher,
//   webauthn_keys records, offline_outbox cipher blobs, and edit_drafts cipher blobs at rest.
// - vault_prefs["prefs"] tracks { activeAccountKey: "primary" | "acct:<uuid>" }.
// - webauthn_keys[accountKey] holds per-account passkey PRF records wrapped with device_key[accountKey].
// - offline_outbox[opId] holds queued offline note create/update ops encrypted with file_password
//   AND wrapped with device_key[accountKey] (zero plaintext in IndexedDB).
// - lockout_state[scopeKey] stores per-scope brute-force cooldown, lockout flags, and intrusion
//   events (survives forgetDevice cache wipes; cleared only by clearLockoutState or
//   forgetAllDevices({ clearLockout: true })).
// - edit_drafts[draftKey] holds crash-recovery drafts for standard (non-sensitive) notes encrypted
//   with file_password AND wrapped with device_key[accountKey]; Sensitive Notes are strictly excluded.

import { encryptVerified, decryptData } from "../crypto/crypto.js";
import {
    DEFAULT_MAX_FAILED_ATTEMPTS,
    resolveMaxFailedAttempts,
    createEmptyLockoutRecord,
    normalizeLockoutRecord,
    applyFailedAttempt,
} from "./lockout.js";

export const DB_NAME = "enotesmgr-vault";
export const DB_VERSION = 5;
export const DEFAULT_ACCOUNT_KEY = "primary";
export const DEFAULT_OFFLINE_MAX_FILE_MB = 25;
export const MAX_OFFLINE_FILE_BYTES = DEFAULT_OFFLINE_MAX_FILE_MB * 1024 * 1024;
export const DEFAULT_OFFLINE_TTL_DAYS = 30;
export const DEFAULT_OFFLINE_CACHE_SCOPE = "all";
export const VALID_OFFLINE_CACHE_SCOPES = Object.freeze(["all", "pinned", "selected"]);
export { DEFAULT_MAX_FAILED_ATTEMPTS };
export const MAX_FAILED_MASTER_ATTEMPTS = DEFAULT_MAX_FAILED_ATTEMPTS;
export const MAX_FAILED_TOTP_ATTEMPTS = 5;
export const GLOBAL_LOCKOUT_SCOPE = "global_online";

export const SYNC_MAX_CONCURRENCY = 6;
export const SYNC_MEDIUM_CONCURRENCY = 2;
export const SYNC_LARGE_CONCURRENCY = 1;
export const SYNC_MEDIUM_BYTES = 1 * 1024 * 1024;
export const SYNC_LARGE_BYTES = 4 * 1024 * 1024;
export const SYNC_MAX_INFLIGHT_BYTES = 14 * 1024 * 1024;
export const SYNC_IDB_BATCH_MAX_COUNT = 5;
export const SYNC_IDB_BATCH_MAX_BYTES = 1 * 1024 * 1024;
const SYNC_UNKNOWN_SMALL_ESTIMATE_BYTES = 64 * 1024;
const SYNC_RAMP_UP_SUCCESSES = 6;

const STORE_META = "device_meta";
const STORE_MANIFEST = "vault_manifest";
const STORE_ENTRIES = "vault_entries";
const STORE_KEY = "device_key";
const STORE_PREFS = "vault_prefs";
const STORE_WEBAUTHN = "webauthn_keys";
const STORE_OUTBOX = "offline_outbox";
const STORE_LOCKOUT = "lockout_state";
const STORE_DRAFTS = "edit_drafts";
const PREFS_KEY = "prefs";
const PREF_DURESS_PREFIX = "duress_cipher:";
const PREF_OVERRIDE_AUTH_PREFIX = "override_auth:";
const PREF_BROWSER_DEVICE_ID = "browser_device_id";
const OUTBOX_ACCOUNT_INDEX = "by_account";
const DRAFTS_ACCOUNT_INDEX = "by_account";
const MS_PER_DAY = 24 * 60 * 60 * 1000;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

let lastOutboxSeq = 0;
let browserDeviceIdInit = null; // { idb, promise }

const NON_ASCII_RE = /[^\x00-\x7f]/;
const OPEN_DB_BLOCKED_TIMEOUT_MS = 1500;
const OPEN_DB_STALL_TIMEOUT_MS = 2500;
const OPEN_DB_ALREADY_BLOCKED_WAIT_MS = 100;

const SAFE_SYNC_STEPS = new Set([
    "openDb",
    "listEntries",
    "readManifest",
    "readKeys",
    "download",
    "storeEntry",
    "encryptManifest",
    "commit",
]);

const SAFE_ERROR_NAMES = new Set([
    "Error",
    "TypeError",
    "RangeError",
    "SyntaxError",
    "ReferenceError",
    "DOMException",
    "QuotaExceededError",
    "AbortError",
    "BlockedError",
    "ConstraintError",
    "DataCloneError",
    "DataError",
    "InvalidAccessError",
    "InvalidStateError",
    "NotFoundError",
    "NotReadableError",
    "OperationError",
    "ReadOnlyError",
    "SecurityError",
    "TimeoutError",
    "TransactionInactiveError",
    "UnknownError",
    "VersionError",
]);

// Zero-copy UTF-8 byte length: ASCII strings (including all base64 ciphertexts)
// return str.length with zero Uint8Array allocation; non-ASCII falls back to TextEncoder.
export function fastUtf8ByteLength(str) {
    if (typeof str !== "string" || str.length === 0) return 0;
    if (!NON_ASCII_RE.test(str)) return str.length;
    return utf8Encoder.encode(str).byteLength;
}

function utf8ByteLength(str) {
    return fastUtf8ByteLength(str);
}

function isNonDownloadableGoogleAppsMime(mimeType) {
    return typeof mimeType === "string" && mimeType.toLowerCase().startsWith("application/vnd.google-apps.");
}

function tagSyncError(err, step) {
    if (err && typeof err === "object") {
        if (!err.syncStep && SAFE_SYNC_STEPS.has(step)) {
            try {
                err.syncStep = step;
            } catch (_) {}
        }
        return err;
    }
    const wrapped = new Error("Sync error");
    if (SAFE_SYNC_STEPS.has(step)) {
        wrapped.syncStep = step;
    }
    return wrapped;
}

const SAFE_SYNC_PHASES = new Set(["fetch", "body"]);
const NETWORK_TYPEERROR_RE = /failed to fetch|load failed|network|body stream|err_|fetch|connection|reset|offline/i;

function getSafeSyncStep(err) {
    const step = err && typeof err.syncStep === "string" ? err.syncStep : "";
    return SAFE_SYNC_STEPS.has(step) ? step : "";
}

function getSafeSyncPhase(err) {
    const phase = err && typeof err.syncPhase === "string" ? err.syncPhase : "";
    return SAFE_SYNC_PHASES.has(phase) ? phase : "";
}

function getSafeErrorName(err) {
    const raw = err && typeof err.name === "string" ? err.name.trim() : "";
    return SAFE_ERROR_NAMES.has(raw) ? raw : "Error";
}

function formatSafeSizeBucket(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "";
    if (bytes >= 1024 * 1024) {
        return `~${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }
    return `~${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function getSafeSyncContextParts(err) {
    const parts = [];
    const step = getSafeSyncStep(err);
    if (step) parts.push(`step: ${step}`);
    const phase = getSafeSyncPhase(err);
    if (phase) parts.push(`phase: ${phase}`);
    if (
        err &&
        Number.isInteger(err.syncItemIndex) &&
        Number.isInteger(err.syncItemTotal) &&
        err.syncItemIndex >= 1 &&
        err.syncItemTotal >= err.syncItemIndex
    ) {
        parts.push(`item ${err.syncItemIndex}/${err.syncItemTotal}`);
    }
    if (
        err &&
        typeof err.syncSizeBytes === "number" &&
        Number.isFinite(err.syncSizeBytes) &&
        err.syncSizeBytes >= 0
    ) {
        const bucket = formatSafeSizeBucket(err.syncSizeBytes);
        if (bucket) parts.push(bucket);
    }
    return parts;
}

function classifySafeNetworkKind(msg, phase) {
    if (/failed to fetch/i.test(msg)) return "failed-to-fetch";
    if (/load failed/i.test(msg)) return "load-failed";
    if (/body stream|stream|reset/i.test(msg)) return "stream-error";
    if (/network|err_|connection|offline|fetch/i.test(msg)) return "network-error";
    if (phase === "body") return "stream-error";
    return "network-error";
}

function getSafeOnlineTag() {
    return typeof navigator !== "undefined" && navigator.onLine === false ? "offline" : "online";
}

function isFatalSyncError(err) {
    if (!err || typeof err !== "object") return true;
    const name = getSafeErrorName(err);
    const msg = typeof err.message === "string" ? err.message : "";
    if (
        name === "QuotaExceededError" ||
        /quota/i.test(msg) ||
        name === "BlockedError" ||
        name === "SecurityError" ||
        name === "VersionError" ||
        name === "RangeError" ||
        /out of memory|memory/i.test(msg)
    ) {
        return true;
    }
    if (err.status === 401 || err.status === 403) {
        return true;
    }
    return false;
}

function isRecoverableEntryDownloadError(err) {
    if (isFatalSyncError(err)) return false;
    const status =
        typeof err.status === "number" && Number.isInteger(err.status) ? err.status : null;
    if (status !== null) {
        return status === 404 || status === 429 || status >= 500;
    }
    const name = getSafeErrorName(err);
    if (name === "AbortError" || name === "TimeoutError") return true;
    if (name === "TypeError") {
        const phase = getSafeSyncPhase(err);
        const msg = typeof err.message === "string" ? err.message : "";
        return phase === "body" || NETWORK_TYPEERROR_RE.test(msg);
    }
    return false;
}

// Formats a concise, zero-secret diagnostic reason for user-facing sync alerts.
// NEVER echoes err.message, raw Drive bodies, emails, passwords, note names, or ciphertexts.
export function formatSafeSyncError(err) {
    const contextParts = getSafeSyncContextParts(err);
    const ctxSuffix = contextParts.length ? `, ${contextParts.join(", ")}` : "";

    if (!err || typeof err !== "object") {
        return `unexpected error${ctxSuffix}`;
    }

    const name = getSafeErrorName(err);
    const msg = typeof err.message === "string" ? err.message : "";
    const phase = getSafeSyncPhase(err);
    const status =
        typeof err.status === "number" && Number.isInteger(err.status) && err.status >= 100 && err.status <= 599
            ? err.status
            : null;

    if (name === "QuotaExceededError" || /quota/i.test(msg)) {
        return `device storage is full — QuotaExceededError (quota exceeded${ctxSuffix})`;
    }

    if (status !== null) {
        if (status === 401) {
            return `Google session expired — HTTP 401${ctxSuffix}`;
        }
        if (status === 403) {
            return `Google Drive access error — HTTP 403${ctxSuffix}`;
        }
        if (status === 404) {
            return `Google Drive file not found — HTTP 404${ctxSuffix}`;
        }
        if (status === 429) {
            return `Google Drive rate limit — HTTP 429${ctxSuffix}`;
        }
        if (status >= 500) {
            return `Google Drive server error — HTTP ${status}${ctxSuffix}`;
        }
        return `Google Drive error — HTTP ${status}${ctxSuffix}`;
    }

    if (name === "BlockedError") {
        return `local storage upgrade blocked — Close other open tabs (BlockedError${ctxSuffix})`;
    }
    if (name === "VersionError") {
        return `local storage version mismatch${ctxSuffix}`;
    }
    if (name === "DataError" || name === "DataCloneError") {
        return `local storage data error (${name}${ctxSuffix})`;
    }
    if (name === "UnknownError") {
        return `local storage read/write error (UnknownError${ctxSuffix})`;
    }
    if (name === "InvalidStateError" || name === "TransactionInactiveError") {
        return `local storage connection interrupted (${name}${ctxSuffix})`;
    }
    if (name === "AbortError") {
        const abortDetails = [...contextParts];
        if (phase === "fetch" || phase === "body") {
            abortDetails.push(getSafeOnlineTag());
        }
        const abortSuffix = abortDetails.length ? `, ${abortDetails.join(", ")}` : "";
        return `request or storage operation aborted${abortSuffix}`;
    }
    if (msg.includes("ENCRYPT_VERIFY_FAILED")) {
        return `local encryption verification failed${ctxSuffix}`;
    }
    if (name === "TypeError") {
        if (phase === "body" || NETWORK_TYPEERROR_RE.test(msg)) {
            const kind = classifySafeNetworkKind(msg, phase);
            const netDetails = [kind, ...contextParts, getSafeOnlineTag()];
            return `network connection interrupted (${netDetails.join(", ")})`;
        }
        return `unexpected error (TypeError${ctxSuffix})`;
    }
    if (name === "RangeError" || /out of memory|memory/i.test(msg)) {
        return `browser memory limit reached (${name}${ctxSuffix})`;
    }
    if (name === "SecurityError") {
        return `browser storage access blocked (SecurityError${ctxSuffix})`;
    }

    return `${name}${ctxSuffix || ", step: unknown"}`;
}

function normalizeAccountKey(accountKey) {
    if (typeof accountKey === "string" && accountKey.trim()) {
        return accountKey.trim();
    }
    return DEFAULT_ACCOUNT_KEY;
}

function isEntryOwnedByAccount(rec, accountKey) {
    if (!rec || typeof rec !== "object") return false;
    const owner =
        typeof rec.accountKey === "string" && rec.accountKey.trim()
            ? rec.accountKey.trim()
            : DEFAULT_ACCOUNT_KEY;
    return owner === accountKey;
}

export function resolveMaxOfflineFileMb(settingsJson) {
    if (
        settingsJson &&
        typeof settingsJson.offline_max_file_mb === "number" &&
        Number.isFinite(settingsJson.offline_max_file_mb) &&
        settingsJson.offline_max_file_mb >= 0
    ) {
        return settingsJson.offline_max_file_mb;
    }
    return DEFAULT_OFFLINE_MAX_FILE_MB;
}

export function resolveMaxOfflineFileBytes(settingsJson) {
    const mb = resolveMaxOfflineFileMb(settingsJson);
    return mb === 0 ? Infinity : mb * 1024 * 1024;
}

function resolveEffectiveMaxFileBytes({ maxFileBytes, settingsJson, fallbackMaxFileMb } = {}) {
    if (typeof maxFileBytes === "number" && !Number.isNaN(maxFileBytes) && maxFileBytes >= 0) {
        return maxFileBytes === 0 ? Infinity : maxFileBytes;
    }
    if (settingsJson !== undefined && settingsJson !== null) {
        return resolveMaxOfflineFileBytes(settingsJson);
    }
    if (
        typeof fallbackMaxFileMb === "number" &&
        Number.isFinite(fallbackMaxFileMb) &&
        fallbackMaxFileMb >= 0
    ) {
        return fallbackMaxFileMb === 0 ? Infinity : fallbackMaxFileMb * 1024 * 1024;
    }
    return MAX_OFFLINE_FILE_BYTES;
}

function exceedsSizeLimit(sizeVal, maxFileBytes = MAX_OFFLINE_FILE_BYTES) {
    if (maxFileBytes === Infinity) return false;
    if (sizeVal === null || sizeVal === undefined || sizeVal === "") return false;
    const n = Number(sizeVal);
    return Number.isFinite(n) && n > maxFileBytes;
}

function generateLocalKey() {
    const c = globalThis.crypto;
    if (c && typeof c.randomUUID === "function") {
        return c.randomUUID();
    }
    if (!c || typeof c.getRandomValues !== "function") {
        throw new Error("No secure random number source available for localKey generation");
    }
    const bytes = new Uint8Array(16);
    c.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function resolveTtlDays(settingsJson) {
    if (
        settingsJson &&
        typeof settingsJson.offline_cache_ttl_days === "number" &&
        Number.isFinite(settingsJson.offline_cache_ttl_days) &&
        settingsJson.offline_cache_ttl_days >= 0
    ) {
        return settingsJson.offline_cache_ttl_days;
    }
    return DEFAULT_OFFLINE_TTL_DAYS;
}

export function resolveOfflineCacheScope(settingsJson) {
    if (settingsJson && typeof settingsJson === "object") {
        const candidate =
            settingsJson.offline_cache_scope !== undefined
                ? settingsJson.offline_cache_scope
                : settingsJson.offlineCacheScope;
        if (typeof candidate === "string" && VALID_OFFLINE_CACHE_SCOPES.includes(candidate)) {
            return candidate;
        }
    }
    return DEFAULT_OFFLINE_CACHE_SCOPE;
}

export function isNoteInOfflineScope(noteId, settingsJson) {
    const scope = resolveOfflineCacheScope(settingsJson);
    if (scope === "all") return true;
    if (typeof noteId !== "string" || !noteId) return false;
    if (scope === "pinned") {
        return Array.isArray(settingsJson?.pinned_ids) && settingsJson.pinned_ids.includes(noteId);
    }
    if (scope === "selected") {
        return (
            Array.isArray(settingsJson?.offline_selected_ids) &&
            settingsJson.offline_selected_ids.includes(noteId)
        );
    }
    return true;
}

function resolveTotpEnabled(explicitVal, settingsJson, fallback = false) {
    if (typeof explicitVal === "boolean") return explicitVal;
    if (settingsJson && typeof settingsJson === "object") {
        if (typeof settingsJson.totp_enabled === "boolean") return settingsJson.totp_enabled;
        if (settingsJson.totp && typeof settingsJson.totp.enabled === "boolean") {
            return settingsJson.totp.enabled;
        }
    }
    return Boolean(fallback);
}

export function isLocalVaultSupported() {
    return (
        typeof globalThis.indexedDB !== "undefined" &&
        globalThis.indexedDB !== null &&
        typeof globalThis.indexedDB.open === "function"
    );
}

function createBlockedError() {
    if (typeof globalThis.DOMException === "function") {
        return new globalThis.DOMException(
            "IndexedDB upgrade blocked by another open tab",
            "BlockedError"
        );
    }
    const err = new Error("IndexedDB upgrade blocked by another open tab");
    err.name = "BlockedError";
    return err;
}

// Tracks a pending IndexedDB upgrade open request that already hit onblocked so
// follow-up openDb() calls in the same tab do not pile up behind it in Chromium's
// open queue (where subsequent requests never fire onblocked and would hang forever).
let pendingBlockedState = null; // { idb, promise, timedOut }

function openDbFresh() {
    const idb = globalThis.indexedDB;
    if (!isLocalVaultSupported()) {
        return Promise.reject(new Error("IndexedDB is not supported in this environment"));
    }
    return new Promise((resolve, reject) => {
        let settled = false;
        let blockedTimer = null;
        let stallTimer = null;
        let upgradeStarted = false;
        let trackedBlocked = null;
        let resolveBlockedDone = null;

        const clearTimers = () => {
            if (blockedTimer) {
                clearTimeout(blockedTimer);
                blockedTimer = null;
            }
            if (stallTimer) {
                clearTimeout(stallTimer);
                stallTimer = null;
            }
        };

        const clearPendingBlocked = () => {
            if (trackedBlocked && pendingBlockedState === trackedBlocked) {
                pendingBlockedState = null;
            }
            if (resolveBlockedDone) {
                const fn = resolveBlockedDone;
                resolveBlockedDone = null;
                fn();
            }
        };

        const finish = (fn, val) => {
            if (settled) return;
            settled = true;
            clearTimers();
            fn(val);
        };

        let req;
        try {
            req = idb.open(DB_NAME, DB_VERSION);
        } catch (err) {
            finish(reject, err);
            return;
        }

        const markBlockedAndReject = () => {
            if (!trackedBlocked) {
                let doneFn;
                const donePromise = new Promise((r) => { doneFn = r; });
                resolveBlockedDone = doneFn;
                trackedBlocked = { idb, promise: donePromise, timedOut: true };
                pendingBlockedState = trackedBlocked;
            } else {
                trackedBlocked.timedOut = true;
            }
            finish(reject, createBlockedError());
        };

        // Fallback deadline catches requests queued behind a previously blocked open
        // in Chromium (which never receive their own onblocked event). Cancelled as soon
        // as onupgradeneeded/onsuccess/onerror fires so legitimate upgrades never time out.
        stallTimer = setTimeout(() => {
            stallTimer = null;
            if (settled || upgradeStarted) return;
            markBlockedAndReject();
        }, OPEN_DB_STALL_TIMEOUT_MS);

        req.onupgradeneeded = () => {
            upgradeStarted = true;
            clearTimers();
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE_META)) {
                db.createObjectStore(STORE_META);
            }
            if (!db.objectStoreNames.contains(STORE_MANIFEST)) {
                db.createObjectStore(STORE_MANIFEST);
            }
            if (!db.objectStoreNames.contains(STORE_ENTRIES)) {
                db.createObjectStore(STORE_ENTRIES, { keyPath: "localKey" });
            }
            if (!db.objectStoreNames.contains(STORE_KEY)) {
                db.createObjectStore(STORE_KEY);
            }
            if (!db.objectStoreNames.contains(STORE_PREFS)) {
                db.createObjectStore(STORE_PREFS);
            }
            if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) {
                db.createObjectStore(STORE_WEBAUTHN);
            }
            if (!db.objectStoreNames.contains(STORE_OUTBOX)) {
                const outboxStore = db.createObjectStore(STORE_OUTBOX, { keyPath: "opId" });
                if (outboxStore && typeof outboxStore.createIndex === "function") {
                    outboxStore.createIndex(OUTBOX_ACCOUNT_INDEX, "accountKey", { unique: false });
                }
            }
            if (!db.objectStoreNames.contains(STORE_LOCKOUT)) {
                db.createObjectStore(STORE_LOCKOUT);
            }
            if (!db.objectStoreNames.contains(STORE_DRAFTS)) {
                const ds = db.createObjectStore(STORE_DRAFTS, { keyPath: "draftKey" });
                if (ds && typeof ds.createIndex === "function") {
                    ds.createIndex(DRAFTS_ACCOUNT_INDEX, "accountKey", { unique: false });
                }
            }
        };
        req.onblocked = () => {
            if (settled || blockedTimer) return;
            if (stallTimer) {
                clearTimeout(stallTimer);
                stallTimer = null;
            }
            blockedTimer = setTimeout(() => {
                blockedTimer = null;
                if (settled || upgradeStarted) return;
                markBlockedAndReject();
            }, OPEN_DB_BLOCKED_TIMEOUT_MS);
        };
        req.onsuccess = () => {
            const db = req.result;
            clearTimers();
            if (settled) {
                // Late completion after a blocking tab finally closed: release immediately
                // so the upgraded database is ready for the next openDb() call.
                try { db.close(); } catch (_) {}
                clearPendingBlocked();
                return;
            }
            try {
                db.onversionchange = () => {
                    try { db.close(); } catch (_) {}
                };
            } catch (_) {}
            clearPendingBlocked();
            finish(resolve, db);
        };
        req.onerror = () => {
            clearTimers();
            clearPendingBlocked();
            finish(reject, req.error || new Error("Failed to open local vault database"));
        };
    });
}

async function openDb() {
    if (!isLocalVaultSupported()) {
        throw new Error("IndexedDB is not supported in this environment");
    }
    const idb = globalThis.indexedDB;
    if (pendingBlockedState && pendingBlockedState.idb !== idb) {
        pendingBlockedState = null;
    }
    const activeBlocked = pendingBlockedState;
    if (activeBlocked) {
        const waitMs = activeBlocked.timedOut
            ? OPEN_DB_ALREADY_BLOCKED_WAIT_MS
            : OPEN_DB_BLOCKED_TIMEOUT_MS;
        let timerId = null;
        const unblocked = await Promise.race([
            activeBlocked.promise.then(() => true),
            new Promise((resolve) => {
                timerId = setTimeout(() => {
                    timerId = null;
                    resolve(false);
                }, waitMs);
            }),
        ]);
        if (timerId) clearTimeout(timerId);
        if (!unblocked) {
            throw createBlockedError();
        }
    }
    return openDbFresh();
}

function reqToPromise(req) {
    return new Promise((resolve, reject) => {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error("IndexedDB request failed"));
    });
}

function txDone(tx) {
    return new Promise((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed"));
        tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    });
}

async function withDb(fn) {
    const db = await openDb();
    try {
        return await fn(db);
    } finally {
        try { db.close(); } catch (_) {}
    }
}

async function runTx(storeNames, mode, fn) {
    return withDb(async (db) => {
        const tx = db.transaction(storeNames, mode);
        const done = txDone(tx);
        let result;
        try {
            result = await fn(tx);
        } catch (err) {
            // Suppress secondary tx abort rejection when fn(tx) already threw (e.g. QuotaExceededError).
            done.catch(() => {});
            throw err;
        }
        await done;
        return result;
    });
}

async function getAllStoreEntries(store) {
    const keys = await reqToPromise(store.getAllKeys());
    if (!Array.isArray(keys) || keys.length === 0) return [];
    const values = await Promise.all(keys.map((key) => reqToPromise(store.get(key))));
    return keys.map((key, idx) => ({ key, value: values[idx] }));
}

async function getAllStoreValues(store) {
    if (typeof store.getAll === "function") {
        const vals = await reqToPromise(store.getAll());
        return Array.isArray(vals) ? vals : [];
    }
    const keys = await reqToPromise(store.getAllKeys());
    if (!Array.isArray(keys) || keys.length === 0) return [];
    return Promise.all(keys.map((key) => reqToPromise(store.get(key))));
}

// Streams records one-by-one via IDB openCursor() so large vault_entries stores
// never exceed Chromium's single-message Mojo IPC / RAM limits. Falls back to
// getAllStoreValues() ONLY for minimal Node IDB mocks that lack openCursor().
async function forEachEntryCursor(store, fn) {
    if (typeof store.openCursor === "function") {
        return new Promise((resolve, reject) => {
            let req;
            try {
                req = store.openCursor();
            } catch (err) {
                reject(err);
                return;
            }
            req.onsuccess = () => {
                const cursor = req.result;
                if (!cursor) {
                    resolve();
                    return;
                }
                try {
                    fn(cursor.value, cursor);
                } catch (err) {
                    reject(err);
                    return;
                }
                try {
                    cursor.continue();
                } catch (err) {
                    reject(err);
                }
            };
            req.onerror = () => reject(req.error || new Error("IndexedDB cursor failed"));
        });
    }
    const values = await getAllStoreValues(store);
    for (const rec of values) {
        fn(rec, null);
    }
}

async function getOutboxRecordsForAccount(store, accountKey) {
    const acctKey = normalizeAccountKey(accountKey);
    if (
        typeof store.index === "function" &&
        store.indexNames &&
        typeof store.indexNames.contains === "function" &&
        store.indexNames.contains(OUTBOX_ACCOUNT_INDEX)
    ) {
        const idx = store.index(OUTBOX_ACCOUNT_INDEX);
        if (idx && typeof idx.getAll === "function") {
            const rows = await reqToPromise(idx.getAll(acctKey));
            return Array.isArray(rows) ? rows.filter(Boolean) : [];
        }
    }
    const all = await getAllStoreValues(store);
    return all.filter((rec) => rec && rec.accountKey === acctKey);
}

function makeDraftKey(accountKey, noteId) {
    return `${normalizeAccountKey(accountKey)}:${noteId}`;
}

async function getDraftRecordsForAccount(store, accountKey) {
    const acctKey = normalizeAccountKey(accountKey);
    if (
        typeof store.index === "function" &&
        store.indexNames &&
        typeof store.indexNames.contains === "function" &&
        store.indexNames.contains(DRAFTS_ACCOUNT_INDEX)
    ) {
        const idx = store.index(DRAFTS_ACCOUNT_INDEX);
        if (idx && typeof idx.getAll === "function") {
            const rows = await reqToPromise(idx.getAll(acctKey));
            return Array.isArray(rows) ? rows.filter(Boolean) : [];
        }
    }
    const matches = [];
    await forEachEntryCursor(store, (rec) => {
        if (rec && rec.accountKey === acctKey) {
            matches.push(rec);
        }
    });
    return matches;
}

// ---- Multi-account preference helpers --------------------------------------

async function readActiveAccountKey(db) {
    if (!db.objectStoreNames.contains(STORE_PREFS)) return DEFAULT_ACCOUNT_KEY;
    const tx = db.transaction(STORE_PREFS, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_PREFS).get(PREFS_KEY));
    await done;
    if (rec && typeof rec.activeAccountKey === "string" && rec.activeAccountKey.trim()) {
        return rec.activeAccountKey.trim();
    }
    return DEFAULT_ACCOUNT_KEY;
}

async function writeActiveAccountKey(db, accountKey) {
    if (!db.objectStoreNames.contains(STORE_PREFS)) return;
    const key = normalizeAccountKey(accountKey);
    const tx = db.transaction(STORE_PREFS, "readwrite");
    const done = txDone(tx);
    tx.objectStore(STORE_PREFS).put({ activeAccountKey: key }, PREFS_KEY);
    await done;
}

async function resolveAccountKey(db, accountKey) {
    if (typeof accountKey === "string" && accountKey.trim()) {
        return accountKey.trim();
    }
    return readActiveAccountKey(db);
}

export async function getActiveAccountKey() {
    if (!isLocalVaultSupported()) return DEFAULT_ACCOUNT_KEY;
    return withDb((db) => readActiveAccountKey(db));
}

export async function setActiveAccountKey(accountKey) {
    const key = normalizeAccountKey(accountKey);
    if (!isLocalVaultSupported()) return key;
    await withDb((db) => writeActiveAccountKey(db, key));
    return key;
}

export async function resolveAccountKeyForEmail(email) {
    if (!isLocalVaultSupported()) return DEFAULT_ACCOUNT_KEY;
    return withDb(async (db) => {
        const tx = db.transaction(STORE_META, "readonly");
        const done = txDone(tx);
        const all = await getAllStoreEntries(tx.objectStore(STORE_META));
        await done;

        if (typeof email === "string" && email.trim()) {
            for (const { key, value } of all) {
                if (value && sameEmail(value.accountEmail, email)) {
                    return key;
                }
            }
        }
        if (all.length === 0) {
            return DEFAULT_ACCOUNT_KEY;
        }
        return `acct:${generateLocalKey()}`;
    });
}

export async function listTrustedAccounts() {
    if (!isLocalVaultSupported()) return [];
    return withDb(async (db) => {
        const activeKey = await readActiveAccountKey(db);
        const hasWebAuthnStore = db.objectStoreNames.contains(STORE_WEBAUTHN);
        const hasOutboxStore = db.objectStoreNames.contains(STORE_OUTBOX);
        const readStores = [STORE_META];
        if (hasWebAuthnStore) readStores.push(STORE_WEBAUTHN);
        if (hasOutboxStore) readStores.push(STORE_OUTBOX);

        const tx = db.transaction(readStores, "readonly");
        const done = txDone(tx);
        const metaEntries = await getAllStoreEntries(tx.objectStore(STORE_META));
        const webauthnKeys = hasWebAuthnStore
            ? new Set(await reqToPromise(tx.objectStore(STORE_WEBAUTHN).getAllKeys()))
            : new Set();
        const outboxRecs = hasOutboxStore
            ? await getAllStoreValues(tx.objectStore(STORE_OUTBOX))
            : [];
        await done;

        const outboxCounts = new Map();
        for (const rec of outboxRecs) {
            if (!rec || typeof rec.accountKey !== "string") continue;
            outboxCounts.set(rec.accountKey, (outboxCounts.get(rec.accountKey) || 0) + 1);
        }

        const accounts = [];
        for (const { key, value } of metaEntries) {
            if (!value || typeof value !== "object") continue;
            accounts.push({
                accountKey: key,
                deviceId:
                    typeof value.deviceId === "string" && value.deviceId.trim()
                        ? value.deviceId.trim()
                        : null,
                deviceLabel:
                    typeof value.deviceLabel === "string" && value.deviceLabel.trim()
                        ? value.deviceLabel.trim()
                        : null,
                accountEmail: value.accountEmail ?? null,
                username: value.username ?? null,
                fullName: value.fullName ?? null,
                lastSyncAt: typeof value.lastSyncAt === "number" ? value.lastSyncAt : null,
                totpEnabledHint: Boolean(value.totpEnabledHint),
                ttlDays:
                    typeof value.ttlDays === "number" && Number.isFinite(value.ttlDays) && value.ttlDays >= 0
                        ? value.ttlDays
                        : DEFAULT_OFFLINE_TTL_DAYS,
                maxFileMb:
                    typeof value.maxFileMb === "number" && Number.isFinite(value.maxFileMb) && value.maxFileMb >= 0
                        ? value.maxFileMb
                        : DEFAULT_OFFLINE_MAX_FILE_MB,
                offlineOutboxEnabled: Boolean(value.offlineOutboxEnabled),
                offlineCacheScope: resolveOfflineCacheScope({
                    offlineCacheScope: value.offlineCacheScope,
                }),
                maxFailedAttempts: resolveMaxFailedAttempts({
                    max_failed_attempts: value.maxFailedAttempts,
                }),
                overrideAuthorized: Boolean(value.overrideAuthorized),
                hasWebAuthn: webauthnKeys.has(key),
                pendingOutboxCount: outboxCounts.get(key) || 0,
            });
        }

        accounts.sort((a, b) => {
            const aActive = a.accountKey === activeKey ? 0 : 1;
            const bActive = b.accountKey === activeKey ? 0 : 1;
            if (aActive !== bActive) return aActive - bActive;
            const aPrimary = a.accountKey === DEFAULT_ACCOUNT_KEY ? 0 : 1;
            const bPrimary = b.accountKey === DEFAULT_ACCOUNT_KEY ? 0 : 1;
            if (aPrimary !== bPrimary) return aPrimary - bPrimary;
            const timeDiff = (b.lastSyncAt || 0) - (a.lastSyncAt || 0);
            if (timeDiff !== 0) return timeDiff;
            return a.accountKey.localeCompare(b.accountKey);
        });

        return accounts;
    });
}

// ---- Non-extractable WebCrypto AES-GCM device wrapping key -----------------

function hasSubtleCrypto() {
    return Boolean(
        globalThis.crypto &&
        globalThis.crypto.subtle &&
        typeof globalThis.crypto.subtle.generateKey === "function" &&
        typeof globalThis.crypto.getRandomValues === "function"
    );
}

function bytesToBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = "";
    const chunkSize = 0x2000;
    for (let i = 0; i < arr.length; i += chunkSize) {
        const slice = arr.subarray(i, Math.min(i + chunkSize, arr.length));
        binary += String.fromCharCode(...slice);
    }
    return btoa(binary);
}

function base64ToBytes(b64) {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
    }
    return out;
}

function isValidDeviceWrapKey(key) {
    if (!key || typeof key !== "object") return false;
    if (key.type !== "secret") return false;
    const algName =
        key.algorithm && typeof key.algorithm.name === "string"
            ? key.algorithm.name.toUpperCase()
            : "";
    if (algName !== "AES-GCM") return false;
    if (!Array.isArray(key.usages)) return false;
    return key.usages.includes("encrypt") && key.usages.includes("decrypt");
}

async function getExistingDeviceWrapKey(db, accountKey = DEFAULT_ACCOUNT_KEY) {
    if (!db.objectStoreNames.contains(STORE_KEY)) return null;
    const acctKey = normalizeAccountKey(accountKey);
    const tx = db.transaction(STORE_KEY, "readonly");
    const done = txDone(tx);
    const key = await reqToPromise(tx.objectStore(STORE_KEY).get(acctKey));
    await done;
    return isValidDeviceWrapKey(key) ? key : null;
}

const keyInitPromises = new Map();

async function getOrCreateDeviceWrapKey(db, accountKey = DEFAULT_ACCOUNT_KEY) {
    const acctKey = normalizeAccountKey(accountKey);
    if (keyInitPromises.has(acctKey)) {
        return keyInitPromises.get(acctKey);
    }
    const p = (async () => {
        const existing = await getExistingDeviceWrapKey(db, acctKey);
        if (existing) return existing;
        const key = await globalThis.crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
        const tx = db.transaction(STORE_KEY, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_KEY).put(key, acctKey);
        await done;
        return key;
    })();
    keyInitPromises.set(acctKey, p);
    try {
        return await p;
    } finally {
        if (keyInitPromises.get(acctKey) === p) {
            keyInitPromises.delete(acctKey);
        }
    }
}

async function wrapLocalBlob(db, text, accountKey = DEFAULT_ACCOUNT_KEY, cachedKey = null) {
    if (text == null) return null;
    if (!hasSubtleCrypto() || !db.objectStoreNames.contains(STORE_KEY)) return text;
    if (typeof text !== "string") {
        throw new Error("wrapLocalBlob expects a string");
    }
    const key = isValidDeviceWrapKey(cachedKey)
        ? cachedKey
        : await getOrCreateDeviceWrapKey(db, accountKey);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        utf8Encoder.encode(text)
    );
    return {
        wrapped: true,
        v: 1,
        iv: bytesToBase64(iv),
        ct: bytesToBase64(new Uint8Array(ctBuf)),
    };
}

async function unwrapLocalBlob(db, blob, accountKey = DEFAULT_ACCOUNT_KEY) {
    if (blob == null) return null;
    if (typeof blob === "string") return blob;
    if (typeof blob === "object" && blob.wrapped === true) {
        if (!hasSubtleCrypto()) {
            throw new Error("WebCrypto SubtleCrypto is required to unwrap local vault blob");
        }
        if (typeof blob.iv !== "string" || typeof blob.ct !== "string") {
            throw new Error("Corrupted wrapped local vault blob");
        }
        const key = await getExistingDeviceWrapKey(db, accountKey);
        if (!key) {
            throw new Error("Missing device wrapping key");
        }
        const iv = base64ToBytes(blob.iv);
        const ct = base64ToBytes(blob.ct);
        const ptBuf = await globalThis.crypto.subtle.decrypt(
            { name: "AES-GCM", iv },
            key,
            ct
        );
        return utf8Decoder.decode(ptBuf);
    }
    throw new Error("Invalid local vault blob format");
}

async function readRawDeviceMeta(db, accountKey) {
    const acctKey = await resolveAccountKey(db, accountKey);
    const tx = db.transaction(STORE_META, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_META).get(acctKey));
    await done;
    return rec || null;
}

async function wrapMetaBlobs(db, record, accountKey = DEFAULT_ACCOUNT_KEY, cachedKey = null) {
    let wrapKey = isValidDeviceWrapKey(cachedKey) ? cachedKey : null;
    const needsWrap =
        typeof record.configCipher === "string" ||
        typeof record.settingsCipher === "string" ||
        typeof record.duressCipher === "string";
    if (!wrapKey && needsWrap && hasSubtleCrypto() && db.objectStoreNames.contains(STORE_KEY)) {
        wrapKey = await getOrCreateDeviceWrapKey(db, accountKey);
    }
    const [configCipher, settingsCipher, duressCipher] = await Promise.all([
        typeof record.configCipher === "string"
            ? wrapLocalBlob(db, record.configCipher, accountKey, wrapKey)
            : Promise.resolve(record.configCipher ?? null),
        typeof record.settingsCipher === "string"
            ? wrapLocalBlob(db, record.settingsCipher, accountKey, wrapKey)
            : Promise.resolve(record.settingsCipher ?? null),
        typeof record.duressCipher === "string"
            ? wrapLocalBlob(db, record.duressCipher, accountKey, wrapKey)
            : Promise.resolve(record.duressCipher ?? null),
    ]);
    return {
        ...record,
        configCipher,
        settingsCipher,
        duressCipher,
    };
}

function normalizeDeviceId(val) {
    if (typeof val === "string" && val.trim()) {
        return val.trim();
    }
    return `dev-${generateLocalKey()}`;
}

function normalizeDeviceLabel(val) {
    if (typeof val === "string" && val.trim()) {
        return val.trim();
    }
    return null;
}

function extractBrowserDeviceId(rec) {
    if (typeof rec === "string" && rec.trim()) {
        return rec.trim();
    }
    if (rec && typeof rec === "object" && typeof rec.value === "string" && rec.value.trim()) {
        return rec.value.trim();
    }
    return null;
}

function hasTruthyRevokedAt(entry) {
    if (!entry || typeof entry !== "object") return false;
    if (typeof entry.revokedAt === "number") {
        return Number.isFinite(entry.revokedAt) && entry.revokedAt > 0;
    }
    if (typeof entry.revokedAt === "string") {
        return entry.revokedAt.trim().length > 0;
    }
    return Boolean(entry.revokedAt);
}

function buildDeviceMetaRecord({
    deviceId,
    deviceLabel,
    accountEmail,
    username,
    fullName,
    lastSyncAt,
    ttlDays,
    maxFileMb,
    deviceEpoch,
    maxFailedAttempts,
    failedMasterAttempts,
    failedTotpAttempts,
    totpEnabledHint,
    offlineOutboxEnabled,
    offlineCacheScope,
    duressCipher,
    overrideAuthorized,
    configCipher,
    settingsCipher,
    updatedAt,
}) {
    return {
        schemaVersion: 1,
        deviceId: normalizeDeviceId(deviceId),
        deviceLabel: normalizeDeviceLabel(deviceLabel),
        accountEmail: accountEmail ?? null,
        username: username ?? null,
        fullName: fullName ?? null,
        lastSyncAt: typeof lastSyncAt === "number" ? lastSyncAt : null,
        ttlDays:
            typeof ttlDays === "number" && Number.isFinite(ttlDays) && ttlDays >= 0
                ? ttlDays
                : DEFAULT_OFFLINE_TTL_DAYS,
        maxFileMb:
            typeof maxFileMb === "number" && Number.isFinite(maxFileMb) && maxFileMb >= 0
                ? maxFileMb
                : DEFAULT_OFFLINE_MAX_FILE_MB,
        deviceEpoch:
            typeof deviceEpoch === "number" && Number.isFinite(deviceEpoch) && deviceEpoch >= 0
                ? deviceEpoch
                : 0,
        maxFailedAttempts: resolveMaxFailedAttempts({
            max_failed_attempts: maxFailedAttempts,
        }),
        failedMasterAttempts:
            Number.isInteger(failedMasterAttempts) && failedMasterAttempts >= 0
                ? failedMasterAttempts
                : 0,
        failedTotpAttempts:
            Number.isInteger(failedTotpAttempts) && failedTotpAttempts >= 0
                ? failedTotpAttempts
                : 0,
        totpEnabledHint: Boolean(totpEnabledHint),
        offlineOutboxEnabled: Boolean(offlineOutboxEnabled),
        offlineCacheScope: resolveOfflineCacheScope({ offlineCacheScope }),
        duressCipher: duressCipher ?? null,
        overrideAuthorized: Boolean(overrideAuthorized),
        configCipher: configCipher ?? null,
        settingsCipher: settingsCipher ?? null,
        updatedAt: typeof updatedAt === "number" ? updatedAt : Date.now(),
    };
}

function sameEmail(a, b) {
    return (
        typeof a === "string" &&
        typeof b === "string" &&
        a.trim().length > 0 &&
        a.trim().toLowerCase() === b.trim().toLowerCase()
    );
}

async function readBrowserDeviceId(db) {
    const rec = await readPrefRecord(db, PREF_BROWSER_DEVICE_ID);
    return extractBrowserDeviceId(rec);
}

export async function getBrowserDeviceId() {
    if (!isLocalVaultSupported()) return null;
    try {
        return await withDb((db) => readBrowserDeviceId(db));
    } catch (_) {
        return null;
    }
}

export async function getOrCreateBrowserDeviceId() {
    if (!isLocalVaultSupported()) return null;
    const idb = globalThis.indexedDB;
    if (browserDeviceIdInit && browserDeviceIdInit.idb === idb) {
        return browserDeviceIdInit.promise;
    }
    const p = (async () => {
        try {
            return await withDb(async (db) => {
                if (!db.objectStoreNames.contains(STORE_PREFS)) return null;
                const existing = await readBrowserDeviceId(db);
                if (existing) return existing;
                const id = `brw-${generateLocalKey()}`;
                await writePrefRecord(db, PREF_BROWSER_DEVICE_ID, {
                    key: PREF_BROWSER_DEVICE_ID,
                    value: id,
                    updatedAt: Date.now(),
                });
                return id;
            });
        } catch (_) {
            return null;
        }
    })();
    const entry = { idb, promise: p };
    browserDeviceIdInit = entry;
    try {
        return await p;
    } finally {
        if (browserDeviceIdInit === entry) {
            browserDeviceIdInit = null;
        }
    }
}

export async function getTrustedDeviceMeta(accountKey) {
    if (!isLocalVaultSupported()) return null;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (!raw) return null;
        const configCipher = await unwrapLocalBlob(db, raw.configCipher, acctKey);
        const settingsCipher = await unwrapLocalBlob(db, raw.settingsCipher, acctKey);
        const duressCipher = await unwrapLocalBlob(db, raw.duressCipher, acctKey).catch(() => null);
        return {
            ...raw,
            accountKey: acctKey,
            deviceId:
                typeof raw.deviceId === "string" && raw.deviceId.trim()
                    ? raw.deviceId.trim()
                    : null,
            deviceLabel:
                typeof raw.deviceLabel === "string" && raw.deviceLabel.trim()
                    ? raw.deviceLabel.trim()
                    : null,
            deviceEpoch: typeof raw.deviceEpoch === "number" ? raw.deviceEpoch : 0,
            maxFileMb:
                typeof raw.maxFileMb === "number" && Number.isFinite(raw.maxFileMb) && raw.maxFileMb >= 0
                    ? raw.maxFileMb
                    : DEFAULT_OFFLINE_MAX_FILE_MB,
            maxFailedAttempts: resolveMaxFailedAttempts({
                max_failed_attempts: raw.maxFailedAttempts,
            }),
            offlineOutboxEnabled: Boolean(raw.offlineOutboxEnabled),
            offlineCacheScope: resolveOfflineCacheScope({
                offlineCacheScope: raw.offlineCacheScope,
            }),
            duressCipher,
            overrideAuthorized: Boolean(raw.overrideAuthorized),
            configCipher,
            settingsCipher,
        };
    });
}

export async function hasTrustedVault(accountKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        return Boolean(raw && raw.configCipher);
    });
}

export async function isDeviceRevoked(remoteSettings, accountKey = undefined) {
    if (!isLocalVaultSupported()) {
        return { revoked: false, reason: null, deviceId: null };
    }
    const remoteEpoch =
        typeof remoteSettings === "number" && Number.isFinite(remoteSettings) && remoteSettings > 0
            ? remoteSettings
            : typeof remoteSettings?.device_epoch === "number" &&
                Number.isFinite(remoteSettings.device_epoch) &&
                remoteSettings.device_epoch > 0
                ? remoteSettings.device_epoch
                : 0;
    const trustedDevices =
        remoteSettings &&
        typeof remoteSettings === "object" &&
        !Array.isArray(remoteSettings) &&
        remoteSettings.trusted_devices &&
        typeof remoteSettings.trusted_devices === "object" &&
        !Array.isArray(remoteSettings.trusted_devices)
            ? remoteSettings.trusted_devices
            : null;

    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const rec = await readRawDeviceMeta(db, acctKey);
        if (!rec) {
            return { revoked: false, reason: null, deviceId: null };
        }
        const recDeviceId =
            typeof rec.deviceId === "string" && rec.deviceId.trim() ? rec.deviceId.trim() : null;
        const localEpoch =
            typeof rec.deviceEpoch === "number" && Number.isFinite(rec.deviceEpoch) && rec.deviceEpoch > 0
                ? rec.deviceEpoch
                : 0;

        if (remoteEpoch > localEpoch) {
            return { revoked: true, reason: "epoch", deviceId: recDeviceId };
        }

        if (
            trustedDevices &&
            recDeviceId &&
            Object.prototype.hasOwnProperty.call(trustedDevices, recDeviceId)
        ) {
            const entry = trustedDevices[recDeviceId];
            if (hasTruthyRevokedAt(entry)) {
                return {
                    revoked: true,
                    reason: "device_revoked",
                    deviceId: recDeviceId,
                    revokedAt: entry.revokedAt,
                };
            }
        }

        if (trustedDevices) {
            const browserDeviceId = await readBrowserDeviceId(db);
            if (
                browserDeviceId &&
                Object.prototype.hasOwnProperty.call(trustedDevices, browserDeviceId)
            ) {
                const entry = trustedDevices[browserDeviceId];
                if (hasTruthyRevokedAt(entry)) {
                    return {
                        revoked: true,
                        reason: "device_revoked",
                        deviceId: browserDeviceId,
                        revokedAt: entry.revokedAt,
                    };
                }
            }
        }

        return { revoked: false, reason: null, deviceId: recDeviceId };
    });
}

export async function isDeviceEpochRevoked(remoteEpochOrSettings, accountKey) {
    if (!isLocalVaultSupported()) return false;
    const target =
        typeof remoteEpochOrSettings === "number"
            ? { device_epoch: Number.isFinite(remoteEpochOrSettings) ? remoteEpochOrSettings : 0 }
            : remoteEpochOrSettings;
    const res = await isDeviceRevoked(target, accountKey);
    return res.revoked;
}

export async function getCachedVaultStats(accountKey) {
    if (!isLocalVaultSupported()) {
        return {
            trusted: false,
            deviceId: null,
            deviceLabel: null,
            lastSyncAt: null,
            ttlDays: DEFAULT_OFFLINE_TTL_DAYS,
            maxFileMb: DEFAULT_OFFLINE_MAX_FILE_MB,
            maxFailedAttempts: DEFAULT_MAX_FAILED_ATTEMPTS,
            offlineCacheScope: DEFAULT_OFFLINE_CACHE_SCOPE,
            deviceEpoch: 0,
            cachedEntryCount: 0,
            totalBytes: 0,
        };
    }
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction([STORE_META, STORE_ENTRIES], "readonly");
        const done = txDone(tx);
        const metaReq = reqToPromise(tx.objectStore(STORE_META).get(acctKey));
        let cachedEntryCount = 0;
        let totalBytes = 0;
        const scanReq = forEachEntryCursor(tx.objectStore(STORE_ENTRIES), (rec) => {
            if (!rec || !isEntryOwnedByAccount(rec, acctKey)) return;
            cachedEntryCount++;
            if (typeof rec.byteLength === "number" && Number.isFinite(rec.byteLength) && rec.byteLength >= 0) {
                totalBytes += rec.byteLength;
            } else if (typeof rec.cipher === "string") {
                totalBytes += fastUtf8ByteLength(rec.cipher);
            }
        });
        const [meta] = await Promise.all([metaReq, scanReq]);
        await done;

        return {
            trusted: Boolean(meta),
            accountKey: acctKey,
            deviceId:
                meta && typeof meta.deviceId === "string" && meta.deviceId.trim()
                    ? meta.deviceId.trim()
                    : null,
            deviceLabel:
                meta && typeof meta.deviceLabel === "string" && meta.deviceLabel.trim()
                    ? meta.deviceLabel.trim()
                    : null,
            lastSyncAt: meta && typeof meta.lastSyncAt === "number" ? meta.lastSyncAt : null,
            ttlDays:
                meta && typeof meta.ttlDays === "number" && Number.isFinite(meta.ttlDays) && meta.ttlDays >= 0
                    ? meta.ttlDays
                    : DEFAULT_OFFLINE_TTL_DAYS,
            maxFileMb:
                meta && typeof meta.maxFileMb === "number" && Number.isFinite(meta.maxFileMb) && meta.maxFileMb >= 0
                    ? meta.maxFileMb
                    : DEFAULT_OFFLINE_MAX_FILE_MB,
            maxFailedAttempts: resolveMaxFailedAttempts({
                max_failed_attempts: meta && meta.maxFailedAttempts,
            }),
            deviceEpoch: meta && typeof meta.deviceEpoch === "number" ? meta.deviceEpoch : 0,
            offlineOutboxEnabled: Boolean(meta && meta.offlineOutboxEnabled),
            offlineCacheScope: resolveOfflineCacheScope({
                offlineCacheScope: meta && meta.offlineCacheScope,
            }),
            cachedEntryCount,
            totalBytes,
        };
    });
}

export async function isDeviceTrustedFor(email, accountKey) {
    if (typeof email !== "string" || !email.trim()) return false;
    if (!isLocalVaultSupported()) return false;
    if (typeof accountKey === "string" && accountKey.trim()) {
        const meta = await getTrustedDeviceMeta(accountKey.trim());
        return Boolean(meta && meta.configCipher && sameEmail(meta.accountEmail, email));
    }
    return withDb(async (db) => {
        const tx = db.transaction(STORE_META, "readonly");
        const done = txDone(tx);
        const all = await getAllStoreEntries(tx.objectStore(STORE_META));
        await done;
        for (const { key, value } of all) {
            if (value && sameEmail(value.accountEmail, email) && value.configCipher) {
                const cfg = await unwrapLocalBlob(db, value.configCipher, key).catch(() => null);
                if (cfg) return true;
            }
        }
        return false;
    });
}

export function isTrustedVaultExpired(meta, nowMs = Date.now()) {
    if (!meta || typeof meta !== "object") return true;
    const ttlDays =
        typeof meta.ttlDays === "number" && Number.isFinite(meta.ttlDays) && meta.ttlDays >= 0
            ? meta.ttlDays
            : DEFAULT_OFFLINE_TTL_DAYS;
    if (ttlDays === 0) return false;
    if (typeof meta.lastSyncAt !== "number" || !Number.isFinite(meta.lastSyncAt)) return true;
    return nowMs - meta.lastSyncAt > ttlDays * MS_PER_DAY;
}

async function readPrefRecord(db, prefKey) {
    if (!db.objectStoreNames.contains(STORE_PREFS)) return null;
    const tx = db.transaction(STORE_PREFS, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_PREFS).get(prefKey));
    await done;
    return rec ?? null;
}

async function writePrefRecord(db, prefKey, value) {
    if (!db.objectStoreNames.contains(STORE_PREFS)) return;
    const tx = db.transaction(STORE_PREFS, "readwrite");
    const done = txDone(tx);
    tx.objectStore(STORE_PREFS).put(value, prefKey);
    await done;
}

async function deletePrefRecord(db, prefKey) {
    if (!db.objectStoreNames.contains(STORE_PREFS)) return;
    const tx = db.transaction(STORE_PREFS, "readwrite");
    const done = txDone(tx);
    tx.objectStore(STORE_PREFS).delete(prefKey);
    await done;
}

async function readRawLockoutRecord(db, scopeKey) {
    if (!db.objectStoreNames.contains(STORE_LOCKOUT)) return null;
    const tx = db.transaction(STORE_LOCKOUT, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_LOCKOUT).get(scopeKey));
    await done;
    return rec || null;
}

async function writeRawLockoutRecord(db, scopeKey, record) {
    if (!db.objectStoreNames.contains(STORE_LOCKOUT)) return;
    const normalized = normalizeLockoutRecord(record);
    const tx = db.transaction(STORE_LOCKOUT, "readwrite");
    const done = txDone(tx);
    tx.objectStore(STORE_LOCKOUT).put(normalized, scopeKey);
    await done;
}

async function resetLockoutCounterPreservingEvents(db, scopeKey, nowMs = Date.now()) {
    if (!db.objectStoreNames.contains(STORE_LOCKOUT)) return;
    const existing = await readRawLockoutRecord(db, scopeKey);
    if (!existing) return;
    const norm = normalizeLockoutRecord(existing);
    if (norm.failedAttempts === 0 && !norm.locked && norm.cooldownUntil === 0) return;
    await writeRawLockoutRecord(db, scopeKey, {
        ...norm,
        failedAttempts: 0,
        locked: false,
        lockedAt: null,
        cooldownUntil: 0,
        updatedAt: nowMs,
    });
}

function resolveEffectiveThreshold(explicitThreshold, meta) {
    if (
        typeof explicitThreshold === "number" &&
        Number.isInteger(explicitThreshold) &&
        explicitThreshold > 0
    ) {
        return explicitThreshold;
    }
    if (
        meta &&
        typeof meta.maxFailedAttempts === "number" &&
        Number.isInteger(meta.maxFailedAttempts) &&
        meta.maxFailedAttempts > 0
    ) {
        return meta.maxFailedAttempts;
    }
    return DEFAULT_MAX_FAILED_ATTEMPTS;
}

async function purgeAccountStores(db, acctKey, { preserveOverrideAuth = false } = {}) {
    const hasKeyStore = db.objectStoreNames.contains(STORE_KEY);
    const hasWebAuthnStore = db.objectStoreNames.contains(STORE_WEBAUTHN);
    const hasOutboxStore = db.objectStoreNames.contains(STORE_OUTBOX);
    const hasPrefsStore = db.objectStoreNames.contains(STORE_PREFS);
    const hasDraftsStore = db.objectStoreNames.contains(STORE_DRAFTS);

    const entryKeysToDelete = [];
    const outboxIdsToDelete = [];
    const draftKeysToDelete = [];
    let accountEmailToPurge = null;
    {
        const readStores = [STORE_ENTRIES];
        if (!preserveOverrideAuth && hasPrefsStore) readStores.push(STORE_META);
        if (hasOutboxStore) readStores.push(STORE_OUTBOX);
        if (hasDraftsStore) readStores.push(STORE_DRAFTS);
        const rtx = db.transaction(readStores, "readonly");
        const rdone = txDone(rtx);
        const metaRead =
            !preserveOverrideAuth && hasPrefsStore
                ? reqToPromise(rtx.objectStore(STORE_META).get(acctKey)).then((rec) => {
                      if (rec && typeof rec.accountEmail === "string" && rec.accountEmail.trim()) {
                          accountEmailToPurge = rec.accountEmail.trim().toLowerCase();
                      }
                  })
                : Promise.resolve();
        const entriesScan = forEachEntryCursor(rtx.objectStore(STORE_ENTRIES), (rec) => {
            if (rec && rec.localKey && isEntryOwnedByAccount(rec, acctKey)) {
                entryKeysToDelete.push(rec.localKey);
            }
        });
        const outboxScan = hasOutboxStore
            ? getOutboxRecordsForAccount(rtx.objectStore(STORE_OUTBOX), acctKey).then((outboxRecs) => {
                  for (const op of outboxRecs) {
                      if (op && op.opId) outboxIdsToDelete.push(op.opId);
                  }
              })
            : Promise.resolve();
        const draftsScan = hasDraftsStore
            ? getDraftRecordsForAccount(rtx.objectStore(STORE_DRAFTS), acctKey).then((draftRecs) => {
                  for (const draft of draftRecs) {
                      if (draft && draft.draftKey) draftKeysToDelete.push(draft.draftKey);
                  }
              })
            : Promise.resolve();
        await Promise.all([metaRead, entriesScan, outboxScan, draftsScan]);
        await rdone;
    }

    // Intentionally excludes STORE_LOCKOUT so brute-force cooldowns, lockout flags,
    // and intrusion events survive offline cache wipes.
    const writeStores = [STORE_META, STORE_MANIFEST, STORE_ENTRIES];
    if (hasKeyStore) writeStores.push(STORE_KEY);
    if (hasWebAuthnStore) writeStores.push(STORE_WEBAUTHN);
    if (hasOutboxStore) writeStores.push(STORE_OUTBOX);
    if (hasPrefsStore) writeStores.push(STORE_PREFS);
    if (hasDraftsStore) writeStores.push(STORE_DRAFTS);

    const wtx = db.transaction(writeStores, "readwrite");
    const wdone = txDone(wtx);
    wtx.objectStore(STORE_META).delete(acctKey);
    wtx.objectStore(STORE_MANIFEST).delete(acctKey);
    if (hasKeyStore) {
        wtx.objectStore(STORE_KEY).delete(acctKey);
    }
    if (hasWebAuthnStore) {
        wtx.objectStore(STORE_WEBAUTHN).delete(acctKey);
    }
    if (hasPrefsStore) {
        // Intentionally preserves PREF_BROWSER_DEVICE_ID (stable per-browser identity across accounts).
        const prefsStore = wtx.objectStore(STORE_PREFS);
        prefsStore.delete(PREF_DURESS_PREFIX + acctKey);
        if (!preserveOverrideAuth) {
            prefsStore.delete(PREF_OVERRIDE_AUTH_PREFIX + acctKey);
            if (accountEmailToPurge) {
                prefsStore.delete(`${PREF_OVERRIDE_AUTH_PREFIX}email:${accountEmailToPurge}`);
            }
        }
    }
    const entriesStore = wtx.objectStore(STORE_ENTRIES);
    for (const localKey of entryKeysToDelete) {
        entriesStore.delete(localKey);
    }
    if (hasOutboxStore) {
        const outboxStore = wtx.objectStore(STORE_OUTBOX);
        for (const opId of outboxIdsToDelete) {
            outboxStore.delete(opId);
        }
    }
    if (hasDraftsStore) {
        const draftsStore = wtx.objectStore(STORE_DRAFTS);
        for (const draftKey of draftKeysToDelete) {
            draftsStore.delete(draftKey);
        }
    }
    await wdone;
}

export async function forgetDevice(accountKey, { preserveOverrideAuth = false } = {}) {
    if (!isLocalVaultSupported()) return;
    await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const activeKey = await readActiveAccountKey(db);

        await purgeAccountStores(db, acctKey, { preserveOverrideAuth });

        if (db.objectStoreNames.contains(STORE_PREFS) && activeKey === acctKey) {
            const mtx = db.transaction(STORE_META, "readonly");
            const mdone = txDone(mtx);
            const remaining = await getAllStoreEntries(mtx.objectStore(STORE_META));
            await mdone;

            let nextActive = DEFAULT_ACCOUNT_KEY;
            if (remaining.length > 0) {
                const hasPrimary = remaining.some((r) => r.key === DEFAULT_ACCOUNT_KEY);
                if (hasPrimary) {
                    nextActive = DEFAULT_ACCOUNT_KEY;
                } else {
                    remaining.sort((a, b) => (b.value?.lastSyncAt || 0) - (a.value?.lastSyncAt || 0));
                    nextActive = remaining[0].key;
                }
            }
            await writeActiveAccountKey(db, nextActive);
        }
    });
}

export async function forgetAllDevices({ clearLockout = false } = {}) {
    if (!isLocalVaultSupported()) return;
    await withDb(async (db) => {
        const storeNames = [STORE_META, STORE_MANIFEST, STORE_ENTRIES];
        if (db.objectStoreNames.contains(STORE_KEY)) storeNames.push(STORE_KEY);
        if (db.objectStoreNames.contains(STORE_PREFS)) storeNames.push(STORE_PREFS);
        if (db.objectStoreNames.contains(STORE_WEBAUTHN)) storeNames.push(STORE_WEBAUTHN);
        if (db.objectStoreNames.contains(STORE_OUTBOX)) storeNames.push(STORE_OUTBOX);
        if (db.objectStoreNames.contains(STORE_DRAFTS)) storeNames.push(STORE_DRAFTS);
        if (clearLockout === true && db.objectStoreNames.contains(STORE_LOCKOUT)) {
            storeNames.push(STORE_LOCKOUT);
        }
        const tx = db.transaction(storeNames, "readwrite");
        const done = txDone(tx);
        for (const name of storeNames) {
            tx.objectStore(name).clear();
        }
        await done;
    });
}

export async function recordFailedMasterAttempt(
    accountKey,
    { threshold, nowMs, source = "offline", deviceHint = "" } = {}
) {
    const fallbackThreshold = resolveEffectiveThreshold(threshold, null);
    if (!isLocalVaultSupported()) {
        return {
            attempts: 0,
            threshold: fallbackThreshold,
            wiped: false,
            cooldownMs: 0,
            lockoutRecord: createEmptyLockoutRecord(),
        };
    }
    const resolved = await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        const existingLockout = normalizeLockoutRecord(await readRawLockoutRecord(db, acctKey));
        return { acctKey, raw, existingLockout };
    });
    const { acctKey, raw, existingLockout } = resolved;
    if (!raw) {
        return {
            attempts: 0,
            threshold: fallbackThreshold,
            wiped: false,
            cooldownMs: 0,
            lockoutRecord: existingLockout,
        };
    }

    const effectiveThreshold = resolveEffectiveThreshold(threshold, raw);
    const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    const metaAttempts =
        Number.isInteger(raw.failedMasterAttempts) && raw.failedMasterAttempts >= 0
            ? raw.failedMasterAttempts
            : 0;
    const baseLockout = {
        ...existingLockout,
        failedAttempts: Math.max(existingLockout.failedAttempts, metaAttempts),
    };
    const { record: lockoutRecord, cooldownMs } = applyFailedAttempt(baseLockout, {
        source,
        threshold: effectiveThreshold,
        nowMs: now,
        deviceHint,
    });
    const attempts = lockoutRecord.failedAttempts;

    if (attempts >= effectiveThreshold) {
        await withDb((db) => writeRawLockoutRecord(db, acctKey, lockoutRecord));
        await forgetDevice(acctKey, { preserveOverrideAuth: true });
        return {
            attempts,
            threshold: effectiveThreshold,
            wiped: true,
            cooldownMs,
            lockoutRecord,
        };
    }

    const updated = buildDeviceMetaRecord({
        ...raw,
        failedMasterAttempts: attempts,
        updatedAt: now,
    });
    await withDb(async (db) => {
        const hasLockoutStore = db.objectStoreNames.contains(STORE_LOCKOUT);
        const stores = hasLockoutStore ? [STORE_META, STORE_LOCKOUT] : [STORE_META];
        const tx = db.transaction(stores, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_META).put(updated, acctKey);
        if (hasLockoutStore) {
            tx.objectStore(STORE_LOCKOUT).put(lockoutRecord, acctKey);
        }
        await done;
    });
    return {
        attempts,
        threshold: effectiveThreshold,
        wiped: false,
        cooldownMs,
        lockoutRecord,
    };
}

export async function resetFailedMasterAttempts(accountKey) {
    if (!isLocalVaultSupported()) return;
    const now = Date.now();
    await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (raw && raw.failedMasterAttempts !== 0) {
            const updated = buildDeviceMetaRecord({
                ...raw,
                failedMasterAttempts: 0,
                updatedAt: now,
            });
            const tx = db.transaction(STORE_META, "readwrite");
            const done = txDone(tx);
            tx.objectStore(STORE_META).put(updated, acctKey);
            await done;
        }
        await resetLockoutCounterPreservingEvents(db, acctKey, now);
    });
}

export async function recordFailedTotpAttempt(accountKey) {
    if (!isLocalVaultSupported()) return { attempts: 0, lockedOut: false };
    const { acctKey, raw } = await withDb(async (db) => {
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, raw: await readRawDeviceMeta(db, key) };
    });
    if (!raw) return { attempts: 0, lockedOut: false };
    const attempts =
        (Number.isInteger(raw.failedTotpAttempts) ? raw.failedTotpAttempts : 0) + 1;
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedTotpAttempts: attempts,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, acctKey);
    });
    return { attempts, lockedOut: attempts >= MAX_FAILED_TOTP_ATTEMPTS };
}

export async function resetFailedTotpAttempts(accountKey) {
    if (!isLocalVaultSupported()) return;
    const { acctKey, raw } = await withDb(async (db) => {
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, raw: await readRawDeviceMeta(db, key) };
    });
    if (!raw || raw.failedTotpAttempts === 0) return;
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedTotpAttempts: 0,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, acctKey);
    });
}

export async function resetFailedAttempts(accountKey) {
    if (!isLocalVaultSupported()) return;
    const now = Date.now();
    await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (raw && (raw.failedMasterAttempts !== 0 || raw.failedTotpAttempts !== 0)) {
            const updated = buildDeviceMetaRecord({
                ...raw,
                failedMasterAttempts: 0,
                failedTotpAttempts: 0,
                updatedAt: now,
            });
            const tx = db.transaction(STORE_META, "readwrite");
            const done = txDone(tx);
            tx.objectStore(STORE_META).put(updated, acctKey);
            await done;
        }
        await resetLockoutCounterPreservingEvents(db, acctKey, now);
    });
}

export async function saveTrustedConfigAndSettings({
    deviceId,
    deviceLabel,
    accountEmail,
    username,
    fullName,
    filePassword,
    configCipher,
    settingsCipher,
    settingsJson,
    ttlDays,
    maxFileMb,
    maxFailedAttempts,
    deviceEpoch,
    totpEnabled,
    offlineOutboxEnabled,
    offlineCacheScope,
    duressCipher,
    overrideAuthorized,
    lastSyncAt,
    accountKey,
}) {
    const now = Date.now();
    const acctKey =
        typeof accountKey === "string" && accountKey.trim()
            ? accountKey.trim()
            : await getActiveAccountKey();
    const existing = await getTrustedDeviceMeta(acctKey).catch(() => null);
    const sameAccount = Boolean(existing && sameEmail(existing.accountEmail, accountEmail));

    // Only purge stale passkey/outbox/drafts when configCipher changed AND the cached manifest
    // can no longer decrypt under the new filePassword (proving file_password rotated,
    // not a normal Master Password change where file_password stays unchanged).
    let keyRotated = false;
    if (
        sameAccount &&
        existing &&
        existing.configCipher &&
        typeof configCipher === "string" &&
        configCipher !== existing.configCipher &&
        typeof filePassword === "string" &&
        filePassword.length > 0
    ) {
        const probe = await probeStoredManifest(filePassword, acctKey);
        if (probe.exists && probe.decryptFailed) {
            keyRotated = true;
        }
    }

    let fallbackDuress = null;
    let fallbackOverrideAuth = false;
    if (!existing) {
        const prefState = await withDb(async (db) => {
            const dRec = await readPrefRecord(db, PREF_DURESS_PREFIX + acctKey);
            const oRec = await readPrefRecord(db, PREF_OVERRIDE_AUTH_PREFIX + acctKey);
            const unwrappedDuress =
                dRec && dRec.cipher != null
                    ? await unwrapLocalBlob(db, dRec.cipher, acctKey).catch(() => null)
                    : null;
            return {
                duress: unwrappedDuress,
                overrideAuth: Boolean(oRec && oRec.authorized),
            };
        });
        fallbackDuress = prefState.duress;
        fallbackOverrideAuth = prefState.overrideAuth;
    }

    const resolvedMaxFailedAttempts =
        typeof maxFailedAttempts === "number"
            ? resolveMaxFailedAttempts({ max_failed_attempts: maxFailedAttempts })
            : settingsJson !== undefined && settingsJson !== null
                ? resolveMaxFailedAttempts(settingsJson)
                : sameAccount && existing
                    ? resolveMaxFailedAttempts({ max_failed_attempts: existing.maxFailedAttempts })
                    : DEFAULT_MAX_FAILED_ATTEMPTS;

    const resolvedOfflineCacheScope =
        typeof offlineCacheScope === "string" && VALID_OFFLINE_CACHE_SCOPES.includes(offlineCacheScope)
            ? offlineCacheScope
            : settingsJson !== undefined && settingsJson !== null
                ? resolveOfflineCacheScope(settingsJson)
                : sameAccount && existing
                    ? resolveOfflineCacheScope({ offlineCacheScope: existing.offlineCacheScope })
                    : DEFAULT_OFFLINE_CACHE_SCOPE;

    const record = buildDeviceMetaRecord({
        deviceId:
            typeof deviceId === "string" && deviceId.trim()
                ? deviceId.trim()
                : sameAccount && existing && typeof existing.deviceId === "string" && existing.deviceId.trim()
                    ? existing.deviceId.trim()
                    : undefined,
        deviceLabel:
            deviceLabel !== undefined
                ? deviceLabel
                : sameAccount && existing
                    ? existing.deviceLabel ?? null
                    : null,
        accountEmail: accountEmail ?? (sameAccount ? existing.accountEmail : null),
        username: username ?? (sameAccount ? existing.username : null),
        fullName: fullName ?? (sameAccount ? existing.fullName : null),
        lastSyncAt:
            typeof lastSyncAt === "number"
                ? lastSyncAt
                : sameAccount && typeof existing.lastSyncAt === "number"
                    ? existing.lastSyncAt
                    : now,
        ttlDays:
            typeof ttlDays === "number" && Number.isFinite(ttlDays) && ttlDays >= 0
                ? ttlDays
                : sameAccount && typeof existing.ttlDays === "number"
                    ? existing.ttlDays
                    : DEFAULT_OFFLINE_TTL_DAYS,
        maxFileMb:
            typeof maxFileMb === "number" && Number.isFinite(maxFileMb) && maxFileMb >= 0
                ? maxFileMb
                : sameAccount && typeof existing.maxFileMb === "number"
                    ? existing.maxFileMb
                    : DEFAULT_OFFLINE_MAX_FILE_MB,
        deviceEpoch:
            typeof deviceEpoch === "number" && Number.isFinite(deviceEpoch) && deviceEpoch >= 0
                ? deviceEpoch
                : sameAccount && typeof existing.deviceEpoch === "number"
                    ? existing.deviceEpoch
                    : 0,
        maxFailedAttempts: resolvedMaxFailedAttempts,
        failedMasterAttempts: sameAccount ? existing.failedMasterAttempts : 0,
        failedTotpAttempts: sameAccount ? existing.failedTotpAttempts : 0,
        totpEnabledHint:
            typeof totpEnabled === "boolean"
                ? totpEnabled
                : Boolean(sameAccount && existing.totpEnabledHint),
        offlineOutboxEnabled:
            typeof offlineOutboxEnabled === "boolean"
                ? offlineOutboxEnabled
                : settingsJson !== undefined && settingsJson !== null
                    ? Boolean(settingsJson.offline_edit_outbox)
                    : Boolean(sameAccount && existing.offlineOutboxEnabled),
        offlineCacheScope: resolvedOfflineCacheScope,
        duressCipher:
            duressCipher !== undefined
                ? duressCipher
                : sameAccount
                    ? existing.duressCipher ?? null
                    : fallbackDuress,
        overrideAuthorized:
            typeof overrideAuthorized === "boolean"
                ? overrideAuthorized
                : sameAccount
                    ? Boolean(existing.overrideAuthorized)
                    : fallbackOverrideAuth,
        configCipher: configCipher ?? (sameAccount ? existing.configCipher : null),
        settingsCipher:
            settingsCipher !== undefined
                ? settingsCipher
                : sameAccount
                    ? existing.settingsCipher
                    : null,
        updatedAt: now,
    });
    await withDb(async (db) => {
        const storedRecord = await wrapMetaBlobs(db, record, acctKey);
        const tx = db.transaction(STORE_META, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_META).put(storedRecord, acctKey);
        await done;
        if (fallbackDuress !== null) {
            await deletePrefRecord(db, PREF_DURESS_PREFIX + acctKey);
        }
    });
    if (keyRotated) {
        await deleteWebAuthnKeyRecord(acctKey);
        await clearOfflineOutbox(acctKey);
        await clearEditDrafts(acctKey);
    }
    return { ...record, accountKey: acctKey, keyRotated };
}

function normalizeManifest(manifest) {
    return {
        schemaVersion: 1,
        syncedAt: typeof manifest.syncedAt === "number" ? manifest.syncedAt : Date.now(),
        totpEnabled: Boolean(manifest.totpEnabled),
        entries: Array.isArray(manifest.entries) ? manifest.entries : [],
    };
}

async function probeStoredManifestWithDb(db, filePassword, accountKey) {
    const acctKey = await resolveAccountKey(db, accountKey);
    const tx = db.transaction(STORE_MANIFEST, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_MANIFEST).get(acctKey));
    await done;
    if (!rec || rec.cipher == null) {
        return { exists: false, manifest: null, decryptFailed: false };
    }
    let cipherStr = null;
    try {
        cipherStr = await unwrapLocalBlob(db, rec.cipher, acctKey);
    } catch (_) {
        return { exists: true, manifest: null, decryptFailed: true };
    }
    if (typeof cipherStr !== "string") {
        return { exists: true, manifest: null, decryptFailed: true };
    }
    try {
        const plain = decryptData(cipherStr, filePassword);
        return { exists: true, manifest: normalizeManifest(JSON.parse(plain)), decryptFailed: false };
    } catch (_) {
        return { exists: true, manifest: null, decryptFailed: true };
    }
}

async function probeStoredManifest(filePassword, accountKey) {
    if (!isLocalVaultSupported()) {
        return { exists: false, manifest: null, decryptFailed: false };
    }
    return withDb((db) => probeStoredManifestWithDb(db, filePassword, accountKey));
}

export async function readDecryptedManifest(filePassword, accountKey) {
    if (!isLocalVaultSupported()) return null;
    const cipherStr = await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_MANIFEST, "readonly");
        const done = txDone(tx);
        const rec = await reqToPromise(tx.objectStore(STORE_MANIFEST).get(acctKey));
        await done;
        if (!rec || rec.cipher == null) return null;
        return unwrapLocalBlob(db, rec.cipher, acctKey);
    });
    if (typeof cipherStr !== "string") return null;
    const plain = decryptData(cipherStr, filePassword);
    return normalizeManifest(JSON.parse(plain));
}

export async function writeEncryptedManifest(manifest, filePassword, accountKey) {
    const payload = normalizeManifest(manifest);
    const cipher = encryptVerified(JSON.stringify(payload), filePassword);
    await withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const wrappedCipher = await wrapLocalBlob(db, cipher, acctKey);
        const tx = db.transaction(STORE_MANIFEST, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedCipher }, acctKey);
        await done;
    });
    return payload;
}

export async function readCachedEntryCipher(localKey, accountKey) {
    if (!localKey || typeof localKey !== "string" || !isLocalVaultSupported()) return null;
    const rec = await runTx(STORE_ENTRIES, "readonly", (tx) =>
        reqToPromise(tx.objectStore(STORE_ENTRIES).get(localKey))
    );
    if (!rec || typeof rec.cipher !== "string") return null;
    if (typeof accountKey === "string" && accountKey.trim()) {
        if (!isEntryOwnedByAccount(rec, accountKey.trim())) return null;
    }
    return rec.cipher;
}

function isCacheEntryUnchanged(prev, curr) {
    if (!prev || !prev.cached || !prev.localKey) return false;
    const hasMd5 = Boolean(curr.md5Checksum && prev.md5Checksum);
    const hasMod = Boolean(curr.modifiedTime && prev.modifiedTime);
    if (!hasMd5 && !hasMod) return false;
    if (hasMd5 && curr.md5Checksum !== prev.md5Checksum) return false;
    if (hasMod && curr.modifiedTime !== prev.modifiedTime) return false;
    if (curr.size !== null && prev.size !== null && curr.size !== prev.size) return false;
    return true;
}

async function getStoredEntryKeysForAccountWithDb(db, accountKey) {
    const acctKey = normalizeAccountKey(accountKey);
    const tx = db.transaction(STORE_ENTRIES, "readonly");
    const done = txDone(tx);
    const keys = new Set();
    await forEachEntryCursor(tx.objectStore(STORE_ENTRIES), (rec) => {
        if (rec && rec.localKey && isEntryOwnedByAccount(rec, acctKey)) {
            keys.add(rec.localKey);
        }
    });
    await done;
    return keys;
}

async function rollbackWrittenEntries(localKeys) {
    if (!Array.isArray(localKeys) || localKeys.length === 0) return;
    try {
        await withDb(async (db) => {
            const tx = db.transaction(STORE_ENTRIES, "readwrite");
            const done = txDone(tx);
            const store = tx.objectStore(STORE_ENTRIES);
            for (const key of localKeys) {
                store.delete(key);
            }
            await done;
        });
    } catch (_) {
        /* best-effort rollback: never mask the original sync error */
    }
}

export async function syncVaultFromDrive({
    deviceId,
    deviceLabel,
    filePassword,
    configCipher,
    settingsCipher,
    settingsJson,
    accountEmail,
    username,
    fullName,
    entriesList = [],
    downloadFn,
    onProgress,
    totpEnabled,
    maxFileBytes,
    accountKey,
    precomputedKeyRotated,
    existingManifest,
    concurrency,
    maxInFlightBytes,
    batchSize,
    batchMaxBytes,
}) {
    let syncDb = null;
    const closeSyncDb = () => {
        const db = syncDb;
        syncDb = null;
        if (db) {
            try { db.close(); } catch (_) {}
        }
    };
    const getSyncDb = async () => {
        if (syncDb) return syncDb;
        const db = await openDb();
        try {
            db.onversionchange = () => {
                try { db.close(); } catch (_) {}
                if (syncDb === db) syncDb = null;
            };
        } catch (_) {}
        syncDb = db;
        return db;
    };
    const withSyncDb = async (fn) => {
        const db = await getSyncDb();
        try {
            return await fn(db);
        } catch (err) {
            if (err && (err.name === "InvalidStateError" || err.name === "AbortError")) {
                closeSyncDb();
            }
            throw err;
        }
    };

    try {
        let acctKey;
        let existingMeta;
        try {
            const res = await withSyncDb(async (db) => {
                const key = await resolveAccountKey(db, accountKey);
                return { acctKey: key, existingMeta: await readRawDeviceMeta(db, key) };
            });
            acctKey = res.acctKey;
            existingMeta = res.existingMeta;
        } catch (err) {
            throw tagSyncError(err, "openDb");
        }

        const switchedAccount = Boolean(
            existingMeta &&
            existingMeta.accountEmail &&
            accountEmail &&
            !sameEmail(existingMeta.accountEmail, accountEmail)
        );
        if (switchedAccount) {
            try {
                // Only purge this specific accountKey slot; never touch other accounts' vaults.
                await withSyncDb(async (db) => {
                    await purgeAccountStores(db, acctKey);
                });
            } catch (err) {
                throw tagSyncError(err, "openDb");
            }
        }

        let fallbackDuressRaw = null;
        let fallbackOverrideAuth = false;
        if (!existingMeta && !switchedAccount) {
            try {
                const prefState = await withSyncDb(async (db) => {
                    const dRec = await readPrefRecord(db, PREF_DURESS_PREFIX + acctKey);
                    const oRec = await readPrefRecord(db, PREF_OVERRIDE_AUTH_PREFIX + acctKey);
                    return {
                        duressRaw: dRec && dRec.cipher != null ? dRec.cipher : null,
                        overrideAuth: Boolean(oRec && oRec.authorized),
                    };
                });
                fallbackDuressRaw = prefState.duressRaw;
                fallbackOverrideAuth = prefState.overrideAuth;
            } catch (err) {
                throw tagSyncError(err, "openDb");
            }
        }

        const effectiveMaxBytes = resolveEffectiveMaxFileBytes({
            maxFileBytes,
            settingsJson,
            fallbackMaxFileMb: !switchedAccount && existingMeta ? existingMeta.maxFileMb : undefined,
        });

        let prevManifest = null;
        let keyRotated = false;
        if (!switchedAccount) {
            if (precomputedKeyRotated !== undefined || existingManifest !== undefined) {
                keyRotated = Boolean(precomputedKeyRotated);
                prevManifest = !keyRotated && existingManifest ? normalizeManifest(existingManifest) : null;
            } else {
                let probe;
                try {
                    probe = await withSyncDb((db) => probeStoredManifestWithDb(db, filePassword, acctKey));
                } catch (err) {
                    throw tagSyncError(err, "readManifest");
                }
                if (probe.exists) {
                    if (probe.decryptFailed) {
                        keyRotated = true;
                    } else {
                        prevManifest = probe.manifest;
                    }
                } else if (existingMeta && existingMeta.settingsCipher != null) {
                    // Trusted slot without a manifest yet: probe cached settingsCipher
                    // so a rotated file_password still purges stale passkeys / outbox.
                    try {
                        const cachedSettingsStr = await withSyncDb((db) =>
                            unwrapLocalBlob(db, existingMeta.settingsCipher, acctKey)
                        );
                        if (typeof cachedSettingsStr === "string") {
                            decryptData(cachedSettingsStr, filePassword);
                        }
                    } catch (_) {
                        keyRotated = true;
                    }
                }
            }
        }
        if (keyRotated) {
            try {
                // file_password rotated (e.g. CLI -m rotate even without a device_epoch bump):
                // purge stale passkey records (which still wrap the old file_password),
                // undecryptable offline outbox ops, and edit drafts for this account only.
                await deleteWebAuthnKeyRecord(acctKey);
                await clearOfflineOutbox(acctKey);
                await clearEditDrafts(acctKey);
            } catch (err) {
                throw tagSyncError(err, "readManifest");
            }
        }

        const prevById = new Map();
        if (prevManifest && Array.isArray(prevManifest.entries)) {
            for (const item of prevManifest.entries) {
                if (item && item.id) prevById.set(item.id, item);
            }
        }

        // Only collect localKeys owned by acctKey (untagged v2 entries belong to "primary").
        let existingKeys;
        try {
            existingKeys = await withSyncDb((db) => getStoredEntryKeysForAccountWithDb(db, acctKey));
        } catch (err) {
            throw tagSyncError(err, "readKeys");
        }

        // Filter out non-downloadable Google Drive folders and native Google Workspace files.
        const rawList = Array.isArray(entriesList) ? entriesList : [];
        const list = rawList.filter((raw) => raw && raw.id && !isNonDownloadableGoogleAppsMime(raw.mimeType));
        const newEntries = new Array(list.length);
        const keptLocalKeys = new Set();
        const writtenLocalKeys = [];
        const currentIds = new Set();
        const failedDownloads = [];
        const downloadQueue = [];

        let syncedCount = 0;
        let downloadedCount = 0;
        let skippedLargeCount = 0;
        let skippedScopeCount = 0;
        let completedCount = 0;
        let committed = false;

        const maxConcurrency =
            typeof concurrency === "number" && Number.isFinite(concurrency) && concurrency >= 1
                ? Math.floor(concurrency)
                : SYNC_MAX_CONCURRENCY;
        const inFlightLimitBytes =
            typeof maxInFlightBytes === "number" && Number.isFinite(maxInFlightBytes) && maxInFlightBytes > 0
                ? maxInFlightBytes
                : SYNC_MAX_INFLIGHT_BYTES;
        const idbBatchMaxCount =
            typeof batchSize === "number" && Number.isFinite(batchSize) && batchSize >= 1
                ? Math.floor(batchSize)
                : SYNC_IDB_BATCH_MAX_COUNT;
        const idbBatchMaxBytes =
            typeof batchMaxBytes === "number" && Number.isFinite(batchMaxBytes) && batchMaxBytes > 0
                ? batchMaxBytes
                : SYNC_IDB_BATCH_MAX_BYTES;

        const notifyProgress = (payload) => {
            if (typeof onProgress === "function") {
                try {
                    onProgress(payload);
                } catch (_) {}
            }
        };

        try {
            // Upfront classification in strict index order 0..list.length-1 so cache hits
            // and skipped items settle immediately while downloads preserve exact dispatch order.
            for (let i = 0; i < list.length; i++) {
                const raw = list[i];
                const id = raw.id;
                currentIds.add(id);

                const size =
                    raw.size !== undefined && raw.size !== null && raw.size !== "" && Number.isFinite(Number(raw.size))
                        ? Number(raw.size)
                        : null;
                const normalized = {
                    id,
                    name: raw.name ?? "",
                    appProperties: raw.appProperties ?? null,
                    modifiedTime: raw.modifiedTime ?? null,
                    size,
                    md5Checksum: raw.md5Checksum ?? null,
                };

                if (!isNoteInOfflineScope(id, settingsJson)) {
                    skippedScopeCount++;
                    newEntries[i] = {
                        ...normalized,
                        cached: false,
                        skipReason: "scope_excluded",
                        localKey: null,
                    };
                    notifyProgress({ done: ++completedCount, total: list.length, entry: normalized });
                    continue;
                }

                if (exceedsSizeLimit(size, effectiveMaxBytes)) {
                    skippedLargeCount++;
                    newEntries[i] = {
                        ...normalized,
                        cached: false,
                        skipReason: "too_large",
                        localKey: null,
                    };
                    notifyProgress({ done: ++completedCount, total: list.length, entry: normalized });
                    continue;
                }

                const prev = prevById.get(id);
                if (prev && isCacheEntryUnchanged(prev, normalized) && existingKeys.has(prev.localKey)) {
                    keptLocalKeys.add(prev.localKey);
                    syncedCount++;
                    newEntries[i] = {
                        ...normalized,
                        cached: true,
                        skipReason: null,
                        localKey: prev.localKey,
                    };
                    notifyProgress({ done: ++completedCount, total: list.length, entry: normalized });
                    continue;
                }

                if (typeof downloadFn !== "function") {
                    throw tagSyncError(
                        new Error("syncVaultFromDrive requires downloadFn to fetch uncached entries"),
                        "download"
                    );
                }

                downloadQueue.push({
                    idx: i,
                    raw,
                    normalized,
                    size,
                    prev,
                    rateLimitRetries: 0,
                });
            }

            // Size-aware bounded concurrent download pool + adaptive 429 throttle + serialized
            // batched IndexedDB writes with strict RAM cap and clean fatal abort/rollback.
            if (downloadQueue.length > 0) {
                let activeWorkers = 0;
                let activeMediumOrLarge = 0;
                let activeLarge = 0;
                let inFlightBytes = 0;
                let effectiveConcurrency = maxConcurrency;
                let consecutiveSuccesses = 0;
                let rateLimitUntilMs = 0;
                let rateLimitEpoch = 0;
                let fatalError = null;
                let activeFlushCount = 0;
                let pendingWriteBytes = 0;
                const pendingWrites = [];
                const activePromises = new Set();
                let writeChain = Promise.resolve();
                let wakeResolve = null;
                let wakePending = false;
                let rateLimitTimer = null;

                const wake = () => {
                    if (wakeResolve) {
                        const fn = wakeResolve;
                        wakeResolve = null;
                        wakePending = false;
                        fn();
                    } else {
                        wakePending = true;
                    }
                };

                const waitForWake = () => {
                    if (wakePending) {
                        wakePending = false;
                        return Promise.resolve();
                    }
                    return new Promise((resolve) => {
                        wakeResolve = resolve;
                    });
                };

                const applyRateLimit = ({ status, retryAfterMs } = {}) => {
                    const now = Date.now();
                    const cooldownMs =
                        typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0
                            ? Math.min(15_000, Math.max(50, Math.round(retryAfterMs)))
                            : status === 429 || status === 503
                                ? 1000
                                : 0;
                    if (cooldownMs <= 0 && status !== 429 && status !== 503) return;
                    rateLimitEpoch++;
                    consecutiveSuccesses = 0;
                    if (now >= rateLimitUntilMs && effectiveConcurrency > 1) {
                        effectiveConcurrency = Math.max(1, Math.floor(effectiveConcurrency / 2));
                    }
                    if (cooldownMs > 0) {
                        rateLimitUntilMs = Math.max(rateLimitUntilMs, now + cooldownMs);
                    }
                    wake();
                };

                const flushBatch = () => {
                    if (pendingWrites.length === 0) return;
                    const batch = pendingWrites.splice(0, pendingWrites.length);
                    pendingWriteBytes = 0;
                    activeFlushCount++;
                    writeChain = writeChain
                        .then(async () => {
                            try {
                                if (fatalError) return;
                                let lastItem = batch[0];
                                try {
                                    await withSyncDb(async (db) => {
                                        const tx = db.transaction(STORE_ENTRIES, "readwrite");
                                        const done = txDone(tx);
                                        const store = tx.objectStore(STORE_ENTRIES);
                                        try {
                                            for (const item of batch) {
                                                lastItem = item;
                                                writtenLocalKeys.push(item.localKey);
                                                store.put({
                                                    localKey: item.localKey,
                                                    cipher: item.cipher,
                                                    accountKey: acctKey,
                                                    byteLength: item.cipherBytes,
                                                });
                                            }
                                        } catch (putErr) {
                                            done.catch(() => {});
                                            try {
                                                if (typeof tx.abort === "function") tx.abort();
                                            } catch (_) {}
                                            throw putErr;
                                        }
                                        await done;
                                    });
                                } catch (rawStoreErr) {
                                    const storeErr = tagSyncError(rawStoreErr, "storeEntry");
                                    if (storeErr && typeof storeErr === "object" && lastItem) {
                                        try {
                                            storeErr.syncItemIndex = lastItem.idx + 1;
                                            storeErr.syncItemTotal = list.length;
                                            storeErr.syncSizeBytes = lastItem.cipherBytes;
                                        } catch (_) {}
                                    }
                                    if (!fatalError) fatalError = storeErr;
                                    throw storeErr;
                                }

                                for (const item of batch) {
                                    keptLocalKeys.add(item.localKey);
                                    downloadedCount++;
                                    syncedCount++;
                                    newEntries[item.idx] = {
                                        ...item.normalized,
                                        size: item.normalized.size ?? item.cipherBytes,
                                        cached: true,
                                        skipReason: null,
                                        localKey: item.localKey,
                                    };
                                    notifyProgress({
                                        done: ++completedCount,
                                        total: list.length,
                                        entry: item.normalized,
                                    });
                                }
                            } finally {
                                for (const item of batch) {
                                    inFlightBytes = Math.max(0, inFlightBytes - item.reservedBytes);
                                    item.cipher = null;
                                }
                                activeFlushCount--;
                                wake();
                            }
                        })
                        .catch(() => {
                            /* fatalError is preserved and rethrown once active pool drains */
                        });
                };

                const startWorker = (item, { reserveBytes, isMedium, isLarge }) => {
                    activeWorkers++;
                    if (isMedium || isLarge) activeMediumOrLarge++;
                    if (isLarge) activeLarge++;
                    const workerEpoch = rateLimitEpoch;
                    let reservedBytes = reserveBytes;
                    inFlightBytes += reservedBytes;

                    let workerSlotReleased = false;
                    let ramReleased = false;
                    const releaseWorkerSlot = () => {
                        if (workerSlotReleased) return;
                        workerSlotReleased = true;
                        activeWorkers--;
                        if (isMedium || isLarge) activeMediumOrLarge--;
                        if (isLarge) activeLarge--;
                    };
                    const releaseRam = () => {
                        if (ramReleased) return;
                        ramReleased = true;
                        inFlightBytes = Math.max(0, inFlightBytes - reservedBytes);
                    };

                    const workerPromise = (async () => {
                        let cipher;
                        try {
                            cipher = await downloadFn(item.normalized.id, {
                                ...item.raw,
                                sizeBytes: item.normalized.size,
                                onRateLimit: applyRateLimit,
                            });
                        } catch (rawErr) {
                            releaseWorkerSlot();
                            releaseRam();
                            const dlErr = tagSyncError(rawErr, "download");
                            if (dlErr && typeof dlErr === "object") {
                                try {
                                    dlErr.syncItemIndex = item.idx + 1;
                                    dlErr.syncItemTotal = list.length;
                                    if (item.size !== null) {
                                        dlErr.syncSizeBytes = item.size;
                                    }
                                } catch (_) {}
                            }
                            if (fatalError) {
                                wake();
                                return;
                            }
                            const isRateLimited =
                                dlErr &&
                                (dlErr.status === 429 ||
                                    dlErr.status === 503 ||
                                    (typeof dlErr.retryAfterMs === "number" && dlErr.retryAfterMs > 0));
                            if (isRateLimited) {
                                applyRateLimit({
                                    status: dlErr.status,
                                    retryAfterMs: dlErr.retryAfterMs,
                                });
                            }
                            if (!isRecoverableEntryDownloadError(dlErr)) {
                                fatalError = dlErr;
                                wake();
                                return;
                            }
                            if (
                                dlErr.status === 429 &&
                                !dlErr._driveRetriesExhausted &&
                                item.rateLimitRetries < 1
                            ) {
                                item.rateLimitRetries++;
                                downloadQueue.unshift(item);
                                wake();
                                return;
                            }
                            failedDownloads.push({ idx: item.idx, id: item.normalized.id, error: dlErr });
                            if (
                                !keyRotated &&
                                item.prev &&
                                item.prev.cached &&
                                item.prev.localKey &&
                                existingKeys.has(item.prev.localKey)
                            ) {
                                keptLocalKeys.add(item.prev.localKey);
                                newEntries[item.idx] = {
                                    ...item.prev,
                                    name: item.normalized.name,
                                    appProperties: item.normalized.appProperties,
                                    cached: true,
                                    skipReason: null,
                                    localKey: item.prev.localKey,
                                };
                            } else {
                                newEntries[item.idx] = {
                                    ...item.normalized,
                                    cached: false,
                                    skipReason: "download_failed",
                                    localKey: null,
                                };
                            }
                            notifyProgress({
                                done: ++completedCount,
                                total: list.length,
                                entry: item.normalized,
                                failed: true,
                            });
                            wake();
                            return;
                        }

                        releaseWorkerSlot();
                        if (fatalError) {
                            releaseRam();
                            wake();
                            return;
                        }

                        if (effectiveConcurrency < maxConcurrency) {
                            if (workerEpoch === rateLimitEpoch) {
                                consecutiveSuccesses++;
                                if (consecutiveSuccesses >= SYNC_RAMP_UP_SUCCESSES) {
                                    effectiveConcurrency = Math.min(maxConcurrency, effectiveConcurrency + 1);
                                    consecutiveSuccesses = 0;
                                }
                            }
                        } else {
                            consecutiveSuccesses = 0;
                        }

                        const cipherBytes = typeof cipher === "string" ? fastUtf8ByteLength(cipher) : 0;
                        if (cipherBytes > effectiveMaxBytes) {
                            releaseRam();
                            skippedLargeCount++;
                            newEntries[item.idx] = {
                                ...item.normalized,
                                size: item.normalized.size ?? cipherBytes,
                                cached: false,
                                skipReason: "too_large",
                                localKey: null,
                            };
                            notifyProgress({
                                done: ++completedCount,
                                total: list.length,
                                entry: item.normalized,
                            });
                            wake();
                            return;
                        }

                        // Adjust in-flight RAM accounting from initial hint to actual downloaded bytes.
                        inFlightBytes = Math.max(0, inFlightBytes + (cipherBytes - reservedBytes));
                        reservedBytes = cipherBytes;
                        ramReleased = true; // ownership transferred to pendingWrites / flushBatch

                        // Write under a fresh localKey before committing the new manifest so an
                        // interrupted sync never corrupts entries referenced by the prior manifest.
                        const localKey = generateLocalKey();
                        pendingWrites.push({
                            idx: item.idx,
                            normalized: item.normalized,
                            localKey,
                            cipher,
                            cipherBytes,
                            reservedBytes,
                        });
                        pendingWriteBytes += cipherBytes;

                        if (
                            pendingWrites.length >= idbBatchMaxCount ||
                            pendingWriteBytes >= idbBatchMaxBytes ||
                            cipherBytes > SYNC_MEDIUM_BYTES ||
                            (activeWorkers === 0 && downloadQueue.length === 0)
                        ) {
                            flushBatch();
                        }
                        wake();
                    })();

                    activePromises.add(workerPromise);
                    workerPromise.finally(() => {
                        activePromises.delete(workerPromise);
                    });
                };

                try {
                    while (true) {
                        if (fatalError) break;

                        let blockedByTimer = false;
                        while (!fatalError && downloadQueue.length > 0) {
                            const next = downloadQueue[0];
                            const now = Date.now();
                            if (now < rateLimitUntilMs) {
                                blockedByTimer = true;
                                break;
                            }
                            if (activeWorkers >= effectiveConcurrency) break;

                            const itemBytes = next.size !== null && next.size > 0 ? next.size : 0;
                            const reserveBytes =
                                itemBytes > 0 ? itemBytes : SYNC_UNKNOWN_SMALL_ESTIMATE_BYTES;
                            const isLarge = itemBytes > SYNC_LARGE_BYTES;
                            const isMedium = !isLarge && itemBytes > SYNC_MEDIUM_BYTES;

                            if (isLarge) {
                                if (activeLarge > 0 || activeWorkers > 0 || activeFlushCount > 0) break;
                                if (pendingWrites.length > 0) {
                                    flushBatch();
                                    break;
                                }
                            } else if (isMedium) {
                                if (activeLarge > 0) break;
                                const maxMed = Math.min(SYNC_MEDIUM_CONCURRENCY, effectiveConcurrency);
                                if (activeMediumOrLarge >= maxMed) break;
                                const idleAndClean =
                                    activeWorkers === 0 &&
                                    pendingWrites.length === 0 &&
                                    activeFlushCount === 0;
                                if (!idleAndClean && inFlightBytes + reserveBytes > inFlightLimitBytes) {
                                    if (pendingWrites.length > 0 && activeFlushCount === 0) {
                                        flushBatch();
                                    }
                                    break;
                                }
                            } else {
                                if (activeLarge > 0) break;
                                const idleAndClean =
                                    activeWorkers === 0 &&
                                    pendingWrites.length === 0 &&
                                    activeFlushCount === 0;
                                if (!idleAndClean && inFlightBytes + reserveBytes > inFlightLimitBytes) {
                                    if (pendingWrites.length > 0 && activeFlushCount === 0) {
                                        flushBatch();
                                    }
                                    break;
                                }
                            }

                            downloadQueue.shift();
                            startWorker(next, { reserveBytes, isMedium, isLarge });
                        }

                        if (fatalError) break;

                        if (downloadQueue.length === 0 && activeWorkers === 0) {
                            if (pendingWrites.length > 0) {
                                flushBatch();
                            }
                            if (activeFlushCount === 0 && pendingWrites.length === 0) {
                                break;
                            }
                        }

                        if (blockedByTimer && !rateLimitTimer) {
                            const delay = Math.max(1, rateLimitUntilMs - Date.now());
                            rateLimitTimer = setTimeout(() => {
                                rateLimitTimer = null;
                                wake();
                            }, delay);
                        }

                        await waitForWake();
                    }
                } finally {
                    if (rateLimitTimer) {
                        clearTimeout(rateLimitTimer);
                        rateLimitTimer = null;
                    }
                    if (activePromises.size > 0) {
                        await Promise.allSettled(Array.from(activePromises));
                    }
                    if (!fatalError && pendingWrites.length > 0) {
                        flushBatch();
                    } else if (fatalError && pendingWrites.length > 0) {
                        for (const item of pendingWrites) {
                            inFlightBytes = Math.max(0, inFlightBytes - item.reservedBytes);
                            item.cipher = null;
                        }
                        pendingWrites.length = 0;
                        pendingWriteBytes = 0;
                    }
                    await writeChain.catch(() => {});
                }

                if (fatalError) {
                    throw fatalError;
                }
            }

            failedDownloads.sort((a, b) => a.idx - b.idx);
            if (failedDownloads.length > 0 && downloadedCount === 0) {
                // Zero new downloads succeeded (e.g., network completely unavailable or
                // the sole uncached file failed persistently): abort, roll back, and fail loudly.
                throw failedDownloads[0].error;
            }

            const now = Date.now();
            const resolvedTotp = resolveTotpEnabled(
                totpEnabled,
                settingsJson,
                !switchedAccount && existingMeta ? existingMeta.totpEnabledHint : false
            );
            const ttlDays = resolveTtlDays(settingsJson);
            const maxFileMb =
                settingsJson !== undefined
                    ? resolveMaxOfflineFileMb(settingsJson)
                    : !switchedAccount && existingMeta && typeof existingMeta.maxFileMb === "number"
                        ? existingMeta.maxFileMb
                        : DEFAULT_OFFLINE_MAX_FILE_MB;
            const maxFailedAttempts =
                settingsJson !== undefined && settingsJson !== null
                    ? resolveMaxFailedAttempts(settingsJson)
                    : !switchedAccount && existingMeta
                        ? resolveMaxFailedAttempts({ max_failed_attempts: existingMeta.maxFailedAttempts })
                        : DEFAULT_MAX_FAILED_ATTEMPTS;
            const deviceEpoch =
                typeof settingsJson?.device_epoch === "number" ? settingsJson.device_epoch : 0;
            const offlineOutboxEnabled =
                settingsJson !== undefined && settingsJson !== null
                    ? Boolean(settingsJson.offline_edit_outbox)
                    : !switchedAccount && existingMeta
                        ? Boolean(existingMeta.offlineOutboxEnabled)
                        : false;
            const offlineCacheScope =
                settingsJson !== undefined && settingsJson !== null
                    ? resolveOfflineCacheScope(settingsJson)
                    : !switchedAccount && existingMeta
                        ? resolveOfflineCacheScope({ offlineCacheScope: existingMeta.offlineCacheScope })
                        : DEFAULT_OFFLINE_CACHE_SCOPE;
            const preservedDuressCipher =
                !switchedAccount && existingMeta
                    ? existingMeta.duressCipher ?? null
                    : fallbackDuressRaw;
            const preservedOverrideAuthorized =
                !switchedAccount && existingMeta
                    ? Boolean(existingMeta.overrideAuthorized)
                    : fallbackOverrideAuth;

            const manifest = normalizeManifest({
                schemaVersion: 1,
                syncedAt: now,
                totpEnabled: resolvedTotp,
                entries: newEntries,
            });
            let manifestCipher;
            try {
                manifestCipher = encryptVerified(JSON.stringify(manifest), filePassword);
            } catch (err) {
                throw tagSyncError(err, "encryptManifest");
            }

            const metaRecord = buildDeviceMetaRecord({
                deviceId:
                    typeof deviceId === "string" && deviceId.trim()
                        ? deviceId.trim()
                        : !switchedAccount &&
                            existingMeta &&
                            typeof existingMeta.deviceId === "string" &&
                            existingMeta.deviceId.trim()
                            ? existingMeta.deviceId.trim()
                            : undefined,
                deviceLabel:
                    deviceLabel !== undefined
                        ? deviceLabel
                        : !switchedAccount && existingMeta
                            ? existingMeta.deviceLabel ?? null
                            : null,
                accountEmail,
                username,
                fullName,
                lastSyncAt: now,
                ttlDays,
                maxFileMb,
                deviceEpoch,
                maxFailedAttempts,
                failedMasterAttempts: 0,
                failedTotpAttempts: 0,
                totpEnabledHint: resolvedTotp,
                offlineOutboxEnabled,
                offlineCacheScope,
                duressCipher: preservedDuressCipher,
                overrideAuthorized: preservedOverrideAuthorized,
                configCipher,
                settingsCipher: settingsCipher ?? null,
                updatedAt: now,
            });

            // Count deleted notes from prior manifest and remove ONLY unreferenced localKeys owned by acctKey.
            let removedCount = 0;
            for (const [prevId] of prevById) {
                if (!currentIds.has(prevId)) removedCount++;
            }

            const keysToDelete = [];
            for (const key of existingKeys) {
                if (!keptLocalKeys.has(key)) keysToDelete.push(key);
            }

            try {
                await withSyncDb(async (db) => {
                    // Verify preservedDuressCipher can still be unwrapped BEFORE getOrCreateDeviceWrapKey
                    // potentially regenerates a corrupted/missing device_key; never carry forward
                    // an undecryptable wrapped blob under a brand-new wrapping key.
                    let safeDuressCipher = metaRecord.duressCipher;
                    if (safeDuressCipher != null && typeof safeDuressCipher !== "string") {
                        safeDuressCipher = await unwrapLocalBlob(db, safeDuressCipher, acctKey).catch(() => null);
                    }
                    const sanitizedMetaRecord =
                        safeDuressCipher === metaRecord.duressCipher
                            ? metaRecord
                            : { ...metaRecord, duressCipher: safeDuressCipher };

                    const wrapKey =
                        hasSubtleCrypto() && db.objectStoreNames.contains(STORE_KEY)
                            ? await getOrCreateDeviceWrapKey(db, acctKey)
                            : null;

                    const [wrappedManifestCipher, storedMeta] = await Promise.all([
                        wrapLocalBlob(db, manifestCipher, acctKey, wrapKey),
                        wrapMetaBlobs(db, sanitizedMetaRecord, acctKey, wrapKey),
                    ]);
                    const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
                    const done = txDone(tx);
                    const entriesStore = tx.objectStore(STORE_ENTRIES);
                    for (const staleKey of keysToDelete) {
                        entriesStore.delete(staleKey);
                    }
                    tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
                    tx.objectStore(STORE_META).put(storedMeta, acctKey);
                    await done;
                    if (fallbackDuressRaw !== null) {
                        await deletePrefRecord(db, PREF_DURESS_PREFIX + acctKey);
                    }
                    await resetLockoutCounterPreservingEvents(db, acctKey, now);
                });
                committed = true;
            } catch (err) {
                throw tagSyncError(err, "commit");
            }

            return {
                manifest,
                syncedCount,
                downloadedCount,
                skippedLargeCount,
                skippedScopeCount,
                removedCount,
                partialFailures: failedDownloads.length,
                lastFailureReason: failedDownloads.length > 0 ? formatSafeSyncError(failedDownloads[0].error) : null,
                accountKey: acctKey,
                deviceId: metaRecord.deviceId,
                deviceLabel: metaRecord.deviceLabel,
                keyRotated,
            };
        } catch (err) {
            closeSyncDb();
            if (!committed && writtenLocalKeys.length > 0) {
                await rollbackWrittenEntries(writtenLocalKeys);
            }
            throw err;
        }
    } finally {
        closeSyncDb();
    }
}

export async function cacheUpsertedNote({
    filePassword,
    entry,
    cipher,
    settingsJson,
    maxFileBytes,
    accountKey,
}) {
    if (!isLocalVaultSupported() || !entry || !entry.id) return null;
    const { acctKey, rawMeta } = await withDb(async (db) => {
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, rawMeta: await readRawDeviceMeta(db, key) };
    });
    if (!rawMeta) return null;

    let manifest = await readDecryptedManifest(filePassword, acctKey);
    const now = Date.now();
    if (!manifest) {
        manifest = normalizeManifest({
            schemaVersion: 1,
            syncedAt: now,
            totpEnabled: Boolean(rawMeta.totpEnabledHint),
            entries: [],
        });
    }

    let effectiveSettingsJson =
        settingsJson && typeof settingsJson === "object" ? settingsJson : null;
    if (
        !effectiveSettingsJson &&
        resolveOfflineCacheScope({ offlineCacheScope: rawMeta.offlineCacheScope }) !== "all" &&
        rawMeta.settingsCipher != null &&
        typeof filePassword === "string" &&
        filePassword.length > 0
    ) {
        try {
            const settingsCipherStr = await withDb((db) =>
                unwrapLocalBlob(db, rawMeta.settingsCipher, acctKey)
            );
            if (typeof settingsCipherStr === "string") {
                const parsed = JSON.parse(decryptData(settingsCipherStr, filePassword));
                if (parsed && typeof parsed === "object") {
                    effectiveSettingsJson = parsed;
                }
            }
        } catch (_) {
            /* ignore unreadable or mock settingsCipher */
        }
    }

    const effectiveMaxBytes = resolveEffectiveMaxFileBytes({
        maxFileBytes,
        settingsJson: effectiveSettingsJson ?? settingsJson,
        fallbackMaxFileMb: rawMeta.maxFileMb,
    });
    const cipherBytes = typeof cipher === "string" ? fastUtf8ByteLength(cipher) : 0;
    const explicitSize =
        entry.size !== undefined && entry.size !== null && entry.size !== "" && Number.isFinite(Number(entry.size))
            ? Number(entry.size)
            : null;
    const size = explicitSize ?? cipherBytes;
    const scopeExcluded = Boolean(
        effectiveSettingsJson && !isNoteInOfflineScope(entry.id, effectiveSettingsJson)
    );
    const tooLarge =
        !scopeExcluded &&
        (exceedsSizeLimit(explicitSize, effectiveMaxBytes) || cipherBytes > effectiveMaxBytes);
    const skipCache = scopeExcluded || tooLarge;
    const skipReason = scopeExcluded ? "scope_excluded" : tooLarge ? "too_large" : null;

    const idx = manifest.entries.findIndex((e) => e && e.id === entry.id);
    const existing = idx >= 0 ? manifest.entries[idx] : null;
    const oldLocalKey = existing ? existing.localKey : null;
    const newLocalKey = skipCache ? null : (oldLocalKey || generateLocalKey());

    const updatedEntry = {
        id: entry.id,
        name: entry.name !== undefined ? entry.name : (existing ? existing.name : ""),
        appProperties:
            entry.appProperties !== undefined
                ? entry.appProperties
                : existing
                    ? existing.appProperties
                    : null,
        modifiedTime: entry.modifiedTime ?? new Date(now).toISOString(),
        size,
        md5Checksum: entry.md5Checksum ?? null,
        cached: !skipCache,
        skipReason,
        localKey: newLocalKey,
    };

    const nextEntries = manifest.entries.slice();
    if (idx >= 0) nextEntries[idx] = updatedEntry;
    else nextEntries.push(updatedEntry);

    const nextManifest = normalizeManifest({
        ...manifest,
        syncedAt: now,
        entries: nextEntries,
    });
    const manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);
    const nextMeta = buildDeviceMetaRecord({
        ...rawMeta,
        ...(settingsJson !== undefined && settingsJson !== null
            ? { offlineCacheScope: resolveOfflineCacheScope(settingsJson) }
            : {}),
        lastSyncAt: now,
        updatedAt: now,
    });

    await withDb(async (db) => {
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher, acctKey);
        const storedMeta = await wrapMetaBlobs(db, nextMeta, acctKey);
        const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const done = txDone(tx);
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        if (skipCache) {
            if (oldLocalKey) entriesStore.delete(oldLocalKey);
        } else {
            entriesStore.put({
                localKey: newLocalKey,
                cipher,
                accountKey: acctKey,
                byteLength: cipherBytes,
            });
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        tx.objectStore(STORE_META).put(storedMeta, acctKey);
        await done;
    });

    return updatedEntry;
}

export async function cacheRenamedNote({ filePassword, id, name, accountKey }) {
    if (!isLocalVaultSupported() || !id) return null;
    const { acctKey, rawMeta } = await withDb(async (db) => {
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, rawMeta: await readRawDeviceMeta(db, key) };
    });
    if (!rawMeta) return null;
    const manifest = await readDecryptedManifest(filePassword, acctKey);
    if (!manifest) return null;

    const idx = manifest.entries.findIndex((e) => e && e.id === id);
    if (idx < 0) return null;

    const now = Date.now();
    const updatedEntry = { ...manifest.entries[idx], name };
    const nextEntries = manifest.entries.slice();
    nextEntries[idx] = updatedEntry;

    const nextManifest = normalizeManifest({
        ...manifest,
        syncedAt: now,
        entries: nextEntries,
    });
    const manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);
    const nextMeta = buildDeviceMetaRecord({ ...rawMeta, lastSyncAt: now, updatedAt: now });

    await withDb(async (db) => {
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher, acctKey);
        const storedMeta = await wrapMetaBlobs(db, nextMeta, acctKey);
        const tx = db.transaction([STORE_META, STORE_MANIFEST], "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        tx.objectStore(STORE_META).put(storedMeta, acctKey);
        await done;
    });

    return updatedEntry;
}

export async function cacheDeletedNote({ filePassword, id, accountKey }) {
    if (!isLocalVaultSupported() || !id) return false;
    const { acctKey, rawMeta } = await withDb(async (db) => {
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, rawMeta: await readRawDeviceMeta(db, key) };
    });
    if (!rawMeta) return false;
    const manifest = await readDecryptedManifest(filePassword, acctKey);
    if (!manifest) return false;

    const idx = manifest.entries.findIndex((e) => e && e.id === id);
    if (idx < 0) return false;

    const removedLocalKey = manifest.entries[idx].localKey;
    const now = Date.now();
    const nextEntries = manifest.entries.filter((e) => !e || e.id !== id);

    const nextManifest = normalizeManifest({
        ...manifest,
        syncedAt: now,
        entries: nextEntries,
    });
    const manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);
    const nextMeta = buildDeviceMetaRecord({ ...rawMeta, lastSyncAt: now, updatedAt: now });

    await withDb(async (db) => {
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher, acctKey);
        const storedMeta = await wrapMetaBlobs(db, nextMeta, acctKey);
        const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const done = txDone(tx);
        if (removedLocalKey) {
            tx.objectStore(STORE_ENTRIES).delete(removedLocalKey);
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        tx.objectStore(STORE_META).put(storedMeta, acctKey);
        await done;
    });

    return true;
}

export async function cacheUpdatedSettings({
    filePassword,
    settingsCipher,
    settingsJson,
    totpEnabled,
    deviceLabel,
    accountKey,
}) {
    if (!isLocalVaultSupported()) return null;
    const acctKey =
        typeof accountKey === "string" && accountKey.trim()
            ? accountKey.trim()
            : await getActiveAccountKey();
    const meta = await getTrustedDeviceMeta(acctKey);
    if (!meta) return null;

    const now = Date.now();
    const ttlDays = resolveTtlDays(settingsJson);
    const maxFileMb =
        settingsJson !== undefined ? resolveMaxOfflineFileMb(settingsJson) : meta.maxFileMb;
    const maxFailedAttempts =
        settingsJson !== undefined && settingsJson !== null
            ? resolveMaxFailedAttempts(settingsJson)
            : resolveMaxFailedAttempts({ max_failed_attempts: meta.maxFailedAttempts });
    const deviceEpoch =
        typeof settingsJson?.device_epoch === "number"
            ? settingsJson.device_epoch
            : meta.deviceEpoch;
    const resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, meta.totpEnabledHint);
    const offlineOutboxEnabled =
        settingsJson !== undefined && settingsJson !== null
            ? Boolean(settingsJson.offline_edit_outbox)
            : Boolean(meta.offlineOutboxEnabled);
    const offlineCacheScope =
        settingsJson !== undefined && settingsJson !== null
            ? resolveOfflineCacheScope(settingsJson)
            : resolveOfflineCacheScope({ offlineCacheScope: meta.offlineCacheScope });

    let manifestCipher = null;
    if (filePassword) {
        const manifest = await readDecryptedManifest(filePassword, acctKey);
        if (manifest) {
            const nextManifest = normalizeManifest({
                ...manifest,
                syncedAt: now,
                totpEnabled: resolvedTotp,
            });
            manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);
        }
    }

    const nextMeta = buildDeviceMetaRecord({
        ...meta,
        deviceId: meta.deviceId,
        deviceLabel: deviceLabel !== undefined ? deviceLabel : meta.deviceLabel ?? null,
        settingsCipher: settingsCipher !== undefined ? settingsCipher : meta.settingsCipher,
        ttlDays,
        maxFileMb,
        maxFailedAttempts,
        deviceEpoch,
        totpEnabledHint: resolvedTotp,
        offlineOutboxEnabled,
        offlineCacheScope,
        duressCipher: meta.duressCipher ?? null,
        overrideAuthorized: Boolean(meta.overrideAuthorized),
        lastSyncAt: now,
        updatedAt: now,
    });

    await withDb(async (db) => {
        const wrappedManifestCipher = manifestCipher
            ? await wrapLocalBlob(db, manifestCipher, acctKey)
            : null;
        const storedMeta = await wrapMetaBlobs(db, nextMeta, acctKey);
        const stores = wrappedManifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
        const tx = db.transaction(stores, "readwrite");
        const done = txDone(tx);
        if (wrappedManifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        }
        tx.objectStore(STORE_META).put(storedMeta, acctKey);
        await done;
    });

    return { ...nextMeta, accountKey: acctKey };
}

export async function cacheUpdatedConfig({
    filePassword,
    configCipher,
    settingsCipher,
    settingsJson,
    totpEnabled,
    deviceLabel,
    accountKey,
}) {
    if (!isLocalVaultSupported()) return null;
    const acctKey =
        typeof accountKey === "string" && accountKey.trim()
            ? accountKey.trim()
            : await getActiveAccountKey();
    const meta = await getTrustedDeviceMeta(acctKey);
    if (!meta) return null;

    const now = Date.now();
    const ttlDays =
        settingsJson !== undefined ? resolveTtlDays(settingsJson) : meta.ttlDays;
    const maxFileMb =
        settingsJson !== undefined ? resolveMaxOfflineFileMb(settingsJson) : meta.maxFileMb;
    const maxFailedAttempts =
        settingsJson !== undefined && settingsJson !== null
            ? resolveMaxFailedAttempts(settingsJson)
            : resolveMaxFailedAttempts({ max_failed_attempts: meta.maxFailedAttempts });
    const deviceEpoch =
        typeof settingsJson?.device_epoch === "number"
            ? settingsJson.device_epoch
            : meta.deviceEpoch;
    const resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, meta.totpEnabledHint);
    const offlineOutboxEnabled =
        settingsJson !== undefined && settingsJson !== null
            ? Boolean(settingsJson.offline_edit_outbox)
            : Boolean(meta.offlineOutboxEnabled);
    const offlineCacheScope =
        settingsJson !== undefined && settingsJson !== null
            ? resolveOfflineCacheScope(settingsJson)
            : resolveOfflineCacheScope({ offlineCacheScope: meta.offlineCacheScope });

    let manifestCipher = null;
    if (filePassword) {
        const manifest = await readDecryptedManifest(filePassword, acctKey);
        if (manifest) {
            const nextManifest = normalizeManifest({
                ...manifest,
                syncedAt: now,
                totpEnabled: resolvedTotp,
            });
            manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);
        }
    }

    const nextMeta = buildDeviceMetaRecord({
        ...meta,
        deviceId: meta.deviceId,
        deviceLabel: deviceLabel !== undefined ? deviceLabel : meta.deviceLabel ?? null,
        configCipher: configCipher !== undefined ? configCipher : meta.configCipher,
        settingsCipher: settingsCipher !== undefined ? settingsCipher : meta.settingsCipher,
        ttlDays,
        maxFileMb,
        maxFailedAttempts,
        deviceEpoch,
        totpEnabledHint: resolvedTotp,
        offlineOutboxEnabled,
        offlineCacheScope,
        duressCipher: meta.duressCipher ?? null,
        overrideAuthorized: Boolean(meta.overrideAuthorized),
        lastSyncAt: now,
        updatedAt: now,
    });

    await withDb(async (db) => {
        const wrappedManifestCipher = manifestCipher
            ? await wrapLocalBlob(db, manifestCipher, acctKey)
            : null;
        const storedMeta = await wrapMetaBlobs(db, nextMeta, acctKey);
        const stores = wrappedManifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
        const tx = db.transaction(stores, "readwrite");
        const done = txDone(tx);
        if (wrappedManifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        }
        tx.objectStore(STORE_META).put(storedMeta, acctKey);
        await done;
    });

    return { ...nextMeta, accountKey: acctKey };
}

// ---- Encrypted Offline Edit Outbox CRUD (Bonus B) --------------------------

export async function enqueueOfflineOutboxOp(op, filePassword, accountKey) {
    if (!isLocalVaultSupported()) {
        throw new Error("IndexedDB is not supported in this environment");
    }
    if (!op || typeof op !== "object") {
        throw new Error("enqueueOfflineOutboxOp requires an operation object");
    }
    if (op.type !== "create" && op.type !== "update") {
        throw new Error(`Unsupported offline outbox operation type: ${op.type}`);
    }
    if (typeof filePassword !== "string" || !filePassword.length) {
        throw new Error("enqueueOfflineOutboxOp requires filePassword");
    }

    const { acctKey, rawMeta } = await withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_OUTBOX)) {
            throw new Error("Offline outbox store is unavailable (database upgrade required)");
        }
        const key = await resolveAccountKey(db, accountKey);
        return { acctKey: key, rawMeta: await readRawDeviceMeta(db, key) };
    });

    const now = Date.now();
    const opId = generateLocalKey();
    const updatedAt = typeof op.updatedAt === "number" ? op.updatedAt : now;
    const targetId = op.targetId || op.tempId || `offline-${opId}`;

    const normalizedOp = {
        type: op.type,
        targetId,
        ...(op.tempId !== undefined ? { tempId: op.tempId } : {}),
        name: op.name ?? "",
        ...(op.contentHtml !== undefined ? { contentHtml: op.contentHtml } : {}),
        ...(op.sealedContent !== undefined ? { sealedContent: op.sealedContent } : {}),
        isSensitive: Boolean(op.isSensitive),
        ...(op.appProperties !== undefined ? { appProperties: op.appProperties } : {}),
        ...(op.baseModifiedTime !== undefined ? { baseModifiedTime: op.baseModifiedTime } : {}),
        ...(op.baseMd5Checksum !== undefined ? { baseMd5Checksum: op.baseMd5Checksum } : {}),
        ...(op.baseContentHash !== undefined ? { baseContentHash: op.baseContentHash } : {}),
        updatedAt,
    };

    // Inner encryption with file_password (same verified format as vault_manifest).
    const opInnerCipher = encryptVerified(JSON.stringify(normalizedOp), filePassword);

    // Determine note payload for immediate offline cache update (sensitive notes remain double-encrypted).
    const noteLayerPlaintext =
        typeof normalizedOp.sealedContent === "string" && normalizedOp.sealedContent.length > 0
            ? normalizedOp.sealedContent
            : typeof normalizedOp.contentHtml === "string"
                ? normalizedOp.contentHtml
                : null;
    const entryCipher =
        noteLayerPlaintext !== null ? encryptVerified(noteLayerPlaintext, filePassword) : null;

    // Read existing manifest (let decryption error propagate if filePassword is wrong).
    let manifest = await readDecryptedManifest(filePassword, acctKey);
    if (!manifest) {
        manifest = normalizeManifest({
            schemaVersion: 1,
            syncedAt: now,
            totpEnabled: Boolean(rawMeta && rawMeta.totpEnabledHint),
            entries: [],
        });
    }

    let idx = manifest.entries.findIndex((e) => e && e.id === targetId);
    if (idx < 0 && normalizedOp.tempId) {
        idx = manifest.entries.findIndex((e) => e && e.id === normalizedOp.tempId);
    }
    const existing = idx >= 0 ? manifest.entries[idx] : null;
    const localKey =
        entryCipher !== null
            ? (existing && existing.localKey ? existing.localKey : generateLocalKey())
            : (existing ? existing.localKey : null);

    const entryCipherBytes = entryCipher !== null ? fastUtf8ByteLength(entryCipher) : 0;
    const updatedEntry = {
        id: targetId,
        name: op.name !== undefined ? op.name : (existing ? existing.name : ""),
        appProperties:
            op.appProperties !== undefined
                ? op.appProperties
                : existing
                    ? existing.appProperties
                    : { FileType: "note" },
        modifiedTime: new Date(updatedAt).toISOString(),
        size: entryCipher !== null ? entryCipherBytes : (existing ? existing.size : 0),
        md5Checksum: existing ? existing.md5Checksum : null,
        cached: entryCipher !== null ? true : Boolean(existing && existing.cached),
        skipReason: entryCipher !== null ? null : (existing ? existing.skipReason : null),
        localKey,
        pendingOfflineSync: true,
    };

    const nextEntries = manifest.entries.slice();
    if (idx >= 0) nextEntries[idx] = updatedEntry;
    else nextEntries.push(updatedEntry);

    const nextManifest = normalizeManifest({
        ...manifest,
        entries: nextEntries,
    });
    const manifestCipher = encryptVerified(JSON.stringify(nextManifest), filePassword);

    const seq = await withDb(async (db) => {
        const wrappedOpCipher = await wrapLocalBlob(db, opInnerCipher, acctKey);
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher, acctKey);

        // Compute strictly increasing seq >= Date.now() so rapid edits preserve FIFO ordering.
        const rtx = db.transaction(STORE_OUTBOX, "readonly");
        const rdone = txDone(rtx);
        const existingOps = await getOutboxRecordsForAccount(rtx.objectStore(STORE_OUTBOX), acctKey);
        await rdone;
        let maxSeq = lastOutboxSeq;
        for (const rec of existingOps) {
            if (rec && typeof rec.seq === "number" && rec.seq > maxSeq) {
                maxSeq = rec.seq;
            }
        }
        const nextSeq = now > maxSeq ? now : maxSeq + 1;
        lastOutboxSeq = nextSeq;

        const wtx = db.transaction([STORE_OUTBOX, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const wdone = txDone(wtx);
        wtx.objectStore(STORE_OUTBOX).put({
            opId,
            accountKey: acctKey,
            seq: nextSeq,
            createdAt: now,
            cipher: wrappedOpCipher,
        });
        wtx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, acctKey);
        if (entryCipher !== null && localKey) {
            wtx.objectStore(STORE_ENTRIES).put({
                localKey,
                cipher: entryCipher,
                accountKey: acctKey,
                byteLength: entryCipherBytes,
            });
        }
        await wdone;
        return nextSeq;
    });

    return { opId, accountKey: acctKey, seq, createdAt: now, op: normalizedOp, entry: updatedEntry };
}

export async function listOfflineOutboxOps(filePassword, accountKey) {
    if (!isLocalVaultSupported()) return [];
    if (typeof filePassword !== "string" || !filePassword.length) {
        throw new Error("listOfflineOutboxOps requires filePassword");
    }
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_OUTBOX)) return [];
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_OUTBOX, "readonly");
        const done = txDone(tx);
        const records = await getOutboxRecordsForAccount(tx.objectStore(STORE_OUTBOX), acctKey);
        await done;

        records.sort((a, b) => {
            const seqDiff = (a.seq || 0) - (b.seq || 0);
            if (seqDiff !== 0) return seqDiff;
            const timeDiff = (a.createdAt || 0) - (b.createdAt || 0);
            if (timeDiff !== 0) return timeDiff;
            return String(a.opId || "").localeCompare(String(b.opId || ""));
        });

        const result = [];
        for (const rec of records) {
            const innerCipher = await unwrapLocalBlob(db, rec.cipher, acctKey);
            const plain = decryptData(innerCipher, filePassword);
            result.push({
                opId: rec.opId,
                seq: rec.seq,
                createdAt: rec.createdAt,
                op: JSON.parse(plain),
            });
        }
        return result;
    });
}

export async function countOfflineOutboxOps(accountKey) {
    if (!isLocalVaultSupported()) return 0;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_OUTBOX)) return 0;
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_OUTBOX, "readonly");
        const done = txDone(tx);
        const records = await getOutboxRecordsForAccount(tx.objectStore(STORE_OUTBOX), acctKey);
        await done;
        return records.length;
    });
}

export async function removeOfflineOutboxOp(opId) {
    if (!isLocalVaultSupported() || !opId || typeof opId !== "string") return false;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_OUTBOX)) return false;
        const tx = db.transaction(STORE_OUTBOX, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_OUTBOX).delete(opId);
        await done;
        return true;
    });
}

export async function clearOfflineOutbox(accountKey) {
    if (!isLocalVaultSupported()) return 0;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_OUTBOX)) return 0;
        const acctKey = await resolveAccountKey(db, accountKey);
        const rtx = db.transaction(STORE_OUTBOX, "readonly");
        const rdone = txDone(rtx);
        const records = await getOutboxRecordsForAccount(rtx.objectStore(STORE_OUTBOX), acctKey);
        await rdone;
        if (records.length === 0) return 0;

        const wtx = db.transaction(STORE_OUTBOX, "readwrite");
        const wdone = txDone(wtx);
        const store = wtx.objectStore(STORE_OUTBOX);
        for (const rec of records) {
            if (rec && rec.opId) store.delete(rec.opId);
        }
        await wdone;
        return records.length;
    });
}

// ---- WebAuthn PRF Key Record CRUD (#7) -------------------------------------

export async function saveWebAuthnKeyRecord(record, accountKey) {
    if (!isLocalVaultSupported()) {
        throw new Error("IndexedDB is not supported in this environment");
    }
    if (!record || typeof record !== "object") {
        throw new Error("saveWebAuthnKeyRecord requires a record object");
    }
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) {
            throw new Error("WebAuthn keys store is unavailable (database upgrade required)");
        }
        const acctKey = await resolveAccountKey(db, accountKey);
        const wrapped = await wrapLocalBlob(db, JSON.stringify(record), acctKey);
        const tx = db.transaction(STORE_WEBAUTHN, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_WEBAUTHN).put(
            {
                schemaVersion: 1,
                accountKey: acctKey,
                updatedAt: Date.now(),
                cipher: wrapped,
            },
            acctKey
        );
        await done;
        return record;
    });
}

export async function loadWebAuthnKeyRecord(accountKey) {
    if (!isLocalVaultSupported()) return null;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) return null;
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_WEBAUTHN, "readonly");
        const done = txDone(tx);
        const raw = await reqToPromise(tx.objectStore(STORE_WEBAUTHN).get(acctKey));
        await done;
        if (!raw) return null;
        if (raw.cipher != null) {
            const jsonStr = await unwrapLocalBlob(db, raw.cipher, acctKey);
            return JSON.parse(jsonStr);
        }
        return raw;
    });
}

export async function deleteWebAuthnKeyRecord(accountKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) return false;
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_WEBAUTHN, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_WEBAUTHN).delete(acctKey);
        await done;
        return true;
    });
}

export async function hasWebAuthnKeyRecord(accountKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_WEBAUTHN)) return false;
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_WEBAUTHN, "readonly");
        const done = txDone(tx);
        const raw = await reqToPromise(tx.objectStore(STORE_WEBAUTHN).get(acctKey));
        await done;
        return Boolean(raw);
    });
}

// ---- Brute-Force Lockout State CRUD (Wave 5) -------------------------------

export async function getLockoutState(scopeKey) {
    if (!isLocalVaultSupported()) return createEmptyLockoutRecord();
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_LOCKOUT)) {
            return createEmptyLockoutRecord();
        }
        const key = await resolveAccountKey(db, scopeKey);
        const raw = await readRawLockoutRecord(db, key);
        return normalizeLockoutRecord(raw);
    });
}

export async function saveLockoutState(record, scopeKey) {
    const normalized = normalizeLockoutRecord(record);
    if (!isLocalVaultSupported()) return normalized;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_LOCKOUT)) {
            return normalized;
        }
        const key = await resolveAccountKey(db, scopeKey);
        await writeRawLockoutRecord(db, key, normalized);
        return normalized;
    });
}

export async function clearLockoutState(scopeKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_LOCKOUT)) return false;
        const key = await resolveAccountKey(db, scopeKey);
        const tx = db.transaction(STORE_LOCKOUT, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_LOCKOUT).delete(key);
        await done;
        return true;
    });
}

export async function recordLockoutFailure(
    scopeKey,
    {
        source = "online",
        threshold = DEFAULT_MAX_FAILED_ATTEMPTS,
        nowMs = Date.now(),
        deviceHint = "",
    } = {}
) {
    if (!isLocalVaultSupported()) {
        const res = applyFailedAttempt(createEmptyLockoutRecord(), {
            source,
            threshold,
            nowMs,
            deviceHint,
        });
        return {
            ...res,
            scopeKey: normalizeAccountKey(scopeKey),
        };
    }
    return withDb(async (db) => {
        const key = await resolveAccountKey(db, scopeKey);
        const existing = await readRawLockoutRecord(db, key);
        const res = applyFailedAttempt(existing, {
            source,
            threshold,
            nowMs,
            deviceHint,
        });
        if (db.objectStoreNames.contains(STORE_LOCKOUT)) {
            await writeRawLockoutRecord(db, key, res.record);
        }
        return {
            ...res,
            scopeKey: key,
        };
    });
}

export async function acknowledgeIntrusionEvents(scopeKey) {
    if (!isLocalVaultSupported()) return createEmptyLockoutRecord();
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_LOCKOUT)) {
            return createEmptyLockoutRecord();
        }
        const key = await resolveAccountKey(db, scopeKey);
        const existing = await readRawLockoutRecord(db, key);
        if (!existing) return createEmptyLockoutRecord();
        const normalized = normalizeLockoutRecord(existing);
        const updated = {
            ...normalized,
            failedEvents: [],
            updatedAt: Date.now(),
        };
        await writeRawLockoutRecord(db, key, updated);
        return updated;
    });
}

// ---- Panic / Duress Cipher & Local Override Key Authorization (Wave 5) -----

export async function saveDuressCipher(cipher, accountKey) {
    if (!isLocalVaultSupported()) {
        throw new Error("IndexedDB is not supported in this environment");
    }
    if (typeof cipher !== "string" || cipher.trim().length === 0) {
        throw new Error("saveDuressCipher requires a non-empty ciphertext string");
    }
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const wrapped = await wrapLocalBlob(db, cipher, acctKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        const now = Date.now();
        if (raw) {
            const updated = buildDeviceMetaRecord({
                ...raw,
                duressCipher: wrapped,
                updatedAt: now,
            });
            const tx = db.transaction(STORE_META, "readwrite");
            const done = txDone(tx);
            tx.objectStore(STORE_META).put(updated, acctKey);
            await done;
            await deletePrefRecord(db, PREF_DURESS_PREFIX + acctKey);
            return true;
        }
        if (db.objectStoreNames.contains(STORE_PREFS)) {
            await writePrefRecord(db, PREF_DURESS_PREFIX + acctKey, {
                schemaVersion: 1,
                cipher: wrapped,
                updatedAt: now,
            });
            return true;
        }
        return false;
    });
}

export async function loadDuressCipher(accountKey) {
    if (!isLocalVaultSupported()) return null;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (raw && raw.duressCipher != null) {
            return unwrapLocalBlob(db, raw.duressCipher, acctKey);
        }
        const prefRec = await readPrefRecord(db, PREF_DURESS_PREFIX + acctKey);
        if (prefRec && prefRec.cipher != null) {
            return unwrapLocalBlob(db, prefRec.cipher, acctKey);
        }
        return null;
    });
}

export async function deleteDuressCipher(accountKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (raw && raw.duressCipher != null) {
            const updated = buildDeviceMetaRecord({
                ...raw,
                duressCipher: null,
                updatedAt: Date.now(),
            });
            const tx = db.transaction(STORE_META, "readwrite");
            const done = txDone(tx);
            tx.objectStore(STORE_META).put(updated, acctKey);
            await done;
        }
        await deletePrefRecord(db, PREF_DURESS_PREFIX + acctKey);
        return true;
    });
}

export async function setOverrideAuthorized(authorized, accountKey) {
    const flag = Boolean(authorized);
    if (!isLocalVaultSupported()) return flag;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        const now = Date.now();
        if (raw) {
            const updated = buildDeviceMetaRecord({
                ...raw,
                overrideAuthorized: flag,
                updatedAt: now,
            });
            const tx = db.transaction(STORE_META, "readwrite");
            const done = txDone(tx);
            tx.objectStore(STORE_META).put(updated, acctKey);
            await done;
        }
        if (flag) {
            await writePrefRecord(db, PREF_OVERRIDE_AUTH_PREFIX + acctKey, {
                authorized: true,
                updatedAt: now,
            });
        } else {
            await deletePrefRecord(db, PREF_OVERRIDE_AUTH_PREFIX + acctKey);
        }
        return flag;
    });
}

export async function isOverrideAuthorized(accountKey) {
    if (!isLocalVaultSupported()) return false;
    return withDb(async (db) => {
        const acctKey = await resolveAccountKey(db, accountKey);
        const raw = await readRawDeviceMeta(db, acctKey);
        if (raw && typeof raw.overrideAuthorized === "boolean") {
            return raw.overrideAuthorized;
        }
        const prefRec = await readPrefRecord(db, PREF_OVERRIDE_AUTH_PREFIX + acctKey);
        return Boolean(prefRec && prefRec.authorized);
    });
}

// ---- Encrypted Crash-Recovery Edit Drafts CRUD (#23, Wave 6) ---------------

export async function saveEditDraft(
    { noteId, noteName = "", contentHtml = "", baseHash = null, isSensitive = false } = {},
    filePassword,
    accountKey
) {
    // Hard Security Guard: Sensitive Notes are NEVER auto-drafted to disk.
    if (isSensitive === true || Boolean(isSensitive)) {
        return { saved: false, reason: "sensitive_excluded" };
    }
    if (!isLocalVaultSupported()) {
        return { saved: false, reason: "unsupported" };
    }
    if (typeof noteId !== "string" || !noteId.trim()) {
        return { saved: false, reason: "invalid_note_id" };
    }
    if (typeof filePassword !== "string" || !filePassword.length) {
        throw new Error("saveEditDraft requires filePassword");
    }

    const cleanNoteId = noteId.trim();
    const now = Date.now();
    const payload = {
        schemaVersion: 1,
        noteId: cleanNoteId,
        noteName: typeof noteName === "string" ? noteName : "",
        contentHtml: typeof contentHtml === "string" ? contentHtml : "",
        baseHash: typeof baseHash === "string" ? baseHash : (baseHash ?? null),
        savedAt: now,
    };
    const innerCipher = encryptVerified(JSON.stringify(payload), filePassword);

    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_DRAFTS)) {
            return { saved: false, reason: "store_unavailable" };
        }
        const acctKey = await resolveAccountKey(db, accountKey);
        const wrappedCipher = await wrapLocalBlob(db, innerCipher, acctKey);
        const draftKey = makeDraftKey(acctKey, cleanNoteId);
        const tx = db.transaction(STORE_DRAFTS, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_DRAFTS).put({
            draftKey,
            accountKey: acctKey,
            noteId: cleanNoteId,
            updatedAt: now,
            cipher: wrappedCipher,
        });
        await done;
        return {
            saved: true,
            draftKey,
            accountKey: acctKey,
            noteId: cleanNoteId,
            savedAt: now,
            updatedAt: now,
        };
    });
}

export async function loadEditDraft(noteId, filePassword, accountKey) {
    if (
        !isLocalVaultSupported() ||
        typeof noteId !== "string" ||
        !noteId.trim() ||
        typeof filePassword !== "string" ||
        !filePassword.length
    ) {
        return null;
    }
    const cleanNoteId = noteId.trim();
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_DRAFTS)) return null;
        const acctKey = await resolveAccountKey(db, accountKey);
        const draftKey = makeDraftKey(acctKey, cleanNoteId);
        const tx = db.transaction(STORE_DRAFTS, "readonly");
        const done = txDone(tx);
        const rec = await reqToPromise(tx.objectStore(STORE_DRAFTS).get(draftKey));
        await done;
        if (!rec) return null;

        const deleteCorrupted = async () => {
            try {
                const dtx = db.transaction(STORE_DRAFTS, "readwrite");
                const ddone = txDone(dtx);
                dtx.objectStore(STORE_DRAFTS).delete(draftKey);
                await ddone;
            } catch (_) {
                /* best-effort cleanup: never crash note load */
            }
        };

        try {
            if (rec.cipher == null) {
                throw new Error("Missing edit draft ciphertext");
            }
            const innerCipher = await unwrapLocalBlob(db, rec.cipher, acctKey);
            if (typeof innerCipher !== "string" || !innerCipher.length) {
                throw new Error("Empty edit draft ciphertext");
            }
            const plain = decryptData(innerCipher, filePassword);
            const parsed = JSON.parse(plain);
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                throw new Error("Invalid edit draft payload");
            }
            if (typeof parsed.noteId === "string" && parsed.noteId !== cleanNoteId) {
                throw new Error("Edit draft noteId mismatch");
            }
            return {
                schemaVersion: typeof parsed.schemaVersion === "number" ? parsed.schemaVersion : 1,
                noteId: typeof parsed.noteId === "string" ? parsed.noteId : cleanNoteId,
                noteName: typeof parsed.noteName === "string" ? parsed.noteName : "",
                contentHtml: typeof parsed.contentHtml === "string" ? parsed.contentHtml : "",
                baseHash: parsed.baseHash ?? null,
                savedAt:
                    typeof parsed.savedAt === "number"
                        ? parsed.savedAt
                        : typeof rec.updatedAt === "number"
                            ? rec.updatedAt
                            : null,
                updatedAt: typeof rec.updatedAt === "number" ? rec.updatedAt : null,
                accountKey: acctKey,
            };
        } catch (_) {
            await deleteCorrupted();
            return null;
        }
    });
}

export async function deleteEditDraft(noteId, accountKey) {
    if (!isLocalVaultSupported() || typeof noteId !== "string" || !noteId.trim()) return false;
    const cleanNoteId = noteId.trim();
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_DRAFTS)) return false;
        const acctKey = await resolveAccountKey(db, accountKey);
        const draftKey = makeDraftKey(acctKey, cleanNoteId);
        const tx = db.transaction(STORE_DRAFTS, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_DRAFTS).delete(draftKey);
        await done;
        return true;
    });
}

export async function clearEditDrafts(accountKey) {
    if (!isLocalVaultSupported()) return 0;
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_DRAFTS)) return 0;
        const acctKey = await resolveAccountKey(db, accountKey);
        const rtx = db.transaction(STORE_DRAFTS, "readonly");
        const rdone = txDone(rtx);
        const records = await getDraftRecordsForAccount(rtx.objectStore(STORE_DRAFTS), acctKey);
        await rdone;
        if (records.length === 0) return 0;

        const wtx = db.transaction(STORE_DRAFTS, "readwrite");
        const wdone = txDone(wtx);
        const store = wtx.objectStore(STORE_DRAFTS);
        for (const rec of records) {
            if (rec && rec.draftKey) store.delete(rec.draftKey);
        }
        await wdone;
        return records.length;
    });
}

export async function listEditDraftNoteIds(accountKey) {
    if (!isLocalVaultSupported()) return [];
    return withDb(async (db) => {
        if (!db.objectStoreNames.contains(STORE_DRAFTS)) return [];
        const acctKey = await resolveAccountKey(db, accountKey);
        const tx = db.transaction(STORE_DRAFTS, "readonly");
        const done = txDone(tx);
        const records = await getDraftRecordsForAccount(tx.objectStore(STORE_DRAFTS), acctKey);
        await done;
        records.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
        const seen = new Set();
        const ids = [];
        for (const rec of records) {
            if (rec && typeof rec.noteId === "string" && rec.noteId && !seen.has(rec.noteId)) {
                seen.add(rec.noteId);
                ids.push(rec.noteId);
            }
        }
        return ids;
    });
}
