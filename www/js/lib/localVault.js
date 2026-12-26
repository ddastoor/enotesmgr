// Encrypted offline read-only local vault backed by IndexedDB.
// Security invariants:
// - device_meta["primary"] NEVER stores plaintext note names, note metadata, or OAuth tokens.
// - vault_manifest["primary"] holds only a single ciphertext blob encrypted with file_password
//   via encryptVerified(), containing note names, appProperties, sync metadata, and localKey UUIDs.
// - vault_entries[localKey] stores Drive base64 ciphertext verbatim; sensitive notes stay double-encrypted.
// - device_key["primary"] holds a non-extractable AES-256-GCM WebCrypto CryptoKey used to wrap
//   device_meta configCipher/settingsCipher and vault_manifest cipher at rest.

import { encryptVerified, decryptData } from "../crypto/crypto.js";

export const DB_NAME = "enotesmgr-vault";
export const DB_VERSION = 2;
export const DEFAULT_OFFLINE_MAX_FILE_MB = 25;
export const MAX_OFFLINE_FILE_BYTES = DEFAULT_OFFLINE_MAX_FILE_MB * 1024 * 1024;
export const DEFAULT_OFFLINE_TTL_DAYS = 30;
export const MAX_FAILED_MASTER_ATTEMPTS = 10;
export const MAX_FAILED_TOTP_ATTEMPTS = 5;

const STORE_META = "device_meta";
const STORE_MANIFEST = "vault_manifest";
const STORE_ENTRIES = "vault_entries";
const STORE_KEY = "device_key";
const PRIMARY_KEY = "primary";
const MS_PER_DAY = 24 * 60 * 60 * 1000;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function utf8ByteLength(str) {
    return utf8Encoder.encode(str).byteLength;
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

function openDb() {
    if (!isLocalVaultSupported()) {
        return Promise.reject(new Error("IndexedDB is not supported in this environment"));
    }
    return new Promise((resolve, reject) => {
        const req = globalThis.indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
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
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error("Failed to open local vault database"));
    });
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
        db.close();
    }
}

async function runTx(storeNames, mode, fn) {
    return withDb(async (db) => {
        const tx = db.transaction(storeNames, mode);
        const done = txDone(tx);
        const result = await fn(tx);
        await done;
        return result;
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
    const chunkSize = 0x8000;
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

async function getExistingDeviceWrapKey(db) {
    if (!db.objectStoreNames.contains(STORE_KEY)) return null;
    const tx = db.transaction(STORE_KEY, "readonly");
    const done = txDone(tx);
    const key = await reqToPromise(tx.objectStore(STORE_KEY).get(PRIMARY_KEY));
    await done;
    return key || null;
}

let keyInitPromise = null;

async function getOrCreateDeviceWrapKey(db) {
    if (keyInitPromise) {
        return keyInitPromise;
    }
    const p = (async () => {
        const existing = await getExistingDeviceWrapKey(db);
        if (existing) return existing;
        const key = await globalThis.crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
        const tx = db.transaction(STORE_KEY, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_KEY).put(key, PRIMARY_KEY);
        await done;
        return key;
    })();
    keyInitPromise = p;
    try {
        return await p;
    } finally {
        if (keyInitPromise === p) {
            keyInitPromise = null;
        }
    }
}

async function wrapLocalBlob(db, text) {
    if (text == null) return null;
    if (!hasSubtleCrypto()) return text;
    if (typeof text !== "string") {
        throw new Error("wrapLocalBlob expects a string");
    }
    const key = await getOrCreateDeviceWrapKey(db);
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

async function unwrapLocalBlob(db, blob) {
    if (blob == null) return null;
    if (typeof blob === "string") return blob;
    if (typeof blob === "object" && blob.wrapped === true) {
        if (!hasSubtleCrypto()) {
            throw new Error("WebCrypto SubtleCrypto is required to unwrap local vault blob");
        }
        if (typeof blob.iv !== "string" || typeof blob.ct !== "string") {
            throw new Error("Corrupted wrapped local vault blob");
        }
        const key = await getExistingDeviceWrapKey(db);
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

async function readRawDeviceMeta(db) {
    const tx = db.transaction(STORE_META, "readonly");
    const done = txDone(tx);
    const rec = await reqToPromise(tx.objectStore(STORE_META).get(PRIMARY_KEY));
    await done;
    return rec || null;
}

async function wrapMetaBlobs(db, record) {
    const configCipher =
        typeof record.configCipher === "string"
            ? await wrapLocalBlob(db, record.configCipher)
            : record.configCipher ?? null;
    const settingsCipher =
        typeof record.settingsCipher === "string"
            ? await wrapLocalBlob(db, record.settingsCipher)
            : record.settingsCipher ?? null;
    return {
        ...record,
        configCipher,
        settingsCipher,
    };
}

function buildDeviceMetaRecord({
    accountEmail,
    username,
    fullName,
    lastSyncAt,
    ttlDays,
    maxFileMb,
    deviceEpoch,
    failedMasterAttempts,
    failedTotpAttempts,
    totpEnabledHint,
    configCipher,
    settingsCipher,
    updatedAt,
}) {
    return {
        schemaVersion: 1,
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
        failedMasterAttempts: Number.isInteger(failedMasterAttempts) && failedMasterAttempts >= 0
            ? failedMasterAttempts
            : 0,
        failedTotpAttempts: Number.isInteger(failedTotpAttempts) && failedTotpAttempts >= 0
            ? failedTotpAttempts
            : 0,
        totpEnabledHint: Boolean(totpEnabledHint),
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

export async function getTrustedDeviceMeta() {
    if (!isLocalVaultSupported()) return null;
    return withDb(async (db) => {
        const raw = await readRawDeviceMeta(db);
        if (!raw) return null;
        const configCipher = await unwrapLocalBlob(db, raw.configCipher);
        const settingsCipher = await unwrapLocalBlob(db, raw.settingsCipher);
        return {
            ...raw,
            deviceEpoch: typeof raw.deviceEpoch === "number" ? raw.deviceEpoch : 0,
            maxFileMb:
                typeof raw.maxFileMb === "number" && Number.isFinite(raw.maxFileMb) && raw.maxFileMb >= 0
                    ? raw.maxFileMb
                    : DEFAULT_OFFLINE_MAX_FILE_MB,
            configCipher,
            settingsCipher,
        };
    });
}

export async function getCachedVaultStats() {
    if (!isLocalVaultSupported()) {
        return {
            trusted: false,
            lastSyncAt: null,
            ttlDays: DEFAULT_OFFLINE_TTL_DAYS,
            maxFileMb: DEFAULT_OFFLINE_MAX_FILE_MB,
            deviceEpoch: 0,
            cachedEntryCount: 0,
            totalBytes: 0,
        };
    }
    return withDb(async (db) => {
        const tx = db.transaction([STORE_META, STORE_ENTRIES], "readonly");
        const done = txDone(tx);
        const metaReq = reqToPromise(tx.objectStore(STORE_META).get(PRIMARY_KEY));
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        const entriesReq =
            typeof entriesStore.getAll === "function"
                ? reqToPromise(entriesStore.getAll())
                : reqToPromise(entriesStore.getAllKeys()).then((keys) =>
                      Promise.all((keys || []).map((key) => reqToPromise(entriesStore.get(key))))
                  );
        const [meta, entries] = await Promise.all([metaReq, entriesReq]);
        await done;

        let cachedEntryCount = 0;
        let totalBytes = 0;
        for (const rec of entries || []) {
            if (!rec) continue;
            cachedEntryCount++;
            if (typeof rec.cipher === "string") {
                totalBytes += utf8ByteLength(rec.cipher);
            }
        }

        return {
            trusted: Boolean(meta),
            lastSyncAt: meta && typeof meta.lastSyncAt === "number" ? meta.lastSyncAt : null,
            ttlDays:
                meta && typeof meta.ttlDays === "number" && Number.isFinite(meta.ttlDays) && meta.ttlDays >= 0
                    ? meta.ttlDays
                    : DEFAULT_OFFLINE_TTL_DAYS,
            maxFileMb:
                meta && typeof meta.maxFileMb === "number" && Number.isFinite(meta.maxFileMb) && meta.maxFileMb >= 0
                    ? meta.maxFileMb
                    : DEFAULT_OFFLINE_MAX_FILE_MB,
            deviceEpoch: meta && typeof meta.deviceEpoch === "number" ? meta.deviceEpoch : 0,
            cachedEntryCount,
            totalBytes,
        };
    });
}

export async function isDeviceTrustedFor(email) {
    if (typeof email !== "string" || !email.trim()) return false;
    const meta = await getTrustedDeviceMeta();
    return Boolean(meta && meta.configCipher && sameEmail(meta.accountEmail, email));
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

export async function forgetDevice() {
    if (!isLocalVaultSupported()) return;
    await withDb(async (db) => {
        const storeNames = [STORE_META, STORE_MANIFEST, STORE_ENTRIES];
        if (db.objectStoreNames.contains(STORE_KEY)) {
            storeNames.push(STORE_KEY);
        }
        const tx = db.transaction(storeNames, "readwrite");
        const done = txDone(tx);
        for (const name of storeNames) {
            tx.objectStore(name).clear();
        }
        await done;
    });
}

export async function recordFailedMasterAttempt() {
    if (!isLocalVaultSupported()) return { attempts: 0, wiped: false };
    const raw = await withDb((db) => readRawDeviceMeta(db));
    if (!raw) return { attempts: 0, wiped: false };
    const attempts =
        (Number.isInteger(raw.failedMasterAttempts) ? raw.failedMasterAttempts : 0) + 1;
    if (attempts >= MAX_FAILED_MASTER_ATTEMPTS) {
        await forgetDevice();
        return { attempts, wiped: true };
    }
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedMasterAttempts: attempts,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
    return { attempts, wiped: false };
}

export async function resetFailedMasterAttempts() {
    if (!isLocalVaultSupported()) return;
    const raw = await withDb((db) => readRawDeviceMeta(db));
    if (!raw || raw.failedMasterAttempts === 0) return;
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedMasterAttempts: 0,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
}

export async function recordFailedTotpAttempt() {
    if (!isLocalVaultSupported()) return { attempts: 0, lockedOut: false };
    const raw = await withDb((db) => readRawDeviceMeta(db));
    if (!raw) return { attempts: 0, lockedOut: false };
    const attempts =
        (Number.isInteger(raw.failedTotpAttempts) ? raw.failedTotpAttempts : 0) + 1;
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedTotpAttempts: attempts,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
    return { attempts, lockedOut: attempts >= MAX_FAILED_TOTP_ATTEMPTS };
}

export async function resetFailedTotpAttempts() {
    if (!isLocalVaultSupported()) return;
    const raw = await withDb((db) => readRawDeviceMeta(db));
    if (!raw || raw.failedTotpAttempts === 0) return;
    const updated = buildDeviceMetaRecord({
        ...raw,
        failedTotpAttempts: 0,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
}

export async function saveTrustedConfigAndSettings({
    accountEmail,
    username,
    fullName,
    configCipher,
    settingsCipher,
    ttlDays,
    maxFileMb,
    deviceEpoch,
    totpEnabled,
    lastSyncAt,
}) {
    const now = Date.now();
    const existing = await getTrustedDeviceMeta().catch(() => null);
    const sameAccount = Boolean(existing && sameEmail(existing.accountEmail, accountEmail));
    const record = buildDeviceMetaRecord({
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
        failedMasterAttempts: sameAccount ? existing.failedMasterAttempts : 0,
        failedTotpAttempts: sameAccount ? existing.failedTotpAttempts : 0,
        totpEnabledHint:
            typeof totpEnabled === "boolean"
                ? totpEnabled
                : Boolean(sameAccount && existing.totpEnabledHint),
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
        const storedRecord = await wrapMetaBlobs(db, record);
        const tx = db.transaction(STORE_META, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_META).put(storedRecord, PRIMARY_KEY);
        await done;
    });
    return record;
}

function normalizeManifest(manifest) {
    return {
        schemaVersion: 1,
        syncedAt: typeof manifest.syncedAt === "number" ? manifest.syncedAt : Date.now(),
        totpEnabled: Boolean(manifest.totpEnabled),
        entries: Array.isArray(manifest.entries) ? manifest.entries : [],
    };
}

export async function readDecryptedManifest(filePassword) {
    if (!isLocalVaultSupported()) return null;
    const cipherStr = await withDb(async (db) => {
        const tx = db.transaction(STORE_MANIFEST, "readonly");
        const done = txDone(tx);
        const rec = await reqToPromise(tx.objectStore(STORE_MANIFEST).get(PRIMARY_KEY));
        await done;
        if (!rec || rec.cipher == null) return null;
        return unwrapLocalBlob(db, rec.cipher);
    });
    if (typeof cipherStr !== "string") return null;
    const plain = decryptData(cipherStr, filePassword);
    return normalizeManifest(JSON.parse(plain));
}

export async function writeEncryptedManifest(manifest, filePassword) {
    const payload = normalizeManifest(manifest);
    const cipher = encryptVerified(JSON.stringify(payload), filePassword);
    await withDb(async (db) => {
        const wrappedCipher = await wrapLocalBlob(db, cipher);
        const tx = db.transaction(STORE_MANIFEST, "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedCipher }, PRIMARY_KEY);
        await done;
    });
    return payload;
}

export async function readCachedEntryCipher(localKey) {
    if (!localKey || typeof localKey !== "string" || !isLocalVaultSupported()) return null;
    const rec = await runTx(STORE_ENTRIES, "readonly", (tx) =>
        reqToPromise(tx.objectStore(STORE_ENTRIES).get(localKey))
    );
    return rec && typeof rec.cipher === "string" ? rec.cipher : null;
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

async function getAllStoredEntryKeys() {
    const keys = await runTx(STORE_ENTRIES, "readonly", (tx) =>
        reqToPromise(tx.objectStore(STORE_ENTRIES).getAllKeys())
    );
    return new Set(keys);
}

async function putSingleEntry(localKey, cipher) {
    await runTx(STORE_ENTRIES, "readwrite", (tx) => {
        tx.objectStore(STORE_ENTRIES).put({ localKey, cipher });
    });
}

export async function syncVaultFromDrive({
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
}) {
    const existingMeta = await withDb((db) => readRawDeviceMeta(db));
    const switchedAccount = Boolean(
        existingMeta && existingMeta.accountEmail && accountEmail &&
        !sameEmail(existingMeta.accountEmail, accountEmail)
    );
    if (switchedAccount) {
        await forgetDevice();
    }

    const effectiveMaxBytes = resolveEffectiveMaxFileBytes({
        maxFileBytes,
        settingsJson,
        fallbackMaxFileMb: !switchedAccount && existingMeta ? existingMeta.maxFileMb : undefined,
    });

    let prevManifest = null;
    if (!switchedAccount) {
        try {
            prevManifest = await readDecryptedManifest(filePassword);
        } catch (_) {
            prevManifest = null;
        }
    }

    const prevById = new Map();
    if (prevManifest && Array.isArray(prevManifest.entries)) {
        for (const item of prevManifest.entries) {
            if (item && item.id) prevById.set(item.id, item);
        }
    }

    const existingKeys = await getAllStoredEntryKeys();
    const list = Array.isArray(entriesList) ? entriesList : [];
    const newEntries = [];
    const keptLocalKeys = new Set();
    const currentIds = new Set();

    let syncedCount = 0;
    let skippedLargeCount = 0;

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

        if (exceedsSizeLimit(size, effectiveMaxBytes)) {
            skippedLargeCount++;
            newEntries.push({
                ...normalized,
                cached: false,
                skipReason: "too_large",
                localKey: null,
            });
            if (typeof onProgress === "function") {
                onProgress({ done: i + 1, total: list.length, entry: normalized });
            }
            continue;
        }

        const prev = prevById.get(id);
        if (prev && isCacheEntryUnchanged(prev, normalized) && existingKeys.has(prev.localKey)) {
            keptLocalKeys.add(prev.localKey);
            syncedCount++;
            newEntries.push({
                ...normalized,
                cached: true,
                skipReason: null,
                localKey: prev.localKey,
            });
            if (typeof onProgress === "function") {
                onProgress({ done: i + 1, total: list.length, entry: normalized });
            }
            continue;
        }

        if (typeof downloadFn !== "function") {
            throw new Error("syncVaultFromDrive requires downloadFn to fetch uncached entries");
        }
        const cipher = await downloadFn(id, raw);
        const cipherBytes = typeof cipher === "string" ? utf8ByteLength(cipher) : 0;

        if (cipherBytes > effectiveMaxBytes) {
            skippedLargeCount++;
            newEntries.push({
                ...normalized,
                size: normalized.size ?? cipherBytes,
                cached: false,
                skipReason: "too_large",
                localKey: null,
            });
            if (typeof onProgress === "function") {
                onProgress({ done: i + 1, total: list.length, entry: normalized });
            }
            continue;
        }

        // Write under a fresh localKey before committing the new manifest so an
        // interrupted sync never corrupts entries referenced by the prior manifest.
        const localKey = generateLocalKey();
        await putSingleEntry(localKey, cipher);
        keptLocalKeys.add(localKey);
        syncedCount++;
        newEntries.push({
            ...normalized,
            size: normalized.size ?? cipherBytes,
            cached: true,
            skipReason: null,
            localKey,
        });

        if (typeof onProgress === "function") {
            onProgress({ done: i + 1, total: list.length, entry: normalized });
        }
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
    const deviceEpoch =
        typeof settingsJson?.device_epoch === "number" ? settingsJson.device_epoch : 0;

    const manifest = normalizeManifest({
        schemaVersion: 1,
        syncedAt: now,
        totpEnabled: resolvedTotp,
        entries: newEntries,
    });
    const manifestCipher = encryptVerified(JSON.stringify(manifest), filePassword);

    const metaRecord = buildDeviceMetaRecord({
        accountEmail,
        username,
        fullName,
        lastSyncAt: now,
        ttlDays,
        maxFileMb,
        deviceEpoch,
        failedMasterAttempts: 0,
        failedTotpAttempts: 0,
        totpEnabledHint: resolvedTotp,
        configCipher,
        settingsCipher: settingsCipher ?? null,
        updatedAt: now,
    });

    // Count deleted notes from prior manifest and remove every unreferenced localKey from IDB.
    let removedCount = 0;
    for (const [prevId] of prevById) {
        if (!currentIds.has(prevId)) removedCount++;
    }

    const keysToDelete = [];
    for (const key of existingKeys) {
        if (!keptLocalKeys.has(key)) keysToDelete.push(key);
    }

    await withDb(async (db) => {
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher);
        const storedMeta = await wrapMetaBlobs(db, metaRecord);
        const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const done = txDone(tx);
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        for (const staleKey of keysToDelete) {
            entriesStore.delete(staleKey);
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return { manifest, syncedCount, skippedLargeCount, removedCount };
}

export async function cacheUpsertedNote({ filePassword, entry, cipher, settingsJson, maxFileBytes }) {
    if (!isLocalVaultSupported() || !entry || !entry.id) return null;
    const rawMeta = await withDb((db) => readRawDeviceMeta(db));
    if (!rawMeta) return null;

    let manifest = await readDecryptedManifest(filePassword);
    const now = Date.now();
    if (!manifest) {
        manifest = normalizeManifest({
            schemaVersion: 1,
            syncedAt: now,
            totpEnabled: Boolean(rawMeta.totpEnabledHint),
            entries: [],
        });
    }

    const effectiveMaxBytes = resolveEffectiveMaxFileBytes({
        maxFileBytes,
        settingsJson,
        fallbackMaxFileMb: rawMeta.maxFileMb,
    });
    const cipherBytes = typeof cipher === "string" ? utf8ByteLength(cipher) : 0;
    const explicitSize =
        entry.size !== undefined && entry.size !== null && entry.size !== "" && Number.isFinite(Number(entry.size))
            ? Number(entry.size)
            : null;
    const size = explicitSize ?? cipherBytes;
    const tooLarge = exceedsSizeLimit(explicitSize, effectiveMaxBytes) || cipherBytes > effectiveMaxBytes;

    const idx = manifest.entries.findIndex((e) => e && e.id === entry.id);
    const existing = idx >= 0 ? manifest.entries[idx] : null;
    const oldLocalKey = existing ? existing.localKey : null;
    const newLocalKey = tooLarge ? null : (oldLocalKey || generateLocalKey());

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
        cached: !tooLarge,
        skipReason: tooLarge ? "too_large" : null,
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
    const nextMeta = buildDeviceMetaRecord({ ...rawMeta, lastSyncAt: now, updatedAt: now });

    await withDb(async (db) => {
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher);
        const storedMeta = await wrapMetaBlobs(db, nextMeta);
        const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const done = txDone(tx);
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        if (tooLarge) {
            if (oldLocalKey) entriesStore.delete(oldLocalKey);
        } else {
            entriesStore.put({ localKey: newLocalKey, cipher });
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return updatedEntry;
}

export async function cacheRenamedNote({ filePassword, id, name }) {
    if (!isLocalVaultSupported() || !id) return null;
    const rawMeta = await withDb((db) => readRawDeviceMeta(db));
    if (!rawMeta) return null;
    const manifest = await readDecryptedManifest(filePassword);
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
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher);
        const storedMeta = await wrapMetaBlobs(db, nextMeta);
        const tx = db.transaction([STORE_META, STORE_MANIFEST], "readwrite");
        const done = txDone(tx);
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return updatedEntry;
}

export async function cacheDeletedNote({ filePassword, id }) {
    if (!isLocalVaultSupported() || !id) return false;
    const rawMeta = await withDb((db) => readRawDeviceMeta(db));
    if (!rawMeta) return false;
    const manifest = await readDecryptedManifest(filePassword);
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
        const wrappedManifestCipher = await wrapLocalBlob(db, manifestCipher);
        const storedMeta = await wrapMetaBlobs(db, nextMeta);
        const tx = db.transaction([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite");
        const done = txDone(tx);
        if (removedLocalKey) {
            tx.objectStore(STORE_ENTRIES).delete(removedLocalKey);
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return true;
}

export async function cacheUpdatedSettings({
    filePassword,
    settingsCipher,
    settingsJson,
    totpEnabled,
}) {
    if (!isLocalVaultSupported()) return null;
    const meta = await getTrustedDeviceMeta();
    if (!meta) return null;

    const now = Date.now();
    const ttlDays = resolveTtlDays(settingsJson);
    const maxFileMb =
        settingsJson !== undefined ? resolveMaxOfflineFileMb(settingsJson) : meta.maxFileMb;
    const deviceEpoch =
        typeof settingsJson?.device_epoch === "number"
            ? settingsJson.device_epoch
            : meta.deviceEpoch;
    const resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, meta.totpEnabledHint);

    let manifestCipher = null;
    if (filePassword) {
        const manifest = await readDecryptedManifest(filePassword);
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
        settingsCipher: settingsCipher !== undefined ? settingsCipher : meta.settingsCipher,
        ttlDays,
        maxFileMb,
        deviceEpoch,
        totpEnabledHint: resolvedTotp,
        lastSyncAt: now,
        updatedAt: now,
    });

    await withDb(async (db) => {
        const wrappedManifestCipher = manifestCipher
            ? await wrapLocalBlob(db, manifestCipher)
            : null;
        const storedMeta = await wrapMetaBlobs(db, nextMeta);
        const stores = wrappedManifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
        const tx = db.transaction(stores, "readwrite");
        const done = txDone(tx);
        if (wrappedManifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        }
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return nextMeta;
}

export async function cacheUpdatedConfig({
    filePassword,
    configCipher,
    settingsCipher,
    settingsJson,
    totpEnabled,
}) {
    if (!isLocalVaultSupported()) return null;
    const meta = await getTrustedDeviceMeta();
    if (!meta) return null;

    const now = Date.now();
    const ttlDays =
        settingsJson !== undefined ? resolveTtlDays(settingsJson) : meta.ttlDays;
    const maxFileMb =
        settingsJson !== undefined ? resolveMaxOfflineFileMb(settingsJson) : meta.maxFileMb;
    const deviceEpoch =
        typeof settingsJson?.device_epoch === "number"
            ? settingsJson.device_epoch
            : meta.deviceEpoch;
    const resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, meta.totpEnabledHint);

    let manifestCipher = null;
    if (filePassword) {
        const manifest = await readDecryptedManifest(filePassword);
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
        configCipher: configCipher !== undefined ? configCipher : meta.configCipher,
        settingsCipher: settingsCipher !== undefined ? settingsCipher : meta.settingsCipher,
        ttlDays,
        maxFileMb,
        deviceEpoch,
        totpEnabledHint: resolvedTotp,
        lastSyncAt: now,
        updatedAt: now,
    });

    await withDb(async (db) => {
        const wrappedManifestCipher = manifestCipher
            ? await wrapLocalBlob(db, manifestCipher)
            : null;
        const storedMeta = await wrapMetaBlobs(db, nextMeta);
        const stores = wrappedManifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
        const tx = db.transaction(stores, "readwrite");
        const done = txDone(tx);
        if (wrappedManifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: wrappedManifestCipher }, PRIMARY_KEY);
        }
        tx.objectStore(STORE_META).put(storedMeta, PRIMARY_KEY);
        await done;
    });

    return nextMeta;
}
