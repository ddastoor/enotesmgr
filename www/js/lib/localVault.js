// Encrypted offline read-only local vault backed by IndexedDB.
// Security invariants:
// - device_meta["primary"] NEVER stores plaintext note names, note metadata, or OAuth tokens.
// - vault_manifest["primary"] holds only a single ciphertext blob encrypted with file_password
//   via encryptVerified(), containing note names, appProperties, sync metadata, and localKey UUIDs.
// - vault_entries[localKey] stores Drive base64 ciphertext verbatim; sensitive notes stay double-encrypted.

import { encryptVerified, decryptData } from "../crypto/crypto.js";

export const DB_NAME = "enotesmgr-vault";
export const DB_VERSION = 1;
export const MAX_OFFLINE_FILE_BYTES = 2 * 1024 * 1024;
export const DEFAULT_OFFLINE_TTL_DAYS = 30;
export const MAX_FAILED_MASTER_ATTEMPTS = 10;
export const MAX_FAILED_TOTP_ATTEMPTS = 5;

const STORE_META = "device_meta";
const STORE_MANIFEST = "vault_manifest";
const STORE_ENTRIES = "vault_entries";
const PRIMARY_KEY = "primary";
const MS_PER_DAY = 24 * 60 * 60 * 1000;

const utf8Encoder = new TextEncoder();

function utf8ByteLength(str) {
    return utf8Encoder.encode(str).byteLength;
}

function exceedsSizeLimit(sizeVal) {
    if (sizeVal === null || sizeVal === undefined || sizeVal === "") return false;
    const n = Number(sizeVal);
    return Number.isFinite(n) && n > MAX_OFFLINE_FILE_BYTES;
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

function buildDeviceMetaRecord({
    accountEmail,
    username,
    fullName,
    lastSyncAt,
    ttlDays,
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
    const rec = await runTx(STORE_META, "readonly", (tx) =>
        reqToPromise(tx.objectStore(STORE_META).get(PRIMARY_KEY))
    );
    return rec || null;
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
    await runTx([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite", (tx) => {
        tx.objectStore(STORE_META).clear();
        tx.objectStore(STORE_MANIFEST).clear();
        tx.objectStore(STORE_ENTRIES).clear();
    });
}

export async function recordFailedMasterAttempt() {
    const meta = await getTrustedDeviceMeta();
    if (!meta) return { attempts: 0, wiped: false };
    const attempts =
        (Number.isInteger(meta.failedMasterAttempts) ? meta.failedMasterAttempts : 0) + 1;
    if (attempts >= MAX_FAILED_MASTER_ATTEMPTS) {
        await forgetDevice();
        return { attempts, wiped: true };
    }
    const updated = buildDeviceMetaRecord({
        ...meta,
        failedMasterAttempts: attempts,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
    return { attempts, wiped: false };
}

export async function resetFailedMasterAttempts() {
    const meta = await getTrustedDeviceMeta();
    if (!meta || meta.failedMasterAttempts === 0) return;
    const updated = buildDeviceMetaRecord({
        ...meta,
        failedMasterAttempts: 0,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
}

export async function recordFailedTotpAttempt() {
    const meta = await getTrustedDeviceMeta();
    if (!meta) return { attempts: 0, lockedOut: false };
    const attempts =
        (Number.isInteger(meta.failedTotpAttempts) ? meta.failedTotpAttempts : 0) + 1;
    const updated = buildDeviceMetaRecord({
        ...meta,
        failedTotpAttempts: attempts,
        updatedAt: Date.now(),
    });
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(updated, PRIMARY_KEY);
    });
    return { attempts, lockedOut: attempts >= MAX_FAILED_TOTP_ATTEMPTS };
}

export async function resetFailedTotpAttempts() {
    const meta = await getTrustedDeviceMeta();
    if (!meta || meta.failedTotpAttempts === 0) return;
    const updated = buildDeviceMetaRecord({
        ...meta,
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
    totpEnabled,
    lastSyncAt,
}) {
    const now = Date.now();
    const existing = await getTrustedDeviceMeta();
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
    await runTx(STORE_META, "readwrite", (tx) => {
        tx.objectStore(STORE_META).put(record, PRIMARY_KEY);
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
    const rec = await runTx(STORE_MANIFEST, "readonly", (tx) =>
        reqToPromise(tx.objectStore(STORE_MANIFEST).get(PRIMARY_KEY))
    );
    if (!rec || typeof rec.cipher !== "string") return null;
    const plain = decryptData(rec.cipher, filePassword);
    return normalizeManifest(JSON.parse(plain));
}

export async function writeEncryptedManifest(manifest, filePassword) {
    const payload = normalizeManifest(manifest);
    const cipher = encryptVerified(JSON.stringify(payload), filePassword);
    await runTx(STORE_MANIFEST, "readwrite", (tx) => {
        tx.objectStore(STORE_MANIFEST).put({ cipher }, PRIMARY_KEY);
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
}) {
    const existingMeta = await getTrustedDeviceMeta();
    const switchedAccount = Boolean(
        existingMeta && existingMeta.accountEmail && accountEmail &&
        !sameEmail(existingMeta.accountEmail, accountEmail)
    );
    if (switchedAccount) {
        await forgetDevice();
    }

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

        if (exceedsSizeLimit(size)) {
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

        if (cipherBytes > MAX_OFFLINE_FILE_BYTES) {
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

    await runTx([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite", (tx) => {
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        for (const staleKey of keysToDelete) {
            entriesStore.delete(staleKey);
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(metaRecord, PRIMARY_KEY);
    });

    return { manifest, syncedCount, skippedLargeCount, removedCount };
}

export async function cacheUpsertedNote({ filePassword, entry, cipher }) {
    if (!isLocalVaultSupported() || !entry || !entry.id) return null;
    const meta = await getTrustedDeviceMeta();
    if (!meta) return null;

    let manifest = await readDecryptedManifest(filePassword);
    const now = Date.now();
    if (!manifest) {
        manifest = normalizeManifest({
            schemaVersion: 1,
            syncedAt: now,
            totpEnabled: Boolean(meta.totpEnabledHint),
            entries: [],
        });
    }

    const cipherBytes = typeof cipher === "string" ? utf8ByteLength(cipher) : 0;
    const explicitSize =
        entry.size !== undefined && entry.size !== null && entry.size !== "" && Number.isFinite(Number(entry.size))
            ? Number(entry.size)
            : null;
    const size = explicitSize ?? cipherBytes;
    const tooLarge = exceedsSizeLimit(explicitSize) || cipherBytes > MAX_OFFLINE_FILE_BYTES;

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
    const nextMeta = buildDeviceMetaRecord({ ...meta, lastSyncAt: now, updatedAt: now });

    await runTx([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite", (tx) => {
        const entriesStore = tx.objectStore(STORE_ENTRIES);
        if (tooLarge) {
            if (oldLocalKey) entriesStore.delete(oldLocalKey);
        } else {
            entriesStore.put({ localKey: newLocalKey, cipher });
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(nextMeta, PRIMARY_KEY);
    });

    return updatedEntry;
}

export async function cacheRenamedNote({ filePassword, id, name }) {
    if (!isLocalVaultSupported() || !id) return null;
    const meta = await getTrustedDeviceMeta();
    if (!meta) return null;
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
    const nextMeta = buildDeviceMetaRecord({ ...meta, lastSyncAt: now, updatedAt: now });

    await runTx([STORE_META, STORE_MANIFEST], "readwrite", (tx) => {
        tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(nextMeta, PRIMARY_KEY);
    });

    return updatedEntry;
}

export async function cacheDeletedNote({ filePassword, id }) {
    if (!isLocalVaultSupported() || !id) return false;
    const meta = await getTrustedDeviceMeta();
    if (!meta) return false;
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
    const nextMeta = buildDeviceMetaRecord({ ...meta, lastSyncAt: now, updatedAt: now });

    await runTx([STORE_META, STORE_MANIFEST, STORE_ENTRIES], "readwrite", (tx) => {
        if (removedLocalKey) {
            tx.objectStore(STORE_ENTRIES).delete(removedLocalKey);
        }
        tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        tx.objectStore(STORE_META).put(nextMeta, PRIMARY_KEY);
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
        totpEnabledHint: resolvedTotp,
        lastSyncAt: now,
        updatedAt: now,
    });

    const stores = manifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
    await runTx(stores, "readwrite", (tx) => {
        if (manifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        }
        tx.objectStore(STORE_META).put(nextMeta, PRIMARY_KEY);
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
        totpEnabledHint: resolvedTotp,
        lastSyncAt: now,
        updatedAt: now,
    });

    const stores = manifestCipher ? [STORE_META, STORE_MANIFEST] : [STORE_META];
    await runTx(stores, "readwrite", (tx) => {
        if (manifestCipher) {
            tx.objectStore(STORE_MANIFEST).put({ cipher: manifestCipher }, PRIMARY_KEY);
        }
        tx.objectStore(STORE_META).put(nextMeta, PRIMARY_KEY);
    });

    return nextMeta;
}
