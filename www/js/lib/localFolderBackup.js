// Local Encrypted Folder Backup Reminder & File System Access helper (#9).
// Uses a dedicated tiny IndexedDB database ("enotesmgr-local-backup-meta")
// storing ONLY non-secret { handle, folderName, intervalDays, lastBackupAt }.
// ZERO vault secrets, passwords, ciphers, or plaintext notes are ever persisted here.

export const LOCAL_BACKUP_DB_NAME = "enotesmgr-local-backup-meta";
export const LOCAL_BACKUP_STORE_NAME = "config";
export const LOCAL_BACKUP_CONFIG_KEY = "default";
export const DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS = 30;
export const VALID_LOCAL_BACKUP_INTERVALS = Object.freeze([7, 14, 30, 90, 0]);

const MS_PER_DAY = 86_400_000;
let sessionFallbackHandle = null;

function defaultConfig() {
    return {
        handle: null,
        folderName: "",
        intervalDays: DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
        lastBackupAt: null,
    };
}

function normalizeConfig(raw) {
    if (!raw || typeof raw !== "object") return defaultConfig();
    const intervalRaw = Number(raw.intervalDays);
    const intervalDays =
        Number.isInteger(intervalRaw) && intervalRaw >= 0 && intervalRaw <= 3650
            ? intervalRaw
            : DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS;
    const lastBackupRaw = raw.lastBackupAt;
    const lastBackupAt =
        typeof lastBackupRaw === "number" && Number.isFinite(lastBackupRaw) && lastBackupRaw > 0
            ? Math.floor(lastBackupRaw)
            : null;
    const folderName =
        typeof raw.folderName === "string"
            ? raw.folderName.trim().slice(0, 128)
            : "";
    const handle = raw.handle && typeof raw.handle === "object" ? raw.handle : null;

    // Strictly allowlist non-secret fields only.
    return {
        handle,
        folderName,
        intervalDays,
        lastBackupAt,
    };
}

function openMetaDb(idb) {
    const factory = idb || (typeof indexedDB !== "undefined" ? indexedDB : null);
    if (!factory || typeof factory.open !== "function") {
        return Promise.resolve(null);
    }
    return new Promise((resolve, reject) => {
        const req = factory.open(LOCAL_BACKUP_DB_NAME, 1);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(LOCAL_BACKUP_STORE_NAME)) {
                db.createObjectStore(LOCAL_BACKUP_STORE_NAME);
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error("Failed to open local backup metadata store."));
    });
}

/**
 * Returns true if the File System Access API (`showDirectoryPicker`) is available.
 *
 * @param {Window | typeof globalThis} [win]
 * @returns {boolean}
 */
export function isFileSystemAccessSupported(win = globalThis) {
    return Boolean(win && typeof win.showDirectoryPicker === "function");
}

/**
 * Computes whether a local encrypted folder backup reminder is due.
 *
 * @param {{ intervalDays?: number, lastBackupAt?: number | null, nowMs?: number }} [params]
 * @returns {boolean}
 */
export function isLocalBackupReminderDue({
    intervalDays = DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
    lastBackupAt = null,
    nowMs = Date.now(),
} = {}) {
    const days = Number(intervalDays);
    if (!Number.isFinite(days) || days <= 0) return false;
    const now = Number(nowMs);
    if (!Number.isFinite(now)) return false;
    if (lastBackupAt === null || lastBackupAt === undefined) return true;
    const last = Number(lastBackupAt);
    if (!Number.isFinite(last) || last <= 0) return true;
    return now - last >= days * MS_PER_DAY;
}

/**
 * Loads non-secret local backup folder configuration from IndexedDB.
 *
 * @param {{ idb?: IDBFactory }} [options]
 * @returns {Promise<{ handle: any, folderName: string, intervalDays: number, lastBackupAt: number | null }>}
 */
export async function loadLocalBackupConfig({ idb } = {}) {
    let db = null;
    try {
        db = await openMetaDb(idb);
        if (!db) return defaultConfig();
        const record = await new Promise((resolve, reject) => {
            const tx = db.transaction(LOCAL_BACKUP_STORE_NAME, "readonly");
            const req = tx.objectStore(LOCAL_BACKUP_STORE_NAME).get(LOCAL_BACKUP_CONFIG_KEY);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        const normalized = normalizeConfig(record);
        if (!normalized.handle && normalized.folderName && sessionFallbackHandle) {
            normalized.handle = sessionFallbackHandle;
        }
        return normalized;
    } catch {
        return defaultConfig();
    } finally {
        if (db && typeof db.close === "function") {
            try { db.close(); } catch { /* ignore */ }
        }
    }
}

/**
 * Persists strictly allowlisted non-secret local backup folder metadata to IndexedDB.
 *
 * @param {{ handle?: any, folderName?: string, intervalDays?: number, lastBackupAt?: number | null }} cfg
 * @param {{ idb?: IDBFactory }} [options]
 * @returns {Promise<{ handle: any, folderName: string, intervalDays: number, lastBackupAt: number | null }>}
 */
export async function saveLocalBackupConfig(cfg, { idb } = {}) {
    const clean = normalizeConfig(cfg);
    sessionFallbackHandle = clean.handle || null;
    let db = null;
    try {
        db = await openMetaDb(idb);
        if (!db) return clean;
        const putRecord = (rec) =>
            new Promise((resolve, reject) => {
                const tx = db.transaction(LOCAL_BACKUP_STORE_NAME, "readwrite");
                try {
                    tx.objectStore(LOCAL_BACKUP_STORE_NAME).put(rec, LOCAL_BACKUP_CONFIG_KEY);
                } catch (syncErr) {
                    reject(syncErr);
                    return;
                }
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
                tx.onabort = () => reject(tx.error || new Error("Local backup config save aborted."));
            });
        try {
            await putRecord(clean);
        } catch (err) {
            if (err && err.name === "DataCloneError" && clean.handle) {
                await putRecord({ ...clean, handle: null });
            } else {
                throw err;
            }
        }
        return clean;
    } finally {
        if (db && typeof db.close === "function") {
            try { db.close(); } catch { /* ignore */ }
        }
    }
}

/**
 * Clears the stored local backup folder handle and metadata from IndexedDB.
 *
 * @param {{ idb?: IDBFactory }} [options]
 */
export async function clearLocalBackupConfig({ idb } = {}) {
    sessionFallbackHandle = null;
    let db = null;
    try {
        db = await openMetaDb(idb);
        if (!db) return;
        await new Promise((resolve, reject) => {
            const tx = db.transaction(LOCAL_BACKUP_STORE_NAME, "readwrite");
            tx.objectStore(LOCAL_BACKUP_STORE_NAME).delete(LOCAL_BACKUP_CONFIG_KEY);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
            tx.onabort = () => reject(tx.error || new Error("Local backup config clear aborted."));
        });
    } finally {
        if (db && typeof db.close === "function") {
            try { db.close(); } catch { /* ignore */ }
        }
    }
}

/**
 * Prompts the user to pick a local backup directory via the File System Access API.
 *
 * @param {Window | typeof globalThis} [win]
 * @returns {Promise<{ handle: FileSystemDirectoryHandle, folderName: string }>}
 */
export async function pickLocalBackupDirectory(win = globalThis) {
    if (!isFileSystemAccessSupported(win)) {
        throw new Error("Local folder backup requires a Chromium desktop browser supporting File System Access.");
    }
    const handle = await win.showDirectoryPicker({ mode: "readwrite" });
    if (!handle || typeof handle.getFileHandle !== "function") {
        throw new Error("Selected directory handle is invalid.");
    }
    const folderName =
        typeof handle.name === "string" && handle.name.trim()
            ? handle.name.trim().slice(0, 128)
            : "Selected Folder";
    return { handle, folderName };
}

/**
 * Writes an encrypted `.enotesmgr-backup.json` string directly to the chosen local folder.
 *
 * @param {FileSystemDirectoryHandle} dirHandle
 * @param {string} filename
 * @param {string} contentString
 * @returns {Promise<{ ok: boolean, filename: string, bytes: number }>}
 */
export async function writeEncryptedBackupToFolder(dirHandle, filename, contentString) {
    if (!dirHandle || typeof dirHandle.getFileHandle !== "function") {
        throw new Error("No valid local backup folder handle is configured.");
    }
    if (typeof filename !== "string" || !filename.trim()) {
        throw new Error("Backup filename is required.");
    }
    const cleanName = filename.trim();
    if (
        cleanName.includes("/") ||
        cleanName.includes("\\") ||
        cleanName.includes("..") ||
        cleanName.includes("\0")
    ) {
        throw new Error("Invalid backup filename.");
    }
    if (typeof contentString !== "string" || contentString.length === 0) {
        throw new Error("Backup content must be a non-empty encrypted payload.");
    }

    if (typeof dirHandle.queryPermission === "function") {
        let perm = await dirHandle.queryPermission({ mode: "readwrite" });
        if (perm !== "granted" && typeof dirHandle.requestPermission === "function") {
            perm = await dirHandle.requestPermission({ mode: "readwrite" });
        }
        if (perm !== "granted") {
            throw new Error("Folder write permission was not granted.");
        }
    }

    const fileHandle = await dirHandle.getFileHandle(cleanName, { create: true });
    const writable = await fileHandle.createWritable();
    try {
        await writable.write(contentString);
    } finally {
        await writable.close();
    }

    const bytes =
        typeof TextEncoder !== "undefined"
            ? new TextEncoder().encode(contentString).byteLength
            : contentString.length;

    return { ok: true, filename: cleanName, bytes };
}
