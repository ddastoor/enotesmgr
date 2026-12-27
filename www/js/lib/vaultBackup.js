// Full Encrypted Vault Backup & Restore library for eNotesMgr (Phase 3).
// Pure ESM, zero external dependencies, zero DOM dependencies, compatible with
// modern browsers and Node 22.
//
// Security invariant: .enotesmgr-backup.json files store ONLY the existing
// Google Drive ciphertext blobs verbatim (config.json, optional settings.json,
// active entries, and Trash entries). Plaintext note content, Master Password,
// and decrypted file_password are NEVER serialized into backup payloads.

export const BACKUP_SCHEMA_VERSION = "enotesmgr-backup-v1";

const FORBIDDEN_PROP_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const PLAINTEXT_PREFIX_RE = /^(?:\{|\[|<|"|data:|<<eNotesMgr-)/i;
const PLAINTEXT_MARKER_RE = /(?:<script\b|<\/[a-z]+>|"file_password"\s*:)/i;
const SAFE_YYYY_MM_DD_PAD = (n, width = 2) => String(n).padStart(width, "0");

function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertCiphertext(value, fieldName) {
    if (typeof value !== "string" || value.trim().length === 0) {
        throw new Error(`Invalid backup data: ${fieldName} must be a non-empty encrypted ciphertext string.`);
    }
    const trimmed = value.trim();
    if (PLAINTEXT_PREFIX_RE.test(trimmed) || PLAINTEXT_MARKER_RE.test(trimmed)) {
        throw new Error(
            `Security check failed: ${fieldName} appears to contain unencrypted plaintext instead of ciphertext.`
        );
    }
    return value;
}

function normalizeAppProperties(raw, contextLabel) {
    if (raw === undefined || raw === null) return undefined;
    if (!isPlainObject(raw)) {
        throw new Error(`Invalid backup data: ${contextLabel}.appProperties must be a plain object.`);
    }
    const clean = {};
    for (const [key, val] of Object.entries(raw)) {
        if (FORBIDDEN_PROP_KEYS.has(key)) continue;
        if (val === undefined || val === null) continue;
        if (typeof val !== "string") {
            throw new Error(
                `Invalid backup data: ${contextLabel}.appProperties["${key}"] must be a string.`
            );
        }
        clean[key] = val;
    }
    return clean;
}

function normalizeBackupItem(item, listName, index) {
    const label = `${listName}[${index}]`;
    if (!isPlainObject(item)) {
        throw new Error(`Invalid backup data: ${label} must be an object.`);
    }
    if (typeof item.name !== "string" || item.name.trim().length === 0 || item.name.includes("\0")) {
        throw new Error(`Invalid backup data: ${label}.name must be a non-empty string.`);
    }
    const cipher = assertCiphertext(item.cipher, `${label}.cipher`);

    // Strictly allowlist encrypted backup fields so plaintext properties can never leak.
    const normalized = {
        name: item.name,
        cipher,
    };

    const appProperties = normalizeAppProperties(item.appProperties, label);
    if (appProperties !== undefined) {
        normalized.appProperties = appProperties;
    }

    if (item.modifiedTime !== undefined && item.modifiedTime !== null && item.modifiedTime !== "") {
        if (typeof item.modifiedTime !== "string") {
            throw new Error(`Invalid backup data: ${label}.modifiedTime must be a string.`);
        }
        normalized.modifiedTime = item.modifiedTime;
    }

    return normalized;
}

function cloneEntry(entry) {
    const copy = {
        name: entry.name,
        cipher: entry.cipher,
    };
    if (entry.appProperties !== undefined) {
        copy.appProperties = { ...entry.appProperties };
    }
    if (entry.modifiedTime !== undefined) {
        copy.modifiedTime = entry.modifiedTime;
    }
    return copy;
}

/**
 * Build a cleanly formatted JSON backup string containing ONLY encrypted Drive
 * ciphertext blobs for config.json, optional settings.json, entries, and trash.
 *
 * @param {{
 *   accountEmailHint?: string,
 *   configCipher: string,
 *   settingsCipher?: string|null,
 *   entries?: Array<{ name: string, cipher: string, appProperties?: Record<string, string>, modifiedTime?: string }>,
 *   trash?: Array<{ name: string, cipher: string, appProperties?: Record<string, string>, modifiedTime?: string }>,
 *   exportedAt?: string|Date
 * }} params
 * @returns {string}
 */
export function buildEncryptedBackupPayload({
    accountEmailHint = "",
    configCipher,
    settingsCipher = null,
    entries = [],
    trash = [],
    exportedAt = new Date().toISOString(),
} = {}) {
    if (typeof accountEmailHint !== "string") {
        throw new Error("Invalid backup data: accountEmailHint must be a string.");
    }

    const normalizedConfigCipher = assertCiphertext(configCipher, "configCipher");

    let normalizedSettings = null;
    if (settingsCipher !== null && settingsCipher !== undefined && settingsCipher !== "") {
        normalizedSettings = {
            cipher: assertCiphertext(settingsCipher, "settingsCipher"),
        };
    }

    if (!Array.isArray(entries)) {
        throw new Error("Invalid backup data: entries must be an array.");
    }
    if (!Array.isArray(trash)) {
        throw new Error("Invalid backup data: trash must be an array.");
    }

    let exportedAtIso;
    if (exportedAt instanceof Date) {
        if (Number.isNaN(exportedAt.getTime())) {
            throw new Error("Invalid backup data: exportedAt is an invalid Date.");
        }
        exportedAtIso = exportedAt.toISOString();
    } else if (typeof exportedAt === "string" && exportedAt.trim().length > 0) {
        exportedAtIso = exportedAt.trim();
    } else {
        throw new Error("Invalid backup data: exportedAt must be a non-empty ISO timestamp string.");
    }

    const normalizedEntries = entries.map((item, idx) =>
        normalizeBackupItem(item, "entries", idx)
    );
    const normalizedTrash = trash.map((item, idx) =>
        normalizeBackupItem(item, "trash", idx)
    );

    const payload = {
        schema: BACKUP_SCHEMA_VERSION,
        exportedAt: exportedAtIso,
        accountEmailHint: accountEmailHint.trim(),
        counts: {
            entries: normalizedEntries.length,
            trash: normalizedTrash.length,
        },
        config: {
            cipher: normalizedConfigCipher,
        },
        settings: normalizedSettings,
        entries: normalizedEntries,
        trash: normalizedTrash,
    };

    return JSON.stringify(payload, null, 2);
}

/**
 * Safely parse and validate a .enotesmgr-backup.json payload string.
 * Rejects malformed, truncated, incompatible, or plaintext-contaminated files
 * with clear user-facing errors.
 *
 * @param {string} jsonText
 * @returns {{
 *   schema: string,
 *   exportedAt: string,
 *   accountEmailHint: string,
 *   counts: { entries: number, trash: number },
 *   config: { cipher: string },
 *   settings: { cipher: string } | null,
 *   entries: Array<{ name: string, cipher: string, appProperties?: Record<string, string>, modifiedTime?: string }>,
 *   trash: Array<{ name: string, cipher: string, appProperties?: Record<string, string>, modifiedTime?: string }>
 * }}
 */
export function parseEncryptedBackupPayload(jsonText) {
    if (typeof jsonText !== "string" || jsonText.trim().length === 0) {
        throw new Error("Backup file is empty or unreadable.");
    }

    const cleanJson = jsonText.startsWith("\uFEFF") ? jsonText.slice(1) : jsonText;
    let raw;
    try {
        raw = JSON.parse(cleanJson);
    } catch {
        throw new Error("Backup file is not valid JSON or is corrupted.");
    }

    if (!isPlainObject(raw)) {
        throw new Error("Invalid backup file: expected a JSON object at top level.");
    }

    if (typeof raw.schema !== "string" || raw.schema.trim().length === 0) {
        throw new Error("Invalid backup file: missing schema version.");
    }
    if (raw.schema !== BACKUP_SCHEMA_VERSION) {
        throw new Error(
            `Unsupported backup schema version "${raw.schema}". Expected "${BACKUP_SCHEMA_VERSION}".`
        );
    }

    if (!isPlainObject(raw.config)) {
        throw new Error("Invalid backup file: missing encrypted config section.");
    }
    const configCipher = assertCiphertext(raw.config.cipher, "config.cipher");

    let settings = null;
    if (raw.settings !== null && raw.settings !== undefined) {
        if (!isPlainObject(raw.settings)) {
            throw new Error("Invalid backup file: corrupted settings section.");
        }
        settings = {
            cipher: assertCiphertext(raw.settings.cipher, "settings.cipher"),
        };
    }

    if (!Array.isArray(raw.entries)) {
        throw new Error("Invalid backup file: missing or invalid entries list.");
    }
    if (!Array.isArray(raw.trash)) {
        throw new Error("Invalid backup file: missing or invalid trash list.");
    }

    const entries = raw.entries.map((item, idx) =>
        normalizeBackupItem(item, "entries", idx)
    );
    const trash = raw.trash.map((item, idx) =>
        normalizeBackupItem(item, "trash", idx)
    );

    if (raw.counts !== undefined && raw.counts !== null) {
        if (!isPlainObject(raw.counts)) {
            throw new Error("Invalid backup file: corrupted counts metadata.");
        }
        if (
            (raw.counts.entries !== undefined && raw.counts.entries !== entries.length) ||
            (raw.counts.trash !== undefined && raw.counts.trash !== trash.length)
        ) {
            throw new Error("Backup file appears truncated or corrupted (entry count mismatch).");
        }
    }

    let exportedAt = "";
    if (raw.exportedAt !== undefined && raw.exportedAt !== null) {
        if (typeof raw.exportedAt !== "string") {
            throw new Error("Invalid backup file: exportedAt must be a string.");
        }
        exportedAt = raw.exportedAt;
    }

    let accountEmailHint = "";
    if (raw.accountEmailHint !== undefined && raw.accountEmailHint !== null) {
        if (typeof raw.accountEmailHint !== "string") {
            throw new Error("Invalid backup file: accountEmailHint must be a string.");
        }
        accountEmailHint = raw.accountEmailHint;
    }

    return {
        schema: BACKUP_SCHEMA_VERSION,
        exportedAt,
        accountEmailHint,
        counts: {
            entries: entries.length,
            trash: trash.length,
        },
        config: {
            cipher: configCipher,
        },
        settings,
        entries,
        trash,
    };
}

async function resolveDecryptFn(decryptFn) {
    if (typeof decryptFn === "function") {
        return decryptFn;
    }
    const cryptoMod = await import("../crypto/crypto.js");
    await cryptoMod.cryptoReady;
    return cryptoMod.decryptData;
}

/**
 * Verify a Master Password against a parsed backup's encrypted config.json.
 * Defaults to decryptData from ../crypto/crypto.js (loaded lazily so pure
 * Node 22 consumers that pass decryptFn do not trigger browser WASM fetch).
 *
 * @param {{ config?: { cipher?: string } }} parsedBackup
 * @param {string} masterPassword
 * @param {{ decryptFn?: (cipher: string, password: string) => string|Promise<string> }} [options]
 * @returns {Promise<{ filePassword: string, configJson: Record<string, any> }>}
 */
export async function verifyBackupMasterPassword(
    parsedBackup,
    masterPassword,
    { decryptFn } = {}
) {
    if (!isPlainObject(parsedBackup) || !isPlainObject(parsedBackup.config)) {
        throw new Error("Invalid backup payload: missing encrypted config.");
    }
    const configCipher = assertCiphertext(parsedBackup.config.cipher, "config.cipher");

    if (typeof masterPassword !== "string" || masterPassword.length === 0) {
        throw new Error("Incorrect master password for this backup file");
    }

    const decrypt = await resolveDecryptFn(decryptFn);

    let decryptedText;
    try {
        decryptedText = await decrypt(configCipher, masterPassword);
    } catch {
        throw new Error("Incorrect master password for this backup file");
    }

    if (typeof decryptedText !== "string" || decryptedText.trim().length === 0) {
        throw new Error("Incorrect master password for this backup file");
    }

    let configJson;
    try {
        configJson = JSON.parse(decryptedText);
    } catch {
        throw new Error("Incorrect master password for this backup file");
    }

    if (
        !isPlainObject(configJson) ||
        typeof configJson.file_password !== "string" ||
        configJson.file_password.length === 0
    ) {
        throw new Error("Incorrect master password for this backup file");
    }

    return {
        filePassword: configJson.file_password,
        configJson,
    };
}

/**
 * Plan which backup entries should be created, overwritten, or skipped against
 * the current vault's existing entry names.
 *
 * - mode: "merge" (Merge Missing Only) skips entries whose names already exist.
 * - mode: "overwrite" (Overwrite Matching Names) queues matching names in
 *   toOverwrite and missing names in toCreate.
 *
 * @param {{
 *   parsedBackup: { entries: Array<{ name: string, cipher: string, appProperties?: Record<string, string>, modifiedTime?: string }> },
 *   existingEntryNames?: Iterable<string | { name: string }>,
 *   mode?: "merge" | "overwrite"
 * }} params
 * @returns {{
 *   toCreate: Array<object>,
 *   toOverwrite: Array<object>,
 *   skipped: Array<object>
 * }}
 */
export function planBackupRestore({
    parsedBackup,
    existingEntryNames = [],
    mode = "merge",
} = {}) {
    if (!isPlainObject(parsedBackup) || !Array.isArray(parsedBackup.entries)) {
        throw new Error("Invalid backup payload: missing entries list.");
    }
    if (mode !== "merge" && mode !== "overwrite") {
        throw new Error(`Unsupported restore mode "${mode}". Expected "merge" or "overwrite".`);
    }

    const existingSet = new Set();
    if (existingEntryNames !== null && existingEntryNames !== undefined) {
        for (const item of existingEntryNames) {
            if (typeof item === "string" && item.length > 0) {
                existingSet.add(item);
            } else if (isPlainObject(item) && typeof item.name === "string" && item.name.length > 0) {
                existingSet.add(item.name);
            }
        }
    }

    const toCreate = [];
    const toOverwrite = [];
    const skipped = [];
    const plannedByName = new Map();

    for (const rawEntry of parsedBackup.entries) {
        if (!isPlainObject(rawEntry) || typeof rawEntry.name !== "string") continue;
        const entry = cloneEntry(rawEntry);
        const alreadyExists = existingSet.has(entry.name);
        const prev = plannedByName.get(entry.name);

        if (prev) {
            // Avoid writing duplicate Drive files for duplicate names inside one backup.
            if (mode === "overwrite") {
                const targetList = prev.list;
                skipped.push(targetList[prev.index]);
                targetList[prev.index] = entry;
            } else {
                skipped.push(entry);
            }
            continue;
        }

        if (alreadyExists) {
            if (mode === "overwrite") {
                plannedByName.set(entry.name, { list: toOverwrite, index: toOverwrite.length });
                toOverwrite.push(entry);
            } else {
                skipped.push(entry);
            }
        } else {
            plannedByName.set(entry.name, { list: toCreate, index: toCreate.length });
            toCreate.push(entry);
        }
    }

    return { toCreate, toOverwrite, skipped };
}

/**
 * Build the canonical dated backup filename:
 * enotesmgr-backup-YYYY-MM-DD.enotesmgr-backup.json
 *
 * @param {Date|string|number} [date]
 * @returns {string}
 */
export function buildBackupFilename(date = new Date()) {
    const parsed = date instanceof Date ? date : new Date(date);
    const effective = Number.isNaN(parsed.getTime()) ? new Date() : parsed;
    const yyyy = SAFE_YYYY_MM_DD_PAD(effective.getUTCFullYear(), 4);
    const mm = SAFE_YYYY_MM_DD_PAD(effective.getUTCMonth() + 1, 2);
    const dd = SAFE_YYYY_MM_DD_PAD(effective.getUTCDate(), 2);
    return `enotesmgr-backup-${yyyy}-${mm}-${dd}.enotesmgr-backup.json`;
}
