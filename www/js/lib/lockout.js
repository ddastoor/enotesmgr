// Brute-Force Lockout, Local Override Key, and Panic/Duress core engine for eNotesMgr (Wave 5).
// Pure ESM, zero DOM dependencies, zero external dependencies, compatible with
// modern browsers and Node 22.
//
// Security invariants:
// - Local Override Key files (.key) and encrypted override.json verifiers NEVER
//   contain file_password, Master Password, or vault decryption keys.
// - Duress verifiers prove a candidate matches the user's Panic/Duress password
//   without storing the password in plaintext.
// - Random key generation strictly requires globalThis.crypto.getRandomValues
//   (never falls back to Math.random).

export const DEFAULT_MAX_FAILED_ATTEMPTS = 5;
export const VALID_LOCKOUT_THRESHOLDS = Object.freeze([3, 5, 10]);
export const MAX_INTRUSION_EVENTS = 20;
export const LOCKOUT_FILE_NAME = "lockout.json";
export const OVERRIDE_FILE_NAME = "override.json";
export const COOLDOWN_SCHEDULE_MS = Object.freeze([0, 0, 2000, 5000, 15000, 30000]);

const LOCKOUT_DRIVE_SCHEMA = "enotesmgr-lockout-v1";
const OVERRIDE_VERIFIER_PURPOSE = "enotesmgr-lockout-override";
const DURESS_VERIFIER_PURPOSE = "enotesmgr-duress-wipe";
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const OVERRIDE_KEY_RE = /^[A-Z2-7]{32}$/;

function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function encodeBase32(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0) return "";
    let bits = 0;
    let value = 0;
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
        value = (value << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
            out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
            value &= (1 << bits) - 1;
        }
    }
    if (bits > 0) {
        out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return out;
}

function formatOverrideKey(normalized32) {
    return normalized32.match(/.{1,4}/g).join("-");
}

function toTimestampMs(value) {
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
        return value;
    }
    if (typeof value === "string" && value.trim().length > 0) {
        const parsed = Date.parse(value);
        if (Number.isFinite(parsed)) {
            return parsed;
        }
    }
    return null;
}

function normalizeLockedAt(value) {
    if (value === null || value === undefined) return null;
    if (typeof value === "string" && value.trim().length > 0) {
        const parsed = Date.parse(value);
        if (Number.isFinite(parsed)) {
            return value.trim();
        }
        return null;
    }
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
        return value;
    }
    return null;
}

function normalizeIntrusionEvent(raw) {
    if (!isPlainObject(raw)) return null;
    if (typeof raw.at !== "string" || raw.at.trim().length === 0) return null;
    const ts = Date.parse(raw.at);
    if (!Number.isFinite(ts)) return null;
    const source =
        typeof raw.source === "string" && raw.source.trim().length > 0
            ? raw.source.trim()
            : "online";
    const deviceHint =
        typeof raw.deviceHint === "string" && raw.deviceHint.trim().length > 0
            ? raw.deviceHint.trim()
            : "";
    return {
        at: raw.at.trim(),
        source,
        ...(deviceHint ? { deviceHint } : {}),
    };
}

function dedupeAndSortEvents(events) {
    const seen = new Set();
    const clean = [];
    for (const ev of events) {
        const norm = normalizeIntrusionEvent(ev);
        if (!norm) continue;
        const key = `${norm.at}\u0000${norm.source}\u0000${norm.deviceHint || ""}`;
        if (seen.has(key)) continue;
        seen.add(key);
        clean.push(norm);
    }
    clean.sort((a, b) => {
        const diff = Date.parse(a.at) - Date.parse(b.at);
        if (diff !== 0) return diff;
        if (a.at !== b.at) return a.at.localeCompare(b.at);
        if (a.source !== b.source) return a.source.localeCompare(b.source);
        return (a.deviceHint || "").localeCompare(b.deviceHint || "");
    });
    if (clean.length > MAX_INTRUSION_EVENTS) {
        return clean.slice(-MAX_INTRUSION_EVENTS);
    }
    return clean;
}

function pickEarliestLockedAt(a, b) {
    const normA = normalizeLockedAt(a);
    const normB = normalizeLockedAt(b);
    if (normA === null) return normB;
    if (normB === null) return normA;
    const msA = toTimestampMs(normA);
    const msB = toTimestampMs(normB);
    if (msA === null) return normB;
    if (msB === null) return normA;
    return msA <= msB ? normA : normB;
}

export function resolveMaxFailedAttempts(settingsJson) {
    if (!isPlainObject(settingsJson)) {
        return DEFAULT_MAX_FAILED_ATTEMPTS;
    }
    const raw =
        settingsJson.max_failed_attempts !== undefined
            ? settingsJson.max_failed_attempts
            : settingsJson.maxFailedAttempts;
    if (
        typeof raw === "number" &&
        Number.isInteger(raw) &&
        VALID_LOCKOUT_THRESHOLDS.includes(raw)
    ) {
        return raw;
    }
    return DEFAULT_MAX_FAILED_ATTEMPTS;
}

export function computeCooldownMs(failedAttempts) {
    if (
        typeof failedAttempts !== "number" ||
        !Number.isFinite(failedAttempts) ||
        failedAttempts <= 0
    ) {
        return 0;
    }
    const idx = Math.min(Math.floor(failedAttempts) - 1, COOLDOWN_SCHEDULE_MS.length - 1);
    return COOLDOWN_SCHEDULE_MS[idx];
}

export function getRemainingCooldownMs(lockoutRecord, nowMs = Date.now()) {
    const until =
        lockoutRecord &&
        typeof lockoutRecord.cooldownUntil === "number" &&
        Number.isFinite(lockoutRecord.cooldownUntil)
            ? lockoutRecord.cooldownUntil
            : 0;
    const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    return Math.max(0, until - now);
}

export function formatCooldown(ms) {
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) {
        return "0s";
    }
    const totalSeconds = Math.ceil(ms / 1000);
    if (totalSeconds < 60) {
        return `${totalSeconds}s`;
    }
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;
    return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
}

export function createEmptyLockoutRecord() {
    return {
        schemaVersion: 1,
        failedAttempts: 0,
        locked: false,
        lockedAt: null,
        cooldownUntil: 0,
        failedEvents: [],
        updatedAt: 0,
    };
}

export function normalizeLockoutRecord(raw) {
    if (!isPlainObject(raw)) {
        return createEmptyLockoutRecord();
    }
    const failedAttempts =
        Number.isInteger(raw.failedAttempts) && raw.failedAttempts >= 0
            ? raw.failedAttempts
            : 0;
    const locked = Boolean(raw.locked);
    const lockedAt = locked ? normalizeLockedAt(raw.lockedAt) : null;
    const cooldownUntil =
        typeof raw.cooldownUntil === "number" &&
        Number.isFinite(raw.cooldownUntil) &&
        raw.cooldownUntil >= 0
            ? raw.cooldownUntil
            : 0;
    const updatedAt =
        typeof raw.updatedAt === "number" &&
        Number.isFinite(raw.updatedAt) &&
        raw.updatedAt >= 0
            ? raw.updatedAt
            : 0;
    const failedEvents = Array.isArray(raw.failedEvents)
        ? raw.failedEvents
              .map(normalizeIntrusionEvent)
              .filter(Boolean)
              .slice(-MAX_INTRUSION_EVENTS)
        : [];
    return {
        schemaVersion: 1,
        failedAttempts,
        locked,
        lockedAt,
        cooldownUntil,
        failedEvents,
        updatedAt,
    };
}

export function applyFailedAttempt(
    record,
    {
        source = "online",
        threshold = DEFAULT_MAX_FAILED_ATTEMPTS,
        nowMs = Date.now(),
        deviceHint = "",
    } = {}
) {
    const base = normalizeLockoutRecord(record);
    const effectiveThreshold =
        typeof threshold === "number" && Number.isInteger(threshold) && threshold > 0
            ? threshold
            : DEFAULT_MAX_FAILED_ATTEMPTS;
    const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    const cleanSource =
        typeof source === "string" && source.trim().length > 0 ? source.trim() : "online";
    const trimmedHint =
        typeof deviceHint === "string" && deviceHint.trim().length > 0
            ? deviceHint.trim()
            : "";

    const nextAttempts = base.failedAttempts + 1;
    const cooldownMs = computeCooldownMs(nextAttempts);
    const cooldownUntil =
        cooldownMs > 0 ? Math.max(base.cooldownUntil, now + cooldownMs) : base.cooldownUntil;
    const thresholdReached = nextAttempts >= effectiveThreshold;
    const locked = Boolean(base.locked || thresholdReached);
    const lockedAt = locked ? base.lockedAt || new Date(now).toISOString() : null;

    const event = {
        at: new Date(now).toISOString(),
        source: cleanSource,
        ...(trimmedHint ? { deviceHint: trimmedHint } : {}),
    };
    const failedEvents = [...base.failedEvents, event].slice(-MAX_INTRUSION_EVENTS);

    const next = {
        schemaVersion: 1,
        failedAttempts: nextAttempts,
        locked,
        lockedAt,
        cooldownUntil,
        failedEvents,
        updatedAt: now,
    };

    return {
        record: next,
        thresholdReached,
        cooldownMs,
    };
}

export function mergeLockoutRecords(localRec, driveRec) {
    const local = normalizeLockoutRecord(localRec);
    const drive = normalizeLockoutRecord(driveRec);

    const failedAttempts = Math.max(local.failedAttempts, drive.failedAttempts);
    const locked = Boolean(local.locked || drive.locked);
    const lockedAt = locked ? pickEarliestLockedAt(local.lockedAt, drive.lockedAt) : null;
    const cooldownUntil = Math.max(local.cooldownUntil, drive.cooldownUntil);
    const updatedAt = Math.max(local.updatedAt, drive.updatedAt);
    const failedEvents = dedupeAndSortEvents([...local.failedEvents, ...drive.failedEvents]);

    return {
        schemaVersion: 1,
        failedAttempts,
        locked,
        lockedAt,
        cooldownUntil,
        failedEvents,
        updatedAt,
    };
}

export function serializeDriveLockout(record) {
    const norm = normalizeLockoutRecord(record);
    return JSON.stringify(
        {
            schema: LOCKOUT_DRIVE_SCHEMA,
            failedAttempts: norm.failedAttempts,
            locked: norm.locked,
            lockedAt: norm.lockedAt,
            cooldownUntil: norm.cooldownUntil,
            failedEvents: norm.failedEvents,
            updatedAt: norm.updatedAt,
        },
        null,
        2
    );
}

export function parseDriveLockout(jsonText) {
    if (typeof jsonText !== "string" || jsonText.trim().length === 0) {
        return null;
    }
    const cleanJson = jsonText.startsWith("\uFEFF") ? jsonText.slice(1) : jsonText;
    let raw;
    try {
        raw = JSON.parse(cleanJson);
    } catch (_) {
        return null;
    }
    if (!isPlainObject(raw)) return null;
    if (raw.schema !== LOCKOUT_DRIVE_SCHEMA) return null;
    if (!Number.isInteger(raw.failedAttempts) || raw.failedAttempts < 0) return null;
    if (typeof raw.locked !== "boolean") return null;
    if (
        raw.cooldownUntil !== undefined &&
        (typeof raw.cooldownUntil !== "number" ||
            !Number.isFinite(raw.cooldownUntil) ||
            raw.cooldownUntil < 0)
    ) {
        return null;
    }
    if (
        raw.updatedAt !== undefined &&
        (typeof raw.updatedAt !== "number" ||
            !Number.isFinite(raw.updatedAt) ||
            raw.updatedAt < 0)
    ) {
        return null;
    }
    if (raw.failedEvents !== undefined && !Array.isArray(raw.failedEvents)) {
        return null;
    }
    const lockedAt = raw.locked ? normalizeLockedAt(raw.lockedAt) : null;
    const failedEvents = Array.isArray(raw.failedEvents)
        ? dedupeAndSortEvents(raw.failedEvents)
        : [];
    return {
        schemaVersion: 1,
        failedAttempts: raw.failedAttempts,
        locked: raw.locked,
        lockedAt,
        cooldownUntil: raw.cooldownUntil ?? 0,
        failedEvents,
        updatedAt: raw.updatedAt ?? 0,
    };
}

// ---- Local Override Key (160-bit RFC 4648 Base32 + .key file) --------------

export function generateOverrideKey() {
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
        throw new Error(
            "No secure random number source (crypto.getRandomValues) available for override key generation"
        );
    }
    const bytes = new Uint8Array(20);
    try {
        c.getRandomValues(bytes);
        const encoded = encodeBase32(bytes);
        return formatOverrideKey(encoded);
    } finally {
        bytes.fill(0);
    }
}

export function normalizeOverrideKey(raw) {
    if (typeof raw !== "string") {
        throw new Error("Invalid override key: expected a string");
    }
    const cleaned = raw.replace(/[\s-]+/g, "").toUpperCase();
    if (!OVERRIDE_KEY_RE.test(cleaned)) {
        throw new Error("Invalid override key format: expected 32 Base32 characters (A-Z, 2-7)");
    }
    return cleaned;
}

export function buildOverrideKeyFileContent(overrideKey) {
    const normalized = normalizeOverrideKey(overrideKey);
    const formatted = formatOverrideKey(normalized);
    return [
        "# eNotesMgr Lockout Override Key",
        "# Store this file offline in a secure location. It authorizes lockout recovery only.",
        "# This file does not contain your Master Password or vault encryption key.",
        `KEY=${formatted}`,
        "",
    ].join("\n");
}

export function parseOverrideKeyFileContent(text) {
    if (typeof text !== "string" || text.trim().length === 0) {
        return null;
    }
    const clean = text.startsWith("\uFEFF") ? text.slice(1) : text;
    const lines = clean.split(/\r?\n/);

    // Prefer explicit KEY=<...> directive.
    for (const line of lines) {
        const match = /^\s*KEY\s*=\s*(.+?)\s*$/i.exec(line);
        if (match) {
            try {
                return formatOverrideKey(normalizeOverrideKey(match[1]));
            } catch (_) {
                return null;
            }
        }
    }

    // Fallback: allow a file containing only comment lines and a single raw key line.
    const nonCommentLines = lines
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith("#"));
    if (nonCommentLines.length === 1) {
        try {
            return formatOverrideKey(normalizeOverrideKey(nonCommentLines[0]));
        } catch (_) {
            return null;
        }
    }

    return null;
}

async function resolveEncryptFn(encryptFn) {
    if (typeof encryptFn === "function") {
        return encryptFn;
    }
    const cryptoMod = await import("../crypto/crypto.js");
    await cryptoMod.cryptoReady;
    return cryptoMod.encryptVerified;
}

async function resolveDecryptFn(decryptFn) {
    if (typeof decryptFn === "function") {
        return decryptFn;
    }
    const cryptoMod = await import("../crypto/crypto.js");
    await cryptoMod.cryptoReady;
    return cryptoMod.decryptData;
}

export async function createOverrideVerifier(overrideKey, { encryptFn } = {}) {
    const normalizedKey = normalizeOverrideKey(overrideKey);
    const encrypt = await resolveEncryptFn(encryptFn);
    const payload = JSON.stringify({
        v: 1,
        purpose: OVERRIDE_VERIFIER_PURPOSE,
        createdAt: new Date().toISOString(),
    });
    return await encrypt(payload, normalizedKey);
}

export async function verifyOverrideKey(verifierCipher, candidateRaw, { decryptFn } = {}) {
    if (typeof verifierCipher !== "string" || verifierCipher.trim().length === 0) {
        return false;
    }
    if (typeof candidateRaw !== "string" || candidateRaw.trim().length === 0) {
        return false;
    }

    let normalizedKey = null;
    try {
        normalizedKey = normalizeOverrideKey(candidateRaw);
    } catch (_) {
        const parsedFromFile = parseOverrideKeyFileContent(candidateRaw);
        if (parsedFromFile) {
            try {
                normalizedKey = normalizeOverrideKey(parsedFromFile);
            } catch (_) {
                normalizedKey = null;
            }
        }
    }
    if (!normalizedKey) {
        return false;
    }

    try {
        const decrypt = await resolveDecryptFn(decryptFn);
        const plain = await decrypt(verifierCipher, normalizedKey);
        if (typeof plain !== "string") return false;
        const parsed = JSON.parse(plain);
        return Boolean(
            isPlainObject(parsed) && parsed.purpose === OVERRIDE_VERIFIER_PURPOSE
        );
    } catch (_) {
        return false;
    }
}

// ---- Panic / Duress Password Verifier --------------------------------------

export async function createDuressVerifier(duressPassword, { encryptFn } = {}) {
    if (typeof duressPassword !== "string" || duressPassword.length === 0) {
        throw new Error("Duress password must be a non-empty string");
    }
    const encrypt = await resolveEncryptFn(encryptFn);
    const payload = JSON.stringify({
        v: 1,
        purpose: DURESS_VERIFIER_PURPOSE,
        createdAt: new Date().toISOString(),
    });
    return await encrypt(payload, duressPassword);
}

export async function verifyDuressPassword(duressCipher, candidate, { decryptFn } = {}) {
    if (typeof duressCipher !== "string" || duressCipher.trim().length === 0) {
        return false;
    }
    if (typeof candidate !== "string" || candidate.length === 0) {
        return false;
    }
    try {
        const decrypt = await resolveDecryptFn(decryptFn);
        const plain = await decrypt(duressCipher, candidate);
        if (typeof plain !== "string") return false;
        const parsed = JSON.parse(plain);
        return Boolean(
            isPlainObject(parsed) && parsed.purpose === DURESS_VERIFIER_PURPOSE
        );
    } catch (_) {
        return false;
    }
}
