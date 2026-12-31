// RFC 6238 / RFC 4226 TOTP (HMAC-SHA1 / SHA-256 / SHA-512) and RFC 4648 Base32 helpers.
// Pure ESM, zero external dependencies, compatible with modern browsers and Node 22.

export const DEFAULT_TOTP_PERIOD = 30;
export const DEFAULT_TOTP_DIGITS = 6;
export const DEFAULT_TOTP_ALGORITHM = "SHA1";

const ALGORITHM_MAP = new Map([
    ["SHA1", { canonical: "SHA1", webCrypto: "SHA-1" }],
    ["SHA-1", { canonical: "SHA1", webCrypto: "SHA-1" }],
    ["SHA256", { canonical: "SHA256", webCrypto: "SHA-256" }],
    ["SHA-256", { canonical: "SHA256", webCrypto: "SHA-256" }],
    ["SHA512", { canonical: "SHA512", webCrypto: "SHA-512" }],
    ["SHA-512", { canonical: "SHA512", webCrypto: "SHA-512" }],
]);

function resolveTotpAlgorithm(algorithm) {
    if (algorithm === undefined || algorithm === null || algorithm === "") {
        return ALGORITHM_MAP.get(DEFAULT_TOTP_ALGORITHM);
    }
    if (typeof algorithm !== "string") {
        throw new RangeError("Unsupported TOTP algorithm");
    }
    const entry = ALGORITHM_MAP.get(algorithm.trim().toUpperCase());
    if (!entry) {
        throw new RangeError(`Unsupported TOTP algorithm: ${algorithm}`);
    }
    return entry;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOOKUP = new Map(
    Array.from(BASE32_ALPHABET, (ch, idx) => [ch, idx])
);

function toUint8Array(bytes) {
    if (bytes instanceof Uint8Array) return bytes;
    if (ArrayBuffer.isView(bytes)) {
        return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    }
    if (bytes instanceof ArrayBuffer) {
        return new Uint8Array(bytes);
    }
    throw new TypeError("Expected Uint8Array, ArrayBufferView, or ArrayBuffer");
}

// Encode binary bytes to uppercase RFC 4648 Base32 without '=' padding.
export function base32Encode(bytes) {
    const data = toUint8Array(bytes);
    if (data.length === 0) return "";
    let bits = 0;
    let value = 0;
    let out = "";
    for (let i = 0; i < data.length; i++) {
        value = (value << 8) | data[i];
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

// Decode an RFC 4648 Base32 string into a Uint8Array.
// Strips whitespace and hyphens, normalizes to uppercase, tolerates trailing '='
// padding, and rejects empty input or invalid characters.
export function base32Decode(str) {
    if (typeof str !== "string") {
        throw new Error("Invalid Base32 input");
    }
    const cleaned = str.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
    if (cleaned.length === 0) {
        throw new Error("Empty Base32 input");
    }
    const rem = cleaned.length % 8;
    if (rem === 1 || rem === 3 || rem === 6) {
        throw new Error("Invalid Base32 input length");
    }
    const out = [];
    let bits = 0;
    let value = 0;
    for (let i = 0; i < cleaned.length; i++) {
        const ch = cleaned[i];
        const idx = BASE32_LOOKUP.get(ch);
        if (idx === undefined) {
            throw new Error(`Invalid Base32 character: ${ch}`);
        }
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
            value &= (1 << bits) - 1;
        }
    }
    if (out.length === 0) {
        throw new Error("Invalid Base32 input length");
    }
    return new Uint8Array(out);
}

// Generate a cryptographically random Base32 TOTP secret (default 20 bytes = 160 bits).
// Refuses to run without globalThis.crypto.getRandomValues (never falls back to Math.random).
export function generateTotpSecret(byteLen = 20) {
    if (!Number.isInteger(byteLen) || byteLen <= 0) {
        throw new RangeError("byteLen must be a positive integer");
    }
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
        throw new Error("No secure random number source (crypto.getRandomValues) available");
    }
    const bytes = new Uint8Array(byteLen);
    try {
        c.getRandomValues(bytes);
        return base32Encode(bytes);
    } finally {
        bytes.fill(0);
    }
}

// Format a Base32 secret into readable 4-character groups separated by spaces.
export function formatSecretForDisplay(secret) {
    if (typeof secret !== "string") return "";
    const cleaned = secret.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
    if (!cleaned) return "";
    const groups = [];
    for (let i = 0; i < cleaned.length; i += 4) {
        groups.push(cleaned.slice(i, i + 4));
    }
    return groups.join(" ");
}

// Build a standard Key URI (otpauth://totp/...) suitable for authenticator apps and QR codes.
export function buildOtpAuthUri({
    email,
    secret,
    issuer = "eNotesMgr",
    period = DEFAULT_TOTP_PERIOD,
    digits = DEFAULT_TOTP_DIGITS,
    algorithm = DEFAULT_TOTP_ALGORITHM,
}) {
    if (typeof secret !== "string" || !secret.trim()) {
        throw new Error("Missing TOTP secret");
    }
    const algo = resolveTotpAlgorithm(algorithm);
    // Validate the secret is well-formed Base32 and normalize to unpadded uppercase.
    const cleanSecret = secret.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
    const decoded = base32Decode(cleanSecret);
    decoded.fill(0);

    const account = typeof email === "string" ? email.trim() : "";
    const iss = typeof issuer === "string" && issuer.trim() ? issuer.trim() : "eNotesMgr";
    const label = account
        ? `${encodeURIComponent(iss)}:${encodeURIComponent(account)}`
        : encodeURIComponent(iss);

    const params = [
        `secret=${encodeURIComponent(cleanSecret)}`,
        `issuer=${encodeURIComponent(iss)}`,
        `algorithm=${encodeURIComponent(algo.canonical)}`,
        `digits=${encodeURIComponent(String(digits))}`,
        `period=${encodeURIComponent(String(period))}`,
    ].join("&");

    return `otpauth://totp/${label}?${params}`;
}

// Parse an otpauth://totp/<label>?secret=... URI safely.
// Strictly rejects non-totp URIs, invalid Base32 secrets, control characters,
// or unsupported algorithms. Clamps digits to [6, 8] and period to [15, 120].
export function parseOtpAuthUri(rawUri) {
    if (typeof rawUri !== "string") return null;
    if (/[\u0000-\u001f\u007f]/.test(rawUri)) return null;
    const trimmed = rawUri.trim();
    if (!trimmed) return null;

    let url;
    try {
        url = new URL(trimmed);
    } catch {
        return null;
    }

    if (url.protocol !== "otpauth:") return null;
    if (url.username || url.password || url.port) return null;
    if (url.host.toLowerCase() !== "totp") return null;

    const rawSecret = url.searchParams.get("secret");
    if (typeof rawSecret !== "string" || !rawSecret.trim()) return null;
    const cleanSecret = rawSecret.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
    try {
        const decoded = base32Decode(cleanSecret);
        decoded.fill(0);
    } catch {
        return null;
    }

    const rawAlgo = url.searchParams.get("algorithm");
    let algorithm = DEFAULT_TOTP_ALGORITHM;
    if (rawAlgo !== null && rawAlgo.trim() !== "") {
        const algoEntry = ALGORITHM_MAP.get(rawAlgo.trim().toUpperCase());
        if (!algoEntry) return null;
        algorithm = algoEntry.canonical;
    }

    const rawDigits = url.searchParams.get("digits");
    let digits = DEFAULT_TOTP_DIGITS;
    if (rawDigits !== null && rawDigits.trim() !== "") {
        const parsedDigits = Number.parseInt(rawDigits.trim(), 10);
        if (Number.isFinite(parsedDigits)) {
            digits = Math.min(8, Math.max(6, parsedDigits));
        }
    }

    const rawPeriod = url.searchParams.get("period");
    let period = DEFAULT_TOTP_PERIOD;
    if (rawPeriod !== null && rawPeriod.trim() !== "") {
        const parsedPeriod = Number.parseInt(rawPeriod.trim(), 10);
        if (Number.isFinite(parsedPeriod)) {
            period = Math.min(120, Math.max(15, parsedPeriod));
        }
    }

    let decodedPath;
    try {
        decodedPath = decodeURIComponent(url.pathname.replace(/^\/+/, "")).trim();
    } catch {
        return null;
    }

    const paramIssuer = (url.searchParams.get("issuer") || "").trim();
    let issuer = paramIssuer;
    let label = decodedPath;

    const colonIdx = decodedPath.indexOf(":");
    if (colonIdx >= 0) {
        const pathIssuer = decodedPath.slice(0, colonIdx).trim();
        const account = decodedPath.slice(colonIdx + 1).trim();
        if (!issuer && pathIssuer) issuer = pathIssuer;
        label = account || pathIssuer;
    }

    return {
        label,
        issuer,
        secret: cleanSecret,
        digits,
        period,
        algorithm,
    };
}

// Constant-time string comparison (never short-circuits on length or character mismatch).
export function constantTimeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string") {
        return false;
    }
    const lenA = a.length;
    const lenB = b.length;
    const maxLen = Math.max(lenA, lenB);
    let diff = lenA ^ lenB;
    for (let i = 0; i < maxLen; i++) {
        const ca = i < lenA ? a.charCodeAt(i) : 0;
        const cb = i < lenB ? b.charCodeAt(i) : 0;
        diff |= ca ^ cb;
    }
    return diff === 0;
}

async function computeTotpFromKey(hmacKey, timeMs, period, digits) {
    const step = Math.floor(timeMs / 1000 / period);
    if (!Number.isFinite(step) || step < 0) {
        throw new RangeError("Invalid timestamp for TOTP");
    }
    const counterBuf = new ArrayBuffer(8);
    new DataView(counterBuf).setBigUint64(0, BigInt(step), false);

    const sig = await globalThis.crypto.subtle.sign("HMAC", hmacKey, counterBuf);
    const mac = new Uint8Array(sig);
    try {
        const offset = mac[mac.length - 1] & 0x0f;
        const binary =
            ((mac[offset] & 0x7f) << 24) |
            ((mac[offset + 1] & 0xff) << 16) |
            ((mac[offset + 2] & 0xff) << 8) |
            (mac[offset + 3] & 0xff);
        const mod = 10 ** digits;
        const otp = (binary >>> 0) % mod;
        return String(otp).padStart(digits, "0");
    } finally {
        mac.fill(0);
    }
}

async function importHmacKey(secret, algorithm = DEFAULT_TOTP_ALGORITHM) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) {
        throw new Error("Web Crypto SubtleCrypto API is unavailable");
    }
    const { webCrypto } = resolveTotpAlgorithm(algorithm);
    const owned = !(secret instanceof Uint8Array);
    const keyBytes = owned ? base32Decode(secret) : secret;
    try {
        return await subtle.importKey(
            "raw",
            keyBytes,
            { name: "HMAC", hash: webCrypto },
            false,
            ["sign"]
        );
    } finally {
        if (owned) keyBytes.fill(0);
    }
}

function assertTotpParams(period, digits) {
    if (typeof period !== "number" || !Number.isFinite(period) || period <= 0) {
        throw new RangeError("TOTP period must be a positive number");
    }
    if (!Number.isInteger(digits) || digits < 1 || digits > 10) {
        throw new RangeError("TOTP digits must be an integer between 1 and 10");
    }
}

// Compute the RFC 6238 / RFC 4226 TOTP code for the given secret and timestamp (ms).
// Supports both legacy positional computeTotp(secret, timeMs, { period, digits, algorithm })
// and options-object computeTotp(secret, { timestampMs, period, digits, algorithm }).
export async function computeTotp(
    secret,
    timeMsOrOptions = Date.now(),
    maybeOptions = {}
) {
    let timeMs;
    let opts;
    if (timeMsOrOptions !== null && typeof timeMsOrOptions === "object") {
        opts = timeMsOrOptions;
        if (opts.timestampMs !== undefined) {
            timeMs = opts.timestampMs;
        } else if (opts.timeMs !== undefined) {
            timeMs = opts.timeMs;
        } else {
            timeMs = Date.now();
        }
    } else {
        timeMs = timeMsOrOptions === undefined ? Date.now() : timeMsOrOptions;
        opts = maybeOptions && typeof maybeOptions === "object" ? maybeOptions : {};
    }

    const {
        period = DEFAULT_TOTP_PERIOD,
        digits = DEFAULT_TOTP_DIGITS,
        algorithm = DEFAULT_TOTP_ALGORITHM,
    } = opts;

    assertTotpParams(period, digits);
    const hmacKey = await importHmacKey(secret, algorithm);
    return computeTotpFromKey(hmacKey, timeMs, period, digits);
}

// Verify a user-supplied TOTP code across offsets [-window, +window] using
// constantTimeEqual without short-circuiting early.
export async function verifyTotp(
    secret,
    code,
    {
        timeMs,
        timestampMs,
        window = 1,
        period = DEFAULT_TOTP_PERIOD,
        digits = DEFAULT_TOTP_DIGITS,
        algorithm = DEFAULT_TOTP_ALGORITHM,
    } = {}
) {
    const resolvedTimeMs = timestampMs !== undefined
        ? timestampMs
        : (timeMs !== undefined ? timeMs : Date.now());
    assertTotpParams(period, digits);
    resolveTotpAlgorithm(algorithm);
    if (!Number.isInteger(window) || window < 0) {
        throw new RangeError("TOTP window must be a non-negative integer");
    }
    if (typeof code !== "string") return false;
    const normalized = code.replace(/\s+/g, "");
    if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
        return false;
    }

    const hmacKey = await importHmacKey(secret, algorithm);
    const stepMs = period * 1000;
    let matched = false;
    for (let offset = -window; offset <= window; offset++) {
        const candidateTimeMs = resolvedTimeMs + offset * stepMs;
        if (candidateTimeMs < 0) continue;
        const expected = await computeTotpFromKey(hmacKey, candidateTimeMs, period, digits);
        if (constantTimeEqual(expected, normalized)) {
            matched = true;
        }
    }
    return matched;
}
