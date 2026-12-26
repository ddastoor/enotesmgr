// RFC 6238 / RFC 4226 TOTP (HMAC-SHA1) and RFC 4648 Base32 helpers.
// Pure ESM, zero external dependencies, compatible with modern browsers and Node 22.

export const DEFAULT_TOTP_PERIOD = 30;
export const DEFAULT_TOTP_DIGITS = 6;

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
}) {
    if (typeof secret !== "string" || !secret.trim()) {
        throw new Error("Missing TOTP secret");
    }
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
        "algorithm=SHA1",
        `digits=${encodeURIComponent(String(digits))}`,
        `period=${encodeURIComponent(String(period))}`,
    ].join("&");

    return `otpauth://totp/${label}?${params}`;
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

async function importHmacSha1Key(secret) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) {
        throw new Error("Web Crypto SubtleCrypto API is unavailable");
    }
    const owned = !(secret instanceof Uint8Array);
    const keyBytes = owned ? base32Decode(secret) : secret;
    try {
        return await subtle.importKey(
            "raw",
            keyBytes,
            { name: "HMAC", hash: "SHA-1" },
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
export async function computeTotp(
    secret,
    timeMs = Date.now(),
    { period = DEFAULT_TOTP_PERIOD, digits = DEFAULT_TOTP_DIGITS } = {}
) {
    assertTotpParams(period, digits);
    const hmacKey = await importHmacSha1Key(secret);
    return computeTotpFromKey(hmacKey, timeMs, period, digits);
}

// Verify a user-supplied TOTP code across offsets [-window, +window] using
// constantTimeEqual without short-circuiting early.
export async function verifyTotp(
    secret,
    code,
    {
        timeMs = Date.now(),
        window = 1,
        period = DEFAULT_TOTP_PERIOD,
        digits = DEFAULT_TOTP_DIGITS,
    } = {}
) {
    assertTotpParams(period, digits);
    if (!Number.isInteger(window) || window < 0) {
        throw new RangeError("TOTP window must be a non-negative integer");
    }
    if (typeof code !== "string") return false;
    const normalized = code.replace(/\s+/g, "");
    if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
        return false;
    }

    const hmacKey = await importHmacSha1Key(secret);
    const stepMs = period * 1000;
    let matched = false;
    for (let offset = -window; offset <= window; offset++) {
        const candidateTimeMs = timeMs + offset * stepMs;
        if (candidateTimeMs < 0) continue;
        const expected = await computeTotpFromKey(hmacKey, candidateTimeMs, period, digits);
        if (constantTimeEqual(expected, normalized)) {
            matched = true;
        }
    }
    return matched;
}
