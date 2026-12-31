// Local password strength/reuse audit and privacy-preserving HIBP k-anonymity
// breach check for eNotesMgr. Pure ESM, zero external dependencies, zero
// DOM sinks, compatible with modern browsers and Node 22.

import { htmlToDiffLines } from "./diff.js";
import { isSensitiveContent } from "./sensitiveNote.js";
import { isPreviousPasswordLabel } from "./smartNote.js";

const SECRET_LABEL_RE = /\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|api\s*key|token)\b/i;
const EXCLUDED_LABEL_RE = /\b(?:totp|2fa|otp|authenticator|recovery|backup|hint|question|policy|expiry|expires|expiration|manager|reset|url|website|link)\b/i;
const PIN_LABEL_RE = /\bpin\b/i;
const PASSCODE_LABEL_RE = /\bpasscode\b/i;
const URL_VALUE_RE = /^(?:https?|ftp|mailto|tel|upi|otpauth):\/\//i;
const SCHEME_VALUE_RE = /^(?:mailto|tel|upi):/i;
const BULLET_MASK_RE = /^[•●▪◦·]+$/;
const INLINE_MASK_RE = /\|\|([^\r\n|]{2,}?)\|\|/g;
const HIBP_SUFFIX_RE = /^[0-9A-F]{35}$/;

const COMMON_WEAK_TOKENS = [
    "password", "passw0rd", "p@ssword", "p@ssw0rd",
    "123456", "1234567", "12345678", "123456789", "12345",
    "qwerty", "qwertyuiop", "asdfgh", "zxcvbn",
    "admin", "letmein", "welcome", "changeme", "iloveyou",
    "monkey", "dragon", "football", "baseball", "abc123",
    "111111", "000000", "654321", "default", "secret",
    "guest", "test123", "master", "trustno1",
];

const COMMON_WEAK_PINS = new Set([
    "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
    "1234", "4321", "1212", "1122", "1313", "1004", "1010", "2000", "2001", "2580",
    "0852", "6969", "000000", "111111", "123456", "654321", "123123", "112233",
]);

const SEQUENCES = [
    "01234567890",
    "09876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
];

const utf8Encoder = new TextEncoder();

function isIgnoredCandidateValue(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (trimmed.length < 2) return true;
    if (URL_VALUE_RE.test(trimmed) || SCHEME_VALUE_RE.test(trimmed)) return true;
    if (BULLET_MASK_RE.test(trimmed)) return true;
    return false;
}

function splitKeyValue(line) {
    const trimmed = line.trim();
    if (!trimmed) return null;
    if (URL_VALUE_RE.test(trimmed) || SCHEME_VALUE_RE.test(trimmed)) return null;
    const m = /^([^:=\n]{1,48}?)\s*([:=])\s*(.+)$/.exec(trimmed);
    if (!m) return null;
    const label = m[1].trim();
    const sep = m[2];
    const value = m[3].trim();
    if (sep === ":" && value.startsWith("//")) return null;
    if (sep === ":" && /^\d{1,2}$/.test(label) && /^\d{2}/.test(value)) return null;
    if (!label || !value) return null;
    return { label, value };
}

function isPinLabel(label, value) {
    if (PIN_LABEL_RE.test(label)) return true;
    if (PASSCODE_LABEL_RE.test(label) && /^\d+$/.test(value)) return true;
    return false;
}

/**
 * Extract candidate passwords, PINs, secrets, API keys, tokens, and inline
 * ||secret|| masked values from note text or HTML.
 * Ignores locked sensitive envelopes, data: uploads, empty/single-char values,
 * URLs, and bullet-mask placeholders.
 * @param {string} noteId
 * @param {string} noteName
 * @param {string} text
 * @returns {Array<{ noteId: string, noteName: string, label: string, value: string, isPin: boolean }>}
 */
export function extractCandidatePasswords(noteId, noteName, text) {
    if (typeof text !== "string" || text.length === 0) return [];
    if (isSensitiveContent(text)) return [];
    if (text.trimStart().startsWith("data:")) return [];

    const id = typeof noteId === "string" ? noteId : String(noteId ?? "");
    const name = typeof noteName === "string" ? noteName : String(noteName ?? "");
    const lines = htmlToDiffLines(text);
    const results = [];

    for (const line of lines) {
        if (!line) continue;
        let consumedMaskValue = null;

        // 1. Labeled secret lines (Password:, Pass:, Passcode:, PIN:, Secret:, API Key:, Token:).
        const kv = splitKeyValue(line);
        if (kv) {
            const cleanLabel = kv.label.replace(/^[-*•]\s+/, "");
            if (isPreviousPasswordLabel(kv.label) || isPreviousPasswordLabel(cleanLabel)) {
                continue;
            }
        }
        if (kv && SECRET_LABEL_RE.test(kv.label) && !EXCLUDED_LABEL_RE.test(kv.label)) {
            let val = kv.value;
            if (val.startsWith("||") && val.endsWith("||") && val.length > 4) {
                val = val.slice(2, -2).trim();
                consumedMaskValue = val;
            }
            if (!isIgnoredCandidateValue(val)) {
                results.push({
                    noteId: id,
                    noteName: name,
                    label: kv.label,
                    value: val,
                    isPin: isPinLabel(kv.label, val),
                });
            }
        }

        // 2. Inline ||secret|| masks.
        INLINE_MASK_RE.lastIndex = 0;
        let match;
        while ((match = INLINE_MASK_RE.exec(line)) !== null) {
            const val = match[1].trim();
            if (consumedMaskValue !== null && val === consumedMaskValue) {
                consumedMaskValue = null;
                continue;
            }
            if (isIgnoredCandidateValue(val)) continue;
            const inlineLabel = kv && kv.label ? kv.label : "Masked Secret";
            results.push({
                noteId: id,
                noteName: name,
                label: inlineLabel,
                value: val,
                isPin: kv ? isPinLabel(kv.label, val) : false,
            });
        }
    }

    return results;
}

function hasSequentialRun(lower, minRunLen) {
    if (lower.length < minRunLen) return false;
    for (const seq of SEQUENCES) {
        for (let i = 0; i <= seq.length - minRunLen; i++) {
            const sub = seq.slice(i, i + minRunLen);
            if (lower.includes(sub)) return true;
        }
    }
    return false;
}

/**
 * Score a password or PIN for common weaknesses:
 * - Short length (< 12 chars for passwords; < 6 chars for PINs)
 * - Low character variety
 * - Common weak patterns (123456, password, qwerty, admin, changeme, etc.)
 * - Repeated characters or predictable keyboard/numeric sequences
 * @param {string} pw
 * @param {{ isPin?: boolean }} [options]
 * @returns {{ weak: boolean, reasons: string[] }}
 */
export function scorePasswordWeakness(pw, { isPin = false } = {}) {
    const s = typeof pw === "string" ? pw : "";
    const reasons = [];

    if (!s) {
        return { weak: true, reasons: ["Password is empty"] };
    }

    const lower = s.toLowerCase();

    if (isPin) {
        if (s.length < 6) {
            reasons.push("PIN is shorter than 6 characters");
        }
        if (/^(.)\1+$/.test(s) || /(.)\1{3,}/.test(s)) {
            reasons.push("Contains repeated characters");
        }
        if (COMMON_WEAK_PINS.has(lower)) {
            reasons.push("Matches a common weak PIN");
        } else if (hasSequentialRun(lower, 4)) {
            reasons.push("Contains a predictable sequence");
        }
        return { weak: reasons.length > 0, reasons };
    }

    // 1. Length check.
    if (s.length < 12) {
        reasons.push("Shorter than 12 characters");
    }

    // 2. Character variety check.
    let classes = 0;
    if (/[a-z]/.test(s)) classes++;
    if (/[A-Z]/.test(s)) classes++;
    if (/[0-9]/.test(s)) classes++;
    if (/[^A-Za-z0-9]/.test(s)) classes++;

    if (classes <= 1 || (s.length < 16 && classes < 3)) {
        reasons.push("Low character variety");
    }

    // 3. Repeated characters or short repeating cycles.
    if (/^(.)\1+$/.test(s) || /(.)\1{3,}/.test(s) || /^(.{1,3})\1{2,}$/.test(lower)) {
        reasons.push("Contains repeated characters");
    }

    // 4. Common weak patterns.
    let matchedCommon = false;
    for (const token of COMMON_WEAK_TOKENS) {
        if (lower.includes(token)) {
            matchedCommon = true;
            break;
        }
    }
    if (matchedCommon) {
        reasons.push("Contains a common weak pattern");
    } else if (hasSequentialRun(lower, 5)) {
        reasons.push("Contains a predictable sequence");
    }

    return { weak: reasons.length > 0, reasons };
}

function bytesToHex(bytes, upper) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i].toString(16).padStart(2, "0");
    }
    return upper ? out.toUpperCase() : out;
}

async function digestHex(algorithm, str, upper) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle || typeof subtle.digest !== "function") {
        throw new Error("Web Crypto subtle.digest is unavailable");
    }
    const buf = await subtle.digest(algorithm, utf8Encoder.encode(String(str ?? "")));
    return bytesToHex(new Uint8Array(buf), upper);
}

/**
 * Compute uppercase 40-character SHA-1 hex digest via Web Crypto.
 * @param {string} str
 * @returns {Promise<string>}
 */
export function sha1HexUpper(str) {
    return digestHex("SHA-1", str, true);
}

/**
 * Compute lowercase 64-character SHA-256 hex digest via Web Crypto.
 * @param {string} str
 * @returns {Promise<string>}
 */
export function sha256Hex(str) {
    return digestHex("SHA-256", str, false);
}

/**
 * Run a 100% local password strength and reuse audit over decrypted notes.
 * Groups reused passwords by SHA-256 hash so plaintext secrets are never used
 * as map keys in report objects.
 * @param {Array<{ id: string, name: string, text: string }>} notes
 * @returns {Promise<{
 *   totalChecked: number,
 *   weak: Array<{ noteId: string, noteName: string, label: string, isPin: boolean, reasons: string[] }>,
 *   reusedGroups: Array<{ hash: string, count: number, entries: Array<{ noteId: string, noteName: string, label: string }> }>,
 *   candidates: Array<{ noteId: string, noteName: string, label: string, value: string, isPin: boolean }>
 * }>}
 */
export async function runLocalPasswordAudit(notes) {
    const noteList = Array.isArray(notes) ? notes : [];
    const candidates = [];
    const weak = [];
    const byHash = new Map();

    for (const note of noteList) {
        if (!note || typeof note.text !== "string") continue;
        const extracted = extractCandidatePasswords(note.id, note.name, note.text);
        for (const cand of extracted) {
            candidates.push(cand);

            const score = scorePasswordWeakness(cand.value, { isPin: cand.isPin });
            if (score.weak) {
                weak.push({
                    noteId: cand.noteId,
                    noteName: cand.noteName,
                    label: cand.label,
                    isPin: cand.isPin,
                    reasons: score.reasons,
                });
            }

            const hash = await sha256Hex(cand.value);
            let group = byHash.get(hash);
            if (!group) {
                group = [];
                byHash.set(hash, group);
            }
            group.push({
                noteId: cand.noteId,
                noteName: cand.noteName,
                label: cand.label,
            });
        }
    }

    const reusedGroups = [];
    for (const [hash, entries] of byHash.entries()) {
        if (entries.length >= 2) {
            reusedGroups.push({
                hash,
                count: entries.length,
                entries,
            });
        }
    }
    reusedGroups.sort((a, b) => b.count - a.count);

    return {
        totalChecked: candidates.length,
        weak,
        reusedGroups,
        candidates,
    };
}

/**
 * Parse a Have I Been Pwned /range/{prefix} response body ("SUFFIX:COUNT" lines)
 * into a Map<string, number> mapping uppercase 35-char SHA-1 suffixes to positive
 * breach counts. Zero-count padded lines returned by "Add-Padding: true" are
 * strictly ignored.
 * @param {string} bodyText
 * @returns {Map<string, number>}
 */
export function parseHibpRangeResponse(bodyText) {
    const map = new Map();
    if (typeof bodyText !== "string" || bodyText.length === 0) return map;

    const lines = bodyText.split(/\r?\n/);
    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        const sep = line.indexOf(":");
        if (sep <= 0) continue;
        const suffix = line.slice(0, sep).trim().toUpperCase();
        if (!HIBP_SUFFIX_RE.test(suffix)) continue;
        const count = Number.parseInt(line.slice(sep + 1).trim(), 10);
        if (!Number.isFinite(count) || count <= 0) continue;
        map.set(suffix, count);
    }

    return map;
}

/**
 * Check candidate passwords against Have I Been Pwned using strict k-anonymity:
 * - Computes SHA-1 locally in RAM
 * - Deduplicates unique 5-char hex prefixes
 * - Sends ONLY GET https://api.pwnedpasswords.com/range/{prefix} with
 *   header { "Add-Padding": "true" }
 * - Matches exact 35-char suffixes locally in RAM (never transmitting passwords
 *   or full hashes)
 * @param {Array<{ noteId: string, noteName: string, label: string, value: string }>} candidates
 * @param {{ fetchImpl?: typeof fetch, onProgress?: (info: { completed: number, total: number, prefix: string }) => void }} [options]
 * @returns {Promise<{
 *   breached: Array<{ noteId: string, noteName: string, label: string, count: number }>,
 *   prefixesQueried: number,
 *   checkedCount: number
 * }>}
 */
export async function runHibpBreachCheck(
    candidates,
    { fetchImpl = globalThis.fetch, onProgress } = {}
) {
    const list = Array.isArray(candidates) ? candidates : [];
    if (list.length === 0) {
        return { breached: [], prefixesQueried: 0, checkedCount: 0 };
    }

    if (typeof fetchImpl !== "function") {
        throw new Error("Fetch implementation is unavailable");
    }

    const hashedEntries = [];
    const prefixSet = new Set();

    for (const cand of list) {
        if (!cand || typeof cand.value !== "string" || cand.value.length === 0) continue;
        const sha1 = await sha1HexUpper(cand.value);
        const prefix = sha1.slice(0, 5);
        const suffix = sha1.slice(5);
        prefixSet.add(prefix);
        hashedEntries.push({
            noteId: cand.noteId,
            noteName: cand.noteName,
            label: cand.label,
            prefix,
            suffix,
        });
    }

    if (hashedEntries.length === 0) {
        return { breached: [], prefixesQueried: 0, checkedCount: 0 };
    }

    const uniquePrefixes = Array.from(prefixSet);
    const rangeByPrefix = new Map();

    for (let i = 0; i < uniquePrefixes.length; i++) {
        const prefix = uniquePrefixes[i];
        const url = `https://api.pwnedpasswords.com/range/${prefix}`;
        const response = await fetchImpl(url, {
            headers: { "Add-Padding": "true" },
        });
        if (!response || !response.ok) {
            const status = response ? response.status : "unknown";
            throw new Error(`HIBP range request failed with status ${status}`);
        }
        const bodyText = await response.text();
        rangeByPrefix.set(prefix, parseHibpRangeResponse(bodyText));

        if (typeof onProgress === "function") {
            onProgress({ completed: i + 1, total: uniquePrefixes.length, prefix });
        }
    }

    const breached = [];
    for (const entry of hashedEntries) {
        const suffixMap = rangeByPrefix.get(entry.prefix);
        const count = suffixMap ? suffixMap.get(entry.suffix) : 0;
        if (count && count > 0) {
            breached.push({
                noteId: entry.noteId,
                noteName: entry.noteName,
                label: entry.label,
                count,
            });
        }
    }

    breached.sort((a, b) => b.count - a.count);

    return {
        breached,
        prefixesQueried: uniquePrefixes.length,
        checkedCount: hashedEntries.length,
    };
}
