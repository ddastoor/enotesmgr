// Smart-note pure parsing, detection, validation, and safe tokenization helpers
// for eNotesMgr (Phase 3). Pure ESM, zero external dependencies, zero DOM
// dependencies, compatible with modern browsers and Node 22.

import {
    DEFAULT_TOTP_ALGORITHM,
    DEFAULT_TOTP_DIGITS,
    DEFAULT_TOTP_PERIOD,
    base32Decode,
    parseOtpAuthUri,
} from "./totp.js";
import { MAX_QR_UTF8_BYTES } from "./qr.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SAFE_URL_PROTOCOLS = new Set(["https:", "http:", "mailto:", "tel:", "upi:"]);
const UPI_VPA_RE = /^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$/;
const UPI_EXCLUDED_IMPLICIT_HANDLES = new Set(["localhost", "local", "localdomain"]);

const CARD_LABEL_RE = /\b(?:card|visa|master\s*card|amex|american\s+express|rupay|debit|credit|diners|discover|maestro)\b/i;
const PAN_CARD_EXCLUDE_RE = /\bpan(?:\s+card)?\b/i;
const PHONE_LABEL_RE = /\b(?:phone|mobile|cell|tel|telephone|helpline|hotline|fax|whatsapp|call|support\s*(?:phone|number|no\.?)|customer\s*care|toll\s*free)\b/i;
const CALL_ACTION_LABEL_RE = /\b(?:phone|helpline|hotline|mobile|cell|support|call|tel|telephone|contact|customer\s*care|toll\s*free)\b/i;
const MAPS_LABEL_RE = /^(?:(?:home|work|office|billing|shipping|mailing|street|delivery|registered|branch|hotel|meeting|event)\s+)?(?:address|location|venue)$/i;
const UPI_LABEL_RE = /^(?:upi(?:\s*(?:id|vpa|handle|address))?|vpa)$/i;
const NON_UPI_LABEL_RE = /^(?:ssh|host|server|command|cmd|email|e-mail|mail)$/i;

const WIFI_SSID_LABEL_RE = /^(?:ssid|wi-?fi(?:\s+(?:name|ssid|network))?|network(?:\s+name)?)$/i;
const WIFI_PASS_LABEL_RE = /^(?:password|pass(?:phrase|word)?|wi-?fi\s+(?:password|pass|key)|key|psk)$/i;
const WIFI_SEC_LABEL_RE = /^(?:security|encryption|auth(?:entication)?|type)$/i;
const WIFI_HIDDEN_LABEL_RE = /^(?:hidden(?:\s+network|\s+ssid)?)$/i;

const LOGIN_URL_LABEL_RE = /^(?:website|url|site|login(?:\s*url)?|portal|host(?:\s*\/\s*endpoint)?|endpoint|link|app(?:\s*url)?|web)$/i;
const LOGIN_PASSWORD_LABEL_RE = /^(?:(?:login|account|app|web|portal|master|user|site)\s+)?(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|api\s*key(?:\s*\/\s*token)?|token)$/i;
const LOGIN_USERNAME_LABEL_RE = /^(?:user(?:name|\s*id)?|login(?:\s*id)?|email(?:\s*address)?|account(?:\s*(?:id|name))?|handle|id)$/i;
const NON_PASSWORD_SECRET_LABEL_RE = /\b(?:2fa|totp|otp|authenticator|recovery|backup|card|visa|master\s*card|amex|rupay|debit|credit|cvv|pan|passport|ssn|aadhaar)\b/i;
const PREVIOUS_PASSWORD_LABEL_RE = /^\s*previous(?:\s+password)?(?:\s*\(\d{4}-\d{2}-\d{2}\))?\s*$/i;

/**
 * Return true when a key-value label represents an archived previous password
 * line (e.g. "Previous password", "Previous password (2026-12-28)",
 * "Previous (2025-01-01)", or bare "Previous").
 *
 * @param {string} label
 * @returns {boolean}
 */
export function isPreviousPasswordLabel(label) {
    if (typeof label !== "string") return false;
    return PREVIOUS_PASSWORD_LABEL_RE.test(label);
}

const UNSAFE_SCHEME_SPAN_RE = /(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem):[^\s]+/gi;
const WIKI_LINK_RE = /(?<!\[)\[\[([^\[\]\r\n]{1,120})\]\](?!\])/g;
const OTPAUTH_INLINE_RE = /(?<![A-Za-z0-9])otpauth:\/\/totp\/[^\s<>"'`]+/gi;
const HTTP_URL_RE = /(?<![A-Za-z0-9])https?:\/\/[^\s<>"'`]+/gi;
const UPI_URI_RE = /(?<![A-Za-z0-9])upi:\/\/[^\s<>"'`]+/gi;
const MAILTO_URI_RE = /(?<![A-Za-z0-9])mailto:[^\s<>"'`]+/gi;
const EMAIL_RE = /(?<![A-Za-z0-9._%+-/])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9-])/g;
const UPI_INLINE_RE = /(?<![A-Za-z0-9._%+-/])([A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])/g;
const TOTP_LINE_RE = /^(?:([^:=\n]{1,32}?)\s+)?(totp|2fa|otp|authenticator)(?:\s+(?:secret|key|seed|code))?\s*[:=]\s*(.+)$/i;
const TOTP_MULTILINE_RE = /(^|\r?\n)([ \t]*(?:(?:[^:=\r\n]{1,32}?)\s+)?(?:totp|2fa|otp|authenticator)(?:\s+(?:secret|key|seed|code))?\s*[:=][ \t]*)([^\r\n]+)/gi;

function trimTrailingPunctuation(raw, { preserveEquals = false } = {}) {
    let s = raw;
    while (s.length > 0) {
        const last = s[s.length - 1];
        if (
            last === "." ||
            last === "," ||
            last === ";" ||
            last === ":" ||
            last === "!" ||
            last === "?"
        ) {
            s = s.slice(0, -1);
            continue;
        }
        if (last === ")") {
            const opens = (s.match(/\(/g) || []).length;
            const closes = (s.match(/\)/g) || []).length;
            if (closes > opens) {
                s = s.slice(0, -1);
                continue;
            }
        }
        if (last === "]") {
            const opens = (s.match(/\[/g) || []).length;
            const closes = (s.match(/\]/g) || []).length;
            if (closes > opens) {
                s = s.slice(0, -1);
                continue;
            }
        }
        if (last === "}") {
            const opens = (s.match(/\{/g) || []).length;
            const closes = (s.match(/\}/g) || []).length;
            if (closes > opens) {
                s = s.slice(0, -1);
                continue;
            }
        }
        if (!preserveEquals && last === "'") {
            s = s.slice(0, -1);
            continue;
        }
        break;
    }
    return s;
}

function splitKeyValueLine(line) {
    if (typeof line !== "string") return null;
    const trimmed = line.trim();
    if (!trimmed) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):/i.test(trimmed)) {
        return null;
    }
    const m = /^([^:=\n]{1,40}?)\s*([:=])\s*(.+)$/.exec(trimmed);
    if (!m) return null;
    const label = m[1].trim();
    const sep = m[2];
    const value = m[3].trim();
    if (sep === ":" && value.startsWith("//")) return null;
    if (sep === ":" && /^\d{1,2}$/.test(label) && /^\d{2}/.test(value)) return null;
    if (!label || !value) return null;
    return { label, value };
}

// ============================================================================
// 1. Safe URL, UPI, and Maps builders
// ============================================================================

/**
 * Parse a URL strictly allowing only https:, http:, mailto:, tel:, and upi:.
 * Rejects javascript:, data:, blob:, vbscript:, file:, control chars, and
 * malformed or empty targets. Returns normalized safe href string or null.
 */
export function parseSafeUrl(raw) {
    if (typeof raw !== "string") return null;
    if (CONTROL_CHAR_RE.test(raw)) return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return null;
    }

    if (!SAFE_URL_PROTOCOLS.has(parsed.protocol)) return null;

    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        if (!parsed.hostname) return null;
    } else if (parsed.protocol === "mailto:") {
        const addr = parsed.pathname.trim();
        if (!addr || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr.split(",")[0].trim())) {
            return null;
        }
    } else if (parsed.protocol === "tel:") {
        const num = parsed.pathname.trim();
        if (!num || !/\d/.test(num) || !/^[+\d().\-*#;,\s]+$/.test(num)) {
            return null;
        }
    } else if (parsed.protocol === "upi:") {
        if (!parsed.host) return null;
    }

    return parsed.href;
}

/**
 * Validate an Indian UPI VPA (no dots in handle, avoiding standard email domains)
 * and build a safe upi://pay?... URI. Returns null if invalid.
 */
export function buildUpiUri(vpa, name = "") {
    if (typeof vpa !== "string") return null;
    if (CONTROL_CHAR_RE.test(vpa)) return null;
    const cleanVpa = vpa.trim();
    if (!UPI_VPA_RE.test(cleanVpa)) return null;

    let uri = `upi://pay?pa=${encodeURIComponent(cleanVpa)}&cu=INR`;
    if (typeof name === "string") {
        const cleanName = name.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
        if (cleanName) {
            uri += `&pn=${encodeURIComponent(cleanName)}`;
        }
    }
    return uri;
}

/**
 * Build a Google Maps search URL for an address/location string.
 * Returns null for empty or non-string inputs.
 */
export function buildMapsUrl(address) {
    if (typeof address !== "string") return null;
    const clean = address.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    if (!clean) return null;
    return `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(clean)}`;
}

// ============================================================================
// 2. TOTP note-line parser
// ============================================================================

function looksLikeLowercaseProse(rawVal) {
    if (!/\s/.test(rawVal)) return false;
    // If it contains uppercase letters or Base32 digits 2-7, treat as a secret.
    if (/[A-Z2-7]/.test(rawVal)) return false;
    const tokens = rawVal.trim().split(/\s+/).filter(Boolean);
    if (tokens.length <= 1) return false;
    // Allow uniform fixed-width secret groups (e.g. "abcd efgh ijkl mnop").
    const firstLen = tokens[0].length;
    const allUniform = tokens.slice(0, -1).every((t) => t.length === firstLen) &&
        tokens[tokens.length - 1].length <= firstLen &&
        firstLen >= 3;
    return !allUniform;
}

/**
 * Detect either an otpauth://totp/... URI anywhere on the line OR a labeled
 * Base32 secret line (TOTP:, 2FA:, OTP:, Authenticator:) with at least 16
 * Base32 characters (stripping spaces and hyphens).
 * Returns { label, issuer, secret, digits, period, algorithm, raw } or null.
 */
export function parseTotpLine(line) {
    if (typeof line !== "string") return null;
    const trimmed = line.trim();
    if (!trimmed) return null;

    // 1. Check for an otpauth://totp/... URI anywhere on the line.
    OTPAUTH_INLINE_RE.lastIndex = 0;
    const uriMatch = OTPAUTH_INLINE_RE.exec(trimmed);
    if (uriMatch) {
        const rawUri = trimTrailingPunctuation(uriMatch[0], { preserveEquals: true });
        const parsed = parseOtpAuthUri(rawUri);
        if (parsed) {
            return { ...parsed, raw: rawUri };
        }
        return null;
    }

    // Reject non-totp otpauth URIs (e.g. otpauth://hotp/...).
    if (/otpauth:\/\//i.test(trimmed)) return null;

    // 2. Check labeled Base32 secret lines: TOTP: / 2FA: / OTP: / Authenticator:
    const m = TOTP_LINE_RE.exec(trimmed);
    if (!m) return null;

    const prefix = (m[1] || "").trim();
    const keyword = m[2].trim();
    let rawSecretVal = m[3].trim();
    if (!rawSecretVal) return null;

    // Unwrap optional inline ||secret|| syntax if present.
    if (rawSecretVal.startsWith("||") && rawSecretVal.endsWith("||") && rawSecretVal.length > 4) {
        rawSecretVal = rawSecretVal.slice(2, -2).trim();
    }

    // Must contain only Base32 chars, whitespace, hyphens, and optional trailing '='.
    if (!/^[A-Za-z2-7\s-]+={0,6}$/.test(rawSecretVal)) return null;
    if (looksLikeLowercaseProse(rawSecretVal)) return null;

    const cleanSecret = rawSecretVal.replace(/[\s-]+/g, "").toUpperCase().replace(/=+$/, "");
    if (cleanSecret.length < 16) return null;

    try {
        const decoded = base32Decode(cleanSecret);
        decoded.fill(0);
    } catch {
        return null;
    }

    return {
        label: prefix ? `${prefix} ${keyword}` : keyword,
        issuer: prefix,
        secret: cleanSecret,
        digits: DEFAULT_TOTP_DIGITS,
        period: DEFAULT_TOTP_PERIOD,
        algorithm: DEFAULT_TOTP_ALGORITHM,
        raw: rawSecretVal,
    };
}

// ============================================================================
// 3. Payment card detection, grouping, and Luhn validation
// ============================================================================

/**
 * Standard Luhn mod-10 check on a digit string (tolerating spaces/hyphens).
 */
export function isValidLuhn(digits) {
    if (typeof digits !== "string") return false;
    if (/[^\d\s-]/.test(digits)) return false;
    const clean = digits.replace(/[\s-]+/g, "");
    if (clean.length < 2) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = clean.length - 1; i >= 0; i--) {
        let n = clean.charCodeAt(i) - 48;
        if (shouldDouble) {
            n *= 2;
            if (n > 9) n -= 9;
        }
        sum += n;
        shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
}

/**
 * Group card digits into readable blocks: Amex 15-digit (4-6-5) or standard
 * 4-digit groups (4-4-4-4...), while also returning rawDigits for 1-tap copy.
 */
export function formatCardGroups(digits) {
    const rawDigits = typeof digits === "string" ? digits.replace(/\D+/g, "") : "";
    if (!rawDigits) {
        return { formatted: "", rawDigits: "", groups: [] };
    }
    let groups;
    if (/^3[47]\d{13}$/.test(rawDigits)) {
        groups = [rawDigits.slice(0, 4), rawDigits.slice(4, 10), rawDigits.slice(10, 15)];
    } else {
        groups = rawDigits.match(/.{1,4}/g) || [];
    }
    return {
        formatted: groups.join(" "),
        rawDigits,
        groups,
    };
}

function maskCardDigits(rawDigits) {
    const { formatted } = formatCardGroups(rawDigits);
    if (!formatted) return "";
    let visibleCount = 0;
    const chars = formatted.split("");
    for (let i = chars.length - 1; i >= 0; i--) {
        if (chars[i] >= "0" && chars[i] <= "9") {
            visibleCount++;
            if (visibleCount > 4) {
                chars[i] = "•";
            }
        }
    }
    return chars.join("");
}

function detectCardBrand(rawDigits) {
    if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(rawDigits)) return "Visa";
    if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(rawDigits)) {
        return "Mastercard";
    }
    if (/^3[47]\d{13}$/.test(rawDigits)) return "Amex";
    if (/^6011\d{12,15}$/.test(rawDigits)) return "Discover";
    if (/^(?:60|65|81|82|508)\d{11,17}$/.test(rawDigits)) return "RuPay";
    return "Card";
}

function hasDisqualifyingCardContext(str) {
    if (/https?:\/\//i.test(str)) return true;
    if (/(?:^|\s)tel:/i.test(str)) return true;
    if (/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(str)) return true;
    return false;
}

const GROUPED_CARD_RE = /(?<![A-Za-z0-9_+:-])(?:\d{4}(?: \d{4}){2,3}(?: \d{1,3})?|\d{4}(?:-\d{4}){2,3}(?:-\d{1,3})?|\d{4} \d{6} \d{4,5}|\d{4}-\d{6}-\d{4,5})(?![A-Za-z0-9_-])/g;
const CONTIGUOUS_CARD_RE = /(?<![A-Za-z0-9_+:-])(\d{13,19})(?![A-Za-z0-9_-])/g;
const EXPLICIT_16_GROUPED_RE = /(?<![A-Za-z0-9_+:-])(\d{4}(?: \d{4}){3}|\d{4}(?:-\d{4}){3})(?![A-Za-z0-9_-])/g;

function extractCardMatches(candidateStr, { allowEmbeddedContiguous = false, allowStandaloneContiguous = true } = {}) {
    const trimmed = candidateStr.trim();
    if (!trimmed) return [];
    if (/^\+/.test(trimmed)) return [];
    if (/^\d{4}[-/]\d{2}[-/]\d{2}\b/.test(trimmed)) return [];
    if (hasDisqualifyingCardContext(trimmed)) return [];

    const results = [];
    const seen = new Set();

    const addMatch = (matchedRaw) => {
        const rawDigits = matchedRaw.replace(/\D+/g, "");
        if (rawDigits.length < 13 || rawDigits.length > 19) return;
        if (/^0+$/.test(rawDigits)) return;
        if (seen.has(rawDigits)) return;
        seen.add(rawDigits);
        results.push({ rawDigits, matchedRaw });
    };

    GROUPED_CARD_RE.lastIndex = 0;
    let m;
    while ((m = GROUPED_CARD_RE.exec(trimmed)) !== null) {
        addMatch(m[0]);
    }

    if (allowStandaloneContiguous && /^\d{13,19}$/.test(trimmed)) {
        addMatch(trimmed);
    } else if (allowEmbeddedContiguous) {
        CONTIGUOUS_CARD_RE.lastIndex = 0;
        while ((m = CONTIGUOUS_CARD_RE.exec(trimmed)) !== null) {
            addMatch(m[1]);
        }
    }

    return results;
}

/**
 * Detect a 13-19 digit payment card number in a value or labeled line.
 * Ignores phone numbers (+/tel:), dates, URLs, UUIDs, tokens, PAN cards, and
 * all-zero template placeholders.
 */
export function detectCardCandidate(rawValue, options = {}) {
    if (typeof rawValue !== "string") return null;
    const trimmed = rawValue.trim();
    if (!trimmed) return null;

    if (/^(?:https?|ftp|tel|mailto|upi|otpauth|data|javascript):/i.test(trimmed)) {
        return null;
    }

    let effectiveLabel = typeof options?.label === "string" ? options.label.trim() : "";
    let candidateStr = trimmed;

    if (!effectiveLabel) {
        const kv = splitKeyValueLine(trimmed);
        if (kv) {
            effectiveLabel = kv.label;
            candidateStr = kv.value;
        }
    }

    if (PAN_CARD_EXCLUDE_RE.test(effectiveLabel) || PAN_CARD_EXCLUDE_RE.test(trimmed)) {
        return null;
    }
    if (PHONE_LABEL_RE.test(effectiveLabel)) return null;

    const hasCardContext =
        CARD_LABEL_RE.test(effectiveLabel) ||
        (!effectiveLabel && CARD_LABEL_RE.test(trimmed));

    const matches = extractCardMatches(candidateStr, {
        allowEmbeddedContiguous: hasCardContext,
        allowStandaloneContiguous: true,
    });
    if (matches.length === 0) return null;

    const { rawDigits, matchedRaw } = matches[0];
    const { formatted, groups } = formatCardGroups(rawDigits);
    const luhnValid = isValidLuhn(rawDigits);

    return {
        rawDigits,
        formatted,
        groups,
        masked: maskCardDigits(rawDigits),
        luhnValid,
        isValid: luhnValid,
        brand: detectCardBrand(rawDigits),
        matchedRaw,
    };
}

/**
 * Scan multiline note text for invalid Luhn card numbers on card-labeled lines
 * (excluding "PAN card") or explicit 4-4-4-4 spaced/hyphenated 16-digit groups.
 * Returns { masked, lineNum, rawDigits }[] with zero false positives on phones/PINs/IDs.
 */
export function findInvalidLuhnCards(text) {
    if (typeof text !== "string" || !text) return [];
    const lines = text.split(/\r?\n/);
    const invalid = [];

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line) continue;
        if (PAN_CARD_EXCLUDE_RE.test(line)) continue;
        if (hasDisqualifyingCardContext(line)) continue;

        const kv = splitKeyValueLine(line);
        const label = kv ? kv.label : "";
        const value = kv ? kv.value : line;

        if (label && (PAN_CARD_EXCLUDE_RE.test(label) || PHONE_LABEL_RE.test(label))) {
            continue;
        }
        if (/^\+/.test(value)) continue;

        const hasCardLabel = Boolean(
            (label && CARD_LABEL_RE.test(label)) ||
            (!label && CARD_LABEL_RE.test(line))
        );

        if (!hasCardLabel && (PHONE_LABEL_RE.test(line) || /(?:^|\s)\+\d{1,3}[\s.-]+\d{4}/.test(line))) {
            continue;
        }

        const foundDigits = new Set();

        if (hasCardLabel) {
            const matches = extractCardMatches(value, {
                allowEmbeddedContiguous: true,
                allowStandaloneContiguous: true,
            });
            for (const m of matches) {
                foundDigits.add(m.rawDigits);
            }
        } else {
            // Only flag explicit 4-4-4-4 spaced or hyphenated 16-digit groups on unlabeled lines.
            EXPLICIT_16_GROUPED_RE.lastIndex = 0;
            let m;
            while ((m = EXPLICIT_16_GROUPED_RE.exec(value)) !== null) {
                const rawDigits = m[1].replace(/\D+/g, "");
                if (!/^0+$/.test(rawDigits)) {
                    foundDigits.add(rawDigits);
                }
            }
        }

        for (const rawDigits of foundDigits) {
            if (!isValidLuhn(rawDigits)) {
                invalid.push({
                    masked: maskCardDigits(rawDigits),
                    lineNum: i + 1,
                    rawDigits,
                });
            }
        }
    }

    return invalid;
}

// ============================================================================
// 4. Wi-Fi block detection & QR payload builder
// ============================================================================

function escapeWifiField(str) {
    return String(str).replace(/([\\;,:"])/g, "\\$1");
}

function normalizeWifiSecurity(security, password) {
    const raw = typeof security === "string" ? security.trim().toUpperCase() : "";
    if (raw === "NOPASS" || raw === "NONE" || raw === "OPEN") return "nopass";
    if (raw === "WEP") return "WEP";
    if (!raw && !password) return "WPA";
    return "WPA";
}

/**
 * Build a ZXing/Android Wi-Fi QR payload ("WIFI:T:WPA;S:...;P:...;;") with
 * proper escaping for \, ;, ,, :, " and check UTF-8 length against MAX_QR_UTF8_BYTES (213).
 */
export function buildWifiQrPayload({
    ssid,
    password = "",
    security = "WPA",
    hidden = false,
} = {}) {
    if (typeof ssid !== "string" || !ssid.trim()) return null;
    if (CONTROL_CHAR_RE.test(ssid)) return null;
    const passStr = typeof password === "string" ? password : "";
    if (CONTROL_CHAR_RE.test(passStr)) return null;

    const normSecurity = normalizeWifiSecurity(security, passStr);
    const encSsid = escapeWifiField(ssid.trim());
    const encPass = escapeWifiField(passStr);

    let payload = `WIFI:T:${normSecurity};S:${encSsid};`;
    if (normSecurity !== "nopass" || encPass.length > 0) {
        payload += `P:${encPass};`;
    }
    if (hidden) {
        payload += "H:true;";
    }
    payload += ";";

    const byteLength = new TextEncoder().encode(payload).length;
    return {
        payload,
        tooLong: byteLength > MAX_QR_UTF8_BYTES,
        byteLength,
    };
}

/**
 * Detect a Wi-Fi credential block (SSID / Wi-Fi / WiFi / Network paired with
 * Password / Pass / Key) from note lines (string, string[], or Quick-Copy row objects).
 * Returns { ssid, password, security, hidden, payload, tooLong, byteLength } or null.
 */
export function detectWifiBlock(lines) {
    let entries;
    if (typeof lines === "string") {
        entries = lines.split(/\r?\n/);
    } else if (Array.isArray(lines)) {
        entries = lines;
    } else {
        return null;
    }

    const parsed = [];
    for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        if (typeof entry === "string") {
            const kv = splitKeyValueLine(entry);
            if (kv) parsed.push({ index: i, label: kv.label, value: kv.value });
        } else if (entry && typeof entry === "object") {
            if (typeof entry.label === "string" && typeof entry.value === "string") {
                const label = entry.label.trim();
                const value = entry.value.trim();
                if (label && value) parsed.push({ index: i, label, value });
            } else if (typeof entry.fullText === "string") {
                const kv = splitKeyValueLine(entry.fullText);
                if (kv) parsed.push({ index: i, label: kv.label, value: kv.value });
            }
        }
    }

    let ssidItem = null;
    let passItem = null;
    let securityVal = "WPA";
    let explicitSecurity = false;
    let hiddenVal = false;

    for (const item of parsed) {
        if (!ssidItem && WIFI_SSID_LABEL_RE.test(item.label)) {
            ssidItem = item;
        } else if (WIFI_SEC_LABEL_RE.test(item.label)) {
            securityVal = item.value;
            explicitSecurity = true;
        } else if (WIFI_HIDDEN_LABEL_RE.test(item.label)) {
            hiddenVal = /^(?:true|yes|1|on|hidden)$/i.test(item.value.trim());
        }
    }

    if (!ssidItem) return null;

    // Prefer the closest Password/Pass/Key line after SSID, or fallback to nearest before SSID.
    let bestPass = null;
    let bestDist = Infinity;
    for (const item of parsed) {
        if (item === ssidItem) continue;
        if (!WIFI_PASS_LABEL_RE.test(item.label)) continue;
        const delta = item.index - ssidItem.index;
        const dist = delta > 0 ? delta : Math.abs(delta) + 1000;
        if (dist < bestDist) {
            bestDist = dist;
            bestPass = item;
        }
    }
    passItem = bestPass;

    const normSecurity = normalizeWifiSecurity(
        explicitSecurity ? securityVal : "WPA",
        passItem ? passItem.value : ""
    );

    if (!passItem && normSecurity !== "nopass") return null;

    const password = passItem ? passItem.value : "";
    const qr = buildWifiQrPayload({
        ssid: ssidItem.value,
        password,
        security: normSecurity,
        hidden: hiddenVal,
    });
    if (!qr) return null;

    return {
        ssid: ssidItem.value,
        password,
        security: normSecurity,
        hidden: hiddenVal,
        ...qr,
    };
}

// ============================================================================
// 5. Quick-Copy smart line actions & Login Combo detector
// ============================================================================

function normalizePhoneForTel(rawPhone) {
    const trimmed = rawPhone.trim();
    const hasPlus = trimmed.startsWith("+");
    const digits = trimmed.replace(/\D+/g, "");
    return (hasPlus ? "+" : "") + digits;
}

/**
 * Extract safe interactive actions for a Quick-Copy row:
 * - open (https/http)
 * - mail (mailto)
 * - call (tel on phone/helpline/mobile/support/call labels or +country numbers)
 * - upi (upi:// or UPI: / handle without dot)
 * - maps (Address / Location / Venue labels)
 * - totp (otpauth://totp or TOTP:/2FA:/OTP:/Authenticator: Base32)
 */
export function extractLineActions(line, { label = "", value = "" } = {}) {
    const fullLine = typeof line === "string" ? line.trim() : "";
    let effLabel = typeof label === "string" ? label.trim() : "";
    let effValue = typeof value === "string" ? value.trim() : "";

    if (!effLabel && !effValue && fullLine) {
        const kv = splitKeyValueLine(fullLine);
        if (kv) {
            effLabel = kv.label;
            effValue = kv.value;
        } else {
            effValue = fullLine;
        }
    } else if (!effValue && fullLine) {
        effValue = fullLine;
    }

    if (!effValue && !fullLine) return [];

    // 1. TOTP detection takes precedence (prevents treating account emails inside
    // otpauth://totp/Issuer:user@example.com?secret=... as separate Mail actions).
    const totpCandidate = fullLine || (effLabel ? `${effLabel}: ${effValue}` : effValue);
    const totpSpec = parseTotpLine(totpCandidate);
    if (totpSpec) {
        return [{ type: "totp", spec: totpSpec }];
    }

    const actions = [];
    const seen = new Set();
    const pushAction = (action) => {
        const key = `${action.type}:${action.href || ""}`;
        if (seen.has(key)) return;
        seen.add(key);
        actions.push(action);
    };

    const claimedSpans = [];
    const isClaimed = (start, end) =>
        claimedSpans.some((s) => start < s.end && end > s.start);

    // 1b. Pre-claim unsafe URI scheme spans (blob:https://..., data:..., javascript:..., vbscript:...)
    // so inner substrings like https:// inside blob:https://x.com/1 are never extracted.
    let m;
    UNSAFE_SCHEME_SPAN_RE.lastIndex = 0;
    while ((m = UNSAFE_SCHEME_SPAN_RE.exec(effValue)) !== null) {
        claimedSpans.push({ start: m.index, end: m.index + m[0].length });
    }

    // 2. Safe http(s) URLs -> "open"
    HTTP_URL_RE.lastIndex = 0;
    while ((m = HTTP_URL_RE.exec(effValue)) !== null) {
        const rawUrl = trimTrailingPunctuation(m[0]);
        if (isClaimed(m.index, m.index + rawUrl.length)) continue;
        const safeHref = parseSafeUrl(rawUrl);
        if (safeHref && (safeHref.startsWith("https://") || safeHref.startsWith("http://"))) {
            claimedSpans.push({ start: m.index, end: m.index + rawUrl.length });
            pushAction({ type: "open", label: "Open", href: safeHref });
        }
    }

    // 3. Explicit upi:// URIs -> "upi"
    UPI_URI_RE.lastIndex = 0;
    while ((m = UPI_URI_RE.exec(effValue)) !== null) {
        const rawUri = trimTrailingPunctuation(m[0]);
        if (isClaimed(m.index, m.index + rawUri.length)) continue;
        const safeHref = parseSafeUrl(rawUri);
        if (safeHref && safeHref.startsWith("upi:")) {
            claimedSpans.push({ start: m.index, end: m.index + rawUri.length });
            let vpa = "";
            try {
                vpa = new URL(safeHref).searchParams.get("pa") || "";
            } catch {
                vpa = "";
            }
            pushAction({ type: "upi", label: "UPI", href: safeHref, vpa });
        }
    }

    // 4. Explicit UPI-labeled VPA -> "upi"
    if (UPI_LABEL_RE.test(effLabel)) {
        const upiHref = buildUpiUri(effValue);
        if (upiHref) {
            claimedSpans.push({ start: 0, end: effValue.length });
            pushAction({ type: "upi", label: "UPI", href: upiHref, vpa: effValue.trim() });
        }
    }

    // 5. Explicit mailto: URIs -> "mail"
    MAILTO_URI_RE.lastIndex = 0;
    while ((m = MAILTO_URI_RE.exec(effValue)) !== null) {
        const rawMailto = trimTrailingPunctuation(m[0]);
        if (isClaimed(m.index, m.index + rawMailto.length)) continue;
        const safeHref = parseSafeUrl(rawMailto);
        if (safeHref && safeHref.startsWith("mailto:")) {
            claimedSpans.push({ start: m.index, end: m.index + rawMailto.length });
            pushAction({ type: "mail", label: "Mail", href: safeHref });
        }
    }

    // 6. Bare email addresses -> "mail"
    EMAIL_RE.lastIndex = 0;
    while ((m = EMAIL_RE.exec(effValue)) !== null) {
        const email = m[1];
        const start = m.index;
        const end = start + email.length;
        if (isClaimed(start, end)) continue;
        const safeHref = parseSafeUrl(`mailto:${email}`);
        if (safeHref) {
            claimedSpans.push({ start, end });
            pushAction({ type: "mail", label: "Mail", href: safeHref });
        }
    }

    // 7. Implicit UPI handles (no dot in handle) -> "upi"
    if (!NON_UPI_LABEL_RE.test(effLabel)) {
        UPI_INLINE_RE.lastIndex = 0;
        while ((m = UPI_INLINE_RE.exec(effValue)) !== null) {
            const vpa = m[1];
            const start = m.index;
            const end = start + vpa.length;
            if (isClaimed(start, end)) continue;
            const handle = vpa.split("@")[1].toLowerCase();
            if (UPI_EXCLUDED_IMPLICIT_HANDLES.has(handle)) continue;
            const upiHref = buildUpiUri(vpa);
            if (upiHref) {
                claimedSpans.push({ start, end });
                pushAction({ type: "upi", label: "UPI", href: upiHref, vpa });
            }
        }
    }

    // 8. Phone numbers -> "call"
    const telRe = /tel:[+\d().\-*#;,]+/gi;
    while ((m = telRe.exec(effValue)) !== null) {
        const rawTel = trimTrailingPunctuation(m[0]);
        if (isClaimed(m.index, m.index + rawTel.length)) continue;
        const safeHref = parseSafeUrl(rawTel);
        if (safeHref && safeHref.startsWith("tel:")) {
            claimedSpans.push({ start: m.index, end: m.index + rawTel.length });
            pushAction({ type: "call", label: "Call", href: safeHref });
        }
    }

    if (CALL_ACTION_LABEL_RE.test(effLabel)) {
        const labeledPhoneRe = /(?<![A-Za-z0-9])(\+?\d[\d\s().-]{5,20}\d)(?![A-Za-z0-9])/g;
        while ((m = labeledPhoneRe.exec(effValue)) !== null) {
            const rawPhone = m[1].trim();
            if (isClaimed(m.index, m.index + m[0].length)) continue;
            if (/^\d{4}[-/]\d{2}[-/]\d{2}$/.test(rawPhone)) continue;
            const digitCount = rawPhone.replace(/\D+/g, "").length;
            if (digitCount < 7 || digitCount > 15) continue;
            const safeHref = parseSafeUrl(`tel:${normalizePhoneForTel(rawPhone)}`);
            if (safeHref) {
                claimedSpans.push({ start: m.index, end: m.index + m[0].length });
                pushAction({ type: "call", label: "Call", href: safeHref });
            }
        }
    } else {
        // Explicit international +country numbers on any non-phone-labeled line.
        const intlPhoneRe = /(?<![A-Za-z0-9+])(\+[1-9]\d{0,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d[\d\s().-]{5,16}\d)(?![A-Za-z0-9])/g;
        while ((m = intlPhoneRe.exec(effValue)) !== null) {
            const rawPhone = m[1].trim();
            if (isClaimed(m.index, m.index + m[0].length)) continue;
            const digitCount = rawPhone.replace(/\D+/g, "").length;
            if (digitCount < 8 || digitCount > 15) continue;
            const safeHref = parseSafeUrl(`tel:${normalizePhoneForTel(rawPhone)}`);
            if (safeHref) {
                claimedSpans.push({ start: m.index, end: m.index + m[0].length });
                pushAction({ type: "call", label: "Call", href: safeHref });
            }
        }
    }

    // 9. Address / Location / Venue labels -> "maps"
    if (MAPS_LABEL_RE.test(effLabel) && effValue.length >= 3) {
        const alreadyHasOpen = actions.some((a) => a.type === "open");
        if (!alreadyHasOpen) {
            const mapsHref = buildMapsUrl(effValue);
            if (mapsHref) {
                pushAction({ type: "maps", label: "Maps", href: mapsHref });
            }
        }
    }

    return actions;
}

function extractFirstHttpUrl(text) {
    if (typeof text !== "string" || !text.trim()) return null;
    const trimmed = text.trim();
    const direct = parseSafeUrl(trimmed);
    if (direct && (direct.startsWith("https://") || direct.startsWith("http://"))) {
        return direct;
    }
    const blocked = [];
    UNSAFE_SCHEME_SPAN_RE.lastIndex = 0;
    let bm;
    while ((bm = UNSAFE_SCHEME_SPAN_RE.exec(trimmed)) !== null) {
        blocked.push({ start: bm.index, end: bm.index + bm[0].length });
    }
    HTTP_URL_RE.lastIndex = 0;
    let m;
    while ((m = HTTP_URL_RE.exec(trimmed)) !== null) {
        const rawUrl = trimTrailingPunctuation(m[0]);
        const end = m.index + rawUrl.length;
        if (blocked.some((b) => m.index < b.end && end > b.start)) continue;
        const safe = parseSafeUrl(rawUrl);
        if (safe && (safe.startsWith("https://") || safe.startsWith("http://"))) {
            return safe;
        }
    }
    return null;
}

/**
 * Given parsed Quick-Copy rows ([{ label, value, isSecret }] or main.js kv/plain
 * rows), detect when a note has both a safe http(s) URL row and a password/secret
 * row. Returns { url, password, username } or null.
 */
export function detectLoginCombo(parsedRows) {
    if (!Array.isArray(parsedRows) || parsedRows.length === 0) return null;

    const rows = parsedRows
        .filter((r) => r && typeof r === "object")
        .map((r, idx) => {
            const label = typeof r.label === "string" ? r.label.trim() : "";
            const value = typeof r.value === "string"
                ? r.value.trim()
                : (typeof r.fullText === "string" ? r.fullText.trim() : "");
            const isSecret = Boolean(r.isSecret || r.valueMasked || r.hasSecret);
            return { idx, label, value, isSecret };
        })
        .filter((r) => r.value.length > 0);

    // 1. Find safe http(s) URL row (prefer URL-labeled rows).
    let urlRow = null;
    let urlHref = null;
    for (const row of rows) {
        if (row.label && LOGIN_URL_LABEL_RE.test(row.label)) {
            const href = extractFirstHttpUrl(row.value);
            if (href) {
                urlRow = row;
                urlHref = href;
                break;
            }
        }
    }
    if (!urlHref) {
        for (const row of rows) {
            const href = extractFirstHttpUrl(row.value);
            if (href) {
                urlRow = row;
                urlHref = href;
                break;
            }
        }
    }
    if (!urlHref) return null;

    // 2. Find password/secret row (explicit password label first, then secret-flagged row).
    const isPlaceholderBullets = (val) => /^•{3,}$/.test(val.trim());
    const isRowPreviousPassword = (row) => {
        if (row.label && isPreviousPasswordLabel(row.label)) return true;
        if (!row.label && row.value) {
            const kv = splitKeyValueLine(row.value);
            if (kv && isPreviousPasswordLabel(kv.label)) return true;
        }
        return false;
    };
    let passRow = null;

    for (const row of rows) {
        if (row === urlRow) continue;
        if (isPlaceholderBullets(row.value)) continue;
        if (isRowPreviousPassword(row)) continue;
        if (row.label && LOGIN_PASSWORD_LABEL_RE.test(row.label) && !NON_PASSWORD_SECRET_LABEL_RE.test(row.label)) {
            passRow = row;
            break;
        }
    }
    if (!passRow) {
        for (const row of rows) {
            if (row === urlRow) continue;
            if (!row.isSecret) continue;
            if (isPlaceholderBullets(row.value)) continue;
            if (isRowPreviousPassword(row)) continue;
            if (row.label && NON_PASSWORD_SECRET_LABEL_RE.test(row.label)) continue;
            if (parseTotpLine(row.label ? `${row.label}: ${row.value}` : row.value)) continue;
            passRow = row;
            break;
        }
    }
    if (!passRow) return null;

    // 3. Optionally find username/email/login row.
    let username = "";
    for (const row of rows) {
        if (row === urlRow || row === passRow) continue;
        if (isRowPreviousPassword(row)) continue;
        if (row.label && LOGIN_USERNAME_LABEL_RE.test(row.label)) {
            username = row.value;
            break;
        }
    }

    return {
        url: urlHref,
        password: passRow.value,
        username,
    };
}

// ============================================================================
// 6. Wiki-links ([[Note Name]]) and backlinks
// ============================================================================

/**
 * Extract unique [[Note Name]] targets (1-120 chars, no nested brackets/newlines)
 * in order of first appearance (deduplicated case-insensitively).
 */
export function extractWikiLinks(text) {
    if (typeof text !== "string" || !text) return [];
    const links = [];
    const seen = new Set();
    WIKI_LINK_RE.lastIndex = 0;
    let m;
    while ((m = WIKI_LINK_RE.exec(text)) !== null) {
        const target = m[1].trim();
        if (!target) continue;
        const key = target.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        links.push(target);
    }
    return links;
}

/**
 * Resolve a wiki-link target name against files ([{ id, name }]) case-insensitively
 * (trimming whitespace). Returns the matching file object or null.
 */
export function resolveWikiTarget(linkName, files) {
    if (typeof linkName !== "string" || !Array.isArray(files)) return null;
    const trimmed = linkName.trim();
    if (!trimmed) return null;
    const lower = trimmed.toLowerCase();

    const exact = files.find(
        (f) => f && typeof f.name === "string" && f.name.trim() === trimmed
    );
    if (exact) return exact;

    return (
        files.find(
            (f) => f && typeof f.name === "string" && f.name.trim().toLowerCase() === lower
        ) || null
    );
}

/**
 * Find notes in notesList ([{ id, name, text|plainText|content }]) that contain
 * a [[targetName]] wiki-link (case-insensitive, excluding self-links).
 */
export function findBacklinks(targetName, notesList) {
    if (typeof targetName !== "string" || !Array.isArray(notesList)) return [];
    const needle = targetName.trim().toLowerCase();
    if (!needle) return [];

    const results = [];
    for (const note of notesList) {
        if (!note || typeof note !== "object" || typeof note.name !== "string") continue;
        if (note.name.trim().toLowerCase() === needle) continue;
        const body = typeof note.text === "string"
            ? note.text
            : (typeof note.plainText === "string"
                ? note.plainText
                : (typeof note.content === "string" ? note.content : ""));
        if (!body) continue;
        const links = extractWikiLinks(body);
        if (links.some((l) => l.toLowerCase() === needle)) {
            results.push({ id: note.id ?? null, name: note.name });
        }
    }
    return results;
}

/**
 * Replace [[oldName]] references with [[newName]] (case-insensitive on oldName)
 * safely without corrupting surrounding text or $ replacement tokens.
 */
export function replaceWikiLinksInText(text, oldName, newName) {
    if (typeof text !== "string") return "";
    if (typeof oldName !== "string" || typeof newName !== "string") return text;
    const cleanOld = oldName.trim().toLowerCase();
    const cleanNew = newName.trim();
    if (!cleanOld || !cleanNew) return text;
    if (cleanNew.length > 120 || /[\[\]\r\n]/.test(cleanNew)) return text;

    WIKI_LINK_RE.lastIndex = 0;
    return text.replace(WIKI_LINK_RE, (fullMatch, inner) => {
        if (inner.trim().toLowerCase() === cleanOld) {
            return `[[${cleanNew}]]`;
        }
        return fullMatch;
    });
}

// ============================================================================
// 7. Safe Read-Only text-node tokenizer (pure DOM-safe segments)
// ============================================================================

/**
 * Split a plain text-node string into ordered, non-overlapping, lossless segments:
 * { type: "text" | "url" | "mailto" | "upi" | "wiki" | "totp", raw, href?, target?, totp? }
 * Guaranteed invariant: segments.map((s) => s.raw).join("") === text.
 * Unsafe URL schemes (javascript:, data:, blob:, vbscript:) remain plain "text".
 */
export function tokenizeReadOnlyText(text) {
    if (typeof text !== "string" || text.length === 0) return [];

    // Collect candidate tokens with priority (lower number wins on overlap).
    const candidates = [];
    let m;

    // Priority 0: Unsafe scheme blockers (kept as plain "text", never split into inner URLs/emails).
    UNSAFE_SCHEME_SPAN_RE.lastIndex = 0;
    while ((m = UNSAFE_SCHEME_SPAN_RE.exec(text)) !== null) {
        candidates.push({
            start: m.index,
            end: m.index + m[0].length,
            priority: 0,
            token: null,
        });
    }

    // Priority 1: [[Wiki Links]]
    WIKI_LINK_RE.lastIndex = 0;
    while ((m = WIKI_LINK_RE.exec(text)) !== null) {
        const target = m[1].trim();
        if (!target) continue;
        candidates.push({
            start: m.index,
            end: m.index + m[0].length,
            priority: 1,
            token: { type: "wiki", raw: m[0], target },
        });
    }

    // Priority 2: otpauth://totp/... URIs
    OTPAUTH_INLINE_RE.lastIndex = 0;
    while ((m = OTPAUTH_INLINE_RE.exec(text)) !== null) {
        const rawUri = trimTrailingPunctuation(m[0], { preserveEquals: true });
        const spec = parseOtpAuthUri(rawUri);
        if (!spec) continue;
        candidates.push({
            start: m.index,
            end: m.index + rawUri.length,
            priority: 2,
            token: { type: "totp", raw: rawUri, totp: { ...spec, raw: rawUri } },
        });
    }

    // Priority 3: upi://... URIs
    UPI_URI_RE.lastIndex = 0;
    while ((m = UPI_URI_RE.exec(text)) !== null) {
        const rawUri = trimTrailingPunctuation(m[0]);
        const href = parseSafeUrl(rawUri);
        if (!href || !href.startsWith("upi:")) continue;
        let vpa = "";
        try {
            vpa = new URL(href).searchParams.get("pa") || "";
        } catch {
            vpa = "";
        }
        candidates.push({
            start: m.index,
            end: m.index + rawUri.length,
            priority: 3,
            token: { type: "upi", raw: rawUri, href, vpa },
        });
    }

    // Priority 4: https:// and http:// URLs
    HTTP_URL_RE.lastIndex = 0;
    while ((m = HTTP_URL_RE.exec(text)) !== null) {
        const rawUrl = trimTrailingPunctuation(m[0]);
        const href = parseSafeUrl(rawUrl);
        if (!href || (!href.startsWith("https://") && !href.startsWith("http://"))) continue;
        candidates.push({
            start: m.index,
            end: m.index + rawUrl.length,
            priority: 4,
            token: { type: "url", raw: rawUrl, href },
        });
    }

    // Priority 5: explicit mailto: URIs
    MAILTO_URI_RE.lastIndex = 0;
    while ((m = MAILTO_URI_RE.exec(text)) !== null) {
        const rawMailto = trimTrailingPunctuation(m[0]);
        const href = parseSafeUrl(rawMailto);
        if (!href || !href.startsWith("mailto:")) continue;
        candidates.push({
            start: m.index,
            end: m.index + rawMailto.length,
            priority: 5,
            token: { type: "mailto", raw: rawMailto, href },
        });
    }

    // Priority 6: bare email addresses
    EMAIL_RE.lastIndex = 0;
    while ((m = EMAIL_RE.exec(text)) !== null) {
        const rawEmail = m[1];
        const href = parseSafeUrl(`mailto:${rawEmail}`);
        if (!href) continue;
        candidates.push({
            start: m.index,
            end: m.index + rawEmail.length,
            priority: 6,
            token: { type: "mailto", raw: rawEmail, href },
        });
    }

    // Priority 7: bare UPI VPAs (no dot in handle, excluding @localhost/@local)
    UPI_INLINE_RE.lastIndex = 0;
    while ((m = UPI_INLINE_RE.exec(text)) !== null) {
        const vpa = m[1];
        const handle = vpa.split("@")[1].toLowerCase();
        if (UPI_EXCLUDED_IMPLICIT_HANDLES.has(handle)) continue;
        const href = buildUpiUri(vpa);
        if (!href) continue;
        candidates.push({
            start: m.index,
            end: m.index + vpa.length,
            priority: 7,
            token: { type: "upi", raw: vpa, href, vpa },
        });
    }

    // Priority 8: labeled Base32 TOTP secrets on lines (TOTP: / 2FA: / OTP: / Authenticator:)
    TOTP_MULTILINE_RE.lastIndex = 0;
    while ((m = TOTP_MULTILINE_RE.exec(text)) !== null) {
        const lineBreak = m[1];
        const labelPart = m[2];
        const valuePart = m[3];
        if (/otpauth:\/\//i.test(valuePart)) continue;
        const fullLine = `${labelPart}${valuePart}`.trim();
        const spec = parseTotpLine(fullLine);
        if (!spec) continue;
        const trimmedVal = valuePart.trimEnd();
        const start = m.index + lineBreak.length + labelPart.length;
        const end = start + trimmedVal.length;
        candidates.push({
            start,
            end,
            priority: 8,
            token: { type: "totp", raw: trimmedVal, totp: spec },
        });
    }

    // Resolve overlaps: higher priority (smaller number) wins, then earlier start, then longer match.
    candidates.sort((a, b) =>
        a.priority - b.priority ||
        a.start - b.start ||
        (b.end - b.start) - (a.end - a.start)
    );

    const accepted = [];
    for (const c of candidates) {
        const overlaps = accepted.some((a) => c.start < a.end && c.end > a.start);
        if (!overlaps) {
            accepted.push(c);
        }
    }

    // Filter out Priority 0 plain-text blockers so surrounding text coalesces into single "text" segments.
    const emitted = accepted.filter((a) => a.token !== null);
    emitted.sort((a, b) => a.start - b.start);

    const segments = [];
    let cursor = 0;
    for (const item of emitted) {
        if (item.start > cursor) {
            segments.push({ type: "text", raw: text.slice(cursor, item.start) });
        }
        segments.push(item.token);
        cursor = item.end;
    }
    if (cursor < text.length) {
        segments.push({ type: "text", raw: text.slice(cursor) });
    }

    return segments;
}

// ============================================================================
// 8. Password Character Grid (#29)
// ============================================================================

/**
 * Split a secret string by Unicode code points (handling emoji / surrogate
 * pairs cleanly) into indexed cells with character class and screen-reader
 * ariaLabel metadata for Password Character Grid inspection.
 *
 * @param {string} secret
 * @returns {Array<{ index: number, char: string, kind: "upper"|"lower"|"digit"|"space"|"symbol", ariaLabel: string }>}
 */
export function buildCharacterGrid(secret) {
    if (typeof secret !== "string" || secret.length === 0) return [];

    const chars = Array.from(secret);
    const grid = new Array(chars.length);

    for (let i = 0; i < chars.length; i++) {
        const char = chars[i];
        const index = i + 1;
        let kind;
        let ariaLabel;

        if (/[A-Z]/.test(char)) {
            kind = "upper";
            ariaLabel = `Position ${index}: uppercase ${char}`;
        } else if (/[a-z]/.test(char)) {
            kind = "lower";
            ariaLabel = `Position ${index}: lowercase ${char}`;
        } else if (/[0-9]/.test(char)) {
            kind = "digit";
            ariaLabel = `Position ${index}: digit ${char}`;
        } else if (/\s/.test(char)) {
            kind = "space";
            ariaLabel = `Position ${index}: space`;
        } else {
            kind = "symbol";
            ariaLabel = `Position ${index}: symbol ${char}`;
        }

        grid[i] = { index, char, kind, ariaLabel };
    }

    return grid;
}

// ============================================================================
// 9. Password Rotation HTML Helper (#30)
// ============================================================================

const ROTATE_PASSWORD_LABEL_RE =
    /^(?:[a-z0-9][a-z0-9 /\-]{0,24}\s+)?(?:password|passphrase|passcode|passwd|pwd|pass)$/i;

const ROTATE_EXCLUDED_LABEL_RE =
    /\b(?:previous|old|former|archived|expired|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\s*card|amex|rupay|debit|credit|cvv|cvc|pin|pan|passport|ssn|aadhaar|hint|question|policy|expiry|expires|expiration|reset|manager|url|website|link)\b/i;

const ROTATE_BLOCK_SPLIT_TAGS = new Set([
    "address", "article", "aside", "blockquote", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
    "tfoot", "th", "thead", "tr", "ul",
]);

const ROTATE_DROP_SUBTREE_TAGS = new Set([
    "script", "style", "noscript", "template", "iframe", "object",
    "embed", "applet", "svg", "math",
]);

const ROTATE_VOID_TAGS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
]);

const HTML_NAMED_ENTITIES = Object.freeze({
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
    ndash: "\u2013",
    mdash: "\u2014",
    hellip: "\u2026",
    bull: "\u2022",
});

const HTML_ENTITY_RE = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));/g;

function decodeHtmlEntitiesBasic(str) {
    if (typeof str !== "string" || str.indexOf("&") === -1) return str || "";
    return str.replace(HTML_ENTITY_RE, (full, hex, dec, name) => {
        if (hex !== undefined) {
            const cp = parseInt(hex, 16);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        if (dec !== undefined) {
            const cp = parseInt(dec, 10);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        const key = name.toLowerCase();
        return Object.prototype.hasOwnProperty.call(HTML_NAMED_ENTITIES, key)
            ? HTML_NAMED_ENTITIES[key]
            : full;
    });
}

function defaultEscapeHtml(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function getLocalIsoDate() {
    const now = new Date();
    const y = String(now.getFullYear()).padStart(4, "0");
    const m = String(now.getMonth() + 1).padStart(2, "0");
    const d = String(now.getDate()).padStart(2, "0");
    return `${y}-${m}-${d}`;
}

function findHtmlTagEnd(html, startIdx) {
    let quote = null;
    for (let i = startIdx; i < html.length; i++) {
        const ch = html[i];
        if (quote) {
            if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === ">") {
            return i;
        }
    }
    return -1;
}

function stripTagsAndDecode(fragment) {
    if (typeof fragment !== "string" || !fragment) return "";
    let out = "";
    let i = 0;
    const len = fragment.length;
    while (i < len) {
        const lt = fragment.indexOf("<", i);
        if (lt === -1) {
            out += fragment.slice(i);
            break;
        }
        if (lt > i) out += fragment.slice(i, lt);
        if (fragment.startsWith("<!--", lt)) {
            const close = fragment.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }
        const end = findHtmlTagEnd(fragment, lt + 1);
        if (end === -1) {
            out += fragment.slice(lt);
            break;
        }
        i = end + 1;
    }
    return decodeHtmlEntitiesBasic(out).replace(/\u00a0/g, " ");
}

function isActiveRotatePasswordLabel(label) {
    if (typeof label !== "string") return false;
    const trimmed = label.trim();
    if (!trimmed) return false;
    if (isPreviousPasswordLabel(trimmed)) return false;
    if (NON_PASSWORD_SECRET_LABEL_RE.test(trimmed)) return false;
    if (ROTATE_EXCLUDED_LABEL_RE.test(trimmed)) return false;
    return ROTATE_PASSWORD_LABEL_RE.test(trimmed);
}

function isArchiveSkipPlaceholder(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (!trimmed) return true;
    if (/^[•●▪◦·]+$/.test(trimmed)) return true;
    if (/^\*+$/.test(trimmed)) return true;
    return false;
}

function extractHtmlLineSegments(html) {
    const segments = [];
    const len = html.length;
    let segStart = 0;
    let i = 0;

    const pushSeg = (endIdx) => {
        if (endIdx <= segStart) return;
        const rawHtml = html.slice(segStart, endIdx);
        const visible = stripTagsAndDecode(rawHtml).trim();
        if (visible.length > 0) {
            segments.push({ start: segStart, end: endIdx, rawHtml, visible });
        }
    };

    while (i < len) {
        const ch = html[i];
        if (ch === "\r" || ch === "\n") {
            pushSeg(i);
            if (ch === "\r" && html[i + 1] === "\n") i += 2;
            else i += 1;
            segStart = i;
            continue;
        }
        if (ch === "<") {
            if (html.startsWith("<!--", i)) {
                const close = html.indexOf("-->", i + 4);
                i = close === -1 ? len : close + 3;
                continue;
            }
            const tagMatch = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(html.slice(i));
            if (tagMatch) {
                const isClose = tagMatch[1] === "/";
                const tag = tagMatch[2].toLowerCase();
                const tagEnd = findHtmlTagEnd(html, i + tagMatch[0].length);
                if (tagEnd === -1) {
                    i++;
                    continue;
                }
                const attrStr = html.slice(i + tagMatch[0].length, tagEnd);
                const selfClosing = /\/\s*$/.test(attrStr) || ROTATE_VOID_TAGS.has(tag);

                if (!isClose && ROTATE_DROP_SUBTREE_TAGS.has(tag)) {
                    pushSeg(i);
                    if (selfClosing) {
                        i = tagEnd + 1;
                    } else {
                        const closeRe = new RegExp(`</${tag}\\s*>`, "gi");
                        closeRe.lastIndex = tagEnd + 1;
                        const cm = closeRe.exec(html);
                        i = cm ? cm.index + cm[0].length : len;
                    }
                    segStart = i;
                    continue;
                }

                if (tag === "br" || ROTATE_BLOCK_SPLIT_TAGS.has(tag)) {
                    pushSeg(i);
                    i = tagEnd + 1;
                    segStart = i;
                    continue;
                }

                i = tagEnd + 1;
                continue;
            }
        }
        i++;
    }
    pushSeg(len);

    return segments;
}

function parsePasswordLineSegment(rawHtml) {
    // Map each visible character to its exact [htmlStart, htmlEnd) range in rawHtml.
    const units = [];
    let visibleText = "";
    let i = 0;
    const len = rawHtml.length;

    while (i < len) {
        if (rawHtml[i] === "<") {
            if (rawHtml.startsWith("<!--", i)) {
                const close = rawHtml.indexOf("-->", i + 4);
                i = close === -1 ? len : close + 3;
                continue;
            }
            const tagEnd = findHtmlTagEnd(rawHtml, i + 1);
            if (tagEnd !== -1) {
                i = tagEnd + 1;
                continue;
            }
        }
        if (rawHtml[i] === "&") {
            HTML_ENTITY_RE.lastIndex = i;
            const em = HTML_ENTITY_RE.exec(rawHtml);
            if (em && em.index === i) {
                const decoded = decodeHtmlEntitiesBasic(em[0]).replace(/\u00a0/g, " ");
                for (let k = 0; k < decoded.length; k++) {
                    units.push({ start: i, end: i + em[0].length });
                }
                visibleText += decoded;
                i += em[0].length;
                continue;
            }
        }
        const ch = rawHtml[i] === "\u00a0" ? " " : rawHtml[i];
        units.push({ start: i, end: i + 1 });
        visibleText += ch;
        i++;
    }

    const trimmedStartMatch = /^\s*/.exec(visibleText);
    const leadLen = trimmedStartMatch ? trimmedStartMatch[0].length : 0;
    const trimmedVis = visibleText.slice(leadLen);
    if (!trimmedVis) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):/i.test(trimmedVis)) {
        return null;
    }

    const kvMatch = /^([^:=\n]{1,48}?)(\s*)([:=])([\s\S]*)$/.exec(trimmedVis);
    if (!kvMatch) return null;

    const label = kvMatch[1].trim();
    const sep = kvMatch[3];
    const rawAfterSep = kvMatch[4];

    if (sep === ":" && rawAfterSep.trimStart().startsWith("//")) return null;
    if (sep === ":" && /^\d{1,2}$/.test(label) && /^\d{2}/.test(rawAfterSep.trimStart())) return null;
    if (!isActiveRotatePasswordLabel(label)) return null;

    const sepVisIdx = leadLen + kvMatch[1].length + kvMatch[2].length;
    const sepUnit = units[sepVisIdx];
    if (!sepUnit) return null;

    let pos = sepUnit.end;

    // Track inline tags opened before the separator so we keep HTML balanced.
    const openStack = [];
    let scan = 0;
    while (scan < pos) {
        const lt = rawHtml.indexOf("<", scan);
        if (lt === -1 || lt >= pos) break;
        if (rawHtml.startsWith("<!--", lt)) {
            const close = rawHtml.indexOf("-->", lt + 4);
            scan = close === -1 ? pos : close + 3;
            continue;
        }
        const tm = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(rawHtml.slice(lt));
        const te = findHtmlTagEnd(rawHtml, lt + 1);
        if (!tm || te === -1 || te >= pos) {
            scan = lt + 1;
            continue;
        }
        const isClose = tm[1] === "/";
        const tag = tm[2].toLowerCase();
        const attrStr = rawHtml.slice(lt + tm[0].length, te);
        const selfClosing = /\/\s*$/.test(attrStr) || ROTATE_VOID_TAGS.has(tag);
        if (!isClose && !selfClosing) {
            openStack.push(tag);
        } else if (isClose) {
            for (let k = openStack.length - 1; k >= 0; k--) {
                if (openStack[k] === tag) {
                    openStack.length = k;
                    break;
                }
            }
        }
        scan = te + 1;
    }

    // Consume immediate closing inline tags that belong to the label (e.g. </strong> after "Password:").
    while (pos < len && openStack.length > 0) {
        if (rawHtml.startsWith("<!--", pos)) {
            const close = rawHtml.indexOf("-->", pos + 4);
            if (close === -1) break;
            pos = close + 3;
            continue;
        }
        const closeTagMatch = /^<\/([A-Za-z][A-Za-z0-9:-]*)\s*>/.exec(rawHtml.slice(pos));
        if (!closeTagMatch) break;
        const closeName = closeTagMatch[1].toLowerCase();
        if (openStack[openStack.length - 1] !== closeName) break;
        openStack.pop();
        pos += closeTagMatch[0].length;
    }

    // Consume leading horizontal whitespace / &nbsp; right after the label/colon.
    while (pos < len) {
        if (rawHtml[pos] === " " || rawHtml[pos] === "\t") {
            pos++;
            continue;
        }
        const nbspMatch = /^(?:&nbsp;|&#160;|&#x0*a0;)/i.exec(rawHtml.slice(pos));
        if (nbspMatch) {
            pos += nbspMatch[0].length;
            continue;
        }
        break;
    }

    // Peel matching trailing closing tags for any inline tags still open from the prefix
    // (e.g. <strong>Password: oldPass</strong> -> suffixHtml preserves </strong>).
    let endPos = len;
    while (openStack.length > 0 && endPos > pos) {
        const expectedTag = openStack[openStack.length - 1];
        const tail = rawHtml.slice(pos, endPos);
        const closeRe = new RegExp(`</${expectedTag}\\s*>\\s*$`, "i");
        const m = closeRe.exec(tail);
        if (!m) break;
        endPos -= m[0].length;
        openStack.pop();
    }

    const prefixHtml = rawHtml.slice(0, pos);
    const valueHtml = rawHtml.slice(pos, endPos);
    const suffixHtml = rawHtml.slice(endPos);

    let oldPassword = stripTagsAndDecode(valueHtml).trim();
    if (oldPassword.startsWith("||") && oldPassword.endsWith("||") && oldPassword.length > 4) {
        oldPassword = oldPassword.slice(2, -2).trim();
    }

    return { label, prefixHtml, valueHtml, suffixHtml, oldPassword };
}

const ROTATE_STANDALONE_NON_VALUE_LABEL_RE =
    /^(?:website|url|site|login(?:\s*url)?|portal|host(?:\s*\/\s*endpoint)?|endpoint|link|app(?:\s*url)?|web(?:\s*site|\s*address)?|domain|user\s*(?:name|id)?|login(?:\s*(?:id|name))?|e-?mail(?:\s*(?:address|id))?|account\s*(?:id|name)|customer\s*id|client\s*id|member\s*id|crn|handle|uid|id|notes?|2fa|totp|otp|authenticator|mfa)(?:\s+(?:secret|key|code|seed|uri|token|setup))?$/i;

function parseStandalonePasswordLabelSegment(rawHtml) {
    const visible = stripTagsAndDecode(rawHtml).trim().replace(/^[-*•]\s+/, "");
    if (!visible || visible.length > 48) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):/i.test(visible)) {
        return null;
    }
    const hasColon = /[:=]\s*$/.test(visible);
    const label = visible.replace(/\s*[:=]\s*$/, "").trim();
    if (!label || label.includes(":") || label.includes("=")) return null;
    if (!isActiveRotatePasswordLabel(label)) return null;
    return { label, hasColon };
}

function tryExtractNextLinePasswordValue(sourceHtml, labelSeg, labelInfo, nextSeg) {
    if (!labelSeg || !nextSeg) return null;

    // Never pair across horizontal rules or explicit heading tags.
    const between = sourceHtml.slice(labelSeg.end, nextSeg.start);
    if (/<(?:hr|h[1-6])\b/i.test(between)) return null;

    const hadBlankBetween =
        /\r?\n[ \t]*\r?\n/.test(between) ||
        /<(?:div|p)\b[^>]*>\s*(?:<br\s*\/?>\s*)?<\/(?:div|p)\s*>/i.test(between) ||
        /<br\s*\/?>\s*<br\s*\/?>/i.test(between);

    const trimmedRaw = nextSeg.rawHtml.trim();
    const visible = stripTagsAndDecode(trimmedRaw).trim();
    if (!visible) return null;

    const isPipeMasked = visible.startsWith("||") && visible.endsWith("||") && visible.length > 4;
    const isWholeSecretSpan =
        /^<span\b[^>]*\bclass="[^"]*\bsecret-mask\b[^"]*"[^>]*>[\s\S]*<\/span\s*>$/i.test(trimmedRaw);
    const isWholeMasked = isWholeSecretSpan || isPipeMasked;

    if (!isWholeMasked) {
        // Never consume another key-value line (e.g. "App Password: ...", "Previous password (...): ...", "Notes: ...").
        if (splitKeyValueLine(visible)) return null;
        const noBullet = visible.replace(/^[-*•]\s+/, "");
        if (/^[A-Za-z][A-Za-z0-9\s/()#-]{0,36}:\s*$/.test(noBullet)) return null;
        const strippedLabel = noBullet.replace(/\s*[:=]\s*$/, "").trim();
        if (
            ROTATE_STANDALONE_NON_VALUE_LABEL_RE.test(strippedLabel) ||
            isActiveRotatePasswordLabel(strippedLabel) ||
            isPreviousPasswordLabel(strippedLabel)
        ) {
            return null;
        }
        // Never swallow URLs or bare email addresses as a password value.
        if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):/i.test(noBullet)) {
            return null;
        }
        if (/^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$/.test(noBullet)) {
            return null;
        }
        if (noBullet.length > 128) return null;
        const words = noBullet.split(/\s+/);
        if (hadBlankBetween && words.length > 1) return null;
        if (!labelInfo.hasColon && words.length >= 4 && !/[0-9!@#$%^&*_\-+=?~]/.test(noBullet)) {
            return null;
        }
    }

    let oldPassword = visible;
    if (isPipeMasked) {
        oldPassword = visible.slice(2, -2).trim();
    }
    return { oldPassword };
}

/**
 * Pure HTML password rotation helper (Browser + Node 22, zero DOM dependency).
 * Finds the active Password / Passphrase / Passcode / Pwd / Login Password line
 * — supporting both same-line (`Password: value`) and multi-line (`Password` ↵
 * `value`) blocks while strictly skipping Previous password* lines and
 * non-password secrets like 2FA, PIN, CVV, Recovery — replaces the value with
 * an escaped `.secret-mask` span, and appends a timestamped
 * `Previous password (YYYY-MM-DD):` archive line when the prior password is
 * non-empty, non-placeholder, and distinct.
 *
 * @param {string} html
 * @param {string} newPassword
 * @param {{ dateStr?: string, targetLineIndex?: number|null, targetOccurrence?: number|null, escapeHtmlFn?: (s: string) => string }} [options]
 * @returns {{ updated: boolean, reason?: string, html: string, oldPassword?: string, archivedOld?: boolean, dateStr?: string }}
 */
export function rotatePasswordInHtml(html, newPassword, options = {}) {
    const sourceHtml = typeof html === "string" ? html : "";

    if (typeof newPassword !== "string" || newPassword.trim().length === 0) {
        return { updated: false, reason: "empty_new_password", html: sourceHtml };
    }

    if (!sourceHtml.trim() || sourceHtml.trimStart().startsWith("data:")) {
        return { updated: false, reason: "no_password_line", html: sourceHtml };
    }

    const esc = typeof options?.escapeHtmlFn === "function"
        ? options.escapeHtmlFn
        : defaultEscapeHtml;

    const dateStr =
        typeof options?.dateStr === "string" && options.dateStr.trim().length > 0
            ? options.dateStr.trim()
            : getLocalIsoDate();

    const targetLineIndex =
        typeof options?.targetLineIndex === "number" &&
        Number.isInteger(options.targetLineIndex) &&
        options.targetLineIndex >= 0
            ? options.targetLineIndex
            : null;

    const hasTargetOccurrence =
        options?.targetOccurrence !== undefined && options?.targetOccurrence !== null;
    const targetOccurrence =
        hasTargetOccurrence &&
        typeof options.targetOccurrence === "number" &&
        Number.isInteger(options.targetOccurrence) &&
        options.targetOccurrence >= 0
            ? options.targetOccurrence
            : (hasTargetOccurrence ? -1 : null);

    const segments = extractHtmlLineSegments(sourceHtml);
    if (segments.length === 0) {
        return { updated: false, reason: "no_password_line", html: sourceHtml };
    }

    // Collect ordered active password candidates (same-line + multi-line label -> next-line value).
    const candidates = [];
    for (let idx = 0; idx < segments.length; idx++) {
        const seg = segments[idx];
        const parsed = parsePasswordLineSegment(seg.rawHtml);
        if (parsed) {
            if (parsed.oldPassword.length > 0) {
                candidates.push({
                    kind: "inline",
                    segIndex: idx,
                    valueSegIndex: idx,
                    seg,
                    parsed,
                    oldPassword: parsed.oldPassword,
                });
                continue;
            }
            // Empty same-line label (e.g. "<strong>Password:</strong>"): check next line for value first.
            if (idx + 1 < segments.length) {
                const mlVal = tryExtractNextLinePasswordValue(
                    sourceHtml,
                    seg,
                    { label: parsed.label, hasColon: true },
                    segments[idx + 1]
                );
                if (mlVal) {
                    candidates.push({
                        kind: "multiline",
                        segIndex: idx,
                        valueSegIndex: idx + 1,
                        seg,
                        valueSeg: segments[idx + 1],
                        label: parsed.label,
                        oldPassword: mlVal.oldPassword,
                    });
                    idx++;
                    continue;
                }
            }
            candidates.push({
                kind: "inline",
                segIndex: idx,
                valueSegIndex: idx,
                seg,
                parsed,
                oldPassword: "",
            });
            continue;
        }

        // Standalone password label without colon (e.g. "<div>Password</div><div>Pajuhf187</div>").
        const standalone = parseStandalonePasswordLabelSegment(seg.rawHtml);
        if (standalone && idx + 1 < segments.length) {
            const mlVal = tryExtractNextLinePasswordValue(
                sourceHtml,
                seg,
                standalone,
                segments[idx + 1]
            );
            if (mlVal) {
                candidates.push({
                    kind: "multiline",
                    segIndex: idx,
                    valueSegIndex: idx + 1,
                    seg,
                    valueSeg: segments[idx + 1],
                    label: standalone.label,
                    oldPassword: mlVal.oldPassword,
                });
                idx++;
            }
        }
    }

    if (candidates.length === 0) {
        return { updated: false, reason: "no_password_line", html: sourceHtml };
    }

    let chosen = null;
    if (targetLineIndex !== null) {
        chosen =
            candidates.find(
                (c) => c.segIndex === targetLineIndex || c.valueSegIndex === targetLineIndex
            ) || null;
    } else if (targetOccurrence !== null) {
        chosen =
            targetOccurrence >= 0 && targetOccurrence < candidates.length
                ? candidates[targetOccurrence]
                : null;
    } else {
        chosen = candidates.find((c) => c.oldPassword.length > 0) || candidates[0];
    }

    if (!chosen) {
        return { updated: false, reason: "no_password_line", html: sourceHtml };
    }

    const maskedNew = `<span class="secret-mask">${esc(newPassword)}</span>`;
    let updatedHtml;

    if (chosen.kind === "multiline") {
        const leadWsMatch = /^[ \t]*/.exec(chosen.valueSeg.rawHtml);
        const leadWs = leadWsMatch ? leadWsMatch[0] : "";
        const replacedSegment = leadWs + maskedNew;
        updatedHtml =
            sourceHtml.slice(0, chosen.valueSeg.start) +
            replacedSegment +
            sourceHtml.slice(chosen.valueSeg.end);
    } else {
        const hasTrailingSpace =
            /[ \t]$/.test(chosen.parsed.prefixHtml) ||
            /(?:&nbsp;|&#160;|&#x0*a0;)$/i.test(chosen.parsed.prefixHtml);
        const spacer = hasTrailingSpace ? "" : " ";
        const replacedSegment =
            chosen.parsed.prefixHtml + spacer + maskedNew + chosen.parsed.suffixHtml;
        updatedHtml =
            sourceHtml.slice(0, chosen.seg.start) +
            replacedSegment +
            sourceHtml.slice(chosen.seg.end);
    }

    const oldPassword = chosen.oldPassword;
    const shouldArchive =
        oldPassword.length > 0 &&
        !isArchiveSkipPlaceholder(oldPassword) &&
        oldPassword !== newPassword;

    if (shouldArchive) {
        const archiveLine =
            `<div><strong>Previous password (${esc(dateStr)}):</strong> <span class="secret-mask">${esc(oldPassword)}</span></div>`;
        updatedHtml += archiveLine;
    }

    return {
        updated: true,
        html: updatedHtml,
        oldPassword,
        archivedOld: shouldArchive,
        dateStr,
    };
}

