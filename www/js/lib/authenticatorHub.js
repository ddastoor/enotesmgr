// 2FA Authenticator Hub pure aggregation, filtering, and live TOTP code engine
// for eNotesMgr (Phase 6 Wave A #10).
// Pure ESM, zero external dependencies, zero DOM requirements, Node 22 safe.

import {
    DEFAULT_TOTP_ALGORITHM,
    DEFAULT_TOTP_DIGITS,
    DEFAULT_TOTP_PERIOD,
    buildOtpAuthUri,
    computeTotp,
    parseOtpAuthUri,
} from "./totp.js";
import { parseTotpLine } from "./smartNote.js";
import { isSensitiveContent } from "./sensitiveNote.js";
import { htmlToDiffLines } from "./diff.js";

const OTPAUTH_INLINE_RE = /(?<![A-Za-z0-9])otpauth:\/\/totp\/[^\s<>"'`]+/gi;

function trimTrailingPunctuation(raw) {
    let s = raw;
    while (s.length > 0) {
        const last = s[s.length - 1];
        if (last === "." || last === "," || last === ";" || last === ":" || last === "!" || last === "?") {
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
        break;
    }
    return s;
}

function isEntryMarkedSensitive(entry) {
    if (!entry || typeof entry !== "object") return false;
    if (entry.sensitive === true) return true;
    const meta = entry.meta || entry.appProperties || null;
    return Boolean(meta && meta.Sensitive === "yes");
}

function isEntryMedia(entry) {
    if (!entry || typeof entry !== "object") return false;
    const meta = entry.meta || entry.appProperties || null;
    return Boolean(meta && typeof meta.FileType === "string" && meta.FileType !== "" && meta.FileType !== "richtext");
}

function getRamText(ramNoteTexts, noteId) {
    if (!ramNoteTexts || typeof noteId !== "string" || !noteId) return null;
    if (ramNoteTexts instanceof Map) {
        const val = ramNoteTexts.get(noteId);
        return typeof val === "string" ? val : null;
    }
    if (typeof ramNoteTexts === "object" && Object.prototype.hasOwnProperty.call(ramNoteTexts, noteId)) {
        const val = ramNoteTexts[noteId];
        return typeof val === "string" ? val : null;
    }
    return null;
}

// Deterministic non-secret ID hash so Base32 secrets never appear in DOM data-* attributes.
function hashEntryId(input) {
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < input.length; i++) {
        const ch = input.charCodeAt(i);
        h1 ^= ch;
        h1 = Math.imul(h1, 0x01000193) >>> 0;
        h2 ^= ch + i;
        h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
    }
    return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

/**
 * Extract all valid TOTP specs (both otpauth://totp/... URIs and labeled
 * Base32 TOTP/2FA/OTP/Authenticator lines) from note HTML or plain text.
 * Strictly returns [] for locked sensitive content or binary data: URLs.
 *
 * @param {string} html
 * @returns {Array<{
 *   issuer: string,
 *   account: string,
 *   label: string,
 *   uri: string,
 *   secret: string,
 *   algorithm: string,
 *   digits: number,
 *   period: number
 * }>}
 */
export function extractTotpSpecsFromHtml(html) {
    if (typeof html !== "string" || !html.trim()) return [];
    if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) return [];

    const lines = htmlToDiffLines(html);
    const specs = [];

    for (const rawLine of lines) {
        const line = typeof rawLine === "string" ? rawLine.trim() : "";
        if (!line) continue;

        let foundUriOnLine = false;
        OTPAUTH_INLINE_RE.lastIndex = 0;
        let m;
        while ((m = OTPAUTH_INLINE_RE.exec(line)) !== null) {
            const rawUri = trimTrailingPunctuation(m[0]);
            const parsed = parseOtpAuthUri(rawUri);
            if (!parsed) continue;
            foundUriOnLine = true;
            const issuer = (parsed.issuer || "").trim();
            const parsedLabel = (parsed.label || "").trim();
            const account = parsedLabel && parsedLabel.toLowerCase() !== issuer.toLowerCase()
                ? parsedLabel
                : "";
            const label = issuer && account
                ? `${issuer} \u00b7 ${account}`
                : (issuer || account || "2FA");
            specs.push({
                issuer,
                account,
                label,
                uri: rawUri,
                secret: parsed.secret,
                algorithm: parsed.algorithm || DEFAULT_TOTP_ALGORITHM,
                digits: parsed.digits || DEFAULT_TOTP_DIGITS,
                period: parsed.period || DEFAULT_TOTP_PERIOD,
            });
        }

        if (foundUriOnLine) continue;

        const parsedLine = parseTotpLine(line);
        if (parsedLine && parsedLine.secret) {
            const issuer = (parsedLine.issuer || "").trim();
            const account = "";
            const label = (parsedLine.label || issuer || "2FA").trim();
            let uri = "";
            try {
                uri = buildOtpAuthUri({
                    email: account,
                    secret: parsedLine.secret,
                    issuer: issuer || label || "eNotesMgr",
                    period: parsedLine.period || DEFAULT_TOTP_PERIOD,
                    digits: parsedLine.digits || DEFAULT_TOTP_DIGITS,
                    algorithm: parsedLine.algorithm || DEFAULT_TOTP_ALGORITHM,
                });
            } catch {
                uri = "";
            }
            specs.push({
                issuer,
                account,
                label,
                uri,
                secret: parsedLine.secret,
                algorithm: parsedLine.algorithm || DEFAULT_TOTP_ALGORITHM,
                digits: parsedLine.digits || DEFAULT_TOTP_DIGITS,
                period: parsedLine.period || DEFAULT_TOTP_PERIOD,
            });
        }
    }

    return specs;
}

/**
 * Collect all 2FA TOTP entries across normal notes present in `ramNoteTexts`
 * plus the currently unlocked note (`activeUnlockedNote`, including when it is
 * an unlocked Sensitive Note). Strictly skips any locked Sensitive Note or
 * encrypted sensitive envelope.
 *
 * @param {{
 *   entries?: Array<{ id: string, name: string, meta?: object, appProperties?: object }>,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   activeUnlockedNote?: { id: string, name: string, html: string, isSensitive?: boolean, isUnlocked?: boolean }|null
 * }} [params]
 * @returns {Array<{
 *   id: string,
 *   noteId: string,
 *   noteName: string,
 *   issuer: string,
 *   account: string,
 *   label: string,
 *   uri: string,
 *   secret: string,
 *   algorithm: string,
 *   digits: number,
 *   period: number,
 *   isFromSensitive: boolean
 * }>}
 */
export function collectAuthenticatorEntries({
    entries = [],
    ramNoteTexts = null,
    activeUnlockedNote = null,
} = {}) {
    const results = [];
    const seen = new Set();

    const addFromNote = ({ noteId, noteName, html, isFromSensitive }) => {
        if (typeof noteId !== "string" || !noteId) return;
        if (typeof html !== "string" || !html.trim()) return;
        if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) return;

        const safeNoteName = typeof noteName === "string" && noteName.trim()
            ? noteName.trim()
            : "Untitled";
        const specs = extractTotpSpecsFromHtml(html);

        for (const spec of specs) {
            const issuer = spec.issuer || "";
            const account = spec.account || "";
            const dedupKey = `${noteId}\u0000${spec.secret}\u0000${issuer.toLowerCase()}\u0000${account.toLowerCase()}`;
            if (seen.has(dedupKey)) continue;
            seen.add(dedupKey);

            const displayLabel = issuer && account
                ? `${issuer} \u00b7 ${account}`
                : (issuer || account || (spec.label && spec.label !== "2FA" ? spec.label : safeNoteName));

            results.push({
                id: `totp-${hashEntryId(dedupKey)}`,
                noteId,
                noteName: safeNoteName,
                issuer,
                account,
                label: displayLabel,
                uri: spec.uri,
                secret: spec.secret,
                algorithm: spec.algorithm,
                digits: spec.digits,
                period: spec.period,
                isFromSensitive: Boolean(isFromSensitive),
            });
        }
    };

    const entryList = Array.isArray(entries) ? entries : [];
    for (const entry of entryList) {
        if (!entry || typeof entry.id !== "string" || !entry.id) continue;
        if (isEntryMarkedSensitive(entry)) continue;
        if (isEntryMedia(entry)) continue;
        const html = getRamText(ramNoteTexts, entry.id);
        if (!html || isSensitiveContent(html)) continue;
        addFromNote({
            noteId: entry.id,
            noteName: entry.name,
            html,
            isFromSensitive: false,
        });
    }

    if (
        activeUnlockedNote &&
        typeof activeUnlockedNote === "object" &&
        activeUnlockedNote.isUnlocked === true &&
        typeof activeUnlockedNote.id === "string" &&
        activeUnlockedNote.id &&
        typeof activeUnlockedNote.html === "string" &&
        !isSensitiveContent(activeUnlockedNote.html)
    ) {
        addFromNote({
            noteId: activeUnlockedNote.id,
            noteName: activeUnlockedNote.name,
            html: activeUnlockedNote.html,
            isFromSensitive: Boolean(activeUnlockedNote.isSensitive),
        });
    }

    results.sort((a, b) => {
        const aPrimary = (a.issuer || a.noteName || "").toLowerCase();
        const bPrimary = (b.issuer || b.noteName || "").toLowerCase();
        const pCmp = aPrimary.localeCompare(bPrimary, undefined, { sensitivity: "base" });
        if (pCmp !== 0) return pCmp;
        const accCmp = (a.account || "").localeCompare(b.account || "", undefined, { sensitivity: "base" });
        if (accCmp !== 0) return accCmp;
        const noteCmp = a.noteName.localeCompare(b.noteName, undefined, { sensitivity: "base" });
        if (noteCmp !== 0) return noteCmp;
        return a.id.localeCompare(b.id);
    });

    return results;
}

/**
 * Filter collected authenticator entries by case-insensitive substring across
 * issuer, account, label, and noteName.
 *
 * @param {Array<object>} items
 * @param {string} query
 * @returns {Array<object>}
 */
export function filterAuthenticatorEntries(items, query) {
    if (!Array.isArray(items)) return [];
    const q = typeof query === "string" ? query.trim().toLowerCase() : "";
    if (!q) return items.slice();
    return items.filter((item) => {
        if (!item || typeof item !== "object") return false;
        return (
            (typeof item.issuer === "string" && item.issuer.toLowerCase().includes(q)) ||
            (typeof item.account === "string" && item.account.toLowerCase().includes(q)) ||
            (typeof item.label === "string" && item.label.toLowerCase().includes(q)) ||
            (typeof item.noteName === "string" && item.noteName.toLowerCase().includes(q))
        );
    });
}

function formatCodeWithSpaces(code) {
    if (typeof code !== "string") return "";
    if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
    if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
    if (code.length === 7) return `${code.slice(0, 3)} ${code.slice(3)}`;
    return code;
}

/**
 * Compute live TOTP code and countdown metadata for an authenticator entry.
 *
 * @param {{ secret: string, algorithm?: string, digits?: number, period?: number }} item
 * @param {number} [nowMs=Date.now()]
 * @returns {Promise<{
 *   code: string,
 *   formattedCode: string,
 *   remainingSeconds: number,
 *   period: number,
 *   progress: number
 * }>}
 */
export async function computeAuthenticatorCode(item, nowMs = Date.now()) {
    if (!item || typeof item.secret !== "string" || !item.secret) {
        throw new Error("Missing TOTP secret");
    }
    const period =
        typeof item.period === "number" && Number.isFinite(item.period) && item.period > 0
            ? Math.round(item.period)
            : DEFAULT_TOTP_PERIOD;
    const digits =
        Number.isInteger(item.digits) && item.digits >= 6 && item.digits <= 8
            ? item.digits
            : DEFAULT_TOTP_DIGITS;
    const algorithm = item.algorithm || DEFAULT_TOTP_ALGORITHM;
    const safeNowMs = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();

    const code = await computeTotp(item.secret, {
        timestampMs: safeNowMs,
        period,
        digits,
        algorithm,
    });

    const sec = Math.floor(safeNowMs / 1000);
    const elapsed = ((sec % period) + period) % period;
    const remainingSeconds = period - elapsed;
    const progress = remainingSeconds / period;

    return {
        code,
        formattedCode: formatCodeWithSpaces(code),
        remainingSeconds,
        period,
        progress,
    };
}
