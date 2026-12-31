// Expiry & Renewal tracker and zero-secret RFC 5545 .ics calendar exporter
// for eNotesMgr. Pure ESM, zero external dependencies, zero DOM sinks,
// compatible with modern browsers and Node 22.

import { htmlToDiffLines } from "./diff.js";
import { isSensitiveContent } from "./sensitiveNote.js";

export const DEFAULT_EXPIRY_SOON_DAYS = 30;
export const DEFAULT_EXPIRY_UPCOMING_DAYS = 60;

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const MONTH_YEAR_RE = /^(\d{1,2})\/(\d{2}|\d{4})$/;
const MS_PER_DAY = 86_400_000;

// Matches labeled expiry/renewal lines and inline expressions:
//   Expires: YYYY-MM-DD | Expiry: YYYY-MM-DD | Valid Until: YYYY-MM-DD |
//   Renewal: YYYY-MM-DD | Exp: MM/YY | Expiry: MM/YYYY | Passport Expires: ...
const EXPIRY_KEYWORD = "(?:expir(?:es|y|ation)(?:\\s+(?:date|on))?|valid\\s+(?:until|thru|through)|good\\s+thru|renew(?:al(?:\\s+date)?|s(?:\\s+on)?)|exp\\.?)";
const EXPIRY_MATCH_RE = new RegExp(
    `(?:(?:^|[,;|(]\\s*)((?:[A-Za-z0-9][A-Za-z0-9/\\-]{0,16}\\s+){0,2}${EXPIRY_KEYWORD})|\\b(${EXPIRY_KEYWORD}))\\s*[:=]\\s*(?:\\|\\|\\s*)?(\\d{4}-\\d{2}-\\d{2}|\\d{1,2}\\/\\d{2}(?:\\d{2})?)(?:\\s*\\|\\|)?(?=$|[\\s,;.)\\]|])`,
    "gi"
);

const utf8Encoder = new TextEncoder();

function pad2(n) {
    return String(n).padStart(2, "0");
}

function pad4(n) {
    return String(n).padStart(4, "0");
}

function parseIsoParts(str) {
    if (typeof str !== "string") return null;
    const m = ISO_DATE_RE.exec(str);
    if (!m) return null;
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) {
        return null;
    }
    const d = new Date(0);
    d.setUTCFullYear(year, month - 1, day);
    d.setUTCHours(0, 0, 0, 0);
    if (
        d.getUTCFullYear() !== year ||
        d.getUTCMonth() !== month - 1 ||
        d.getUTCDate() !== day
    ) {
        return null;
    }
    return { year, month, day, utcMs: d.getTime() };
}

function todayIsoLocal() {
    const now = new Date();
    return `${pad4(now.getFullYear())}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())}`;
}

function lastDayOfMonthIso(year, month) {
    if (!Number.isInteger(year) || year < 1 || year > 9999) return null;
    if (!Number.isInteger(month) || month < 1 || month > 12) return null;
    const d = new Date(0);
    d.setUTCFullYear(year, month, 0);
    d.setUTCHours(0, 0, 0, 0);
    const lastDay = d.getUTCDate();
    return `${pad4(year)}-${pad2(month)}-${pad2(lastDay)}`;
}

function normalizeDateToken(raw) {
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (isValidIsoDate(trimmed)) return trimmed;

    const my = MONTH_YEAR_RE.exec(trimmed);
    if (my) {
        const month = Number(my[1]);
        const yearStr = my[2];
        const year = yearStr.length === 2 ? 2000 + Number(yearStr) : Number(yearStr);
        return lastDayOfMonthIso(year, month);
    }
    return null;
}

/**
 * Validate a strict YYYY-MM-DD ISO calendar date (rejecting impossible dates
 * such as 2026-02-30 or 2026-02-29 in non-leap years).
 * @param {string} str
 * @returns {boolean}
 */
export function isValidIsoDate(str) {
    return parseIsoParts(str) !== null;
}

/**
 * Extract expiry and renewal dates from plain text or note HTML.
 * Supports Expires:, Expiry:, Valid Until:, Renewal:, and Exp: MM/YY or MM/YYYY
 * (converting MM/YY and MM/YYYY to the last calendar day of that month).
 * Deduplicates by (date, label).
 * @param {string} text
 * @returns {Array<{ date: string, label: string, raw: string }>}
 */
export function extractExpiriesFromText(text) {
    if (typeof text !== "string" || text.length === 0) return [];
    if (isSensitiveContent(text)) return [];
    if (text.trimStart().startsWith("data:")) return [];

    const lines = htmlToDiffLines(text);
    const seen = new Set();
    const results = [];

    for (const line of lines) {
        if (!line) continue;
        EXPIRY_MATCH_RE.lastIndex = 0;
        let match;
        while ((match = EXPIRY_MATCH_RE.exec(line)) !== null) {
            const rawLabel = match[1] || match[2] || "";
            const label = rawLabel.replace(/\s+/g, " ").trim().replace(/\.$/, "");
            const raw = (match[3] || "").trim();
            const isoDate = normalizeDateToken(raw);
            if (!isoDate || !isValidIsoDate(isoDate)) continue;

            const dedupKey = `${isoDate}\u0000${label.toLowerCase()}`;
            if (seen.has(dedupKey)) continue;
            seen.add(dedupKey);

            results.push({ date: isoDate, label, raw });
        }
    }

    return results;
}

/**
 * Classify an ISO expiry date relative to todayIso into "expired", "soon",
 * "upcoming", or "ok", along with integer daysRemaining.
 * Returns null if isoDate or todayIso is invalid.
 * @param {string} isoDate
 * @param {string} [todayIso]
 * @param {{ soonDays?: number, upcomingDays?: number }} [options]
 * @returns {{ status: "expired"|"soon"|"upcoming"|"ok", daysRemaining: number } | null}
 */
export function classifyExpiry(
    isoDate,
    todayIso = todayIsoLocal(),
    { soonDays = DEFAULT_EXPIRY_SOON_DAYS, upcomingDays = DEFAULT_EXPIRY_UPCOMING_DAYS } = {}
) {
    const target = parseIsoParts(isoDate);
    const today = parseIsoParts(todayIso);
    if (!target || !today) return null;

    const daysRemaining = Math.round((target.utcMs - today.utcMs) / MS_PER_DAY);
    let status;
    if (daysRemaining < 0) {
        status = "expired";
    } else if (daysRemaining <= soonDays) {
        status = "soon";
    } else if (daysRemaining <= upcomingDays) {
        status = "upcoming";
    } else {
        status = "ok";
    }
    return { status, daysRemaining };
}

function getDecryptedText(decryptedTextsMap, noteId) {
    if (!decryptedTextsMap) return null;
    if (decryptedTextsMap instanceof Map) {
        const val = decryptedTextsMap.get(noteId);
        return typeof val === "string" ? val : null;
    }
    if (typeof decryptedTextsMap === "object" && Object.prototype.hasOwnProperty.call(decryptedTextsMap, noteId)) {
        const val = decryptedTextsMap[noteId];
        return typeof val === "string" ? val : null;
    }
    return null;
}

function normalizeExplicitEntries(raw) {
    if (!raw) return [];
    const list = Array.isArray(raw) ? raw : [raw];
    const out = [];
    for (const entry of list) {
        if (typeof entry === "string") {
            const iso = normalizeDateToken(entry);
            if (iso) out.push({ date: iso, label: "Expiry" });
        } else if (entry && typeof entry === "object") {
            const iso = normalizeDateToken(entry.date || entry.isoDate || "");
            if (iso) {
                const label = typeof entry.label === "string" && entry.label.trim()
                    ? entry.label.trim()
                    : "Expiry";
                out.push({ date: iso, label });
            }
        }
    }
    return out;
}

/**
 * Merge explicit expiries from settingsJson.note_expiries[id] with dates
 * auto-extracted from decrypted note texts (skipping locked sensitive notes).
 * Returns items sorted soonest-first plus summary counts.
 * @param {Array<{ id: string, name: string, appProperties?: object }>} files
 * @param {object|null|undefined} settingsJson
 * @param {Map<string, string>|Record<string, string>|null|undefined} decryptedTextsMap
 * @param {string} [todayIso]
 * @returns {{
 *   expired: number,
 *   soon: number,
 *   upcoming: number,
 *   ok: number,
 *   items: Array<{
 *     noteId: string,
 *     noteName: string,
 *     date: string,
 *     label: string,
 *     source: "explicit"|"extracted",
 *     status: "expired"|"soon"|"upcoming"|"ok",
 *     daysRemaining: number
 *   }>
 * }}
 */
export function collectVaultExpiries(
    files,
    settingsJson,
    decryptedTextsMap,
    todayIso = todayIsoLocal()
) {
    const fileList = Array.isArray(files) ? files : [];
    const explicitMap =
        settingsJson &&
        typeof settingsJson === "object" &&
        settingsJson.note_expiries &&
        typeof settingsJson.note_expiries === "object"
            ? settingsJson.note_expiries
            : {};

    const items = [];

    for (const file of fileList) {
        if (!file || typeof file.id !== "string" || !file.id) continue;
        const noteId = file.id;
        const noteName = typeof file.name === "string" && file.name ? file.name : "Untitled";
        const explicitDates = new Set();
        const seenNoteEntries = new Set();

        // 1. Explicit expiries stored in encrypted settings.json.
        const rawExplicit = Object.prototype.hasOwnProperty.call(explicitMap, noteId)
            ? explicitMap[noteId]
            : null;
        for (const entry of normalizeExplicitEntries(rawExplicit)) {
            const cls = classifyExpiry(entry.date, todayIso);
            if (!cls) continue;
            const key = `${entry.date}\u0000${entry.label.toLowerCase()}`;
            if (seenNoteEntries.has(key)) continue;
            seenNoteEntries.add(key);
            explicitDates.add(entry.date);
            items.push({
                noteId,
                noteName,
                date: entry.date,
                label: entry.label,
                source: "explicit",
                status: cls.status,
                daysRemaining: cls.daysRemaining,
            });
        }

        // 2. Auto-extracted expiries from decrypted note text (never locked sensitive notes).
        const text = getDecryptedText(decryptedTextsMap, noteId);
        if (!text || isSensitiveContent(text)) continue;

        for (const extracted of extractExpiriesFromText(text)) {
            // Avoid duplicating a date already recorded explicitly for this note.
            if (explicitDates.has(extracted.date)) continue;
            const key = `${extracted.date}\u0000${extracted.label.toLowerCase()}`;
            if (seenNoteEntries.has(key)) continue;
            seenNoteEntries.add(key);

            const cls = classifyExpiry(extracted.date, todayIso);
            if (!cls) continue;
            items.push({
                noteId,
                noteName,
                date: extracted.date,
                label: extracted.label,
                source: "extracted",
                status: cls.status,
                daysRemaining: cls.daysRemaining,
            });
        }
    }

    items.sort((a, b) => {
        if (a.daysRemaining !== b.daysRemaining) return a.daysRemaining - b.daysRemaining;
        const nameCmp = a.noteName.localeCompare(b.noteName, undefined, { sensitivity: "base" });
        if (nameCmp !== 0) return nameCmp;
        return a.label.localeCompare(b.label, undefined, { sensitivity: "base" });
    });

    let expired = 0;
    let soon = 0;
    let upcoming = 0;
    let ok = 0;
    for (const item of items) {
        if (item.status === "expired") expired++;
        else if (item.status === "soon") soon++;
        else if (item.status === "upcoming") upcoming++;
        else ok++;
    }

    return { expired, soon, upcoming, ok, items };
}

function escapeIcsText(text) {
    return String(text)
        .replace(/\\/g, "\\\\")
        .replace(/;/g, "\\;")
        .replace(/,/g, "\\,")
        .replace(/\r\n|\r|\n/g, "\\n");
}

function foldIcsLine(line) {
    const maxOctets = 75;
    if (utf8Encoder.encode(line).length <= maxOctets) return line;

    const out = [];
    let current = "";
    let currentOctets = 0;
    let limit = maxOctets;

    for (const ch of line) {
        const chOctets = utf8Encoder.encode(ch).length;
        if (currentOctets + chOctets > limit && current.length > 0) {
            out.push(current);
            current = " " + ch;
            currentOctets = 1 + chOctets;
            limit = maxOctets;
        } else {
            current += ch;
            currentOctets += chOctets;
        }
    }
    if (current.length > 0) out.push(current);
    return out.join("\r\n");
}

function formatUtcStamp(date) {
    return (
        `${pad4(date.getUTCFullYear())}${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}` +
        `T${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`
    );
}

function fnv1aHex(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
}

/**
 * Build a valid RFC 5545 .ics calendar reminder for an expiry date.
 * Zero-secret guarantee: accepts ONLY { title, isoDate, alarmDaysBefore } and
 * never embeds note contents, passwords, card numbers, or ID numbers.
 * @param {{ title: string, isoDate: string, alarmDaysBefore?: number }} params
 * @returns {string}
 */
export function buildSafeCalendarIcs({ title, isoDate, alarmDaysBefore = 7 } = {}) {
    const parsed = parseIsoParts(isoDate);
    if (!parsed) {
        throw new Error(`Invalid ISO date: ${isoDate}`);
    }

    const cleanTitle =
        typeof title === "string"
            ? title.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, " ").trim()
            : "";
    const summaryText = cleanTitle || "Expiry Reminder";

    const startYmd = `${pad4(parsed.year)}${pad2(parsed.month)}${pad2(parsed.day)}`;
    const nextDay = new Date(parsed.utcMs + MS_PER_DAY);
    const endYmd = `${pad4(nextDay.getUTCFullYear())}${pad2(nextDay.getUTCMonth() + 1)}${pad2(nextDay.getUTCDate())}`;

    const daysBefore = Number.isFinite(Number(alarmDaysBefore))
        ? Math.max(0, Math.min(365, Math.round(Number(alarmDaysBefore))))
        : 7;

    const uidHash = fnv1aHex(`${startYmd}:${summaryText}`);
    const dtstamp = formatUtcStamp(new Date());
    const safeDescription = "Reminder exported from eNotesMgr. Open eNotesMgr to view details.";
    const alarmTrigger = daysBefore > 0 ? `-P${daysBefore}D` : "PT0S";

    const lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//eNotesMgr//Expiry Reminder//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "BEGIN:VEVENT",
        `UID:enotesmgr-expiry-${startYmd}-${uidHash}@enotesmgr.local`,
        `DTSTAMP:${dtstamp}`,
        `DTSTART;VALUE=DATE:${startYmd}`,
        `DTEND;VALUE=DATE:${endYmd}`,
        `SUMMARY:${escapeIcsText(summaryText)}`,
        `DESCRIPTION:${escapeIcsText(safeDescription)}`,
        "BEGIN:VALARM",
        "ACTION:DISPLAY",
        `TRIGGER:${alarmTrigger}`,
        `DESCRIPTION:${escapeIcsText(safeDescription)}`,
        "END:VALARM",
        "END:VEVENT",
        "END:VCALENDAR",
    ];

    return lines.map(foldIcsLine).join("\r\n") + "\r\n";
}
