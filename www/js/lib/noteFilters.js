// Smart Filter Pills classification, filtering, and counting helpers
// for eNotesMgr (Phase 6 Wave A #11).
// Pure ESM, zero external dependencies, zero DOM requirements, Node 22 safe.

import { isSensitiveContent } from "./sensitiveNote.js";
import { extractAllLoginsFromHtml } from "./loginParser.js";
import { extractTotpSpecsFromHtml } from "./authenticatorHub.js";

export const SMART_FILTER_KEYS = Object.freeze([
    "all",
    "pinned",
    "logins",
    "totp",
    "files",
    "sensitive",
]);

export const SMART_FILTER_LABELS = Object.freeze({
    all: "All",
    pinned: "Pinned",
    logins: "Logins",
    totp: "2FA",
    files: "Files",
    sensitive: "Sensitive",
});

function toIdSet(pinnedIds) {
    if (!pinnedIds) return new Set();
    if (pinnedIds instanceof Set) return pinnedIds;
    if (typeof pinnedIds[Symbol.iterator] === "function") {
        return new Set(pinnedIds);
    }
    return new Set();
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

/**
 * Classify a single vault entry into smart filter flags.
 * Uses metadata for `isPinned`, `isFile`, and `isSensitive`.
 * For normal rich-text notes in `ramNoteTexts` (and an unlocked `activeUnlockedNote`),
 * inspects decrypted in-RAM content for logins and 2FA/TOTP entries.
 * Strictly NEVER inspects locked sensitive notes or sensitive envelopes.
 *
 * @param {object} entry
 * @param {{
 *   pinnedIds?: Set<string>|Iterable<string>|null,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   activeUnlockedNote?: { id: string, name?: string, html: string, isSensitive?: boolean, isUnlocked?: boolean }|null
 * }} [ctx]
 * @returns {{ isPinned: boolean, isLogin: boolean, hasTotp: boolean, isFile: boolean, isSensitive: boolean }}
 */
export function classifyEntrySmartFlags(
    entry,
    { pinnedIds = null, ramNoteTexts = null, activeUnlockedNote = null } = {}
) {
    if (!entry || typeof entry !== "object" || typeof entry.id !== "string" || !entry.id) {
        return {
            isPinned: false,
            isLogin: false,
            hasTotp: false,
            isFile: false,
            isSensitive: false,
        };
    }

    const pinnedSet = toIdSet(pinnedIds);
    const meta = entry.meta || entry.appProperties || null;
    const isPinned = pinnedSet.has(entry.id);
    const isSensitive = Boolean(entry.sensitive === true || (meta && meta.Sensitive === "yes"));
    const isFile = Boolean(
        meta &&
        typeof meta.FileType === "string" &&
        meta.FileType !== "" &&
        meta.FileType !== "richtext"
    );

    let isLogin = false;
    let hasTotp = false;

    if (!isFile) {
        let safeHtml = null;
        if (isSensitive) {
            if (
                activeUnlockedNote &&
                activeUnlockedNote.id === entry.id &&
                activeUnlockedNote.isUnlocked === true &&
                typeof activeUnlockedNote.html === "string" &&
                !isSensitiveContent(activeUnlockedNote.html) &&
                !activeUnlockedNote.html.trimStart().startsWith("data:")
            ) {
                safeHtml = activeUnlockedNote.html;
            }
        } else {
            const fromActive =
                activeUnlockedNote &&
                activeUnlockedNote.id === entry.id &&
                activeUnlockedNote.isUnlocked === true &&
                typeof activeUnlockedNote.html === "string"
                    ? activeUnlockedNote.html
                    : null;
            const candidate = fromActive !== null ? fromActive : getRamText(ramNoteTexts, entry.id);
            if (
                typeof candidate === "string" &&
                candidate.trim() &&
                !isSensitiveContent(candidate) &&
                !candidate.trimStart().startsWith("data:")
            ) {
                safeHtml = candidate;
            }
        }

        if (safeHtml) {
            const totpSpecs = extractTotpSpecsFromHtml(safeHtml);
            hasTotp = totpSpecs.length > 0;
            const loginRes = extractAllLoginsFromHtml(safeHtml, entry.name || "");
            const loginItems = Array.isArray(loginRes && loginRes.logins) ? loginRes.logins : [];
            isLogin = loginItems.some((item) =>
                Boolean(
                    item &&
                    (
                        (typeof item.password === "string" && item.password.trim()) ||
                        (typeof item.username === "string" && item.username.trim())
                    )
                )
            );
        }
    }

    return {
        isPinned,
        isLogin,
        hasTotp,
        isFile,
        isSensitive,
    };
}

function matchesFilter(flags, filterKey) {
    switch (filterKey) {
        case "pinned":
            return flags.isPinned;
        case "logins":
            return flags.isLogin;
        case "totp":
            return flags.hasTotp;
        case "files":
            return flags.isFile;
        case "sensitive":
            return flags.isSensitive;
        case "all":
        default:
            return true;
    }
}

/**
 * Filter an array of vault entries by one of `SMART_FILTER_KEYS`.
 *
 * @param {Array<object>} entries
 * @param {string} filterKey
 * @param {{
 *   pinnedIds?: Set<string>|Iterable<string>|null,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   activeUnlockedNote?: object|null
 * }} [ctx]
 * @returns {Array<object>}
 */
export function filterEntriesBySmartFilter(entries, filterKey = "all", ctx = {}) {
    if (!Array.isArray(entries)) return [];
    const key = typeof filterKey === "string" && SMART_FILTER_KEYS.includes(filterKey)
        ? filterKey
        : "all";
    if (key === "all") return entries.slice();
    const pinnedSet = toIdSet(ctx && ctx.pinnedIds);
    const normCtx = { ...ctx, pinnedIds: pinnedSet };
    return entries.filter((entry) => matchesFilter(classifyEntrySmartFlags(entry, normCtx), key));
}

/**
 * Compute per-filter entry counts across all `SMART_FILTER_KEYS` in a single pass.
 *
 * @param {Array<object>} entries
 * @param {{
 *   pinnedIds?: Set<string>|Iterable<string>|null,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   activeUnlockedNote?: object|null
 * }} [ctx]
 * @returns {{ all: number, pinned: number, logins: number, totp: number, files: number, sensitive: number }}
 */
export function countEntriesBySmartFilter(entries, ctx = {}) {
    const counts = {
        all: 0,
        pinned: 0,
        logins: 0,
        totp: 0,
        files: 0,
        sensitive: 0,
    };
    if (!Array.isArray(entries) || entries.length === 0) return counts;

    const pinnedSet = toIdSet(ctx && ctx.pinnedIds);
    const normCtx = { ...ctx, pinnedIds: pinnedSet };

    for (const entry of entries) {
        if (!entry || typeof entry.id !== "string" || !entry.id) continue;
        counts.all++;
        const flags = classifyEntrySmartFlags(entry, normCtx);
        if (flags.isPinned) counts.pinned++;
        if (flags.isLogin) counts.logins++;
        if (flags.hasTotp) counts.totp++;
        if (flags.isFile) counts.files++;
        if (flags.isSensitive) counts.sensitive++;
    }
    return counts;
}
