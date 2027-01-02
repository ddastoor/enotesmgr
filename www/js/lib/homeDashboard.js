// Home / Landing Dashboard pure view-model builder for eNotesMgr
// (Phase 6 Wave A #21).
// Pure ESM, zero external dependencies, zero DOM requirements, Node 22 safe.

import { collectVaultExpiries } from "./expiry.js";
import { collectAuthenticatorEntries } from "./authenticatorHub.js";
import { isScratchpadNoteEntry } from "./noteSensitivity.js";

const MAX_DASHBOARD_ITEMS = 6;
const MASKED_TITLE = "\u2022\u2022\u2022\u2022\u2022\u2022";

function pad2(n) {
    return String(n).padStart(2, "0");
}

function isoDateFromMs(nowMs) {
    const d = new Date(typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now());
    const year = String(d.getFullYear()).padStart(4, "0");
    return `${year}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

function toCardItem(entry, pinnedSet, shoulderSurfing) {
    const meta = entry.meta || entry.appProperties || null;
    const isSensitive = Boolean(entry.sensitive === true || (meta && meta.Sensitive === "yes"));
    const isFile = Boolean(
        meta &&
        typeof meta.FileType === "string" &&
        meta.FileType !== "" &&
        meta.FileType !== "richtext"
    );
    const name = typeof entry.name === "string" && entry.name ? entry.name : "Untitled";
    return {
        id: entry.id,
        name,
        displayName: shoulderSurfing ? MASKED_TITLE : name,
        isSensitive,
        isFile,
        isPinned: pinnedSet.has(entry.id),
    };
}

/**
 * Build the pure Home / Landing Dashboard model from in-memory vault state.
 * Respects Shoulder-Surfing / Travel Mode by masking `displayName` to `"••••••"`
 * while preserving `id` and `name` internally for click navigation.
 *
 * @param {{
 *   entries?: Array<object>,
 *   settingsJson?: object|null,
 *   recentNoteIds?: Array<string>,
 *   ramNoteTexts?: Map<string, string>|Record<string, string>|null,
 *   activeUnlockedNote?: object|null,
 *   nowMs?: number,
 *   shoulderSurfing?: boolean
 * }} [params]
 * @returns {{
 *   totalNotes: number,
 *   pinnedNotes: Array<{ id: string, name: string, displayName: string, isSensitive: boolean, isFile: boolean, isPinned: boolean }>,
 *   recentNotes: Array<{ id: string, name: string, displayName: string, isSensitive: boolean, isFile: boolean, isPinned: boolean }>,
 *   expiringSoon: Array<{ noteId: string, noteName: string, displayName: string, date: string, label: string, displayLabel: string, status: "expired"|"soon", daysRemaining: number }>,
 *   totpCount: number,
 *   scratchpadEntry: { id: string, name: string, displayName: string } | null,
 *   shoulderSurfing: boolean
 * }}
 */
export function buildHomeDashboardModel({
    entries = [],
    settingsJson = null,
    recentNoteIds = [],
    ramNoteTexts = null,
    activeUnlockedNote = null,
    nowMs = Date.now(),
    shoulderSurfing = false,
} = {}) {
    const validEntries = (Array.isArray(entries) ? entries : []).filter(
        (e) => e && typeof e.id === "string" && e.id
    );
    const byId = new Map(validEntries.map((e) => [e.id, e]));
    const masked = Boolean(shoulderSurfing);

    const rawPinned =
        settingsJson && Array.isArray(settingsJson.pinned_ids)
            ? settingsJson.pinned_ids
            : [];
    const pinnedSet = new Set(rawPinned.filter((id) => typeof id === "string" && id));

    const pinnedNotes = validEntries
        .filter((e) => pinnedSet.has(e.id))
        .slice(0, MAX_DASHBOARD_ITEMS)
        .map((e) => toCardItem(e, pinnedSet, masked));

    const seenRecent = new Set();
    const recentNotes = [];
    for (const id of Array.isArray(recentNoteIds) ? recentNoteIds : []) {
        if (typeof id !== "string" || !id || seenRecent.has(id)) continue;
        const entry = byId.get(id);
        if (!entry) continue;
        seenRecent.add(id);
        recentNotes.push(toCardItem(entry, pinnedSet, masked));
        if (recentNotes.length >= MAX_DASHBOARD_ITEMS) break;
    }

    const todayIso = isoDateFromMs(nowMs);
    const expirySummary = collectVaultExpiries(validEntries, settingsJson, ramNoteTexts, todayIso);
    const expiringSoon = expirySummary.items
        .filter((it) => it.status === "expired" || it.status === "soon")
        .slice(0, MAX_DASHBOARD_ITEMS)
        .map((it) => ({
            noteId: it.noteId,
            noteName: it.noteName,
            displayName: masked ? MASKED_TITLE : it.noteName,
            date: it.date,
            label: it.label,
            displayLabel: masked ? MASKED_TITLE : it.label,
            status: it.status,
            daysRemaining: it.daysRemaining,
        }));

    const totpCount = collectAuthenticatorEntries({
        entries: validEntries,
        ramNoteTexts,
        activeUnlockedNote,
    }).length;

    const foundScratchpad =
        validEntries.find((e) => isScratchpadNoteEntry(e, settingsJson, validEntries)) || null;
    const scratchpadEntry = foundScratchpad
        ? {
            id: foundScratchpad.id,
            name: foundScratchpad.name || "Scratchpad",
            displayName: masked ? MASKED_TITLE : (foundScratchpad.name || "Scratchpad"),
        }
        : null;

    return {
        totalNotes: validEntries.length,
        pinnedNotes,
        recentNotes,
        expiringSoon,
        totpCount,
        scratchpadEntry,
        shoulderSurfing: masked,
    };
}
