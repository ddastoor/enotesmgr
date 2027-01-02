// Pure, DOM-free Sensitive Note conversion & password-rotation policy helpers.
// Shared across PC Web, Mobile Web PWA, and Node unit tests (mirrored 1:1 in
// Android's NoteSensitivityPolicy.kt).

export const SENSITIVE_MIN_PASSWORD_LENGTH = 8;

const FALLBACK_SCRATCHPAD_NAMES = new Set(["scratchpad", "quick scratchpad"]);

export function validateNotePasswordRule(password) {
    if (typeof password !== "string" || password.length < SENSITIVE_MIN_PASSWORD_LENGTH) {
        return `The password must be at least ${SENSITIVE_MIN_PASSWORD_LENGTH} characters long.`;
    }
    return null;
}

export function validateSensitivityTransitionInputs({
    action,
    currentPassword = "",
    newPassword = "",
    confirmPassword = "",
} = {}) {
    const cur = typeof currentPassword === "string" ? currentPassword : "";
    const next = typeof newPassword === "string" ? newPassword : "";
    const confirm = typeof confirmPassword === "string" ? confirmPassword : "";

    if (action === "to-sensitive") {
        const ruleErr = validateNotePasswordRule(next);
        if (ruleErr) return ruleErr;
        if (next !== confirm) return "The two passwords don't match.";
        return null;
    }

    if (action === "change-password") {
        if (!cur) return "Please enter the current note password.";
        const ruleErr = validateNotePasswordRule(next);
        if (ruleErr) return ruleErr;
        if (next !== confirm) return "The two passwords don't match.";
        if (next === cur) return "The new password must be different from the current password.";
        return null;
    }

    if (action === "to-normal") {
        if (!cur) return "Please enter the current note password.";
        return null;
    }

    return "Invalid sensitive note action.";
}

export function buildConvertedNoteMeta(
    existingMeta,
    { targetSensitive, isMedia = false, fallbackFileType = "richtext", stamp } = {}
) {
    const prev = existingMeta && typeof existingMeta === "object" ? existingMeta : {};
    const effectiveStamp = typeof stamp === "string" && stamp ? stamp : "";
    const created =
        typeof prev.DateTimeCreated === "string" && prev.DateTimeCreated
            ? prev.DateTimeCreated
            : effectiveStamp;
    const creationMethod = isMedia || prev.CreationMethod === "upload" ? "upload" : "new";
    const fileType =
        typeof prev.FileType === "string" && prev.FileType
            ? prev.FileType
            : isMedia
                ? fallbackFileType || "UNKNOWN"
                : "richtext";

    const meta = {
        DateTimeCreated: created,
        DateTimeModified: effectiveStamp,
        CreationMethod: creationMethod,
        FileType: fileType,
    };
    if (targetSensitive === true) {
        meta.Sensitive = "yes";
    }
    return meta;
}

function remapIdArray(arr, oldId, newId) {
    if (!Array.isArray(arr) || !arr.includes(oldId)) {
        return { nextArr: arr, changed: false };
    }
    const out = [];
    const seen = new Set();
    for (const item of arr) {
        const mapped = item === oldId ? newId : item;
        if (typeof mapped !== "string" || !mapped || seen.has(mapped)) continue;
        seen.add(mapped);
        out.push(mapped);
    }
    const identical = out.length === arr.length && out.every((val, idx) => val === arr[idx]);
    return { nextArr: out, changed: !identical };
}

function mergeTagsLists(primaryList, secondaryList) {
    const out = [];
    const seen = new Set();
    for (const source of [primaryList, secondaryList]) {
        if (!Array.isArray(source)) continue;
        for (const item of source) {
            const tag = typeof item === "string" ? item.trim() : "";
            if (!tag) continue;
            const key = tag.toLowerCase();
            if (seen.has(key)) continue;
            seen.add(key);
            out.push(tag);
        }
    }
    return out;
}

function cloneExpiryValue(val) {
    if (Array.isArray(val)) {
        return val.map((item) => (item && typeof item === "object" ? { ...item } : item));
    }
    if (val && typeof val === "object") {
        return { ...val };
    }
    return val;
}

function mergeExpiryLists(primaryVal, secondaryVal) {
    const primaryArr = Array.isArray(primaryVal) ? primaryVal : primaryVal ? [primaryVal] : [];
    const secondaryArr = Array.isArray(secondaryVal) ? secondaryVal : secondaryVal ? [secondaryVal] : [];
    const out = [];
    const seen = new Set();
    for (const item of [...primaryArr, ...secondaryArr]) {
        if (item && typeof item === "object") {
            const date = String(item.date || item.isoDate || "").trim();
            const label = typeof item.label === "string" ? item.label.trim().toLowerCase() : "";
            const key = `obj:${date}\u0000${label}`;
            if (seen.has(key)) continue;
            seen.add(key);
            out.push({ ...item });
        } else if (typeof item === "string" && item.trim()) {
            const key = `str:${item.trim()}`;
            if (seen.has(key)) continue;
            seen.add(key);
            out.push(item.trim());
        }
    }
    return out;
}

export function remapSettingsForNoteReplacement(
    settings,
    oldId,
    newId,
    { detachScratchpad = false } = {}
) {
    const base = settings && typeof settings === "object" && !Array.isArray(settings) ? settings : {};
    const next = { ...base };

    if (typeof oldId !== "string" || !oldId || typeof newId !== "string" || !newId) {
        return { settings: next, changed: false, detachedScratchpad: false };
    }

    let changed = false;
    let detachedScratchpad = false;

    if (oldId !== newId) {
        const pinnedRes = remapIdArray(base.pinned_ids, oldId, newId);
        if (pinnedRes.changed) {
            next.pinned_ids = pinnedRes.nextArr;
            changed = true;
        }

        if (
            base.note_tags &&
            typeof base.note_tags === "object" &&
            !Array.isArray(base.note_tags) &&
            Object.prototype.hasOwnProperty.call(base.note_tags, oldId)
        ) {
            const nextTags = { ...base.note_tags };
            const oldTags = base.note_tags[oldId];
            const existingNew = base.note_tags[newId];
            delete nextTags[oldId];
            const merged = mergeTagsLists(oldTags, existingNew);
            if (merged.length > 0) {
                nextTags[newId] = merged;
            } else {
                delete nextTags[newId];
            }
            if (Object.keys(nextTags).length > 0) {
                next.note_tags = nextTags;
            } else {
                delete next.note_tags;
            }
            changed = true;
        }

        if (
            base.note_expiries &&
            typeof base.note_expiries === "object" &&
            !Array.isArray(base.note_expiries) &&
            Object.prototype.hasOwnProperty.call(base.note_expiries, oldId)
        ) {
            const nextExp = { ...base.note_expiries };
            const oldExp = base.note_expiries[oldId];
            const hasNew = Object.prototype.hasOwnProperty.call(base.note_expiries, newId);
            delete nextExp[oldId];
            if (hasNew) {
                const mergedExp = mergeExpiryLists(oldExp, base.note_expiries[newId]);
                if (mergedExp.length > 0) nextExp[newId] = mergedExp;
                else delete nextExp[newId];
            } else if (oldExp !== undefined) {
                nextExp[newId] = cloneExpiryValue(oldExp);
            }
            if (Object.keys(nextExp).length > 0) {
                next.note_expiries = nextExp;
            } else {
                delete next.note_expiries;
            }
            changed = true;
        }

        const offlineRes = remapIdArray(base.offline_selected_ids, oldId, newId);
        if (offlineRes.changed) {
            next.offline_selected_ids = offlineRes.nextArr;
            changed = true;
        }
    }

    const spId = typeof base.scratchpad_note_id === "string" ? base.scratchpad_note_id.trim() : "";
    if (spId && spId === oldId) {
        if (detachScratchpad === true) {
            delete next.scratchpad_note_id;
            detachedScratchpad = true;
            changed = true;
        } else if (oldId !== newId) {
            next.scratchpad_note_id = newId;
            changed = true;
        }
    }

    return { settings: next, changed, detachedScratchpad };
}

function isNonSensitiveRichTextEntry(entry) {
    if (!entry || typeof entry.id !== "string" || !entry.id) return false;
    if (entry.sensitive === true) return false;
    const meta = entry.meta || entry.appProperties || null;
    if (meta && meta.Sensitive === "yes") return false;
    if (meta && meta.FileType && meta.FileType !== "richtext") return false;
    return true;
}

export function isScratchpadNoteEntry(entry, settings, allEntries = []) {
    if (!entry || typeof entry.id !== "string" || !entry.id) return false;
    const configuredId =
        settings && typeof settings.scratchpad_note_id === "string"
            ? settings.scratchpad_note_id.trim()
            : "";
    if (configuredId) {
        return configuredId === entry.id;
    }
    if (!isNonSensitiveRichTextEntry(entry)) return false;
    const normName = typeof entry.name === "string" ? entry.name.trim().toLowerCase() : "";
    if (!FALLBACK_SCRATCHPAD_NAMES.has(normName)) return false;

    if (Array.isArray(allEntries) && allEntries.length > 0) {
        const activeFallback =
            allEntries.find(
                (e) =>
                    isNonSensitiveRichTextEntry(e) &&
                    typeof e.name === "string" &&
                    e.name.trim().toLowerCase() === "scratchpad"
            ) ||
            allEntries.find(
                (e) =>
                    isNonSensitiveRichTextEntry(e) &&
                    typeof e.name === "string" &&
                    e.name.trim().toLowerCase() === "quick scratchpad"
            );
        if (activeFallback) {
            return activeFallback.id === entry.id;
        }
    }

    return true;
}
