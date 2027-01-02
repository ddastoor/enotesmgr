package com.ddastoor.enotesmgr.core.crypto

import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.SettingsJson

/**
 * Supported per-note Sensitive Protection lifecycle transitions.
 */
enum class NoteSensitivityAction {
    CONVERT_TO_SENSITIVE,
    CHANGE_PASSWORD,
    CONVERT_TO_NORMAL,
}

/**
 * Outcome of remapping `settings.json` note-ID references after atomic clean-slate Drive replacement.
 */
data class SettingsRemapResult(
    val settings: SettingsJson,
    val changed: Boolean,
    val detachedScratchpad: Boolean,
)

/**
 * Pure Kotlin mirror of Web's `www/js/lib/noteSensitivity.js` enforcing 100% 3-way parity
 * across PC Web, Mobile Web PWA, and Native Android for Sensitive Note conversion & password changes.
 */
object NoteSensitivityPolicy {

    /**
     * Validate form inputs for a note sensitivity transition before touching Google Drive.
     * Returns `null` when valid, or a user-facing inline error string.
     */
    fun validateTransitionInputs(
        action: NoteSensitivityAction,
        currentPassword: String,
        newPassword: String,
        confirmPassword: String,
    ): String? = when (action) {
        NoteSensitivityAction.CONVERT_TO_SENSITIVE -> {
            SensitiveNote.validateNotePassword(newPassword)
                ?: if (newPassword != confirmPassword) {
                    "The two passwords don't match."
                } else {
                    null
                }
        }

        NoteSensitivityAction.CHANGE_PASSWORD -> {
            when {
                currentPassword.isEmpty() -> "Please enter the current note password."
                SensitiveNote.validateNotePassword(newPassword) != null ->
                    SensitiveNote.validateNotePassword(newPassword)
                newPassword != confirmPassword -> "The two passwords don't match."
                newPassword == currentPassword ->
                    "The new password must be different from the current password."
                else -> null
            }
        }

        NoteSensitivityAction.CONVERT_TO_NORMAL -> {
            if (currentPassword.isEmpty()) {
                "Please enter the current note password."
            } else {
                null
            }
        }
    }

    /**
     * Build canonical Google Drive `appProperties` for the newly created replacement file.
     * Preserves `DateTimeCreated`, `CreationMethod`, and `FileType`, updates `DateTimeModified`,
     * and sets `"Sensitive" to "yes"` ONLY when [targetSensitive] is `true`.
     */
    fun buildConvertedNoteMeta(
        existingMeta: Map<String, String>,
        targetSensitive: Boolean,
        isMedia: Boolean,
        fallbackFileType: String = "richtext",
        stamp: String = NoteExport.nowStamp(),
    ): Map<String, String> = buildMap {
        val created = existingMeta["DateTimeCreated"]?.takeIf { it.isNotBlank() } ?: stamp
        val creationMethod = if (isMedia || existingMeta["CreationMethod"] == "upload") {
            "upload"
        } else {
            "new"
        }
        val fileType = existingMeta["FileType"]?.takeIf { it.isNotBlank() }
            ?: if (isMedia) {
                fallbackFileType.takeIf { it.isNotBlank() } ?: "UNKNOWN"
            } else {
                "richtext"
            }

        put("DateTimeCreated", created)
        put("DateTimeModified", stamp)
        put("CreationMethod", creationMethod)
        put("FileType", fileType)
        if (targetSensitive) {
            put("Sensitive", "yes")
        }
    }

    /**
     * Losslessly remap all note-ID references in `settings.json` from [oldId] to [newId]
     * (`pinned_ids`, `note_tags`, `noteExpiries`, `offlineSelectedIds`, and `scratchpadNoteId`),
     * detaching `scratchpadNoteId` when [detachScratchpad] is `true`, while leaving every other
     * field and unknown `extraFields` untouched.
     */
    fun remapSettingsForNoteReplacement(
        settings: SettingsJson,
        oldId: String,
        newId: String,
        detachScratchpad: Boolean,
    ): SettingsRemapResult {
        if (oldId.isBlank() || newId.isBlank()) {
            return SettingsRemapResult(settings = settings, changed = false, detachedScratchpad = false)
        }
        if (oldId == newId) {
            return if (detachScratchpad && settings.scratchpadNoteId == oldId) {
                SettingsRemapResult(
                    settings = settings.copy(scratchpadNoteId = null),
                    changed = true,
                    detachedScratchpad = true,
                )
            } else {
                SettingsRemapResult(settings = settings, changed = false, detachedScratchpad = false)
            }
        }

        var changed = false

        val origPins = settings.pinned_ids
        val nextPins = if (origPins != null && oldId in origPins) {
            changed = true
            origPins.map { if (it == oldId) newId else it }.distinct()
        } else {
            origPins
        }

        val origTags = settings.note_tags
        val nextTags = if (origTags != null && origTags.containsKey(oldId)) {
            changed = true
            buildMap<String, List<String>> {
                origTags.forEach { (id, tags) ->
                    if (id != oldId && id != newId) {
                        put(id, tags)
                    }
                }
                val merged = (origTags[newId].orEmpty() + origTags[oldId].orEmpty())
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .distinct()
                if (merged.isNotEmpty()) {
                    put(newId, merged)
                }
            }.takeIf { it.isNotEmpty() }
        } else {
            origTags
        }

        val origExpiries = settings.noteExpiries
        val nextExpiries = if (origExpiries.containsKey(oldId)) {
            changed = true
            buildMap<String, NoteExpiryMeta> {
                origExpiries.forEach { (id, meta) ->
                    if (id != oldId && id != newId) {
                        put(id, meta)
                    }
                }
                val existingNew = origExpiries[newId]
                val fromOld = origExpiries.getValue(oldId)
                if (existingNew == null) {
                    put(newId, fromOld)
                } else {
                    val combined = (existingNew.allEntries() + fromOld.allEntries())
                        .distinctBy { it.date to it.label }
                    if (combined.isNotEmpty()) {
                        val first = combined.first()
                        put(newId, NoteExpiryMeta(date = first.date, label = first.label, entries = combined))
                    }
                }
            }
        } else {
            origExpiries
        }

        val origSelected = settings.offlineSelectedIds
        val nextSelected = if (oldId in origSelected) {
            changed = true
            origSelected.map { if (it == oldId) newId else it }.distinct()
        } else {
            origSelected
        }

        var detachedScratchpad = false
        val nextScratchpad = if (settings.scratchpadNoteId == oldId) {
            changed = true
            if (detachScratchpad) {
                detachedScratchpad = true
                null
            } else {
                newId
            }
        } else {
            settings.scratchpadNoteId
        }

        val nextSettings = if (changed) {
            settings.copy(
                pinned_ids = nextPins,
                note_tags = nextTags,
                noteExpiries = nextExpiries,
                offlineSelectedIds = nextSelected,
                scratchpadNoteId = nextScratchpad,
            )
        } else {
            settings
        }

        return SettingsRemapResult(
            settings = nextSettings,
            changed = changed,
            detachedScratchpad = detachedScratchpad,
        )
    }

    /**
     * Returns `true` when [entry] is either explicitly designated as `scratchpadNoteId` or is
     * currently resolved as the vault's default Quick Scratchpad note.
     */
    fun isDesignatedOrActiveScratchpad(
        entry: DriveFileEntry,
        settings: SettingsJson,
        allEntries: List<DriveFileEntry>,
    ): Boolean {
        val designatedId = settings.scratchpadNoteId?.trim()?.takeIf { it.isNotEmpty() }
        if (designatedId != null) {
            return designatedId == entry.id
        }
        if (entry.appProperties["Sensitive"] == "yes") return false
        val fileType = entry.appProperties["FileType"]
        if (!fileType.isNullOrBlank() && !fileType.equals("richtext", ignoreCase = true)) {
            return false
        }
        val matchesScratchpadName = entry.name.equals("Scratchpad", ignoreCase = true) ||
            entry.name.equals("Quick Scratchpad", ignoreCase = true)
        if (!matchesScratchpadName) return false

        val firstNamed = allEntries.firstOrNull { candidate ->
            candidate.appProperties["Sensitive"] != "yes" &&
                (
                    candidate.name.equals("Scratchpad", ignoreCase = true) ||
                        candidate.name.equals("Quick Scratchpad", ignoreCase = true)
                    )
        }
        return firstNamed?.id == entry.id
    }
}
