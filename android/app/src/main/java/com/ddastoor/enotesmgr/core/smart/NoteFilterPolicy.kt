package com.ddastoor.enotesmgr.core.smart

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.totp.ActiveUnlockedNoteSnapshot
import com.ddastoor.enotesmgr.core.totp.AuthenticatorHub
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import java.util.EnumMap
import java.util.EnumSet
import java.util.Locale

/**
 * Smart Filter Pills (#11) matching PC Web & Mobile Web PWA filter keys.
 */
enum class SmartNoteFilter(val label: String) {
    ALL("All"),
    PINNED("Pinned"),
    LOGINS("Logins"),
    TOTP("2FA"),
    FILES("Files"),
    SENSITIVE("Sensitive"),
}

/**
 * Pure vault entry classification & filtering engine (#11).
 *
 * Security invariant: NEVER inspects locked Sensitive Notes (`Sensitive == "yes"` or
 * `SensitiveNote.isSensitiveContent(...)`). Only an explicitly unlocked active sensitive note
 * (`activeUnlockedNote.isUnlocked == true`) may have its RAM content classified for `LOGINS` / `TOTP`.
 */
object NoteFilterPolicy {

    /**
     * Classify [entry] into all matching [SmartNoteFilter] categories.
     */
    fun classifyEntry(
        entry: DriveFileEntry,
        pinnedIds: Set<String> = emptySet(),
        decryptedNormalNotes: Map<String, String> = emptyMap(),
        activeUnlockedNote: ActiveUnlockedNoteSnapshot? = null,
    ): Set<SmartNoteFilter> {
        val result = EnumSet.of(SmartNoteFilter.ALL)

        if (entry.id in pinnedIds) {
            result.add(SmartNoteFilter.PINNED)
        }

        val isSensitiveMeta = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
        if (isSensitiveMeta) {
            result.add(SmartNoteFilter.SENSITIVE)
        }

        val fileType = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val isFileByMeta = fileType.isNotEmpty() && fileType != "richtext"
        if (isFileByMeta) {
            result.add(SmartNoteFilter.FILES)
        }

        // Resolve safe RAM HTML strictly without touching locked Sensitive Notes.
        val validActiveHtml = activeUnlockedNote
            ?.takeIf { snap ->
                snap.noteId == entry.id &&
                    snap.isUnlocked &&
                    snap.html.isNotBlank() &&
                    !SensitiveNote.isSensitiveContent(snap.html)
            }
            ?.html

        val safeHtml: String? = when {
            validActiveHtml != null -> validActiveHtml
            isSensitiveMeta -> null
            else -> decryptedNormalNotes[entry.id]
                ?.takeIf { it.isNotBlank() && !SensitiveNote.isSensitiveContent(it) }
        }

        if (safeHtml != null) {
            if (NoteExport.inferNoteType(safeHtml) != "richtext") {
                result.add(SmartNoteFilter.FILES)
            } else if (!isFileByMeta) {
                val hasTotp = AuthenticatorHub.extractEntriesFromHtml(
                    noteId = entry.id,
                    noteName = entry.name,
                    html = safeHtml,
                    isFromSensitive = isSensitiveMeta,
                ).isNotEmpty()
                if (hasTotp) {
                    result.add(SmartNoteFilter.TOTP)
                }

                val parsedLogins = runCatching {
                    LoginParser.parseLoginsFromNote(title = entry.name, htmlOrText = safeHtml)
                }.getOrNull()
                val hasLogin = parsedLogins != null && parsedLogins.logins.any { login ->
                    login.password.isNotBlank() ||
                        (login.username.isNotBlank() && (login.website.isNotBlank() || login.domain.isNotBlank()))
                }
                if (hasLogin) {
                    result.add(SmartNoteFilter.LOGINS)
                }
            }
        }

        return result
    }

    /**
     * Filter [entries] by [filter] without ever decrypting or leaking locked Sensitive Notes.
     */
    fun filterEntries(
        entries: List<DriveFileEntry>,
        filter: SmartNoteFilter,
        pinnedIds: Set<String> = emptySet(),
        decryptedNormalNotes: Map<String, String> = emptyMap(),
        activeUnlockedNote: ActiveUnlockedNoteSnapshot? = null,
    ): List<DriveFileEntry> {
        if (filter == SmartNoteFilter.ALL) return entries
        return entries.filter { entry ->
            filter in classifyEntry(
                entry = entry,
                pinnedIds = pinnedIds,
                decryptedNormalNotes = decryptedNormalNotes,
                activeUnlockedNote = activeUnlockedNote,
            )
        }
    }

    /**
     * Compute entry counts for every [SmartNoteFilter] pill in a single pass.
     */
    fun countByFilter(
        entries: List<DriveFileEntry>,
        pinnedIds: Set<String> = emptySet(),
        decryptedNormalNotes: Map<String, String> = emptyMap(),
        activeUnlockedNote: ActiveUnlockedNoteSnapshot? = null,
    ): Map<SmartNoteFilter, Int> {
        val counts = EnumMap<SmartNoteFilter, Int>(SmartNoteFilter::class.java)
        for (f in SmartNoteFilter.entries) {
            counts[f] = 0
        }
        for (entry in entries) {
            val cats = classifyEntry(
                entry = entry,
                pinnedIds = pinnedIds,
                decryptedNormalNotes = decryptedNormalNotes,
                activeUnlockedNote = activeUnlockedNote,
            )
            for (cat in cats) {
                counts[cat] = (counts[cat] ?: 0) + 1
            }
        }
        return counts
    }

    /**
     * Fast metadata-only predicate for filters that never require note body inspection.
     */
    fun matchesMetadataOnly(
        entry: DriveFileEntry,
        filter: SmartNoteFilter,
        pinnedIds: Set<String>,
    ): Boolean = when (filter) {
        SmartNoteFilter.ALL -> true
        SmartNoteFilter.PINNED -> entry.id in pinnedIds
        SmartNoteFilter.SENSITIVE -> entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
        SmartNoteFilter.FILES -> {
            val ft = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
            ft.isNotEmpty() && ft != "richtext"
        }
        SmartNoteFilter.LOGINS, SmartNoteFilter.TOTP -> false
    }
}
