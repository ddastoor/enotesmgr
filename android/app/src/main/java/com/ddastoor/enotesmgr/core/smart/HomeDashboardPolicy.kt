package com.ddastoor.enotesmgr.core.smart

import com.ddastoor.enotesmgr.core.expiry.ExpiryRadar
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryItem
import com.ddastoor.enotesmgr.core.totp.ActiveUnlockedNoteSnapshot
import com.ddastoor.enotesmgr.core.totp.AuthenticatorHub
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import java.util.Locale

typealias ExpiryItem = VaultExpiryItem

/**
 * Compact, Shoulder-Surfing-safe summary card displayed on the Home Dashboard (#21).
 */
data class DashboardNoteCard(
    val noteId: String,
    val displayTitle: String,
    val isPinned: Boolean = false,
    val isSensitive: Boolean = false,
    val fileType: String = "richtext",
    val tags: List<String> = emptyList(),
    val modifiedTime: String? = null,
)

/**
 * Immutable landing dashboard view model (#21) rendered whenever no note is currently open.
 */
data class HomeDashboardModel(
    val totalNotes: Int = 0,
    val pinnedNotes: List<DashboardNoteCard> = emptyList(),
    val recentNotes: List<DashboardNoteCard> = emptyList(),
    val expiringSoon: List<ExpiryItem> = emptyList(),
    val totpCount: Int = 0,
    val scratchpadEntry: DriveFileEntry? = null,
    val shoulderSurfing: Boolean = false,
)

/**
 * Pure Home / Landing Dashboard aggregator (#21) matching PC Web & Mobile Web PWA.
 *
 * Respects Shoulder-Surfing / Travel Mode by redacting note titles (`"••••••"`), hiding
 * tag previews, and masking expiry item note titles.
 */
object HomeDashboardPolicy {
    const val MAX_PINNED_CARDS: Int = 6
    const val MAX_RECENT_CARDS: Int = 6
    const val MASKED_TITLE: String = "••••••"

    /**
     * Resolve the active non-sensitive Quick Scratchpad entry, matching `VaultViewModel`.
     */
    fun resolveScratchpadEntry(
        entries: List<DriveFileEntry>,
        designatedId: String?,
    ): DriveFileEntry? {
        if (!designatedId.isNullOrBlank()) {
            entries.firstOrNull {
                it.id == designatedId && !it.appProperties["Sensitive"].equals("yes", ignoreCase = true)
            }?.let { return it }
        }
        return entries.firstOrNull {
            !it.appProperties["Sensitive"].equals("yes", ignoreCase = true) &&
                (it.name.equals("Scratchpad", ignoreCase = true) ||
                    it.name.equals("Quick Scratchpad", ignoreCase = true))
        }
    }

    /**
     * Build a [HomeDashboardModel] with up to 6 Pinned cards, up to 6 Recent cards,
     * Expiring Soon items (`EXPIRED` + `<= 30 days`), live 2FA count, and active Scratchpad.
     */
    fun buildDashboardModel(
        entries: List<DriveFileEntry>,
        settings: SettingsJson? = null,
        recentNoteIds: List<String> = emptyList(),
        decryptedNormalNotes: Map<String, String> = emptyMap(),
        activeUnlockedNote: ActiveUnlockedNoteSnapshot? = null,
        shoulderSurfing: Boolean = false,
        todayIso: String = ExpiryRadar.todayIsoLocal(),
        precomputedExpiringSoon: List<ExpiryItem>? = null,
        precomputedTotpCount: Int? = null,
    ): HomeDashboardModel {
        val pinnedIds = settings?.pinned_ids.orEmpty().toSet()
        val noteTags = settings?.note_tags.orEmpty()
        val entryById = entries.associateBy { it.id }

        val pinnedCards = entries
            .filter { it.id in pinnedIds }
            .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
            .take(MAX_PINNED_CARDS)
            .map { toCard(it, isPinned = true, noteTags = noteTags, shoulderSurfing = shoulderSurfing) }

        val recentSelected = ArrayList<DriveFileEntry>(MAX_RECENT_CARDS)
        val recentSeen = HashSet<String>()
        for (id in recentNoteIds) {
            if (recentSelected.size >= MAX_RECENT_CARDS) break
            val found = entryById[id] ?: continue
            if (recentSeen.add(found.id)) {
                recentSelected.add(found)
            }
        }
        if (recentSelected.size < MAX_RECENT_CARDS) {
            val byModified = SmartNoteParser.sortVaultEntries(
                entries = entries,
                mode = NoteSortMode.MODIFIED_NEWEST,
                pinnedIds = emptySet(),
            )
            for (entry in byModified) {
                if (recentSelected.size >= MAX_RECENT_CARDS) break
                if (recentSeen.add(entry.id)) {
                    recentSelected.add(entry)
                }
            }
        }
        val recentCards = recentSelected.map { entry ->
            toCard(
                entry = entry,
                isPinned = entry.id in pinnedIds,
                noteTags = noteTags,
                shoulderSurfing = shoulderSurfing,
            )
        }

        val rawExpiring = precomputedExpiringSoon ?: ExpiryRadar.collectVaultExpiries(
            entries = entries,
            settings = settings,
            decryptedTexts = decryptedNormalNotes,
            todayIso = todayIso,
        ).items.filter { item ->
            item.status == ExpiryStatus.EXPIRED || item.status == ExpiryStatus.URGENT_30_DAYS
        }
        val expiringSoon = if (shoulderSurfing) {
            rawExpiring.map { it.copy(noteName = MASKED_TITLE) }
        } else {
            rawExpiring
        }

        val totpCount = precomputedTotpCount ?: AuthenticatorHub.collectAuthenticatorEntries(
            entries = entries,
            decryptedNormalNotes = decryptedNormalNotes,
            activeUnlockedNote = activeUnlockedNote,
        ).size

        val scratchpad = resolveScratchpadEntry(entries, settings?.scratchpadNoteId)

        return HomeDashboardModel(
            totalNotes = entries.size,
            pinnedNotes = pinnedCards,
            recentNotes = recentCards,
            expiringSoon = expiringSoon,
            totpCount = totpCount,
            scratchpadEntry = scratchpad,
            shoulderSurfing = shoulderSurfing,
        )
    }

    private fun toCard(
        entry: DriveFileEntry,
        isPinned: Boolean,
        noteTags: Map<String, List<String>>,
        shoulderSurfing: Boolean,
    ): DashboardNoteCard {
        val isSensitive = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
        val fileType = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotEmpty() } ?: "richtext"
        val title = if (shoulderSurfing) MASKED_TITLE else entry.name.ifBlank { "Untitled" }
        val tags = if (shoulderSurfing) emptyList() else noteTags[entry.id].orEmpty()
        val modified = entry.appProperties["DateTimeModified"]?.takeIf { it.isNotBlank() }
            ?: entry.modifiedTime?.takeIf { it.isNotBlank() }
        return DashboardNoteCard(
            noteId = entry.id,
            displayTitle = title,
            isPinned = isPinned,
            isSensitive = isSensitive,
            fileType = fileType,
            tags = tags,
            modifiedTime = modified,
        )
    }
}
