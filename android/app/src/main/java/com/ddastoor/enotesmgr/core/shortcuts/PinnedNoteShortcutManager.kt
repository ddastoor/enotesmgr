package com.ddastoor.enotesmgr.core.shortcuts

import android.content.Context
import android.content.Intent
import androidx.annotation.DrawableRes
import androidx.core.content.pm.ShortcutInfoCompat
import androidx.core.content.pm.ShortcutManagerCompat
import androidx.core.graphics.drawable.IconCompat
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.R

/**
 * Neutral launcher icon options for Pinned Note Home-Screen Shortcuts (#16).
 */
enum class PinnedShortcutIconStyle(
    val displayName: String,
    @DrawableRes val drawableRes: Int,
) {
    DOCUMENT("Document", R.drawable.ic_pin_document),
    BOOKMARK("Bookmark", R.drawable.ic_pin_bookmark),
    FOLDER("Folder", R.drawable.ic_pin_folder),
    SHIELD("Shield", R.drawable.ic_pin_shield),
}

/**
 * Zero-secret Pinned Note Home-Screen Shortcut manager (#16).
 *
 * Security invariants:
 * - Pinned shortcut intent carries ONLY [ACTION_OPEN_PINNED_NOTE] and opaque [EXTRA_NOTE_ID].
 * - ZERO note contents, tags, passwords, or secrets are ever stored in shortcut extras.
 * - Opening a pinned shortcut STRICTLY enforces the user's configured Unlock Method before
 *   navigating to the target note!
 */
object PinnedNoteShortcutManager {
    const val ACTION_OPEN_PINNED_NOTE: String = "com.ddastoor.enotesmgr.action.OPEN_PINNED_NOTE"
    const val EXTRA_NOTE_ID: String = "com.ddastoor.enotesmgr.extra.NOTE_ID"
    const val MAX_LABEL_LENGTH: Int = 24
    const val DEFAULT_NEUTRAL_LABEL: String = "Quick Note"

    private val CONTROL_CHARS_RE = Regex("[\\u0000-\\u001F\\u007F]")

    /**
     * Sanitize user-chosen launcher shortcut label (strips control chars, caps at 24 chars).
     */
    fun sanitizeShortcutLabel(
        rawLabel: String?,
        fallback: String = DEFAULT_NEUTRAL_LABEL,
    ): String {
        val cleaned = CONTROL_CHARS_RE.replace(rawLabel.orEmpty(), " ")
            .replace(Regex("\\s+"), " ")
            .trim()
            .take(MAX_LABEL_LENGTH)
        return cleaned.ifEmpty { fallback.take(MAX_LABEL_LENGTH) }
    }

    /**
     * Deterministic safe shortcut ID for a given Drive note ID.
     */
    fun buildShortcutId(noteId: String): String {
        val safe = noteId.trim().replace(Regex("[^A-Za-z0-9_\\-]"), "_")
        return "pinned_note_${safe.ifEmpty { "item" }}"
    }

    /**
     * Build a zero-secret launch [Intent] targeting [MainActivity] with ONLY `EXTRA_NOTE_ID`.
     */
    fun buildPinnedNoteIntent(context: Context, noteId: String): Intent =
        Intent(context, MainActivity::class.java).apply {
            action = ACTION_OPEN_PINNED_NOTE
            putExtra(EXTRA_NOTE_ID, noteId.trim())
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
        }

    /**
     * Parse the target opaque note ID from an incoming [Intent], strictly requiring
     * `action == ACTION_OPEN_PINNED_NOTE`.
     */
    fun parsePinnedNoteIdFromIntent(intent: Intent?): String? {
        if (intent == null) return null
        if (intent.action != ACTION_OPEN_PINNED_NOTE) return null
        return intent.getStringExtra(EXTRA_NOTE_ID)?.trim()?.takeIf { it.isNotEmpty() }
    }

    fun isPinShortcutSupported(context: Context): Boolean =
        runCatching { ShortcutManagerCompat.isRequestPinShortcutSupported(context) }.getOrDefault(false)

    /**
     * Request the Android launcher to pin a Home-Screen shortcut with a custom neutral label & icon.
     */
    fun requestPinNoteShortcut(
        context: Context,
        noteId: String,
        label: String,
        iconStyle: PinnedShortcutIconStyle,
    ): Boolean {
        val cleanId = noteId.trim()
        if (cleanId.isEmpty()) return false
        val safeLabel = sanitizeShortcutLabel(label)
        val info = ShortcutInfoCompat.Builder(context, buildShortcutId(cleanId))
            .setShortLabel(safeLabel)
            .setLongLabel(safeLabel)
            .setIcon(IconCompat.createWithResource(context, iconStyle.drawableRes))
            .setIntent(buildPinnedNoteIntent(context, cleanId))
            .build()
        return runCatching {
            ShortcutManagerCompat.requestPinShortcut(context, info, null)
        }.getOrDefault(false)
    }
}
