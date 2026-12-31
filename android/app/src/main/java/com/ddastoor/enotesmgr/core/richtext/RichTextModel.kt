package com.ddastoor.enotesmgr.core.richtext

import java.util.UUID

fun newBlockId(): String = UUID.randomUUID().toString()

/**
 * Inline formatted text run inside a [NoteBlock].
 * When [pipeSecret] is true, [secret] is also true (rendered masked in Read-Only mode
 * and round-tripped as `||text||` in HTML, matching `www/js/pages/main.js`).
 */
data class StyledSegment(
    val text: String,
    val bold: Boolean = false,
    val italic: Boolean = false,
    val underline: Boolean = false,
    val mono: Boolean = false,
    val secret: Boolean = false,
    val pipeSecret: Boolean = false,
    val linkHref: String? = null,
) {
    val isMasked: Boolean
        get() = secret || pipeSecret
}

/**
 * Zero-WebView structured document model for eNotesMgr rich-text notes.
 */
sealed interface NoteBlock {
    val id: String

    data class ParagraphBlock(
        override val id: String = newBlockId(),
        val segments: List<StyledSegment> = emptyList(),
        val headingLevel: Int = 0,
        val isDivider: Boolean = false,
    ) : NoteBlock

    data class BulletBlock(
        override val id: String = newBlockId(),
        val segments: List<StyledSegment> = emptyList(),
    ) : NoteBlock

    data class ChecklistBlock(
        override val id: String = newBlockId(),
        val checked: Boolean = false,
        val segments: List<StyledSegment> = emptyList(),
    ) : NoteBlock

    data class ImageEmbedBlock(
        override val id: String = newBlockId(),
        val dataUrl: String,
        val alt: String = "",
    ) : NoteBlock

    data class AudioEmbedBlock(
        override val id: String = newBlockId(),
        val dataUrl: String,
    ) : NoteBlock
}

/**
 * Structured rich-text note document wrapping canonical [NoteBlock]s for
 * lossless 3-way HTML parity across Web, Mobile Web, Android, and Export CLI.
 */
data class NoteDocument(
    val blocks: List<NoteBlock> = emptyList(),
)

/**
 * Media attachment kind for embedded raster images and audio memos.
 */
enum class EmbeddedMediaKind {
    IMAGE,
    AUDIO,
}

/**
 * Standalone embedded image or audio attachment preserved alongside the
 * free-flowing text editor buffer so binary data URLs never pollute text.
 */
data class EmbeddedMediaItem(
    val id: String = newBlockId(),
    val kind: EmbeddedMediaKind,
    val dataUrl: String,
    val alt: String = "",
) {
    fun toNoteBlock(): NoteBlock = when (kind) {
        EmbeddedMediaKind.IMAGE -> NoteBlock.ImageEmbedBlock(
            id = id,
            dataUrl = dataUrl,
            alt = alt,
        )
        EmbeddedMediaKind.AUDIO -> NoteBlock.AudioEmbedBlock(
            id = id,
            dataUrl = dataUrl,
        )
    }
}

/**
 * Projection of a [NoteDocument] into ONE continuous multiline text buffer
 * plus separate [EmbeddedMediaItem] attachments for the free-flowing editor.
 */
data class FreeFlowingDraft(
    val text: String,
    val embeds: List<EmbeddedMediaItem> = emptyList(),
)

/**
 * Pure selection-aware text edit result returned by formatting helpers.
 */
data class TextEditResult(
    val text: String,
    val selectionStart: Int,
    val selectionEnd: Int,
)

/**
 * One-tap Quick-Copy row extracted from structured [NoteBlock]s,
 * matching `extractQuickCopyLines` in `www/js/pages/main.js`.
 */
sealed interface QuickCopyLine {
    val fullText: String
    val hasSecret: Boolean

    data class KeyValue(
        val label: String,
        val value: String,
        val valueMasked: Boolean,
        val valueDisplay: String,
        override val fullText: String,
        override val hasSecret: Boolean,
    ) : QuickCopyLine

    data class Plain(
        override val fullText: String,
        override val hasSecret: Boolean,
        val displayText: String,
    ) : QuickCopyLine
}

/**
 * A single case-insensitive In-Note Find match within a [NoteBlock].
 */
data class FindMatch(
    val blockIndex: Int,
    val blockId: String,
    val segmentIndex: Int,
    val startOffset: Int,
    val endOffset: Int,
    val blockCharStart: Int,
    val blockCharEnd: Int,
)
