package com.ddastoor.enotesmgr.core.richtext

/**
 * Pure-Kotlin inline character formatting flags for the pure-native WYSIWYG rich-text editor.
 *
 * Invariants enforced by [normalized]:
 * - When [pipeSecret] is true, [secret] is always true.
 * - Masked text ([isMasked]) never carries a clickable [linkHref].
 * - Any non-null [linkHref] is validated via [HtmlCodec.parseSafeLinkHref].
 */
data class InlineFormat(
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

    val isPlain: Boolean
        get() = !bold && !italic && !underline && !mono && !secret && !pipeSecret && linkHref == null

    fun normalized(): InlineFormat {
        val effectiveSecret = secret || pipeSecret
        val safeHref = if (effectiveSecret) null else HtmlCodec.parseSafeLinkHref(linkHref)
        return InlineFormat(
            bold = bold,
            italic = italic,
            underline = underline,
            mono = mono,
            secret = effectiveSecret,
            pipeSecret = pipeSecret,
            linkHref = safeHref,
        )
    }

    companion object {
        val PLAIN: InlineFormat = InlineFormat()
    }
}

/**
 * Non-overlapping half-open character span `[start, end)` carrying non-plain [InlineFormat].
 */
data class RichSpan(
    val start: Int,
    val end: Int,
    val format: InlineFormat,
)

/**
 * Block-level visual kind for each `\n`-delimited line in a [RichTextSpanDocument].
 * Bullets (`• `) and checklists (`☐ ` / `☑ `) are represented as [Paragraph] lines with
 * clean 2-char Unicode prefixes (zero raw markdown syntax in the editor buffer).
 */
sealed interface LineBlockKind {
    data object Paragraph : LineBlockKind

    data class Heading(val level: Int) : LineBlockKind {
        init {
            require(level in 1..6) { "Heading level must be in 1..6, got $level" }
        }
    }

    data object Divider : LineBlockKind
}

/**
 * Single continuous plain-text buffer paired with normalized inline [spans], per-line [lineKinds],
 * and standalone [embeds] for lossless WYSIWYG editing with 3-way HTML parity.
 */
data class RichTextSpanDocument(
    val text: String = "",
    val spans: List<RichSpan> = emptyList(),
    val lineKinds: List<LineBlockKind> = listOf(LineBlockKind.Paragraph),
    val embeds: List<EmbeddedMediaItem> = emptyList(),
)

/**
 * Result of any selection-aware WYSIWYG editing or toolbar operation.
 */
data class SpanEditResult(
    val document: RichTextSpanDocument,
    val selectionStart: Int,
    val selectionEnd: Int,
    val nextTypingFormat: InlineFormat? = null,
)

/**
 * Block-level state summary for the current cursor or selection, driving toolbar active states
 * and contextual actions (heading cycle, bullet/checklist toggles, divider awareness).
 */
data class LineBlockInfo(
    val headingLevel: Int = 0,
    val isAllBullets: Boolean = false,
    val isAllChecklists: Boolean = false,
    val isOnChecklistLine: Boolean = false,
    val isCurrentChecklistChecked: Boolean = false,
    val isOnDivider: Boolean = false,
)

/**
 * Pure-Kotlin WYSIWYG span document codec, normalization choke point, cursor-aware diff engine,
 * smart editing handler, rich HTML insertion splicer, and rich selection splitter.
 */
object RichTextSpanCodec {
    const val BULLET_PREFIX: String = "\u2022 "
    const val CHECKBOX_UNCHECKED_PREFIX: String = "\u2610 "
    const val CHECKBOX_CHECKED_PREFIX: String = "\u2611 "
    const val DIVIDER_LINE_TEXT: String = "\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500"

    private val EMPTY_LABELED_FIELD_RE = Regex("^[^:\\n]{1,48}:\\s*(?:https?://)?$", RegexOption.IGNORE_CASE)

    private data class LineRange(
        val lineIndex: Int,
        val start: Int,
        val end: Int,
    )

    // ---- 1. Single Normalization Choke Point --------------------------------

    /**
     * Enforce all hard [RichTextSpanDocument] invariants:
     * - Normalizes `\r\n` / `\r` to `\n` (remapping span offsets if needed).
     * - `lineKinds.size == text.count { it == '\n' } + 1` (minimum 1).
     * - Bullet (`• `) and checklist (`☐ ` / `☑ `) lines stay [LineBlockKind.Paragraph] with
     *   all inline spans stripped from their 2-char prefix.
     * - [LineBlockKind.Divider] lines require exact [DIVIDER_LINE_TEXT] and carry zero inline spans.
     * - Every [RichSpan] satisfies `0 <= start < end <= text.length`, `!format.isPlain`,
     *   never crosses `\n`, never splits UTF-16 surrogate pairs, never overlaps, and adjacent
     *   spans with equal [InlineFormat] on the same line coalesce.
     * - Drops unsafe embeds (SVG images and non-`data:` remote URLs).
     */
    fun normalize(
        text: String,
        rawSpans: List<RichSpan> = emptyList(),
        rawLineKinds: List<LineBlockKind> = listOf(LineBlockKind.Paragraph),
        embeds: List<EmbeddedMediaItem> = emptyList(),
    ): RichTextSpanDocument {
        val cleanText: String
        val remappedSpans: List<RichSpan>
        if (text.indexOf('\r') >= 0) {
            val (normalizedText, indexMap) = normalizeCarriageReturns(text)
            cleanText = normalizedText
            remappedSpans = rawSpans.mapNotNull { span ->
                val s = indexMap[span.start.coerceIn(0, text.length)]
                val e = indexMap[span.end.coerceIn(0, text.length)]
                if (s < e) span.copy(start = s, end = e) else null
            }
        } else {
            cleanText = text
            remappedSpans = rawSpans
        }

        val lines = computeLineRanges(cleanText)
        val lineCount = lines.size
        val normalizedKinds = ArrayList<LineBlockKind>(lineCount)
        val lineContentStarts = IntArray(lineCount)

        for (i in 0 until lineCount) {
            val lr = lines[i]
            val lineText = cleanText.substring(lr.start, lr.end)
            val prefixLen = listPrefixLength(lineText)
            val rawKind = rawLineKinds.getOrNull(i) ?: LineBlockKind.Paragraph
            val finalKind = when {
                prefixLen > 0 -> LineBlockKind.Paragraph
                rawKind == LineBlockKind.Divider -> {
                    if (lineText == DIVIDER_LINE_TEXT) LineBlockKind.Divider else LineBlockKind.Paragraph
                }
                else -> rawKind
            }
            normalizedKinds.add(finalKind)
            lineContentStarts[i] = lr.start + prefixLen
        }

        // Partition clipped, normalized, non-plain span fragments by line index.
        val perLineFragments = arrayOfNulls<ArrayList<RichSpan>>(lineCount)
        val textLen = cleanText.length
        for (raw in remappedSpans) {
            val fmt = raw.format.normalized()
            if (fmt.isPlain) continue
            var s = raw.start.coerceIn(0, textLen)
            var e = raw.end.coerceIn(0, textLen)
            if (s >= e) continue
            if (isInsideSurrogatePair(cleanText, s)) s--
            if (isInsideSurrogatePair(cleanText, e)) e++
            if (s >= e) continue

            val firstLine = findLineIndex(lines, s)
            val lastLine = findLineIndex(lines, (e - 1).coerceAtLeast(s))
            for (li in firstLine..lastLine) {
                if (normalizedKinds[li] == LineBlockKind.Divider) continue
                val lr = lines[li]
                val contentStart = lineContentStarts[li]
                var cs = maxOf(s, contentStart)
                var ce = minOf(e, lr.end)
                if (cs >= ce) continue
                if (isInsideSurrogatePair(cleanText, cs)) {
                    cs = if (cs - 1 >= contentStart) cs - 1 else cs + 1
                }
                if (isInsideSurrogatePair(cleanText, ce)) {
                    ce = if (ce + 1 <= lr.end) ce + 1 else ce - 1
                }
                if (cs >= ce) continue
                var bucket = perLineFragments[li]
                if (bucket == null) {
                    bucket = ArrayList(4)
                    perLineFragments[li] = bucket
                }
                bucket.add(RichSpan(cs, ce, fmt))
            }
        }

        val finalSpans = ArrayList<RichSpan>()
        for (li in 0 until lineCount) {
            val bucket = perLineFragments[li] ?: continue
            val resolved = resolveAndCoalesceLineSpans(bucket)
            finalSpans.addAll(resolved)
        }

        val validEmbeds = ArrayList<EmbeddedMediaItem>(embeds.size)
        for (embed in embeds) {
            when (embed.kind) {
                EmbeddedMediaKind.IMAGE -> {
                    if (HtmlCodec.isSafeImageDataUrl(embed.dataUrl)) {
                        validEmbeds.add(embed.copy(dataUrl = embed.dataUrl.trim()))
                    }
                }
                EmbeddedMediaKind.AUDIO -> {
                    if (HtmlCodec.isSafeAudioDataUrl(embed.dataUrl)) {
                        validEmbeds.add(embed.copy(dataUrl = embed.dataUrl.trim()))
                    }
                }
            }
        }

        return RichTextSpanDocument(
            text = cleanText,
            spans = finalSpans,
            lineKinds = normalizedKinds,
            embeds = validEmbeds,
        )
    }

    fun normalize(doc: RichTextSpanDocument): RichTextSpanDocument =
        normalize(doc.text, doc.spans, doc.lineKinds, doc.embeds)

    // ---- 2. Bidirectional Lossless Conversion -------------------------------

    fun documentToSpanDocument(doc: NoteDocument): RichTextSpanDocument =
        blocksToSpanDocument(doc.blocks)

    fun htmlToSpanDocument(html: String): RichTextSpanDocument =
        documentToSpanDocument(HtmlCodec.parseHtml(html))

    fun blocksToSpanDocument(blocks: List<NoteBlock>): RichTextSpanDocument {
        if (blocks.isEmpty()) return RichTextSpanDocument()

        val textSb = StringBuilder()
        val spans = ArrayList<RichSpan>()
        val lineKinds = ArrayList<LineBlockKind>()
        val embeds = ArrayList<EmbeddedMediaItem>()
        var hasTextLine = false

        fun startLine(kind: LineBlockKind) {
            if (hasTextLine) {
                textSb.append('\n')
            }
            hasTextLine = true
            lineKinds.add(kind)
        }

        fun appendSegmentsWithLineBreaks(
            segments: List<StyledSegment>,
            firstLineKind: LineBlockKind,
            firstLinePrefix: String = "",
            continuationLineKind: LineBlockKind = LineBlockKind.Paragraph,
        ) {
            startLine(firstLineKind)
            if (firstLinePrefix.isNotEmpty()) {
                textSb.append(firstLinePrefix)
            }
            for (seg in segments) {
                if (seg.text.isEmpty()) continue
                val cleanSegText = seg.text.replace("\r\n", "\n").replace('\r', '\n')
                val fmt = InlineFormat(
                    bold = seg.bold,
                    italic = seg.italic,
                    underline = seg.underline,
                    mono = seg.mono,
                    secret = seg.secret || seg.pipeSecret,
                    pipeSecret = seg.pipeSecret,
                    linkHref = seg.linkHref,
                ).normalized()

                val parts = cleanSegText.split('\n')
                for (pIdx in parts.indices) {
                    if (pIdx > 0) {
                        startLine(continuationLineKind)
                    }
                    val part = parts[pIdx]
                    if (part.isNotEmpty()) {
                        val sStart = textSb.length
                        textSb.append(part)
                        if (!fmt.isPlain) {
                            spans.add(RichSpan(sStart, textSb.length, fmt))
                        }
                    }
                }
            }
        }

        for (block in blocks) {
            when (block) {
                is NoteBlock.ParagraphBlock -> {
                    if (block.isDivider) {
                        startLine(LineBlockKind.Divider)
                        textSb.append(DIVIDER_LINE_TEXT)
                    } else {
                        val kind = if (block.headingLevel in 1..6) {
                            LineBlockKind.Heading(block.headingLevel)
                        } else {
                            LineBlockKind.Paragraph
                        }
                        appendSegmentsWithLineBreaks(
                            segments = block.segments,
                            firstLineKind = kind,
                            continuationLineKind = kind,
                        )
                    }
                }
                is NoteBlock.BulletBlock -> {
                    appendSegmentsWithLineBreaks(
                        segments = block.segments,
                        firstLineKind = LineBlockKind.Paragraph,
                        firstLinePrefix = BULLET_PREFIX,
                        continuationLineKind = LineBlockKind.Paragraph,
                    )
                }
                is NoteBlock.ChecklistBlock -> {
                    val prefix = if (block.checked) CHECKBOX_CHECKED_PREFIX else CHECKBOX_UNCHECKED_PREFIX
                    appendSegmentsWithLineBreaks(
                        segments = block.segments,
                        firstLineKind = LineBlockKind.Paragraph,
                        firstLinePrefix = prefix,
                        continuationLineKind = LineBlockKind.Paragraph,
                    )
                }
                is NoteBlock.ImageEmbedBlock -> {
                    if (HtmlCodec.isSafeImageDataUrl(block.dataUrl)) {
                        embeds.add(
                            EmbeddedMediaItem(
                                id = block.id,
                                kind = EmbeddedMediaKind.IMAGE,
                                dataUrl = block.dataUrl.trim(),
                                alt = block.alt,
                            ),
                        )
                    }
                }
                is NoteBlock.AudioEmbedBlock -> {
                    if (HtmlCodec.isSafeAudioDataUrl(block.dataUrl)) {
                        embeds.add(
                            EmbeddedMediaItem(
                                id = block.id,
                                kind = EmbeddedMediaKind.AUDIO,
                                dataUrl = block.dataUrl.trim(),
                            ),
                        )
                    }
                }
            }
        }

        if (!hasTextLine) {
            lineKinds.add(LineBlockKind.Paragraph)
        }

        return normalize(
            text = textSb.toString(),
            rawSpans = spans,
            rawLineKinds = lineKinds,
            embeds = embeds,
        )
    }

    fun spanDocumentToDocument(spanDoc: RichTextSpanDocument): NoteDocument =
        NoteDocument(blocks = spanDocumentToBlocks(spanDoc))

    fun spanDocumentToHtml(spanDoc: RichTextSpanDocument): String =
        HtmlCodec.serializeBlocksToHtml(spanDocumentToBlocks(spanDoc))

    fun spanDocumentToBlocks(spanDoc: RichTextSpanDocument): List<NoteBlock> {
        val doc = normalize(spanDoc)
        val blocks = ArrayList<NoteBlock>()

        val isEmptyParagraphDoc = doc.text.isEmpty() &&
            doc.lineKinds.size == 1 &&
            doc.lineKinds[0] == LineBlockKind.Paragraph

        if (!isEmptyParagraphDoc) {
            val lines = computeLineRanges(doc.text)
            var spanCursor = 0
            val totalSpans = doc.spans.size

            fun sliceSegments(from: Int, to: Int): List<StyledSegment> {
                if (from >= to) return emptyList()
                while (spanCursor < totalSpans && doc.spans[spanCursor].end <= from) {
                    spanCursor++
                }
                val segs = ArrayList<StyledSegment>()
                var pos = from
                var idx = spanCursor
                while (idx < totalSpans) {
                    val sp = doc.spans[idx]
                    if (sp.start >= to) break
                    val s = maxOf(sp.start, from)
                    val e = minOf(sp.end, to)
                    if (s > pos) {
                        segs.add(StyledSegment(text = doc.text.substring(pos, s)))
                    }
                    if (e > s) {
                        val sub = doc.text.substring(s, e)
                        val fmt = sp.format
                        val safePipe = fmt.pipeSecret && !sub.contains("||")
                        segs.add(
                            StyledSegment(
                                text = sub,
                                bold = fmt.bold,
                                italic = fmt.italic,
                                underline = fmt.underline,
                                mono = fmt.mono,
                                secret = fmt.isMasked,
                                pipeSecret = safePipe,
                                linkHref = if (fmt.isMasked) null else fmt.linkHref,
                            ),
                        )
                        pos = e
                    }
                    if (sp.end <= to) {
                        idx++
                    } else {
                        break
                    }
                }
                spanCursor = idx
                if (pos < to) {
                    segs.add(StyledSegment(text = doc.text.substring(pos, to)))
                }
                return HtmlCodec.mergeSegments(segs)
            }

            for (i in lines.indices) {
                val lr = lines[i]
                val lineText = doc.text.substring(lr.start, lr.end)
                when (val kind = doc.lineKinds[i]) {
                    LineBlockKind.Divider -> {
                        blocks.add(
                            NoteBlock.ParagraphBlock(
                                id = newBlockId(),
                                segments = emptyList(),
                                headingLevel = 0,
                                isDivider = true,
                            ),
                        )
                    }
                    is LineBlockKind.Heading -> {
                        blocks.add(
                            NoteBlock.ParagraphBlock(
                                id = newBlockId(),
                                segments = sliceSegments(lr.start, lr.end),
                                headingLevel = kind.level,
                                isDivider = false,
                            ),
                        )
                    }
                    LineBlockKind.Paragraph -> {
                        when {
                            lineText.startsWith(BULLET_PREFIX) -> {
                                blocks.add(
                                    NoteBlock.BulletBlock(
                                        id = newBlockId(),
                                        segments = sliceSegments(lr.start + BULLET_PREFIX.length, lr.end),
                                    ),
                                )
                            }
                            lineText.startsWith(CHECKBOX_UNCHECKED_PREFIX) -> {
                                blocks.add(
                                    NoteBlock.ChecklistBlock(
                                        id = newBlockId(),
                                        checked = false,
                                        segments = sliceSegments(
                                            lr.start + CHECKBOX_UNCHECKED_PREFIX.length,
                                            lr.end,
                                        ),
                                    ),
                                )
                            }
                            lineText.startsWith(CHECKBOX_CHECKED_PREFIX) -> {
                                blocks.add(
                                    NoteBlock.ChecklistBlock(
                                        id = newBlockId(),
                                        checked = true,
                                        segments = sliceSegments(
                                            lr.start + CHECKBOX_CHECKED_PREFIX.length,
                                            lr.end,
                                        ),
                                    ),
                                )
                            }
                            else -> {
                                blocks.add(
                                    NoteBlock.ParagraphBlock(
                                        id = newBlockId(),
                                        segments = sliceSegments(lr.start, lr.end),
                                        headingLevel = 0,
                                        isDivider = false,
                                    ),
                                )
                            }
                        }
                    }
                }
            }
        }

        for (embed in doc.embeds) {
            blocks.add(embed.toNoteBlock())
        }

        return blocks
    }

    // ---- 3. Cursor-Aware Diff Engine & Smart Editing ------------------------

    /**
     * Apply a plain-text mutation from `BasicTextField` to [oldDoc] using a cursor-anchored
     * minimal prefix/suffix diff with UTF-16 surrogate-pair boundary protection, span style
     * inheritance, latched empty-span formatting on backspace, and smart Enter/Backspace rules
     * (strictly bypassed when [newCompositionActive] is true).
     */
    fun applyPlainTextChange(
        oldDoc: RichTextSpanDocument,
        oldSelectionStart: Int,
        oldSelectionEnd: Int,
        newText: String,
        newSelectionStart: Int,
        newSelectionEnd: Int,
        activeTypingFormat: InlineFormat? = null,
        oldCompositionStart: Int? = null,
        newCompositionActive: Boolean = false,
    ): SpanEditResult {
        val doc = normalize(oldDoc)
        val oldText = doc.text

        val cleanNewText: String
        val rawNewSelStart: Int
        val rawNewSelEnd: Int
        if (newText.indexOf('\r') >= 0) {
            val (norm, map) = normalizeCarriageReturns(newText)
            cleanNewText = norm
            rawNewSelStart = map[newSelectionStart.coerceIn(0, newText.length)]
            rawNewSelEnd = map[newSelectionEnd.coerceIn(0, newText.length)]
        } else {
            cleanNewText = newText
            rawNewSelStart = newSelectionStart.coerceIn(0, newText.length)
            rawNewSelEnd = newSelectionEnd.coerceIn(0, newText.length)
        }

        if (cleanNewText == oldText) {
            return SpanEditResult(
                document = doc,
                selectionStart = rawNewSelStart,
                selectionEnd = rawNewSelEnd,
                nextTypingFormat = null,
            )
        }

        val oldLen = oldText.length
        val newLen = cleanNewText.length
        val oldSelMin = minOf(oldSelectionStart, oldSelectionEnd).coerceIn(0, oldLen)
        val oldSelMax = maxOf(oldSelectionStart, oldSelectionEnd).coerceIn(0, oldLen)
        val newSelMin = minOf(rawNewSelStart, rawNewSelEnd)
        val newSelMax = maxOf(rawNewSelStart, rawNewSelEnd)

        val isExactSelectionReplacement = oldSelMin < oldSelMax &&
            newSelMin == newSelMax &&
            newSelMin >= oldSelMin &&
            oldText.regionMatches(0, cleanNewText, 0, oldSelMin) &&
            (oldLen - oldSelMax) == (newLen - newSelMin) &&
            oldText.regionMatches(oldSelMax, cleanNewText, newSelMin, oldLen - oldSelMax)

        var editStart: Int
        var oldEditEnd: Int
        var newEditEnd: Int

        if (isExactSelectionReplacement) {
            editStart = oldSelMin
            oldEditEnd = oldSelMax
            newEditEnd = newSelMin
        } else {
            val minLen = minOf(oldLen, newLen)
            var fullPrefix = 0
            while (fullPrefix < minLen && oldText[fullPrefix] == cleanNewText[fullPrefix]) {
                fullPrefix++
            }
            var fullSuffix = 0
            while (
                fullSuffix < minLen &&
                oldText[oldLen - 1 - fullSuffix] == cleanNewText[newLen - 1 - fullSuffix]
            ) {
                fullSuffix++
            }

            if (fullPrefix + fullSuffix <= minLen) {
                editStart = fullPrefix
                oldEditEnd = oldLen - fullSuffix
                newEditEnd = newLen - fullSuffix
            } else {
                val minStart = minLen - fullSuffix
                val maxStart = fullPrefix
                val preferred = if (newLen > oldLen) {
                    val delta = newLen - oldLen
                    val fromNew = newSelMax - delta
                    when {
                        fromNew in minStart..maxStart -> fromNew
                        oldCompositionStart != null && oldCompositionStart in minStart..maxStart -> oldCompositionStart
                        else -> oldSelMin
                    }
                } else {
                    if (newSelMin in minStart..maxStart) newSelMin else oldSelMin
                }
                editStart = preferred.coerceIn(minStart, maxStart)
                val suffixLen = minLen - editStart
                oldEditEnd = oldLen - suffixLen
                newEditEnd = newLen - suffixLen
            }
        }

        // Guard UTF-16 surrogate pair boundaries so emoji spans are never split.
        while (
            editStart > 0 &&
            (isInsideSurrogatePair(oldText, editStart) || isInsideSurrogatePair(cleanNewText, editStart))
        ) {
            editStart--
        }
        while (
            oldEditEnd < oldLen &&
            newEditEnd < newLen &&
            (isInsideSurrogatePair(oldText, oldEditEnd) || isInsideSurrogatePair(cleanNewText, newEditEnd))
        ) {
            oldEditEnd++
            newEditEnd++
        }

        val deletedLen = oldEditEnd - editStart
        val insertedLen = newEditEnd - editStart
        val insertedText = cleanNewText.substring(editStart, newEditEnd)
        val lines = computeLineRanges(oldText)

        // Smart Enter, Smart Backspace, and Divider behavior (STRICTLY bypassed during IME composition).
        if (!newCompositionActive) {
            val editLineIdx = findLineIndex(lines, editStart)
            val editLine = lines[editLineIdx]
            val editLineText = oldText.substring(editLine.start, editLine.end)
            val editLineKind = doc.lineKinds[editLineIdx]

            // 1. Backspace inside a Divider line clears the entire divider to an empty Paragraph.
            if (deletedLen == 1 && insertedLen == 0 && editLineKind == LineBlockKind.Divider && editStart < editLine.end) {
                val finalText = oldText.substring(0, editLine.start) + oldText.substring(editLine.end)
                val shiftedSpans = shiftSpansAfterDeletion(doc.spans, editLine.start, editLine.end)
                val updatedKinds = doc.lineKinds.toMutableList()
                updatedKinds[editLineIdx] = LineBlockKind.Paragraph
                val resultDoc = normalize(finalText, shiftedSpans, updatedKinds, doc.embeds)
                return SpanEditResult(
                    document = resultDoc,
                    selectionStart = editLine.start,
                    selectionEnd = editLine.start,
                    nextTypingFormat = null,
                )
            }

            // 2. Typing non-newline text at the end of a Divider line splits onto a new Paragraph below.
            if (
                deletedLen == 0 &&
                insertedLen > 0 &&
                insertedText != "\n" &&
                editLineKind == LineBlockKind.Divider &&
                editStart == editLine.end
            ) {
                val insertWithBreak = "\n" + insertedText
                val finalText = oldText.substring(0, editLine.end) + insertWithBreak + oldText.substring(editLine.end)
                val delta = insertWithBreak.length
                val updatedSpans = ArrayList<RichSpan>(doc.spans.size + 1)
                for (sp in doc.spans) {
                    if (sp.end <= editLine.end) {
                        updatedSpans.add(sp)
                    } else {
                        updatedSpans.add(sp.copy(start = sp.start + delta, end = sp.end + delta))
                    }
                }
                val fmt = activeTypingFormat?.normalized() ?: InlineFormat.PLAIN
                if (!fmt.isPlain) {
                    updatedSpans.add(RichSpan(editLine.end + 1, editLine.end + delta, fmt))
                }
                val addedNewlines = insertWithBreak.count { it == '\n' }
                val updatedKinds = ArrayList<LineBlockKind>(doc.lineKinds.size + addedNewlines)
                updatedKinds.addAll(doc.lineKinds.subList(0, editLineIdx + 1))
                repeat(addedNewlines) { updatedKinds.add(LineBlockKind.Paragraph) }
                if (editLineIdx + 1 < doc.lineKinds.size) {
                    updatedKinds.addAll(doc.lineKinds.subList(editLineIdx + 1, doc.lineKinds.size))
                }
                val resultDoc = normalize(finalText, updatedSpans, updatedKinds, doc.embeds)
                val cursor = editLine.end + delta
                return SpanEditResult(
                    document = resultDoc,
                    selectionStart = cursor,
                    selectionEnd = cursor,
                    nextTypingFormat = null,
                )
            }

            // 3. Smart Backspace on the space at lineStart + 1 of "• " / "☐ " / "☑ " removes the whole 2-char prefix.
            if (
                deletedLen == 1 &&
                insertedLen == 0 &&
                listPrefixLength(editLineText) == 2 &&
                editStart == editLine.start + 1
            ) {
                val finalText = oldText.substring(0, editLine.start) + oldText.substring(editLine.start + 2)
                val shiftedSpans = shiftSpansAfterDeletion(doc.spans, editLine.start, editLine.start + 2)
                val resultDoc = normalize(finalText, shiftedSpans, doc.lineKinds, doc.embeds)
                return SpanEditResult(
                    document = resultDoc,
                    selectionStart = editLine.start,
                    selectionEnd = editLine.start,
                    nextTypingFormat = null,
                )
            }

            // 4. Smart Enter (single newline insertion with no replaced selection).
            if (deletedLen == 0 && insertedText == "\n") {
                // 4a. Enter on a Heading line.
                if (editLineKind is LineBlockKind.Heading) {
                    val updatedSpans = shiftSpansForInsertion(doc.spans, editStart, 1)
                    val updatedKinds = ArrayList<LineBlockKind>(doc.lineKinds.size + 1)
                    updatedKinds.addAll(doc.lineKinds.subList(0, editLineIdx))
                    if (editStart == editLine.start) {
                        // Insert blank Paragraph above the heading.
                        updatedKinds.add(LineBlockKind.Paragraph)
                        updatedKinds.add(editLineKind)
                    } else {
                        // Keep current line as Heading, start next line as Paragraph + PLAIN.
                        updatedKinds.add(editLineKind)
                        updatedKinds.add(LineBlockKind.Paragraph)
                    }
                    if (editLineIdx + 1 < doc.lineKinds.size) {
                        updatedKinds.addAll(doc.lineKinds.subList(editLineIdx + 1, doc.lineKinds.size))
                    }
                    val resultDoc = normalize(cleanNewText, updatedSpans, updatedKinds, doc.embeds)
                    return SpanEditResult(
                        document = resultDoc,
                        selectionStart = editStart + 1,
                        selectionEnd = editStart + 1,
                        nextTypingFormat = if (editStart == editLine.start) null else InlineFormat.PLAIN,
                    )
                }

                // 4b. Enter on a Divider line at lineStart inserts blank Paragraph above the divider.
                if (editLineKind == LineBlockKind.Divider && editStart == editLine.start) {
                    val updatedSpans = shiftSpansForInsertion(doc.spans, editStart, 1)
                    val updatedKinds = ArrayList<LineBlockKind>(doc.lineKinds.size + 1)
                    updatedKinds.addAll(doc.lineKinds.subList(0, editLineIdx))
                    updatedKinds.add(LineBlockKind.Paragraph)
                    updatedKinds.add(LineBlockKind.Divider)
                    if (editLineIdx + 1 < doc.lineKinds.size) {
                        updatedKinds.addAll(doc.lineKinds.subList(editLineIdx + 1, doc.lineKinds.size))
                    }
                    val resultDoc = normalize(cleanNewText, updatedSpans, updatedKinds, doc.embeds)
                    return SpanEditResult(
                        document = resultDoc,
                        selectionStart = editStart + 1,
                        selectionEnd = editStart + 1,
                        nextTypingFormat = null,
                    )
                }

                // 4c. Enter on a Bullet ("• ") or Checklist ("☐ " / "☑ ") line.
                val prefixLen = listPrefixLength(editLineText)
                if (prefixLen == 2) {
                    val afterPrefix = editLineText.substring(prefixLen)
                    if (afterPrefix.isEmpty()) {
                        // Empty list item: remove prefix and exit list cleanly.
                        val finalText = oldText.substring(0, editLine.start) + oldText.substring(editLine.start + 2)
                        val shiftedSpans = shiftSpansAfterDeletion(doc.spans, editLine.start, editLine.start + 2)
                        val resultDoc = normalize(finalText, shiftedSpans, doc.lineKinds, doc.embeds)
                        return SpanEditResult(
                            document = resultDoc,
                            selectionStart = editLine.start,
                            selectionEnd = editLine.start,
                            nextTypingFormat = InlineFormat.PLAIN,
                        )
                    } else if (editStart >= editLine.start + prefixLen) {
                        // Non-empty list item: continue bullet or unchecked checklist on the next line.
                        val continuation = if (editLineText.startsWith(BULLET_PREFIX)) {
                            BULLET_PREFIX
                        } else {
                            CHECKBOX_UNCHECKED_PREFIX
                        }
                        val insertion = "\n" + continuation
                        val finalText = oldText.substring(0, editStart) + insertion + oldText.substring(editStart)
                        val updatedSpans = shiftSpansForInsertion(doc.spans, editStart, insertion.length)
                        val updatedKinds = ArrayList<LineBlockKind>(doc.lineKinds.size + 1)
                        updatedKinds.addAll(doc.lineKinds.subList(0, editLineIdx + 1))
                        updatedKinds.add(LineBlockKind.Paragraph)
                        if (editLineIdx + 1 < doc.lineKinds.size) {
                            updatedKinds.addAll(doc.lineKinds.subList(editLineIdx + 1, doc.lineKinds.size))
                        }
                        val resultDoc = normalize(finalText, updatedSpans, updatedKinds, doc.embeds)
                        val cursor = editStart + insertion.length
                        return SpanEditResult(
                            document = resultDoc,
                            selectionStart = cursor,
                            selectionEnd = cursor,
                            nextTypingFormat = null,
                        )
                    }
                }
            }
        }

        // ---- General Edit Path ----

        // Resolve inline format for newly inserted characters.
        val insertFormat: InlineFormat = if (insertedLen > 0) {
            when {
                activeTypingFormat != null -> activeTypingFormat.normalized()
                deletedLen > 0 -> formatAtChar(doc, editStart)
                else -> resolvePureInsertionFormat(doc, lines, editStart)
            }
        } else {
            InlineFormat.PLAIN
        }

        // Latched empty-span format when pure deletion empties a single formatted span.
        val nextTypingFormat: InlineFormat? = if (deletedLen > 0 && insertedLen == 0) {
            detectLatchedFormatOnDelete(doc, editStart, oldEditEnd)
        } else {
            null
        }

        // Update inline spans across [editStart, oldEditEnd) -> [editStart, newEditEnd).
        val delta = insertedLen - deletedLen
        val updatedSpans = ArrayList<RichSpan>(doc.spans.size + 2)
        for (sp in doc.spans) {
            when {
                sp.end <= editStart -> updatedSpans.add(sp)
                sp.start >= oldEditEnd -> updatedSpans.add(
                    sp.copy(start = sp.start + delta, end = sp.end + delta),
                )
                sp.start < editStart && sp.end > oldEditEnd -> {
                    updatedSpans.add(sp.copy(end = editStart))
                    updatedSpans.add(sp.copy(start = newEditEnd, end = sp.end + delta))
                }
                sp.start < editStart -> {
                    updatedSpans.add(sp.copy(end = editStart))
                }
                sp.end > oldEditEnd -> {
                    updatedSpans.add(sp.copy(start = newEditEnd, end = sp.end + delta))
                }
                else -> {
                    // Completely enclosed in deleted range: drop.
                }
            }
        }
        if (insertedLen > 0 && !insertFormat.isPlain) {
            updatedSpans.add(RichSpan(editStart, newEditEnd, insertFormat))
        }

        // Update lineKinds across deleted and inserted newlines.
        val startLineIdx = findLineIndex(lines, editStart)
        val deletedNewlines = countNewlines(oldText, editStart, oldEditEnd)
        val endLineIdx = startLineIdx + deletedNewlines
        val insertedNewlines = countNewlines(cleanNewText, editStart, newEditEnd)

        val updatedKinds = ArrayList<LineBlockKind>(doc.lineKinds.size - deletedNewlines + insertedNewlines)
        updatedKinds.addAll(doc.lineKinds.subList(0, startLineIdx))

        val mergedSeamKind = if (
            deletedNewlines > 0 &&
            editStart == lines[startLineIdx].start &&
            endLineIdx < doc.lineKinds.size
        ) {
            doc.lineKinds[endLineIdx]
        } else {
            doc.lineKinds[startLineIdx]
        }
        updatedKinds.add(mergedSeamKind)
        repeat(insertedNewlines) { updatedKinds.add(LineBlockKind.Paragraph) }
        if (endLineIdx + 1 < doc.lineKinds.size) {
            updatedKinds.addAll(doc.lineKinds.subList(endLineIdx + 1, doc.lineKinds.size))
        }

        val finalDoc = normalize(cleanNewText, updatedSpans, updatedKinds, doc.embeds)
        return SpanEditResult(
            document = finalDoc,
            selectionStart = rawNewSelStart.coerceIn(0, finalDoc.text.length),
            selectionEnd = rawNewSelEnd.coerceIn(0, finalDoc.text.length),
            nextTypingFormat = nextTypingFormat,
        )
    }

    // ---- 4. Toolbar Queries & Formatting Operations -------------------------

    /**
     * Query the effective [InlineFormat] at `[selStart, selEnd]`.
     * - Collapsed cursor: returns [activeTypingFormat] if set, otherwise the inherited insertion format.
     * - Non-empty selection: returns the flags active across ALL content characters in the range.
     */
    fun querySelectionFormat(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): InlineFormat {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val lines = computeLineRanges(norm.text)

        if (start == end) {
            return activeTypingFormat?.normalized() ?: resolvePureInsertionFormat(norm, lines, start)
        }

        var hasContent = false
        var allBold = true
        var allItalic = true
        var allUnderline = true
        var allMono = true
        var allSecret = true
        var allPipeSecret = true
        var commonHref: String? = null
        var hrefInitialized = false

        val firstLine = findLineIndex(lines, start)
        val lastLine = findLineIndex(lines, (end - 1).coerceAtLeast(start))
        var spanIdx = 0
        val totalSpans = norm.spans.size

        for (li in firstLine..lastLine) {
            if (norm.lineKinds[li] == LineBlockKind.Divider) continue
            val lr = lines[li]
            val prefixLen = listPrefixLength(norm.text.substring(lr.start, lr.end))
            val segStart = maxOf(start, lr.start + prefixLen)
            val segEnd = minOf(end, lr.end)
            if (segStart >= segEnd) continue

            hasContent = true
            while (spanIdx < totalSpans && norm.spans[spanIdx].end <= segStart) {
                spanIdx++
            }
            var pos = segStart
            var idx = spanIdx
            while (idx < totalSpans) {
                val sp = norm.spans[idx]
                if (sp.start >= segEnd) break
                val s = maxOf(sp.start, segStart)
                val e = minOf(sp.end, segEnd)
                if (s > pos) {
                    // Plain gap inside selection clears all flags.
                    return InlineFormat.PLAIN
                }
                if (e > s) {
                    val fmt = sp.format
                    allBold = allBold && fmt.bold
                    allItalic = allItalic && fmt.italic
                    allUnderline = allUnderline && fmt.underline
                    allMono = allMono && fmt.mono
                    allSecret = allSecret && fmt.isMasked
                    allPipeSecret = allPipeSecret && fmt.pipeSecret
                    if (!hrefInitialized) {
                        commonHref = fmt.linkHref
                        hrefInitialized = true
                    } else if (commonHref != fmt.linkHref) {
                        commonHref = null
                    }
                    pos = e
                }
                if (sp.end <= segEnd) idx++ else break
            }
            if (pos < segEnd) {
                return InlineFormat.PLAIN
            }
        }

        if (!hasContent) return InlineFormat.PLAIN
        return InlineFormat(
            bold = allBold,
            italic = allItalic,
            underline = allUnderline,
            mono = allMono,
            secret = allSecret,
            pipeSecret = allPipeSecret,
            linkHref = if (allSecret) null else commonHref,
        ).normalized()
    }

    /**
     * Inspect block-level line state across `[selStart, selEnd]`.
     */
    fun queryLineBlockInfo(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): LineBlockInfo {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val lines = computeLineRanges(norm.text)
        val (firstLine, lastLine) = targetedLineIndices(norm.text, lines, start, end)

        val targeted = (firstLine..lastLine).toList()
        val nonEmpty = targeted.filter { lines[it].start < lines[it].end }
        val check = nonEmpty.ifEmpty { targeted }

        val firstLineText = norm.text.substring(lines[firstLine].start, lines[firstLine].end)
        val isOnChecklist = isChecklistLine(firstLineText)
        val isChecked = firstLineText.startsWith(CHECKBOX_CHECKED_PREFIX)
        val isOnDivider = targeted.any { norm.lineKinds[it] == LineBlockKind.Divider }

        val isAllBullets = check.isNotEmpty() && check.all {
            norm.text.substring(lines[it].start, lines[it].end).startsWith(BULLET_PREFIX)
        }
        val isAllChecklists = check.isNotEmpty() && check.all {
            isChecklistLine(norm.text.substring(lines[it].start, lines[it].end))
        }

        val firstHeading = (norm.lineKinds[check.first()] as? LineBlockKind.Heading)?.level ?: 0
        val headingLevel = if (
            firstHeading in 1..6 &&
            check.all { (norm.lineKinds[it] as? LineBlockKind.Heading)?.level == firstHeading }
        ) {
            firstHeading
        } else {
            0
        }

        return LineBlockInfo(
            headingLevel = headingLevel,
            isAllBullets = isAllBullets,
            isAllChecklists = isAllChecklists,
            isOnChecklistLine = isOnChecklist,
            isCurrentChecklistChecked = isChecked,
            isOnDivider = isOnDivider,
        )
    }

    /**
     * Toggle an inline format property on a collapsed cursor (via `nextTypingFormat`) or across
     * all content characters in a ranged selection `[selStart, selEnd)`.
     *
     * When the selection is mixed (some chars active, some inactive), only chars whose
     * `isActive(fmt) == isActive(selectionFormat)` are transformed so mixed selections unify
     * cleanly instead of inverting.
     */
    fun toggleInlineFormat(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
        transform: (InlineFormat) -> InlineFormat,
        isActive: (InlineFormat) -> Boolean,
    ): SpanEditResult {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val currentFormat = querySelectionFormat(norm, start, end, activeTypingFormat)

        if (start == end) {
            val next = transform(currentFormat).normalized()
            return SpanEditResult(
                document = norm,
                selectionStart = start,
                selectionEnd = end,
                nextTypingFormat = next,
            )
        }

        val currentlyActive = isActive(currentFormat)
        val lines = computeLineRanges(norm.text)
        val firstLine = findLineIndex(lines, start)
        val lastLine = findLineIndex(lines, (end - 1).coerceAtLeast(start))

        // Build content intervals inside [start, end) that should receive the format toggle.
        val targetIntervals = ArrayList<Pair<Int, Int>>()
        for (li in firstLine..lastLine) {
            if (norm.lineKinds[li] == LineBlockKind.Divider) continue
            val lr = lines[li]
            val prefixLen = listPrefixLength(norm.text.substring(lr.start, lr.end))
            val cs = maxOf(start, lr.start + prefixLen)
            val ce = minOf(end, lr.end)
            if (cs < ce) {
                targetIntervals.add(cs to ce)
            }
        }
        if (targetIntervals.isEmpty()) {
            return SpanEditResult(
                document = norm,
                selectionStart = start,
                selectionEnd = end,
                nextTypingFormat = activeTypingFormat,
            )
        }

        // Reconstruct spans by keeping untouched spans outside targetIntervals and transforming inside.
        val newSpans = ArrayList<RichSpan>(norm.spans.size + targetIntervals.size * 2)
        // First add all portions of existing spans that lie OUTSIDE targetIntervals.
        for (sp in norm.spans) {
            var remainingStart = sp.start
            for ((ts, te) in targetIntervals) {
                if (te <= remainingStart) continue
                if (ts >= sp.end) break
                if (ts > remainingStart) {
                    newSpans.add(sp.copy(start = remainingStart, end = ts))
                }
                remainingStart = maxOf(remainingStart, te)
                if (remainingStart >= sp.end) break
            }
            if (remainingStart < sp.end) {
                newSpans.add(sp.copy(start = remainingStart, end = sp.end))
            }
        }

        // Now sweep each target interval, splitting by existing spans and applying transform cleanly.
        var spanIdx = 0
        val totalSpans = norm.spans.size
        for ((ts, te) in targetIntervals) {
            while (spanIdx < totalSpans && norm.spans[spanIdx].end <= ts) {
                spanIdx++
            }
            var pos = ts
            var idx = spanIdx
            while (idx < totalSpans) {
                val sp = norm.spans[idx]
                if (sp.start >= te) break
                val s = maxOf(sp.start, ts)
                val e = minOf(sp.end, te)
                if (s > pos) {
                    val plainNext = if (isActive(InlineFormat.PLAIN) == currentlyActive) {
                        transform(InlineFormat.PLAIN).normalized()
                    } else {
                        InlineFormat.PLAIN
                    }
                    if (!plainNext.isPlain) {
                        newSpans.add(RichSpan(pos, s, plainNext))
                    }
                }
                if (e > s) {
                    val fmtNext = if (isActive(sp.format) == currentlyActive) {
                        transform(sp.format).normalized()
                    } else {
                        sp.format
                    }
                    if (!fmtNext.isPlain) {
                        newSpans.add(RichSpan(s, e, fmtNext))
                    }
                    pos = e
                }
                if (sp.end <= te) idx++ else break
            }
            if (pos < te) {
                val plainNext = if (isActive(InlineFormat.PLAIN) == currentlyActive) {
                    transform(InlineFormat.PLAIN).normalized()
                } else {
                    InlineFormat.PLAIN
                }
                if (!plainNext.isPlain) {
                    newSpans.add(RichSpan(pos, te, plainNext))
                }
            }
        }

        val updatedDoc = normalize(norm.text, newSpans, norm.lineKinds, norm.embeds)
        return SpanEditResult(
            document = updatedDoc,
            selectionStart = start,
            selectionEnd = end,
            nextTypingFormat = null,
        )
    }

    fun toggleBold(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult = toggleInlineFormat(
        doc = doc,
        selStart = selStart,
        selEnd = selEnd,
        activeTypingFormat = activeTypingFormat,
        transform = { it.copy(bold = !it.bold) },
        isActive = { it.bold },
    )

    fun toggleItalic(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult = toggleInlineFormat(
        doc = doc,
        selStart = selStart,
        selEnd = selEnd,
        activeTypingFormat = activeTypingFormat,
        transform = { it.copy(italic = !it.italic) },
        isActive = { it.italic },
    )

    fun toggleUnderline(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult = toggleInlineFormat(
        doc = doc,
        selStart = selStart,
        selEnd = selEnd,
        activeTypingFormat = activeTypingFormat,
        transform = { it.copy(underline = !it.underline) },
        isActive = { it.underline },
    )

    fun toggleMono(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult = toggleInlineFormat(
        doc = doc,
        selStart = selStart,
        selEnd = selEnd,
        activeTypingFormat = activeTypingFormat,
        transform = { it.copy(mono = !it.mono) },
        isActive = { it.mono },
    )

    fun toggleSecretMask(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult = toggleInlineFormat(
        doc = doc,
        selStart = selStart,
        selEnd = selEnd,
        activeTypingFormat = activeTypingFormat,
        transform = { fmt ->
            if (fmt.isMasked) {
                fmt.copy(secret = false, pipeSecret = false)
            } else {
                fmt.copy(secret = true, pipeSecret = false, linkHref = null)
            }
        },
        isActive = { it.isMasked },
    )

    /**
     * Cycle heading level (`Normal -> H1 -> H2 -> H3 -> Normal`) across all lines intersecting
     * `[selStart, selEnd]`, cleanly stripping any bullet or checklist prefix when promoting to
     * a heading while preserving all inline spans.
     */
    fun cycleHeading(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): SpanEditResult {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val lines = computeLineRanges(norm.text)
        val (firstLine, lastLine) = targetedLineIndices(norm.text, lines, start, end)

        val currentLevel = (norm.lineKinds[firstLine] as? LineBlockKind.Heading)?.level ?: 0
        val nextKind: LineBlockKind = when (currentLevel) {
            0 -> LineBlockKind.Heading(1)
            1 -> LineBlockKind.Heading(2)
            2 -> LineBlockKind.Heading(3)
            else -> LineBlockKind.Paragraph
        }

        val removePrefixOn = BooleanArray(lines.size)
        val newKinds = norm.lineKinds.toMutableList()
        for (li in firstLine..lastLine) {
            if (norm.lineKinds[li] == LineBlockKind.Divider) continue
            if (nextKind is LineBlockKind.Heading) {
                val lt = norm.text.substring(lines[li].start, lines[li].end)
                if (listPrefixLength(lt) == 2) {
                    removePrefixOn[li] = true
                }
                newKinds[li] = nextKind
            } else {
                if (norm.lineKinds[li] is LineBlockKind.Heading) {
                    newKinds[li] = LineBlockKind.Paragraph
                }
            }
        }

        val isCollapsed = start == end
        return rewriteLinePrefixes(
            doc = norm,
            lines = lines,
            start = start,
            end = end,
            isCollapsed = isCollapsed,
            newKinds = newKinds,
            lineTransform = { li, _ ->
                if (removePrefixOn[li]) 2 to "" else 0 to ""
            },
        )
    }

    /**
     * Toggle clean Unicode bullet prefixes (`• `) across all non-divider lines intersecting
     * `[selStart, selEnd]`, swapping checklist prefixes cleanly and preserving all inline spans.
     */
    fun toggleBulletList(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): SpanEditResult = toggleListPrefix(doc, selStart, selEnd, isChecklist = false)

    /**
     * Toggle clean Unicode checklist prefixes (`☐ ` / `☑ `) across all non-divider lines
     * intersecting `[selStart, selEnd]`, swapping bullet prefixes cleanly and preserving all
     * inline spans.
     */
    fun toggleChecklist(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): SpanEditResult = toggleListPrefix(doc, selStart, selEnd, isChecklist = true)

    /**
     * Flip a checklist line between unchecked (`☐ `) and checked (`☑ `) at [lineIndex] without
     * disturbing inline spans or other lines.
     */
    fun toggleChecklistCheckedAtLine(
        doc: RichTextSpanDocument,
        lineIndex: Int,
    ): RichTextSpanDocument {
        val norm = normalize(doc)
        val lines = computeLineRanges(norm.text)
        if (lineIndex !in lines.indices) return norm
        val lr = lines[lineIndex]
        val lineText = norm.text.substring(lr.start, lr.end)
        val replacement = when {
            lineText.startsWith(CHECKBOX_UNCHECKED_PREFIX) -> CHECKBOX_CHECKED_PREFIX
            lineText.startsWith(CHECKBOX_CHECKED_PREFIX) -> CHECKBOX_UNCHECKED_PREFIX
            else -> return norm
        }
        val updatedText = norm.text.substring(0, lr.start) + replacement + norm.text.substring(lr.start + 2)
        return normalize(updatedText, norm.spans, norm.lineKinds, norm.embeds)
    }

    /**
     * Flip the checklist line containing [cursorOffset] between `☐ ` and `☑ `.
     */
    fun toggleChecklistCheckedAtCursor(
        doc: RichTextSpanDocument,
        cursorOffset: Int,
    ): RichTextSpanDocument {
        val norm = normalize(doc)
        val lines = computeLineRanges(norm.text)
        val clamped = cursorOffset.coerceIn(0, norm.text.length)
        val lineIdx = findLineIndex(lines, clamped)
        return toggleChecklistCheckedAtLine(norm, lineIdx)
    }

    /**
     * Insert a visual divider (`────────` / `<hr>`) at `[selStart, selEnd]`, ensuring clean
     * newline boundaries and placing the cursor on a fresh [LineBlockKind.Paragraph] line below.
     */
    fun insertDividerAt(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): SpanEditResult {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)

        if (norm.text.isEmpty() && norm.lineKinds.size == 1 && norm.lineKinds[0] == LineBlockKind.Paragraph) {
            val resultDoc = normalize(
                text = "$DIVIDER_LINE_TEXT\n",
                rawSpans = emptyList(),
                rawLineKinds = listOf(LineBlockKind.Divider, LineBlockKind.Paragraph),
                embeds = norm.embeds,
            )
            val cursor = DIVIDER_LINE_TEXT.length + 1
            return SpanEditResult(resultDoc, cursor, cursor, null)
        }

        val before = norm.text.substring(0, start)
        val after = norm.text.substring(end)
        val needLeadingNl = before.isNotEmpty() && !before.endsWith('\n')
        val needTrailingNl = after.isEmpty() || !after.startsWith('\n')

        val prefixNl = if (needLeadingNl) "\n" else ""
        val suffixNl = if (needTrailingNl) "\n" else ""
        val insertion = prefixNl + DIVIDER_LINE_TEXT + suffixNl
        val finalText = before + insertion + after

        val dividerEnd = before.length + prefixNl.length + DIVIDER_LINE_TEXT.length
        val afterStart = before.length + insertion.length
        val afterDelta = afterStart - end

        val updatedSpans = ArrayList<RichSpan>(norm.spans.size)
        for (sp in norm.spans) {
            if (sp.start < start) {
                updatedSpans.add(sp.copy(end = minOf(sp.end, start)))
            }
            if (sp.end > end) {
                updatedSpans.add(
                    sp.copy(
                        start = maxOf(sp.start, end) + afterDelta,
                        end = sp.end + afterDelta,
                    ),
                )
            }
        }

        val lines = computeLineRanges(norm.text)
        val startLineIdx = findLineIndex(lines, start)
        val endLineIdx = findLineIndex(lines, end)
        val updatedKinds = ArrayList<LineBlockKind>(norm.lineKinds.size + 2)
        updatedKinds.addAll(norm.lineKinds.subList(0, startLineIdx))
        if (needLeadingNl) {
            updatedKinds.add(norm.lineKinds[startLineIdx])
        }
        updatedKinds.add(LineBlockKind.Divider)
        if (needTrailingNl) {
            updatedKinds.add(if (after.isEmpty()) LineBlockKind.Paragraph else norm.lineKinds[endLineIdx])
        }
        if (endLineIdx + 1 < norm.lineKinds.size) {
            updatedKinds.addAll(norm.lineKinds.subList(endLineIdx + 1, norm.lineKinds.size))
        }

        val resultDoc = normalize(finalText, updatedSpans, updatedKinds, norm.embeds)
        val cursor = (dividerEnd + 1).coerceIn(0, resultDoc.text.length)
        return SpanEditResult(resultDoc, cursor, cursor, null)
    }

    /**
     * Insert plain [text] at `[selStart, selEnd]`, preserving or inheriting inline formatting.
     */
    fun insertPlainTextAt(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        text: String,
        activeTypingFormat: InlineFormat? = null,
    ): SpanEditResult {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val cleanInsert = text.replace("\r\n", "\n").replace('\r', '\n')
        if (cleanInsert.isEmpty() && start == end) {
            return SpanEditResult(norm, start, end, activeTypingFormat)
        }
        val nextText = norm.text.substring(0, start) + cleanInsert + norm.text.substring(end)
        val nextCursor = start + cleanInsert.length
        return applyPlainTextChange(
            oldDoc = norm,
            oldSelectionStart = start,
            oldSelectionEnd = end,
            newText = nextText,
            newSelectionStart = nextCursor,
            newSelectionEnd = nextCursor,
            activeTypingFormat = activeTypingFormat,
            oldCompositionStart = null,
            newCompositionActive = false,
        )
    }

    /**
     * Parse and sanitize [html] via [HtmlCodec.parseHtml], then splice its rich spans, line
     * block kinds, and validated embeds into [doc] at `[selStart, selEnd]`.
     *
     * - Replaces directly without stray leading newlines when [doc] is blank or fully selected.
     * - Splices with clean newline boundaries when inserting block content into a non-blank note.
     * - When [focusFirstPlaceholder] is true, positions the cursor or selection at the first
     *   editable field or placeholder inside the inserted content.
     */
    fun insertHtmlAt(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        html: String,
        focusFirstPlaceholder: Boolean = false,
    ): SpanEditResult {
        val base = normalize(doc)
        val (start, end) = normalizeSelection(base.text.length, selStart, selEnd)
        val inserted = htmlToSpanDocument(html)

        val insertedHasTextContent = inserted.text.isNotEmpty() ||
            inserted.lineKinds.any { it != LineBlockKind.Paragraph }
        if (!insertedHasTextContent && inserted.embeds.isEmpty()) {
            return SpanEditResult(base, start, end, null)
        }

        if (!insertedHasTextContent) {
            val mergedOnlyEmbeds = normalize(
                text = base.text,
                rawSpans = base.spans,
                rawLineKinds = base.lineKinds,
                embeds = base.embeds + inserted.embeds,
            )
            return SpanEditResult(mergedOnlyEmbeds, start, end, null)
        }

        val finalDoc: RichTextSpanDocument
        val insertStartOffset: Int
        val insertEndOffset: Int

        if (base.text.isBlank() || (start == 0 && end == base.text.length)) {
            insertStartOffset = 0
            insertEndOffset = inserted.text.length
            finalDoc = normalize(
                text = inserted.text,
                rawSpans = inserted.spans,
                rawLineKinds = inserted.lineKinds,
                embeds = base.embeds + inserted.embeds,
            )
        } else {
            val before = base.text.substring(0, start)
            val after = base.text.substring(end)
            val isBlockInsert = inserted.lineKinds.size > 1 ||
                inserted.lineKinds.firstOrNull() != LineBlockKind.Paragraph ||
                listPrefixLength(inserted.text) > 0
            val needLeadingNl = isBlockInsert && before.isNotEmpty() && !before.endsWith('\n')
            val needTrailingNl = isBlockInsert && after.isNotEmpty() && !after.startsWith('\n')

            val leadNl = if (needLeadingNl) "\n" else ""
            val trailNl = if (needTrailingNl) "\n" else ""
            val mergedText = before + leadNl + inserted.text + trailNl + after

            insertStartOffset = before.length + leadNl.length
            insertEndOffset = insertStartOffset + inserted.text.length
            val afterOffset = insertEndOffset + trailNl.length
            val afterDelta = afterOffset - end

            val mergedSpans = ArrayList<RichSpan>(base.spans.size + inserted.spans.size)
            for (sp in base.spans) {
                if (sp.start < start) {
                    mergedSpans.add(sp.copy(end = minOf(sp.end, start)))
                }
            }
            for (sp in inserted.spans) {
                mergedSpans.add(sp.copy(start = sp.start + insertStartOffset, end = sp.end + insertStartOffset))
            }
            for (sp in base.spans) {
                if (sp.end > end) {
                    mergedSpans.add(
                        sp.copy(
                            start = maxOf(sp.start, end) + afterDelta,
                            end = sp.end + afterDelta,
                        ),
                    )
                }
            }

            val baseLines = computeLineRanges(base.text)
            val startLineIdx = findLineIndex(baseLines, start)
            val endLineIdx = findLineIndex(baseLines, end)
            val mergedKinds = ArrayList<LineBlockKind>(base.lineKinds.size + inserted.lineKinds.size + 1)
            mergedKinds.addAll(base.lineKinds.subList(0, startLineIdx))
            if (!isBlockInsert) {
                val preservedKind = if (before.isEmpty() || before.endsWith('\n')) {
                    base.lineKinds[endLineIdx]
                } else {
                    base.lineKinds[startLineIdx]
                }
                mergedKinds.add(preservedKind)
            } else {
                if (needLeadingNl) {
                    mergedKinds.add(base.lineKinds[startLineIdx])
                }
                mergedKinds.addAll(inserted.lineKinds)
                if (needTrailingNl) {
                    mergedKinds.add(base.lineKinds[endLineIdx])
                }
            }
            if (endLineIdx + 1 < base.lineKinds.size) {
                mergedKinds.addAll(base.lineKinds.subList(endLineIdx + 1, base.lineKinds.size))
            }

            finalDoc = normalize(
                text = mergedText,
                rawSpans = mergedSpans,
                rawLineKinds = mergedKinds,
                embeds = base.embeds + inserted.embeds,
            )
        }

        val (focusStart, focusEnd) = if (focusFirstPlaceholder) {
            val local = findFirstEditableFocusRange(inserted)
            if (local != null) {
                (insertStartOffset + local.first).coerceIn(0, finalDoc.text.length) to
                    (insertStartOffset + local.second).coerceIn(0, finalDoc.text.length)
            } else {
                insertEndOffset.coerceIn(0, finalDoc.text.length) to
                    insertEndOffset.coerceIn(0, finalDoc.text.length)
            }
        } else {
            insertEndOffset.coerceIn(0, finalDoc.text.length) to
                insertEndOffset.coerceIn(0, finalDoc.text.length)
        }

        return SpanEditResult(
            document = finalDoc,
            selectionStart = focusStart,
            selectionEnd = focusEnd,
            nextTypingFormat = null,
        )
    }

    /**
     * Extract `[selStart, selEnd)` from [doc] into a rich [NoteDocument] plus the remaining
     * [NoteDocument] with all inline spans, line block kinds, and remaining media embeds intact.
     *
     * @return `Pair(extractedDocument, remainingDocument)` or `null` when collapsed or blank.
     */
    fun splitSelection(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
    ): Pair<NoteDocument, NoteDocument>? {
        val base = normalize(doc)
        val (start, end) = normalizeSelection(base.text.length, selStart, selEnd)
        if (start >= end) return null
        if (base.text.substring(start, end).isBlank()) return null

        val lines = computeLineRanges(base.text)

        // Trim leading/trailing newlines and outer horizontal whitespace (preserving list prefixes).
        var trimStart = start
        var trimEnd = end
        while (trimStart < trimEnd && (base.text[trimStart] == '\n' || base.text[trimStart] == '\r')) {
            trimStart++
        }
        while (trimEnd > trimStart && (base.text[trimEnd - 1] == '\n' || base.text[trimEnd - 1] == '\r')) {
            trimEnd--
        }
        while (trimStart < trimEnd && (base.text[trimStart] == ' ' || base.text[trimStart] == '\t')) {
            trimStart++
        }
        while (trimEnd > trimStart && (base.text[trimEnd - 1] == ' ' || base.text[trimEnd - 1] == '\t')) {
            val lineIdx = findLineIndex(lines, trimEnd - 1)
            val lr = lines[lineIdx]
            val lt = base.text.substring(lr.start, lr.end)
            if (listPrefixLength(lt) == 2 && trimEnd == lr.start + 2 && trimStart <= lr.start) {
                break
            }
            trimEnd--
        }
        if (trimStart >= trimEnd) return null

        val extractedText = base.text.substring(trimStart, trimEnd)
        val extractedSpans = ArrayList<RichSpan>()
        for (sp in base.spans) {
            if (sp.end <= trimStart) continue
            if (sp.start >= trimEnd) break
            val cs = maxOf(sp.start, trimStart) - trimStart
            val ce = minOf(sp.end, trimEnd) - trimStart
            if (cs < ce) {
                extractedSpans.add(sp.copy(start = cs, end = ce))
            }
        }
        val firstExtLine = findLineIndex(lines, trimStart)
        val lastExtLine = findLineIndex(lines, trimEnd - 1)
        val extractedKinds = base.lineKinds.subList(firstExtLine, lastExtLine + 1).toList()
        val extractedSpanDoc = normalize(extractedText, extractedSpans, extractedKinds, emptyList())
        val extractedDoc = spanDocumentToDocument(extractedSpanDoc)
        if (extractedDoc.blocks.isEmpty()) return null

        // Clean seam removal from source document without dropping remaining spans or line kinds.
        var remStart = start
        var remEnd = end
        when {
            remStart == 0 -> {
                while (remEnd < base.text.length && base.text[remEnd] == '\n') {
                    remEnd++
                }
            }
            remEnd == base.text.length -> {
                if (remStart > 0 && base.text[remStart - 1] == '\n') {
                    remStart--
                }
            }
            base.text[remStart - 1] == '\n' && base.text[remEnd] == '\n' -> {
                remEnd++
            }
        }

        val remainingText = base.text.substring(0, remStart) + base.text.substring(remEnd)
        val remainingSpanDoc = if (remainingText.isEmpty()) {
            normalize(
                text = "",
                rawSpans = emptyList(),
                rawLineKinds = listOf(LineBlockKind.Paragraph),
                embeds = base.embeds,
            )
        } else {
            val shift = remEnd - remStart
            val remainingSpans = ArrayList<RichSpan>(base.spans.size)
            for (sp in base.spans) {
                if (sp.start < remStart) {
                    remainingSpans.add(sp.copy(end = minOf(sp.end, remStart)))
                }
                if (sp.end > remEnd) {
                    remainingSpans.add(
                        sp.copy(
                            start = maxOf(sp.start, remEnd) - shift,
                            end = sp.end - shift,
                        ),
                    )
                }
            }
            val rStartLine = findLineIndex(lines, remStart)
            val rEndLine = findLineIndex(lines, remEnd)
            val remainingKinds = ArrayList<LineBlockKind>(base.lineKinds.size)
            remainingKinds.addAll(base.lineKinds.subList(0, rStartLine))
            val seamKind = if (remStart == lines[rStartLine].start) {
                base.lineKinds[rEndLine]
            } else {
                base.lineKinds[rStartLine]
            }
            remainingKinds.add(seamKind)
            if (rEndLine + 1 < base.lineKinds.size) {
                remainingKinds.addAll(base.lineKinds.subList(rEndLine + 1, base.lineKinds.size))
            }
            normalize(remainingText, remainingSpans, remainingKinds, base.embeds)
        }

        val remainingDoc = spanDocumentToDocument(remainingSpanDoc)
        return extractedDoc to remainingDoc
    }

    // ---- Internal Helpers ---------------------------------------------------

    private fun toggleListPrefix(
        doc: RichTextSpanDocument,
        selStart: Int,
        selEnd: Int,
        isChecklist: Boolean,
    ): SpanEditResult {
        val norm = normalize(doc)
        val (start, end) = normalizeSelection(norm.text.length, selStart, selEnd)
        val lines = computeLineRanges(norm.text)
        val (firstLine, lastLine) = targetedLineIndices(norm.text, lines, start, end)

        val eligible = (firstLine..lastLine).filter { norm.lineKinds[it] != LineBlockKind.Divider }
        if (eligible.isEmpty()) {
            return SpanEditResult(norm, start, end, null)
        }

        val nonEmpty = eligible.filter { lines[it].start < lines[it].end }
        val check = nonEmpty.ifEmpty { eligible }
        val shouldRemove = if (isChecklist) {
            check.all { isChecklistLine(norm.text.substring(lines[it].start, lines[it].end)) }
        } else {
            check.all { norm.text.substring(lines[it].start, lines[it].end).startsWith(BULLET_PREFIX) }
        }

        val newKinds = norm.lineKinds.toMutableList()
        val targetPrefix = if (isChecklist) CHECKBOX_UNCHECKED_PREFIX else BULLET_PREFIX

        return rewriteLinePrefixes(
            doc = norm,
            lines = lines,
            start = start,
            end = end,
            isCollapsed = start == end,
            newKinds = newKinds,
            lineTransform = { li, lt ->
                if (li !in firstLine..lastLine || norm.lineKinds[li] == LineBlockKind.Divider) {
                    0 to ""
                } else if (shouldRemove) {
                    val matchLen = when {
                        isChecklist && isChecklistLine(lt) -> 2
                        !isChecklist && lt.startsWith(BULLET_PREFIX) -> 2
                        else -> 0
                    }
                    matchLen to ""
                } else {
                    if (lt.isEmpty() && eligible.size > 1) {
                        0 to ""
                    } else if (isChecklist && isChecklistLine(lt)) {
                        newKinds[li] = LineBlockKind.Paragraph
                        0 to ""
                    } else if (!isChecklist && lt.startsWith(BULLET_PREFIX)) {
                        newKinds[li] = LineBlockKind.Paragraph
                        0 to ""
                    } else {
                        newKinds[li] = LineBlockKind.Paragraph
                        val existing = listPrefixLength(lt)
                        existing to targetPrefix
                    }
                }
            },
        )
    }

    private fun rewriteLinePrefixes(
        doc: RichTextSpanDocument,
        lines: List<LineRange>,
        start: Int,
        end: Int,
        isCollapsed: Boolean,
        newKinds: List<LineBlockKind>,
        lineTransform: (lineIndex: Int, lineText: String) -> Pair<Int, String>,
    ): SpanEditResult {
        val sb = StringBuilder(doc.text.length + 16)
        val removedLens = IntArray(lines.size)
        val addedLens = IntArray(lines.size)
        val newLineStarts = IntArray(lines.size)

        for (li in lines.indices) {
            if (li > 0) sb.append('\n')
            newLineStarts[li] = sb.length
            val lr = lines[li]
            val lt = doc.text.substring(lr.start, lr.end)
            val (removeLen, addPrefix) = lineTransform(li, lt)
            removedLens[li] = removeLen
            addedLens[li] = addPrefix.length
            sb.append(addPrefix)
            if (removeLen < lt.length) {
                sb.append(lt, removeLen, lt.length)
            }
        }

        val updatedText = sb.toString()
        val updatedSpans = ArrayList<RichSpan>(doc.spans.size)
        for (sp in doc.spans) {
            val li = findLineIndex(lines, sp.start)
            val lr = lines[li]
            val relStart = (sp.start - lr.start - removedLens[li]).coerceAtLeast(0)
            val relEnd = (sp.end - lr.start - removedLens[li]).coerceAtLeast(0)
            if (relEnd > relStart) {
                val ns = newLineStarts[li] + addedLens[li] + relStart
                val ne = newLineStarts[li] + addedLens[li] + relEnd
                updatedSpans.add(sp.copy(start = ns, end = ne))
            }
        }

        fun mapOffset(orig: Int, isRangeStart: Boolean): Int {
            val li = findLineIndex(lines, orig)
            val lr = lines[li]
            val rel = orig - lr.start
            if (!isCollapsed && isRangeStart && rel == 0) {
                return newLineStarts[li]
            }
            val rem = removedLens[li]
            val add = addedLens[li]
            val mappedRel = if (rel <= rem) add else add + (rel - rem)
            val lineMax = if (li + 1 < lines.size) newLineStarts[li + 1] - 1 else updatedText.length
            return (newLineStarts[li] + mappedRel).coerceIn(newLineStarts[li], lineMax)
        }

        val newStart = mapOffset(start, isRangeStart = true)
        val newEnd = if (isCollapsed) newStart else mapOffset(end, isRangeStart = false).coerceAtLeast(newStart)
        val resultDoc = normalize(updatedText, updatedSpans, newKinds, doc.embeds)
        return SpanEditResult(resultDoc, newStart, newEnd, null)
    }

    private fun findFirstEditableFocusRange(inserted: RichTextSpanDocument): Pair<Int, Int>? {
        if (inserted.text.isEmpty()) return null
        val lines = computeLineRanges(inserted.text)

        for (li in lines.indices) {
            val kind = inserted.lineKinds[li]
            if (kind is LineBlockKind.Heading || kind == LineBlockKind.Divider) continue
            val lr = lines[li]
            val lt = inserted.text.substring(lr.start, lr.end)
            if (lt.isEmpty()) continue

            // Empty bullet or checklist item (e.g. Quick Scratchpad's "☐ ").
            if (lt == CHECKBOX_UNCHECKED_PREFIX || lt == BULLET_PREFIX) {
                return lr.end to lr.end
            }

            // Labeled field with empty value or bare URL prefix (e.g. "Website: https://", "Institution: ").
            if (EMPTY_LABELED_FIELD_RE.matches(lt)) {
                return lr.end to lr.end
            }

            // Masked secret placeholder on this line (e.g. "••••••••••••", "A00000000", "token-placeholder").
            val lineSecretSpan = inserted.spans.firstOrNull {
                it.start >= lr.start && it.end <= lr.end && it.format.isMasked
            }
            if (lineSecretSpan != null) {
                return lineSecretSpan.start to lineSecretSpan.end
            }

            // Monospace placeholder on this line (e.g. Server/API template's "https://api.example.com").
            val lineMonoSpan = inserted.spans.firstOrNull {
                it.start >= lr.start && it.end <= lr.end && it.format.mono
            }
            if (lineMonoSpan != null) {
                return lineMonoSpan.start to lineMonoSpan.end
            }
        }

        // Fallback: first masked span anywhere in inserted content.
        val anySecret = inserted.spans.firstOrNull { it.format.isMasked }
        if (anySecret != null) {
            return anySecret.start to anySecret.end
        }
        return null
    }

    private fun resolvePureInsertionFormat(
        doc: RichTextSpanDocument,
        lines: List<LineRange>,
        offset: Int,
    ): InlineFormat {
        val li = findLineIndex(lines, offset)
        if (doc.lineKinds[li] == LineBlockKind.Divider) return InlineFormat.PLAIN
        val lr = lines[li]
        val lineText = doc.text.substring(lr.start, lr.end)
        val prefixLen = listPrefixLength(lineText)
        val contentStart = lr.start + prefixLen

        if (offset > contentStart) {
            val prevFmt = formatAtChar(doc, offset - 1)
            if (prevFmt.linkHref != null) {
                val nextFmt = if (offset < lr.end) formatAtChar(doc, offset) else InlineFormat.PLAIN
                if (nextFmt.linkHref != prevFmt.linkHref) {
                    return prevFmt.copy(linkHref = null).normalized()
                }
            }
            return prevFmt
        }

        if (prefixLen > 0 && offset == contentStart && offset < lr.end) {
            return formatAtChar(doc, offset).copy(linkHref = null).normalized()
        }

        return InlineFormat.PLAIN
    }

    private fun detectLatchedFormatOnDelete(
        doc: RichTextSpanDocument,
        editStart: Int,
        oldEditEnd: Int,
    ): InlineFormat? {
        if (editStart >= oldEditEnd) return null
        if (countNewlines(doc.text, editStart, oldEditEnd) > 0) return null

        var matched: RichSpan? = null
        for (sp in doc.spans) {
            if (sp.end <= editStart) continue
            if (sp.start >= oldEditEnd) break
            if (matched != null) return null
            matched = sp
        }
        val single = matched ?: return null
        if (single.start == editStart && single.end == oldEditEnd) {
            val latched = single.format.copy(linkHref = null).normalized()
            return if (latched.isPlain) null else latched
        }
        return null
    }

    private fun formatAtChar(doc: RichTextSpanDocument, index: Int): InlineFormat {
        if (index < 0 || index >= doc.text.length) return InlineFormat.PLAIN
        var lo = 0
        var hi = doc.spans.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val sp = doc.spans[mid]
            when {
                index < sp.start -> hi = mid - 1
                index >= sp.end -> lo = mid + 1
                else -> return sp.format
            }
        }
        return InlineFormat.PLAIN
    }

    private fun shiftSpansAfterDeletion(
        spans: List<RichSpan>,
        delStart: Int,
        delEnd: Int,
    ): List<RichSpan> {
        val removed = delEnd - delStart
        val out = ArrayList<RichSpan>(spans.size)
        for (sp in spans) {
            when {
                sp.end <= delStart -> out.add(sp)
                sp.start >= delEnd -> out.add(sp.copy(start = sp.start - removed, end = sp.end - removed))
                sp.start < delStart && sp.end > delEnd -> out.add(sp.copy(end = sp.end - removed))
                sp.start < delStart -> out.add(sp.copy(end = delStart))
                sp.end > delEnd -> out.add(sp.copy(start = delStart, end = sp.end - removed))
                else -> { /* deleted */ }
            }
        }
        return out
    }

    private fun shiftSpansForInsertion(
        spans: List<RichSpan>,
        insertAt: Int,
        insertLen: Int,
    ): List<RichSpan> {
        val out = ArrayList<RichSpan>(spans.size + 1)
        for (sp in spans) {
            when {
                sp.end <= insertAt -> out.add(sp)
                sp.start >= insertAt -> out.add(sp.copy(start = sp.start + insertLen, end = sp.end + insertLen))
                else -> {
                    out.add(sp.copy(end = insertAt))
                    out.add(sp.copy(start = insertAt + insertLen, end = sp.end + insertLen))
                }
            }
        }
        return out
    }

    private fun resolveAndCoalesceLineSpans(fragments: List<RichSpan>): List<RichSpan> {
        if (fragments.isEmpty()) return emptyList()
        if (fragments.size == 1) return fragments

        // Fast path: already sorted and non-overlapping.
        var alreadyOrdered = true
        for (i in 1 until fragments.size) {
            if (fragments[i].start < fragments[i - 1].end) {
                alreadyOrdered = false
                break
            }
        }
        val ordered: List<RichSpan> = if (alreadyOrdered) {
            fragments
        } else {
            // Later fragment overrides earlier fragment on overlapping sub-ranges.
            var resolved = ArrayList<RichSpan>(fragments.size)
            for (incoming in fragments) {
                val next = ArrayList<RichSpan>(resolved.size + 2)
                for (existing in resolved) {
                    if (existing.end <= incoming.start || existing.start >= incoming.end) {
                        next.add(existing)
                    } else {
                        if (existing.start < incoming.start) {
                            next.add(existing.copy(end = incoming.start))
                        }
                        if (existing.end > incoming.end) {
                            next.add(existing.copy(start = incoming.end))
                        }
                    }
                }
                next.add(incoming)
                resolved = next
            }
            resolved.sortBy { it.start }
            resolved
        }

        val coalesced = ArrayList<RichSpan>(ordered.size)
        for (sp in ordered) {
            val prev = coalesced.lastOrNull()
            if (prev != null && prev.end == sp.start && prev.format == sp.format) {
                coalesced[coalesced.lastIndex] = prev.copy(end = sp.end)
            } else {
                coalesced.add(sp)
            }
        }
        return coalesced
    }

    private fun computeLineRanges(text: String): List<LineRange> {
        val out = ArrayList<LineRange>()
        var lineStart = 0
        var lineIdx = 0
        val len = text.length
        var i = 0
        while (i < len) {
            if (text[i] == '\n') {
                out.add(LineRange(lineIdx, lineStart, i))
                lineIdx++
                lineStart = i + 1
            }
            i++
        }
        out.add(LineRange(lineIdx, lineStart, len))
        return out
    }

    private fun findLineIndex(lines: List<LineRange>, offset: Int): Int {
        var lo = 0
        var hi = lines.lastIndex
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val lr = lines[mid]
            when {
                offset < lr.start -> hi = mid - 1
                offset > lr.end -> lo = mid + 1
                else -> return mid
            }
        }
        return lo.coerceIn(0, lines.lastIndex)
    }

    private fun targetedLineIndices(
        text: String,
        lines: List<LineRange>,
        start: Int,
        end: Int,
    ): Pair<Int, Int> {
        val first = findLineIndex(lines, start)
        val effectiveEnd = if (end > start && text[end - 1] == '\n') end - 1 else end
        val last = findLineIndex(lines, effectiveEnd)
        return first to maxOf(first, last)
    }

    private fun normalizeSelection(
        textLength: Int,
        selectionStart: Int,
        selectionEnd: Int,
    ): Pair<Int, Int> {
        val a = selectionStart.coerceIn(0, textLength)
        val b = selectionEnd.coerceIn(0, textLength)
        return if (a <= b) a to b else b to a
    }

    private fun listPrefixLength(lineText: String): Int = when {
        lineText.startsWith(BULLET_PREFIX) ||
            lineText.startsWith(CHECKBOX_UNCHECKED_PREFIX) ||
            lineText.startsWith(CHECKBOX_CHECKED_PREFIX) -> 2
        else -> 0
    }

    private fun isChecklistLine(lineText: String): Boolean =
        lineText.startsWith(CHECKBOX_UNCHECKED_PREFIX) || lineText.startsWith(CHECKBOX_CHECKED_PREFIX)

    private fun isInsideSurrogatePair(s: String, index: Int): Boolean =
        index > 0 && index < s.length && s[index - 1].isHighSurrogate() && s[index].isLowSurrogate()

    private fun countNewlines(s: String, from: Int, to: Int): Int {
        var count = 0
        for (i in from until to) {
            if (s[i] == '\n') count++
        }
        return count
    }

    private fun normalizeCarriageReturns(input: String): Pair<String, IntArray> {
        val sb = StringBuilder(input.length)
        val map = IntArray(input.length + 1)
        var i = 0
        val n = input.length
        while (i < n) {
            map[i] = sb.length
            val ch = input[i]
            if (ch == '\r') {
                sb.append('\n')
                if (i + 1 < n && input[i + 1] == '\n') {
                    i++
                    map[i] = sb.length
                }
            } else {
                sb.append(ch)
            }
            i++
        }
        map[n] = sb.length
        return sb.toString() to map
    }
}
