package com.ddastoor.enotesmgr.core.diff

/**
 * Classification of a single line within a line-by-line diff.
 */
enum class DiffLineType {
    UNCHANGED,
    ADDED,
    REMOVED,
}

/**
 * A single line entry produced by [LineDiff.computeLineDiff].
 * Line numbers are 1-based and nullable when the line does not exist on that side.
 */
data class DiffLine(
    val type: DiffLineType,
    val oldLineNum: Int?,
    val newLineNum: Int?,
    val text: String,
)

/**
 * A contiguous changed region surrounded by context lines for unified or side-by-side rendering.
 */
data class DiffHunk(
    val oldStart: Int,
    val oldCount: Int,
    val newStart: Int,
    val newCount: Int,
    val lines: List<DiffLine>,
)

/**
 * Structured result of comparing two text or HTML note revisions.
 */
data class LineDiffResult(
    val lines: List<DiffLine>,
    val hunks: List<DiffHunk>,
    val addedCount: Int,
    val removedCount: Int,
    val unchangedCount: Int,
    val usedFallback: Boolean = false,
) {
    val hasChanges: Boolean
        get() = addedCount > 0 || removedCount > 0
}

/**
 * Pure line-by-line diff and safe HTML-to-lines converter matching `www/js/lib/diff.js`.
 * Zero external dependencies and zero WebView / DOM HTML sinks.
 */
object LineDiff {
    const val DEFAULT_MAX_CELLS: Int = 400_000
    const val DEFAULT_CONTEXT_LINES: Int = 3

    private val NAMED_ENTITIES: Map<String, String> = mapOf(
        "amp" to "&",
        "lt" to "<",
        "gt" to ">",
        "quot" to "\"",
        "apos" to "'",
        "nbsp" to " ",
        "ndash" to "\u2013",
        "mdash" to "\u2014",
        "hellip" to "\u2026",
        "bull" to "\u2022",
        "copy" to "\u00A9",
        "reg" to "\u00AE",
        "trade" to "\u2122",
    )

    private val ENTITY_RE =
        Regex("&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));")
    private val HAS_HTML_TAG_RE =
        Regex("</?[a-zA-Z][a-zA-Z0-9-]*(?:\\s[^>]*)?/?>|<!--")
    private val HTML_COMMENT_RE =
        Regex("<!--[\\s\\S]*?-->")
    private val DROP_SUBTREE_RE =
        Regex(
            "<(script|style|noscript|template|iframe|object|embed|applet|svg|math)\\b[^>]*>[\\s\\S]*?</\\1\\s*>",
            RegexOption.IGNORE_CASE,
        )
    private val BLOCK_TAG_GROUP =
        "address|article|aside|blockquote|dd|details|dialog|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hgroup|hr|li|main|nav|ol|p|pre|section|table|tbody|tfoot|thead|tr|ul"
    private val ADJACENT_BLOCK_NL_RE =
        Regex(
            "(</?(?:$BLOCK_TAG_GROUP)\\b[^>]*>)[ \\t]*\\n+[ \\t]*(?=</?(?:$BLOCK_TAG_GROUP)\\b)",
            RegexOption.IGNORE_CASE,
        )
    private val PRE_BLOCK_RE =
        Regex("<pre\\b[^>]*>([\\s\\S]*?)</pre\\s*>", RegexOption.IGNORE_CASE)
    private val EMPTY_BR_BLOCK_RE =
        Regex("<(div|p)\\b[^>]*>\\s*<br\\s*/?>\\s*</\\1\\s*>", RegexOption.IGNORE_CASE)
    private val INPUT_TAG_RE =
        Regex("<input\\b([^>]*)>", RegexOption.IGNORE_CASE)
    private val CHECKED_ATTR_RE =
        Regex("\\bchecked(?:\\s*=|\\s|/|$)", RegexOption.IGNORE_CASE)
    private val IMG_TAG_RE =
        Regex("<img\\b([^>]*)>", RegexOption.IGNORE_CASE)
    private val AUDIO_TAG_RE =
        Regex("<audio\\b[^>]*>(?:[\\s\\S]*?</audio\\s*>)?", RegexOption.IGNORE_CASE)
    private val HR_TAG_RE =
        Regex("<hr\\b[^>]*/?>", RegexOption.IGNORE_CASE)
    private val BR_TAG_RE =
        Regex("<br\\b[^>]*/?>", RegexOption.IGNORE_CASE)
    private val TABLE_CELL_BOUNDARY_RE =
        Regex("</t[dh]\\s*>[ \\t\\n]*<t[dh]\\b[^>]*>", RegexOption.IGNORE_CASE)
    private val LI_OPEN_RE =
        Regex("<li\\b[^>]*>", RegexOption.IGNORE_CASE)
    private val LI_CLOSE_RE =
        Regex("</li\\s*>", RegexOption.IGNORE_CASE)
    private val BLOCK_BOUNDARY_RE =
        Regex(
            "</?(?:address|article|aside|blockquote|dd|details|dialog|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hgroup|main|nav|ol|p|pre|section|table|tbody|tfoot|thead|tr|ul)\\b[^>]*>",
            RegexOption.IGNORE_CASE,
        )
    private val INLINE_TAG_RE =
        Regex("</?[a-zA-Z][a-zA-Z0-9-]*(?:\\s[^>]*)?/?>")
    private val MULTI_NL_RE = Regex("\\n{2,}")
    private val TRAILING_HORIZ_WS_RE = Regex("[ \\t]+$")
    private val CHECKBOX_SPACE_NORM_RE = Regex("^(\\s*\\[[ x]\\])[ \\t]+")

    /**
     * Normalize CRLF/CR line endings to LF and split cleanly into lines.
     * Strips a single trailing newline terminator while preserving intentional blank lines.
     */
    fun normalizeTextForDiff(text: String?): List<String> {
        if (text.isNullOrEmpty()) return emptyList()
        val normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        if (normalized == "\n") return listOf("")
        val trimmed = if (normalized.endsWith("\n")) {
            normalized.substring(0, normalized.length - 1)
        } else {
            normalized
        }
        return trimmed.split('\n')
    }

    /**
     * Safely convert note HTML (or plain text) into clean, human-readable lines
     * suitable for revision diffing and downstream line analyzers.
     */
    fun htmlToDiffLines(html: String?): List<String> {
        if (html.isNullOrEmpty()) return emptyList()
        if (!HAS_HTML_TAG_RE.containsMatchIn(html)) {
            val decoded = decodeHtmlEntities(html).replace('\u00A0', ' ')
            return normalizeTextForDiff(decoded).map { line ->
                TRAILING_HORIZ_WS_RE.replace(line, "")
            }
        }
        return extractTextFallback(html)
    }

    /**
     * Compute a line-by-line diff between two plain text strings.
     */
    fun computeLineDiff(
        oldText: String?,
        newText: String?,
        maxCells: Int = DEFAULT_MAX_CELLS,
        contextLines: Int = DEFAULT_CONTEXT_LINES,
    ): LineDiffResult = computeLineDiff(
        oldLines = normalizeTextForDiff(oldText),
        newLines = normalizeTextForDiff(newText),
        maxCells = maxCells,
        contextLines = contextLines,
    )

    /**
     * Convert two HTML (or plain text) note bodies to readable lines and compute their diff.
     */
    fun computeHtmlDiff(
        oldHtml: String?,
        newHtml: String?,
        maxCells: Int = DEFAULT_MAX_CELLS,
        contextLines: Int = DEFAULT_CONTEXT_LINES,
    ): LineDiffResult = computeLineDiff(
        oldLines = htmlToDiffLines(oldHtml),
        newLines = htmlToDiffLines(newHtml),
        maxCells = maxCells,
        contextLines = contextLines,
    )

    /**
     * Compute a pure line-by-line diff between [oldLines] and [newLines].
     * Strips identical prefix/suffix in O(N), runs exact LCS via a flat [IntArray]
     * when `m * n <= maxCells`, and falls back to an O(m + n) block diff on huge edits.
     */
    fun computeLineDiff(
        oldLines: List<String>,
        newLines: List<String>,
        maxCells: Int = DEFAULT_MAX_CELLS,
        contextLines: Int = DEFAULT_CONTEXT_LINES,
    ): LineDiffResult {
        val totalOld = oldLines.size
        val totalNew = newLines.size
        val cellLimit = if (maxCells >= 0) maxCells.toLong() else DEFAULT_MAX_CELLS.toLong()

        // 1. Strip identical prefix.
        var prefix = 0
        while (prefix < totalOld && prefix < totalNew && oldLines[prefix] == newLines[prefix]) {
            prefix++
        }

        // 2. Strip identical suffix (without overlapping the prefix).
        var suffix = 0
        while (
            suffix < totalOld - prefix &&
            suffix < totalNew - prefix &&
            oldLines[totalOld - 1 - suffix] == newLines[totalNew - 1 - suffix]
        ) {
            suffix++
        }

        val out = ArrayList<DiffLine>(totalOld + totalNew)
        var added = 0
        var removed = 0
        var unchanged = 0
        var usedFallback = false

        // Emit common prefix.
        for (k in 0 until prefix) {
            out.add(DiffLine(DiffLineType.UNCHANGED, k + 1, k + 1, oldLines[k]))
            unchanged++
        }

        val oldMidStart = prefix
        val oldMidEnd = totalOld - suffix
        val newMidStart = prefix
        val newMidEnd = totalNew - suffix
        val m = oldMidEnd - oldMidStart
        val n = newMidEnd - newMidStart

        // Emit changed middle region.
        if (m == 0 && n > 0) {
            for (j in 0 until n) {
                out.add(DiffLine(DiffLineType.ADDED, null, newMidStart + j + 1, newLines[newMidStart + j]))
                added++
            }
        } else if (n == 0 && m > 0) {
            for (i in 0 until m) {
                out.add(DiffLine(DiffLineType.REMOVED, oldMidStart + i + 1, null, oldLines[oldMidStart + i]))
                removed++
            }
        } else if (m > 0 && n > 0) {
            if (m.toLong() * n.toLong() > cellLimit) {
                usedFallback = true
                for (i in 0 until m) {
                    out.add(DiffLine(DiffLineType.REMOVED, oldMidStart + i + 1, null, oldLines[oldMidStart + i]))
                    removed++
                }
                for (j in 0 until n) {
                    out.add(DiffLine(DiffLineType.ADDED, null, newMidStart + j + 1, newLines[newMidStart + j]))
                    added++
                }
            } else {
                val cols = n + 1
                val dp = IntArray((m + 1) * cols)

                for (i in m - 1 downTo 0) {
                    val oldItem = oldLines[oldMidStart + i]
                    val rowOff = i * cols
                    val nextRowOff = (i + 1) * cols
                    for (j in n - 1 downTo 0) {
                        if (oldItem == newLines[newMidStart + j]) {
                            dp[rowOff + j] = dp[nextRowOff + j + 1] + 1
                        } else {
                            val down = dp[nextRowOff + j]
                            val right = dp[rowOff + j + 1]
                            dp[rowOff + j] = if (down >= right) down else right
                        }
                    }
                }

                var i = 0
                var j = 0
                while (i < m && j < n) {
                    val oldItem = oldLines[oldMidStart + i]
                    val newItem = newLines[newMidStart + j]
                    if (oldItem == newItem) {
                        out.add(
                            DiffLine(
                                type = DiffLineType.UNCHANGED,
                                oldLineNum = oldMidStart + i + 1,
                                newLineNum = newMidStart + j + 1,
                                text = oldItem,
                            ),
                        )
                        unchanged++
                        i++
                        j++
                    } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
                        out.add(DiffLine(DiffLineType.REMOVED, oldMidStart + i + 1, null, oldItem))
                        removed++
                        i++
                    } else {
                        out.add(DiffLine(DiffLineType.ADDED, null, newMidStart + j + 1, newItem))
                        added++
                        j++
                    }
                }
                while (i < m) {
                    out.add(DiffLine(DiffLineType.REMOVED, oldMidStart + i + 1, null, oldLines[oldMidStart + i]))
                    removed++
                    i++
                }
                while (j < n) {
                    out.add(DiffLine(DiffLineType.ADDED, null, newMidStart + j + 1, newLines[newMidStart + j]))
                    added++
                    j++
                }
            }
        }

        // Emit common suffix.
        for (k in 0 until suffix) {
            val oi = totalOld - suffix + k
            val ni = totalNew - suffix + k
            out.add(DiffLine(DiffLineType.UNCHANGED, oi + 1, ni + 1, oldLines[oi]))
            unchanged++
        }

        val hunks = buildHunks(out, contextLines)
        return LineDiffResult(
            lines = out,
            hunks = hunks,
            addedCount = added,
            removedCount = removed,
            unchangedCount = unchanged,
            usedFallback = usedFallback,
        )
    }

    /**
     * Group changed [DiffLine]s into unified [DiffHunk]s with up to [contextLines]
     * unchanged context lines on each side, merging overlapping or adjacent hunks.
     */
    fun buildHunks(
        lines: List<DiffLine>,
        contextLines: Int = DEFAULT_CONTEXT_LINES,
    ): List<DiffHunk> {
        if (lines.isEmpty()) return emptyList()
        val ctx = contextLines.coerceAtLeast(0)

        val changedIndices = ArrayList<Int>()
        for (idx in lines.indices) {
            if (lines[idx].type != DiffLineType.UNCHANGED) {
                changedIndices.add(idx)
            }
        }
        if (changedIndices.isEmpty()) return emptyList()

        val ranges = ArrayList<IntRange>()
        var curStart = (changedIndices[0] - ctx).coerceAtLeast(0)
        var curEnd = (changedIndices[0] + ctx).coerceAtMost(lines.lastIndex)

        for (k in 1 until changedIndices.size) {
            val nextStart = (changedIndices[k] - ctx).coerceAtLeast(0)
            val nextEnd = (changedIndices[k] + ctx).coerceAtMost(lines.lastIndex)
            if (nextStart <= curEnd + 1) {
                if (nextEnd > curEnd) curEnd = nextEnd
            } else {
                ranges.add(curStart..curEnd)
                curStart = nextStart
                curEnd = nextEnd
            }
        }
        ranges.add(curStart..curEnd)

        return ranges.map { range ->
            val slice = lines.subList(range.first, range.last + 1).toList()
            val oldNums = slice.mapNotNull { it.oldLineNum }
            val newNums = slice.mapNotNull { it.newLineNum }
            val oldStart = oldNums.firstOrNull() ?: inferPrecedingLineNum(lines, range.first, isOld = true)
            val newStart = newNums.firstOrNull() ?: inferPrecedingLineNum(lines, range.first, isOld = false)
            DiffHunk(
                oldStart = oldStart,
                oldCount = oldNums.size,
                newStart = newStart,
                newCount = newNums.size,
                lines = slice,
            )
        }
    }

    private fun inferPrecedingLineNum(lines: List<DiffLine>, beforeIndex: Int, isOld: Boolean): Int {
        for (i in beforeIndex - 1 downTo 0) {
            val num = if (isOld) lines[i].oldLineNum else lines[i].newLineNum
            if (num != null) return num
        }
        return 0
    }

    internal fun decodeHtmlEntities(str: String): String {
        if (str.isEmpty() || !str.contains('&')) return str
        return ENTITY_RE.replace(str) { m ->
            val hex = m.groupValues[1]
            val dec = m.groupValues[2]
            val name = m.groupValues[3]
            when {
                hex.isNotEmpty() -> {
                    val cp = hex.toIntOrNull(16)
                    if (cp != null && cp in 1..0x10FFFF && cp !in 0xD800..0xDFFF) {
                        if (cp == 0xA0) " " else String(Character.toChars(cp))
                    } else {
                        m.value
                    }
                }
                dec.isNotEmpty() -> {
                    val cp = dec.toIntOrNull(10)
                    if (cp != null && cp in 1..0x10FFFF && cp !in 0xD800..0xDFFF) {
                        if (cp == 0xA0) " " else String(Character.toChars(cp))
                    } else {
                        m.value
                    }
                }
                else -> NAMED_ENTITIES[name.lowercase()] ?: m.value
            }
        }
    }

    private fun readAttr(tagAttrs: String, attrName: String): String? {
        val re = Regex(
            "\\b${Regex.escape(attrName)}\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+))",
            RegexOption.IGNORE_CASE,
        )
        val m = re.find(tagAttrs) ?: return null
        val raw = when {
            m.groups[1] != null -> m.groups[1]!!.value
            m.groups[2] != null -> m.groups[2]!!.value
            m.groups[3] != null -> m.groups[3]!!.value
            else -> ""
        }
        return decodeHtmlEntities(raw)
    }

    private fun extractTextFallback(html: String): List<String> {
        var s = html.replace("\r\n", "\n").replace("\r", "\n")

        // Strip HTML comments and dangerous/non-text subtrees completely.
        s = HTML_COMMENT_RE.replace(s, "")
        s = DROP_SUBTREE_RE.replace(s, "")

        // Collapse source-formatting newlines between adjacent block tags.
        s = ADJACENT_BLOCK_NL_RE.replace(s) { it.groupValues[1] }

        // Preserve newlines inside <pre> blocks verbatim.
        s = PRE_BLOCK_RE.replace(s) { m ->
            "\n" + m.groupValues[1].replace("\n", "\u0001") + "\n"
        }

        // Preserve contenteditable blank lines like <div><br></div> as a single blank line.
        s = EMPTY_BR_BLOCK_RE.replace(s, "\n\u0000BLANK\u0000\n")

        // Special inline / media / checklist elements.
        s = INPUT_TAG_RE.replace(s) { m ->
            val attrs = m.groupValues[1]
            val type = (readAttr(attrs, "type") ?: "").trim().lowercase()
            if (type != "checkbox") {
                ""
            } else {
                val isChecked = CHECKED_ATTR_RE.containsMatchIn(attrs)
                if (isChecked) "[x] " else "[ ] "
            }
        }
        s = IMG_TAG_RE.replace(s) { m ->
            val alt = (readAttr(m.groupValues[1], "alt") ?: "").trim()
            if (alt.isNotEmpty()) "[Image: $alt]" else "[Image]"
        }
        s = AUDIO_TAG_RE.replace(s, "[Audio]")
        s = HR_TAG_RE.replace(s, "\n---\n")
        s = BR_TAG_RE.replace(s, "\u0001")

        // Table cell boundaries.
        s = TABLE_CELL_BOUNDARY_RE.replace(s, " | ")

        // List items.
        s = LI_OPEN_RE.replace(s, "\n- ")
        s = LI_CLOSE_RE.replace(s, "\n")

        // Block element boundaries.
        s = BLOCK_BOUNDARY_RE.replace(s, "\n")

        // Strip any remaining inline HTML tags.
        s = INLINE_TAG_RE.replace(s, "")

        // Decode HTML entities and normalize NBSP.
        s = decodeHtmlEntities(s).replace('\u00A0', ' ')

        // Collapse multiple boundary newlines while keeping <br>, <pre>, and blank sentinels intact.
        s = MULTI_NL_RE.replace(s, "\n")
        s = s.replace("\u0001", "\n")
        s = s.replace("\u0000BLANK\u0000", "")

        return finalizeExtractedLines(s)
    }

    private fun finalizeExtractedLines(raw: String): List<String> {
        if (raw.isEmpty()) return emptyList()
        val lines = raw.split('\n').map { line ->
            val noTrail = TRAILING_HORIZ_WS_RE.replace(line, "")
            CHECKBOX_SPACE_NORM_RE.replace(noTrail) { "${it.groupValues[1]} " }
        }
        var start = 0
        var end = lines.size
        while (start < end && lines[start].isEmpty()) start++
        while (end > start && lines[end - 1].isEmpty()) end--
        return if (start >= end) emptyList() else lines.subList(start, end)
    }
}
