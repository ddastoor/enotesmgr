package com.ddastoor.enotesmgr.core.richtext

/**
 * Pure-Kotlin, zero-WebView HTML sanitizer, legacy metadata parser, structured [NoteBlock]
 * codec, plain-text extractor, Quick-Copy analyzer, and In-Note Find engine with exact
 * parity against `www/js/lib/sanitize.js` and `www/js/pages/main.js`.
 */
object HtmlCodec {
    const val META_BEGIN: String = "[metadata begin]"
    const val META_END: String = "[metadata end]"
    private const val MASK_PLACEHOLDER: String = "••••••••"

    private val DROP_TAGS: Set<String> = setOf(
        "script", "style", "iframe", "object", "embed", "applet",
        "svg", "math", "form", "link", "meta", "base", "noscript",
        "template", "textarea", "select", "button", "option",
        "video", "source", "track",
    )

    private val RAW_TEXT_DROP_TAGS: Set<String> = setOf(
        "script", "style", "iframe", "noscript", "textarea",
        "xmp", "noembed", "noframes", "template",
    )

    private val ALLOWED_TAGS: Set<String> = setOf(
        "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
        "sub", "sup", "code", "pre", "p", "div", "br", "hr",
        "ul", "ol", "li", "blockquote",
        "h1", "h2", "h3", "h4", "h5", "h6",
        "span", "img", "audio", "input",
        "table", "thead", "tbody", "tr", "td", "th",
    )

    private val VOID_TAGS: Set<String> = setOf(
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    )

    private val ALLOWED_CLASSES: Set<String> = setOf(
        "media-embed",
        "secret-mask",
        "mono-inline",
        "checklist-row",
        "checklist-box",
    )

    private val BLOCK_CONTAINER_TAGS: Set<String> = setOf(
        "div", "p", "li", "h1", "h2", "h3", "h4", "h5", "h6",
        "blockquote", "pre", "tr", "ul", "ol", "table", "thead", "tbody", "hr",
    )

    private val HEADING_TAGS: Map<String, Int> = mapOf(
        "h1" to 1, "h2" to 2, "h3" to 3, "h4" to 4, "h5" to 5, "h6" to 6,
    )

    private val SAFE_IMG_DATA_RE = Regex("^data:image/", RegexOption.IGNORE_CASE)
    private val SVG_IMG_DATA_RE = Regex("^data:image/svg", RegexOption.IGNORE_CASE)
    private val SAFE_AUDIO_DATA_RE = Regex("^data:audio/", RegexOption.IGNORE_CASE)
    private val PIPE_SECRET_RE = Regex("\\|\\|([^\\n|]+)\\|\\|")
    private val WS_SPLIT_RE = Regex("\\s+")
    private val LINE_SPLIT_RE = Regex("\\r?\\n")
    private val KV_RE = Regex("^([^:=\\n]{1,32}?)\\s*([:=])\\s*(.+)$")
    private val TIME_KEY_RE = Regex("^\\d{1,2}$")
    private val TIME_VAL_RE = Regex("^\\d{2}")

    private sealed interface HtmlNode {
        data class Text(val value: String) : HtmlNode
        data class Element(
            val tag: String,
            val attrs: LinkedHashMap<String, String> = LinkedHashMap(),
            val children: MutableList<HtmlNode> = ArrayList(),
        ) : HtmlNode
    }

    private data class InlineStyle(
        val bold: Boolean = false,
        val italic: Boolean = false,
        val underline: Boolean = false,
        val mono: Boolean = false,
        val secret: Boolean = false,
    )

    /**
     * Strict allowlist HTML sanitizer matching `www/js/lib/sanitize.js`.
     */
    fun sanitizeHtml(dirtyHtml: String): String {
        if (dirtyHtml.isEmpty()) return ""
        val parsed = parseHtmlNodes(dirtyHtml)
        val sanitized = sanitizeNodeList(parsed)
        val sb = StringBuilder(dirtyHtml.length)
        for (node in sanitized) {
            renderHtmlNode(node, sb)
        }
        return sb.toString()
    }

    /**
     * Strip a legacy `[metadata begin]...[metadata end]` header if present,
     * returning `(metaMap, bodyContent)` or `(null, raw)` when no header exists.
     */
    fun parseLegacyNote(raw: String): Pair<Map<String, String>?, String> {
        val beginIdx = raw.indexOf(META_BEGIN)
        val endIdx = raw.indexOf(META_END)
        if (beginIdx == -1 || endIdx == -1 || endIdx < beginIdx) {
            return null to raw
        }

        val meta = LinkedHashMap<String, String>()
        val section = raw.substring(beginIdx + META_BEGIN.length, endIdx)
        for (line in section.split('\n')) {
            val eq = line.indexOf('=')
            if (eq == -1) continue
            val key = line.substring(0, eq).trim()
            if (key.isNotEmpty()) {
                meta[key] = line.substring(eq + 1).trim()
            }
        }

        var rest = raw.substring(endIdx + META_END.length)
        rest = when {
            rest.startsWith("\r\n") -> rest.substring(2)
            rest.startsWith("\n") -> rest.substring(1)
            else -> rest
        }
        return meta to rest
    }

    /**
     * Derive metadata for a legacy file that has no embedded metadata header,
     * matching `inferLegacyMeta` in `www/js/pages/main.js`.
     */
    fun inferLegacyMeta(text: String): Map<String, String> {
        val trimmed = text.trimStart()
        val fileType = when {
            trimmed.startsWith("data:image/") -> "image"
            trimmed.startsWith("data:audio/") -> "audio"
            else -> "richtext"
        }
        return mapOf(
            "DateTimeCreated" to "",
            "DateTimeModified" to "",
            "CreationMethod" to if (fileType == "richtext") "new" else "upload",
            "FileType" to fileType,
        )
    }

    /**
     * Sanitize and parse HTML into structured [NoteBlock]s, including `||secret||` tokens,
     * `.secret-mask`, `.mono-inline`, `.checklist-row`, bullets, and embedded images/audio.
     */
    fun parseHtmlToBlocks(html: String): List<NoteBlock> {
        if (html.isEmpty()) return emptyList()
        val sanitized = sanitizeNodeList(parseHtmlNodes(html))
        if (sanitized.isEmpty()) return emptyList()

        val blocks = ArrayList<NoteBlock>()
        val pending = ArrayList<StyledSegment>()

        fun flushPending(forceEmpty: Boolean = false, headingLevel: Int = 0) {
            val merged = mergeSegments(pending)
            pending.clear()
            if (merged.isNotEmpty() || forceEmpty) {
                blocks.add(
                    NoteBlock.ParagraphBlock(
                        id = newBlockId(),
                        segments = merged,
                        headingLevel = headingLevel,
                    )
                )
            }
        }

        fun appendText(text: String, style: InlineStyle, target: MutableList<StyledSegment>) {
            if (text.isEmpty()) return
            if (style.secret) {
                target.add(
                    StyledSegment(
                        text = text,
                        bold = style.bold,
                        italic = style.italic,
                        underline = style.underline,
                        mono = style.mono,
                        secret = true,
                        pipeSecret = false,
                    )
                )
                return
            }

            if (!text.contains("||")) {
                target.add(
                    StyledSegment(
                        text = text,
                        bold = style.bold,
                        italic = style.italic,
                        underline = style.underline,
                        mono = style.mono,
                        secret = false,
                        pipeSecret = false,
                    )
                )
                return
            }

            var pos = 0
            for (match in PIPE_SECRET_RE.findAll(text)) {
                val start = match.range.first
                if (start > pos) {
                    target.add(
                        StyledSegment(
                            text = text.substring(pos, start),
                            bold = style.bold,
                            italic = style.italic,
                            underline = style.underline,
                            mono = style.mono,
                            secret = false,
                            pipeSecret = false,
                        )
                    )
                }
                target.add(
                    StyledSegment(
                        text = match.groupValues[1],
                        bold = style.bold,
                        italic = style.italic,
                        underline = style.underline,
                        mono = style.mono,
                        secret = true,
                        pipeSecret = true,
                    )
                )
                pos = match.range.last + 1
            }
            if (pos < text.length) {
                target.add(
                    StyledSegment(
                        text = text.substring(pos),
                        bold = style.bold,
                        italic = style.italic,
                        underline = style.underline,
                        mono = style.mono,
                        secret = false,
                        pipeSecret = false,
                    )
                )
            }
        }

        fun nextStyle(el: HtmlNode.Element, base: InlineStyle): InlineStyle {
            val classes = classTokens(el.attrs["class"])
            return base.copy(
                bold = base.bold || el.tag == "b" || el.tag == "strong",
                italic = base.italic || el.tag == "i" || el.tag == "em",
                underline = base.underline || el.tag == "u" || el.tag == "ins",
                mono = base.mono || el.tag == "code" || el.tag == "pre" || "mono-inline" in classes,
                secret = base.secret || "secret-mask" in classes,
            )
        }

        fun collectInlineInto(
            nodes: List<HtmlNode>,
            style: InlineStyle,
            target: MutableList<StyledSegment>,
            trailingEmbeds: MutableList<NoteBlock>,
        ) {
            for (node in nodes) {
                when (node) {
                    is HtmlNode.Text -> appendText(node.value, style, target)
                    is HtmlNode.Element -> {
                        when (node.tag) {
                            "img" -> {
                                val src = node.attrs["src"] ?: continue
                                if (isSafeImageDataUrl(src)) {
                                    trailingEmbeds.add(
                                        NoteBlock.ImageEmbedBlock(
                                            id = newBlockId(),
                                            dataUrl = src.trim(),
                                            alt = node.attrs["alt"] ?: "",
                                        )
                                    )
                                }
                            }
                            "audio" -> {
                                val src = node.attrs["src"] ?: continue
                                if (isSafeAudioDataUrl(src)) {
                                    trailingEmbeds.add(
                                        NoteBlock.AudioEmbedBlock(
                                            id = newBlockId(),
                                            dataUrl = src.trim(),
                                        )
                                    )
                                }
                            }
                            "input" -> { /* ignore nested inputs inside inline runs */ }
                            "br" -> appendText("\n", style, target)
                            "td", "th" -> {
                                if (target.isNotEmpty()) appendText(" ", InlineStyle(), target)
                                collectInlineInto(node.children, nextStyle(node, style), target, trailingEmbeds)
                            }
                            else -> collectInlineInto(node.children, nextStyle(node, style), target, trailingEmbeds)
                        }
                    }
                }
            }
        }

        fun walkNodes(nodes: List<HtmlNode>, style: InlineStyle) {
            val hasBlockSibling = nodes.any {
                it is HtmlNode.Element && it.tag in BLOCK_CONTAINER_TAGS
            }

            for (node in nodes) {
                when (node) {
                    is HtmlNode.Text -> {
                        // Drop pure formatting whitespace (newlines/indentation) between block elements.
                        if (hasBlockSibling && pending.isEmpty() && node.value.isBlank()) {
                            continue
                        }
                        val lines = LINE_SPLIT_RE.split(node.value)
                        for (i in lines.indices) {
                            if (i > 0) flushPending(forceEmpty = true)
                            if (lines[i].isNotEmpty()) {
                                appendText(lines[i], style, pending)
                            }
                        }
                    }
                    is HtmlNode.Element -> {
                        val classes = classTokens(node.attrs["class"])
                        val childStyle = nextStyle(node, style)

                        when {
                            node.tag == "img" -> {
                                val src = node.attrs["src"] ?: continue
                                if (isSafeImageDataUrl(src)) {
                                    flushPending()
                                    blocks.add(
                                        NoteBlock.ImageEmbedBlock(
                                            id = newBlockId(),
                                            dataUrl = src.trim(),
                                            alt = node.attrs["alt"] ?: "",
                                        )
                                    )
                                }
                            }
                            node.tag == "audio" -> {
                                val src = node.attrs["src"] ?: continue
                                if (isSafeAudioDataUrl(src)) {
                                    flushPending()
                                    blocks.add(
                                        NoteBlock.AudioEmbedBlock(
                                            id = newBlockId(),
                                            dataUrl = src.trim(),
                                        )
                                    )
                                }
                            }
                            node.tag == "br" -> {
                                flushPending(forceEmpty = true)
                            }
                            node.tag == "hr" -> {
                                flushPending()
                            }
                            node.tag == "ul" || node.tag == "ol" || node.tag == "table" ||
                                node.tag == "thead" || node.tag == "tbody" -> {
                                flushPending()
                                walkNodes(node.children, style)
                                flushPending()
                            }
                            node.tag == "li" -> {
                                flushPending()
                                val itemSegs = ArrayList<StyledSegment>()
                                val embeds = ArrayList<NoteBlock>()
                                collectInlineInto(node.children, childStyle, itemSegs, embeds)
                                blocks.add(
                                    NoteBlock.BulletBlock(
                                        id = newBlockId(),
                                        segments = mergeSegments(itemSegs),
                                    )
                                )
                                blocks.addAll(embeds)
                            }
                            isChecklistContainer(node, classes) -> {
                                flushPending()
                                val checkbox = findLeadingCheckbox(node.children)
                                val checked = checkbox?.attrs?.containsKey("checked") == true
                                val remaining = node.children.filterNot { it === checkbox }
                                val itemSegs = ArrayList<StyledSegment>()
                                val embeds = ArrayList<NoteBlock>()
                                collectInlineInto(remaining, childStyle, itemSegs, embeds)
                                val trimmedSegs = trimSingleLeadingSpace(mergeSegments(itemSegs))
                                blocks.add(
                                    NoteBlock.ChecklistBlock(
                                        id = newBlockId(),
                                        checked = checked,
                                        segments = trimmedSegs,
                                    )
                                )
                                blocks.addAll(embeds)
                            }
                            node.tag in HEADING_TAGS -> {
                                flushPending()
                                val level = HEADING_TAGS[node.tag] ?: 0
                                val headSegs = ArrayList<StyledSegment>()
                                val embeds = ArrayList<NoteBlock>()
                                collectInlineInto(node.children, childStyle, headSegs, embeds)
                                blocks.add(
                                    NoteBlock.ParagraphBlock(
                                        id = newBlockId(),
                                        segments = mergeSegments(headSegs),
                                        headingLevel = level,
                                    )
                                )
                                blocks.addAll(embeds)
                            }
                            node.tag == "div" || node.tag == "p" || node.tag == "blockquote" ||
                                node.tag == "pre" || node.tag == "tr" -> {
                                flushPending()
                                if (containsBlockOrMedia(node.children)) {
                                    walkNodes(node.children, childStyle)
                                    flushPending()
                                } else {
                                    val beforeCount = blocks.size
                                    walkNodes(node.children, childStyle)
                                    if (pending.isNotEmpty()) {
                                        flushPending()
                                    } else if (blocks.size == beforeCount) {
                                        // Preserve intentionally empty <div></div> or <div><br></div>
                                        blocks.add(
                                            NoteBlock.ParagraphBlock(
                                                id = newBlockId(),
                                                segments = emptyList(),
                                            )
                                        )
                                    }
                                }
                            }
                            node.tag == "td" || node.tag == "th" -> {
                                if (pending.isNotEmpty()) appendText(" ", InlineStyle(), pending)
                                walkNodes(node.children, childStyle)
                            }
                            node.tag == "input" -> {
                                // Standalone checkbox outside checklist-row
                                if (node.attrs["type"]?.lowercase() == "checkbox") {
                                    flushPending()
                                    blocks.add(
                                        NoteBlock.ChecklistBlock(
                                            id = newBlockId(),
                                            checked = node.attrs.containsKey("checked"),
                                            segments = emptyList(),
                                        )
                                    )
                                }
                            }
                            else -> {
                                // Inline wrapper (span, b, strong, i, em, u, code, .media-embed, .secret-mask, etc.)
                                walkNodes(node.children, childStyle)
                            }
                        }
                    }
                }
            }
        }

        walkNodes(sanitized, InlineStyle())
        flushPending()
        return blocks
    }

    private fun containsBlockOrMedia(nodes: List<HtmlNode>): Boolean {
        for (node in nodes) {
            if (node is HtmlNode.Element) {
                if (node.tag in BLOCK_CONTAINER_TAGS || node.tag == "img" || node.tag == "audio") {
                    return true
                }
                if (containsBlockOrMedia(node.children)) return true
            }
        }
        return false
    }

    /**
     * Serialize structured [NoteBlock]s to canonical web-compatible HTML matching `main.js`.
     */
    fun serializeBlocksToHtml(blocks: List<NoteBlock>): String {
        if (blocks.isEmpty()) return ""
        val sb = StringBuilder()
        var i = 0
        while (i < blocks.size) {
            when (val block = blocks[i]) {
                is NoteBlock.BulletBlock -> {
                    sb.append("<ul>")
                    while (i < blocks.size && blocks[i] is NoteBlock.BulletBlock) {
                        val b = blocks[i] as NoteBlock.BulletBlock
                        sb.append("<li>").append(serializeSegments(b.segments)).append("</li>")
                        i++
                    }
                    sb.append("</ul>")
                }
                is NoteBlock.ParagraphBlock -> {
                    val inner = serializeSegments(block.segments)
                    if (block.headingLevel in 1..6) {
                        sb.append("<h").append(block.headingLevel).append('>')
                            .append(inner)
                            .append("</h").append(block.headingLevel).append('>')
                    } else {
                        sb.append("<div>").append(inner).append("</div>")
                    }
                    i++
                }
                is NoteBlock.ChecklistBlock -> {
                    val checkedAttr = if (block.checked) " checked=\"\"" else ""
                    val inner = serializeSegments(block.segments)
                    sb.append("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\"")
                        .append(checkedAttr)
                        .append(" />")
                    if (inner.isNotEmpty()) {
                        sb.append(' ').append(inner)
                    }
                    sb.append("</div>")
                    i++
                }
                is NoteBlock.ImageEmbedBlock -> {
                    if (isSafeImageDataUrl(block.dataUrl)) {
                        sb.append("<span class=\"media-embed\" contenteditable=\"false\"><img src=\"")
                            .append(escapeAttr(block.dataUrl.trim()))
                            .append('"')
                        if (block.alt.isNotEmpty()) {
                            sb.append(" alt=\"").append(escapeAttr(block.alt)).append('"')
                        }
                        sb.append("></span>")
                    }
                    i++
                }
                is NoteBlock.AudioEmbedBlock -> {
                    if (isSafeAudioDataUrl(block.dataUrl)) {
                        sb.append("<span class=\"media-embed\" contenteditable=\"false\"><audio controls src=\"")
                            .append(escapeAttr(block.dataUrl.trim()))
                            .append("\"></audio></span>")
                    }
                    i++
                }
            }
        }
        return sb.toString()
    }

    /**
     * Extract searchable plain text from HTML (sanitizing first and excluding embedded data URLs).
     */
    fun extractPlainText(html: String): String {
        if (html.isEmpty()) return ""
        val sanitized = sanitizeNodeList(parseHtmlNodes(html))
        val lines = ArrayList<String>()
        val cur = StringBuilder()

        fun flushLine() {
            if (cur.isNotEmpty()) {
                lines.add(cur.toString().replace('\u00A0', ' '))
                cur.setLength(0)
            }
        }

        fun walk(node: HtmlNode) {
            when (node) {
                is HtmlNode.Text -> {
                    val parts = LINE_SPLIT_RE.split(node.value)
                    for (idx in parts.indices) {
                        if (idx > 0) flushLine()
                        cur.append(parts[idx])
                    }
                }
                is HtmlNode.Element -> {
                    when (node.tag) {
                        "img", "audio", "input" -> return
                        "br" -> flushLine()
                        "td", "th" -> {
                            if (cur.isNotEmpty()) cur.append(' ')
                            for (child in node.children) walk(child)
                        }
                        in BLOCK_CONTAINER_TAGS -> {
                            flushLine()
                            for (child in node.children) walk(child)
                            flushLine()
                        }
                        else -> {
                            for (child in node.children) walk(child)
                        }
                    }
                }
            }
        }

        for (node in sanitized) walk(node)
        flushLine()
        return lines.joinToString("\n").trim()
    }

    /**
     * Extract smart Quick-Copy lines (`Key: Value`, `Key = Value`, or plain lines) with
     * URL (`https://`) and time (`10:30`) guards plus masked secret display, matching `main.js`.
     */
    fun extractQuickCopyLines(blocks: List<NoteBlock>): List<QuickCopyLine> {
        val rawLines = ArrayList<List<Pair<Char, Boolean>>>()

        for (block in blocks) {
            val segments = blockSegments(block) ?: continue
            var cur = ArrayList<Pair<Char, Boolean>>()

            fun flush() {
                if (cur.isNotEmpty()) {
                    rawLines.add(cur)
                    cur = ArrayList()
                }
            }

            for (seg in segments) {
                val masked = seg.isMasked
                val norm = seg.text.replace('\u00A0', ' ')
                val parts = LINE_SPLIT_RE.split(norm)
                for (i in parts.indices) {
                    if (i > 0) flush()
                    for (ch in parts[i]) {
                        cur.add(ch to masked)
                    }
                }
            }
            flush()
        }

        val out = ArrayList<QuickCopyLine>()
        for (line in rawLines) {
            var start = 0
            var end = line.size
            while (start < end && line[start].first.isWhitespace()) start++
            while (end > start && line[end - 1].first.isWhitespace()) end--
            if (start >= end) continue

            val trimmed = line.subList(start, end)
            val fullText = buildString(trimmed.size) {
                for (p in trimmed) append(p.first)
            }

            fun buildDisplay(from: Int, to: Int): String {
                val sb = StringBuilder()
                var inMaskRun = false
                for (i in from until to) {
                    if (trimmed[i].second) {
                        if (!inMaskRun) {
                            sb.append(MASK_PLACEHOLDER)
                            inMaskRun = true
                        }
                    } else {
                        inMaskRun = false
                        sb.append(trimmed[i].first)
                    }
                }
                return sb.toString()
            }

            val hasSecret = trimmed.any { it.second }
            val kvMatch = KV_RE.matchEntire(fullText)
            val rawKey = kvMatch?.groupValues?.get(1) ?: ""
            val sep = kvMatch?.groupValues?.get(2) ?: ""
            val rawVal = kvMatch?.groupValues?.get(3) ?: ""

            val isUrlLike = kvMatch != null && sep == ":" && rawVal.startsWith("//")
            val isTimeLike = kvMatch != null &&
                sep == ":" &&
                TIME_KEY_RE.matches(rawKey.trim()) &&
                TIME_VAL_RE.containsMatchIn(rawVal)

            if (kvMatch != null && !isUrlLike && !isTimeLike) {
                val label = rawKey.trim()
                val value = rawVal.trim()
                val sepPos = fullText.indexOf(sep, startIndex = label.length)
                val valStart = if (sepPos >= 0) fullText.indexOf(value, startIndex = sepPos + 1) else -1
                val valueMasked = valStart >= 0 && (valStart until trimmed.size).any { trimmed[it].second }
                val valueDisplay = if (valueMasked) buildDisplay(valStart, trimmed.size) else value

                out.add(
                    QuickCopyLine.KeyValue(
                        label = label,
                        value = value,
                        valueMasked = valueMasked,
                        valueDisplay = valueDisplay,
                        fullText = fullText,
                        hasSecret = hasSecret,
                    )
                )
            } else {
                out.add(
                    QuickCopyLine.Plain(
                        fullText = fullText,
                        hasSecret = hasSecret,
                        displayText = if (hasSecret) buildDisplay(0, trimmed.size) else fullText,
                    )
                )
            }
        }
        return out
    }

    /**
     * Find all non-overlapping case-insensitive occurrences of [query] across text-bearing [blocks].
     */
    fun findMatches(blocks: List<NoteBlock>, query: String): List<FindMatch> {
        if (query.isEmpty()) return emptyList()
        val qLower = query.lowercase()
        val qLen = qLower.length
        val matches = ArrayList<FindMatch>()

        for ((blockIdx, block) in blocks.withIndex()) {
            val segments = blockSegments(block) ?: continue
            if (segments.isEmpty()) continue

            val segStarts = IntArray(segments.size)
            val fullSb = StringBuilder()
            for (sIdx in segments.indices) {
                segStarts[sIdx] = fullSb.length
                fullSb.append(segments[sIdx].text)
            }
            val blockLower = fullSb.toString().lowercase()
            if (blockLower.length < qLen) continue

            var pos = 0
            while (pos <= blockLower.length - qLen) {
                val hit = blockLower.indexOf(qLower, startIndex = pos)
                if (hit < 0) break
                val hitEnd = hit + qLen

                // Locate the starting segment containing `hit`.
                var segIdx = 0
                for (sIdx in segments.indices) {
                    val sStart = segStarts[sIdx]
                    val sEnd = sStart + segments[sIdx].text.length
                    if (hit in sStart until sEnd) {
                        segIdx = sIdx
                        break
                    }
                }
                val startOffset = hit - segStarts[segIdx]
                val endOffset = minOf(hitEnd - segStarts[segIdx], segments[segIdx].text.length)

                matches.add(
                    FindMatch(
                        blockIndex = blockIdx,
                        blockId = block.id,
                        segmentIndex = segIdx,
                        startOffset = startOffset,
                        endOffset = endOffset,
                        blockCharStart = hit,
                        blockCharEnd = hitEnd,
                    )
                )
                pos = hitEnd
            }
        }
        return matches
    }

    // ---- Internal HTML Parser ------------------------------------------------

    private fun parseHtmlNodes(html: String): List<HtmlNode> {
        val root = HtmlNode.Element("#root")
        val stack = ArrayDeque<HtmlNode.Element>()
        stack.addLast(root)

        var i = 0
        val n = html.length
        val textBuf = StringBuilder()

        fun flushText() {
            if (textBuf.isNotEmpty()) {
                val decoded = decodeHtmlEntities(textBuf.toString())
                if (decoded.isNotEmpty()) {
                    stack.last().children.add(HtmlNode.Text(decoded))
                }
                textBuf.setLength(0)
            }
        }

        while (i < n) {
            val ch = html[i]
            if (ch != '<') {
                textBuf.append(ch)
                i++
                continue
            }

            // Comment: <!-- ... -->
            if (html.startsWith("<!--", i)) {
                flushText()
                val close = html.indexOf("-->", i + 4)
                i = if (close < 0) n else close + 3
                continue
            }

            // CDATA: <![CDATA[ ... ]]>
            if (html.startsWith("<![CDATA[", i)) {
                flushText()
                val close = html.indexOf("]]>", i + 9)
                i = if (close < 0) n else close + 3
                continue
            }

            // DOCTYPE / declaration: <! ... >
            if (i + 1 < n && html[i + 1] == '!') {
                flushText()
                val close = html.indexOf('>', i + 2)
                i = if (close < 0) n else close + 1
                continue
            }

            // Processing instruction: <? ... >
            if (i + 1 < n && html[i + 1] == '?') {
                flushText()
                val close = html.indexOf('>', i + 2)
                i = if (close < 0) n else close + 1
                continue
            }

            // Closing tag: </tagName ...>
            if (i + 1 < n && html[i + 1] == '/') {
                val nameStart = i + 2
                var p = nameStart
                while (p < n && isTagNameChar(html[p])) p++
                if (p > nameStart) {
                    flushText()
                    val closeTag = html.substring(nameStart, p).lowercase()
                    val gt = html.indexOf('>', p)
                    i = if (gt < 0) n else gt + 1

                    // Pop down to matching open element (excluding root at index 0).
                    var matchIdx = -1
                    for (idx in stack.size - 1 downTo 1) {
                        if (stack[idx].tag == closeTag) {
                            matchIdx = idx
                            break
                        }
                    }
                    if (matchIdx >= 1) {
                        while (stack.size > matchIdx) {
                            stack.removeLast()
                        }
                    }
                    continue
                }
                // Bogus comment `</...>` per HTML5 spec
                flushText()
                val gt = html.indexOf('>', i + 2)
                i = if (gt < 0) n else gt + 1
                continue
            }

            // Opening tag: <tagName ...>
            if (i + 1 < n && html[i + 1].isLetter()) {
                flushText()
                val nameStart = i + 1
                var p = nameStart
                while (p < n && isTagNameChar(html[p])) p++
                val tag = html.substring(nameStart, p).lowercase()

                val attrs = LinkedHashMap<String, String>()
                var selfClosing = false

                while (p < n) {
                    while (p < n && html[p].isWhitespace()) p++
                    if (p >= n) break
                    if (html[p] == '>') {
                        p++
                        break
                    }
                    if (html[p] == '/') {
                        if (p + 1 < n && html[p + 1] == '>') {
                            selfClosing = true
                            p += 2
                            break
                        }
                        p++
                        continue
                    }

                    // Attribute name
                    val attrStart = p
                    while (p < n && !html[p].isWhitespace() && html[p] != '=' && html[p] != '>' && html[p] != '/') {
                        p++
                    }
                    if (p == attrStart) {
                        p++
                        continue
                    }
                    val attrName = html.substring(attrStart, p).lowercase()
                    while (p < n && html[p].isWhitespace()) p++

                    var attrVal = ""
                    if (p < n && html[p] == '=') {
                        p++
                        while (p < n && html[p].isWhitespace()) p++
                        if (p < n && (html[p] == '"' || html[p] == '\'')) {
                            val quote = html[p]
                            p++
                            val valStart = p
                            while (p < n && html[p] != quote) p++
                            attrVal = decodeHtmlEntities(html.substring(valStart, p))
                            if (p < n && html[p] == quote) p++
                        } else {
                            val valStart = p
                            while (p < n && !html[p].isWhitespace() && html[p] != '>') p++
                            attrVal = decodeHtmlEntities(html.substring(valStart, p))
                        }
                    }

                    if (!attrs.containsKey(attrName)) {
                        attrs[attrName] = attrVal
                    }
                }

                i = p

                // Raw-text dangerous tags: consume verbatim up to matching closing tag and drop!
                if (!selfClosing && tag in RAW_TEXT_DROP_TAGS) {
                    val endTagPattern = Regex("</\\s*${Regex.escape(tag)}\\b[^>]*>", RegexOption.IGNORE_CASE)
                    val endMatch = endTagPattern.find(html, startIndex = i)
                    i = if (endMatch != null) endMatch.range.last + 1 else n
                    continue
                }

                // Implicitly close <li> when opening a sibling <li>, and <p> before block containers.
                if (tag == "li" && stack.last().tag == "li") {
                    stack.removeLast()
                } else if (tag in BLOCK_CONTAINER_TAGS && stack.last().tag == "p") {
                    stack.removeLast()
                }

                val el = HtmlNode.Element(tag = tag, attrs = attrs)
                stack.last().children.add(el)
                if (!selfClosing && tag !in VOID_TAGS) {
                    stack.addLast(el)
                }
                continue
            }

            // Literal '<' not starting a tag
            textBuf.append(ch)
            i++
        }

        flushText()
        return root.children
    }

    // ---- Internal Sanitizer --------------------------------------------------

    private fun sanitizeNodeList(nodes: List<HtmlNode>): List<HtmlNode> {
        val out = ArrayList<HtmlNode>(nodes.size)
        for (node in nodes) {
            sanitizeInto(node, out)
        }
        return out
    }

    private fun sanitizeInto(node: HtmlNode, target: MutableList<HtmlNode>) {
        when (node) {
            is HtmlNode.Text -> {
                if (node.value.isNotEmpty()) target.add(node)
            }
            is HtmlNode.Element -> {
                val tag = node.tag
                if (tag.isEmpty() || tag in DROP_TAGS) return

                // Unlisted tags (e.g. <a>, <font>, <section>) are unwrapped cleanly.
                if (tag !in ALLOWED_TAGS) {
                    for (child in node.children) {
                        sanitizeInto(child, target)
                    }
                    return
                }

                if (tag == "img") {
                    val src = node.attrs["src"]
                    if (!isSafeImageDataUrl(src)) return
                    val attrs = LinkedHashMap<String, String>()
                    attrs["src"] = src!!.trim()
                    val alt = node.attrs["alt"]
                    if (alt != null) attrs["alt"] = alt
                    target.add(HtmlNode.Element("img", attrs))
                    return
                }

                if (tag == "audio") {
                    val src = node.attrs["src"]
                    if (!isSafeAudioDataUrl(src)) return
                    val attrs = LinkedHashMap<String, String>()
                    attrs["src"] = src!!.trim()
                    attrs["controls"] = ""
                    target.add(HtmlNode.Element("audio", attrs))
                    return
                }

                if (tag == "input") {
                    val type = node.attrs["type"]?.trim()?.lowercase() ?: ""
                    if (type != "checkbox") return
                    val attrs = LinkedHashMap<String, String>()
                    attrs["type"] = "checkbox"
                    if (node.attrs.containsKey("checked")) {
                        attrs["checked"] = ""
                    }
                    if ("checklist-box" in classTokens(node.attrs["class"])) {
                        attrs["class"] = "checklist-box"
                    }
                    target.add(HtmlNode.Element("input", attrs))
                    return
                }

                val attrs = LinkedHashMap<String, String>()
                val keptClasses = filterClasses(node.attrs["class"])
                if (keptClasses.isNotEmpty()) {
                    attrs["class"] = keptClasses.joinToString(" ")
                }
                if ("media-embed" in keptClasses &&
                    node.attrs["contenteditable"]?.trim()?.lowercase() == "false"
                ) {
                    attrs["contenteditable"] = "false"
                }

                val cleanEl = HtmlNode.Element(tag = tag, attrs = attrs)
                if (tag !in VOID_TAGS) {
                    for (child in node.children) {
                        sanitizeInto(child, cleanEl.children)
                    }
                }
                target.add(cleanEl)
            }
        }
    }

    private fun renderHtmlNode(node: HtmlNode, sb: StringBuilder) {
        when (node) {
            is HtmlNode.Text -> sb.append(escapeText(node.value))
            is HtmlNode.Element -> {
                sb.append('<').append(node.tag)
                for ((k, v) in node.attrs) {
                    sb.append(' ').append(k).append("=\"").append(escapeAttr(v)).append('"')
                }
                sb.append('>')
                if (node.tag !in VOID_TAGS) {
                    for (child in node.children) {
                        renderHtmlNode(child, sb)
                    }
                    sb.append("</").append(node.tag).append('>')
                }
            }
        }
    }

    // ---- Internal Helpers ----------------------------------------------------

    private fun isSafeImageDataUrl(src: String?): Boolean {
        if (src == null) return false
        val trimmed = src.trim()
        if (!SAFE_IMG_DATA_RE.containsMatchIn(trimmed)) return false
        if (SVG_IMG_DATA_RE.containsMatchIn(trimmed)) return false
        return true
    }

    private fun isSafeAudioDataUrl(src: String?): Boolean {
        if (src == null) return false
        return SAFE_AUDIO_DATA_RE.containsMatchIn(src.trim())
    }

    private fun classTokens(rawClass: String?): List<String> {
        if (rawClass.isNullOrBlank()) return emptyList()
        return WS_SPLIT_RE.split(rawClass.trim()).filter { it.isNotEmpty() }
    }

    private fun filterClasses(rawClass: String?): List<String> {
        val tokens = classTokens(rawClass)
        if (tokens.isEmpty()) return emptyList()
        val seen = LinkedHashSet<String>()
        for (tok in tokens) {
            if (tok in ALLOWED_CLASSES) seen.add(tok)
        }
        return seen.toList()
    }

    private fun isChecklistContainer(el: HtmlNode.Element, classes: List<String>): Boolean {
        if ("checklist-row" in classes) return true
        if (el.tag != "div" && el.tag != "p") return false
        return findLeadingCheckbox(el.children) != null
    }

    private fun findLeadingCheckbox(children: List<HtmlNode>): HtmlNode.Element? {
        for (child in children) {
            when (child) {
                is HtmlNode.Text -> if (child.value.isNotBlank()) return null
                is HtmlNode.Element -> {
                    return if (child.tag == "input" && child.attrs["type"]?.lowercase() == "checkbox") {
                        child
                    } else {
                        null
                    }
                }
            }
        }
        return null
    }

    private fun trimSingleLeadingSpace(segments: List<StyledSegment>): List<StyledSegment> {
        if (segments.isEmpty()) return segments
        val first = segments[0]
        if (first.text.startsWith(' ') || first.text.startsWith('\u00A0')) {
            val rest = first.text.substring(1)
            return if (rest.isEmpty()) {
                segments.drop(1)
            } else {
                listOf(first.copy(text = rest)) + segments.drop(1)
            }
        }
        return segments
    }

    private fun mergeSegments(segments: List<StyledSegment>): List<StyledSegment> {
        if (segments.isEmpty()) return emptyList()
        val out = ArrayList<StyledSegment>(segments.size)
        for (seg in segments) {
            if (seg.text.isEmpty()) continue
            val prev = out.lastOrNull()
            if (prev != null &&
                prev.bold == seg.bold &&
                prev.italic == seg.italic &&
                prev.underline == seg.underline &&
                prev.mono == seg.mono &&
                prev.secret == seg.secret &&
                prev.pipeSecret == seg.pipeSecret
            ) {
                out[out.lastIndex] = prev.copy(text = prev.text + seg.text)
            } else {
                out.add(seg)
            }
        }
        return out
    }

    private fun serializeSegments(segments: List<StyledSegment>): String {
        if (segments.isEmpty()) return ""
        val sb = StringBuilder()
        for (seg in segments) {
            if (seg.text.isEmpty()) continue
            var html = if (seg.pipeSecret) {
                "||${escapeText(seg.text)}||"
            } else {
                escapeText(seg.text)
            }
            if (seg.mono) html = "<code class=\"mono-inline\">$html</code>"
            if (seg.underline) html = "<u>$html</u>"
            if (seg.italic) html = "<i>$html</i>"
            if (seg.bold) html = "<b>$html</b>"
            if (seg.secret && !seg.pipeSecret) {
                html = "<span class=\"secret-mask\">$html</span>"
            }
            sb.append(html)
        }
        return sb.toString()
    }

    private fun blockSegments(block: NoteBlock): List<StyledSegment>? = when (block) {
        is NoteBlock.ParagraphBlock -> block.segments
        is NoteBlock.BulletBlock -> block.segments
        is NoteBlock.ChecklistBlock -> block.segments
        is NoteBlock.ImageEmbedBlock, is NoteBlock.AudioEmbedBlock -> null
    }

    private fun isTagNameChar(ch: Char): Boolean =
        ch.isLetterOrDigit() || ch == '-' || ch == ':'

    private fun escapeText(s: String): String {
        val sb = StringBuilder(s.length)
        for (ch in s) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun escapeAttr(s: String): String {
        val sb = StringBuilder(s.length)
        for (ch in s) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun decodeHtmlEntities(input: String): String {
        if (!input.contains('&')) return input
        val sb = StringBuilder(input.length)
        var i = 0
        val n = input.length
        while (i < n) {
            if (input[i] == '&') {
                val semi = input.indexOf(';', i + 1)
                if (semi > i + 1 && semi - i <= 12) {
                    val entity = input.substring(i + 1, semi)
                    val decoded = resolveEntity(entity)
                    if (decoded != null) {
                        sb.append(decoded)
                        i = semi + 1
                        continue
                    }
                }
            }
            sb.append(input[i])
            i++
        }
        return sb.toString()
    }

    private fun resolveEntity(entity: String): String? = when (entity) {
        "amp" -> "&"
        "lt" -> "<"
        "gt" -> ">"
        "quot" -> "\""
        "apos" -> "'"
        "nbsp" -> "\u00A0"
        else -> {
            if (entity.startsWith('#')) {
                val cp = if (entity.length > 2 && (entity[1] == 'x' || entity[1] == 'X')) {
                    entity.substring(2).toIntOrNull(16)
                } else {
                    entity.substring(1).toIntOrNull(10)
                }
                if (cp != null && cp in 1..0x10FFFF && cp !in 0xD800..0xDFFF) {
                    String(Character.toChars(cp))
                } else {
                    null
                }
            } else {
                null
            }
        }
    }
}
