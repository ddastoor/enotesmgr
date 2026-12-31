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
        "a", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
        "sub", "sup", "code", "pre", "p", "div", "br", "hr",
        "ul", "ol", "li", "blockquote",
        "h1", "h2", "h3", "h4", "h5", "h6",
        "span", "img", "audio", "input",
        "table", "thead", "tbody", "tr", "td", "th",
    )

    private val SAFE_LINK_SCHEMES: Set<String> = setOf("https", "http", "mailto", "tel")
    private val LINK_CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")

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
    private val PIPE_SECRET_RE = Regex("\\|\\|((?:[^|\\n]|\\|(?!\\|))+)\\|\\|")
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
        val linkHref: String? = null,
    )

    /**
     * Validate an anchor `href` against the strict web allowlist (`https:`, `http:`, `mailto:`, `tel:`),
     * matching `parseSafeLinkHref` in `www/js/lib/sanitize.js`. Returns normalized href or null if unsafe.
     */
    fun parseSafeLinkHref(rawHref: String?): String? {
        if (rawHref == null || LINK_CONTROL_CHAR_RE.containsMatchIn(rawHref)) return null
        val trimmed = rawHref.trim()
        if (trimmed.isEmpty()) return null
        val colonIdx = trimmed.indexOf(':')
        if (colonIdx <= 0) return null
        val scheme = trimmed.substring(0, colonIdx).lowercase()
        if (scheme !in SAFE_LINK_SCHEMES) return null

        val rest = trimmed.substring(colonIdx + 1)
        return when (scheme) {
            "http", "https" -> {
                if (!rest.startsWith("//")) return null
                if (trimmed.any { it.isWhitespace() || it == '<' || it == '>' || it == '"' }) return null
                val afterSlashes = rest.substring(2)
                val authEnd = afterSlashes.indexOfAny(charArrayOf('/', '?', '#')).let {
                    if (it < 0) afterSlashes.length else it
                }
                val authority = afterSlashes.substring(0, authEnd)
                val hostPort = authority.substringAfterLast('@')
                val host = if (hostPort.startsWith('[')) {
                    val closeBracket = hostPort.indexOf(']')
                    if (closeBracket <= 1) "" else hostPort.substring(0, closeBracket + 1)
                } else {
                    hostPort.substringBefore(':')
                }
                if (host.isBlank()) return null
                "$scheme:$rest"
            }
            "mailto" -> {
                val addr = rest.substringBefore('?').trim()
                if (addr.isEmpty() || !addr.contains('@') || addr.any { it.isWhitespace() }) return null
                "$scheme:$rest"
            }
            "tel" -> {
                val num = rest.trim()
                if (num.isEmpty() || !num.any { it.isDigit() }) return null
                "$scheme:$rest"
            }
            else -> null
        }
    }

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
     * Sanitize and parse HTML into a structured [NoteDocument].
     */
    fun parseHtml(html: String): NoteDocument = NoteDocument(blocks = parseHtmlToBlocks(html))

    /**
     * Serialize a [NoteDocument] to canonical web-compatible HTML.
     */
    fun toCanonicalHtml(doc: NoteDocument): String = serializeBlocksToHtml(doc.blocks)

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
                        linkHref = null,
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
                        linkHref = style.linkHref,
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
                            linkHref = style.linkHref,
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
                        linkHref = null,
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
                        linkHref = style.linkHref,
                    )
                )
            }
        }

        fun nextStyle(el: HtmlNode.Element, base: InlineStyle): InlineStyle {
            val classes = classTokens(el.attrs["class"])
            val nextLinkHref = if (el.tag == "a") {
                parseSafeLinkHref(el.attrs["href"]) ?: base.linkHref
            } else {
                base.linkHref
            }
            return base.copy(
                bold = base.bold || el.tag == "b" || el.tag == "strong",
                italic = base.italic || el.tag == "i" || el.tag == "em",
                underline = base.underline || el.tag == "u" || el.tag == "ins",
                mono = base.mono || el.tag == "code" || el.tag == "pre" || "mono-inline" in classes,
                secret = base.secret || "secret-mask" in classes,
                linkHref = nextLinkHref,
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
                            "media-embed" in classes -> {
                                flushPending()
                                if (node.children.isNotEmpty()) {
                                    walkNodes(node.children, childStyle)
                                    flushPending()
                                }
                            }
                            node.tag == "br" -> {
                                flushPending(forceEmpty = true)
                            }
                            node.tag == "hr" -> {
                                flushPending()
                                blocks.add(
                                    NoteBlock.ParagraphBlock(
                                        id = newBlockId(),
                                        segments = emptyList(),
                                        headingLevel = 0,
                                        isDivider = true,
                                    )
                                )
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
                                // Inline wrapper (span, a, b, strong, i, em, u, code, .secret-mask, etc.)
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
                    if (block.isDivider) {
                        sb.append("<hr>")
                    } else {
                        val inner = serializeSegments(block.segments)
                        if (block.headingLevel in 1..6) {
                            sb.append("<h").append(block.headingLevel).append('>')
                                .append(inner)
                                .append("</h").append(block.headingLevel).append('>')
                        } else {
                            sb.append("<div>").append(inner).append("</div>")
                        }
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

                // Unlisted tags (e.g. <font>, <section>) are unwrapped cleanly.
                if (tag !in ALLOWED_TAGS) {
                    for (child in node.children) {
                        sanitizeInto(child, target)
                    }
                    return
                }

                if (tag == "a") {
                    val safeHref = parseSafeLinkHref(node.attrs["href"])
                    if (safeHref == null) {
                        for (child in node.children) {
                            sanitizeInto(child, target)
                        }
                        return
                    }
                    val attrs = LinkedHashMap<String, String>()
                    attrs["href"] = safeHref
                    attrs["rel"] = "noopener noreferrer"
                    val cleanLink = HtmlNode.Element("a", attrs)
                    for (child in node.children) {
                        sanitizeInto(child, cleanLink.children)
                    }
                    target.add(cleanLink)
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

    internal fun isSafeImageDataUrl(src: String?): Boolean {
        if (src == null) return false
        val trimmed = src.trim()
        if (!SAFE_IMG_DATA_RE.containsMatchIn(trimmed)) return false
        if (SVG_IMG_DATA_RE.containsMatchIn(trimmed)) return false
        return true
    }

    internal fun isSafeAudioDataUrl(src: String?): Boolean {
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

    internal fun mergeSegments(segments: List<StyledSegment>): List<StyledSegment> {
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
                prev.pipeSecret == seg.pipeSecret &&
                prev.linkHref == seg.linkHref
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
            } else if (!seg.isMasked && seg.linkHref != null) {
                val safeHref = parseSafeLinkHref(seg.linkHref)
                if (safeHref != null) {
                    html = "<a href=\"${escapeAttr(safeHref)}\" rel=\"noopener noreferrer\">$html</a>"
                }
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

/**
 * Lossless bridge between structured [NoteDocument] / [NoteBlock]s and a single continuous
 * free-flowing multiline text buffer plus separate [EmbeddedMediaItem] attachments, along with
 * pure selection-aware formatting helpers for the native Android editor.
 *
 * Invariants:
 * - Plain free-flowing notes render with ZERO markup noise and round-trip verbatim.
 * - Structured Web templates, Login Converter HTML (`<h3>`, `<h4>`, `<hr>`, `<strong>`/`<b>`,
 *   `<span class="secret-mask">`, `<a href="https://...">`, `<code class="mono-inline">`,
 *   checklists, bullets, and `Previous password (YYYY-MM-DD):`) round-trip losslessly back to
 *   canonical Web-compatible HTML.
 * - Content inside `||...||` masked secrets is treated literally so password symbols (`*`, `_`,
 *   `` ` ``, single `|`) are never corrupted.
 * - Unsafe protocols (`javascript:`, `data:`, `vbscript:`, `file:`) and `data:image/svg+xml`
 *   embeds are strictly neutralized or rejected.
 */
object FreeFlowingTextCodec {

    private val HEADING_LINE_RE = Regex("^(#{1,6})\\s+(.*)$")
    private val DIVIDER_LINE_RE = Regex("^\\s*-{3,}\\s*$")
    private val CHECKLIST_LINE_RE = Regex("^(?:[-*•]\\s+)?\\[([ xX])\\](?!\\()\\s?(.*)$")
    private val BULLET_LINE_RE = Regex("^(?:•|-|\\*)\\s+(.*)$")
    private val UNSAFE_LINK_SCHEME_RE = Regex("^(?:javascript|vbscript|data|file):", RegexOption.IGNORE_CASE)

    private data class InlineFlags(
        val bold: Boolean = false,
        val italic: Boolean = false,
        val underline: Boolean = false,
        val mono: Boolean = false,
        val secret: Boolean = false,
        val linkHref: String? = null,
    )

    /**
     * Convert a [NoteDocument] into a single continuous multiline [FreeFlowingDraft]
     * with embedded raster images and audio memos separated into [FreeFlowingDraft.embeds].
     */
    fun documentToFreeFlowingText(doc: NoteDocument): FreeFlowingDraft =
        blocksToFreeFlowingDraft(doc.blocks)

    /**
     * Convert a list of [NoteBlock]s into a [FreeFlowingDraft].
     */
    fun blocksToFreeFlowingDraft(blocks: List<NoteBlock>): FreeFlowingDraft {
        if (blocks.isEmpty()) return FreeFlowingDraft(text = "", embeds = emptyList())

        val lines = ArrayList<String>(blocks.size)
        val embeds = ArrayList<EmbeddedMediaItem>()

        for (block in blocks) {
            when (block) {
                is NoteBlock.ParagraphBlock -> {
                    if (block.isDivider) {
                        lines.add("---")
                    } else {
                        val content = encodeSegmentsToInlineText(block.segments)
                        if (block.headingLevel in 1..6) {
                            val hashes = "#".repeat(block.headingLevel)
                            lines.add(if (content.isEmpty()) "$hashes " else "$hashes $content")
                        } else {
                            lines.add(content)
                        }
                    }
                }
                is NoteBlock.BulletBlock -> {
                    val content = encodeSegmentsToInlineText(block.segments)
                    lines.add("• $content")
                }
                is NoteBlock.ChecklistBlock -> {
                    val mark = if (block.checked) "[x]" else "[ ]"
                    val content = encodeSegmentsToInlineText(block.segments)
                    lines.add(if (content.isEmpty()) "$mark " else "$mark $content")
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

        return FreeFlowingDraft(
            text = lines.joinToString("\n"),
            embeds = embeds,
        )
    }

    /**
     * Parse a single continuous multiline string plus preserved [EmbeddedMediaItem]s
     * back into a canonical [NoteDocument].
     */
    fun freeFlowingTextToDocument(
        text: String,
        embeds: List<EmbeddedMediaItem> = emptyList(),
    ): NoteDocument = NoteDocument(blocks = freeFlowingTextToBlocks(text, embeds))

    /**
     * Parse a single continuous multiline string plus preserved [EmbeddedMediaItem]s
     * back into canonical [NoteBlock]s.
     */
    fun freeFlowingTextToBlocks(
        text: String,
        embeds: List<EmbeddedMediaItem> = emptyList(),
    ): List<NoteBlock> {
        val normalized = text.replace("\r\n", "\n").replace('\r', '\n')
        val blocks = ArrayList<NoteBlock>()

        if (normalized.isNotEmpty()) {
            val rawLines = normalized.split('\n')
            for (line in rawLines) {
                blocks.add(parseLineToBlock(line))
            }
        }

        for (embed in embeds) {
            when (embed.kind) {
                EmbeddedMediaKind.IMAGE -> {
                    if (HtmlCodec.isSafeImageDataUrl(embed.dataUrl)) {
                        blocks.add(
                            NoteBlock.ImageEmbedBlock(
                                id = embed.id,
                                dataUrl = embed.dataUrl.trim(),
                                alt = embed.alt,
                            ),
                        )
                    }
                }
                EmbeddedMediaKind.AUDIO -> {
                    if (HtmlCodec.isSafeAudioDataUrl(embed.dataUrl)) {
                        blocks.add(
                            NoteBlock.AudioEmbedBlock(
                                id = embed.id,
                                dataUrl = embed.dataUrl.trim(),
                            ),
                        )
                    }
                }
            }
        }

        return blocks
    }

    // ---- Pure Selection-Aware Formatting Helpers -----------------------------

    /**
     * Toggle or apply an inline wrapper (`prefix`..`suffix`) around the current selection.
     * - If the selection is already wrapped (either inside or immediately outside the selection),
     *   unwraps it cleanly.
     * - If the selection is non-empty and not wrapped, wraps it and keeps the inner text selected.
     * - If the selection is collapsed, unwraps an empty `prefix|suffix` pair if directly between them;
     *   otherwise inserts `prefix + placeholder + suffix` with `placeholder` selected for instant typing.
     */
    fun applyInlineWrap(
        text: String,
        selectionStart: Int,
        selectionEnd: Int,
        prefix: String,
        suffix: String = prefix,
        placeholder: String,
    ): TextEditResult {
        val (start, end) = normalizeSelection(text.length, selectionStart, selectionEnd)

        if (start < end) {
            val selected = text.substring(start, end)
            // Case 1: markers are inside the selected range.
            if (
                prefix.isNotEmpty() &&
                suffix.isNotEmpty() &&
                selected.length >= prefix.length + suffix.length &&
                selected.startsWith(prefix) &&
                selected.endsWith(suffix)
            ) {
                val inner = selected.substring(prefix.length, selected.length - suffix.length)
                val updated = text.substring(0, start) + inner + text.substring(end)
                return TextEditResult(
                    text = updated,
                    selectionStart = start,
                    selectionEnd = start + inner.length,
                )
            }

            // Case 2: markers sit immediately outside the selected range.
            if (
                prefix.isNotEmpty() &&
                suffix.isNotEmpty() &&
                start >= prefix.length &&
                end + suffix.length <= text.length &&
                text.substring(start - prefix.length, start) == prefix &&
                text.substring(end, end + suffix.length) == suffix
            ) {
                val newStart = start - prefix.length
                val updated = text.substring(0, newStart) + selected + text.substring(end + suffix.length)
                return TextEditResult(
                    text = updated,
                    selectionStart = newStart,
                    selectionEnd = newStart + selected.length,
                )
            }

            // Case 3: wrap the selected text.
            val updated = text.substring(0, start) + prefix + selected + suffix + text.substring(end)
            val newStart = start + prefix.length
            return TextEditResult(
                text = updated,
                selectionStart = newStart,
                selectionEnd = newStart + selected.length,
            )
        }

        // Collapsed cursor: unwrap empty wrapper if sitting directly between prefix and suffix.
        if (
            prefix.isNotEmpty() &&
            suffix.isNotEmpty() &&
            start >= prefix.length &&
            start + suffix.length <= text.length &&
            text.substring(start - prefix.length, start) == prefix &&
            text.substring(start, start + suffix.length) == suffix
        ) {
            val newPos = start - prefix.length
            val updated = text.substring(0, newPos) + text.substring(start + suffix.length)
            return TextEditResult(
                text = updated,
                selectionStart = newPos,
                selectionEnd = newPos,
            )
        }

        // Insert prefix + placeholder + suffix and select the placeholder.
        val updated = text.substring(0, start) + prefix + placeholder + suffix + text.substring(end)
        val selStart = start + prefix.length
        return TextEditResult(
            text = updated,
            selectionStart = selStart,
            selectionEnd = selStart + placeholder.length,
        )
    }

    /**
     * Toggle a line-level [prefix] (such as `"• "`, `"[ ] "`, or `"### "`) across every line
     * intersecting `[selectionStart, selectionEnd]`.
     * - Removes the prefix from all targeted lines when all non-empty targeted lines already have it.
     * - Otherwise applies [prefix], cleanly replacing any mutually-exclusive block prefix
     *   (e.g. swapping `"• "` to `"[ ] "` or vice versa).
     */
    fun toggleLinePrefix(
        text: String,
        selectionStart: Int,
        selectionEnd: Int,
        prefix: String,
    ): TextEditResult {
        val (start, end) = normalizeSelection(text.length, selectionStart, selectionEnd)
        val blockStart = if (start == 0) 0 else text.lastIndexOf('\n', start - 1) + 1
        val effectiveEnd = if (end > start && text[end - 1] == '\n') end - 1 else end
        val blockEnd = text.indexOf('\n', effectiveEnd).let { if (it < 0) text.length else it }

        val region = text.substring(blockStart, blockEnd)
        val lines = region.split('\n')
        val nonEmpty = lines.filter { it.isNotEmpty() }
        val checkLines = if (nonEmpty.isNotEmpty()) nonEmpty else lines
        val shouldRemove = checkLines.all { matchingPrefixLen(it, prefix) > 0 }

        var firstLineDelta = 0
        var totalDelta = 0
        val transformed = ArrayList<String>(lines.size)

        for (idx in lines.indices) {
            val line = lines[idx]
            val nextLine = if (shouldRemove) {
                val matchLen = matchingPrefixLen(line, prefix)
                if (matchLen > 0) line.substring(matchLen) else line
            } else {
                if (line.isEmpty() && lines.size > 1) {
                    line
                } else {
                    val existing = matchingPrefixLen(line, prefix)
                    if (existing > 0) {
                        line
                    } else {
                        val swapLen = swappableBlockPrefixLen(line)
                        prefix + line.substring(swapLen)
                    }
                }
            }
            val delta = nextLine.length - line.length
            if (idx == 0) firstLineDelta = delta
            totalDelta += delta
            transformed.add(nextLine)
        }

        val newRegion = transformed.joinToString("\n")
        val updatedText = text.substring(0, blockStart) + newRegion + text.substring(blockEnd)
        val firstLineEnd = blockStart + transformed[0].length
        val newStart = (start + firstLineDelta).coerceIn(blockStart, firstLineEnd)
        val maxEnd = if (end > blockEnd) {
            (blockStart + newRegion.length + (end - blockEnd)).coerceAtMost(updatedText.length)
        } else {
            blockStart + newRegion.length
        }
        val newEnd = if (start == end) {
            newStart
        } else {
            (end + totalDelta).coerceIn(newStart, maxEnd)
        }

        return TextEditResult(
            text = updatedText,
            selectionStart = newStart,
            selectionEnd = newEnd,
        )
    }

    /**
     * Insert [insertion] at the cursor position (or replace the current selection)
     * and move the collapsed cursor immediately after the inserted text.
     */
    fun insertAtCursor(
        text: String,
        selectionStart: Int,
        selectionEnd: Int,
        insertion: String,
    ): TextEditResult {
        val (start, end) = normalizeSelection(text.length, selectionStart, selectionEnd)
        val updated = text.substring(0, start) + insertion + text.substring(end)
        val cursor = start + insertion.length
        return TextEditResult(
            text = updated,
            selectionStart = cursor,
            selectionEnd = cursor,
        )
    }

    /**
     * Extract non-blank selected text for features such as Split Selection into New Note.
     * Returns `null` when selection is collapsed or contains only whitespace.
     */
    fun extractSelectedText(
        text: String,
        selectionStart: Int,
        selectionEnd: Int,
    ): String? {
        val (start, end) = normalizeSelection(text.length, selectionStart, selectionEnd)
        if (start >= end) return null
        val selected = text.substring(start, end)
        if (selected.isBlank()) return null
        return selected.trim()
    }

    // ---- Internal Free-Flowing Line & Inline Codec ---------------------------

    private fun normalizeSelection(
        textLength: Int,
        selectionStart: Int,
        selectionEnd: Int,
    ): Pair<Int, Int> {
        val a = selectionStart.coerceIn(0, textLength)
        val b = selectionEnd.coerceIn(0, textLength)
        return if (a <= b) a to b else b to a
    }

    private fun matchingPrefixLen(line: String, prefix: String): Int {
        if (prefix.isEmpty()) return 0
        if (line.startsWith(prefix)) return prefix.length
        if (prefix == "• ") {
            if (line.startsWith("- ") || line.startsWith("* ")) return 2
        }
        if (prefix == "[ ] ") {
            if (line.startsWith("[x] ") || line.startsWith("[X] ")) return 4
            if (line.startsWith("[ ]") && line.length == 3) return 3
            if ((line.startsWith("[x]") || line.startsWith("[X]")) && line.length == 3) return 3
        }
        return 0
    }

    private fun swappableBlockPrefixLen(line: String): Int {
        if (line.startsWith("[ ] ") || line.startsWith("[x] ") || line.startsWith("[X] ")) return 4
        if (line == "[ ]" || line == "[x]" || line == "[X]") return 3
        if (line.startsWith("• ") || line.startsWith("- ") || line.startsWith("* ")) return 2
        val heading = HEADING_LINE_RE.matchEntire(line)
        if (heading != null) {
            return line.length - heading.groupValues[2].length
        }
        return 0
    }

    private fun parseLineToBlock(line: String): NoteBlock {
        if (line.isEmpty()) {
            return NoteBlock.ParagraphBlock(id = newBlockId(), segments = emptyList())
        }

        if (DIVIDER_LINE_RE.matches(line)) {
            return NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = emptyList(),
                headingLevel = 0,
                isDivider = true,
            )
        }

        val checklist = CHECKLIST_LINE_RE.matchEntire(line)
        if (checklist != null) {
            val checked = checklist.groupValues[1].equals("x", ignoreCase = true)
            val rest = checklist.groupValues[2]
            return NoteBlock.ChecklistBlock(
                id = newBlockId(),
                checked = checked,
                segments = parseInlineToSegments(rest),
            )
        }

        val heading = HEADING_LINE_RE.matchEntire(line)
        if (heading != null) {
            val level = heading.groupValues[1].length
            val rest = heading.groupValues[2]
            return NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = parseInlineToSegments(rest),
                headingLevel = level,
            )
        }

        val bullet = BULLET_LINE_RE.matchEntire(line)
        if (bullet != null) {
            val rest = bullet.groupValues[1]
            return NoteBlock.BulletBlock(
                id = newBlockId(),
                segments = parseInlineToSegments(rest),
            )
        }

        return NoteBlock.ParagraphBlock(
            id = newBlockId(),
            segments = parseInlineToSegments(line),
        )
    }

    private fun encodeSegmentsToInlineText(segments: List<StyledSegment>): String {
        if (segments.isEmpty()) return ""
        val sb = StringBuilder()
        for (seg in segments) {
            if (seg.text.isEmpty()) continue
            sb.append(encodeSingleSegment(seg))
        }
        return sb.toString()
    }

    private fun encodeSingleSegment(seg: StyledSegment): String {
        if (seg.isMasked) {
            var token = "||${seg.text}||"
            if (seg.mono) token = "`$token`"
            if (seg.underline) token = "__${token}__"
            if (seg.italic) token = "*$token*"
            if (seg.bold) token = "**$token**"
            return token
        }

        val hasStyleMarkers = seg.bold || seg.italic || seg.underline
        val safeHref = seg.linkHref?.let { HtmlCodec.parseSafeLinkHref(it) }

        if (!hasStyleMarkers && !seg.mono && safeHref == null) {
            return seg.text
        }

        // Preserve leading/trailing whitespace outside emphasis markers so flanking rules stay valid.
        val raw = seg.text
        val leadWsCount = if (hasStyleMarkers && !seg.mono) raw.takeWhile { it.isWhitespace() }.length else 0
        val trailWsCount = if (hasStyleMarkers && !seg.mono) {
            raw.drop(leadWsCount).takeLastWhile { it.isWhitespace() }.length
        } else {
            0
        }
        val leadWs = raw.substring(0, leadWsCount)
        val coreEnd = raw.length - trailWsCount
        val core = raw.substring(leadWsCount, coreEnd)
        val trailWs = raw.substring(coreEnd)

        if (core.isEmpty()) {
            return raw
        }

        var token = core
        if (seg.mono) token = "`$token`"
        if (seg.underline) token = "__${token}__"
        if (seg.italic) token = "*$token*"
        if (seg.bold) token = "**$token**"

        if (safeHref != null) {
            val bareMatchesHref = !seg.bold && !seg.italic && !seg.underline && !seg.mono &&
                core.trim().equals(safeHref.trim(), ignoreCase = true)
            if (!bareMatchesHref) {
                token = "[$token]($safeHref)"
            }
        }

        return leadWs + token + trailWs
    }

    private fun parseInlineToSegments(line: String): List<StyledSegment> {
        if (line.isEmpty()) return emptyList()
        val out = ArrayList<StyledSegment>()
        parseInlineInto(line, InlineFlags(), out)
        return HtmlCodec.mergeSegments(out)
    }

    private fun parseInlineInto(
        s: String,
        flags: InlineFlags,
        out: MutableList<StyledSegment>,
    ) {
        val n = s.length
        var i = 0
        val plainBuf = StringBuilder()

        fun flushPlain() {
            if (plainBuf.isNotEmpty()) {
                out.add(
                    StyledSegment(
                        text = plainBuf.toString(),
                        bold = flags.bold,
                        italic = flags.italic,
                        underline = flags.underline,
                        mono = flags.mono,
                        secret = flags.secret,
                        pipeSecret = false,
                        linkHref = if (flags.secret) null else flags.linkHref,
                    ),
                )
                plainBuf.setLength(0)
            }
        }

        while (i < n) {
            // 1. Masked secret `||...||` — literal password content inside, never parsed as markdown.
            if (s.startsWith("||", i)) {
                val closeIdx = findClosingDoublePipe(s, i + 2)
                if (closeIdx > i + 2) {
                    flushPlain()
                    out.add(
                        StyledSegment(
                            text = s.substring(i + 2, closeIdx),
                            bold = flags.bold,
                            italic = flags.italic,
                            underline = flags.underline,
                            mono = flags.mono,
                            secret = true,
                            pipeSecret = false,
                            linkHref = null,
                        ),
                    )
                    i = closeIdx + 2
                    continue
                }
            }

            // 2. Inline monospace `` `...` `` (supporting `` `||secret||` `` for masked mono tokens).
            if (s[i] == '`' && !flags.mono) {
                val closeIdx = s.indexOf('`', i + 1)
                if (closeIdx > i + 1) {
                    flushPlain()
                    val inner = s.substring(i + 1, closeIdx)
                    val isMaskedMono = inner.length > 4 &&
                        inner.startsWith("||") &&
                        inner.endsWith("||") &&
                        !inner.substring(2, inner.length - 2).contains("||")
                    if (isMaskedMono) {
                        out.add(
                            StyledSegment(
                                text = inner.substring(2, inner.length - 2),
                                bold = flags.bold,
                                italic = flags.italic,
                                underline = flags.underline,
                                mono = true,
                                secret = true,
                                pipeSecret = false,
                                linkHref = null,
                            ),
                        )
                    } else {
                        out.add(
                            StyledSegment(
                                text = inner,
                                bold = flags.bold,
                                italic = flags.italic,
                                underline = flags.underline,
                                mono = true,
                                secret = flags.secret,
                                pipeSecret = false,
                                linkHref = if (flags.secret) null else flags.linkHref,
                            ),
                        )
                    }
                    i = closeIdx + 1
                    continue
                }
            }

            // 3. Markdown link `[label](url)` (strictly validated; unsafe schemes unwrapped).
            if (s[i] == '[' && flags.linkHref == null && !flags.secret) {
                val linkMatch = matchMarkdownLink(s, i)
                if (linkMatch != null) {
                    val (label, rawUrl, endIdx) = linkMatch
                    val safeHref = HtmlCodec.parseSafeLinkHref(rawUrl)
                    if (safeHref != null) {
                        flushPlain()
                        parseInlineInto(label, flags.copy(linkHref = safeHref), out)
                        i = endIdx
                        continue
                    } else if (UNSAFE_LINK_SCHEME_RE.containsMatchIn(rawUrl.trim())) {
                        flushPlain()
                        parseInlineInto(label, flags, out)
                        i = endIdx
                        continue
                    }
                }
            }

            // 4. Bold + Italic `***...***`
            if (s.startsWith("***", i) && !flags.bold && !flags.italic && i + 3 < n && !s[i + 3].isWhitespace()) {
                val closeIdx = findClosingTripleStar(s, i + 3)
                if (closeIdx > i + 3) {
                    flushPlain()
                    parseInlineInto(
                        s.substring(i + 3, closeIdx),
                        flags.copy(bold = true, italic = true),
                        out,
                    )
                    i = closeIdx + 3
                    continue
                }
            }

            // 5. Bold `**...**`
            if (s.startsWith("**", i) && !flags.bold && i + 2 < n && !s[i + 2].isWhitespace()) {
                val closeIdx = findClosingDoubleStar(s, i + 2)
                if (closeIdx > i + 2) {
                    flushPlain()
                    parseInlineInto(
                        s.substring(i + 2, closeIdx),
                        flags.copy(bold = true),
                        out,
                    )
                    i = closeIdx + 2
                    continue
                }
            }

            // 6. Underline `__...__` (word-boundary guarded so snake_case / dunder identifiers stay intact)
            if (
                s.startsWith("__", i) &&
                !flags.underline &&
                i + 2 < n &&
                !s[i + 2].isWhitespace() &&
                (i == 0 || !s[i - 1].isLetterOrDigit())
            ) {
                val closeIdx = findClosingDoubleUnderscore(s, i + 2)
                if (closeIdx > i + 2) {
                    flushPlain()
                    parseInlineInto(
                        s.substring(i + 2, closeIdx),
                        flags.copy(underline = true),
                        out,
                    )
                    i = closeIdx + 2
                    continue
                }
            }

            // 7. Italic `*...*`
            if (s[i] == '*' && !s.startsWith("**", i) && !flags.italic && i + 1 < n && !s[i + 1].isWhitespace()) {
                val closeIdx = findClosingSingleStar(s, i + 1)
                if (closeIdx > i + 1) {
                    flushPlain()
                    parseInlineInto(
                        s.substring(i + 1, closeIdx),
                        flags.copy(italic = true),
                        out,
                    )
                    i = closeIdx + 1
                    continue
                }
            }

            plainBuf.append(s[i])
            i++
        }

        flushPlain()
    }

    private fun findClosingDoublePipe(s: String, fromIndex: Int): Int {
        var p = fromIndex
        val n = s.length
        while (p + 1 < n) {
            if (s[p] == '|' && s[p + 1] == '|') {
                return if (p > fromIndex) p else -1
            }
            p++
        }
        return -1
    }

    private fun skipOpaqueSpan(s: String, pos: Int): Int {
        if (s.startsWith("||", pos)) {
            val close = findClosingDoublePipe(s, pos + 2)
            if (close > pos + 2) return close + 2
        }
        if (s[pos] == '`') {
            val close = s.indexOf('`', pos + 1)
            if (close > pos + 1) return close + 1
        }
        return -1
    }

    private fun findClosingTripleStar(s: String, contentStart: Int): Int {
        var p = contentStart
        val n = s.length
        while (p + 2 < n) {
            val skipped = skipOpaqueSpan(s, p)
            if (skipped > p) {
                p = skipped
                continue
            }
            if (s.startsWith("***", p) && p > contentStart && !s[p - 1].isWhitespace()) {
                return p
            }
            p++
        }
        return -1
    }

    private fun findClosingDoubleStar(s: String, contentStart: Int): Int {
        var p = contentStart
        val n = s.length
        var singleStarCount = 0
        while (p + 1 < n) {
            val skipped = skipOpaqueSpan(s, p)
            if (skipped > p) {
                p = skipped
                continue
            }
            if (s.startsWith("***", p) && p > contentStart && !s[p - 1].isWhitespace()) {
                return if (singleStarCount % 2 == 1) p + 1 else p
            }
            if (s.startsWith("**", p)) {
                if (p > contentStart && !s[p - 1].isWhitespace()) {
                    return p
                }
                p += 2
                continue
            }
            if (s[p] == '*') {
                singleStarCount++
            }
            p++
        }
        return -1
    }

    private fun findClosingDoubleUnderscore(s: String, contentStart: Int): Int {
        var p = contentStart
        val n = s.length
        while (p + 1 < n) {
            val skipped = skipOpaqueSpan(s, p)
            if (skipped > p) {
                p = skipped
                continue
            }
            if (
                s.startsWith("__", p) &&
                p > contentStart &&
                !s[p - 1].isWhitespace() &&
                (p + 2 >= n || !s[p + 2].isLetterOrDigit())
            ) {
                return p
            }
            p++
        }
        return -1
    }

    private fun findClosingSingleStar(s: String, contentStart: Int): Int {
        var p = contentStart
        val n = s.length
        while (p < n) {
            val skipped = skipOpaqueSpan(s, p)
            if (skipped > p) {
                p = skipped
                continue
            }
            if (s.startsWith("**", p)) {
                p += 2
                continue
            }
            if (s[p] == '*' && p > contentStart && !s[p - 1].isWhitespace()) {
                return p
            }
            p++
        }
        return -1
    }

    private data class LinkToken(
        val label: String,
        val rawUrl: String,
        val endIndex: Int,
    )

    private fun matchMarkdownLink(s: String, openBracket: Int): LinkToken? {
        val n = s.length
        var closeBracket = -1
        var p = openBracket + 1
        while (p < n) {
            if (s[p] == '[') return null
            if (s[p] == ']') {
                closeBracket = p
                break
            }
            p++
        }
        if (closeBracket <= openBracket + 1 || closeBracket + 1 >= n || s[closeBracket + 1] != '(') {
            return null
        }

        var parenDepth = 1
        var q = closeBracket + 2
        var closeParen = -1
        while (q < n) {
            when (s[q]) {
                '(' -> parenDepth++
                ')' -> {
                    parenDepth--
                    if (parenDepth == 0) {
                        closeParen = q
                        break
                    }
                }
            }
            q++
        }
        if (closeParen <= closeBracket + 2) return null

        val label = s.substring(openBracket + 1, closeBracket)
        val rawUrl = s.substring(closeBracket + 2, closeParen)
        return LinkToken(label = label, rawUrl = rawUrl, endIndex = closeParen + 1)
    }
}

