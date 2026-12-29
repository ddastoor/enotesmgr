package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaKind
import com.ddastoor.enotesmgr.core.richtext.FreeFlowingTextCodec
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.NoteDocument
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FreeFlowingEditorTest {

    @Test
    fun plainFreeFlowingMultilineNoteHasZeroMarkupNoiseAndExactRoundTrip() {
        val html = "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"
        val doc = HtmlCodec.parseHtml(html)
        val draft = FreeFlowingTextCodec.documentToFreeFlowingText(doc)

        assertEquals("This is a test\nDdastoor\nPajuhf187", draft.text)
        assertTrue(draft.embeds.isEmpty())

        val rebuilt = FreeFlowingTextCodec.freeFlowingTextToDocument(draft.text, draft.embeds)
        assertEquals(html, HtmlCodec.toCanonicalHtml(rebuilt))

        // Blank lines and common plain-text symbols must stay clean without false formatting.
        val trickyPlain = listOf(
            "snake_case_name and foo__bar__baz",
            "math 2 * 3 * 4 and 2 ** 3",
            "#hashtag and #1234",
            "-10 degrees",
            "[Note](see below)",
            "",
            "a < b & c > d",
        ).joinToString("\n")

        val trickyDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(trickyPlain)
        val trickyHtml = HtmlCodec.toCanonicalHtml(trickyDoc)
        assertFalse(trickyHtml.contains("<b>"))
        assertFalse(trickyHtml.contains("<i>"))
        assertFalse(trickyHtml.contains("<u>"))
        assertFalse(trickyHtml.contains("<h1>"))
        assertFalse(trickyHtml.contains("<ul>"))
        assertFalse(trickyHtml.contains("<a "))
        assertTrue(trickyHtml.contains("a &lt; b &amp; c &gt; d"))

        val reparsedDraft = FreeFlowingTextCodec.documentToFreeFlowingText(HtmlCodec.parseHtml(trickyHtml))
        assertEquals(trickyPlain, reparsedDraft.text)
    }

    @Test
    fun webLoginTemplateAndMultiLoginHtmlLosslessRoundTrip() {
        val webLoginHtml = listOf(
            "<h3>Login / Account</h3>",
            "<h4>Personal</h4>",
            "<div><strong>Website:</strong> <a href=\"https://bank.example.com/login\" rel=\"noopener noreferrer\">Bank Portal</a></div>",
            "<div><strong>Username:</strong> alice@example.com</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">Sup3r*S3cr3t|99!</span></div>",
            "<div><strong>Previous password (2026-12-29):</strong> <span class=\"secret-mask\">Old_P@ss__1</span></div>",
            "<hr>",
            "<h4>Work</h4>",
            "<div><strong>Website:</strong> https://work.example.com</div>",
            "<div><strong>Username:</strong> alice.work</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">Work#Pass!2</span></div>",
        ).joinToString("\n")

        val parsed = HtmlCodec.parseHtml(webLoginHtml)
        val draft = FreeFlowingTextCodec.documentToFreeFlowingText(parsed)

        val expectedText = listOf(
            "### Login / Account",
            "#### Personal",
            "**Website:** [Bank Portal](https://bank.example.com/login)",
            "**Username:** alice@example.com",
            "**Password:** ||Sup3r*S3cr3t|99!||",
            "**Previous password (2026-12-29):** ||Old_P@ss__1||",
            "---",
            "#### Work",
            "**Website:** https://work.example.com",
            "**Username:** alice.work",
            "**Password:** ||Work#Pass!2||",
        ).joinToString("\n")
        assertEquals(expectedText, draft.text)
        assertTrue(draft.embeds.isEmpty())

        val roundTrippedDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(draft.text, draft.embeds)
        val canonicalHtml = HtmlCodec.toCanonicalHtml(roundTrippedDoc)
        val initialCanonicalHtml = HtmlCodec.toCanonicalHtml(parsed)
        assertEquals(initialCanonicalHtml, canonicalHtml)

        assertTrue(canonicalHtml.contains("<h3>Login / Account</h3>"))
        assertTrue(canonicalHtml.contains("<h4>Personal</h4>"))
        assertTrue(canonicalHtml.contains("<a href=\"https://bank.example.com/login\" rel=\"noopener noreferrer\">Bank Portal</a>"))
        assertTrue(canonicalHtml.contains("<span class=\"secret-mask\">Sup3r*S3cr3t|99!</span>"))
        assertTrue(canonicalHtml.contains("<b>Previous password (2026-12-29):</b> <span class=\"secret-mask\">Old_P@ss__1</span>"))
        assertTrue(canonicalHtml.contains("<hr>"))
        assertTrue(canonicalHtml.contains("<h4>Work</h4>"))
        assertTrue(canonicalHtml.contains("<span class=\"secret-mask\">Work#Pass!2</span>"))

        // Verify Quick-Copy still recognizes masked passwords after round-trip.
        val qcLines = HtmlCodec.extractQuickCopyLines(roundTrippedDoc.blocks)
        val passLine = qcLines.filterIsInstance<QuickCopyLine.KeyValue>().first { it.label == "Password" }
        assertEquals("Sup3r*S3cr3t|99!", passLine.value)
        assertTrue(passLine.valueMasked)
        assertEquals("••••••••", passLine.valueDisplay)

        // All 5 built-in templates round-trip byte-for-byte identically!
        for (template in NoteTemplates.ALL) {
            val tplDoc = HtmlCodec.parseHtml(template.html)
            val tplCanonical = HtmlCodec.toCanonicalHtml(tplDoc)
            val tplDraft = FreeFlowingTextCodec.documentToFreeFlowingText(tplDoc)
            val rebuiltTplDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(tplDraft.text, tplDraft.embeds)
            val rebuiltCanonical = HtmlCodec.toCanonicalHtml(rebuiltTplDoc)
            assertEquals("Template ${template.id} changed on free-flowing round-trip", tplCanonical, rebuiltCanonical)
        }
    }

    @Test
    fun checklistsBulletsInlineFormattingAndPipeMasksRoundTrip() {
        val text = listOf(
            "## Checklist & Formatting",
            "[ ] Buy groceries",
            "[x] Rotate **master** `key`",
            "- [X] Archive backup",
            "• First bullet with *italic* and __underline__",
            "- Second bullet with ***bold-italic*** and `||secret-tok||`",
            "Inline **bold** ***and italic*** plus **foo***bar* and ||my|pipe*secret||",
        ).joinToString("\n")

        val doc = FreeFlowingTextCodec.freeFlowingTextToDocument(text)
        val html = HtmlCodec.toCanonicalHtml(doc)

        assertTrue(html.contains("<h2>Checklist &amp; Formatting</h2>"))
        assertTrue(html.contains("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> Buy groceries</div>"))
        assertTrue(html.contains("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> Rotate <b>master</b> <code class=\"mono-inline\">key</code></div>"))
        assertTrue(html.contains("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> Archive backup</div>"))
        assertTrue(html.contains("<ul><li>First bullet with <i>italic</i> and <u>underline</u></li><li>Second bullet with <b><i>bold-italic</i></b> and <span class=\"secret-mask\"><code class=\"mono-inline\">secret-tok</code></span></li></ul>"))
        assertTrue(html.contains("<b>bold</b> <b><i>and italic</i></b>"))
        assertTrue(html.contains("<b>foo</b><i>bar</i>"))
        assertTrue(html.contains("<span class=\"secret-mask\">my|pipe*secret</span>"))

        // Also verify nested `**bold *and italic***` syntax parses both segments accurately.
        val nestedDoc = FreeFlowingTextCodec.freeFlowingTextToDocument("**bold *and italic***")
        assertEquals("<div><b>bold </b><b><i>and italic</i></b></div>", HtmlCodec.toCanonicalHtml(nestedDoc))

        // Re-parse from HTML (including Web's <span> inside checklist-row) and confirm stability.
        val webChecklistHtml = "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\"><span>Wrapped task</span></div>"
        val webChecklistDraft = FreeFlowingTextCodec.documentToFreeFlowingText(HtmlCodec.parseHtml(webChecklistHtml))
        assertEquals("[x] Wrapped task", webChecklistDraft.text)

        val reparsed = HtmlCodec.parseHtml(html)
        val redraft = FreeFlowingTextCodec.documentToFreeFlowingText(reparsed)
        val reserialized = HtmlCodec.toCanonicalHtml(
            FreeFlowingTextCodec.freeFlowingTextToDocument(redraft.text, redraft.embeds),
        )
        assertEquals(html, reserialized)
    }

    @Test
    fun embeddedRasterImageAndAudioPreservedSeparatelyWhileSvgAndXssBlocked() {
        val pngDataUrl = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val webmAudioUrl = "data:audio/webm;base64,GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQRChYECGFOAZwH/////////"
        val svgPayload = "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+"

        val dirtyHtml = """
            <div>Caption line</div>
            <div class="media-embed"><img src="$pngDataUrl" alt="receipt" onerror="alert(1)"></div>
            <div class="media-embed"><audio controls src="$webmAudioUrl" onclick="steal()"></audio></div>
            <div class="media-embed"><img src="$svgPayload" alt="evil-svg"></div>
            <script>alert("xss")</script>
            <style>body { display: none; }</style>
            <iframe src="https://evil.example"></iframe>
            <svg onload="alert(2)"></svg>
            <div><a href="javascript:alert(3)" onclick="bad()">Safe Label</a> and <a href="data:text/html,<script>x</script>">Data Label</a></div>
        """.trimIndent()

        val parsed = HtmlCodec.parseHtml(dirtyHtml)
        val draft = FreeFlowingTextCodec.documentToFreeFlowingText(parsed)

        // Binary data URLs must NOT appear inside draft.text, and hostile tags must be stripped.
        assertEquals("Caption line\nSafe Label and Data Label", draft.text)
        assertFalse(draft.text.contains("base64"))
        assertFalse(draft.text.contains("javascript:"))
        assertFalse(draft.text.contains("alert("))

        // Only safe PNG image & WebM audio survive in embeds (SVG dropped without ghost lines).
        assertEquals(2, draft.embeds.size)
        assertEquals(EmbeddedMediaKind.IMAGE, draft.embeds[0].kind)
        assertEquals(pngDataUrl, draft.embeds[0].dataUrl)
        assertEquals("receipt", draft.embeds[0].alt)
        assertEquals(EmbeddedMediaKind.AUDIO, draft.embeds[1].kind)
        assertEquals(webmAudioUrl, draft.embeds[1].dataUrl)

        // Attempt to sneak a forged SVG/remote embed and javascript: markdown link back in.
        val hostileText = draft.text + "\n[Click](javascript:alert(9)) and [Data](data:text/html,xss) and <script>evil()</script>"
        val forgedEmbeds = draft.embeds + listOf(
            EmbeddedMediaItem(id = "evil-svg", kind = EmbeddedMediaKind.IMAGE, dataUrl = svgPayload, alt = "svg"),
            EmbeddedMediaItem(id = "evil-remote", kind = EmbeddedMediaKind.IMAGE, dataUrl = "https://evil.example/a.png"),
            EmbeddedMediaItem(id = "evil-audio", kind = EmbeddedMediaKind.AUDIO, dataUrl = "https://evil.example/a.mp3"),
        )
        val rebuilt = FreeFlowingTextCodec.freeFlowingTextToDocument(hostileText, forgedEmbeds)
        val outHtml = HtmlCodec.toCanonicalHtml(rebuilt)

        assertTrue(outHtml.contains("<span class=\"media-embed\" contenteditable=\"false\"><img src=\"$pngDataUrl\" alt=\"receipt\"></span>"))
        assertTrue(outHtml.contains("<span class=\"media-embed\" contenteditable=\"false\"><audio controls src=\"$webmAudioUrl\"></audio></span>"))
        assertFalse(outHtml.contains("image/svg+xml"))
        assertFalse(outHtml.contains("evil.example"))
        assertFalse(outHtml.contains("javascript:"))
        assertFalse(outHtml.contains("data:text/html"))
        assertFalse(outHtml.contains("<script>"))
        assertTrue(outHtml.contains("&lt;script&gt;evil()&lt;/script&gt;"))
        assertTrue(outHtml.contains("Click and Data"))
    }

    @Test
    fun safeLinkValidationMatchesWebSanitizerParity() {
        assertEquals("https://vault.example.com/a?x=1#top", HtmlCodec.parseSafeLinkHref("https://vault.example.com/a?x=1#top"))
        assertEquals("http://localhost:8080/test", HtmlCodec.parseSafeLinkHref("HTTP://localhost:8080/test"))
        assertEquals("https://[::1]:8443/ok", HtmlCodec.parseSafeLinkHref("https://[::1]:8443/ok"))
        assertEquals("mailto:support@example.com", HtmlCodec.parseSafeLinkHref("mailto:support@example.com"))
        assertEquals("tel:+1-555-0199", HtmlCodec.parseSafeLinkHref("tel:+1-555-0199"))

        assertNull(HtmlCodec.parseSafeLinkHref(null))
        assertNull(HtmlCodec.parseSafeLinkHref(""))
        assertNull(HtmlCodec.parseSafeLinkHref("   "))
        assertNull(HtmlCodec.parseSafeLinkHref("javascript:alert(1)"))
        assertNull(HtmlCodec.parseSafeLinkHref("  JaVaScRiPt:void(0)"))
        assertNull(HtmlCodec.parseSafeLinkHref("java\u0000script:alert(1)"))
        assertNull(HtmlCodec.parseSafeLinkHref("data:text/html,<script>alert(1)</script>"))
        assertNull(HtmlCodec.parseSafeLinkHref("vbscript:msgbox(1)"))
        assertNull(HtmlCodec.parseSafeLinkHref("file:///etc/passwd"))
        assertNull(HtmlCodec.parseSafeLinkHref("https://"))
        assertNull(HtmlCodec.parseSafeLinkHref("https:///no-host"))
        assertNull(HtmlCodec.parseSafeLinkHref("mailto:not-an-email"))
        assertNull(HtmlCodec.parseSafeLinkHref("tel:no-digits"))
        assertNull(HtmlCodec.parseSafeLinkHref("https://evil.com\" onclick=\"alert(1)"))

        // Balanced parentheses in URLs & bare URL link normalization.
        val html = "<div><a href=\"https://en.wikipedia.org/wiki/AES_(cipher)\">AES Wiki</a> and <a href=\"https://plain.example.com\">https://plain.example.com</a></div>"
        val draft = FreeFlowingTextCodec.documentToFreeFlowingText(HtmlCodec.parseHtml(html))
        assertEquals("[AES Wiki](https://en.wikipedia.org/wiki/AES_(cipher)) and https://plain.example.com", draft.text)

        val rebuiltHtml = HtmlCodec.toCanonicalHtml(FreeFlowingTextCodec.freeFlowingTextToDocument(draft.text))
        assertTrue(rebuiltHtml.contains("<a href=\"https://en.wikipedia.org/wiki/AES_(cipher)\" rel=\"noopener noreferrer\">AES Wiki</a>"))
        assertTrue(rebuiltHtml.contains("https://plain.example.com"))
    }

    @Test
    fun applyInlineWrapCoversWrapToggleEmptyCursorAndInvalidBounds() {
        // Wrap non-empty selection and keep inner text selected.
        val wrapped = FreeFlowingTextCodec.applyInlineWrap(
            text = "hello world",
            selectionStart = 6,
            selectionEnd = 11,
            prefix = "**",
            placeholder = "bold",
        )
        assertEquals("hello **world**", wrapped.text)
        assertEquals(8, wrapped.selectionStart)
        assertEquals(13, wrapped.selectionEnd)

        // Calling again with inner selection toggles OFF cleanly!
        val unwrappedOuter = FreeFlowingTextCodec.applyInlineWrap(
            text = wrapped.text,
            selectionStart = wrapped.selectionStart,
            selectionEnd = wrapped.selectionEnd,
            prefix = "**",
            placeholder = "bold",
        )
        assertEquals("hello world", unwrappedOuter.text)
        assertEquals(6, unwrappedOuter.selectionStart)
        assertEquals(11, unwrappedOuter.selectionEnd)

        // Calling with markers INCLUDED in selection also toggles OFF cleanly!
        val unwrappedInner = FreeFlowingTextCodec.applyInlineWrap(
            text = "hello **world**",
            selectionStart = 6,
            selectionEnd = 15,
            prefix = "**",
            placeholder = "bold",
        )
        assertEquals("hello world", unwrappedInner.text)
        assertEquals(6, unwrappedInner.selectionStart)
        assertEquals(11, unwrappedInner.selectionEnd)

        // Collapsed cursor inserts placeholder with selection inside markers.
        val inserted = FreeFlowingTextCodec.applyInlineWrap(
            text = "PIN: ",
            selectionStart = 5,
            selectionEnd = 5,
            prefix = "||",
            placeholder = "secret",
        )
        assertEquals("PIN: ||secret||", inserted.text)
        assertEquals(7, inserted.selectionStart)
        assertEquals(13, inserted.selectionEnd)

        // Collapsed cursor directly between empty markers removes the empty wrapper.
        val collapsedUnwrap = FreeFlowingTextCodec.applyInlineWrap(
            text = "PIN: ||||",
            selectionStart = 7,
            selectionEnd = 7,
            prefix = "||",
            placeholder = "secret",
        )
        assertEquals("PIN: ", collapsedUnwrap.text)
        assertEquals(5, collapsedUnwrap.selectionStart)
        assertEquals(5, collapsedUnwrap.selectionEnd)

        // Asymmetric prefix/suffix & reversed / out-of-bounds indices.
        val reversed = FreeFlowingTextCodec.applyInlineWrap(
            text = "abc",
            selectionStart = 99,
            selectionEnd = -10,
            prefix = "[",
            suffix = "]",
            placeholder = "item",
        )
        assertEquals("[abc]", reversed.text)
        assertEquals(1, reversed.selectionStart)
        assertEquals(4, reversed.selectionEnd)
    }

    @Test
    fun toggleLinePrefixCoversSingleLineMultiLineSwappingAndReversibility() {
        // Single-line collapsed cursor toggle ON then OFF.
        val singleOn = FreeFlowingTextCodec.toggleLinePrefix("alpha", 3, 3, "• ")
        assertEquals("• alpha", singleOn.text)
        assertEquals(5, singleOn.selectionStart)
        assertEquals(5, singleOn.selectionEnd)

        val singleOff = FreeFlowingTextCodec.toggleLinePrefix(singleOn.text, singleOn.selectionStart, singleOn.selectionEnd, "• ")
        assertEquals("alpha", singleOff.text)
        assertEquals(3, singleOff.selectionStart)
        assertEquals(3, singleOff.selectionEnd)

        // Empty document single-line toggle ON then OFF.
        val emptyOn = FreeFlowingTextCodec.toggleLinePrefix("", 0, 0, "[ ] ")
        assertEquals("[ ] ", emptyOn.text)
        assertEquals(4, emptyOn.selectionStart)
        val emptyOff = FreeFlowingTextCodec.toggleLinePrefix(emptyOn.text, emptyOn.selectionStart, emptyOn.selectionEnd, "[ ] ")
        assertEquals("", emptyOff.text)
        assertEquals(0, emptyOff.selectionStart)

        // Multi-line selection (with blank line preserved) toggle ON then OFF.
        val multi = "one\n\ntwo\nthree"
        val multiOn = FreeFlowingTextCodec.toggleLinePrefix(multi, 0, multi.length, "• ")
        assertEquals("• one\n\n• two\n• three", multiOn.text)

        val multiOff = FreeFlowingTextCodec.toggleLinePrefix(multiOn.text, multiOn.selectionStart, multiOn.selectionEnd, "• ")
        assertEquals(multi, multiOff.text)
        assertEquals(0, multiOff.selectionStart)
        assertEquals(multi.length, multiOff.selectionEnd)

        // Swapping bullet -> checklist -> heading replaces block prefix cleanly (no stacking!).
        val toCheck = FreeFlowingTextCodec.toggleLinePrefix("• Task", 4, 4, "[ ] ")
        assertEquals("[ ] Task", toCheck.text)
        val toHeading = FreeFlowingTextCodec.toggleLinePrefix(toCheck.text, toCheck.selectionStart, toCheck.selectionEnd, "### ")
        assertEquals("### Task", toHeading.text)

        // Toggling checklist on checked `[x] Done` removes `[x] ` cleanly.
        val unchecked = FreeFlowingTextCodec.toggleLinePrefix("[x] Done", 6, 6, "[ ] ")
        assertEquals("Done", unchecked.text)
        assertEquals(2, unchecked.selectionStart)

        // Trailing newline in selection must NOT toggle the following line.
        val trailingNl = FreeFlowingTextCodec.toggleLinePrefix("first\nsecond", 0, 6, "• ")
        assertEquals("• first\nsecond", trailingNl.text)

        // Reversed and out-of-bounds indices remain safe.
        val reversed = FreeFlowingTextCodec.toggleLinePrefix("line1\nline2", 50, -5, "[ ] ")
        assertEquals("[ ] line1\n[ ] line2", reversed.text)
    }

    @Test
    fun insertAtCursorAndExtractSelectedTextEdgeCases() {
        // Insert at mid-text cursor.
        val mid = FreeFlowingTextCodec.insertAtCursor("Date:  done", 6, 6, "2026-12-29")
        assertEquals("Date: 2026-12-29 done", mid.text)
        assertEquals(16, mid.selectionStart)
        assertEquals(16, mid.selectionEnd)

        // Replace selection (including reversed bounds).
        val replaced = FreeFlowingTextCodec.insertAtCursor("Password: old_pass", 18, 10, "N3w!P@ss")
        assertEquals("Password: N3w!P@ss", replaced.text)
        assertEquals(18, replaced.selectionStart)
        assertEquals(18, replaced.selectionEnd)

        // Out-of-bounds clamping.
        val clamped = FreeFlowingTextCodec.insertAtCursor("hi", -10, 999, "replaced")
        assertEquals("replaced", clamped.text)
        assertEquals(8, clamped.selectionStart)

        // extractSelectedText: valid selection, reversed selection, multiline, collapsed, whitespace-only.
        assertEquals("secret block", FreeFlowingTextCodec.extractSelectedText("top\n  secret block  \nend", 4, 20))
        assertEquals("line1\nline2", FreeFlowingTextCodec.extractSelectedText("a\nline1\nline2\nb", 13, 2))
        assertNull(FreeFlowingTextCodec.extractSelectedText("hello", 2, 2))
        assertNull(FreeFlowingTextCodec.extractSelectedText("hello   \n\t  world", 5, 12))
        assertNull(FreeFlowingTextCodec.extractSelectedText("", -5, 5))
    }

    @Test
    fun emptyNoteAndMediaOnlyNoteEdgeCases() {
        // Empty note produces zero blocks (no phantom empty div).
        val emptyDraft = FreeFlowingTextCodec.documentToFreeFlowingText(NoteDocument(emptyList()))
        assertEquals("", emptyDraft.text)
        assertTrue(emptyDraft.embeds.isEmpty())
        val emptyDoc = FreeFlowingTextCodec.freeFlowingTextToDocument("", emptyList())
        assertTrue(emptyDoc.blocks.isEmpty())
        assertEquals("", HtmlCodec.toCanonicalHtml(emptyDoc))

        // Media-only note produces no phantom empty text paragraph.
        val img = EmbeddedMediaItem(
            id = "img-only",
            kind = EmbeddedMediaKind.IMAGE,
            dataUrl = "data:image/png;base64,AAAA",
            alt = "scan",
        )
        val mediaOnlyDoc = FreeFlowingTextCodec.freeFlowingTextToDocument("", listOf(img))
        assertEquals(1, mediaOnlyDoc.blocks.size)
        val block = mediaOnlyDoc.blocks.first() as? NoteBlock.ImageEmbedBlock
        assertNotNull(block)
        assertEquals("data:image/png;base64,AAAA", block!!.dataUrl)
        assertEquals("scan", block.alt)
    }
}
