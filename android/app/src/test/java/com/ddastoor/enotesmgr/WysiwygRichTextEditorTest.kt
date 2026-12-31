package com.ddastoor.enotesmgr

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.style.TextDecoration
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaKind
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.InlineFormat
import com.ddastoor.enotesmgr.core.richtext.LineBlockKind
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.RichSpan
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanCodec
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanDocument
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.ui.main.WysiwygPalette
import com.ddastoor.enotesmgr.ui.main.WysiwygVisualTransformation
import com.ddastoor.enotesmgr.ui.main.lineIndexAndColumnAtOffset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class WysiwygRichTextEditorTest {

    private val testPalette = WysiwygPalette(
        primary = Color(0xFF4F46E5),
        onSurface = Color(0xFF1C1B1F),
        outline = Color(0xFFD9D4E6),
        monoBackground = Color(0xFFECE7F8),
        secretBackground = Color(0xFFFEF3C7),
        secretText = Color(0xFF78350F),
        findHighlightBackground = Color(0x59D97706),
        checkedTextColor = Color(0xFF5F5B6B),
        baseFontSizeSp = 16f,
    )

    // ---- 1. Templates & Lossless Web HTML Parity ----------------------------

    @Test
    fun allBuiltInAndExtendedTemplatesInsertCleanlyWithZeroRawMarkdownAndExactRoundTrip() {
        assertEquals(5, NoteTemplates.ALL.size)
        assertEquals(4, NoteTemplates.EXTENDED_PRESETS.size)
        assertEquals(9, NoteTemplates.ALL_PRESETS.size)

        for (template in NoteTemplates.ALL_PRESETS) {
            val res = RichTextSpanCodec.insertHtmlAt(
                doc = RichTextSpanDocument(),
                selStart = 0,
                selEnd = 0,
                html = template.html,
                focusFirstPlaceholder = true,
            )
            val doc = res.document
            assertInvariants(doc)

            // ZERO raw markdown tokens may appear in the WYSIWYG editor buffer!
            assertFalse("Template ${template.id} leaked **", doc.text.contains("**"))
            assertFalse("Template ${template.id} leaked ###", doc.text.contains("###"))
            assertFalse("Template ${template.id} leaked ## ", doc.text.contains("## "))
            assertFalse("Template ${template.id} leaked ||", doc.text.contains("||"))
            assertFalse("Template ${template.id} leaked [ ] ", doc.text.contains("[ ] "))
            assertFalse("Template ${template.id} leaked [x] ", doc.text.contains("[x] "))
            assertFalse("Template ${template.id} leaked stray leading newline", doc.text.startsWith("\n"))

            // Heading line is preserved structurally as Heading(3) without ### characters.
            assertEquals(LineBlockKind.Heading(3), doc.lineKinds.first())

            // Byte-for-byte canonical Web HTML round-trip parity!
            val expectedCanonical = HtmlCodec.toCanonicalHtml(HtmlCodec.parseHtml(template.html))
            val actualHtml = RichTextSpanCodec.spanDocumentToHtml(doc)
            assertEquals("Template ${template.id} HTML round-trip mismatch", expectedCanonical, actualHtml)
        }

        // Deep inspection of the Login / Account template specifically.
        val loginTemplate = NoteTemplates.byId("login")!!
        val loginRes = RichTextSpanCodec.insertHtmlAt(
            doc = RichTextSpanDocument(),
            selStart = 0,
            selEnd = 0,
            html = loginTemplate.html,
            focusFirstPlaceholder = true,
        )
        val loginDoc = loginRes.document
        val lines = loginDoc.text.split('\n')
        assertEquals("Login / Account", lines[0])
        assertEquals("Website: https://", lines[1])
        assertEquals("Username: ", lines[2])
        assertEquals("Password: ••••••••••••", lines[3])
        assertEquals("2FA / Recovery: backup-code", lines[4])
        assertEquals("Notes: ", lines[5])

        // Cursor focuses right at end of "Website: https://" ready for immediate typing.
        val websiteEnd = loginDoc.text.indexOf("Website: https://") + "Website: https://".length
        assertEquals(websiteEnd, loginRes.selectionStart)
        assertEquals(websiteEnd, loginRes.selectionEnd)

        // Verify bold spans cover Website:/Username:/Password:/2FA / Recovery:/Notes:.
        for (label in listOf("Website:", "Username:", "Password:", "2FA / Recovery:", "Notes:")) {
            val idx = loginDoc.text.indexOf(label)
            assertTrue("Missing label $label", idx >= 0)
            val fmt = RichTextSpanCodec.querySelectionFormat(loginDoc, idx, idx + label.length)
            assertTrue("Expected bold on $label", fmt.bold)
            assertFalse("Unexpected secret on $label", fmt.isMasked)
        }

        // Verify secret spans cover password placeholder and backup-code.
        val pwIdx = loginDoc.text.indexOf("••••••••••••")
        assertTrue(pwIdx >= 0)
        val pwFmt = RichTextSpanCodec.querySelectionFormat(loginDoc, pwIdx, pwIdx + 12)
        assertTrue(pwFmt.secret)
        assertTrue(pwFmt.isMasked)

        val backupIdx = loginDoc.text.indexOf("backup-code")
        assertTrue(backupIdx >= 0)
        assertTrue(RichTextSpanCodec.querySelectionFormat(loginDoc, backupIdx, backupIdx + "backup-code".length).secret)

        // Round-trip HTML matches canonical Web tags.
        val loginHtml = RichTextSpanCodec.spanDocumentToHtml(loginDoc)
        assertTrue(loginHtml.contains("<h3>Login / Account</h3>"))
        assertTrue(loginHtml.contains("<b>Website:</b> https://"))
        assertTrue(loginHtml.contains("<b>Password:</b> <span class=\"secret-mask\">••••••••••••</span>"))
        assertTrue(loginHtml.contains("<b>2FA / Recovery:</b> <span class=\"secret-mask\">backup-code</span>"))

        // Single-field secret snippet selects the placeholder directly when focusFirstPlaceholder = true.
        val secretSnippetRes = RichTextSpanCodec.insertHtmlAt(
            doc = RichTextSpanDocument(),
            selStart = 0,
            selEnd = 0,
            html = "<div><strong>Password:</strong> <span class=\"secret-mask\">••••••••••••</span></div>",
            focusFirstPlaceholder = true,
        )
        assertEquals(
            "••••••••••••",
            secretSnippetRes.document.text.substring(secretSnippetRes.selectionStart, secretSnippetRes.selectionEnd),
        )

        // Splicing Login Template into an existing non-blank note adds clean newline boundaries.
        val existingDoc = RichTextSpanCodec.htmlToSpanDocument("<div>My header note</div>")
        val spliced = RichTextSpanCodec.insertHtmlAt(
            doc = existingDoc,
            selStart = existingDoc.text.length,
            selEnd = existingDoc.text.length,
            html = loginTemplate.html,
            focusFirstPlaceholder = true,
        )
        assertInvariants(spliced.document)
        assertTrue(spliced.document.text.startsWith("My header note\nLogin / Account\nWebsite: https://"))
        assertEquals(LineBlockKind.Paragraph, spliced.document.lineKinds[0])
        assertEquals(LineBlockKind.Heading(3), spliced.document.lineKinds[1])
        val splicedWebsiteEnd = spliced.document.text.indexOf("Website: https://") + "Website: https://".length
        assertEquals(splicedWebsiteEnd, spliced.selectionStart)
        assertEquals(splicedWebsiteEnd, spliced.selectionEnd)
    }

    // ---- 2. Replacing Masked Password Placeholder (Select-Type & Backspace-Latch) ----

    @Test
    fun replacingPasswordPlaceholderViaSelectionOrBackspaceLatchPreservesSecretMask() {
        val loginTemplate = NoteTemplates.byId("login")!!
        val baseDoc = RichTextSpanCodec.htmlToSpanDocument(loginTemplate.html)
        val pwStart = baseDoc.text.indexOf("••••••••••••")
        val pwEnd = pwStart + 12

        // Method A: Select "••••••••••••" and type/paste a replacement password.
        val replacedText = baseDoc.text.substring(0, pwStart) + "N3w*P@ss_99!" + baseDoc.text.substring(pwEnd)
        val afterReplace = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = baseDoc,
            oldSelectionStart = pwStart,
            oldSelectionEnd = pwEnd,
            newText = replacedText,
            newSelectionStart = pwStart + "N3w*P@ss_99!".length,
            newSelectionEnd = pwStart + "N3w*P@ss_99!".length,
        )
        assertInvariants(afterReplace.document)
        val newPwFmt = RichTextSpanCodec.querySelectionFormat(
            afterReplace.document,
            pwStart,
            pwStart + "N3w*P@ss_99!".length,
        )
        assertTrue("Select-and-replace must preserve secret=true", newPwFmt.secret)
        assertTrue(
            RichTextSpanCodec.spanDocumentToHtml(afterReplace.document)
                .contains("<span class=\"secret-mask\">N3w*P@ss_99!</span>"),
        )

        // Method B: Backspace all 12 bullets one by one until span empties -> latched nextTypingFormat!
        var curDoc = baseDoc
        var curPos = pwEnd
        var latched: InlineFormat? = null
        repeat(12) { step ->
            val nextText = curDoc.text.substring(0, curPos - 1) + curDoc.text.substring(curPos)
            val res = RichTextSpanCodec.applyPlainTextChange(
                oldDoc = curDoc,
                oldSelectionStart = curPos,
                oldSelectionEnd = curPos,
                newText = nextText,
                newSelectionStart = curPos - 1,
                newSelectionEnd = curPos - 1,
                activeTypingFormat = latched,
            )
            curDoc = res.document
            curPos = res.selectionStart
            latched = res.nextTypingFormat
            if (step < 11) {
                assertNull("Should not latch before span is completely emptied (step $step)", latched)
            }
        }
        assertEquals(pwStart, curPos)
        assertNotNull("Emptying secret span must latch secret typing format", latched)
        assertTrue(latched!!.secret)
        assertNull(latched!!.linkHref)

        // Now type "S" then "e" then "c" — first uses latched format, subsequent inherit from "S".
        for (ch in "Sec") {
            val nextText = curDoc.text.substring(0, curPos) + ch + curDoc.text.substring(curPos)
            val res = RichTextSpanCodec.applyPlainTextChange(
                oldDoc = curDoc,
                oldSelectionStart = curPos,
                oldSelectionEnd = curPos,
                newText = nextText,
                newSelectionStart = curPos + 1,
                newSelectionEnd = curPos + 1,
                activeTypingFormat = latched,
            )
            curDoc = res.document
            curPos = res.selectionStart
            latched = res.nextTypingFormat
        }
        assertInvariants(curDoc)
        val typedFmt = RichTextSpanCodec.querySelectionFormat(curDoc, pwStart, pwStart + 3)
        assertTrue("Typing after latched backspace must stay masked", typedFmt.secret)
        assertTrue(
            RichTextSpanCodec.spanDocumentToHtml(curDoc).contains("<span class=\"secret-mask\">Sec</span>"),
        )

        // Method C: Select entire "••••••••••••" and hit Backspace once -> also latches secret=true!
        val afterBulkDelete = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = baseDoc,
            oldSelectionStart = pwStart,
            oldSelectionEnd = pwEnd,
            newText = baseDoc.text.substring(0, pwStart) + baseDoc.text.substring(pwEnd),
            newSelectionStart = pwStart,
            newSelectionEnd = pwStart,
        )
        assertNotNull(afterBulkDelete.nextTypingFormat)
        assertTrue(afterBulkDelete.nextTypingFormat!!.secret)
    }

    // ---- 3. Literal Special Password Characters Never Parse as Markdown -----

    @Test
    fun passwordsWithMarkdownMetacharactersStay100PercentLiteralThroughHtmlRoundTrip() {
        val unmaskedLiteral = "P@ss*w_o**rd__`code`#tag|pipe[1](https://x.com)###not-heading"
        val plainRes = RichTextSpanCodec.insertPlainTextAt(
            doc = RichTextSpanDocument(),
            selStart = 0,
            selEnd = 0,
            text = unmaskedLiteral,
        )
        assertTrue("Unmasked literal must produce zero spans", plainRes.document.spans.isEmpty())
        assertEquals(LineBlockKind.Paragraph, plainRes.document.lineKinds[0])
        val plainHtml = RichTextSpanCodec.spanDocumentToHtml(plainRes.document)
        assertFalse(plainHtml.contains("<b>"))
        assertFalse(plainHtml.contains("<i>"))
        assertFalse(plainHtml.contains("<u>"))
        assertFalse(plainHtml.contains("<code"))
        assertFalse(plainHtml.contains("<h3"))
        assertFalse(plainHtml.contains("<a "))
        val reparsedPlain = RichTextSpanCodec.htmlToSpanDocument(plainHtml)
        assertEquals(unmaskedLiteral, reparsedPlain.text)
        assertTrue(reparsedPlain.spans.isEmpty())

        // Masked password containing *, _, `, #, |, ||, [, ] stays 100% literal inside .secret-mask!
        val maskedLiteral = "S*c_r`e#t||[p@ss]**1__"
        val maskedRes = RichTextSpanCodec.insertPlainTextAt(
            doc = RichTextSpanDocument(),
            selStart = 0,
            selEnd = 0,
            text = maskedLiteral,
            activeTypingFormat = InlineFormat(secret = true),
        )
        val maskedHtml = RichTextSpanCodec.spanDocumentToHtml(maskedRes.document)
        assertEquals("<div><span class=\"secret-mask\">$maskedLiteral</span></div>", maskedHtml)
        val reparsedMasked = RichTextSpanCodec.htmlToSpanDocument(maskedHtml)
        assertEquals(maskedLiteral, reparsedMasked.text)
        assertEquals(1, reparsedMasked.spans.size)
        assertTrue(reparsedMasked.spans[0].format.secret)

        // Existing pipeSecret edited to include "||" upgrades safely to <span class="secret-mask">.
        val pipeDoc = RichTextSpanCodec.htmlToSpanDocument("<div>||oldpass||</div>")
        assertTrue(pipeDoc.spans[0].format.pipeSecret)
        val editedPipe = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = pipeDoc,
            oldSelectionStart = 3,
            oldSelectionEnd = 3,
            newText = "old||pass",
            newSelectionStart = 5,
            newSelectionEnd = 5,
        )
        val pipeHtml = RichTextSpanCodec.spanDocumentToHtml(editedPipe.document)
        assertEquals("<div><span class=\"secret-mask\">old||pass</span></div>", pipeHtml)
        assertEquals("old||pass", RichTextSpanCodec.htmlToSpanDocument(pipeHtml).text)
    }

    // ---- 4. Cursor-Aware Diff, Emoji Surrogate Pairs & Link Right-Edge ------

    @Test
    fun cursorAwareDiffDistinguishesAmbiguousRepeatedCharacters() {
        // "aa" where index 0 is Bold and index 1 is Italic.
        val doc = RichTextSpanCodec.normalize(
            text = "aa",
            rawSpans = listOf(
                RichSpan(0, 1, InlineFormat(bold = true)),
                RichSpan(1, 2, InlineFormat(italic = true)),
            ),
            rawLineKinds = listOf(LineBlockKind.Paragraph),
        )

        // Insert 'a' at cursor 0 -> becomes plain at index 0; Bold shifts to [1,2), Italic to [2,3).
        val insertAt0 = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 0,
            oldSelectionEnd = 0,
            newText = "aaa",
            newSelectionStart = 1,
            newSelectionEnd = 1,
        )
        assertInvariants(insertAt0.document)
        assertEquals(
            listOf(
                RichSpan(1, 2, InlineFormat(bold = true)),
                RichSpan(2, 3, InlineFormat(italic = true)),
            ),
            insertAt0.document.spans,
        )

        // Insert 'a' at cursor 2 -> inherits Italic from index 1 -> Bold [0,1), Italic [1,3).
        val insertAt2 = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "aaa",
            newSelectionStart = 3,
            newSelectionEnd = 3,
        )
        assertInvariants(insertAt2.document)
        assertEquals(
            listOf(
                RichSpan(0, 1, InlineFormat(bold = true)),
                RichSpan(1, 3, InlineFormat(italic = true)),
            ),
            insertAt2.document.spans,
        )

        // Backspace at cursor 1 deletes index 0 (Bold), leaving index 0 as Italic.
        val backspaceAt1 = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 1,
            oldSelectionEnd = 1,
            newText = "a",
            newSelectionStart = 0,
            newSelectionEnd = 0,
        )
        assertEquals(listOf(RichSpan(0, 1, InlineFormat(italic = true))), backspaceAt1.document.spans)

        // Backspace at cursor 2 deletes index 1 (Italic), leaving index 0 as Bold.
        val backspaceAt2 = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "a",
            newSelectionStart = 1,
            newSelectionEnd = 1,
        )
        assertEquals(listOf(RichSpan(0, 1, InlineFormat(bold = true))), backspaceAt2.document.spans)
    }

    @Test
    fun emojiSurrogatePairsAndZwjSequencesNeverSplitSpans() {
        val lock = "\uD83D\uDD10" // 🔐 (2 UTF-16 code units)
        val family = "\uD83D\uDC68\u200D\uD83D\uDC69\u200D\uD83D\uDC67\u200D\uD83D\uDC66" // 👨‍👩‍👧‍👦
        val grin = "\uD83D\uDE00" // 😀 (\uD83D\uDE00)
        val beam = "\uD83D\uDE01" // 😁 (\uD83D\uDE01 — shares high surrogate \uD83D!)

        // Replacing 😀 with 😁 shares high surrogate \uD83D: boundary guard must keep full surrogate pair intact!
        val emojiDoc = RichTextSpanCodec.normalize(
            text = "Key $grin $lock $family",
            rawSpans = listOf(
                RichSpan(4, 6, InlineFormat(bold = true)),
                RichSpan(7, 9, InlineFormat(secret = true)),
                RichSpan(10, 10 + family.length, InlineFormat(italic = true)),
            ),
            rawLineKinds = listOf(LineBlockKind.Paragraph),
        )
        assertInvariants(emojiDoc)

        val swapped = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = emojiDoc,
            oldSelectionStart = 4,
            oldSelectionEnd = 6,
            newText = "Key $beam $lock $family",
            newSelectionStart = 6,
            newSelectionEnd = 6,
        )
        assertInvariants(swapped.document)
        assertEquals(RichSpan(4, 6, InlineFormat(bold = true)), swapped.document.spans[0])
        assertEquals(RichSpan(7, 9, InlineFormat(secret = true)), swapped.document.spans[1])
        assertEquals(RichSpan(10, 10 + family.length, InlineFormat(italic = true)), swapped.document.spans[2])

        // Even a malformed unnormalized span splitting a surrogate pair is safely snapped by normalize().
        val snapped = RichTextSpanCodec.normalize(
            text = lock,
            rawSpans = listOf(RichSpan(0, 1, InlineFormat(bold = true))),
            rawLineKinds = listOf(LineBlockKind.Paragraph),
        )
        assertEquals(listOf(RichSpan(0, 2, InlineFormat(bold = true))), snapped.spans)
    }

    @Test
    fun linkRightEdgeDoesNotExtendHrefWhileMidLinkEditPreservesHref() {
        val doc = RichTextSpanCodec.htmlToSpanDocument(
            "<div><a href=\"https://bank.example.com\">Bank Portal</a></div>",
        )
        assertEquals("Bank Portal", doc.text)
        assertEquals(1, doc.spans.size)
        assertEquals("https://bank.example.com", doc.spans[0].format.linkHref)

        // Typing " login" at the right edge (offset 11) must NOT extend the hyperlink.
        val afterRightEdge = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 11,
            oldSelectionEnd = 11,
            newText = "Bank Portal login",
            newSelectionStart = 17,
            newSelectionEnd = 17,
        )
        assertInvariants(afterRightEdge.document)
        assertEquals(1, afterRightEdge.document.spans.size)
        assertEquals(0, afterRightEdge.document.spans[0].start)
        assertEquals(11, afterRightEdge.document.spans[0].end)
        assertEquals(
            "<div><a href=\"https://bank.example.com\" rel=\"noopener noreferrer\">Bank Portal</a> login</div>",
            RichTextSpanCodec.spanDocumentToHtml(afterRightEdge.document),
        )

        // Typing " Web" strictly INSIDE "Bank Portal" (offset 4) DOES keep the link intact.
        val afterMidEdit = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = doc,
            oldSelectionStart = 4,
            oldSelectionEnd = 4,
            newText = "Bank Web Portal",
            newSelectionStart = 8,
            newSelectionEnd = 8,
        )
        assertInvariants(afterMidEdit.document)
        assertEquals(1, afterMidEdit.document.spans.size)
        assertEquals(0, afterMidEdit.document.spans[0].start)
        assertEquals(15, afterMidEdit.document.spans[0].end)
        assertEquals("https://bank.example.com", afterMidEdit.document.spans[0].format.linkHref)
    }

    // ---- 5. Toolbar Formatting & Block Operations ---------------------------

    @Test
    fun toolbarInlineTogglesCoverCollapsedRangedMixedAndSecretClearingLink() {
        val base = RichTextSpanCodec.htmlToSpanDocument("<div>Hello world</div>")

        // Ranged bold toggle ON then OFF.
        val boldOn = RichTextSpanCodec.toggleBold(base, 6, 11)
        assertEquals(listOf(RichSpan(6, 11, InlineFormat(bold = true))), boldOn.document.spans)
        val boldOff = RichTextSpanCodec.toggleBold(boldOn.document, 6, 11)
        assertTrue(boldOff.document.spans.isEmpty())

        // Mixed selection (plain "Hello " + bold "world"): toggling Bold unifies ALL to Bold!
        val unifiedBold = RichTextSpanCodec.toggleBold(boldOn.document, 0, 11)
        assertEquals(listOf(RichSpan(0, 11, InlineFormat(bold = true))), unifiedBold.document.spans)

        // Stack Italic + Underline + Mono on a subrange cleanly.
        val withItalic = RichTextSpanCodec.toggleItalic(unifiedBold.document, 6, 11).document
        val withUnderline = RichTextSpanCodec.toggleUnderline(withItalic, 6, 11).document
        val withMono = RichTextSpanCodec.toggleMono(withUnderline, 6, 11).document
        val subFmt = RichTextSpanCodec.querySelectionFormat(withMono, 6, 11)
        assertTrue(subFmt.bold && subFmt.italic && subFmt.underline && subFmt.mono)

        // Masking a link clears linkHref cleanly (invariant: secret cannot be a clickable link).
        val linkDoc = RichTextSpanCodec.htmlToSpanDocument("<div><a href=\"https://example.com\">secret-url</a></div>")
        val maskedLink = RichTextSpanCodec.toggleSecretMask(linkDoc, 0, linkDoc.text.length).document
        assertEquals(1, maskedLink.spans.size)
        assertTrue(maskedLink.spans[0].format.secret)
        assertNull(maskedLink.spans[0].format.linkHref)

        // Collapsed cursor toggles nextTypingFormat ON -> typing applies format -> toggling OFF returns PLAIN.
        val collapsedToggle = RichTextSpanCodec.toggleBold(base, 5, 5, activeTypingFormat = null)
        assertEquals(InlineFormat(bold = true), collapsedToggle.nextTypingFormat)
        val typedBold = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = collapsedToggle.document,
            oldSelectionStart = 5,
            oldSelectionEnd = 5,
            newText = "Hello! world",
            newSelectionStart = 6,
            newSelectionEnd = 6,
            activeTypingFormat = collapsedToggle.nextTypingFormat,
        )
        assertEquals(listOf(RichSpan(5, 6, InlineFormat(bold = true))), typedBold.document.spans)

        val collapsedOff = RichTextSpanCodec.toggleBold(typedBold.document, 6, 6, activeTypingFormat = null)
        assertEquals(InlineFormat.PLAIN, collapsedOff.nextTypingFormat)
        val typedPlain = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = collapsedOff.document,
            oldSelectionStart = 6,
            oldSelectionEnd = 6,
            newText = "Hello!? world",
            newSelectionStart = 7,
            newSelectionEnd = 7,
            activeTypingFormat = collapsedOff.nextTypingFormat,
        )
        assertEquals(listOf(RichSpan(5, 6, InlineFormat(bold = true))), typedPlain.document.spans)
    }

    @Test
    fun headingCycleBulletChecklistAndDividerOperationsPreserveSpans() {
        // Heading cycle: Normal -> H1 -> H2 -> H3 -> Normal.
        val boldBullet = RichTextSpanCodec.htmlToSpanDocument("<ul><li><b>Alpha</b></li></ul>")
        assertEquals("• Alpha", boldBullet.text)
        assertEquals(listOf(RichSpan(2, 7, InlineFormat(bold = true))), boldBullet.spans)

        // Promoting bullet line to H1 strips "• " prefix and keeps Bold span on "Alpha"!
        val h1 = RichTextSpanCodec.cycleHeading(boldBullet, 4, 4)
        assertEquals("Alpha", h1.document.text)
        assertEquals(LineBlockKind.Heading(1), h1.document.lineKinds[0])
        assertEquals(listOf(RichSpan(0, 5, InlineFormat(bold = true))), h1.document.spans)
        assertEquals(2, h1.selectionStart)

        val h2 = RichTextSpanCodec.cycleHeading(h1.document, h1.selectionStart, h1.selectionEnd)
        assertEquals(LineBlockKind.Heading(2), h2.document.lineKinds[0])
        assertEquals(2, RichTextSpanCodec.queryLineBlockInfo(h2.document, 0, 0).headingLevel)

        val h3 = RichTextSpanCodec.cycleHeading(h2.document, h2.selectionStart, h2.selectionEnd)
        assertEquals(LineBlockKind.Heading(3), h3.document.lineKinds[0])

        val backToNormal = RichTextSpanCodec.cycleHeading(h3.document, h3.selectionStart, h3.selectionEnd)
        assertEquals(LineBlockKind.Paragraph, backToNormal.document.lineKinds[0])
        assertEquals(0, RichTextSpanCodec.queryLineBlockInfo(backToNormal.document, 0, 0).headingLevel)

        // Multi-line bullet toggle ON -> swap to checklist -> toggle OFF, preserving inline spans & blank line.
        val multi = RichTextSpanCodec.htmlToSpanDocument("<div><b>One</b></div><div></div><div><i>Two</i></div>")
        val bulletsOn = RichTextSpanCodec.toggleBulletList(multi, 0, multi.text.length)
        assertEquals("• One\n\n• Two", bulletsOn.document.text)
        assertTrue(RichTextSpanCodec.queryLineBlockInfo(bulletsOn.document, 0, bulletsOn.document.text.length).isAllBullets)
        assertEquals(InlineFormat(bold = true), RichTextSpanCodec.querySelectionFormat(bulletsOn.document, 2, 5))
        assertEquals(InlineFormat(italic = true), RichTextSpanCodec.querySelectionFormat(bulletsOn.document, 9, 12))

        val swappedToChecklist = RichTextSpanCodec.toggleChecklist(
            bulletsOn.document,
            bulletsOn.selectionStart,
            bulletsOn.selectionEnd,
        )
        assertEquals("☐ One\n\n☐ Two", swappedToChecklist.document.text)
        assertTrue(
            RichTextSpanCodec.queryLineBlockInfo(swappedToChecklist.document, 0, swappedToChecklist.document.text.length).isAllChecklists,
        )
        assertEquals(InlineFormat(bold = true), RichTextSpanCodec.querySelectionFormat(swappedToChecklist.document, 2, 5))
        assertEquals(InlineFormat(italic = true), RichTextSpanCodec.querySelectionFormat(swappedToChecklist.document, 9, 12))

        val checklistOff = RichTextSpanCodec.toggleChecklist(
            swappedToChecklist.document,
            swappedToChecklist.selectionStart,
            swappedToChecklist.selectionEnd,
        )
        assertEquals("One\n\nTwo", checklistOff.document.text)
        assertEquals(InlineFormat(bold = true), RichTextSpanCodec.querySelectionFormat(checklistOff.document, 0, 3))
        assertEquals(InlineFormat(italic = true), RichTextSpanCodec.querySelectionFormat(checklistOff.document, 5, 8))

        // Insert Divider at end of note & verify HTML <hr> output and LineBlockInfo.
        val withDivider = RichTextSpanCodec.insertDividerAt(checklistOff.document, 3, 3)
        assertInvariants(withDivider.document)
        assertEquals(LineBlockKind.Divider, withDivider.document.lineKinds[1])
        assertTrue(RichTextSpanCodec.queryLineBlockInfo(withDivider.document, 4, 4).isOnDivider)
        assertTrue(RichTextSpanCodec.spanDocumentToHtml(withDivider.document).contains("<hr>"))
    }

    // ---- 6. Smart Enter, Smart Backspace & Strict IME Composition Guard -----

    @Test
    fun smartEnterAndSmartBackspaceHandleHeadingsListsChecklistsAndDividers() {
        // 1. Enter at end of Heading starts next line as Paragraph + PLAIN.
        val hDoc = RichTextSpanCodec.htmlToSpanDocument("<h2><b>Section</b></h2>")
        val enterEndH = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = hDoc,
            oldSelectionStart = 7,
            oldSelectionEnd = 7,
            newText = "Section\n",
            newSelectionStart = 8,
            newSelectionEnd = 8,
        )
        assertEquals(listOf(LineBlockKind.Heading(2), LineBlockKind.Paragraph), enterEndH.document.lineKinds)
        assertEquals(InlineFormat.PLAIN, enterEndH.nextTypingFormat)

        // 2. Enter at lineStart of Heading inserts blank Paragraph ABOVE the heading.
        val enterStartH = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = hDoc,
            oldSelectionStart = 0,
            oldSelectionEnd = 0,
            newText = "\nSection",
            newSelectionStart = 1,
            newSelectionEnd = 1,
        )
        assertEquals(listOf(LineBlockKind.Paragraph, LineBlockKind.Heading(2)), enterStartH.document.lineKinds)
        assertEquals(listOf(RichSpan(1, 8, InlineFormat(bold = true))), enterStartH.document.spans)

        // 3. Enter on non-empty bullet continues "• ".
        val bulletDoc = RichTextSpanCodec.htmlToSpanDocument("<ul><li>Item 1</li></ul>")
        val nextBullet = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = bulletDoc,
            oldSelectionStart = bulletDoc.text.length,
            oldSelectionEnd = bulletDoc.text.length,
            newText = bulletDoc.text + "\n",
            newSelectionStart = bulletDoc.text.length + 1,
            newSelectionEnd = bulletDoc.text.length + 1,
        )
        assertEquals("• Item 1\n• ", nextBullet.document.text)
        assertEquals(nextBullet.document.text.length, nextBullet.selectionStart)

        // 4. Enter on empty "• " removes prefix and exits list!
        val exitBullet = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = nextBullet.document,
            oldSelectionStart = nextBullet.selectionStart,
            oldSelectionEnd = nextBullet.selectionEnd,
            newText = nextBullet.document.text + "\n",
            newSelectionStart = nextBullet.selectionStart + 1,
            newSelectionEnd = nextBullet.selectionEnd + 1,
        )
        assertEquals("• Item 1\n", exitBullet.document.text)
        assertEquals(9, exitBullet.selectionStart)

        // 5. Enter on CHECKED checklist continues UNCHECKED "☐ "!
        val checkedDoc = RichTextSpanCodec.htmlToSpanDocument(
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> Done</div>",
        )
        assertEquals("☑ Done", checkedDoc.text)
        val nextCheck = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = checkedDoc,
            oldSelectionStart = checkedDoc.text.length,
            oldSelectionEnd = checkedDoc.text.length,
            newText = checkedDoc.text + "\n",
            newSelectionStart = checkedDoc.text.length + 1,
            newSelectionEnd = checkedDoc.text.length + 1,
        )
        assertEquals("☑ Done\n☐ ", nextCheck.document.text)
        assertEquals(nextCheck.document.text.length, nextCheck.selectionStart)

        // 6. Backspace on space at lineStart + 1 removes the whole 2-char prefix while preserving spans!
        val monoCheck = RichTextSpanCodec.htmlToSpanDocument(
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-1</code></div>",
        )
        assertEquals("☐ code-1", monoCheck.text)
        val afterBsPrefix = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = monoCheck,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "☐code-1",
            newSelectionStart = 1,
            newSelectionEnd = 1,
        )
        assertEquals("code-1", afterBsPrefix.document.text)
        assertEquals(0, afterBsPrefix.selectionStart)
        assertEquals(listOf(RichSpan(0, 6, InlineFormat(mono = true))), afterBsPrefix.document.spans)

        // 7. Typing immediately after "☐ " inherits content char style (mono=true)!
        val typedAfterPrefix = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = monoCheck,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "☐ Xcode-1",
            newSelectionStart = 3,
            newSelectionEnd = 3,
        )
        assertEquals(listOf(RichSpan(2, 9, InlineFormat(mono = true))), typedAfterPrefix.document.spans)

        // 8. Backspace inside a Divider clears the entire "────────" to empty Paragraph.
        val divDoc = RichTextSpanCodec.htmlToSpanDocument("<hr>")
        assertEquals(RichTextSpanCodec.DIVIDER_LINE_TEXT, divDoc.text)
        assertEquals(LineBlockKind.Divider, divDoc.lineKinds[0])
        val clearedDiv = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = divDoc,
            oldSelectionStart = 8,
            oldSelectionEnd = 8,
            newText = RichTextSpanCodec.DIVIDER_LINE_TEXT.dropLast(1),
            newSelectionStart = 7,
            newSelectionEnd = 7,
        )
        assertEquals("", clearedDiv.document.text)
        assertEquals(LineBlockKind.Paragraph, clearedDiv.document.lineKinds[0])
        assertEquals(0, clearedDiv.selectionStart)

        // 9. Typing at end of a Divider splits cleanly onto a new Paragraph line below!
        val typedAtDivEnd = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = divDoc,
            oldSelectionStart = 8,
            oldSelectionEnd = 8,
            newText = RichTextSpanCodec.DIVIDER_LINE_TEXT + "Next",
            newSelectionStart = 12,
            newSelectionEnd = 12,
        )
        assertEquals("${RichTextSpanCodec.DIVIDER_LINE_TEXT}\nNext", typedAtDivEnd.document.text)
        assertEquals(listOf(LineBlockKind.Divider, LineBlockKind.Paragraph), typedAtDivEnd.document.lineKinds)
        assertEquals(typedAtDivEnd.document.text.length, typedAtDivEnd.selectionStart)
    }

    @Test
    fun smartEnterAndSmartBackspaceAreStrictlyBypassedDuringActiveImeComposition() {
        // Bullet Enter with active composition MUST NOT auto-insert "• ".
        val bulletDoc = RichTextSpanCodec.htmlToSpanDocument("<ul><li>Item</li></ul>")
        val imeEnterBullet = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = bulletDoc,
            oldSelectionStart = bulletDoc.text.length,
            oldSelectionEnd = bulletDoc.text.length,
            newText = bulletDoc.text + "\n",
            newSelectionStart = bulletDoc.text.length + 1,
            newSelectionEnd = bulletDoc.text.length + 1,
            newCompositionActive = true,
        )
        assertEquals("• Item\n", imeEnterBullet.document.text)

        // Empty bullet Enter with active composition MUST NOT strip "• ".
        val emptyBullet = RichTextSpanCodec.normalize("• ", emptyList(), listOf(LineBlockKind.Paragraph))
        val imeEmptyBullet = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = emptyBullet,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "• \n",
            newSelectionStart = 3,
            newSelectionEnd = 3,
            newCompositionActive = true,
        )
        assertEquals("• \n", imeEmptyBullet.document.text)

        // Backspace on list prefix space during active composition MUST NOT remove the whole prefix.
        val imeBsPrefix = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = bulletDoc,
            oldSelectionStart = 2,
            oldSelectionEnd = 2,
            newText = "•Item",
            newSelectionStart = 1,
            newSelectionEnd = 1,
            newCompositionActive = true,
        )
        assertEquals("•Item", imeBsPrefix.document.text)

        // Backspace inside Divider during active composition MUST NOT wipe the whole divider.
        val divDoc = RichTextSpanCodec.htmlToSpanDocument("<hr>")
        val imeBsDiv = RichTextSpanCodec.applyPlainTextChange(
            oldDoc = divDoc,
            oldSelectionStart = 8,
            oldSelectionEnd = 8,
            newText = RichTextSpanCodec.DIVIDER_LINE_TEXT.dropLast(1),
            newSelectionStart = 7,
            newSelectionEnd = 7,
            newCompositionActive = true,
        )
        assertEquals(RichTextSpanCodec.DIVIDER_LINE_TEXT.dropLast(1), imeBsDiv.document.text)
    }

    // ---- 7. Checklist Toggle, Tap Helper & Rich Split Selection -------------

    @Test
    fun checklistToggleTapHelperAndSplitRichDocumentSelectionPreserveAllFormatting() {
        val doc = RichTextSpanCodec.htmlToSpanDocument(
            listOf(
                "<h3>Vault Tasks</h3>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> Rotate <b>master</b> key</div>",
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> <u>Archived</u> item</div>",
            ).joinToString(""),
        )

        // Verify tap coordinate helper for direct checkbox tapping at column 0..1.
        val line1Start = doc.text.indexOf("☐ ")
        assertEquals(1 to 0, lineIndexAndColumnAtOffset(doc.text, line1Start))
        assertEquals(1 to 1, lineIndexAndColumnAtOffset(doc.text, line1Start + 1))
        assertEquals(1 to 2, lineIndexAndColumnAtOffset(doc.text, line1Start + 2))

        // Toggle unchecked -> checked -> unchecked via both lineIndex and cursorOffset.
        val checked = RichTextSpanCodec.toggleChecklistCheckedAtLine(doc, 1)
        assertTrue(checked.text.contains("☑ Rotate master key"))
        assertTrue(RichTextSpanCodec.queryLineBlockInfo(checked, line1Start, line1Start).isCurrentChecklistChecked)
        val masterIdx = checked.text.indexOf("master")
        assertTrue(RichTextSpanCodec.querySelectionFormat(checked, masterIdx, masterIdx + 6).bold)

        val uncheckedAgain = RichTextSpanCodec.toggleChecklistCheckedAtCursor(checked, line1Start + 3)
        assertTrue(uncheckedAgain.text.contains("☐ Rotate master key"))
        assertFalse(RichTextSpanCodec.queryLineBlockInfo(uncheckedAgain, line1Start, line1Start).isCurrentChecklistChecked)

        // Split Selection preserving full WYSIWYG formatting (H3, bold, secret-mask, link, checklist, hr, embeds).
        val pngDataUrl = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val richNoteHtml = listOf(
            "<h3>Personal</h3>",
            "<div><strong>Website:</strong> <a href=\"https://bank.example.com\">Bank Portal</a></div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">My*Secr3t!</span></div>",
            "<hr>",
            "<h3>Work</h3>",
            "<div><strong>Username:</strong> alice.work</div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> Rotate <code class=\"mono-inline\">api-key</code></div>",
            "<span class=\"media-embed\" contenteditable=\"false\"><img src=\"$pngDataUrl\" alt=\"badge\"></span>",
        ).joinToString("")

        val richDoc = RichTextSpanCodec.htmlToSpanDocument(richNoteHtml)
        val splitStart = richDoc.text.indexOf("Work")
        val splitEnd = richDoc.text.length

        val splitRes = SmartNoteParser.splitRichDocumentSelection(
            doc = richDoc,
            start = splitStart,
            end = splitEnd,
            sourceTitle = "All Accounts",
            existingNames = listOf("All Accounts"),
        )
        assertNotNull(splitRes)
        assertEquals("Work", splitRes!!.suggestedTitle)
        assertTrue(splitRes.extractedHtml.contains("<h3>Work</h3>"))
        assertTrue(splitRes.extractedHtml.contains("<b>Username:</b> alice.work"))
        assertTrue(
            "Expected sanitized checklist row in extractedHtml:\n${splitRes.extractedHtml}",
            splitRes.extractedHtml.contains(
                "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\"> Rotate <code class=\"mono-inline\">api-key</code></div>",
            ),
        )
        // Remaining source preserves H3, link, bold, secret-mask, divider, and media embed!
        assertTrue(splitRes.sourceHtml.contains("<h3>Personal</h3>"))
        assertTrue(splitRes.sourceHtml.contains("<a href=\"https://bank.example.com\" rel=\"noopener noreferrer\">Bank Portal</a>"))
        assertTrue(splitRes.sourceHtml.contains("<span class=\"secret-mask\">My*Secr3t!</span>"))
        assertTrue(splitRes.sourceHtml.contains("<hr>"))
        assertTrue(splitRes.sourceHtml.contains(pngDataUrl))
        assertFalse(splitRes.sourceHtml.contains("alice.work"))

        // Collapsed and whitespace-only selections return null.
        assertNull(SmartNoteParser.splitRichDocumentSelection(richDoc, 4, 4, "All Accounts", emptyList()))
        assertNull(SmartNoteParser.splitRichDocumentSelection(RichTextSpanDocument("   \n  "), 0, 6, "Blank", emptyList()))
    }

    // ---- 8. Security Guards, Empty & Media-Only Edge Cases ------------------

    @Test
    fun securityGuardsStripHostileHtmlSvgAndRemoteMediaWhilePreservingSafeEmbeds() {
        val pngDataUrl = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val webmAudioUrl = "data:audio/webm;base64,GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQRChYECGFOAZwH/////////"
        val svgPayload = "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+"

        val hostileHtml = """
            <div>Safe note</div>
            <script>alert("xss")</script>
            <style>body { display: none; }</style>
            <iframe src="https://evil.example"></iframe>
            <div><a href="javascript:alert(1)" onclick="steal()">ClickMe</a> and <a href="data:text/html,<script>x</script>">DataLink</a></div>
            <div class="media-embed"><img src="$pngDataUrl" alt="ok-img" onerror="alert(2)"></div>
            <div class="media-embed"><audio controls src="$webmAudioUrl" onclick="bad()"></audio></div>
            <div class="media-embed"><img src="$svgPayload" alt="evil-svg"></div>
            <div class="media-embed"><img src="https://evil.example/tracker.png" alt="remote"></div>
            <div class="media-embed"><audio controls src="https://evil.example/a.mp3"></audio></div>
        """.trimIndent()

        val inserted = RichTextSpanCodec.insertHtmlAt(
            doc = RichTextSpanDocument(),
            selStart = 0,
            selEnd = 0,
            html = hostileHtml,
        )
        val doc = inserted.document
        assertInvariants(doc)
        assertEquals("Safe note\nClickMe and DataLink", doc.text)
        assertTrue("Hostile hrefs must produce zero link spans", doc.spans.isEmpty())
        assertEquals(2, doc.embeds.size)
        assertEquals(EmbeddedMediaKind.IMAGE, doc.embeds[0].kind)
        assertEquals(pngDataUrl, doc.embeds[0].dataUrl)
        assertEquals(EmbeddedMediaKind.AUDIO, doc.embeds[1].kind)
        assertEquals(webmAudioUrl, doc.embeds[1].dataUrl)

        val outHtml = RichTextSpanCodec.spanDocumentToHtml(doc)
        assertFalse(outHtml.contains("<script"))
        assertFalse(outHtml.contains("javascript:"))
        assertFalse(outHtml.contains("image/svg"))
        assertFalse(outHtml.contains("evil.example"))

        // Attempting to sneak forged embeds or unsafe linkHref directly through normalize() is blocked.
        val forged = RichTextSpanCodec.normalize(
            text = "Link",
            rawSpans = listOf(RichSpan(0, 4, InlineFormat(linkHref = "javascript:void(0)"))),
            rawLineKinds = listOf(LineBlockKind.Paragraph),
            embeds = listOf(
                EmbeddedMediaItem(kind = EmbeddedMediaKind.IMAGE, dataUrl = svgPayload),
                EmbeddedMediaItem(kind = EmbeddedMediaKind.IMAGE, dataUrl = "https://evil.example/x.png"),
                EmbeddedMediaItem(kind = EmbeddedMediaKind.AUDIO, dataUrl = "https://evil.example/x.mp3"),
            ),
        )
        assertTrue(forged.spans.isEmpty())
        assertTrue(forged.embeds.isEmpty())

        // Empty note & media-only note emit ZERO phantom <div></div> blocks!
        assertEquals("", RichTextSpanCodec.spanDocumentToHtml(RichTextSpanDocument()))
        assertTrue(RichTextSpanCodec.spanDocumentToBlocks(RichTextSpanDocument()).isEmpty())

        val mediaOnlyDoc = RichTextSpanCodec.normalize(
            text = "",
            embeds = listOf(EmbeddedMediaItem(id = "img1", kind = EmbeddedMediaKind.IMAGE, dataUrl = pngDataUrl, alt = "scan")),
        )
        val mediaBlocks = RichTextSpanCodec.spanDocumentToBlocks(mediaOnlyDoc)
        assertEquals(1, mediaBlocks.size)
        assertTrue(mediaBlocks[0] is NoteBlock.ImageEmbedBlock)
        assertFalse(RichTextSpanCodec.spanDocumentToHtml(mediaOnlyDoc).contains("<div></div>"))
    }

    // ---- 9. Cross-Module Interop (Rotate PW + Login Converter) --------------

    @Test
    fun interopWithRotatePasswordInHtmlAndConvertNoteToLoginTemplate() {
        // 1. Password rotation interop.
        val initialDoc = RichTextSpanCodec.htmlToSpanDocument(
            listOf(
                "<h3>Login / Account</h3>",
                "<div><strong>Website:</strong> https://portal.example.com</div>",
                "<div><strong>Username:</strong> alice@example.com</div>",
                "<div><strong>Password:</strong> <span class=\"secret-mask\">Old*Pass!1</span></div>",
            ).joinToString(""),
        )
        val initialHtml = RichTextSpanCodec.spanDocumentToHtml(initialDoc)
        val rotated = SmartNoteParser.rotatePasswordInHtml(
            html = initialHtml,
            newPassword = "New_P@ss#2026!",
            dateStr = "2026-12-29",
        )
        assertTrue(rotated.updated)
        assertTrue(rotated.archivedOld)

        val rotatedDoc = RichTextSpanCodec.htmlToSpanDocument(rotated.html)
        assertInvariants(rotatedDoc)
        assertFalse(rotatedDoc.text.contains("**"))
        assertFalse(rotatedDoc.text.contains("###"))
        assertFalse(rotatedDoc.text.contains("||"))
        assertTrue(rotatedDoc.text.contains("Password: New_P@ss#2026!"))
        assertTrue(rotatedDoc.text.contains("Previous password (2026-12-29): Old*Pass!1"))

        val newPwIdx = rotatedDoc.text.indexOf("New_P@ss#2026!")
        val oldPwIdx = rotatedDoc.text.indexOf("Old*Pass!1")
        assertTrue(RichTextSpanCodec.querySelectionFormat(rotatedDoc, newPwIdx, newPwIdx + "New_P@ss#2026!".length).secret)
        assertTrue(RichTextSpanCodec.querySelectionFormat(rotatedDoc, oldPwIdx, oldPwIdx + "Old*Pass!1".length).secret)

        // Quick-Copy still detects both masked active and previous passwords after round-trip.
        val qc = HtmlCodec.extractQuickCopyLines(RichTextSpanCodec.spanDocumentToBlocks(rotatedDoc))
        val pwRow = qc.filterIsInstance<QuickCopyLine.KeyValue>().first { it.label == "Password" }
        assertEquals("New_P@ss#2026!", pwRow.value)
        assertTrue(pwRow.valueMasked)

        // 2. Login Converter interop.
        val unstructured = """
            https://github.com/login
            user: dev_alice
            pass: Gh*S3cr3t_99!
        """.trimIndent()
        val plan = LoginParser.convertNoteToLoginTemplate(
            title = "GitHub",
            htmlOrText = unstructured,
        )
        assertTrue(plan.canConvert)
        val convertedDoc = RichTextSpanCodec.htmlToSpanDocument(plan.html)
        assertInvariants(convertedDoc)
        assertFalse(convertedDoc.text.contains("**"))
        assertFalse(convertedDoc.text.contains("###"))
        assertFalse(convertedDoc.text.contains("||"))
        assertEquals(LineBlockKind.Heading(3), convertedDoc.lineKinds.first())
        val convPwIdx = convertedDoc.text.indexOf("Gh*S3cr3t_99!")
        assertTrue(convPwIdx >= 0)
        assertTrue(RichTextSpanCodec.querySelectionFormat(convertedDoc, convPwIdx, convPwIdx + "Gh*S3cr3t_99!".length).secret)
        assertEquals(
            HtmlCodec.toCanonicalHtml(HtmlCodec.parseHtml(plan.html)),
            RichTextSpanCodec.spanDocumentToHtml(convertedDoc),
        )
    }

    // ---- 10. VisualTransformation Styling, ParagraphStyle & Find Overlay ----

    @Test
    fun visualTransformationStylesAllElementsCombinesDecorationsAndGuardsMismatchedText() {
        val html = listOf(
            "<h1>Vault Title</h1>",
            "<h2></h2>",
            "<div><strong>Bold</strong> <i>Italic</i> <u>Under</u> <code class=\"mono-inline\">code</code></div>",
            "<div><span class=\"secret-mask\">MySecret</span> <a href=\"https://vault.example.com\">Link</a></div>",
            "<ul><li>Bullet item</li></ul>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> Done <u>underlined</u></div>",
            "<hr>",
        ).joinToString("")

        val doc = RichTextSpanCodec.htmlToSpanDocument(html)
        val vt = WysiwygVisualTransformation(
            document = doc,
            palette = testPalette,
            findQuery = "vault",
        )

        // Mismatched text guard returns input verbatim with OffsetMapping.Identity.
        val mismatched = vt.filter(AnnotatedString("different text"))
        assertEquals("different text", mismatched.text.text)
        assertSame(OffsetMapping.Identity, mismatched.offsetMapping)

        // Matching text produces styled AnnotatedString with OffsetMapping.Identity.
        val transformed = vt.filter(AnnotatedString(doc.text))
        assertEquals(doc.text, transformed.text.text)
        assertSame(OffsetMapping.Identity, transformed.offsetMapping)

        val annotated = transformed.text

        // ParagraphStyle is applied ONLY to non-empty heading line ("Vault Title"), NOT empty H2!
        assertEquals(1, annotated.paragraphStyles.size)
        assertEquals(0, annotated.paragraphStyles[0].start)
        assertEquals("Vault Title".length, annotated.paragraphStyles[0].end)

        // Secret span gets amber pill background + text color.
        val secStart = doc.text.indexOf("MySecret")
        val secStyle = annotated.spanStyles.firstOrNull {
            it.start == secStart && it.end == secStart + "MySecret".length && it.item.background == testPalette.secretBackground
        }
        assertNotNull("Expected amber pill background on secret span", secStyle)
        assertEquals(testPalette.secretText, secStyle!!.item.color)

        // Mono span gets FontFamily.Monospace + monoBackground.
        val codeStart = doc.text.indexOf("code")
        val codeStyle = annotated.spanStyles.firstOrNull {
            it.start == codeStart && it.end == codeStart + 4 && it.item.fontFamily == FontFamily.Monospace
        }
        assertNotNull(codeStyle)
        assertEquals(testPalette.monoBackground, codeStyle!!.item.background)

        // Link gets primary color + Underline.
        val linkStart = doc.text.indexOf("Link")
        val linkStyle = annotated.spanStyles.firstOrNull {
            it.start == linkStart && it.end == linkStart + 4 && it.item.color == testPalette.primary
        }
        assertNotNull(linkStyle)
        assertEquals(TextDecoration.Underline, linkStyle!!.item.textDecoration)

        // Checked checklist body combines Underline + LineThrough cleanly!
        val underStart = doc.text.indexOf("underlined")
        val combinedStyle = annotated.spanStyles.firstOrNull {
            it.start == underStart && it.end == underStart + "underlined".length
        }
        assertNotNull(combinedStyle)
        assertEquals(
            TextDecoration.combine(listOf(TextDecoration.Underline, TextDecoration.LineThrough)),
            combinedStyle!!.item.textDecoration,
        )

        // Divider line gets outline color.
        val divStart = doc.text.indexOf(RichTextSpanCodec.DIVIDER_LINE_TEXT)
        val divStyle = annotated.spanStyles.firstOrNull {
            it.start == divStart && it.end == divStart + RichTextSpanCodec.DIVIDER_LINE_TEXT.length
        }
        assertNotNull(divStyle)
        assertEquals(testPalette.outline, divStyle!!.item.color)

        // Case-insensitive Find highlight matches "Vault" in "Vault Title".
        val findMatch = annotated.spanStyles.firstOrNull {
            it.start == 0 && it.end == 5 && it.item.background == testPalette.findHighlightBackground
        }
        assertNotNull("Expected case-insensitive find highlight on 'Vault'", findMatch)

        // Verify Bold and Italic span styles exist on their exact ranges.
        val boldStart = doc.text.indexOf("Bold")
        assertTrue(annotated.spanStyles.any { it.start == boldStart && it.end == boldStart + 4 && it.item.fontWeight == FontWeight.Bold })
        val italicStart = doc.text.indexOf("Italic")
        assertTrue(annotated.spanStyles.any { it.start == italicStart && it.end == italicStart + 6 && it.item.fontStyle == FontStyle.Italic })
    }

    // ---- Shared Invariant Checker -------------------------------------------

    private fun assertInvariants(doc: RichTextSpanDocument) {
        val expectedLineCount = doc.text.count { it == '\n' } + 1
        assertEquals("lineKinds size must equal line count", expectedLineCount, doc.lineKinds.size)

        var prevEnd = 0
        for (span in doc.spans) {
            assertTrue("Span start >= 0", span.start >= 0)
            assertTrue("Span start < end", span.start < span.end)
            assertTrue("Span end <= text.length", span.end <= doc.text.length)
            assertTrue("Spans must not overlap", span.start >= prevEnd)
            assertFalse("Span must not be plain", span.format.isPlain)
            assertFalse("Span must not cross newline", doc.text.substring(span.start, span.end).contains('\n'))
            if (span.format.isMasked) {
                assertNull("Masked span must not have linkHref", span.format.linkHref)
            }
            // Surrogate pair boundary check.
            if (span.start > 0 && span.start < doc.text.length) {
                assertFalse(
                    "Span start splits surrogate pair",
                    doc.text[span.start - 1].isHighSurrogate() && doc.text[span.start].isLowSurrogate(),
                )
            }
            if (span.end > 0 && span.end < doc.text.length) {
                assertFalse(
                    "Span end splits surrogate pair",
                    doc.text[span.end - 1].isHighSurrogate() && doc.text[span.end].isLowSurrogate(),
                )
            }
            prevEnd = span.end
        }
    }
}
