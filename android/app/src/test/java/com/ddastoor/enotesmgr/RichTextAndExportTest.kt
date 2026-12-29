package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.time.LocalDateTime

class RichTextAndExportTest {

    private fun locateMediaDir(): File {
        val candidates = listOf(
            File("../tests/fixtures/media"),
            File("../../tests/fixtures/media"),
            File("tests/fixtures/media"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate tests/fixtures/media from ${File(".").absolutePath}")
    }

    @Test
    fun richTextHtmlRoundTripAcrossAllBlockAndInlineTypes() {
        val sampleImg = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val sampleAudio = "data:audio/mpeg;base64,SUQzAwAAAAAA"

        val blocks = listOf(
            NoteBlock.ParagraphBlock(
                id = "h1",
                segments = listOf(StyledSegment("Vault Credentials")),
                headingLevel = 3,
            ),
            NoteBlock.ParagraphBlock(
                id = "p1",
                segments = listOf(
                    StyledSegment("Bold", bold = true),
                    StyledSegment(" "),
                    StyledSegment("Italic", italic = true),
                    StyledSegment(" "),
                    StyledSegment("Under", underline = true),
                    StyledSegment(" "),
                    StyledSegment("code_tok", mono = true),
                    StyledSegment(" "),
                    StyledSegment("hidden123", secret = true),
                    StyledSegment(" "),
                    StyledSegment("pipeSecret99", secret = true, pipeSecret = true),
                ),
            ),
            NoteBlock.BulletBlock(id = "b1", segments = listOf(StyledSegment("First bullet"))),
            NoteBlock.BulletBlock(id = "b2", segments = listOf(StyledSegment("Second bullet", bold = true))),
            NoteBlock.ChecklistBlock(id = "c1", checked = true, segments = listOf(StyledSegment("Done item"))),
            NoteBlock.ChecklistBlock(id = "c2", checked = false, segments = listOf(StyledSegment("Todo item", mono = true))),
            NoteBlock.ImageEmbedBlock(id = "img1", dataUrl = sampleImg, alt = "pixel"),
            NoteBlock.AudioEmbedBlock(id = "aud1", dataUrl = sampleAudio),
        )

        val html = HtmlCodec.serializeBlocksToHtml(blocks)
        assertTrue(html.contains("<h3>Vault Credentials</h3>"))
        assertTrue(html.contains("<b>Bold</b>"))
        assertTrue(html.contains("<i>Italic</i>"))
        assertTrue(html.contains("<u>Under</u>"))
        assertTrue(html.contains("<code class=\"mono-inline\">code_tok</code>"))
        assertTrue(html.contains("<span class=\"secret-mask\">hidden123</span>"))
        assertTrue(html.contains("||pipeSecret99||"))
        assertTrue(html.contains("<ul><li>First bullet</li><li><b>Second bullet</b></li></ul>"))
        assertTrue(html.contains("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" checked=\"\" /> Done item</div>"))
        assertTrue(html.contains("<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">Todo item</code></div>"))
        assertTrue(html.contains("<span class=\"media-embed\" contenteditable=\"false\"><img src=\"$sampleImg\" alt=\"pixel\"></span>"))
        assertTrue(html.contains("<span class=\"media-embed\" contenteditable=\"false\"><audio controls src=\"$sampleAudio\"></audio></span>"))

        val parsed = HtmlCodec.parseHtmlToBlocks(html)
        assertEquals(blocks.size, parsed.size)
        assertEquals(3, (parsed[0] as NoteBlock.ParagraphBlock).headingLevel)
        assertEquals((blocks[1] as NoteBlock.ParagraphBlock).segments, (parsed[1] as NoteBlock.ParagraphBlock).segments)
        assertEquals((blocks[2] as NoteBlock.BulletBlock).segments, (parsed[2] as NoteBlock.BulletBlock).segments)
        assertEquals((blocks[3] as NoteBlock.BulletBlock).segments, (parsed[3] as NoteBlock.BulletBlock).segments)
        assertTrue((parsed[4] as NoteBlock.ChecklistBlock).checked)
        assertEquals("Done item", (parsed[4] as NoteBlock.ChecklistBlock).segments.joinToString("") { it.text })
        assertFalse((parsed[5] as NoteBlock.ChecklistBlock).checked)
        assertEquals(sampleImg, (parsed[6] as NoteBlock.ImageEmbedBlock).dataUrl)
        assertEquals("pixel", (parsed[6] as NoteBlock.ImageEmbedBlock).alt)
        assertEquals(sampleAudio, (parsed[7] as NoteBlock.AudioEmbedBlock).dataUrl)

        // All 5 templates parse cleanly and round-trip deterministically
        for (tpl in NoteTemplates.ALL) {
            val tplBlocks = HtmlCodec.parseHtmlToBlocks(tpl.html)
            assertTrue("Template ${tpl.id} produced no blocks", tplBlocks.isNotEmpty())
            val reserialized = HtmlCodec.serializeBlocksToHtml(tplBlocks)
            val reparsed = HtmlCodec.parseHtmlToBlocks(reserialized)
            assertEquals("Template ${tpl.id} block count changed on round-trip", tplBlocks.size, reparsed.size)
        }
    }

    @Test
    fun hostilePasteSanitizationDropsScriptsEventHandlersRemoteMediaAndSvg() {
        val hostile = """
            <div>Safe <b>text</b></div>
            <script>alert("xss"); var x = "<div>not real</div>";</script>
            <style>body { display: none; }</style>
            <iframe src="https://evil.example"></iframe>
            <object data="evil.swf"></object>
            <embed src="evil.swf" />
            <svg onload="alert(1)"><script>alert(2)</script></svg>
            <a href="javascript:alert(1)" onclick="steal()">Link prose preserved</a>
            <img src="https://tracker.evil/pixel.png" onerror="alert(1)" />
            <img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+" />
            <img src="data:image/png;base64,AAAA" alt="ok" onerror="alert(1)" style="width:999px" />
            <audio src="https://evil/clip.mp3"></audio>
            <audio src="data:audio/wav;base64,UklGRg==" onclick="bad()"></audio>
            <input type="text" value="stolen" />
            <div class="checklist-row evil-cls" onclick="bad()"><input type="checkbox" class="checklist-box evil" checked onclick="bad()"> Task</div>
            <span class="secret-mask evil" style="color:red">PIN1234</span>
            <!-- hidden comment -->
        """.trimIndent()

        val clean = HtmlCodec.sanitizeHtml(hostile)
        assertFalse(clean.contains("<script", ignoreCase = true))
        assertFalse(clean.contains("alert(", ignoreCase = true))
        assertFalse(clean.contains("<style", ignoreCase = true))
        assertFalse(clean.contains("<iframe", ignoreCase = true))
        assertFalse(clean.contains("<object", ignoreCase = true))
        assertFalse(clean.contains("<embed", ignoreCase = true))
        assertFalse(clean.contains("<svg", ignoreCase = true))
        assertFalse(clean.contains("javascript:", ignoreCase = true))
        assertFalse(clean.contains("onclick", ignoreCase = true))
        assertFalse(clean.contains("onerror", ignoreCase = true))
        assertFalse(clean.contains("https://tracker.evil", ignoreCase = true))
        assertFalse(clean.contains("https://evil/clip.mp3", ignoreCase = true))
        assertFalse(clean.contains("image/svg+xml", ignoreCase = true))
        assertFalse(clean.contains("evil-cls"))
        assertFalse(clean.contains("style="))
        assertFalse(clean.contains("type=\"text\""))
        assertFalse(clean.contains("hidden comment"))

        assertTrue(clean.contains("<div>Safe <b>text</b></div>"))
        assertTrue(clean.contains("Link prose preserved"))
        assertTrue(clean.contains("<img src=\"data:image/png;base64,AAAA\" alt=\"ok\">"))
        assertTrue(clean.contains("<audio src=\"data:audio/wav;base64,UklGRg==\" controls=\"\"></audio>"))
        assertTrue(clean.contains("<div class=\"checklist-row\"><input type=\"checkbox\" checked=\"\" class=\"checklist-box\"> Task</div>"))
        assertTrue(clean.contains("<span class=\"secret-mask\">PIN1234</span>"))
    }

    @Test
    fun legacyMetadataStrippingAndPlainTextExtraction() {
        val raw = "[metadata begin]\nDateTimeCreated=2025-01-02T03:04\nFileType=richtext\n[metadata end]\n<div>Hello &amp; welcome</div>"
        val (meta, body) = HtmlCodec.parseLegacyNote(raw)
        assertNotNull(meta)
        assertEquals("2025-01-02T03:04", meta!!["DateTimeCreated"])
        assertEquals("richtext", meta["FileType"])
        assertEquals("<div>Hello &amp; welcome</div>", body)

        val (noMeta, unchanged) = HtmlCodec.parseLegacyNote("<div>Plain modern note</div>")
        assertNull(noMeta)
        assertEquals("<div>Plain modern note</div>", unchanged)

        val htmlWithEmbed = "<div>Line 1 &amp; 2</div><span class=\"media-embed\" contenteditable=\"false\"><img src=\"data:image/png;base64,SECRETBLOB\"></span><div>Line 3</div>"
        val plain = HtmlCodec.extractPlainText(htmlWithEmbed)
        assertEquals("Line 1 & 2\nLine 3", plain)
        assertFalse(plain.contains("SECRETBLOB"))
    }

    @Test
    fun quickCopyLinesWithKvDetectionUrlTimeGuardsAndMaskedSecrets() {
        val html = """
            <div><strong>Website:</strong> https://vault.example.com</div>
            <div><strong>Password:</strong> <span class="secret-mask">Sup3rS3cret!</span></div>
            <div>API_KEY = <code class="mono-inline">sk_test_999</code></div>
            <div>PIN: ||4829||</div>
            <div>https://standalone-url.example.com/path</div>
            <div>10:30 Team standup</div>
            <div>Standalone ||inline-secret|| note</div>
            <span class="media-embed" contenteditable="false"><img src="data:image/png;base64,AAAA"></span>
        """.trimIndent()

        val blocks = HtmlCodec.parseHtmlToBlocks(html)
        val lines = HtmlCodec.extractQuickCopyLines(blocks)
        assertEquals(7, lines.size)

        val website = lines[0] as QuickCopyLine.KeyValue
        assertEquals("Website", website.label)
        assertEquals("https://vault.example.com", website.value)
        assertFalse(website.valueMasked)

        val password = lines[1] as QuickCopyLine.KeyValue
        assertEquals("Password", password.label)
        assertEquals("Sup3rS3cret!", password.value)
        assertTrue(password.valueMasked)
        assertEquals("••••••••", password.valueDisplay)
        assertTrue(password.hasSecret)

        val apiKey = lines[2] as QuickCopyLine.KeyValue
        assertEquals("API_KEY", apiKey.label)
        assertEquals("sk_test_999", apiKey.value)
        assertFalse(apiKey.valueMasked)

        val pin = lines[3] as QuickCopyLine.KeyValue
        assertEquals("PIN", pin.label)
        assertEquals("4829", pin.value)
        assertTrue(pin.valueMasked)
        assertEquals("••••••••", pin.valueDisplay)

        // URL guard: standalone https://... is NOT split as key="https"
        val standaloneUrl = lines[4] as QuickCopyLine.Plain
        assertEquals("https://standalone-url.example.com/path", standaloneUrl.fullText)
        assertFalse(standaloneUrl.hasSecret)

        // Time guard: 10:30 is NOT split as key="10"
        val meeting = lines[5] as QuickCopyLine.Plain
        assertEquals("10:30 Team standup", meeting.fullText)

        // Plain line with masked pipe secret
        val maskedPlain = lines[6] as QuickCopyLine.Plain
        assertEquals("Standalone inline-secret note", maskedPlain.fullText)
        assertTrue(maskedPlain.hasSecret)
        assertEquals("Standalone •••••••• note", maskedPlain.displayText)
    }

    @Test
    fun findMatchesCaseInsensitiveAndAcrossSegments() {
        val blocks = listOf(
            NoteBlock.ParagraphBlock(
                id = "b0",
                segments = listOf(
                    StyledSegment("Pass", bold = true),
                    StyledSegment("word and another password"),
                ),
            ),
            NoteBlock.ImageEmbedBlock(id = "img", dataUrl = "data:image/png;base64,AAAA"),
            NoteBlock.BulletBlock(
                id = "b2",
                segments = listOf(StyledSegment("PASSWORD!")),
            ),
        )

        assertTrue(HtmlCodec.findMatches(blocks, "").isEmpty())
        val hits = HtmlCodec.findMatches(blocks, "password")
        assertEquals(3, hits.size)

        assertEquals(0, hits[0].blockIndex)
        assertEquals("b0", hits[0].blockId)
        assertEquals(0, hits[0].segmentIndex)
        assertEquals(0, hits[0].blockCharStart)
        assertEquals(8, hits[0].blockCharEnd)

        assertEquals(0, hits[1].blockIndex)
        assertEquals(1, hits[1].segmentIndex)
        assertEquals(21, hits[1].blockCharStart)
        assertEquals(29, hits[1].blockCharEnd)

        assertEquals(2, hits[2].blockIndex)
        assertEquals("b2", hits[2].blockId)
        assertEquals(0, hits[2].startOffset)
        assertEquals(8, hits[2].endOffset)
    }

    @Test
    fun exportedHtmlHasStrictCspAndStandaloneEditorStyles() {
        val loginHtml = NoteTemplates.byId("login")!!.html
        val exported = NoteExport.buildNoteExport("My Login", loginHtml)
        assertEquals("My Login.html", exported.fileName)
        assertEquals("text/html", exported.mimeType)

        val html = String(exported.bytes, StandardCharsets.UTF_8)
        assertTrue(
            html.contains("<meta http-equiv=\"Content-Security-Policy\" content=\"${NoteExport.EXPORT_HTML_CSP}\" />")
        )
        assertTrue(html.contains("default-src 'none'"))
        assertTrue(html.contains("style-src 'unsafe-inline'"))
        assertTrue(html.contains("img-src data: blob:"))
        assertTrue(html.contains("media-src data: blob:"))
        assertTrue(html.contains(".secret-mask"))
        assertTrue(html.contains(".mono-inline"))
        assertTrue(html.contains(".checklist-row"))

        // Sensitive export keeps .sensitive envelope verbatim
        val sensEnv = SensitiveNote.wrapSensitive("QUJDRA==")
        val sensOut = NoteExport.buildNoteExport("a/b:c", sensEnv)
        assertEquals("a_b_c.sensitive", sensOut.fileName)
        assertEquals(sensEnv, String(sensOut.bytes, StandardCharsets.UTF_8))

        // Data URL round-trip & file export
        val rawBytes = byteArrayOf(1, 2, 3, 4, 5)
        val dataUrl = NoteExport.bytesToDataUrl(rawBytes, "image/png")
        assertEquals("file", NoteExport.inferNoteType(dataUrl))
        assertEquals("richtext", NoteExport.inferNoteType("<div>hi</div>"))
        val decoded = NoteExport.dataUrlToBytes(dataUrl)
        assertNotNull(decoded)
        assertEquals("image/png", decoded!!.first)
        assertArrayEquals(rawBytes, decoded.second)

        val noExtExport = NoteExport.buildNoteExport("scan", dataUrl)
        assertEquals("scan.png", noExtExport.fileName)
        assertEquals("image/png", noExtExport.mimeType)
        assertArrayEquals(rawBytes, noExtExport.bytes)

        // Percent-encoded data URL preserves '+' literally
        val pctDecoded = NoteExport.dataUrlToBytes("data:text/plain,a+b%20c%2B")
        assertNotNull(pctDecoded)
        assertEquals("a+b c+", String(pctDecoded!!.second, StandardCharsets.UTF_8))
    }

    @Test
    fun magicByteDetectionMatchesAllRealMediaFixturesAndSyntheticHeaders() {
        val mediaDir = locateMediaDir()
        val expectedFileTypes = mapOf(
            "photo.jpg" to ("image" to "image/jpeg"),
            "picture.png" to ("image" to "image/png"),
            "anim.gif" to ("image" to "image/gif"),
            "pic.webp" to ("image" to "image/webp"),
            "voice.mp3" to ("audio" to "audio/mpeg"),
            "tone.wav" to ("audio" to "audio/wav"),
            "clip.ogg" to ("audio" to "audio/ogg"),
            "clip.m4a" to ("audio" to "audio/mp4"),
            "movie.mp4" to ("video/mp4" to "video/mp4"),
            "movie.webm" to ("video/webm" to "video/webm"),
            "doc.pdf" to ("application/pdf" to "application/pdf"),
            "notes.txt" to ("UNKNOWN" to "text/plain"),
            "page.html" to ("UNKNOWN" to "text/html"),
            "data.bin" to ("UNKNOWN" to "application/octet-stream"),
        )
        for ((name, expected) in expectedFileTypes) {
            val bytes = File(mediaDir, name).readBytes()
            assertEquals("detectFileType($name)", expected.first, NoteExport.detectFileType(bytes, name))
            assertEquals("detectMimeType($name)", expected.second, NoteExport.detectMimeType(bytes, name))
            // Extension spoofing must NOT change magic-byte FileType!
            assertEquals(
                "Spoofed extension should not affect detectFileType($name)",
                expected.first,
                NoteExport.detectFileType(bytes, "spoofed.exe"),
            )
        }

        // Additional synthetic magic-byte signatures: BMP, ZIP, FLAC, raw MP3 frame
        val bmp = byteArrayOf(0x42, 0x4D, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00)
        assertEquals("image", NoteExport.detectFileType(bmp))
        assertEquals("image/bmp", NoteExport.detectMimeType(bmp))

        val zip = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00)
        assertEquals("application/zip", NoteExport.detectFileType(zip))
        assertEquals("application/zip", NoteExport.detectMimeType(zip))

        val flac = "fLaC\u0000\u0000\u0000\u0022".toByteArray(StandardCharsets.ISO_8859_1)
        assertEquals("audio", NoteExport.detectFileType(flac))
        assertEquals("audio/flac", NoteExport.detectMimeType(flac))

        val rawMp3 = byteArrayOf(0xFF.toByte(), 0xFB.toByte(), 0x90.toByte(), 0x00)
        assertEquals("audio", NoteExport.detectFileType(rawMp3))
        assertEquals("audio/mpeg", NoteExport.detectMimeType(rawMp3))
    }

    @Test
    fun noteAndAppMetadataHelpersMatchWebSchema() {
        val stamp = NoteExport.nowStamp(LocalDateTime.of(2026, 4, 5, 9, 7))
        assertEquals("2026-04-05T09:07", stamp)

        val newMeta = NoteExport.newNoteMeta(sensitive = true, stamp = stamp)
        assertEquals(stamp, newMeta["DateTimeCreated"])
        assertEquals(stamp, newMeta["DateTimeModified"])
        assertEquals("new", newMeta["CreationMethod"])
        assertEquals("richtext", newMeta["FileType"])
        assertEquals("yes", newMeta["Sensitive"])

        val updated = NoteExport.updateNoteMeta(newMeta, stamp = "2026-04-05T10:15")
        assertEquals(stamp, updated["DateTimeCreated"])
        assertEquals("2026-04-05T10:15", updated["DateTimeModified"])

        val uploadMeta = NoteExport.uploadNoteMeta("image", stamp = stamp)
        assertEquals("upload", uploadMeta["CreationMethod"])
        assertEquals("image", uploadMeta["FileType"])
        assertNull(uploadMeta["Sensitive"])

        val appProps = NoteExport.appMetaProps("config", stamp = stamp)
        assertEquals("app", appProps.create["CreationMethod"])
        assertEquals("config", appProps.create["FileType"])
        assertEquals(stamp, appProps.create["DateTimeCreated"])
        assertNull(appProps.update["DateTimeCreated"])
        assertEquals("config", appProps.update["FileType"])
    }
}
