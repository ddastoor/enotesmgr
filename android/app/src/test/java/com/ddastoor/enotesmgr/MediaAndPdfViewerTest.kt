package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.media.CapturedImageResult
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.media.VoiceMemoResult
import com.ddastoor.enotesmgr.core.pdf.IdCardSide
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.pdf.PdfErrorCode
import com.ddastoor.enotesmgr.core.pdf.PdfViewerException
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaKind
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Base64

class MediaAndPdfViewerTest {

    // =========================================================================
    // 1. PDF Validation, Base64 Decoding, Size Guards & HTML Extraction (#31)
    // =========================================================================

    @Test
    fun pdfValidationAcceptsValidPdfHeadersAndDataUris() {
        val samplePdf17 = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
            .toByteArray(StandardCharsets.US_ASCII)
        val b64 = Base64.getEncoder().encodeToString(samplePdf17)
        val dataUri = "data:application/pdf;base64,$b64"

        assertTrue(InRamPdfHelper.isPdfMagicHeader(samplePdf17))
        assertTrue(InRamPdfHelper.isPdfDataUri(dataUri))

        val decoded = InRamPdfHelper.decodeAndValidatePdfDataUri(dataUri)
        assertTrue(decoded.isSuccess)
        assertArrayEquals(samplePdf17, decoded.getOrThrow())

        // UTF-8 BOM immediately preceding %PDF-1.4 is accepted
        val bomPdf = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) +
            "%PDF-1.4\n%%EOF".toByteArray(StandardCharsets.US_ASCII)
        assertTrue(InRamPdfHelper.isPdfMagicHeader(bomPdf))
        assertTrue(InRamPdfHelper.validatePdfBytes(bomPdf).isSuccess)
    }

    @Test
    fun pdfValidationRejectsEmptyMalformedNonPdfOversizedAndXssInputs() {
        // Empty inputs
        assertPdfError(
            InRamPdfHelper.validatePdfBytes(ByteArray(0)),
            PdfErrorCode.EMPTY,
        )
        assertPdfError(
            InRamPdfHelper.decodeAndValidatePdfDataUri("   "),
            PdfErrorCode.EMPTY,
        )

        // Malformed base64
        assertPdfError(
            InRamPdfHelper.decodeAndValidatePdfDataUri("data:application/pdf;base64,!!!not_base64@@@"),
            PdfErrorCode.INVALID_BASE64,
        )

        // Non-PDF magic header disguised as application/pdf
        val fakeHtml = "<html><body>not a pdf</body></html>".toByteArray(StandardCharsets.UTF_8)
        val fakePdfUri = "data:application/pdf;base64,${Base64.getEncoder().encodeToString(fakeHtml)}"
        assertPdfError(
            InRamPdfHelper.decodeAndValidatePdfDataUri(fakePdfUri),
            PdfErrorCode.NOT_PDF,
        )

        // Polyglot HTML with %PDF- buried after offset 0 must be rejected
        val polyglot = "<html><!-- %PDF-1.7 --></html>".toByteArray(StandardCharsets.UTF_8)
        assertFalse(InRamPdfHelper.isPdfMagicHeader(polyglot))
        assertPdfError(
            InRamPdfHelper.validatePdfBytes(polyglot),
            PdfErrorCode.NOT_PDF,
        )

        // Oversized PDF bytes and oversized base64 data URI
        val smallCap = 64
        val oversizedPdf = "%PDF-1.7\n".toByteArray(StandardCharsets.US_ASCII) + ByteArray(100) { 'A'.code.toByte() }
        assertPdfError(
            InRamPdfHelper.validatePdfBytes(oversizedPdf, maxBytes = smallCap),
            PdfErrorCode.TOO_LARGE,
        )
        val oversizedUri = "data:application/pdf;base64,${Base64.getEncoder().encodeToString(oversizedPdf)}"
        assertPdfError(
            InRamPdfHelper.decodeAndValidatePdfDataUri(oversizedUri, maxBytes = smallCap),
            PdfErrorCode.TOO_LARGE,
        )

        // XSS, external URLs, HTML data URIs, and control-character smuggling
        val hostileUris = listOf(
            "javascript:alert(1)",
            "JAVASCRIPT:fetch('https://evil.example')",
            "https://evil.example/document.pdf",
            "file:///etc/passwd",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "data:image/svg+xml;base64,PHN2Zy8+",
            "data:application/pdf;base64,JVBERi0xLjc=\u0000",
            "data:application/pdf;base64,JVBERi0xLjc=\r\nX-Injected: 1",
        )
        for (bad in hostileUris) {
            assertFalse("Hostile URI should not match isPdfDataUri: $bad", InRamPdfHelper.isPdfDataUri(bad))
            assertPdfError(
                InRamPdfHelper.decodeAndValidatePdfDataUri(bad),
                PdfErrorCode.INVALID_URI,
            )
        }
    }

    @Test
    fun extractEmbeddedPdfsSupportsMultiPdfAndBlocksXssAndFakePayloads() {
        val pdf1Uri = makePdfDataUri("%PDF-1.7\n%doc1\n%%EOF")
        val pdf2Uri = makePdfDataUri("%PDF-2.0\n%doc2\n%%EOF")
        val fakePdfUri = "data:application/pdf;base64,${Base64.getEncoder().encodeToString("NOT_A_PDF".toByteArray())}"

        val html = """
            <div>
                <embed src="$pdf1Uri" data-label="Tax Return 2026" />
                <embed src="javascript:alert(1)" data-label="XSS" />
                <object data="$fakePdfUri" title="Spoofed PDF"></object>
                <iframe src="https://evil.example/evil.pdf" title="Remote"></iframe>
                <script>var hidden = '<embed src="$pdf1Uri" data-label="HiddenInScript" />';</script>
                <a href="$pdf2Uri" title="Insurance Policy">Policy</a>
                <a href="data:application/pdf;base64,@@@bad@@@">Corrupt</a>
            </div>
        """.trimIndent()

        val extracted = InRamPdfHelper.extractEmbeddedPdfs(html)
        assertEquals(2, extracted.size)
        assertEquals("Tax Return 2026", extracted[0].label)
        assertEquals(pdf1Uri, extracted[0].dataUri)
        assertEquals(0, extracted[0].index)
        assertEquals("Insurance Policy", extracted[1].label)
        assertEquals(pdf2Uri, extracted[1].dataUri)
        assertEquals(1, extracted[1].index)

        // Standalone raw PDF data URI (uploaded PDF note format)
        val standalone = InRamPdfHelper.extractEmbeddedPdfs(pdf1Uri)
        assertEquals(1, standalone.size)
        assertEquals("Document 1", standalone[0].label)
        assertEquals(pdf1Uri, standalone[0].dataUri)
    }

    @Test
    fun pdfZoomRotationAndSafeBitmapSizingEnforceBounds() {
        assertEquals(1.0f, InRamPdfHelper.clampZoom(Float.NaN), 0.0001f)
        assertEquals(1.0f, InRamPdfHelper.clampZoom(Float.POSITIVE_INFINITY), 0.0001f)
        assertEquals(1.0f, InRamPdfHelper.clampZoom(0.25f), 0.0001f)
        assertEquals(3.0f, InRamPdfHelper.clampZoom(8.5f), 0.0001f)
        assertEquals(1.75f, InRamPdfHelper.clampZoom(1.75f), 0.0001f)

        assertEquals(0, InRamPdfHelper.normalizeRotationDegrees(0))
        assertEquals(90, InRamPdfHelper.normalizeRotationDegrees(90))
        assertEquals(180, InRamPdfHelper.normalizeRotationDegrees(180))
        assertEquals(270, InRamPdfHelper.normalizeRotationDegrees(270))
        assertEquals(0, InRamPdfHelper.normalizeRotationDegrees(360))
        assertEquals(270, InRamPdfHelper.normalizeRotationDegrees(-90))
        assertEquals(90, InRamPdfHelper.normalizeRotationDegrees(450))

        // Standard US Letter aspect ratio (612 x 792 pt)
        val (w, h) = InRamPdfHelper.computeSafePageBitmapSize(612, 792, 1000)
        assertEquals(1000, w)
        assertTrue(h in 1290..1298)

        // Extreme banner height must never exceed MAX_RENDER_PIXELS
        val (bigW, bigH) = InRamPdfHelper.computeSafePageBitmapSize(100, 50_000, 3600)
        assertTrue(bigW >= 1 && bigH >= 1)
        assertTrue(
            "Expected bitmap pixels <= MAX_RENDER_PIXELS, got ${bigW.toLong() * bigH.toLong()}",
            bigW.toLong() * bigH.toLong() <= InRamPdfHelper.MAX_RENDER_PIXELS.toLong(),
        )
    }

    // =========================================================================
    // 2. Ephemeral File Zero-Overwrite & Stale Directory Sweep
    // =========================================================================

    @Test
    fun secureWipeOverwritesEveryByteWithZerosBeforeDeletion() {
        val tempDir = Files.createTempDirectory("enotesmgr_wipe_test_").toFile()
        try {
            // Test multi-chunk file (> 64 KiB) to verify full-length zero overwrite loop
            val secretFile = File(tempDir, "secret_pdf.tmp")
            val payload = ByteArray(70_000) { idx -> ((idx % 251) + 1).toByte() }
            secretFile.writeBytes(payload)
            assertEquals(payload.size.toLong(), secretFile.length())

            // Overwrite without unlink so we can inspect raw on-disk bytes
            val overwritten = MediaCaptureHelper.secureWipeFile(secretFile, deleteAfterWipe = false)
            assertTrue(overwritten)
            assertTrue(secretFile.exists())
            val afterWipe = secretFile.readBytes()
            assertEquals(payload.size, afterWipe.size)
            assertTrue(
                "Every single byte on disk must be 0x00 after secure wipe",
                afterWipe.all { it == 0.toByte() },
            )

            // Now perform full wipe + delete
            val deleted = MediaCaptureHelper.secureWipeFile(secretFile, deleteAfterWipe = true)
            assertTrue(deleted)
            assertFalse("File must be deleted after secure wipe", secretFile.exists())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun sweepStaleEphemeralFilesPurgesNestedStaleTempFilesSafely() {
        val tempDir = Files.createTempDirectory("enotesmgr_sweep_test_").toFile()
        try {
            val nested = File(tempDir, "sub").apply { mkdirs() }
            val f1 = File(tempDir, "pdf_stale_1.tmp").apply { writeText("%PDF-1.7 secret 1") }
            val f2 = File(tempDir, "voice_stale_2.m4a").apply { writeText("secret audio bytes") }
            val f3 = File(nested, "cam_stale_3.jpg").apply { writeText("secret scan bytes") }

            val wipedCount = InRamPdfHelper.sweepStaleEphemeralFiles(tempDir)
            assertEquals(3, wipedCount)
            assertFalse(f1.exists())
            assertFalse(f2.exists())
            assertFalse(f3.exists())
            assertTrue("Root ephemeral directory remains intact", tempDir.exists())
            assertEquals(0, tempDir.listFiles()?.size ?: 0)

            // Idempotent & null/missing dir safe
            assertEquals(0, InRamPdfHelper.sweepStaleEphemeralFiles(tempDir))
            assertEquals(0, InRamPdfHelper.sweepStaleEphemeralFiles(null as File?))
            assertEquals(0, MediaCaptureHelper.sweepStaleEphemeralFiles(File(tempDir, "nonexistent")))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    // =========================================================================
    // 3. Paired Front/Back ID Card Extraction Heuristics (#31)
    // =========================================================================

    @Test
    fun pairedIdExtractionOrdersLabeledFrontBackAndHandlesUnlabeledSingleAndMulti() {
        val imgA = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA=="
        val imgB = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val imgC = "data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA="

        // Back appears before Front in HTML -> automatically normalized to [Front, Back]
        val reversedHtml = """
            <div>
                <span class="media-embed" contenteditable="false"><img src="$imgB" data-label="Driver License Back" alt="Back"></span>
                <span class="media-embed" contenteditable="false"><img src="$imgA" data-label="Driver License Front" alt="Front"></span>
            </div>
        """.trimIndent()
        val ordered = InRamPdfHelper.extractPairedIdImages(reversedHtml)
        assertEquals(2, ordered.size)
        assertEquals(imgA, ordered[0].src)
        assertEquals(IdCardSide.FRONT, ordered[0].sideHint)
        assertEquals(imgB, ordered[1].src)
        assertEquals(IdCardSide.BACK, ordered[1].sideHint)

        // Unlabeled 2-image pair -> auto-hinted FRONT (0) and BACK (1)
        val unlabeledPairHtml = """
            <span class="media-embed"><img src="$imgA"></span>
            <span class="media-embed"><img src="$imgB"></span>
        """.trimIndent()
        val unlabeled = InRamPdfHelper.extractPairedIdImages(unlabeledPairHtml)
        assertEquals(2, unlabeled.size)
        assertEquals(IdCardSide.FRONT, unlabeled[0].sideHint)
        assertEquals(IdCardSide.BACK, unlabeled[1].sideHint)
        assertEquals("Front (1 / 2)", InRamPdfHelper.formatIdSideBadge(0, unlabeled.size))
        assertEquals("Back (2 / 2)", InRamPdfHelper.formatIdSideBadge(1, unlabeled.size))

        // Single image
        val single = InRamPdfHelper.extractPairedIdImages("""<img src="$imgA" alt="Passport">""")
        assertEquals(1, single.size)
        assertEquals("Passport", single[0].label)
        assertEquals("Passport", InRamPdfHelper.formatIdSideBadge(0, 1, single[0].label))
        assertEquals("ID Card (1 / 1)", InRamPdfHelper.formatIdSideBadge(0, 1))

        // 3 images
        val multi = InRamPdfHelper.extractPairedIdImages(
            """<img src="$imgA"><img src="$imgB"><img src="$imgC">""",
        )
        assertEquals(3, multi.size)
        assertEquals("Side 1 / 3", InRamPdfHelper.formatIdSideBadge(0, 3))
        assertEquals("Side 3 / 3", InRamPdfHelper.formatIdSideBadge(2, 3))
    }

    @Test
    fun pairedIdExtractionRejectsSvgScriptsRemoteUrlsAndUiIcons() {
        val safeImg = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        val hostileHtml = """
            <div>
                <img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+" alt="SVG XSS" />
                <img src="javascript:alert(1)" alt="JS" />
                <img src="https://tracker.evil/pixel.png" alt="Remote Tracker" />
                <img src="$safeImg" class="ui-icon" alt="Toolbar Icon" />
                <img src="$safeImg" aria-hidden="true" alt="Decorative" />
                <img src="$safeImg" role="presentation" alt="Presentation" />
                <img src="$safeImg" data-ui-icon="1" alt="Data Icon" />
                <script>var x = '<img src="$safeImg" alt="InsideScript" />';</script>
                <template><img src="$safeImg" alt="InsideTemplate" /></template>
                <svg><img src="$safeImg" alt="InsideSvg" /></svg>
                <!-- <img src="$safeImg" alt="InsideComment" /> -->
                <img src="$safeImg" data-label="Real ID Front" />
                <script>var unclosed = '<img src="$safeImg" alt="UnclosedScript" />'
            </div>
        """.trimIndent()

        val extracted = InRamPdfHelper.extractPairedIdImages(hostileHtml)
        assertEquals(1, extracted.size)
        assertEquals("Real ID Front", extracted[0].label)
        assertEquals(IdCardSide.FRONT, extracted[0].sideHint)

        // Block-based extraction parity
        val blocks = listOf(
            NoteBlock.ParagraphBlock(segments = listOf(StyledSegment("ID Card"))),
            NoteBlock.ImageEmbedBlock(dataUrl = "data:image/svg+xml;base64,PHN2Zy8+", alt = "Evil SVG"),
            NoteBlock.AudioEmbedBlock(dataUrl = "data:audio/mp4;base64,AAAA"),
            NoteBlock.ImageEmbedBlock(dataUrl = safeImg, alt = "Back side"),
            NoteBlock.ImageEmbedBlock(dataUrl = safeImg, alt = "Front side"),
        )
        val fromBlocks = InRamPdfHelper.extractPairedIdImages(blocks)
        assertEquals(2, fromBlocks.size)
        assertEquals("Front side", fromBlocks[0].alt)
        assertEquals(IdCardSide.FRONT, fromBlocks[0].sideHint)
        assertEquals("Back side", fromBlocks[1].alt)
        assertEquals(IdCardSide.BACK, fromBlocks[1].sideHint)
    }

    // =========================================================================
    // 4. Camera Scanner EXIF Stripping, JPEG Validation & Scaling (#8)
    // =========================================================================

    @Test
    fun jpegExifStripperRemovesAllApp1ExifGpsXmpIptcComWhilePreservingValidImage() {
        val jfifPayload = byteArrayOf(
            'J'.code.toByte(), 'F'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(), 0x00,
            0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        )
        val exifGpsPayload = "Exif\u0000\u0000MM\u0000*GPS:37.7749,-122.4194|Pixel 9 Pro|2026:12:29"
            .toByteArray(StandardCharsets.ISO_8859_1)
        val xmpPayload = "http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta>SECRET_XMP</x:xmpmeta>"
            .toByteArray(StandardCharsets.UTF_8)
        val iptcPayload = "Photoshop 3.0\u0000IPTC-SECRET-AUTHOR".toByteArray(StandardCharsets.ISO_8859_1)
        val commentPayload = "Owner private camera comment".toByteArray(StandardCharsets.UTF_8)
        val dqtPayload = ByteArray(65) { 0x10 }
        val sof0Payload = byteArrayOf(0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00)
        val sosHeader = byteArrayOf(0x01, 0x01, 0x00, 0x00, 0x3F, 0x00)
        // Entropy scan containing byte-stuffed 0xFF 0x00 and restart marker 0xFF 0xD0!
        val scanData = byteArrayOf(
            0x12, 0x34, 0xFF.toByte(), 0x00, 0x56, 0xFF.toByte(), 0xD0.toByte(), 0x78, 0x9A.toByte(),
        )

        val dirtyJpeg = buildSyntheticJpeg(
            segments = listOf(
                0xE0 to jfifPayload,      // APP0 JFIF (keep)
                0xE1 to exifGpsPayload,   // APP1 EXIF/GPS (strip!)
                0xE1 to xmpPayload,       // APP1 XMP (strip!)
                0xED to iptcPayload,      // APP13 IPTC/Photoshop (strip!)
                0xFE to commentPayload,   // COM comment (strip!)
                0xDB to dqtPayload,       // DQT (keep)
                0xC0 to sof0Payload,      // SOF0 (keep)
            ),
            sosHeader = sosHeader,
            scanData = scanData,
        )

        assertTrue(MediaCaptureHelper.hasJpegExifApp1(dirtyJpeg))

        val result = MediaCaptureHelper.stripJpegExifAndValidate(dirtyJpeg)
        assertTrue("Expected valid JPEG: ${result.errorMessage}", result.isValidJpeg)
        assertTrue(result.hasExifApp1)
        assertTrue(result.hasXmpOrIptc)
        assertTrue(0xE1 in result.strippedSegmentMarkers)
        assertTrue(0xED in result.strippedSegmentMarkers)
        assertTrue(0xFE in result.strippedSegmentMarkers)

        val clean = result.cleanJpegBytes
        assertNotNull(clean)
        clean!!

        // Must preserve SOI (FF D8) and EOI (FF D9)
        assertEquals(0xFF, clean[0].toInt() and 0xFF)
        assertEquals(0xD8, clean[1].toInt() and 0xFF)
        assertEquals(0xFF, clean[clean.size - 2].toInt() and 0xFF)
        assertEquals(0xD9, clean[clean.size - 1].toInt() and 0xFF)

        // Zero EXIF APP1 markers survive!
        assertFalse(MediaCaptureHelper.hasJpegExifApp1(clean))

        // Zero sensitive metadata strings survive anywhere in clean JPEG bytes!
        val cleanLatin1 = String(clean, StandardCharsets.ISO_8859_1)
        assertTrue("APP0 JFIF must be preserved", cleanLatin1.contains("JFIF"))
        assertFalse(cleanLatin1.contains("Exif"))
        assertFalse(cleanLatin1.contains("GPS:37.7749"))
        assertFalse(cleanLatin1.contains("Pixel 9 Pro"))
        assertFalse(cleanLatin1.contains("SECRET_XMP"))
        assertFalse(cleanLatin1.contains("IPTC-SECRET"))
        assertFalse(cleanLatin1.contains("Owner private camera comment"))

        // Idempotent second pass reports zero metadata remaining
        val secondPass = MediaCaptureHelper.stripJpegExifAndValidate(clean)
        assertTrue(secondPass.isValidJpeg)
        assertFalse(secondPass.hasExifApp1)
        assertFalse(secondPass.hasXmpOrIptc)
        assertTrue(secondPass.strippedSegmentMarkers.isEmpty())
        assertArrayEquals(clean, secondPass.cleanJpegBytes)
    }

    @Test
    fun jpegExifStripperSafelyRejectsCorruptedTruncatedAndOversizedStreams() {
        // Empty & too short
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(ByteArray(0)).isValidJpeg)
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(byteArrayOf(0xFF.toByte(), 0xD8.toByte())).isValidJpeg)

        // Non-JPEG (PNG magic)
        val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(pngBytes).isValidJpeg)

        // Segment claiming length 500 on tiny buffer (must NOT throw IndexOutOfBoundsException)
        val truncatedSeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xE1.toByte(), 0x01, 0xF4.toByte(), 0x00, 0x01,
        )
        val truncRes = MediaCaptureHelper.stripJpegExifAndValidate(truncatedSeg)
        assertFalse(truncRes.isValidJpeg)
        assertNull(truncRes.cleanJpegBytes)

        // Segment with invalid length < 2 (DoS infinite-loop guard)
        val zeroLenSeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xE1.toByte(), 0x00, 0x01,
            0xFF.toByte(), 0xD9.toByte(),
        )
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(zeroLenSeg).isValidJpeg)

        // Truncated scan data missing EOI (0xFFD9)
        val missingEoi = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xDA.toByte(), 0x00, 0x04, 0x01, 0x02,
            0x11, 0x22, 0x33, 0x44,
        )
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(missingEoi).isValidJpeg)

        // Oversized JPEG rejected cleanly
        val tinyValid = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())
        assertTrue(MediaCaptureHelper.stripJpegExifAndValidate(tinyValid, maxBytes = 10).isValidJpeg)
        assertFalse(MediaCaptureHelper.stripJpegExifAndValidate(tinyValid, maxBytes = 2).isValidJpeg)
    }

    @Test
    fun imageScalingAndHtmlEmbedRoundTripMatchWebFormat() {
        // No upscaling for smaller images
        val small = MediaCaptureHelper.computeScaledDimensions(800, 600, maxEdge = 1600)
        assertEquals(800, small.width)
        assertEquals(600, small.height)

        // Downscales preserving aspect ratio
        val landscape = MediaCaptureHelper.computeScaledDimensions(4000, 3000, maxEdge = 1600)
        assertEquals(1600, landscape.width)
        assertEquals(1200, landscape.height)

        val portrait = MediaCaptureHelper.computeScaledDimensions(2000, 4000, maxEdge = 1600)
        assertEquals(800, portrait.width)
        assertEquals(1600, portrait.height)

        // Invalid dimensions clamp to (1, 1)
        assertEquals(1, MediaCaptureHelper.computeScaledDimensions(0, -5).width)
        assertEquals(1, MediaCaptureHelper.computeScaledDimensions(0, -5).height)

        // Pixel cap strictly below MAX_IMAGE_PIXELS
        val huge = MediaCaptureHelper.computeScaledDimensions(10_000, 10_000, maxEdge = 10_000)
        assertTrue(huge.width.toLong() * huge.height.toLong() < MediaCaptureHelper.MAX_IMAGE_PIXELS.toLong())

        // Web-compatible HTML snippet & EmbeddedMediaItem round-trip with HtmlCodec
        val sampleJpegUrl = "data:image/jpeg;base64,/9j/2wBDAA=="
        val captured = CapturedImageResult(
            dataUrl = sampleJpegUrl,
            mimeType = "image/jpeg",
            width = 1600,
            height = 1200,
            originalBytes = 200_000,
            compressedBytes = 42_000,
            exifStripped = true,
        )
        val item = captured.toEmbeddedMediaItem(alt = "Passport Scan")
        assertEquals(EmbeddedMediaKind.IMAGE, item.kind)
        assertEquals(sampleJpegUrl, item.dataUrl)
        assertEquals("Passport Scan", item.alt)

        val snippet = captured.toHtmlSnippet(alt = "Passport Scan")
        assertTrue(snippet.contains("class=\"media-embed\""))
        assertTrue(snippet.contains("contenteditable=\"false\""))
        val parsedBlocks = HtmlCodec.parseHtmlToBlocks(snippet)
        assertEquals(1, parsedBlocks.size)
        val imgBlock = parsedBlocks[0] as NoteBlock.ImageEmbedBlock
        assertEquals(sampleJpegUrl, imgBlock.dataUrl)
        assertEquals("Passport Scan", imgBlock.alt)

        // Unsafe SVG or javascript URI must produce empty HTML snippet
        assertEquals("", MediaCaptureHelper.buildImageEmbedHtml("data:image/svg+xml;base64,PHN2Zy8+"))
        assertEquals("", MediaCaptureHelper.buildImageEmbedHtml("javascript:alert(1)"))
    }

    // =========================================================================
    // 5. Voice Memo Data URI Validation, MIME Allowlist & Size Caps (#10)
    // =========================================================================

    @Test
    fun voiceMemoDataUriValidationSupportsAllowlistedMimesAndCodecStripping() {
        val sampleBytes = byteArrayOf(0x00, 0x00, 0x00, 0x18, 'f'.code.toByte(), 't'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte())
        val b64 = Base64.getEncoder().encodeToString(sampleBytes)

        val validCases = listOf(
            "data:audio/mp4;base64,$b64" to "audio/mp4",
            "data:audio/mp4;codecs=mp4a.40.2;base64,$b64" to "audio/mp4",
            "data:audio/webm;base64,$b64" to "audio/webm",
            "data:audio/webm;codecs=opus;base64,$b64" to "audio/webm",
            "data:audio/ogg;base64,$b64" to "audio/ogg",
            "data:audio/ogg;codecs=opus;base64,$b64" to "audio/ogg",
            "data:audio/mpeg;base64,$b64" to "audio/mpeg",
        )

        for ((uri, expectedMime) in validCases) {
            assertTrue("Expected safe audio URI: $uri", MediaCaptureHelper.isSafeAudioDataUri(uri))
            val parsed = MediaCaptureHelper.parseAndValidateAudioDataUri(uri)
            assertNotNull("Expected parsed audio for $uri", parsed)
            parsed!!
            assertEquals(expectedMime, parsed.mimeType)
            assertArrayEquals(sampleBytes, parsed.bytes)

            // Verify RAM wipe zeroes every byte in place
            parsed.wipe()
            assertTrue(parsed.bytes.all { it == 0.toByte() })
        }

        assertEquals("audio/mp4", MediaCaptureHelper.stripCodecParams("audio/mp4;codecs=mp4a.40.2"))
        assertEquals("audio/webm", MediaCaptureHelper.stripCodecParams("AUDIO/WEBM; codecs=opus"))
        assertEquals("0:00", MediaCaptureHelper.formatDuration(-500))
        assertEquals("0:00", MediaCaptureHelper.formatDuration(0))
        assertEquals("0:05", MediaCaptureHelper.formatDuration(5_400))
        assertEquals("1:23", MediaCaptureHelper.formatDuration(83_000))
    }

    @Test
    fun voiceMemoDataUriRejectsDisallowedMimesOversizedAndMalformedPayloads() {
        val validPayload = Base64.getEncoder().encodeToString(ByteArray(16) { 0x42 })

        val rejectedUris = listOf(
            "",
            "javascript:alert(1)",
            "https://evil.example/memo.m4a",
            "data:text/html;base64,$validPayload",
            "data:application/javascript;base64,$validPayload",
            "data:image/svg+xml;base64,$validPayload",
            "data:video/mp4;base64,$validPayload",
            "data:application/octet-stream;base64,$validPayload",
            "data:audio/mp4;base64,",
            "data:audio/mp4;base64,@@@not_base64@@@",
            "data:audio/mp4;base64,$validPayload\u0000",
            "data:audio/mp4;base64,$validPayload\n",
        )
        for (bad in rejectedUris) {
            assertNull("Disallowed URI should be rejected: $bad", MediaCaptureHelper.parseAndValidateAudioDataUri(bad))
        }

        // Exact size cap enforcement
        val cap = 128
        val atLimit = Base64.getEncoder().encodeToString(ByteArray(cap) { 0x11 })
        val overLimit = Base64.getEncoder().encodeToString(ByteArray(cap + 1) { 0x11 })

        val ok = MediaCaptureHelper.parseAndValidateAudioDataUri("data:audio/mp4;base64,$atLimit", maxBytes = cap)
        assertNotNull(ok)
        assertEquals(cap, ok!!.bytes.size)
        ok.wipe()

        assertNull(
            MediaCaptureHelper.parseAndValidateAudioDataUri("data:audio/mp4;base64,$overLimit", maxBytes = cap),
        )

        // VoiceMemoResult HTML round-trip parity with HtmlCodec
        val voiceUrl = "data:audio/mp4;base64,$validPayload"
        val voice = VoiceMemoResult(
            dataUrl = voiceUrl,
            mimeType = "audio/mp4",
            durationMs = 12_500L,
            byteCount = 16,
        )
        val embed = voice.toEmbeddedMediaItem()
        assertEquals(EmbeddedMediaKind.AUDIO, embed.kind)
        assertEquals(voiceUrl, embed.dataUrl)

        val html = voice.toHtmlSnippet()
        assertEquals(
            "<span class=\"media-embed\" contenteditable=\"false\"><audio controls src=\"$voiceUrl\"></audio></span>",
            html,
        )
        val blocks = HtmlCodec.parseHtmlToBlocks(html)
        assertEquals(1, blocks.size)
        assertEquals(voiceUrl, (blocks[0] as NoteBlock.AudioEmbedBlock).dataUrl)
        assertEquals("", MediaCaptureHelper.buildAudioEmbedHtml("javascript:alert(1)"))
    }

    // ---- Test Fixtures & Helpers ---------------------------------------------

    private fun makePdfDataUri(content: String): String {
        val bytes = content.toByteArray(StandardCharsets.US_ASCII)
        return "data:application/pdf;base64,${Base64.getEncoder().encodeToString(bytes)}"
    }

    private fun assertPdfError(result: Result<ByteArray>, expectedCode: PdfErrorCode) {
        assertTrue("Expected failure with $expectedCode but succeeded", result.isFailure)
        val ex = result.exceptionOrNull()
        assertTrue("Expected PdfViewerException, got $ex", ex is PdfViewerException)
        assertEquals(expectedCode, (ex as PdfViewerException).code)
    }

    private fun buildSyntheticJpeg(
        segments: List<Pair<Int, ByteArray>>,
        sosHeader: ByteArray,
        scanData: ByteArray,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        // SOI
        out.write(0xFF)
        out.write(0xD8)
        for ((marker, payload) in segments) {
            val segLen = payload.size + 2
            out.write(0xFF)
            out.write(marker)
            out.write((segLen shr 8) and 0xFF)
            out.write(segLen and 0xFF)
            out.write(payload)
        }
        // SOS
        val sosLen = sosHeader.size + 2
        out.write(0xFF)
        out.write(0xDA)
        out.write((sosLen shr 8) and 0xFF)
        out.write(sosLen and 0xFF)
        out.write(sosHeader)
        out.write(scanData)
        // EOI
        out.write(0xFF)
        out.write(0xD9)
        return out.toByteArray()
    }
}
