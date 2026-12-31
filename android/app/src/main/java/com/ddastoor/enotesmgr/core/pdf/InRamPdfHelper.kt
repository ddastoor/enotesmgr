package com.ddastoor.enotesmgr.core.pdf

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.Base64
import java.util.UUID
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Stable error classifications for in-RAM PDF validation and native [PdfRenderer] viewing (#31).
 */
enum class PdfErrorCode {
    EMPTY,
    INVALID_URI,
    INVALID_BASE64,
    NOT_PDF,
    TOO_LARGE,
    PASSWORD_PROTECTED,
    CORRUPTED,
    RENDER_FAILED,
    CLOSED,
}

/**
 * Typed exception carrying a stable [PdfErrorCode] and user-friendly message.
 */
class PdfViewerException(
    val code: PdfErrorCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Validated embedded PDF attachment extracted from note HTML or standalone PDF data URI.
 */
data class EmbeddedPdfItem(
    val dataUri: String,
    val label: String,
    val index: Int,
)

/**
 * Side classification hint for paired Front/Back ID Card Viewer (#31).
 */
enum class IdCardSide {
    FRONT,
    BACK,
    UNKNOWN,
}

/**
 * Validated embedded raster image extracted for the Paired Front/Back ID Card Viewer.
 */
data class PairedIdImage(
    val src: String,
    val alt: String,
    val label: String,
    val sideHint: IdCardSide = IdCardSide.UNKNOWN,
)

/**
 * In-RAM PDF validation, extraction, and Paired Front/Back ID Card heuristics (#31) for eNotesMgr.
 *
 * Security invariants:
 * - Zero writes to public `Downloads/`, `Documents/`, `MediaStore`, or external storage.
 * - Strict `%PDF-` magic-header validation, 25 MiB size guard, and XSS/scheme rejection.
 * - Ephemeral native [PdfRenderer] backing files live strictly inside app-private
 *   `noBackupFilesDir/ephemeral_pdf` with owner-only permissions and are zero-overwritten + deleted
 *   immediately on close and swept on startup/lock via [sweepStaleEphemeralFiles].
 */
object InRamPdfHelper {
    const val MAX_PDF_BYTES: Int = 25 * 1024 * 1024
    const val MAX_RENDER_PIXELS: Int = 12_000_000
    const val MIN_RENDER_WIDTH_PX: Int = 200
    const val MAX_RENDER_WIDTH_PX: Int = 3600

    const val PDF_MIN_ZOOM: Float = 1.0f
    const val PDF_MAX_ZOOM: Float = 3.0f
    const val PDF_DEFAULT_ZOOM: Float = 1.0f
    const val PDF_ZOOM_STEP: Float = 0.25f

    const val EPHEMERAL_PDF_DIR_NAME: String = "ephemeral_pdf"

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val PDF_DATA_URI_RE = Regex(
        "^data:application/pdf(?:;[a-z0-9.=+-]+)*;base64,([\\s\\S]+)$",
        RegexOption.IGNORE_CASE,
    )
    private val WHITESPACE_RE = Regex("\\s+")
    private val UI_ICON_CLASS_RE = Regex(
        "\\b(?:ui-icon|btn-icon|toolbar-icon|menu-icon|nav-icon|icon|emoji)\\b",
        RegexOption.IGNORE_CASE,
    )
    private val FRONT_HINT_RE = Regex(
        "\\b(?:front|obverse|side\\s*1|page\\s*1|photo\\s*side)\\b",
        RegexOption.IGNORE_CASE,
    )
    private val BACK_HINT_RE = Regex(
        "\\b(?:back|reverse|rear|side\\s*2|page\\s*2)\\b",
        RegexOption.IGNORE_CASE,
    )
    private val DANGEROUS_RAW_BLOCKS_RE = Regex(
        "<!--[\\s\\S]*?(?:-->|$)" +
            "|<script\\b[^>]*>[\\s\\S]*?(?:</script>|$)" +
            "|<style\\b[^>]*>[\\s\\S]*?(?:</style>|$)" +
            "|<svg\\b[^>]*>[\\s\\S]*?(?:</svg>|$)" +
            "|<template\\b[^>]*>[\\s\\S]*?(?:</template>|$)" +
            "|<noscript\\b[^>]*>[\\s\\S]*?(?:</noscript>|$)",
        RegexOption.IGNORE_CASE,
    )
    private val HTML_TAG_RE = Regex(
        "<(img|embed|object|iframe|a)\\b((?:[^\"'>]|\"[^\"]*\"|'[^']*')*)/?>",
        RegexOption.IGNORE_CASE,
    )
    private val HTML_ATTR_RE = Regex(
        "([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+)))?",
    )

    // ---- Pure-JVM PDF Validation & Math Helpers ------------------------------

    /**
     * Returns `true` when [bytes] begins with the `%PDF-` magic signature
     * (at offset 0, or immediately after a UTF-8 BOM `EF BB BF`).
     */
    fun isPdfMagicHeader(bytes: ByteArray): Boolean {
        if (bytes.size < 5) return false
        val offset = if (
            bytes.size >= 8 &&
            (bytes[0].toInt() and 0xFF) == 0xEF &&
            (bytes[1].toInt() and 0xFF) == 0xBB &&
            (bytes[2].toInt() and 0xFF) == 0xBF
        ) {
            3
        } else {
            0
        }
        return bytes[offset] == '%'.code.toByte() &&
            bytes[offset + 1] == 'P'.code.toByte() &&
            bytes[offset + 2] == 'D'.code.toByte() &&
            bytes[offset + 3] == 'F'.code.toByte() &&
            bytes[offset + 4] == '-'.code.toByte()
    }

    /**
     * Validate raw PDF bytes for non-emptiness, max size cap (default 25 MiB), and `%PDF-` magic header.
     */
    fun validatePdfBytes(
        bytes: ByteArray,
        maxBytes: Int = MAX_PDF_BYTES,
    ): Result<ByteArray> {
        if (bytes.isEmpty()) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.EMPTY,
                    "Unable to preview this PDF (file is empty).",
                ),
            )
        }
        if (maxBytes <= 0 || bytes.size > maxBytes) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.TOO_LARGE,
                    "This PDF exceeds the in-app preview size limit (${maxBytes / (1024 * 1024)} MB).",
                ),
            )
        }
        if (!isPdfMagicHeader(bytes)) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.NOT_PDF,
                    "Unable to preview this file (missing valid %PDF- header).",
                ),
            )
        }
        return Result.success(bytes)
    }

    /**
     * Decode and validate a `data:application/pdf;base64,...` URI into raw PDF bytes.
     * Checks size bounds BEFORE decoding to prevent oversized allocation OOMs, and zeroes
     * decoded bytes automatically if magic-header validation fails.
     */
    fun decodeAndValidatePdfDataUri(
        dataUri: String,
        maxBytes: Int = MAX_PDF_BYTES,
    ): Result<ByteArray> {
        val trimmed = dataUri.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.EMPTY,
                    "Unable to preview this PDF (empty data URI).",
                ),
            )
        }
        if (CONTROL_CHAR_RE.containsMatchIn(trimmed)) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.INVALID_URI,
                    "Rejected PDF data URI containing unsafe control characters.",
                ),
            )
        }
        val match = PDF_DATA_URI_RE.matchEntire(trimmed)
            ?: return Result.failure(
                PdfViewerException(
                    PdfErrorCode.INVALID_URI,
                    "Unsupported or unsafe PDF URI (expected data:application/pdf;base64,...).",
                ),
            )

        val compactPayload = WHITESPACE_RE.replace(match.groupValues[1], "")
        if (compactPayload.isEmpty()) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.EMPTY,
                    "Unable to preview this PDF (base64 payload is empty).",
                ),
            )
        }

        val estimatedBytes = MediaCaptureHelper.estimateBase64DecodedBytes(compactPayload)
        if (estimatedBytes <= 0L) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.INVALID_BASE64,
                    "Unable to preview this PDF (malformed base64 payload).",
                ),
            )
        }
        if (maxBytes <= 0 || estimatedBytes > maxBytes.toLong()) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.TOO_LARGE,
                    "This PDF exceeds the in-app preview size limit.",
                ),
            )
        }

        val decoded = try {
            Base64.getDecoder().decode(compactPayload)
        } catch (e: IllegalArgumentException) {
            return Result.failure(
                PdfViewerException(
                    PdfErrorCode.INVALID_BASE64,
                    "Unable to preview this PDF (malformed base64 encoding).",
                    e,
                ),
            )
        }

        val validated = validatePdfBytes(decoded, maxBytes)
        if (validated.isFailure) {
            decoded.fill(0)
        }
        return validated
    }

    /**
     * Quick check whether [value] looks like a `data:application/pdf;base64,...` URI without control chars.
     */
    fun isPdfDataUri(value: String?): Boolean {
        if (value.isNullOrBlank()) return false
        val trimmed = value.trim()
        if (CONTROL_CHAR_RE.containsMatchIn(trimmed)) return false
        return PDF_DATA_URI_RE.matches(trimmed)
    }

    /**
     * Clamp zoom factor cleanly into `[PDF_MIN_ZOOM, PDF_MAX_ZOOM]` (`1.0x..3.0x`).
     */
    fun clampZoom(scale: Float): Float {
        if (!scale.isFinite()) return PDF_DEFAULT_ZOOM
        val clamped = scale.coerceIn(PDF_MIN_ZOOM, PDF_MAX_ZOOM)
        return (clamped * 1000f).roundToInt() / 1000f
    }

    /**
     * Snap any rotation angle in degrees into canonical `0`, `90`, `180`, or `270`
     * (exact parity with `www/js/lib/pdfViewer.js#normalizeRotation`).
     */
    fun normalizeRotationDegrees(degrees: Int): Int {
        val snapped = ((degrees + if (degrees >= 0) 45 else -45) / 90) * 90
        return ((snapped % 360) + 360) % 360
    }

    /**
     * Compute safe integer bitmap dimensions `(widthPx, heightPx)` for a PDF page
     * while preserving aspect ratio and capping total pixels to `<= maxPixels` to prevent OOM.
     */
    fun computeSafePageBitmapSize(
        pageWidthPt: Int,
        pageHeightPt: Int,
        targetWidthPx: Int,
        maxPixels: Int = MAX_RENDER_PIXELS,
    ): Pair<Int, Int> {
        val safeW = max(1, pageWidthPt)
        val safeH = max(1, pageHeightPt)
        val clampedTargetW = targetWidthPx.coerceIn(MIN_RENDER_WIDTH_PX, MAX_RENDER_WIDTH_PX)
        val aspect = safeH.toDouble() / safeW.toDouble()

        var outW = clampedTargetW
        var outH = max(1, (outW * aspect).roundToInt())

        val pixelCap = max(1, maxPixels)
        val totalPixels = outW.toLong() * outH.toLong()
        if (totalPixels > pixelCap.toLong()) {
            val scale = sqrt(pixelCap.toDouble() / totalPixels.toDouble())
            outW = max(1, floor(outW * scale).toInt())
            outH = max(1, floor(outH * scale).toInt())
            if (outW.toLong() * outH.toLong() > pixelCap.toLong()) {
                if (outW >= outH) {
                    outW = max(1, pixelCap / outH)
                } else {
                    outH = max(1, pixelCap / outW)
                }
            }
        }
        return outW to outH
    }

    /**
     * Format the side indicator badge for the Front/Back ID Card Viewer,
     * matching `www/js/lib/pdfViewer.js#formatIdSideBadge`.
     */
    fun formatIdSideBadge(index: Int, total: Int, customLabel: String = ""): String {
        val safeTotal = max(1, total)
        val safeIndex = index.coerceIn(0, safeTotal - 1)
        val trimmedLabel = customLabel.trim()
        if (safeTotal == 1) {
            return if (trimmedLabel.isNotEmpty()) trimmedLabel else "ID Card (1 / 1)"
        }
        if (safeTotal == 2) {
            val sideName = when {
                trimmedLabel.isNotEmpty() -> trimmedLabel
                safeIndex == 0 -> "Front"
                else -> "Back"
            }
            return "$sideName (${safeIndex + 1} / 2)"
        }
        return if (trimmedLabel.isNotEmpty()) {
            "$trimmedLabel (${safeIndex + 1} / $safeTotal)"
        } else {
            "Side ${safeIndex + 1} / $safeTotal"
        }
    }

    // ---- Pure-JVM HTML Extraction (Embedded PDFs & Paired Front/Back IDs) ----

    /**
     * Extract all valid `data:application/pdf;base64,...` items from note HTML (or a raw standalone
     * PDF data URI). Strictly rejects `javascript:`, external URLs, HTML/SVG data URIs, malformed
     * base64, non-PDF magic bytes, oversized payloads, and tags hidden inside `<script>`/`<svg>`.
     */
    fun extractEmbeddedPdfs(
        html: String,
        maxBytes: Int = MAX_PDF_BYTES,
    ): List<EmbeddedPdfItem> {
        val trimmed = html.trim()
        if (trimmed.isEmpty()) return emptyList()

        // Support standalone uploaded PDF notes stored directly as a raw data: URI.
        if (trimmed.startsWith("data:", ignoreCase = true) && !trimmed.contains('<')) {
            val verified = decodeAndValidatePdfDataUri(trimmed, maxBytes)
            val bytes = verified.getOrNull() ?: return emptyList()
            bytes.fill(0)
            return listOf(EmbeddedPdfItem(dataUri = trimmed, label = "Document 1", index = 0))
        }

        val cleanedHtml = stripDangerousRawBlocks(html)
        val results = ArrayList<EmbeddedPdfItem>()
        for (match in HTML_TAG_RE.findAll(cleanedHtml)) {
            val tag = match.groupValues[1].lowercase()
            if (tag == "img") continue
            val attrs = parseHtmlAttributes(match.groupValues[2])
            val rawUri = when (tag) {
                "object" -> attrs["data"] ?: attrs["src"]
                "a" -> attrs["href"]
                else -> attrs["src"]
            }?.trim() ?: continue

            val verified = decodeAndValidatePdfDataUri(rawUri, maxBytes)
            val bytes = verified.getOrNull() ?: continue
            bytes.fill(0)

            val idx = results.size
            val label = firstNonBlank(
                attrs["data-label"],
                attrs["title"],
                attrs["aria-label"],
                attrs["alt"],
            ) ?: "Document ${idx + 1}"

            results.add(
                EmbeddedPdfItem(
                    dataUri = rawUri,
                    label = label,
                    index = idx,
                ),
            )
        }
        return results
    }

    /**
     * Extract valid embedded raster images (`data:image/` non-SVG) from note HTML for the
     * Paired Front/Back ID Card Viewer, matching `www/js/lib/pdfViewer.js` filtering and
     * applying smart Front/Back ordering heuristics.
     */
    fun extractPairedIdImages(html: String): List<PairedIdImage> {
        if (html.isBlank()) return emptyList()

        val cleanedHtml = stripDangerousRawBlocks(html)
        val extracted = ArrayList<PairedIdImage>()
        for (match in HTML_TAG_RE.findAll(cleanedHtml)) {
            if (!match.groupValues[1].equals("img", ignoreCase = true)) continue
            val attrs = parseHtmlAttributes(match.groupValues[2])
            if (isUiIconAttributes(attrs)) continue

            val rawSrc = attrs["src"]?.trim() ?: continue
            if (!MediaCaptureHelper.isSafeImageDataUri(rawSrc)) continue

            val alt = attrs["alt"]?.trim().orEmpty()
            val label = firstNonBlank(attrs["data-label"], attrs["title"], alt).orEmpty()
            val sideHint = inferIdCardSide(label, alt)
            extracted.add(
                PairedIdImage(
                    src = rawSrc,
                    alt = alt,
                    label = label,
                    sideHint = sideHint,
                ),
            )
        }
        return normalizePairedIdImages(extracted)
    }

    /**
     * Extract valid embedded raster images directly from structured [NoteBlock]s for the
     * Paired Front/Back ID Card Viewer.
     */
    fun extractPairedIdImages(blocks: List<NoteBlock>): List<PairedIdImage> {
        if (blocks.isEmpty()) return emptyList()
        val extracted = ArrayList<PairedIdImage>()
        for (block in blocks) {
            if (block is NoteBlock.ImageEmbedBlock) {
                val src = block.dataUrl.trim()
                if (!MediaCaptureHelper.isSafeImageDataUri(src)) continue
                val alt = block.alt.trim()
                extracted.add(
                    PairedIdImage(
                        src = src,
                        alt = alt,
                        label = alt,
                        sideHint = inferIdCardSide(alt, alt),
                    ),
                )
            }
        }
        return normalizePairedIdImages(extracted)
    }

    private fun normalizePairedIdImages(items: List<PairedIdImage>): List<PairedIdImage> {
        if (items.size != 2) return items
        val first = items[0]
        val second = items[1]

        return when {
            first.sideHint == IdCardSide.BACK && second.sideHint == IdCardSide.FRONT -> {
                listOf(second, first)
            }
            first.sideHint == IdCardSide.BACK && second.sideHint == IdCardSide.UNKNOWN -> {
                listOf(second.copy(sideHint = IdCardSide.FRONT), first)
            }
            first.sideHint == IdCardSide.UNKNOWN && second.sideHint == IdCardSide.FRONT -> {
                listOf(second, first.copy(sideHint = IdCardSide.BACK))
            }
            first.sideHint == IdCardSide.UNKNOWN && second.sideHint == IdCardSide.UNKNOWN -> {
                listOf(
                    first.copy(sideHint = IdCardSide.FRONT),
                    second.copy(sideHint = IdCardSide.BACK),
                )
            }
            first.sideHint == IdCardSide.FRONT && second.sideHint == IdCardSide.UNKNOWN -> {
                listOf(first, second.copy(sideHint = IdCardSide.BACK))
            }
            first.sideHint == IdCardSide.UNKNOWN && second.sideHint == IdCardSide.BACK -> {
                listOf(first.copy(sideHint = IdCardSide.FRONT), second)
            }
            else -> items
        }
    }

    private fun inferIdCardSide(label: String, alt: String): IdCardSide {
        val combined = "$label $alt".trim()
        if (combined.isEmpty()) return IdCardSide.UNKNOWN
        val hasFront = FRONT_HINT_RE.containsMatchIn(combined)
        val hasBack = BACK_HINT_RE.containsMatchIn(combined)
        return when {
            hasFront && !hasBack -> IdCardSide.FRONT
            hasBack && !hasFront -> IdCardSide.BACK
            else -> IdCardSide.UNKNOWN
        }
    }

    private fun stripDangerousRawBlocks(html: String): String =
        DANGEROUS_RAW_BLOCKS_RE.replace(html, "")

    private fun parseHtmlAttributes(rawAttrs: String): Map<String, String> {
        if (rawAttrs.isBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (match in HTML_ATTR_RE.findAll(rawAttrs)) {
            val name = match.groupValues[1].lowercase()
            val value = when {
                match.groups[2] != null -> decodeBasicHtmlEntities(match.groupValues[2])
                match.groups[3] != null -> decodeBasicHtmlEntities(match.groupValues[3])
                match.groups[4] != null -> decodeBasicHtmlEntities(match.groupValues[4])
                else -> ""
            }
            map[name] = value
        }
        return map
    }

    private fun decodeBasicHtmlEntities(input: String): String {
        if (!input.contains('&')) return input
        return input
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    }

    private fun isUiIconAttributes(attrs: Map<String, String>): Boolean {
        if (attrs["aria-hidden"]?.trim().equals("true", ignoreCase = true)) return true
        val role = attrs["role"]?.trim()?.lowercase().orEmpty()
        if (role == "presentation" || role == "none") return true
        if (attrs.containsKey("data-ui-icon") || attrs.containsKey("data-icon")) return true
        val cls = attrs["class"].orEmpty()
        if (cls.isNotBlank() && UI_ICON_CLASS_RE.containsMatchIn(cls)) return true
        return false
    }

    private fun firstNonBlank(vararg values: String?): String? =
        values.firstOrNull { !it.isNullOrBlank() }?.trim()

    // ---- Ephemeral PDF Storage & Crash Sweep ---------------------------------

    /**
     * Resolve app-private `noBackupFilesDir/ephemeral_pdf` (fallback `cacheDir/ephemeral_pdf`).
     * Never uses public `Downloads/` or external storage.
     */
    fun getEphemeralPdfDir(context: Context): File =
        MediaCaptureHelper.resolvePrivateEphemeralDir(context, EPHEMERAL_PDF_DIR_NAME)

    /**
     * Securely zero-overwrite and delete all stale ephemeral PDF files inside [dir].
     * Call on app startup, lock, or Privacy Curtain cleanup in case of prior abrupt crash.
     */
    fun sweepStaleEphemeralFiles(dir: File?): Int =
        MediaCaptureHelper.sweepStaleEphemeralFiles(dir)

    /**
     * Convenience overload sweeping stale ephemeral PDF files from app-private storage.
     */
    fun sweepStaleEphemeralFiles(context: Context): Int =
        runCatching { sweepStaleEphemeralFiles(getEphemeralPdfDir(context)) }.getOrDefault(0)
}

/**
 * Ephemeral native Android [PdfRenderer] session (#31) with zero leakage to public `Downloads/`.
 *
 * Lifecycle & security contract:
 * - Writes validated PDF bytes strictly into an owner-only file inside `noBackupFilesDir/ephemeral_pdf`.
 * - [close] synchronously closes [PdfRenderer], closes [ParcelFileDescriptor], zero-overwrites
 *   and unlinks the ephemeral file, AND zeroes the source `ByteArray` when [zeroSourceOnClose] is true.
 * - Call [close] immediately on sheet dismiss, `onDispose()`, or Privacy Curtain engagement.
 */
class EphemeralPdfSession private constructor(
    private val tempFile: File,
    private val fileDescriptor: ParcelFileDescriptor,
    private val renderer: PdfRenderer,
    private val sourceBytes: ByteArray?,
    private val zeroSourceOnClose: Boolean,
) : Closeable {
    private val lock = Any()

    @Volatile
    private var closed: Boolean = false

    val pageCount: Int = renderer.pageCount

    val isClosed: Boolean
        get() = closed

    /**
     * Render a single 0-based page to an opaque white-backed [Bitmap] at [targetWidthPx]
     * (bounded by [InRamPdfHelper.MAX_RENDER_PIXELS]) with optional clockwise [rotationDegrees].
     */
    fun renderPage(
        pageIndex: Int,
        targetWidthPx: Int,
        rotationDegrees: Int = 0,
    ): Bitmap = synchronized(lock) {
        if (closed) {
            throw PdfViewerException(PdfErrorCode.CLOSED, "PDF session is already closed.")
        }
        if (pageIndex !in 0 until pageCount) {
            throw IndexOutOfBoundsException("PDF page index $pageIndex out of bounds (0..${pageCount - 1})")
        }

        val normalizedRot = InRamPdfHelper.normalizeRotationDegrees(rotationDegrees)
        var bitmap: Bitmap? = null
        var rotated: Bitmap? = null
        try {
            val page = renderer.openPage(pageIndex)
            try {
                val (widthPx, heightPx) = InRamPdfHelper.computeSafePageBitmapSize(
                    pageWidthPt = page.width,
                    pageHeightPt = page.height,
                    targetWidthPx = targetWidthPx,
                )
                bitmap = Bitmap.createBitmap(widthPx, heightPx, Bitmap.Config.ARGB_8888)
                Canvas(bitmap!!).drawColor(Color.WHITE)
                page.render(
                    bitmap!!,
                    null,
                    null,
                    PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY,
                )
            } finally {
                runCatching { page.close() }
            }

            val base = bitmap ?: throw PdfViewerException(
                PdfErrorCode.RENDER_FAILED,
                "Failed to allocate PDF page bitmap.",
            )
            if (normalizedRot == 0) {
                return@synchronized base
            }

            val matrix = Matrix().apply { postRotate(normalizedRot.toFloat()) }
            rotated = Bitmap.createBitmap(base, 0, 0, base.width, base.height, matrix, true)
            if (rotated !== base && !base.isRecycled) {
                base.recycle()
            }
            bitmap = null
            return@synchronized rotated!!
        } catch (e: PdfViewerException) {
            bitmap?.let { if (!it.isRecycled) it.recycle() }
            rotated?.let { if (!it.isRecycled) it.recycle() }
            throw e
        } catch (e: Exception) {
            bitmap?.let { if (!it.isRecycled) it.recycle() }
            rotated?.let { if (!it.isRecycled) it.recycle() }
            throw PdfViewerException(
                PdfErrorCode.RENDER_FAILED,
                "Unable to render PDF page ${pageIndex + 1}.",
                e,
            )
        }
    }

    /**
     * Close [PdfRenderer] & [ParcelFileDescriptor], zero-overwrite + delete the ephemeral temp file,
     * and zero the source byte buffer. Idempotent and safe to call multiple times.
     */
    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            runCatching { renderer.close() }
            runCatching { fileDescriptor.close() }
            MediaCaptureHelper.secureWipeFile(tempFile, deleteAfterWipe = true)
            if (zeroSourceOnClose) {
                sourceBytes?.fill(0)
            }
        }
    }

    companion object {
        /**
         * Decode and validate a `data:application/pdf;base64,...` URI and open an [EphemeralPdfSession].
         * Decoded bytes are automatically zeroed on [close] or any open failure.
         */
        fun openFromDataUri(
            context: Context,
            dataUri: String,
            maxBytes: Int = InRamPdfHelper.MAX_PDF_BYTES,
        ): EphemeralPdfSession {
            val decoded = InRamPdfHelper.decodeAndValidatePdfDataUri(dataUri, maxBytes)
                .getOrElse { throw it }
            return openFromBytes(
                context = context,
                pdfBytes = decoded,
                zeroSourceOnClose = true,
                maxBytes = maxBytes,
            )
        }

        /**
         * Validate raw PDF bytes and open an [EphemeralPdfSession] backed strictly by app-private
         * `noBackupFilesDir/ephemeral_pdf`.
         */
        fun openFromBytes(
            context: Context,
            pdfBytes: ByteArray,
            zeroSourceOnClose: Boolean = true,
            maxBytes: Int = InRamPdfHelper.MAX_PDF_BYTES,
        ): EphemeralPdfSession = openFromBytesInDir(
            ephemeralDir = InRamPdfHelper.getEphemeralPdfDir(context),
            pdfBytes = pdfBytes,
            zeroSourceOnClose = zeroSourceOnClose,
            maxBytes = maxBytes,
        )

        /**
         * Validate raw PDF bytes and open an [EphemeralPdfSession] inside [ephemeralDir].
         */
        fun openFromBytesInDir(
            ephemeralDir: File,
            pdfBytes: ByteArray,
            zeroSourceOnClose: Boolean = true,
            maxBytes: Int = InRamPdfHelper.MAX_PDF_BYTES,
        ): EphemeralPdfSession {
            val validated = InRamPdfHelper.validatePdfBytes(pdfBytes, maxBytes)
            if (validated.isFailure) {
                if (zeroSourceOnClose) pdfBytes.fill(0)
                throw validated.exceptionOrNull()!!
            }

            if (!ephemeralDir.exists()) {
                ephemeralDir.mkdirs()
            }

            val tempFile = File(ephemeralDir, "pdf_${UUID.randomUUID()}.tmp")
            var pfd: ParcelFileDescriptor? = null
            var pdfRenderer: PdfRenderer? = null
            try {
                if (tempFile.createNewFile()) {
                    MediaCaptureHelper.applyOwnerOnlyPermissions(tempFile)
                }
                FileOutputStream(tempFile).use { fos ->
                    fos.write(pdfBytes)
                    fos.flush()
                    runCatching { fos.fd.sync() }
                }

                pfd = ParcelFileDescriptor.open(tempFile, ParcelFileDescriptor.MODE_READ_ONLY)
                pdfRenderer = try {
                    PdfRenderer(pfd)
                } catch (sec: SecurityException) {
                    throw PdfViewerException(
                        PdfErrorCode.PASSWORD_PROTECTED,
                        "This PDF is password-protected and cannot be previewed in-app.",
                        sec,
                    )
                } catch (io: IOException) {
                    throw PdfViewerException(
                        PdfErrorCode.CORRUPTED,
                        "Unable to preview this PDF (file may be corrupted or unsupported).",
                        io,
                    )
                }

                if (pdfRenderer.pageCount <= 0) {
                    throw PdfViewerException(
                        PdfErrorCode.EMPTY,
                        "Unable to preview this PDF (document contains no pages).",
                    )
                }

                return EphemeralPdfSession(
                    tempFile = tempFile,
                    fileDescriptor = pfd,
                    renderer = pdfRenderer,
                    sourceBytes = pdfBytes,
                    zeroSourceOnClose = zeroSourceOnClose,
                )
            } catch (e: Exception) {
                runCatching { pdfRenderer?.close() }
                runCatching { pfd?.close() }
                MediaCaptureHelper.secureWipeFile(tempFile, deleteAfterWipe = true)
                if (zeroSourceOnClose) {
                    pdfBytes.fill(0)
                }
                if (e is PdfViewerException) throw e
                throw PdfViewerException(
                    PdfErrorCode.CORRUPTED,
                    "Unable to preview this PDF.",
                    e,
                )
            }
        }
    }
}
