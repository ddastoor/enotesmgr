package com.ddastoor.enotesmgr.core.share

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.pdf.PdfErrorCode
import com.ddastoor.enotesmgr.core.pdf.PdfViewerException
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Base64
import java.util.Locale

/**
 * Static launcher shortcut actions defined in `res/xml/shortcuts.xml`.
 */
enum class LauncherShortcutAction {
    QUICK_SEARCH,
    QUICK_SCRATCHPAD,
    NEW_NOTE,
    LOCK_VAULT,
}

/**
 * Validated, EXIF-stripped image item received via Android Share Target.
 */
data class SharedImageItem(
    val fileName: String,
    val dataUrl: String,
    val mimeType: String,
    val exifStripped: Boolean,
)

/**
 * Validated in-RAM payload received via `ACTION_SEND` / `ACTION_SEND_MULTIPLE`.
 * Security invariant: strictly volatile RAM only; call [wipe] on dismiss/lock/completion.
 */
sealed interface IncomingSharePayload {
    val subject: String?

    data class PlainText(
        val text: String,
        override val subject: String? = null,
    ) : IncomingSharePayload

    data class Images(
        val items: List<SharedImageItem>,
        override val subject: String? = null,
    ) : IncomingSharePayload

    data class PdfDocument(
        val fileName: String,
        val bytes: ByteArray,
        override val subject: String? = null,
    ) : IncomingSharePayload {
        fun wipe() {
            Arrays.fill(bytes, 0.toByte())
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is PdfDocument) return false
            return fileName == other.fileName &&
                bytes.contentEquals(other.bytes) &&
                subject == other.subject
        }

        override fun hashCode(): Int {
            var result = fileName.hashCode()
            result = 31 * result + bytes.contentHashCode()
            result = 31 * result + (subject?.hashCode() ?: 0)
            return result
        }
    }

    fun wipeSensitiveBytes() {
        if (this is PdfDocument) {
            wipe()
        }
    }
}

enum class ShareErrorCode {
    UNSUPPORTED_MIME,
    EMPTY_PAYLOAD,
    TEXT_TOO_LARGE,
    TOO_MANY_IMAGES,
    IMAGE_TOO_LARGE,
    INVALID_IMAGE,
    PDF_TOO_LARGE,
    INVALID_PDF,
    UNSAFE_URI,
    READ_FAILED,
}

sealed interface ShareParseResult {
    data class Success(val payload: IncomingSharePayload) : ShareParseResult
    data class Error(val code: ShareErrorCode, val message: String) : ShareParseResult
    data object Ignored : ShareParseResult
}

/**
 * Security-hardened parser for incoming Android Share Target intents (`ACTION_SEND`,
 * `ACTION_SEND_MULTIPLE`) and static launcher App Shortcuts (`shortcuts.xml`).
 *
 * Security invariants:
 * - Strictly accepts `content://` URIs only (blocks `file://`, `javascript:`, `data:`, `http://`).
 * - Enforces hard streaming size caps BEFORE allocating full buffers (512 KB text, 20 MiB images,
 *   25 MiB PDFs, max 10 images per batch).
 * - Rejects SVG images, non-PDF magic bytes, and empty/malformed payloads.
 * - Strips EXIF/GPS metadata from shared images via [MediaCaptureHelper] and validates shared PDFs
 *   via [InRamPdfHelper].
 */
object ShareIntentParser {

    const val ACTION_SHORTCUT_QUICK_SEARCH: String = "com.ddastoor.enotesmgr.action.QUICK_SEARCH"
    const val ACTION_SHORTCUT_QUICK_SCRATCHPAD: String = "com.ddastoor.enotesmgr.action.QUICK_SCRATCHPAD"
    const val ACTION_SHORTCUT_NEW_NOTE: String = "com.ddastoor.enotesmgr.action.NEW_NOTE"
    const val ACTION_SHORTCUT_LOCK_VAULT: String = "com.ddastoor.enotesmgr.action.LOCK_VAULT"
    const val ACTION_AUTOFILL_SAVE_PROMPT: String = "com.ddastoor.enotesmgr.action.AUTOFILL_SAVE_PROMPT"

    const val MAX_SHARED_TEXT_BYTES: Int = 512 * 1024
    const val MAX_SHARED_IMAGES: Int = 10
    const val MAX_SHARED_IMAGE_BYTES: Int = MediaCaptureHelper.MAX_IMAGE_DECODED_BYTES
    const val MAX_SHARED_PDF_BYTES: Int = InRamPdfHelper.MAX_PDF_BYTES
    private const val MAX_SUBJECT_LENGTH: Int = 120
    private const val MAX_FILENAME_LENGTH: Int = 96

    // Strip dangerous C0/DEL control chars while preserving \n, \r, \t for formatted text.
    private val UNSAFE_TEXT_CTRL_RE = Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F]")
    private val ALL_CTRL_RE = Regex("[\\u0000-\\u001F\\u007F]")
    private val FILENAME_UNSAFE_RE = Regex("[/\\\\:*?\"<>|\\u0000-\\u001F\\u007F]")

    /**
     * Parse a static launcher shortcut action string into [LauncherShortcutAction].
     */
    fun parseShortcutAction(action: String?): LauncherShortcutAction? = when (action?.trim()) {
        ACTION_SHORTCUT_QUICK_SEARCH -> LauncherShortcutAction.QUICK_SEARCH
        ACTION_SHORTCUT_QUICK_SCRATCHPAD -> LauncherShortcutAction.QUICK_SCRATCHPAD
        ACTION_SHORTCUT_NEW_NOTE -> LauncherShortcutAction.NEW_NOTE
        ACTION_SHORTCUT_LOCK_VAULT -> LauncherShortcutAction.LOCK_VAULT
        else -> null
    }

    /**
     * Returns `true` strictly for `content://` URIs (blocks `file://` local-file disclosure and
     * unsafe schemes).
     */
    fun isSafeShareUriScheme(scheme: String?): Boolean =
        scheme?.trim()?.equals("content", ignoreCase = true) == true

    /**
     * Validate whether `(action, mimeType)` is an accepted Share Target MIME type.
     * Returns `null` if valid, or [ShareErrorCode.UNSUPPORTED_MIME] if rejected.
     */
    fun validateShareMimeType(action: String?, mimeType: String?): ShareErrorCode? {
        val cleanMime = MediaCaptureHelper.stripCodecParams(mimeType, fallback = "")
        if (cleanMime.isEmpty()) return ShareErrorCode.UNSUPPORTED_MIME

        return when (action) {
            Intent.ACTION_SEND -> when {
                cleanMime == "text/plain" -> null
                cleanMime == "application/pdf" -> null
                cleanMime == "image/*" -> null
                cleanMime.startsWith("image/") && !cleanMime.startsWith("image/svg") &&
                    cleanMime in MediaCaptureHelper.ALLOWED_IMAGE_MIMES -> null
                else -> ShareErrorCode.UNSUPPORTED_MIME
            }

            Intent.ACTION_SEND_MULTIPLE -> when {
                cleanMime == "image/*" -> null
                cleanMime.startsWith("image/") && !cleanMime.startsWith("image/svg") &&
                    cleanMime in MediaCaptureHelper.ALLOWED_IMAGE_MIMES -> null
                else -> ShareErrorCode.UNSUPPORTED_MIME
            }

            else -> ShareErrorCode.UNSUPPORTED_MIME
        }
    }

    /**
     * Pure-JVM validator for shared plain text payloads (enforces non-empty and 512 KB UTF-8 cap).
     */
    fun validateSharedText(
        rawText: String?,
        rawSubject: String? = null,
    ): ShareParseResult {
        if (rawText == null) {
            return ShareParseResult.Error(ShareErrorCode.EMPTY_PAYLOAD, "Shared text is empty.")
        }
        val sanitized = UNSAFE_TEXT_CTRL_RE.replace(rawText, "")
            .replace("\r\n", "\n")
            .replace('\r', '\n')
            .trim()
        if (sanitized.isEmpty()) {
            return ShareParseResult.Error(ShareErrorCode.EMPTY_PAYLOAD, "Shared text is empty.")
        }
        val utf8Len = sanitized.toByteArray(StandardCharsets.UTF_8).size
        if (utf8Len > MAX_SHARED_TEXT_BYTES) {
            return ShareParseResult.Error(
                ShareErrorCode.TEXT_TOO_LARGE,
                "Shared text exceeds the 512 KB limit.",
            )
        }
        val cleanSubject = sanitizeSubject(rawSubject)
        return ShareParseResult.Success(
            IncomingSharePayload.PlainText(
                text = sanitized,
                subject = cleanSubject,
            ),
        )
    }

    /**
     * Pure-JVM validator for shared PDF bytes using [InRamPdfHelper.validatePdfBytes].
     * Zeroes [bytes] automatically if validation fails.
     */
    fun validateSharedPdf(
        fileName: String?,
        bytes: ByteArray,
        subject: String? = null,
    ): ShareParseResult {
        val validated = InRamPdfHelper.validatePdfBytes(bytes, MAX_SHARED_PDF_BYTES)
        if (validated.isFailure) {
            Arrays.fill(bytes, 0.toByte())
            val err = validated.exceptionOrNull() as? PdfViewerException
            return when (err?.code) {
                PdfErrorCode.EMPTY -> ShareParseResult.Error(
                    ShareErrorCode.EMPTY_PAYLOAD,
                    "Shared PDF file is empty.",
                )
                PdfErrorCode.TOO_LARGE -> ShareParseResult.Error(
                    ShareErrorCode.PDF_TOO_LARGE,
                    "Shared PDF exceeds the ${MAX_SHARED_PDF_BYTES / (1024 * 1024)} MB limit.",
                )
                else -> ShareParseResult.Error(
                    ShareErrorCode.INVALID_PDF,
                    "Shared file is not a valid PDF document.",
                )
            }
        }
        val cleanName = sanitizeFileName(fileName, defaultBase = "Shared Document", requiredExt = ".pdf")
        return ShareParseResult.Success(
            IncomingSharePayload.PdfDocument(
                fileName = cleanName,
                bytes = bytes,
                subject = sanitizeSubject(subject),
            ),
        )
    }

    /**
     * Pure-JVM validator & JPEG EXIF stripper for a single shared image byte payload.
     */
    fun validateSharedImageBytes(
        fileName: String?,
        mimeType: String?,
        bytes: ByteArray,
    ): Result<SharedImageItem> {
        if (bytes.isEmpty()) {
            return Result.failure(IllegalArgumentException("Shared image is empty."))
        }
        if (bytes.size > MAX_SHARED_IMAGE_BYTES) {
            Arrays.fill(bytes, 0.toByte())
            return Result.failure(IllegalArgumentException("Shared image exceeds the 20 MB limit."))
        }

        val detectedMime = inferImageMime(mimeType, bytes)
        if (detectedMime == null || detectedMime.startsWith("image/svg") || detectedMime !in MediaCaptureHelper.ALLOWED_IMAGE_MIMES) {
            Arrays.fill(bytes, 0.toByte())
            return Result.failure(IllegalArgumentException("Unsupported or unsafe image format."))
        }

        val finalBytes: ByteArray
        val exifStripped: Boolean
        if (detectedMime == "image/jpeg") {
            val inspected = MediaCaptureHelper.stripJpegExifAndValidate(bytes, MAX_SHARED_IMAGE_BYTES)
            if (!inspected.isValidJpeg || inspected.cleanJpegBytes == null) {
                Arrays.fill(bytes, 0.toByte())
                return Result.failure(
                    IllegalArgumentException(inspected.errorMessage ?: "Corrupted JPEG image."),
                )
            }
            finalBytes = inspected.cleanJpegBytes
            exifStripped = true
            if (finalBytes !== bytes) {
                Arrays.fill(bytes, 0.toByte())
            }
        } else {
            if (!hasValidNonJpegMagic(detectedMime, bytes)) {
                Arrays.fill(bytes, 0.toByte())
                return Result.failure(IllegalArgumentException("Image file header does not match its format."))
            }
            finalBytes = bytes
            exifStripped = false
        }

        val b64 = Base64.getEncoder().encodeToString(finalBytes)
        Arrays.fill(finalBytes, 0.toByte())
        val dataUrl = "data:$detectedMime;base64,$b64"
        val cleanName = sanitizeFileName(fileName, defaultBase = "Shared Image", requiredExt = null)
        return Result.success(
            SharedImageItem(
                fileName = cleanName,
                dataUrl = dataUrl,
                mimeType = detectedMime,
                exifStripped = exifStripped,
            ),
        )
    }

    /**
     * Pure-JVM validator for a batch of shared images (enforces `1..10` cap and per-image checks).
     */
    fun validateSharedImageBatch(
        items: List<Triple<String?, String?, ByteArray>>,
        subject: String? = null,
    ): ShareParseResult {
        if (items.isEmpty()) {
            return ShareParseResult.Error(ShareErrorCode.EMPTY_PAYLOAD, "No images were included in the share.")
        }
        if (items.size > MAX_SHARED_IMAGES) {
            items.forEach { Arrays.fill(it.third, 0.toByte()) }
            return ShareParseResult.Error(
                ShareErrorCode.TOO_MANY_IMAGES,
                "You can share up to $MAX_SHARED_IMAGES images at a time.",
            )
        }

        val validated = ArrayList<SharedImageItem>(items.size)
        for ((idx, item) in items.withIndex()) {
            val (name, mime, bytes) = item
            if (bytes.size > MAX_SHARED_IMAGE_BYTES) {
                items.drop(idx).forEach { Arrays.fill(it.third, 0.toByte()) }
                return ShareParseResult.Error(
                    ShareErrorCode.IMAGE_TOO_LARGE,
                    "One of the shared images exceeds the 20 MB size limit.",
                )
            }
            val parsed = validateSharedImageBytes(name, mime, bytes)
            if (parsed.isFailure) {
                items.drop(idx + 1).forEach { Arrays.fill(it.third, 0.toByte()) }
                return ShareParseResult.Error(
                    ShareErrorCode.INVALID_IMAGE,
                    parsed.exceptionOrNull()?.message ?: "Could not process shared image.",
                )
            }
            validated.add(parsed.getOrThrow())
        }

        return ShareParseResult.Success(
            IncomingSharePayload.Images(
                items = validated,
                subject = sanitizeSubject(subject),
            ),
        )
    }

    /**
     * Parse an incoming Android `ACTION_SEND` or `ACTION_SEND_MULTIPLE` [Intent] strictly in RAM.
     * Call on `Dispatchers.IO`.
     */
    fun parseShareIntent(context: Context, intent: Intent?): ShareParseResult {
        if (intent == null) return ShareParseResult.Ignored
        val action = intent.action
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) {
            return ShareParseResult.Ignored
        }

        val mimeErr = validateShareMimeType(action, intent.type)
        if (mimeErr != null) {
            return ShareParseResult.Error(
                ShareErrorCode.UNSUPPORTED_MIME,
                "eNotesMgr can receive shared plain text, images, and PDF files only.",
            )
        }

        val cleanMime = MediaCaptureHelper.stripCodecParams(intent.type, fallback = "")
        val subject = intent.getStringExtra(Intent.EXTRA_SUBJECT)

        if (action == Intent.ACTION_SEND && cleanMime == "text/plain") {
            val sharedText = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
                ?: intent.getStringExtra(Intent.EXTRA_TEXT)
            return validateSharedText(sharedText, subject)
        }

        if (action == Intent.ACTION_SEND && cleanMime == "application/pdf") {
            val uri = extractSingleStreamUri(intent)
                ?: return ShareParseResult.Error(ShareErrorCode.EMPTY_PAYLOAD, "No PDF attachment found in share.")
            if (!isSafeShareUriScheme(uri.scheme)) {
                return ShareParseResult.Error(ShareErrorCode.UNSAFE_URI, "Rejected unsafe URI scheme.")
            }
            val bytes = readBoundedBytes(context, uri, MAX_SHARED_PDF_BYTES)
                ?: return ShareParseResult.Error(
                    ShareErrorCode.PDF_TOO_LARGE,
                    "Shared PDF could not be read or exceeds the 25 MB limit.",
                )
            val displayName = resolveUriDisplayName(context, uri)
            return validateSharedPdf(displayName, bytes, subject)
        }

        // Single or multiple images
        val uris: List<Uri> = if (action == Intent.ACTION_SEND_MULTIPLE) {
            extractMultipleStreamUris(intent)
        } else {
            listOfNotNull(extractSingleStreamUri(intent))
        }
        if (uris.isEmpty()) {
            return ShareParseResult.Error(ShareErrorCode.EMPTY_PAYLOAD, "No image attachment found in share.")
        }
        if (uris.size > MAX_SHARED_IMAGES) {
            return ShareParseResult.Error(
                ShareErrorCode.TOO_MANY_IMAGES,
                "You can share up to $MAX_SHARED_IMAGES images at a time.",
            )
        }

        val results = ArrayList<SharedImageItem>(uris.size)
        for (uri in uris) {
            if (!isSafeShareUriScheme(uri.scheme)) {
                return ShareParseResult.Error(ShareErrorCode.UNSAFE_URI, "Rejected unsafe URI scheme.")
            }
            val resolvedMime = MediaCaptureHelper.stripCodecParams(
                context.contentResolver.getType(uri) ?: cleanMime,
                fallback = "",
            )
            if (resolvedMime.startsWith("image/svg")) {
                return ShareParseResult.Error(ShareErrorCode.UNSUPPORTED_MIME, "SVG images are not supported.")
            }
            val displayName = sanitizeFileName(
                resolveUriDisplayName(context, uri),
                defaultBase = "Shared Image",
                requiredExt = null,
            )

            // Prefer full bitmap re-encoding EXIF/GPS strip via MediaCaptureHelper on Android
            val stripped = runCatching {
                MediaCaptureHelper.decodeAndStripImageFromUri(context, uri)
            }.getOrNull()

            if (stripped != null) {
                results.add(
                    SharedImageItem(
                        fileName = displayName,
                        dataUrl = stripped.dataUrl,
                        mimeType = stripped.mimeType,
                        exifStripped = stripped.exifStripped,
                    ),
                )
            } else {
                val rawBytes = readBoundedBytes(context, uri, MAX_SHARED_IMAGE_BYTES)
                    ?: return ShareParseResult.Error(
                        ShareErrorCode.IMAGE_TOO_LARGE,
                        "Shared image could not be read or exceeds the 20 MB limit.",
                    )
                val validated = validateSharedImageBytes(displayName, resolvedMime, rawBytes)
                if (validated.isFailure) {
                    return ShareParseResult.Error(
                        ShareErrorCode.INVALID_IMAGE,
                        validated.exceptionOrNull()?.message ?: "Could not process shared image.",
                    )
                }
                results.add(validated.getOrThrow())
            }
        }

        return ShareParseResult.Success(
            IncomingSharePayload.Images(
                items = results,
                subject = sanitizeSubject(subject),
            ),
        )
    }

    internal fun readBoundedStream(input: InputStream, maxBytes: Int): ByteArray? {
        if (maxBytes <= 0) return null
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        try {
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    return null
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        } finally {
            Arrays.fill(buf, 0.toByte())
        }
    }

    private fun readBoundedBytes(context: Context, uri: Uri, maxBytes: Int): ByteArray? =
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                readBoundedStream(stream, maxBytes)
            }
        }.getOrNull()

    @Suppress("DEPRECATION")
    private fun extractSingleStreamUri(intent: Intent): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }

    @Suppress("DEPRECATION")
    private fun extractMultipleStreamUris(intent: Intent): List<Uri> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
        } else {
            intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
        }

    private fun resolveUriDisplayName(context: Context, uri: Uri): String? {
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = cursor.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
    }

    private fun inferImageMime(declaredMime: String?, bytes: ByteArray): String? {
        val clean = MediaCaptureHelper.stripCodecParams(declaredMime, fallback = "")
        if (clean.startsWith("image/svg")) return null
        if (bytes.size >= 2 && (bytes[0].toInt() and 0xFF) == 0xFF && (bytes[1].toInt() and 0xFF) == 0xD8) {
            return "image/jpeg"
        }
        if (bytes.size >= 8 &&
            (bytes[0].toInt() and 0xFF) == 0x89 &&
            bytes[1] == 'P'.code.toByte() &&
            bytes[2] == 'N'.code.toByte() &&
            bytes[3] == 'G'.code.toByte()
        ) {
            return "image/png"
        }
        if (bytes.size >= 12 &&
            bytes[0] == 'R'.code.toByte() &&
            bytes[1] == 'I'.code.toByte() &&
            bytes[2] == 'F'.code.toByte() &&
            bytes[3] == 'F'.code.toByte() &&
            bytes[8] == 'W'.code.toByte() &&
            bytes[9] == 'E'.code.toByte() &&
            bytes[10] == 'B'.code.toByte() &&
            bytes[11] == 'P'.code.toByte()
        ) {
            return "image/webp"
        }
        if (bytes.size >= 6 &&
            bytes[0] == 'G'.code.toByte() &&
            bytes[1] == 'I'.code.toByte() &&
            bytes[2] == 'F'.code.toByte() &&
            bytes[3] == '8'.code.toByte()
        ) {
            return "image/gif"
        }
        if (bytes.size >= 2 && bytes[0] == 'B'.code.toByte() && bytes[1] == 'M'.code.toByte()) {
            return "image/bmp"
        }
        if (clean in MediaCaptureHelper.ALLOWED_IMAGE_MIMES) {
            return clean
        }
        return null
    }

    private fun hasValidNonJpegMagic(mime: String, bytes: ByteArray): Boolean = when (mime) {
        "image/png" -> bytes.size >= 8 &&
            (bytes[0].toInt() and 0xFF) == 0x89 &&
            bytes[1] == 'P'.code.toByte() &&
            bytes[2] == 'N'.code.toByte() &&
            bytes[3] == 'G'.code.toByte()
        "image/webp" -> bytes.size >= 12 &&
            bytes[0] == 'R'.code.toByte() &&
            bytes[8] == 'W'.code.toByte() &&
            bytes[11] == 'P'.code.toByte()
        "image/gif" -> bytes.size >= 6 &&
            bytes[0] == 'G'.code.toByte() &&
            bytes[1] == 'I'.code.toByte() &&
            bytes[2] == 'F'.code.toByte()
        "image/bmp" -> bytes.size >= 2 &&
            bytes[0] == 'B'.code.toByte() &&
            bytes[1] == 'M'.code.toByte()
        "image/heic", "image/avif" -> bytes.size >= 12 &&
            bytes[4] == 'f'.code.toByte() &&
            bytes[5] == 't'.code.toByte() &&
            bytes[6] == 'y'.code.toByte() &&
            bytes[7] == 'p'.code.toByte()
        else -> false
    }

    private fun sanitizeSubject(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val clean = ALL_CTRL_RE.replace(raw, " ").replace(Regex("\\s+"), " ").trim()
        return clean.take(MAX_SUBJECT_LENGTH).ifEmpty { null }
    }

    private fun sanitizeFileName(raw: String?, defaultBase: String, requiredExt: String?): String {
        val cleaned = FILENAME_UNSAFE_RE.replace(raw.orEmpty().trim(), "_")
            .trim('.', ' ', '_')
            .take(MAX_FILENAME_LENGTH)
            .ifEmpty { defaultBase }
        return if (requiredExt != null && !cleaned.lowercase(Locale.ROOT).endsWith(requiredExt)) {
            "$cleaned$requiredExt"
        } else {
            cleaned
        }
    }
}
