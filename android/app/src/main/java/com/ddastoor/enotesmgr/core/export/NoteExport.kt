package com.ddastoor.enotesmgr.core.export

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64

data class ExportedNote(
    val fileName: String,
    val mimeType: String,
    val bytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ExportedNote) return false
        return fileName == other.fileName &&
            mimeType == other.mimeType &&
            bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = fileName.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}

data class AppMetaProps(
    val create: Map<String, String>,
    val update: Map<String, String>,
)

/**
 * Pure note-export, magic-byte file type detection, data: URL conversion,
 * and Drive `appProperties` metadata helpers matching `noteExport.js`, `fileType.js`,
 * `meta.js`, and `main.js`.
 */
object NoteExport {
    const val EXPORT_HTML_CSP: String =
        "default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:;"

    private val EDITOR_CSS: String = """
  body { margin: 0; font-family: "Nunito", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #1c1b1f; background: #fff; }
  .editor { padding: 18px 20px; font-size: 16px; line-height: 1.6; }
  .editor img { max-width: 100%; }
  .media-embed { position: relative; display: inline-block; margin: 4px; padding: 4px; border: 2px solid #e8ddfb; border-radius: 10px; background: #f0edf7; vertical-align: middle; }
  .media-embed img { display: block; }
  audio { display: block; margin: 6px 0; }
  .mono-inline { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; font-size: 0.92em; background: #f0edf7; padding: 1px 5px; border-radius: 5px; }
  .checklist-row { display: flex; align-items: flex-start; gap: 8px; margin: 4px 0; }
  .checklist-box { flex: 0 0 auto; width: 17px; height: 17px; margin: 4px 0 0; accent-color: #7c5fd0; }
  .secret-mask { display: inline-block; background: #f0edf7; border: 1px dashed #b69df0; border-radius: 5px; padding: 0 5px; filter: blur(5px); cursor: pointer; transition: filter .15s; }
  .secret-mask:hover, .secret-mask:focus { filter: none; }
"""

    private val MIME_EXT: Map<String, String> = mapOf(
        "image/png" to "png",
        "image/jpeg" to "jpg",
        "image/gif" to "gif",
        "image/webp" to "webp",
        "image/svg+xml" to "svg",
        "image/bmp" to "bmp",
        "audio/mpeg" to "mp3",
        "audio/wav" to "wav",
        "audio/x-wav" to "wav",
        "audio/ogg" to "ogg",
        "audio/mp4" to "m4a",
        "audio/x-m4a" to "m4a",
        "audio/aac" to "aac",
        "audio/flac" to "flac",
        "video/mp4" to "mp4",
        "video/webm" to "webm",
        "application/pdf" to "pdf",
        "application/zip" to "zip",
        "text/plain" to "txt",
        "application/json" to "json",
    )

    private val EXT_TO_FALLBACK_MIME: Map<String, String> = mapOf(
        "txt" to "text/plain",
        "html" to "text/html",
        "htm" to "text/html",
        "json" to "application/json",
        "csv" to "text/csv",
        "xml" to "application/xml",
        "md" to "text/markdown",
        "svg" to "image/svg+xml",
        "png" to "image/png",
        "jpg" to "image/jpeg",
        "jpeg" to "image/jpeg",
        "gif" to "image/gif",
        "webp" to "image/webp",
        "bmp" to "image/bmp",
        "mp3" to "audio/mpeg",
        "wav" to "audio/wav",
        "ogg" to "audio/ogg",
        "m4a" to "audio/mp4",
        "aac" to "audio/aac",
        "flac" to "audio/flac",
        "mp4" to "video/mp4",
        "webm" to "video/webm",
        "pdf" to "application/pdf",
        "zip" to "application/zip",
    )

    private val UNSAFE_NAME_RE = Regex("[/\\\\:*?\"<>|\\u0000-\\u001f]")
    private val DATA_URL_RE = Regex("^data:([^;,]*)(;base64)?,(.*)$", RegexOption.DOT_MATCHES_ALL)
    private val WHITESPACE_RE = Regex("\\s+")
    private val STAMP_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm")

    private val M4A_AUDIO_BRANDS = setOf("M4A ", "M4B ", "M4P ", "F4A ", "F4B ")
    private val MP4_VIDEO_BRANDS = setOf(
        "isom", "iso2", "iso3", "iso4", "iso5", "iso6",
        "mp41", "mp42", "avc1", "M4V ", "M4VH", "M4VP",
        "MSNV", "dash", "f4v ", "f4p ",
    )
    private val IMAGE_ISO_BRANDS = mapOf(
        "avif" to "image/avif",
        "avis" to "image/avif",
        "heic" to "image/heic",
        "heix" to "image/heic",
        "mif1" to "image/heic",
    )

    /**
     * Detect a file's app `FileType` strictly from its binary magic-number signature
     * (never trusting spoofable extensions):
     * - `"image"` for PNG, JPEG, GIF, WebP, BMP, AVIF, HEIC
     * - `"audio"` for MP3, WAV, OGG, FLAC, M4A, AAC
     * - raw MIME type string (`"application/pdf"`, `"application/zip"`, `"video/mp4"`, `"video/webm"`, etc.)
     * - `"UNKNOWN"` when no binary signature is recognised.
     */
    fun detectFileType(bytes: ByteArray, fileName: String = ""): String {
        val mime = detectMagicMime(bytes, fileName) ?: return "UNKNOWN"
        return when {
            mime.startsWith("image/") -> "image"
            mime.startsWith("audio/") -> "audio"
            else -> mime
        }
    }

    /**
     * Detect exact MIME type for `data:<mime>;base64,...` uploads. Prefers binary magic bytes
     * and falls back to filename extension (or `"application/octet-stream"`) for text/unrecognized data.
     */
    fun detectMimeType(bytes: ByteArray, fileName: String = ""): String {
        detectMagicMime(bytes, fileName)?.let { return it }
        val ext = extname(fileName.trim()).removePrefix(".").lowercase()
        return EXT_TO_FALLBACK_MIME[ext] ?: "application/octet-stream"
    }

    private fun detectMagicMime(bytes: ByteArray, fileName: String): String? {
        if (bytes.isEmpty()) return null

        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if (matchesAt(bytes, 0, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)) {
            return "image/png"
        }
        // JPEG: FF D8 FF
        if (matchesAt(bytes, 0, 0xFF, 0xD8, 0xFF)) {
            return "image/jpeg"
        }
        // GIF87a / GIF89a
        if (matchesAscii(bytes, 0, "GIF87a") || matchesAscii(bytes, 0, "GIF89a")) {
            return "image/gif"
        }
        // RIFF containers: WebP or WAV
        if (bytes.size >= 12 && matchesAscii(bytes, 0, "RIFF")) {
            if (matchesAscii(bytes, 8, "WEBP")) return "image/webp"
            if (matchesAscii(bytes, 8, "WAVE")) return "audio/wav"
        }
        // BMP: "BM" with reserved header fields 6..9 == 0 (when header >= 10 bytes)
        if (bytes.size >= 2 && bytes[0] == 0x42.toByte() && bytes[1] == 0x4D.toByte()) {
            val reservedZero = bytes.size < 10 || (
                bytes[6] == 0.toByte() &&
                    bytes[7] == 0.toByte() &&
                    bytes[8] == 0.toByte() &&
                    bytes[9] == 0.toByte()
                )
            if (reservedZero) return "image/bmp"
        }
        // MP3 with ID3v2 header
        if (matchesAscii(bytes, 0, "ID3")) {
            return "audio/mpeg"
        }
        // OGG: "OggS"
        if (matchesAscii(bytes, 0, "OggS")) {
            return "audio/ogg"
        }
        // FLAC: "fLaC"
        if (matchesAscii(bytes, 0, "fLaC")) {
            return "audio/flac"
        }
        // PDF: "%PDF-" or "%PDF"
        if (matchesAscii(bytes, 0, "%PDF")) {
            return "application/pdf"
        }
        // ZIP: PK\x03\x04, PK\x05\x06, PK\x07\x08
        if (matchesAt(bytes, 0, 0x50, 0x4B, 0x03, 0x04) ||
            matchesAt(bytes, 0, 0x50, 0x4B, 0x05, 0x06) ||
            matchesAt(bytes, 0, 0x50, 0x4B, 0x07, 0x08)
        ) {
            return "application/zip"
        }
        // ISO BMFF (M4A / MP4 / QuickTime / AVIF / HEIC): "ftyp" at offset 4
        if (bytes.size >= 12 && matchesAscii(bytes, 4, "ftyp")) {
            val brand = String(bytes, 8, 4, StandardCharsets.US_ASCII)
            IMAGE_ISO_BRANDS[brand]?.let { return it }
            if (brand in M4A_AUDIO_BRANDS) return "audio/mp4"
            if (brand in MP4_VIDEO_BRANDS) return "video/mp4"
            if (brand == "qt  ") return "video/quicktime"
            if (brand.startsWith("3gp") || brand.startsWith("3g2")) return "video/3gpp"
            return if (fileName.lowercase().endsWith(".m4a")) "audio/mp4" else "video/mp4"
        }
        // WebM / Matroska EBML header: 1A 45 DF A3
        if (matchesAt(bytes, 0, 0x1A, 0x45, 0xDF, 0xA3)) {
            val headLen = minOf(bytes.size, 64)
            val headAscii = String(bytes, 0, headLen, StandardCharsets.ISO_8859_1)
            return if (headAscii.contains("matroska") && !headAscii.contains("webm")) {
                "video/x-matroska"
            } else {
                "video/webm"
            }
        }
        // Raw MP3 / AAC ADTS frame sync (no ID3 header)
        if (bytes.size >= 2 && (bytes[0].toInt() and 0xFF) == 0xFF) {
            val b1 = bytes[1].toInt() and 0xFF
            if (b1 == 0xFB || b1 == 0xF3 || b1 == 0xF2 || b1 == 0xFA) {
                return "audio/mpeg"
            }
            if (b1 == 0xF1 || b1 == 0xF9) {
                return "audio/aac"
            }
        }

        return null
    }

    private fun matchesAt(bytes: ByteArray, offset: Int, vararg expected: Int): Boolean {
        if (bytes.size < offset + expected.size) return false
        for (i in expected.indices) {
            if ((bytes[offset + i].toInt() and 0xFF) != expected[i]) return false
        }
        return true
    }

    private fun matchesAscii(bytes: ByteArray, offset: Int, ascii: String): Boolean {
        if (bytes.size < offset + ascii.length) return false
        for (i in ascii.indices) {
            if ((bytes[offset + i].toInt() and 0xFF) != ascii[i].code) return false
        }
        return true
    }

    /**
     * Infer note type from decrypted content: `"file"` if it starts with `"data:"`,
     * otherwise `"richtext"`.
     */
    fun inferNoteType(content: String): String =
        if (content.trimStart().startsWith("data:")) "file" else "richtext"

    /**
     * Make a note name safe to use as a filename (exact parity with `noteExport.js`).
     */
    fun sanitizeName(name: String): String {
        val cleaned = UNSAFE_NAME_RE.replace(name.ifEmpty { "note" }, "_").trim()
        return cleaned.ifEmpty { "note" }
    }

    /**
     * Render rich-text HTML into a standalone CSP-hardened HTML document matching `noteExport.js`.
     */
    fun richTextToHtml(title: String, contentHtml: String): String =
        "<!DOCTYPE html>\n" +
            "<html lang=\"en\"><head><meta charset=\"utf-8\" />\n" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n" +
            "<meta http-equiv=\"Content-Security-Policy\" content=\"$EXPORT_HTML_CSP\" />\n" +
            "<title>${escapeHtml(title)}</title>\n" +
            "<style>\n$EDITOR_CSS</style></head>\n" +
            "<body><div class=\"editor\">$contentHtml</div></body></html>"

    /**
     * Convert a decrypted note into a downloadable/exportable artifact matching `noteExport.js`.
     */
    fun buildNoteExport(name: String, content: String): ExportedNote {
        val safe = sanitizeName(name)

        if (SensitiveNote.isSensitiveContent(content)) {
            return ExportedNote(
                fileName = safe + SensitiveNote.SENSITIVE_EXT,
                mimeType = "application/octet-stream",
                bytes = content.toByteArray(StandardCharsets.UTF_8),
            )
        }

        if (inferNoteType(content) == "richtext") {
            val fileName = if (safe.lowercase().endsWith(".html")) safe else "$safe.html"
            return ExportedNote(
                fileName = fileName,
                mimeType = "text/html",
                bytes = richTextToHtml(name, content).toByteArray(StandardCharsets.UTF_8),
            )
        }

        val decoded = dataUrlToBytes(content)
            ?: return ExportedNote(
                fileName = safe,
                mimeType = "text/plain",
                bytes = content.toByteArray(StandardCharsets.UTF_8),
            )

        val (mime, bytes) = decoded
        val fileName = if (extname(safe).isEmpty()) "$safe.${extForMime(mime)}" else safe
        return ExportedNote(fileName = fileName, mimeType = mime, bytes = bytes)
    }

    /**
     * Encode raw file bytes into a `data:<mime>;base64,...` URL.
     */
    fun bytesToDataUrl(bytes: ByteArray, mimeType: String): String {
        val mime = mimeType.ifBlank { "application/octet-stream" }
        return "data:$mime;base64,${Base64.getEncoder().encodeToString(bytes)}"
    }

    /**
     * Decode a `data:` URL (base64 or percent-encoded) into `(mimeType, bytes)`, or `null` if invalid.
     */
    fun dataUrlToBytes(dataUrl: String): Pair<String, ByteArray>? {
        val match = DATA_URL_RE.matchEntire(dataUrl.trim()) ?: return null
        val mime = match.groupValues[1].ifEmpty { "application/octet-stream" }
        val isBase64 = match.groupValues[2].isNotEmpty()
        val payload = match.groupValues[3]

        val bytes = if (isBase64) {
            try {
                Base64.getDecoder().decode(WHITESPACE_RE.replace(payload, ""))
            } catch (_: IllegalArgumentException) {
                return null
            }
        } else {
            decodePercentEncoded(payload) ?: return null
        }

        return mime to bytes
    }

    /**
     * Current local timestamp formatted as `YYYY-MM-DDTHH:MM` matching `meta.js`.
     */
    fun nowStamp(now: LocalDateTime = LocalDateTime.now()): String = now.format(STAMP_FMT)

    /**
     * Drive `appProperties` for a newly created rich-text note.
     */
    fun newNoteMeta(
        sensitive: Boolean = false,
        stamp: String = nowStamp(),
    ): Map<String, String> = buildMap {
        put("DateTimeCreated", stamp)
        put("DateTimeModified", stamp)
        put("CreationMethod", "new")
        put("FileType", "richtext")
        if (sensitive) put("Sensitive", "yes")
    }

    /**
     * Drive `appProperties` update map when saving an existing note.
     */
    fun updateNoteMeta(
        existing: Map<String, String> = emptyMap(),
        stamp: String = nowStamp(),
    ): Map<String, String> = existing + ("DateTimeModified" to stamp)

    /**
     * Drive `appProperties` for a newly uploaded file note.
     */
    fun uploadNoteMeta(
        fileType: String,
        sensitive: Boolean = false,
        stamp: String = nowStamp(),
    ): Map<String, String> = buildMap {
        put("DateTimeCreated", stamp)
        put("DateTimeModified", stamp)
        put("CreationMethod", "upload")
        put("FileType", fileType)
        if (sensitive) put("Sensitive", "yes")
    }

    /**
     * Full metadata for a newly created non-note app file (`config`, `settings`, `recovery`).
     */
    fun createAppMeta(
        fileType: String,
        stamp: String = nowStamp(),
    ): Map<String, String> = mapOf(
        "DateTimeCreated" to stamp,
        "DateTimeModified" to stamp,
        "CreationMethod" to "app",
        "FileType" to fileType,
    )

    /**
     * Metadata merge map when overwriting an existing non-note app file.
     */
    fun updateAppMeta(
        fileType: String,
        stamp: String = nowStamp(),
    ): Map<String, String> = mapOf(
        "DateTimeModified" to stamp,
        "CreationMethod" to "app",
        "FileType" to fileType,
    )

    /**
     * Create/update metadata pair for non-note app files matching `meta.js#appMetaProps`.
     */
    fun appMetaProps(
        fileType: String,
        stamp: String = nowStamp(),
    ): AppMetaProps = AppMetaProps(
        create = createAppMeta(fileType, stamp),
        update = updateAppMeta(fileType, stamp),
    )

    private fun extForMime(mime: String): String =
        MIME_EXT[mime] ?: mime.substringAfter('/', missingDelimiterValue = "").ifEmpty { "bin" }

    private fun extname(name: String): String {
        val dot = name.lastIndexOf('.')
        return if (dot <= 0) "" else name.substring(dot)
    }

    private fun escapeHtml(s: String): String {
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

    private fun decodePercentEncoded(input: String): ByteArray? {
        val out = ByteArrayOutputStream(input.length)
        var i = 0
        while (i < input.length) {
            val ch = input[i]
            if (ch == '%') {
                if (i + 2 >= input.length) return null
                val hi = Character.digit(input[i + 1], 16)
                val lo = Character.digit(input[i + 2], 16)
                if (hi < 0 || lo < 0) return null
                out.write((hi shl 4) or lo)
                i += 3
            } else {
                val utf8 = ch.toString().toByteArray(StandardCharsets.UTF_8)
                out.write(utf8)
                i++
            }
        }
        return out.toByteArray()
    }
}
