package com.ddastoor.enotesmgr.core.deaddrop

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.time.Instant
import java.util.Arrays
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

const val EMERGENCY_BINDER_FORMAT: String = "enotesmgr-emergency-binder-v1"

/**
 * Single note entry serialized inside the encrypted Emergency Family Binder JSON payload.
 * Security invariant: contains ONLY `name`, `tags`, and `html` — zero Drive IDs, email,
 * Master Password, or `file_password`.
 */
@Serializable
data class BinderPayloadNote(
    val name: String,
    val tags: List<String> = emptyList(),
    val html: String,
)

/**
 * Canonical Emergency Family Binder encrypted payload matching Web & Mobile PWA schema.
 */
@Serializable
data class EmergencyBinderPayload(
    val format: String = EMERGENCY_BINDER_FORMAT,
    val title: String,
    val createdAt: String,
    val notes: List<BinderPayloadNote>,
)

/**
 * Candidate normal rich-text note eligible for inclusion in an Emergency Family Binder.
 */
data class EligibleBinderNote(
    val id: String,
    val name: String,
    val tags: List<String> = emptyList(),
    val html: String,
    val approxBytes: Long = html.toByteArray(StandardCharsets.UTF_8).size.toLong(),
)

/**
 * Generated self-contained offline encrypted Emergency Family Binder `.html` artifact.
 */
data class EmergencyBinderFile(
    val title: String,
    val filename: String,
    val html: String,
    val noteCount: Int,
    val createdAt: String,
)

/**
 * Multi-Note Encrypted Emergency Family Binder builder (#22).
 *
 * Reuses [DeadDropBuilder]'s audited strict offline CSP (`DEAD_DROP_WASM_CSP` /
 * `DEAD_DROP_WEBCRYPTO_CSP`), zero-CDN runtime, zero-`innerHTML` DOM allowlist sanitizer, and
 * supports both:
 * 1. Argon2id + XSalsa20-Poly1305 WASM runtime (when [WasmDeadDropAssets] + [VaultCrypto] are supplied).
 * 2. Standalone zero-asset WebCrypto PBKDF2-SHA256 + AES-256-GCM runtime (opens natively offline
 *    in any modern browser with zero external files or network requests).
 */
object EmergencyBinderBuilder {
    private const val SALT_LEN: Int = 16
    private const val GCM_IV_LEN: Int = 12
    private const val GCM_TAG_BITS: Int = 128
    private const val AES_KEY_BITS: Int = 256

    @OptIn(ExperimentalSerializationApi::class)
    private val BINDER_JSON: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    private val WEBCRYPTO_ENVELOPE_EXTRACT_RE =
        Regex("const\\s+BINDER_ENVELOPE\\s*=\\s*(\\{[^\\n]*\\})\\s*;")
    private val WASM_CIPHERTEXT_EXTRACT_RE =
        Regex("const\\s+BINDER_CIPHERTEXT\\s*=\\s*(\"(?:[^\"\\\\]|\\\\.)*\")\\s*;")

    /**
     * Collect normal rich-text notes eligible for an Emergency Family Binder.
     *
     * Strictly skips:
     * - Locked Sensitive Notes (`appProperties["Sensitive"] == "yes"` or `SensitiveNote.isSensitiveContent`).
     * - Binary uploads (`FileType != "richtext"` or `NoteExport.inferNoteType(html) != "richtext"`).
     *
     * Selection semantics:
     * - When both [selectedTag] and [selectedIds] are null/blank: returns all eligible normal notes.
     * - When [selectedTag] is non-blank and [selectedIds] is null: returns eligible notes having that tag.
     * - When [selectedIds] is non-null and [selectedTag] is null/blank: returns eligible notes in [selectedIds].
     * - When both are provided: returns eligible notes matching [selectedTag] OR in [selectedIds].
     */
    fun collectEligibleBinderNotes(
        entries: List<DriveFileEntry>,
        settings: SettingsJson?,
        decryptedNormalNotes: Map<String, String>,
        selectedTag: String? = null,
        selectedIds: Set<String>? = null,
    ): List<EligibleBinderNote> {
        val tagNeedle = selectedTag?.trim()?.takeIf { it.isNotEmpty() }
        val noteTags = settings?.note_tags.orEmpty()
        val eligible = ArrayList<EligibleBinderNote>()

        for (entry in entries) {
            if (entry.id.isBlank()) continue
            if (entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true) continue

            val fileType = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
            if (fileType.isNotEmpty() && fileType != "richtext") continue

            val html = decryptedNormalNotes[entry.id] ?: continue
            if (SensitiveNote.isSensitiveContent(html)) continue
            if (NoteExport.inferNoteType(html) != "richtext") continue

            val tags = noteTags[entry.id].orEmpty()
            val matchesTag = tagNeedle != null && tags.any { it.equals(tagNeedle, ignoreCase = true) }
            val matchesId = selectedIds != null && entry.id in selectedIds

            val include = when {
                tagNeedle == null && selectedIds == null -> true
                tagNeedle != null && selectedIds == null -> matchesTag
                tagNeedle == null && selectedIds != null -> matchesId
                else -> matchesTag || matchesId
            }
            if (!include) continue

            eligible.add(
                EligibleBinderNote(
                    id = entry.id,
                    name = entry.name.ifBlank { "Untitled" },
                    tags = tags,
                    html = html,
                    approxBytes = html.toByteArray(StandardCharsets.UTF_8).size.toLong(),
                ),
            )
        }

        eligible.sortWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
        return eligible
    }

    /**
     * Build a sanitized `<title>-emergency-binder.html` filename.
     */
    fun buildFilename(title: String?): String {
        val safeTitle = title?.trim()?.takeIf { it.isNotEmpty() } ?: "Emergency Family Binder"
        val cleanBase = NoteExport.sanitizeName(safeTitle)
            .replace(Regex("\\.html?$", RegexOption.IGNORE_CASE), "")
            .ifEmpty { "emergency-binder" }
        return "$cleanBase-emergency-binder.html"
    }

    /**
     * Build an encrypted offline Emergency Family Binder `.html` file.
     *
     * Uses Argon2id + XSalsa20-Poly1305 WASM mode when both [crypto] and [wasmAssets] are provided;
     * otherwise builds a zero-asset standalone WebCrypto PBKDF2-SHA256 + AES-256-GCM `.html` file
     * that opens offline in any browser without external files or network requests.
     */
    fun buildEmergencyBinderHtml(
        title: String,
        notes: List<EligibleBinderNote>,
        passphrase: String,
        crypto: VaultCrypto? = null,
        wasmAssets: WasmDeadDropAssets? = null,
        createdAt: String? = null,
        iterations: Int = DeadDropBuilder.DEFAULT_PBKDF2_ITERATIONS,
        random: SecureRandom = SecureRandom(),
    ): EmergencyBinderFile {
        return if (crypto != null && wasmAssets != null) {
            createWasmEmergencyBinder(
                title = title,
                notes = notes,
                passphrase = passphrase,
                assets = wasmAssets,
                crypto = crypto,
                createdAt = createdAt,
            )
        } else {
            createWebCryptoEmergencyBinder(
                title = title,
                notes = notes,
                passphrase = passphrase,
                createdAt = createdAt,
                iterations = iterations,
                random = random,
            )
        }
    }

    /**
     * Mode A: Standalone zero-asset WebCrypto PBKDF2-SHA256 + AES-256-GCM Emergency Family Binder.
     */
    fun createWebCryptoEmergencyBinder(
        title: String,
        notes: List<EligibleBinderNote>,
        passphrase: String,
        createdAt: String? = null,
        iterations: Int = DeadDropBuilder.DEFAULT_PBKDF2_ITERATIONS,
        random: SecureRandom = SecureRandom(),
    ): EmergencyBinderFile {
        val check = DeadDropBuilder.validatePassphrase(passphrase)
        require(check.ok) { check.reason }
        require(iterations >= DeadDropBuilder.MIN_PBKDF2_ITERATIONS) {
            "PBKDF2 iterations must be at least ${DeadDropBuilder.MIN_PBKDF2_ITERATIONS}."
        }
        val cleanNotes = validateAndFilterNotes(notes)
        val safeTitle = title.trim().ifEmpty { "Emergency Family Binder" }
        val resolvedCreated = createdAt?.trim()?.takeIf { it.isNotEmpty() } ?: Instant.now().toString()

        val payload = EmergencyBinderPayload(
            format = EMERGENCY_BINDER_FORMAT,
            title = safeTitle,
            createdAt = resolvedCreated,
            notes = cleanNotes,
        )
        val envelope = encryptWebCryptoPayload(
            payload = payload,
            passphrase = passphrase,
            iterations = iterations,
            random = random,
        )
        val envelopeJson = safeJsonForScript(
            BINDER_JSON.encodeToString(WebCryptoDeadDropEnvelope.serializer(), envelope),
        )
        val html = buildBinderHtmlShell(
            csp = DeadDropBuilder.DEAD_DROP_WEBCRYPTO_CSP,
            safeTitle = safeTitle,
            noteCount = cleanNotes.size,
            createdAt = resolvedCreated,
            footerText = "Decrypts locally in your browser using PBKDF2-SHA256 + AES-256-GCM. Zero CDN and zero network requests.",
            scriptBody = buildWebCryptoBinderJs(envelopeJson),
        )
        return EmergencyBinderFile(
            title = safeTitle,
            filename = buildFilename(safeTitle),
            html = html,
            noteCount = cleanNotes.size,
            createdAt = resolvedCreated,
        )
    }

    /**
     * Mode B: Exact Web WASM Argon2id + XSalsa20-Poly1305 Emergency Family Binder.
     */
    fun createWasmEmergencyBinder(
        title: String,
        notes: List<EligibleBinderNote>,
        passphrase: String,
        assets: WasmDeadDropAssets,
        crypto: VaultCrypto,
        createdAt: String? = null,
    ): EmergencyBinderFile {
        val check = DeadDropBuilder.validatePassphrase(passphrase)
        require(check.ok) { check.reason }
        require(assets.cryptoWasmB64.isNotBlank()) { "Missing base64 crypto.wasm payload for Emergency Binder." }
        require(assets.wasiShimJs.isNotBlank()) { "Missing wasi-shim.js source for Emergency Binder." }
        require(assets.cryptoJs.isNotBlank()) { "Missing crypto.js source for Emergency Binder." }

        val cleanNotes = validateAndFilterNotes(notes)
        val safeTitle = title.trim().ifEmpty { "Emergency Family Binder" }
        val resolvedCreated = createdAt?.trim()?.takeIf { it.isNotEmpty() } ?: Instant.now().toString()

        val payload = EmergencyBinderPayload(
            format = EMERGENCY_BINDER_FORMAT,
            title = safeTitle,
            createdAt = resolvedCreated,
            notes = cleanNotes,
        )
        val payloadJson = BINDER_JSON.encodeToString(EmergencyBinderPayload.serializer(), payload)
        val ciphertext = crypto.encryptVerified(payloadJson, passphrase)

        val html = buildBinderHtmlShell(
            csp = DeadDropBuilder.DEAD_DROP_WASM_CSP,
            safeTitle = safeTitle,
            noteCount = cleanNotes.size,
            createdAt = resolvedCreated,
            footerText = "Decrypts locally in your browser using Argon2id + XSalsa20-Poly1305. Zero CDN and zero network requests.",
            scriptBody = buildWasmBinderJs(ciphertext, assets),
        )
        return EmergencyBinderFile(
            title = safeTitle,
            filename = buildFilename(safeTitle),
            html = html,
            noteCount = cleanNotes.size,
            createdAt = resolvedCreated,
        )
    }

    /**
     * Extract embedded [WebCryptoDeadDropEnvelope] from a generated Emergency Binder HTML file.
     */
    fun extractWebCryptoEnvelope(html: String): WebCryptoDeadDropEnvelope? {
        val m = WEBCRYPTO_ENVELOPE_EXTRACT_RE.find(html) ?: return null
        return runCatching {
            BINDER_JSON.decodeFromString(WebCryptoDeadDropEnvelope.serializer(), m.groupValues[1])
        }.getOrNull()
    }

    /**
     * Cryptographically decrypt & verify a WebCrypto Emergency Binder `.html` document in Kotlin.
     */
    fun decryptWebCryptoBinderHtml(
        html: String,
        passphrase: String,
    ): EmergencyBinderPayload {
        val envelope = extractWebCryptoEnvelope(html)
            ?: throw IllegalArgumentException("Emergency Binder WebCrypto envelope not found in HTML.")
        require(passphrase.isNotEmpty()) { "Passphrase is required." }
        require(envelope.v == 1) { "Unsupported Emergency Binder envelope version." }
        require(envelope.kdf == "PBKDF2-SHA256") { "Unsupported KDF: ${envelope.kdf}" }
        require(envelope.cipher == "AES-256-GCM") { "Unsupported cipher: ${envelope.cipher}" }
        require(envelope.iterations >= DeadDropBuilder.MIN_PBKDF2_ITERATIONS) { "Invalid PBKDF2 iterations." }

        val salt = Base64.getDecoder().decode(envelope.salt.trim())
        val iv = Base64.getDecoder().decode(envelope.iv.trim())
        val cipherBytes = Base64.getDecoder().decode(envelope.ciphertext.trim())
        require(salt.size >= 8 && iv.size == GCM_IV_LEN && cipherBytes.size >= 16) {
            "Malformed Emergency Binder envelope."
        }

        val passChars = passphrase.toCharArray()
        var keyBytes: ByteArray? = null
        var plainBytes: ByteArray? = null
        return try {
            keyBytes = derivePbkdf2Key(passChars, salt, envelope.iterations)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            plainBytes = try {
                cipher.doFinal(cipherBytes)
            } catch (e: Exception) {
                throw IllegalArgumentException("Decryption failed. Check the binder passphrase.", e)
            }
            val jsonStr = String(plainBytes, StandardCharsets.UTF_8)
            val payload = BINDER_JSON.decodeFromString(EmergencyBinderPayload.serializer(), jsonStr)
            require(payload.format == EMERGENCY_BINDER_FORMAT) {
                "Unexpected Emergency Binder format: ${payload.format}"
            }
            payload
        } finally {
            Arrays.fill(passChars, '\u0000')
            keyBytes?.let { Arrays.fill(it, 0.toByte()) }
            plainBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Extract embedded WASM Argon2id + XSalsa20-Poly1305 ciphertext from a generated binder HTML.
     */
    fun extractWasmCiphertext(html: String): String? {
        val m = WASM_CIPHERTEXT_EXTRACT_RE.find(html) ?: return null
        return runCatching {
            BINDER_JSON.decodeFromString(String.serializer(), m.groupValues[1])
        }.getOrNull()
    }

    /**
     * Cryptographically decrypt & verify a WASM Emergency Binder `.html` document using [VaultCrypto].
     */
    fun decryptWasmBinderHtml(
        html: String,
        passphrase: String,
        crypto: VaultCrypto,
    ): EmergencyBinderPayload {
        val ciphertext = extractWasmCiphertext(html)
            ?: throw IllegalArgumentException("Emergency Binder ciphertext not found in HTML.")
        val rawJson = crypto.decryptData(ciphertext, passphrase)
        val payload = BINDER_JSON.decodeFromString(EmergencyBinderPayload.serializer(), rawJson)
        require(payload.format == EMERGENCY_BINDER_FORMAT) {
            "Unexpected Emergency Binder format: ${payload.format}"
        }
        return payload
    }

    // ---- Internal Helpers ---------------------------------------------------

    private fun validateAndFilterNotes(notes: List<EligibleBinderNote>): List<BinderPayloadNote> {
        val clean = notes.mapNotNull { note ->
            if (SensitiveNote.isSensitiveContent(note.html)) return@mapNotNull null
            if (NoteExport.inferNoteType(note.html) != "richtext") return@mapNotNull null
            BinderPayloadNote(
                name = note.name.trim().ifEmpty { "Untitled" },
                tags = note.tags.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
                html = note.html,
            )
        }
        require(clean.isNotEmpty()) { "Select at least one eligible non-sensitive note for the Emergency Binder." }
        return clean
    }

    private fun encryptWebCryptoPayload(
        payload: EmergencyBinderPayload,
        passphrase: String,
        iterations: Int,
        random: SecureRandom,
    ): WebCryptoDeadDropEnvelope {
        val salt = ByteArray(SALT_LEN).also { random.nextBytes(it) }
        val iv = ByteArray(GCM_IV_LEN).also { random.nextBytes(it) }
        val plainBytes = BINDER_JSON
            .encodeToString(EmergencyBinderPayload.serializer(), payload)
            .toByteArray(StandardCharsets.UTF_8)
        val passChars = passphrase.toCharArray()
        var keyBytes: ByteArray? = null

        return try {
            keyBytes = derivePbkdf2Key(passChars, salt, iterations)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
            val cipherBytes = cipher.doFinal(plainBytes)
            WebCryptoDeadDropEnvelope(
                v = 1,
                kdf = "PBKDF2-SHA256",
                iterations = iterations,
                cipher = "AES-256-GCM",
                salt = Base64.getEncoder().encodeToString(salt),
                iv = Base64.getEncoder().encodeToString(iv),
                ciphertext = Base64.getEncoder().encodeToString(cipherBytes),
                expiresAt = null,
            )
        } finally {
            Arrays.fill(passChars, '\u0000')
            Arrays.fill(plainBytes, 0.toByte())
            keyBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun derivePbkdf2Key(passChars: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passChars, salt, iterations, AES_KEY_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun escapeHtml(str: String): String {
        val sb = StringBuilder(str.length)
        for (ch in str) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun escapeScriptSource(js: String): String =
        Regex("</script", RegexOption.IGNORE_CASE).replace(js) { "<\\/script" }
            .replace("<!--", "<\\!--")

    private fun safeJsonForScript(rawJson: String): String =
        rawJson.replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")

    private fun safeJsonStringForScript(value: String): String =
        safeJsonForScript(BINDER_JSON.encodeToString(String.serializer(), value))

    private fun parseExportBlock(specList: String): List<String> {
        val entries = ArrayList<String>()
        for (part in specList.split(',')) {
            val trimmed = part.trim()
            if (trimmed.isEmpty()) continue
            val asMatch = Regex("^([A-Za-z_\$][A-Za-z0-9_\$]*)\\s+as\\s+([A-Za-z_\$][A-Za-z0-9_\$]*)$")
                .matchEntire(trimmed)
            if (asMatch != null) {
                entries.add("${asMatch.groupValues[2]}: ${asMatch.groupValues[1]}")
            } else if (Regex("^[A-Za-z_\$][A-Za-z0-9_\$]*$").matches(trimmed)) {
                entries.add("$trimmed: $trimmed")
            }
        }
        return entries
    }

    private fun transformWasiShimToBody(wasiShimJs: String): String {
        val exportedPairs = ArrayList<String>()
        var body = wasiShimJs
        body = Regex("^\\s*export\\s+(const|let|var|function|async\\s+function|class)\\s+([A-Za-z_\$][A-Za-z0-9_\$]*)", RegexOption.MULTILINE)
            .replace(body) { m ->
                val name = m.groupValues[2]
                exportedPairs.add("$name: $name")
                "${m.groupValues[1]} $name"
            }
        body = Regex("^\\s*export\\s*\\{([\\s\\S]*?)\\}\\s*;?", RegexOption.MULTILINE)
            .replace(body) { m ->
                exportedPairs.addAll(parseExportBlock(m.groupValues[1]))
                ""
            }
        val retLine = if (exportedPairs.isNotEmpty()) {
            "return { ${exportedPairs.joinToString(", ")} };"
        } else {
            "return { WASI, OpenFile, File, ConsoleStdout };"
        }
        return "${escapeScriptSource(body)}\n$retLine"
    }

    private fun transformCryptoJsToBody(cryptoJs: String): String {
        val exportedNames = ArrayList<String>()
        var body = cryptoJs
        body = Regex("^\\s*import\\s*\\{([^}]+)\\}\\s*from\\s*[\"'][^\"']+[\"']\\s*;?", RegexOption.MULTILINE)
            .replace(body) { m ->
                val mapped = m.groupValues[1]
                    .split(',')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .joinToString(", ") { item ->
                        val asMatch = Regex("^([A-Za-z_\$][A-Za-z0-9_\$]*)\\s+as\\s+([A-Za-z_\$][A-Za-z0-9_\$]*)$")
                            .matchEntire(item)
                        if (asMatch != null) "${asMatch.groupValues[1]}: ${asMatch.groupValues[2]}" else item
                    }
                "const { $mapped } = __wasiShim;"
            }
        body = Regex("^\\s*export\\s+(const|let|var|function|async\\s+function|class)\\s+([A-Za-z_\$][A-Za-z0-9_\$]*)", RegexOption.MULTILINE)
            .replace(body) { m ->
                val name = m.groupValues[2]
                exportedNames.add(name)
                "${m.groupValues[1]} $name"
            }
        body = Regex("^\\s*export\\s*\\{([\\s\\S]*?)\\}\\s*;?", RegexOption.MULTILINE)
            .replace(body) { m ->
                exportedNames.addAll(parseExportBlock(m.groupValues[1]))
                ""
            }
        val retExpr = if (exportedNames.isNotEmpty()) {
            "return { ${exportedNames.joinToString(", ")} };"
        } else {
            "return { cryptoReady, decryptData };"
        }
        return "${escapeScriptSource(body)}\n$retExpr"
    }

    private fun buildBinderHtmlShell(
        csp: String,
        safeTitle: String,
        noteCount: Int,
        createdAt: String,
        footerText: String,
        scriptBody: String,
    ): String {
        val escapedTitle = escapeHtml(safeTitle)
        val metaLine = "Encrypted offline binder ($noteCount notes) created $createdAt with eNotesMgr."
        return buildString {
            append("<!DOCTYPE html>\n")
            append("<html lang=\"en\">\n")
            append("<head>\n")
            append("<meta charset=\"utf-8\" />\n")
            append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n")
            append("<meta http-equiv=\"Content-Security-Policy\" content=\"").append(csp).append("\" />\n")
            append("<title>").append(escapedTitle).append(" \u2014 eNotesMgr Emergency Family Binder</title>\n")
            append("<style>").append(BINDER_CSS).append("</style>\n")
            append("</head>\n")
            append("<body>\n")
            append("<main class=\"shell\">\n")
            append("  <section id=\"unlock-view\" class=\"card\">\n")
            append("    <span class=\"badge\">eNotesMgr Emergency Family Binder</span>\n")
            append("    <h1>").append(escapedTitle).append("</h1>\n")
            append("    <p class=\"meta\">").append(escapeHtml(metaLine)).append("</p>\n")
            append("    <form id=\"unlock-form\" class=\"unlock-form\" autocomplete=\"off\">\n")
            append("      <label for=\"passphrase-input\">Binder Passphrase</label>\n")
            append("      <div class=\"input-row\">\n")
            append("        <input id=\"passphrase-input\" type=\"password\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" placeholder=\"Enter passphrase to unlock binder\" required />\n")
            append("        <button id=\"toggle-btn\" type=\"button\" class=\"btn-tonal\">Show</button>\n")
            append("      </div>\n")
            append("      <div>\n")
            append("        <button id=\"decrypt-btn\" type=\"submit\" class=\"btn-primary\">Unlock Binder</button>\n")
            append("      </div>\n")
            append("    </form>\n")
            append("    <div id=\"status-msg\" class=\"status hidden\" role=\"alert\" aria-live=\"polite\"></div>\n")
            append("    <p class=\"footer\">").append(escapeHtml(footerText)).append("</p>\n")
            append("  </section>\n")
            append("  <section id=\"viewer-view\" class=\"binder-card hidden\">\n")
            append("    <header class=\"binder-header no-print\">\n")
            append("      <div>\n")
            append("        <span class=\"badge\">eNotesMgr Emergency Binder</span>\n")
            append("        <h1 id=\"binder-title\">").append(escapedTitle).append("</h1>\n")
            append("        <p id=\"binder-subtitle\" class=\"meta\"></p>\n")
            append("      </div>\n")
            append("      <div class=\"header-actions\">\n")
            append("        <button id=\"print-btn\" type=\"button\" class=\"btn-tonal\">Print Binder</button>\n")
            append("        <button id=\"lock-btn\" type=\"button\" class=\"btn-primary\">Lock &amp; Clear</button>\n")
            append("      </div>\n")
            append("    </header>\n")
            append("    <div class=\"binder-layout no-print\">\n")
            append("      <aside class=\"sidebar\">\n")
            append("        <input id=\"binder-search\" type=\"text\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"Search notes...\" />\n")
            append("        <ul id=\"note-list\" class=\"note-list\"></ul>\n")
            append("      </aside>\n")
            append("      <article class=\"note-pane\">\n")
            append("        <h2 id=\"active-note-title\" class=\"note-title\"></h2>\n")
            append("        <div id=\"active-note-tags\" class=\"tag-row\"></div>\n")
            append("        <div id=\"active-note-body\" class=\"viewer-content\"></div>\n")
            append("      </article>\n")
            append("    </div>\n")
            append("    <div id=\"print-all-container\" class=\"print-only\"></div>\n")
            append("    <p class=\"footer no-print\">").append(escapeHtml(footerText)).append("</p>\n")
            append("  </section>\n")
            append("</main>\n")
            append("<script>\n")
            append(scriptBody)
            append("\n</script>\n")
            append("</body>\n")
            append("</html>")
        }
    }

    private fun buildWebCryptoBinderJs(envelopeJson: String): String = buildString {
        append("(function () {\n")
        append("\"use strict\";\n")
        append("const BINDER_ENVELOPE = ").append(envelopeJson).append(";\n")
        append(
            """
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function decryptBinder(passphrase) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: base64ToBytes(BINDER_ENVELOPE.salt),
      iterations: BINDER_ENVELOPE.iterations,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(BINDER_ENVELOPE.iv), tagLength: 128 },
    aesKey,
    base64ToBytes(BINDER_ENVELOPE.ciphertext)
  );
  return new TextDecoder().decode(plainBuf);
}

const __readyPromise = Promise.resolve();
""".trimIndent(),
        )
        append("\n")
        append(COMMON_BINDER_VIEWER_JS)
        append("\n})();")
    }

    private fun buildWasmBinderJs(
        ciphertext: String,
        assets: WasmDeadDropAssets,
    ): String {
        val wasiBody = transformWasiShimToBody(assets.wasiShimJs)
        val cryptoBody = transformCryptoJsToBody(assets.cryptoJs)
        return buildString {
            append("(function () {\n")
            append("\"use strict\";\n")
            append("const BINDER_CIPHERTEXT = ").append(safeJsonStringForScript(ciphertext)).append(";\n")
            append("globalThis.__CRYPTO_WASM_BYTES__ = ").append(safeJsonStringForScript(assets.cryptoWasmB64.trim())).append(";\n\n")
            append("const __wasiShim = (function () {\n").append(wasiBody).append("\n})();\n\n")
            append("const __crypto = (function (__wasiShim) {\n").append(cryptoBody).append("\n})(__wasiShim);\n\n")
            append("__crypto.cryptoReady.then(function () {\n")
            append("  try { delete globalThis.__CRYPTO_WASM_BYTES__; } catch (_) {}\n")
            append("}, function () {});\n\n")
            append(
                """
async function decryptBinder(passphrase) {
  await __crypto.cryptoReady;
  return __crypto.decryptData(BINDER_CIPHERTEXT, passphrase);
}

const __readyPromise = __crypto.cryptoReady;
""".trimIndent(),
            )
            append("\n")
            append(COMMON_BINDER_VIEWER_JS)
            append("\n})();")
        }
    }

    private val BINDER_CSS: String = """
:root {
  color-scheme: light dark;
  --bg: #f6f4fb;
  --card: #ffffff;
  --fg: #1c1b1f;
  --muted: #5c5768;
  --border: #dfd8ee;
  --accent: #6750a4;
  --accent-fg: #ffffff;
  --surface: #f0edf7;
  --danger-bg: #fce8e6;
  --danger-fg: #b3261e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141218;
    --card: #1d1b22;
    --fg: #e6e1e5;
    --muted: #b0a7c0;
    --border: #332f3d;
    --accent: #b69df8;
    --accent-fg: #1e1038;
    --surface: #272430;
    --danger-bg: #3b1c1c;
    --danger-fg: #f2b8b5;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--fg);
  padding: 20px 16px;
}
.shell { width: 100%; max-width: 1060px; margin: 0 auto; }
.card, .binder-card {
  width: 100%;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 24px;
  box-shadow: 0 6px 24px rgba(0, 0, 0, 0.08);
}
.card { max-width: 680px; margin: 24px auto; }
.badge {
  display: inline-block;
  font-size: 12px;
  font-weight: 600;
  color: var(--accent);
  background: var(--surface);
  padding: 4px 10px;
  border-radius: 999px;
  margin-bottom: 8px;
}
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; word-break: break-word; }
.meta { margin: 0 0 14px; font-size: 13px; color: var(--muted); }
.unlock-form { display: flex; flex-direction: column; gap: 12px; }
label { font-size: 14px; font-weight: 600; }
.input-row { display: flex; gap: 8px; }
input[type="password"], input[type="text"] {
  width: 100%;
  min-width: 0;
  padding: 10px 12px;
  font-size: 15px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--fg);
}
button {
  cursor: pointer;
  border: 0;
  border-radius: 10px;
  padding: 10px 16px;
  font-size: 14px;
  font-weight: 600;
}
.btn-primary { background: var(--accent); color: var(--accent-fg); }
.btn-primary:disabled { opacity: 0.6; cursor: wait; }
.btn-tonal { background: var(--surface); color: var(--fg); }
.status {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 10px;
  font-size: 14px;
  background: var(--danger-bg);
  color: var(--danger-fg);
}
.hidden { display: none !important; }
.binder-header {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--border);
}
.header-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.binder-layout {
  display: grid;
  grid-template-columns: 270px minmax(0, 1fr);
  gap: 16px;
  min-height: 440px;
}
@media (max-width: 720px) {
  .binder-layout { grid-template-columns: 1fr; }
}
.sidebar {
  border-right: 1px solid var(--border);
  padding-right: 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
@media (max-width: 720px) {
  .sidebar { border-right: 0; border-bottom: 1px solid var(--border); padding-right: 0; padding-bottom: 12px; }
}
.note-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 520px;
  overflow-y: auto;
}
.note-btn {
  width: 100%;
  text-align: left;
  background: transparent;
  color: var(--fg);
  border: 1px solid var(--border);
  padding: 9px 11px;
  border-radius: 10px;
  font-size: 14px;
  font-weight: 500;
}
.note-btn.active {
  background: var(--surface);
  border-color: var(--accent);
  color: var(--accent);
  font-weight: 700;
}
.note-pane { min-width: 0; }
.note-title { margin: 0 0 8px; font-size: 20px; word-break: break-word; }
.tag-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.tag-pill {
  font-size: 12px;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--surface);
  color: var(--muted);
}
.viewer-content { font-size: 15px; line-height: 1.6; word-break: break-word; }
.viewer-content img { max-width: 100%; height: auto; border-radius: 8px; }
.viewer-content audio { display: block; margin: 8px 0; max-width: 100%; }
.mono-inline {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.92em;
  background: var(--surface);
  padding: 1px 5px;
  border-radius: 5px;
}
.media-embed {
  display: inline-block;
  margin: 4px;
  padding: 4px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
}
.checklist-row { display: flex; align-items: flex-start; gap: 8px; margin: 4px 0; }
.checklist-box { flex: 0 0 auto; width: 17px; height: 17px; margin: 4px 0 0; }
.secret-mask {
  display: inline-block;
  background: var(--surface);
  border: 1px dashed var(--accent);
  border-radius: 5px;
  padding: 0 5px;
  filter: blur(5px);
  cursor: pointer;
}
.secret-mask:hover, .secret-mask:focus, .secret-mask.revealed { filter: none; }
.footer { margin-top: 18px; font-size: 12px; color: var(--muted); }
.print-only { display: none; }
.print-note-section { margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid #cccccc; page-break-inside: avoid; }
@media print {
  body { background: #ffffff; color: #000000; padding: 0; }
  .binder-card { border: 0; box-shadow: none; padding: 0; }
  .no-print { display: none !important; }
  .print-only { display: block !important; }
  .secret-mask { filter: none !important; border: 1px solid #999999; }
}
""".trimIndent()

    private val COMMON_BINDER_VIEWER_JS: String = """
const ELEMENT_NODE = 1;
const TEXT_NODE = 3;
const HTML_NS = "http://www.w3.org/1999/xhtml";
const DROP_TAGS = new Set([
  "script", "style", "iframe", "object", "embed", "applet",
  "svg", "math", "form", "link", "meta", "base", "noscript",
  "template", "textarea", "select", "button", "option",
  "video", "source", "track"
]);
const ALLOWED_TAGS = new Set([
  "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
  "sub", "sup", "code", "pre", "p", "div", "br", "hr",
  "ul", "ol", "li", "blockquote",
  "h1", "h2", "h3", "h4", "h5", "h6",
  "span", "img", "audio", "input",
  "table", "thead", "tbody", "tr", "td", "th"
]);
const VOID_TAGS = new Set(["br", "hr", "img", "input"]);
const ALLOWED_CLASSES = new Set([
  "media-embed", "secret-mask", "mono-inline", "checklist-row", "checklist-box"
]);

function isSafeImageDataUrl(src) {
  if (typeof src !== "string") return false;
  const trimmed = src.trim();
  if (!/^data:image\//i.test(trimmed)) return false;
  if (/^data:image\/svg/i.test(trimmed)) return false;
  return true;
}

function isSafeAudioDataUrl(src) {
  return typeof src === "string" && /^data:audio\//i.test(src.trim());
}

function appendSanitized(sourceParent, targetParent, targetDoc) {
  for (const child of sourceParent.childNodes) {
    sanitizeInto(child, targetParent, targetDoc);
  }
}

function sanitizeInto(node, targetParent, targetDoc) {
  if (!node) return;
  if (node.nodeType === TEXT_NODE) {
    targetParent.appendChild(targetDoc.createTextNode(node.nodeValue || ""));
    return;
  }
  if (node.nodeType !== ELEMENT_NODE) return;

  const tag = (node.tagName || "").toLowerCase();
  if (!tag || DROP_TAGS.has(tag)) return;
  if (node.namespaceURI && node.namespaceURI !== HTML_NS) return;

  if (!ALLOWED_TAGS.has(tag)) {
    appendSanitized(node, targetParent, targetDoc);
    return;
  }

  if (tag === "img") {
    const src = node.getAttribute("src");
    if (!isSafeImageDataUrl(src)) return;
    const img = targetDoc.createElement("img");
    img.setAttribute("src", src.trim());
    const alt = node.getAttribute("alt");
    if (alt !== null) img.setAttribute("alt", alt);
    targetParent.appendChild(img);
    return;
  }

  if (tag === "audio") {
    const src = node.getAttribute("src");
    if (!isSafeAudioDataUrl(src)) return;
    const audio = targetDoc.createElement("audio");
    audio.setAttribute("src", src.trim());
    audio.setAttribute("controls", "");
    targetParent.appendChild(audio);
    return;
  }

  if (tag === "input") {
    const type = (node.getAttribute("type") || "").trim().toLowerCase();
    if (type !== "checkbox") return;
    const cb = targetDoc.createElement("input");
    cb.setAttribute("type", "checkbox");
    cb.disabled = true;
    if (node.hasAttribute("checked")) cb.setAttribute("checked", "");
    const rawCls = node.getAttribute("class") || "";
    if (rawCls.trim().split(/\s+/).includes("checklist-box")) {
      cb.setAttribute("class", "checklist-box");
    }
    targetParent.appendChild(cb);
    return;
  }

  const cleanEl = targetDoc.createElement(tag);
  const rawClass = node.getAttribute("class");
  if (rawClass) {
    const kept = [];
    for (const token of rawClass.trim().split(/\s+/)) {
      if (ALLOWED_CLASSES.has(token) && !kept.includes(token)) kept.push(token);
    }
    if (kept.length > 0) {
      cleanEl.setAttribute("class", kept.join(" "));
      if (kept.includes("secret-mask")) {
        cleanEl.setAttribute("tabindex", "0");
        cleanEl.addEventListener("click", function () {
          cleanEl.classList.toggle("revealed");
        });
      }
    }
  }
  if (!VOID_TAGS.has(tag)) {
    appendSanitized(node, cleanEl, targetDoc);
  }
  targetParent.appendChild(cleanEl);
}

function renderSanitizedHtml(container, html) {
  while (container.firstChild) container.removeChild(container.firstChild);
  if (typeof DOMParser === "function") {
    const doc = new DOMParser().parseFromString(html || "", "text/html");
    if (doc && doc.body) {
      const frag = document.createDocumentFragment();
      appendSanitized(doc.body, frag, document);
      container.appendChild(frag);
      return;
    }
  }
  const pre = document.createElement("pre");
  pre.textContent = html || "";
  container.appendChild(pre);
}

function extractSearchableText(html) {
  if (typeof DOMParser === "function") {
    const doc = new DOMParser().parseFromString(html || "", "text/html");
    if (doc && doc.body) return (doc.body.textContent || "").toLowerCase();
  }
  return String(html || "").toLowerCase();
}

globalThis.__ENOTESMGR_EMERGENCY_BINDER__ = Object.freeze({
  decrypt: decryptBinder,
  ready: __readyPromise
});

function initBinderUi() {
  if (typeof document === "undefined") return;
  const form = document.getElementById("unlock-form");
  const input = document.getElementById("passphrase-input");
  const toggleBtn = document.getElementById("toggle-btn");
  const submitBtn = document.getElementById("decrypt-btn");
  const statusEl = document.getElementById("status-msg");
  const unlockView = document.getElementById("unlock-view");
  const viewerView = document.getElementById("viewer-view");
  const titleEl = document.getElementById("binder-title");
  const subtitleEl = document.getElementById("binder-subtitle");
  const searchInput = document.getElementById("binder-search");
  const noteListEl = document.getElementById("note-list");
  const activeTitleEl = document.getElementById("active-note-title");
  const activeTagsEl = document.getElementById("active-note-tags");
  const activeBodyEl = document.getElementById("active-note-body");
  const printContainer = document.getElementById("print-all-container");
  const printBtn = document.getElementById("print-btn");
  const lockBtn = document.getElementById("lock-btn");

  if (!form || !input || !submitBtn || !statusEl || !unlockView || !viewerView) return;

  let binderNotes = [];
  let activeIdx = 0;

  function showError(msg) {
    statusEl.textContent = msg;
    statusEl.classList.remove("hidden");
  }
  function clearError() {
    statusEl.textContent = "";
    statusEl.classList.add("hidden");
  }

  function renderActiveNote(idx) {
    if (!binderNotes.length) {
      activeTitleEl.textContent = "No notes";
      while (activeTagsEl.firstChild) activeTagsEl.removeChild(activeTagsEl.firstChild);
      while (activeBodyEl.firstChild) activeBodyEl.removeChild(activeBodyEl.firstChild);
      return;
    }
    activeIdx = Math.max(0, Math.min(idx, binderNotes.length - 1));
    const note = binderNotes[activeIdx];
    activeTitleEl.textContent = note.name || "Untitled";
    while (activeTagsEl.firstChild) activeTagsEl.removeChild(activeTagsEl.firstChild);
    for (const tag of (note.tags || [])) {
      const pill = document.createElement("span");
      pill.className = "tag-pill";
      pill.textContent = "#" + tag;
      activeTagsEl.appendChild(pill);
    }
    renderSanitizedHtml(activeBodyEl, note.html || "");
    renderNoteList(searchInput.value || "");
  }

  function renderNoteList(query) {
    const q = String(query || "").trim().toLowerCase();
    while (noteListEl.firstChild) noteListEl.removeChild(noteListEl.firstChild);
    binderNotes.forEach(function (note, idx) {
      if (q && note.searchText.indexOf(q) === -1) return;
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = idx === activeIdx ? "note-btn active" : "note-btn";
      btn.textContent = note.name || "Untitled";
      btn.addEventListener("click", function () {
        renderActiveNote(idx);
      });
      li.appendChild(btn);
      noteListEl.appendChild(li);
    });
  }

  function populatePrintContainer(binderTitle) {
    while (printContainer.firstChild) printContainer.removeChild(printContainer.firstChild);
    const h1 = document.createElement("h1");
    h1.textContent = binderTitle || "Emergency Family Binder";
    printContainer.appendChild(h1);
    for (const note of binderNotes) {
      const sec = document.createElement("section");
      sec.className = "print-note-section";
      const h2 = document.createElement("h2");
      h2.textContent = note.name || "Untitled";
      sec.appendChild(h2);
      const body = document.createElement("div");
      body.className = "viewer-content";
      renderSanitizedHtml(body, note.html || "");
      sec.appendChild(body);
      printContainer.appendChild(sec);
    }
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      toggleBtn.textContent = hidden ? "Hide" : "Show";
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      renderNoteList(searchInput.value);
    });
  }

  if (printBtn) {
    printBtn.addEventListener("click", function () {
      window.print();
    });
  }

  if (lockBtn) {
    lockBtn.addEventListener("click", function () {
      binderNotes = [];
      activeIdx = 0;
      searchInput.value = "";
      input.value = "";
      input.type = "password";
      if (toggleBtn) toggleBtn.textContent = "Show";
      while (noteListEl.firstChild) noteListEl.removeChild(noteListEl.firstChild);
      while (activeTagsEl.firstChild) activeTagsEl.removeChild(activeTagsEl.firstChild);
      while (activeBodyEl.firstChild) activeBodyEl.removeChild(activeBodyEl.firstChild);
      while (printContainer.firstChild) printContainer.removeChild(printContainer.firstChild);
      clearError();
      viewerView.classList.add("hidden");
      unlockView.classList.remove("hidden");
      input.focus();
    });
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    clearError();
    const pass = input.value;
    if (!pass) {
      showError("Please enter the binder passphrase.");
      return;
    }
    submitBtn.disabled = true;
    try {
      const rawJson = await decryptBinder(pass);
      input.value = "";
      const payload = JSON.parse(rawJson);
      if (!payload || payload.format !== "enotesmgr-emergency-binder-v1" || !Array.isArray(payload.notes)) {
        throw new Error("Invalid Emergency Binder payload.");
      }
      binderNotes = payload.notes.map(function (n) {
        const name = String(n && n.name ? n.name : "Untitled");
        const tags = Array.isArray(n && n.tags) ? n.tags.map(String) : [];
        const html = String(n && n.html ? n.html : "");
        return {
          name: name,
          tags: tags,
          html: html,
          searchText: (name + " " + tags.join(" ") + " " + extractSearchableText(html)).toLowerCase()
        };
      });
      if (titleEl && payload.title) titleEl.textContent = payload.title;
      if (subtitleEl) {
        subtitleEl.textContent = binderNotes.length + " notes · Created " + (payload.createdAt || "");
      }
      populatePrintContainer(payload.title || "Emergency Family Binder");
      renderActiveNote(0);
      unlockView.classList.add("hidden");
      viewerView.classList.remove("hidden");
    } catch (_) {
      showError("Decryption failed. Check the binder passphrase and try again.");
    } finally {
      submitBtn.disabled = false;
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initBinderUi);
  } else {
    initBinderUi();
  }
}
""".trimIndent()
}
