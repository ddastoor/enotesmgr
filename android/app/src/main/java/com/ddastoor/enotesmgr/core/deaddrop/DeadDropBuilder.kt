package com.ddastoor.enotesmgr.core.deaddrop

import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.pwgen.GeneratedPassword
import com.ddastoor.enotesmgr.core.pwgen.PasswordGenerator
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.time.Instant
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class PassphraseValidationResult(
    val ok: Boolean,
    val reason: String = "",
)

@Serializable
data class DeadDropPayload(
    val v: Int = 1,
    val title: String,
    val kind: String,
    val body: String,
    val expiresAt: String? = null,
)

@Serializable
data class WebCryptoDeadDropEnvelope(
    val v: Int = 1,
    val kdf: String = "PBKDF2-SHA256",
    val iterations: Int = DeadDropBuilder.DEFAULT_PBKDF2_ITERATIONS,
    val cipher: String = "AES-256-GCM",
    val salt: String,
    val iv: String,
    val ciphertext: String,
    val expiresAt: String? = null,
)

data class WasmDeadDropAssets(
    val cryptoWasmB64: String,
    val wasiShimJs: String,
    val cryptoJs: String,
)

data class DeadDropFile(
    val filename: String,
    val html: String,
    val createdIso: String,
    val expiresAtIso: String? = null,
)

/**
 * Self-contained offline encrypted HTML ("Dead Drop") builder matching `www/js/lib/deadDrop.js`.
 *
 * Supports both:
 * 1. Standalone zero-asset WebCrypto AES-256-GCM + PBKDF2-SHA256 `.html` files (decrypting
 *    natively offline in any modern browser with zero external files).
 * 2. Exact Web WASM Argon2id + XSalsa20-Poly1305 `.html` files (when [WasmDeadDropAssets]
 *    and [VaultCrypto] are supplied, matching `deadDrop.js` byte-for-byte in schema & CSP).
 *
 * Security invariants:
 * - Never embeds Master Password, file_password, Google email, or Drive IDs.
 * - Zero raw HTML DOM sink assignments in generated HTML (strict DOM allowlist sanitizer only).
 * - Strict offline Content-Security-Policy (`default-src 'none'`).
 * - Safe JSON-in-script escaping preventing `</script>` or HTML-comment breakouts.
 */
object DeadDropBuilder {
    const val DEAD_DROP_WASM_CSP: String =
        "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; object-src 'none'; base-uri 'none'; form-action 'none';"

    const val DEAD_DROP_WEBCRYPTO_CSP: String =
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; object-src 'none'; base-uri 'none'; form-action 'none';"

    const val MIN_PASSPHRASE_LENGTH: Int = 8
    const val DEFAULT_PBKDF2_ITERATIONS: Int = 600_000
    const val MIN_PBKDF2_ITERATIONS: Int = 10_000
    private const val SALT_LEN: Int = 16
    private const val GCM_IV_LEN: Int = 12
    private const val GCM_TAG_BITS: Int = 128
    private const val AES_KEY_BITS: Int = 256

    @OptIn(ExperimentalSerializationApi::class)
    private val DEAD_DROP_JSON: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    private val HTML_TAG_RE = Regex(
        "</?(?:div|p|br|span|strong|b|em|i|u|s|del|ins|sub|sup|h[1-6]|ul|ol|li|pre|code|blockquote|table|thead|tbody|tr|td|th|img|audio|hr|input)\\b[^>]*>",
        RegexOption.IGNORE_CASE,
    )
    private val WEBCRYPTO_ENVELOPE_EXTRACT_RE =
        Regex("const\\s+DEAD_DROP_ENVELOPE\\s*=\\s*(\\{[^\\n]*\\})\\s*;")
    private val WASM_CIPHERTEXT_EXTRACT_RE =
        Regex("const\\s+DEAD_DROP_CIPHERTEXT\\s*=\\s*(\"(?:[^\"\\\\]|\\\\.)*\")\\s*;")

    /**
     * Validate a one-time Dead Drop passphrase (non-empty, non-whitespace, >= 8 chars).
     */
    fun validatePassphrase(passphrase: String?): PassphraseValidationResult {
        if (passphrase.isNullOrEmpty()) {
            return PassphraseValidationResult(ok = false, reason = "Passphrase is required.")
        }
        if (passphrase.trim().isEmpty()) {
            return PassphraseValidationResult(ok = false, reason = "Passphrase cannot be only whitespace.")
        }
        if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
            return PassphraseValidationResult(
                ok = false,
                reason = "Passphrase must be at least $MIN_PASSPHRASE_LENGTH characters long.",
            )
        }
        return PassphraseValidationResult(ok = true)
    }

    /**
     * Optional strong diceware passphrase generator for one-time Dead Drop sharing.
     */
    fun generatePassphrase(
        words: Int = 5,
        separator: String = "-",
        capitalize: Boolean = true,
        includeNumber: Boolean = true,
        random: SecureRandom = SecureRandom(),
    ): GeneratedPassword = PasswordGenerator.generatePassphrase(
        words = words,
        separator = separator,
        capitalize = capitalize,
        includeNumber = includeNumber,
        random = random,
    )

    /**
     * Build a sanitized `<title>-deaddrop.html` filename matching `www/js/lib/deadDrop.js`.
     */
    fun buildFilename(title: String?): String {
        val safeTitle = title?.trim()?.takeIf { it.isNotEmpty() } ?: "Encrypted Note"
        val cleanBase = NoteExport.sanitizeName(safeTitle)
            .replace(Regex("\\.html?$", RegexOption.IGNORE_CASE), "")
            .ifEmpty { "note" }
        return "$cleanBase-deaddrop.html"
    }

    // ---- Mode A: Standalone WebCrypto AES-256-GCM + PBKDF2-SHA256 -----------

    /**
     * Encrypt a [DeadDropPayload] with PBKDF2-HMAC-SHA256 + AES-256-GCM (128-bit tag)
     * into a portable [WebCryptoDeadDropEnvelope].
     */
    fun encryptWebCryptoEnvelope(
        payload: DeadDropPayload,
        passphrase: String,
        iterations: Int = DEFAULT_PBKDF2_ITERATIONS,
        random: SecureRandom = SecureRandom(),
    ): WebCryptoDeadDropEnvelope {
        val check = validatePassphrase(passphrase)
        require(check.ok) { check.reason }
        require(iterations >= MIN_PBKDF2_ITERATIONS) {
            "PBKDF2 iterations must be at least $MIN_PBKDF2_ITERATIONS."
        }
        payload.expiresAt?.let { validateIsoTimestamp(it) }

        val salt = ByteArray(SALT_LEN).also { random.nextBytes(it) }
        val iv = ByteArray(GCM_IV_LEN).also { random.nextBytes(it) }
        val plainBytes = DEAD_DROP_JSON
            .encodeToString(DeadDropPayload.serializer(), payload)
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
                expiresAt = payload.expiresAt,
            )
        } finally {
            Arrays.fill(passChars, '\u0000')
            Arrays.fill(plainBytes, 0.toByte())
            keyBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Decrypt and verify a [WebCryptoDeadDropEnvelope] using [passphrase].
     * Enforces optional `expiresAt` timestamp when [enforceExpiry] is true.
     */
    fun decryptWebCryptoEnvelope(
        envelope: WebCryptoDeadDropEnvelope,
        passphrase: String,
        nowInstant: Instant = Instant.now(),
        enforceExpiry: Boolean = true,
    ): DeadDropPayload {
        require(passphrase.isNotEmpty()) { "Passphrase is required." }
        require(envelope.v == 1) { "Unsupported Dead Drop envelope version." }
        require(envelope.kdf == "PBKDF2-SHA256") { "Unsupported Dead Drop KDF: ${envelope.kdf}" }
        require(envelope.cipher == "AES-256-GCM") { "Unsupported Dead Drop cipher: ${envelope.cipher}" }
        require(envelope.iterations >= MIN_PBKDF2_ITERATIONS) { "Invalid PBKDF2 iteration count." }

        if (enforceExpiry && isExpired(envelope.expiresAt, nowInstant)) {
            throw IllegalStateException("Dead Drop has expired.")
        }

        val salt = Base64.getDecoder().decode(envelope.salt.trim())
        val iv = Base64.getDecoder().decode(envelope.iv.trim())
        val cipherBytes = Base64.getDecoder().decode(envelope.ciphertext.trim())
        require(salt.size >= 8 && iv.size == GCM_IV_LEN && cipherBytes.size >= 16) {
            "Malformed Dead Drop envelope."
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
                throw IllegalArgumentException("Decryption failed. Check the one-time passphrase.", e)
            }
            val jsonStr = String(plainBytes, StandardCharsets.UTF_8)
            val payload = DEAD_DROP_JSON.decodeFromString(DeadDropPayload.serializer(), jsonStr)
            if (enforceExpiry && isExpired(payload.expiresAt, nowInstant)) {
                throw IllegalStateException("Dead Drop has expired.")
            }
            payload
        } finally {
            Arrays.fill(passChars, '\u0000')
            keyBytes?.let { Arrays.fill(it, 0.toByte()) }
            plainBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Build a complete standalone offline Dead Drop `.html` file using WebCrypto AES-256-GCM.
     */
    fun createWebCryptoDeadDrop(
        title: String,
        noteHtmlOrText: String,
        passphrase: String,
        kind: String? = null,
        createdIso: String? = null,
        expiresAtIso: String? = null,
        iterations: Int = DEFAULT_PBKDF2_ITERATIONS,
        random: SecureRandom = SecureRandom(),
    ): DeadDropFile {
        val check = validatePassphrase(passphrase)
        require(check.ok) { check.reason }

        val safeTitle = title.trim().ifEmpty { "Encrypted Note" }
        val resolvedKind = resolvePayloadKind(kind, noteHtmlOrText)
        val resolvedCreated = createdIso?.trim()?.takeIf { it.isNotEmpty() } ?: Instant.now().toString()
        val resolvedExpires = expiresAtIso?.trim()?.takeIf { it.isNotEmpty() }?.also { validateIsoTimestamp(it) }

        val payload = DeadDropPayload(
            v = 1,
            title = safeTitle,
            kind = resolvedKind,
            body = noteHtmlOrText,
            expiresAt = resolvedExpires,
        )
        val envelope = encryptWebCryptoEnvelope(
            payload = payload,
            passphrase = passphrase,
            iterations = iterations,
            random = random,
        )
        val html = buildWebCryptoDeadDropHtml(
            title = safeTitle,
            envelope = envelope,
            createdIso = resolvedCreated,
            expiresAtIso = resolvedExpires,
        )
        return DeadDropFile(
            filename = buildFilename(safeTitle),
            html = html,
            createdIso = resolvedCreated,
            expiresAtIso = resolvedExpires,
        )
    }

    /**
     * Render standalone HTML wrapping a pre-encrypted [WebCryptoDeadDropEnvelope].
     */
    fun buildWebCryptoDeadDropHtml(
        title: String,
        envelope: WebCryptoDeadDropEnvelope,
        createdIso: String? = null,
        expiresAtIso: String? = envelope.expiresAt,
    ): String {
        val safeTitle = title.trim().ifEmpty { "Encrypted Note" }
        val escapedTitle = escapeHtml(safeTitle)
        val metaText = buildMetaLine(createdIso, expiresAtIso)
        val envelopeJson = safeJsonForScript(
            DEAD_DROP_JSON.encodeToString(WebCryptoDeadDropEnvelope.serializer(), envelope),
        )
        val scriptBody = buildWebCryptoViewerJs(envelopeJson)

        return buildHtmlShell(
            csp = DEAD_DROP_WEBCRYPTO_CSP,
            escapedTitle = escapedTitle,
            metaText = metaText,
            footerText = "Decrypts locally in your browser using PBKDF2-SHA256 + AES-256-GCM. No network requests are ever made.",
            scriptBody = scriptBody,
        )
    }

    /**
     * Extract a [WebCryptoDeadDropEnvelope] from a generated Dead Drop HTML file, or `null` if absent.
     */
    fun extractWebCryptoEnvelope(html: String): WebCryptoDeadDropEnvelope? {
        val m = WEBCRYPTO_ENVELOPE_EXTRACT_RE.find(html) ?: return null
        return runCatching {
            DEAD_DROP_JSON.decodeFromString(WebCryptoDeadDropEnvelope.serializer(), m.groupValues[1])
        }.getOrNull()
    }

    /**
     * Round-trip decrypt a WebCrypto Dead Drop `.html` document directly in Kotlin.
     */
    fun decryptWebCryptoDeadDropHtml(
        html: String,
        passphrase: String,
        nowInstant: Instant = Instant.now(),
        enforceExpiry: Boolean = true,
    ): DeadDropPayload {
        val envelope = extractWebCryptoEnvelope(html)
            ?: throw IllegalArgumentException("Dead Drop WebCrypto envelope not found in HTML.")
        return decryptWebCryptoEnvelope(
            envelope = envelope,
            passphrase = passphrase,
            nowInstant = nowInstant,
            enforceExpiry = enforceExpiry,
        )
    }

    // ---- Mode B: Exact Web WASM Argon2id + XSalsa20-Poly1305 Parity ---------

    /**
     * Build a Web-identical WASM Dead Drop `.html` document matching `www/js/lib/deadDrop.js`.
     */
    fun buildWasmDeadDropHtml(
        title: String,
        ciphertext: String,
        assets: WasmDeadDropAssets,
        createdIso: String? = null,
        expiresAtIso: String? = null,
    ): String {
        require(ciphertext.isNotBlank()) { "Missing ciphertext for Dead Drop HTML." }
        require(assets.cryptoWasmB64.isNotBlank()) { "Missing base64 crypto.wasm payload for Dead Drop HTML." }
        require(assets.wasiShimJs.isNotBlank()) { "Missing wasi-shim.js source for Dead Drop HTML." }
        require(assets.cryptoJs.isNotBlank()) { "Missing crypto.js source for Dead Drop HTML." }

        val safeTitle = title.trim().ifEmpty { "Encrypted Note" }
        val escapedTitle = escapeHtml(safeTitle)
        val metaText = buildMetaLine(createdIso, expiresAtIso)
        val scriptBody = buildWasmViewerJs(
            ciphertext = ciphertext.trim(),
            assets = assets,
            expiresAtIso = expiresAtIso,
        )

        return buildHtmlShell(
            csp = DEAD_DROP_WASM_CSP,
            escapedTitle = escapedTitle,
            metaText = metaText,
            footerText = "Decrypts locally in your browser using Argon2id + XSalsa20-Poly1305. No network requests are ever made.",
            scriptBody = scriptBody,
        )
    }

    /**
     * Encrypt and build a Web-identical WASM Dead Drop `.html` file using a custom encryptor lambda.
     */
    fun createWasmDeadDrop(
        title: String,
        noteHtmlOrText: String,
        passphrase: String,
        assets: WasmDeadDropAssets,
        encryptFn: (plaintext: String, passphrase: String) -> String,
        kind: String? = null,
        createdIso: String? = null,
        expiresAtIso: String? = null,
    ): DeadDropFile {
        val check = validatePassphrase(passphrase)
        require(check.ok) { check.reason }

        val safeTitle = title.trim().ifEmpty { "Encrypted Note" }
        val resolvedKind = resolvePayloadKind(kind, noteHtmlOrText)
        val resolvedCreated = createdIso?.trim()?.takeIf { it.isNotEmpty() } ?: Instant.now().toString()
        val resolvedExpires = expiresAtIso?.trim()?.takeIf { it.isNotEmpty() }?.also { validateIsoTimestamp(it) }

        val payloadJson = DEAD_DROP_JSON.encodeToString(
            DeadDropPayload.serializer(),
            DeadDropPayload(
                v = 1,
                title = safeTitle,
                kind = resolvedKind,
                body = noteHtmlOrText,
                expiresAt = resolvedExpires,
            ),
        )
        val ciphertext = encryptFn(payloadJson, passphrase)
        val html = buildWasmDeadDropHtml(
            title = safeTitle,
            ciphertext = ciphertext,
            assets = assets,
            createdIso = resolvedCreated,
            expiresAtIso = resolvedExpires,
        )
        return DeadDropFile(
            filename = buildFilename(safeTitle),
            html = html,
            createdIso = resolvedCreated,
            expiresAtIso = resolvedExpires,
        )
    }

    /**
     * Encrypt and build a Web-identical WASM Dead Drop `.html` file using [VaultCrypto] (libsodium).
     */
    fun createWasmDeadDrop(
        title: String,
        noteHtmlOrText: String,
        passphrase: String,
        assets: WasmDeadDropAssets,
        crypto: VaultCrypto,
        kind: String? = null,
        createdIso: String? = null,
        expiresAtIso: String? = null,
    ): DeadDropFile = createWasmDeadDrop(
        title = title,
        noteHtmlOrText = noteHtmlOrText,
        passphrase = passphrase,
        assets = assets,
        encryptFn = { pt, pw -> crypto.encryptVerified(pt, pw) },
        kind = kind,
        createdIso = createdIso,
        expiresAtIso = expiresAtIso,
    )

    /**
     * Extract the embedded ciphertext string from a WASM Dead Drop `.html` file, or `null` if absent.
     */
    fun extractWasmCiphertext(html: String): String? {
        val m = WASM_CIPHERTEXT_EXTRACT_RE.find(html) ?: return null
        return runCatching {
            DEAD_DROP_JSON.decodeFromString(String.serializer(), m.groupValues[1])
        }.getOrNull()
    }

    /**
     * Round-trip decrypt a WASM Dead Drop `.html` document using [VaultCrypto].
     */
    fun decryptWasmDeadDropHtml(
        html: String,
        passphrase: String,
        crypto: VaultCrypto,
        nowInstant: Instant = Instant.now(),
        enforceExpiry: Boolean = true,
    ): DeadDropPayload {
        val ciphertext = extractWasmCiphertext(html)
            ?: throw IllegalArgumentException("Dead Drop ciphertext not found in HTML.")
        val rawJson = crypto.decryptData(ciphertext, passphrase)
        val payload = DEAD_DROP_JSON.decodeFromString(DeadDropPayload.serializer(), rawJson)
        if (enforceExpiry && isExpired(payload.expiresAt, nowInstant)) {
            throw IllegalStateException("Dead Drop has expired.")
        }
        return payload
    }

    // ---- Internal Crypto, Escaping & HTML Builders --------------------------

    private fun derivePbkdf2Key(passChars: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passChars, salt, iterations, AES_KEY_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun resolvePayloadKind(kind: String?, body: String): String = when (kind) {
        "html", "text" -> kind
        else -> if (HTML_TAG_RE.containsMatchIn(body)) "html" else "text"
    }

    private fun validateIsoTimestamp(iso: String) {
        try {
            Instant.parse(iso)
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid ISO-8601 expiry timestamp: $iso", e)
        }
    }

    private fun isExpired(expiresAtIso: String?, nowInstant: Instant): Boolean {
        val raw = expiresAtIso?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val exp = runCatching { Instant.parse(raw) }.getOrNull() ?: return false
        return nowInstant.isAfter(exp)
    }

    private fun buildMetaLine(createdIso: String?, expiresAtIso: String?): String {
        val base = if (!createdIso.isNullOrBlank()) {
            "Offline encrypted note created $createdIso with eNotesMgr."
        } else {
            "Offline encrypted note created with eNotesMgr."
        }
        return if (!expiresAtIso.isNullOrBlank()) {
            "$base Expires $expiresAtIso."
        } else {
            base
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
        safeJsonForScript(DEAD_DROP_JSON.encodeToString(String.serializer(), value))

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

    private fun buildHtmlShell(
        csp: String,
        escapedTitle: String,
        metaText: String,
        footerText: String,
        scriptBody: String,
    ): String = buildString {
        append("<!DOCTYPE html>\n")
        append("<html lang=\"en\">\n")
        append("<head>\n")
        append("<meta charset=\"utf-8\" />\n")
        append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n")
        append("<meta http-equiv=\"Content-Security-Policy\" content=\"").append(csp).append("\" />\n")
        append("<title>").append(escapedTitle).append(" \u2014 eNotesMgr Dead Drop</title>\n")
        append("<style>").append(DEAD_DROP_CSS).append("</style>\n")
        append("</head>\n")
        append("<body>\n")
        append("<main class=\"card\">\n")
        append("  <span class=\"badge\">eNotesMgr Offline Dead Drop</span>\n")
        append("  <h1>").append(escapedTitle).append("</h1>\n")
        append("  <p class=\"meta\">").append(escapeHtml(metaText)).append("</p>\n")
        append("  <section id=\"unlock-view\">\n")
        append("    <form id=\"unlock-form\" class=\"unlock-form\" autocomplete=\"off\">\n")
        append("      <label for=\"passphrase-input\">One-Time Passphrase</label>\n")
        append("      <div class=\"input-row\">\n")
        append("        <input id=\"passphrase-input\" type=\"password\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" placeholder=\"Enter passphrase to decrypt\" required />\n")
        append("        <button id=\"toggle-btn\" type=\"button\" class=\"btn-tonal\">Show</button>\n")
        append("      </div>\n")
        append("      <div>\n")
        append("        <button id=\"decrypt-btn\" type=\"submit\" class=\"btn-primary\">Decrypt Note</button>\n")
        append("      </div>\n")
        append("    </form>\n")
        append("    <div id=\"status-msg\" class=\"status hidden\" role=\"alert\" aria-live=\"polite\"></div>\n")
        append("  </section>\n")
        append("  <section id=\"viewer-view\" class=\"hidden\">\n")
        append("    <div class=\"viewer-header\">\n")
        append("      <strong>Decrypted Content</strong>\n")
        append("      <button id=\"lock-btn\" type=\"button\" class=\"btn-tonal\">Lock Note</button>\n")
        append("    </div>\n")
        append("    <div id=\"decrypted-content\" class=\"viewer-content\"></div>\n")
        append("  </section>\n")
        append("  <p class=\"footer\">").append(escapeHtml(footerText)).append("</p>\n")
        append("</main>\n")
        append("<script>\n")
        append(scriptBody)
        append("\n</script>\n")
        append("</body>\n")
        append("</html>")
    }

    private fun buildWebCryptoViewerJs(envelopeJson: String): String = buildString {
        append("(function () {\n")
        append("\"use strict\";\n")
        append("const DEAD_DROP_ENVELOPE = ").append(envelopeJson).append(";\n")
        append(
            """
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function decryptDeadDrop(passphrase) {
  if (DEAD_DROP_ENVELOPE.expiresAt) {
    const expMs = Date.parse(DEAD_DROP_ENVELOPE.expiresAt);
    if (Number.isFinite(expMs) && Date.now() > expMs) {
      throw new Error("This Dead Drop has expired.");
    }
  }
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
      salt: base64ToBytes(DEAD_DROP_ENVELOPE.salt),
      iterations: DEAD_DROP_ENVELOPE.iterations,
      hash: "SHA-256"
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(DEAD_DROP_ENVELOPE.iv), tagLength: 128 },
    aesKey,
    base64ToBytes(DEAD_DROP_ENVELOPE.ciphertext)
  );
  return new TextDecoder().decode(plainBuf);
}

const __readyPromise = Promise.resolve();
""".trimIndent(),
        )
        append("\n")
        append(COMMON_VIEWER_DOM_JS)
        append("\n})();")
    }

    private fun buildWasmViewerJs(
        ciphertext: String,
        assets: WasmDeadDropAssets,
        expiresAtIso: String?,
    ): String {
        val wasiBody = transformWasiShimToBody(assets.wasiShimJs)
        val cryptoBody = transformCryptoJsToBody(assets.cryptoJs)
        val expLine = if (!expiresAtIso.isNullOrBlank()) {
            "const DEAD_DROP_EXPIRES_AT = ${safeJsonStringForScript(expiresAtIso)};\n"
        } else {
            "const DEAD_DROP_EXPIRES_AT = null;\n"
        }
        return buildString {
            append("(function () {\n")
            append("\"use strict\";\n")
            append("const DEAD_DROP_CIPHERTEXT = ").append(safeJsonStringForScript(ciphertext)).append(";\n")
            append(expLine)
            append("globalThis.__CRYPTO_WASM_BYTES__ = ").append(safeJsonStringForScript(assets.cryptoWasmB64.trim())).append(";\n\n")
            append("const __wasiShim = (function () {\n").append(wasiBody).append("\n})();\n\n")
            append("const __crypto = (function (__wasiShim) {\n").append(cryptoBody).append("\n})(__wasiShim);\n\n")
            append("__crypto.cryptoReady.then(function () {\n")
            append("  try { delete globalThis.__CRYPTO_WASM_BYTES__; } catch (_) {}\n")
            append("}, function () {});\n\n")
            append(
                """
async function decryptDeadDrop(passphrase) {
  if (DEAD_DROP_EXPIRES_AT) {
    const expMs = Date.parse(DEAD_DROP_EXPIRES_AT);
    if (Number.isFinite(expMs) && Date.now() > expMs) {
      throw new Error("This Dead Drop has expired.");
    }
  }
  await __crypto.cryptoReady;
  return __crypto.decryptData(DEAD_DROP_CIPHERTEXT, passphrase);
}

const __readyPromise = __crypto.cryptoReady;
""".trimIndent(),
            )
            append("\n")
            append(COMMON_VIEWER_DOM_JS)
            append("\n})();")
        }
    }

    private val DEAD_DROP_CSS: String = """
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
  display: flex;
  justify-content: center;
  padding: 24px 16px;
}
.card {
  width: 100%;
  max-width: 720px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 24px;
  box-shadow: 0 6px 24px rgba(0, 0, 0, 0.08);
  align-self: flex-start;
}
.badge {
  display: inline-block;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: var(--accent);
  background: var(--surface);
  padding: 4px 10px;
  border-radius: 999px;
  margin-bottom: 10px;
}
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; word-break: break-word; }
.meta { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
.unlock-form { display: flex; flex-direction: column; gap: 12px; }
label { font-size: 14px; font-weight: 600; }
.input-row { display: flex; gap: 8px; }
input[type="password"], input[type="text"] {
  flex: 1;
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
.viewer-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 14px;
  border-bottom: 1px solid var(--border);
}
.viewer-content { font-size: 16px; line-height: 1.6; word-break: break-word; }
.viewer-content img { max-width: 100%; height: auto; border-radius: 8px; }
.viewer-content audio { display: block; margin: 8px 0; max-width: 100%; }
.plain-text {
  margin: 0;
  white-space: pre-wrap;
  font-family: inherit;
  font-size: 15px;
  line-height: 1.6;
}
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
  transition: filter 0.15s;
}
.secret-mask:hover, .secret-mask:focus, .secret-mask.revealed { filter: none; }
.footer { margin-top: 20px; font-size: 12px; color: var(--muted); }
""".trimIndent()

    private val COMMON_VIEWER_DOM_JS: String = """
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
        cleanEl.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            cleanEl.classList.toggle("revealed");
          }
        });
      }
    }
  }
  if (!VOID_TAGS.has(tag)) {
    appendSanitized(node, cleanEl, targetDoc);
  }
  targetParent.appendChild(cleanEl);
}

function renderDecryptedPayload(container, rawText) {
  while (container.firstChild) container.removeChild(container.firstChild);

  let parsed = null;
  try {
    const candidate = JSON.parse(rawText);
    if (candidate && typeof candidate === "object" && candidate.v === 1 && typeof candidate.body === "string") {
      parsed = candidate;
    }
  } catch (_) {}

  if (parsed && parsed.kind === "html" && typeof DOMParser === "function") {
    const doc = new DOMParser().parseFromString(parsed.body, "text/html");
    if (doc && doc.body) {
      const frag = document.createDocumentFragment();
      appendSanitized(doc.body, frag, document);
      container.appendChild(frag);
      return;
    }
  }

  const pre = document.createElement("pre");
  pre.className = "plain-text";
  pre.textContent = parsed ? parsed.body : rawText;
  container.appendChild(pre);
}

globalThis.__ENOTESMGR_DEAD_DROP__ = Object.freeze({
  decrypt: decryptDeadDrop,
  ready: __readyPromise
});

function initUi() {
  if (typeof document === "undefined") return;
  const form = document.getElementById("unlock-form");
  const input = document.getElementById("passphrase-input");
  const toggleBtn = document.getElementById("toggle-btn");
  const submitBtn = document.getElementById("decrypt-btn");
  const statusEl = document.getElementById("status-msg");
  const unlockView = document.getElementById("unlock-view");
  const viewerView = document.getElementById("viewer-view");
  const contentEl = document.getElementById("decrypted-content");
  const lockBtn = document.getElementById("lock-btn");

  if (!form || !input || !submitBtn || !statusEl || !unlockView || !viewerView || !contentEl) return;

  function showError(msg) {
    statusEl.textContent = msg;
    statusEl.classList.remove("hidden");
  }
  function clearError() {
    statusEl.textContent = "";
    statusEl.classList.add("hidden");
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      toggleBtn.textContent = hidden ? "Hide" : "Show";
    });
  }

  if (lockBtn) {
    lockBtn.addEventListener("click", function () {
      while (contentEl.firstChild) contentEl.removeChild(contentEl.firstChild);
      input.value = "";
      input.type = "password";
      if (toggleBtn) toggleBtn.textContent = "Show";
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
      showError("Please enter the one-time passphrase.");
      return;
    }
    submitBtn.disabled = true;
    try {
      const plaintext = await decryptDeadDrop(pass);
      input.value = "";
      renderDecryptedPayload(contentEl, plaintext);
      unlockView.classList.add("hidden");
      viewerView.classList.remove("hidden");
    } catch (err) {
      const msg = err && err.message && err.message.indexOf("expired") !== -1
        ? err.message
        : "Decryption failed. Check the one-time passphrase and try again.";
      showError(msg);
    } finally {
      submitBtn.disabled = false;
    }
  });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUi);
  } else {
    initUi();
  }
}
""".trimIndent()
}
