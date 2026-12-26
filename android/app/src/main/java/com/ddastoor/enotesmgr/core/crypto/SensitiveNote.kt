package com.ddastoor.enotesmgr.core.crypto

/**
 * Pure sensitive-note envelope format helpers matching `www/js/lib/sensitiveNote.js`
 * and `validateNotePassword` from `www/js/pages/main.js`.
 */
object SensitiveNote {
    const val SENSITIVE_PREFIX: String = "<<eNotesMgr-sensitive-note-v1>>"
    const val SENSITIVE_EXT: String = ".sensitive"
    const val MIN_NOTE_PASSWORD_LENGTH: Int = 8

    private const val B64_PATTERN = "[A-Za-z0-9+/]+={0,2}"
    private val WHOLE_RE = Regex("^$B64_PATTERN$")
    private val FIND_RE = Regex(Regex.escape(SENSITIVE_PREFIX) + "(" + B64_PATTERN + ")")
    private val SENSITIVE_EXT_RE = Regex("\\.sensitive$", RegexOption.IGNORE_CASE)
    private val HTML_EXT_RE = Regex("\\.html?$", RegexOption.IGNORE_CASE)

    /**
     * True iff [text] begins with [SENSITIVE_PREFIX].
     */
    fun isSensitiveContent(text: String?): Boolean =
        text != null && text.startsWith(SENSITIVE_PREFIX)

    /**
     * Wrap a note-password-encrypted Base64 ciphertext in the v1 sensitive envelope.
     */
    fun wrapSensitive(innerCipher: String): String = SENSITIVE_PREFIX + innerCipher

    /**
     * Extract the Base64 inner ciphertext from a well-formed sensitive envelope,
     * throwing [IllegalArgumentException] if malformed.
     */
    fun unwrapSensitive(wrapped: String): String =
        unwrapSensitiveOrNull(wrapped)
            ?: throw IllegalArgumentException("Invalid sensitive note envelope")

    /**
     * Null-returning variant of [unwrapSensitive] matching JS `unwrapSensitive()`.
     */
    fun unwrapSensitiveOrNull(wrapped: String?): String? {
        if (wrapped == null || !isSensitiveContent(wrapped)) return null
        val b64 = wrapped.substring(SENSITIVE_PREFIX.length).trim()
        return if (WHOLE_RE.matches(b64)) b64 else null
    }

    /**
     * Locate a sensitive-note Base64 payload anywhere inside [fileContent], supporting both
     * raw `.sensitive` exports and legacy `.html`-wrapped sensitive exports.
     */
    fun findSensitivePayload(fileContent: String?): String? {
        if (fileContent.isNullOrEmpty()) return null
        return FIND_RE.find(fileContent)?.groupValues?.get(1)
    }

    /**
     * Derive the note's base name from a `.sensitive` or legacy `.html` export filename.
     */
    fun sensitiveBaseName(fileName: String?): String {
        val name = fileName ?: ""
        return when {
            SENSITIVE_EXT_RE.containsMatchIn(name) ->
                name.replace(SENSITIVE_EXT_RE, "").ifEmpty { "note" }
            HTML_EXT_RE.containsMatchIn(name) ->
                name.replace(HTML_EXT_RE, "").ifEmpty { "note" }
            else -> name.ifEmpty { "note" }
        }
    }

    /**
     * Validate a per-note sensitive password (>= 8 characters).
     * Returns `null` if valid, or the error message matching `main.js`.
     */
    fun validateNotePassword(pwd: String): String? =
        if (pwd.length < MIN_NOTE_PASSWORD_LENGTH) {
            "The password must be at least 8 characters long."
        } else {
            null
        }
}
