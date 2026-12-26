package com.ddastoor.enotesmgr.core.totp

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 6238 / RFC 4226 TOTP (HMAC-SHA1) and RFC 4648 Base32 helpers
 * matching `www/js/lib/totp.js` with zero external dependencies.
 */
object TotpEngine {
    const val DEFAULT_TOTP_PERIOD: Int = 30
    const val DEFAULT_TOTP_DIGITS: Int = 6
    const val DEFAULT_SECRET_BYTES: Int = 20

    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val BASE32_LOOKUP: IntArray = IntArray(128) { -1 }.apply {
        for (i in BASE32_ALPHABET.indices) {
            this[BASE32_ALPHABET[i].code] = i
        }
    }

    private val STRIP_WS_HYPHEN_RE = Regex("[\\s-]+")
    private val TRAILING_PAD_RE = Regex("=+$")
    private val WHITESPACE_RE = Regex("\\s+")
    private val HEX_UPPER = "0123456789ABCDEF".toCharArray()

    /**
     * Encode binary [bytes] to uppercase RFC 4648 Base32 without `=` padding.
     */
    fun base32Encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = StringBuilder((bytes.size * 8 + 4) / 5)
        var bits = 0
        var value = 0
        for (raw in bytes) {
            value = (value shl 8) or (raw.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                out.append(BASE32_ALPHABET[(value ushr (bits - 5)) and 31])
                bits -= 5
                value = value and ((1 shl bits) - 1)
            }
        }
        if (bits > 0) {
            out.append(BASE32_ALPHABET[(value shl (5 - bits)) and 31])
        }
        return out.toString()
    }

    /**
     * Decode an RFC 4648 Base32 string into raw bytes.
     * Strips whitespace and hyphens, normalizes to uppercase, tolerates trailing `=` padding,
     * and rejects empty input, invalid lengths, or invalid characters.
     */
    fun base32Decode(str: String): ByteArray {
        val cleaned = TRAILING_PAD_RE.replace(
            STRIP_WS_HYPHEN_RE.replace(str, "").uppercase(),
            "",
        )
        if (cleaned.isEmpty()) {
            throw IllegalArgumentException("Empty Base32 input")
        }
        val rem = cleaned.length % 8
        if (rem == 1 || rem == 3 || rem == 6) {
            throw IllegalArgumentException("Invalid Base32 input length")
        }
        val out = ByteArray((cleaned.length * 5) / 8)
        var outIdx = 0
        var bits = 0
        var value = 0
        for (ch in cleaned) {
            val code = ch.code
            val idx = if (code in BASE32_LOOKUP.indices) BASE32_LOOKUP[code] else -1
            if (idx < 0) {
                throw IllegalArgumentException("Invalid Base32 character: $ch")
            }
            value = (value shl 5) or idx
            bits += 5
            if (bits >= 8) {
                out[outIdx++] = ((value ushr (bits - 8)) and 0xFF).toByte()
                bits -= 8
                value = value and ((1 shl bits) - 1)
            }
        }
        if (outIdx == 0) {
            throw IllegalArgumentException("Invalid Base32 input length")
        }
        return if (outIdx == out.size) out else out.copyOf(outIdx)
    }

    /**
     * Generate a cryptographically random unpadded uppercase Base32 TOTP secret
     * (default 20 bytes = 160 bits = 32 Base32 characters).
     */
    fun generateTotpSecret(
        byteLen: Int = DEFAULT_SECRET_BYTES,
        random: SecureRandom = SecureRandom(),
    ): String {
        require(byteLen > 0) { "byteLen must be a positive integer" }
        val bytes = ByteArray(byteLen)
        return try {
            random.nextBytes(bytes)
            base32Encode(bytes)
        } finally {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    /**
     * Format a Base32 secret into readable uppercase 4-character groups separated by spaces.
     */
    fun formatSecretForDisplay(secret: String): String {
        val cleaned = TRAILING_PAD_RE.replace(
            STRIP_WS_HYPHEN_RE.replace(secret, "").uppercase(),
            "",
        )
        if (cleaned.isEmpty()) return ""
        return cleaned.chunked(4).joinToString(" ")
    }

    /**
     * Build a standard `otpauth://totp/...` Key URI suitable for authenticator apps and QR codes.
     */
    fun buildOtpAuthUri(
        email: String,
        secret: String,
        issuer: String = "eNotesMgr",
        period: Int = DEFAULT_TOTP_PERIOD,
        digits: Int = DEFAULT_TOTP_DIGITS,
    ): String {
        if (secret.isBlank()) {
            throw IllegalArgumentException("Missing TOTP secret")
        }
        assertTotpParams(period, digits)
        val cleanSecret = TRAILING_PAD_RE.replace(
            STRIP_WS_HYPHEN_RE.replace(secret, "").uppercase(),
            "",
        )
        val decoded = base32Decode(cleanSecret)
        Arrays.fill(decoded, 0.toByte())

        val account = email.trim()
        val iss = issuer.trim().ifEmpty { "eNotesMgr" }
        val label = if (account.isNotEmpty()) {
            "${encodeUriComponent(iss)}:${encodeUriComponent(account)}"
        } else {
            encodeUriComponent(iss)
        }

        val params = listOf(
            "secret=${encodeUriComponent(cleanSecret)}",
            "issuer=${encodeUriComponent(iss)}",
            "algorithm=SHA1",
            "digits=$digits",
            "period=$period",
        ).joinToString("&")

        return "otpauth://totp/$label?$params"
    }

    /**
     * Non-short-circuiting constant-time string equality check.
     */
    fun constantTimeEqual(a: String, b: String): Boolean {
        val lenA = a.length
        val lenB = b.length
        val maxLen = maxOf(lenA, lenB)
        var diff = lenA xor lenB
        for (i in 0 until maxLen) {
            val ca = if (i < lenA) a[i].code else 0
            val cb = if (i < lenB) b[i].code else 0
            diff = diff or (ca xor cb)
        }
        return diff == 0
    }

    /**
     * Compute the RFC 6238 / RFC 4226 HMAC-SHA1 TOTP code for [secret] at [timeMs].
     */
    fun computeTotp(
        secret: String,
        timeMs: Long = System.currentTimeMillis(),
        period: Int = DEFAULT_TOTP_PERIOD,
        digits: Int = DEFAULT_TOTP_DIGITS,
    ): String {
        assertTotpParams(period, digits)
        val keyBytes = base32Decode(secret)
        return try {
            computeTotpFromKey(keyBytes, timeMs, period, digits)
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
        }
    }

    /**
     * Verify a user-supplied TOTP [code] across offsets `[-window, +window]` using
     * [constantTimeEqual] without short-circuiting early.
     */
    fun verifyTotp(
        secret: String,
        code: String,
        timeMs: Long = System.currentTimeMillis(),
        window: Int = 1,
        period: Int = DEFAULT_TOTP_PERIOD,
        digits: Int = DEFAULT_TOTP_DIGITS,
    ): Boolean {
        assertTotpParams(period, digits)
        require(window >= 0) { "TOTP window must be a non-negative integer" }

        val normalized = WHITESPACE_RE.replace(code, "")
        if (normalized.length != digits || !normalized.all { it in '0'..'9' }) {
            return false
        }

        val keyBytes = base32Decode(secret)
        return try {
            val stepMs = period.toLong() * 1000L
            var matched = false
            for (offset in -window..window) {
                val candidateTimeMs = timeMs + offset.toLong() * stepMs
                if (candidateTimeMs < 0L) continue
                val expected = computeTotpFromKey(keyBytes, candidateTimeMs, period, digits)
                if (constantTimeEqual(expected, normalized)) {
                    matched = true
                }
            }
            matched
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
        }
    }

    private fun computeTotpFromKey(
        keyBytes: ByteArray,
        timeMs: Long,
        period: Int,
        digits: Int,
    ): String {
        if (timeMs < 0L) {
            throw IllegalArgumentException("Invalid timestamp for TOTP")
        }
        val step = timeMs / (period.toLong() * 1000L)
        val counter = ByteBuffer.allocate(8).putLong(step).array()

        val macInstance = Mac.getInstance("HmacSHA1")
        macInstance.init(SecretKeySpec(keyBytes, "HmacSHA1"))
        val mac = macInstance.doFinal(counter)
        try {
            val offset = mac[mac.size - 1].toInt() and 0x0F
            val binary = ((mac[offset].toInt() and 0x7F) shl 24) or
                ((mac[offset + 1].toInt() and 0xFF) shl 16) or
                ((mac[offset + 2].toInt() and 0xFF) shl 8) or
                (mac[offset + 3].toInt() and 0xFF)
            var mod = 1L
            repeat(digits) { mod *= 10L }
            val otp = (binary.toLong() and 0xFFFFFFFFL) % mod
            return otp.toString().padStart(digits, '0')
        } finally {
            Arrays.fill(mac, 0.toByte())
        }
    }

    private fun assertTotpParams(period: Int, digits: Int) {
        require(period > 0) { "TOTP period must be positive" }
        require(digits in 1..10) { "TOTP digits must be between 1 and 10" }
    }

    /**
     * Exact JS `encodeURIComponent` parity (unreserved: A-Z a-z 0-9 - _ . ! ~ * ' ( )).
     */
    private fun encodeUriComponent(s: String): String {
        val bytes = s.toByteArray(StandardCharsets.UTF_8)
        val sb = StringBuilder(bytes.size)
        for (raw in bytes) {
            val b = raw.toInt() and 0xFF
            val isUnreserved = (b in 'A'.code..'Z'.code) ||
                (b in 'a'.code..'z'.code) ||
                (b in '0'.code..'9'.code) ||
                b == '-'.code || b == '_'.code || b == '.'.code ||
                b == '!'.code || b == '~'.code || b == '*'.code ||
                b == '\''.code || b == '('.code || b == ')'.code
            if (isUnreserved) {
                sb.append(b.toChar())
            } else {
                sb.append('%')
                sb.append(HEX_UPPER[b ushr 4])
                sb.append(HEX_UPPER[b and 0x0F])
            }
        }
        return sb.toString()
    }
}
