package com.ddastoor.enotesmgr.core.pwgen

import java.security.SecureRandom
import kotlin.math.ln
import kotlin.math.roundToInt

data class GeneratedPassword(
    val value: String,
    val entropyBits: Int,
)

/**
 * Cryptographically secure random password & passphrase generator matching `www/js/lib/pwgen.js`.
 */
object PasswordGenerator {
    const val CHARSET_UPPER: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    const val CHARSET_LOWER: String = "abcdefghijklmnopqrstuvwxyz"
    const val CHARSET_DIGITS: String = "0123456789"
    const val CHARSET_SYMBOLS: String = "!@#\$%^&*()-_=+[]{}|;:,.<>?"
    const val MIN_PW_LENGTH: Int = 8
    const val MAX_PW_LENGTH: Int = 64
    const val MIN_WORDS: Int = 3
    const val MAX_WORDS: Int = 8

    private val AMBIGUOUS_RE = Regex("[0Oo1lI|]")
    private val LN2 = ln(2.0)

    /**
     * Uniform random integer in `[0, max)` using [SecureRandom] with strict 32-bit
     * rejection sampling (zero modulo bias), matching `pwgen.js#randomInt`.
     */
    fun randomInt(
        max: Int,
        random: SecureRandom = SecureRandom(),
    ): Int {
        require(max > 0) { "max must be a positive integer" }
        if (max == 1) return 0

        val range = 0x1_0000_0000L
        val maxL = max.toLong()
        val limit = (range / maxL) * maxL
        val buf = ByteArray(4)
        var value: Long
        do {
            random.nextBytes(buf)
            value = ((buf[0].toLong() and 0xFFL) shl 24) or
                ((buf[1].toLong() and 0xFFL) shl 16) or
                ((buf[2].toLong() and 0xFFL) shl 8) or
                (buf[3].toLong() and 0xFFL)
        } while (value >= limit)
        return (value % maxL).toInt()
    }

    fun generateRandomPassword(
        length: Int = 20,
        upper: Boolean = true,
        lower: Boolean = true,
        digits: Boolean = true,
        symbols: Boolean = true,
        excludeAmbiguous: Boolean = false,
        random: SecureRandom = SecureRandom(),
    ): GeneratedPassword {
        val len = length.coerceIn(MIN_PW_LENGTH, MAX_PW_LENGTH)
        fun strip(s: String): String = if (excludeAmbiguous) AMBIGUOUS_RE.replace(s, "") else s

        val enabledSets = ArrayList<String>(4)
        if (upper) enabledSets.add(strip(CHARSET_UPPER))
        if (lower) enabledSets.add(strip(CHARSET_LOWER))
        if (digits) enabledSets.add(strip(CHARSET_DIGITS))
        if (symbols) enabledSets.add(strip(CHARSET_SYMBOLS))

        if (enabledSets.isEmpty()) {
            throw IllegalArgumentException("At least one character set must be selected.")
        }

        val pool = enabledSets.joinToString("")
        val chars = CharArray(len)
        var idx = 0

        // Guarantee at least one character from every selected charset.
        if (len >= enabledSets.size) {
            for (set in enabledSets) {
                chars[idx++] = set[randomInt(set.length, random)]
            }
        }
        while (idx < len) {
            chars[idx++] = pool[randomInt(pool.length, random)]
        }

        // Fisher-Yates shuffle using CSPRNG.
        for (i in chars.size - 1 downTo 1) {
            val j = randomInt(i + 1, random)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }

        val entropyBits = (len * log2(pool.length.toDouble())).roundToInt()
        return GeneratedPassword(value = String(chars), entropyBits = entropyBits)
    }

    fun generatePassphrase(
        words: Int = 5,
        separator: String = "-",
        capitalize: Boolean = false,
        includeNumber: Boolean = false,
        random: SecureRandom = SecureRandom(),
    ): GeneratedPassword {
        val count = words.coerceIn(MIN_WORDS, MAX_WORDS)
        val dict = Wordlist.WORDS
        val chosen = ArrayList<String>(count)

        repeat(count) {
            var word = dict[randomInt(dict.size, random)]
            if (capitalize && word.isNotEmpty()) {
                word = word[0].uppercaseChar() + word.substring(1)
            }
            chosen.add(word)
        }

        var extraBits = 0.0
        if (includeNumber) {
            val targetIdx = randomInt(count, random)
            val digit = randomInt(10, random)
            chosen[targetIdx] = "${chosen[targetIdx]}$digit"
            extraBits = log2(10.0 * count)
        }

        val entropyBits = (count * log2(dict.size.toDouble()) + extraBits).roundToInt()
        return GeneratedPassword(
            value = chosen.joinToString(separator),
            entropyBits = entropyBits,
        )
    }

    fun strengthLabel(entropyBits: Int): String = when {
        entropyBits < 45 -> "Weak"
        entropyBits < 60 -> "Fair"
        entropyBits < 80 -> "Strong"
        else -> "Very Strong"
    }

    private fun log2(x: Double): Double = ln(x) / LN2
}
