package com.ddastoor.enotesmgr.core.crypto

import java.security.SecureRandom
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Arrays
import java.util.UUID

/**
 * Master password validation and recovery code generation helpers matching
 * `www/js/pages/setup.js`, `www/js/pages/masterPassword.js`, and `www/js/recovery.js`.
 */
object PasswordRules {
    const val MIN_MASTER_PASSWORD_LENGTH: Int = 8
    const val RECOVERY_CODE_LENGTH: Int = 16
    const val DEFAULT_RECOVERY_CODE_COUNT: Int = 10

    private val DIGIT_RE = Regex("\\d")
    private val RECOVERY_CODE_RE = Regex("^\\d{16}$")
    private val UNSAFE_USER_RE = Regex("[^A-Za-z0-9._-]")
    private val DATE_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd")

    /**
     * Validate a master password according to `setup.js`:
     * - at least 8 characters
     * - at least 1 ASCII digit
     * - NOT exactly 16 digits (reserved for recovery codes)
     *
     * Returns `null` if valid, or the exact user-facing error message if invalid.
     */
    fun validateMasterPassword(pwd: String): String? {
        if (pwd.length < MIN_MASTER_PASSWORD_LENGTH) {
            return "Master password must be at least 8 characters long."
        }
        if (!DIGIT_RE.containsMatchIn(pwd)) {
            return "Master password must contain at least 1 digit."
        }
        if (RECOVERY_CODE_RE.matches(pwd)) {
            return "Master password can't be exactly 16 digits (that format is reserved for recovery codes)."
        }
        return null
    }

    /**
     * True iff [input] matches the 16-digit recovery code format (`^\d{16}$`).
     */
    fun isRecoveryCodeFormat(input: String): Boolean = RECOVERY_CODE_RE.matches(input)

    /**
     * Generate [count] unique 16-digit recovery codes using [SecureRandom] with
     * strict rejection sampling (`byte < 250`) so every digit `0..9` is exactly uniform.
     */
    fun generateRecoveryCodes(
        count: Int = DEFAULT_RECOVERY_CODE_COUNT,
        random: SecureRandom = SecureRandom(),
    ): List<String> {
        require(count > 0) { "count must be positive" }
        val codes = LinkedHashSet<String>(count)
        while (codes.size < count) {
            codes.add(randomRecoveryCode(random))
        }
        return codes.toList()
    }

    /**
     * Generate a random, meaningless recovery filename (`"recovery-<uuid>"`)
     * that reveals nothing about the recovery code.
     */
    fun randomRecoveryFileName(): String = "recovery-${UUID.randomUUID()}"

    /**
     * Filename of a downloaded recovery codes text file, matching `recovery.js`:
     * `EnotesMgrRecoveryCodes__<user>__YYYY-MM-DD.txt`.
     */
    fun recoveryCodesFilename(
        username: String? = null,
        date: LocalDate = LocalDate.now(),
    ): String {
        val rawUser = if (username.isNullOrBlank()) "user" else username
        val safeUser = UNSAFE_USER_RE.replace(rawUser, "_")
        return "EnotesMgrRecoveryCodes__${safeUser}__${date.format(DATE_FMT)}.txt"
    }

    private fun randomRecoveryCode(random: SecureRandom): String {
        val sb = StringBuilder(RECOVERY_CODE_LENGTH)
        val buf = ByteArray(32)
        try {
            while (sb.length < RECOVERY_CODE_LENGTH) {
                random.nextBytes(buf)
                for (rawByte in buf) {
                    val b = rawByte.toInt() and 0xFF
                    if (b < 250 && sb.length < RECOVERY_CODE_LENGTH) {
                        sb.append('0' + (b % 10))
                    }
                }
            }
            return sb.toString()
        } finally {
            Arrays.fill(buf, 0.toByte())
        }
    }
}
