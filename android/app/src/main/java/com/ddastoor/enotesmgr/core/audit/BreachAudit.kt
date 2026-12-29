package com.ddastoor.enotesmgr.core.audit

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.pwgen.PasswordGenerator
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlin.math.ln
import kotlin.math.roundToInt

data class AuditNoteInput(
    val id: String,
    val name: String,
    val text: String,
)

data class CandidatePassword(
    val noteId: String,
    val noteName: String,
    val label: String,
    val value: String,
    val isPin: Boolean,
)

data class PasswordWeaknessScore(
    val weak: Boolean,
    val reasons: List<String>,
    val entropyBits: Int,
    val strengthLabel: String,
)

data class WeakPasswordFinding(
    val noteId: String,
    val noteName: String,
    val label: String,
    val isPin: Boolean,
    val reasons: List<String>,
    val entropyBits: Int,
    val strengthLabel: String,
)

data class ReusedPasswordEntry(
    val noteId: String,
    val noteName: String,
    val label: String,
)

data class ReusedPasswordGroup(
    val hash: String,
    val count: Int,
    val entries: List<ReusedPasswordEntry>,
)

data class LocalPasswordAuditReport(
    val totalChecked: Int,
    val weak: List<WeakPasswordFinding>,
    val reusedGroups: List<ReusedPasswordGroup>,
    val candidates: List<CandidatePassword>,
)

data class BreachedPasswordFinding(
    val noteId: String,
    val noteName: String,
    val label: String,
    val count: Int,
)

data class HibpProgress(
    val completed: Int,
    val total: Int,
    val prefix: String,
)

data class HibpBreachReport(
    val breached: List<BreachedPasswordFinding>,
    val prefixesQueried: Int,
    val checkedCount: Int,
)

data class HibpHttpResponse(
    val statusCode: Int,
    val body: String,
) {
    val isSuccessful: Boolean
        get() = statusCode in 200..299
}

/**
 * Injectable HTTP transport for deterministic k-anonymity HIBP testing.
 */
fun interface HibpRangeFetcher {
    suspend fun fetchRange(url: String, headers: Map<String, String>): HibpHttpResponse
}

/**
 * Default OkHttp transport enforcing strict timeouts and `Add-Padding: true`.
 */
class OkHttpHibpRangeFetcher(
    private val client: OkHttpClient = defaultClient(),
) : HibpRangeFetcher {
    override suspend fun fetchRange(url: String, headers: Map<String, String>): HibpHttpResponse =
        withContext(Dispatchers.IO) {
            val builder = Request.Builder().url(url).get()
            for ((k, v) in headers) {
                builder.header(k, v)
            }
            builder.header("User-Agent", "eNotesMgr-Android")
            client.newCall(builder.build()).execute().use { resp ->
                HibpHttpResponse(
                    statusCode = resp.code,
                    body = resp.body?.string().orEmpty(),
                )
            }
        }

    companion object {
        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}

/**
 * Local password strength/reuse auditor and privacy-preserving Have I Been Pwned
 * k-anonymity checker matching `www/js/lib/breachAudit.js`.
 */
object BreachAudit {
    const val HIBP_RANGE_BASE_URL: String = "https://api.pwnedpasswords.com/range/"

    private val SECRET_LABEL_RE =
        Regex("\\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|api\\s*key|token)\\b", RegexOption.IGNORE_CASE)
    private val EXCLUDED_LABEL_RE =
        Regex("\\b(?:totp|2fa|otp|authenticator|recovery|backup|hint|question|policy|expiry|expires|expiration|manager|reset|url|website|link)\\b", RegexOption.IGNORE_CASE)
    private val PIN_LABEL_RE = Regex("\\bpin\\b", RegexOption.IGNORE_CASE)
    private val PASSCODE_LABEL_RE = Regex("\\bpasscode\\b", RegexOption.IGNORE_CASE)
    private val URL_VALUE_RE = Regex("^(?:https?|ftp|mailto|tel|upi|otpauth)://", RegexOption.IGNORE_CASE)
    private val SCHEME_VALUE_RE = Regex("^(?:mailto|tel|upi):", RegexOption.IGNORE_CASE)
    private val BULLET_MASK_RE = Regex("^[•●▪◦·]+$")
    private val INLINE_MASK_RE = Regex("\\|\\|([^\\r\\n|]{2,}?)\\|\\|")
    private val HIBP_PREFIX_RE = Regex("^[0-9A-F]{5}$")
    private val HIBP_SUFFIX_RE = Regex("^[0-9A-F]{35}$")
    private val KV_LINE_RE = Regex("^([^:=\\n]{1,48}?)\\s*([:=])\\s*(.+)$")
    private val TIME_KEY_RE = Regex("^\\d{1,2}$")
    private val TIME_VAL_RE = Regex("^\\d{2}")
    private val ALL_SAME_CHAR_RE = Regex("^(.)\\1+$")
    private val FOUR_REPEATED_CHAR_RE = Regex("(.)\\1{3,}")
    private val SHORT_CYCLE_RE = Regex("^(.{1,3})\\1{2,}$")
    private val LN2 = ln(2.0)

    private val HEX_LOWER = "0123456789abcdef".toCharArray()
    private val HEX_UPPER = "0123456789ABCDEF".toCharArray()

    private val COMMON_WEAK_TOKENS: List<String> = listOf(
        "password", "passw0rd", "p@ssword", "p@ssw0rd",
        "123456", "1234567", "12345678", "123456789", "12345",
        "qwerty", "qwertyuiop", "asdfgh", "zxcvbn",
        "admin", "letmein", "welcome", "changeme", "iloveyou",
        "monkey", "dragon", "football", "baseball", "abc123",
        "111111", "000000", "654321", "default", "secret",
        "guest", "test123", "master", "trustno1",
    )

    private val COMMON_WEAK_PINS: Set<String> = setOf(
        "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
        "1234", "4321", "1212", "1122", "1313", "1004", "1010", "2000", "2001", "2580",
        "0852", "6969", "000000", "111111", "123456", "654321", "123123", "112233",
    )

    private val SEQUENCES: List<String> = listOf(
        "01234567890",
        "09876543210",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiop",
        "poiuytrewq",
        "asdfghjkl",
        "lkjhgfdsa",
        "zxcvbnm",
        "mnbvcxz",
    )

    /**
     * Extract candidate passwords, PINs, API keys, tokens, and inline `||secret||` values
     * from note HTML or plain text. Skips locked sensitive envelopes, `data:` uploads,
     * archived `Previous password*` lines, URLs, and bullet-mask placeholders.
     */
    fun extractCandidatePasswords(
        noteId: String,
        noteName: String,
        text: String?,
    ): List<CandidatePassword> {
        if (text.isNullOrEmpty()) return emptyList()
        if (SensitiveNote.isSensitiveContent(text)) return emptyList()
        if (text.trimStart().startsWith("data:")) return emptyList()

        val lines = LineDiff.htmlToDiffLines(text)
        val results = ArrayList<CandidatePassword>()

        for (line in lines) {
            if (line.isEmpty()) continue
            var consumedMaskValue: String? = null

            val kv = splitKeyValue(line)
            if (kv != null) {
                val cleanLabel = kv.first.replace(Regex("^[-*•]\\s+"), "")
                if (SmartNoteParser.isPreviousPasswordLabel(kv.first) ||
                    SmartNoteParser.isPreviousPasswordLabel(cleanLabel)
                ) {
                    continue
                }
            }

            if (kv != null && SECRET_LABEL_RE.containsMatchIn(kv.first) && !EXCLUDED_LABEL_RE.containsMatchIn(kv.first)) {
                var valStr = kv.second
                if (valStr.startsWith("||") && valStr.endsWith("||") && valStr.length > 4) {
                    valStr = valStr.substring(2, valStr.length - 2).trim()
                    consumedMaskValue = valStr
                }
                if (!isIgnoredCandidateValue(valStr)) {
                    results.add(
                        CandidatePassword(
                            noteId = noteId,
                            noteName = noteName,
                            label = kv.first,
                            value = valStr,
                            isPin = isPinLabel(kv.first, valStr),
                        ),
                    )
                }
            }

            for (m in INLINE_MASK_RE.findAll(line)) {
                val valStr = m.groupValues[1].trim()
                if (consumedMaskValue != null && valStr == consumedMaskValue) {
                    consumedMaskValue = null
                    continue
                }
                if (isIgnoredCandidateValue(valStr)) continue
                val inlineLabel = kv?.first?.takeIf { it.isNotEmpty() } ?: "Masked Secret"
                results.add(
                    CandidatePassword(
                        noteId = noteId,
                        noteName = noteName,
                        label = inlineLabel,
                        value = valStr,
                        isPin = kv != null && isPinLabel(kv.first, valStr),
                    ),
                )
            }
        }
        return results
    }

    /**
     * Estimate password entropy in bits from character pool size and length (penalizing repeats).
     */
    fun estimateEntropyBits(pw: String?): Int {
        if (pw.isNullOrEmpty()) return 0
        var pool = 0
        if (pw.any { it in 'a'..'z' }) pool += 26
        if (pw.any { it in 'A'..'Z' }) pool += 26
        if (pw.any { it in '0'..'9' }) pool += 10
        if (pw.any { !it.isLetterOrDigit() }) pool += 33
        if (pool == 0) pool = 26
        val uniqueRatio = pw.toSet().size.toDouble() / pw.length.toDouble()
        val effectiveLen = pw.length * (0.4 + 0.6 * uniqueRatio)
        return (effectiveLen * (ln(pool.toDouble()) / LN2)).roundToInt().coerceAtLeast(0)
    }

    /**
     * Score a password or PIN for weaknesses matching `www/js/lib/breachAudit.js#scorePasswordWeakness`.
     */
    fun scorePasswordWeakness(pw: String?, isPin: Boolean = false): PasswordWeaknessScore {
        val s = pw ?: ""
        val reasons = ArrayList<String>()
        if (s.isEmpty()) {
            return PasswordWeaknessScore(
                weak = true,
                reasons = listOf("Password is empty"),
                entropyBits = 0,
                strengthLabel = PasswordGenerator.strengthLabel(0),
            )
        }

        val lower = s.lowercase()
        val entropy = estimateEntropyBits(s)

        if (isPin) {
            if (s.length < 6) {
                reasons.add("PIN is shorter than 6 characters")
            }
            if (ALL_SAME_CHAR_RE.matches(s) || FOUR_REPEATED_CHAR_RE.containsMatchIn(s)) {
                reasons.add("Contains repeated characters")
            }
            if (lower in COMMON_WEAK_PINS) {
                reasons.add("Matches a common weak PIN")
            } else if (hasSequentialRun(lower, 4)) {
                reasons.add("Contains a predictable sequence")
            }
            return PasswordWeaknessScore(
                weak = reasons.isNotEmpty(),
                reasons = reasons,
                entropyBits = entropy,
                strengthLabel = if (reasons.isNotEmpty()) "Weak" else PasswordGenerator.strengthLabel(entropy),
            )
        }

        if (s.length < 12) {
            reasons.add("Shorter than 12 characters")
        }

        var classes = 0
        if (s.any { it in 'a'..'z' }) classes++
        if (s.any { it in 'A'..'Z' }) classes++
        if (s.any { it in '0'..'9' }) classes++
        if (s.any { it !in 'a'..'z' && it !in 'A'..'Z' && it !in '0'..'9' }) classes++

        if (classes <= 1 || (s.length < 16 && classes < 3)) {
            reasons.add("Low character variety")
        }

        if (ALL_SAME_CHAR_RE.matches(s) ||
            FOUR_REPEATED_CHAR_RE.containsMatchIn(s) ||
            SHORT_CYCLE_RE.matches(lower)
        ) {
            reasons.add("Contains repeated characters")
        }

        val matchedCommon = COMMON_WEAK_TOKENS.any { lower.contains(it) }
        if (matchedCommon) {
            reasons.add("Contains a common weak pattern")
        } else if (hasSequentialRun(lower, 5)) {
            reasons.add("Contains a predictable sequence")
        }

        val effectiveLabel = if (reasons.isNotEmpty() && entropy >= 60) {
            "Fair"
        } else {
            PasswordGenerator.strengthLabel(entropy)
        }

        return PasswordWeaknessScore(
            weak = reasons.isNotEmpty(),
            reasons = reasons,
            entropyBits = entropy,
            strengthLabel = effectiveLabel,
        )
    }

    /**
     * Compute uppercase 40-character SHA-1 hex digest locally in RAM.
     */
    fun sha1HexUpper(str: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest(str.toByteArray(StandardCharsets.UTF_8))
        return bytesToHex(digest, upper = true)
    }

    /**
     * Compute lowercase 64-character SHA-256 hex digest locally in RAM.
     */
    fun sha256Hex(str: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(str.toByteArray(StandardCharsets.UTF_8))
        return bytesToHex(digest, upper = false)
    }

    /**
     * Run a 100% offline local password strength and reuse audit over decrypted entries.
     * Groups reused secrets strictly by SHA-256 hash so plaintext values never become map keys.
     */
    fun runLocalPasswordAudit(entries: List<AuditNoteInput>): LocalPasswordAuditReport {
        val candidates = ArrayList<CandidatePassword>()
        val weak = ArrayList<WeakPasswordFinding>()
        val byHash = LinkedHashMap<String, MutableList<ReusedPasswordEntry>>()

        for (entry in entries) {
            val extracted = extractCandidatePasswords(entry.id, entry.name, entry.text)
            for (cand in extracted) {
                candidates.add(cand)
                val score = scorePasswordWeakness(cand.value, isPin = cand.isPin)
                if (score.weak) {
                    weak.add(
                        WeakPasswordFinding(
                            noteId = cand.noteId,
                            noteName = cand.noteName,
                            label = cand.label,
                            isPin = cand.isPin,
                            reasons = score.reasons,
                            entropyBits = score.entropyBits,
                            strengthLabel = score.strengthLabel,
                        ),
                    )
                }
                val hash = sha256Hex(cand.value)
                byHash.getOrPut(hash) { ArrayList() }.add(
                    ReusedPasswordEntry(
                        noteId = cand.noteId,
                        noteName = cand.noteName,
                        label = cand.label,
                    ),
                )
            }
        }

        val reusedGroups = byHash.entries
            .filter { it.value.size >= 2 }
            .map { (hash, list) -> ReusedPasswordGroup(hash = hash, count = list.size, entries = list) }
            .sortedByDescending { it.count }

        return LocalPasswordAuditReport(
            totalChecked = candidates.size,
            weak = weak,
            reusedGroups = reusedGroups,
            candidates = candidates,
        )
    }

    /**
     * Parse an HIBP `/range/{prefix}` response body (`SUFFIX:COUNT` lines) into a map of
     * uppercase 35-char SHA-1 suffixes to positive breach counts.
     * Strictly ignores zero-count padded lines returned by `Add-Padding: true`.
     */
    fun parseHibpRangeResponse(bodyText: String?): Map<String, Int> {
        if (bodyText.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, Int>()
        for (rawLine in bodyText.split(Regex("\\r?\\n"))) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val sep = line.indexOf(':')
            if (sep <= 0) continue
            val suffix = line.substring(0, sep).trim().uppercase()
            if (!HIBP_SUFFIX_RE.matches(suffix)) continue
            val count = line.substring(sep + 1).trim().toIntOrNull() ?: continue
            if (count <= 0) continue
            out[suffix] = count
        }
        return out
    }

    /**
     * Check candidate passwords against Have I Been Pwned using strict k-anonymity:
     * - Computes SHA-1 locally in RAM
     * - Deduplicates unique 5-char uppercase hex prefixes
     * - Sends ONLY `GET https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`
     * - Matches exact 35-char suffixes locally in RAM (plaintext & full SHA-1 never leave device)
     */
    suspend fun runHibpBreachCheck(
        candidates: List<CandidatePassword>,
        fetcher: HibpRangeFetcher = OkHttpHibpRangeFetcher(),
        onProgress: ((HibpProgress) -> Unit)? = null,
    ): HibpBreachReport {
        if (candidates.isEmpty()) {
            return HibpBreachReport(breached = emptyList(), prefixesQueried = 0, checkedCount = 0)
        }

        data class HashedEntry(
            val noteId: String,
            val noteName: String,
            val label: String,
            val prefix: String,
            val suffix: String,
        )

        val hashedEntries = ArrayList<HashedEntry>(candidates.size)
        val prefixSet = LinkedHashSet<String>()

        for (cand in candidates) {
            if (cand.value.isEmpty()) continue
            val sha1 = sha1HexUpper(cand.value)
            val prefix = sha1.substring(0, 5)
            val suffix = sha1.substring(5)
            require(HIBP_PREFIX_RE.matches(prefix)) { "Invalid k-anonymity prefix" }
            prefixSet.add(prefix)
            hashedEntries.add(
                HashedEntry(
                    noteId = cand.noteId,
                    noteName = cand.noteName,
                    label = cand.label,
                    prefix = prefix,
                    suffix = suffix,
                ),
            )
        }

        if (hashedEntries.isEmpty()) {
            return HibpBreachReport(breached = emptyList(), prefixesQueried = 0, checkedCount = 0)
        }

        val uniquePrefixes = prefixSet.toList()
        val rangeByPrefix = HashMap<String, Map<String, Int>>(uniquePrefixes.size)
        val requestHeaders = mapOf("Add-Padding" to "true")

        for (i in uniquePrefixes.indices) {
            val prefix = uniquePrefixes[i]
            val url = "$HIBP_RANGE_BASE_URL$prefix"
            val response = fetcher.fetchRange(url, requestHeaders)
            if (!response.isSuccessful) {
                throw IllegalStateException("HIBP range request failed with status ${response.statusCode}")
            }
            rangeByPrefix[prefix] = parseHibpRangeResponse(response.body)
            onProgress?.invoke(HibpProgress(completed = i + 1, total = uniquePrefixes.size, prefix = prefix))
        }

        val breached = ArrayList<BreachedPasswordFinding>()
        for (entry in hashedEntries) {
            val count = rangeByPrefix[entry.prefix]?.get(entry.suffix) ?: 0
            if (count > 0) {
                breached.add(
                    BreachedPasswordFinding(
                        noteId = entry.noteId,
                        noteName = entry.noteName,
                        label = entry.label,
                        count = count,
                    ),
                )
            }
        }
        breached.sortByDescending { it.count }

        return HibpBreachReport(
            breached = breached,
            prefixesQueried = uniquePrefixes.size,
            checkedCount = hashedEntries.size,
        )
    }

    /**
     * Convenience helper to k-anonymity check a single password string, returning breach count (0 if clean).
     */
    suspend fun checkSinglePassword(
        password: String?,
        fetcher: HibpRangeFetcher = OkHttpHibpRangeFetcher(),
    ): Int {
        if (password.isNullOrEmpty()) return 0
        val report = runHibpBreachCheck(
            candidates = listOf(
                CandidatePassword(
                    noteId = "",
                    noteName = "",
                    label = "Password",
                    value = password,
                    isPin = false,
                ),
            ),
            fetcher = fetcher,
        )
        return report.breached.firstOrNull()?.count ?: 0
    }

    private fun isIgnoredCandidateValue(valStr: String): Boolean {
        val trimmed = valStr.trim()
        if (trimmed.length < 2) return true
        if (URL_VALUE_RE.containsMatchIn(trimmed) || SCHEME_VALUE_RE.containsMatchIn(trimmed)) return true
        if (BULLET_MASK_RE.matches(trimmed)) return true
        return false
    }

    private fun splitKeyValue(line: String): Pair<String, String>? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        if (URL_VALUE_RE.containsMatchIn(trimmed) || SCHEME_VALUE_RE.containsMatchIn(trimmed)) return null
        val m = KV_LINE_RE.matchEntire(trimmed) ?: return null
        val label = m.groupValues[1].trim()
        val sep = m.groupValues[2]
        val value = m.groupValues[3].trim()
        if (sep == ":" && value.startsWith("//")) return null
        if (sep == ":" && TIME_KEY_RE.matches(label) && TIME_VAL_RE.containsMatchIn(value)) return null
        if (label.isEmpty() || value.isEmpty()) return null
        return label to value
    }

    private fun isPinLabel(label: String, value: String): Boolean {
        if (PIN_LABEL_RE.containsMatchIn(label)) return true
        if (PASSCODE_LABEL_RE.containsMatchIn(label) && value.all { it in '0'..'9' }) return true
        return false
    }

    private fun hasSequentialRun(lower: String, minRunLen: Int): Boolean {
        if (lower.length < minRunLen) return false
        for (seq in SEQUENCES) {
            for (i in 0..(seq.length - minRunLen)) {
                if (lower.contains(seq.substring(i, i + minRunLen))) return true
            }
        }
        return false
    }

    private fun bytesToHex(bytes: ByteArray, upper: Boolean): String {
        val alphabet = if (upper) HEX_UPPER else HEX_LOWER
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = alphabet[v ushr 4]
            out[i * 2 + 1] = alphabet[v and 0x0F]
        }
        return String(out)
    }
}
