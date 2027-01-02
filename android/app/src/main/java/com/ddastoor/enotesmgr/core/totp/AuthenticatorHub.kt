package com.ddastoor.enotesmgr.core.totp

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import java.util.Locale

/**
 * Snapshot of the currently active note open in RAM.
 *
 * Security invariant: `isUnlocked` MUST be true AND `html` MUST NOT be a locked sensitive
 * envelope (`SensitiveNote.isSensitiveContent(html)`) before any TOTP URI or login field
 * is extracted.
 */
data class ActiveUnlockedNoteSnapshot(
    val noteId: String,
    val noteName: String,
    val html: String,
    val isSensitive: Boolean = false,
    val isUnlocked: Boolean = true,
)

/**
 * Single deduplicated 2FA TOTP entry surfaced in the 2FA Authenticator Hub (#10).
 */
data class AuthenticatorEntry(
    val id: String,
    val noteId: String,
    val noteName: String,
    val issuer: String,
    val account: String,
    val label: String,
    val uri: String,
    val secret: String,
    val algorithm: String,
    val digits: Int,
    val period: Int,
    val isFromSensitive: Boolean,
)

/**
 * Computed live RFC 6238 code and countdown metrics for a single [AuthenticatorEntry].
 */
data class LiveTotpCode(
    val code: String,
    val formattedCode: String,
    val remainingSeconds: Int,
    val period: Int,
    val progress: Float,
)

/**
 * Pure 2FA Authenticator Hub aggregator (#10) with 1:1 Web parity.
 *
 * Security invariants:
 * - Strictly skips locked Sensitive Notes (`Sensitive == "yes"` or `SensitiveNote.isSensitiveContent`).
 * - Includes an open [ActiveUnlockedNoteSnapshot] ONLY when `isUnlocked == true` and plaintext
 *   does not contain a locked sensitive envelope.
 * - Never persists TOTP secrets or generated codes to disk.
 */
object AuthenticatorHub {
    private val OTPAUTH_URI_RE =
        Regex("(?<![A-Za-z0-9])otpauth://totp/[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)

    /**
     * Collect and deduplicate all TOTP authenticator entries across normal decrypted notes plus
     * an optional currently unlocked active note (which may be a Sensitive Note unlocked in RAM).
     */
    fun collectAuthenticatorEntries(
        entries: List<DriveFileEntry>,
        decryptedNormalNotes: Map<String, String>,
        activeUnlockedNote: ActiveUnlockedNoteSnapshot? = null,
    ): List<AuthenticatorEntry> {
        val collected = ArrayList<AuthenticatorEntry>()
        val seenKeys = HashSet<String>()

        val validActive = activeUnlockedNote?.takeIf { snap ->
            snap.noteId.isNotBlank() &&
                snap.isUnlocked &&
                snap.html.isNotBlank() &&
                !SensitiveNote.isSensitiveContent(snap.html)
        }
        val activeId = validActive?.noteId
        val entryById = entries.associateBy { it.id }

        for (entry in entries) {
            val noteId = entry.id
            if (noteId.isBlank()) continue
            val isSensitiveMeta = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
            val fileType = entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).orEmpty()

            if (validActive != null && noteId == activeId) {
                extractInto(
                    noteId = noteId,
                    noteName = validActive.noteName.ifBlank { entry.name.ifBlank { "Untitled" } },
                    html = validActive.html,
                    isFromSensitive = validActive.isSensitive || isSensitiveMeta,
                    seenKeys = seenKeys,
                    out = collected,
                )
                continue
            }

            // Strictly skip locked Sensitive Notes and binary uploads.
            if (isSensitiveMeta) continue
            if (fileType.isNotEmpty() && fileType != "richtext") continue

            val normalHtml = decryptedNormalNotes[noteId] ?: continue
            if (normalHtml.isBlank()) continue
            if (SensitiveNote.isSensitiveContent(normalHtml)) continue
            if (NoteExport.inferNoteType(normalHtml) != "richtext") continue

            extractInto(
                noteId = noteId,
                noteName = entry.name.ifBlank { "Untitled" },
                html = normalHtml,
                isFromSensitive = false,
                seenKeys = seenKeys,
                out = collected,
            )
        }

        // If the unlocked active note was not present in `entries` (e.g. direct test snapshot), include it.
        if (validActive != null && validActive.noteId !in entryById) {
            extractInto(
                noteId = validActive.noteId,
                noteName = validActive.noteName.ifBlank { "Untitled" },
                html = validActive.html,
                isFromSensitive = validActive.isSensitive,
                seenKeys = seenKeys,
                out = collected,
            )
        }

        collected.sortWith(
            compareBy<AuthenticatorEntry, String>(String.CASE_INSENSITIVE_ORDER) {
                it.issuer.ifBlank { it.label.ifBlank { it.noteName } }
            }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.account }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.noteName }
                .thenBy { it.id },
        )
        return collected
    }

    /**
     * Extract all valid TOTP entries from a single decrypted note HTML / text body.
     * Strictly returns empty for locked sensitive envelopes or binary `data:` payloads.
     */
    fun extractEntriesFromHtml(
        noteId: String,
        noteName: String,
        html: String,
        isFromSensitive: Boolean = false,
    ): List<AuthenticatorEntry> {
        if (html.isBlank() || SensitiveNote.isSensitiveContent(html)) return emptyList()
        if (NoteExport.inferNoteType(html) != "richtext") return emptyList()
        val out = ArrayList<AuthenticatorEntry>()
        val seen = HashSet<String>()
        extractInto(
            noteId = noteId,
            noteName = noteName.ifBlank { "Untitled" },
            html = html,
            isFromSensitive = isFromSensitive,
            seenKeys = seen,
            out = out,
        )
        return out
    }

    /**
     * Instant case-insensitive search across issuer, account, display label, and source note name.
     */
    fun filterEntries(
        items: List<AuthenticatorEntry>,
        query: String,
    ): List<AuthenticatorEntry> {
        val trimmed = query.trim().lowercase(Locale.ROOT)
        if (trimmed.isEmpty()) return items
        val terms = trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (terms.isEmpty()) return items
        return items.filter { item ->
            val haystack = buildString {
                append(item.issuer.lowercase(Locale.ROOT)).append(' ')
                append(item.account.lowercase(Locale.ROOT)).append(' ')
                append(item.label.lowercase(Locale.ROOT)).append(' ')
                append(item.noteName.lowercase(Locale.ROOT))
            }
            terms.all { term -> haystack.contains(term) }
        }
    }

    /**
     * Compute the live RFC 6238 code and remaining countdown for [entry] at [nowMs].
     */
    fun computeLiveCode(
        entry: AuthenticatorEntry,
        nowMs: Long = System.currentTimeMillis(),
    ): LiveTotpCode {
        val safePeriod = entry.period.coerceIn(15, 120)
        val safeDigits = entry.digits.coerceIn(6, 8)
        val spec = TotpSpec(
            label = entry.account,
            issuer = entry.issuer,
            secret = entry.secret,
            digits = safeDigits,
            period = safePeriod,
            algorithm = entry.algorithm.ifBlank { SmartNoteParser.DEFAULT_TOTP_ALGORITHM },
            raw = entry.uri,
        )
        val code = if (spec.algorithm.equals("SHA1", ignoreCase = true)) {
            TotpEngine.computeTotp(
                secret = spec.secret,
                timeMs = nowMs,
                period = safePeriod,
                digits = safeDigits,
            )
        } else {
            SmartNoteParser.computeTotpCode(spec = spec, timeMs = nowMs)
        }
        val remaining = SmartNoteParser.remainingTotpSeconds(period = safePeriod, timeMs = nowMs)
        val progress = (remaining.toFloat() / safePeriod.toFloat()).coerceIn(0f, 1f)
        return LiveTotpCode(
            code = code,
            formattedCode = formatOtpForDisplay(code),
            remainingSeconds = remaining,
            period = safePeriod,
            progress = progress,
        )
    }

    /**
     * Format a 6- or 8-digit OTP code with a centered space (`"123 456"`, `"1234 5678"`).
     */
    fun formatOtpForDisplay(code: String): String = when (code.length) {
        6 -> "${code.substring(0, 3)} ${code.substring(3)}"
        8 -> "${code.substring(0, 4)} ${code.substring(4)}"
        else -> code
    }

    private fun extractInto(
        noteId: String,
        noteName: String,
        html: String,
        isFromSensitive: Boolean,
        seenKeys: MutableSet<String>,
        out: MutableList<AuthenticatorEntry>,
    ) {
        val lines = LineDiff.htmlToDiffLines(html)
        for (line in lines) {
            if (line.isBlank()) continue
            val uriMatches = OTPAUTH_URI_RE.findAll(line).toList()
            if (uriMatches.isNotEmpty()) {
                for (match in uriMatches) {
                    val rawUri = trimTrailingUriPunctuation(match.value)
                    val spec = SmartNoteParser.parseOtpAuthUri(rawUri) ?: continue
                    addSpecIfUnique(
                        noteId = noteId,
                        noteName = noteName,
                        spec = spec,
                        uri = rawUri,
                        isFromSensitive = isFromSensitive,
                        seenKeys = seenKeys,
                        out = out,
                    )
                }
            } else {
                val spec = SmartNoteParser.parseTotpLine(line) ?: continue
                val builtUri = runCatching {
                    TotpEngine.buildOtpAuthUri(
                        email = spec.label.ifBlank { noteName },
                        secret = spec.secret,
                        issuer = spec.issuer.ifBlank { noteName },
                        period = spec.period,
                        digits = spec.digits,
                    )
                }.getOrDefault("")
                addSpecIfUnique(
                    noteId = noteId,
                    noteName = noteName,
                    spec = spec,
                    uri = builtUri,
                    isFromSensitive = isFromSensitive,
                    seenKeys = seenKeys,
                    out = out,
                )
            }
        }
    }

    private fun addSpecIfUnique(
        noteId: String,
        noteName: String,
        spec: TotpSpec,
        uri: String,
        isFromSensitive: Boolean,
        seenKeys: MutableSet<String>,
        out: MutableList<AuthenticatorEntry>,
    ) {
        val cleanSecret = spec.secret.trim().uppercase(Locale.ROOT)
        if (cleanSecret.isEmpty()) return
        val issuer = spec.issuer.trim()
        val account = spec.label.trim()
        val dedupKey = "$noteId\u0000$cleanSecret\u0000${issuer.lowercase(Locale.ROOT)}\u0000${account.lowercase(Locale.ROOT)}"
        if (!seenKeys.add(dedupKey)) return

        val displayLabel = when {
            issuer.isNotEmpty() && account.isNotEmpty() && !account.equals(issuer, ignoreCase = true) ->
                "$issuer ($account)"
            issuer.isNotEmpty() -> issuer
            account.isNotEmpty() -> account
            else -> noteName
        }

        val deterministicId = "$noteId::$cleanSecret::${issuer.lowercase(Locale.ROOT)}::${account.lowercase(Locale.ROOT)}"
        out.add(
            AuthenticatorEntry(
                id = deterministicId,
                noteId = noteId,
                noteName = noteName,
                issuer = issuer,
                account = account,
                label = displayLabel,
                uri = uri,
                secret = cleanSecret,
                algorithm = spec.algorithm.ifBlank { SmartNoteParser.DEFAULT_TOTP_ALGORITHM },
                digits = spec.digits,
                period = spec.period,
                isFromSensitive = isFromSensitive,
            ),
        )
    }

    private fun trimTrailingUriPunctuation(raw: String): String {
        var s = raw
        while (s.isNotEmpty()) {
            val last = s[s.lastIndex]
            if (last == '.' || last == ',' || last == ';' || last == ':' || last == '!' || last == '?') {
                s = s.substring(0, s.length - 1)
                continue
            }
            if (last == ')' && s.count { it == ')' } > s.count { it == '(' }) {
                s = s.substring(0, s.length - 1)
                continue
            }
            if (last == ']' && s.count { it == ']' } > s.count { it == '[' }) {
                s = s.substring(0, s.length - 1)
                continue
            }
            if (last == '}' && s.count { it == '}' } > s.count { it == '{' }) {
                s = s.substring(0, s.length - 1)
                continue
            }
            break
        }
        return s
    }
}
