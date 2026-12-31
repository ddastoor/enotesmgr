package com.ddastoor.enotesmgr.core.expiry

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit

/**
 * Urgency bucket for an expiry or renewal date.
 */
enum class ExpiryStatus(val wireName: String) {
    EXPIRED("expired"),
    URGENT_30_DAYS("soon"),
    UPCOMING_90_DAYS("upcoming"),
    OK("ok"),
}

/**
 * Origin of a tracked expiry entry.
 */
enum class ExpirySource {
    EXPLICIT,
    EXTRACTED,
}

data class ExtractedExpiry(
    val date: String,
    val label: String,
    val raw: String,
)

data class ExpiryClassification(
    val status: ExpiryStatus,
    val daysRemaining: Int,
)

data class VaultExpiryItem(
    val noteId: String,
    val noteName: String,
    val date: String,
    val label: String,
    val source: ExpirySource,
    val status: ExpiryStatus,
    val daysRemaining: Int,
)

data class VaultExpiryReport(
    val expiredCount: Int,
    val urgentCount: Int,
    val upcomingCount: Int,
    val okCount: Int,
    val items: List<VaultExpiryItem>,
) {
    val totalCount: Int
        get() = items.size
}

/**
 * Expiry & renewal tracker plus zero-secret RFC 5545 `.ics` calendar reminder builder
 * matching `www/js/lib/expiry.js`.
 */
object ExpiryRadar {
    const val DEFAULT_URGENT_DAYS: Int = 30
    const val DEFAULT_UPCOMING_DAYS: Int = 90
    private const val ICS_MAX_OCTETS: Int = 75

    private val ISO_DATE_RE = Regex("^(\\d{4})-(\\d{2})-(\\d{2})$")
    private val MONTH_YEAR_RE = Regex("^(\\d{1,2})/(\\d{2}|\\d{4})$")
    private val CONTROL_TITLE_RE = Regex("[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]")
    private val WS_COLLAPSE_RE = Regex("\\s+")
    private val TRAILING_DOT_RE = Regex("\\.$")

    private const val EXPIRY_KEYWORD =
        "(?:expir(?:es|y|ation)(?:\\s+(?:date|on))?|valid\\s+(?:until|thru|through)|good\\s+thru|renew(?:al(?:\\s+date)?|s(?:\\s+on)?)|exp\\.?)"

    private val EXPIRY_MATCH_RE = Regex(
        "(?:(?:^|[,;|(]\\s*)((?:[A-Za-z0-9][A-Za-z0-9/\\-]{0,16}\\s+){0,2}$EXPIRY_KEYWORD)|\\b($EXPIRY_KEYWORD))\\s*[:=]\\s*(?:\\|\\|\\s*)?(\\d{4}-\\d{2}-\\d{2}|\\d{1,2}/\\d{2}(?:\\d{2})?)(?:\\s*\\|\\|)?(?=$|[\\s,;.)\\]|])",
        RegexOption.IGNORE_CASE,
    )

    /**
     * Validate a strict `YYYY-MM-DD` ISO calendar date, rejecting impossible dates
     * such as `2026-02-29` or `2026-04-31`.
     */
    fun isValidIsoDate(str: String?): Boolean = parseIsoDate(str) != null

    /**
     * Normalize `YYYY-MM-DD`, `MM/YY` (2000 + YY), or `MM/YYYY` into a strict `YYYY-MM-DD` date.
     * Month-year tokens normalize to the last calendar day of that month (handling leap years).
     */
    fun normalizeDateToken(raw: String?): String? {
        if (raw == null) return null
        val trimmed = raw.trim()
        parseIsoDate(trimmed)?.let { return formatIsoDate(it) }

        val my = MONTH_YEAR_RE.matchEntire(trimmed) ?: return null
        val month = my.groupValues[1].toIntOrNull() ?: return null
        val yearStr = my.groupValues[2]
        val yearVal = yearStr.toIntOrNull() ?: return null
        val year = if (yearStr.length == 2) 2000 + yearVal else yearVal
        if (year !in 1..9999 || month !in 1..12) return null
        val lastDay = YearMonth.of(year, month).atEndOfMonth()
        return formatIsoDate(lastDay)
    }

    /**
     * Extract expiry and renewal dates from plain text or note HTML.
     * Strictly skips locked sensitive envelopes and `data:` binary payloads.
     * Deduplicates by `(date, label.lowercase())`.
     */
    fun extractExpiriesFromText(text: String?): List<ExtractedExpiry> {
        if (text.isNullOrEmpty()) return emptyList()
        if (SensitiveNote.isSensitiveContent(text)) return emptyList()
        if (text.trimStart().startsWith("data:")) return emptyList()

        val lines = LineDiff.htmlToDiffLines(text)
        val seen = HashSet<String>()
        val results = ArrayList<ExtractedExpiry>()

        for (line in lines) {
            if (line.isEmpty()) continue
            for (match in EXPIRY_MATCH_RE.findAll(line)) {
                val rawLabel = match.groupValues[1].ifEmpty { match.groupValues[2] }
                val label = TRAILING_DOT_RE.replace(
                    WS_COLLAPSE_RE.replace(rawLabel, " ").trim(),
                    "",
                )
                val raw = match.groupValues[3].trim()
                val isoDate = normalizeDateToken(raw) ?: continue
                if (!isValidIsoDate(isoDate)) continue

                val dedupKey = "$isoDate\u0000${label.lowercase()}"
                if (seen.add(dedupKey)) {
                    results.add(ExtractedExpiry(date = isoDate, label = label, raw = raw))
                }
            }
        }
        return results
    }

    /**
     * Classify an ISO expiry date relative to [todayIso] into [ExpiryStatus] + integer `daysRemaining`.
     * Returns `null` if either date string is invalid.
     */
    fun classifyExpiry(
        isoDate: String?,
        todayIso: String = todayIsoLocal(),
        urgentDays: Int = DEFAULT_URGENT_DAYS,
        upcomingDays: Int = DEFAULT_UPCOMING_DAYS,
    ): ExpiryClassification? {
        val target = parseIsoDate(isoDate) ?: return null
        val today = parseIsoDate(todayIso) ?: return null
        val daysRemaining = ChronoUnit.DAYS.between(today, target).toInt()
        val status = when {
            daysRemaining < 0 -> ExpiryStatus.EXPIRED
            daysRemaining <= urgentDays -> ExpiryStatus.URGENT_30_DAYS
            daysRemaining <= upcomingDays -> ExpiryStatus.UPCOMING_90_DAYS
            else -> ExpiryStatus.OK
        }
        return ExpiryClassification(status = status, daysRemaining = daysRemaining)
    }

    /**
     * Merge explicit expiries from `settings.noteExpiries[id]` with inline dates extracted from
     * decrypted note texts (never inspecting locked sensitive envelopes). Sorted soonest-first.
     */
    fun collectVaultExpiries(
        entries: List<DriveFileEntry>,
        settings: SettingsJson?,
        decryptedTexts: Map<String, String> = emptyMap(),
        todayIso: String = todayIsoLocal(),
        urgentDays: Int = DEFAULT_URGENT_DAYS,
        upcomingDays: Int = DEFAULT_UPCOMING_DAYS,
    ): VaultExpiryReport {
        val explicitMap = settings?.noteExpiries.orEmpty()
        val items = ArrayList<VaultExpiryItem>()

        for (entry in entries) {
            val noteId = entry.id
            if (noteId.isEmpty()) continue
            val noteName = entry.name.ifBlank { "Untitled" }
            val explicitDates = HashSet<String>()
            val seenEntryKeys = HashSet<String>()

            // 1. Explicit expiries stored in encrypted settings.json
            val explicitEntries: List<NoteExpiryEntry> = explicitMap[noteId]?.allEntries().orEmpty()
            for (exp in explicitEntries) {
                val iso = normalizeDateToken(exp.date) ?: continue
                val cls = classifyExpiry(iso, todayIso, urgentDays, upcomingDays) ?: continue
                val label = exp.label.trim().ifEmpty { "Expiry" }
                val key = "$iso\u0000${label.lowercase()}"
                if (!seenEntryKeys.add(key)) continue
                explicitDates.add(iso)
                items.add(
                    VaultExpiryItem(
                        noteId = noteId,
                        noteName = noteName,
                        date = iso,
                        label = label,
                        source = ExpirySource.EXPLICIT,
                        status = cls.status,
                        daysRemaining = cls.daysRemaining,
                    ),
                )
            }

            // 2. Auto-extracted expiries from decrypted note content (skip locked sensitive payloads)
            val text = decryptedTexts[noteId] ?: continue
            if (text.isEmpty() || SensitiveNote.isSensitiveContent(text)) continue

            for (extracted in extractExpiriesFromText(text)) {
                if (extracted.date in explicitDates) continue
                val key = "${extracted.date}\u0000${extracted.label.lowercase()}"
                if (!seenEntryKeys.add(key)) continue
                val cls = classifyExpiry(extracted.date, todayIso, urgentDays, upcomingDays) ?: continue
                items.add(
                    VaultExpiryItem(
                        noteId = noteId,
                        noteName = noteName,
                        date = extracted.date,
                        label = extracted.label,
                        source = ExpirySource.EXTRACTED,
                        status = cls.status,
                        daysRemaining = cls.daysRemaining,
                    ),
                )
            }
        }

        items.sortWith(
            compareBy<VaultExpiryItem> { it.daysRemaining }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.noteName }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.label },
        )

        var expired = 0
        var urgent = 0
        var upcoming = 0
        var ok = 0
        for (item in items) {
            when (item.status) {
                ExpiryStatus.EXPIRED -> expired++
                ExpiryStatus.URGENT_30_DAYS -> urgent++
                ExpiryStatus.UPCOMING_90_DAYS -> upcoming++
                ExpiryStatus.OK -> ok++
            }
        }

        return VaultExpiryReport(
            expiredCount = expired,
            urgentCount = urgent,
            upcomingCount = upcoming,
            okCount = ok,
            items = items,
        )
    }

    /**
     * Build a valid RFC 5545 `.ics` calendar reminder with strict CRLF line endings and
     * 75-octet UTF-8 line folding.
     *
     * Zero-secret guarantee: accepts ONLY [title], [isoDate], and [alarmDaysBefore], and never
     * embeds note bodies, passwords, card numbers, or ID numbers.
     */
    fun buildSafeCalendarIcs(
        title: String,
        isoDate: String,
        alarmDaysBefore: Int = 7,
        nowUtc: Instant = Instant.now(),
    ): String {
        val target = parseIsoDate(isoDate)
            ?: throw IllegalArgumentException("Invalid ISO date: $isoDate")

        val cleanTitle = CONTROL_TITLE_RE.replace(title, " ").trim()
        val summaryText = cleanTitle.ifEmpty { "Expiry Reminder" }

        val startYmd = formatYmd(target)
        val endYmd = formatYmd(target.plusDays(1))
        val daysBefore = alarmDaysBefore.coerceIn(0, 365)

        val uidHash = fnv1aHex("$startYmd:$summaryText")
        val dtstamp = formatUtcStamp(nowUtc)
        val safeDescription = "Reminder exported from eNotesMgr. Open eNotesMgr to view details."
        val alarmTrigger = if (daysBefore > 0) "-P${daysBefore}D" else "PT0S"

        val lines = listOf(
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//eNotesMgr//Expiry Reminder//EN",
            "CALSCALE:GREGORIAN",
            "METHOD:PUBLISH",
            "BEGIN:VEVENT",
            "UID:enotesmgr-expiry-$startYmd-$uidHash@enotesmgr.local",
            "DTSTAMP:$dtstamp",
            "DTSTART;VALUE=DATE:$startYmd",
            "DTEND;VALUE=DATE:$endYmd",
            "SUMMARY:${escapeIcsText(summaryText)}",
            "DESCRIPTION:${escapeIcsText(safeDescription)}",
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            "TRIGGER:$alarmTrigger",
            "DESCRIPTION:${escapeIcsText(safeDescription)}",
            "END:VALARM",
            "END:VEVENT",
            "END:VCALENDAR",
        )

        return lines.joinToString("\r\n") { foldIcsLine(it) } + "\r\n"
    }

    fun todayIsoLocal(): String = formatIsoDate(LocalDate.now())

    private fun parseIsoDate(str: String?): LocalDate? {
        if (str == null) return null
        val m = ISO_DATE_RE.matchEntire(str) ?: return null
        val year = m.groupValues[1].toIntOrNull() ?: return null
        val month = m.groupValues[2].toIntOrNull() ?: return null
        val day = m.groupValues[3].toIntOrNull() ?: return null
        if (year !in 1..9999 || month !in 1..12 || day !in 1..31) return null
        return try {
            val d = LocalDate.of(year, month, day)
            if (d.year == year && d.monthValue == month && d.dayOfMonth == day) d else null
        } catch (_: Exception) {
            null
        }
    }

    private fun formatIsoDate(d: LocalDate): String =
        "${d.year.toString().padStart(4, '0')}-${d.monthValue.toString().padStart(2, '0')}-${d.dayOfMonth.toString().padStart(2, '0')}"

    private fun formatYmd(d: LocalDate): String =
        "${d.year.toString().padStart(4, '0')}${d.monthValue.toString().padStart(2, '0')}${d.dayOfMonth.toString().padStart(2, '0')}"

    private fun formatUtcStamp(instant: Instant): String {
        val dt = instant.atZone(ZoneOffset.UTC)
        return "${dt.year.toString().padStart(4, '0')}" +
            "${dt.monthValue.toString().padStart(2, '0')}" +
            "${dt.dayOfMonth.toString().padStart(2, '0')}T" +
            "${dt.hour.toString().padStart(2, '0')}" +
            "${dt.minute.toString().padStart(2, '0')}" +
            "${dt.second.toString().padStart(2, '0')}Z"
    }

    private fun escapeIcsText(text: String): String =
        text.replace("\\", "\\\\")
            .replace(";", "\\;")
            .replace(",", "\\,")
            .replace("\r\n", "\\n")
            .replace("\r", "\\n")
            .replace("\n", "\\n")

    private fun foldIcsLine(line: String): String {
        if (line.toByteArray(StandardCharsets.UTF_8).size <= ICS_MAX_OCTETS) return line
        val out = ArrayList<String>()
        val current = StringBuilder()
        var currentOctets = 0
        var i = 0
        while (i < line.length) {
            val cp = Character.codePointAt(line, i)
            val count = Character.charCount(cp)
            val glyph = line.substring(i, i + count)
            val glyphOctets = glyph.toByteArray(StandardCharsets.UTF_8).size
            if (currentOctets + glyphOctets > ICS_MAX_OCTETS && current.isNotEmpty()) {
                out.add(current.toString())
                current.setLength(0)
                current.append(' ').append(glyph)
                currentOctets = 1 + glyphOctets
            } else {
                current.append(glyph)
                currentOctets += glyphOctets
            }
            i += count
        }
        if (current.isNotEmpty()) out.add(current.toString())
        return out.joinToString("\r\n")
    }

    private fun fnv1aHex(str: String): String {
        var h = 0x811c9dc5u
        for (i in str.indices) {
            h = h xor str[i].code.toUInt()
            h *= 0x01000193u
        }
        return h.toString(16).padStart(8, '0')
    }
}
