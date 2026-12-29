package com.ddastoor.enotesmgr.core.backup

import java.net.URI
import java.nio.charset.StandardCharsets

/**
 * Typed exception raised when parsing empty, oversized, malformed, or unrecognized CSV inputs.
 * Extends [IllegalArgumentException] for ergonomic interoperability.
 */
class CsvImportException(
    message: String,
    cause: Throwable? = null,
) : IllegalArgumentException(message, cause)

enum class CsvDialect(
    val wireName: String,
    val displayName: String,
) {
    BITWARDEN("bitwarden", "Bitwarden"),
    CHROME("chrome", "Chrome / Edge / Brave"),
    ONE_PASSWORD("1password", "1Password"),
    KEEPASS("keepass", "KeePass / KeePassXC"),
    GENERIC("generic", "Generic Password CSV"),
}

data class ParsedCsvTable(
    val headers: List<String>,
    val rows: List<List<String>>,
)

data class CsvImportRecord(
    val id: String,
    val title: String,
    val url: String,
    val username: String,
    val password: String,
    val totp: String,
    val notes: String,
    val folder: String,
)

data class CsvImportPreview(
    val dialect: CsvDialect,
    val records: List<CsvImportRecord>,
    val skippedCount: Int,
    val warnings: List<String> = emptyList(),
)

/**
 * Local Password Manager CSV Importer matching `www/js/lib/csvImport.js`.
 *
 * Parses Bitwarden, 1Password, Chrome/Edge/Brave, KeePass/KeePassXC, and generic password CSV
 * exports strictly in RAM using a full RFC 4180 parser (UTF-8 BOM stripping, CRLF/LF/CR
 * normalization, multiline quoted fields, escaped `""` quotes, size/row safety guards) and
 * formats 100% XSS-escaped HTML compatible with Quick-Copy, Actionable Links, Login Combo,
 * Live 2FA, and Inline Secret Masking.
 */
object CsvImporter {
    const val DEFAULT_MAX_CSV_BYTES: Int = 20 * 1024 * 1024
    const val DEFAULT_MAX_CSV_ROWS: Int = 20_000
    const val MAX_CSV_COLUMNS: Int = 128

    private val GENERIC_TITLE_HEADERS: Set<String> = setOf(
        "title", "name", "account", "service", "entry", "site_name", "app", "item",
    )
    private val GENERIC_URL_HEADERS: Set<String> = setOf(
        "url", "urls", "website", "web_site", "site", "uri", "login_uri", "homepage", "host", "domain", "link",
    )
    private val GENERIC_USERNAME_HEADERS: Set<String> = setOf(
        "username", "user_name", "user", "email", "e_mail", "email_address",
        "login", "login_name", "login_username", "user_id", "account_name",
    )
    private val GENERIC_PASSWORD_HEADERS: Set<String> = setOf(
        "password", "pass", "passwd", "pwd", "passphrase", "login_password", "secret",
    )
    private val BITWARDEN_LOGIN_HEADERS: List<String> = listOf(
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    )
    private val ALLOWED_ROW_TYPES: Set<String> = setOf(
        "",
        "login",
        "note",
        "secure note",
        "secure_note",
        "password",
    )

    private val HEADER_SEP_RE: Regex = Regex("[\\s-]+")
    private val CONTROL_CHARS_RE: Regex = Regex("[\\u0000-\\u001f\\u007f]+")
    private val WHITESPACE_RE: Regex = Regex("\\s+")
    private val URI_SCHEME_RE: Regex = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://")
    private val WWW_PREFIX_RE: Regex = Regex("^www\\.", RegexOption.IGNORE_CASE)
    private val PIPE_OR_NEWLINE_RE: Regex = Regex("[|\\r\\n]")
    private val NEWLINE_RE: Regex = Regex("\\r\\n|\\r|\\n")

    /**
     * Strict RFC 4180 CSV parser supporting UTF-8 BOM, CRLF/LF/CR line endings, quoted fields
     * with embedded commas and newlines, escaped double quotes (`""`), blank leading/trailing
     * line cleanup, and defensive payload-size & row-count bounds.
     */
    fun parseCsvRfc4180(
        text: String,
        maxBytes: Int = DEFAULT_MAX_CSV_BYTES,
        maxRows: Int = DEFAULT_MAX_CSV_ROWS,
    ): ParsedCsvTable {
        if (text.isEmpty()) {
            return ParsedCsvTable(headers = emptyList(), rows = emptyList())
        }
        if (maxBytes > 0) {
            if (text.length > maxBytes) {
                throw CsvImportException("CSV file exceeds maximum allowed size ($maxBytes bytes).")
            }
            val utf8Size = text.toByteArray(StandardCharsets.UTF_8).size
            if (utf8Size > maxBytes) {
                throw CsvImportException("CSV file exceeds maximum allowed size ($maxBytes bytes).")
            }
        }

        val src = if (text.startsWith("\uFEFF")) text.substring(1) else text
        if (src.isEmpty()) {
            return ParsedCsvTable(headers = emptyList(), rows = emptyList())
        }

        val records = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val field = StringBuilder()
        var inQuotes = false
        var atFieldStart = true

        var i = 0
        val len = src.length
        while (i < len) {
            val ch = src[i]

            if (inQuotes) {
                if (ch == '"') {
                    if (i + 1 < len && src[i + 1] == '"') {
                        field.append('"')
                        i += 2
                        continue
                    } else {
                        inQuotes = false
                    }
                } else if (ch == '\r') {
                    if (i + 1 < len && src[i + 1] == '\n') {
                        i++
                    }
                    field.append('\n')
                } else {
                    field.append(ch)
                }
                i++
                continue
            }

            if (atFieldStart && ch == '"') {
                inQuotes = true
                atFieldStart = false
            } else if (ch == ',') {
                row.add(field.toString())
                if (row.size > MAX_CSV_COLUMNS) {
                    throw CsvImportException(
                        "Malformed CSV: row exceeds maximum supported column count ($MAX_CSV_COLUMNS).",
                    )
                }
                field.setLength(0)
                atFieldStart = true
            } else if (ch == '\r' || ch == '\n') {
                if (ch == '\r' && i + 1 < len && src[i + 1] == '\n') {
                    i++
                }
                row.add(field.toString())
                records.add(row)
                if (maxRows > 0 && records.size > maxRows + 1) {
                    throw CsvImportException(
                        "CSV file exceeds maximum supported row limit ($maxRows rows).",
                    )
                }
                row = mutableListOf()
                field.setLength(0)
                atFieldStart = true
            } else {
                field.append(ch)
                atFieldStart = false
            }
            i++
        }

        if (inQuotes) {
            throw CsvImportException("Malformed CSV: unterminated quoted field.")
        }

        if (row.isNotEmpty() || field.isNotEmpty() || !atFieldStart) {
            row.add(field.toString())
            if (row.size > MAX_CSV_COLUMNS) {
                throw CsvImportException(
                    "Malformed CSV: row exceeds maximum supported column count ($MAX_CSV_COLUMNS).",
                )
            }
            records.add(row)
            if (maxRows > 0 && records.size > maxRows + 1) {
                throw CsvImportException(
                    "CSV file exceeds maximum supported row limit ($maxRows rows).",
                )
            }
        }

        // Strip trailing blank lines cleanly.
        while (records.isNotEmpty() && isBlankRow(records.last())) {
            records.removeAt(records.lastIndex)
        }

        // Skip leading blank lines before the header row.
        var firstNonBlank = 0
        while (firstNonBlank < records.size && isBlankRow(records[firstNonBlank])) {
            firstNonBlank++
        }

        if (firstNonBlank >= records.size) {
            return ParsedCsvTable(headers = emptyList(), rows = emptyList())
        }

        val headers = records[firstNonBlank].map { it.trim() }
        val rows = records.subList(firstNonBlank + 1, records.size).toList()
        return ParsedCsvTable(headers = headers, rows = rows)
    }

    /**
     * Auto-detect password manager CSV dialect from column headers.
     * Matches `www/js/lib/csvImport.js#detectCsvDialect` priority order:
     * 1. Bitwarden (`login_uri`, `login_username`, `login_password`, `login_totp`)
     * 2. Chrome / Edge / Brave (`name`, `url`, `username`, `password`, optional `note`)
     * 3. KeePass / KeePassXC (`Group`, `Title`, `Username`, `Password`, `URL`, `Notes`, `TOTP`)
     * 4. 1Password (`Title`, `Url`/`Website`, `Username`, `Password`, `OTPAuth`/`otp`, `Notes`)
     * 5. Generic fallback (>= 2 semantic header buckets)
     */
    fun detectCsvDialect(headers: List<String>): CsvDialect? {
        if (headers.isEmpty()) return null
        val norm = headers.map { normalizeHeader(it) }.filter { it.isNotEmpty() }
        if (norm.isEmpty()) return null
        val set = norm.toSet()

        // 1. Bitwarden: distinctive login_* columns.
        val bwHits = BITWARDEN_LOGIN_HEADERS.count { it in set }
        if (bwHits >= 2 || (bwHits >= 1 && ("type" in set || "reprompt" in set || "folder" in set))) {
            return CsvDialect.BITWARDEN
        }

        // 2. Chrome / Edge / Brave: name, url, username, password [, note].
        if (
            "name" in set &&
            "url" in set &&
            "username" in set &&
            "password" in set &&
            "title" !in set &&
            "group" !in set &&
            "otpauth" !in set
        ) {
            return CsvDialect.CHROME
        }

        // 3. KeePass / KeePassXC (plus classic KeePass 2.x Account/Login Name/Password/Web Site).
        if (
            ("group" in set && "title" in set && ("username" in set || "password" in set || "url" in set)) ||
            ("totp" in set && "title" in set && ("username" in set || "password" in set) && "otpauth" !in set) ||
            ("account" in set && "login_name" in set && "password" in set && "web_site" in set)
        ) {
            return CsvDialect.KEEPASS
        }

        // 4. 1Password: Title, Url/Website, Username, Password, OTPAuth/otp, Notes.
        if (
            (("otpauth" in set || "one_time_password" in set) &&
                ("title" in set || "username" in set || "password" in set)) ||
            ("title" in set && "website" in set && "username" in set && "password" in set) ||
            ("title" in set && "url" in set && "username" in set && "password" in set && ("notes" in set || "otp" in set))
        ) {
            return CsvDialect.ONE_PASSWORD
        }

        // 5. Generic fallback: at least 2 semantic buckets.
        var semanticMatches = 0
        if (norm.any { it in GENERIC_TITLE_HEADERS }) semanticMatches++
        if (norm.any { it in GENERIC_URL_HEADERS }) semanticMatches++
        if (norm.any { it in GENERIC_USERNAME_HEADERS }) semanticMatches++
        if (norm.any { it in GENERIC_PASSWORD_HEADERS }) semanticMatches++

        return if (semanticMatches >= 2) CsvDialect.GENERIC else null
    }

    /**
     * Parse a password manager CSV strictly in RAM into a normalized [CsvImportPreview],
     * skipping blank rows and unsupported non-login types (e.g. Bitwarden `card`/`identity`),
     * disambiguating duplicate titles, and collecting non-fatal import warnings.
     */
    fun parsePasswordManagerCsv(
        csvText: String,
        maxBytes: Int = DEFAULT_MAX_CSV_BYTES,
        maxRows: Int = DEFAULT_MAX_CSV_ROWS,
    ): CsvImportPreview {
        val table = parseCsvRfc4180(csvText, maxBytes = maxBytes, maxRows = maxRows)
        if (table.headers.isEmpty()) {
            throw CsvImportException("CSV file is empty or missing a header row.")
        }

        val dialect = detectCsvDialect(table.headers)
            ?: throw CsvImportException(
                "Unrecognized CSV format. Expected headers from Chrome, Bitwarden, 1Password, KeePass/KeePassXC, or a standard password CSV.",
            )

        val cols = buildColumnMap(table.headers, dialect)
        val rawRecords = mutableListOf<CsvImportRecord>()
        var skippedCount = 0
        var skippedEmptyCount = 0
        var skippedUnsupportedTypeCount = 0

        for (row in table.rows) {
            if (isBlankRow(row)) {
                skippedCount++
                skippedEmptyCount++
                continue
            }

            val rowType = cellAt(row, cols.type).trim().lowercase()
            if (rowType.isNotEmpty() && rowType !in ALLOWED_ROW_TYPES) {
                skippedCount++
                skippedUnsupportedTypeCount++
                continue
            }

            val rawTitle = cleanTitleText(cellAt(row, cols.title))
            val url = cellAt(row, cols.url).trim()
            val username = cellAt(row, cols.username).trim()
            val rawPassword = cellAt(row, cols.password)
            val password = if (rawPassword.trim().isNotEmpty()) rawPassword else ""
            val totp = cellAt(row, cols.totp).trim()
            val folder = cleanTitleText(cellAt(row, cols.folder))

            val notesMain = cellAt(row, cols.notes).replace("\r\n", "\n").replace("\r", "\n").trim()
            val fieldsExtra = cellAt(row, cols.fields).replace("\r\n", "\n").replace("\r", "\n").trim()
            val notes = listOf(notesMain, fieldsExtra).filter { it.isNotEmpty() }.joinToString("\n")

            val hasPayload = url.isNotEmpty() ||
                username.isNotEmpty() ||
                password.isNotEmpty() ||
                totp.isNotEmpty() ||
                notes.isNotEmpty()
            if (!hasPayload) {
                skippedCount++
                skippedEmptyCount++
                continue
            }

            val title = rawTitle.ifEmpty { deriveFallbackTitle(url, username) }
            rawRecords.add(
                CsvImportRecord(
                    id = "csv-${rawRecords.size + 1}",
                    title = title,
                    url = url,
                    username = username,
                    password = password,
                    totp = totp,
                    notes = notes,
                    folder = folder,
                ),
            )
        }

        val (dedupedRecords, disambiguatedCount) = deduplicateRecordTitles(rawRecords)

        val warnings = mutableListOf<String>()
        if (dialect == CsvDialect.GENERIC) {
            warnings.add("Detected generic CSV format; review mapped fields before importing.")
        }
        if (skippedUnsupportedTypeCount > 0) {
            warnings.add(
                "Skipped $skippedUnsupportedTypeCount unsupported non-login row(s) (e.g. card or identity).",
            )
        }
        if (skippedEmptyCount > 0) {
            warnings.add("Skipped $skippedEmptyCount blank or empty row(s).")
        }
        if (disambiguatedCount > 0) {
            warnings.add("Disambiguated $disambiguatedCount duplicate title(s).")
        }

        return CsvImportPreview(
            dialect = dialect,
            records = dedupedRecords,
            skippedCount = skippedCount,
            warnings = warnings,
        )
    }

    /**
     * Strictly escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to neutralize XSS payloads.
     */
    fun escapeHtml(value: String): String {
        val out = StringBuilder(value.length + 16)
        for (ch in value) {
            when (ch) {
                '&' -> out.append("&amp;")
                '<' -> out.append("&lt;")
                '>' -> out.append("&gt;")
                '"' -> out.append("&quot;")
                '\'' -> out.append("&#39;")
                else -> out.append(ch)
            }
        }
        return out.toString()
    }

    /**
     * Format a single [CsvImportRecord] into 100% XSS-safe Login Template HTML matching Web's
     * `formatEntryAsNoteHtml`:
     * - `<h3>Title</h3>`
     * - `<div>Folder: ...</div>`, `<div>URL: ...</div>`, `<div>Username: ...</div>`
     * - `<div>Password: ||...||</div>` (or `<span class="secret-mask">...</span>` when password
     *   literally contains `|` or line breaks)
     * - `<div>TOTP: ...</div>`
     * - `<div>Notes: ...</div>` with multiline `<div>...</div>` / `<div><br></div>` continuation.
     */
    fun formatRecordAsHtml(record: CsvImportRecord): String {
        val parts = mutableListOf<String>()
        val title = record.title.trim()
        val folder = record.folder.trim()
        val url = record.url.trim()
        val username = record.username.trim()
        val password = if (record.password.trim().isNotEmpty()) record.password else ""
        val totp = record.totp.trim()
        val notes = record.notes.replace("\r\n", "\n").replace("\r", "\n").trim()

        if (title.isNotEmpty()) {
            parts.add("<h3>${escapeHtml(title)}</h3>")
        }
        if (folder.isNotEmpty()) {
            parts.add("<div>Folder: ${escapeHtml(folder)}</div>")
        }
        if (url.isNotEmpty()) {
            parts.add("<div>URL: ${escapeHtml(url)}</div>")
        }
        if (username.isNotEmpty()) {
            parts.add("<div>Username: ${escapeHtml(username)}</div>")
        }
        if (password.isNotEmpty()) {
            parts.add("<div>Password: ${formatMaskedPasswordHtml(password)}</div>")
        }
        if (totp.isNotEmpty()) {
            parts.add("<div>TOTP: ${escapeHtml(totp)}</div>")
        }
        if (notes.isNotEmpty()) {
            val lines = notes.split("\n")
            parts.add("<div>Notes: ${escapeHtml(lines[0])}</div>")
            for (idx in 1 until lines.size) {
                val line = lines[idx]
                parts.add(if (line.isNotEmpty()) "<div>${escapeHtml(line)}</div>" else "<div><br></div>")
            }
        }

        return parts.joinToString("\n")
    }

    /**
     * Format multiple [CsvImportRecord] items into a single combined HTML document separated by
     * `<hr>` rules, matching Web's `formatCombinedEntriesAsNoteHtml`.
     */
    fun formatCombinedRecordsAsHtml(
        records: List<CsvImportRecord>,
        title: String = "Imported Passwords",
    ): String {
        val safeTitle = title.trim().ifEmpty { "Imported Passwords" }
        val heading = "<h2>${escapeHtml(safeTitle)}</h2>"
        if (records.isEmpty()) return heading

        val blocks = records
            .map { formatRecordAsHtml(it) }
            .filter { it.isNotEmpty() }
        if (blocks.isEmpty()) return heading

        return "$heading\n${blocks.joinToString("\n<hr>\n")}"
    }

    private data class ColumnMap(
        val title: Int,
        val url: Int,
        val username: Int,
        val password: Int,
        val totp: Int,
        val notes: Int,
        val fields: Int,
        val folder: Int,
        val type: Int,
    )

    private fun buildColumnMap(headers: List<String>, dialect: CsvDialect): ColumnMap {
        val idxByName = LinkedHashMap<String, Int>(headers.size)
        headers.forEachIndexed { idx, rawHeader ->
            val key = normalizeHeader(rawHeader)
            if (key.isNotEmpty() && !idxByName.containsKey(key)) {
                idxByName[key] = idx
            }
        }

        fun firstOf(vararg candidates: String): Int {
            for (name in candidates) {
                idxByName[name]?.let { return it }
            }
            return -1
        }

        return when (dialect) {
            CsvDialect.BITWARDEN -> ColumnMap(
                title = firstOf("name", "title"),
                url = firstOf("login_uri", "url", "website"),
                username = firstOf("login_username", "username"),
                password = firstOf("login_password", "password"),
                totp = firstOf("login_totp", "totp", "otpauth"),
                notes = firstOf("notes", "note"),
                fields = firstOf("fields"),
                folder = firstOf("folder", "group"),
                type = firstOf("type"),
            )
            CsvDialect.CHROME -> ColumnMap(
                title = firstOf("name", "title"),
                url = firstOf("url", "website"),
                username = firstOf("username", "email"),
                password = firstOf("password"),
                totp = firstOf("totp", "otpauth"),
                notes = firstOf("note", "notes"),
                fields = -1,
                folder = firstOf("folder", "group"),
                type = firstOf("type"),
            )
            CsvDialect.ONE_PASSWORD -> ColumnMap(
                title = firstOf("title", "name"),
                url = firstOf("url", "website", "urls"),
                username = firstOf("username", "email", "login"),
                password = firstOf("password"),
                totp = firstOf("otpauth", "one_time_password", "totp", "otp", "2fa"),
                notes = firstOf("notes", "note"),
                fields = -1,
                folder = firstOf("folder", "vault", "group"),
                type = firstOf("type"),
            )
            CsvDialect.KEEPASS -> ColumnMap(
                title = firstOf("title", "account", "name"),
                url = firstOf("url", "web_site", "website"),
                username = firstOf("username", "login_name", "email"),
                password = firstOf("password"),
                totp = firstOf("totp", "otpauth"),
                notes = firstOf("notes", "comments", "note"),
                fields = -1,
                folder = firstOf("group", "folder"),
                type = firstOf("type"),
            )
            CsvDialect.GENERIC -> ColumnMap(
                title = firstOf("title", "name", "account", "service", "entry", "site_name", "app", "item"),
                url = firstOf("url", "urls", "website", "web_site", "site", "uri", "login_uri", "homepage", "host", "domain", "link"),
                username = firstOf("username", "user_name", "user", "email", "e_mail", "email_address", "login", "login_name", "login_username", "user_id", "account_name"),
                password = firstOf("password", "pass", "passwd", "pwd", "passphrase", "login_password", "secret"),
                totp = firstOf("totp", "otpauth", "one_time_password", "otp", "2fa", "login_totp", "authenticator"),
                notes = firstOf("notes", "note", "comments", "comment", "description", "memo", "extra"),
                fields = firstOf("fields"),
                folder = firstOf("folder", "group", "category", "vault"),
                type = firstOf("type"),
            )
        }
    }

    private fun normalizeHeader(header: String): String {
        val noBom = if (header.startsWith("\uFEFF")) header.substring(1) else header
        return HEADER_SEP_RE.replace(noBom.trim().lowercase(), "_")
    }

    private fun isBlankRow(row: List<String>): Boolean = row.all { it.trim().isEmpty() }

    private fun cellAt(row: List<String>, idx: Int): String {
        if (idx < 0 || idx >= row.size) return ""
        return row[idx]
    }

    private fun cleanTitleText(raw: String): String {
        val noCtrl = CONTROL_CHARS_RE.replace(raw, " ")
        return WHITESPACE_RE.replace(noCtrl, " ").trim()
    }

    private fun deriveFallbackTitle(url: String, username: String): String {
        val rawUrl = url.trim()
        if (rawUrl.isNotEmpty()) {
            val withScheme = if (URI_SCHEME_RE.containsMatchIn(rawUrl)) rawUrl else "https://$rawUrl"
            val host = runCatching { URI(withScheme).host }.getOrNull()
                ?.let { WWW_PREFIX_RE.replaceFirst(it, "") }
                ?.let { cleanTitleText(it) }
            if (!host.isNullOrEmpty()) return host
        }
        val cleanUser = cleanTitleText(username)
        if (cleanUser.isNotEmpty()) return cleanUser
        return "Imported Note"
    }

    private fun deduplicateRecordTitles(records: List<CsvImportRecord>): Pair<List<CsvImportRecord>, Int> {
        val baseCounts = HashMap<String, Int>(records.size)
        for (rec in records) {
            val key = rec.title.lowercase()
            baseCounts[key] = (baseCounts[key] ?: 0) + 1
        }

        var disambiguatedCount = 0

        // First pass: disambiguate colliding titles with username when available,
        // e.g. "GitHub" -> "GitHub (user@example.com)".
        val pass1 = records.map { rec ->
            val key = rec.title.lowercase()
            if ((baseCounts[key] ?: 0) > 1) {
                val userHint = cleanTitleText(rec.username)
                if (userHint.isNotEmpty()) {
                    disambiguatedCount++
                    rec.copy(title = "${rec.title} ($userHint)")
                } else {
                    rec
                }
            } else {
                rec
            }
        }

        // Second pass: guarantee 100% case-insensitive uniqueness with numeric suffixes.
        val usedLower = HashSet<String>(pass1.size)
        val pass2 = pass1.map { rec ->
            var candidate = rec.title
            if (usedLower.contains(candidate.lowercase())) {
                var n = 2
                while (usedLower.contains("$candidate ($n)".lowercase())) {
                    n++
                }
                candidate = "$candidate ($n)"
                disambiguatedCount++
            }
            usedLower.add(candidate.lowercase())
            if (candidate == rec.title) rec else rec.copy(title = candidate)
        }

        return pass2 to disambiguatedCount
    }

    private fun formatMaskedPasswordHtml(password: String): String {
        if (PIPE_OR_NEWLINE_RE.containsMatchIn(password)) {
            val safe = NEWLINE_RE.replace(escapeHtml(password), "<br>")
            return """<span class="secret-mask">$safe</span>"""
        }
        return "||${escapeHtml(password)}||"
    }
}
