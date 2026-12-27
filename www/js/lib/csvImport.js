// Local Password Manager CSV Importer for eNotesMgr (Phase 3).
// Pure ESM, zero external dependencies, zero DOM sinks, compatible with modern
// browsers and Node 22. Parses CSVs strictly in RAM and formats XSS-safe note
// HTML tailored for eNotesMgr's Quick-Copy, Actionable Links, Login Combo,
// Live 2FA, and Inline Secret Masking.

const GENERIC_TITLE_HEADERS = new Set([
    "title", "name", "account", "service", "entry", "site_name", "app", "item",
]);
const GENERIC_URL_HEADERS = new Set([
    "url", "urls", "website", "web_site", "site", "uri", "login_uri", "homepage", "host", "domain", "link",
]);
const GENERIC_USERNAME_HEADERS = new Set([
    "username", "user_name", "user", "email", "e_mail", "email_address",
    "login", "login_name", "login_username", "user_id", "account_name",
]);
const GENERIC_PASSWORD_HEADERS = new Set([
    "password", "pass", "passwd", "pwd", "passphrase", "login_password", "secret",
]);

const BITWARDEN_LOGIN_HEADERS = [
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

const ALLOWED_ROW_TYPES = new Set([
    "",
    "login",
    "note",
    "secure note",
    "secure_note",
    "password",
]);

const HTML_ESCAPE_MAP = Object.freeze({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
});

function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

function normalizeHeader(header) {
    return String(header ?? "")
        .replace(/^\uFEFF/, "")
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, "_");
}

function isBlankRow(row) {
    return !Array.isArray(row) || row.every((cell) => String(cell ?? "").trim() === "");
}

/**
 * Strict RFC 4180 CSV parser supporting UTF-8 BOM, CRLF/LF/CR line endings,
 * quoted fields with embedded commas and newlines, escaped double quotes (""),
 * and trailing blank line cleanup.
 *
 * @param {string} text
 * @returns {{ headers: string[], rows: string[][] }}
 */
export function parseCsvRfc4180(text) {
    if (typeof text !== "string" || text.length === 0) {
        return { headers: [], rows: [] };
    }

    const src = text.startsWith("\uFEFF") ? text.slice(1) : text;
    if (src.length === 0) {
        return { headers: [], rows: [] };
    }

    const records = [];
    let row = [];
    let field = "";
    let inQuotes = false;
    let atFieldStart = true;

    for (let i = 0; i < src.length; i++) {
        const ch = src[i];

        if (inQuotes) {
            if (ch === '"') {
                if (src[i + 1] === '"') {
                    field += '"';
                    i++;
                } else {
                    inQuotes = false;
                }
            } else if (ch === "\r") {
                if (src[i + 1] === "\n") i++;
                field += "\n";
            } else {
                field += ch;
            }
            continue;
        }

        if (atFieldStart && ch === '"') {
            inQuotes = true;
            atFieldStart = false;
        } else if (ch === ",") {
            row.push(field);
            field = "";
            atFieldStart = true;
        } else if (ch === "\r" || ch === "\n") {
            if (ch === "\r" && src[i + 1] === "\n") i++;
            row.push(field);
            records.push(row);
            row = [];
            field = "";
            atFieldStart = true;
        } else {
            field += ch;
            atFieldStart = false;
        }
    }

    if (inQuotes) {
        throw new Error("Malformed CSV: unterminated quoted field.");
    }

    if (row.length > 0 || field.length > 0 || !atFieldStart) {
        row.push(field);
        records.push(row);
    }

    // Strip blank trailing lines cleanly.
    while (records.length > 0 && isBlankRow(records[records.length - 1])) {
        records.pop();
    }

    // Skip any leading blank lines before the header row.
    let firstNonBlank = 0;
    while (firstNonBlank < records.length && isBlankRow(records[firstNonBlank])) {
        firstNonBlank++;
    }

    if (firstNonBlank >= records.length) {
        return { headers: [], rows: [] };
    }

    const headers = records[firstNonBlank].map((h) => h.trim());
    const rows = records.slice(firstNonBlank + 1);
    return { headers, rows };
}

/**
 * Detect password manager CSV dialect from column headers.
 * Returns "bitwarden" | "chrome" | "keepass" | "1password" | "generic" | null.
 *
 * @param {string[]} headers
 * @returns {"chrome"|"bitwarden"|"1password"|"keepass"|"generic"|null}
 */
export function detectCsvDialect(headers) {
    if (!Array.isArray(headers) || headers.length === 0) {
        return null;
    }

    const norm = headers.map(normalizeHeader).filter(Boolean);
    if (norm.length === 0) return null;
    const set = new Set(norm);

    // 1. Bitwarden: distinctive login_* columns (login_uri, login_username, login_password, login_totp).
    const bwHits = BITWARDEN_LOGIN_HEADERS.filter((h) => set.has(h)).length;
    if (bwHits >= 2 || (bwHits >= 1 && (set.has("type") || set.has("reprompt") || set.has("folder")))) {
        return "bitwarden";
    }

    // 2. Chrome / Chromium: name, url, username, password [, note].
    if (
        set.has("name") &&
        set.has("url") &&
        set.has("username") &&
        set.has("password") &&
        !set.has("title") &&
        !set.has("group") &&
        !set.has("otpauth")
    ) {
        return "chrome";
    }

    // 3. KeePass / KeePassXC: Group, Title, Username, Password, URL, Notes, TOTP
    //    (plus classic KeePass 2.x Account, Login Name, Password, Web Site, Comments).
    if (
        (set.has("group") && set.has("title") && (set.has("username") || set.has("password") || set.has("url"))) ||
        (set.has("totp") && set.has("title") && (set.has("username") || set.has("password")) && !set.has("otpauth")) ||
        (set.has("account") && set.has("login_name") && set.has("password") && set.has("web_site"))
    ) {
        return "keepass";
    }

    // 4. 1Password: Title, Url/Website, Username, Password, OTPAuth, Notes.
    if (
        ((set.has("otpauth") || set.has("one_time_password")) &&
            (set.has("title") || set.has("username") || set.has("password"))) ||
        (set.has("title") && set.has("website") && set.has("username") && set.has("password")) ||
        (set.has("title") && set.has("url") && set.has("username") && set.has("password") && set.has("notes"))
    ) {
        return "1password";
    }

    // 5. Generic fallback: at least 2 of (title/name, url/website, username/email/login, password/pass).
    let semanticMatches = 0;
    if (norm.some((h) => GENERIC_TITLE_HEADERS.has(h))) semanticMatches++;
    if (norm.some((h) => GENERIC_URL_HEADERS.has(h))) semanticMatches++;
    if (norm.some((h) => GENERIC_USERNAME_HEADERS.has(h))) semanticMatches++;
    if (norm.some((h) => GENERIC_PASSWORD_HEADERS.has(h))) semanticMatches++;

    return semanticMatches >= 2 ? "generic" : null;
}

function buildColumnMap(headers, dialect) {
    const idxByName = new Map();
    headers.forEach((h, idx) => {
        const key = normalizeHeader(h);
        if (key && !idxByName.has(key)) {
            idxByName.set(key, idx);
        }
    });

    const firstOf = (candidates) => {
        for (const name of candidates) {
            if (idxByName.has(name)) return idxByName.get(name);
        }
        return -1;
    };

    if (dialect === "bitwarden") {
        return {
            title: firstOf(["name", "title"]),
            url: firstOf(["login_uri", "url", "website"]),
            username: firstOf(["login_username", "username"]),
            password: firstOf(["login_password", "password"]),
            totp: firstOf(["login_totp", "totp", "otpauth"]),
            notes: firstOf(["notes", "note"]),
            fields: firstOf(["fields"]),
            folder: firstOf(["folder", "group"]),
            type: firstOf(["type"]),
        };
    }

    if (dialect === "chrome") {
        return {
            title: firstOf(["name", "title"]),
            url: firstOf(["url", "website"]),
            username: firstOf(["username", "email"]),
            password: firstOf(["password"]),
            totp: firstOf(["totp", "otpauth"]),
            notes: firstOf(["note", "notes"]),
            fields: -1,
            folder: firstOf(["folder", "group"]),
            type: firstOf(["type"]),
        };
    }

    if (dialect === "1password") {
        return {
            title: firstOf(["title", "name"]),
            url: firstOf(["url", "website", "urls"]),
            username: firstOf(["username", "email", "login"]),
            password: firstOf(["password"]),
            totp: firstOf(["otpauth", "one_time_password", "totp", "2fa"]),
            notes: firstOf(["notes", "note"]),
            fields: -1,
            folder: firstOf(["folder", "vault", "group"]),
            type: firstOf(["type"]),
        };
    }

    if (dialect === "keepass") {
        return {
            title: firstOf(["title", "account", "name"]),
            url: firstOf(["url", "web_site", "website"]),
            username: firstOf(["username", "login_name", "email"]),
            password: firstOf(["password"]),
            totp: firstOf(["totp", "otpauth"]),
            notes: firstOf(["notes", "comments", "note"]),
            fields: -1,
            folder: firstOf(["group", "folder"]),
            type: firstOf(["type"]),
        };
    }

    return {
        title: firstOf(["title", "name", "account", "service", "entry", "site_name", "app", "item"]),
        url: firstOf(["url", "urls", "website", "web_site", "site", "uri", "login_uri", "homepage", "host", "domain", "link"]),
        username: firstOf(["username", "user_name", "user", "email", "e_mail", "email_address", "login", "login_name", "login_username", "user_id", "account_name"]),
        password: firstOf(["password", "pass", "passwd", "pwd", "passphrase", "login_password", "secret"]),
        totp: firstOf(["totp", "otpauth", "one_time_password", "otp", "2fa", "login_totp", "authenticator"]),
        notes: firstOf(["notes", "note", "comments", "comment", "description", "memo", "extra"]),
        fields: firstOf(["fields"]),
        folder: firstOf(["folder", "group", "category", "vault"]),
        type: firstOf(["type"]),
    };
}

function cellAt(row, idx) {
    if (idx < 0 || idx >= row.length) return "";
    return typeof row[idx] === "string" ? row[idx] : String(row[idx] ?? "");
}

function cleanTitleText(raw) {
    return String(raw ?? "")
        .replace(/[\u0000-\u001f\u007f]+/g, " ")
        .replace(/\s+/g, " ")
        .trim();
}

function deriveFallbackTitle(url, username) {
    const rawUrl = String(url || "").trim();
    if (rawUrl) {
        try {
            const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawUrl)
                ? rawUrl
                : `https://${rawUrl}`;
            const host = new URL(withScheme).hostname.replace(/^www\./i, "");
            if (host) return cleanTitleText(host);
        } catch {
            // Fall through to username / default label.
        }
    }
    const cleanUser = cleanTitleText(username);
    if (cleanUser) return cleanUser;
    return "Imported Note";
}

function deduplicateEntryTitles(entries) {
    const baseCounts = new Map();
    for (const entry of entries) {
        const key = entry.title.toLowerCase();
        baseCounts.set(key, (baseCounts.get(key) || 0) + 1);
    }

    // First pass: disambiguate colliding titles with username when available,
    // e.g. "GitHub" -> "GitHub (user@example.com)".
    const disambiguated = entries.map((entry) => {
        const key = entry.title.toLowerCase();
        if ((baseCounts.get(key) || 0) > 1) {
            const userHint = cleanTitleText(entry.username);
            if (userHint) {
                return { ...entry, title: `${entry.title} (${userHint})` };
            }
        }
        return entry;
    });

    // Second pass: guarantee 100% case-insensitive uniqueness with numeric suffixes.
    const usedLower = new Set();
    return disambiguated.map((entry) => {
        let candidate = entry.title;
        if (usedLower.has(candidate.toLowerCase())) {
            let n = 2;
            while (usedLower.has(`${candidate} (${n})`.toLowerCase())) {
                n++;
            }
            candidate = `${candidate} (${n})`;
        }
        usedLower.add(candidate.toLowerCase());
        return candidate === entry.title ? entry : { ...entry, title: candidate };
    });
}

/**
 * Parse a password manager CSV strictly in RAM into normalized eNotesMgr import
 * entries, skipping empty rows and unsupported non-login types (while importing
 * secure notes such as Bitwarden type === "note" cleanly).
 *
 * @param {string} csvText
 * @returns {{
 *   dialect: "chrome"|"bitwarden"|"1password"|"keepass"|"generic",
 *   entries: Array<{ id: string, title: string, url: string, username: string, password: string, totp: string, notes: string, folder: string }>,
 *   skippedCount: number
 * }}
 */
export function parsePasswordManagerCsv(csvText) {
    const { headers, rows } = parseCsvRfc4180(csvText);
    if (headers.length === 0) {
        throw new Error("CSV file is empty or missing a header row.");
    }

    const dialect = detectCsvDialect(headers);
    if (!dialect) {
        throw new Error(
            "Unrecognized CSV format. Expected headers from Chrome, Bitwarden, 1Password, KeePass/KeePassXC, or a standard password CSV."
        );
    }

    const cols = buildColumnMap(headers, dialect);
    const rawEntries = [];
    let skippedCount = 0;

    for (const row of rows) {
        if (isBlankRow(row)) {
            skippedCount++;
            continue;
        }

        const rowType = cellAt(row, cols.type).trim().toLowerCase();
        if (rowType && !ALLOWED_ROW_TYPES.has(rowType)) {
            skippedCount++;
            continue;
        }

        const rawTitle = cleanTitleText(cellAt(row, cols.title));
        const url = cellAt(row, cols.url).trim();
        const username = cellAt(row, cols.username).trim();
        const rawPassword = cellAt(row, cols.password);
        const password = rawPassword.trim().length > 0 ? rawPassword : "";
        const totp = cellAt(row, cols.totp).trim();
        const folder = cleanTitleText(cellAt(row, cols.folder));

        const notesMain = cellAt(row, cols.notes).replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
        const fieldsExtra = cellAt(row, cols.fields).replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
        const notes = [notesMain, fieldsExtra].filter(Boolean).join("\n");

        const hasPayload = Boolean(url || username || password || totp || notes);
        if (!hasPayload) {
            skippedCount++;
            continue;
        }

        const title = rawTitle || deriveFallbackTitle(url, username);
        rawEntries.push({
            id: `csv-${rawEntries.length + 1}`,
            title,
            url,
            username,
            password,
            totp,
            notes,
            folder,
        });
    }

    const entries = deduplicateEntryTitles(rawEntries);
    return {
        dialect,
        entries,
        skippedCount,
    };
}

function formatMaskedPasswordHtml(password) {
    // eNotesMgr's inline ||secret|| runtime parser matches /||([^\n|]+)||/g.
    // Use ||...|| for standard passwords and fall back to <span class="secret-mask">
    // only when a password literally contains '|' or a line break so it stays masked.
    if (/[|\r\n]/.test(password)) {
        const safe = escapeHtml(password).replace(/\r\n|\r|\n/g, "<br>");
        return `<span class="secret-mask">${safe}</span>`;
    }
    return `||${escapeHtml(password)}||`;
}

/**
 * Format a single normalized CSV import entry as 100% XSS-safe note HTML with
 * labeled lines that integrate seamlessly with eNotesMgr's Quick-Copy,
 * Actionable Links, Login Combo, Live 2FA, and Inline Secret Masking.
 *
 * @param {{
 *   title?: string,
 *   url?: string,
 *   username?: string,
 *   password?: string,
 *   totp?: string,
 *   notes?: string,
 *   folder?: string
 * }} entry
 * @returns {string}
 */
export function formatEntryAsNoteHtml(entry) {
    if (!entry || typeof entry !== "object") {
        return "";
    }

    const parts = [];
    const title = typeof entry.title === "string" ? entry.title.trim() : "";
    const folder = typeof entry.folder === "string" ? entry.folder.trim() : "";
    const url = typeof entry.url === "string" ? entry.url.trim() : "";
    const username = typeof entry.username === "string" ? entry.username.trim() : "";
    const password = typeof entry.password === "string" && entry.password.trim().length > 0
        ? entry.password
        : "";
    const totp = typeof entry.totp === "string" ? entry.totp.trim() : "";
    const notes = typeof entry.notes === "string"
        ? entry.notes.replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim()
        : "";

    if (title) {
        parts.push(`<h3>${escapeHtml(title)}</h3>`);
    }
    if (folder) {
        parts.push(`<div>Folder: ${escapeHtml(folder)}</div>`);
    }
    if (url) {
        parts.push(`<div>URL: ${escapeHtml(url)}</div>`);
    }
    if (username) {
        parts.push(`<div>Username: ${escapeHtml(username)}</div>`);
    }
    if (password) {
        parts.push(`<div>Password: ${formatMaskedPasswordHtml(password)}</div>`);
    }
    if (totp) {
        parts.push(`<div>TOTP: ${escapeHtml(totp)}</div>`);
    }
    if (notes) {
        const lines = notes.split("\n");
        parts.push(`<div>Notes: ${escapeHtml(lines[0])}</div>`);
        for (let i = 1; i < lines.length; i++) {
            const line = lines[i];
            parts.push(line.length > 0 ? `<div>${escapeHtml(line)}</div>` : "<div><br></div>");
        }
    }

    return parts.join("\n");
}

/**
 * Format multiple normalized CSV entries into a single combined eNotesMgr note,
 * cleanly separated by horizontal rules and 100% XSS-escaped.
 *
 * @param {Array<object>} entries
 * @param {string} [title="Imported Passwords"]
 * @returns {string}
 */
export function formatCombinedEntriesAsNoteHtml(entries, title = "Imported Passwords") {
    const safeTitle = typeof title === "string" && title.trim()
        ? title.trim()
        : "Imported Passwords";
    const heading = `<h2>${escapeHtml(safeTitle)}</h2>`;

    if (!Array.isArray(entries) || entries.length === 0) {
        return heading;
    }

    const blocks = entries
        .map((entry) => formatEntryAsNoteHtml(entry))
        .filter((html) => html.length > 0);

    if (blocks.length === 0) {
        return heading;
    }

    return `${heading}\n${blocks.join("\n<hr>\n")}`;
}
