// Public-suffix-aware anti-phishing domain matching, multi-login free-flowing
// note extraction, and lossless Login Template conversion for eNotesMgr.
// Pure ESM, zero external dependencies, zero DOM requirements, zero unsafe
// innerHTML sinks; compatible with modern browsers and Node 22.

import { isPreviousPasswordLabel, parseTotpLine } from "./smartNote.js";
import { isSensitiveContent } from "./sensitiveNote.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    // India (NIXI + RBI/IDRBT .bank.in / .fin.in)
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in",
    "res.in", "firm.in", "gen.in", "ind.in", "mil.in",
    "bank.in", "fin.in",
    "com.in", "biz.in", "info.in", "me.in", "coop.in", "post.in", "int.in",
    "er.in", "cs.in", "dr.in", "pg.in", "pro.in", "tv.in", "travel.in",
    "ai.in", "io.in", "am.in", "5g.in", "6g.in", "business.in", "internet.in",
    "bihar.in", "delhi.in", "gujarat.in", "up.in", "ca.in", "cn.in", "uk.in", "us.in",
    // United Kingdom
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "plc.uk", "ltd.uk",
    "nhs.uk", "police.uk", "sch.uk",
    // Australia & New Zealand
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
    "co.nz", "org.nz", "govt.nz", "net.nz", "ac.nz", "school.nz", "mil.nz",
    "iwi.nz", "geek.nz", "gen.nz", "kiwi.nz", "maori.nz",
    // Japan
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "ad.jp",
    // East & South Asia
    "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg", "per.sg",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk", "idv.hk",
    "com.tw", "org.tw", "gov.tw", "net.tw", "edu.tw", "idv.tw",
    "com.cn", "org.cn", "gov.cn", "net.cn", "edu.cn", "ac.cn", "mil.cn",
    "co.kr", "or.kr", "go.kr", "ne.kr", "ac.kr", "re.kr", "mil.kr",
    "com.bd", "org.bd", "gov.bd", "edu.bd", "net.bd",
    "com.pk", "org.pk", "gov.pk", "edu.pk", "net.pk",
    "com.lk", "org.lk", "gov.lk", "edu.lk",
    "com.np", "org.np", "gov.np", "edu.np",
    // Southeast Asia (Malaysia, Philippines, Indonesia, Thailand, Vietnam)
    "com.my", "org.my", "gov.my", "net.my", "edu.my", "mil.my",
    "com.ph", "org.ph", "gov.ph", "net.ph", "edu.ph", "mil.ph", "ngo.ph",
    "co.id", "or.id", "go.id", "ac.id", "web.id", "net.id", "mil.id", "sch.id", "biz.id", "my.id",
    "co.th", "or.th", "go.th", "ac.th", "in.th", "net.th", "mi.th",
    "com.vn", "org.vn", "gov.vn", "net.vn", "edu.vn",
    // Middle East & Africa
    "com.sa", "org.sa", "gov.sa", "edu.sa", "net.sa",
    "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
    "com.eg", "org.eg", "gov.eg", "edu.eg", "net.eg",
    "com.ng", "org.ng", "gov.ng", "edu.ng", "net.ng",
    "co.ke", "or.ke", "go.ke", "ac.ke",
    "co.tz", "co.ug", "co.zw",
    "co.za", "org.za", "gov.za", "net.za", "edu.za", "ac.za", "web.za",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
    // Americas & Europe
    "com.br", "org.br", "gov.br", "net.br", "edu.br", "mil.br", "b.br", "fin.br",
    "ind.br", "inf.br", "adv.br", "eng.br", "med.br", "app.br", "dev.br",
    "com.mx", "org.mx", "gob.mx", "net.mx", "edu.mx",
    "com.ar", "org.ar", "gob.ar", "gov.ar", "edu.ar", "net.ar",
    "com.co", "org.co", "gov.co", "edu.co", "net.co",
    "com.pe", "org.pe", "gob.pe", "edu.pe",
    "com.uy", "com.ec", "com.ve", "co.ve",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "com.tr", "org.tr", "gov.tr", "net.tr", "edu.tr", "bel.tr", "pol.tr",
    "k12.tr", "av.tr", "dr.tr", "gen.tr", "biz.tr", "info.tr", "web.tr",
    "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
    "com.es", "nom.es", "org.es", "gob.es", "edu.es",
    "com.pt", "org.pt", "gov.pt", "edu.pt",
    "com.gr", "org.gr", "gov.gr", "edu.gr", "net.gr",
    "com.ru", "org.ru", "net.ru", "pp.ru",
]);

const GENERIC_DOMAIN_LABELS = new Set([
    "bank", "login", "portal", "mail", "account", "web", "app", "www",
    "online", "secure", "auth", "signin", "signup", "netbanking", "site",
    "home", "info", "store", "shop", "cloud", "pay", "card",
]);

const TITLE_NOISE_WORDS = new Set([
    "copy", "old", "new", "backup", "login", "account", "password",
    "passwords", "notes", "note", "credentials", "creds", "personal",
    "work", "my", "the",
]);

const KNOWN_BRAND_SUFFIXES = new Set([
    "bank", "card", "pay", "mail", "india", "net", "online", "group",
    "fin", "sec", "direct", "banking", "corp", "app", "web",
]);

const NON_DOMAIN_FILE_EXTENSIONS = new Set([
    "txt", "pdf", "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico",
    "csv", "json", "xml", "html", "htm", "js", "mjs", "cjs", "ts", "css",
    "md", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt",
    "zip", "tar", "gz", "rar", "7z", "mp3", "mp4", "wav", "ogg", "webm",
    "pem", "key", "crt", "cer", "p12", "pfx", "kdbx", "enc", "bak", "log",
    "ini", "cfg", "conf", "yml", "yaml", "exe", "apk", "dmg", "iso", "ics",
    "sensitive",
]);

const URL_LABEL_RE =
    /^(?:website|url|site|login(?:\s*url)?|portal|host(?:\s*\/\s*endpoint)?|endpoint|link|app(?:\s*url)?|web(?:\s*site|\s*address)?|domain)$/i;

const USERNAME_LABEL_RE =
    /^(?:(?:login|account|app|web|portal|site|work|personal|net\s*banking|online)\s+)?(?:user\s*(?:name|id)?|login(?:\s*(?:id|name))?|e-?mail(?:\s*(?:address|id))?|account\s*(?:id|name)|customer\s*id|client\s*id|member\s*id|crn|handle|uid|id)$/i;

const NON_USERNAME_LABEL_RE =
    /\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|token|api\s*key|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\s*card|amex|rupay|debit|credit|cvv|cvc|pan|passport|ssn|aadhaar|aadhar|ifsc|micr|swift|iban|routing|account\s*(?:number|no\.?|#)|a\/c|url|website|link|phone|mobile|helpline|customer\s*care|address|expiry|expires|issued|previous|old|former|archived|security\s*question|hint|answer)\b/i;

const PASSWORD_LABEL_RE =
    /^(?:(?:login|account|app|web|portal|master|user|site|net\s*banking|sign[- ]?in|online)\s+)?(?:password|passphrase|passcode|passwd|pwd|pass)$|^(?:login|app|web|portal|net\s*banking)\s+pin$/i;

const NON_PASSWORD_LABEL_RE =
    /\b(?:previous|old|former|archived|expired|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\s*card|amex|rupay|debit|credit|cvv|cvc|card\s*pin|atm\s*pin|debit\s*pin|credit\s*pin|upi\s*pin|sim\s*pin|pan|passport|ssn|aadhaar|aadhar|ifsc|micr|swift|iban|account\s*(?:number|no\.?|#)|a\/c|routing|sort\s*code|hint|question|security\s*question|answer|policy|expiry|expires|expiration|manager|reset|url|website|link|customer\s*care|helpline)\b/i;

const TOTP_LABEL_HINT_RE = /\b(?:2fa|totp|otp|authenticator)\b/i;

const PLACEHOLDER_PASSWORDS = new Set([
    "password", "your-password", "your_password", "your password",
    "enter-password", "enter password", "my-password", "my password",
    "password-placeholder", "placeholder", "secret", "passcode",
    "passphrase", "tbd", "todo", "n/a", "na", "none", "xxxx",
]);

const PLACEHOLDER_USERNAMES = new Set([
    "username", "user", "your-username", "your_username", "your username",
    "email", "your-email", "your_email", "your email",
    "email@example.com", "user@example.com", "name@example.com",
    "your-email@example.com", "login", "account", "tbd", "todo",
    "n/a", "na", "none", "placeholder",
]);

const BARE_EMAIL_LINE_RE =
    /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$/;

const HTTP_URL_INLINE_RE = /(?<![A-Za-z0-9])https?:\/\/[^\s<>"'`]+/gi;
const UNSAFE_SCHEME_SPAN_RE =
    /(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem|chrome|about|mailto|otpauth):[^\s]+/gi;

const NAMED_ENTITIES = Object.freeze({
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
    ndash: "\u2013",
    mdash: "\u2014",
    hellip: "\u2026",
    bull: "\u2022",
    copy: "\u00a9",
    reg: "\u00ae",
    trade: "\u2122",
});

const ENTITY_RE = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));/g;

// Strict allowlist sanitizer tables (Node 22 + Browser parity, zero DOM needed).
const SANITIZE_DROP_TAGS = new Set([
    "script", "style", "iframe", "object", "embed", "applet",
    "svg", "math", "form", "link", "meta", "base", "noscript",
    "template", "textarea", "select", "button", "option",
    "video", "source", "track",
]);

const SANITIZE_ALLOWED_TAGS = new Set([
    "a", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
    "sub", "sup", "code", "pre", "p", "div", "br", "hr",
    "ul", "ol", "li", "blockquote",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "span", "img", "audio", "input",
    "table", "thead", "tbody", "tr", "td", "th",
]);

const SANITIZE_VOID_TAGS = new Set(["br", "hr", "img", "input"]);

const ALL_HTML_VOID_TAGS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
]);

const SANITIZE_ALLOWED_CLASSES_BY_TAG = Object.freeze({
    span: new Set(["secret-mask"]),
    code: new Set(["mono-inline"]),
    div: new Set(["media-embed", "checklist-row"]),
});

const BLOCK_BOUNDARY_TAGS = new Set([
    "address", "article", "aside", "blockquote", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
    "tfoot", "th", "thead", "tr", "ul",
]);

const HEADING_TAGS = new Set(["h1", "h2", "h3", "h4", "h5", "h6"]);

const SAFE_LINK_PROTOCOLS = new Set(["https:", "http:", "mailto:", "tel:"]);

const GENERIC_TEMPLATE_HEADING_RE = /^login\s*(?:\/\s*account)?(?:\s+\d+)?$/i;
const EMPTY_NOTES_HEADER_RE = /^notes?\s*[:=]?\s*$/i;
const TEXT_DIVIDER_RE = /^[-=*_]{3,}$/;
const MARKDOWN_HEADING_RE = /^#{1,4}\s+(.+?)(?:\s+#{1,4})?$/;
const EQUALS_HEADING_RE = /^={2,}\s*(.+?)\s*={2,}$/;

const STANDALONE_TOTP_LABEL_RE =
    /^(?:2fa|totp|otp|authenticator|mfa)(?:\s+(?:secret|key|code|seed|uri|token|setup))?$/i;

const INDIAN_IFSC_RE = /^[A-Z]{4}0[A-Z0-9]{6}$/;
const INDIAN_PAN_RE = /^[A-Z]{5}[0-9]{4}[A-Z]$/;

const ISO_DATE_RE = /^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$/;
const DMY_DATE_RE = /^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}$/;
const MONTH_YEAR_DATE_RE = /^(?:\d{4}[-/]\d{1,2}|\d{1,2}[-/]\d{4})$/;
const ISO_DATETIME_RE =
    /^\d{4}-\d{2}-\d{2}[T_]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/i;
const TIME_TOKEN_RE = /^\d{1,2}:\d{2}(?::\d{2})?(?:[ap]m)?$/i;
const NAMED_MONTH_DATE_RE =
    /^(?:\d{1,2}[-./]?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[-./]?\d{2,4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[-./]?\d{1,2}[-./]?\d{2,4})$/i;

const CURRENCY_TOKEN_RE =
    /^(?:-?[+$£€¥₹]\d[\d,.]*%?|-?\d[\d,.]*%|(?:USD|INR|EUR|GBP|AUD|CAD|JPY|RS\.?)\d[\d,.]*)$/i;
const PHONE_LIKE_TOKEN_RE = /^[+]?(?:\(\d{1,5}\)|\d{1,5})(?:[-.]?\d{2,6}){1,4}$/;
const MASKED_PLACEHOLDER_TOKEN_RE =
    /^(?:(?:x{3,}|[*•●▪◦]{3,})[-_.]?[A-Za-z0-9]*|[A-Za-z0-9]*[-_.]?(?:x{4,}|[*•●▪◦]{4,}))$/i;

const PASSWORD_SYMBOL_RE = /[!@#$%^&*_\-+=?~]/;
const UNLABELED_USERNAME_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._@+-]{2,47}$/;

const COMMON_WEB_TLDS = new Set([
    "com", "org", "net", "edu", "gov", "mil", "int",
    "io", "co", "app", "dev", "ai", "me", "tv", "cc", "gg", "sh", "so", "to", "ly",
    "uk", "us", "ca", "au", "nz", "de", "fr", "nl", "ch", "se", "no", "fi", "dk",
    "it", "es", "pt", "pl", "cz", "at", "be", "ie", "in", "jp", "kr", "cn", "hk",
    "tw", "sg", "my", "ph", "id", "th", "vn", "br", "mx", "ar", "cl", "za", "il",
    "tr", "ua", "ru", "ae", "sa",
    "info", "biz", "xyz", "site", "online", "store", "shop", "cloud", "tech",
    "bank", "finance", "pay", "live", "pro", "page", "link", "click", "work",
    "world", "global", "digital", "services", "solutions", "systems", "network",
    "email", "mail", "ac", "localhost",
]);

const GENERIC_NON_USERNAME_WORDS = new Set([
    "the", "and", "for", "with", "from", "this", "that", "these", "those",
    "have", "has", "had", "are", "was", "were", "will", "would", "could", "should",
    "not", "but", "all", "any", "can", "out", "new", "old", "yes", "nah",
    "test", "testing", "sample", "example", "demo", "temp", "tmp",
    "note", "notes", "memo", "memos", "reminder", "reminders", "draft",
    "hello", "hi", "hey", "thanks", "thank", "please", "sorry", "welcome",
    "todo", "todos", "task", "tasks", "list", "lists", "checklist", "agenda",
    "meeting", "meetings",
    "milk", "bread", "eggs", "apples", "butter", "cheese", "coffee", "tea",
    "sugar", "rice", "water", "groceries", "grocery", "shopping",
    "lunch", "dinner", "breakfast",
    "none", "null", "undefined", "true", "false", "nan", "empty", "blank",
    "website", "url", "site", "link", "portal", "domain", "host",
    "username", "user", "login", "email", "password", "passphrase", "passcode",
    "passwd", "pwd", "pass", "secret", "pin", "otp", "totp", "2fa",
    "bank", "banking", "account", "accounts", "card", "cards", "credit", "debit",
    "branch", "ifsc", "pan", "cvv", "aadhaar", "aadhar", "passport",
    "phone", "mobile", "address", "home", "work", "office", "personal",
    "private", "public", "misc", "other", "general", "info", "details", "summary",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december",
    "today", "tomorrow", "yesterday",
]);

// ============================================================================
// 1. Public-Suffix-Aware & Anti-Phishing Domain Matching
// ============================================================================

/**
 * Return true strictly for local loopback hosts ("localhost" or "127.0.0.1").
 * Rejects IPv6 loopback ("::1", "[::1]"), other 127.x addresses, and lookalikes.
 *
 * @param {string} host
 * @returns {boolean}
 */
export function isLoopbackHost(host) {
    if (typeof host !== "string" || CONTROL_CHAR_RE.test(host)) return false;
    const lower = host.trim().toLowerCase();
    if (!lower || /\s/.test(lower)) return false;
    const normalized = lower === "localhost." ? "localhost" : lower;
    return normalized === "localhost" || normalized === "127.0.0.1";
}

/**
 * Extract and normalize a safe hostname from a full http(s):// URL or a
 * schemeless domain/host[:port][/path] string.
 *
 * Strictly rejects unsafe schemes (javascript:, data:, file:, chrome:, about:,
 * mailto:, otpauth:, etc.), emails (user@domain.com), embedded userinfo,
 * control chars, internal spaces, backslashes, non-loopback IPv4/IPv6 literals
 * (e.g. 192.168.1.1, [::1]), obfuscated IPv4 encodings, non-ASCII/IDN hosts,
 * and punycode homograph labels (xn--... in any label).
 *
 * @param {string} rawUrlOrHost
 * @returns {string | null}
 */
export function extractHostname(rawUrlOrHost) {
    if (typeof rawUrlOrHost !== "string") return null;
    if (CONTROL_CHAR_RE.test(rawUrlOrHost)) return null;
    const trimmed = rawUrlOrHost.trim();
    if (!trimmed || /\s/.test(trimmed)) return null;

    let candidateUrl = "";
    let rawAuthority = "";

    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(trimmed);
    const afterColon = schemeMatch ? trimmed.slice(schemeMatch[0].length) : "";
    const leftScheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
    const isSchemelessHostPort = Boolean(
        schemeMatch &&
        (leftScheme === "localhost" || leftScheme.includes(".")) &&
        /^\d{1,5}(?:[/?#]|$)/.test(afterColon)
    );

    if (schemeMatch && !isSchemelessHostPort) {
        if (leftScheme !== "http" && leftScheme !== "https") return null;
        if (!afterColon.startsWith("//")) return null;
        const rest = afterColon.slice(2);
        if (!rest) return null;
        const authEnd = rest.search(/[/?#]/);
        rawAuthority = authEnd === -1 ? rest : rest.slice(0, authEnd);
        candidateUrl = trimmed;
    } else {
        if (trimmed.startsWith("/") || trimmed.startsWith("\\")) return null;
        const authEnd = trimmed.search(/[/?#]/);
        rawAuthority = authEnd === -1 ? trimmed : trimmed.slice(0, authEnd);
        candidateUrl = `https://${trimmed}`;
    }

    if (!rawAuthority) return null;

    // Strictly printable ASCII only (rejects IDN Unicode and fullwidth dot tricks),
    // and reject userinfo (@), backslashes, and IPv6 brackets.
    if (!/^[\x21-\x7e]+$/.test(rawAuthority)) return null;
    if (
        rawAuthority.includes("@") ||
        rawAuthority.includes("\\") ||
        rawAuthority.includes("[") ||
        rawAuthority.includes("]")
    ) {
        return null;
    }

    // Separate host and optional port on the raw authority before WHATWG URL parsing.
    let rawHost = rawAuthority;
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx !== -1) {
        if (rawAuthority.indexOf(":", colonIdx + 1) !== -1) return null;
        const portStr = rawAuthority.slice(colonIdx + 1);
        if (!/^\d{1,5}$/.test(portStr)) return null;
        const portNum = Number(portStr);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
        rawHost = rawAuthority.slice(0, colonIdx);
    }
    if (!rawHost) return null;

    let parsed;
    try {
        parsed = new URL(candidateUrl);
    } catch {
        return null;
    }
    if (parsed.username || parsed.password) return null;

    let hostname = (parsed.hostname || "").toLowerCase();
    let rawClean = rawHost.toLowerCase();
    if (!hostname) return null;

    // Strip at most one trailing DNS root dot from non-IPv4 hostnames.
    if (rawClean.endsWith(".") && rawClean !== "127.0.0.1.") {
        rawClean = rawClean.slice(0, -1);
    }
    if (hostname.endsWith(".")) {
        hostname = hostname.slice(0, -1);
    }

    // Reject parser differentials (obfuscated IPv4 like 0x7f000001 / 127.1 / 2130706433,
    // percent-encoded hosts, or punycode expansion).
    if (!hostname || hostname !== rawClean) return null;

    if (hostname === "localhost" || hostname === "127.0.0.1") {
        return hostname;
    }

    if (hostname.length > 253 || !hostname.includes(".")) return null;
    const labels = hostname.split(".");
    if (labels.length < 2) return null;

    for (const label of labels) {
        if (!label || label.length > 63) return null;
        if (label.startsWith("xn--")) return null;
        if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
    }

    // Require an alphabetic TLD (also rejects all numeric IPv4 literals like 192.168.1.1).
    const tld = labels[labels.length - 1];
    if (!/^[a-z]{2,63}$/.test(tld)) return null;

    return hostname;
}

/**
 * Extract the public-suffix-aware registrable domain (eTLD+1) from a URL or
 * hostname (e.g. "netbanking.hdfcbank.co.in" -> "hdfcbank.co.in").
 * Returns null for bare public suffixes ("co.in"), IP literals, loopback hosts
 * (handle via isLoopbackHost), punycode xn-- labels, or invalid hosts.
 *
 * @param {string} rawUrlOrHost
 * @returns {string | null}
 */
export function extractRegistrableDomain(rawUrlOrHost) {
    const hostname = extractHostname(rawUrlOrHost);
    if (!hostname || isLoopbackHost(hostname)) return null;

    const parts = hostname.split(".");
    if (parts.length < 2) return null;

    const tld = parts[parts.length - 1];
    if (tld === "localhost") return null;

    const lastTwo = `${parts[parts.length - 2]}.${tld}`;
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
        if (parts.length < 3) return null;
        return `${parts[parts.length - 3]}.${lastTwo}`;
    }

    return lastTwo;
}

/**
 * Anti-phishing domain match between a browser page hostname and a stored login
 * URL or domain.
 * Returns true ONLY when both normalize to the exact same loopback host OR to
 * identical non-punycode registrable domains (eTLD+1).
 *
 * @param {string} pageHostname
 * @param {string} loginUrlOrDomain
 * @returns {boolean}
 */
export function matchDomainToLogin(pageHostname, loginUrlOrDomain) {
    const pageHost = extractHostname(pageHostname);
    const loginHost = extractHostname(loginUrlOrDomain);
    if (!pageHost || !loginHost) return false;

    if (isLoopbackHost(pageHost) || isLoopbackHost(loginHost)) {
        return isLoopbackHost(pageHost) && isLoopbackHost(loginHost) && pageHost === loginHost;
    }

    const pageReg = extractRegistrableDomain(pageHost);
    const loginReg = extractRegistrableDomain(loginHost);
    return Boolean(pageReg && loginReg && pageReg === loginReg);
}

function tokenizeNoteTitleForBrand(noteTitle) {
    if (typeof noteTitle !== "string" || !noteTitle.trim()) return [];
    const normalized = noteTitle
        .normalize("NFKD")
        .replace(/[\u0300-\u036f]/g, "")
        .toLowerCase()
        .replace(/['\u2019]/g, "")
        .replace(/[^a-z0-9]+/g, " ")
        .trim();
    if (!normalized) return [];
    return normalized
        .split(/\s+/)
        .filter((tok) => tok && !TITLE_NOISE_WORDS.has(tok));
}

/**
 * Conservative title-brand fallback matching for free-flowing notes that lack
 * an explicit Website: field (e.g. note titled "HDFC Bank" -> "hdfcbank.co.in").
 * Always returns `{ matched, matchType: "title", brand }` and NEVER promotes
 * to matchType "domain".
 *
 * @param {string} noteTitle
 * @param {string} pageHostname
 * @returns {{ matched: boolean, matchType: "title", brand: string | null }}
 */
export function matchTitleBrandToHostname(noteTitle, pageHostname) {
    const noMatch = { matched: false, matchType: "title", brand: null };
    if (typeof noteTitle !== "string" || !noteTitle.trim()) return noMatch;

    const regDomain = extractRegistrableDomain(pageHostname);
    if (!regDomain) return noMatch;

    const primaryLabel = regDomain.split(".")[0];
    if (!primaryLabel || primaryLabel.length < 3 || GENERIC_DOMAIN_LABELS.has(primaryLabel)) {
        return noMatch;
    }

    const tokens = tokenizeNoteTitleForBrand(noteTitle);
    if (tokens.length === 0) return noMatch;

    // Rule 1: A non-generic title token equals the full primary domain label.
    for (const tok of tokens) {
        if (!GENERIC_DOMAIN_LABELS.has(tok) && tok === primaryLabel) {
            return { matched: true, matchType: "title", brand: primaryLabel };
        }
    }

    // Rule 2: Concatenating consecutive title tokens (including at least one
    // distinctive non-generic token) equals the primary domain label.
    for (let i = 0; i < tokens.length; i++) {
        let joined = tokens[i];
        let hasDistinctive = !GENERIC_DOMAIN_LABELS.has(tokens[i]);
        for (let j = i + 1; j < tokens.length && j < i + 4; j++) {
            joined += tokens[j];
            if (!GENERIC_DOMAIN_LABELS.has(tokens[j])) hasDistinctive = true;
            if (joined.length > primaryLabel.length) break;
            if (joined === primaryLabel && hasDistinctive) {
                return { matched: true, matchType: "title", brand: primaryLabel };
            }
        }
    }

    // Rule 3: A distinctive title token (len >= 4, non-generic) matches the start
    // of primaryLabel followed immediately by a known brand suffix.
    for (const tok of tokens) {
        if (tok.length < 4 || GENERIC_DOMAIN_LABELS.has(tok)) continue;
        if (primaryLabel.startsWith(tok) && primaryLabel.length > tok.length) {
            const suffix = primaryLabel.slice(tok.length);
            if (KNOWN_BRAND_SUFFIXES.has(suffix)) {
                return { matched: true, matchType: "title", brand: primaryLabel };
            }
        }
    }

    return noMatch;
}

// ============================================================================
// 2. Pure-JS Allowlist HTML Sanitizer & Entity / Block Parser
// ============================================================================

function decodeHtmlEntities(str) {
    if (typeof str !== "string" || str.indexOf("&") === -1) return str || "";
    return str.replace(ENTITY_RE, (full, hex, dec, name) => {
        if (hex !== undefined) {
            const cp = parseInt(hex, 16);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        if (dec !== undefined) {
            const cp = parseInt(dec, 10);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        const key = name.toLowerCase();
        return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, key)
            ? NAMED_ENTITIES[key]
            : full;
    });
}

function escapeHtml(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function escapeAttr(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/"/g, "&quot;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
}

function findTagEnd(html, startIdx) {
    let quote = null;
    for (let i = startIdx; i < html.length; i++) {
        const ch = html[i];
        if (quote) {
            if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === ">") {
            return i;
        }
    }
    return -1;
}

function parseTagAttributes(attrStr) {
    const attrs = new Map();
    if (!attrStr) return attrs;
    const re = /([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let m;
    while ((m = re.exec(attrStr)) !== null) {
        const key = m[1].toLowerCase();
        const rawVal = m[2] ?? m[3] ?? m[4] ?? "";
        if (!attrs.has(key)) {
            attrs.set(key, decodeHtmlEntities(rawVal));
        }
    }
    return attrs;
}

function isSafeImageDataUrl(src) {
    if (typeof src !== "string" || CONTROL_CHAR_RE.test(src)) return false;
    const trimmed = src.trim();
    if (!/^data:image\//i.test(trimmed)) return false;
    if (/^data:image\/svg/i.test(trimmed)) return false;
    return true;
}

function isSafeAudioDataUrl(src) {
    if (typeof src !== "string" || CONTROL_CHAR_RE.test(src)) return false;
    return /^data:audio\//i.test(src.trim());
}

function parseSafeLinkHref(rawHref) {
    if (typeof rawHref !== "string" || CONTROL_CHAR_RE.test(rawHref)) return null;
    const trimmed = rawHref.trim();
    if (!trimmed) return null;
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return null;
    }
    if (!SAFE_LINK_PROTOCOLS.has(parsed.protocol)) return null;
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        if (!parsed.hostname) return null;
    } else if (parsed.protocol === "mailto:") {
        const addr = parsed.pathname.trim();
        if (!addr || !addr.includes("@")) return null;
    } else if (parsed.protocol === "tel:") {
        const num = parsed.pathname.trim();
        if (!num || !/\d/.test(num)) return null;
    }
    return parsed.href;
}

function skipDropSubtree(html, tag, tagEnd, selfClosing) {
    if (selfClosing) return tagEnd + 1;
    const len = html.length;
    const openRe = new RegExp(`^<${tag}(?=[\\s/>])`, "i");
    const closeRe = new RegExp(`^</${tag}\\s*>`, "i");
    let depth = 1;
    let i = tagEnd + 1;

    while (i < len && depth > 0) {
        const lt = html.indexOf("<", i);
        if (lt === -1) return len;
        if (html.startsWith("<!--", lt)) {
            const cEnd = html.indexOf("-->", lt + 4);
            i = cEnd === -1 ? len : cEnd + 3;
            continue;
        }
        const slice = html.slice(lt);
        if (closeRe.test(slice)) {
            const end = findTagEnd(html, lt + 2);
            if (end === -1) return len;
            depth--;
            i = end + 1;
            continue;
        }
        if (tag !== "script" && tag !== "style" && openRe.test(slice)) {
            const end = findTagEnd(html, lt + 1);
            if (end === -1) return len;
            const attrPart = html.slice(lt + 1 + tag.length, end);
            if (!/\/\s*$/.test(attrPart)) depth++;
            i = end + 1;
            continue;
        }
        i = lt + 1;
    }
    return i;
}

/**
 * Pure-JS strict allowlist HTML sanitizer (zero DOM dependencies).
 * Drops dangerous subtrees (<script>, <style>, <iframe>, <svg>, <object>,
 * <embed>, etc.), strips all on* / style / dangerous attributes, rejects
 * javascript:/data:image/svg+xml URLs, and preserves safe text, formatting,
 * .secret-mask spans, raster data:image/* <img> tags, safe <a href> links,
 * checklists, and tables.
 */
function sanitizeHtmlFragment(dirtyHtml) {
    if (typeof dirtyHtml !== "string" || !dirtyHtml) return "";

    let out = "";
    const openAllowed = [];
    const len = dirtyHtml.length;
    let i = 0;

    while (i < len) {
        const lt = dirtyHtml.indexOf("<", i);
        if (lt === -1) {
            out += dirtyHtml.slice(i);
            break;
        }
        if (lt > i) {
            out += dirtyHtml.slice(i, lt);
        }

        // Drop HTML comments.
        if (dirtyHtml.startsWith("<!--", lt)) {
            const close = dirtyHtml.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }

        // Drop declarations / processing instructions.
        if (dirtyHtml[lt + 1] === "!" || dirtyHtml[lt + 1] === "?") {
            const end = findTagEnd(dirtyHtml, lt + 2);
            i = end === -1 ? len : end + 1;
            continue;
        }

        // Closing tag.
        if (dirtyHtml[lt + 1] === "/") {
            const end = findTagEnd(dirtyHtml, lt + 2);
            if (end === -1) break;
            const closeName = dirtyHtml.slice(lt + 2, end).trim().split(/\s+/)[0].toLowerCase();
            if (SANITIZE_ALLOWED_TAGS.has(closeName) && !SANITIZE_VOID_TAGS.has(closeName)) {
                const idx = openAllowed.lastIndexOf(closeName);
                if (idx !== -1) {
                    while (openAllowed.length > idx) {
                        out += `</${openAllowed.pop()}>`;
                    }
                }
            }
            i = end + 1;
            continue;
        }

        // Opening tag.
        const nameMatch = /^<([A-Za-z][A-Za-z0-9:-]*)/.exec(dirtyHtml.slice(lt));
        if (!nameMatch) {
            out += "&lt;";
            i = lt + 1;
            continue;
        }

        const tag = nameMatch[1].toLowerCase();
        const tagEnd = findTagEnd(dirtyHtml, lt + nameMatch[0].length);
        if (tagEnd === -1) break;

        const attrStr = dirtyHtml.slice(lt + nameMatch[0].length, tagEnd);
        const selfClosing = /\/\s*$/.test(attrStr) || ALL_HTML_VOID_TAGS.has(tag);

        if (SANITIZE_DROP_TAGS.has(tag)) {
            i = skipDropSubtree(dirtyHtml, tag, tagEnd, selfClosing);
            continue;
        }

        if (!SANITIZE_ALLOWED_TAGS.has(tag)) {
            i = tagEnd + 1;
            continue;
        }

        const attrs = parseTagAttributes(attrStr);

        if (tag === "a") {
            const safeHref = parseSafeLinkHref(attrs.get("href") || "");
            if (safeHref) {
                out += `<a href="${escapeAttr(safeHref)}" rel="noopener noreferrer">`;
                if (!selfClosing) openAllowed.push("a");
                else out += "</a>";
            }
            i = tagEnd + 1;
            continue;
        }

        if (tag === "img") {
            const src = attrs.get("src") || "";
            if (isSafeImageDataUrl(src)) {
                const alt = attrs.has("alt") ? ` alt="${escapeAttr(attrs.get("alt"))}"` : "";
                out += `<img src="${escapeAttr(src.trim())}"${alt}>`;
            }
            i = tagEnd + 1;
            continue;
        }

        if (tag === "audio") {
            const src = attrs.get("src") || "";
            if (isSafeAudioDataUrl(src)) {
                out += `<audio src="${escapeAttr(src.trim())}" controls="">`;
                if (!selfClosing) openAllowed.push("audio");
                else out += "</audio>";
            }
            i = tagEnd + 1;
            continue;
        }

        if (tag === "input") {
            const type = (attrs.get("type") || "").trim().toLowerCase();
            if (type === "checkbox") {
                const checked = attrs.has("checked") ? ' checked=""' : "";
                const rawCls = (attrs.get("class") || "").trim().split(/\s+/);
                const cls = rawCls.includes("checklist-box") ? ' class="checklist-box"' : "";
                out += `<input type="checkbox"${checked}${cls}>`;
            }
            i = tagEnd + 1;
            continue;
        }

        const allowedClassesForTag = Object.prototype.hasOwnProperty.call(
            SANITIZE_ALLOWED_CLASSES_BY_TAG,
            tag
        )
            ? SANITIZE_ALLOWED_CLASSES_BY_TAG[tag]
            : null;
        const keptClasses = [];
        const seenCls = new Set();
        if (allowedClassesForTag) {
            const rawClass = attrs.get("class") || "";
            for (const cls of rawClass.trim().split(/\s+/)) {
                if (allowedClassesForTag.has(cls) && !seenCls.has(cls)) {
                    seenCls.add(cls);
                    keptClasses.push(cls);
                }
            }
        }

        let cleanAttrs = "";
        if (keptClasses.length > 0) {
            cleanAttrs += ` class="${escapeAttr(keptClasses.join(" "))}"`;
        }
        if (
            tag === "div" &&
            keptClasses.includes("media-embed") &&
            (attrs.get("contenteditable") || "").trim().toLowerCase() === "false"
        ) {
            cleanAttrs += ' contenteditable="false"';
        }

        if (SANITIZE_VOID_TAGS.has(tag)) {
            out += `<${tag}${cleanAttrs}>`;
        } else {
            out += `<${tag}${cleanAttrs}>`;
            openAllowed.push(tag);
        }

        i = tagEnd + 1;
    }

    while (openAllowed.length > 0) {
        out += `</${openAllowed.pop()}>`;
    }

    return out;
}

function stripTagsToPlainText(fragment) {
    if (typeof fragment !== "string" || !fragment) return "";
    let out = "";
    let i = 0;
    const len = fragment.length;
    while (i < len) {
        const lt = fragment.indexOf("<", i);
        if (lt === -1) {
            out += fragment.slice(i);
            break;
        }
        if (lt > i) out += fragment.slice(i, lt);
        if (fragment.startsWith("<!--", lt)) {
            const close = fragment.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }
        const nameMatch = /^<([A-Za-z][A-Za-z0-9:-]*)/.exec(fragment.slice(lt));
        const end = findTagEnd(fragment, lt + 1);
        if (end === -1) {
            out += fragment.slice(lt);
            break;
        }
        if (nameMatch) {
            const tag = nameMatch[1].toLowerCase();
            const attrStr = fragment.slice(lt + nameMatch[0].length, end);
            const selfClosing = /\/\s*$/.test(attrStr) || ALL_HTML_VOID_TAGS.has(tag);
            if (SANITIZE_DROP_TAGS.has(tag)) {
                i = skipDropSubtree(fragment, tag, end, selfClosing);
                continue;
            }
        }
        i = end + 1;
    }
    return decodeHtmlEntities(out).replace(/\u00a0/g, " ");
}

function extractAnchorLinksFromFragment(cleanFragment) {
    const links = [];
    const re = /<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi;
    let m;
    while ((m = re.exec(cleanFragment)) !== null) {
        const attrs = parseTagAttributes(m[1]);
        const safeHref = parseSafeLinkHref(attrs.get("href") || "");
        if (safeHref) {
            links.push({
                href: safeHref,
                text: stripTagsToPlainText(m[2]).trim(),
            });
        }
    }
    return links;
}

function hasSecretMaskClass(cleanFragment) {
    return /<span\b[^>]*\bclass="[^"]*\bsecret-mask\b[^"]*"/i.test(cleanFragment);
}

function hasMediaTag(cleanFragment) {
    return /<(?:img|audio)\b/i.test(cleanFragment) ||
        /<input\b[^>]*type="checkbox"/i.test(cleanFragment);
}

function isWholeBoldFragment(cleanFragment) {
    const trimmed = cleanFragment.trim();
    const m = /^<(strong|b)\b[^>]*>([\s\S]*)<\/\1\s*>$/i.exec(trimmed);
    if (!m) return false;
    // Ensure there isn't a separate closing/reopening bold pair wrapping outer text.
    const inner = m[2];
    const closeIdx = inner.search(new RegExp(`</${m[1]}\\s*>`, "i"));
    return closeIdx === -1;
}

function hasBoldLabelPrefix(cleanFragment) {
    const trimmed = cleanFragment.trim();
    return /^<(?:strong|b)\b[^>]*>[^<]{1,48}[:=]?<\/(?:strong|b)\s*>/i.test(trimmed);
}

function findMatchingCloseTag(html, tag, searchStart) {
    const len = html.length;
    const openRe = new RegExp(`^<${tag}(?=[\\s/>])`, "i");
    const closeRe = new RegExp(`^</${tag}\\s*>`, "i");
    let depth = 1;
    let i = searchStart;

    while (i < len && depth > 0) {
        const lt = html.indexOf("<", i);
        if (lt === -1) return null;
        if (html.startsWith("<!--", lt)) {
            const cEnd = html.indexOf("-->", lt + 4);
            i = cEnd === -1 ? len : cEnd + 3;
            continue;
        }
        const slice = html.slice(lt);
        if (closeRe.test(slice)) {
            const end = findTagEnd(html, lt + 2);
            if (end === -1) return null;
            depth--;
            if (depth === 0) {
                return { closeStart: lt, closeEnd: end + 1 };
            }
            i = end + 1;
            continue;
        }
        if (openRe.test(slice)) {
            const end = findTagEnd(html, lt + 1);
            if (end === -1) return null;
            const attrPart = html.slice(lt + 1 + tag.length, end);
            if (!/\/\s*$/.test(attrPart)) depth++;
            i = end + 1;
            continue;
        }
        i = lt + 1;
    }
    return null;
}

function parseTableCells(trInnerHtml) {
    const cells = [];
    const len = trInnerHtml.length;
    let i = 0;

    while (i < len) {
        const lt = trInnerHtml.indexOf("<", i);
        if (lt === -1) break;
        const m = /^<(td|th)(?=[\s/>])/i.exec(trInnerHtml.slice(lt));
        if (!m) {
            i = lt + 1;
            continue;
        }
        const tag = m[1].toLowerCase();
        const tagEnd = findTagEnd(trInnerHtml, lt + m[0].length);
        if (tagEnd === -1) break;
        const match = findMatchingCloseTag(trInnerHtml, tag, tagEnd + 1);
        const innerRaw = match
            ? trInnerHtml.slice(tagEnd + 1, match.closeStart)
            : trInnerHtml.slice(tagEnd + 1);
        const cleanInner = sanitizeHtmlFragment(innerRaw).trim();
        const text = stripTagsToPlainText(cleanInner).replace(/\s+/g, " ").trim();
        cells.push({
            tag,
            text,
            rawHtml: cleanInner,
            links: extractAnchorLinksFromFragment(cleanInner),
            hasSecretMask: hasSecretMaskClass(cleanInner),
            hasBold: tag === "th" || isWholeBoldFragment(cleanInner),
        });
        i = match ? match.closeEnd : len;
    }

    return cells;
}

function buildLineBlockItem(rawInlineFragment, wrapperTag = "div", wrapperAttrs = "") {
    const cleanInline = sanitizeHtmlFragment(rawInlineFragment).trim();
    const text = stripTagsToPlainText(cleanInline).replace(/[ \t]+/g, " ").trim();
    const media = hasMediaTag(cleanInline);

    if (!text && !media) return null;

    const links = extractAnchorLinksFromFragment(cleanInline);
    const masked = hasSecretMaskClass(cleanInline);
    const boldLabel = hasBoldLabelPrefix(cleanInline);
    const wholeBold = !media && !masked && isWholeBoldFragment(cleanInline);

    let preservedHtml;
    if (wrapperTag === "li") {
        preservedHtml = `<li>${cleanInline}</li>`;
    } else if (wrapperTag === "pre") {
        preservedHtml = `<pre>${cleanInline}</pre>`;
    } else if (wrapperTag === "blockquote") {
        preservedHtml = `<blockquote>${cleanInline}</blockquote>`;
    } else if (wrapperAttrs) {
        preservedHtml = `<div${wrapperAttrs}>${cleanInline}</div>`;
    } else {
        preservedHtml = `<div>${cleanInline}</div>`;
    }

    // Detect plain-text horizontal dividers (---, ===, ***).
    if (!media && TEXT_DIVIDER_RE.test(text)) {
        return {
            kind: "hr",
            text,
            rawHtml: "<hr>",
            links: [],
            hasSecretMask: false,
            hasBoldLabel: false,
            hasMedia: false,
            listItem: false,
        };
    }

    // Detect markdown headings (## Section) or === Section === headings.
    if (!media && !masked) {
        const mdHeading = MARKDOWN_HEADING_RE.exec(text) || EQUALS_HEADING_RE.exec(text);
        if (mdHeading && mdHeading[1].trim().length <= 80) {
            return {
                kind: "heading",
                text: mdHeading[1].trim(),
                rawHtml: preservedHtml,
                links,
                hasSecretMask: false,
                hasBoldLabel: false,
                hasMedia: false,
                explicitHeadingTag: false,
                listItem: false,
            };
        }
    }

    return {
        kind: "line",
        text,
        rawHtml: preservedHtml,
        cleanInline,
        links,
        hasSecretMask: masked,
        hasBoldLabel: boldLabel,
        isWholeBold: wholeBold,
        hasMedia: media,
        listItem: wrapperTag === "li",
    };
}

/**
 * Parse note HTML (or plain text) into ordered logical block items while
 * dropping unsafe subtrees and preserving every safe line, link, table row,
 * heading, divider, checklist, and embedded raster image.
 */
function parseHtmlToBlockItems(inputHtml) {
    if (typeof inputHtml !== "string" || !inputHtml) return [];

    // First pass: sanitize and drop comments + dangerous subtrees (<script>, <style>, <svg>, <iframe>, etc.)
    const clean = sanitizeHtmlFragment(inputHtml).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    if (!clean.trim()) return [];

    const items = [];
    const len = clean.length;
    let i = 0;
    let segStart = 0;
    let activeListItem = false;

    const pushBlank = () => {
        if (items.length > 0 && items[items.length - 1].kind !== "blank") {
            items.push({
                kind: "blank",
                text: "",
                rawHtml: "",
                links: [],
                hasSecretMask: false,
                hasBoldLabel: false,
                hasMedia: false,
            });
        }
    };

    const flushSegment = (endIdx, splitNewlines = true) => {
        if (endIdx <= segStart) return;
        const slice = clean.slice(segStart, endIdx);
        if (!slice) return;

        // Ignore pure inter-block formatting whitespace (e.g. "</div>\n<div>").
        if (/^[ \t]*\n?[ \t]*$/.test(slice)) return;

        if (splitNewlines && slice.includes("\n")) {
            const parts = slice.split("\n");
            for (let p = 0; p < parts.length; p++) {
                const part = parts[p];
                if (!part.trim()) {
                    // Only emit a blank marker for interior blank lines (two consecutive \n).
                    if (p > 0 && p < parts.length - 1) {
                        pushBlank();
                    }
                    continue;
                }
                const item = buildLineBlockItem(part, activeListItem ? "li" : "div");
                if (item) items.push(item);
            }
            return;
        }

        if (!slice.trim()) return;
        const item = buildLineBlockItem(slice, activeListItem ? "li" : "div");
        if (item) items.push(item);
    };

    while (i < len) {
        const ch = clean[i];
        if (ch !== "<") {
            i++;
            continue;
        }

        const openMatch = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(clean.slice(i));
        if (!openMatch) {
            i++;
            continue;
        }

        const isClose = openMatch[1] === "/";
        const tag = openMatch[2].toLowerCase();
        const tagEnd = findTagEnd(clean, i + openMatch[0].length);
        if (tagEnd === -1) break;

        const attrStr = clean.slice(i + openMatch[0].length, tagEnd);

        // Preserve <div class="media-embed" ...>...</div> intact as a single media block.
        if (!isClose && tag === "div" && /\bmedia-embed\b/.test(attrStr)) {
            flushSegment(i, true);
            const match = findMatchingCloseTag(clean, "div", tagEnd + 1);
            const fullEnd = match ? match.closeEnd : len;
            const fullDiv = clean.slice(i, fullEnd);
            const sanitizedDiv = sanitizeHtmlFragment(fullDiv).trim();
            if (hasMediaTag(sanitizedDiv) || stripTagsToPlainText(sanitizedDiv).trim()) {
                items.push({
                    kind: "line",
                    text: stripTagsToPlainText(sanitizedDiv).trim(),
                    rawHtml: sanitizedDiv,
                    cleanInline: sanitizedDiv,
                    links: extractAnchorLinksFromFragment(sanitizedDiv),
                    hasSecretMask: hasSecretMaskClass(sanitizedDiv),
                    hasBoldLabel: false,
                    isWholeBold: false,
                    hasMedia: hasMediaTag(sanitizedDiv),
                    listItem: false,
                });
            }
            i = fullEnd;
            segStart = i;
            continue;
        }

        // Preserve <div class="checklist-row">...</div> intact as a single checklist line.
        if (!isClose && tag === "div" && /\bchecklist-row\b/.test(attrStr)) {
            flushSegment(i, true);
            const match = findMatchingCloseTag(clean, "div", tagEnd + 1);
            const inner = match ? clean.slice(tagEnd + 1, match.closeStart) : clean.slice(tagEnd + 1);
            const item = buildLineBlockItem(inner, "div", ' class="checklist-row"');
            if (item) items.push(item);
            i = match ? match.closeEnd : len;
            segStart = i;
            continue;
        }

        // Handle <div|p><br></div|p> or empty <div|p></div|p> as a blank-line cluster separator.
        if (!isClose && (tag === "div" || tag === "p")) {
            const emptyBlockRe = new RegExp(`^<${tag}\\b[^>]*>\\s*(?:<br\\s*/?>\\s*)?</${tag}\\s*>`, "i");
            const em = emptyBlockRe.exec(clean.slice(i));
            if (em) {
                flushSegment(i, true);
                pushBlank();
                i += em[0].length;
                segStart = i;
                continue;
            }
        }

        // Handle <h1>-<h6> as explicit heading blocks.
        if (!isClose && HEADING_TAGS.has(tag)) {
            flushSegment(i, true);
            const match = findMatchingCloseTag(clean, tag, tagEnd + 1);
            const inner = match ? clean.slice(tagEnd + 1, match.closeStart) : clean.slice(tagEnd + 1);
            const cleanInner = sanitizeHtmlFragment(inner).trim();
            const text = stripTagsToPlainText(cleanInner).replace(/\s+/g, " ").trim();
            if (text || hasMediaTag(cleanInner)) {
                items.push({
                    kind: "heading",
                    text,
                    rawHtml: `<${tag}>${cleanInner}</${tag}>`,
                    links: extractAnchorLinksFromFragment(cleanInner),
                    hasSecretMask: hasSecretMaskClass(cleanInner),
                    hasBoldLabel: false,
                    hasMedia: hasMediaTag(cleanInner),
                    explicitHeadingTag: true,
                    listItem: false,
                });
            }
            i = match ? match.closeEnd : len;
            segStart = i;
            continue;
        }

        // Handle <hr> as an explicit divider.
        if (!isClose && tag === "hr") {
            flushSegment(i, true);
            items.push({
                kind: "hr",
                text: "",
                rawHtml: "<hr>",
                links: [],
                hasSecretMask: false,
                hasBoldLabel: false,
                hasMedia: false,
                listItem: false,
            });
            i = tagEnd + 1;
            segStart = i;
            continue;
        }

        // Handle <tr> as a structured table row (supports 2-col key/value tables and lossless preservation).
        if (!isClose && tag === "tr") {
            flushSegment(i, true);
            const match = findMatchingCloseTag(clean, "tr", tagEnd + 1);
            const inner = match ? clean.slice(tagEnd + 1, match.closeStart) : clean.slice(tagEnd + 1);
            const cells = parseTableCells(inner);
            if (cells.length > 0 && cells.some((c) => c.text || hasMediaTag(c.rawHtml))) {
                const rowHtml = "<tr>" + cells.map((c) => `<${c.tag}>${c.rawHtml}</${c.tag}>`).join("") + "</tr>";
                items.push({
                    kind: "tableRow",
                    cells,
                    text: cells.map((c) => c.text).filter(Boolean).join(": "),
                    rawHtml: rowHtml,
                    links: cells.flatMap((c) => c.links),
                    hasSecretMask: cells.some((c) => c.hasSecretMask),
                    hasBoldLabel: Boolean(cells[0]?.hasBold),
                    hasMedia: cells.some((c) => hasMediaTag(c.rawHtml)),
                    listItem: false,
                });
            }
            i = match ? match.closeEnd : len;
            segStart = i;
            continue;
        }

        // Handle <pre> intact so formatted blocks/keys aren't split blindly unless containing credentials.
        if (!isClose && tag === "pre") {
            flushSegment(i, true);
            const match = findMatchingCloseTag(clean, "pre", tagEnd + 1);
            const inner = match ? clean.slice(tagEnd + 1, match.closeStart) : clean.slice(tagEnd + 1);
            const item = buildLineBlockItem(inner, "pre");
            if (item) items.push(item);
            i = match ? match.closeEnd : len;
            segStart = i;
            continue;
        }

        // Handle <br>: flush current inline line; consecutive <br><br> emits a blank separator.
        if (!isClose && tag === "br") {
            const hadContent = clean.slice(segStart, i).trim().length > 0;
            flushSegment(i, true);
            if (!hadContent) {
                pushBlank();
            }
            i = tagEnd + 1;
            segStart = i;
            continue;
        }

        // Handle <li> boundaries.
        if (tag === "li") {
            flushSegment(i, true);
            activeListItem = !isClose;
            i = tagEnd + 1;
            segStart = i;
            continue;
        }

        // Handle other block boundaries (<div>, <p>, <ul>, <ol>, <table>, <blockquote>, etc.).
        if (BLOCK_BOUNDARY_TAGS.has(tag)) {
            flushSegment(i, true);
            i = tagEnd + 1;
            segStart = i;
            continue;
        }

        i = tagEnd + 1;
    }

    flushSegment(len, true);

    // Trim trailing blank markers.
    while (items.length > 0 && items[items.length - 1].kind === "blank") {
        items.pop();
    }

    return items;
}

// ============================================================================
// 3. Field Classification & Multi-Login Free-Flowing Note Extractor
// ============================================================================

function trimTrailingPunctuation(raw) {
    let s = raw;
    while (s.length > 0) {
        const last = s[s.length - 1];
        if (last === "." || last === "," || last === ";" || last === ":" || last === "!" || last === "?") {
            s = s.slice(0, -1);
            continue;
        }
        if (last === ")" && (s.match(/\)/g) || []).length > (s.match(/\(/g) || []).length) {
            s = s.slice(0, -1);
            continue;
        }
        if (last === "]" && (s.match(/\]/g) || []).length > (s.match(/\[/g) || []).length) {
            s = s.slice(0, -1);
            continue;
        }
        break;
    }
    return s;
}

function unwrapPipeMask(val) {
    const trimmed = typeof val === "string" ? val.trim() : "";
    if (trimmed.startsWith("||") && trimmed.endsWith("||") && trimmed.length > 4) {
        return trimmed.slice(2, -2).trim();
    }
    return trimmed;
}

function splitKeyValueText(line) {
    if (typeof line !== "string") return null;
    const trimmed = line.trim().replace(/^[-*•]\s+/, "");
    if (!trimmed) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(trimmed)) {
        return null;
    }
    const m = /^([^:=\n]{1,48}?)\s*([:=])\s*(.*)$/.exec(trimmed);
    if (!m) return null;
    const label = m[1].trim();
    const sep = m[2];
    const value = m[3].trim();
    if (sep === ":" && value.startsWith("//")) return null;
    if (sep === ":" && /^\d{1,2}$/.test(label) && /^\d{2}/.test(value)) return null;
    if (!label) return null;
    return { label, value };
}

function isPlaceholderPassword(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (!trimmed) return true;
    if (/^[•●▪◦·*\-_.]+$/.test(trimmed)) return true;
    // Match simple word placeholders like <password>, <your-password>, [password], {secret},
    // while allowing real passwords that happen to contain angle brackets + symbols (e.g. <P@ss&1!>).
    if (
        /^<[a-zA-Z0-9_\s-]{1,32}>$/.test(trimmed) ||
        /^\[[a-zA-Z0-9_\s-]{1,32}\]$/.test(trimmed) ||
        /^\{[a-zA-Z0-9_\s-]{1,32}\}$/.test(trimmed)
    ) {
        const inner = trimmed.slice(1, -1).trim().toLowerCase();
        if (
            PLACEHOLDER_PASSWORDS.has(inner) ||
            /^your[-_\s]/.test(inner) ||
            /^enter[-_\s]/.test(inner) ||
            inner.includes("password") ||
            inner.includes("secret") ||
            inner.includes("placeholder")
        ) {
            return true;
        }
    }
    const lower = trimmed.toLowerCase();
    if (PLACEHOLDER_PASSWORDS.has(lower)) return true;
    if (/^your[-_\s]?(?:password|passcode|passphrase|secret)$/.test(lower)) return true;
    if (/^(?:xxxx[\s-]?){2,}$/i.test(trimmed)) return true;
    return false;
}

function isPlaceholderUsername(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (!trimmed) return true;
    if (/^[•●▪◦·*\-_.]+$/.test(trimmed)) return true;
    if (/^<[a-zA-Z0-9_\s@.-]{1,40}>$/.test(trimmed) || /^\[[a-zA-Z0-9_\s@.-]{1,40}\]$/.test(trimmed)) {
        return true;
    }
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data):/i.test(trimmed)) return true;
    if (PLACEHOLDER_USERNAMES.has(trimmed.toLowerCase())) return true;
    return false;
}

function normalizeWebsiteTarget(rawValue, { allowBareSchemeless = true } = {}) {
    if (typeof rawValue !== "string") return null;
    const trimmed = rawValue.trim();
    if (!trimmed) return null;

    // 1. Direct safe URL or schemeless host/path token.
    const firstToken = trimTrailingPunctuation(trimmed.split(/\s+/)[0] || "");
    if (firstToken) {
        const isExplicitHttp = /^https?:\/\//i.test(firstToken);
        if (isExplicitHttp || allowBareSchemeless) {
            const host = extractHostname(firstToken);
            if (host) {
                if (!isExplicitHttp && !isLoopbackHost(host)) {
                    const tld = host.split(".").pop();
                    if (NON_DOMAIN_FILE_EXTENSIONS.has(tld) && !firstToken.includes("/") && !firstToken.includes(":")) {
                        return null;
                    }
                }
                const domain = extractRegistrableDomain(host) || (isLoopbackHost(host) ? host : "");
                if (domain) {
                    const website = isExplicitHttp
                        ? firstToken
                        : `${isLoopbackHost(host) ? "http://" : "https://"}${firstToken}`;
                    const remainder = trimmed.slice(firstToken.length).trim();
                    return { website, domain, host, remainder };
                }
            }
        }
    }

    // 2. Look for an embedded http(s):// URL (respecting unsafe scheme spans).
    const blocked = [];
    UNSAFE_SCHEME_SPAN_RE.lastIndex = 0;
    let bm;
    while ((bm = UNSAFE_SCHEME_SPAN_RE.exec(trimmed)) !== null) {
        blocked.push({ start: bm.index, end: bm.index + bm[0].length });
    }
    HTTP_URL_INLINE_RE.lastIndex = 0;
    let m;
    while ((m = HTTP_URL_INLINE_RE.exec(trimmed)) !== null) {
        const rawUrl = trimTrailingPunctuation(m[0]);
        const end = m.index + rawUrl.length;
        if (blocked.some((b) => m.index < b.end && end > b.start)) continue;
        const host = extractHostname(rawUrl);
        if (!host) continue;
        const domain = extractRegistrableDomain(host) || (isLoopbackHost(host) ? host : "");
        if (!domain) continue;
        const before = trimmed.slice(0, m.index).trim();
        const after = trimmed.slice(end).trim();
        const remainder = [before, after].filter(Boolean).join(" ").trim();
        return { website: rawUrl, domain, host, remainder };
    }

    return null;
}

function tryParseTotpFromItem(text, kv) {
    const direct = parseTotpLine(text);
    if (direct) return direct;
    if (kv && TOTP_LABEL_HINT_RE.test(kv.label) && kv.value) {
        const unwrapped = unwrapPipeMask(kv.value);
        const byValue = parseTotpLine(unwrapped) || parseTotpLine(`TOTP: ${unwrapped}`);
        if (byValue) return byValue;
    }
    return null;
}

function isLikelyBoldHeadingLine(item) {
    if (item.kind !== "line" || !item.isWholeBold) return false;
    const text = item.text.trim();
    if (!text || text.length > 64) return false;
    if (text.includes(":") || text.includes("=")) return false;
    if (BARE_EMAIL_LINE_RE.test(text)) return false;
    if (extractHostname(text)) return false;
    return true;
}

function isWholeSecretMaskFragment(cleanInline) {
    const trimmed = typeof cleanInline === "string" ? cleanInline.trim() : "";
    return /^<span\b[^>]*\bclass="[^"]*\bsecret-mask\b[^"]*"[^>]*>[\s\S]*<\/span\s*>$/i.test(trimmed);
}

function isDateOrTimeToken(str) {
    return (
        ISO_DATE_RE.test(str) ||
        DMY_DATE_RE.test(str) ||
        MONTH_YEAR_DATE_RE.test(str) ||
        ISO_DATETIME_RE.test(str) ||
        TIME_TOKEN_RE.test(str) ||
        NAMED_MONTH_DATE_RE.test(str)
    );
}

function isPhoneLikeToken(str) {
    if (!PHONE_LIKE_TOKEN_RE.test(str)) return false;
    const digits = str.replace(/\D/g, "");
    if (digits.length < 7 || digits.length > 15) return false;
    return /[+().-]/.test(str) || /^(?:00|1800|1860)/.test(digits);
}

function isFilenameToken(str) {
    const dotIdx = str.lastIndexOf(".");
    if (dotIdx <= 0 || dotIdx >= str.length - 1) return false;
    const ext = str.slice(dotIdx + 1).toLowerCase();
    return NON_DOMAIN_FILE_EXTENSIONS.has(ext);
}

function isDomainLikeToken(str) {
    if (isLoopbackHost(str)) return true;
    const host = extractHostname(str);
    if (!host) return false;
    if (isLoopbackHost(host)) return true;
    if (!host.includes(".")) return false;
    const parts = host.split(".");
    if (parts[0] === "www") return true;
    if (parts.length >= 3) return true;
    const tld = parts[parts.length - 1];
    return COMMON_WEB_TLDS.has(tld);
}

/**
 * Strictly determine whether an unlabeled standalone token looks like a real
 * password (zero-false-positive heuristic for free-flowing notes).
 *
 * Accepts standalone `||...||` masked tokens (non-placeholder) or single
 * non-whitespace tokens of length 6–64 having at least 2 character classes
 * (letters, digits, password symbols), while rejecting URLs/domains, emails,
 * filenames, dates/times, phone numbers, pure numbers/years/currency,
 * Indian IFSC/PAN codes, and placeholders.
 *
 * @param {string} text
 * @returns {boolean}
 */
export function isLikelyUnlabeledPassword(text) {
    if (typeof text !== "string" || CONTROL_CHAR_RE.test(text)) return false;
    const trimmed = text.trim();
    if (!trimmed) return false;

    // Special case: standalone ||masked|| token.
    if (trimmed.startsWith("||") && trimmed.endsWith("||") && trimmed.length > 4) {
        const inner = trimmed.slice(2, -2).trim();
        if (!inner || inner.length > 128) return false;
        if (isPlaceholderPassword(inner) || MASKED_PLACEHOLDER_TOKEN_RE.test(inner)) return false;
        if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(inner)) {
            return false;
        }
        if (BARE_EMAIL_LINE_RE.test(inner)) return false;
        const innerHost = extractHostname(inner);
        if (innerHost && (innerHost.includes(".") || isLoopbackHost(innerHost))) return false;
        return true;
    }

    // Must be a single non-whitespace token of length 6–64.
    if (/\s/.test(trimmed)) return false;
    if (trimmed.length < 6 || trimmed.length > 64) return false;

    // Reject placeholders (••••, ****, xxxx1234, your-password, etc.).
    if (isPlaceholderPassword(trimmed) || MASKED_PLACEHOLDER_TOKEN_RE.test(trimmed)) return false;

    // Reject URL schemes, domains, loopback hosts, emails, file paths, and filenames.
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(trimmed)) {
        return false;
    }
    if (trimmed.startsWith("/") || /^[A-Za-z]:\\/.test(trimmed)) return false;
    if (BARE_EMAIL_LINE_RE.test(trimmed)) return false;
    const host = extractHostname(trimmed);
    if (host && (host.includes(".") || isLoopbackHost(host))) return false;
    if (isFilenameToken(trimmed)) return false;

    // Reject dates, times, phone numbers, pure numbers/years/currency, and version strings.
    if (isDateOrTimeToken(trimmed)) return false;
    if (isPhoneLikeToken(trimmed)) return false;
    if (CURRENCY_TOKEN_RE.test(trimmed)) return false;
    if (/^v\d+(?:\.\d+){1,3}$/i.test(trimmed)) return false;

    // Reject Indian IFSC and PAN identifiers.
    if (INDIAN_IFSC_RE.test(trimmed) || INDIAN_PAN_RE.test(trimmed)) return false;

    const hasLetter = /[A-Za-z]/.test(trimmed);
    const hasDigit = /[0-9]/.test(trimmed);
    const hasSymbol = PASSWORD_SYMBOL_RE.test(trimmed);

    // Reject pure-digit/punctuation numeric sequences (phones, IPs, SSNs, card/account numbers, dates, decimals).
    if (!hasLetter && /^[+()\d.,/-]+$/.test(trimmed)) return false;
    if (/^\d+$/.test(trimmed)) return false;

    // Reject bare lowercase hashtags like #personal or #notes.
    if (/^#[a-z]{3,32}$/.test(trimmed)) return false;

    // Require at least 2 distinct character classes: letters, digits, password symbols.
    const classCount = (hasLetter ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
    return classCount >= 2;
}

/**
 * Strictly determine whether an unlabeled standalone token looks like a real
 * username / login handle / email (zero-false-positive heuristic).
 *
 * Accepts valid non-placeholder bare emails OR single non-whitespace tokens of
 * length 3–48 matching `/^[A-Za-z0-9][A-Za-z0-9._@+-]{2,47}$/` while rejecting
 * URLs/domains, filenames, dates/times, phone numbers, Indian IFSC/PAN codes,
 * numeric decimals/years, placeholders, and generic prose/list words.
 *
 * @param {string} text
 * @returns {boolean}
 */
export function isLikelyUnlabeledUsername(text) {
    if (typeof text !== "string" || CONTROL_CHAR_RE.test(text)) return false;
    const trimmed = text.trim();
    if (!trimmed || /\s/.test(trimmed)) return false;
    if (isPlaceholderUsername(trimmed)) return false;

    // 1. Valid non-placeholder bare email (e.g. "alice@example.com").
    if (BARE_EMAIL_LINE_RE.test(trimmed)) return true;

    // 2. Single handle/ID token (length 3–48).
    if (!UNLABELED_USERNAME_TOKEN_RE.test(trimmed)) return false;
    if (trimmed.includes("@")) return false;

    // Reject domains/URLs, filenames, dates/times, phone numbers, currency, IFSC/PAN, placeholders.
    if (isDomainLikeToken(trimmed)) return false;
    if (isFilenameToken(trimmed)) return false;
    if (isDateOrTimeToken(trimmed)) return false;
    if (isPhoneLikeToken(trimmed)) return false;
    if (CURRENCY_TOKEN_RE.test(trimmed)) return false;
    if (INDIAN_IFSC_RE.test(trimmed) || INDIAN_PAN_RE.test(trimmed)) return false;
    if (MASKED_PLACEHOLDER_TOKEN_RE.test(trimmed)) return false;

    // Reject pure 3–4 digit numbers (e.g. years like "2026" or small counts) and dotted/hyphenated numeric strings.
    if (/^\d{3,4}$/.test(trimmed)) return false;
    if (/^\d+(?:[.-]\d+)+$/.test(trimmed)) return false;

    // Reject generic prose / memo / grocery / field-label words.
    if (GENERIC_NON_USERNAME_WORDS.has(trimmed.toLowerCase())) return false;

    return true;
}

function getStandaloneCredentialLabel(item) {
    if (!item || item.kind !== "line" || item.hasMedia || item.hasSecretMask) return null;
    const raw = item.text.trim().replace(/^[-*•]\s+/, "");
    if (!raw || raw.length > 48) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(raw)) {
        return null;
    }

    const hasColon = /[:=]\s*$/.test(raw);
    const label = raw.replace(/\s*[:=]\s*$/, "").trim();
    if (!label || label.includes(":") || label.includes("=")) return null;
    if (isPreviousPasswordLabel(label) || EMPTY_NOTES_HEADER_RE.test(label)) return null;

    const roles = [];
    if (STANDALONE_TOTP_LABEL_RE.test(label)) {
        roles.push("totp");
    }
    if (URL_LABEL_RE.test(label)) {
        roles.push("website");
    }
    if (PASSWORD_LABEL_RE.test(label) && !NON_PASSWORD_LABEL_RE.test(label)) {
        roles.push("password");
    }
    if (USERNAME_LABEL_RE.test(label) && !NON_USERNAME_LABEL_RE.test(label)) {
        roles.push("username");
    }
    if (roles.length === 0) return null;
    return { label, hasColon, roles };
}

function isNextLineDisqualifiedAsValue(nextItem) {
    if (!nextItem || nextItem.kind !== "line" || nextItem.hasMedia) return true;
    const plain = nextItem.text.trim().replace(/^[-*•]\s+/, "");
    if (!plain) return true;

    // Standalone masked value (whole line is <span class="secret-mask">...</span> or ||...||)
    // is never disqualified as a label/heading.
    const isPipeMasked = plain.startsWith("||") && plain.endsWith("||") && plain.length > 4;
    if ((nextItem.hasSecretMask && isWholeSecretMaskFragment(nextItem.cleanInline)) || isPipeMasked) {
        return false;
    }

    // Never consume another standalone credential label, Notes: header, or bold section heading.
    if (getStandaloneCredentialLabel(nextItem)) return true;
    if (EMPTY_NOTES_HEADER_RE.test(plain)) return true;
    if (isLikelyBoldHeadingLine(nextItem)) return true;

    // Never consume a key-value field line (e.g. "Password: ..." or "IFSC: HDFC0001234"),
    // while still allowing schemeless host:port values (e.g. "hdfcbank.co.in:8443", "localhost:3000").
    const kv = splitKeyValueText(plain);
    if (kv) {
        const maybeWeb = normalizeWebsiteTarget(plain, { allowBareSchemeless: true });
        if (!maybeWeb || maybeWeb.remainder) {
            if (
                isPreviousPasswordLabel(kv.label) ||
                EMPTY_NOTES_HEADER_RE.test(kv.label) ||
                URL_LABEL_RE.test(kv.label) ||
                USERNAME_LABEL_RE.test(kv.label) ||
                PASSWORD_LABEL_RE.test(kv.label) ||
                NON_PASSWORD_LABEL_RE.test(kv.label) ||
                NON_USERNAME_LABEL_RE.test(kv.label) ||
                TOTP_LABEL_HINT_RE.test(kv.label) ||
                /^[A-Za-z][A-Za-z0-9\s/()#-]{0,36}:\s/.test(plain) ||
                /^[A-Za-z][A-Za-z0-9\s/()#-]{0,36}:$/.test(plain)
            ) {
                return true;
            }
        }
    }

    return false;
}

function tryPairMultilineLabelWithValue(labelInfo, labelItem, nextItem, hadBlankBetween) {
    if (isNextLineDisqualifiedAsValue(nextItem)) return null;
    const plainVal = nextItem.text.trim().replace(/^[-*•]\s+/, "");
    const unwrapped = unwrapPipeMask(plainVal);
    const isMasked =
        (nextItem.hasSecretMask && isWholeSecretMaskFragment(nextItem.cleanInline)) ||
        (plainVal.startsWith("||") && plainVal.endsWith("||") && plainVal.length > 4);

    // Avoid pairing across a blank line from a bold structured template placeholder row.
    if (hadBlankBetween && labelItem.hasBoldLabel) return null;

    for (const role of labelInfo.roles) {
        if (role === "totp") {
            const totpSpec = tryParseTotpFromItem(plainVal, { label: labelInfo.label, value: plainVal });
            if (totpSpec) {
                return { role: "totp", label: labelInfo.label, value: plainVal };
            }
            continue;
        }

        if (role === "website") {
            let web = normalizeWebsiteTarget(plainVal, { allowBareSchemeless: true });
            if (!web && nextItem.links?.length > 0) {
                for (const lnk of nextItem.links) {
                    web = normalizeWebsiteTarget(lnk.href, { allowBareSchemeless: false });
                    if (web) break;
                }
            }
            if (web) {
                return { role: "website", label: labelInfo.label, value: plainVal };
            }
            continue;
        }

        if (role === "password") {
            if (!unwrapped || isPlaceholderPassword(unwrapped)) continue;
            if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data):/i.test(unwrapped)) continue;
            if (!isMasked) {
                if (BARE_EMAIL_LINE_RE.test(unwrapped)) continue;
                if (unwrapped.length > 128) continue;
                const words = unwrapped.split(/\s+/);
                if (hadBlankBetween && words.length > 1) continue;
                if (!labelInfo.hasColon && words.length >= 4 && !/[0-9!@#$%^&*_\-+=?~]/.test(unwrapped)) {
                    continue;
                }
            }
            return { role: "password", label: labelInfo.label, value: plainVal };
        }

        if (role === "username") {
            if (!unwrapped || isPlaceholderUsername(unwrapped)) continue;
            if (unwrapped.length > 120) continue;
            const words = unwrapped.split(/\s+/);
            if (hadBlankBetween && words.length > 1) continue;
            if (words.length > 3 || (words.length > 1 && /[.!?]$/.test(unwrapped))) continue;
            if (!labelInfo.hasColon && words.length > 1) continue;
            return { role: "username", label: labelInfo.label, value: plainVal };
        }
    }

    return null;
}

function pairMultilineLabelValueItems(items) {
    const out = [];
    for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const labelInfo = getStandaloneCredentialLabel(item);
        if (labelInfo) {
            let nextIdx = i + 1;
            let hadBlankBetween = false;
            if (nextIdx < items.length && items[nextIdx].kind === "blank") {
                hadBlankBetween = true;
                nextIdx++;
            }
            if (nextIdx < items.length) {
                const nextItem = items[nextIdx];
                const paired = tryPairMultilineLabelWithValue(labelInfo, item, nextItem, hadBlankBetween);
                if (paired) {
                    const sourceItems = hadBlankBetween
                        ? [item, items[i + 1], nextItem]
                        : [item, nextItem];
                    out.push({
                        kind: "line",
                        text: `${paired.label}: ${paired.value}`,
                        rawHtml: nextItem.rawHtml,
                        cleanInline: nextItem.cleanInline,
                        links: nextItem.links || [],
                        hasSecretMask: Boolean(nextItem.hasSecretMask),
                        hasBoldLabel: false,
                        isWholeBold: false,
                        hasMedia: false,
                        listItem: Boolean(item.listItem && nextItem.listItem),
                        pairedRole: paired.role,
                        pairedLabel: paired.label,
                        pairedValue: paired.value,
                        sourceItems,
                    });
                    i = nextIdx;
                    continue;
                }
            }
        }
        out.push(item);
    }
    return out;
}

function classifyBlockItem(item) {
    if (item.kind === "blank") return { type: "blank" };
    if (item.kind === "hr") return { type: "hr" };
    if (item.kind === "heading") {
        return { type: "heading", title: item.text.trim() };
    }

    // Table row: interpret clean 2-column rows as key-value fields.
    let kv = null;
    let effectiveLinks = item.links || [];
    let valueMasked = item.hasSecretMask;
    let labelBold = item.hasBoldLabel;

    // Direct classification for multi-line label -> next-line value pairs.
    if (item.pairedRole) {
        if (item.pairedRole === "totp") {
            const totpSpec = tryParseTotpFromItem(item.pairedValue, {
                label: item.pairedLabel,
                value: item.pairedValue,
            });
            if (totpSpec) {
                return {
                    type: "totp",
                    totpSpec,
                    totpRaw: totpSpec.raw || totpSpec.secret || "",
                    isStructuredRow: false,
                };
            }
        } else if (item.pairedRole === "website") {
            let web = normalizeWebsiteTarget(item.pairedValue, { allowBareSchemeless: true });
            if (!web && effectiveLinks.length > 0) {
                for (const lnk of effectiveLinks) {
                    web = normalizeWebsiteTarget(lnk.href, { allowBareSchemeless: false });
                    if (web) break;
                }
            }
            if (web) {
                return {
                    type: "website",
                    website: web.website,
                    domain: web.domain,
                    remainder: web.remainder,
                    explicit: true,
                    isStructuredRow: false,
                };
            }
        } else if (item.pairedRole === "password") {
            const cleanPass = unwrapPipeMask(item.pairedValue);
            if (cleanPass && !isPlaceholderPassword(cleanPass)) {
                return {
                    type: "password",
                    password: cleanPass,
                    isStructuredRow: false,
                    isMasked: valueMasked,
                };
            }
        } else if (item.pairedRole === "username") {
            const cleanUser = unwrapPipeMask(item.pairedValue);
            if (cleanUser && !isPlaceholderUsername(cleanUser)) {
                return {
                    type: "username",
                    username: cleanUser,
                    explicit: true,
                    isStructuredRow: false,
                };
            }
        }
        return { type: "other" };
    }

    if (item.kind === "tableRow") {
        if (item.cells && item.cells.length === 2) {
            const rawLabel = item.cells[0].text.replace(/[:=]\s*$/, "").trim();
            const rawVal = item.cells[1].text.trim();
            if (rawLabel && rawLabel.length <= 48) {
                kv = { label: rawLabel, value: rawVal };
                effectiveLinks = item.cells[1].links || [];
                valueMasked = item.cells[1].hasSecretMask;
                labelBold = item.cells[0].hasBold;
            }
        }
        if (!kv) {
            return { type: "other" };
        }
    } else {
        if (item.hasMedia) {
            // Never swallow media/checklist lines into login fields; preserve 100% verbatim.
            return { type: "other" };
        }
        if (isLikelyBoldHeadingLine(item)) {
            return { type: "heading", title: item.text.trim() };
        }
        kv = splitKeyValueText(item.text);
    }

    const fullText = kv ? `${kv.label}: ${kv.value}` : item.text;

    // 1. Archived Previous password lines are ALWAYS preserved in Notes (never active password).
    if (kv && isPreviousPasswordLabel(kv.label)) {
        return { type: "other" };
    }

    // 2. TOTP / 2FA detection (takes precedence over password & email extraction).
    const totpSpec = tryParseTotpFromItem(fullText, kv);
    if (totpSpec) {
        return {
            type: "totp",
            totpSpec,
            totpRaw: totpSpec.raw || totpSpec.secret || "",
            isStructuredRow: Boolean(kv && labelBold && valueMasked),
        };
    }

    // 3. Explicit key-value fields.
    if (kv) {
        const label = kv.label;
        const rawVal = kv.value;

        // 3a. Empty "Notes:" header line (avoid duplicating under converted Notes:).
        if (EMPTY_NOTES_HEADER_RE.test(label) && !rawVal) {
            return { type: "empty_notes_header" };
        }

        // 3b. Website / URL / Portal / Domain label.
        if (URL_LABEL_RE.test(label)) {
            let web = normalizeWebsiteTarget(rawVal, { allowBareSchemeless: true });
            if (!web && effectiveLinks.length > 0) {
                for (const lnk of effectiveLinks) {
                    web = normalizeWebsiteTarget(lnk.href, { allowBareSchemeless: false });
                    if (web) break;
                }
            }
            if (web) {
                return {
                    type: "website",
                    website: web.website,
                    domain: web.domain,
                    remainder: web.remainder,
                    explicit: true,
                    isStructuredRow: Boolean(labelBold),
                };
            }
            // Empty or template placeholder like "Website: https://"
            if (!rawVal || /^https?:\/\/?$/i.test(rawVal)) {
                return {
                    type: "website_placeholder",
                    isStructuredRow: Boolean(labelBold),
                };
            }
            return { type: "other" };
        }

        // 3c. Password label (strictly excluding non-password secrets & placeholders).
        if (
            PASSWORD_LABEL_RE.test(label) &&
            !NON_PASSWORD_LABEL_RE.test(label) &&
            !isPreviousPasswordLabel(label)
        ) {
            const cleanPass = unwrapPipeMask(rawVal);
            if (!cleanPass || isPlaceholderPassword(cleanPass)) {
                return {
                    type: "password_placeholder",
                    isStructuredRow: Boolean(labelBold && valueMasked),
                };
            }
            return {
                type: "password",
                password: cleanPass,
                isStructuredRow: Boolean(labelBold && valueMasked),
                isMasked: valueMasked,
            };
        }

        // 3d. Username / Email / Login ID / Customer ID label.
        if (
            USERNAME_LABEL_RE.test(label) &&
            !NON_USERNAME_LABEL_RE.test(label) &&
            !isPreviousPasswordLabel(label)
        ) {
            const cleanUser = unwrapPipeMask(rawVal);
            if (!cleanUser || isPlaceholderUsername(cleanUser)) {
                return {
                    type: "username_placeholder",
                    isStructuredRow: Boolean(labelBold),
                };
            }
            return {
                type: "username",
                username: cleanUser,
                explicit: true,
                isStructuredRow: Boolean(labelBold),
            };
        }

        // 3e. Non-credential key-value line (IFSC, Account Number, Card PIN, CVV,
        // Customer Care, Security Q&As, Recovery codes, PAN, Passport, etc.)
        return { type: "other" };
    }

    // 4. Unlabeled standalone line candidates (only promoted inside credential clusters).
    const plainLine = item.text.trim().replace(/^[-*•]\s+/, "");

    // 4a. Unlabeled bare email line (e.g. "alice@example.com").
    if (BARE_EMAIL_LINE_RE.test(plainLine) && !isPlaceholderUsername(plainLine)) {
        return {
            type: "bare_email",
            email: plainLine,
        };
    }

    // 4b. Unlabeled standalone URL or schemeless domain line (or standalone <a href="https://...">).
    if (!/\s/.test(plainLine)) {
        const bareWeb = normalizeWebsiteTarget(plainLine, { allowBareSchemeless: true });
        if (bareWeb && !bareWeb.remainder) {
            return {
                type: "bare_website",
                website: bareWeb.website,
                domain: bareWeb.domain,
            };
        }
    }
    if (effectiveLinks.length === 1 && effectiveLinks[0].text === plainLine) {
        const anchorWeb = normalizeWebsiteTarget(effectiveLinks[0].href, { allowBareSchemeless: false });
        if (anchorWeb) {
            return {
                type: "bare_website",
                website: anchorWeb.website,
                domain: anchorWeb.domain,
            };
        }
    }

    return { type: "other" };
}

function createDraftBlock(headingItem = null, headingTitle = "") {
    return {
        headingItem,
        headingTitle,
        website: "",
        domain: "",
        websiteItemIdx: -1,
        websiteStructured: false,
        username: "",
        usernameExplicit: false,
        usernameItemIdx: -1,
        usernameStructured: false,
        password: "",
        passwordItemIdx: -1,
        passwordStructured: false,
        passwordMasked: false,
        totpRaw: "",
        totpSpec: null,
        totpItemIdx: -1,
        hasPlaceholderWebsite: false,
        hasPlaceholderUsername: false,
        hasPlaceholderPassword: false,
        items: [], // Array<{ item, cls, consumed: boolean, extraNoteHtml?: string }>
    };
}

function draftHasCompleteCredentials(draft) {
    return Boolean(
        draft.password ||
        draft.totpSpec ||
        (draft.username && draft.website)
    );
}

function finalizeDraftBlock(draft) {
    // 1. Try promoting an unlabeled bare email adjacent to the password when no explicit username exists.
    if (!draft.username && draft.password && draft.passwordItemIdx !== -1) {
        let bestEntry = null;
        let bestDist = Infinity;
        for (let idx = 0; idx < draft.items.length; idx++) {
            const entry = draft.items[idx];
            if (entry.consumed || entry.cls.type !== "bare_email") continue;
            const dist = Math.abs(idx - draft.passwordItemIdx);
            if (dist <= 3 && dist < bestDist) {
                bestDist = dist;
                bestEntry = { entry, idx };
            }
        }
        if (bestEntry) {
            draft.username = bestEntry.entry.cls.email;
            draft.usernameItemIdx = bestEntry.idx;
            bestEntry.entry.consumed = true;
        }
    }

    // 2. Try promoting an unlabeled bare website line if block has credentials and no explicit website yet.
    const hasCoreCred = Boolean(draft.password || draft.totpSpec || draft.username);
    if (!draft.website && hasCoreCred) {
        for (let idx = 0; idx < draft.items.length; idx++) {
            const entry = draft.items[idx];
            if (entry.consumed || entry.cls.type !== "bare_website") continue;
            draft.website = entry.cls.website;
            draft.domain = entry.cls.domain;
            draft.websiteItemIdx = idx;
            entry.consumed = true;
            break;
        }
    }

    const isValidLogin = Boolean(
        draft.password ||
        draft.totpSpec ||
        (draft.username && draft.website)
    );

    return { draft, isValidLogin };
}

function collectRemainingBlocksFromEntries(entries) {
    const out = [];
    let pendingTableRows = [];
    let pendingListItems = [];

    const flushTable = () => {
        if (pendingTableRows.length > 0) {
            out.push(`<table><tbody>${pendingTableRows.join("")}</tbody></table>`);
            pendingTableRows = [];
        }
    };
    const flushList = () => {
        if (pendingListItems.length > 0) {
            out.push(`<ul>${pendingListItems.join("")}</ul>`);
            pendingListItems = [];
        }
    };

    for (const entry of entries) {
        if (entry.extraNoteHtml) {
            flushTable();
            flushList();
            out.push(entry.extraNoteHtml);
        }
        if (entry.consumed) continue;
        if (entry.cls?.type === "empty_notes_header") continue;
        if (entry.item.kind === "blank") continue;

        if (entry.item.kind === "tableRow") {
            flushList();
            pendingTableRows.push(entry.item.rawHtml);
            continue;
        }
        if (entry.item.listItem) {
            flushTable();
            pendingListItems.push(entry.item.rawHtml);
            continue;
        }

        flushTable();
        flushList();
        if (entry.item.rawHtml) {
            out.push(entry.item.rawHtml);
        }
    }

    flushTable();
    flushList();
    return out;
}

function tryParseSameLineDelimitedPair(item) {
    if (!item || item.kind !== "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
        return null;
    }
    const normalizedText = item.text.trim().replace(/^[-*•]\s+/, "");
    if (!normalizedText) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(normalizedText)) {
        return null;
    }
    // Never split labeled key-value lines (e.g. "Branch: Mumbai / West" or "Notes: foo / bar").
    if (splitKeyValueText(normalizedText)) return null;

    // Preserve tabs and 2+ consecutive spaces from cleanInline (item.text collapses whitespace).
    const rawPreserved = stripTagsToPlainText(item.cleanInline || item.rawHtml)
        .replace(/^[\t ]+/, "")
        .replace(/[\t ]+$/, "")
        .replace(/^[-*•]\s+/, "");
    if (!rawPreserved) return null;

    // Never mis-split a standalone ||masked|| line.
    if (rawPreserved.startsWith("||") && rawPreserved.endsWith("||")) return null;

    const patterns = [
        /^([^\s|]+)\s*(?<!\|)\|(?!\|)\s*(\|\|[^|\n]+\|\||[^\s|]+)$/,
        /^([^\s/]+)\s*\/\s*([^\s/]+)$/,
        /^(\S+)\s+[-–—]\s+(\S+)$/,
        /^(\S+)(?:\t+|[ ]{2,})(\S+)$/,
    ];

    for (const re of patterns) {
        const m = re.exec(rawPreserved);
        if (!m) continue;
        const candLeft = m[1].trim();
        const candRight = m[2].trim();
        if (isLikelyUnlabeledUsername(candLeft) && isLikelyUnlabeledPassword(candRight)) {
            return {
                username: candLeft,
                password: unwrapPipeMask(candRight),
            };
        }
    }

    return null;
}

function tryExtractStandaloneWebsiteForUnlabeled(item) {
    if (!item || item.kind !== "line" || item.hasMedia) return null;
    const cls = classifyBlockItem(item);
    if (cls.type === "website") {
        return {
            website: cls.website,
            domain: cls.domain,
            extraNoteHtml: cls.remainder ? `<div>${escapeHtml(cls.remainder)}</div>` : "",
        };
    }
    if (cls.type === "bare_website") {
        return {
            website: cls.website,
            domain: cls.domain,
            extraNoteHtml: "",
        };
    }
    return null;
}

function tryExtractStandaloneUnlabeledPassword(item) {
    if (!item || item.kind !== "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
        return null;
    }
    const plain = item.text.trim().replace(/^[-*•]\s+/, "");
    if (!plain) return null;

    // Special case: whole standalone .secret-mask block (not a labeled row like "Password: <span...>").
    if (item.hasSecretMask && isWholeSecretMaskFragment(item.cleanInline)) {
        const inner = unwrapPipeMask(plain);
        if (
            inner &&
            inner.length <= 128 &&
            !isPlaceholderPassword(inner) &&
            !MASKED_PLACEHOLDER_TOKEN_RE.test(inner) &&
            !/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):/i.test(inner) &&
            !BARE_EMAIL_LINE_RE.test(inner)
        ) {
            const host = extractHostname(inner);
            if (!host || (!host.includes(".") && !isLoopbackHost(host))) {
                return inner;
            }
        }
        return null;
    }

    // Never treat an explicit key-value line (e.g. "IFSC: HDFC0001234", "Previous password: ...") as an unlabeled password.
    const isPipeMasked = plain.startsWith("||") && plain.endsWith("||") && plain.length > 4;
    if (!isPipeMasked && splitKeyValueText(plain)) return null;

    if (isLikelyUnlabeledPassword(plain)) {
        return unwrapPipeMask(plain);
    }
    return null;
}

function tryExtractStandaloneUnlabeledUsername(item) {
    if (!item || item.kind !== "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
        return null;
    }
    const cls = classifyBlockItem(item);
    if (cls.type === "username" && cls.username) {
        return cls.username;
    }
    const plain = item.text.trim().replace(/^[-*•]\s+/, "");
    if (!plain) return null;
    if (splitKeyValueText(plain)) return null;
    if (isLikelyUnlabeledUsername(plain)) {
        return plain;
    }
    return null;
}

function buildSourceBlockMeta(rawItem) {
    const cleanHtml = sanitizeHtmlFragment(rawItem?.rawHtml || "").trim();
    const text = typeof rawItem?.text === "string" ? rawItem.text.trim() : "";
    const isImage = !text && /<(?:img|audio)\b/i.test(cleanHtml);
    return {
        text,
        html: cleanHtml,
        isImage,
    };
}

function appendItemAsSourceBlocks(targetList, item, assignments, extraNoteHtml = "") {
    if (!item || item.kind === "blank" || item.kind === "hr") return;
    const assignedClone = () => assignments.map((a) => ({ ...a }));

    if (Array.isArray(item.sourceItems)) {
        for (const srcItem of item.sourceItems) {
            if (!srcItem || srcItem.kind === "blank" || srcItem.kind === "hr") continue;
            const meta = buildSourceBlockMeta(srcItem);
            if (!meta.text && !meta.isImage) continue;
            targetList.push({
                blockIndex: targetList.length,
                text: meta.text,
                html: meta.html,
                isImage: meta.isImage,
                assignments: assignedClone(),
            });
        }
    } else {
        const meta = buildSourceBlockMeta(item);
        if (meta.text || meta.isImage) {
            targetList.push({
                blockIndex: targetList.length,
                text: meta.text,
                html: meta.html,
                isImage: meta.isImage,
                assignments: assignedClone(),
            });
        }
    }

    if (extraNoteHtml) {
        const cleanExtra = sanitizeHtmlFragment(extraNoteHtml).trim();
        const extraText = stripTagsToPlainText(cleanExtra).trim();
        if (extraText) {
            targetList.push({
                blockIndex: targetList.length,
                text: extraText,
                html: cleanExtra,
                isImage: false,
                assignments: [],
            });
        }
    }
}

function extractUnlabeledLoginsFromItems(parsedItems, cleanNoteTitle) {
    const consumed = new Array(parsedItems.length).fill(false);
    const consumedHeading = new Array(parsedItems.length).fill(false);
    const extraNoteHtmlByIdx = new Array(parsedItems.length).fill("");
    const detected = [];

    let activeHeadingIdx = -1;
    let activeHeadingTitle = "";

    const attachAdjacentHeading = (blockStartIdx) => {
        let prevIdx = blockStartIdx - 1;
        if (prevIdx >= 0 && parsedItems[prevIdx].kind === "blank") prevIdx--;
        if (
            prevIdx >= 0 &&
            prevIdx === activeHeadingIdx &&
            !consumed[activeHeadingIdx] &&
            !EMPTY_NOTES_HEADER_RE.test(activeHeadingTitle)
        ) {
            const title = activeHeadingTitle;
            consumed[activeHeadingIdx] = true;
            consumedHeading[activeHeadingIdx] = true;
            activeHeadingIdx = -1;
            activeHeadingTitle = "";
            return title;
        }
        return "";
    };

    for (let j = 0; j < parsedItems.length; j++) {
        const item = parsedItems[j];

        if (item.kind === "hr") {
            activeHeadingIdx = -1;
            activeHeadingTitle = "";
            continue;
        }
        if (item.kind === "blank") {
            continue;
        }
        if (item.kind === "heading" || isLikelyBoldHeadingLine(item)) {
            activeHeadingIdx = j;
            activeHeadingTitle = item.text.trim();
            continue;
        }
        if (item.kind !== "line" || consumed[j]) continue;

        // Rule B: Same-line 2-token delimited pair (e.g. "Ddastoor / Pajuhf187").
        const sameLinePair = tryParseSameLineDelimitedPair(item);
        if (sameLinePair) {
            consumed[j] = true;
            let blockStartIdx = j;
            let website = "";
            let domain = "";
            let websiteItemIdx = -1;

            if (j - 1 >= 0 && !consumed[j - 1]) {
                const webPrev = tryExtractStandaloneWebsiteForUnlabeled(parsedItems[j - 1]);
                if (webPrev) {
                    website = webPrev.website;
                    domain = webPrev.domain;
                    websiteItemIdx = j - 1;
                    consumed[j - 1] = true;
                    blockStartIdx = j - 1;
                    if (webPrev.extraNoteHtml) extraNoteHtmlByIdx[j - 1] = webPrev.extraNoteHtml;
                }
            }

            const headingTitle = attachAdjacentHeading(blockStartIdx);
            detected.push({
                headingTitle,
                website,
                domain,
                username: sameLinePair.username,
                password: sameLinePair.password,
                websiteItemIdx,
                usernameItemIdx: j,
                passwordItemIdx: j,
            });
            continue;
        }

        // Rule A: Adjacent unlabeled Username (j-1) + Password (j) lines,
        // with optional preceding bare domain/URL on line (j-2).
        const candidatePass = tryExtractStandaloneUnlabeledPassword(item);
        if (candidatePass && j - 1 >= 0 && !consumed[j - 1]) {
            const candidateUser = tryExtractStandaloneUnlabeledUsername(parsedItems[j - 1]);
            if (candidateUser) {
                consumed[j - 1] = true;
                consumed[j] = true;
                let blockStartIdx = j - 1;
                let website = "";
                let domain = "";
                let websiteItemIdx = -1;

                if (j - 2 >= 0 && !consumed[j - 2]) {
                    const webPrev2 = tryExtractStandaloneWebsiteForUnlabeled(parsedItems[j - 2]);
                    if (webPrev2) {
                        website = webPrev2.website;
                        domain = webPrev2.domain;
                        websiteItemIdx = j - 2;
                        consumed[j - 2] = true;
                        blockStartIdx = j - 2;
                        if (webPrev2.extraNoteHtml) extraNoteHtmlByIdx[j - 2] = webPrev2.extraNoteHtml;
                    }
                }

                const headingTitle = attachAdjacentHeading(blockStartIdx);
                detected.push({
                    headingTitle,
                    website,
                    domain,
                    username: candidateUser,
                    password: candidatePass,
                    websiteItemIdx,
                    usernameItemIdx: j - 1,
                    passwordItemIdx: j,
                });
            }
        }
    }

    if (detected.length === 0) {
        return null;
    }

    const assignmentsByItemIdx = new Map();
    const pushAssign = (itemIdx, entryIndex, field, value) => {
        if (itemIdx < 0 || !value) return;
        let list = assignmentsByItemIdx.get(itemIdx);
        if (!list) {
            list = [];
            assignmentsByItemIdx.set(itemIdx, list);
        }
        list.push({ entryIndex, field, value });
    };

    const logins = detected.map((d, idx) => {
        let label = "";
        if (d.headingTitle && !GENERIC_TEMPLATE_HEADING_RE.test(d.headingTitle)) {
            label = d.headingTitle;
        } else if (detected.length > 1) {
            label = `Login ${idx + 1}`;
        } else {
            label = cleanNoteTitle;
        }
        pushAssign(d.websiteItemIdx, idx, "website", d.website);
        pushAssign(d.usernameItemIdx, idx, "username", d.username);
        pushAssign(d.passwordItemIdx, idx, "password", d.password);
        return {
            label,
            website: d.website,
            domain: d.domain,
            username: d.username,
            password: d.password,
            totpRaw: "",
            totpSpec: null,
            inferred: true,
        };
    });

    const remainingEntries = [];
    const sourceBlocks = [];

    for (let i = 0; i < parsedItems.length; i++) {
        const item = parsedItems[i];
        if (item.kind === "hr" || item.kind === "blank") continue;
        if (consumedHeading[i]) continue;

        const itemAssignments = assignmentsByItemIdx.get(i) || [];
        if (consumed[i]) {
            appendItemAsSourceBlocks(sourceBlocks, item, itemAssignments, extraNoteHtmlByIdx[i]);
            if (extraNoteHtmlByIdx[i]) {
                remainingEntries.push({
                    item,
                    cls: { type: "other" },
                    consumed: true,
                    extraNoteHtml: extraNoteHtmlByIdx[i],
                });
            }
            continue;
        }

        const cls = item.kind === "line" ? classifyBlockItem(item) : { type: item.kind };
        if (cls.type !== "empty_notes_header") {
            appendItemAsSourceBlocks(sourceBlocks, item, []);
        }

        if (Array.isArray(item.sourceItems)) {
            for (const srcItem of item.sourceItems) {
                remainingEntries.push({ item: srcItem, cls: { type: "other" }, consumed: false });
            }
            continue;
        }
        remainingEntries.push({
            item,
            cls,
            consumed: false,
            extraNoteHtml: extraNoteHtmlByIdx[i],
        });
    }

    const remainingBlocks = collectRemainingBlocksFromEntries(remainingEntries);

    return {
        logins,
        remainingBlocks,
        sourceBlocks,
        hasCredentials: logins.length > 0,
    };
}

/**
 * Extract all login blocks (single or multi-login) from free-flowing note HTML
 * or plain text, while preserving 100% of every unconsumed line/block (including
 * embedded raster images, safe links, IFSC codes, customer-care numbers,
 * security Q&As, and Previous password archives) in `remainingBlocks`.
 *
 * Supports both same-line (`Username: alice`) and multi-line (`Username\nalice`)
 * label/value pairs by default. Smart unlabeled credential heuristics (adjacent
 * username+password lines and same-line delimited pairs) are opt-in via
 * `options.includeUnlabeled` (default `false` so live autofill stays conservative;
 * automatically enabled as fallback inside `buildLoginConversionPlan` when 0
 * labeled logins are found).
 *
 * Strictly skips locked Sensitive Note envelopes and binary data: payloads.
 *
 * @param {string} html
 * @param {string} [noteTitle=""]
 * @param {{ includeUnlabeled?: boolean }} [options={}]
 * @returns {{
 *   logins: Array<{
 *     label: string,
 *     website: string,
 *     domain: string,
 *     username: string,
 *     password: string,
 *     totpRaw: string,
 *     totpSpec: object | null,
 *     inferred?: boolean
 *   }>,
 *   remainingBlocks: string[],
 *   sourceBlocks: Array<{
 *     blockIndex: number,
 *     text: string,
 *     html: string,
 *     isImage: boolean,
 *     assignments: Array<{ entryIndex: number, field: string, value: string }>
 *   }>,
 *   hasCredentials: boolean
 * }}
 */
export function extractAllLoginsFromHtml(html, noteTitle = "", options = {}) {
    if (typeof html !== "string" || !html.trim()) {
        return { logins: [], remainingBlocks: [], sourceBlocks: [], hasCredentials: false };
    }
    if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) {
        return { logins: [], remainingBlocks: [], sourceBlocks: [], hasCredentials: false };
    }

    const rawParsedItems = parseHtmlToBlockItems(html);
    if (rawParsedItems.length === 0) {
        return { logins: [], remainingBlocks: [], sourceBlocks: [], hasCredentials: false };
    }

    const parsedItems = pairMultilineLabelValueItems(rawParsedItems);
    const includeUnlabeled = Boolean(options && options.includeUnlabeled);

    const drafts = [];
    let current = createDraftBlock();
    const pushCurrentIfNonEmpty = () => {
        if (current.headingItem || current.items.length > 0) {
            drafts.push(current);
        }
    };

    for (let idx = 0; idx < parsedItems.length; idx++) {
        const item = parsedItems[idx];
        const cls = classifyBlockItem(item);

        if (cls.type === "hr") {
            pushCurrentIfNonEmpty();
            current = createDraftBlock();
            continue;
        }

        if (cls.type === "heading") {
            pushCurrentIfNonEmpty();
            current = createDraftBlock(item, cls.title);
            continue;
        }

        if (cls.type === "blank") {
            if (draftHasCompleteCredentials(current)) {
                pushCurrentIfNonEmpty();
                current = createDraftBlock();
            }
            continue;
        }

        if (cls.type === "empty_notes_header") {
            if (draftHasCompleteCredentials(current)) {
                pushCurrentIfNonEmpty();
                current = createDraftBlock();
            }
            continue;
        }

        // Check for repeated credential fields triggering a new login block.
        const hasPendingBareWebsite = current.items.some((e) => e.cls.type === "bare_website");
        const hasPendingBareEmail = current.items.some((e) => e.cls.type === "bare_email");
        const triggersRepeatSplit =
            (cls.type === "website" && Boolean(current.website)) ||
            (cls.type === "username" && Boolean(current.username)) ||
            (cls.type === "password" && Boolean(current.password)) ||
            (cls.type === "totp" && Boolean(current.totpSpec)) ||
            (cls.type === "bare_website" && (Boolean(current.website) || hasPendingBareWebsite) && draftHasCompleteCredentials(current)) ||
            (cls.type === "bare_email" && (Boolean(current.username) || hasPendingBareEmail) && draftHasCompleteCredentials(current));

        if (triggersRepeatSplit) {
            pushCurrentIfNonEmpty();
            current = createDraftBlock();
        }

        const entry = { item, cls, consumed: false, extraNoteHtml: "" };
        const localIdx = current.items.length;
        current.items.push(entry);

        if (cls.type === "website") {
            current.website = cls.website;
            current.domain = cls.domain;
            current.websiteItemIdx = localIdx;
            current.websiteStructured = cls.isStructuredRow;
            entry.consumed = true;
            if (cls.remainder) {
                entry.extraNoteHtml = `<div>${escapeHtml(cls.remainder)}</div>`;
            }
        } else if (cls.type === "website_placeholder") {
            current.hasPlaceholderWebsite = true;
            current.websiteStructured = cls.isStructuredRow;
            entry.consumed = true;
        } else if (cls.type === "username") {
            current.username = cls.username;
            current.usernameExplicit = true;
            current.usernameItemIdx = localIdx;
            current.usernameStructured = cls.isStructuredRow;
            entry.consumed = true;
        } else if (cls.type === "username_placeholder") {
            current.hasPlaceholderUsername = true;
            current.usernameStructured = cls.isStructuredRow;
            entry.consumed = true;
        } else if (cls.type === "password") {
            current.password = cls.password;
            current.passwordItemIdx = localIdx;
            current.passwordStructured = cls.isStructuredRow;
            current.passwordMasked = cls.isMasked;
            entry.consumed = true;
        } else if (cls.type === "password_placeholder") {
            current.hasPlaceholderPassword = true;
            current.passwordStructured = cls.isStructuredRow;
            entry.consumed = true;
        } else if (cls.type === "totp") {
            current.totpSpec = cls.totpSpec;
            current.totpRaw = cls.totpRaw;
            current.totpItemIdx = localIdx;
            entry.consumed = true;
        }
    }
    pushCurrentIfNonEmpty();

    // Finalize each draft block and attach lone blank-line TOTP clusters to preceding login.
    const finalized = drafts.map(finalizeDraftBlock);
    const mergedFinalized = [];

    for (const block of finalized) {
        const { draft, isValidLogin } = block;
        const isLoneTotpBlock =
            isValidLogin &&
            Boolean(draft.totpSpec) &&
            !draft.website &&
            !draft.username &&
            !draft.password &&
            !draft.headingItem;

        if (isLoneTotpBlock && mergedFinalized.length > 0) {
            const prev = mergedFinalized[mergedFinalized.length - 1];
            if (prev.isValidLogin && !prev.draft.totpSpec) {
                const offset = prev.draft.items.length;
                prev.draft.totpSpec = draft.totpSpec;
                prev.draft.totpRaw = draft.totpRaw;
                if (draft.totpItemIdx !== -1) {
                    prev.draft.totpItemIdx = offset + draft.totpItemIdx;
                }
                prev.draft.items.push(...draft.items);
                continue;
            }
        }
        mergedFinalized.push(block);
    }

    const validBlocks = mergedFinalized.filter((b) => b.isValidLogin);
    const cleanNoteTitle = typeof noteTitle === "string" ? noteTitle.trim() : "";

    // When 0 labeled logins were found and unlabeled heuristics are opted in,
    // fall back to strict unlabeled credential detection while preserving all other lines.
    if (validBlocks.length === 0 && includeUnlabeled) {
        const unlabeledResult = extractUnlabeledLoginsFromItems(parsedItems, cleanNoteTitle);
        if (unlabeledResult) {
            return unlabeledResult;
        }
    }

    const logins = [];
    const remainingEntries = [];
    const sourceBlocks = [];

    let loginCounter = 0;
    for (const { draft, isValidLogin } of mergedFinalized) {
        if (!isValidLogin) {
            if (draft.headingItem) {
                remainingEntries.push({ item: draft.headingItem, cls: { type: "heading" }, consumed: false });
                appendItemAsSourceBlocks(sourceBlocks, draft.headingItem, []);
            }
            for (const entry of draft.items) {
                // Never drop lines from a non-credential block (restore consumed flag & paired source items).
                if (entry.cls?.type !== "empty_notes_header") {
                    appendItemAsSourceBlocks(sourceBlocks, entry.item, []);
                }
                if (Array.isArray(entry.item.sourceItems)) {
                    for (const srcItem of entry.item.sourceItems) {
                        remainingEntries.push({ item: srcItem, cls: { type: "other" }, consumed: false });
                    }
                } else {
                    remainingEntries.push({ ...entry, consumed: false });
                }
            }
            continue;
        }

        const entryIndex = loginCounter;
        loginCounter++;
        let label = "";
        if (draft.headingTitle && !GENERIC_TEMPLATE_HEADING_RE.test(draft.headingTitle)) {
            label = draft.headingTitle;
        } else if (validBlocks.length > 1) {
            label = `Login ${loginCounter}`;
        } else {
            label = cleanNoteTitle;
        }

        logins.push({
            label,
            website: draft.website,
            domain: draft.domain,
            username: draft.username,
            password: draft.password,
            totpRaw: draft.totpRaw,
            totpSpec: draft.totpSpec,
        });

        // Any unconsumed lines inside a credential block (e.g. IFSC, Customer Care,
        // Previous password, embedded images, safe links) are preserved verbatim!
        for (let localIdx = 0; localIdx < draft.items.length; localIdx++) {
            const entry = draft.items[localIdx];
            remainingEntries.push(entry);

            const clsType = entry.cls?.type;
            if (
                clsType === "empty_notes_header" ||
                clsType === "website_placeholder" ||
                clsType === "username_placeholder" ||
                clsType === "password_placeholder"
            ) {
                continue;
            }

            const itemAssignments = [];
            if (localIdx === draft.websiteItemIdx && draft.website) {
                itemAssignments.push({ entryIndex, field: "website", value: draft.website });
            }
            if (localIdx === draft.usernameItemIdx && draft.username) {
                itemAssignments.push({ entryIndex, field: "username", value: draft.username });
            }
            if (localIdx === draft.passwordItemIdx && draft.password) {
                itemAssignments.push({ entryIndex, field: "password", value: draft.password });
            }
            if (localIdx === draft.totpItemIdx && (draft.totpRaw || draft.totpSpec)) {
                const totpVal = draft.totpRaw || draft.totpSpec?.raw || draft.totpSpec?.secret || "";
                if (totpVal) {
                    itemAssignments.push({ entryIndex, field: "totp", value: totpVal });
                }
            }

            appendItemAsSourceBlocks(sourceBlocks, entry.item, itemAssignments, entry.extraNoteHtml);
        }
    }

    const remainingBlocks = collectRemainingBlocksFromEntries(remainingEntries);

    return {
        logins,
        remainingBlocks,
        sourceBlocks,
        hasCredentials: logins.length > 0,
    };
}

// ============================================================================
// 4. Smart #q=<domain> Search Helper
// ============================================================================

/**
 * Score how well a note matches a `#q=<domain>` search query inside eNotesMgr.
 * Surfaces both notes containing matching Website/domain credentials ("domain")
 * and notes whose title matches the domain's brand ("title"), plus literal text
 * matches ("literal"). Strictly never inspects locked Sensitive Note envelopes
 * or binary payloads.
 *
 * @param {string} queryDomain
 * @param {string} noteTitle
 * @param {string} [noteHtml=""]
 * @returns {{ matched: boolean, rank: number, matchType: "domain" | "title" | "literal" | null }}
 */
export function scoreDomainSearchMatch(queryDomain, noteTitle, noteHtml = "") {
    if (typeof queryDomain !== "string" || !queryDomain.trim()) {
        return { matched: false, rank: 0, matchType: null };
    }

    const trimmedQuery = queryDomain.trim();
    const titleStr = typeof noteTitle === "string" ? noteTitle : "";
    const htmlStr = typeof noteHtml === "string" ? noteHtml : "";
    const bodyReadable =
        htmlStr.length > 0 &&
        !isSensitiveContent(htmlStr) &&
        !htmlStr.trimStart().startsWith("data:");

    const queryHost = extractHostname(trimmedQuery);
    const queryReg = queryHost ? extractRegistrableDomain(queryHost) : null;

    // 1. Exact/registrable domain match (rank 3).
    if (queryHost) {
        if (titleStr && matchDomainToLogin(queryHost, titleStr)) {
            return { matched: true, rank: 3, matchType: "domain" };
        }

        if (bodyReadable) {
            const extracted = extractAllLoginsFromHtml(htmlStr, titleStr);
            for (const login of extracted.logins) {
                if (
                    (login.domain && matchDomainToLogin(queryHost, login.domain)) ||
                    (login.website && matchDomainToLogin(queryHost, login.website))
                ) {
                    return { matched: true, rank: 3, matchType: "domain" };
                }
            }

            // Also detect domain matches on standalone Website:/URL: lines or http(s) links
            // even when a note doesn't yet store a password.
            const items = pairMultilineLabelValueItems(parseHtmlToBlockItems(htmlStr));
            for (const item of items) {
                if (item.links) {
                    for (const lnk of item.links) {
                        if (matchDomainToLogin(queryHost, lnk.href)) {
                            return { matched: true, rank: 3, matchType: "domain" };
                        }
                    }
                }
                const kv = item.kind === "tableRow" && item.cells?.length === 2
                    ? { label: item.cells[0].text.replace(/[:=]\s*$/, "").trim(), value: item.cells[1].text.trim() }
                    : splitKeyValueText(item.text);
                if (kv && URL_LABEL_RE.test(kv.label)) {
                    const web = normalizeWebsiteTarget(kv.value, { allowBareSchemeless: true });
                    if (web && matchDomainToLogin(queryHost, web.domain || web.website)) {
                        return { matched: true, rank: 3, matchType: "domain" };
                    }
                }
                HTTP_URL_INLINE_RE.lastIndex = 0;
                let m;
                while ((m = HTTP_URL_INLINE_RE.exec(item.text)) !== null) {
                    const rawUrl = trimTrailingPunctuation(m[0]);
                    if (matchDomainToLogin(queryHost, rawUrl)) {
                        return { matched: true, rank: 3, matchType: "domain" };
                    }
                }
            }
        }

        // 2. Title brand match (rank 2).
        const titleBrand = matchTitleBrandToHostname(titleStr, queryHost);
        if (titleBrand.matched) {
            return { matched: true, rank: 2, matchType: "title" };
        }
    }

    // 3. Literal case-insensitive match in title or readable body (rank 1).
    const needles = [trimmedQuery.toLowerCase()];
    if (queryReg && !needles.includes(queryReg)) needles.push(queryReg);
    if (queryHost && !needles.includes(queryHost)) needles.push(queryHost);

    const lowerTitle = titleStr.toLowerCase();
    for (const needle of needles) {
        if (needle && lowerTitle.includes(needle)) {
            return { matched: true, rank: 1, matchType: "literal" };
        }
    }

    if (bodyReadable) {
        const plainBody = stripTagsToPlainText(sanitizeHtmlFragment(htmlStr)).toLowerCase();
        for (const needle of needles) {
            if (needle && plainBody.includes(needle)) {
                return { matched: true, rank: 1, matchType: "literal" };
            }
        }
    }

    return { matched: false, rank: 0, matchType: null };
}

// ============================================================================
// 5. Lossless Login Template Conversion Builder & Structure Detector
// ============================================================================

/**
 * Return true when note HTML is already cleanly formatted as a Login Template
 * (matching `templates.js` or converted via `buildLoginConversionPlan`) so the
 * batch converter wizard skips it automatically.
 *
 * @param {string} html
 * @returns {boolean}
 */
export function isAlreadyStructuredLogin(html) {
    if (typeof html !== "string" || !html.trim()) return false;
    if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) return false;

    const items = pairMultilineLabelValueItems(parseHtmlToBlockItems(html));
    if (items.length === 0) return false;

    let structuredWebsiteCount = 0;
    let structuredUsernameCount = 0;
    let structuredPasswordCount = 0;
    let unstructuredCredCount = 0;
    let hasLoginHeading = false;
    let inNotesSection = false;

    for (const item of items) {
        const cls = classifyBlockItem(item);
        if (cls.type === "empty_notes_header") {
            inNotesSection = true;
            continue;
        }
        if (cls.type === "hr") {
            inNotesSection = false;
            continue;
        }
        if (cls.type === "heading") {
            inNotesSection = false;
            if (item.explicitHeadingTag && GENERIC_TEMPLATE_HEADING_RE.test(cls.title)) {
                hasLoginHeading = true;
            }
            continue;
        }
        if (cls.type === "website" || cls.type === "website_placeholder") {
            if (cls.isStructuredRow) structuredWebsiteCount++;
            else unstructuredCredCount++;
        } else if (cls.type === "username" || cls.type === "username_placeholder") {
            if (cls.isStructuredRow) structuredUsernameCount++;
            else unstructuredCredCount++;
        } else if (cls.type === "password" || cls.type === "password_placeholder") {
            if (cls.isStructuredRow) structuredPasswordCount++;
            else unstructuredCredCount++;
        } else if (cls.type === "totp") {
            if (!cls.isStructuredRow) unstructuredCredCount++;
        } else if (cls.type === "bare_website" && !inNotesSection) {
            unstructuredCredCount++;
        }
    }

    if (unstructuredCredCount > 0) return false;

    // Must have at least structured Password row (with .secret-mask) plus structured Website or Username.
    if (structuredPasswordCount > 0 && (structuredWebsiteCount > 0 || structuredUsernameCount > 0)) {
        return true;
    }

    // Also recognize a Login / Account heading paired with structured Website + Username (e.g. SSO/passkey login).
    if (hasLoginHeading && structuredWebsiteCount > 0 && structuredUsernameCount > 0) {
        return true;
    }

    return false;
}

function normalizeEditedEntry(entry, index, totalCount, noteTitle) {
    if (!entry || typeof entry !== "object") return null;
    const rawWebsite = typeof entry.website === "string" ? entry.website.trim() : "";
    let website = "";
    let domain = "";

    if (rawWebsite) {
        const parsedWeb = normalizeWebsiteTarget(rawWebsite, { allowBareSchemeless: true });
        if (parsedWeb) {
            website = parsedWeb.website;
            domain = parsedWeb.domain;
        }
    }

    const username = typeof entry.username === "string" ? entry.username.trim() : "";
    const rawPassword = typeof entry.password === "string" ? entry.password.trim() : "";
    const password = isPlaceholderPassword(rawPassword) ? "" : rawPassword;

    let totpRaw = typeof entry.totpRaw === "string" ? entry.totpRaw.trim() : "";
    let totpSpec = entry.totpSpec && typeof entry.totpSpec === "object" ? entry.totpSpec : null;
    if (totpRaw && !totpSpec) {
        totpSpec = parseTotpLine(totpRaw) || parseTotpLine(`TOTP: ${totpRaw}`);
        if (totpSpec) totpRaw = totpSpec.raw || totpRaw;
    } else if (totpSpec && !totpRaw) {
        totpRaw = totpSpec.raw || totpSpec.secret || "";
    }

    if (!website && !username && !password && !totpSpec) {
        return null;
    }

    const rawLabel = typeof entry.label === "string" ? entry.label.trim() : "";
    const label = rawLabel || (totalCount > 1 ? `Login ${index + 1}` : (noteTitle || ""));

    return {
        label,
        website,
        domain,
        username,
        password,
        totpRaw,
        totpSpec,
    };
}

function normalizeRemainingBlocksForNotes(blocks) {
    const out = [];
    let pendingTableRows = [];
    let pendingListItems = [];

    const flushTable = () => {
        if (pendingTableRows.length > 0) {
            out.push(`<table><tbody>${pendingTableRows.join("")}</tbody></table>`);
            pendingTableRows = [];
        }
    };
    const flushList = () => {
        if (pendingListItems.length > 0) {
            out.push(`<ul>${pendingListItems.join("")}</ul>`);
            pendingListItems = [];
        }
    };

    for (const blk of blocks) {
        let rawHtml = "";
        if (typeof blk === "string") {
            rawHtml = sanitizeHtmlFragment(blk).trim();
        } else if (blk && typeof blk === "object") {
            if (typeof blk.html === "string" && blk.html.trim()) {
                rawHtml = sanitizeHtmlFragment(blk.html).trim();
            } else if (typeof blk.text === "string" && blk.text.trim()) {
                rawHtml = `<div>${escapeHtml(blk.text.trim())}</div>`;
            }
        }
        if (!rawHtml) continue;

        if (/^<tr\b[\s\S]*<\/tr\s*>$/i.test(rawHtml)) {
            flushList();
            pendingTableRows.push(rawHtml);
            continue;
        }
        if (/^<li\b[\s\S]*<\/li\s*>$/i.test(rawHtml)) {
            flushTable();
            pendingListItems.push(rawHtml);
            continue;
        }

        flushTable();
        flushList();
        out.push(rawHtml);
    }

    flushTable();
    flushList();
    return out;
}

/**
 * Build a lossless, allowlist-sanitized Login Template conversion plan matching
 * `templates.js` for single-login or multi-login notes, followed by
 * `<div><strong>Notes:</strong></div>` preserving every unconsumed line/block
 * (images, safe links, IFSC, customer care, security Q&As, Previous password)
 * verbatim.
 *
 * @param {string} html
 * @param {string} [noteTitle=""]
 * @param {Array<{ label?: string, website?: string, username?: string, password?: string, totpRaw?: string, totpSpec?: object|null }> | null} [editedEntries=null]
 * @param {{ remainingBlocks?: Array<string | { text?: string, html?: string }> }} [options={}]
 * @returns {{
 *   canConvert: boolean,
 *   alreadyStructured: boolean,
 *   logins: Array<{ label: string, website: string, domain: string, username: string, password: string, totpRaw: string, totpSpec: object | null, inferred?: boolean }>,
 *   remainingBlocks: string[],
 *   sourceBlocks: Array<{ blockIndex: number, text: string, html: string, isImage: boolean, assignments: Array<{ entryIndex: number, field: string, value: string }> }>,
 *   html: string,
 *   preservedCount: number,
 *   hasCredentials: boolean
 * }}
 */
export function buildLoginConversionPlan(html, noteTitle = "", editedEntries = null, options = {}) {
    const cleanTitle = typeof noteTitle === "string" ? noteTitle.trim() : "";
    const alreadyStructured = isAlreadyStructuredLogin(html);
    let extracted = extractAllLoginsFromHtml(html, cleanTitle);
    if (extracted.logins.length === 0) {
        extracted = extractAllLoginsFromHtml(html, cleanTitle, { includeUnlabeled: true });
    }

    let effectiveLogins;
    if (Array.isArray(editedEntries)) {
        effectiveLogins = editedEntries
            .map((entry, idx) => normalizeEditedEntry(entry, idx, editedEntries.length, cleanTitle))
            .filter(Boolean);
    } else {
        effectiveLogins = extracted.logins;
    }

    const remainingBlocks = options && Array.isArray(options.remainingBlocks)
        ? normalizeRemainingBlocksForNotes(options.remainingBlocks)
        : extracted.remainingBlocks
            .map((block) => sanitizeHtmlFragment(block).trim())
            .filter(Boolean);

    const sourceBlocks = Array.isArray(extracted.sourceBlocks)
        ? extracted.sourceBlocks.map((b) => ({
            blockIndex: b.blockIndex,
            text: b.text,
            html: b.html,
            isImage: Boolean(b.isImage),
            assignments: Array.isArray(b.assignments)
                ? b.assignments.map((a) => ({ ...a }))
                : [],
        }))
        : [];

    if (effectiveLogins.length === 0) {
        return {
            canConvert: false,
            alreadyStructured,
            logins: [],
            remainingBlocks,
            sourceBlocks,
            html: typeof html === "string" ? sanitizeHtmlFragment(html) : "",
            preservedCount: remainingBlocks.length,
            hasCredentials: false,
        };
    }

    const parts = [];
    const multi = effectiveLogins.length > 1;

    for (let idx = 0; idx < effectiveLogins.length; idx++) {
        const entry = effectiveLogins[idx];
        if (idx > 0) {
            parts.push("<hr>");
        }

        let headingText = "Login / Account";
        if (multi) {
            headingText = entry.label && entry.label !== cleanTitle
                ? entry.label
                : `Login / Account ${idx + 1}`;
        } else if (entry.label && entry.label !== cleanTitle && !GENERIC_TEMPLATE_HEADING_RE.test(entry.label)) {
            headingText = entry.label;
        }

        parts.push(`<h3>${escapeHtml(headingText)}</h3>`);
        parts.push(`<div><strong>Website:</strong> ${entry.website ? escapeHtml(entry.website) : ""}</div>`);
        parts.push(`<div><strong>Username:</strong> ${entry.username ? escapeHtml(entry.username) : ""}</div>`);
        const passDisplay = entry.password ? escapeHtml(entry.password) : "••••••••••••";
        parts.push(`<div><strong>Password:</strong> <span class="secret-mask">${passDisplay}</span></div>`);

        if (entry.totpRaw || entry.totpSpec) {
            const totpVal = entry.totpRaw || entry.totpSpec?.raw || entry.totpSpec?.secret || "";
            if (totpVal) {
                parts.push(`<div><strong>TOTP:</strong> <span class="secret-mask">${escapeHtml(totpVal)}</span></div>`);
            }
        }
    }

    parts.push("<div><strong>Notes:</strong></div>");
    for (const block of remainingBlocks) {
        parts.push(block);
    }

    const builtHtml = sanitizeHtmlFragment(parts.join("\n"));

    return {
        canConvert: true,
        alreadyStructured,
        logins: effectiveLogins,
        remainingBlocks,
        sourceBlocks,
        html: builtHtml,
        preservedCount: remainingBlocks.length,
        hasCredentials: true,
    };
}

// ============================================================================
// 6. Interactive Tap/Highlight Field Mapper (Shared by Single & Batch Modals)
// ============================================================================

const VALID_MAPPER_FIELDS = new Set(["website", "username", "password", "totp"]);

function mapperFieldToEntryProp(field) {
    return field === "totp" ? "totpRaw" : field;
}

function extractCleanBlockValueForField(block, field) {
    const rawText = typeof block?.text === "string" ? block.text.trim() : "";
    if (!rawText) return "";

    const kv = splitKeyValueText(rawText);
    if (kv && kv.value) {
        const label = kv.label;
        const val = unwrapPipeMask(kv.value);
        if (field === "website" && URL_LABEL_RE.test(label)) {
            return val;
        }
        if (field === "username" && USERNAME_LABEL_RE.test(label) && !NON_USERNAME_LABEL_RE.test(label)) {
            return val;
        }
        if (
            field === "password" &&
            ((PASSWORD_LABEL_RE.test(label) && !NON_PASSWORD_LABEL_RE.test(label)) ||
                isPreviousPasswordLabel(label))
        ) {
            return val;
        }
        if (field === "totp" && (TOTP_LABEL_HINT_RE.test(label) || STANDALONE_TOTP_LABEL_RE.test(label))) {
            return val;
        }
    }

    if (field === "website") {
        const directWeb = normalizeWebsiteTarget(rawText, { allowBareSchemeless: true });
        if (!directWeb && typeof block?.html === "string" && block.html) {
            const links = extractAnchorLinksFromFragment(block.html);
            if (links.length === 1 && links[0].href) {
                return links[0].href;
            }
        }
    }

    if (rawText.startsWith("||") && rawText.endsWith("||") && rawText.length > 4) {
        return unwrapPipeMask(rawText);
    }
    return rawText;
}

/**
 * Pure, stateful Interactive Tap/Highlight Field Mapper shared by both the
 * Single-Note Login Converter (`main.js`) and Batch Conversion Wizard (`settings.js`).
 *
 * Guarantees lossless field assignment, lossless swapping when fixing misclassified
 * guesses, substring extraction without losing surrounding prose, and automatic
 * return of blocks to `Notes:` whenever a field is cleared or an entry is removed.
 *
 * @param {string} html
 * @param {string} [noteTitle=""]
 */
export function createInteractiveLoginMapper(html, noteTitle = "") {
    const cleanTitle = typeof noteTitle === "string" ? noteTitle.trim() : "";
    const initialPlan = buildLoginConversionPlan(html, cleanTitle);

    let entries;
    if (initialPlan.logins.length > 0) {
        entries = initialPlan.logins.map((l, idx) => ({
            label: l.label || (initialPlan.logins.length > 1 ? `Login ${idx + 1}` : (cleanTitle || "Login 1")),
            website: l.website || "",
            username: l.username || "",
            password: l.password || "",
            totpRaw: l.totpRaw || l.totpSpec?.raw || l.totpSpec?.secret || "",
        }));
    } else {
        entries = [
            {
                label: cleanTitle || "Login 1",
                website: "",
                username: "",
                password: "",
                totpRaw: "",
            },
        ];
    }

    const blocks = initialPlan.sourceBlocks.map((b) => ({
        blockIndex: b.blockIndex,
        text: b.text,
        html: b.html,
        isImage: Boolean(b.isImage),
        assignments: b.assignments.map((a) => ({ ...a })),
    }));

    let activeEntryIndex = 0;

    const isValidEntryIndex = (idx) => Number.isInteger(idx) && idx >= 0 && idx < entries.length;
    const isValidBlockIndex = (idx) => Number.isInteger(idx) && idx >= 0 && idx < blocks.length;

    const removeFieldAssignmentsAcrossBlocks = (targetEntryIdx, targetField, exceptBlockIdx = -1) => {
        const returnedBlockIndices = [];
        for (const blk of blocks) {
            if (blk.blockIndex === exceptBlockIdx) continue;
            const beforeLen = blk.assignments.length;
            if (beforeLen === 0) continue;
            blk.assignments = blk.assignments.filter(
                (a) => !(a.entryIndex === targetEntryIdx && a.field === targetField)
            );
            if (beforeLen > 0 && blk.assignments.length === 0) {
                returnedBlockIndices.push(blk.blockIndex);
            }
        }
        return returnedBlockIndices;
    };

    const getState = () => ({
        entries: entries.map((e) => ({ ...e })),
        blocks: blocks.map((b) => ({
            blockIndex: b.blockIndex,
            text: b.text,
            html: b.html,
            isImage: b.isImage,
            assignments: b.assignments.map((a) => ({ ...a })),
        })),
        activeEntryIndex,
        remainingBlocks: blocks
            .filter((b) => b.assignments.length === 0)
            .map((b) => ({
                blockIndex: b.blockIndex,
                text: b.text,
                html: b.html,
                isImage: b.isImage,
            })),
        assignedCount: blocks.filter((b) => b.assignments.length > 0).length,
    });

    const setActiveEntry = (entryIndex) => {
        if (typeof entryIndex !== "number" || !Number.isFinite(entryIndex)) {
            return activeEntryIndex;
        }
        const intIdx = Math.trunc(entryIndex);
        activeEntryIndex = Math.max(0, Math.min(intIdx, entries.length - 1));
        return activeEntryIndex;
    };

    const addEntry = () => {
        const nextNum = entries.length + 1;
        entries.push({
            label: `Login ${nextNum}`,
            website: "",
            username: "",
            password: "",
            totpRaw: "",
        });
        activeEntryIndex = entries.length - 1;
        return activeEntryIndex;
    };

    const removeEntry = (entryIndex) => {
        if (!isValidEntryIndex(entryIndex)) {
            return { ok: false, reason: "invalid_entry", activeEntryIndex, returnedBlockIndices: [] };
        }

        const returnedBlockIndices = [];
        for (const blk of blocks) {
            const beforeLen = blk.assignments.length;
            if (beforeLen === 0) continue;
            blk.assignments = blk.assignments.filter((a) => a.entryIndex !== entryIndex);
            if (beforeLen > 0 && blk.assignments.length === 0) {
                returnedBlockIndices.push(blk.blockIndex);
            }
        }

        if (entries.length === 1) {
            entries[0] = {
                label: cleanTitle || "Login 1",
                website: "",
                username: "",
                password: "",
                totpRaw: "",
            };
            activeEntryIndex = 0;
        } else {
            entries.splice(entryIndex, 1);
            for (const blk of blocks) {
                for (const a of blk.assignments) {
                    if (a.entryIndex > entryIndex) {
                        a.entryIndex -= 1;
                    }
                }
            }
            activeEntryIndex = Math.max(0, Math.min(activeEntryIndex, entries.length - 1));
        }

        return {
            ok: true,
            activeEntryIndex,
            entriesCount: entries.length,
            returnedBlockIndices,
        };
    };

    const updateFieldManually = (entryIndex, field, value) => {
        if (!isValidEntryIndex(entryIndex)) {
            return { ok: false, reason: "invalid_entry", returnedBlockIndices: [] };
        }
        const rawField = typeof field === "string" ? field.trim() : "";
        const canonicalField = rawField === "totpRaw" ? "totp" : rawField;
        if (canonicalField !== "label" && !VALID_MAPPER_FIELDS.has(canonicalField)) {
            return { ok: false, reason: "invalid_field", returnedBlockIndices: [] };
        }

        const strVal = typeof value === "string" ? value : String(value ?? "");
        const prop = canonicalField === "label" ? "label" : mapperFieldToEntryProp(canonicalField);
        entries[entryIndex][prop] = strVal;

        let returnedBlockIndices = [];
        if (canonicalField !== "label" && strVal.trim() === "") {
            returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(entryIndex, canonicalField);
        }

        return { ok: true, value: strVal, returnedBlockIndices };
    };

    const assignWholeBlock = (blockIndex, entryIndex, field) => {
        if (!VALID_MAPPER_FIELDS.has(field)) {
            return { ok: false, reason: "invalid_field" };
        }
        if (!isValidEntryIndex(entryIndex)) {
            return { ok: false, reason: "invalid_entry" };
        }
        if (!isValidBlockIndex(blockIndex)) {
            return { ok: false, reason: "invalid_block" };
        }

        const block = blocks[blockIndex];
        if (block.isImage || !block.text.trim()) {
            return { ok: false, reason: "image_block" };
        }

        const value = extractCleanBlockValueForField(block, field);
        if (!value) {
            return { ok: false, reason: "image_block" };
        }

        // 1. Lossless swap: release any OTHER block previously assigned to (entryIndex, field).
        const returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(entryIndex, field, blockIndex);

        // 2. If this block was previously assigned to any OTHER field/entry (e.g. parser swapped
        //    username & password, or same-line split reassigned to a single field), detach those
        //    old assignments cleanly and clear stale values that still match the moved block.
        const priorOthers = block.assignments.filter(
            (a) => !(a.entryIndex === entryIndex && a.field === field)
        );
        for (const oldAssign of priorOthers) {
            const oldEntry = entries[oldAssign.entryIndex];
            const oldProp = mapperFieldToEntryProp(oldAssign.field);
            if (oldEntry && oldEntry[oldProp] === oldAssign.value) {
                oldEntry[oldProp] = "";
                const siblingReturns = removeFieldAssignmentsAcrossBlocks(
                    oldAssign.entryIndex,
                    oldAssign.field,
                    blockIndex
                );
                for (const idx of siblingReturns) {
                    if (!returnedBlockIndices.includes(idx)) returnedBlockIndices.push(idx);
                }
            }
        }

        // 3. Record single clean assignment on this block and update entry field.
        block.assignments = [{ entryIndex, field, value }];
        const prop = mapperFieldToEntryProp(field);
        entries[entryIndex][prop] = value;

        return { ok: true, value, returnedBlockIndices };
    };

    const assignSubstring = (blockIndex, selectedText, entryIndex, field) => {
        if (!VALID_MAPPER_FIELDS.has(field)) {
            return { ok: false, reason: "invalid_field" };
        }
        if (!isValidEntryIndex(entryIndex)) {
            return { ok: false, reason: "invalid_entry" };
        }
        if (!isValidBlockIndex(blockIndex)) {
            return { ok: false, reason: "invalid_block" };
        }

        const block = blocks[blockIndex];
        if (block.isImage) {
            return { ok: false, reason: "image_block" };
        }

        const cleanSelection = typeof selectedText === "string" ? selectedText.trim() : "";
        if (!cleanSelection) {
            return { ok: false, reason: "empty_selection" };
        }

        // Selecting the entire block text delegates to whole-block assignment (avoids duplicating line in Notes:).
        if (cleanSelection === block.text.trim()) {
            const res = assignWholeBlock(blockIndex, entryIndex, field);
            return { ...res, keptInNotes: false };
        }

        // Release any whole block that previously supplied (entryIndex, field) so it returns to Notes:.
        const returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(entryIndex, field);

        const prop = mapperFieldToEntryProp(field);
        entries[entryIndex][prop] = cleanSelection;

        return {
            ok: true,
            value: cleanSelection,
            keptInNotes: true,
            returnedBlockIndices,
        };
    };

    const returnBlockToNotes = (blockIndex) => {
        if (!isValidBlockIndex(blockIndex)) {
            return { ok: false, reason: "invalid_block", clearedFields: [] };
        }

        const block = blocks[blockIndex];
        const prevAssignments = block.assignments.slice();
        block.assignments = [];

        const clearedFields = [];
        for (const assign of prevAssignments) {
            const entry = entries[assign.entryIndex];
            const prop = mapperFieldToEntryProp(assign.field);
            if (entry && entry[prop] === assign.value) {
                entry[prop] = "";
                clearedFields.push({
                    entryIndex: assign.entryIndex,
                    field: assign.field,
                    value: assign.value,
                });
                // Also release any sibling multi-line label block that shared this exact assignment.
                removeFieldAssignmentsAcrossBlocks(assign.entryIndex, assign.field, blockIndex);
            }
        }

        return { ok: true, clearedFields };
    };

    const buildFinalPlan = () => {
        const snapshot = getState();
        return buildLoginConversionPlan(html, cleanTitle, snapshot.entries, {
            remainingBlocks: snapshot.remainingBlocks,
        });
    };

    return {
        getState,
        setActiveEntry,
        addEntry,
        removeEntry,
        updateFieldManually,
        assignWholeBlock,
        assignSubstring,
        returnBlockToNotes,
        buildFinalPlan,
    };
}
