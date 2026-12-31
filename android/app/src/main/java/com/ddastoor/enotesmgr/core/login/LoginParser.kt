package com.ddastoor.enotesmgr.core.login

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import java.text.Normalizer
import java.util.Locale
import java.util.regex.Pattern

// ============================================================================
// Public Data Models
// ============================================================================

/**
 * Normalized web target extracted from a URL or schemeless host string.
 */
data class NormalizedUrlCandidate(
    val website: String,
    val domain: String,
    val host: String,
    val remainder: String = "",
)

/**
 * Conservative title-brand match result (never promoted to a domain match).
 */
data class TitleBrandMatch(
    val matched: Boolean,
    val matchType: String = "title",
    val brand: String? = null,
)

enum class DomainMatchType(val wireName: String) {
    DOMAIN("domain"),
    TITLE("title"),
    LITERAL("literal"),
}

data class DomainSearchScore(
    val matched: Boolean,
    val rank: Int,
    val matchType: DomainMatchType? = null,
)

/**
 * Assignable login field slot used by [InteractiveLoginMapper] and converter UIs.
 */
enum class LoginFieldSlot(val wireName: String) {
    WEBSITE("website"),
    USERNAME("username"),
    PASSWORD("password"),
    TOTP("totp"),
    LABEL("label"),
    EXTRA_NOTES("extra_notes"),
    ;

    companion object {
        fun fromWireName(raw: String?): LoginFieldSlot? {
            if (raw == null) return null
            return when (raw.trim().lowercase(Locale.ROOT)) {
                "website", "url" -> WEBSITE
                "username", "user", "email" -> USERNAME
                "password", "pass" -> PASSWORD
                "totp", "totpraw", "2fa", "otp" -> TOTP
                "label", "title" -> LABEL
                "extra_notes", "notes", "extra" -> EXTRA_NOTES
                else -> null
            }
        }
    }
}

/**
 * Tracks which login entry and field slot consumed a source block.
 */
data class BlockAssignment(
    val entryIndex: Int,
    val field: LoginFieldSlot,
    val value: String,
)

/**
 * A single logical line/block parsed from the source entry HTML/text.
 */
data class LoginSourceBlock(
    val blockIndex: Int,
    val text: String,
    val html: String,
    val isImage: Boolean,
    val assignments: List<BlockAssignment> = emptyList(),
)

/**
 * Single parsed or editable login credential block.
 */
data class ParsedLoginDraft(
    val label: String = "",
    val website: String = "",
    val domain: String = "",
    val username: String = "",
    val password: String = "",
    val totpRaw: String = "",
    val totpSpec: TotpSpec? = null,
    val inferred: Boolean = false,
)

/**
 * Input wrapper for custom remaining blocks passed into [LoginParser.buildLoginConversionPlan]
 * or [LoginParser.renderLoginTemplateHtml].
 */
data class RemainingBlockInput(
    val text: String = "",
    val html: String = "",
)

/**
 * Result of parsing credentials from a single note/entry.
 */
data class LoginExtractionResult(
    val logins: List<ParsedLoginDraft>,
    val remainingBlocks: List<String>,
    val sourceBlocks: List<LoginSourceBlock>,
    val hasCredentials: Boolean,
    val isAlreadyLoginTemplate: Boolean = false,
    val verbatimLines: List<String> = emptyList(),
    val remainingVerbatimText: String = "",
)

/**
 * Result of building a lossless Login Template conversion plan.
 */
data class LoginConversionPlan(
    val canConvert: Boolean,
    val alreadyStructured: Boolean,
    val logins: List<ParsedLoginDraft>,
    val remainingBlocks: List<String>,
    val sourceBlocks: List<LoginSourceBlock>,
    val html: String,
    val preservedCount: Int,
    val hasCredentials: Boolean,
)

/**
 * Immutable snapshot of [InteractiveLoginMapper] state for Jetpack Compose UIs.
 */
data class InteractiveMapperState(
    val entries: List<ParsedLoginDraft>,
    val blocks: List<LoginSourceBlock>,
    val activeEntryIndex: Int,
    val remainingBlocks: List<LoginSourceBlock>,
    val assignedCount: Int,
    val sourceText: String,
    val sourceLines: List<String>,
    val canUndo: Boolean,
)

/**
 * Structured response for mutating operations on [InteractiveLoginMapper].
 */
data class MapperActionResult(
    val ok: Boolean,
    val reason: String? = null,
    val value: String? = null,
    val keptInNotes: Boolean = false,
    val returnedBlockIndices: List<Int> = emptyList(),
    val clearedFields: List<BlockAssignment> = emptyList(),
    val activeEntryIndex: Int = 0,
    val entriesCount: Int = 0,
)

/**
 * Confidence tier for batch vault conversion candidates.
 */
enum class LoginConfidence(val priority: Int) {
    HIGH(3),
    MEDIUM(2),
    LOW(1),
}

/**
 * Entry descriptor passed into [LoginParser.scanEntriesForLoginConversion].
 */
data class VaultLoginScanInput(
    val id: String,
    val name: String,
    val content: String,
    val isSensitive: Boolean = false,
    val isSensitiveUnlocked: Boolean = false,
    val isBinary: Boolean = false,
    val fileType: String = "richtext",
    val isTrashed: Boolean = false,
)

/**
 * Prioritized batch-conversion candidate with strictly password-masked preview summary.
 */
data class BatchLoginCandidate(
    val entryId: String,
    val entryName: String,
    val confidence: LoginConfidence,
    val loginCount: Int,
    val detectedDomains: List<String>,
    val previewSummary: String,
    val plan: LoginConversionPlan,
    val sourceHtml: String,
)

/**
 * Summary report from scanning unlocked vault entries for login conversion candidates.
 */
data class BatchLoginScanReport(
    val candidates: List<BatchLoginCandidate>,
    val totalScanned: Int,
    val skippedSensitiveCount: Int,
    val skippedBinaryCount: Int,
    val skippedAlreadyStructuredCount: Int,
    val skippedTrashedCount: Int,
    val skippedNoCredentialsCount: Int,
)

// ============================================================================
// Core LoginParser Engine (100% Web v17 Parity)
// ============================================================================

/**
 * Public-suffix-aware anti-phishing domain matching, multi-login free-flowing
 * entry extraction, lossless Login Template HTML rendering, and batch vault scanning
 * matching `www/js/lib/loginParser.js` (`v16`/`v17`) with seamless Rotate Password (#30)
 * and Android `AutofillService` interoperability.
 */
object LoginParser {

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val WHITESPACE_RE = Regex("\\s")
    private val PRINTABLE_ASCII_RE = Regex("^[\\x21-\\x7e]+$")
    private val SCHEME_RE = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*):")
    private val PORT_TAIL_RE = Regex("^\\d{1,5}(?:[/?#]|$)")
    private val PORT_ONLY_RE = Regex("^\\d{1,5}$")
    private val HOST_LABEL_RE = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val TLD_RE = Regex("^[a-z]{2,63}$")
    private val ANDROID_PKG_RE = Regex("^[a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    private val MULTI_LABEL_PUBLIC_SUFFIXES: Set<String> = setOf(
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
    )

    private val GENERIC_DOMAIN_LABELS: Set<String> = setOf(
        "bank", "login", "portal", "mail", "account", "web", "app", "www",
        "online", "secure", "auth", "signin", "signup", "netbanking", "site",
        "home", "info", "store", "shop", "cloud", "pay", "card",
    )

    private val TITLE_NOISE_WORDS: Set<String> = setOf(
        "copy", "old", "new", "backup", "login", "account", "password",
        "passwords", "notes", "note", "credentials", "creds", "personal",
        "work", "my", "the",
    )

    private val KNOWN_BRAND_SUFFIXES: Set<String> = setOf(
        "bank", "card", "pay", "mail", "india", "net", "online", "group",
        "fin", "sec", "direct", "banking", "corp", "app", "web",
    )

    private val NON_DOMAIN_FILE_EXTENSIONS: Set<String> = setOf(
        "txt", "pdf", "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico",
        "csv", "json", "xml", "html", "htm", "js", "mjs", "cjs", "ts", "css",
        "md", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt",
        "zip", "tar", "gz", "rar", "7z", "mp3", "mp4", "wav", "ogg", "webm",
        "pem", "key", "crt", "cer", "p12", "pfx", "kdbx", "enc", "bak", "log",
        "ini", "cfg", "conf", "yml", "yaml", "exe", "apk", "dmg", "iso", "ics",
        "sensitive",
    )

    internal val URL_LABEL_RE = Regex(
        "^(?:website|url|site|login(?:\\s*url)?|portal|host(?:\\s*/\\s*endpoint)?|endpoint|link|app(?:\\s*url)?|web(?:\\s*site|\\s*address)?|domain)$",
        RegexOption.IGNORE_CASE,
    )

    internal val USERNAME_LABEL_RE = Regex(
        "^(?:(?:login|account|app|web|portal|site|work|personal|net\\s*banking|online)\\s+)?(?:user\\s*(?:name|id)?|login(?:\\s*(?:id|name))?|e-?mail(?:\\s*(?:address|id))?|account\\s*(?:id|name)|customer\\s*id|client\\s*id|member\\s*id|crn|handle|uid|id)$",
        RegexOption.IGNORE_CASE,
    )

    internal val NON_USERNAME_LABEL_RE = Regex(
        "\\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|token|api\\s*key|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\\s*card|amex|rupay|debit|credit|cvv|cvc|pan|passport|ssn|aadhaar|aadhar|ifsc|micr|swift|iban|routing|account\\s*(?:number|no\\.?|#)|a/c|url|website|link|phone|mobile|helpline|customer\\s*care|address|expiry|expires|issued|previous|old|former|archived|security\\s*question|hint|answer)\\b",
        RegexOption.IGNORE_CASE,
    )

    internal val PASSWORD_LABEL_RE = Regex(
        "^(?:(?:login|account|app|web|portal|master|user|site|net\\s*banking|sign[- ]?in|online)\\s+)?(?:password|passphrase|passcode|passwd|pwd|pass)$|^(?:login|app|web|portal|net\\s*banking)\\s+pin$",
        RegexOption.IGNORE_CASE,
    )

    internal val NON_PASSWORD_LABEL_RE = Regex(
        "\\b(?:previous|old|former|archived|expired|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\\s*card|amex|rupay|debit|credit|cvv|cvc|card\\s*pin|atm\\s*pin|debit\\s*pin|credit\\s*pin|upi\\s*pin|sim\\s*pin|pan|passport|ssn|aadhaar|aadhar|ifsc|micr|swift|iban|account\\s*(?:number|no\\.?|#)|a/c|routing|sort\\s*code|hint|question|security\\s*question|answer|policy|expiry|expires|expiration|manager|reset|url|website|link|customer\\s*care|helpline)\\b",
        RegexOption.IGNORE_CASE,
    )

    internal val TOTP_LABEL_HINT_RE = Regex("\\b(?:2fa|totp|otp|authenticator)\\b", RegexOption.IGNORE_CASE)

    internal val STANDALONE_TOTP_LABEL_RE = Regex(
        "^(?:2fa|totp|otp|authenticator|mfa)(?:\\s+(?:secret|key|code|seed|uri|token|setup))?$",
        RegexOption.IGNORE_CASE,
    )

    private val PLACEHOLDER_PASSWORDS: Set<String> = setOf(
        "password", "your-password", "your_password", "your password",
        "enter-password", "enter password", "my-password", "my password",
        "password-placeholder", "placeholder", "secret", "passcode",
        "passphrase", "tbd", "todo", "n/a", "na", "none", "xxxx",
    )

    private val PLACEHOLDER_USERNAMES: Set<String> = setOf(
        "username", "user", "your-username", "your_username", "your username",
        "email", "your-email", "your_email", "your email",
        "email@example.com", "user@example.com", "name@example.com",
        "your-email@example.com", "login", "account", "tbd", "todo",
        "n/a", "na", "none", "placeholder",
    )

    private val BARE_EMAIL_LINE_RE = Regex(
        "^[A-Za-z0-9._%+\\-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,63}$",
    )

    private val HTTP_URL_INLINE_RE = Regex("(?<![A-Za-z0-9])https?://[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val UNSAFE_SCHEME_SPAN_RE = Regex(
        "(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem|chrome|about|mailto|otpauth):[^\\s]+",
        RegexOption.IGNORE_CASE,
    )
    private val KNOWN_SCHEME_PREFIX_RE = Regex(
        "^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript|file|chrome|about):",
        RegexOption.IGNORE_CASE,
    )
    private val SIMPLE_SCHEME_PREFIX_RE = Regex(
        "^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data):",
        RegexOption.IGNORE_CASE,
    )

    private val NAMED_ENTITIES: Map<String, String> = mapOf(
        "amp" to "&",
        "lt" to "<",
        "gt" to ">",
        "quot" to "\"",
        "apos" to "'",
        "nbsp" to " ",
        "ndash" to "\u2013",
        "mdash" to "\u2014",
        "hellip" to "\u2026",
        "bull" to "\u2022",
        "copy" to "\u00a9",
        "reg" to "\u00ae",
        "trade" to "\u2122",
    )

    private val ENTITY_RE = Regex("&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));")

    // Strict allowlist sanitizer tables (100% parity with www/js/lib/loginParser.js).
    private val SANITIZE_DROP_TAGS: Set<String> = setOf(
        "script", "style", "iframe", "object", "embed", "applet",
        "svg", "math", "form", "link", "meta", "base", "noscript",
        "template", "textarea", "select", "button", "option",
        "video", "source", "track",
    )

    private val SANITIZE_ALLOWED_TAGS: Set<String> = setOf(
        "a", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
        "sub", "sup", "code", "pre", "p", "div", "br", "hr",
        "ul", "ol", "li", "blockquote",
        "h1", "h2", "h3", "h4", "h5", "h6",
        "span", "img", "audio", "input",
        "table", "thead", "tbody", "tr", "td", "th",
    )

    private val SANITIZE_VOID_TAGS: Set<String> = setOf("br", "hr", "img", "input")

    private val ALL_HTML_VOID_TAGS: Set<String> = setOf(
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    )

    private val SANITIZE_ALLOWED_CLASSES_BY_TAG: Map<String, Set<String>> = mapOf(
        "span" to setOf("secret-mask"),
        "code" to setOf("mono-inline"),
        "div" to setOf("media-embed", "checklist-row"),
    )

    private val BLOCK_BOUNDARY_TAGS: Set<String> = setOf(
        "address", "article", "aside", "blockquote", "dd", "details", "dialog",
        "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
        "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
        "tfoot", "th", "thead", "tr", "ul",
    )

    private val HEADING_TAGS: Set<String> = setOf("h1", "h2", "h3", "h4", "h5", "h6")

    private val GENERIC_TEMPLATE_HEADING_RE = Regex("^login\\s*(?:/\\s*account)?(?:\\s+\\d+)?$", RegexOption.IGNORE_CASE)
    private val EMPTY_NOTES_HEADER_RE = Regex("^notes?\\s*[:=]?\\s*$", RegexOption.IGNORE_CASE)
    private val TEXT_DIVIDER_RE = Regex("^[-=*_]{3,}$")
    private val MARKDOWN_HEADING_RE = Regex("^#{1,4}\\s+(.+?)(?:\\s+#{1,4})?$")
    private val EQUALS_HEADING_RE = Regex("^={2,}\\s*(.+?)\\s*={2,}$")

    private val INDIAN_IFSC_RE = Regex("^[A-Z]{4}0[A-Z0-9]{6}$")
    private val INDIAN_PAN_RE = Regex("^[A-Z]{5}[0-9]{4}[A-Z]$")

    private val ISO_DATE_RE = Regex("^\\d{4}[-/.]\\d{1,2}[-/.]\\d{1,2}$")
    private val DMY_DATE_RE = Regex("^\\d{1,2}[-/.]\\d{1,2}[-/.]\\d{2,4}$")
    private val MONTH_YEAR_DATE_RE = Regex("^(?:\\d{4}[-/]\\d{1,2}|\\d{1,2}[-/]\\d{4})$")
    private val ISO_DATETIME_RE = Regex(
        "^\\d{4}-\\d{2}-\\d{2}[T_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?$",
        RegexOption.IGNORE_CASE,
    )
    private val TIME_TOKEN_RE = Regex("^\\d{1,2}:\\d{2}(?::\\d{2})?(?:[ap]m)?$", RegexOption.IGNORE_CASE)
    private val NAMED_MONTH_DATE_RE = Regex(
        "^(?:\\d{1,2}[-./]?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[-./]?\\d{2,4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[-./]?\\d{1,2}[-./]?\\d{2,4})$",
        RegexOption.IGNORE_CASE,
    )

    private val CURRENCY_TOKEN_RE = Regex(
        "^(?:-?[+\$£€¥₹]\\d[\\d,.]*%?|-?\\d[\\d,.]*%|(?:USD|INR|EUR|GBP|AUD|CAD|JPY|RS\\.?)\\d[\\d,.]*)$",
        RegexOption.IGNORE_CASE,
    )
    private val PHONE_LIKE_TOKEN_RE = Regex("^[+]?(?:\\(\\d{1,5}\\)|\\d{1,5})(?:[-.]?\\d{2,6}){1,4}$")
    private val MASKED_PLACEHOLDER_TOKEN_RE = Regex(
        "^(?:(?:x{3,}|[*•●▪◦]{3,})[-_.]?[A-Za-z0-9]*|[A-Za-z0-9]*[-_.]?(?:x{4,}|[*•●▪◦]{4,}))$",
        RegexOption.IGNORE_CASE,
    )

    private val PASSWORD_SYMBOL_RE = Regex("[!@#\$%^&*_\\-+=?~]")
    private val UNLABELED_USERNAME_TOKEN_RE = Regex("^[A-Za-z0-9][A-Za-z0-9._@+-]{2,47}$")

    private val COMMON_WEB_TLDS: Set<String> = setOf(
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
    )

    private val GENERIC_NON_USERNAME_WORDS: Set<String> = setOf(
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
    )

    // Pre-compiled Patterns for O(N) region-based HTML scanning (zero substring slicing).
    private val PAT_OPEN_TAG_NAME: Pattern = Pattern.compile("<([A-Za-z][A-Za-z0-9:-]*)")
    private val PAT_TAG_WITH_OPT_SLASH: Pattern = Pattern.compile("<(/?)([A-Za-z][A-Za-z0-9:-]*)")
    private val PAT_TD_OR_TH: Pattern = Pattern.compile("<(td|th)(?=[\\s/>])", Pattern.CASE_INSENSITIVE)
    private val PAT_ATTR: Pattern = Pattern.compile(
        "([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+)))?",
    )
    private val PAT_ANCHOR: Pattern = Pattern.compile("<a\\b([^>]*)>([\\s\\S]*?)</a\\s*>", Pattern.CASE_INSENSITIVE)
    private val PAT_EMPTY_DIV: Pattern = Pattern.compile("<div\\b[^>]*>\\s*(?:<br\\s*/?>\\s*)?</div\\s*>", Pattern.CASE_INSENSITIVE)
    private val PAT_EMPTY_P: Pattern = Pattern.compile("<p\\b[^>]*>\\s*(?:<br\\s*/?>\\s*)?</p\\s*>", Pattern.CASE_INSENSITIVE)
    private val PAT_SELF_CLOSING_TAIL: Pattern = Pattern.compile("/\\s*$")

    private val SECRET_MASK_CLASS_RE = Regex("<span\\b[^>]*\\bclass=\"[^\"]*\\bsecret-mask\\b[^\"]*\"", RegexOption.IGNORE_CASE)
    private val MEDIA_TAG_RE = Regex("<(?:img|audio)\\b", RegexOption.IGNORE_CASE)
    private val CHECKBOX_INPUT_RE = Regex("<input\\b[^>]*type=\"checkbox\"", RegexOption.IGNORE_CASE)
    private val WHOLE_BOLD_RE = Regex("^<(strong|b)\\b[^>]*>([\\s\\S]*)</\\1\\s*>$", RegexOption.IGNORE_CASE)
    private val BOLD_LABEL_PREFIX_RE = Regex("^<(?:strong|b)\\b[^>]*>[^<]{1,48}[:=]?</(?:strong|b)\\s*>", RegexOption.IGNORE_CASE)
    private val WHOLE_SECRET_MASK_RE = Regex(
        "^<span\\b[^>]*\\bclass=\"[^\"]*\\bsecret-mask\\b[^\"]*\"[^>]*>[\\s\\S]*</span\\s*>$",
        RegexOption.IGNORE_CASE,
    )
    private val KV_COLON_EQ_RE = Regex("^([^:=\\n]{1,48}?)\\s*([:=])\\s*(.*)$")
    private val KV_DASH_RE = Regex("^([^:=\\n]{1,48}?)\\s+[-\\u2013\\u2014]\\s+(.+)$")
    private val BULLET_PREFIX_RE = Regex("^[-*•]\\s+")
    private val PURE_INTERBLOCK_WS_RE = Regex("^[ \\t]*\\n?[ \\t]*$")
    private val SAME_LINE_PAIR_PATTERNS: List<Regex> = listOf(
        Regex("^([^\\s|]+)\\s*(?<!\\|)\\|(?!\\|)\\s*(\\|\\|[^|\\n]+\\|\\||[^\\s|]+)$"),
        Regex("^([^\\s/]+)\\s*/\\s*([^\\s/]+)$"),
        Regex("^(\\S+)\\s+[-\\u2013\\u2014]\\s+(\\S+)$"),
        Regex("^(\\S+)(?:\\t+|[ ]{2,})(\\S+)$"),
    )
    private val TR_WRAP_RE = Regex("^<tr\\b[\\s\\S]*</tr\\s*>$", RegexOption.IGNORE_CASE)
    private val LI_WRAP_RE = Regex("^<li\\b[\\s\\S]*</li\\s*>$", RegexOption.IGNORE_CASE)

    // ========================================================================
    // 1. Public-Suffix-Aware & Anti-Phishing Domain Matching
    // ========================================================================

    /**
     * Return true strictly for local loopback hosts (`"localhost"` or `"127.0.0.1"`).
     * Rejects IPv6 loopback (`"::1"`, `"[::1]"`), other `127.x` addresses, and lookalikes.
     */
    fun isLoopbackHost(host: String?): Boolean {
        if (host == null || CONTROL_CHAR_RE.containsMatchIn(host)) return false
        val lower = host.trim().lowercase(Locale.ROOT)
        if (lower.isEmpty() || WHITESPACE_RE.containsMatchIn(lower)) return false
        val normalized = if (lower == "localhost.") "localhost" else lower
        return normalized == "localhost" || normalized == "127.0.0.1"
    }

    /**
     * Extract and normalize a safe hostname from a full `http(s)://` URL or a
     * schemeless `domain/host[:port][/path]` string.
     *
     * Strictly rejects unsafe schemes (`javascript:`, `data:`, `file:`, `chrome:`,
     * `about:`, `mailto:`, `otpauth:`, etc.), emails (`user@domain.com`), embedded
     * userinfo, control chars, internal spaces, backslashes, non-loopback IPv4/IPv6
     * literals (`192.168.1.1`, `[::1]`), obfuscated IPv4 encodings (`0x7f000001`,
     * `127.1`, `2130706433`), non-ASCII/IDN hosts, and punycode homograph labels
     * (`xn--...` in any label).
     */
    fun extractHostname(rawUrlOrHost: String?): String? {
        if (rawUrlOrHost == null) return null
        if (CONTROL_CHAR_RE.containsMatchIn(rawUrlOrHost)) return null
        val trimmed = rawUrlOrHost.trim()
        if (trimmed.isEmpty() || WHITESPACE_RE.containsMatchIn(trimmed)) return null

        val schemeMatch = SCHEME_RE.find(trimmed)
        val afterColon = if (schemeMatch != null) trimmed.substring(schemeMatch.value.length) else ""
        val leftScheme = schemeMatch?.groupValues?.get(1)?.lowercase(Locale.ROOT).orEmpty()
        val isSchemelessHostPort = schemeMatch != null &&
            (leftScheme == "localhost" || leftScheme.contains('.')) &&
            PORT_TAIL_RE.containsMatchIn(afterColon)

        val rawAuthority: String = if (schemeMatch != null && !isSchemelessHostPort) {
            if (leftScheme != "http" && leftScheme != "https") return null
            if (!afterColon.startsWith("//")) return null
            val rest = afterColon.substring(2)
            if (rest.isEmpty()) return null
            val authEnd = rest.indexOfAny(charArrayOf('/', '?', '#'))
            if (authEnd == -1) rest else rest.substring(0, authEnd)
        } else {
            if (trimmed.startsWith("/") || trimmed.startsWith("\\")) return null
            val authEnd = trimmed.indexOfAny(charArrayOf('/', '?', '#'))
            if (authEnd == -1) trimmed else trimmed.substring(0, authEnd)
        }

        if (rawAuthority.isEmpty()) return null

        // Strictly printable ASCII only (rejects IDN Unicode and fullwidth dot tricks),
        // and reject userinfo (@), backslashes, percent-encoding, and IPv6 brackets.
        if (!PRINTABLE_ASCII_RE.matches(rawAuthority)) return null
        if (
            rawAuthority.contains('@') ||
            rawAuthority.contains('\\') ||
            rawAuthority.contains('[') ||
            rawAuthority.contains(']') ||
            rawAuthority.contains('%')
        ) {
            return null
        }

        // Separate host and optional port.
        var rawHost = rawAuthority
        val colonIdx = rawAuthority.indexOf(':')
        if (colonIdx != -1) {
            if (rawAuthority.indexOf(':', colonIdx + 1) != -1) return null
            val portStr = rawAuthority.substring(colonIdx + 1)
            if (!PORT_ONLY_RE.matches(portStr)) return null
            val portNum = portStr.toIntOrNull() ?: return null
            if (portNum < 1 || portNum > 65535) return null
            rawHost = rawAuthority.substring(0, colonIdx)
        }
        if (rawHost.isEmpty()) return null

        var hostname = rawHost.lowercase(Locale.ROOT)
        // Strip at most one trailing DNS root dot from non-IPv4 hostnames.
        if (hostname.endsWith('.') && hostname != "127.0.0.1.") {
            hostname = hostname.dropLast(1)
        }
        if (hostname.isEmpty()) return null

        if (hostname == "localhost" || hostname == "127.0.0.1") {
            return hostname
        }

        if (hostname.length > 253 || !hostname.contains('.')) return null
        val labels = hostname.split('.')
        if (labels.size < 2) return null

        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return null
            if (label.startsWith("xn--")) return null
            if (!HOST_LABEL_RE.matches(label)) return null
        }

        // Require an alphabetic TLD (also rejects all numeric IPv4 / obfuscated IP literals).
        val tld = labels.last()
        if (!TLD_RE.matches(tld)) return null

        return hostname
    }

    /**
     * Extract the public-suffix-aware registrable domain (eTLD+1) from a URL or
     * hostname (e.g. `"netbanking.hdfcbank.co.in"` -> `"hdfcbank.co.in"`).
     * Returns `null` for bare public suffixes (`"co.in"`), IP literals, loopback
     * hosts (handle via [isLoopbackHost]), punycode `xn--` labels, or invalid hosts.
     */
    fun extractRegistrableDomain(urlOrHost: String?): String? {
        val hostname = extractHostname(urlOrHost) ?: return null
        if (isLoopbackHost(hostname)) return null

        val parts = hostname.split('.')
        if (parts.size < 2) return null

        val tld = parts.last()
        if (tld == "localhost") return null

        val lastTwo = "${parts[parts.size - 2]}.$tld"
        if (lastTwo in MULTI_LABEL_PUBLIC_SUFFIXES) {
            if (parts.size < 3) return null
            return "${parts[parts.size - 3]}.$lastTwo"
        }

        return lastTwo
    }

    /**
     * Normalize a URL or schemeless host candidate (supporting `host:port`, paths,
     * and embedded `http(s)://` URLs while rejecting unsafe schemes, emails, and filenames).
     */
    fun normalizeUrlCandidate(raw: String?, allowBareSchemeless: Boolean = true): NormalizedUrlCandidate? =
        normalizeWebsiteTarget(raw, allowBareSchemeless = allowBareSchemeless)

    /**
     * Anti-phishing domain match between a page hostname/origin and a stored login
     * URL or domain. Returns `true` ONLY when both normalize to the exact same
     * loopback host OR to identical non-punycode registrable domains (eTLD+1).
     */
    fun matchDomainToLogin(pageHostname: String?, loginUrlOrDomain: String?): Boolean {
        val pageHost = extractHostname(pageHostname) ?: return false
        val loginHost = extractHostname(loginUrlOrDomain) ?: return false

        if (isLoopbackHost(pageHost) || isLoopbackHost(loginHost)) {
            return isLoopbackHost(pageHost) && isLoopbackHost(loginHost) && pageHost == loginHost
        }

        val pageReg = extractRegistrableDomain(pageHost) ?: return false
        val loginReg = extractRegistrableDomain(loginHost) ?: return false
        return pageReg == loginReg
    }

    /**
     * Strict anti-phishing domain & verified Android app-package matcher reusable by
     * Wave 4 `AutofillService`.
     *
     * Rules:
     * 1. Explicit `http://` / `https://` target origins MUST match strictly via eTLD+1
     *    or exact loopback equality ([matchDomainToLogin]) — caller package hints can
     *    NEVER override a mismatched web origin (e.g. `evil-chase.com` or
     *    `chase.com.evil.net` NEVER matches `chase.com`).
     * 2. Explicit `androidapp://<pkg>` / `android://<pkg>` entries match ONLY exact
     *    verified package names against [targetOriginOrHost] or [appPackageHints].
     * 3. For native Android apps (non-HTTP target), verified domain hints in
     *    [appPackageHints] (e.g. from Digital Asset Links or official package allowlists)
     *    are matched strictly via [matchDomainToLogin].
     */
    fun domainsMatchForAutofill(
        entryUrlOrDomain: String?,
        targetOriginOrHost: String?,
        appPackageHints: List<String> = emptyList(),
    ): Boolean {
        val cleanEntry = entryUrlOrDomain?.trim().orEmpty()
        val cleanTarget = targetOriginOrHost?.trim().orEmpty()
        if (cleanEntry.isEmpty()) return false
        if (CONTROL_CHAR_RE.containsMatchIn(cleanEntry) || CONTROL_CHAR_RE.containsMatchIn(cleanTarget)) {
            return false
        }

        val entryPkg = extractAndroidAppPackage(cleanEntry)
        val targetPkg = extractAndroidAppPackage(cleanTarget)
        if (entryPkg != null) {
            if (targetPkg != null && entryPkg.equals(targetPkg, ignoreCase = true)) return true
            if (ANDROID_PKG_RE.matches(cleanTarget) && entryPkg.equals(cleanTarget, ignoreCase = true)) {
                return true
            }
            for (hint in appPackageHints) {
                val hintClean = hint.trim()
                val hintPkg = extractAndroidAppPackage(hintClean)
                    ?: hintClean.takeIf { ANDROID_PKG_RE.matches(it) }
                if (hintPkg != null && entryPkg.equals(hintPkg, ignoreCase = true)) {
                    return true
                }
            }
            return false
        }

        // Direct web origin / hostname match (strict eTLD+1 or exact loopback).
        if (cleanTarget.isNotEmpty() && matchDomainToLogin(cleanTarget, cleanEntry)) {
            return true
        }

        // Never let appPackageHints bypass an explicit mismatched http(s):// web origin.
        val isExplicitWebOrigin = cleanTarget.startsWith("http://", ignoreCase = true) ||
            cleanTarget.startsWith("https://", ignoreCase = true)
        if (isExplicitWebOrigin) {
            return false
        }

        // Verified app-package domain hints (strict eTLD+1 match against entry).
        for (hint in appPackageHints) {
            val cleanHint = hint.trim()
            if (cleanHint.isEmpty()) continue
            if (matchDomainToLogin(cleanHint, cleanEntry)) {
                return true
            }
        }
        return false
    }

    private fun extractAndroidAppPackage(raw: String): String? {
        val lower = raw.lowercase(Locale.ROOT)
        val pkg = when {
            lower.startsWith("androidapp://") -> raw.substring("androidapp://".length)
            lower.startsWith("android://") -> raw.substring("android://".length)
            else -> return null
        }.trim()
        return pkg.takeIf { ANDROID_PKG_RE.matches(it) }
    }

    private fun tokenizeTitleForBrand(noteTitle: String?): List<String> {
        if (noteTitle.isNullOrBlank()) return emptyList()
        val normalized = Normalizer.normalize(noteTitle, Normalizer.Form.NFKD)
            .replace(Regex("[\\u0300-\\u036f]"), "")
            .lowercase(Locale.ROOT)
            .replace(Regex("['\\u2019]"), "")
            .replace(Regex("[^a-z0-9]+"), " ")
            .trim()
        if (normalized.isEmpty()) return emptyList()
        return normalized.split(Regex("\\s+")).filter { it.isNotEmpty() && it !in TITLE_NOISE_WORDS }
    }

    /**
     * Conservative title-brand fallback matching for free-flowing entries that lack
     * an explicit `Website:` field (e.g. `"HDFC Bank"` -> `"hdfcbank.co.in"`).
     * Always returns `matchType = "title"` and never promotes to a domain match.
     */
    fun matchTitleBrandToHostname(noteTitle: String?, pageHostname: String?): TitleBrandMatch {
        val noMatch = TitleBrandMatch(matched = false, matchType = "title", brand = null)
        if (noteTitle.isNullOrBlank()) return noMatch

        val regDomain = extractRegistrableDomain(pageHostname) ?: return noMatch
        val primaryLabel = regDomain.substringBefore('.')
        if (primaryLabel.length < 3 || primaryLabel in GENERIC_DOMAIN_LABELS) {
            return noMatch
        }

        val tokens = tokenizeTitleForBrand(noteTitle)
        if (tokens.isEmpty()) return noMatch

        // Rule 1: A non-generic title token equals the full primary domain label.
        for (tok in tokens) {
            if (tok !in GENERIC_DOMAIN_LABELS && tok == primaryLabel) {
                return TitleBrandMatch(matched = true, matchType = "title", brand = primaryLabel)
            }
        }

        // Rule 2: Concatenating consecutive title tokens (including at least one
        // distinctive non-generic token) equals the primary domain label.
        for (i in tokens.indices) {
            val sb = StringBuilder(tokens[i])
            var hasDistinctive = tokens[i] !in GENERIC_DOMAIN_LABELS
            var j = i + 1
            while (j < tokens.size && j < i + 4) {
                sb.append(tokens[j])
                if (tokens[j] !in GENERIC_DOMAIN_LABELS) hasDistinctive = true
                if (sb.length > primaryLabel.length) break
                if (sb.toString() == primaryLabel && hasDistinctive) {
                    return TitleBrandMatch(matched = true, matchType = "title", brand = primaryLabel)
                }
                j++
            }
        }

        // Rule 3: A distinctive title token (len >= 4, non-generic) matches the start
        // of primaryLabel followed immediately by a known brand suffix.
        for (tok in tokens) {
            if (tok.length < 4 || tok in GENERIC_DOMAIN_LABELS) continue
            if (primaryLabel.startsWith(tok) && primaryLabel.length > tok.length) {
                val suffix = primaryLabel.substring(tok.length)
                if (suffix in KNOWN_BRAND_SUFFIXES) {
                    return TitleBrandMatch(matched = true, matchType = "title", brand = primaryLabel)
                }
            }
        }

        return noMatch
    }

    // ========================================================================
    // 2. Pure-Kotlin Allowlist HTML Sanitizer & Entity / Block Parser
    // ========================================================================

    internal fun decodeHtmlEntities(str: String?): String {
        if (str.isNullOrEmpty() || !str.contains('&')) return str.orEmpty()
        return ENTITY_RE.replace(str) { m ->
            val hex = m.groupValues[1]
            val dec = m.groupValues[2]
            val name = m.groupValues[3]
            when {
                hex.isNotEmpty() -> {
                    val cp = hex.toIntOrNull(16)
                    if (cp != null && cp in 1..0x10FFFF && (cp < 0xD800 || cp > 0xDFFF)) {
                        if (cp == 0xA0) " " else String(Character.toChars(cp))
                    } else {
                        m.value
                    }
                }
                dec.isNotEmpty() -> {
                    val cp = dec.toIntOrNull(10)
                    if (cp != null && cp in 1..0x10FFFF && (cp < 0xD800 || cp > 0xDFFF)) {
                        if (cp == 0xA0) " " else String(Character.toChars(cp))
                    } else {
                        m.value
                    }
                }
                else -> NAMED_ENTITIES[name.lowercase(Locale.ROOT)] ?: m.value
            }
        }
    }

    internal fun escapeHtml(str: String?): String {
        if (str.isNullOrEmpty()) return ""
        val sb = StringBuilder(str.length + 16)
        for (ch in str) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun escapeAttr(str: String?): String {
        if (str.isNullOrEmpty()) return ""
        val sb = StringBuilder(str.length + 16)
        for (ch in str) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '"' -> sb.append("&quot;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun findTagEnd(html: String, startIdx: Int): Int {
        var quote: Char = '\u0000'
        for (i in startIdx until html.length) {
            val ch = html[i]
            if (quote != '\u0000') {
                if (ch == quote) quote = '\u0000'
            } else if (ch == '"' || ch == '\'') {
                quote = ch
            } else if (ch == '>') {
                return i
            }
        }
        return -1
    }

    private fun parseTagAttributes(attrStr: String): Map<String, String> {
        if (attrStr.isEmpty()) return emptyMap()
        val attrs = LinkedHashMap<String, String>()
        val matcher = PAT_ATTR.matcher(attrStr)
        while (matcher.find()) {
            val key = matcher.group(1)?.lowercase(Locale.ROOT) ?: continue
            val rawVal = matcher.group(2) ?: matcher.group(3) ?: matcher.group(4) ?: ""
            if (!attrs.containsKey(key)) {
                attrs[key] = decodeHtmlEntities(rawVal)
            }
        }
        return attrs
    }

    private fun isSafeImageDataUrl(src: String?): Boolean {
        if (src == null || CONTROL_CHAR_RE.containsMatchIn(src)) return false
        val trimmed = src.trim()
        if (!trimmed.startsWith("data:image/", ignoreCase = true)) return false
        if (trimmed.startsWith("data:image/svg", ignoreCase = true)) return false
        return true
    }

    private fun isSafeAudioDataUrl(src: String?): Boolean {
        if (src == null || CONTROL_CHAR_RE.containsMatchIn(src)) return false
        return src.trim().startsWith("data:audio/", ignoreCase = true)
    }

    private fun parseSafeLinkHref(rawHref: String?): String? {
        if (rawHref == null || CONTROL_CHAR_RE.containsMatchIn(rawHref)) return null
        val trimmed = rawHref.trim()
        if (trimmed.isEmpty()) return null
        val colonIdx = trimmed.indexOf(':')
        if (colonIdx <= 0) return null
        val scheme = trimmed.substring(0, colonIdx).lowercase(Locale.ROOT)
        val rest = trimmed.substring(colonIdx + 1)

        return when (scheme) {
            "http", "https" -> {
                if (!rest.startsWith("//")) return null
                if (trimmed.any { it.isWhitespace() || it == '<' || it == '>' || it == '"' }) return null
                val afterSlashes = rest.substring(2)
                if (afterSlashes.isEmpty()) return null
                val authEnd = afterSlashes.indexOfAny(charArrayOf('/', '?', '#')).let {
                    if (it < 0) afterSlashes.length else it
                }
                val authority = afterSlashes.substring(0, authEnd)
                val hostPort = authority.substringAfterLast('@')
                val host = if (hostPort.startsWith('[')) {
                    val closeBracket = hostPort.indexOf(']')
                    if (closeBracket <= 1) "" else hostPort.substring(0, closeBracket + 1)
                } else {
                    hostPort.substringBefore(':')
                }
                if (host.isBlank()) return null
                if (!hostPort.startsWith('[') && hostPort.contains(':')) {
                    val portStr = hostPort.substringAfter(':')
                    val portNum = portStr.toIntOrNull()
                    if (portStr.isNotEmpty() && (portNum == null || portNum !in 0..65535)) return null
                }
                "$scheme:$rest"
            }
            "mailto" -> {
                val addr = rest.substringBefore('?').trim()
                if (addr.isEmpty() || !addr.contains('@')) return null
                "$scheme:$rest"
            }
            "tel" -> {
                val num = rest.substringBefore('?').trim()
                if (num.isEmpty() || !num.any { it.isDigit() }) return null
                "$scheme:$rest"
            }
            else -> null
        }
    }

    private fun skipDropSubtree(html: String, tag: String, tagEnd: Int, selfClosing: Boolean): Int {
        if (selfClosing) return tagEnd + 1
        val len = html.length
        val openPat = Pattern.compile("<${Pattern.quote(tag)}(?=[\\s/>])", Pattern.CASE_INSENSITIVE)
        val closePat = Pattern.compile("</${Pattern.quote(tag)}\\s*>", Pattern.CASE_INSENSITIVE)
        val openMatcher = openPat.matcher(html)
        val closeMatcher = closePat.matcher(html)
        var depth = 1
        var i = tagEnd + 1

        while (i < len && depth > 0) {
            val lt = html.indexOf('<', i)
            if (lt == -1) return len
            if (html.startsWith("<!--", lt)) {
                val cEnd = html.indexOf("-->", lt + 4)
                i = if (cEnd == -1) len else cEnd + 3
                continue
            }
            closeMatcher.region(lt, len)
            if (closeMatcher.lookingAt()) {
                val end = findTagEnd(html, lt + 2)
                if (end == -1) return len
                depth--
                i = end + 1
                continue
            }
            if (tag != "script" && tag != "style") {
                openMatcher.region(lt, len)
                if (openMatcher.lookingAt()) {
                    val end = findTagEnd(html, lt + 1)
                    if (end == -1) return len
                    val attrPart = html.substring(lt + 1 + tag.length, end)
                    if (!PAT_SELF_CLOSING_TAIL.matcher(attrPart).find()) depth++
                    i = end + 1
                    continue
                }
            }
            i = lt + 1
        }
        return i
    }

    /**
     * Pure-Kotlin strict allowlist HTML sanitizer (100% parity with Web `loginParser.js`).
     * Drops dangerous subtrees (`<script>`, `<style>`, `<iframe>`, `<svg>`, `<object>`,
     * `<embed>`, `<meta>`, `<link>`, `<base>`, etc.) WITHOUT swallowing trailing real text
     * after void tags, strips all `on*` / `style` / arbitrary attributes, rejects
     * `javascript:` and `data:image/svg+xml` URLs, and preserves safe text, formatting,
     * `.secret-mask` spans, raster `data:image/` `<img>` tags, safe `<a href>` links,
     * checklists, and tables.
     */
    fun sanitizeHtmlFragment(dirtyHtml: String?): String {
        if (dirtyHtml.isNullOrEmpty()) return ""

        val out = StringBuilder(dirtyHtml.length)
        val openAllowed = ArrayList<String>()
        val len = dirtyHtml.length
        val openTagMatcher = PAT_OPEN_TAG_NAME.matcher(dirtyHtml)
        var i = 0

        while (i < len) {
            val lt = dirtyHtml.indexOf('<', i)
            if (lt == -1) {
                out.append(dirtyHtml, i, len)
                break
            }
            if (lt > i) {
                out.append(dirtyHtml, i, lt)
            }

            // Drop HTML comments.
            if (dirtyHtml.startsWith("<!--", lt)) {
                val close = dirtyHtml.indexOf("-->", lt + 4)
                i = if (close == -1) len else close + 3
                continue
            }

            // Drop declarations / processing instructions.
            if (lt + 1 < len && (dirtyHtml[lt + 1] == '!' || dirtyHtml[lt + 1] == '?')) {
                val end = findTagEnd(dirtyHtml, lt + 2)
                i = if (end == -1) len else end + 1
                continue
            }

            // Closing tag.
            if (lt + 1 < len && dirtyHtml[lt + 1] == '/') {
                val end = findTagEnd(dirtyHtml, lt + 2)
                if (end == -1) break
                val closeName = dirtyHtml.substring(lt + 2, end).trim()
                    .split(Regex("\\s+")).firstOrNull().orEmpty().lowercase(Locale.ROOT)
                if (closeName in SANITIZE_ALLOWED_TAGS && closeName !in SANITIZE_VOID_TAGS) {
                    val idx = openAllowed.lastIndexOf(closeName)
                    if (idx != -1) {
                        while (openAllowed.size > idx) {
                            out.append("</").append(openAllowed.removeAt(openAllowed.lastIndex)).append('>')
                        }
                    }
                }
                i = end + 1
                continue
            }

            // Opening tag.
            openTagMatcher.region(lt, len)
            if (!openTagMatcher.lookingAt()) {
                out.append("&lt;")
                i = lt + 1
                continue
            }

            val tag = openTagMatcher.group(1).orEmpty().lowercase(Locale.ROOT)
            val nameMatchEnd = openTagMatcher.end()
            val tagEnd = findTagEnd(dirtyHtml, nameMatchEnd)
            if (tagEnd == -1) break

            val attrStr = dirtyHtml.substring(nameMatchEnd, tagEnd)
            val selfClosing = PAT_SELF_CLOSING_TAIL.matcher(attrStr).find() || tag in ALL_HTML_VOID_TAGS

            if (tag in SANITIZE_DROP_TAGS) {
                i = skipDropSubtree(dirtyHtml, tag, tagEnd, selfClosing)
                continue
            }

            if (tag !in SANITIZE_ALLOWED_TAGS) {
                i = tagEnd + 1
                continue
            }

            val attrs = parseTagAttributes(attrStr)

            if (tag == "a") {
                val safeHref = parseSafeLinkHref(attrs["href"])
                if (safeHref != null) {
                    out.append("<a href=\"").append(escapeAttr(safeHref)).append("\" rel=\"noopener noreferrer\">")
                    if (!selfClosing) openAllowed.add("a") else out.append("</a>")
                }
                i = tagEnd + 1
                continue
            }

            if (tag == "img") {
                val src = attrs["src"].orEmpty()
                if (isSafeImageDataUrl(src)) {
                    val altAttr = if (attrs.containsKey("alt")) " alt=\"${escapeAttr(attrs["alt"])}\"" else ""
                    out.append("<img src=\"").append(escapeAttr(src.trim())).append('"').append(altAttr).append('>')
                }
                i = tagEnd + 1
                continue
            }

            if (tag == "audio") {
                val src = attrs["src"].orEmpty()
                if (isSafeAudioDataUrl(src)) {
                    out.append("<audio src=\"").append(escapeAttr(src.trim())).append("\" controls=\"\">")
                    if (!selfClosing) openAllowed.add("audio") else out.append("</audio>")
                }
                i = tagEnd + 1
                continue
            }

            if (tag == "input") {
                val type = attrs["type"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
                if (type == "checkbox") {
                    val checked = if (attrs.containsKey("checked")) " checked=\"\"" else ""
                    val rawCls = attrs["class"]?.trim()?.split(Regex("\\s+")).orEmpty()
                    val cls = if ("checklist-box" in rawCls) " class=\"checklist-box\"" else ""
                    out.append("<input type=\"checkbox\"").append(checked).append(cls).append('>')
                }
                i = tagEnd + 1
                continue
            }

            val allowedClassesForTag = SANITIZE_ALLOWED_CLASSES_BY_TAG[tag]
            val keptClasses = ArrayList<String>()
            if (allowedClassesForTag != null) {
                val seenCls = HashSet<String>()
                val rawClass = attrs["class"].orEmpty().trim()
                if (rawClass.isNotEmpty()) {
                    for (cls in rawClass.split(Regex("\\s+"))) {
                        if (cls in allowedClassesForTag && seenCls.add(cls)) {
                            keptClasses.add(cls)
                        }
                    }
                }
            }

            val cleanAttrs = StringBuilder()
            if (keptClasses.isNotEmpty()) {
                cleanAttrs.append(" class=\"").append(escapeAttr(keptClasses.joinToString(" "))).append('"')
            }
            if (
                tag == "div" &&
                "media-embed" in keptClasses &&
                attrs["contenteditable"]?.trim()?.equals("false", ignoreCase = true) == true
            ) {
                cleanAttrs.append(" contenteditable=\"false\"")
            }

            out.append('<').append(tag).append(cleanAttrs).append('>')
            if (tag !in SANITIZE_VOID_TAGS) {
                openAllowed.add(tag)
            }

            i = tagEnd + 1
        }

        while (openAllowed.isNotEmpty()) {
            out.append("</").append(openAllowed.removeAt(openAllowed.lastIndex)).append('>')
        }

        return out.toString()
    }

    internal fun stripTagsToPlainText(fragment: String?): String {
        if (fragment.isNullOrEmpty()) return ""
        val out = StringBuilder(fragment.length)
        val len = fragment.length
        val openTagMatcher = PAT_OPEN_TAG_NAME.matcher(fragment)
        var i = 0
        while (i < len) {
            val lt = fragment.indexOf('<', i)
            if (lt == -1) {
                out.append(fragment, i, len)
                break
            }
            if (lt > i) out.append(fragment, i, lt)
            if (fragment.startsWith("<!--", lt)) {
                val close = fragment.indexOf("-->", lt + 4)
                i = if (close == -1) len else close + 3
                continue
            }
            val end = findTagEnd(fragment, lt + 1)
            if (end == -1) {
                out.append(fragment, lt, len)
                break
            }
            openTagMatcher.region(lt, len)
            if (openTagMatcher.lookingAt() && openTagMatcher.end() <= end) {
                val tag = openTagMatcher.group(1).orEmpty().lowercase(Locale.ROOT)
                val attrStr = fragment.substring(openTagMatcher.end(), end)
                val selfClosing = PAT_SELF_CLOSING_TAIL.matcher(attrStr).find() || tag in ALL_HTML_VOID_TAGS
                if (tag in SANITIZE_DROP_TAGS) {
                    i = skipDropSubtree(fragment, tag, end, selfClosing)
                    continue
                }
            }
            i = end + 1
        }
        return decodeHtmlEntities(out.toString()).replace('\u00a0', ' ')
    }

    internal data class AnchorLink(val href: String, val text: String)

    internal fun extractAnchorLinksFromFragment(cleanFragment: String): List<AnchorLink> {
        if (!cleanFragment.contains("<a", ignoreCase = true)) return emptyList()
        val links = ArrayList<AnchorLink>()
        val matcher = PAT_ANCHOR.matcher(cleanFragment)
        while (matcher.find()) {
            val attrs = parseTagAttributes(matcher.group(1).orEmpty())
            val safeHref = parseSafeLinkHref(attrs["href"])
            if (safeHref != null) {
                links.add(
                    AnchorLink(
                        href = safeHref,
                        text = stripTagsToPlainText(matcher.group(2)).trim(),
                    ),
                )
            }
        }
        return links
    }

    private fun hasSecretMaskClass(cleanFragment: String): Boolean =
        SECRET_MASK_CLASS_RE.containsMatchIn(cleanFragment)

    private fun hasMediaTag(cleanFragment: String): Boolean =
        MEDIA_TAG_RE.containsMatchIn(cleanFragment) || CHECKBOX_INPUT_RE.containsMatchIn(cleanFragment)

    private fun isWholeBoldFragment(cleanFragment: String): Boolean {
        val trimmed = cleanFragment.trim()
        val m = WHOLE_BOLD_RE.matchEntire(trimmed) ?: return false
        val tagName = m.groupValues[1]
        val inner = m.groupValues[2]
        return !Regex("</${Regex.escape(tagName)}\\s*>", RegexOption.IGNORE_CASE).containsMatchIn(inner)
    }

    private fun hasBoldLabelPrefix(cleanFragment: String): Boolean =
        BOLD_LABEL_PREFIX_RE.containsMatchIn(cleanFragment.trim())

    private data class CloseTagMatch(val closeStart: Int, val closeEnd: Int)

    private fun findMatchingCloseTag(html: String, tag: String, searchStart: Int): CloseTagMatch? {
        val len = html.length
        val openPat = Pattern.compile("<${Pattern.quote(tag)}(?=[\\s/>])", Pattern.CASE_INSENSITIVE)
        val closePat = Pattern.compile("</${Pattern.quote(tag)}\\s*>", Pattern.CASE_INSENSITIVE)
        val openMatcher = openPat.matcher(html)
        val closeMatcher = closePat.matcher(html)
        var depth = 1
        var i = searchStart

        while (i < len && depth > 0) {
            val lt = html.indexOf('<', i)
            if (lt == -1) return null
            if (html.startsWith("<!--", lt)) {
                val cEnd = html.indexOf("-->", lt + 4)
                i = if (cEnd == -1) len else cEnd + 3
                continue
            }
            closeMatcher.region(lt, len)
            if (closeMatcher.lookingAt()) {
                val end = findTagEnd(html, lt + 2)
                if (end == -1) return null
                depth--
                if (depth == 0) {
                    return CloseTagMatch(closeStart = lt, closeEnd = end + 1)
                }
                i = end + 1
                continue
            }
            openMatcher.region(lt, len)
            if (openMatcher.lookingAt()) {
                val end = findTagEnd(html, lt + 1)
                if (end == -1) return null
                val attrPart = html.substring(lt + 1 + tag.length, end)
                if (!PAT_SELF_CLOSING_TAIL.matcher(attrPart).find()) depth++
                i = end + 1
                continue
            }
            i = lt + 1
        }
        return null
    }

    private data class TableCell(
        val tag: String,
        val text: String,
        val rawHtml: String,
        val links: List<AnchorLink>,
        val hasSecretMask: Boolean,
        val hasBold: Boolean,
    )

    private data class ParsedBlockItem(
        val kind: String, // "line" | "heading" | "hr" | "blank" | "tableRow"
        val text: String,
        val rawHtml: String,
        val cleanInline: String = "",
        val links: List<AnchorLink> = emptyList(),
        val hasSecretMask: Boolean = false,
        val hasBoldLabel: Boolean = false,
        val isWholeBold: Boolean = false,
        val hasMedia: Boolean = false,
        val explicitHeadingTag: Boolean = false,
        val listItem: Boolean = false,
        val cells: List<TableCell> = emptyList(),
        val pairedRole: String? = null,
        val pairedLabel: String? = null,
        val pairedValue: String? = null,
        val sourceItems: List<ParsedBlockItem>? = null,
    )

    private fun parseTableCells(trInnerHtml: String): List<TableCell> {
        val cells = ArrayList<TableCell>()
        val len = trInnerHtml.length
        val tdMatcher = PAT_TD_OR_TH.matcher(trInnerHtml)
        var i = 0

        while (i < len) {
            val lt = trInnerHtml.indexOf('<', i)
            if (lt == -1) break
            tdMatcher.region(lt, len)
            if (!tdMatcher.lookingAt()) {
                i = lt + 1
                continue
            }
            val tag = tdMatcher.group(1).orEmpty().lowercase(Locale.ROOT)
            val tagEnd = findTagEnd(trInnerHtml, tdMatcher.end())
            if (tagEnd == -1) break
            val match = findMatchingCloseTag(trInnerHtml, tag, tagEnd + 1)
            val innerRaw = if (match != null) {
                trInnerHtml.substring(tagEnd + 1, match.closeStart)
            } else {
                trInnerHtml.substring(tagEnd + 1)
            }
            val cleanInner = sanitizeHtmlFragment(innerRaw).trim()
            val text = stripTagsToPlainText(cleanInner).replace(Regex("\\s+"), " ").trim()
            cells.add(
                TableCell(
                    tag = tag,
                    text = text,
                    rawHtml = cleanInner,
                    links = extractAnchorLinksFromFragment(cleanInner),
                    hasSecretMask = hasSecretMaskClass(cleanInner),
                    hasBold = tag == "th" || isWholeBoldFragment(cleanInner),
                ),
            )
            i = match?.closeEnd ?: len
        }
        return cells
    }

    private fun buildLineBlockItem(
        rawInlineFragment: String,
        wrapperTag: String = "div",
        wrapperAttrs: String = "",
    ): ParsedBlockItem? {
        val cleanInline = sanitizeHtmlFragment(rawInlineFragment).trim()
        val text = stripTagsToPlainText(cleanInline).replace(Regex("[ \\t]+"), " ").trim()
        val media = hasMediaTag(cleanInline)

        if (text.isEmpty() && !media) return null

        val links = extractAnchorLinksFromFragment(cleanInline)
        val masked = hasSecretMaskClass(cleanInline)
        val boldLabel = hasBoldLabelPrefix(cleanInline)
        val wholeBold = !media && !masked && isWholeBoldFragment(cleanInline)

        val preservedHtml = when {
            wrapperTag == "li" -> "<li>$cleanInline</li>"
            wrapperTag == "pre" -> "<pre>$cleanInline</pre>"
            wrapperTag == "blockquote" -> "<blockquote>$cleanInline</blockquote>"
            wrapperAttrs.isNotEmpty() -> "<div$wrapperAttrs>$cleanInline</div>"
            else -> "<div>$cleanInline</div>"
        }

        // Plain-text horizontal dividers (---, ===, ***).
        if (!media && TEXT_DIVIDER_RE.matches(text)) {
            return ParsedBlockItem(
                kind = "hr",
                text = text,
                rawHtml = "<hr>",
            )
        }

        // Markdown headings (## Section) or === Section === headings.
        if (!media && !masked) {
            val mdHeading = MARKDOWN_HEADING_RE.matchEntire(text) ?: EQUALS_HEADING_RE.matchEntire(text)
            if (mdHeading != null && mdHeading.groupValues[1].trim().length <= 80) {
                return ParsedBlockItem(
                    kind = "heading",
                    text = mdHeading.groupValues[1].trim(),
                    rawHtml = preservedHtml,
                    links = links,
                    explicitHeadingTag = false,
                )
            }
        }

        return ParsedBlockItem(
            kind = "line",
            text = text,
            rawHtml = preservedHtml,
            cleanInline = cleanInline,
            links = links,
            hasSecretMask = masked,
            hasBoldLabel = boldLabel,
            isWholeBold = wholeBold,
            hasMedia = media,
            listItem = wrapperTag == "li",
        )
    }

    private fun parseHtmlToBlockItems(inputHtml: String?): List<ParsedBlockItem> {
        if (inputHtml.isNullOrEmpty()) return emptyList()

        val clean = sanitizeHtmlFragment(inputHtml).replace("\r\n", "\n").replace('\r', '\n')
        if (clean.isBlank()) return emptyList()

        val items = ArrayList<ParsedBlockItem>()
        val len = clean.length
        var i = 0
        var segStart = 0
        var activeListItem = false
        val tagMatcher = PAT_TAG_WITH_OPT_SLASH.matcher(clean)
        val emptyDivMatcher = PAT_EMPTY_DIV.matcher(clean)
        val emptyPMatcher = PAT_EMPTY_P.matcher(clean)

        fun pushBlank() {
            if (items.isNotEmpty() && items.last().kind != "blank") {
                items.add(ParsedBlockItem(kind = "blank", text = "", rawHtml = ""))
            }
        }

        fun flushSegment(endIdx: Int, splitNewlines: Boolean = true) {
            if (endIdx <= segStart) return
            val slice = clean.substring(segStart, endIdx)
            if (slice.isEmpty()) return
            if (PURE_INTERBLOCK_WS_RE.matches(slice)) return

            if (splitNewlines && slice.contains('\n')) {
                val parts = slice.split('\n')
                for (p in parts.indices) {
                    val part = parts[p]
                    if (part.isBlank()) {
                        if (p > 0 && p < parts.lastIndex) {
                            pushBlank()
                        }
                        continue
                    }
                    buildLineBlockItem(part, if (activeListItem) "li" else "div")?.let { items.add(it) }
                }
                return
            }

            if (slice.isBlank()) return
            buildLineBlockItem(slice, if (activeListItem) "li" else "div")?.let { items.add(it) }
        }

        while (i < len) {
            if (clean[i] != '<') {
                i++
                continue
            }

            tagMatcher.region(i, len)
            if (!tagMatcher.lookingAt()) {
                i++
                continue
            }

            val isClose = tagMatcher.group(1) == "/"
            val tag = tagMatcher.group(2).orEmpty().lowercase(Locale.ROOT)
            val tagNameEnd = tagMatcher.end()
            val tagEnd = findTagEnd(clean, tagNameEnd)
            if (tagEnd == -1) break

            val attrStr = clean.substring(tagNameEnd, tagEnd)

            // Preserve <div class="media-embed" ...>...</div> intact as a single media block.
            if (!isClose && tag == "div" && Regex("\\bmedia-embed\\b").containsMatchIn(attrStr)) {
                flushSegment(i, true)
                val match = findMatchingCloseTag(clean, "div", tagEnd + 1)
                val fullEnd = match?.closeEnd ?: len
                val fullDiv = clean.substring(i, fullEnd)
                val sanitizedDiv = sanitizeHtmlFragment(fullDiv).trim()
                val divText = stripTagsToPlainText(sanitizedDiv).trim()
                if (hasMediaTag(sanitizedDiv) || divText.isNotEmpty()) {
                    items.add(
                        ParsedBlockItem(
                            kind = "line",
                            text = divText,
                            rawHtml = sanitizedDiv,
                            cleanInline = sanitizedDiv,
                            links = extractAnchorLinksFromFragment(sanitizedDiv),
                            hasSecretMask = hasSecretMaskClass(sanitizedDiv),
                            hasMedia = hasMediaTag(sanitizedDiv),
                        ),
                    )
                }
                i = fullEnd
                segStart = i
                continue
            }

            // Preserve <div class="checklist-row">...</div> intact as a single checklist line.
            if (!isClose && tag == "div" && Regex("\\bchecklist-row\\b").containsMatchIn(attrStr)) {
                flushSegment(i, true)
                val match = findMatchingCloseTag(clean, "div", tagEnd + 1)
                val inner = if (match != null) {
                    clean.substring(tagEnd + 1, match.closeStart)
                } else {
                    clean.substring(tagEnd + 1)
                }
                buildLineBlockItem(inner, "div", " class=\"checklist-row\"")?.let { items.add(it) }
                i = match?.closeEnd ?: len
                segStart = i
                continue
            }

            // Handle <div|p><br></div|p> or empty <div|p></div|p> as a blank-line cluster separator.
            if (!isClose && (tag == "div" || tag == "p")) {
                val em = if (tag == "div") emptyDivMatcher else emptyPMatcher
                em.region(i, len)
                if (em.lookingAt()) {
                    flushSegment(i, true)
                    pushBlank()
                    i = em.end()
                    segStart = i
                    continue
                }
            }

            // Handle <h1>-<h6> as explicit heading blocks.
            if (!isClose && tag in HEADING_TAGS) {
                flushSegment(i, true)
                val match = findMatchingCloseTag(clean, tag, tagEnd + 1)
                val inner = if (match != null) {
                    clean.substring(tagEnd + 1, match.closeStart)
                } else {
                    clean.substring(tagEnd + 1)
                }
                val cleanInner = sanitizeHtmlFragment(inner).trim()
                val text = stripTagsToPlainText(cleanInner).replace(Regex("\\s+"), " ").trim()
                if (text.isNotEmpty() || hasMediaTag(cleanInner)) {
                    items.add(
                        ParsedBlockItem(
                            kind = "heading",
                            text = text,
                            rawHtml = "<$tag>$cleanInner</$tag>",
                            links = extractAnchorLinksFromFragment(cleanInner),
                            hasSecretMask = hasSecretMaskClass(cleanInner),
                            hasMedia = hasMediaTag(cleanInner),
                            explicitHeadingTag = true,
                        ),
                    )
                }
                i = match?.closeEnd ?: len
                segStart = i
                continue
            }

            // Handle <hr> as an explicit divider.
            if (!isClose && tag == "hr") {
                flushSegment(i, true)
                items.add(ParsedBlockItem(kind = "hr", text = "", rawHtml = "<hr>"))
                i = tagEnd + 1
                segStart = i
                continue
            }

            // Handle <tr> as a structured table row.
            if (!isClose && tag == "tr") {
                flushSegment(i, true)
                val match = findMatchingCloseTag(clean, "tr", tagEnd + 1)
                val inner = if (match != null) {
                    clean.substring(tagEnd + 1, match.closeStart)
                } else {
                    clean.substring(tagEnd + 1)
                }
                val cells = parseTableCells(inner)
                if (cells.isNotEmpty() && cells.any { it.text.isNotEmpty() || hasMediaTag(it.rawHtml) }) {
                    val rowHtml = "<tr>" + cells.joinToString("") { "<${it.tag}>${it.rawHtml}</${it.tag}>" } + "</tr>"
                    items.add(
                        ParsedBlockItem(
                            kind = "tableRow",
                            cells = cells,
                            text = cells.map { it.text }.filter { it.isNotEmpty() }.joinToString(": "),
                            rawHtml = rowHtml,
                            links = cells.flatMap { it.links },
                            hasSecretMask = cells.any { it.hasSecretMask },
                            hasBoldLabel = cells.firstOrNull()?.hasBold == true,
                            hasMedia = cells.any { hasMediaTag(it.rawHtml) },
                        ),
                    )
                }
                i = match?.closeEnd ?: len
                segStart = i
                continue
            }

            // Handle <pre> intact.
            if (!isClose && tag == "pre") {
                flushSegment(i, true)
                val match = findMatchingCloseTag(clean, "pre", tagEnd + 1)
                val inner = if (match != null) {
                    clean.substring(tagEnd + 1, match.closeStart)
                } else {
                    clean.substring(tagEnd + 1)
                }
                buildLineBlockItem(inner, "pre")?.let { items.add(it) }
                i = match?.closeEnd ?: len
                segStart = i
                continue
            }

            // Handle <br>: flush current inline line; consecutive <br><br> emits a blank separator.
            if (!isClose && tag == "br") {
                val hadContent = clean.substring(segStart, i).isNotBlank()
                flushSegment(i, true)
                if (!hadContent) {
                    pushBlank()
                }
                i = tagEnd + 1
                segStart = i
                continue
            }

            // Handle <li> boundaries.
            if (tag == "li") {
                flushSegment(i, true)
                activeListItem = !isClose
                i = tagEnd + 1
                segStart = i
                continue
            }

            // Other block boundaries.
            if (tag in BLOCK_BOUNDARY_TAGS) {
                flushSegment(i, true)
                i = tagEnd + 1
                segStart = i
                continue
            }

            i = tagEnd + 1
        }

        flushSegment(len, true)

        while (items.isNotEmpty() && items.last().kind == "blank") {
            items.removeAt(items.lastIndex)
        }

        return items
    }

    // ========================================================================
    // 3. Field Classification & Multi-Login Free-Flowing Entry Extractor
    // ========================================================================

    private fun trimTrailingPunctuation(raw: String): String {
        var s = raw
        while (s.isNotEmpty()) {
            val last = s.last()
            if (last == '.' || last == ',' || last == ';' || last == ':' || last == '!' || last == '?') {
                s = s.dropLast(1)
                continue
            }
            if (last == ')' && s.count { it == ')' } > s.count { it == '(' }) {
                s = s.dropLast(1)
                continue
            }
            if (last == ']' && s.count { it == ']' } > s.count { it == '[' }) {
                s = s.dropLast(1)
                continue
            }
            break
        }
        return s
    }

    internal fun unwrapPipeMask(value: String?): String {
        val trimmed = value?.trim().orEmpty()
        if (trimmed.startsWith("||") && trimmed.endsWith("||") && trimmed.length > 4) {
            return trimmed.substring(2, trimmed.length - 2).trim()
        }
        return trimmed
    }

    internal data class KeyValuePair(val label: String, val value: String)

    private fun isRecognizedDashSeparatorLabel(label: String): Boolean {
        if (SmartNoteParser.isPreviousPasswordLabel(label)) return true
        if (URL_LABEL_RE.matches(label)) return true
        if (PASSWORD_LABEL_RE.matches(label) && !NON_PASSWORD_LABEL_RE.containsMatchIn(label)) return true
        if (USERNAME_LABEL_RE.matches(label) && !NON_USERNAME_LABEL_RE.containsMatchIn(label)) return true
        if (STANDALONE_TOTP_LABEL_RE.matches(label) || TOTP_LABEL_HINT_RE.containsMatchIn(label)) return true
        return false
    }

    internal fun splitKeyValueText(line: String?): KeyValuePair? {
        if (line == null) return null
        val trimmed = line.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (trimmed.isEmpty()) return null
        if (KNOWN_SCHEME_PREFIX_RE.containsMatchIn(trimmed)) return null

        val m = KV_COLON_EQ_RE.matchEntire(trimmed)
        if (m != null) {
            val label = m.groupValues[1].trim()
            val sep = m.groupValues[2]
            val value = m.groupValues[3].trim()
            val isUrlSchemeColon = sep == ":" && value.startsWith("//")
            val isClockTimestamp = sep == ":" &&
                Regex("^\\d{1,2}$").matches(label) &&
                Regex("^\\d{2}").containsMatchIn(value)
            if (!isUrlSchemeColon && !isClockTimestamp && label.isNotEmpty()) {
                return KeyValuePair(label = label, value = value)
            }
        }

        // Also support explicit credential labels separated by spaced dash (e.g. "User ID - bob", "Pass - s3cr3t"),
        // strictly restricted to recognized credential labels so unlabeled pairs ("cust_99 - S3cr3t#1")
        // and non-credential lines ("alice - 2026-12-29") keep exact Web parity.
        val dm = KV_DASH_RE.matchEntire(trimmed)
        if (dm != null) {
            val label = dm.groupValues[1].trim()
            val value = dm.groupValues[2].trim()
            if (label.isNotEmpty() && value.isNotEmpty() && isRecognizedDashSeparatorLabel(label)) {
                return KeyValuePair(label = label, value = value)
            }
        }

        return null
    }

    internal fun isPlaceholderPassword(value: String?): Boolean {
        if (value == null) return true
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return true
        if (Regex("^[•●▪◦·*\\-_.]+$").matches(trimmed)) return true
        if (
            Regex("^<[a-zA-Z0-9_\\s-]{1,32}>$").matches(trimmed) ||
            Regex("^\\[[a-zA-Z0-9_\\s-]{1,32}\\]$").matches(trimmed) ||
            Regex("^\\{[a-zA-Z0-9_\\s-]{1,32}\\}$").matches(trimmed)
        ) {
            val inner = trimmed.substring(1, trimmed.length - 1).trim().lowercase(Locale.ROOT)
            if (
                inner in PLACEHOLDER_PASSWORDS ||
                Regex("^your[-_\\s]").containsMatchIn(inner) ||
                Regex("^enter[-_\\s]").containsMatchIn(inner) ||
                inner.contains("password") ||
                inner.contains("secret") ||
                inner.contains("placeholder")
            ) {
                return true
            }
        }
        val lower = trimmed.lowercase(Locale.ROOT)
        if (lower in PLACEHOLDER_PASSWORDS) return true
        if (Regex("^your[-_\\s]?(?:password|passcode|passphrase|secret)$").matches(lower)) return true
        if (Regex("^(?:xxxx[\\s-]?){2,}$", RegexOption.IGNORE_CASE).matches(trimmed)) return true
        return false
    }

    private fun isPlaceholderUsername(value: String?): Boolean {
        if (value == null) return true
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return true
        if (Regex("^[•●▪◦·*\\-_.]+$").matches(trimmed)) return true
        if (
            Regex("^<[a-zA-Z0-9_\\s@.-]{1,40}>$").matches(trimmed) ||
            Regex("^\\[[a-zA-Z0-9_\\s@.-]{1,40}\\]$").matches(trimmed)
        ) {
            return true
        }
        if (SIMPLE_SCHEME_PREFIX_RE.containsMatchIn(trimmed)) return true
        if (trimmed.lowercase(Locale.ROOT) in PLACEHOLDER_USERNAMES) return true
        return false
    }

    internal fun normalizeWebsiteTarget(
        rawValue: String?,
        allowBareSchemeless: Boolean = true,
    ): NormalizedUrlCandidate? {
        if (rawValue == null) return null
        val trimmed = rawValue.trim()
        if (trimmed.isEmpty()) return null

        // 1. Direct safe URL or schemeless host/path token.
        val firstRawToken = trimmed.split(Regex("\\s+"), limit = 2).firstOrNull().orEmpty()
        val firstToken = trimTrailingPunctuation(firstRawToken)
        if (firstToken.isNotEmpty()) {
            val isExplicitHttp = firstToken.startsWith("http://", ignoreCase = true) ||
                firstToken.startsWith("https://", ignoreCase = true)
            if (isExplicitHttp || allowBareSchemeless) {
                val host = extractHostname(firstToken)
                if (host != null) {
                    if (!isExplicitHttp && !isLoopbackHost(host)) {
                        val tld = host.substringAfterLast('.')
                        if (tld in NON_DOMAIN_FILE_EXTENSIONS && !firstToken.contains('/') && !firstToken.contains(':')) {
                            return null
                        }
                    }
                    val domain = extractRegistrableDomain(host) ?: if (isLoopbackHost(host)) host else ""
                    if (domain.isNotEmpty()) {
                        val website = if (isExplicitHttp) {
                            firstToken
                        } else {
                            "${if (isLoopbackHost(host)) "http://" else "https://"}$firstToken"
                        }
                        val remainder = trimmed.substring(firstToken.length).trim()
                        return NormalizedUrlCandidate(
                            website = website,
                            domain = domain,
                            host = host,
                            remainder = remainder,
                        )
                    }
                }
            }
        }

        // 2. Embedded http(s):// URL (respecting unsafe scheme spans).
        val blocked = UNSAFE_SCHEME_SPAN_RE.findAll(trimmed)
            .map { it.range.first until (it.range.last + 1) }
            .toList()
        for (m in HTTP_URL_INLINE_RE.findAll(trimmed)) {
            val rawUrl = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawUrl.length
            if (blocked.any { b -> start < b.last + 1 && end > b.first }) continue
            val host = extractHostname(rawUrl) ?: continue
            val domain = extractRegistrableDomain(host) ?: if (isLoopbackHost(host)) host else ""
            if (domain.isEmpty()) continue
            val before = trimmed.substring(0, start).trim()
            val after = trimmed.substring(end).trim()
            val remainder = listOf(before, after).filter { it.isNotEmpty() }.joinToString(" ").trim()
            return NormalizedUrlCandidate(
                website = rawUrl,
                domain = domain,
                host = host,
                remainder = remainder,
            )
        }

        return null
    }

    private fun tryParseTotpFromItem(text: String, kv: KeyValuePair?): TotpSpec? {
        SmartNoteParser.parseTotpLine(text)?.let { return it }
        if (kv != null && (TOTP_LABEL_HINT_RE.containsMatchIn(kv.label) || STANDALONE_TOTP_LABEL_RE.matches(kv.label)) && kv.value.isNotEmpty()) {
            val unwrapped = unwrapPipeMask(kv.value)
            SmartNoteParser.parseTotpLine(unwrapped)?.let { return it }
            SmartNoteParser.parseTotpLine("TOTP: $unwrapped")?.let { return it }
        }
        return null
    }

    private fun isLikelyBoldHeadingLine(item: ParsedBlockItem): Boolean {
        if (item.kind != "line" || !item.isWholeBold) return false
        val text = item.text.trim()
        if (text.isEmpty() || text.length > 64) return false
        if (text.contains(':') || text.contains('=')) return false
        if (BARE_EMAIL_LINE_RE.matches(text)) return false
        if (extractHostname(text) != null) return false
        return true
    }

    private fun isWholeSecretMaskFragment(cleanInline: String?): Boolean {
        if (cleanInline.isNullOrBlank()) return false
        return WHOLE_SECRET_MASK_RE.matches(cleanInline.trim())
    }

    private fun isDateOrTimeToken(str: String): Boolean =
        ISO_DATE_RE.matches(str) ||
            DMY_DATE_RE.matches(str) ||
            MONTH_YEAR_DATE_RE.matches(str) ||
            ISO_DATETIME_RE.matches(str) ||
            TIME_TOKEN_RE.matches(str) ||
            NAMED_MONTH_DATE_RE.matches(str)

    private fun isPhoneLikeToken(str: String): Boolean {
        if (!PHONE_LIKE_TOKEN_RE.matches(str)) return false
        val digits = str.filter { it.isDigit() }
        if (digits.length !in 7..15) return false
        return Regex("[+().-]").containsMatchIn(str) || Regex("^(?:00|1800|1860)").containsMatchIn(digits)
    }

    private fun isFilenameToken(str: String): Boolean {
        val dotIdx = str.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx >= str.length - 1) return false
        val ext = str.substring(dotIdx + 1).lowercase(Locale.ROOT)
        return ext in NON_DOMAIN_FILE_EXTENSIONS
    }

    private fun isDomainLikeToken(str: String): Boolean {
        if (isLoopbackHost(str)) return true
        val host = extractHostname(str) ?: return false
        if (isLoopbackHost(host)) return true
        if (!host.contains('.')) return false
        val parts = host.split('.')
        if (parts[0] == "www") return true
        if (parts.size >= 3) return true
        return parts.last() in COMMON_WEB_TLDS
    }

    /**
     * Strictly determine whether an unlabeled standalone token looks like a real
     * password (zero-false-positive heuristic matching Web `v17`).
     */
    fun isLikelyUnlabeledPassword(text: String?): Boolean {
        if (text == null || CONTROL_CHAR_RE.containsMatchIn(text)) return false
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return false

        // Special case: standalone ||masked|| token.
        if (trimmed.startsWith("||") && trimmed.endsWith("||") && trimmed.length > 4) {
            val inner = trimmed.substring(2, trimmed.length - 2).trim()
            if (inner.isEmpty() || inner.length > 128) return false
            if (isPlaceholderPassword(inner) || MASKED_PLACEHOLDER_TOKEN_RE.matches(inner)) return false
            if (KNOWN_SCHEME_PREFIX_RE.containsMatchIn(inner)) return false
            if (BARE_EMAIL_LINE_RE.matches(inner)) return false
            val innerHost = extractHostname(inner)
            if (innerHost != null && (innerHost.contains('.') || isLoopbackHost(innerHost))) return false
            return true
        }

        // Single non-whitespace token of length 6..64.
        if (WHITESPACE_RE.containsMatchIn(trimmed)) return false
        if (trimmed.length !in 6..64) return false

        if (isPlaceholderPassword(trimmed) || MASKED_PLACEHOLDER_TOKEN_RE.matches(trimmed)) return false
        if (KNOWN_SCHEME_PREFIX_RE.containsMatchIn(trimmed)) return false
        if (trimmed.startsWith("/") || Regex("^[A-Za-z]:\\\\").containsMatchIn(trimmed)) return false
        if (BARE_EMAIL_LINE_RE.matches(trimmed)) return false
        val host = extractHostname(trimmed)
        if (host != null && (host.contains('.') || isLoopbackHost(host))) return false
        if (isFilenameToken(trimmed)) return false

        if (isDateOrTimeToken(trimmed)) return false
        if (isPhoneLikeToken(trimmed)) return false
        if (CURRENCY_TOKEN_RE.matches(trimmed)) return false
        if (Regex("^v\\d+(?:\\.\\d+){1,3}$", RegexOption.IGNORE_CASE).matches(trimmed)) return false

        if (INDIAN_IFSC_RE.matches(trimmed) || INDIAN_PAN_RE.matches(trimmed)) return false

        val hasLetter = trimmed.any { it in 'A'..'Z' || it in 'a'..'z' }
        val hasDigit = trimmed.any { it in '0'..'9' }
        val hasSymbol = PASSWORD_SYMBOL_RE.containsMatchIn(trimmed)

        if (!hasLetter && Regex("^[+()\\d.,/-]+$").matches(trimmed)) return false
        if (trimmed.all { it in '0'..'9' }) return false
        if (Regex("^#[a-z]{3,32}$").matches(trimmed)) return false

        val classCount = (if (hasLetter) 1 else 0) + (if (hasDigit) 1 else 0) + (if (hasSymbol) 1 else 0)
        return classCount >= 2
    }

    /**
     * Strictly determine whether an unlabeled standalone token looks like a real
     * username / login handle / email (zero-false-positive heuristic matching Web `v17`).
     */
    fun isLikelyUnlabeledUsername(text: String?): Boolean {
        if (text == null || CONTROL_CHAR_RE.containsMatchIn(text)) return false
        val trimmed = text.trim()
        if (trimmed.isEmpty() || WHITESPACE_RE.containsMatchIn(trimmed)) return false
        if (isPlaceholderUsername(trimmed)) return false

        if (BARE_EMAIL_LINE_RE.matches(trimmed)) return true
        if (!UNLABELED_USERNAME_TOKEN_RE.matches(trimmed)) return false
        if (trimmed.contains('@')) return false

        if (isDomainLikeToken(trimmed)) return false
        if (isFilenameToken(trimmed)) return false
        if (isDateOrTimeToken(trimmed)) return false
        if (isPhoneLikeToken(trimmed)) return false
        if (CURRENCY_TOKEN_RE.matches(trimmed)) return false
        if (INDIAN_IFSC_RE.matches(trimmed) || INDIAN_PAN_RE.matches(trimmed)) return false
        if (MASKED_PLACEHOLDER_TOKEN_RE.matches(trimmed)) return false

        if (Regex("^\\d{3,4}$").matches(trimmed)) return false
        if (Regex("^\\d+(?:[.-]\\d+)+$").matches(trimmed)) return false
        if (trimmed.lowercase(Locale.ROOT) in GENERIC_NON_USERNAME_WORDS) return false

        return true
    }

    private data class StandaloneLabelInfo(
        val label: String,
        val hasColon: Boolean,
        val roles: List<String>,
    )

    private fun getStandaloneCredentialLabel(item: ParsedBlockItem?): StandaloneLabelInfo? {
        if (item == null || item.kind != "line" || item.hasMedia || item.hasSecretMask) return null
        val raw = item.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (raw.isEmpty() || raw.length > 48) return null
        if (KNOWN_SCHEME_PREFIX_RE.containsMatchIn(raw)) return null

        val hasColon = Regex("[:=]\\s*$").containsMatchIn(raw)
        val label = raw.replace(Regex("\\s*[:=]\\s*$"), "").trim()
        if (label.isEmpty() || label.contains(':') || label.contains('=')) return null
        if (SmartNoteParser.isPreviousPasswordLabel(label) || EMPTY_NOTES_HEADER_RE.matches(label)) return null

        val roles = ArrayList<String>()
        if (STANDALONE_TOTP_LABEL_RE.matches(label)) roles.add("totp")
        if (URL_LABEL_RE.matches(label)) roles.add("website")
        if (PASSWORD_LABEL_RE.matches(label) && !NON_PASSWORD_LABEL_RE.containsMatchIn(label)) roles.add("password")
        if (USERNAME_LABEL_RE.matches(label) && !NON_USERNAME_LABEL_RE.containsMatchIn(label)) roles.add("username")

        if (roles.isEmpty()) return null
        return StandaloneLabelInfo(label = label, hasColon = hasColon, roles = roles)
    }

    private fun isNextLineDisqualifiedAsValue(nextItem: ParsedBlockItem?): Boolean {
        if (nextItem == null || nextItem.kind != "line" || nextItem.hasMedia) return true
        val plain = nextItem.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (plain.isEmpty()) return true

        val isPipeMasked = plain.startsWith("||") && plain.endsWith("||") && plain.length > 4
        if ((nextItem.hasSecretMask && isWholeSecretMaskFragment(nextItem.cleanInline)) || isPipeMasked) {
            return false
        }

        if (getStandaloneCredentialLabel(nextItem) != null) return true
        if (EMPTY_NOTES_HEADER_RE.matches(plain)) return true
        if (isLikelyBoldHeadingLine(nextItem)) return true

        val kv = splitKeyValueText(plain)
        if (kv != null) {
            val maybeWeb = normalizeWebsiteTarget(plain, allowBareSchemeless = true)
            if (maybeWeb == null || maybeWeb.remainder.isNotEmpty()) {
                if (
                    SmartNoteParser.isPreviousPasswordLabel(kv.label) ||
                    EMPTY_NOTES_HEADER_RE.matches(kv.label) ||
                    URL_LABEL_RE.matches(kv.label) ||
                    USERNAME_LABEL_RE.matches(kv.label) ||
                    PASSWORD_LABEL_RE.matches(kv.label) ||
                    NON_PASSWORD_LABEL_RE.containsMatchIn(kv.label) ||
                    NON_USERNAME_LABEL_RE.containsMatchIn(kv.label) ||
                    TOTP_LABEL_HINT_RE.containsMatchIn(kv.label) ||
                    Regex("^[A-Za-z][A-Za-z0-9\\s/()#-]{0,36}:\\s").containsMatchIn(plain) ||
                    Regex("^[A-Za-z][A-Za-z0-9\\s/()#-]{0,36}:$").matches(plain)
                ) {
                    return true
                }
            }
        }
        return false
    }

    private data class PairedMultiline(val role: String, val label: String, val value: String)

    private fun tryPairMultilineLabelWithValue(
        labelInfo: StandaloneLabelInfo,
        labelItem: ParsedBlockItem,
        nextItem: ParsedBlockItem,
        hadBlankBetween: Boolean,
    ): PairedMultiline? {
        if (isNextLineDisqualifiedAsValue(nextItem)) return null
        val plainVal = nextItem.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        val unwrapped = unwrapPipeMask(plainVal)
        val isMasked = (nextItem.hasSecretMask && isWholeSecretMaskFragment(nextItem.cleanInline)) ||
            (plainVal.startsWith("||") && plainVal.endsWith("||") && plainVal.length > 4)

        if (hadBlankBetween && labelItem.hasBoldLabel) return null

        for (role in labelInfo.roles) {
            when (role) {
                "totp" -> {
                    val totpSpec = tryParseTotpFromItem(plainVal, KeyValuePair(labelInfo.label, plainVal))
                    if (totpSpec != null) {
                        return PairedMultiline(role = "totp", label = labelInfo.label, value = plainVal)
                    }
                }
                "website" -> {
                    var web = normalizeWebsiteTarget(plainVal, allowBareSchemeless = true)
                    if (web == null && nextItem.links.isNotEmpty()) {
                        for (lnk in nextItem.links) {
                            web = normalizeWebsiteTarget(lnk.href, allowBareSchemeless = false)
                            if (web != null) break
                        }
                    }
                    if (web != null) {
                        return PairedMultiline(role = "website", label = labelInfo.label, value = plainVal)
                    }
                }
                "password" -> {
                    if (unwrapped.isEmpty() || isPlaceholderPassword(unwrapped)) continue
                    if (SIMPLE_SCHEME_PREFIX_RE.containsMatchIn(unwrapped)) continue
                    if (!isMasked) {
                        if (BARE_EMAIL_LINE_RE.matches(unwrapped)) continue
                        if (unwrapped.length > 128) continue
                        val words = unwrapped.split(Regex("\\s+"))
                        if (hadBlankBetween && words.size > 1) continue
                        if (!labelInfo.hasColon && words.size >= 4 && !Regex("[0-9!@#\$%^&*_\\-+=?~]").containsMatchIn(unwrapped)) {
                            continue
                        }
                    }
                    return PairedMultiline(role = "password", label = labelInfo.label, value = plainVal)
                }
                "username" -> {
                    if (unwrapped.isEmpty() || isPlaceholderUsername(unwrapped)) continue
                    if (unwrapped.length > 120) continue
                    val words = unwrapped.split(Regex("\\s+"))
                    if (hadBlankBetween && words.size > 1) continue
                    if (words.size > 3 || (words.size > 1 && Regex("[.!?]$").containsMatchIn(unwrapped))) continue
                    if (!labelInfo.hasColon && words.size > 1) continue
                    return PairedMultiline(role = "username", label = labelInfo.label, value = plainVal)
                }
            }
        }
        return null
    }

    private fun pairMultilineLabelValueItems(items: List<ParsedBlockItem>): List<ParsedBlockItem> {
        val out = ArrayList<ParsedBlockItem>(items.size)
        var i = 0
        while (i < items.size) {
            val item = items[i]
            val labelInfo = getStandaloneCredentialLabel(item)
            if (labelInfo != null) {
                var nextIdx = i + 1
                var hadBlankBetween = false
                if (nextIdx < items.size && items[nextIdx].kind == "blank") {
                    hadBlankBetween = true
                    nextIdx++
                }
                if (nextIdx < items.size) {
                    val nextItem = items[nextIdx]
                    val paired = tryPairMultilineLabelWithValue(labelInfo, item, nextItem, hadBlankBetween)
                    if (paired != null) {
                        val sourceItems = if (hadBlankBetween) {
                            listOf(item, items[i + 1], nextItem)
                        } else {
                            listOf(item, nextItem)
                        }
                        out.add(
                            ParsedBlockItem(
                                kind = "line",
                                text = "${paired.label}: ${paired.value}",
                                rawHtml = nextItem.rawHtml,
                                cleanInline = nextItem.cleanInline,
                                links = nextItem.links,
                                hasSecretMask = nextItem.hasSecretMask,
                                listItem = item.listItem && nextItem.listItem,
                                pairedRole = paired.role,
                                pairedLabel = paired.label,
                                pairedValue = paired.value,
                                sourceItems = sourceItems,
                            ),
                        )
                        i = nextIdx + 1
                        continue
                    }
                }
            }
            out.add(item)
            i++
        }
        return out
    }

    private data class BlockClassification(
        val type: String,
        val title: String = "",
        val website: String = "",
        val domain: String = "",
        val remainder: String = "",
        val username: String = "",
        val password: String = "",
        val email: String = "",
        val totpSpec: TotpSpec? = null,
        val totpRaw: String = "",
        val explicit: Boolean = false,
        val isStructuredRow: Boolean = false,
        val isMasked: Boolean = false,
    )

    private fun classifyBlockItem(item: ParsedBlockItem): BlockClassification {
        if (item.kind == "blank") return BlockClassification("blank")
        if (item.kind == "hr") return BlockClassification("hr")
        if (item.kind == "heading") return BlockClassification("heading", title = item.text.trim())

        var effectiveLinks = item.links
        var valueMasked = item.hasSecretMask
        var labelBold = item.hasBoldLabel

        // Direct classification for multi-line label -> next-line value pairs.
        if (item.pairedRole != null) {
            val pairedVal = item.pairedValue.orEmpty()
            val pairedLabel = item.pairedLabel.orEmpty()
            when (item.pairedRole) {
                "totp" -> {
                    val totpSpec = tryParseTotpFromItem(pairedVal, KeyValuePair(pairedLabel, pairedVal))
                    if (totpSpec != null) {
                        return BlockClassification(
                            type = "totp",
                            totpSpec = totpSpec,
                            totpRaw = totpSpec.raw.ifEmpty { totpSpec.secret },
                            isStructuredRow = false,
                        )
                    }
                }
                "website" -> {
                    var web = normalizeWebsiteTarget(pairedVal, allowBareSchemeless = true)
                    if (web == null && effectiveLinks.isNotEmpty()) {
                        for (lnk in effectiveLinks) {
                            web = normalizeWebsiteTarget(lnk.href, allowBareSchemeless = false)
                            if (web != null) break
                        }
                    }
                    if (web != null) {
                        return BlockClassification(
                            type = "website",
                            website = web.website,
                            domain = web.domain,
                            remainder = web.remainder,
                            explicit = true,
                            isStructuredRow = false,
                        )
                    }
                }
                "password" -> {
                    val cleanPass = unwrapPipeMask(pairedVal)
                    if (cleanPass.isNotEmpty() && !isPlaceholderPassword(cleanPass)) {
                        return BlockClassification(
                            type = "password",
                            password = cleanPass,
                            isStructuredRow = false,
                            isMasked = valueMasked,
                        )
                    }
                }
                "username" -> {
                    val cleanUser = unwrapPipeMask(pairedVal)
                    if (cleanUser.isNotEmpty() && !isPlaceholderUsername(cleanUser)) {
                        return BlockClassification(
                            type = "username",
                            username = cleanUser,
                            explicit = true,
                            isStructuredRow = false,
                        )
                    }
                }
            }
            return BlockClassification("other")
        }

        var kv: KeyValuePair? = null
        if (item.kind == "tableRow") {
            if (item.cells.size == 2) {
                val rawLabel = item.cells[0].text.replace(Regex("[:=]\\s*$"), "").trim()
                val rawVal = item.cells[1].text.trim()
                if (rawLabel.isNotEmpty() && rawLabel.length <= 48) {
                    kv = KeyValuePair(label = rawLabel, value = rawVal)
                    effectiveLinks = item.cells[1].links
                    valueMasked = item.cells[1].hasSecretMask
                    labelBold = item.cells[0].hasBold
                }
            }
            if (kv == null) return BlockClassification("other")
        } else {
            if (item.hasMedia) return BlockClassification("other")
            if (isLikelyBoldHeadingLine(item)) {
                return BlockClassification("heading", title = item.text.trim())
            }
            kv = splitKeyValueText(item.text)
        }

        val fullText = if (kv != null) "${kv.label}: ${kv.value}" else item.text

        // 1. Archived Previous password lines are ALWAYS preserved in Notes.
        if (kv != null && SmartNoteParser.isPreviousPasswordLabel(kv.label)) {
            return BlockClassification("other")
        }

        // 2. TOTP / 2FA detection.
        val totpSpec = tryParseTotpFromItem(fullText, kv)
        if (totpSpec != null) {
            return BlockClassification(
                type = "totp",
                totpSpec = totpSpec,
                totpRaw = totpSpec.raw.ifEmpty { totpSpec.secret },
                isStructuredRow = kv != null && labelBold && valueMasked,
            )
        }

        // 3. Explicit key-value fields.
        if (kv != null) {
            val label = kv.label
            val rawVal = kv.value

            if (EMPTY_NOTES_HEADER_RE.matches(label) && rawVal.isEmpty()) {
                return BlockClassification("empty_notes_header")
            }

            if (URL_LABEL_RE.matches(label)) {
                var web = normalizeWebsiteTarget(rawVal, allowBareSchemeless = true)
                if (web == null && effectiveLinks.isNotEmpty()) {
                    for (lnk in effectiveLinks) {
                        web = normalizeWebsiteTarget(lnk.href, allowBareSchemeless = false)
                        if (web != null) break
                    }
                }
                if (web != null) {
                    return BlockClassification(
                        type = "website",
                        website = web.website,
                        domain = web.domain,
                        remainder = web.remainder,
                        explicit = true,
                        isStructuredRow = labelBold,
                    )
                }
                if (rawVal.isEmpty() || Regex("^https?://?$", RegexOption.IGNORE_CASE).matches(rawVal)) {
                    return BlockClassification("website_placeholder", isStructuredRow = labelBold)
                }
                return BlockClassification("other")
            }

            if (
                PASSWORD_LABEL_RE.matches(label) &&
                !NON_PASSWORD_LABEL_RE.containsMatchIn(label) &&
                !SmartNoteParser.isPreviousPasswordLabel(label)
            ) {
                val cleanPass = unwrapPipeMask(rawVal)
                if (cleanPass.isEmpty() || isPlaceholderPassword(cleanPass)) {
                    return BlockClassification("password_placeholder", isStructuredRow = labelBold && valueMasked)
                }
                return BlockClassification(
                    type = "password",
                    password = cleanPass,
                    isStructuredRow = labelBold && valueMasked,
                    isMasked = valueMasked,
                )
            }

            if (
                USERNAME_LABEL_RE.matches(label) &&
                !NON_USERNAME_LABEL_RE.containsMatchIn(label) &&
                !SmartNoteParser.isPreviousPasswordLabel(label)
            ) {
                val cleanUser = unwrapPipeMask(rawVal)
                if (cleanUser.isEmpty() || isPlaceholderUsername(cleanUser)) {
                    return BlockClassification("username_placeholder", isStructuredRow = labelBold)
                }
                return BlockClassification(
                    type = "username",
                    username = cleanUser,
                    explicit = true,
                    isStructuredRow = labelBold,
                )
            }

            return BlockClassification("other")
        }

        // 4. Unlabeled standalone line candidates (only promoted inside credential clusters).
        val plainLine = item.text.trim().replaceFirst(BULLET_PREFIX_RE, "")

        if (BARE_EMAIL_LINE_RE.matches(plainLine) && !isPlaceholderUsername(plainLine)) {
            return BlockClassification("bare_email", email = plainLine)
        }

        if (!WHITESPACE_RE.containsMatchIn(plainLine)) {
            val bareWeb = normalizeWebsiteTarget(plainLine, allowBareSchemeless = true)
            if (bareWeb != null && bareWeb.remainder.isEmpty()) {
                return BlockClassification("bare_website", website = bareWeb.website, domain = bareWeb.domain)
            }
        }
        if (effectiveLinks.size == 1 && effectiveLinks[0].text == plainLine) {
            val anchorWeb = normalizeWebsiteTarget(effectiveLinks[0].href, allowBareSchemeless = false)
            if (anchorWeb != null) {
                return BlockClassification("bare_website", website = anchorWeb.website, domain = anchorWeb.domain)
            }
        }

        return BlockClassification("other")
    }

    private data class DraftItemEntry(
        val item: ParsedBlockItem,
        val cls: BlockClassification,
        var consumed: Boolean = false,
        var extraNoteHtml: String = "",
    )

    private class DraftBlock(
        val headingItem: ParsedBlockItem? = null,
        val headingTitle: String = "",
    ) {
        var website: String = ""
        var domain: String = ""
        var websiteItemIdx: Int = -1
        var websiteStructured: Boolean = false
        var username: String = ""
        var usernameExplicit: Boolean = false
        var usernameItemIdx: Int = -1
        var usernameStructured: Boolean = false
        var password: String = ""
        var passwordItemIdx: Int = -1
        var passwordStructured: Boolean = false
        var passwordMasked: Boolean = false
        var totpRaw: String = ""
        var totpSpec: TotpSpec? = null
        var totpItemIdx: Int = -1
        var hasPlaceholderWebsite: Boolean = false
        var hasPlaceholderUsername: Boolean = false
        var hasPlaceholderPassword: Boolean = false
        val items: MutableList<DraftItemEntry> = ArrayList()
    }

    private fun draftHasCompleteCredentials(draft: DraftBlock): Boolean =
        draft.password.isNotEmpty() ||
            draft.totpSpec != null ||
            (draft.username.isNotEmpty() && draft.website.isNotEmpty())

    private data class FinalizedDraft(val draft: DraftBlock, val isValidLogin: Boolean)

    private fun finalizeDraftBlock(draft: DraftBlock): FinalizedDraft {
        // 1. Promote an unlabeled bare email adjacent to the password when no explicit username exists.
        if (draft.username.isEmpty() && draft.password.isNotEmpty() && draft.passwordItemIdx != -1) {
            var bestEntry: DraftItemEntry? = null
            var bestIdx = -1
            var bestDist = Int.MAX_VALUE
            for (idx in draft.items.indices) {
                val entry = draft.items[idx]
                if (entry.consumed || entry.cls.type != "bare_email") continue
                val dist = kotlin.math.abs(idx - draft.passwordItemIdx)
                if (dist <= 3 && dist < bestDist) {
                    bestDist = dist
                    bestEntry = entry
                    bestIdx = idx
                }
            }
            if (bestEntry != null) {
                draft.username = bestEntry.cls.email
                draft.usernameItemIdx = bestIdx
                bestEntry.consumed = true
            }
        }

        // 2. Promote an unlabeled bare website line if block has credentials and no explicit website yet.
        val hasCoreCred = draft.password.isNotEmpty() || draft.totpSpec != null || draft.username.isNotEmpty()
        if (draft.website.isEmpty() && hasCoreCred) {
            for (idx in draft.items.indices) {
                val entry = draft.items[idx]
                if (entry.consumed || entry.cls.type != "bare_website") continue
                draft.website = entry.cls.website
                draft.domain = entry.cls.domain
                draft.websiteItemIdx = idx
                entry.consumed = true
                break
            }
        }

        val isValidLogin = draftHasCompleteCredentials(draft)
        return FinalizedDraft(draft = draft, isValidLogin = isValidLogin)
    }

    private fun collectRemainingBlocksFromEntries(entries: List<DraftItemEntry>): List<String> {
        val out = ArrayList<String>()
        val pendingTableRows = ArrayList<String>()
        val pendingListItems = ArrayList<String>()

        fun flushTable() {
            if (pendingTableRows.isNotEmpty()) {
                out.add("<table><tbody>${pendingTableRows.joinToString("")}</tbody></table>")
                pendingTableRows.clear()
            }
        }

        fun flushList() {
            if (pendingListItems.isNotEmpty()) {
                out.add("<ul>${pendingListItems.joinToString("")}</ul>")
                pendingListItems.clear()
            }
        }

        for (entry in entries) {
            if (entry.extraNoteHtml.isNotEmpty()) {
                flushTable()
                flushList()
                out.add(entry.extraNoteHtml)
            }
            if (entry.consumed) continue
            if (entry.cls.type == "empty_notes_header") continue
            if (entry.item.kind == "blank") continue

            if (entry.item.kind == "tableRow") {
                flushList()
                pendingTableRows.add(entry.item.rawHtml)
                continue
            }
            if (entry.item.listItem) {
                flushTable()
                pendingListItems.add(entry.item.rawHtml)
                continue
            }

            flushTable()
            flushList()
            if (entry.item.rawHtml.isNotEmpty()) {
                out.add(entry.item.rawHtml)
            }
        }

        flushTable()
        flushList()
        return out
    }

    private data class DelimitedPair(val username: String, val password: String)

    private fun tryParseSameLineDelimitedPair(item: ParsedBlockItem?): DelimitedPair? {
        if (item == null || item.kind != "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
            return null
        }
        val normalizedText = item.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (normalizedText.isEmpty()) return null
        if (KNOWN_SCHEME_PREFIX_RE.containsMatchIn(normalizedText)) return null
        if (splitKeyValueText(normalizedText) != null) return null

        val rawPreserved = stripTagsToPlainText(item.cleanInline.ifEmpty { item.rawHtml })
            .replace(Regex("^[\\t ]+"), "")
            .replace(Regex("[\\t ]+$"), "")
            .replaceFirst(BULLET_PREFIX_RE, "")
        if (rawPreserved.isEmpty()) return null
        if (rawPreserved.startsWith("||") && rawPreserved.endsWith("||")) return null

        for (re in SAME_LINE_PAIR_PATTERNS) {
            val m = re.matchEntire(rawPreserved) ?: continue
            val candLeft = m.groupValues[1].trim()
            val candRight = m.groupValues[2].trim()
            if (isLikelyUnlabeledUsername(candLeft) && isLikelyUnlabeledPassword(candRight)) {
                return DelimitedPair(username = candLeft, password = unwrapPipeMask(candRight))
            }
        }
        return null
    }

    private data class UnlabeledWebsiteHit(val website: String, val domain: String, val extraNoteHtml: String)

    private fun tryExtractStandaloneWebsiteForUnlabeled(item: ParsedBlockItem?): UnlabeledWebsiteHit? {
        if (item == null || item.kind != "line" || item.hasMedia) return null
        val cls = classifyBlockItem(item)
        if (cls.type == "website") {
            return UnlabeledWebsiteHit(
                website = cls.website,
                domain = cls.domain,
                extraNoteHtml = if (cls.remainder.isNotEmpty()) "<div>${escapeHtml(cls.remainder)}</div>" else "",
            )
        }
        if (cls.type == "bare_website") {
            return UnlabeledWebsiteHit(
                website = cls.website,
                domain = cls.domain,
                extraNoteHtml = "",
            )
        }
        return null
    }

    private fun tryExtractStandaloneUnlabeledPassword(item: ParsedBlockItem?): String? {
        if (item == null || item.kind != "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
            return null
        }
        val plain = item.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (plain.isEmpty()) return null

        if (item.hasSecretMask && isWholeSecretMaskFragment(item.cleanInline)) {
            val inner = unwrapPipeMask(plain)
            if (
                inner.isNotEmpty() &&
                inner.length <= 128 &&
                !isPlaceholderPassword(inner) &&
                !MASKED_PLACEHOLDER_TOKEN_RE.matches(inner) &&
                !KNOWN_SCHEME_PREFIX_RE.containsMatchIn(inner) &&
                !BARE_EMAIL_LINE_RE.matches(inner)
            ) {
                val host = extractHostname(inner)
                if (host == null || (!host.contains('.') && !isLoopbackHost(host))) {
                    return inner
                }
            }
            return null
        }

        val isPipeMasked = plain.startsWith("||") && plain.endsWith("||") && plain.length > 4
        if (!isPipeMasked && splitKeyValueText(plain) != null) return null

        return if (isLikelyUnlabeledPassword(plain)) unwrapPipeMask(plain) else null
    }

    private fun tryExtractStandaloneUnlabeledUsername(item: ParsedBlockItem?): String? {
        if (item == null || item.kind != "line" || item.hasMedia || isLikelyBoldHeadingLine(item)) {
            return null
        }
        val cls = classifyBlockItem(item)
        if (cls.type == "username" && cls.username.isNotEmpty()) {
            return cls.username
        }
        val plain = item.text.trim().replaceFirst(BULLET_PREFIX_RE, "")
        if (plain.isEmpty()) return null
        if (splitKeyValueText(plain) != null) return null
        return if (isLikelyUnlabeledUsername(plain)) plain else null
    }

    private data class SourceBlockMeta(val text: String, val html: String, val isImage: Boolean)

    private fun buildSourceBlockMeta(rawItem: ParsedBlockItem?): SourceBlockMeta {
        val cleanHtml = sanitizeHtmlFragment(rawItem?.rawHtml).trim()
        val text = rawItem?.text?.trim().orEmpty()
        val isImage = text.isEmpty() && MEDIA_TAG_RE.containsMatchIn(cleanHtml)
        return SourceBlockMeta(text = text, html = cleanHtml, isImage = isImage)
    }

    private fun appendItemAsSourceBlocks(
        targetList: MutableList<LoginSourceBlock>,
        item: ParsedBlockItem?,
        assignments: List<BlockAssignment>,
        extraNoteHtml: String = "",
    ) {
        if (item == null || item.kind == "blank" || item.kind == "hr") return
        val sourceItems = item.sourceItems
        if (sourceItems != null) {
            for (srcItem in sourceItems) {
                if (srcItem.kind == "blank" || srcItem.kind == "hr") continue
                val meta = buildSourceBlockMeta(srcItem)
                if (meta.text.isEmpty() && !meta.isImage) continue
                targetList.add(
                    LoginSourceBlock(
                        blockIndex = targetList.size,
                        text = meta.text,
                        html = meta.html,
                        isImage = meta.isImage,
                        assignments = assignments.toList(),
                    ),
                )
            }
        } else {
            val meta = buildSourceBlockMeta(item)
            if (meta.text.isNotEmpty() || meta.isImage) {
                targetList.add(
                    LoginSourceBlock(
                        blockIndex = targetList.size,
                        text = meta.text,
                        html = meta.html,
                        isImage = meta.isImage,
                        assignments = assignments.toList(),
                    ),
                )
            }
        }

        if (extraNoteHtml.isNotEmpty()) {
            val cleanExtra = sanitizeHtmlFragment(extraNoteHtml).trim()
            val extraText = stripTagsToPlainText(cleanExtra).trim()
            if (extraText.isNotEmpty()) {
                targetList.add(
                    LoginSourceBlock(
                        blockIndex = targetList.size,
                        text = extraText,
                        html = cleanExtra,
                        isImage = false,
                        assignments = emptyList(),
                    ),
                )
            }
        }
    }

    private data class UnlabeledDetected(
        val headingTitle: String,
        val website: String,
        val domain: String,
        val username: String,
        val password: String,
        val websiteItemIdx: Int,
        val usernameItemIdx: Int,
        val passwordItemIdx: Int,
    )

    private fun extractUnlabeledLoginsFromItems(
        parsedItems: List<ParsedBlockItem>,
        cleanNoteTitle: String,
        alreadyStructured: Boolean,
    ): LoginExtractionResult? {
        val consumed = BooleanArray(parsedItems.size)
        val consumedHeading = BooleanArray(parsedItems.size)
        val extraNoteHtmlByIdx = Array(parsedItems.size) { "" }
        val detected = ArrayList<UnlabeledDetected>()

        var activeHeadingIdx = -1
        var activeHeadingTitle = ""

        fun attachAdjacentHeading(blockStartIdx: Int): String {
            var prevIdx = blockStartIdx - 1
            if (prevIdx >= 0 && parsedItems[prevIdx].kind == "blank") prevIdx--
            if (
                prevIdx >= 0 &&
                prevIdx == activeHeadingIdx &&
                !consumed[activeHeadingIdx] &&
                !EMPTY_NOTES_HEADER_RE.matches(activeHeadingTitle)
            ) {
                val title = activeHeadingTitle
                consumed[activeHeadingIdx] = true
                consumedHeading[activeHeadingIdx] = true
                activeHeadingIdx = -1
                activeHeadingTitle = ""
                return title
            }
            return ""
        }

        for (j in parsedItems.indices) {
            val item = parsedItems[j]
            if (item.kind == "hr") {
                activeHeadingIdx = -1
                activeHeadingTitle = ""
                continue
            }
            if (item.kind == "blank") continue
            if (item.kind == "heading" || isLikelyBoldHeadingLine(item)) {
                activeHeadingIdx = j
                activeHeadingTitle = item.text.trim()
                continue
            }
            if (item.kind != "line" || consumed[j]) continue

            // Rule B: Same-line 2-token delimited pair (e.g. "Ddastoor / Pajuhf187").
            val sameLinePair = tryParseSameLineDelimitedPair(item)
            if (sameLinePair != null) {
                consumed[j] = true
                var blockStartIdx = j
                var website = ""
                var domain = ""
                var websiteItemIdx = -1

                if (j - 1 >= 0 && !consumed[j - 1]) {
                    val webPrev = tryExtractStandaloneWebsiteForUnlabeled(parsedItems[j - 1])
                    if (webPrev != null) {
                        website = webPrev.website
                        domain = webPrev.domain
                        websiteItemIdx = j - 1
                        consumed[j - 1] = true
                        blockStartIdx = j - 1
                        if (webPrev.extraNoteHtml.isNotEmpty()) extraNoteHtmlByIdx[j - 1] = webPrev.extraNoteHtml
                    }
                }

                val headingTitle = attachAdjacentHeading(blockStartIdx)
                detected.add(
                    UnlabeledDetected(
                        headingTitle = headingTitle,
                        website = website,
                        domain = domain,
                        username = sameLinePair.username,
                        password = sameLinePair.password,
                        websiteItemIdx = websiteItemIdx,
                        usernameItemIdx = j,
                        passwordItemIdx = j,
                    ),
                )
                continue
            }

            // Rule A: Adjacent unlabeled Username (j-1) + Password (j) lines,
            // with optional preceding bare domain/URL on line (j-2).
            val candidatePass = tryExtractStandaloneUnlabeledPassword(item)
            if (candidatePass != null && j - 1 >= 0 && !consumed[j - 1]) {
                val candidateUser = tryExtractStandaloneUnlabeledUsername(parsedItems[j - 1])
                if (candidateUser != null) {
                    consumed[j - 1] = true
                    consumed[j] = true
                    var blockStartIdx = j - 1
                    var website = ""
                    var domain = ""
                    var websiteItemIdx = -1

                    if (j - 2 >= 0 && !consumed[j - 2]) {
                        val webPrev2 = tryExtractStandaloneWebsiteForUnlabeled(parsedItems[j - 2])
                        if (webPrev2 != null) {
                            website = webPrev2.website
                            domain = webPrev2.domain
                            websiteItemIdx = j - 2
                            consumed[j - 2] = true
                            blockStartIdx = j - 2
                            if (webPrev2.extraNoteHtml.isNotEmpty()) extraNoteHtmlByIdx[j - 2] = webPrev2.extraNoteHtml
                        }
                    }

                    val headingTitle = attachAdjacentHeading(blockStartIdx)
                    detected.add(
                        UnlabeledDetected(
                            headingTitle = headingTitle,
                            website = website,
                            domain = domain,
                            username = candidateUser,
                            password = candidatePass,
                            websiteItemIdx = websiteItemIdx,
                            usernameItemIdx = j - 1,
                            passwordItemIdx = j,
                        ),
                    )
                }
            }
        }

        if (detected.isEmpty()) return null

        val assignmentsByItemIdx = HashMap<Int, MutableList<BlockAssignment>>()
        fun pushAssign(itemIdx: Int, entryIndex: Int, field: LoginFieldSlot, value: String) {
            if (itemIdx < 0 || value.isEmpty()) return
            assignmentsByItemIdx.getOrPut(itemIdx) { ArrayList() }
                .add(BlockAssignment(entryIndex = entryIndex, field = field, value = value))
        }

        val logins = detected.mapIndexed { idx, d ->
            val label = when {
                d.headingTitle.isNotEmpty() && !GENERIC_TEMPLATE_HEADING_RE.matches(d.headingTitle) -> d.headingTitle
                detected.size > 1 -> "Login ${idx + 1}"
                else -> cleanNoteTitle
            }
            pushAssign(d.websiteItemIdx, idx, LoginFieldSlot.WEBSITE, d.website)
            pushAssign(d.usernameItemIdx, idx, LoginFieldSlot.USERNAME, d.username)
            pushAssign(d.passwordItemIdx, idx, LoginFieldSlot.PASSWORD, d.password)
            ParsedLoginDraft(
                label = label,
                website = d.website,
                domain = d.domain,
                username = d.username,
                password = d.password,
                inferred = true,
            )
        }

        val remainingEntries = ArrayList<DraftItemEntry>()
        val sourceBlocks = ArrayList<LoginSourceBlock>()

        for (i in parsedItems.indices) {
            val item = parsedItems[i]
            if (item.kind == "hr" || item.kind == "blank") continue
            if (consumedHeading[i]) continue

            val itemAssignments = assignmentsByItemIdx[i].orEmpty()
            if (consumed[i]) {
                appendItemAsSourceBlocks(sourceBlocks, item, itemAssignments, extraNoteHtmlByIdx[i])
                if (extraNoteHtmlByIdx[i].isNotEmpty()) {
                    remainingEntries.add(
                        DraftItemEntry(
                            item = item,
                            cls = BlockClassification("other"),
                            consumed = true,
                            extraNoteHtml = extraNoteHtmlByIdx[i],
                        ),
                    )
                }
                continue
            }

            val cls = if (item.kind == "line") classifyBlockItem(item) else BlockClassification(item.kind)
            if (cls.type != "empty_notes_header") {
                appendItemAsSourceBlocks(sourceBlocks, item, emptyList())
            }

            val srcItems = item.sourceItems
            if (srcItems != null) {
                for (srcItem in srcItems) {
                    remainingEntries.add(DraftItemEntry(item = srcItem, cls = BlockClassification("other"), consumed = false))
                }
            } else {
                remainingEntries.add(
                    DraftItemEntry(
                        item = item,
                        cls = cls,
                        consumed = false,
                        extraNoteHtml = extraNoteHtmlByIdx[i],
                    ),
                )
            }
        }

        val remainingBlocks = collectRemainingBlocksFromEntries(remainingEntries)
        val verbatimLines = remainingBlocks.map { stripTagsToPlainText(it).trim() }.filter { it.isNotEmpty() }

        return LoginExtractionResult(
            logins = logins,
            remainingBlocks = remainingBlocks,
            sourceBlocks = sourceBlocks,
            hasCredentials = logins.isNotEmpty(),
            isAlreadyLoginTemplate = alreadyStructured,
            verbatimLines = verbatimLines,
            remainingVerbatimText = verbatimLines.joinToString("\n"),
        )
    }

    /**
     * Extract all login blocks (single or multi-login) from free-flowing entry HTML
     * or plain text, preserving 100% of every unconsumed line/block verbatim in
     * [LoginExtractionResult.remainingBlocks] and [LoginExtractionResult.verbatimLines].
     *
     * Strictly skips locked Sensitive Note envelopes and binary `data:` payloads.
     */
    fun extractAllLoginsFromHtml(
        html: String?,
        noteTitle: String = "",
        includeUnlabeled: Boolean = false,
    ): LoginExtractionResult {
        val empty = LoginExtractionResult(
            logins = emptyList(),
            remainingBlocks = emptyList(),
            sourceBlocks = emptyList(),
            hasCredentials = false,
            isAlreadyLoginTemplate = false,
        )
        if (html.isNullOrBlank()) return empty
        if (SensitiveNote.isSensitiveContent(html) || html.trimStart().startsWith("data:", ignoreCase = true)) {
            return empty
        }

        val rawParsedItems = parseHtmlToBlockItems(html)
        if (rawParsedItems.isEmpty()) return empty

        val parsedItems = pairMultilineLabelValueItems(rawParsedItems)
        val alreadyStructured = isAlreadyStructuredLoginFromParsed(parsedItems)

        val drafts = ArrayList<DraftBlock>()
        var current = DraftBlock()
        fun pushCurrentIfNonEmpty() {
            if (current.headingItem != null || current.items.isNotEmpty()) {
                drafts.add(current)
            }
        }

        for (item in parsedItems) {
            val cls = classifyBlockItem(item)

            if (cls.type == "hr") {
                pushCurrentIfNonEmpty()
                current = DraftBlock()
                continue
            }

            if (cls.type == "heading") {
                pushCurrentIfNonEmpty()
                current = DraftBlock(headingItem = item, headingTitle = cls.title)
                continue
            }

            if (cls.type == "blank" || cls.type == "empty_notes_header") {
                if (draftHasCompleteCredentials(current)) {
                    pushCurrentIfNonEmpty()
                    current = DraftBlock()
                }
                continue
            }

            val hasPendingBareWebsite = current.items.any { it.cls.type == "bare_website" }
            val hasPendingBareEmail = current.items.any { it.cls.type == "bare_email" }
            val triggersRepeatSplit =
                (cls.type == "website" && current.website.isNotEmpty()) ||
                    (cls.type == "username" && current.username.isNotEmpty()) ||
                    (cls.type == "password" && current.password.isNotEmpty()) ||
                    (cls.type == "totp" && current.totpSpec != null) ||
                    (cls.type == "bare_website" && (current.website.isNotEmpty() || hasPendingBareWebsite) && draftHasCompleteCredentials(current)) ||
                    (cls.type == "bare_email" && (current.username.isNotEmpty() || hasPendingBareEmail) && draftHasCompleteCredentials(current))

            if (triggersRepeatSplit) {
                pushCurrentIfNonEmpty()
                current = DraftBlock()
            }

            val entry = DraftItemEntry(item = item, cls = cls)
            val localIdx = current.items.size
            current.items.add(entry)

            when (cls.type) {
                "website" -> {
                    current.website = cls.website
                    current.domain = cls.domain
                    current.websiteItemIdx = localIdx
                    current.websiteStructured = cls.isStructuredRow
                    entry.consumed = true
                    if (cls.remainder.isNotEmpty()) {
                        entry.extraNoteHtml = "<div>${escapeHtml(cls.remainder)}</div>"
                    }
                }
                "website_placeholder" -> {
                    current.hasPlaceholderWebsite = true
                    current.websiteStructured = cls.isStructuredRow
                    entry.consumed = true
                }
                "username" -> {
                    current.username = cls.username
                    current.usernameExplicit = true
                    current.usernameItemIdx = localIdx
                    current.usernameStructured = cls.isStructuredRow
                    entry.consumed = true
                }
                "username_placeholder" -> {
                    current.hasPlaceholderUsername = true
                    current.usernameStructured = cls.isStructuredRow
                    entry.consumed = true
                }
                "password" -> {
                    current.password = cls.password
                    current.passwordItemIdx = localIdx
                    current.passwordStructured = cls.isStructuredRow
                    current.passwordMasked = cls.isMasked
                    entry.consumed = true
                }
                "password_placeholder" -> {
                    current.hasPlaceholderPassword = true
                    current.passwordStructured = cls.isStructuredRow
                    entry.consumed = true
                }
                "totp" -> {
                    current.totpSpec = cls.totpSpec
                    current.totpRaw = cls.totpRaw
                    current.totpItemIdx = localIdx
                    entry.consumed = true
                }
            }
        }
        pushCurrentIfNonEmpty()

        val finalized = drafts.map { finalizeDraftBlock(it) }
        val mergedFinalized = ArrayList<FinalizedDraft>(finalized.size)

        for (block in finalized) {
            val draft = block.draft
            val isLoneTotpBlock = block.isValidLogin &&
                draft.totpSpec != null &&
                draft.website.isEmpty() &&
                draft.username.isEmpty() &&
                draft.password.isEmpty() &&
                draft.headingItem == null

            if (isLoneTotpBlock && mergedFinalized.isNotEmpty()) {
                val prev = mergedFinalized.last()
                if (prev.isValidLogin && prev.draft.totpSpec == null) {
                    val offset = prev.draft.items.size
                    prev.draft.totpSpec = draft.totpSpec
                    prev.draft.totpRaw = draft.totpRaw
                    if (draft.totpItemIdx != -1) {
                        prev.draft.totpItemIdx = offset + draft.totpItemIdx
                    }
                    prev.draft.items.addAll(draft.items)
                    continue
                }
            }
            mergedFinalized.add(block)
        }

        val validBlocks = mergedFinalized.filter { it.isValidLogin }
        val cleanNoteTitle = noteTitle.trim()

        if (validBlocks.isEmpty() && includeUnlabeled) {
            val unlabeledResult = extractUnlabeledLoginsFromItems(parsedItems, cleanNoteTitle, alreadyStructured)
            if (unlabeledResult != null) {
                return unlabeledResult
            }
        }

        val logins = ArrayList<ParsedLoginDraft>()
        val remainingEntries = ArrayList<DraftItemEntry>()
        val sourceBlocks = ArrayList<LoginSourceBlock>()

        var loginCounter = 0
        for ((draft, isValidLogin) in mergedFinalized) {
            if (!isValidLogin) {
                if (draft.headingItem != null) {
                    remainingEntries.add(DraftItemEntry(item = draft.headingItem, cls = BlockClassification("heading"), consumed = false))
                    appendItemAsSourceBlocks(sourceBlocks, draft.headingItem, emptyList())
                }
                for (entry in draft.items) {
                    if (entry.cls.type != "empty_notes_header") {
                        appendItemAsSourceBlocks(sourceBlocks, entry.item, emptyList())
                    }
                    val srcItems = entry.item.sourceItems
                    if (srcItems != null) {
                        for (srcItem in srcItems) {
                            remainingEntries.add(DraftItemEntry(item = srcItem, cls = BlockClassification("other"), consumed = false))
                        }
                    } else {
                        remainingEntries.add(entry.copy(consumed = false))
                    }
                }
                continue
            }

            val entryIndex = loginCounter
            loginCounter++
            val label = when {
                draft.headingTitle.isNotEmpty() && !GENERIC_TEMPLATE_HEADING_RE.matches(draft.headingTitle) -> draft.headingTitle
                validBlocks.size > 1 -> "Login $loginCounter"
                else -> cleanNoteTitle
            }

            logins.add(
                ParsedLoginDraft(
                    label = label,
                    website = draft.website,
                    domain = draft.domain,
                    username = draft.username,
                    password = draft.password,
                    totpRaw = draft.totpRaw,
                    totpSpec = draft.totpSpec,
                    inferred = false,
                ),
            )

            for (localIdx in draft.items.indices) {
                val entry = draft.items[localIdx]
                remainingEntries.add(entry)

                val clsType = entry.cls.type
                if (
                    clsType == "empty_notes_header" ||
                    clsType == "website_placeholder" ||
                    clsType == "username_placeholder" ||
                    clsType == "password_placeholder"
                ) {
                    continue
                }

                val itemAssignments = ArrayList<BlockAssignment>()
                if (localIdx == draft.websiteItemIdx && draft.website.isNotEmpty()) {
                    itemAssignments.add(BlockAssignment(entryIndex, LoginFieldSlot.WEBSITE, draft.website))
                }
                if (localIdx == draft.usernameItemIdx && draft.username.isNotEmpty()) {
                    itemAssignments.add(BlockAssignment(entryIndex, LoginFieldSlot.USERNAME, draft.username))
                }
                if (localIdx == draft.passwordItemIdx && draft.password.isNotEmpty()) {
                    itemAssignments.add(BlockAssignment(entryIndex, LoginFieldSlot.PASSWORD, draft.password))
                }
                if (localIdx == draft.totpItemIdx && (draft.totpRaw.isNotEmpty() || draft.totpSpec != null)) {
                    val spec = draft.totpSpec
                    val totpVal = draft.totpRaw.ifEmpty { spec?.raw?.ifEmpty { spec.secret }.orEmpty() }
                    if (totpVal.isNotEmpty()) {
                        itemAssignments.add(BlockAssignment(entryIndex, LoginFieldSlot.TOTP, totpVal))
                    }
                }

                appendItemAsSourceBlocks(sourceBlocks, entry.item, itemAssignments, entry.extraNoteHtml)
            }
        }

        val remainingBlocks = collectRemainingBlocksFromEntries(remainingEntries)
        val verbatimLines = remainingBlocks.map { stripTagsToPlainText(it).trim() }.filter { it.isNotEmpty() }

        return LoginExtractionResult(
            logins = logins,
            remainingBlocks = remainingBlocks,
            sourceBlocks = sourceBlocks,
            hasCredentials = logins.isNotEmpty(),
            isAlreadyLoginTemplate = alreadyStructured,
            verbatimLines = verbatimLines,
            remainingVerbatimText = verbatimLines.joinToString("\n"),
        )
    }

    /**
     * Primary Android-friendly entry point extracting single/multi logins from structured
     * OR free-flowing HTML/plain text (trying labeled pairs first, then falling back to
     * strict unlabeled heuristics when [includeUnlabeled] is `true`).
     */
    fun parseLoginsFromNote(
        title: String,
        htmlOrText: String?,
        includeUnlabeled: Boolean = true,
    ): LoginExtractionResult = extractAllLoginsFromHtml(
        html = htmlOrText,
        noteTitle = title,
        includeUnlabeled = includeUnlabeled,
    )

    // ========================================================================
    // 4. Smart #q=<domain> Search Helper
    // ========================================================================

    /**
     * Score how well an entry matches a `#q=<domain>` search query (rank 3 = domain,
     * rank 2 = title brand, rank 1 = literal, rank 0 = none). Strictly never inspects
     * locked Sensitive Note envelopes or binary `data:` payloads.
     */
    fun scoreDomainSearchMatch(
        queryDomain: String?,
        noteTitle: String?,
        noteHtml: String? = "",
    ): DomainSearchScore {
        if (queryDomain.isNullOrBlank()) return DomainSearchScore(matched = false, rank = 0, matchType = null)

        val trimmedQuery = queryDomain.trim()
        val titleStr = noteTitle.orEmpty()
        val htmlStr = noteHtml.orEmpty()
        val bodyReadable = htmlStr.isNotEmpty() &&
            !SensitiveNote.isSensitiveContent(htmlStr) &&
            !htmlStr.trimStart().startsWith("data:", ignoreCase = true)

        val queryHost = extractHostname(trimmedQuery)
        val queryReg = queryHost?.let { extractRegistrableDomain(it) }

        // 1. Exact/registrable domain match (rank 3).
        if (queryHost != null) {
            if (titleStr.isNotEmpty() && matchDomainToLogin(queryHost, titleStr)) {
                return DomainSearchScore(matched = true, rank = 3, matchType = DomainMatchType.DOMAIN)
            }

            if (bodyReadable) {
                val extracted = extractAllLoginsFromHtml(htmlStr, titleStr)
                for (login in extracted.logins) {
                    if (
                        (login.domain.isNotEmpty() && matchDomainToLogin(queryHost, login.domain)) ||
                        (login.website.isNotEmpty() && matchDomainToLogin(queryHost, login.website))
                    ) {
                        return DomainSearchScore(matched = true, rank = 3, matchType = DomainMatchType.DOMAIN)
                    }
                }

                val items = pairMultilineLabelValueItems(parseHtmlToBlockItems(htmlStr))
                for (item in items) {
                    for (lnk in item.links) {
                        if (matchDomainToLogin(queryHost, lnk.href)) {
                            return DomainSearchScore(matched = true, rank = 3, matchType = DomainMatchType.DOMAIN)
                        }
                    }
                    val kv = if (item.kind == "tableRow" && item.cells.size == 2) {
                        KeyValuePair(
                            label = item.cells[0].text.replace(Regex("[:=]\\s*$"), "").trim(),
                            value = item.cells[1].text.trim(),
                        )
                    } else {
                        splitKeyValueText(item.text)
                    }
                    if (kv != null && URL_LABEL_RE.matches(kv.label)) {
                        val web = normalizeWebsiteTarget(kv.value, allowBareSchemeless = true)
                        if (web != null && matchDomainToLogin(queryHost, web.domain.ifEmpty { web.website })) {
                            return DomainSearchScore(matched = true, rank = 3, matchType = DomainMatchType.DOMAIN)
                        }
                    }
                    for (m in HTTP_URL_INLINE_RE.findAll(item.text)) {
                        val rawUrl = trimTrailingPunctuation(m.value)
                        if (matchDomainToLogin(queryHost, rawUrl)) {
                            return DomainSearchScore(matched = true, rank = 3, matchType = DomainMatchType.DOMAIN)
                        }
                    }
                }
            }

            // 2. Title brand match (rank 2).
            val titleBrand = matchTitleBrandToHostname(titleStr, queryHost)
            if (titleBrand.matched) {
                return DomainSearchScore(matched = true, rank = 2, matchType = DomainMatchType.TITLE)
            }
        }

        // 3. Literal case-insensitive match (rank 1).
        val needles = LinkedHashSet<String>()
        needles.add(trimmedQuery.lowercase(Locale.ROOT))
        if (!queryReg.isNullOrEmpty()) needles.add(queryReg)
        if (!queryHost.isNullOrEmpty()) needles.add(queryHost)

        val lowerTitle = titleStr.lowercase(Locale.ROOT)
        for (needle in needles) {
            if (needle.isNotEmpty() && lowerTitle.contains(needle)) {
                return DomainSearchScore(matched = true, rank = 1, matchType = DomainMatchType.LITERAL)
            }
        }

        if (bodyReadable) {
            val plainBody = stripTagsToPlainText(sanitizeHtmlFragment(htmlStr)).lowercase(Locale.ROOT)
            for (needle in needles) {
                if (needle.isNotEmpty() && plainBody.contains(needle)) {
                    return DomainSearchScore(matched = true, rank = 1, matchType = DomainMatchType.LITERAL)
                }
            }
        }

        return DomainSearchScore(matched = false, rank = 0, matchType = null)
    }

    // ========================================================================
    // 5. Lossless Login Template Conversion Builder & Structure Detector
    // ========================================================================

    /**
     * Return `true` when [html] is already cleanly formatted as a structured Login
     * Template (matching `NoteTemplates.byId("login")` or output of [buildLoginConversionPlan])
     * so batch conversion skips it automatically.
     */
    fun isAlreadyStructuredLogin(html: String?): Boolean {
        if (html.isNullOrBlank()) return false
        if (SensitiveNote.isSensitiveContent(html) || html.trimStart().startsWith("data:", ignoreCase = true)) {
            return false
        }
        val items = pairMultilineLabelValueItems(parseHtmlToBlockItems(html))
        return isAlreadyStructuredLoginFromParsed(items)
    }

    private fun isAlreadyStructuredLoginFromParsed(items: List<ParsedBlockItem>): Boolean {
        if (items.isEmpty()) return false

        var structuredWebsiteCount = 0
        var structuredUsernameCount = 0
        var structuredPasswordCount = 0
        var unstructuredCredCount = 0
        var hasLoginHeading = false
        var inNotesSection = false

        for (item in items) {
            val cls = classifyBlockItem(item)
            when (cls.type) {
                "empty_notes_header" -> {
                    inNotesSection = true
                }
                "hr" -> {
                    inNotesSection = false
                }
                "heading" -> {
                    inNotesSection = false
                    if (item.explicitHeadingTag && GENERIC_TEMPLATE_HEADING_RE.matches(cls.title)) {
                        hasLoginHeading = true
                    }
                }
                "website", "website_placeholder" -> {
                    if (cls.isStructuredRow) structuredWebsiteCount++ else unstructuredCredCount++
                }
                "username", "username_placeholder" -> {
                    if (cls.isStructuredRow) structuredUsernameCount++ else unstructuredCredCount++
                }
                "password", "password_placeholder" -> {
                    if (cls.isStructuredRow) structuredPasswordCount++ else unstructuredCredCount++
                }
                "totp" -> {
                    if (!cls.isStructuredRow) unstructuredCredCount++
                }
                "bare_website" -> {
                    if (!inNotesSection) unstructuredCredCount++
                }
            }
        }

        if (unstructuredCredCount > 0) return false
        if (structuredPasswordCount > 0 && (structuredWebsiteCount > 0 || structuredUsernameCount > 0)) {
            return true
        }
        if (hasLoginHeading && structuredWebsiteCount > 0 && structuredUsernameCount > 0) {
            return true
        }
        return false
    }

    private fun normalizeEditedEntry(
        entry: ParsedLoginDraft,
        index: Int,
        totalCount: Int,
        noteTitle: String,
    ): ParsedLoginDraft? {
        val rawWebsite = entry.website.trim()
        var website = ""
        var domain = ""
        if (rawWebsite.isNotEmpty()) {
            val parsedWeb = normalizeWebsiteTarget(rawWebsite, allowBareSchemeless = true)
            if (parsedWeb != null) {
                website = parsedWeb.website
                domain = parsedWeb.domain
            }
        }

        val username = entry.username.trim()
        val rawPassword = entry.password.trim()
        val password = if (isPlaceholderPassword(rawPassword)) "" else rawPassword

        var totpRaw = entry.totpRaw.trim()
        var totpSpec = entry.totpSpec
        if (totpRaw.isNotEmpty() && totpSpec == null) {
            totpSpec = SmartNoteParser.parseTotpLine(totpRaw)
                ?: SmartNoteParser.parseTotpLine("TOTP: $totpRaw")
            if (totpSpec != null) totpRaw = totpSpec.raw.ifEmpty { totpRaw }
        } else if (totpSpec != null && totpRaw.isEmpty()) {
            totpRaw = totpSpec.raw.ifEmpty { totpSpec.secret }
        }

        if (website.isEmpty() && username.isEmpty() && password.isEmpty() && totpSpec == null) {
            return null
        }

        val rawLabel = entry.label.trim()
        val label = rawLabel.ifEmpty { if (totalCount > 1) "Login ${index + 1}" else noteTitle }

        return ParsedLoginDraft(
            label = label,
            website = website,
            domain = domain,
            username = username,
            password = password,
            totpRaw = totpRaw,
            totpSpec = totpSpec,
            inferred = entry.inferred,
        )
    }

    private fun normalizeRemainingBlocksForOutput(blocks: List<RemainingBlockInput>): List<String> {
        val out = ArrayList<String>()
        val pendingTableRows = ArrayList<String>()
        val pendingListItems = ArrayList<String>()

        fun flushTable() {
            if (pendingTableRows.isNotEmpty()) {
                out.add("<table><tbody>${pendingTableRows.joinToString("")}</tbody></table>")
                pendingTableRows.clear()
            }
        }

        fun flushList() {
            if (pendingListItems.isNotEmpty()) {
                out.add("<ul>${pendingListItems.joinToString("")}</ul>")
                pendingListItems.clear()
            }
        }

        for (blk in blocks) {
            val rawHtml = when {
                blk.html.isNotBlank() -> sanitizeHtmlFragment(blk.html).trim()
                blk.text.isNotBlank() -> "<div>${escapeHtml(blk.text.trim())}</div>"
                else -> ""
            }
            if (rawHtml.isEmpty()) continue

            if (TR_WRAP_RE.matches(rawHtml)) {
                flushList()
                pendingTableRows.add(rawHtml)
                continue
            }
            if (LI_WRAP_RE.matches(rawHtml)) {
                flushTable()
                pendingListItems.add(rawHtml)
                continue
            }

            flushTable()
            flushList()
            out.add(rawHtml)
        }

        flushTable()
        flushList()
        return out
    }

    /**
     * Render structured Web-compatible Login Template HTML from [entries] plus
     * optional preserved verbatim [remainingBlocks].
     *
     * Guaranteed 100% interoperable with Web `loginParser.js` and
     * [SmartNoteParser.findRotatablePasswords] / [SmartNoteParser.rotatePasswordInHtml].
     */
    fun renderLoginTemplateHtml(
        entries: List<ParsedLoginDraft>,
        noteTitle: String = "",
        remainingBlocks: List<RemainingBlockInput> = emptyList(),
        preserveVerbatimBlock: Boolean = true,
    ): String {
        val cleanTitle = noteTitle.trim()
        val effectiveLogins = entries.mapIndexedNotNull { idx, entry ->
            normalizeEditedEntry(entry, idx, entries.size, cleanTitle)
        }
        if (effectiveLogins.isEmpty()) return ""

        val cleanRemaining = if (preserveVerbatimBlock) {
            normalizeRemainingBlocksForOutput(remainingBlocks)
        } else {
            emptyList()
        }

        return renderNormalizedLoginTemplateHtml(
            effectiveLogins = effectiveLogins,
            cleanTitle = cleanTitle,
            remainingBlocks = cleanRemaining,
            includeVerbatimSection = preserveVerbatimBlock,
        )
    }

    private fun renderNormalizedLoginTemplateHtml(
        effectiveLogins: List<ParsedLoginDraft>,
        cleanTitle: String,
        remainingBlocks: List<String>,
        includeVerbatimSection: Boolean,
    ): String {
        val parts = ArrayList<String>()
        val multi = effectiveLogins.size > 1

        for (idx in effectiveLogins.indices) {
            val entry = effectiveLogins[idx]
            if (idx > 0) {
                parts.add("<hr>")
            }

            val headingText = when {
                multi -> if (entry.label.isNotEmpty() && entry.label != cleanTitle) {
                    entry.label
                } else {
                    "Login / Account ${idx + 1}"
                }
                entry.label.isNotEmpty() &&
                    entry.label != cleanTitle &&
                    !GENERIC_TEMPLATE_HEADING_RE.matches(entry.label) -> entry.label
                else -> "Login / Account"
            }

            parts.add("<h3>${escapeHtml(headingText)}</h3>")
            parts.add("<div><strong>Website:</strong> ${if (entry.website.isNotEmpty()) escapeHtml(entry.website) else ""}</div>")
            parts.add("<div><strong>Username:</strong> ${if (entry.username.isNotEmpty()) escapeHtml(entry.username) else ""}</div>")
            val passDisplay = if (entry.password.isNotEmpty()) escapeHtml(entry.password) else "••••••••••••"
            parts.add("<div><strong>Password:</strong> <span class=\"secret-mask\">$passDisplay</span></div>")

            if (entry.totpRaw.isNotEmpty() || entry.totpSpec != null) {
                val totpVal = entry.totpRaw.ifEmpty {
                    entry.totpSpec?.raw?.ifEmpty { entry.totpSpec.secret }.orEmpty()
                }
                if (totpVal.isNotEmpty()) {
                    parts.add("<div><strong>TOTP:</strong> <span class=\"secret-mask\">${escapeHtml(totpVal)}</span></div>")
                }
            }
        }

        if (includeVerbatimSection) {
            parts.add("<div><strong>Notes:</strong></div>")
            for (block in remainingBlocks) {
                parts.add(block)
            }
        }

        return sanitizeHtmlFragment(parts.joinToString("\n"))
    }

    /**
     * Build a lossless, allowlist-sanitized Login Template conversion plan matching
     * Web `buildLoginConversionPlan` byte-for-byte.
     */
    fun buildLoginConversionPlan(
        html: String?,
        noteTitle: String = "",
        editedEntries: List<ParsedLoginDraft>? = null,
        remainingBlocksOverride: List<RemainingBlockInput>? = null,
        preserveVerbatimBlock: Boolean = true,
    ): LoginConversionPlan {
        val cleanTitle = noteTitle.trim()
        val alreadyStructured = isAlreadyStructuredLogin(html)
        var extracted = extractAllLoginsFromHtml(html, cleanTitle, includeUnlabeled = false)
        if (extracted.logins.isEmpty()) {
            extracted = extractAllLoginsFromHtml(html, cleanTitle, includeUnlabeled = true)
        }

        val effectiveLogins = if (editedEntries != null) {
            editedEntries.mapIndexedNotNull { idx, entry ->
                normalizeEditedEntry(entry, idx, editedEntries.size, cleanTitle)
            }
        } else {
            extracted.logins
        }

        val remainingBlocks = if (!preserveVerbatimBlock) {
            emptyList()
        } else if (remainingBlocksOverride != null) {
            normalizeRemainingBlocksForOutput(remainingBlocksOverride)
        } else {
            extracted.remainingBlocks.map { sanitizeHtmlFragment(it).trim() }.filter { it.isNotEmpty() }
        }

        val sourceBlocks = extracted.sourceBlocks.map { b ->
            b.copy(assignments = b.assignments.toList())
        }

        if (effectiveLogins.isEmpty()) {
            return LoginConversionPlan(
                canConvert = false,
                alreadyStructured = alreadyStructured,
                logins = emptyList(),
                remainingBlocks = remainingBlocks,
                sourceBlocks = sourceBlocks,
                html = sanitizeHtmlFragment(html),
                preservedCount = remainingBlocks.size,
                hasCredentials = false,
            )
        }

        val builtHtml = renderNormalizedLoginTemplateHtml(
            effectiveLogins = effectiveLogins,
            cleanTitle = cleanTitle,
            remainingBlocks = remainingBlocks,
            includeVerbatimSection = preserveVerbatimBlock,
        )

        return LoginConversionPlan(
            canConvert = true,
            alreadyStructured = alreadyStructured,
            logins = effectiveLogins,
            remainingBlocks = remainingBlocks,
            sourceBlocks = sourceBlocks,
            html = builtHtml,
            preservedCount = remainingBlocks.size,
            hasCredentials = true,
        )
    }

    /**
     * Convenience wrapper converting a note's HTML/plain text into structured Login Template HTML.
     */
    fun convertNoteToLoginTemplate(
        title: String,
        htmlOrText: String?,
        editedEntries: List<ParsedLoginDraft>? = null,
        preserveVerbatimBlock: Boolean = true,
    ): LoginConversionPlan = buildLoginConversionPlan(
        html = htmlOrText,
        noteTitle = title,
        editedEntries = editedEntries,
        preserveVerbatimBlock = preserveVerbatimBlock,
    )

    // ========================================================================
    // 6. Batch Vault Scanner (Skipping Sensitive, Binary & Already-Structured)
    // ========================================================================

    /**
     * Scan unlocked vault entries for unstructured login conversion candidates.
     *
     * Strictly skips:
     * - Trashed entries
     * - Locked Sensitive Notes (by metadata flag OR `<<eNotesMgr-sensitive-note-v1>>` envelope)
     * - Binary / PDF / non-richtext entries (`isBinary`, non-`richtext` `fileType`, or `data:` payload)
     * - Already-structured Login Template entries
     * - Entries with zero detected login credentials
     *
     * Returned [BatchLoginCandidate] list is sorted by confidence (`HIGH` > `MEDIUM` > `LOW`),
     * then login count descending, then entry name ascending, with all passwords masked in
     * [BatchLoginCandidate.previewSummary].
     */
    fun scanEntriesForLoginConversion(entries: List<VaultLoginScanInput>): BatchLoginScanReport {
        val candidates = ArrayList<BatchLoginCandidate>()
        var skippedSensitive = 0
        var skippedBinary = 0
        var skippedAlreadyStructured = 0
        var skippedTrashed = 0
        var skippedNoCredentials = 0

        for (entry in entries) {
            if (entry.isTrashed) {
                skippedTrashed++
                continue
            }

            if ((entry.isSensitive && !entry.isSensitiveUnlocked) || SensitiveNote.isSensitiveContent(entry.content)) {
                skippedSensitive++
                continue
            }

            val isNonRichtextType = entry.fileType.isNotBlank() &&
                !entry.fileType.equals("richtext", ignoreCase = true)
            if (entry.isBinary || isNonRichtextType || entry.content.trimStart().startsWith("data:", ignoreCase = true)) {
                skippedBinary++
                continue
            }

            if (entry.content.isBlank()) {
                skippedNoCredentials++
                continue
            }

            if (isAlreadyStructuredLogin(entry.content)) {
                skippedAlreadyStructured++
                continue
            }

            val entryName = entry.name.ifBlank { "Untitled" }
            val plan = buildLoginConversionPlan(entry.content, entryName)
            if (!plan.canConvert || !plan.hasCredentials || plan.logins.isEmpty()) {
                skippedNoCredentials++
                continue
            }

            val confidence = classifyBatchConfidence(plan.logins)
            val domains = plan.logins.mapNotNull { it.domain.takeIf(String::isNotEmpty) }.distinct()
            val previewSummary = buildMaskedPreviewSummary(plan.logins)

            candidates.add(
                BatchLoginCandidate(
                    entryId = entry.id,
                    entryName = entryName,
                    confidence = confidence,
                    loginCount = plan.logins.size,
                    detectedDomains = domains,
                    previewSummary = previewSummary,
                    plan = plan,
                    sourceHtml = entry.content,
                ),
            )
        }

        candidates.sortWith(
            compareByDescending<BatchLoginCandidate> { it.confidence.priority }
                .thenByDescending { it.loginCount }
                .thenBy { it.entryName.lowercase(Locale.ROOT) },
        )

        return BatchLoginScanReport(
            candidates = candidates,
            totalScanned = entries.size,
            skippedSensitiveCount = skippedSensitive,
            skippedBinaryCount = skippedBinary,
            skippedAlreadyStructuredCount = skippedAlreadyStructured,
            skippedTrashedCount = skippedTrashed,
            skippedNoCredentialsCount = skippedNoCredentials,
        )
    }

    private fun classifyBatchConfidence(logins: List<ParsedLoginDraft>): LoginConfidence {
        val hasStrongLabeled = logins.any { login ->
            !login.inferred &&
                (login.password.isNotEmpty() || login.totpSpec != null) &&
                (login.website.isNotEmpty() || login.username.isNotEmpty())
        }
        if (hasStrongLabeled || logins.count { !it.inferred } >= 2) {
            return LoginConfidence.HIGH
        }
        if (logins.any { !it.inferred }) {
            return LoginConfidence.MEDIUM
        }
        val hasStrongInferred = logins.any { login ->
            login.inferred &&
                login.password.isNotEmpty() &&
                (login.website.isNotEmpty() || login.username.contains('@'))
        }
        return if (hasStrongInferred) LoginConfidence.MEDIUM else LoginConfidence.LOW
    }

    private fun buildMaskedPreviewSummary(logins: List<ParsedLoginDraft>): String {
        if (logins.size == 1) {
            val l = logins[0]
            val parts = ArrayList<String>()
            if (l.domain.isNotEmpty()) parts.add(l.domain)
            else if (l.website.isNotEmpty()) parts.add(l.website)
            if (l.username.isNotEmpty()) parts.add(l.username)
            if (l.password.isNotEmpty()) parts.add("Password: ••••••")
            if (l.totpSpec != null || l.totpRaw.isNotEmpty()) parts.add("2FA")
            return parts.joinToString(" · ")
        }
        val summaries = logins.take(3).mapIndexed { idx, l ->
            val target = l.domain.ifEmpty { l.label.ifEmpty { "Login ${idx + 1}" } }
            val userPart = if (l.username.isNotEmpty()) " (${l.username})" else ""
            val passPart = if (l.password.isNotEmpty()) " [••••••]" else ""
            "$target$userPart$passPart"
        }
        val suffix = if (logins.size > 3) " +${logins.size - 3} more" else ""
        return "${logins.size} logins: ${summaries.joinToString(", ")}$suffix"
    }

    internal fun extractCleanBlockValueForField(block: LoginSourceBlock, field: LoginFieldSlot): String {
        val rawText = block.text.trim()
        if (rawText.isEmpty()) return ""

        val kv = splitKeyValueText(rawText)
        if (kv != null && kv.value.isNotEmpty()) {
            val label = kv.label
            val value = unwrapPipeMask(kv.value)
            when (field) {
                LoginFieldSlot.WEBSITE -> if (URL_LABEL_RE.matches(label)) return value
                LoginFieldSlot.USERNAME -> if (USERNAME_LABEL_RE.matches(label) && !NON_USERNAME_LABEL_RE.containsMatchIn(label)) return value
                LoginFieldSlot.PASSWORD -> if (
                    (PASSWORD_LABEL_RE.matches(label) && !NON_PASSWORD_LABEL_RE.containsMatchIn(label)) ||
                    SmartNoteParser.isPreviousPasswordLabel(label)
                ) return value
                LoginFieldSlot.TOTP -> if (
                    TOTP_LABEL_HINT_RE.containsMatchIn(label) || STANDALONE_TOTP_LABEL_RE.matches(label)
                ) return value
                LoginFieldSlot.LABEL, LoginFieldSlot.EXTRA_NOTES -> {}
            }
        }

        if (field == LoginFieldSlot.WEBSITE) {
            val directWeb = normalizeWebsiteTarget(rawText, allowBareSchemeless = true)
            if (directWeb == null && block.html.isNotEmpty()) {
                val links = extractAnchorLinksFromFragment(block.html)
                if (links.size == 1 && links[0].href.isNotEmpty()) {
                    return links[0].href
                }
            }
        }

        if (rawText.startsWith("||") && rawText.endsWith("||") && rawText.length > 4) {
            return unwrapPipeMask(rawText)
        }
        return rawText
    }
}

// ============================================================================
// 7. Interactive 1-Tap / Highlight-to-Assign Field Mapper (Web v17 Parity + Undo)
// ============================================================================

/**
 * Pure stateful Interactive Tap/Highlight Field Mapper powering both the Single-Entry
 * "Structure as Login" sheet and the Settings Batch Conversion Wizard on Android.
 *
 * Matches Web `createInteractiveLoginMapper` in `www/js/lib/loginParser.js` 100%,
 * adding full [undo], [resetToAutoDetected], [LoginFieldSlot.LABEL] / [LoginFieldSlot.EXTRA_NOTES]
 * support, and Kotlin-ergonomic selection/line assignment helpers.
 */
class InteractiveLoginMapper(
    val sourceHtml: String,
    noteTitle: String = "",
) {
    private data class MutableEntry(
        var label: String,
        var website: String,
        var username: String,
        var password: String,
        var totpRaw: String,
    ) {
        fun copyEntry(): MutableEntry = MutableEntry(label, website, username, password, totpRaw)

        fun getSlot(field: LoginFieldSlot): String = when (field) {
            LoginFieldSlot.LABEL -> label
            LoginFieldSlot.WEBSITE -> website
            LoginFieldSlot.USERNAME -> username
            LoginFieldSlot.PASSWORD -> password
            LoginFieldSlot.TOTP -> totpRaw
            LoginFieldSlot.EXTRA_NOTES -> ""
        }

        fun setSlot(field: LoginFieldSlot, value: String) {
            when (field) {
                LoginFieldSlot.LABEL -> label = value
                LoginFieldSlot.WEBSITE -> website = value
                LoginFieldSlot.USERNAME -> username = value
                LoginFieldSlot.PASSWORD -> password = value
                LoginFieldSlot.TOTP -> totpRaw = value
                LoginFieldSlot.EXTRA_NOTES -> Unit
            }
        }

        fun toDraft(): ParsedLoginDraft {
            val web = if (website.isNotBlank()) {
                LoginParser.normalizeUrlCandidate(website, allowBareSchemeless = true)
            } else {
                null
            }
            val totpSpec = if (totpRaw.isNotBlank()) {
                SmartNoteParser.parseTotpLine(totpRaw)
                    ?: SmartNoteParser.parseTotpLine("TOTP: $totpRaw")
            } else {
                null
            }
            return ParsedLoginDraft(
                label = label,
                website = website,
                domain = web?.domain.orEmpty(),
                username = username,
                password = password,
                totpRaw = totpRaw,
                totpSpec = totpSpec,
            )
        }
    }

    private data class MutableBlock(
        val blockIndex: Int,
        val text: String,
        val html: String,
        val isImage: Boolean,
        var assignments: MutableList<BlockAssignment>,
    ) {
        fun copyBlock(): MutableBlock = MutableBlock(
            blockIndex = blockIndex,
            text = text,
            html = html,
            isImage = isImage,
            assignments = assignments.map { it.copy() }.toMutableList(),
        )

        fun toImmutable(): LoginSourceBlock = LoginSourceBlock(
            blockIndex = blockIndex,
            text = text,
            html = html,
            isImage = isImage,
            assignments = assignments.map { it.copy() },
        )
    }

    private data class MapperSnapshot(
        val entries: List<MutableEntry>,
        val blocks: List<MutableBlock>,
        val customExtraBlocks: List<LoginSourceBlock>,
        val activeEntryIndex: Int,
    )

    private val cleanTitle: String = noteTitle.trim()
    private val initialSnapshot: MapperSnapshot
    private var entries: MutableList<MutableEntry>
    private var blocks: MutableList<MutableBlock>
    private var customExtraBlocks: MutableList<LoginSourceBlock>
    private var currentActiveEntryIndex: Int = 0
    private val undoStack: ArrayDeque<MapperSnapshot> = ArrayDeque()

    val noteTitle: String
        get() = cleanTitle

    val activeEntryIndex: Int
        get() = currentActiveEntryIndex

    val sourceLines: List<String>
        get() = blocks.map { it.text }

    val sourceText: String
        get() = blocks.filter { it.text.isNotEmpty() }.joinToString("\n") { it.text }

    val canUndo: Boolean
        get() = undoStack.isNotEmpty()

    init {
        val initialPlan = LoginParser.buildLoginConversionPlan(sourceHtml, cleanTitle)
        val seededEntries = if (initialPlan.logins.isNotEmpty()) {
            initialPlan.logins.mapIndexed { idx, l ->
                MutableEntry(
                    label = l.label.ifEmpty {
                        if (initialPlan.logins.size > 1) "Login ${idx + 1}" else cleanTitle.ifEmpty { "Login 1" }
                    },
                    website = l.website,
                    username = l.username,
                    password = l.password,
                    totpRaw = l.totpRaw.ifEmpty { l.totpSpec?.raw?.ifEmpty { l.totpSpec.secret }.orEmpty() },
                )
            }
        } else {
            listOf(
                MutableEntry(
                    label = cleanTitle.ifEmpty { "Login 1" },
                    website = "",
                    username = "",
                    password = "",
                    totpRaw = "",
                ),
            )
        }

        val seededBlocks = initialPlan.sourceBlocks.map { b ->
            MutableBlock(
                blockIndex = b.blockIndex,
                text = b.text,
                html = b.html,
                isImage = b.isImage,
                assignments = b.assignments.map { it.copy() }.toMutableList(),
            )
        }

        initialSnapshot = MapperSnapshot(
            entries = seededEntries.map { it.copyEntry() },
            blocks = seededBlocks.map { it.copyBlock() },
            customExtraBlocks = emptyList(),
            activeEntryIndex = 0,
        )

        entries = seededEntries.map { it.copyEntry() }.toMutableList()
        blocks = seededBlocks.map { it.copyBlock() }.toMutableList()
        customExtraBlocks = ArrayList()
        currentActiveEntryIndex = 0
    }

    private fun captureSnapshot(): MapperSnapshot = MapperSnapshot(
        entries = entries.map { it.copyEntry() },
        blocks = blocks.map { it.copyBlock() },
        customExtraBlocks = customExtraBlocks.map { it.copy() },
        activeEntryIndex = currentActiveEntryIndex,
    )

    private fun pushUndoSnapshot() {
        undoStack.addLast(captureSnapshot())
        while (undoStack.size > MAX_UNDO_DEPTH) {
            undoStack.removeFirst()
        }
    }

    private fun restoreSnapshot(snapshot: MapperSnapshot) {
        entries = snapshot.entries.map { it.copyEntry() }.toMutableList()
        blocks = snapshot.blocks.map { it.copyBlock() }.toMutableList()
        customExtraBlocks = snapshot.customExtraBlocks.map { it.copy() }.toMutableList()
        currentActiveEntryIndex = snapshot.activeEntryIndex.coerceIn(0, (entries.size - 1).coerceAtLeast(0))
    }

    private fun isValidEntryIndex(idx: Int): Boolean = idx in entries.indices
    private fun isValidBlockIndex(idx: Int): Boolean = idx in blocks.indices

    private fun removeFieldAssignmentsAcrossBlocks(
        targetEntryIdx: Int,
        targetField: LoginFieldSlot,
        exceptBlockIdx: Int = -1,
    ): MutableList<Int> {
        val returnedBlockIndices = ArrayList<Int>()
        for (blk in blocks) {
            if (blk.blockIndex == exceptBlockIdx) continue
            val beforeLen = blk.assignments.size
            if (beforeLen == 0) continue
            blk.assignments.removeAll { it.entryIndex == targetEntryIdx && it.field == targetField }
            if (beforeLen > 0 && blk.assignments.isEmpty()) {
                returnedBlockIndices.add(blk.blockIndex)
            }
        }
        return returnedBlockIndices
    }

    /**
     * Return an immutable state snapshot suitable for Jetpack Compose rendering.
     */
    fun getState(): InteractiveMapperState {
        val immutableBlocks = blocks.map { it.toImmutable() }
        val unassignedBlocks = blocks
            .filter { it.assignments.isEmpty() }
            .map {
                LoginSourceBlock(
                    blockIndex = it.blockIndex,
                    text = it.text,
                    html = it.html,
                    isImage = it.isImage,
                    assignments = emptyList(),
                )
            } + customExtraBlocks

        return InteractiveMapperState(
            entries = entries.map { it.toDraft() },
            blocks = immutableBlocks,
            activeEntryIndex = currentActiveEntryIndex,
            remainingBlocks = unassignedBlocks,
            assignedCount = blocks.count { it.assignments.isNotEmpty() },
            sourceText = sourceText,
            sourceLines = sourceLines,
            canUndo = canUndo,
        )
    }

    /**
     * Select the active login block target, clamping safely to `[0, entries.lastIndex]`.
     */
    fun setActiveEntry(entryIndex: Int): Int {
        currentActiveEntryIndex = entryIndex.coerceIn(0, (entries.size - 1).coerceAtLeast(0))
        return currentActiveEntryIndex
    }

    /**
     * Append a new blank login block and focus it as active.
     */
    fun addEntry(): Int {
        pushUndoSnapshot()
        val nextNum = entries.size + 1
        entries.add(
            MutableEntry(
                label = "Login $nextNum",
                website = "",
                username = "",
                password = "",
                totpRaw = "",
            ),
        )
        currentActiveEntryIndex = entries.lastIndex
        return currentActiveEntryIndex
    }

    /**
     * Alias for [addEntry].
     */
    fun addBlankLoginBlock(): Int = addEntry()

    /**
     * Remove login block at [entryIndex], losslessly returning its blocks to `Notes:`
     * and re-indexing later entries (or clearing the sole card when only 1 card exists).
     */
    fun removeEntry(entryIndex: Int): MapperActionResult {
        if (!isValidEntryIndex(entryIndex)) {
            return MapperActionResult(
                ok = false,
                reason = "invalid_entry",
                activeEntryIndex = currentActiveEntryIndex,
                entriesCount = entries.size,
            )
        }
        pushUndoSnapshot()

        val returnedBlockIndices = ArrayList<Int>()
        for (blk in blocks) {
            val beforeLen = blk.assignments.size
            if (beforeLen == 0) continue
            blk.assignments.removeAll { it.entryIndex == entryIndex }
            if (beforeLen > 0 && blk.assignments.isEmpty()) {
                returnedBlockIndices.add(blk.blockIndex)
            }
        }

        if (entries.size == 1) {
            entries[0] = MutableEntry(
                label = cleanTitle.ifEmpty { "Login 1" },
                website = "",
                username = "",
                password = "",
                totpRaw = "",
            )
            currentActiveEntryIndex = 0
        } else {
            entries.removeAt(entryIndex)
            for (blk in blocks) {
                for (k in blk.assignments.indices) {
                    val a = blk.assignments[k]
                    if (a.entryIndex > entryIndex) {
                        blk.assignments[k] = a.copy(entryIndex = a.entryIndex - 1)
                    }
                }
            }
            currentActiveEntryIndex = currentActiveEntryIndex.coerceIn(0, entries.lastIndex)
        }

        return MapperActionResult(
            ok = true,
            activeEntryIndex = currentActiveEntryIndex,
            entriesCount = entries.size,
            returnedBlockIndices = returnedBlockIndices,
        )
    }

    /**
     * Alias for [removeEntry].
     */
    fun removeLoginBlock(index: Int): MapperActionResult = removeEntry(index)

    /**
     * Update a login field directly via keyboard input. Clearing a non-label field
     * automatically returns any source block bound to that field back to `Notes:`.
     */
    fun updateFieldManually(
        entryIndex: Int,
        field: LoginFieldSlot,
        value: String,
    ): MapperActionResult {
        if (!isValidEntryIndex(entryIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_entry")
        }
        pushUndoSnapshot()

        if (field == LoginFieldSlot.EXTRA_NOTES) {
            val trimmed = value.trim()
            if (trimmed.isEmpty()) {
                customExtraBlocks.clear()
            } else {
                addCustomExtraLine(trimmed)
            }
            return MapperActionResult(ok = true, value = trimmed, keptInNotes = trimmed.isNotEmpty())
        }

        entries[entryIndex].setSlot(field, value)
        val returnedBlockIndices = if (value.trim().isEmpty()) {
            removeFieldAssignmentsAcrossBlocks(entryIndex, field)
        } else {
            emptyList()
        }

        return MapperActionResult(
            ok = true,
            value = value,
            returnedBlockIndices = returnedBlockIndices,
        )
    }

    /**
     * Alias for [updateFieldManually].
     */
    fun updateFieldDirectly(
        loginIndex: Int,
        field: LoginFieldSlot,
        value: String,
    ): MapperActionResult = updateFieldManually(loginIndex, field, value)

    /**
     * Assign a whole source block/line at [blockIndex] to ([entryIndex], [field])
     * with lossless swap semantics and automatic key-value label / `||...||` stripping.
     * Passing [LoginFieldSlot.EXTRA_NOTES] returns the block cleanly to `Notes:`.
     */
    fun assignWholeBlock(
        blockIndex: Int,
        entryIndex: Int = currentActiveEntryIndex,
        field: LoginFieldSlot,
    ): MapperActionResult {
        if (field == LoginFieldSlot.EXTRA_NOTES) {
            return returnBlockToNotes(blockIndex)
        }
        if (!isValidEntryIndex(entryIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_entry")
        }
        if (!isValidBlockIndex(blockIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_block")
        }
        val block = blocks[blockIndex]
        if (block.isImage || block.text.trim().isEmpty()) {
            return MapperActionResult(ok = false, reason = "image_block")
        }
        val value = LoginParser.extractCleanBlockValueForField(block.toImmutable(), field)
        if (value.isEmpty()) {
            return MapperActionResult(ok = false, reason = "image_block")
        }

        pushUndoSnapshot()
        return assignWholeBlockInternal(blockIndex, entryIndex, field, value)
    }

    private fun assignWholeBlockInternal(
        blockIndex: Int,
        entryIndex: Int,
        field: LoginFieldSlot,
        value: String,
    ): MapperActionResult {
        val block = blocks[blockIndex]

        // 1. Lossless swap: release any OTHER block previously assigned to (entryIndex, field).
        val returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(entryIndex, field, blockIndex)

        // 2. Detach any OTHER prior assignments on this block and clear stale values matching the moved block.
        val priorOthers = block.assignments.filter { !(it.entryIndex == entryIndex && it.field == field) }
        for (oldAssign in priorOthers) {
            val oldEntry = entries.getOrNull(oldAssign.entryIndex)
            if (oldEntry != null && oldEntry.getSlot(oldAssign.field) == oldAssign.value) {
                oldEntry.setSlot(oldAssign.field, "")
                val siblingReturns = removeFieldAssignmentsAcrossBlocks(
                    targetEntryIdx = oldAssign.entryIndex,
                    targetField = oldAssign.field,
                    exceptBlockIdx = blockIndex,
                )
                for (idx in siblingReturns) {
                    if (idx !in returnedBlockIndices) returnedBlockIndices.add(idx)
                }
            }
        }

        // 3. Record clean assignment and update target entry slot.
        block.assignments = mutableListOf(BlockAssignment(entryIndex, field, value))
        entries[entryIndex].setSlot(field, value)

        return MapperActionResult(
            ok = true,
            value = value,
            keptInNotes = false,
            returnedBlockIndices = returnedBlockIndices,
        )
    }

    /**
     * 1-tap line assignment helper: assigns line [lineIndex] to ([loginIndex], [field]).
     */
    fun assignLineToField(
        loginIndex: Int,
        field: LoginFieldSlot,
        lineIndex: Int,
    ): MapperActionResult = assignWholeBlock(blockIndex = lineIndex, entryIndex = loginIndex, field = field)

    /**
     * Assign highlighted [selectedText] inside source block [blockIndex] to ([entryIndex], [field]).
     * - Selecting the entire block delegates to whole-block assignment (`keptInNotes = false`).
     * - Selecting a partial substring keeps the full surrounding block intact in `Notes:` (`keptInNotes = true`)
     *   while releasing any whole block previously bound to ([entryIndex], [field]).
     */
    fun assignSubstring(
        blockIndex: Int,
        selectedText: String,
        entryIndex: Int = currentActiveEntryIndex,
        field: LoginFieldSlot,
    ): MapperActionResult {
        if (!isValidEntryIndex(entryIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_entry")
        }
        if (!isValidBlockIndex(blockIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_block")
        }
        val block = blocks[blockIndex]
        if (block.isImage) {
            return MapperActionResult(ok = false, reason = "image_block")
        }
        val cleanSelection = selectedText.trim()
        if (cleanSelection.isEmpty()) {
            return MapperActionResult(ok = false, reason = "empty_selection")
        }

        if (field == LoginFieldSlot.EXTRA_NOTES) {
            if (cleanSelection == block.text.trim()) {
                return returnBlockToNotes(blockIndex)
            }
            pushUndoSnapshot()
            addCustomExtraLine(cleanSelection)
            return MapperActionResult(ok = true, value = cleanSelection, keptInNotes = true)
        }

        if (cleanSelection == block.text.trim()) {
            val value = LoginParser.extractCleanBlockValueForField(block.toImmutable(), field)
            if (value.isEmpty()) {
                return MapperActionResult(ok = false, reason = "image_block")
            }
            pushUndoSnapshot()
            return assignWholeBlockInternal(blockIndex, entryIndex, field, value).copy(keptInNotes = false)
        }

        pushUndoSnapshot()
        val returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(entryIndex, field)
        entries[entryIndex].setSlot(field, cleanSelection)

        return MapperActionResult(
            ok = true,
            value = cleanSelection,
            keptInNotes = true,
            returnedBlockIndices = returnedBlockIndices,
        )
    }

    /**
     * Highlight-to-assign helper accepting any arbitrary substring selected by the user
     * in the original note (optionally scoped to [sourceLineIndex]).
     */
    fun assignSelectionToField(
        loginIndex: Int,
        field: LoginFieldSlot,
        selectedText: String,
        sourceLineIndex: Int? = null,
    ): MapperActionResult {
        if (sourceLineIndex != null) {
            return assignSubstring(
                blockIndex = sourceLineIndex,
                selectedText = selectedText,
                entryIndex = loginIndex,
                field = field,
            )
        }
        if (!isValidEntryIndex(loginIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_entry")
        }
        val cleanSelection = selectedText.trim()
        if (cleanSelection.isEmpty()) {
            return MapperActionResult(ok = false, reason = "empty_selection")
        }

        val exactMatches = blocks.filter { !it.isImage && it.text.trim() == cleanSelection }
        if (field == LoginFieldSlot.EXTRA_NOTES) {
            if (exactMatches.size == 1 && exactMatches[0].assignments.isNotEmpty()) {
                return returnBlockToNotes(exactMatches[0].blockIndex)
            }
            pushUndoSnapshot()
            addCustomExtraLine(cleanSelection)
            return MapperActionResult(ok = true, value = cleanSelection, keptInNotes = true)
        }

        if (exactMatches.size == 1) {
            val targetBlock = exactMatches[0]
            val value = LoginParser.extractCleanBlockValueForField(targetBlock.toImmutable(), field)
            if (value.isNotEmpty()) {
                pushUndoSnapshot()
                return assignWholeBlockInternal(targetBlock.blockIndex, loginIndex, field, value)
                    .copy(keptInNotes = false)
            }
        }

        pushUndoSnapshot()
        val returnedBlockIndices = removeFieldAssignmentsAcrossBlocks(loginIndex, field)
        entries[loginIndex].setSlot(field, cleanSelection)

        return MapperActionResult(
            ok = true,
            value = cleanSelection,
            keptInNotes = true,
            returnedBlockIndices = returnedBlockIndices,
        )
    }

    /**
     * Return source block [blockIndex] back to `Notes:` and clear any login fields
     * whose current value still matches that block's assignment (preserving manual edits).
     */
    fun returnBlockToNotes(blockIndex: Int): MapperActionResult {
        if (!isValidBlockIndex(blockIndex)) {
            return MapperActionResult(ok = false, reason = "invalid_block")
        }
        pushUndoSnapshot()

        val block = blocks[blockIndex]
        val prevAssignments = block.assignments.toList()
        block.assignments.clear()

        val clearedFields = ArrayList<BlockAssignment>()
        for (assign in prevAssignments) {
            val entry = entries.getOrNull(assign.entryIndex)
            if (entry != null && entry.getSlot(assign.field) == assign.value) {
                entry.setSlot(assign.field, "")
                clearedFields.add(assign)
                removeFieldAssignmentsAcrossBlocks(assign.entryIndex, assign.field, blockIndex)
            }
        }

        return MapperActionResult(
            ok = true,
            keptInNotes = true,
            clearedFields = clearedFields,
        )
    }

    /**
     * Undo the most recent mutating mapper action. Returns `false` if nothing to undo.
     */
    fun undo(): Boolean {
        if (undoStack.isEmpty()) return false
        val previous = undoStack.removeLast()
        restoreSnapshot(previous)
        return true
    }

    /**
     * Reset all entries, assignments, and custom lines back to the initial auto-detected state.
     * Pushes current state onto the undo stack so accidental resets can be undone.
     */
    fun resetToAutoDetected() {
        pushUndoSnapshot()
        restoreSnapshot(initialSnapshot)
    }

    /**
     * Build the final sanitized, lossless [LoginConversionPlan] from the current mapper state.
     */
    fun buildFinalPlan(preserveVerbatimBlock: Boolean = true): LoginConversionPlan {
        val snapshot = getState()
        val remainingInputs = snapshot.remainingBlocks.map { blk ->
            RemainingBlockInput(text = blk.text, html = blk.html)
        }
        return LoginParser.buildLoginConversionPlan(
            html = sourceHtml,
            noteTitle = cleanTitle,
            editedEntries = snapshot.entries,
            remainingBlocksOverride = remainingInputs,
            preserveVerbatimBlock = preserveVerbatimBlock,
        )
    }

    /**
     * Build the final sanitized Login Template HTML from the current mapper state.
     */
    fun buildConvertedHtml(preserveVerbatimBlock: Boolean = true): String =
        buildFinalPlan(preserveVerbatimBlock = preserveVerbatimBlock).html

    private fun addCustomExtraLine(text: String) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        val nextIdx = blocks.size + customExtraBlocks.size
        customExtraBlocks.add(
            LoginSourceBlock(
                blockIndex = nextIdx,
                text = clean,
                html = "<div>${LoginParser.escapeHtml(clean)}</div>",
                isImage = false,
                assignments = emptyList(),
            ),
        )
    }

    companion object {
        private const val MAX_UNDO_DEPTH = 50
    }
}
