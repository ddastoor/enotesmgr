package com.ddastoor.enotesmgr.core.smart

import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.richtext.EmbeddedMediaItem
import com.ddastoor.enotesmgr.core.richtext.FreeFlowingTextCodec
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.QuickCopyLine
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanCodec
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanDocument
import com.ddastoor.enotesmgr.core.totp.QrGenerator
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Arrays
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// ---- Data Models ------------------------------------------------------------

data class TotpSpec(
    val label: String,
    val issuer: String,
    val secret: String,
    val digits: Int = TotpEngine.DEFAULT_TOTP_DIGITS,
    val period: Int = TotpEngine.DEFAULT_TOTP_PERIOD,
    val algorithm: String = "SHA1",
    val raw: String = "",
)

data class CardGroups(
    val formatted: String,
    val rawDigits: String,
    val groups: List<String>,
)

data class CardCandidate(
    val rawDigits: String,
    val formatted: String,
    val groups: List<String>,
    val masked: String,
    val luhnValid: Boolean,
    val brand: String,
    val matchedRaw: String,
) {
    val isValid: Boolean
        get() = luhnValid
}

data class InvalidLuhnCard(
    val masked: String,
    val lineNum: Int,
    val rawDigits: String,
)

data class WifiQrPayload(
    val payload: String,
    val tooLong: Boolean,
    val byteLength: Int,
)

data class WifiBlock(
    val ssid: String,
    val password: String,
    val security: String,
    val hidden: Boolean,
    val payload: String,
    val tooLong: Boolean,
    val byteLength: Int,
)

enum class LineActionType {
    OPEN,
    MAIL,
    CALL,
    UPI,
    MAPS,
    TOTP,
}

data class LineAction(
    val type: LineActionType,
    val label: String = "",
    val href: String = "",
    val vpa: String = "",
    val totpSpec: TotpSpec? = null,
)

enum class SmartFieldType {
    USERNAME,
    PASSWORD,
    URL,
    CARD_NUMBER,
    CVV,
    EXPIRY,
    IBAN_ACCOUNT,
    PHONE,
    API_KEY,
    TOTP,
    MASKED_SECRET,
    EMAIL,
    UPI,
    ADDRESS,
    OTHER,
}

data class QuickCopyField(
    val lineIndex: Int,
    val fieldType: SmartFieldType,
    val label: String,
    val value: String,
    val displayValue: String,
    val isMasked: Boolean,
    val isPreviousPassword: Boolean = false,
    val actions: List<LineAction> = emptyList(),
    val totpSpec: TotpSpec? = null,
    val card: CardCandidate? = null,
)

data class LoginCombo(
    val url: String,
    val password: String,
    val username: String,
)

enum class RelayRole {
    USERNAME,
    PASSWORD,
    TOTP,
}

data class LoginRelayStep(
    val role: RelayRole,
    val rowIndex: Int,
    val label: String,
    val value: String = "",
    val totpSpec: TotpSpec? = null,
)

data class LoginRelaySequence(
    val steps: List<LoginRelayStep>,
) {
    fun getNextAfter(rowIndex: Int): LoginRelayStep? {
        val pos = steps.indexOfFirst { it.rowIndex == rowIndex }
        if (pos == -1 || pos + 1 >= steps.size) return null
        return steps[pos + 1]
    }
}

data class NoteTitleRef(
    val id: String,
    val name: String,
)

data class NoteBodyRef(
    val id: String,
    val name: String,
    val text: String,
)

data class MaskedSpan(
    val start: Int,
    val end: Int,
    val raw: String,
    val secret: String,
)

enum class ReadOnlyTokenType {
    TEXT,
    URL,
    MAILTO,
    UPI,
    WIKI,
    TOTP,
    MASKED_SECRET,
    TAG,
}

data class ReadOnlyToken(
    val type: ReadOnlyTokenType,
    val raw: String,
    val href: String? = null,
    val vpa: String? = null,
    val target: String? = null,
    val totp: TotpSpec? = null,
    val secretValue: String? = null,
    val tag: String? = null,
)

data class NoteHeading(
    val id: String,
    val label: String,
    val level: Int,
    val index: Int,
    val lineIndex: Int = 0,
    val charOffset: Int = 0,
)

data class SplitNoteResult(
    val sourceHtml: String,
    val extractedHtml: String,
    val extractedPlainText: String,
    val suggestedTitle: String,
)

enum class CharCellKind {
    UPPER,
    LOWER,
    DIGIT,
    SPACE,
    SYMBOL,
}

data class CharGridCell(
    val index: Int,
    val char: String,
    val kind: CharCellKind,
    val ariaLabel: String,
)

data class PasswordCandidateInfo(
    val occurrenceIndex: Int,
    val lineIndex: Int,
    val valueLineIndex: Int,
    val label: String,
    val isMultiline: Boolean,
    val hasValue: Boolean,
)

data class PasswordRotationResult(
    val updated: Boolean,
    val reason: String? = null,
    val html: String,
    val oldPassword: String = "",
    val archivedOld: Boolean = false,
    val dateStr: String = "",
    val rotatedLabel: String = "",
    val occurrenceIndex: Int = -1,
)

enum class NoteSortMode {
    ALPHA_ASC,
    ALPHA_DESC,
    MODIFIED_NEWEST,
    MODIFIED_OLDEST,
    RECENT,
    EXPIRY_SOONEST,
}

/**
 * Progress metrics for reusable checklists inside a rich-text note (#24).
 */
data class ChecklistProgress(
    val done: Int = 0,
    val total: Int = 0,
) {
    val hasItems: Boolean
        get() = total > 0

    val percent: Int
        get() = if (total > 0) ((done * 100) / total).coerceIn(0, 100) else 0
}

/**
 * Pure-Kotlin smart-note parsing, detection, validation, TOC, split, character grid,
 * password rotation, sorting/filtering, and lossless tokenization engine matching
 * `www/js/lib/smartNote.js`, `www/js/lib/noteTools.js`, and `www/js/lib/totp.js`.
 */
object SmartNoteParser {
    const val DEFAULT_TOTP_ALGORITHM: String = "SHA1"
    const val MAX_HEADING_LABEL_LEN: Int = 80
    private const val MIN_BOLD_HEADING_LEN: Int = 2
    private const val MASK_PLACEHOLDER: String = "••••••••"

    private val TOTP_ALGORITHMS: Map<String, Pair<String, String>> = mapOf(
        "SHA1" to ("SHA1" to "HmacSHA1"),
        "SHA-1" to ("SHA1" to "HmacSHA1"),
        "SHA256" to ("SHA256" to "HmacSHA256"),
        "SHA-256" to ("SHA256" to "HmacSHA256"),
        "SHA512" to ("SHA512" to "HmacSHA512"),
        "SHA-512" to ("SHA512" to "HmacSHA512"),
    )

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val CONTROL_RUN_RE = Regex("[\\u0000-\\u001f\\u007f]+")
    private val SAFE_URL_SCHEMES = setOf("https", "http", "mailto", "tel", "upi")
    private val UPI_VPA_RE = Regex("^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$")
    private val UPI_EXCLUDED_IMPLICIT_HANDLES = setOf("localhost", "local", "localdomain")

    private val CARD_LABEL_RE =
        Regex("\\b(?:card|visa|master\\s*card|amex|american\\s+express|rupay|debit|credit|diners|discover|maestro)\\b", RegexOption.IGNORE_CASE)
    private val PAN_CARD_EXCLUDE_RE =
        Regex("\\bpan(?:\\s+card)?\\b", RegexOption.IGNORE_CASE)
    private val CVV_LABEL_RE =
        Regex("\\b(?:cvv|cvc|security\\s*code)\\b", RegexOption.IGNORE_CASE)
    private val EXPIRY_LABEL_RE =
        Regex("\\b(?:expir(?:es|y|ation)|valid\\s+(?:until|thru|through)|good\\s+thru|renewal|exp\\.?)\\b", RegexOption.IGNORE_CASE)
    private val IBAN_ACCOUNT_LABEL_RE =
        Regex("\\b(?:iban|swift|bic|routing|ifsc|sort\\s*code|account\\s*(?:number|no\\.?|#)|a/c(?:\\s*no\\.?)?|bank\\s*account)\\b", RegexOption.IGNORE_CASE)
    private val API_KEY_LABEL_RE =
        Regex("\\b(?:api\\s*key|access\\s*key|secret\\s*key|private\\s*key|bearer|pat|token)\\b", RegexOption.IGNORE_CASE)
    private val PHONE_LABEL_RE =
        Regex("\\b(?:phone|mobile|cell|tel|telephone|helpline|hotline|fax|whatsapp|call|support\\s*(?:phone|number|no\\.?)|customer\\s*care|toll\\s*free)\\b", RegexOption.IGNORE_CASE)
    private val CALL_ACTION_LABEL_RE =
        Regex("\\b(?:phone|helpline|hotline|mobile|cell|support|call|tel|telephone|contact|customer\\s*care|toll\\s*free)\\b", RegexOption.IGNORE_CASE)
    private val MAPS_LABEL_RE =
        Regex("^(?:(?:home|work|office|billing|shipping|mailing|street|delivery|registered|branch|hotel|meeting|event)\\s+)?(?:address|location|venue)$", RegexOption.IGNORE_CASE)
    private val UPI_LABEL_RE =
        Regex("^(?:upi(?:\\s*(?:id|vpa|handle|address))?|vpa)$", RegexOption.IGNORE_CASE)
    private val NON_UPI_LABEL_RE =
        Regex("^(?:ssh|host|server|command|cmd|email|e-mail|mail)$", RegexOption.IGNORE_CASE)

    private val WIFI_SSID_LABEL_RE =
        Regex("^(?:ssid|wi-?fi(?:\\s+(?:name|ssid|network))?|network(?:\\s+name)?)$", RegexOption.IGNORE_CASE)
    private val WIFI_PASS_LABEL_RE =
        Regex("^(?:password|pass(?:phrase|word)?|wi-?fi\\s+(?:password|pass|key)|key|psk)$", RegexOption.IGNORE_CASE)
    private val WIFI_SEC_LABEL_RE =
        Regex("^(?:security|encryption|auth(?:entication)?|type)$", RegexOption.IGNORE_CASE)
    private val WIFI_HIDDEN_LABEL_RE =
        Regex("^(?:hidden(?:\\s+network|\\s+ssid)?)$", RegexOption.IGNORE_CASE)

    private val LOGIN_URL_LABEL_RE =
        Regex("^(?:website|url|site|login(?:\\s*url)?|portal|host(?:\\s*/\\s*endpoint)?|endpoint|link|app(?:\\s*url)?|web)$", RegexOption.IGNORE_CASE)
    private val LOGIN_PASSWORD_LABEL_RE =
        Regex("^(?:(?:login|account|app|web|portal|master|user|site|current|active|new|atm|banking|netbanking|transaction|wifi|wi-fi)\\s+)?(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|api\\s*key(?:\\s*/\\s*token)?|token)$", RegexOption.IGNORE_CASE)
    private val LOGIN_USERNAME_LABEL_RE =
        Regex("^(?:(?:login|account|app|web|portal|site|work|personal)\\s+)?(?:user\\s*(?:name|id)?|login(?:\\s*(?:id|name))?|e-?mail(?:\\s*(?:address|id))?|account\\s*(?:id|name)|customer\\s*id|member\\s*id|client\\s*id|handle|uid|id)$", RegexOption.IGNORE_CASE)
    private val NON_PASSWORD_SECRET_LABEL_RE =
        Regex("\\b(?:2fa|totp|otp|authenticator|recovery|backup|card|visa|master\\s*card|amex|rupay|debit|credit|cvv|pan|passport|ssn|aadhaar)\\b", RegexOption.IGNORE_CASE)
    private val PREVIOUS_PASSWORD_LABEL_RE =
        Regex("^\\s*previous(?:\\s+password)?(?:\\s*\\(\\d{4}-\\d{2}-\\d{2}\\))?\\s*$", RegexOption.IGNORE_CASE)

    private val UNSAFE_SCHEME_SPAN_RE =
        Regex("(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem):[^\\s]+", RegexOption.IGNORE_CASE)
    private val WIKI_LINK_RE =
        Regex("(?<!\\[)\\[\\[([^\\[\\]\\r\\n]{1,120})\\]\\](?!\\])")
    private val OTPAUTH_INLINE_RE =
        Regex("(?<![A-Za-z0-9])otpauth://totp/[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val HTTP_URL_RE =
        Regex("(?<![A-Za-z0-9])https?://[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val UPI_URI_RE =
        Regex("(?<![A-Za-z0-9])upi://[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val MAILTO_URI_RE =
        Regex("(?<![A-Za-z0-9])mailto:[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val TEL_URI_RE =
        Regex("tel:[+\\d().\\-*#;,]+", RegexOption.IGNORE_CASE)
    private val EMAIL_RE =
        Regex("(?<![A-Za-z0-9._%+\\-/])([A-Za-z0-9._%+\\-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,63})(?![A-Za-z0-9_%+\\-]|\\.[A-Za-z0-9-])")
    private val UPI_INLINE_RE =
        Regex("(?<![A-Za-z0-9._%+\\-/])([A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64})(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])")
    private val TOTP_LINE_RE =
        Regex("^(?:([^:=\\n]{1,32}?)\\s+)?(totp|2fa|otp|authenticator)(?:\\s+(?:secret|key|seed|code))?\\s*[:=]\\s*(.+)$", RegexOption.IGNORE_CASE)
    private val TOTP_MULTILINE_RE =
        Regex("(^|\\r?\\n)([ \\t]*(?:(?:[^:=\\r\\n]{1,32}?)\\s+)?(?:totp|2fa|otp|authenticator)(?:\\s+(?:secret|key|seed|code))?\\s*[:=][ \\t]*)([^\\r\\n]+)", RegexOption.IGNORE_CASE)
    private val PIPE_MASK_RE =
        Regex("\\|\\|((?:[^|\\r\\n]|\\|(?!\\|))+)\\|\\|")
    private val INLINE_TAG_RE =
        Regex("(?<![A-Za-z0-9_/&:#])#([A-Za-z][A-Za-z0-9_-]{1,39})(?![A-Za-z0-9_-])")
    private val HEX_COLOR_RE =
        Regex("^(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")

    private val SCHEME_PREFIX_RE =
        Regex("^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):", RegexOption.IGNORE_CASE)
    private val KV_LINE_RE = Regex("^([^:=\\n]{1,40}?)\\s*([:=])\\s*(.+)$")
    private val TIME_KEY_RE = Regex("^\\d{1,2}$")
    private val TIME_VAL_RE = Regex("^\\d{2}")

    private val GROUPED_CARD_RE =
        Regex("(?<![A-Za-z0-9_+:-])(?:\\d{4}(?: \\d{4}){2,3}(?: \\d{1,3})?|\\d{4}(?:-\\d{4}){2,3}(?:-\\d{1,3})?|\\d{4} \\d{6} \\d{4,5}|\\d{4}-\\d{6}-\\d{4,5})(?![A-Za-z0-9_-])")
    private val CONTIGUOUS_CARD_RE =
        Regex("(?<![A-Za-z0-9_+:-])(\\d{13,19})(?![A-Za-z0-9_-])")
    private val EXPLICIT_16_GROUPED_RE =
        Regex("(?<![A-Za-z0-9_+:-])(\\d{4}(?: \\d{4}){3}|\\d{4}(?:-\\d{4}){3})(?![A-Za-z0-9_-])")
    private val UUID_RE =
        Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", RegexOption.IGNORE_CASE)
    private val LABELED_PHONE_RE =
        Regex("(?<![A-Za-z0-9])(\\+?\\d[\\d\\s().-]{5,20}\\d)(?![A-Za-z0-9])")
    private val INTL_PHONE_RE =
        Regex("(?<![A-Za-z0-9+])(\\+[1-9]\\d{0,3}[\\s.-]?(?:\\(\\d{1,4}\\)[\\s.-]?)?\\d[\\d\\s().-]{5,16}\\d)(?![A-Za-z0-9])")

    private val ROTATE_PASSWORD_LABEL_RE =
        Regex("^(?:[a-z0-9][a-z0-9 /\\-]{0,24}\\s+)?(?:password|passphrase|passcode|passwd|pwd|pass)$", RegexOption.IGNORE_CASE)
    private val ROTATE_EXCLUDED_LABEL_RE =
        Regex("\\b(?:previous|old|former|archived|expired|2fa|totp|otp|authenticator|recovery|backup|card|visa|master\\s*card|amex|rupay|debit|credit|cvv|cvc|pin|pan|passport|ssn|aadhaar|hint|question|policy|expiry|expires|expiration|reset|manager|url|website|link)\\b", RegexOption.IGNORE_CASE)
    private val ROTATE_STANDALONE_NON_VALUE_LABEL_RE =
        Regex("^(?:website|url|site|login(?:\\s*url)?|portal|host(?:\\s*/\\s*endpoint)?|endpoint|link|app(?:\\s*url)?|web(?:\\s*site|\\s*address)?|domain|user\\s*(?:name|id)?|login(?:\\s*(?:id|name))?|e-?mail(?:\\s*(?:address|id))?|account\\s*(?:id|name)|customer\\s*id|client\\s*id|member\\s*id|crn|handle|uid|id|notes?|2fa|totp|otp|authenticator|mfa)(?:\\s+(?:secret|key|code|seed|uri|token|setup))?$", RegexOption.IGNORE_CASE)

    private val ROTATE_BLOCK_SPLIT_TAGS = setOf(
        "address", "article", "aside", "blockquote", "dd", "details", "dialog",
        "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
        "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
        "tfoot", "th", "thead", "tr", "ul",
    )
    private val ROTATE_DROP_SUBTREE_TAGS = setOf(
        "script", "style", "noscript", "template", "iframe", "object",
        "embed", "applet", "svg", "math",
    )
    private val ROTATE_VOID_TAGS = setOf(
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    )

    private val TOC_HEADING_TAGS = setOf("h1", "h2", "h3", "h4")
    private val TOC_BOLD_TAGS = setOf("b", "strong")
    private val TOC_BOLD_CONTAINER_TAGS = setOf("p", "div")
    private val TOC_BLOCK_TAGS = setOf(
        "address", "article", "aside", "blockquote", "dd", "details", "dialog",
        "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
        "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
        "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "tfoot",
        "thead", "tr", "ul",
    )
    private val TOC_DROP_SUBTREE_TAGS = setOf(
        "script", "style", "noscript", "template", "iframe", "object",
        "embed", "applet", "svg", "math", "button", "audio", "video",
        "img", "input", "textarea", "select", "option",
    )
    private val TOC_AUTO_CLOSE_ON_BLOCK = setOf("p", "h1", "h2", "h3", "h4", "h5", "h6")

    private val MARKDOWN_HEADING_RE = Regex("^(#{1,4})\\s+(.+?)(?:\\s+#+)?$")
    private val EQUALS_DIVIDER_RE =
        Regex("^(?:={3,}\\s*([^=\\r\\n](?:.*?[^=\\r\\n])?)\\s*={3,}|={2}\\s+([^=\\r\\n](?:.*?[^=\\r\\n])?)\\s+={2})$")
    private val DASH_DIVIDER_RE =
        Regex("^(?:-{3,}\\s*([^-\\r\\n](?:.*?[^-\\r\\n])?)\\s*-{3,}|-{2}\\s+([^-\\r\\n](?:.*?[^-\\r\\n])?)\\s+-{2})$")
    private val HAS_ALNUM_RE = Regex("[A-Za-z0-9\\p{L}\\p{N}]")
    private val BOLD_DISQUALIFY_PASSWORD_RE = Regex("password\\s*:", RegexOption.IGNORE_CASE)
    private val TRAILING_COPY_SUFFIX_RE = Regex("\\s+\\(copy(?:\\s+\\d+)?\\)$", RegexOption.IGNORE_CASE)
    private val PLACEHOLDER_BULLETS_RE = Regex("^•{3,}$")

    private val HTML_ENTITY_RE =
        Regex("&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));")
    private val HEX_UPPER = "0123456789ABCDEF".toCharArray()
    private val LOCAL_META_DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm")

    // ---- 1. Previous Password Label Detection -------------------------------

    /**
     * Return true when a key-value label represents an archived previous password line
     * (e.g. `"Previous"`, `"Previous password"`, `"Previous password (2026-12-28)"`).
     */
    fun isPreviousPasswordLabel(label: String?): Boolean {
        if (label == null) return false
        return PREVIOUS_PASSWORD_LABEL_RE.matches(label)
    }

    // ---- 2. Safe URL, UPI, and Maps Builders --------------------------------

    /**
     * Strictly validate a URL against `https:`, `http:`, `mailto:`, `tel:`, and `upi:`.
     * Rejects unsafe schemes (`javascript:`, `data:`, `blob:`, `vbscript:`, `file:`),
     * control characters, and malformed targets.
     */
    fun parseSafeUrl(raw: String?): String? {
        if (raw == null || CONTROL_CHAR_RE.containsMatchIn(raw)) return null
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val colonIdx = trimmed.indexOf(':')
        if (colonIdx <= 0) return null
        val scheme = trimmed.substring(0, colonIdx).lowercase()
        if (scheme !in SAFE_URL_SCHEMES) return null
        val rest = trimmed.substring(colonIdx + 1)

        return when (scheme) {
            "http", "https" -> {
                if (!rest.startsWith("//")) return null
                if (trimmed.any { it.isWhitespace() || it == '<' || it == '>' || it == '"' }) return null
                val afterSlashes = rest.substring(2)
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
                // Validate port if present
                if (!hostPort.startsWith('[') && hostPort.contains(':')) {
                    val portStr = hostPort.substringAfter(':')
                    val portNum = portStr.toIntOrNull()
                    if (portStr.isNotEmpty() && (portNum == null || portNum !in 0..65535)) return null
                }
                "$scheme:$rest"
            }
            "mailto" -> {
                val addrPart = rest.substringBefore('?').trim()
                val firstAddr = addrPart.substringBefore(',').trim()
                if (firstAddr.isEmpty() || !Regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$").matches(firstAddr)) {
                    return null
                }
                "$scheme:$rest"
            }
            "tel" -> {
                val num = rest.substringBefore('?').trim()
                if (num.isEmpty() || !num.any { it.isDigit() } || !Regex("^[+\\d().\\-*#;,\\s]+$").matches(num)) {
                    return null
                }
                "$scheme:$rest"
            }
            "upi" -> {
                if (!rest.startsWith("//")) return null
                val afterSlashes = rest.substring(2)
                val host = afterSlashes.substringBefore('/').substringBefore('?').substringBefore('#')
                if (host.isBlank()) return null
                "$scheme:$rest"
            }
            else -> null
        }
    }

    /**
     * Validate an Indian UPI VPA and build a safe `upi://pay?...` URI, or `null` if invalid.
     */
    fun buildUpiUri(vpa: String?, name: String = ""): String? {
        if (vpa == null || CONTROL_CHAR_RE.containsMatchIn(vpa)) return null
        val cleanVpa = vpa.trim()
        if (!UPI_VPA_RE.matches(cleanVpa)) return null
        val sb = StringBuilder("upi://pay?pa=").append(encodeUriComponent(cleanVpa)).append("&cu=INR")
        val cleanName = CONTROL_RUN_RE.replace(name, " ").trim()
        if (cleanName.isNotEmpty()) {
            sb.append("&pn=").append(encodeUriComponent(cleanName))
        }
        return sb.toString()
    }

    /**
     * Build a Google Maps search URL for an address/location string, or `null` if empty.
     */
    fun buildMapsUrl(address: String?): String? {
        if (address == null) return null
        val clean = CONTROL_RUN_RE.replace(address, " ").trim()
        if (clean.isEmpty()) return null
        return "https://www.google.com/maps/search/?api=1&query=${encodeUriComponent(clean)}"
    }

    // ---- 3. In-Note TOTP Parsing & Multi-Hash Code Generation (#5) ----------

    /**
     * Parse an `otpauth://totp/<label>?secret=...` URI matching `www/js/lib/totp.js#parseOtpAuthUri`.
     * Rejects non-TOTP URIs (`hotp`), control characters, userinfo/port, invalid Base32,
     * and unsupported algorithms. Clamps `digits` to `6..8` and `period` to `15..120`.
     */
    fun parseOtpAuthUri(rawUri: String?): TotpSpec? {
        if (rawUri == null || CONTROL_CHAR_RE.containsMatchIn(rawUri)) return null
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) return null

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }

        if (!"otpauth".equals(uri.scheme, ignoreCase = true)) return null
        if (!uri.rawUserInfo.isNullOrEmpty() || uri.port != -1) return null
        if (!"totp".equals(uri.host, ignoreCase = true)) return null

        val queryParams = parseQueryParams(uri.rawQuery)
        val rawSecret = queryParams["secret"]?.trim().orEmpty()
        if (rawSecret.isEmpty()) return null
        val cleanSecret = rawSecret.replace(Regex("[\\s-]+"), "").uppercase().replace(Regex("=+$"), "")
        try {
            val decoded = TotpEngine.base32Decode(cleanSecret)
            Arrays.fill(decoded, 0.toByte())
        } catch (_: Exception) {
            return null
        }

        val rawAlgo = queryParams["algorithm"]?.trim().orEmpty()
        val algorithm = if (rawAlgo.isEmpty()) {
            DEFAULT_TOTP_ALGORITHM
        } else {
            TOTP_ALGORITHMS[rawAlgo.uppercase()]?.first ?: return null
        }

        val rawDigits = queryParams["digits"]?.trim().orEmpty()
        val digits = if (rawDigits.isNotEmpty()) {
            rawDigits.toIntOrNull()?.coerceIn(6, 8) ?: TotpEngine.DEFAULT_TOTP_DIGITS
        } else {
            TotpEngine.DEFAULT_TOTP_DIGITS
        }

        val rawPeriod = queryParams["period"]?.trim().orEmpty()
        val period = if (rawPeriod.isNotEmpty()) {
            rawPeriod.toIntOrNull()?.coerceIn(15, 120) ?: TotpEngine.DEFAULT_TOTP_PERIOD
        } else {
            TotpEngine.DEFAULT_TOTP_PERIOD
        }

        val rawPath = (uri.rawPath ?: "").trimStart('/')
        val decodedPath = decodeUriComponentStrict(rawPath)?.trim() ?: return null

        val paramIssuer = queryParams["issuer"]?.trim().orEmpty()
        var issuer = paramIssuer
        var label = decodedPath

        val colonIdx = decodedPath.indexOf(':')
        if (colonIdx >= 0) {
            val pathIssuer = decodedPath.substring(0, colonIdx).trim()
            val account = decodedPath.substring(colonIdx + 1).trim()
            if (issuer.isEmpty() && pathIssuer.isNotEmpty()) issuer = pathIssuer
            label = account.ifEmpty { pathIssuer }
        }

        return TotpSpec(
            label = label,
            issuer = issuer,
            secret = cleanSecret,
            digits = digits,
            period = period,
            algorithm = algorithm,
            raw = trimmed,
        )
    }

    /**
     * Detect either an `otpauth://totp/...` URI anywhere on the line OR a labeled
     * Base32 secret line (`TOTP:`, `2FA:`, `OTP:`, `Authenticator:`) with >= 16 Base32 chars.
     */
    fun parseTotpLine(line: String?): TotpSpec? {
        if (line == null) return null
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null

        val uriMatch = OTPAUTH_INLINE_RE.find(trimmed)
        if (uriMatch != null) {
            val rawUri = trimTrailingPunctuation(uriMatch.value, preserveEquals = true)
            val parsed = parseOtpAuthUri(rawUri) ?: return null
            return parsed.copy(raw = rawUri)
        }

        if (Regex("otpauth://", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)) return null

        val m = TOTP_LINE_RE.matchEntire(trimmed) ?: return null
        val prefix = m.groupValues[1].trim()
        val keyword = m.groupValues[2].trim()
        var rawSecretVal = m.groupValues[3].trim()
        if (rawSecretVal.isEmpty()) return null

        if (rawSecretVal.startsWith("||") && rawSecretVal.endsWith("||") && rawSecretVal.length > 4) {
            rawSecretVal = rawSecretVal.substring(2, rawSecretVal.length - 2).trim()
        }

        if (!Regex("^[A-Za-z2-7\\s-]+={0,6}$").matches(rawSecretVal)) return null
        if (looksLikeLowercaseProse(rawSecretVal)) return null

        val cleanSecret = rawSecretVal.replace(Regex("[\\s-]+"), "").uppercase().replace(Regex("=+$"), "")
        if (cleanSecret.length < 16) return null

        try {
            val decoded = TotpEngine.base32Decode(cleanSecret)
            Arrays.fill(decoded, 0.toByte())
        } catch (_: Exception) {
            return null
        }

        return TotpSpec(
            label = if (prefix.isNotEmpty()) "$prefix $keyword" else keyword,
            issuer = prefix,
            secret = cleanSecret,
            digits = TotpEngine.DEFAULT_TOTP_DIGITS,
            period = TotpEngine.DEFAULT_TOTP_PERIOD,
            algorithm = DEFAULT_TOTP_ALGORITHM,
            raw = rawSecretVal,
        )
    }

    /**
     * Compute a live RFC 6238 TOTP code for [spec] supporting HMAC-SHA1, HMAC-SHA256, and HMAC-SHA512.
     */
    fun computeTotpCode(spec: TotpSpec, timeMs: Long = System.currentTimeMillis()): String {
        require(spec.period > 0) { "TOTP period must be positive" }
        require(spec.digits in 1..10) { "TOTP digits must be between 1 and 10" }
        require(timeMs >= 0L) { "Invalid timestamp for TOTP" }
        val jcaAlg = TOTP_ALGORITHMS[spec.algorithm.trim().uppercase()]?.second
            ?: throw IllegalArgumentException("Unsupported TOTP algorithm: ${spec.algorithm}")

        val keyBytes = TotpEngine.base32Decode(spec.secret)
        val macBytes: ByteArray
        try {
            val step = timeMs / (spec.period.toLong() * 1000L)
            val counter = ByteBuffer.allocate(8).putLong(step).array()
            val mac = Mac.getInstance(jcaAlg)
            mac.init(SecretKeySpec(keyBytes, jcaAlg))
            macBytes = mac.doFinal(counter)
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
        }
        return try {
            val offset = macBytes[macBytes.size - 1].toInt() and 0x0F
            val binary = ((macBytes[offset].toInt() and 0x7F) shl 24) or
                ((macBytes[offset + 1].toInt() and 0xFF) shl 16) or
                ((macBytes[offset + 2].toInt() and 0xFF) shl 8) or
                (macBytes[offset + 3].toInt() and 0xFF)
            var mod = 1L
            repeat(spec.digits) { mod *= 10L }
            val otp = (binary.toLong() and 0xFFFFFFFFL) % mod
            otp.toString().padStart(spec.digits, '0')
        } finally {
            Arrays.fill(macBytes, 0.toByte())
        }
    }

    /**
     * Seconds remaining in the current TOTP window (`1..period`).
     */
    fun remainingTotpSeconds(period: Int = TotpEngine.DEFAULT_TOTP_PERIOD, timeMs: Long = System.currentTimeMillis()): Int {
        val safePeriod = period.coerceAtLeast(1)
        val elapsed = ((timeMs / 1000L) % safePeriod.toLong()).toInt()
        val rem = safePeriod - elapsed
        return if (rem <= 0) safePeriod else rem
    }

    private fun looksLikeLowercaseProse(rawVal: String): Boolean {
        if (!rawVal.any { it.isWhitespace() }) return false
        if (Regex("[A-Z2-7]").containsMatchIn(rawVal)) return false
        val tokens = rawVal.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.size <= 1) return false
        val firstLen = tokens[0].length
        val allUniform = tokens.dropLast(1).all { it.length == firstLen } &&
            tokens.last().length <= firstLen &&
            firstLen >= 3
        return !allUniform
    }

    // ---- 4. Payment Card Detection, Grouping & Luhn Validation (#14/#19) ----

    /**
     * Standard Luhn mod-10 check on a digit string (tolerating spaces and hyphens).
     */
    fun isValidLuhn(digits: String?): Boolean {
        if (digits == null) return false
        if (Regex("[^\\d\\s-]").containsMatchIn(digits)) return false
        val clean = digits.replace(Regex("[\\s-]+"), "")
        if (clean.length < 2) return false

        var sum = 0
        var shouldDouble = false
        for (i in clean.length - 1 downTo 0) {
            var n = clean[i].code - '0'.code
            if (shouldDouble) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            shouldDouble = !shouldDouble
        }
        return sum % 10 == 0
    }

    /**
     * Format payment card digits into readable groups (Amex 15-digit 4-6-5, standard 4-4-4-4...).
     */
    fun formatCardGroups(digits: String?): CardGroups {
        val rawDigits = digits?.replace(Regex("\\D+"), "").orEmpty()
        if (rawDigits.isEmpty()) return CardGroups("", "", emptyList())
        val groups = if (Regex("^3[47]\\d{13}$").matches(rawDigits)) {
            listOf(rawDigits.substring(0, 4), rawDigits.substring(4, 10), rawDigits.substring(10, 15))
        } else {
            rawDigits.chunked(4)
        }
        return CardGroups(
            formatted = groups.joinToString(" "),
            rawDigits = rawDigits,
            groups = groups,
        )
    }

    private fun maskCardDigits(rawDigits: String): String {
        val formatted = formatCardGroups(rawDigits).formatted
        if (formatted.isEmpty()) return ""
        val chars = formatted.toCharArray()
        var visibleCount = 0
        for (i in chars.lastIndex downTo 0) {
            if (chars[i] in '0'..'9') {
                visibleCount++
                if (visibleCount > 4) {
                    chars[i] = '•'
                }
            }
        }
        return String(chars)
    }

    private fun detectCardBrand(rawDigits: String): String = when {
        Regex("^4\\d{12}(?:\\d{3})?(?:\\d{3})?$").matches(rawDigits) -> "Visa"
        Regex("^(?:5[1-5]\\d{14}|2(?:22[1-9]|2[3-9]\\d|[3-6]\\d{2}|7[01]\\d|720)\\d{12})$").matches(rawDigits) -> "Mastercard"
        Regex("^3[47]\\d{13}$").matches(rawDigits) -> "Amex"
        Regex("^6011\\d{12,15}$").matches(rawDigits) -> "Discover"
        Regex("^(?:60|65|81|82|508)\\d{11,17}$").matches(rawDigits) -> "RuPay"
        else -> "Card"
    }

    private fun hasDisqualifyingCardContext(str: String): Boolean {
        if (Regex("https?://", RegexOption.IGNORE_CASE).containsMatchIn(str)) return true
        if (Regex("(?:^|\\s)tel:", RegexOption.IGNORE_CASE).containsMatchIn(str)) return true
        if (UUID_RE.containsMatchIn(str)) return true
        return false
    }

    private fun extractCardMatches(
        candidateStr: String,
        allowEmbeddedContiguous: Boolean = false,
        allowStandaloneContiguous: Boolean = true,
    ): List<Pair<String, String>> {
        val trimmed = candidateStr.trim()
        if (trimmed.isEmpty()) return emptyList()
        if (trimmed.startsWith('+')) return emptyList()
        if (Regex("^\\d{4}[-/]\\d{2}[-/]\\d{2}\\b").containsMatchIn(trimmed)) return emptyList()
        if (hasDisqualifyingCardContext(trimmed)) return emptyList()

        val results = ArrayList<Pair<String, String>>()
        val seen = HashSet<String>()

        fun addMatch(matchedRaw: String) {
            val rawDigits = matchedRaw.replace(Regex("\\D+"), "")
            if (rawDigits.length !in 13..19) return
            if (Regex("^0+$").matches(rawDigits)) return
            if (seen.add(rawDigits)) {
                results.add(rawDigits to matchedRaw)
            }
        }

        for (m in GROUPED_CARD_RE.findAll(trimmed)) {
            addMatch(m.value)
        }

        if (allowStandaloneContiguous && Regex("^\\d{13,19}$").matches(trimmed)) {
            addMatch(trimmed)
        } else if (allowEmbeddedContiguous) {
            for (m in CONTIGUOUS_CARD_RE.findAll(trimmed)) {
                addMatch(m.groupValues[1])
            }
        }
        return results
    }

    /**
     * Detect a 13–19 digit payment card number in a value or labeled line.
     */
    fun detectCardCandidate(rawValue: String?, label: String = ""): CardCandidate? {
        if (rawValue == null) return null
        val trimmed = rawValue.trim()
        if (trimmed.isEmpty()) return null
        if (SCHEME_PREFIX_RE.containsMatchIn(trimmed)) return null

        var effectiveLabel = label.trim()
        var candidateStr = trimmed
        if (effectiveLabel.isEmpty()) {
            val kv = splitKeyValueLine(trimmed)
            if (kv != null) {
                effectiveLabel = kv.first
                candidateStr = kv.second
            }
        }

        if (PAN_CARD_EXCLUDE_RE.containsMatchIn(effectiveLabel) || PAN_CARD_EXCLUDE_RE.containsMatchIn(trimmed)) {
            return null
        }
        if (PHONE_LABEL_RE.containsMatchIn(effectiveLabel)) return null

        val hasCardContext = CARD_LABEL_RE.containsMatchIn(effectiveLabel) ||
            (effectiveLabel.isEmpty() && CARD_LABEL_RE.containsMatchIn(trimmed))

        val matches = extractCardMatches(
            candidateStr = candidateStr,
            allowEmbeddedContiguous = hasCardContext,
            allowStandaloneContiguous = true,
        )
        if (matches.isEmpty()) return null

        val (rawDigits, matchedRaw) = matches[0]
        val formattedGroups = formatCardGroups(rawDigits)
        val luhnValid = isValidLuhn(rawDigits)
        return CardCandidate(
            rawDigits = rawDigits,
            formatted = formattedGroups.formatted,
            groups = formattedGroups.groups,
            masked = maskCardDigits(rawDigits),
            luhnValid = luhnValid,
            brand = detectCardBrand(rawDigits),
            matchedRaw = matchedRaw,
        )
    }

    /**
     * Scan multiline text for invalid Luhn card numbers on card-labeled lines or explicit 4-4-4-4 groups.
     */
    fun findInvalidLuhnCards(text: String?): List<InvalidLuhnCard> {
        if (text.isNullOrEmpty()) return emptyList()
        val lines = text.split(Regex("\\r?\\n"))
        val invalid = ArrayList<InvalidLuhnCard>()

        for (i in lines.indices) {
            val line = lines[i].trim()
            if (line.isEmpty()) continue
            if (PAN_CARD_EXCLUDE_RE.containsMatchIn(line)) continue
            if (hasDisqualifyingCardContext(line)) continue

            val kv = splitKeyValueLine(line)
            val label = kv?.first.orEmpty()
            val value = kv?.second ?: line

            if (label.isNotEmpty() && (PAN_CARD_EXCLUDE_RE.containsMatchIn(label) || PHONE_LABEL_RE.containsMatchIn(label))) {
                continue
            }
            if (value.startsWith('+')) continue

            val hasCardLabel = (label.isNotEmpty() && CARD_LABEL_RE.containsMatchIn(label)) ||
                (label.isEmpty() && CARD_LABEL_RE.containsMatchIn(line))

            if (!hasCardLabel && (PHONE_LABEL_RE.containsMatchIn(line) || Regex("(?:^|\\s)\\+\\d{1,3}[\\s.-]+\\d{4}").containsMatchIn(line))) {
                continue
            }

            val foundDigits = LinkedHashSet<String>()
            if (hasCardLabel) {
                for ((rawDigits, _) in extractCardMatches(value, allowEmbeddedContiguous = true, allowStandaloneContiguous = true)) {
                    foundDigits.add(rawDigits)
                }
            } else {
                for (m in EXPLICIT_16_GROUPED_RE.findAll(value)) {
                    val rawDigits = m.groupValues[1].replace(Regex("\\D+"), "")
                    if (!Regex("^0+$").matches(rawDigits)) {
                        foundDigits.add(rawDigits)
                    }
                }
            }

            for (rawDigits in foundDigits) {
                if (!isValidLuhn(rawDigits)) {
                    invalid.add(
                        InvalidLuhnCard(
                            masked = maskCardDigits(rawDigits),
                            lineNum = i + 1,
                            rawDigits = rawDigits,
                        ),
                    )
                }
            }
        }
        return invalid
    }

    // ---- 5. Wi-Fi Detection & QR Payload (#3) -------------------------------

    private fun escapeWifiField(str: String): String =
        Regex("([\\\\;,:\"])").replace(str) { "\\${it.groupValues[1]}" }

    private fun normalizeWifiSecurity(security: String?, password: String): String {
        val raw = security?.trim()?.uppercase().orEmpty()
        if (raw == "NOPASS" || raw == "NONE" || raw == "OPEN") return "nopass"
        if (raw == "WEP") return "WEP"
        if (raw.isEmpty() && password.isEmpty()) return "WPA"
        return "WPA"
    }

    /**
     * Build a ZXing/Android Wi-Fi QR payload (`WIFI:T:WPA;S:...;P:...;;`) checking against
     * [QrGenerator.MAX_BYTE_CAPACITY] (213 UTF-8 bytes).
     */
    fun buildWifiQrPayload(
        ssid: String?,
        password: String = "",
        security: String = "WPA",
        hidden: Boolean = false,
    ): WifiQrPayload? {
        if (ssid.isNullOrBlank() || CONTROL_CHAR_RE.containsMatchIn(ssid)) return null
        if (CONTROL_CHAR_RE.containsMatchIn(password)) return null

        val normSec = normalizeWifiSecurity(security, password)
        val encSsid = escapeWifiField(ssid.trim())
        val encPass = escapeWifiField(password)

        val sb = StringBuilder("WIFI:T:").append(normSec).append(";S:").append(encSsid).append(';')
        if (normSec != "nopass" || encPass.isNotEmpty()) {
            sb.append("P:").append(encPass).append(';')
        }
        if (hidden) {
            sb.append("H:true;")
        }
        sb.append(';')

        val payload = sb.toString()
        val byteLen = payload.toByteArray(StandardCharsets.UTF_8).size
        return WifiQrPayload(
            payload = payload,
            tooLong = byteLen > QrGenerator.MAX_BYTE_CAPACITY,
            byteLength = byteLen,
        )
    }

    fun detectWifiBlock(text: String): WifiBlock? =
        detectWifiBlock(text.split(Regex("\\r?\\n")))

    fun detectWifiBlock(lines: List<String>): WifiBlock? {
        val parsed = ArrayList<Triple<Int, String, String>>()
        for (i in lines.indices) {
            val kv = splitKeyValueLine(lines[i]) ?: continue
            parsed.add(Triple(i, kv.first, kv.second))
        }
        return detectWifiBlockFromPairs(parsed)
    }

    fun detectWifiBlockFromQuickCopy(rows: List<QuickCopyLine>): WifiBlock? {
        val parsed = ArrayList<Triple<Int, String, String>>()
        for (i in rows.indices) {
            when (val r = rows[i]) {
                is QuickCopyLine.KeyValue -> {
                    val l = r.label.trim()
                    val v = r.value.trim()
                    if (l.isNotEmpty() && v.isNotEmpty()) parsed.add(Triple(i, l, v))
                }
                is QuickCopyLine.Plain -> {
                    val kv = splitKeyValueLine(r.fullText) ?: continue
                    parsed.add(Triple(i, kv.first, kv.second))
                }
            }
        }
        return detectWifiBlockFromPairs(parsed)
    }

    private fun detectWifiBlockFromPairs(parsed: List<Triple<Int, String, String>>): WifiBlock? {
        var ssidItem: Triple<Int, String, String>? = null
        var securityVal = "WPA"
        var explicitSecurity = false
        var hiddenVal = false

        for (item in parsed) {
            when {
                ssidItem == null && WIFI_SSID_LABEL_RE.matches(item.second) -> ssidItem = item
                WIFI_SEC_LABEL_RE.matches(item.second) -> {
                    securityVal = item.third
                    explicitSecurity = true
                }
                WIFI_HIDDEN_LABEL_RE.matches(item.second) -> {
                    hiddenVal = Regex("^(?:true|yes|1|on|hidden)$", RegexOption.IGNORE_CASE)
                        .matches(item.third.trim())
                }
            }
        }
        val ssid = ssidItem ?: return null

        var bestPass: Triple<Int, String, String>? = null
        var bestDist = Int.MAX_VALUE
        for (item in parsed) {
            if (item === ssid) continue
            if (!WIFI_PASS_LABEL_RE.matches(item.second)) continue
            val delta = item.first - ssid.first
            val dist = if (delta > 0) delta else kotlin.math.abs(delta) + 1000
            if (dist < bestDist) {
                bestDist = dist
                bestPass = item
            }
        }

        val normSec = normalizeWifiSecurity(
            security = if (explicitSecurity) securityVal else "WPA",
            password = bestPass?.third.orEmpty(),
        )
        if (bestPass == null && normSec != "nopass") return null

        val password = bestPass?.third.orEmpty()
        val qr = buildWifiQrPayload(
            ssid = ssid.third,
            password = password,
            security = normSec,
            hidden = hiddenVal,
        ) ?: return null

        return WifiBlock(
            ssid = ssid.third,
            password = password,
            security = normSec,
            hidden = hiddenVal,
            payload = qr.payload,
            tooLong = qr.tooLong,
            byteLength = qr.byteLength,
        )
    }

    // ---- 6. Quick-Copy Line Actions, Typed Fields, Login Combo & Relay (#2, #24) ----

    private fun normalizePhoneForTel(rawPhone: String): String {
        val trimmed = rawPhone.trim()
        val hasPlus = trimmed.startsWith('+')
        val digits = trimmed.replace(Regex("\\D+"), "")
        return (if (hasPlus) "+" else "") + digits
    }

    /**
     * Extract safe interactive actions (`open`, `mail`, `call`, `upi`, `maps`, `totp`) for a line.
     */
    fun extractLineActions(line: String, label: String = "", value: String = ""): List<LineAction> {
        val fullLine = line.trim()
        var effLabel = label.trim()
        var effValue = value.trim()

        if (effLabel.isEmpty() && effValue.isEmpty() && fullLine.isNotEmpty()) {
            val kv = splitKeyValueLine(fullLine)
            if (kv != null) {
                effLabel = kv.first
                effValue = kv.second
            } else {
                effValue = fullLine
            }
        } else if (effValue.isEmpty() && fullLine.isNotEmpty()) {
            effValue = fullLine
        }

        if (effValue.isEmpty() && fullLine.isEmpty()) return emptyList()

        // 1. TOTP detection takes precedence.
        val totpCandidate = fullLine.ifEmpty {
            if (effLabel.isNotEmpty()) "$effLabel: $effValue" else effValue
        }
        val totpSpec = parseTotpLine(totpCandidate)
        if (totpSpec != null) {
            return listOf(LineAction(type = LineActionType.TOTP, label = "2FA", totpSpec = totpSpec))
        }

        val actions = ArrayList<LineAction>()
        val seen = HashSet<String>()
        fun pushAction(action: LineAction) {
            val key = "${action.type}:${action.href}"
            if (seen.add(key)) actions.add(action)
        }

        val claimedSpans = ArrayList<IntRange>()
        fun isClaimed(start: Int, endExclusive: Int): Boolean =
            claimedSpans.any { start < it.last + 1 && endExclusive > it.first }

        // 1b. Pre-claim unsafe URI spans so inner substrings are never extracted.
        for (m in UNSAFE_SCHEME_SPAN_RE.findAll(effValue)) {
            claimedSpans.add(m.range)
        }

        // 2. Safe http(s) URLs -> OPEN
        for (m in HTTP_URL_RE.findAll(effValue)) {
            val rawUrl = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawUrl.length
            if (isClaimed(start, end)) continue
            val safeHref = parseSafeUrl(rawUrl)
            if (safeHref != null && (safeHref.startsWith("https://") || safeHref.startsWith("http://"))) {
                claimedSpans.add(start until end)
                pushAction(LineAction(type = LineActionType.OPEN, label = "Open", href = safeHref))
            }
        }

        // 3. Explicit upi:// URIs -> UPI
        for (m in UPI_URI_RE.findAll(effValue)) {
            val rawUri = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawUri.length
            if (isClaimed(start, end)) continue
            val safeHref = parseSafeUrl(rawUri)
            if (safeHref != null && safeHref.startsWith("upi:")) {
                claimedSpans.add(start until end)
                val vpa = extractQueryParam(safeHref, "pa").orEmpty()
                pushAction(LineAction(type = LineActionType.UPI, label = "UPI", href = safeHref, vpa = vpa))
            }
        }

        // 4. Explicit UPI-labeled VPA -> UPI
        if (UPI_LABEL_RE.matches(effLabel)) {
            val upiHref = buildUpiUri(effValue)
            if (upiHref != null) {
                claimedSpans.add(0 until effValue.length)
                pushAction(LineAction(type = LineActionType.UPI, label = "UPI", href = upiHref, vpa = effValue.trim()))
            }
        }

        // 5. Explicit mailto: URIs -> MAIL
        for (m in MAILTO_URI_RE.findAll(effValue)) {
            val rawMailto = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawMailto.length
            if (isClaimed(start, end)) continue
            val safeHref = parseSafeUrl(rawMailto)
            if (safeHref != null && safeHref.startsWith("mailto:")) {
                claimedSpans.add(start until end)
                pushAction(LineAction(type = LineActionType.MAIL, label = "Mail", href = safeHref))
            }
        }

        // 6. Bare email addresses -> MAIL
        for (m in EMAIL_RE.findAll(effValue)) {
            val email = m.groupValues[1]
            val start = m.range.first
            val end = start + email.length
            if (isClaimed(start, end)) continue
            val safeHref = parseSafeUrl("mailto:$email")
            if (safeHref != null) {
                claimedSpans.add(start until end)
                pushAction(LineAction(type = LineActionType.MAIL, label = "Mail", href = safeHref))
            }
        }

        // 7. Implicit UPI handles (no dot in handle) -> UPI
        if (!NON_UPI_LABEL_RE.matches(effLabel)) {
            for (m in UPI_INLINE_RE.findAll(effValue)) {
                val vpa = m.groupValues[1]
                val start = m.range.first
                val end = start + vpa.length
                if (isClaimed(start, end)) continue
                val handle = vpa.substringAfter('@').lowercase()
                if (handle in UPI_EXCLUDED_IMPLICIT_HANDLES) continue
                val upiHref = buildUpiUri(vpa)
                if (upiHref != null) {
                    claimedSpans.add(start until end)
                    pushAction(LineAction(type = LineActionType.UPI, label = "UPI", href = upiHref, vpa = vpa))
                }
            }
        }

        // 8. Phone numbers -> CALL
        for (m in TEL_URI_RE.findAll(effValue)) {
            val rawTel = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawTel.length
            if (isClaimed(start, end)) continue
            val safeHref = parseSafeUrl(rawTel)
            if (safeHref != null && safeHref.startsWith("tel:")) {
                claimedSpans.add(start until end)
                pushAction(LineAction(type = LineActionType.CALL, label = "Call", href = safeHref))
            }
        }

        if (CALL_ACTION_LABEL_RE.containsMatchIn(effLabel)) {
            for (m in LABELED_PHONE_RE.findAll(effValue)) {
                val rawPhone = m.groupValues[1].trim()
                val start = m.range.first
                val end = m.range.last + 1
                if (isClaimed(start, end)) continue
                if (Regex("^\\d{4}[-/]\\d{2}[-/]\\d{2}$").matches(rawPhone)) continue
                val digitCount = rawPhone.count { it.isDigit() }
                if (digitCount !in 7..15) continue
                val safeHref = parseSafeUrl("tel:${normalizePhoneForTel(rawPhone)}")
                if (safeHref != null) {
                    claimedSpans.add(start until end)
                    pushAction(LineAction(type = LineActionType.CALL, label = "Call", href = safeHref))
                }
            }
        } else {
            for (m in INTL_PHONE_RE.findAll(effValue)) {
                val rawPhone = m.groupValues[1].trim()
                val start = m.range.first
                val end = m.range.last + 1
                if (isClaimed(start, end)) continue
                val digitCount = rawPhone.count { it.isDigit() }
                if (digitCount !in 8..15) continue
                val safeHref = parseSafeUrl("tel:${normalizePhoneForTel(rawPhone)}")
                if (safeHref != null) {
                    claimedSpans.add(start until end)
                    pushAction(LineAction(type = LineActionType.CALL, label = "Call", href = safeHref))
                }
            }
        }

        // 9. Address / Location / Venue labels -> MAPS
        if (MAPS_LABEL_RE.matches(effLabel) && effValue.length >= 3) {
            if (actions.none { it.type == LineActionType.OPEN }) {
                val mapsHref = buildMapsUrl(effValue)
                if (mapsHref != null) {
                    pushAction(LineAction(type = LineActionType.MAPS, label = "Maps", href = mapsHref))
                }
            }
        }

        return actions
    }

    /**
     * Extract typed Quick-Copy fields from note HTML or plain text, preserving 0-based
     * line indices, mask state, TOTP specs, card formatting, and smart actions.
     */
    fun extractQuickCopyFields(htmlOrText: String): List<QuickCopyField> {
        if (htmlOrText.isBlank()) return emptyList()
        val blocks = HtmlCodec.parseHtmlToBlocks(htmlOrText)
        val rows = HtmlCodec.extractQuickCopyLines(blocks)
        return rows.mapIndexed { idx, row -> classifyQuickCopyRow(idx, row) }
    }

    private fun classifyQuickCopyRow(index: Int, row: QuickCopyLine): QuickCopyField {
        val label: String
        val value: String
        val display: String
        val masked: Boolean
        when (row) {
            is QuickCopyLine.KeyValue -> {
                label = row.label
                value = row.value
                display = row.valueDisplay
                masked = row.valueMasked || row.hasSecret
            }
            is QuickCopyLine.Plain -> {
                label = ""
                value = row.fullText
                display = row.displayText
                masked = row.hasSecret
            }
        }

        val cleanLabel = label.replace(Regex("^[-*•]\\s+"), "").trim()
        val isPrev = isPreviousPasswordLabel(cleanLabel)
        val actions = extractLineActions(row.fullText, label = cleanLabel, value = value)
        val totpSpec = actions.firstOrNull { it.type == LineActionType.TOTP }?.totpSpec
            ?: parseTotpLine(row.fullText)
        val card = if (totpSpec == null) detectCardCandidate(value, label = cleanLabel) else null

        val fieldType = when {
            totpSpec != null -> SmartFieldType.TOTP
            isPrev -> SmartFieldType.MASKED_SECRET
            cleanLabel.isNotEmpty() && API_KEY_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.API_KEY
            cleanLabel.isNotEmpty() && CVV_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.CVV
            card != null -> SmartFieldType.CARD_NUMBER
            cleanLabel.isNotEmpty() && EXPIRY_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.EXPIRY
            cleanLabel.isNotEmpty() && IBAN_ACCOUNT_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.IBAN_ACCOUNT
            cleanLabel.isNotEmpty() && LOGIN_URL_LABEL_RE.matches(cleanLabel) -> SmartFieldType.URL
            cleanLabel.isNotEmpty() && MAPS_LABEL_RE.matches(cleanLabel) -> SmartFieldType.ADDRESS
            cleanLabel.isNotEmpty() && UPI_LABEL_RE.matches(cleanLabel) -> SmartFieldType.UPI
            cleanLabel.isNotEmpty() && PHONE_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.PHONE
            cleanLabel.isNotEmpty() &&
                LOGIN_PASSWORD_LABEL_RE.matches(cleanLabel) &&
                !NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(cleanLabel) -> SmartFieldType.PASSWORD
            cleanLabel.isNotEmpty() &&
                LOGIN_USERNAME_LABEL_RE.matches(cleanLabel) &&
                !isHttpUrlValue(value) -> SmartFieldType.USERNAME
            actions.any { it.type == LineActionType.OPEN } && cleanLabel.isEmpty() -> SmartFieldType.URL
            actions.any { it.type == LineActionType.UPI } && cleanLabel.isEmpty() -> SmartFieldType.UPI
            actions.any { it.type == LineActionType.MAIL } && cleanLabel.isEmpty() -> SmartFieldType.EMAIL
            actions.any { it.type == LineActionType.CALL } && cleanLabel.isEmpty() -> SmartFieldType.PHONE
            masked -> SmartFieldType.MASKED_SECRET
            else -> SmartFieldType.OTHER
        }

        return QuickCopyField(
            lineIndex = index,
            fieldType = fieldType,
            label = cleanLabel,
            value = value,
            displayValue = display,
            isMasked = masked,
            isPreviousPassword = isPrev,
            actions = actions,
            totpSpec = totpSpec,
            card = card,
        )
    }

    /**
     * Detect a Copy-Password-and-Open-URL login combo from parsed Quick-Copy rows.
     */
    fun detectLoginCombo(rows: List<QuickCopyLine>): LoginCombo? {
        if (rows.isEmpty()) return null

        data class NormRow(val idx: Int, val label: String, val value: String, val isSecret: Boolean)

        val normRows = rows.mapIndexedNotNull { idx, r ->
            val l = if (r is QuickCopyLine.KeyValue) r.label.trim() else ""
            val v = if (r is QuickCopyLine.KeyValue) r.value.trim() else r.fullText.trim()
            val sec = if (r is QuickCopyLine.KeyValue) r.valueMasked || r.hasSecret else r.hasSecret
            if (v.isEmpty()) null else NormRow(idx, l, v, sec)
        }

        var urlRow: NormRow? = null
        var urlHref: String? = null
        for (row in normRows) {
            if (row.label.isNotEmpty() && LOGIN_URL_LABEL_RE.matches(row.label)) {
                val href = extractFirstHttpUrl(row.value)
                if (href != null) {
                    urlRow = row
                    urlHref = href
                    break
                }
            }
        }
        if (urlHref == null) {
            for (row in normRows) {
                val href = extractFirstHttpUrl(row.value)
                if (href != null) {
                    urlRow = row
                    urlHref = href
                    break
                }
            }
        }
        if (urlHref == null) return null

        fun isRowPrevPassword(row: NormRow): Boolean {
            if (row.label.isNotEmpty() && isPreviousPasswordLabel(row.label)) return true
            if (row.label.isEmpty() && row.value.isNotEmpty()) {
                val kv = splitKeyValueLine(row.value)
                if (kv != null && isPreviousPasswordLabel(kv.first)) return true
            }
            return false
        }

        var passRow: NormRow? = null
        for (row in normRows) {
            if (row === urlRow) continue
            if (PLACEHOLDER_BULLETS_RE.matches(row.value)) continue
            if (isRowPrevPassword(row)) continue
            if (row.label.isNotEmpty() &&
                LOGIN_PASSWORD_LABEL_RE.matches(row.label) &&
                !NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(row.label)
            ) {
                passRow = row
                break
            }
        }
        if (passRow == null) {
            for (row in normRows) {
                if (row === urlRow || !row.isSecret) continue
                if (PLACEHOLDER_BULLETS_RE.matches(row.value)) continue
                if (isRowPrevPassword(row)) continue
                if (row.label.isNotEmpty() && NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(row.label)) continue
                val totpProbe = if (row.label.isNotEmpty()) "${row.label}: ${row.value}" else row.value
                if (parseTotpLine(totpProbe) != null) continue
                passRow = row
                break
            }
        }
        if (passRow == null) return null

        var username = ""
        for (row in normRows) {
            if (row === urlRow || row === passRow) continue
            if (isRowPrevPassword(row)) continue
            if (row.label.isNotEmpty() && LOGIN_USERNAME_LABEL_RE.matches(row.label)) {
                username = row.value
                break
            }
        }

        return LoginCombo(url = urlHref, password = passRow.value, username = username)
    }

    fun detectLoginComboFromHtml(htmlOrText: String): LoginCombo? =
        detectLoginCombo(HtmlCodec.extractQuickCopyLines(HtmlCodec.parseHtmlToBlocks(htmlOrText)))

    /**
     * Build the 2-Step Mobile Login Relay sequence (`Username -> Password -> 2FA`) matching
     * `www/js/lib/noteTools.js#buildLoginRelaySequence`.
     */
    fun buildLoginRelaySequence(rows: List<QuickCopyLine>): LoginRelaySequence {
        if (rows.isEmpty()) return LoginRelaySequence(emptyList())

        data class RelayRow(
            val rowIndex: Int,
            val label: String,
            val value: String,
            val raw: String,
            val isSecret: Boolean,
            val totpSpec: TotpSpec?,
        )

        val relayRows = rows.mapIndexed { idx, r ->
            val label = if (r is QuickCopyLine.KeyValue) r.label.trim() else ""
            val value = if (r is QuickCopyLine.KeyValue) r.value.trim() else r.fullText.trim()
            val raw = r.fullText.trim()
            val isSecret = if (r is QuickCopyLine.KeyValue) r.valueMasked || r.hasSecret else r.hasSecret
            val totp = parseTotpLine(raw)
            RelayRow(idx, label, value, raw, isSecret, totp)
        }

        // 1. Primary Username / Email / Login / User ID row
        var usernameRow: RelayRow? = null
        for (row in relayRows) {
            if (row.totpSpec != null || row.isSecret) continue
            if (row.label.isEmpty() || row.value.isEmpty()) continue
            if (isPreviousPasswordLabel(row.label)) continue
            if (LOGIN_URL_LABEL_RE.matches(row.label)) continue
            if (isHttpUrlValue(row.value)) continue
            if (LOGIN_PASSWORD_LABEL_RE.matches(row.label) || NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(row.label)) {
                continue
            }
            if (LOGIN_USERNAME_LABEL_RE.matches(row.label)) {
                usernameRow = row
                break
            }
        }

        // 2. Active Password / Passcode / PIN row (explicit label first, then secret fallback)
        var passwordRow: RelayRow? = null
        for (row in relayRows) {
            if (row === usernameRow || row.totpSpec != null) continue
            if (row.value.isEmpty() || PLACEHOLDER_BULLETS_RE.matches(row.value)) continue
            if (row.label.isNotEmpty() && isPreviousPasswordLabel(row.label)) continue
            if (row.label.isNotEmpty() && NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(row.label)) continue
            if (row.label.isNotEmpty() && LOGIN_URL_LABEL_RE.matches(row.label)) continue
            if (isHttpUrlValue(row.value)) continue
            if (row.label.isNotEmpty() && LOGIN_PASSWORD_LABEL_RE.matches(row.label)) {
                passwordRow = row
                break
            }
        }
        if (passwordRow == null) {
            for (row in relayRows) {
                if (row === usernameRow || row.totpSpec != null) continue
                if (!row.isSecret) continue
                if (row.value.isEmpty() || PLACEHOLDER_BULLETS_RE.matches(row.value)) continue
                if (row.label.isNotEmpty() && isPreviousPasswordLabel(row.label)) continue
                if (row.label.isNotEmpty() && NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(row.label)) continue
                if (row.label.isNotEmpty() && LOGIN_URL_LABEL_RE.matches(row.label)) continue
                if (isHttpUrlValue(row.value)) continue
                passwordRow = row
                break
            }
        }

        // 3. Live 2FA / TOTP row
        val totpRow = relayRows.firstOrNull { it !== usernameRow && it !== passwordRow && it.totpSpec != null }

        val steps = ArrayList<LoginRelayStep>(3)
        if (usernameRow != null) {
            steps.add(
                LoginRelayStep(
                    role = RelayRole.USERNAME,
                    rowIndex = usernameRow.rowIndex,
                    label = usernameRow.label.ifEmpty { "Username" },
                    value = usernameRow.value,
                ),
            )
        }
        if (passwordRow != null) {
            steps.add(
                LoginRelayStep(
                    role = RelayRole.PASSWORD,
                    rowIndex = passwordRow.rowIndex,
                    label = passwordRow.label.ifEmpty { "Password" },
                    value = passwordRow.value,
                ),
            )
        }
        if (totpRow != null) {
            val spec = totpRow.totpSpec!!
            val totpLabel = totpRow.label.ifEmpty {
                listOf(spec.issuer, spec.label).filter { it.isNotEmpty() }.joinToString(" · ").ifEmpty { "2FA" }
            }
            steps.add(
                LoginRelayStep(
                    role = RelayRole.TOTP,
                    rowIndex = totpRow.rowIndex,
                    label = totpLabel,
                    value = totpRow.value,
                    totpSpec = spec,
                ),
            )
        }
        return LoginRelaySequence(steps)
    }

    fun buildLoginRelaySequenceFromHtml(htmlOrText: String): LoginRelaySequence =
        buildLoginRelaySequence(HtmlCodec.extractQuickCopyLines(HtmlCodec.parseHtmlToBlocks(htmlOrText)))

    fun buildLoginRelaySequenceFromFields(fields: List<QuickCopyField>): LoginRelaySequence {
        if (fields.isEmpty()) return LoginRelaySequence(emptyList())
        val rows = fields.map { f ->
            if (f.label.isNotEmpty()) {
                QuickCopyLine.KeyValue(
                    label = f.label,
                    value = f.value,
                    valueMasked = f.isMasked,
                    valueDisplay = f.displayValue,
                    fullText = "${f.label}: ${f.value}",
                    hasSecret = f.isMasked,
                )
            } else {
                QuickCopyLine.Plain(
                    fullText = f.value,
                    hasSecret = f.isMasked,
                    displayText = f.displayValue,
                )
            }
        }
        val seq = buildLoginRelaySequence(rows)
        val mapped = seq.steps.map { step ->
            val origLineIdx = fields.getOrNull(step.rowIndex)?.lineIndex ?: step.rowIndex
            step.copy(rowIndex = origLineIdx)
        }
        return LoginRelaySequence(mapped)
    }

    // ---- 7. Inline Masks, Tags, Wiki-Links & Backlinks (#3, #18, #19) -------

    /**
     * Extract all `||secret||` inline masked spans with character offsets.
     */
    fun extractMaskedSpans(text: String?): List<MaskedSpan> {
        if (text.isNullOrEmpty() || !text.contains("||")) return emptyList()
        return PIPE_MASK_RE.findAll(text).map { m ->
            MaskedSpan(
                start = m.range.first,
                end = m.range.last + 1,
                raw = m.value,
                secret = m.groupValues[1],
            )
        }.toList()
    }

    /**
     * Replace `||secret||` spans with a safe visual mask placeholder for shoulder-surfing protection.
     */
    fun maskInlineSecrets(text: String, replacement: String = MASK_PLACEHOLDER): String {
        if (!text.contains("||")) return text
        return PIPE_MASK_RE.replace(text) { replacement }
    }

    /**
     * Extract unique inline `#tags` from note text/HTML (excluding URL fragments, hex colors,
     * pure numeric `#123` grid tags, and Markdown headings). Deduplicated case-insensitively.
     */
    fun extractInlineTags(htmlOrText: String?): List<String> {
        if (htmlOrText.isNullOrBlank()) return emptyList()
        val lines = LineDiff.htmlToDiffLines(htmlOrText)
        val seen = HashSet<String>()
        val out = ArrayList<String>()

        for (line in lines) {
            if (line.isBlank()) continue
            // Skip Markdown heading prefixes (# Heading)
            val scanLine = MARKDOWN_HEADING_RE.replace(line.trim()) { it.groupValues[2] }
            // Strip URLs so #fragments inside URLs aren't treated as tags
            val noUrls = HTTP_URL_RE.replace(scanLine, " ")
            for (m in INLINE_TAG_RE.findAll(noUrls)) {
                val rawTag = m.groupValues[1]
                if (HEX_COLOR_RE.matches(rawTag)) continue
                val key = rawTag.lowercase()
                if (seen.add(key)) {
                    out.add(rawTag)
                }
            }
        }
        return out
    }

    /**
     * Extract unique `[[Note Name]]` targets (1–120 chars, no nested brackets/newlines)
     * in order of first appearance (deduplicated case-insensitively).
     */
    fun extractWikiLinks(text: String?): List<String> {
        if (text.isNullOrEmpty()) return emptyList()
        val out = ArrayList<String>()
        val seen = HashSet<String>()
        for (m in WIKI_LINK_RE.findAll(text)) {
            val target = m.groupValues[1].trim()
            if (target.isEmpty()) continue
            val key = target.lowercase()
            if (seen.add(key)) out.add(target)
        }
        return out
    }

    /**
     * Resolve a `[[linkName]]` target against vault entries (exact trimmed match first,
     * then case-insensitive fallback).
     */
    fun resolveWikiTarget(linkName: String?, entries: List<NoteTitleRef>): NoteTitleRef? {
        if (linkName.isNullOrBlank() || entries.isEmpty()) return null
        val trimmed = linkName.trim()
        entries.firstOrNull { it.name.trim() == trimmed }?.let { return it }
        val lower = trimmed.lowercase()
        return entries.firstOrNull { it.name.trim().lowercase() == lower }
    }

    /**
     * Return autocomplete suggestions for `[[prefix` ranked by prefix match before substring match.
     */
    fun suggestWikiTargets(
        prefix: String?,
        entries: List<NoteTitleRef>,
        limit: Int = 10,
    ): List<NoteTitleRef> {
        if (entries.isEmpty() || limit <= 0) return emptyList()
        val query = prefix?.trim()?.lowercase().orEmpty()
        if (query.isEmpty()) {
            return entries.sortedBy { it.name.lowercase() }.take(limit)
        }
        val prefixMatches = ArrayList<NoteTitleRef>()
        val wordBoundaryMatches = ArrayList<NoteTitleRef>()
        val containsMatches = ArrayList<NoteTitleRef>()
        val wordBoundaryRe = Regex("(?:^|[\\s\\-_./(])${Regex.escape(query)}")
        for (entry in entries) {
            val lower = entry.name.trim().lowercase()
            when {
                lower.startsWith(query) -> prefixMatches.add(entry)
                wordBoundaryRe.containsMatchIn(lower) -> wordBoundaryMatches.add(entry)
                lower.contains(query) -> containsMatches.add(entry)
            }
        }
        prefixMatches.sortBy { it.name.lowercase() }
        wordBoundaryMatches.sortBy { it.name.lowercase() }
        containsMatches.sortBy { it.name.lowercase() }
        return (prefixMatches + wordBoundaryMatches + containsMatches).take(limit)
    }

    /**
     * Find entries that contain a `[[targetName]]` wiki-link (case-insensitive, excluding self-links).
     */
    fun findBacklinks(targetName: String?, entries: List<NoteBodyRef>): List<NoteTitleRef> {
        if (targetName.isNullOrBlank() || entries.isEmpty()) return emptyList()
        val needle = targetName.trim().lowercase()
        val out = ArrayList<NoteTitleRef>()
        for (entry in entries) {
            if (entry.name.trim().lowercase() == needle) continue
            if (entry.text.isEmpty()) continue
            val links = extractWikiLinks(entry.text)
            if (links.any { it.lowercase() == needle }) {
                out.add(NoteTitleRef(id = entry.id, name = entry.name))
            }
        }
        return out
    }

    /**
     * Replace `[[oldName]]` references with `[[newName]]` (case-insensitive on `oldName`)
     * without corrupting surrounding text or `$` replacement characters.
     */
    fun replaceWikiLinksInText(text: String, oldName: String, newName: String): String {
        val cleanOld = oldName.trim().lowercase()
        val cleanNew = newName.trim()
        if (cleanOld.isEmpty() || cleanNew.isEmpty()) return text
        if (cleanNew.length > 120 || Regex("[\\[\\]\\r\\n]").containsMatchIn(cleanNew)) return text

        return WIKI_LINK_RE.replace(text) { m ->
            if (m.groupValues[1].trim().lowercase() == cleanOld) {
                "[[$cleanNew]]"
            } else {
                m.value
            }
        }
    }

    // ---- 8. Lossless Read-Only Text Tokenizer -------------------------------

    private data class CandidateToken(
        val start: Int,
        val end: Int,
        val priority: Int,
        val token: ReadOnlyToken?,
    )

    /**
     * Split a plain text string into ordered, non-overlapping, lossless segments.
     * Invariant: `tokenizeReadOnlyText(text).joinToString("") { it.raw } == text`.
     * Unsafe schemes (`javascript:`, `data:`, `blob:`, `vbscript:`, `file:`) remain plain `TEXT`.
     */
    fun tokenizeReadOnlyText(
        text: String,
        includeMaskedSecrets: Boolean = false,
        includeInlineTags: Boolean = false,
    ): List<ReadOnlyToken> {
        if (text.isEmpty()) return emptyList()
        val candidates = ArrayList<CandidateToken>()

        // Priority 0: Unsafe scheme blockers
        for (m in UNSAFE_SCHEME_SPAN_RE.findAll(text)) {
            candidates.add(CandidateToken(m.range.first, m.range.last + 1, 0, null))
        }

        // Optional Priority 0b: ||masked secret|| spans (never split secrets into URLs/tags)
        if (includeMaskedSecrets && text.contains("||")) {
            for (m in PIPE_MASK_RE.findAll(text)) {
                candidates.add(
                    CandidateToken(
                        start = m.range.first,
                        end = m.range.last + 1,
                        priority = 0,
                        token = ReadOnlyToken(
                            type = ReadOnlyTokenType.MASKED_SECRET,
                            raw = m.value,
                            secretValue = m.groupValues[1],
                        ),
                    ),
                )
            }
        }

        // Priority 1: [[Wiki Links]]
        for (m in WIKI_LINK_RE.findAll(text)) {
            val target = m.groupValues[1].trim()
            if (target.isEmpty()) continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.last + 1,
                    priority = 1,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.WIKI, raw = m.value, target = target),
                ),
            )
        }

        // Priority 2: otpauth://totp/... URIs
        for (m in OTPAUTH_INLINE_RE.findAll(text)) {
            val rawUri = trimTrailingPunctuation(m.value, preserveEquals = true)
            val spec = parseOtpAuthUri(rawUri) ?: continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + rawUri.length,
                    priority = 2,
                    token = ReadOnlyToken(
                        type = ReadOnlyTokenType.TOTP,
                        raw = rawUri,
                        totp = spec.copy(raw = rawUri),
                    ),
                ),
            )
        }

        // Priority 3: upi://... URIs
        for (m in UPI_URI_RE.findAll(text)) {
            val rawUri = trimTrailingPunctuation(m.value)
            val href = parseSafeUrl(rawUri)
            if (href == null || !href.startsWith("upi:")) continue
            val vpa = extractQueryParam(href, "pa").orEmpty()
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + rawUri.length,
                    priority = 3,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.UPI, raw = rawUri, href = href, vpa = vpa),
                ),
            )
        }

        // Priority 4: https:// and http:// URLs
        for (m in HTTP_URL_RE.findAll(text)) {
            val rawUrl = trimTrailingPunctuation(m.value)
            val href = parseSafeUrl(rawUrl)
            if (href == null || (!href.startsWith("https://") && !href.startsWith("http://"))) continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + rawUrl.length,
                    priority = 4,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.URL, raw = rawUrl, href = href),
                ),
            )
        }

        // Priority 5: explicit mailto: URIs
        for (m in MAILTO_URI_RE.findAll(text)) {
            val rawMailto = trimTrailingPunctuation(m.value)
            val href = parseSafeUrl(rawMailto)
            if (href == null || !href.startsWith("mailto:")) continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + rawMailto.length,
                    priority = 5,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.MAILTO, raw = rawMailto, href = href),
                ),
            )
        }

        // Priority 6: bare email addresses
        for (m in EMAIL_RE.findAll(text)) {
            val rawEmail = m.groupValues[1]
            val href = parseSafeUrl("mailto:$rawEmail") ?: continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + rawEmail.length,
                    priority = 6,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.MAILTO, raw = rawEmail, href = href),
                ),
            )
        }

        // Priority 7: bare UPI VPAs
        for (m in UPI_INLINE_RE.findAll(text)) {
            val vpa = m.groupValues[1]
            val handle = vpa.substringAfter('@').lowercase()
            if (handle in UPI_EXCLUDED_IMPLICIT_HANDLES) continue
            val href = buildUpiUri(vpa) ?: continue
            candidates.add(
                CandidateToken(
                    start = m.range.first,
                    end = m.range.first + vpa.length,
                    priority = 7,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.UPI, raw = vpa, href = href, vpa = vpa),
                ),
            )
        }

        // Priority 8: labeled Base32 TOTP secrets on lines
        for (m in TOTP_MULTILINE_RE.findAll(text)) {
            val lineBreak = m.groupValues[1]
            val labelPart = m.groupValues[2]
            val valuePart = m.groupValues[3]
            if (Regex("otpauth://", RegexOption.IGNORE_CASE).containsMatchIn(valuePart)) continue
            val fullLine = "$labelPart$valuePart".trim()
            val spec = parseTotpLine(fullLine) ?: continue
            val trimmedVal = valuePart.trimEnd()
            val start = m.range.first + lineBreak.length + labelPart.length
            val end = start + trimmedVal.length
            candidates.add(
                CandidateToken(
                    start = start,
                    end = end,
                    priority = 8,
                    token = ReadOnlyToken(type = ReadOnlyTokenType.TOTP, raw = trimmedVal, totp = spec),
                ),
            )
        }

        // Optional Priority 9: inline #tags
        if (includeInlineTags && text.contains('#')) {
            for (m in INLINE_TAG_RE.findAll(text)) {
                val rawTag = m.groupValues[1]
                if (HEX_COLOR_RE.matches(rawTag)) continue
                candidates.add(
                    CandidateToken(
                        start = m.range.first,
                        end = m.range.last + 1,
                        priority = 9,
                        token = ReadOnlyToken(type = ReadOnlyTokenType.TAG, raw = m.value, tag = rawTag),
                    ),
                )
            }
        }

        candidates.sortWith(
            compareBy<CandidateToken> { it.priority }
                .thenBy { it.start }
                .thenByDescending { it.end - it.start },
        )

        val accepted = ArrayList<CandidateToken>()
        for (c in candidates) {
            if (accepted.none { c.start < it.end && c.end > it.start }) {
                accepted.add(c)
            }
        }

        val emitted = accepted.filter { it.token != null }.sortedBy { it.start }
        val out = ArrayList<ReadOnlyToken>()
        var cursor = 0
        for (item in emitted) {
            if (item.start > cursor) {
                out.add(ReadOnlyToken(type = ReadOnlyTokenType.TEXT, raw = text.substring(cursor, item.start)))
            }
            out.add(item.token!!)
            cursor = item.end
        }
        if (cursor < text.length) {
            out.add(ReadOnlyToken(type = ReadOnlyTokenType.TEXT, raw = text.substring(cursor)))
        }
        return out
    }

    // ---- 9. Jump-to-Section TOC Extraction (#25) ----------------------------

    private sealed interface TocNode {
        val sourceOffset: Int

        data class Text(val text: String, override val sourceOffset: Int) : TocNode
        data class Element(
            val tag: String,
            val classes: List<String>,
            override val sourceOffset: Int,
            val children: MutableList<TocNode> = ArrayList(),
        ) : TocNode
    }

    /**
     * Extract ordered outline headings from note HTML or plain text matching
     * `www/js/lib/noteTools.js#extractNoteHeadingsFromHtml`, enriched with `lineIndex` and `charOffset`.
     * Detects `<h1>`–`<h4>`, standalone bold lines (`<p>`/`<div>` with sole `<b>`/`<strong>`),
     * Markdown headings (`#`–`####`), and divider headings (`=== Section ===` / `--- Section ---`).
     */
    fun extractNoteHeadings(htmlOrText: String?): List<NoteHeading> {
        if (htmlOrText.isNullOrBlank()) return emptyList()
        val ast = parseHtmlToTocAst(htmlOrText)
        val rawHeadings = extractHeadingsFromAst(ast)
        if (rawHeadings.isEmpty()) return emptyList()

        // Map each heading cleanly to its line index inside extracted plain lines.
        val plainLines = LineDiff.htmlToDiffLines(htmlOrText)
        var searchLineFrom = 0
        val lineCharStarts = IntArray(plainLines.size)
        var runningOffset = 0
        for (i in plainLines.indices) {
            lineCharStarts[i] = runningOffset
            runningOffset += plainLines[i].length + 1
        }

        return rawHeadings.map { h ->
            val needle = h.label.lowercase()
            var matchedLine = -1
            for (idx in searchLineFrom until plainLines.size) {
                if (plainLines[idx].lowercase().contains(needle)) {
                    matchedLine = idx
                    searchLineFrom = idx + 1
                    break
                }
            }
            if (matchedLine < 0) {
                for (idx in plainLines.indices) {
                    if (plainLines[idx].lowercase().contains(needle)) {
                        matchedLine = idx
                        break
                    }
                }
            }
            val finalLine = if (matchedLine >= 0) matchedLine else 0
            val finalOffset = if (matchedLine >= 0 && matchedLine < lineCharStarts.size) {
                lineCharStarts[matchedLine]
            } else {
                h.charOffset
            }
            h.copy(lineIndex = finalLine, charOffset = finalOffset)
        }
    }

    private fun parseHtmlToTocAst(html: String): TocNode.Element {
        val root = TocNode.Element("root", emptyList(), 0)
        val stack = ArrayDeque<TocNode.Element>()
        stack.addLast(root)
        val len = html.length
        var i = 0

        while (i < len) {
            val lt = html.indexOf('<', i)
            if (lt == -1) {
                val txt = LineDiff.decodeHtmlEntities(html.substring(i))
                if (txt.isNotEmpty()) stack.last().children.add(TocNode.Text(txt, i))
                break
            }
            if (lt > i) {
                val txt = LineDiff.decodeHtmlEntities(html.substring(i, lt))
                if (txt.isNotEmpty()) stack.last().children.add(TocNode.Text(txt, i))
            }
            if (html.startsWith("<!--", lt)) {
                val close = html.indexOf("-->", lt + 4)
                i = if (close == -1) len else close + 3
                continue
            }
            if (lt + 1 < len && (html[lt + 1] == '!' || html[lt + 1] == '?')) {
                val end = findHtmlTagEnd(html, lt + 2)
                i = if (end == -1) len else end + 1
                continue
            }
            if (lt + 1 < len && html[lt + 1] == '/') {
                val end = findHtmlTagEnd(html, lt + 2)
                if (end == -1) {
                    val txt = LineDiff.decodeHtmlEntities(html.substring(lt))
                    if (txt.isNotEmpty()) stack.last().children.add(TocNode.Text(txt, lt))
                    break
                }
                val closeName = html.substring(lt + 2, end).trim().split(Regex("\\s+"))[0].lowercase()
                if (closeName.isNotEmpty()) {
                    for (k in stack.size - 1 downTo 1) {
                        if (stack[k].tag == closeName) {
                            while (stack.size > k) stack.removeLast()
                            break
                        }
                    }
                }
                i = end + 1
                continue
            }

            val nameMatch = Regex("^<([A-Za-z][A-Za-z0-9:-]*)").find(html.substring(lt))
            if (nameMatch == null) {
                stack.last().children.add(TocNode.Text("<", lt))
                i = lt + 1
                continue
            }
            val tag = nameMatch.groupValues[1].lowercase()
            val tagEnd = findHtmlTagEnd(html, lt + nameMatch.value.length)
            if (tagEnd == -1) {
                val txt = LineDiff.decodeHtmlEntities(html.substring(lt))
                if (txt.isNotEmpty()) stack.last().children.add(TocNode.Text(txt, lt))
                break
            }
            val attrStr = html.substring(lt + nameMatch.value.length, tagEnd)
            val selfClosing = Regex("/\\s*$").containsMatchIn(attrStr) || tag in ROTATE_VOID_TAGS

            if (tag in TOC_DROP_SUBTREE_TAGS) {
                if (selfClosing) {
                    i = tagEnd + 1
                    continue
                }
                val closeRe = Regex("</${Regex.escape(tag)}\\s*>", RegexOption.IGNORE_CASE)
                val cm = closeRe.find(html, tagEnd + 1)
                i = if (cm != null) cm.range.last + 1 else len
                continue
            }

            if (tag in TOC_BLOCK_TAGS && stack.size > 1 && stack.last().tag in TOC_AUTO_CLOSE_ON_BLOCK) {
                stack.removeLast()
            }

            val node = TocNode.Element(tag = tag, classes = parseClassList(attrStr), sourceOffset = lt)
            stack.last().children.add(node)
            if (!selfClosing) {
                stack.addLast(node)
            }
            i = tagEnd + 1
        }
        return root
    }

    private fun extractHeadingsFromAst(root: TocNode.Element): List<NoteHeading> {
        val results = ArrayList<NoteHeading>()

        fun pushHeading(label: String, level: Int, offset: Int) {
            val safeLabel = capHeadingLabel(label)
            if (safeLabel.isEmpty()) return
            val index = results.size
            results.add(
                NoteHeading(
                    id = makeHeadingId(safeLabel, index),
                    label = safeLabel,
                    level = level,
                    index = index,
                    lineIndex = 0,
                    charOffset = offset,
                ),
            )
        }

        fun isIgnoredElement(el: TocNode.Element): Boolean =
            el.tag in TOC_DROP_SUBTREE_TAGS ||
                "embed-del" in el.classes ||
                "secret-copy-btn" in el.classes ||
                "voice-memo-caption" in el.classes

        fun subtreeHasSecretMask(el: TocNode.Element): Boolean {
            if ("secret-mask" in el.classes) return true
            return el.children.any { it is TocNode.Element && subtreeHasSecretMask(it) }
        }

        fun subtreeHasBlockChild(el: TocNode.Element): Boolean =
            el.children.any { it is TocNode.Element && (it.tag in TOC_BLOCK_TAGS || subtreeHasBlockChild(it)) }

        fun extractLinesFromNodes(nodes: List<TocNode>, skipSecretMask: Boolean): List<String> {
            val lines = ArrayList<String>()
            val cur = StringBuilder()
            fun flush() {
                lines.add(cur.toString())
                cur.setLength(0)
            }
            fun walkInline(node: TocNode) {
                when (node) {
                    is TocNode.Text -> {
                        val parts = node.text.split(Regex("\\r?\\n"))
                        for (p in parts.indices) {
                            if (p > 0) flush()
                            cur.append(parts[p])
                        }
                    }
                    is TocNode.Element -> {
                        if (isIgnoredElement(node)) return
                        if (skipSecretMask && "secret-mask" in node.classes) return
                        if (node.tag == "br") {
                            flush()
                            return
                        }
                        for (child in node.children) walkInline(child)
                    }
                }
            }
            for (n in nodes) walkInline(n)
            flush()
            return lines
        }

        fun findSoleBoldChild(block: TocNode.Element): TocNode.Element? {
            var boldEl: TocNode.Element? = null
            val children = block.children
            for (i in children.indices) {
                val child = children[i]
                when (child) {
                    is TocNode.Text -> if (cleanHeadingText(child.text).isNotEmpty()) return null
                    is TocNode.Element -> {
                        if (isIgnoredElement(child)) continue
                        if (child.tag == "br") {
                            val hasMore = children.drop(i + 1).any { next ->
                                when (next) {
                                    is TocNode.Text -> cleanHeadingText(next.text).isNotEmpty()
                                    is TocNode.Element -> !isIgnoredElement(next) && next.tag != "br"
                                }
                            }
                            if (hasMore) return null
                            continue
                        }
                        if (child.tag in TOC_BOLD_TAGS) {
                            if (boldEl != null) return null
                            boldEl = child
                            continue
                        }
                        return null
                    }
                }
            }
            return boldEl
        }

        fun scanInlineRun(inlineNodes: List<TocNode>) {
            if (inlineNodes.isEmpty()) return
            val baseOffset = inlineNodes.first().sourceOffset
            val lines = extractLinesFromNodes(inlineNodes, skipSecretMask = true)
            for (line in lines) {
                val parsed = parsePlainLineHeading(line)
                if (parsed != null) {
                    pushHeading(parsed.first, parsed.second, baseOffset)
                }
            }
        }

        fun walkBlock(container: TocNode.Element) {
            val inlineRun = ArrayList<TocNode>()
            fun flushInlineRun() {
                if (inlineRun.isNotEmpty()) {
                    scanInlineRun(inlineRun)
                    inlineRun.clear()
                }
            }
            for (child in container.children) {
                if (child is TocNode.Text) {
                    inlineRun.add(child)
                    continue
                }
                val el = child as TocNode.Element
                if (isIgnoredElement(el)) continue
                if ("secret-mask" in el.classes) {
                    if (el.tag in TOC_BLOCK_TAGS) flushInlineRun()
                    continue
                }
                if (el.tag !in TOC_BLOCK_TAGS) {
                    inlineRun.add(el)
                    continue
                }

                flushInlineRun()

                // Rule 1: <h1>–<h4>
                if (el.tag in TOC_HEADING_TAGS) {
                    val lines = extractLinesFromNodes(listOf(el), skipSecretMask = true)
                    val label = capHeadingLabel(lines.joinToString(" "))
                    if (label.isNotEmpty()) {
                        pushHeading(label, el.tag[1].digitToInt(), el.sourceOffset)
                    }
                    continue
                }

                // Rule 2: Standalone bold line in <p> or <div>
                if (el.tag in TOC_BOLD_CONTAINER_TAGS && !subtreeHasBlockChild(el)) {
                    val soleBold = findSoleBoldChild(el)
                    if (soleBold != null) {
                        val boldLines = extractLinesFromNodes(listOf(soleBold), skipSecretMask = false)
                            .map { cleanHeadingText(it) }
                            .filter { it.isNotEmpty() }
                        if (boldLines.size == 1) {
                            val rawBold = boldLines[0]
                            val hasSecret = subtreeHasSecretMask(soleBold) || rawBold.contains("||")
                            val isPwLine = BOLD_DISQUALIFY_PASSWORD_RE.containsMatchIn(rawBold)
                            if (!hasSecret && !isPwLine) {
                                val mdOrDiv = parsePlainLineHeading(rawBold)
                                if (mdOrDiv != null) {
                                    pushHeading(mdOrDiv.first, mdOrDiv.second, el.sourceOffset)
                                    continue
                                }
                                if (rawBold.length in MIN_BOLD_HEADING_LEN..MAX_HEADING_LABEL_LEN) {
                                    pushHeading(rawBold, 2, el.sourceOffset)
                                    continue
                                }
                            }
                            continue
                        }
                    }
                }

                walkBlock(el)
            }
            flushInlineRun()
        }

        walkBlock(root)
        return results
    }

    private fun parsePlainLineHeading(rawLine: String): Pair<String, Int>? {
        val line = cleanHeadingText(rawLine)
        if (line.isEmpty()) return null

        val md = MARKDOWN_HEADING_RE.matchEntire(line)
        if (md != null) {
            val label = capHeadingLabel(md.groupValues[2])
            return if (label.isNotEmpty()) label to md.groupValues[1].length else null
        }

        val eq = EQUALS_DIVIDER_RE.matchEntire(line)
        if (eq != null) {
            val rawInner = eq.groupValues[1].ifEmpty { eq.groupValues[2] }
            val label = capHeadingLabel(rawInner)
            return if (label.isNotEmpty() && HAS_ALNUM_RE.containsMatchIn(label)) label to 2 else null
        }

        val dash = DASH_DIVIDER_RE.matchEntire(line)
        if (dash != null) {
            val rawInner = dash.groupValues[1].ifEmpty { dash.groupValues[2] }
            val label = capHeadingLabel(rawInner)
            return if (label.isNotEmpty() && HAS_ALNUM_RE.containsMatchIn(label)) label to 3 else null
        }
        return null
    }

    private fun cleanHeadingText(raw: String): String =
        CONTROL_CHAR_RE.replace(raw, " ")
            .replace('\u00A0', ' ')
            .replace(Regex("\\s+"), " ")
            .trim()

    private fun capHeadingLabel(text: String): String {
        val cleaned = cleanHeadingText(text)
        if (cleaned.isEmpty()) return ""
        return if (cleaned.length <= MAX_HEADING_LABEL_LEN) cleaned else cleaned.substring(0, MAX_HEADING_LABEL_LEN).trim()
    }

    private fun makeHeadingId(label: String, index: Int): String {
        val slug = label.lowercase()
            .replace(Regex("[^a-z0-9]+"), "-")
            .trim('-')
            .take(32)
        return if (slug.isNotEmpty()) "heading-$index-$slug" else "heading-$index"
    }

    private fun parseClassList(attrText: String): List<String> {
        if (attrText.isEmpty()) return emptyList()
        val m = Regex("\\bclass\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+))", RegexOption.IGNORE_CASE)
            .find(attrText) ?: return emptyList()
        val raw = when {
            m.groups[1] != null -> m.groups[1]!!.value
            m.groups[2] != null -> m.groups[2]!!.value
            m.groups[3] != null -> m.groups[3]!!.value
            else -> ""
        }
        return raw.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
    }

    // ---- 10. Duplicate Naming & Smart Split Note (#26) ----------------------

    /**
     * Build a clean, collision-free copy name (`"Bank Entry (copy)"`, `"Bank Entry (copy 2)"`, ...)
     * stripping trailing `(copy)` / `(copy N)` suffixes first so copies never nest.
     */
    fun buildDuplicateNoteName(
        baseName: String?,
        existingNames: Iterable<String> = emptyList(),
    ): String {
        var stem = baseName?.trim().orEmpty().ifEmpty { "Untitled" }
        while (TRAILING_COPY_SUFFIX_RE.containsMatchIn(stem)) {
            val stripped = TRAILING_COPY_SUFFIX_RE.replace(stem, "").trim()
            if (stripped.isEmpty()) break
            stem = stripped
        }

        val existingLower = HashSet<String>()
        for (name in existingNames) {
            val norm = name.trim().lowercase()
            if (norm.isNotEmpty()) existingLower.add(norm)
        }

        var candidate = "$stem (copy)"
        if (candidate.lowercase() !in existingLower) return candidate

        var n = 2
        while (true) {
            candidate = "$stem (copy $n)"
            if (candidate.lowercase() !in existingLower) return candidate
            n++
        }
    }

    /**
     * Split a selected character range from a free-flowing note buffer into a new
     * canonical HTML note plus the trimmed source HTML note, preserving inline formatting.
     * Returns `null` if the selection is collapsed, out of bounds, or whitespace-only.
     */
    fun splitNoteSelection(
        sourceText: String,
        selectionStart: Int,
        selectionEnd: Int,
        sourceTitle: String = "",
        existingNames: Iterable<String> = emptyList(),
        embeds: List<EmbeddedMediaItem> = emptyList(),
    ): SplitNoteResult? {
        if (sourceText.isEmpty()) return null
        val a = selectionStart.coerceIn(0, sourceText.length)
        val b = selectionEnd.coerceIn(0, sourceText.length)
        val start = minOf(a, b)
        val end = maxOf(a, b)
        if (start >= end) return null

        val rawSelected = sourceText.substring(start, end)
        if (rawSelected.isBlank()) return null

        val extractedDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(rawSelected.trim())
        val extractedHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(extractedDoc))
        val extractedPlain = HtmlCodec.extractPlainText(extractedHtml)
        if (extractedPlain.isBlank()) return null

        val before = sourceText.substring(0, start)
        val after = sourceText.substring(end)
        val remainingRaw = joinSplitSeam(before, after)
        val sourceDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(remainingRaw, embeds)
        val sourceHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(sourceDoc))

        val suggested = deriveSplitTitle(extractedPlain, sourceTitle, existingNames)
        return SplitNoteResult(
            sourceHtml = sourceHtml,
            extractedHtml = extractedHtml,
            extractedPlainText = extractedPlain,
            suggestedTitle = suggested,
        )
    }

    /**
     * Split a selected character range from a WYSIWYG [RichTextSpanDocument] into a new
     * canonical HTML note plus the trimmed source HTML note, preserving full rich formatting
     * (bold, italic, underline, monospace, `.secret-mask`, headings, links, bullets, checklists,
     * dividers, and source media embeds).
     * Returns `null` if the selection is collapsed, out of bounds, or whitespace-only.
     */
    fun splitRichDocumentSelection(
        doc: RichTextSpanDocument,
        start: Int,
        end: Int,
        sourceTitle: String = "",
        existingNames: Collection<String> = emptyList(),
    ): SplitNoteResult? {
        val (extractedDoc, remainingDoc) = RichTextSpanCodec.splitSelection(doc, start, end)
            ?: return null
        val extractedHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(extractedDoc))
        val extractedPlain = HtmlCodec.extractPlainText(extractedHtml)
        if (extractedPlain.isBlank()) return null

        val sourceHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(remainingDoc))
        val suggested = deriveSplitTitle(extractedPlain, sourceTitle, existingNames)
        return SplitNoteResult(
            sourceHtml = sourceHtml,
            extractedHtml = extractedHtml,
            extractedPlainText = extractedPlain,
            suggestedTitle = suggested,
        )
    }

    /**
     * Split a TOC section (from heading at [headingIndex] up to the next heading of equal or
     * higher level, or end of note) cleanly into a new HTML note and trimmed source HTML.
     */
    fun splitNoteBySection(
        sourceHtml: String,
        headingIndex: Int,
        sourceTitle: String = "",
        existingNames: Iterable<String> = emptyList(),
    ): SplitNoteResult? {
        if (sourceHtml.isBlank() || headingIndex < 0) return null
        val doc = HtmlCodec.parseHtml(sourceHtml)
        val draft = FreeFlowingTextCodec.documentToFreeFlowingText(doc)
        val headings = extractNoteHeadings(sourceHtml)
        if (headingIndex >= headings.size) return null

        val targetHeading = headings[headingIndex]
        val lines = draft.text.split('\n')
        if (lines.isEmpty()) return null

        val startLine = findHeadingLineInDraft(lines, targetHeading)
        if (startLine < 0) return null

        var endLineExclusive = lines.size
        for (nextIdx in headingIndex + 1 until headings.size) {
            if (headings[nextIdx].level <= targetHeading.level) {
                val foundNext = findHeadingLineInDraft(lines, headings[nextIdx], fromLine = startLine + 1)
                if (foundNext > startLine) {
                    endLineExclusive = foundNext
                    break
                }
            }
        }

        val sectionLines = lines.subList(startLine, endLineExclusive)
        val sectionText = sectionLines.joinToString("\n").trim()
        if (sectionText.isBlank()) return null

        val remainingLines = ArrayList<String>(lines.size - sectionLines.size)
        remainingLines.addAll(lines.subList(0, startLine))
        if (endLineExclusive < lines.size) {
            remainingLines.addAll(lines.subList(endLineExclusive, lines.size))
        }
        val remainingText = remainingLines.joinToString("\n")
            .replace(Regex("\\n{3,}"), "\n\n")
            .trim()

        val extractedDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(sectionText)
        val extractedHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(extractedDoc))
        val extractedPlain = HtmlCodec.extractPlainText(extractedHtml)
        val sourceDoc = FreeFlowingTextCodec.freeFlowingTextToDocument(remainingText, draft.embeds)
        val updatedSourceHtml = HtmlCodec.sanitizeHtml(HtmlCodec.toCanonicalHtml(sourceDoc))

        val baseCandidate = targetHeading.label.takeIf { it.isNotBlank() }
            ?: deriveSplitTitle(extractedPlain, sourceTitle, existingNames)
        val finalTitle = ensureUniqueTitle(baseCandidate, existingNames)

        return SplitNoteResult(
            sourceHtml = updatedSourceHtml,
            extractedHtml = extractedHtml,
            extractedPlainText = extractedPlain,
            suggestedTitle = finalTitle,
        )
    }

    private fun findHeadingLineInDraft(lines: List<String>, heading: NoteHeading, fromLine: Int = 0): Int {
        val needle = heading.label.lowercase()
        val hintIdx = heading.lineIndex.coerceIn(0, lines.lastIndex)
        if (hintIdx >= fromLine && stripInlineMarkers(lines[hintIdx]).lowercase().contains(needle)) {
            return hintIdx
        }
        for (i in fromLine until lines.size) {
            if (stripInlineMarkers(lines[i]).lowercase().contains(needle)) return i
        }
        return -1
    }

    private fun stripInlineMarkers(line: String): String =
        line.replace(Regex("^#{1,6}\\s+"), "")
            .replace("**", "")
            .replace("__", "")
            .replace("*", "")
            .replace("`", "")
            .trim()

    private fun joinSplitSeam(before: String, after: String): String {
        if (before.isEmpty()) return after.trimStart('\r', '\n')
        if (after.isEmpty()) return before.trimEnd('\r', '\n')
        val joined = if (before.endsWith('\n') && after.startsWith('\n')) {
            before + after.dropWhile { it == '\n' }
        } else {
            before + after
        }
        return joined.replace(Regex("\\n{3,}"), "\n\n")
    }

    private fun deriveSplitTitle(
        extractedPlain: String,
        sourceTitle: String,
        existingNames: Iterable<String>,
    ): String {
        val firstLine = extractedPlain.lineSequence()
            .map { cleanHeadingText(it) }
            .firstOrNull { it.isNotEmpty() }
            ?.replace(Regex("^#{1,6}\\s+"), "")
            ?.trim()
            .orEmpty()
        val candidate = if (firstLine.length in 2..60) {
            firstLine
        } else if (firstLine.length > 60) {
            firstLine.substring(0, 60).trim()
        } else {
            return buildDuplicateNoteName(sourceTitle.ifBlank { "Split Note" }, existingNames)
        }
        return ensureUniqueTitle(candidate, existingNames)
    }

    private fun ensureUniqueTitle(candidate: String, existingNames: Iterable<String>): String {
        val existingLower = existingNames.map { it.trim().lowercase() }.toSet()
        if (candidate.trim().lowercase() !in existingLower) return candidate.trim()
        return buildDuplicateNoteName(candidate, existingNames)
    }

    // ---- 11. Password Character Grid #123 (#29) -----------------------------

    /**
     * Split [secret] by Unicode code points (handling emoji and surrogate pairs cleanly)
     * into 1-based indexed cells with character class and accessibility label metadata.
     */
    fun buildCharacterGrid(secret: String?): List<CharGridCell> {
        if (secret.isNullOrEmpty()) return emptyList()
        val cells = ArrayList<CharGridCell>(secret.length)
        var offset = 0
        var position = 1
        while (offset < secret.length) {
            val cp = Character.codePointAt(secret, offset)
            val charCount = Character.charCount(cp)
            val chStr = secret.substring(offset, offset + charCount)
            val kind: CharCellKind
            val ariaLabel: String
            when {
                charCount == 1 && chStr[0] in 'A'..'Z' -> {
                    kind = CharCellKind.UPPER
                    ariaLabel = "Position $position: uppercase $chStr"
                }
                charCount == 1 && chStr[0] in 'a'..'z' -> {
                    kind = CharCellKind.LOWER
                    ariaLabel = "Position $position: lowercase $chStr"
                }
                charCount == 1 && chStr[0] in '0'..'9' -> {
                    kind = CharCellKind.DIGIT
                    ariaLabel = "Position $position: digit $chStr"
                }
                Character.isWhitespace(cp) -> {
                    kind = CharCellKind.SPACE
                    ariaLabel = "Position $position: space"
                }
                else -> {
                    kind = CharCellKind.SYMBOL
                    ariaLabel = "Position $position: symbol $chStr"
                }
            }
            cells.add(CharGridCell(index = position, char = chStr, kind = kind, ariaLabel = ariaLabel))
            offset += charCount
            position++
        }
        return cells
    }

    // ---- 12. Password Rotation in HTML / Text (#30 + v17 multi-login) -------

    private data class HtmlLineSegment(
        val start: Int,
        val end: Int,
        val rawHtml: String,
        val visible: String,
    )

    private data class ParsedPasswordInline(
        val label: String,
        val prefixHtml: String,
        val valueHtml: String,
        val suffixHtml: String,
        val oldPassword: String,
    )

    private data class StandalonePasswordLabel(
        val label: String,
        val hasColon: Boolean,
    )

    private data class RotateCandidate(
        val isMultiline: Boolean,
        val segIndex: Int,
        val valueSegIndex: Int,
        val seg: HtmlLineSegment,
        val valueSeg: HtmlLineSegment?,
        val parsed: ParsedPasswordInline?,
        val label: String,
        val oldPassword: String,
    )

    /**
     * Inspect all active rotatable password fields in [html] (same-line and multi-line)
     * so UI can offer a multi-login picker when 2+ credentials exist in a single note.
     */
    fun findRotatablePasswords(html: String): List<PasswordCandidateInfo> {
        if (html.isBlank() || html.trimStart().startsWith("data:")) return emptyList()
        val segments = extractHtmlLineSegments(html)
        if (segments.isEmpty()) return emptyList()
        return collectRotateCandidates(html, segments).mapIndexed { occIdx, cand ->
            PasswordCandidateInfo(
                occurrenceIndex = occIdx,
                lineIndex = cand.segIndex,
                valueLineIndex = cand.valueSegIndex,
                label = cand.label,
                isMultiline = cand.isMultiline,
                hasValue = cand.oldPassword.isNotEmpty(),
            )
        }
    }

    /**
     * Pure HTML/text password rotation helper with 100% Web parity (`smartNote.js#rotatePasswordInHtml`):
     * - Detects ALL active password lines (same-line `Password: old` AND multi-line `Password ↵ old`),
     *   strictly skipping `Previous password*`, `Old password`, `2FA`/`TOTP`/`PIN`/`CVV`/`Recovery`.
     * - Supports [targetOccurrence] (0-based login index) and [targetLineIndex].
     * - Replaces ONLY the targeted password value (leaving zero stale plaintext on next line).
     * - Appends `<div><strong>Previous password (YYYY-MM-DD):</strong> <span class="secret-mask">...</span></div>`
     *   when the old password is non-empty, non-placeholder, and distinct from [newPassword].
     */
    fun rotatePasswordInHtml(
        html: String?,
        newPassword: String?,
        dateStr: String? = null,
        targetLineIndex: Int? = null,
        targetOccurrence: Int? = null,
    ): PasswordRotationResult {
        val sourceHtml = html ?: ""
        if (newPassword.isNullOrBlank()) {
            return PasswordRotationResult(updated = false, reason = "empty_new_password", html = sourceHtml)
        }
        if (sourceHtml.isBlank() || sourceHtml.trimStart().startsWith("data:")) {
            return PasswordRotationResult(updated = false, reason = "no_password_line", html = sourceHtml)
        }

        val resolvedDate = dateStr?.trim()?.takeIf { it.isNotEmpty() } ?: LocalDate.now().toString()
        val segments = extractHtmlLineSegments(sourceHtml)
        if (segments.isEmpty()) {
            return PasswordRotationResult(updated = false, reason = "no_password_line", html = sourceHtml)
        }

        val candidates = collectRotateCandidates(sourceHtml, segments)
        if (candidates.isEmpty()) {
            return PasswordRotationResult(updated = false, reason = "no_password_line", html = sourceHtml)
        }

        val chosenIndex: Int = when {
            targetLineIndex != null -> {
                if (targetLineIndex < 0) -1
                else candidates.indexOfFirst { it.segIndex == targetLineIndex || it.valueSegIndex == targetLineIndex }
            }
            targetOccurrence != null -> {
                if (targetOccurrence in candidates.indices) targetOccurrence else -1
            }
            else -> {
                val populated = candidates.indexOfFirst { it.oldPassword.isNotEmpty() }
                if (populated >= 0) populated else 0
            }
        }

        if (chosenIndex !in candidates.indices) {
            return PasswordRotationResult(updated = false, reason = "no_password_line", html = sourceHtml)
        }
        val chosen = candidates[chosenIndex]
        val maskedNew = "<span class=\"secret-mask\">${escapeHtml(newPassword)}</span>"

        var updatedHtml = if (chosen.isMultiline) {
            val valSeg = chosen.valueSeg!!
            val leadWs = Regex("^[ \\t]*").find(valSeg.rawHtml)?.value.orEmpty()
            sourceHtml.substring(0, valSeg.start) + leadWs + maskedNew + sourceHtml.substring(valSeg.end)
        } else {
            val parsed = chosen.parsed!!
            val hasTrailingSpace = Regex("[ \\t]$").containsMatchIn(parsed.prefixHtml) ||
                Regex("(?:&nbsp;|&#160;|&#x0*a0;)$", RegexOption.IGNORE_CASE).containsMatchIn(parsed.prefixHtml)
            val spacer = if (hasTrailingSpace) "" else " "
            val replacedSegment = parsed.prefixHtml + spacer + maskedNew + parsed.suffixHtml
            sourceHtml.substring(0, chosen.seg.start) + replacedSegment + sourceHtml.substring(chosen.seg.end)
        }

        val oldPassword = chosen.oldPassword
        val shouldArchive = oldPassword.isNotEmpty() &&
            !isArchiveSkipPlaceholder(oldPassword) &&
            oldPassword != newPassword

        if (shouldArchive) {
            updatedHtml += "<div><strong>Previous password (${escapeHtml(resolvedDate)}):</strong> <span class=\"secret-mask\">${escapeHtml(oldPassword)}</span></div>"
        }

        return PasswordRotationResult(
            updated = true,
            reason = null,
            html = updatedHtml,
            oldPassword = oldPassword,
            archivedOld = shouldArchive,
            dateStr = resolvedDate,
            rotatedLabel = chosen.label,
            occurrenceIndex = chosenIndex,
        )
    }

    private fun collectRotateCandidates(sourceHtml: String, segments: List<HtmlLineSegment>): List<RotateCandidate> {
        val candidates = ArrayList<RotateCandidate>()
        var idx = 0
        while (idx < segments.size) {
            val seg = segments[idx]
            val parsed = parsePasswordLineSegment(seg.rawHtml)
            if (parsed != null) {
                if (parsed.oldPassword.isNotEmpty()) {
                    candidates.add(
                        RotateCandidate(
                            isMultiline = false,
                            segIndex = idx,
                            valueSegIndex = idx,
                            seg = seg,
                            valueSeg = null,
                            parsed = parsed,
                            label = parsed.label,
                            oldPassword = parsed.oldPassword,
                        ),
                    )
                    idx++
                    continue
                }
                if (idx + 1 < segments.size) {
                    val mlVal = tryExtractNextLinePasswordValue(
                        sourceHtml = sourceHtml,
                        labelSeg = seg,
                        labelInfo = StandalonePasswordLabel(parsed.label, hasColon = true),
                        nextSeg = segments[idx + 1],
                    )
                    if (mlVal != null) {
                        candidates.add(
                            RotateCandidate(
                                isMultiline = true,
                                segIndex = idx,
                                valueSegIndex = idx + 1,
                                seg = seg,
                                valueSeg = segments[idx + 1],
                                parsed = null,
                                label = parsed.label,
                                oldPassword = mlVal,
                            ),
                        )
                        idx += 2
                        continue
                    }
                }
                candidates.add(
                    RotateCandidate(
                        isMultiline = false,
                        segIndex = idx,
                        valueSegIndex = idx,
                        seg = seg,
                        valueSeg = null,
                        parsed = parsed,
                        label = parsed.label,
                        oldPassword = "",
                    ),
                )
                idx++
                continue
            }

            val standalone = parseStandalonePasswordLabelSegment(seg.rawHtml)
            if (standalone != null && idx + 1 < segments.size) {
                val mlVal = tryExtractNextLinePasswordValue(
                    sourceHtml = sourceHtml,
                    labelSeg = seg,
                    labelInfo = standalone,
                    nextSeg = segments[idx + 1],
                )
                if (mlVal != null) {
                    candidates.add(
                        RotateCandidate(
                            isMultiline = true,
                            segIndex = idx,
                            valueSegIndex = idx + 1,
                            seg = seg,
                            valueSeg = segments[idx + 1],
                            parsed = null,
                            label = standalone.label,
                            oldPassword = mlVal,
                        ),
                    )
                    idx += 2
                    continue
                }
            }
            idx++
        }
        return candidates
    }

    private fun isActiveRotatePasswordLabel(label: String): Boolean {
        val trimmed = label.trim()
        if (trimmed.isEmpty()) return false
        if (isPreviousPasswordLabel(trimmed)) return false
        if (NON_PASSWORD_SECRET_LABEL_RE.containsMatchIn(trimmed)) return false
        if (ROTATE_EXCLUDED_LABEL_RE.containsMatchIn(trimmed)) return false
        return ROTATE_PASSWORD_LABEL_RE.matches(trimmed)
    }

    private fun isArchiveSkipPlaceholder(valStr: String): Boolean {
        val trimmed = valStr.trim()
        if (trimmed.isEmpty()) return true
        if (Regex("^[•●▪◦·]+$").matches(trimmed)) return true
        if (Regex("^\\*+$").matches(trimmed)) return true
        return false
    }

    private fun extractHtmlLineSegments(html: String): List<HtmlLineSegment> {
        val segments = ArrayList<HtmlLineSegment>()
        val len = html.length
        var segStart = 0
        var i = 0

        fun pushSeg(endIdx: Int) {
            if (endIdx <= segStart) return
            val rawHtml = html.substring(segStart, endIdx)
            val visible = stripTagsAndDecode(rawHtml).trim()
            if (visible.isNotEmpty()) {
                segments.add(HtmlLineSegment(segStart, endIdx, rawHtml, visible))
            }
        }

        while (i < len) {
            val ch = html[i]
            if (ch == '\r' || ch == '\n') {
                pushSeg(i)
                i += if (ch == '\r' && i + 1 < len && html[i + 1] == '\n') 2 else 1
                segStart = i
                continue
            }
            if (ch == '<') {
                if (html.startsWith("<!--", i)) {
                    val close = html.indexOf("-->", i + 4)
                    i = if (close == -1) len else close + 3
                    continue
                }
                val tagMatch = Regex("^<(/?)([A-Za-z][A-Za-z0-9:-]*)").find(html.substring(i))
                if (tagMatch != null) {
                    val isClose = tagMatch.groupValues[1] == "/"
                    val tag = tagMatch.groupValues[2].lowercase()
                    val tagEnd = findHtmlTagEnd(html, i + tagMatch.value.length)
                    if (tagEnd == -1) {
                        i++
                        continue
                    }
                    val attrStr = html.substring(i + tagMatch.value.length, tagEnd)
                    val selfClosing = Regex("/\\s*$").containsMatchIn(attrStr) || tag in ROTATE_VOID_TAGS

                    if (!isClose && tag in ROTATE_DROP_SUBTREE_TAGS) {
                        pushSeg(i)
                        if (selfClosing) {
                            i = tagEnd + 1
                        } else {
                            val closeRe = Regex("</${Regex.escape(tag)}\\s*>", RegexOption.IGNORE_CASE)
                            val cm = closeRe.find(html, tagEnd + 1)
                            i = if (cm != null) cm.range.last + 1 else len
                        }
                        segStart = i
                        continue
                    }
                    if (tag == "br" || tag in ROTATE_BLOCK_SPLIT_TAGS) {
                        pushSeg(i)
                        i = tagEnd + 1
                        segStart = i
                        continue
                    }
                    i = tagEnd + 1
                    continue
                }
            }
            i++
        }
        pushSeg(len)
        return segments
    }

    private fun parsePasswordLineSegment(rawHtml: String): ParsedPasswordInline? {
        data class CharUnit(val start: Int, val end: Int)

        val units = ArrayList<CharUnit>(rawHtml.length)
        val visibleSb = StringBuilder(rawHtml.length)
        var i = 0
        val len = rawHtml.length

        while (i < len) {
            if (rawHtml[i] == '<') {
                if (rawHtml.startsWith("<!--", i)) {
                    val close = rawHtml.indexOf("-->", i + 4)
                    i = if (close == -1) len else close + 3
                    continue
                }
                val tagEnd = findHtmlTagEnd(rawHtml, i + 1)
                if (tagEnd != -1) {
                    i = tagEnd + 1
                    continue
                }
            }
            if (rawHtml[i] == '&') {
                val em = HTML_ENTITY_RE.find(rawHtml, i)
                if (em != null && em.range.first == i) {
                    val decoded = LineDiff.decodeHtmlEntities(em.value).replace('\u00A0', ' ')
                    repeat(decoded.length) {
                        units.add(CharUnit(i, i + em.value.length))
                    }
                    visibleSb.append(decoded)
                    i += em.value.length
                    continue
                }
            }
            val ch = if (rawHtml[i] == '\u00A0') ' ' else rawHtml[i]
            units.add(CharUnit(i, i + 1))
            visibleSb.append(ch)
            i++
        }

        val visibleText = visibleSb.toString()
        val leadLen = Regex("^\\s*").find(visibleText)?.value?.length ?: 0
        val trimmedVis = visibleText.substring(leadLen)
        if (trimmedVis.isEmpty() || SCHEME_PREFIX_RE.containsMatchIn(trimmedVis)) return null

        val kvMatch = Regex("^([^:=\\n]{1,48}?)(\\s*)([:=])([\\s\\S]*)$").matchEntire(trimmedVis) ?: return null
        val label = kvMatch.groupValues[1].trim()
        val sep = kvMatch.groupValues[3]
        val rawAfterSep = kvMatch.groupValues[4]

        if (sep == ":" && rawAfterSep.trimStart().startsWith("//")) return null
        if (sep == ":" && TIME_KEY_RE.matches(label) && TIME_VAL_RE.containsMatchIn(rawAfterSep.trimStart())) {
            return null
        }
        if (!isActiveRotatePasswordLabel(label)) return null

        val sepVisIdx = leadLen + kvMatch.groupValues[1].length + kvMatch.groupValues[2].length
        if (sepVisIdx !in units.indices) return null
        var pos = units[sepVisIdx].end

        val openStack = ArrayList<String>()
        var scan = 0
        while (scan < pos) {
            val lt = rawHtml.indexOf('<', scan)
            if (lt == -1 || lt >= pos) break
            if (rawHtml.startsWith("<!--", lt)) {
                val close = rawHtml.indexOf("-->", lt + 4)
                scan = if (close == -1) pos else close + 3
                continue
            }
            val tm = Regex("^<(/?)([A-Za-z][A-Za-z0-9:-]*)").find(rawHtml.substring(lt))
            val te = findHtmlTagEnd(rawHtml, lt + 1)
            if (tm == null || te == -1 || te >= pos) {
                scan = lt + 1
                continue
            }
            val isClose = tm.groupValues[1] == "/"
            val tag = tm.groupValues[2].lowercase()
            val attrStr = rawHtml.substring(lt + tm.value.length, te)
            val selfClosing = Regex("/\\s*$").containsMatchIn(attrStr) || tag in ROTATE_VOID_TAGS
            if (!isClose && !selfClosing) {
                openStack.add(tag)
            } else if (isClose) {
                for (k in openStack.lastIndex downTo 0) {
                    if (openStack[k] == tag) {
                        while (openStack.size > k) openStack.removeAt(openStack.lastIndex)
                        break
                    }
                }
            }
            scan = te + 1
        }

        // Consume immediate closing tags belonging to the label (e.g. </strong> after "Password:")
        while (pos < len && openStack.isNotEmpty()) {
            if (rawHtml.startsWith("<!--", pos)) {
                val close = rawHtml.indexOf("-->", pos + 4)
                if (close == -1) break
                pos = close + 3
                continue
            }
            val cm = Regex("^</([A-Za-z][A-Za-z0-9:-]*)\\s*>").find(rawHtml.substring(pos)) ?: break
            val closeName = cm.groupValues[1].lowercase()
            if (openStack.last() != closeName) break
            openStack.removeAt(openStack.lastIndex)
            pos += cm.value.length
        }

        // Consume horizontal whitespace / &nbsp; right after label/colon
        while (pos < len) {
            if (rawHtml[pos] == ' ' || rawHtml[pos] == '\t') {
                pos++
                continue
            }
            val nbsp = Regex("^(?:&nbsp;|&#160;|&#x0*a0;)", RegexOption.IGNORE_CASE).find(rawHtml.substring(pos))
            if (nbsp != null) {
                pos += nbsp.value.length
                continue
            }
            break
        }

        // Peel trailing closing tags for inline tags still open from the prefix
        var endPos = len
        while (openStack.isNotEmpty() && endPos > pos) {
            val expectedTag = openStack.last()
            val tail = rawHtml.substring(pos, endPos)
            val closeRe = Regex("</${Regex.escape(expectedTag)}\\s*>\\s*$", RegexOption.IGNORE_CASE)
            val cm = closeRe.find(tail) ?: break
            endPos -= cm.value.length
            openStack.removeAt(openStack.lastIndex)
        }

        val prefixHtml = rawHtml.substring(0, pos)
        val valueHtml = rawHtml.substring(pos, endPos)
        val suffixHtml = rawHtml.substring(endPos)

        var oldPassword = stripTagsAndDecode(valueHtml).trim()
        if (oldPassword.startsWith("||") && oldPassword.endsWith("||") && oldPassword.length > 4) {
            oldPassword = oldPassword.substring(2, oldPassword.length - 2).trim()
        }

        return ParsedPasswordInline(
            label = label,
            prefixHtml = prefixHtml,
            valueHtml = valueHtml,
            suffixHtml = suffixHtml,
            oldPassword = oldPassword,
        )
    }

    private fun parseStandalonePasswordLabelSegment(rawHtml: String): StandalonePasswordLabel? {
        val visible = stripTagsAndDecode(rawHtml).trim().replace(Regex("^[-*•]\\s+"), "")
        if (visible.isEmpty() || visible.length > 48) return null
        if (SCHEME_PREFIX_RE.containsMatchIn(visible)) return null
        val hasColon = Regex("[:=]\\s*$").containsMatchIn(visible)
        val label = visible.replace(Regex("\\s*[:=]\\s*$"), "").trim()
        if (label.isEmpty() || label.contains(':') || label.contains('=')) return null
        if (!isActiveRotatePasswordLabel(label)) return null
        return StandalonePasswordLabel(label = label, hasColon = hasColon)
    }

    private fun tryExtractNextLinePasswordValue(
        sourceHtml: String,
        labelSeg: HtmlLineSegment,
        labelInfo: StandalonePasswordLabel,
        nextSeg: HtmlLineSegment,
    ): String? {
        val between = sourceHtml.substring(labelSeg.end, nextSeg.start)
        if (Regex("<(?:hr|h[1-6])\\b", RegexOption.IGNORE_CASE).containsMatchIn(between)) return null

        val hadBlankBetween = Regex("\\r?\\n[ \\t]*\\r?\\n").containsMatchIn(between) ||
            Regex("<(?:div|p)\\b[^>]*>\\s*(?:<br\\s*/?>\\s*)?</(?:div|p)\\s*>", RegexOption.IGNORE_CASE).containsMatchIn(between) ||
            Regex("<br\\s*/?>\\s*<br\\s*/?>", RegexOption.IGNORE_CASE).containsMatchIn(between)

        val trimmedRaw = nextSeg.rawHtml.trim()
        val visible = stripTagsAndDecode(trimmedRaw).trim()
        if (visible.isEmpty()) return null

        val isPipeMasked = visible.startsWith("||") && visible.endsWith("||") && visible.length > 4
        val isWholeSecretSpan =
            Regex("^<span\\b[^>]*\\bclass=\"[^\"]*\\bsecret-mask\\b[^\"]*\"[^>]*>[\\s\\S]*</span\\s*>$", RegexOption.IGNORE_CASE)
                .matches(trimmedRaw)
        val isWholeMasked = isWholeSecretSpan || isPipeMasked

        if (!isWholeMasked) {
            if (splitKeyValueLine(visible) != null) return null
            val noBullet = visible.replace(Regex("^[-*•]\\s+"), "")
            if (Regex("^[A-Za-z][A-Za-z0-9\\s/()#-]{0,36}:\\s*$").matches(noBullet)) return null
            val strippedLabel = noBullet.replace(Regex("\\s*[:=]\\s*$"), "").trim()
            if (
                ROTATE_STANDALONE_NON_VALUE_LABEL_RE.matches(strippedLabel) ||
                isActiveRotatePasswordLabel(strippedLabel) ||
                isPreviousPasswordLabel(strippedLabel)
            ) {
                return null
            }
            if (SCHEME_PREFIX_RE.containsMatchIn(noBullet)) return null
            if (Regex("^[A-Za-z0-9._%+\\-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,63}$").matches(noBullet)) {
                return null
            }
            if (noBullet.length > 128) return null
            val words = noBullet.split(Regex("\\s+"))
            if (hadBlankBetween && words.size > 1) return null
            if (!labelInfo.hasColon && words.size >= 4 && !Regex("[0-9!@#\$%^&*_\\-+=?~]").containsMatchIn(noBullet)) {
                return null
            }
        }

        return if (isPipeMasked) visible.substring(2, visible.length - 2).trim() else visible
    }

    // ---- 13. Vault Entry Sorting & Filtering (#27) --------------------------

    /**
     * Resolve the canonical Web sort order string (`"alpha"`, `"modified"`, or `"recent"`) from settings.
     */
    fun resolveNoteSortOrder(settings: SettingsJson?): String =
        SettingsJson.normalizeNoteSortOrder(settings?.noteSortOrder)

    /**
     * Non-mutating vault entry sorter with exact Web `noteTools.js#sortVaultEntries` semantics
     * (pinned entries always grouped first, then `"alpha"`, `"modified"`, or `"recent"`).
     */
    fun sortVaultEntries(
        entries: List<DriveFileEntry>,
        order: String = SettingsJson.DEFAULT_NOTE_SORT_ORDER,
        pinnedIds: Collection<String> = emptyList(),
        recentIds: List<String> = emptyList(),
    ): List<DriveFileEntry> {
        val mode = when (SettingsJson.normalizeNoteSortOrder(order)) {
            "modified" -> NoteSortMode.MODIFIED_NEWEST
            "recent" -> NoteSortMode.RECENT
            else -> NoteSortMode.ALPHA_ASC
        }
        return sortVaultEntries(
            entries = entries,
            mode = mode,
            pinnedIds = pinnedIds,
            recentIds = recentIds,
        )
    }

    /**
     * Extended vault entry sorter supporting Title A-Z / Z-A, Updated Newest/Oldest,
     * Recent, and Expiry Soonest, always keeping pinned entries first.
     */
    fun sortVaultEntries(
        entries: List<DriveFileEntry>,
        mode: NoteSortMode,
        pinnedIds: Collection<String> = emptyList(),
        recentIds: List<String> = emptyList(),
        expiryDaysByNoteId: Map<String, Int> = emptyMap(),
    ): List<DriveFileEntry> {
        if (entries.size <= 1) return entries.toList()
        val pinnedSet = pinnedIds.toSet()
        val recentRank = HashMap<String, Int>(recentIds.size)
        var r = 0
        for (id in recentIds) {
            if (id.isNotEmpty() && id !in recentRank) recentRank[id] = r++
        }

        return entries.sortedWith(
            Comparator { a, b ->
                val aPin = if (a.id in pinnedSet) 0 else 1
                val bPin = if (b.id in pinnedSet) 0 else 1
                if (aPin != bPin) return@Comparator aPin - bPin

                when (mode) {
                    NoteSortMode.ALPHA_ASC -> compareEntriesAlpha(a, b)
                    NoteSortMode.ALPHA_DESC -> compareEntriesAlpha(b, a)
                    NoteSortMode.MODIFIED_NEWEST -> compareEntriesModified(a, b, newestFirst = true)
                    NoteSortMode.MODIFIED_OLDEST -> compareEntriesModified(a, b, newestFirst = false)
                    NoteSortMode.RECENT -> {
                        val aRank = recentRank[a.id] ?: Int.MAX_VALUE
                        val bRank = recentRank[b.id] ?: Int.MAX_VALUE
                        if (aRank != bRank) aRank.compareTo(bRank)
                        else compareEntriesModified(a, b, newestFirst = true)
                    }
                    NoteSortMode.EXPIRY_SOONEST -> {
                        val aDays = expiryDaysByNoteId[a.id]
                        val bDays = expiryDaysByNoteId[b.id]
                        when {
                            aDays != null && bDays != null && aDays != bDays -> aDays.compareTo(bDays)
                            aDays != null && bDays == null -> -1
                            aDays == null && bDays != null -> 1
                            else -> compareEntriesAlpha(a, b)
                        }
                    }
                }
            },
        )
    }

    /**
     * Filter vault entries by tag, sensitivity flag, and optional case-insensitive title query.
     */
    fun filterVaultEntries(
        entries: List<DriveFileEntry>,
        noteTags: Map<String, List<String>> = emptyMap(),
        requiredTag: String? = null,
        sensitiveOnly: Boolean = false,
        nonSensitiveOnly: Boolean = false,
        query: String? = null,
    ): List<DriveFileEntry> {
        val tagNeedle = requiredTag?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val queryNeedle = query?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }

        return entries.filter { entry ->
            val isSens = entry.appProperties["Sensitive"]?.equals("yes", ignoreCase = true) == true
            if (sensitiveOnly && !isSens) return@filter false
            if (nonSensitiveOnly && isSens) return@filter false
            if (tagNeedle != null) {
                val tags = noteTags[entry.id].orEmpty()
                if (tags.none { it.trim().lowercase() == tagNeedle }) return@filter false
            }
            if (queryNeedle != null) {
                val titleHit = entry.name.lowercase().contains(queryNeedle)
                val tagHit = noteTags[entry.id].orEmpty().any { it.lowercase().contains(queryNeedle) }
                if (!titleHit && !tagHit) return@filter false
            }
            true
        }
    }

    private fun compareEntriesAlpha(a: DriveFileEntry, b: DriveFileEntry): Int =
        a.name.compareTo(b.name, ignoreCase = true)

    private fun entryTimestampRaw(entry: DriveFileEntry): String =
        entry.appProperties["DateTimeModified"]?.takeIf { it.isNotBlank() }
            ?: entry.modifiedTime?.takeIf { it.isNotBlank() }
            ?: entry.appProperties["DateTimeCreated"]?.takeIf { it.isNotBlank() }
            ?: ""

    private fun parseEntryTimestampMs(raw: String): Long? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        runCatching { return Instant.parse(trimmed).toEpochMilli() }
        runCatching { return LocalDateTime.parse(trimmed, LOCAL_META_DATE_FMT).toInstant(ZoneOffset.UTC).toEpochMilli() }
        runCatching { return LocalDateTime.parse(trimmed).toInstant(ZoneOffset.UTC).toEpochMilli() }
        return null
    }

    private fun compareEntriesModified(a: DriveFileEntry, b: DriveFileEntry, newestFirst: Boolean): Int {
        val aRaw = entryTimestampRaw(a)
        val bRaw = entryTimestampRaw(b)
        val aMs = parseEntryTimestampMs(aRaw)
        val bMs = parseEntryTimestampMs(bRaw)

        if (aMs != bMs) {
            if (aMs == null) return 1
            if (bMs == null) return -1
            return if (newestFirst) bMs.compareTo(aMs) else aMs.compareTo(bMs)
        }
        if (aRaw != bRaw) {
            if (aRaw.isEmpty()) return 1
            if (bRaw.isEmpty()) return -1
            return if (newestFirst) bRaw.compareTo(aRaw) else aRaw.compareTo(bRaw)
        }
        return compareEntriesAlpha(a, b)
    }

    // ---- Reusable Checklists (#24) ------------------------------------------

    /**
     * Count completed vs total checklist items across structured [NoteBlock]s.
     */
    fun countChecklistProgress(blocks: List<NoteBlock>): ChecklistProgress {
        var done = 0
        var total = 0
        for (block in blocks) {
            if (block is NoteBlock.ChecklistBlock) {
                total++
                if (block.checked) done++
            }
        }
        return ChecklistProgress(done = done, total = total)
    }

    /**
     * Reset every checked [NoteBlock.ChecklistBlock] to `checked = false` while preserving
     * 100% of block IDs, inline segments, formatting, secrets, and all non-checklist blocks.
     */
    fun uncheckAllChecklists(blocks: List<NoteBlock>): List<NoteBlock> {
        if (blocks.none { it is NoteBlock.ChecklistBlock && it.checked }) return blocks
        return blocks.map { block ->
            if (block is NoteBlock.ChecklistBlock && block.checked) {
                block.copy(checked = false)
            } else {
                block
            }
        }
    }

    // ---- Shared Internal Helpers --------------------------------------------

    private fun splitKeyValueLine(line: String): Pair<String, String>? {
        val trimmed = line.trim()
        if (trimmed.isEmpty() || SCHEME_PREFIX_RE.containsMatchIn(trimmed)) return null
        val m = KV_LINE_RE.matchEntire(trimmed) ?: return null
        val label = m.groupValues[1].trim()
        val sep = m.groupValues[2]
        val value = m.groupValues[3].trim()
        if (sep == ":" && value.startsWith("//")) return null
        if (sep == ":" && TIME_KEY_RE.matches(label) && TIME_VAL_RE.containsMatchIn(value)) return null
        if (label.isEmpty() || value.isEmpty()) return null
        return label to value
    }

    private fun isHttpUrlValue(valStr: String): Boolean {
        val trimmed = valStr.trim()
        if (trimmed.isEmpty()) return false
        if (Regex("https?://", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)) return true
        val safe = parseSafeUrl(trimmed)
        return safe != null && (safe.startsWith("https://") || safe.startsWith("http://"))
    }

    private fun extractFirstHttpUrl(text: String): String? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        val direct = parseSafeUrl(trimmed)
        if (direct != null && (direct.startsWith("https://") || direct.startsWith("http://"))) {
            return direct
        }
        val blocked = UNSAFE_SCHEME_SPAN_RE.findAll(trimmed).map { it.range }.toList()
        for (m in HTTP_URL_RE.findAll(trimmed)) {
            val rawUrl = trimTrailingPunctuation(m.value)
            val start = m.range.first
            val end = start + rawUrl.length
            if (blocked.any { start < it.last + 1 && end > it.first }) continue
            val safe = parseSafeUrl(rawUrl)
            if (safe != null && (safe.startsWith("https://") || safe.startsWith("http://"))) {
                return safe
            }
        }
        return null
    }

    private fun trimTrailingPunctuation(raw: String, preserveEquals: Boolean = false): String {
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
            if (!preserveEquals && last == '\'') {
                s = s.substring(0, s.length - 1)
                continue
            }
            break
        }
        return s
    }

    internal fun findHtmlTagEnd(html: String, startIdx: Int): Int {
        var quote: Char? = null
        for (i in startIdx until html.length) {
            val ch = html[i]
            if (quote != null) {
                if (ch == quote) quote = null
            } else if (ch == '"' || ch == '\'') {
                quote = ch
            } else if (ch == '>') {
                return i
            }
        }
        return -1
    }

    internal fun stripTagsAndDecode(fragment: String): String {
        if (fragment.isEmpty()) return ""
        val out = StringBuilder(fragment.length)
        var i = 0
        val len = fragment.length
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
            val end = findHtmlTagEnd(fragment, lt + 1)
            if (end == -1) {
                out.append(fragment, lt, len)
                break
            }
            i = end + 1
        }
        return LineDiff.decodeHtmlEntities(out.toString()).replace('\u00A0', ' ')
    }

    private fun escapeHtml(str: String): String {
        val sb = StringBuilder(str.length)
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

    private fun decodeUriComponentStrict(s: String, plusAsSpace: Boolean = false): String? {
        val out = ByteArrayOutputStream(s.length)
        var i = 0
        while (i < s.length) {
            val ch = s[i]
            when {
                ch == '%' -> {
                    if (i + 2 >= s.length) return null
                    val hi = Character.digit(s[i + 1], 16)
                    val lo = Character.digit(s[i + 2], 16)
                    if (hi < 0 || lo < 0) return null
                    out.write((hi shl 4) or lo)
                    i += 3
                }
                plusAsSpace && ch == '+' -> {
                    out.write(' '.code)
                    i++
                }
                else -> {
                    val cp = Character.codePointAt(s, i)
                    val count = Character.charCount(cp)
                    out.write(s.substring(i, i + count).toByteArray(StandardCharsets.UTF_8))
                    i += count
                }
            }
        }
        return try {
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (_: Exception) {
            null
        }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            val rawKey = if (eq >= 0) part.substring(0, eq) else part
            val rawVal = if (eq >= 0) part.substring(eq + 1) else ""
            val key = decodeUriComponentStrict(rawKey, plusAsSpace = true) ?: continue
            val value = decodeUriComponentStrict(rawVal, plusAsSpace = true) ?: continue
            if (key !in out) out[key] = value
        }
        return out
    }

    private fun extractQueryParam(uriStr: String, paramName: String): String? {
        val qIdx = uriStr.indexOf('?')
        if (qIdx < 0) return null
        val rawQuery = uriStr.substring(qIdx + 1).substringBefore('#')
        return parseQueryParams(rawQuery)[paramName]
    }
}
