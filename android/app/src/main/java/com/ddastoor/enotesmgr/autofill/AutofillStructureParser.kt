package com.ddastoor.enotesmgr.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.view.autofill.AutofillId
import com.ddastoor.enotesmgr.core.login.LoginParser
import java.util.Locale

/**
 * Semantic role of a detected autofillable input node.
 */
enum class AutofillFieldKind {
    USERNAME,
    PASSWORD,
    OTP_CODE,
}

/**
 * Detected form structure supporting 1-step and 2-step login flows as well as 2FA prompts.
 */
enum class AutofillFormType {
    NONE,
    USERNAME_ONLY,
    PASSWORD_ONLY,
    USERNAME_AND_PASSWORD,
    OTP_ONLY,
}

/**
 * Pure-JVM-testable immutable snapshot of an Android [AssistStructure.ViewNode].
 * Mirrors the exact security-critical properties inspected by [AutofillStructureParser].
 */
data class AutofillNodeSnapshot(
    val idKey: String = "",
    val visibility: Int = VISIBILITY_VISIBLE,
    val alpha: Float = 1.0f,
    val width: Int = 200,
    val height: Int = 48,
    val isEnabled: Boolean = true,
    val isFocusable: Boolean = true,
    val isFocused: Boolean = false,
    val importantForAutofill: Int = IMPORTANT_FOR_AUTOFILL_AUTO,
    val autofillType: Int = AUTOFILL_TYPE_TEXT,
    val autofillHints: List<String> = emptyList(),
    val inputType: Int = 0,
    val hint: String? = null,
    val idEntry: String? = null,
    val contentDescription: String? = null,
    val text: String? = null,
    val autofillValueText: String? = null,
    val htmlTag: String? = null,
    val htmlAttributes: Map<String, String> = emptyMap(),
    val webDomain: String? = null,
    val webScheme: String? = null,
    val className: String? = null,
    val children: List<AutofillNodeSnapshot> = emptyList(),
) {
    companion object {
        const val VISIBILITY_VISIBLE: Int = 0
        const val VISIBILITY_INVISIBLE: Int = 4
        const val VISIBILITY_GONE: Int = 8

        const val IMPORTANT_FOR_AUTOFILL_AUTO: Int = 0
        const val IMPORTANT_FOR_AUTOFILL_YES: Int = 1
        const val IMPORTANT_FOR_AUTOFILL_NO: Int = 2
        const val IMPORTANT_FOR_AUTOFILL_YES_EXCLUDE_DESCENDANTS: Int = 4
        const val IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS: Int = 8

        const val AUTOFILL_TYPE_NONE: Int = 0
        const val AUTOFILL_TYPE_TEXT: Int = 1

        // Standard Android InputType bit masks (defined as pure constants for JVM unit tests).
        const val TYPE_MASK_CLASS: Int = 0x0000000F
        const val TYPE_MASK_VARIATION: Int = 0x00000FF0
        const val TYPE_CLASS_TEXT: Int = 0x00000001
        const val TYPE_CLASS_NUMBER: Int = 0x00000002
        const val TYPE_TEXT_VARIATION_EMAIL_ADDRESS: Int = 0x00000020
        const val TYPE_TEXT_VARIATION_PASSWORD: Int = 0x00000080
        const val TYPE_TEXT_VARIATION_VISIBLE_PASSWORD: Int = 0x00000090
        const val TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS: Int = 0x000000D0
        const val TYPE_TEXT_VARIATION_WEB_PASSWORD: Int = 0x000000E0
        const val TYPE_NUMBER_VARIATION_PASSWORD: Int = 0x00000010
    }
}

/**
 * Pure-JVM-testable snapshot of an [AssistStructure.WindowNode].
 */
data class AutofillWindowSnapshot(
    val activityPackageName: String,
    val rootNode: AutofillNodeSnapshot?,
)

/**
 * Classified credential field within an autofill request.
 */
data class ParsedAutofillField(
    val idKey: String,
    val kind: AutofillFieldKind,
    val currentText: String? = null,
    val score: Int = 0,
    val isFocused: Boolean = false,
)

/**
 * Security-hardened result of parsing an Android autofill request.
 */
data class ParsedAutofillRequest(
    val isSupported: Boolean,
    val rejectionReason: String? = null,
    val packageName: String = "",
    val isVerifiedBrowser: Boolean = false,
    val webScheme: String? = null,
    val webDomain: String? = null,
    val webOrigin: String? = null,
    val targetIdentifier: String = "",
    val formType: AutofillFormType = AutofillFormType.NONE,
    val usernameField: ParsedAutofillField? = null,
    val passwordField: ParsedAutofillField? = null,
    val otpField: ParsedAutofillField? = null,
    val allUsernameFields: List<ParsedAutofillField> = emptyList(),
    val allPasswordFields: List<ParsedAutofillField> = emptyList(),
    val allOtpFields: List<ParsedAutofillField> = emptyList(),
)

/**
 * Live Android parse output pairing pure [ParsedAutofillRequest] with real [AutofillId] handles.
 */
data class LiveAutofillParseResult(
    val parsed: ParsedAutofillRequest,
    val idMap: Map<String, AutofillId>,
)

/**
 * Security-hardened Android [AssistStructure] parser with:
 * - Self-package refusal (`com.ddastoor.enotesmgr` is never autofilled).
 * - Strict verified-browser allowlist preventing non-browser `webDomain` spoofing.
 * - Origin hardening rejecting `http://` (except loopback `localhost`/`127.0.0.1`), `javascript:`,
 *   `file:`, `data:`, `about:`, punycode (`xn--`), and cross-origin credential forms.
 * - Honeypot, invisible, zero-size, disabled, and decoy-field shielding.
 * - Full 1-step & 2-step login form (`USERNAME_ONLY`, `PASSWORD_ONLY`, `USERNAME_AND_PASSWORD`,
 *   `OTP_ONLY`) detection.
 */
object AutofillStructureParser {

    const val OWN_PACKAGE_NAME: String = "com.ddastoor.enotesmgr"

    private const val MIN_VISIBLE_ALPHA: Float = 0.01f
    private const val MAX_TRAVERSAL_NODES: Int = 2500
    private const val MAX_TRAVERSAL_DEPTH: Int = 64

    /**
     * Explicit verified browser allowlist. ONLY packages in this set are trusted to supply
     * `webDomain` / `webScheme`; non-browser apps reporting `webDomain` have it strictly ignored.
     */
    val VERIFIED_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.brave.browser",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "com.sec.android.app.sbrowser",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.duckduckgo.mobile.android",
        "com.vivaldi.browser",
        "com.kiwibrowser.browser",
        "org.cromite.cromite",
        "app.vanadium.browser",
    )

    private val SYSTEM_OVERLAY_PACKAGES: Set<String> = setOf(
        "android",
        "com.android.systemui",
        "com.google.android.inputmethod.latin",
        "com.samsung.android.honeyboard",
        "com.touchtype.swiftkey",
    )

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val SCHEME_PREFIX_RE = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")
    private val ANDROID_PKG_RE = Regex("^[a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    private val NON_FILLABLE_HTML_TYPES: Set<String> = setOf(
        "hidden", "search", "submit", "button", "reset", "checkbox", "radio",
        "file", "image", "range", "color", "date", "datetime-local", "time", "month", "week",
    )

    private val DECOY_TOKENS: Set<String> = setOf(
        "honeypot", "trap", "fake", "hidden", "captcha", "recaptcha", "hcaptcha", "turnstile",
        "search", "query", "coupon", "promo", "promocode", "voucher", "discount",
        "newsletter", "unsubscribe", "comment", "comments", "feedback",
        "postal", "postcode", "zipcode", "cvv", "cvc",
    )

    private val DECOY_AUTOFILL_HINTS: Set<String> = setOf(
        "creditcardnumber", "creditcardexpirationdate", "creditcardexpirationmonth",
        "creditcardexpirationyear", "creditcardexpirationday", "creditcardsecuritycode",
        "postaladdress", "postalcode", "streetaddress", "extendedaddress", "addresslocality",
        "addressregion", "addresscountry", "cc-number", "cc-exp", "cc-csc", "cc-name",
        "postal-code", "street-address",
    )

    private val HIDDEN_STYLE_RE = Regex(
        "(?:display\\s*:\\s*none|visibility\\s*:\\s*hidden|opacity\\s*:\\s*0(?:\\.0+)?(?:\\s*;|$))",
        RegexOption.IGNORE_CASE,
    )

    private val OTP_HINT_RE = Regex(
        "(?:^|[^a-z0-9])(otp|2fa|totp|mfa|one[\\s_-]?time[\\s_-]?(?:code|passcode|password|pin)|" +
            "verification[\\s_-]?code|auth(?:enticator)?[\\s_-]?code|security[\\s_-]?code|sms[\\s_-]?code)(?:\$|[^a-z0-9])",
        RegexOption.IGNORE_CASE,
    )

    private val PASSWORD_HINT_RE = Regex(
        "(?:^|[^a-z0-9])(password|passwd|passcode|passphrase|pwd|mpin|login[\\s_-]?pin)(?:\$|[^a-z0-9])",
        RegexOption.IGNORE_CASE,
    )

    private val USERNAME_HINT_RE = Regex(
        "(?:^|[^a-z0-9])(user[\\s_-]?(?:name|id)?|e-?mail(?:[\\s_-]?(?:address|id))?|" +
            "login(?:[\\s_-]?(?:id|name))?|account(?:[\\s_-]?(?:id|name))?|customer[\\s_-]?id|" +
            "client[\\s_-]?id|member[\\s_-]?id|crn|handle|uid|sign[\\s_-]?in[\\s_-]?(?:id|name|email))(?:\$|[^a-z0-9])",
        RegexOption.IGNORE_CASE,
    )

    private val PHONE_LOGIN_HINT_RE = Regex(
        "(?:^|[^a-z0-9])(phone(?:[\\s_-]?number)?|mobile(?:[\\s_-]?number)?)(?:\$|[^a-z0-9])",
        RegexOption.IGNORE_CASE,
    )

    private val CAMEL_SPLIT_RE = Regex("(?<=[a-z0-9])(?=[A-Z])|[^A-Za-z0-9]+")

    internal data class ValidatedWebOrigin(
        val scheme: String,
        val hostname: String,
        val origin: String,
    )

    private data class CandidateFieldWithOrigin(
        val field: ParsedAutofillField,
        val webOrigin: ValidatedWebOrigin?,
        val orderIndex: Int,
        val looksGenericTextFallback: Boolean = false,
    )

    /**
     * Convert a live Android [AssistStructure] into snapshots and parse safely.
     */
    fun parseAssistStructure(
        structure: AssistStructure,
        ownPackageName: String = OWN_PACKAGE_NAME,
    ): LiveAutofillParseResult {
        val idMap = LinkedHashMap<String, AutofillId>()
        var seq = 0

        fun snapshotNode(node: AssistStructure.ViewNode, depth: Int): AutofillNodeSnapshot? {
            if (depth > MAX_TRAVERSAL_DEPTH || seq > MAX_TRAVERSAL_NODES) return null
            val key = "n_${seq++}"
            val autofillId = node.autofillId
            if (autofillId != null) {
                idMap[key] = autofillId
            }

            val htmlInfo = node.htmlInfo
            val htmlTag = htmlInfo?.tag
            val htmlAttrs = LinkedHashMap<String, String>()
            htmlInfo?.attributes?.forEach { pair ->
                val attrName = pair.first?.trim()?.lowercase(Locale.ROOT).orEmpty()
                val attrVal = pair.second?.trim().orEmpty()
                if (attrName.isNotEmpty()) {
                    htmlAttrs[attrName] = attrVal
                }
            }

            val childCount = node.childCount
            val children = if (childCount > 0 && depth < MAX_TRAVERSAL_DEPTH && seq <= MAX_TRAVERSAL_NODES) {
                buildList(childCount.coerceAtMost(256)) {
                    for (i in 0 until childCount) {
                        if (seq > MAX_TRAVERSAL_NODES) break
                        val child = node.getChildAt(i) ?: continue
                        snapshotNode(child, depth + 1)?.let { add(it) }
                    }
                }
            } else {
                emptyList()
            }

            val autofillValueText = runCatching {
                val av = node.autofillValue
                if (av != null && av.isText) av.textValue?.toString() else null
            }.getOrNull()

            val webScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching { node.webScheme }.getOrNull()
            } else {
                null
            }

            val important = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching { node.importantForAutofill }.getOrDefault(AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_AUTO)
            } else {
                AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_AUTO
            }

            return AutofillNodeSnapshot(
                idKey = key,
                visibility = node.visibility,
                alpha = node.alpha,
                width = node.width,
                height = node.height,
                isEnabled = node.isEnabled,
                isFocusable = node.isFocusable,
                isFocused = node.isFocused,
                importantForAutofill = important,
                autofillType = node.autofillType,
                autofillHints = node.autofillHints?.mapNotNull { it?.trim()?.takeIf { h -> h.isNotEmpty() } }.orEmpty(),
                inputType = node.inputType,
                hint = node.hint,
                idEntry = node.idEntry,
                contentDescription = node.contentDescription?.toString(),
                text = node.text?.toString(),
                autofillValueText = autofillValueText,
                htmlTag = htmlTag,
                htmlAttributes = htmlAttrs,
                webDomain = node.webDomain,
                webScheme = webScheme,
                className = node.className,
                children = children,
            )
        }

        val activityPkg = structure.activityComponent?.packageName?.trim().orEmpty()
        val windows = buildList {
            for (i in 0 until structure.windowNodeCount) {
                val win = structure.getWindowNodeAt(i) ?: continue
                val root = win.rootViewNode
                val winPkg = root?.idPackage?.takeIf { it.isNotBlank() && it != "android" } ?: activityPkg
                add(
                    AutofillWindowSnapshot(
                        activityPackageName = activityPkg.ifBlank { winPkg },
                        rootNode = root?.let { snapshotNode(it, 0) },
                    ),
                )
            }
        }

        val parsed = parseWindowSnapshots(windows, ownPackageName)
        return LiveAutofillParseResult(parsed = parsed, idMap = idMap)
    }

    /**
     * Pure-JVM entry point parsing one or more window snapshots from an autofill request.
     */
    fun parseWindowSnapshots(
        windows: List<AutofillWindowSnapshot>,
        ownPackageName: String = OWN_PACKAGE_NAME,
    ): ParsedAutofillRequest {
        if (windows.isEmpty()) {
            return rejected("", "EMPTY_STRUCTURE")
        }

        val targetWindow = windows.firstOrNull { win ->
            val pkg = win.activityPackageName.trim().lowercase(Locale.ROOT)
            pkg.isNotEmpty() && pkg !in SYSTEM_OVERLAY_PACKAGES
        } ?: windows.first()

        return parseWindowSnapshot(targetWindow, ownPackageName)
    }

    /**
     * Pure-JVM entry point parsing a single [AutofillWindowSnapshot].
     */
    fun parseWindowSnapshot(
        window: AutofillWindowSnapshot,
        ownPackageName: String = OWN_PACKAGE_NAME,
    ): ParsedAutofillRequest {
        val rawPkg = window.activityPackageName.trim()
        if (rawPkg.isEmpty() || CONTROL_CHAR_RE.containsMatchIn(rawPkg)) {
            return rejected("", "INVALID_PACKAGE_NAME")
        }
        val normalizedPkg = rawPkg.lowercase(Locale.ROOT)
        if (!ANDROID_PKG_RE.matches(normalizedPkg)) {
            return rejected(normalizedPkg, "INVALID_PACKAGE_NAME")
        }
        if (normalizedPkg == ownPackageName.trim().lowercase(Locale.ROOT)) {
            return rejected(normalizedPkg, "SELF_PACKAGE_BLOCKED")
        }

        val root = window.rootNode ?: return rejected(normalizedPkg, "EMPTY_ROOT_NODE")
        val isVerifiedBrowser = normalizedPkg in VERIFIED_BROWSER_PACKAGES

        val collected = ArrayList<CandidateFieldWithOrigin>()
        var seenInvalidBrowserOrigin: String? = null
        var fallbackWebOrigin: ValidatedWebOrigin? = null
        var visitedNodes = 0
        var orderCounter = 0

        fun traverse(
            node: AutofillNodeSnapshot,
            inheritedOrigin: ValidatedWebOrigin?,
            inheritedOriginInvalid: Boolean,
            depth: Int,
        ) {
            if (depth > MAX_TRAVERSAL_DEPTH || visitedNodes >= MAX_TRAVERSAL_NODES) return
            visitedNodes++

            // Subtree-level visibility / invisibility / exclusion shield
            if (isSubtreeHiddenOrExcluded(node)) return

            var currentOrigin = inheritedOrigin
            var currentOriginInvalid = inheritedOriginInvalid

            if (isVerifiedBrowser) {
                val rawDomain = node.webDomain?.trim()
                val rawScheme = node.webScheme?.trim()
                if (!rawDomain.isNullOrEmpty() || !rawScheme.isNullOrEmpty()) {
                    if (!rawDomain.isNullOrEmpty()) {
                        val validated = validateBrowserOrigin(rawScheme, rawDomain)
                        if (validated != null) {
                            currentOrigin = validated
                            currentOriginInvalid = false
                            if (fallbackWebOrigin == null) {
                                fallbackWebOrigin = validated
                            }
                        } else {
                            currentOrigin = null
                            currentOriginInvalid = true
                            if (seenInvalidBrowserOrigin == null) {
                                seenInvalidBrowserOrigin = listOfNotNull(rawScheme, rawDomain).joinToString("://")
                            }
                        }
                    } else if (!rawScheme.isNullOrEmpty() && !isAllowedBrowserScheme(rawScheme)) {
                        currentOrigin = null
                        currentOriginInvalid = true
                        if (seenInvalidBrowserOrigin == null) {
                            seenInvalidBrowserOrigin = rawScheme
                        }
                    }
                }
            }
            // Non-browser apps: strictly IGNORE node.webDomain and node.webScheme!

            if (!isLeafSkippedByHoneypotOrGeometry(node)) {
                val candidate = classifyNode(node, isVerifiedBrowser)
                if (candidate != null) {
                    if (!isVerifiedBrowser || !currentOriginInvalid) {
                        collected.add(
                            CandidateFieldWithOrigin(
                                field = candidate.first,
                                webOrigin = if (isVerifiedBrowser) currentOrigin else null,
                                orderIndex = orderCounter++,
                                looksGenericTextFallback = candidate.second,
                            ),
                        )
                    }
                }
            }

            for (child in node.children) {
                traverse(child, currentOrigin, currentOriginInvalid, depth + 1)
            }
        }

        traverse(root, inheritedOrigin = null, inheritedOriginInvalid = false, depth = 0)

        if (isVerifiedBrowser && seenInvalidBrowserOrigin != null && fallbackWebOrigin == null) {
            return rejected(normalizedPkg, "UNSAFE_WEB_ORIGIN", isVerifiedBrowser = true)
        }

        // Resolve generic fallback text field immediately preceding a password field (common in login apps)
        val explicitPasswords = collected.filter { it.field.kind == AutofillFieldKind.PASSWORD }
        val explicitUsernames = collected.filter {
            it.field.kind == AutofillFieldKind.USERNAME && !it.looksGenericTextFallback
        }
        val explicitOtps = collected.filter { it.field.kind == AutofillFieldKind.OTP_CODE }

        val effectiveUsernames = if (explicitUsernames.isNotEmpty()) {
            explicitUsernames
        } else if (explicitPasswords.isNotEmpty()) {
            val firstPasswordOrder = explicitPasswords.minOf { it.orderIndex }
            val precedingFallback = collected
                .filter { it.looksGenericTextFallback && it.orderIndex < firstPasswordOrder }
                .maxByOrNull { it.orderIndex }
            listOfNotNull(precedingFallback)
        } else {
            emptyList()
        }

        val bestUsernameItem = selectBestField(effectiveUsernames)
        val bestPasswordItem = selectBestField(explicitPasswords)
        val bestOtpItem = selectBestField(explicitOtps)

        val formType = when {
            bestUsernameItem != null && bestPasswordItem != null -> AutofillFormType.USERNAME_AND_PASSWORD
            bestPasswordItem != null -> AutofillFormType.PASSWORD_ONLY
            bestUsernameItem != null -> AutofillFormType.USERNAME_ONLY
            bestOtpItem != null -> AutofillFormType.OTP_ONLY
            else -> AutofillFormType.NONE
        }

        if (formType == AutofillFormType.NONE) {
            val reason = if (isVerifiedBrowser && seenInvalidBrowserOrigin != null) {
                "UNSAFE_WEB_ORIGIN"
            } else {
                "NO_LOGIN_FIELDS"
            }
            return rejected(normalizedPkg, reason, isVerifiedBrowser = isVerifiedBrowser)
        }

        if (isVerifiedBrowser) {
            val fieldOrigins = listOfNotNull(
                bestUsernameItem?.webOrigin,
                bestPasswordItem?.webOrigin,
                bestOtpItem?.webOrigin,
            )
            if (fieldOrigins.isEmpty()) {
                val reason = if (seenInvalidBrowserOrigin != null) {
                    "UNSAFE_WEB_ORIGIN"
                } else {
                    "BROWSER_MISSING_WEB_DOMAIN"
                }
                return rejected(normalizedPkg, reason, isVerifiedBrowser = true)
            }

            // Anti-cross-origin harvesting: reject if username & password belong to different registrable domains.
            val primaryOrigin = bestPasswordItem?.webOrigin
                ?: bestUsernameItem?.webOrigin
                ?: bestOtpItem?.webOrigin
                ?: fallbackWebOrigin
                ?: return rejected(normalizedPkg, "BROWSER_MISSING_WEB_DOMAIN", isVerifiedBrowser = true)

            if (bestUsernameItem?.webOrigin != null && bestPasswordItem?.webOrigin != null) {
                if (!LoginParser.matchDomainToLogin(bestUsernameItem.webOrigin.hostname, bestPasswordItem.webOrigin.hostname)) {
                    return rejected(normalizedPkg, "CROSS_ORIGIN_FORM", isVerifiedBrowser = true)
                }
            }

            return ParsedAutofillRequest(
                isSupported = true,
                rejectionReason = null,
                packageName = normalizedPkg,
                isVerifiedBrowser = true,
                webScheme = primaryOrigin.scheme,
                webDomain = primaryOrigin.hostname,
                webOrigin = primaryOrigin.origin,
                targetIdentifier = primaryOrigin.origin,
                formType = formType,
                usernameField = bestUsernameItem?.field,
                passwordField = bestPasswordItem?.field,
                otpField = bestOtpItem?.field,
                allUsernameFields = effectiveUsernames.map { it.field },
                allPasswordFields = explicitPasswords.map { it.field },
                allOtpFields = explicitOtps.map { it.field },
            )
        }

        // Native Android app (non-browser): strictly ignore any webDomain/webScheme!
        return ParsedAutofillRequest(
            isSupported = true,
            rejectionReason = null,
            packageName = normalizedPkg,
            isVerifiedBrowser = false,
            webScheme = null,
            webDomain = null,
            webOrigin = null,
            targetIdentifier = "androidapp://$normalizedPkg",
            formType = formType,
            usernameField = bestUsernameItem?.field,
            passwordField = bestPasswordItem?.field,
            otpField = bestOtpItem?.field,
            allUsernameFields = effectiveUsernames.map { it.field },
            allPasswordFields = explicitPasswords.map { it.field },
            allOtpFields = explicitOtps.map { it.field },
        )
    }

    /**
     * Validate a browser-supplied `(webScheme, webDomain)` pair with strict origin hardening.
     * Rejects `http://` (except `localhost` and `127.0.0.1`), `javascript:`, `file:`, `data:`,
     * `about:`, punycode (`xn--`), non-ASCII, and malformed hosts.
     */
    internal fun validateBrowserOrigin(rawScheme: String?, rawDomain: String?): ValidatedWebOrigin? {
        val domainTrim = rawDomain?.trim().orEmpty()
        if (domainTrim.isEmpty() || CONTROL_CHAR_RE.containsMatchIn(domainTrim)) return null

        val schemeFromArg = rawScheme?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        if (schemeFromArg != null && CONTROL_CHAR_RE.containsMatchIn(schemeFromArg)) return null

        val schemeMatch = SCHEME_PREFIX_RE.matchEntire(domainTrim)
        val embeddedScheme = schemeMatch?.groupValues?.get(1)?.lowercase(Locale.ROOT)
        // Guard against host:port being misidentified as a scheme (e.g. "localhost:8080")
        val isHostPort = embeddedScheme != null &&
            (embeddedScheme == "localhost" || embeddedScheme.contains('.')) &&
            schemeMatch.groupValues[2].matches(Regex("^\\d{1,5}(?:[/?#].*)?$"))

        val explicitScheme = when {
            embeddedScheme != null && !isHostPort -> embeddedScheme
            schemeFromArg != null -> schemeFromArg
            else -> null
        }

        // Reject conflicting explicit schemes (e.g. scheme="https" with domain="javascript:...")
        if (embeddedScheme != null && !isHostPort && schemeFromArg != null && embeddedScheme != schemeFromArg) {
            return null
        }

        if (explicitScheme != null && !isAllowedBrowserScheme(explicitScheme)) {
            return null
        }

        val hostname = LoginParser.extractHostname(domainTrim) ?: return null
        val isLoopback = LoginParser.isLoopbackHost(hostname)

        val effectiveScheme = when (explicitScheme) {
            "https" -> "https"
            "http" -> if (isLoopback) "http" else return null
            null -> if (isLoopback) "http" else "https"
            else -> return null
        }

        return ValidatedWebOrigin(
            scheme = effectiveScheme,
            hostname = hostname,
            origin = "$effectiveScheme://$hostname",
        )
    }

    private fun isAllowedBrowserScheme(scheme: String): Boolean {
        val lower = scheme.lowercase(Locale.ROOT)
        return lower == "https" || lower == "http"
    }

    private fun isSubtreeHiddenOrExcluded(node: AutofillNodeSnapshot): Boolean {
        if (node.visibility != AutofillNodeSnapshot.VISIBILITY_VISIBLE) return true
        if (!node.alpha.isFinite() || node.alpha <= MIN_VISIBLE_ALPHA) return true
        if (node.importantForAutofill == AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) {
            return true
        }
        val ariaHidden = node.htmlAttributes["aria-hidden"]?.trim()?.lowercase(Locale.ROOT)
        if (ariaHidden == "true") return true
        val style = node.htmlAttributes["style"]
        if (!style.isNullOrBlank() && HIDDEN_STYLE_RE.containsMatchIn(style)) return true
        return false
    }

    private fun isLeafSkippedByHoneypotOrGeometry(node: AutofillNodeSnapshot): Boolean {
        if (node.idKey.isBlank()) return true
        if (node.visibility != AutofillNodeSnapshot.VISIBILITY_VISIBLE) return true
        if (!node.alpha.isFinite() || node.alpha <= MIN_VISIBLE_ALPHA) return true
        if (node.width <= 0 || node.height <= 0) return true
        if (!node.isEnabled) return true
        if (node.importantForAutofill == AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_NO) return true
        if (node.importantForAutofill == AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) return true
        if (node.autofillType == AutofillNodeSnapshot.AUTOFILL_TYPE_NONE) return true

        val htmlType = node.htmlAttributes["type"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (htmlType in NON_FILLABLE_HTML_TYPES) return true

        // Check if this node even looks fillable (EditText, HTML input, or explicit autofillHints/inputType)
        val isHtmlInput = node.htmlTag.equals("input", ignoreCase = true)
        val isEditTextClass = node.className?.let { cls ->
            cls.contains("EditText", ignoreCase = true) ||
                cls.contains("AutoCompleteTextView", ignoreCase = true) ||
                cls.contains("TextInput", ignoreCase = true)
        } ?: false
        val hasExplicitHintOrInput = node.autofillHints.isNotEmpty() || node.inputType != 0
        if (!isHtmlInput && !isEditTextClass && !hasExplicitHintOrInput) {
            return true
        }

        if (hasDecoyOrNonLoginSignals(node)) return true
        return false
    }

    private fun hasDecoyOrNonLoginSignals(node: AutofillNodeSnapshot): Boolean {
        for (rawHint in node.autofillHints) {
            val clean = rawHint.trim().lowercase(Locale.ROOT)
            if (clean in DECOY_AUTOFILL_HINTS) return true
            if (containsDecoyToken(clean)) return true
        }

        val autocomplete = node.htmlAttributes["autocomplete"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (autocomplete.isNotEmpty()) {
            val acTokens = autocomplete.split(Regex("\\s+"))
            if (acTokens.any { it in DECOY_AUTOFILL_HINTS || containsDecoyToken(it) }) return true
        }

        val inspectedStrings = listOfNotNull(
            node.idEntry,
            node.hint,
            node.contentDescription,
            node.htmlAttributes["name"],
            node.htmlAttributes["id"],
            node.htmlAttributes["placeholder"],
            node.htmlAttributes["aria-label"],
            node.htmlAttributes["class"],
        )
        for (raw in inspectedStrings) {
            if (containsDecoyToken(raw)) return true
        }

        // Negative tabIndex on HTML inputs is a common honeypot/offscreen trap when paired with tiny size
        val tabIndex = node.htmlAttributes["tabindex"]?.trim()?.toIntOrNull()
        if (tabIndex != null && tabIndex < 0 && (node.width <= 4 || node.height <= 4)) {
            return true
        }

        return false
    }

    private fun containsDecoyToken(raw: String): Boolean {
        if (raw.isBlank()) return false
        val lower = raw.lowercase(Locale.ROOT)
        if (lower.contains("honeypot") || lower.contains("honey_pot") || lower.contains("honey-pot")) {
            return true
        }
        val tokens = CAMEL_SPLIT_RE.split(raw)
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
        return tokens.any { it in DECOY_TOKENS }
    }

    /**
     * Classify a visible, non-decoy fillable node into `(ParsedAutofillField, isGenericFallback)` or `null`.
     */
    private fun classifyNode(
        node: AutofillNodeSnapshot,
        isVerifiedBrowser: Boolean,
    ): Pair<ParsedAutofillField, Boolean>? {
        val currentText = (node.autofillValueText ?: node.text)?.takeIf { it.isNotEmpty() }
        val focusBonus = if (node.isFocused) 5 else 0

        val normalizedHints = node.autofillHints.map { it.trim().lowercase(Locale.ROOT) }
        val htmlType = node.htmlAttributes["type"]?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val autocompleteTokens = node.htmlAttributes["autocomplete"]
            ?.trim()
            ?.lowercase(Locale.ROOT)
            ?.split(Regex("\\s+"))
            ?.filter { it.isNotEmpty() }
            .orEmpty()

        val labelBag = listOfNotNull(
            node.idEntry,
            node.hint,
            node.contentDescription,
            node.htmlAttributes["name"],
            node.htmlAttributes["id"],
            node.htmlAttributes["placeholder"],
            node.htmlAttributes["aria-label"],
        ).joinToString(" ")

        // 1. OTP / 2FA detection (check BEFORE password/username so "one-time-code" isn't misclassified)
        val isExplicitOtpHint = normalizedHints.any {
            it == "smsotpcode" || it == "2faappotpcode" || it == "otpcode" || it == "one-time-code"
        } || "one-time-code" in autocompleteTokens
        if (isExplicitOtpHint) {
            return ParsedAutofillField(
                idKey = node.idKey,
                kind = AutofillFieldKind.OTP_CODE,
                currentText = currentText,
                score = 100 + focusBonus,
                isFocused = node.isFocused,
            ) to false
        }
        if (OTP_HINT_RE.containsMatchIn(labelBag) && !isPasswordInputType(node.inputType) && htmlType != "password") {
            return ParsedAutofillField(
                idKey = node.idKey,
                kind = AutofillFieldKind.OTP_CODE,
                currentText = currentText,
                score = 75 + focusBonus,
                isFocused = node.isFocused,
            ) to false
        }

        // 2. Password detection
        val isExplicitPasswordHint = normalizedHints.any {
            it == "password" || it == "newpassword" || it == "current-password" || it == "new-password"
        } || "current-password" in autocompleteTokens || "new-password" in autocompleteTokens
        val isPasswordInput = isPasswordInputType(node.inputType) || htmlType == "password"
        val matchesPasswordLabel = PASSWORD_HINT_RE.containsMatchIn(labelBag)

        if (isExplicitPasswordHint || isPasswordInput || matchesPasswordLabel) {
            val isConfirmField = labelBag.contains("confirm", ignoreCase = true) ||
                labelBag.contains("repeat", ignoreCase = true) ||
                labelBag.contains("retype", ignoreCase = true)
            var score = when {
                isExplicitPasswordHint && isPasswordInput -> 110
                isPasswordInput -> 100
                isExplicitPasswordHint -> 95
                else -> 70
            }
            if (isConfirmField) score -= 25
            return ParsedAutofillField(
                idKey = node.idKey,
                kind = AutofillFieldKind.PASSWORD,
                currentText = currentText,
                score = score + focusBonus,
                isFocused = node.isFocused,
            ) to false
        }

        // 3. Username / Email detection
        val isExplicitUsernameHint = normalizedHints.any {
            it == "username" || it == "newusername" || it == "emailaddress" || it == "email"
        } || "username" in autocompleteTokens || "email" in autocompleteTokens
        val isEmailInput = isEmailInputType(node.inputType) || htmlType == "email"
        val matchesUsernameLabel = USERNAME_HINT_RE.containsMatchIn(labelBag)
        val matchesPhoneLogin = (normalizedHints.any { it == "phonenumber" || it == "phone" } ||
            PHONE_LOGIN_HINT_RE.containsMatchIn(labelBag)) &&
            (labelBag.contains("login", ignoreCase = true) ||
                labelBag.contains("sign", ignoreCase = true) ||
                labelBag.contains("account", ignoreCase = true) ||
                labelBag.contains("user", ignoreCase = true))

        if (isExplicitUsernameHint || isEmailInput || matchesUsernameLabel || matchesPhoneLogin) {
            val score = when {
                isExplicitUsernameHint -> 100
                isEmailInput -> 90
                matchesUsernameLabel -> 80
                else -> 65
            }
            return ParsedAutofillField(
                idKey = node.idKey,
                kind = AutofillFieldKind.USERNAME,
                currentText = currentText,
                score = score + focusBonus,
                isFocused = node.isFocused,
            ) to false
        }

        // 4. Generic visible editable text input fallback (only activated when paired before a password field)
        val isEditableText = (node.htmlTag.equals("input", ignoreCase = true) && (htmlType.isEmpty() || htmlType == "text")) ||
            ((node.inputType and AutofillNodeSnapshot.TYPE_MASK_CLASS) == AutofillNodeSnapshot.TYPE_CLASS_TEXT) ||
            (node.className?.contains("EditText", ignoreCase = true) == true && !isVerifiedBrowser)
        if (isEditableText && node.isFocusable) {
            return ParsedAutofillField(
                idKey = node.idKey,
                kind = AutofillFieldKind.USERNAME,
                currentText = currentText,
                score = 30 + focusBonus,
                isFocused = node.isFocused,
            ) to true
        }

        return null
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        if (inputType == 0) return false
        val cls = inputType and AutofillNodeSnapshot.TYPE_MASK_CLASS
        val variation = inputType and AutofillNodeSnapshot.TYPE_MASK_VARIATION
        return when (cls) {
            AutofillNodeSnapshot.TYPE_CLASS_TEXT -> variation == AutofillNodeSnapshot.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == AutofillNodeSnapshot.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == AutofillNodeSnapshot.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            AutofillNodeSnapshot.TYPE_CLASS_NUMBER -> variation == AutofillNodeSnapshot.TYPE_NUMBER_VARIATION_PASSWORD
            else -> false
        }
    }

    private fun isEmailInputType(inputType: Int): Boolean {
        if (inputType == 0) return false
        val cls = inputType and AutofillNodeSnapshot.TYPE_MASK_CLASS
        val variation = inputType and AutofillNodeSnapshot.TYPE_MASK_VARIATION
        return cls == AutofillNodeSnapshot.TYPE_CLASS_TEXT && (
            variation == AutofillNodeSnapshot.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == AutofillNodeSnapshot.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
            )
    }

    private fun selectBestField(items: List<CandidateFieldWithOrigin>): CandidateFieldWithOrigin? =
        items.maxWithOrNull(
            compareBy<CandidateFieldWithOrigin> { it.field.score }
                .thenBy { if (it.field.isFocused) 1 else 0 }
                .thenBy { -it.orderIndex },
        )

    private fun rejected(
        packageName: String,
        reason: String,
        isVerifiedBrowser: Boolean = false,
    ): ParsedAutofillRequest = ParsedAutofillRequest(
        isSupported = false,
        rejectionReason = reason,
        packageName = packageName,
        isVerifiedBrowser = isVerifiedBrowser,
    )
}
