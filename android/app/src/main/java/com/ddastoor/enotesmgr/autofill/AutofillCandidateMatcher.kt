package com.ddastoor.enotesmgr.autofill

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.login.ParsedLoginDraft
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import java.util.Locale

/**
 * Volatile decrypted note snapshot fed to [AutofillCandidateMatcher].
 * Security invariant: Sensitive Notes, trashed notes, and binary/PDF notes are strictly excluded.
 */
data class AutofillVaultEntry(
    val entryId: String,
    val entryName: String,
    val plaintextContent: String,
    val isSensitive: Boolean = false,
    val isSensitiveUnlocked: Boolean = false,
    val isTrashed: Boolean = false,
    val isBinary: Boolean = false,
    val fileType: String = "richtext",
)

/**
 * Priority rank for autofill credential matches.
 */
enum class AutofillMatchStrength(val priority: Int) {
    EXACT_ANDROID_APP(100),
    EXACT_ORIGIN(95),
    REGISTRABLE_DOMAIN(85),
    CURATED_PACKAGE_DOMAIN(80),
    CURATED_PACKAGE_BRAND(60),
    TITLE_BRAND_VERIFY(40),
}

/**
 * Ranked autofill credential candidate safe for display in inline chips and dropdowns.
 * Security invariant: [displaySubtitle] NEVER contains the plaintext [password].
 */
data class AutofillMatchCandidate(
    val entryId: String,
    val entryName: String,
    val username: String,
    val password: String,
    val totpSpec: TotpSpec? = null,
    val matchedDomain: String = "",
    val strength: AutofillMatchStrength,
    val requiresOriginVerification: Boolean = false,
    val displayTitle: String,
    val displaySubtitle: String,
)

/**
 * Validated, sanitized credential payload captured from `AutofillService.onSaveRequest`
 * and held strictly in volatile RAM until the user explicitly confirms saving in `MainActivity`.
 */
data class AutofillSaveCandidate(
    val targetPackage: String,
    val webOrigin: String? = null,
    val websiteDisplay: String,
    val username: String,
    val password: String,
    val suggestedTitle: String,
    val capturedAtMs: Long,
)

/**
 * Anti-phishing autofill candidate matcher, curated Android package-to-domain registry,
 * live TOTP helper, and `SaveInfo` candidate validator.
 *
 * Security invariants:
 * - Strictly excludes Sensitive Notes (`entry.isSensitive` OR `SensitiveNote.isSensitiveContent`).
 * - Strictly skips trashed, binary, PDF, and `data:` notes.
 * - Uses [LoginParser.domainsMatchForAutofill] & conservative exact-package allowlisting so
 *   phishing lookalikes (`com.evil.chase`, `evil-chase.com`, `chase.com.evil.net`) NEVER match.
 * - NEVER places plaintext passwords into [AutofillMatchCandidate.displaySubtitle] or [AutofillMatchCandidate.displayTitle].
 */
object AutofillCandidateMatcher {

    const val DEFAULT_MAX_RESULTS: Int = 5
    private const val MAX_USERNAME_LEN: Int = 256
    private const val MAX_PASSWORD_LEN: Int = 1024
    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val MASKED_BULLETS_RE = Regex("^[•*●▪◦]+$")
    private val ANDROID_APP_URI_RE = Regex(
        "(?<![A-Za-z0-9])android(?:app)?://([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*)+)(?![A-Za-z0-9_.-])",
        RegexOption.IGNORE_CASE,
    )

    /**
     * Conservative, curated map of verified official Android package names -> official domains.
     * Lookalike packages (e.g. `com.evil.chase`) are intentionally NOT mapped and receive zero hints.
     */
    val CURATED_ANDROID_APP_DOMAINS: Map<String, List<String>> = mapOf(
        // Social & Communication
        "com.instagram.android" to listOf("instagram.com"),
        "com.facebook.katana" to listOf("facebook.com"),
        "com.facebook.orca" to listOf("facebook.com", "messenger.com"),
        "com.twitter.android" to listOf("x.com", "twitter.com"),
        "com.reddit.frontpage" to listOf("reddit.com"),
        "com.linkedin.android" to listOf("linkedin.com"),
        "com.slack" to listOf("slack.com"),
        "com.discord" to listOf("discord.com"),
        "com.whatsapp" to listOf("whatsapp.com"),
        "org.telegram.messenger" to listOf("telegram.org"),
        "com.zhiliaoapp.musically" to listOf("tiktok.com"),
        "com.ss.android.ugc.trill" to listOf("tiktok.com"),
        "com.pinterest" to listOf("pinterest.com"),
        "us.zoom.videomeetings" to listOf("zoom.us"),

        // Banking & Payments (US + India + Global)
        "com.chase.sig.android" to listOf("chase.com"),
        "com.infonow.bofa" to listOf("bankofamerica.com"),
        "com.wf.wellsfargomobile" to listOf("wellsfargo.com"),
        "com.citi.citimobile" to listOf("citi.com", "citibank.com"),
        "com.konylabs.capitalone" to listOf("capitalone.com"),
        "com.americanexpress.android.acctsvcs.us" to listOf("americanexpress.com"),
        "com.paypal.android.p2pmobile" to listOf("paypal.com"),
        "com.paypal.venmo" to listOf("venmo.com"),
        "com.coinbase.android" to listOf("coinbase.com"),
        "com.robinhood.android" to listOf("robinhood.com"),
        "com.stripe.android.dashboard" to listOf("stripe.com"),
        "com.snapf.hdfcbank" to listOf("hdfcbank.com", "hdfcbank.co.in"),
        "com.snapwork.hdfc" to listOf("hdfcbank.com", "hdfcbank.co.in"),
        "com.hdfcbank.payzapp" to listOf("hdfcbank.com", "hdfcbank.co.in"),
        "com.csam.icici.bank.imobile" to listOf("icicibank.com"),
        "com.sbi.lotusintouch" to listOf("sbi.co.in", "onlinesbi.sbi"),
        "com.axis.mobile" to listOf("axisbank.com", "axisbank.co.in"),

        // Developer, Cloud, Productivity & Shopping
        "com.github.android" to listOf("github.com"),
        "com.google.android.gm" to listOf("google.com"),
        "com.google.android.apps.docs" to listOf("google.com"),
        "com.google.android.youtube" to listOf("google.com", "youtube.com"),
        "com.google.android.gms" to listOf("google.com"),
        "com.amazon.mshop.android.shopping" to listOf("amazon.com", "amazon.in"),
        "in.amazon.mshop.android.shopping" to listOf("amazon.in", "amazon.com"),
        "com.amazon.avod.thirdpartyclient" to listOf("amazon.com", "primevideo.com"),
        "com.netflix.mediaclient" to listOf("netflix.com"),
        "com.dropbox.android" to listOf("dropbox.com"),
        "com.microsoft.office.outlook" to listOf("microsoft.com", "live.com", "outlook.com"),
        "com.microsoft.teams" to listOf("microsoft.com"),
        "com.apple.android.music" to listOf("apple.com", "icloud.com"),
        "com.spotify.music" to listOf("spotify.com"),
        "com.ubercab" to listOf("uber.com"),
        "com.airbnb.android" to listOf("airbnb.com"),
        "com.ebay.mobile" to listOf("ebay.com"),
        "com.walmart.android" to listOf("walmart.com"),
        "com.adobe.reader" to listOf("adobe.com"),
        "com.adobe.lrmobile" to listOf("adobe.com"),
        "com.atlassian.android.jira.core" to listOf("atlassian.com"),
        "com.notion.id" to listOf("notion.so"),
    )

    /**
     * Returns `true` ONLY for eligible non-sensitive, non-trashed, non-binary rich-text entries.
     * Sensitive Notes are STRICTLY excluded under all circumstances.
     */
    fun isEntryEligibleForAutofill(entry: AutofillVaultEntry): Boolean {
        if (entry.isSensitive) return false
        if (entry.isTrashed || entry.isBinary) return false
        val ft = entry.fileType.trim().lowercase(Locale.ROOT)
        if (ft.isNotEmpty() && ft != "richtext") return false
        val body = entry.plaintextContent
        if (body.isBlank()) return false
        if (SensitiveNote.isSensitiveContent(body)) return false
        if (body.trimStart().startsWith("data:", ignoreCase = true)) return false
        return true
    }

    /**
     * Curated verified domains for an official Android app package, or empty list for unknown/unverified apps.
     */
    fun domainsForPackage(packageName: String?): List<String> {
        val clean = packageName?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (clean.isEmpty()) return emptyList()
        return CURATED_ANDROID_APP_DOMAINS[clean].orEmpty()
    }

    /**
     * Match unlocked non-sensitive vault entries against a parsed autofill request.
     * Ranks exact `androidapp://` & exact web host > registrable domain > curated package domain >
     * conservative brand match, strictly excluding Sensitive Notes and phishing lookalikes.
     */
    fun matchCandidates(
        request: ParsedAutofillRequest,
        entries: List<AutofillVaultEntry>,
        maxResults: Int = DEFAULT_MAX_RESULTS,
    ): List<AutofillMatchCandidate> {
        if (!request.isSupported || request.formType == AutofillFormType.NONE || maxResults <= 0) {
            return emptyList()
        }
        if (request.packageName.equals(AutofillStructureParser.OWN_PACKAGE_NAME, ignoreCase = true)) {
            return emptyList()
        }

        val targetPkg = request.packageName.trim().lowercase(Locale.ROOT)
        val curatedDomains = if (!request.isVerifiedBrowser) domainsForPackage(targetPkg) else emptyList()
        val requestHost = if (request.isVerifiedBrowser) request.webDomain?.lowercase(Locale.ROOT) else null
        val targetForMatcher = if (request.isVerifiedBrowser) {
            request.webOrigin ?: return emptyList()
        } else {
            "androidapp://$targetPkg"
        }

        val candidates = ArrayList<AutofillMatchCandidate>()
        val seenKeys = HashSet<String>()

        for (entry in entries) {
            if (!isEntryEligibleForAutofill(entry)) continue

            val extraction = LoginParser.parseLoginsFromNote(
                title = entry.entryName,
                htmlOrText = entry.plaintextContent,
                includeUnlabeled = true,
            )
            if (extraction.logins.isEmpty()) continue

            val noteAndroidPackages = if (!request.isVerifiedBrowser) {
                extractAndroidAppPackages(entry.plaintextContent)
            } else {
                emptySet()
            }

            val fallbackTotp = if (extraction.logins.size == 1 && extraction.logins[0].totpSpec == null) {
                extractFirstTotpFromContent(entry.plaintextContent)
            } else {
                null
            }

            for (login in extraction.logins) {
                val effectiveTotp = login.totpSpec ?: fallbackTotp
                if (!hasUsableCredentialForForm(login, effectiveTotp, request.formType)) continue

                val matchInfo = evaluateLoginMatch(
                    entryName = entry.entryName,
                    login = login,
                    request = request,
                    targetPkg = targetPkg,
                    requestHost = requestHost,
                    targetForMatcher = targetForMatcher,
                    curatedDomains = curatedDomains,
                    noteAndroidPackages = noteAndroidPackages,
                ) ?: continue

                val dedupKey = "${entry.entryId}|${login.username.lowercase(Locale.ROOT)}|${login.password}"
                if (!seenKeys.add(dedupKey)) continue

                val displayTitle = buildDisplayTitle(
                    entryName = entry.entryName,
                    loginLabel = login.label,
                    totalLoginsInNote = extraction.logins.size,
                )
                val displaySubtitle = buildSafeSubtitle(
                    username = login.username,
                    matchedDomain = matchInfo.second,
                    hasTotp = effectiveTotp != null,
                    requiresVerification = matchInfo.third,
                )

                candidates.add(
                    AutofillMatchCandidate(
                        entryId = entry.entryId,
                        entryName = entry.entryName,
                        username = login.username,
                        password = login.password,
                        totpSpec = effectiveTotp,
                        matchedDomain = matchInfo.second,
                        strength = matchInfo.first,
                        requiresOriginVerification = matchInfo.third,
                        displayTitle = displayTitle,
                        displaySubtitle = displaySubtitle,
                    ),
                )
            }
        }

        return candidates
            .sortedWith(
                compareByDescending<AutofillMatchCandidate> { it.strength.priority }
                    .thenByDescending { if (it.username.isNotBlank() && it.password.isNotBlank()) 1 else 0 }
                    .thenByDescending { if (it.totpSpec != null) 1 else 0 }
                    .thenBy { it.displayTitle.lowercase(Locale.ROOT) },
            )
            .take(maxResults)
    }

    /**
     * Extract all non-sensitive login entries for manual picker search (strictly excluding Sensitive Notes).
     */
    fun extractAllEligibleLogins(
        entries: List<AutofillVaultEntry>,
        query: String = "",
        formType: AutofillFormType = AutofillFormType.USERNAME_AND_PASSWORD,
        maxResults: Int = 25,
    ): List<AutofillMatchCandidate> {
        val q = query.trim().lowercase(Locale.ROOT)
        val out = ArrayList<AutofillMatchCandidate>()
        for (entry in entries) {
            if (!isEntryEligibleForAutofill(entry)) continue
            val extraction = LoginParser.parseLoginsFromNote(
                title = entry.entryName,
                htmlOrText = entry.plaintextContent,
                includeUnlabeled = true,
            )
            val fallbackTotp = if (extraction.logins.size == 1 && extraction.logins[0].totpSpec == null) {
                extractFirstTotpFromContent(entry.plaintextContent)
            } else {
                null
            }
            for (login in extraction.logins) {
                val totp = login.totpSpec ?: fallbackTotp
                if (!hasUsableCredentialForForm(login, totp, formType)) continue
                val matchesQuery = q.isEmpty() ||
                    entry.entryName.lowercase(Locale.ROOT).contains(q) ||
                    login.website.lowercase(Locale.ROOT).contains(q) ||
                    login.domain.lowercase(Locale.ROOT).contains(q) ||
                    login.username.lowercase(Locale.ROOT).contains(q) ||
                    login.label.lowercase(Locale.ROOT).contains(q)
                if (!matchesQuery) continue

                out.add(
                    AutofillMatchCandidate(
                        entryId = entry.entryId,
                        entryName = entry.entryName,
                        username = login.username,
                        password = login.password,
                        totpSpec = totp,
                        matchedDomain = login.domain.ifBlank { login.website },
                        strength = AutofillMatchStrength.TITLE_BRAND_VERIFY,
                        requiresOriginVerification = true,
                        displayTitle = buildDisplayTitle(entry.entryName, login.label, extraction.logins.size),
                        displaySubtitle = buildSafeSubtitle(
                            username = login.username,
                            matchedDomain = login.domain.ifBlank { login.website },
                            hasTotp = totp != null,
                            requiresVerification = true,
                        ),
                    ),
                )
                if (out.size >= maxResults) return out
            }
        }
        return out
    }

    /**
     * Compute live TOTP code for a matched autofill candidate (for 2FA auto-copy or OTP field fill).
     */
    fun computeLiveTotp(
        candidate: AutofillMatchCandidate,
        timeMs: Long = System.currentTimeMillis(),
    ): String? {
        val spec = candidate.totpSpec ?: return null
        return runCatching { SmartNoteParser.computeTotpCode(spec, timeMs) }.getOrNull()
    }

    /**
     * Validate & sanitize credentials captured by `AutofillService.onSaveRequest`.
     * Rejects unsupported/self requests, empty passwords, placeholder bullet masks, control chars,
     * and oversized values.
     */
    fun buildSaveCandidate(
        parsed: ParsedAutofillRequest,
        usernameValue: String?,
        passwordValue: String?,
        nowMs: Long = System.currentTimeMillis(),
    ): AutofillSaveCandidate? {
        if (!parsed.isSupported) return null
        if (parsed.packageName.equals(AutofillStructureParser.OWN_PACKAGE_NAME, ignoreCase = true)) {
            return null
        }

        val cleanPassword = passwordValue?.trim().orEmpty()
        if (cleanPassword.isEmpty() || cleanPassword.length > MAX_PASSWORD_LEN) return null
        if (CONTROL_CHAR_RE.containsMatchIn(cleanPassword)) return null
        if (MASKED_BULLETS_RE.matches(cleanPassword)) return null

        val cleanUsername = usernameValue?.trim().orEmpty()
        if (cleanUsername.length > MAX_USERNAME_LEN) return null
        if (CONTROL_CHAR_RE.containsMatchIn(cleanUsername)) return null

        val websiteDisplay = when {
            parsed.isVerifiedBrowser && !parsed.webOrigin.isNullOrBlank() -> parsed.webOrigin
            !parsed.isVerifiedBrowser -> {
                val curated = domainsForPackage(parsed.packageName).firstOrNull()
                if (curated != null) "https://$curated" else "androidapp://${parsed.packageName}"
            }
            else -> return null
        }

        val suggestedTitle = buildSuggestedTitle(parsed, websiteDisplay)
        return AutofillSaveCandidate(
            targetPackage = parsed.packageName,
            webOrigin = parsed.webOrigin,
            websiteDisplay = websiteDisplay,
            username = cleanUsername,
            password = cleanPassword,
            suggestedTitle = suggestedTitle,
            capturedAtMs = nowMs,
        )
    }

    /**
     * Render a confirmed [AutofillSaveCandidate] as standard Login Template HTML compatible
     * with Web, Export CLI, LoginParser, and Rotate Password (#30).
     */
    fun formatLoginNoteHtml(candidate: AutofillSaveCandidate, noteTitle: String = candidate.suggestedTitle): String {
        val cleanWebsite = candidate.websiteDisplay.trim()
        if (cleanWebsite.startsWith("androidapp://", ignoreCase = true) ||
            cleanWebsite.startsWith("android://", ignoreCase = true)
        ) {
            val heading = escapeHtml(noteTitle.trim().ifEmpty { "Login / Account" })
            val siteEsc = escapeHtml(cleanWebsite)
            val userEsc = escapeHtml(candidate.username.trim())
            val passEsc = escapeHtml(candidate.password)
            return "<h3>$heading</h3>" +
                "<div><strong>Website:</strong> $siteEsc</div>" +
                "<div><strong>Username:</strong> $userEsc</div>" +
                "<div><strong>Password:</strong> <span class=\"secret-mask\">$passEsc</span></div>"
        }

        val draft = ParsedLoginDraft(
            label = noteTitle.ifBlank { "Login / Account" },
            website = cleanWebsite,
            domain = LoginParser.extractRegistrableDomain(cleanWebsite).orEmpty(),
            username = candidate.username,
            password = candidate.password,
        )
        return LoginParser.renderLoginTemplateHtml(
            entries = listOf(draft),
            noteTitle = noteTitle,
            preserveVerbatimBlock = false,
        )
    }

    /**
     * Find an existing non-sensitive note that matches an [AutofillSaveCandidate] (for "Update Existing Note").
     */
    fun findExistingNoteForSave(
        candidate: AutofillSaveCandidate,
        entries: List<AutofillVaultEntry>,
    ): AutofillVaultEntry? {
        val targetPkg = candidate.targetPackage.trim().lowercase(Locale.ROOT)
        val targetHost = candidate.webOrigin
            ?: domainsForPackage(targetPkg).firstOrNull()?.let { "https://$it" }
            ?: "androidapp://$targetPkg"
        val hints = if (candidate.webOrigin == null) domainsForPackage(targetPkg) else emptyList()

        for (entry in entries) {
            if (!isEntryEligibleForAutofill(entry)) continue
            if (candidate.webOrigin == null && targetPkg in extractAndroidAppPackages(entry.plaintextContent)) {
                return entry
            }
            val extracted = LoginParser.parseLoginsFromNote(entry.entryName, entry.plaintextContent)
            val matched = extracted.logins.any { login ->
                val urlCandidate = login.website.ifBlank { login.domain }
                urlCandidate.isNotBlank() && LoginParser.domainsMatchForAutofill(
                    entryUrlOrDomain = urlCandidate,
                    targetOriginOrHost = targetHost,
                    appPackageHints = hints,
                )
            }
            if (matched) return entry
        }
        return null
    }

    private fun extractAndroidAppPackages(content: String): Set<String> {
        if (!content.contains("android", ignoreCase = true)) return emptySet()
        val plain = HtmlCodec.extractPlainText(content)
        val out = LinkedHashSet<String>()
        for (match in ANDROID_APP_URI_RE.findAll(plain)) {
            val pkg = match.groupValues[1].trim().lowercase(Locale.ROOT)
            if (pkg.isNotEmpty()) out.add(pkg)
        }
        return out
    }

    private fun escapeHtml(raw: String): String = buildString(raw.length) {
        for (ch in raw) {
            when (ch) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&#39;")
                else -> append(ch)
            }
        }
    }

    private fun evaluateLoginMatch(
        entryName: String,
        login: ParsedLoginDraft,
        request: ParsedAutofillRequest,
        targetPkg: String,
        requestHost: String?,
        targetForMatcher: String,
        curatedDomains: List<String>,
        noteAndroidPackages: Set<String> = emptySet(),
    ): Triple<AutofillMatchStrength, String, Boolean>? {
        val rawTargets = listOfNotNull(
            login.website.trim().takeIf { it.isNotEmpty() },
            login.domain.trim().takeIf { it.isNotEmpty() },
        ).distinct()

        // 1. Explicit androidapp://<pkg> exact match (highest priority for native apps)
        if (!request.isVerifiedBrowser) {
            if (targetPkg in noteAndroidPackages) {
                return Triple(AutofillMatchStrength.EXACT_ANDROID_APP, targetPkg, false)
            }
            for (raw in rawTargets) {
                val lower = raw.lowercase(Locale.ROOT)
                if (lower == "androidapp://$targetPkg" || lower == "android://$targetPkg") {
                    return Triple(AutofillMatchStrength.EXACT_ANDROID_APP, targetPkg, false)
                }
            }
        }

        // 2. Verified Browser web origin matching (strict eTLD+1 / exact host / loopback via LoginParser)
        if (request.isVerifiedBrowser && requestHost != null) {
            for (raw in rawTargets) {
                if (LoginParser.domainsMatchForAutofill(raw, targetForMatcher)) {
                    val entryHost = LoginParser.extractHostname(raw)
                    val strength = if (entryHost != null && entryHost.equals(requestHost, ignoreCase = true)) {
                        AutofillMatchStrength.EXACT_ORIGIN
                    } else {
                        AutofillMatchStrength.REGISTRABLE_DOMAIN
                    }
                    val displayDom = LoginParser.extractRegistrableDomain(raw) ?: entryHost ?: requestHost
                    return Triple(strength, displayDom, false)
                }
            }

            // Conservative title-brand fallback ONLY when note lacks an explicit different website
            if (rawTargets.isEmpty()) {
                val titleMatch = LoginParser.matchTitleBrandToHostname(entryName, requestHost)
                if (titleMatch.matched) {
                    val displayDom = LoginParser.extractRegistrableDomain(requestHost) ?: requestHost
                    return Triple(AutofillMatchStrength.TITLE_BRAND_VERIFY, displayDom, true)
                }
            }
            return null
        }

        // 3. Native Android app matched via curated verified package -> official domains map
        if (!request.isVerifiedBrowser && curatedDomains.isNotEmpty()) {
            for (raw in rawTargets) {
                if (LoginParser.domainsMatchForAutofill(raw, targetForMatcher, appPackageHints = curatedDomains)) {
                    val displayDom = LoginParser.extractRegistrableDomain(raw)
                        ?: curatedDomains.first()
                    return Triple(AutofillMatchStrength.CURATED_PACKAGE_DOMAIN, displayDom, false)
                }
            }

            // Conservative curated-domain brand match ONLY when note lacks an explicit different website
            if (rawTargets.isEmpty()) {
                for (officialDomain in curatedDomains) {
                    val brandMatch = LoginParser.matchTitleBrandToHostname(entryName, officialDomain)
                    if (brandMatch.matched) {
                        return Triple(AutofillMatchStrength.CURATED_PACKAGE_BRAND, officialDomain, false)
                    }
                }
            }
        }

        return null
    }

    private fun hasUsableCredentialForForm(
        login: ParsedLoginDraft,
        totpSpec: TotpSpec?,
        formType: AutofillFormType,
    ): Boolean = when (formType) {
        AutofillFormType.USERNAME_ONLY -> login.username.isNotBlank()
        AutofillFormType.PASSWORD_ONLY -> login.password.isNotBlank()
        AutofillFormType.USERNAME_AND_PASSWORD -> login.username.isNotBlank() || login.password.isNotBlank()
        AutofillFormType.OTP_ONLY -> totpSpec != null
        AutofillFormType.NONE -> false
    }

    private fun extractFirstTotpFromContent(content: String): TotpSpec? {
        val plain = HtmlCodec.extractPlainText(content)
        for (line in plain.lineSequence()) {
            val parsed = SmartNoteParser.parseTotpLine(line)
            if (parsed != null) return parsed
        }
        return null
    }

    private fun buildDisplayTitle(
        entryName: String,
        loginLabel: String,
        totalLoginsInNote: Int,
    ): String {
        val cleanEntry = sanitizeDisplayText(entryName, maxLen = 42).ifEmpty { "Login" }
        val cleanLabel = sanitizeDisplayText(loginLabel, maxLen = 32)
        return if (
            totalLoginsInNote > 1 &&
            cleanLabel.isNotEmpty() &&
            !cleanLabel.equals(cleanEntry, ignoreCase = true)
        ) {
            "$cleanEntry · $cleanLabel"
        } else {
            cleanEntry
        }
    }

    /**
     * Build a safe subtitle that NEVER contains the plaintext password.
     */
    private fun buildSafeSubtitle(
        username: String,
        matchedDomain: String,
        hasTotp: Boolean,
        requiresVerification: Boolean,
    ): String {
        val base = sanitizeDisplayText(username, maxLen = 40)
            .ifEmpty { sanitizeDisplayText(matchedDomain, maxLen = 40) }
            .ifEmpty { "Tap to fill" }
        val tags = ArrayList<String>(2)
        if (hasTotp) tags.add("2FA")
        if (requiresVerification) tags.add("⚠ Verify")
        return if (tags.isEmpty()) base else "$base · ${tags.joinToString(" · ")}"
    }

    private fun buildSuggestedTitle(parsed: ParsedAutofillRequest, websiteDisplay: String): String {
        val reg = LoginParser.extractRegistrableDomain(websiteDisplay)
        if (!reg.isNullOrBlank()) {
            val brand = reg.substringBefore('.')
            if (brand.isNotEmpty()) {
                return brand.replaceFirstChar { it.titlecase(Locale.ROOT) }
            }
        }
        val pkgLeaf = parsed.packageName.substringAfterLast('.').ifBlank { "Login" }
        return pkgLeaf.replaceFirstChar { it.titlecase(Locale.ROOT) }
    }

    private fun sanitizeDisplayText(raw: String, maxLen: Int): String {
        if (raw.isBlank()) return ""
        val cleaned = CONTROL_CHAR_RE.replace(raw, " ")
            .replace(Regex("\\s+"), " ")
            .trim()
        return if (cleaned.length > maxLen) cleaned.take(maxLen - 1) + "…" else cleaned
    }
}
