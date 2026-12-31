package com.ddastoor.enotesmgr.autofill

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.login.ParsedLoginDraft
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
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
 * Immutable pre-parsed login record extracted once during autofill index construction.
 * Eliminates HTML/regex scanning during latency-critical `onFillRequest` calls.
 */
data class IndexedLoginRecord(
    val login: ParsedLoginDraft,
    val totpSpec: TotpSpec?,
    val rawTargets: List<String>,
    val displayTitle: String,
    val searchHaystackLower: String,
    val extractedHosts: Set<String> = emptySet(),
    val registrableDomains: Set<String> = emptySet(),
    val explicitAndroidPackages: Set<String> = emptySet(),
)

/**
 * Immutable pre-parsed vault entry stored in [AutofillSessionBridge]'s lock-free snapshot.
 */
data class IndexedAutofillEntry(
    val entry: AutofillVaultEntry,
    val entryId: String,
    val entryName: String,
    val entryNameLower: String,
    val logins: List<IndexedLoginRecord>,
    val androidAppPackages: Set<String>,
)

/**
 * Target-first hydration split separating likely target-matching entries (Tier-1)
 * from remaining background entries (Tier-2).
 */
data class PrioritizedEntrySplit(
    val tier1: List<DriveFileEntry>,
    val tier2: List<DriveFileEntry>,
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
    private val WHITESPACE_RE = Regex("\\s+")
    private val MASKED_BULLETS_RE = Regex("^[•*●▪◦]+$")
    private val ANDROID_APP_URI_RE = Regex(
        "(?<![A-Za-z0-9])android(?:app)?://([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*)+)(?![A-Za-z0-9_.-])",
        RegexOption.IGNORE_CASE,
    )
    private val GENERIC_TARGET_TOKENS: Set<String> = setOf(
        "com", "org", "net", "io", "co", "in", "app", "android", "mobile", "client", "sig", "www",
    )

    private data class ScoredPriorityEntry(
        val entry: DriveFileEntry,
        val score: Int,
        val matchedKwLen: Int,
        val originalIndex: Int,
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
        "com.snapf.hdfcbank" to listOf("hdfcbank.com", "hdfcbank.co.in", "hdfc.bank.in"),
        "com.snapwork.hdfc" to listOf("hdfcbank.com", "hdfcbank.co.in", "hdfc.bank.in"),
        "com.hdfcbank.payzapp" to listOf("hdfcbank.com", "hdfcbank.co.in", "hdfc.bank.in"),
        "com.csam.icici.bank.imobile" to listOf("icicibank.com", "icici.bank.in"),
        "com.sbi.lotusintouch" to listOf("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
        "com.axis.mobile" to listOf("axisbank.com", "axisbank.co.in", "axis.bank.in"),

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
     * Linear-time O(N) stripper removing embedded `data:image/`, `data:audio/`, `data:video/`,
     * and `data:application/` URI payloads from rich-text note HTML without regex backtracking.
     * Surrounding HTML tags, login fields, usernames, passwords, URLs, and TOTP URIs are preserved intact.
     */
    internal fun stripEmbeddedMediaDataUris(content: String): String {
        if (!content.contains("data:", ignoreCase = true)) return content
        val len = content.length
        var sb: StringBuilder? = null
        var copiedUpTo = 0
        var searchPos = 0

        while (searchPos < len) {
            val idx = content.indexOf("data:", searchPos, ignoreCase = true)
            if (idx < 0) break
            val afterScheme = idx + 5
            val isMedia = content.regionMatches(afterScheme, "image/", 0, 6, ignoreCase = true) ||
                content.regionMatches(afterScheme, "audio/", 0, 6, ignoreCase = true) ||
                content.regionMatches(afterScheme, "video/", 0, 6, ignoreCase = true) ||
                content.regionMatches(afterScheme, "application/", 0, 12, ignoreCase = true)
            if (!isMedia) {
                searchPos = afterScheme
                continue
            }

            val builder = sb ?: StringBuilder(minOf(len, 4096)).also { sb = it }
            if (idx > copiedUpTo) {
                builder.append(content, copiedUpTo, idx)
            }
            var end = afterScheme
            while (end < len) {
                val ch = content[end]
                if (ch == '"' || ch == '\'' || ch == ')' || ch == '>' || ch == '<' || ch.isWhitespace()) {
                    break
                }
                end++
            }
            copiedUpTo = end
            searchPos = end
        }

        val builder = sb ?: return content
        if (copiedUpTo < len) {
            builder.append(content, copiedUpTo, len)
        }
        return builder.toString()
    }

    /**
     * Pre-parse an eligible non-sensitive vault entry ONCE into an immutable [IndexedAutofillEntry].
     * Returns `null` if the entry is ineligible (Sensitive, trashed, binary, PDF, or `data:` note).
     * Even when no logins are extracted, eligible entries are retained in the index so `snapshotEntries()`
     * and `entryCount` stay consistent with [AutofillSessionBridge] contracts.
     */
    fun indexEntry(entry: AutofillVaultEntry): IndexedAutofillEntry? {
        if (!isEntryEligibleForAutofill(entry)) return null

        val stripped = stripEmbeddedMediaDataUris(entry.plaintextContent)
        val extraction = LoginParser.parseLoginsFromNote(
            title = entry.entryName,
            htmlOrText = stripped,
            includeUnlabeled = true,
        )
        val androidAppPackages = extractAndroidAppPackages(stripped)
        val fallbackTotp = if (extraction.logins.size == 1 && extraction.logins[0].totpSpec == null) {
            extractFirstTotpFromContent(stripped)
        } else {
            null
        }

        val entryNameLower = entry.entryName.lowercase(Locale.ROOT)
        val totalLogins = extraction.logins.size
        val records = if (totalLogins == 0) {
            emptyList()
        } else {
            extraction.logins.map { login ->
                val effectiveTotp = login.totpSpec ?: fallbackTotp
                val rawTargets = listOfNotNull(
                    login.website.trim().takeIf { it.isNotEmpty() },
                    login.domain.trim().takeIf { it.isNotEmpty() },
                ).distinct()
                val displayTitle = buildDisplayTitle(
                    entryName = entry.entryName,
                    loginLabel = login.label,
                    totalLoginsInNote = totalLogins,
                )
                val searchHaystackLower = buildString {
                    append(entryNameLower)
                    if (login.website.isNotEmpty()) {
                        append('\n').append(login.website.lowercase(Locale.ROOT))
                    }
                    if (login.domain.isNotEmpty()) {
                        append('\n').append(login.domain.lowercase(Locale.ROOT))
                    }
                    if (login.username.isNotEmpty()) {
                        append('\n').append(login.username.lowercase(Locale.ROOT))
                    }
                    if (login.label.isNotEmpty()) {
                        append('\n').append(login.label.lowercase(Locale.ROOT))
                    }
                }
                val extractedHosts = LinkedHashSet<String>(rawTargets.size)
                val registrableDomains = LinkedHashSet<String>(rawTargets.size)
                val explicitAndroidPackages = LinkedHashSet<String>()
                for (raw in rawTargets) {
                    val lower = raw.lowercase(Locale.ROOT)
                    if (lower.startsWith("androidapp://")) {
                        val pkg = lower.removePrefix("androidapp://").substringBefore('/').trim()
                        if (pkg.isNotEmpty()) explicitAndroidPackages.add(pkg)
                    } else if (lower.startsWith("android://")) {
                        val pkg = lower.removePrefix("android://").substringBefore('/').trim()
                        if (pkg.isNotEmpty()) explicitAndroidPackages.add(pkg)
                    } else {
                        LoginParser.extractHostname(raw)?.lowercase(Locale.ROOT)?.let { extractedHosts.add(it) }
                        LoginParser.extractRegistrableDomain(raw)?.lowercase(Locale.ROOT)?.let { registrableDomains.add(it) }
                    }
                }
                IndexedLoginRecord(
                    login = login,
                    totpSpec = effectiveTotp,
                    rawTargets = rawTargets,
                    displayTitle = displayTitle,
                    searchHaystackLower = searchHaystackLower,
                    extractedHosts = if (extractedHosts.isEmpty()) emptySet() else extractedHosts,
                    registrableDomains = if (registrableDomains.isEmpty()) emptySet() else registrableDomains,
                    explicitAndroidPackages = if (explicitAndroidPackages.isEmpty()) emptySet() else explicitAndroidPackages,
                )
            }
        }

        return IndexedAutofillEntry(
            entry = entry,
            entryId = entry.entryId,
            entryName = entry.entryName,
            entryNameLower = entryNameLower,
            logins = records,
            androidAppPackages = androidAppPackages,
        )
    }

    /**
     * Match pre-parsed [IndexedAutofillEntry] records against a parsed autofill request with
     * ZERO HTML parsing or regex scanning of note bodies on the hot fill path.
     */
    fun matchIndexedCandidates(
        request: ParsedAutofillRequest,
        indexedEntries: Collection<IndexedAutofillEntry>,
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
        val curatedHosts = if (curatedDomains.isEmpty()) {
            emptySet()
        } else {
            curatedDomains.mapNotNull { LoginParser.extractHostname(it)?.lowercase(Locale.ROOT) }.toSet()
        }
        val curatedRegDomains = if (curatedDomains.isEmpty()) {
            emptySet()
        } else {
            curatedDomains.mapNotNull {
                LoginParser.extractRegistrableDomain(it)?.lowercase(Locale.ROOT)
                    ?: LoginParser.extractHostname(it)?.lowercase(Locale.ROOT)
            }.toSet()
        }
        val requestHost = if (request.isVerifiedBrowser) request.webDomain?.lowercase(Locale.ROOT) else null
        val requestRegDomain = if (requestHost != null) {
            LoginParser.extractRegistrableDomain(requestHost)?.lowercase(Locale.ROOT)
        } else {
            null
        }
        val targetForMatcher = if (request.isVerifiedBrowser) {
            request.webOrigin ?: return emptyList()
        } else {
            "androidapp://$targetPkg"
        }

        val candidates = ArrayList<AutofillMatchCandidate>()
        val seenKeys = HashSet<String>()

        for (indexed in indexedEntries) {
            if (indexed.entry.isSensitive || indexed.entry.isTrashed || indexed.entry.isBinary) continue
            if (indexed.logins.isEmpty()) continue

            val noteAndroidPackages = if (!request.isVerifiedBrowser) {
                indexed.androidAppPackages
            } else {
                emptySet()
            }

            for (record in indexed.logins) {
                val login = record.login
                val effectiveTotp = record.totpSpec
                if (!hasUsableCredentialForForm(login, effectiveTotp, request.formType)) continue

                val matchInfo = evaluateIndexedLoginMatch(
                    entryName = indexed.entryName,
                    record = record,
                    request = request,
                    targetPkg = targetPkg,
                    requestHost = requestHost,
                    requestRegDomain = requestRegDomain,
                    targetForMatcher = targetForMatcher,
                    curatedDomains = curatedDomains,
                    curatedHosts = curatedHosts,
                    curatedRegDomains = curatedRegDomains,
                    noteAndroidPackages = noteAndroidPackages,
                ) ?: continue

                val dedupKey = "${indexed.entryId}|${login.username.lowercase(Locale.ROOT)}|${login.password}"
                if (!seenKeys.add(dedupKey)) continue

                val displaySubtitle = buildSafeSubtitle(
                    username = login.username,
                    matchedDomain = matchInfo.second,
                    hasTotp = effectiveTotp != null,
                    requiresVerification = matchInfo.third,
                )

                candidates.add(
                    AutofillMatchCandidate(
                        entryId = indexed.entryId,
                        entryName = indexed.entryName,
                        username = login.username,
                        password = login.password,
                        totpSpec = effectiveTotp,
                        matchedDomain = matchInfo.second,
                        strength = matchInfo.first,
                        requiresOriginVerification = matchInfo.third,
                        displayTitle = record.displayTitle,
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
        val indexed = entries.mapNotNull { indexEntry(it) }
        return matchIndexedCandidates(request = request, indexedEntries = indexed, maxResults = maxResults)
    }

    /**
     * Extract all pre-indexed eligible login entries for manual picker search with ZERO HTML parsing.
     */
    fun extractAllEligibleLoginsFromIndex(
        indexedEntries: Collection<IndexedAutofillEntry>,
        query: String = "",
        formType: AutofillFormType = AutofillFormType.USERNAME_AND_PASSWORD,
        maxResults: Int = 25,
    ): List<AutofillMatchCandidate> {
        if (maxResults <= 0 || formType == AutofillFormType.NONE) return emptyList()
        val q = query.trim().lowercase(Locale.ROOT)
        val out = ArrayList<AutofillMatchCandidate>()
        for (indexed in indexedEntries) {
            if (indexed.entry.isSensitive || indexed.entry.isTrashed || indexed.entry.isBinary) continue
            if (indexed.logins.isEmpty()) continue
            appendMatchingIndexedLogins(
                indexed = indexed,
                queryLower = q,
                formType = formType,
                maxResults = maxResults,
                out = out,
            )
            if (out.size >= maxResults) return out
        }
        return out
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
        if (maxResults <= 0 || formType == AutofillFormType.NONE) return emptyList()
        val q = query.trim().lowercase(Locale.ROOT)
        val out = ArrayList<AutofillMatchCandidate>()
        for (entry in entries) {
            val indexed = indexEntry(entry) ?: continue
            if (indexed.logins.isEmpty()) continue
            appendMatchingIndexedLogins(
                indexed = indexed,
                queryLower = q,
                formType = formType,
                maxResults = maxResults,
                out = out,
            )
            if (out.size >= maxResults) return out
        }
        return out
    }

    private fun appendMatchingIndexedLogins(
        indexed: IndexedAutofillEntry,
        queryLower: String,
        formType: AutofillFormType,
        maxResults: Int,
        out: MutableList<AutofillMatchCandidate>,
    ) {
        for (record in indexed.logins) {
            val login = record.login
            val totp = record.totpSpec
            if (!hasUsableCredentialForForm(login, totp, formType)) continue
            if (queryLower.isNotEmpty() && !record.searchHaystackLower.contains(queryLower)) continue

            out.add(
                AutofillMatchCandidate(
                    entryId = indexed.entryId,
                    entryName = indexed.entryName,
                    username = login.username,
                    password = login.password,
                    totpSpec = totp,
                    matchedDomain = login.domain.ifBlank { login.website },
                    strength = AutofillMatchStrength.TITLE_BRAND_VERIFY,
                    requiresOriginVerification = true,
                    displayTitle = record.displayTitle,
                    displaySubtitle = buildSafeSubtitle(
                        username = login.username,
                        matchedDomain = login.domain.ifBlank { login.website },
                        hasTotp = totp != null,
                        requiresVerification = true,
                    ),
                ),
            )
            if (out.size >= maxResults) return
        }
    }

    /**
     * Extract lowercase brand, domain, and host keywords from an autofill request for
     * Tier-1 target-first decryption prioritization.
     */
    fun extractTargetKeywords(request: ParsedAutofillRequest?): List<String> {
        if (request == null) return emptyList()
        val keywords = LinkedHashSet<String>()

        fun addDomainKeywords(rawDomainOrOrigin: String?) {
            val clean = rawDomainOrOrigin?.trim().orEmpty()
            if (clean.isEmpty()) return
            val registrable = LoginParser.extractRegistrableDomain(clean)?.lowercase(Locale.ROOT)
            if (!registrable.isNullOrEmpty()) {
                keywords.add(registrable)
                val brand = registrable.substringBefore('.')
                if (brand.length >= 2 && brand !in GENERIC_TARGET_TOKENS) {
                    keywords.add(brand)
                }
            }
            val hostname = LoginParser.extractHostname(clean)?.lowercase(Locale.ROOT)
            if (!hostname.isNullOrEmpty()) {
                keywords.add(hostname)
            }
        }

        if (request.isVerifiedBrowser || !request.webDomain.isNullOrBlank() || !request.webOrigin.isNullOrBlank()) {
            addDomainKeywords(request.webDomain)
            addDomainKeywords(request.webOrigin)
        } else {
            val pkg = request.packageName.trim().lowercase(Locale.ROOT)
            if (pkg.isNotEmpty()) {
                for (dom in domainsForPackage(pkg)) {
                    addDomainKeywords(dom)
                }
                for (rawSeg in pkg.split('.', '_')) {
                    val seg = rawSeg.trim()
                    if (seg.length >= 3 && seg !in GENERIC_TARGET_TOKENS) {
                        keywords.add(seg)
                    }
                }
            }
        }

        return keywords.toList()
    }

    /**
     * Partition entries into Tier-1 (entry name case-insensitively matches any target keyword,
     * sorted by exact match > prefix match > substring match) and Tier-2 (all remaining entries
     * in their original order).
     */
    fun prioritizeEntriesForTarget(
        entries: List<DriveFileEntry>,
        targetRequest: ParsedAutofillRequest?,
    ): PrioritizedEntrySplit {
        if (targetRequest == null || entries.isEmpty()) {
            return PrioritizedEntrySplit(tier1 = emptyList(), tier2 = entries)
        }
        val keywords = extractTargetKeywords(targetRequest)
        if (keywords.isEmpty()) {
            return PrioritizedEntrySplit(tier1 = emptyList(), tier2 = entries)
        }

        val tier1Scored = ArrayList<ScoredPriorityEntry>()
        val tier2 = ArrayList<DriveFileEntry>(entries.size)

        for ((idx, entry) in entries.withIndex()) {
            val nameLower = entry.name.trim().lowercase(Locale.ROOT)
            var bestScore = 0
            var bestKwLen = 0
            if (nameLower.isNotEmpty()) {
                for (kw in keywords) {
                    val score = when {
                        nameLower == kw -> 3
                        nameLower.startsWith(kw) -> 2
                        nameLower.contains(kw) -> 1
                        else -> 0
                    }
                    if (score > bestScore || (score == bestScore && score > 0 && kw.length > bestKwLen)) {
                        bestScore = score
                        bestKwLen = kw.length
                    }
                }
            }
            if (bestScore > 0) {
                tier1Scored.add(
                    ScoredPriorityEntry(
                        entry = entry,
                        score = bestScore,
                        matchedKwLen = bestKwLen,
                        originalIndex = idx,
                    ),
                )
            } else {
                tier2.add(entry)
            }
        }

        tier1Scored.sortWith(
            compareByDescending<ScoredPriorityEntry> { it.score }
                .thenByDescending { it.matchedKwLen }
                .thenBy { it.originalIndex },
        )

        return PrioritizedEntrySplit(
            tier1 = tier1Scored.map { it.entry },
            tier2 = tier2,
        )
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
     * Find an existing pre-indexed non-sensitive note matching [candidate] with ZERO HTML parsing.
     */
    fun findExistingIndexedNoteForSave(
        candidate: AutofillSaveCandidate,
        indexedEntries: Collection<IndexedAutofillEntry>,
    ): AutofillVaultEntry? {
        val targetPkg = candidate.targetPackage.trim().lowercase(Locale.ROOT)
        val isNative = candidate.webOrigin == null
        val targetHost = candidate.webOrigin
            ?: domainsForPackage(targetPkg).firstOrNull()?.let { "https://$it" }
            ?: "androidapp://$targetPkg"
        val hints = if (isNative) domainsForPackage(targetPkg) else emptyList()
        val matchHosts = buildSet {
            LoginParser.extractHostname(targetHost)?.lowercase(Locale.ROOT)?.let { add(it) }
            for (h in hints) {
                LoginParser.extractHostname(h)?.lowercase(Locale.ROOT)?.let { add(it) }
            }
        }
        val matchRegDomains = buildSet {
            LoginParser.extractRegistrableDomain(targetHost)?.lowercase(Locale.ROOT)?.let { add(it) }
            for (h in hints) {
                LoginParser.extractRegistrableDomain(h)?.lowercase(Locale.ROOT)?.let { add(it) }
            }
        }

        for (indexed in indexedEntries) {
            if (indexed.entry.isSensitive || indexed.entry.isTrashed || indexed.entry.isBinary) continue
            if (
                matchesIndexedSaveCandidate(
                    indexed = indexed,
                    isNative = isNative,
                    targetPkg = targetPkg,
                    targetHost = targetHost,
                    hints = hints,
                    matchHosts = matchHosts,
                    matchRegDomains = matchRegDomains,
                )
            ) {
                return indexed.entry
            }
        }
        return null
    }

    /**
     * Find an existing non-sensitive note that matches an [AutofillSaveCandidate] (for "Update Existing Note").
     */
    fun findExistingNoteForSave(
        candidate: AutofillSaveCandidate,
        entries: List<AutofillVaultEntry>,
    ): AutofillVaultEntry? {
        val targetPkg = candidate.targetPackage.trim().lowercase(Locale.ROOT)
        val isNative = candidate.webOrigin == null
        val targetHost = candidate.webOrigin
            ?: domainsForPackage(targetPkg).firstOrNull()?.let { "https://$it" }
            ?: "androidapp://$targetPkg"
        val hints = if (isNative) domainsForPackage(targetPkg) else emptyList()
        val matchHosts = buildSet {
            LoginParser.extractHostname(targetHost)?.lowercase(Locale.ROOT)?.let { add(it) }
            for (h in hints) {
                LoginParser.extractHostname(h)?.lowercase(Locale.ROOT)?.let { add(it) }
            }
        }
        val matchRegDomains = buildSet {
            LoginParser.extractRegistrableDomain(targetHost)?.lowercase(Locale.ROOT)?.let { add(it) }
            for (h in hints) {
                LoginParser.extractRegistrableDomain(h)?.lowercase(Locale.ROOT)?.let { add(it) }
            }
        }

        for (entry in entries) {
            val indexed = indexEntry(entry) ?: continue
            if (
                matchesIndexedSaveCandidate(
                    indexed = indexed,
                    isNative = isNative,
                    targetPkg = targetPkg,
                    targetHost = targetHost,
                    hints = hints,
                    matchHosts = matchHosts,
                    matchRegDomains = matchRegDomains,
                )
            ) {
                return indexed.entry
            }
        }
        return null
    }

    private fun matchesIndexedSaveCandidate(
        indexed: IndexedAutofillEntry,
        isNative: Boolean,
        targetPkg: String,
        targetHost: String,
        hints: List<String>,
        matchHosts: Set<String>,
        matchRegDomains: Set<String>,
    ): Boolean {
        if (isNative && targetPkg in indexed.androidAppPackages) {
            return true
        }
        return indexed.logins.any { record ->
            if (isNative && targetPkg in record.explicitAndroidPackages) {
                return@any true
            }
            val possibleDomainMatch = record.extractedHosts.any { it in matchHosts } ||
                record.registrableDomains.any { it in matchRegDomains }
            if (!possibleDomainMatch) return@any false
            val urlCandidate = record.login.website.ifBlank { record.login.domain }
            urlCandidate.isNotBlank() && LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = urlCandidate,
                targetOriginOrHost = targetHost,
                appPackageHints = hints,
            )
        }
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

    private fun evaluateIndexedLoginMatch(
        entryName: String,
        record: IndexedLoginRecord,
        request: ParsedAutofillRequest,
        targetPkg: String,
        requestHost: String?,
        requestRegDomain: String?,
        targetForMatcher: String,
        curatedDomains: List<String>,
        curatedHosts: Set<String>,
        curatedRegDomains: Set<String>,
        noteAndroidPackages: Set<String> = emptySet(),
    ): Triple<AutofillMatchStrength, String, Boolean>? {
        val rawTargets = record.rawTargets

        // 1. Explicit androidapp://<pkg> exact match (O(1) pre-indexed set check)
        if (!request.isVerifiedBrowser) {
            if (targetPkg in noteAndroidPackages || targetPkg in record.explicitAndroidPackages) {
                return Triple(AutofillMatchStrength.EXACT_ANDROID_APP, targetPkg, false)
            }
        }

        // 2. Verified Browser web origin matching (O(1) pre-indexed host/registrable filter + strict confirmation)
        if (request.isVerifiedBrowser && requestHost != null) {
            if (rawTargets.isNotEmpty()) {
                val possibleMatch = requestHost in record.extractedHosts ||
                    (requestRegDomain != null && requestRegDomain in record.registrableDomains)
                if (!possibleMatch) return null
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
                return null
            }

            // Conservative title-brand fallback ONLY when note lacks an explicit different website
            val titleMatch = LoginParser.matchTitleBrandToHostname(entryName, requestHost)
            if (titleMatch.matched) {
                val displayDom = LoginParser.extractRegistrableDomain(requestHost) ?: requestHost
                return Triple(AutofillMatchStrength.TITLE_BRAND_VERIFY, displayDom, true)
            }
            return null
        }

        // 3. Native Android app matched via curated verified package -> official domains map (O(1) pre-filter)
        if (!request.isVerifiedBrowser && curatedDomains.isNotEmpty()) {
            if (rawTargets.isNotEmpty()) {
                val possibleMatch = record.registrableDomains.any { it in curatedRegDomains } ||
                    record.extractedHosts.any { it in curatedHosts }
                if (!possibleMatch) return null
                for (raw in rawTargets) {
                    if (LoginParser.domainsMatchForAutofill(raw, targetForMatcher, appPackageHints = curatedDomains)) {
                        val displayDom = LoginParser.extractRegistrableDomain(raw)
                            ?: curatedDomains.first()
                        return Triple(AutofillMatchStrength.CURATED_PACKAGE_DOMAIN, displayDom, false)
                    }
                }
                return null
            }

            // Conservative curated-domain brand match ONLY when note lacks an explicit different website
            for (officialDomain in curatedDomains) {
                val brandMatch = LoginParser.matchTitleBrandToHostname(entryName, officialDomain)
                if (brandMatch.matched) {
                    return Triple(AutofillMatchStrength.CURATED_PACKAGE_BRAND, officialDomain, false)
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
        val cleaned = WHITESPACE_RE.replace(CONTROL_CHAR_RE.replace(raw, " "), " ").trim()
        return if (cleaned.length > maxLen) cleaned.take(maxLen - 1) + "…" else cleaned
    }
}
