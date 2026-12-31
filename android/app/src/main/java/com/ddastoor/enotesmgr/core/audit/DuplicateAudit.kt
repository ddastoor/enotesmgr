package com.ddastoor.enotesmgr.core.audit

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import java.net.URI
import java.text.Normalizer
import kotlin.math.min
import kotlin.math.roundToLong

enum class DuplicateReason(
    val wireName: String,
    val priority: Int,
    val label: String,
) {
    SAME_DOMAIN("same_domain", 1, "Same website domain"),
    SAME_USERNAME_SERVICE("same_username_service", 2, "Same username & service"),
    SIMILAR_TITLE("similar_title", 3, "Similar note titles"),
}

data class DuplicateNoteInput(
    val id: String,
    val name: String,
    val html: String = "",
    val isSensitive: Boolean = false,
    val isUnlocked: Boolean = false,
    val isBinary: Boolean = false,
)

data class DuplicateClusterItem(
    val id: String,
    val name: String,
    val domain: String,
    val username: String,
    val isSensitive: Boolean,
    val html: String,
)

data class DuplicateCluster(
    val id: String,
    val reason: DuplicateReason,
    val reasonLabel: String,
    val matchDetail: String,
    val items: List<DuplicateClusterItem>,
)

data class DuplicateAuditReport(
    val clusters: List<DuplicateCluster>,
    val scannedCount: Int,
    val skippedSensitiveCount: Int,
    val skippedBinaryCount: Int,
)

data class SafeMergePreview(
    val mergedTitle: String,
    val mergedHtml: String,
    val mergedLines: List<String>,
    val addedLineCount: Int,
    val deduplicatedLineCount: Int,
    val sourceIds: List<String>,
)

/**
 * Pure local Duplicate Login / Credential Detector and Safe Merge Preview engine
 * matching `www/js/lib/duplicateAudit.js`.
 * Zero network calls, RAM-only, strictly skips locked sensitive envelopes and binary uploads.
 */
object DuplicateAudit {
    private const val SIMILAR_TITLE_THRESHOLD: Double = 0.75

    private val CONTROL_CHAR_RE = Regex("[\\u0000-\\u001f\\u007f]")
    private val UNSAFE_SCHEME_SPAN_RE =
        Regex("(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem|otpauth):[^\\s]+", RegexOption.IGNORE_CASE)
    private val HTTP_URL_RE =
        Regex("(?<![A-Za-z0-9])https?://[^\\s<>\"'`]+", RegexOption.IGNORE_CASE)
    private val URL_LABEL_RE =
        Regex("^(?:website|url|site|login(?:\\s*url)?|portal|host(?:\\s*/\\s*endpoint)?|endpoint|link|app(?:\\s*url)?|web|domain)$", RegexOption.IGNORE_CASE)
    private val USERNAME_LABEL_RE =
        Regex("^(?:(?:login|account|app|web|portal|site|work|personal)\\s+)?(?:user\\s*(?:name|id)?|login(?:\\s*(?:id|name))?|e-?mail(?:\\s*(?:address|id))?|account\\s*(?:id|name)|customer\\s*id|member\\s*id|client\\s*id|handle|uid|id)$", RegexOption.IGNORE_CASE)
    private val NON_USERNAME_LABEL_RE =
        Regex("\\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|token|api\\s*key|2fa|totp|otp|authenticator|recovery|backup|card|cvv|cvc|pan|passport|ssn|aadhaar|url|website|link|phone|mobile|address|expiry|expires|issued)\\b", RegexOption.IGNORE_CASE)
    private val COPY_SUFFIX_RE = Regex("\\(\\s*(?:copy|backup|old|new)(?:\\s+\\d+)?\\s*\\)", RegexOption.IGNORE_CASE)
    private val COPY_TAIL_NUMBER_RE = Regex("\\bcopy\\s+\\d+\\b", RegexOption.IGNORE_CASE)
    private val SCHEME_RE = Regex("^([a-zA-Z][a-zA-Z0-9+.-]*):")
    private val PORT_AFTER_COLON_RE = Regex("^(\\d{1,5})(?:[/?#]|$)")
    private val IPV4_RE = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")
    private val VALID_HOST_CHARS_RE = Regex("^[a-z0-9.-]+$")
    private val VALID_TLD_RE = Regex("^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
    private val KV_LINE_RE = Regex("^([^:=\\n]{1,48}?)\\s*([:=])\\s*(.+)$")
    private val SCHEME_LINE_PREFIX_RE =
        Regex("^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):", RegexOption.IGNORE_CASE)
    private val TIME_KEY_RE = Regex("^\\d{1,2}$")
    private val TIME_VAL_RE = Regex("^\\d{2}")
    private val COMBINING_DIACRITICS_RE = Regex("[\\u0300-\\u036f]")

    private val TITLE_NOISE_WORDS: Set<String> = setOf(
        "copy", "old", "new", "backup", "bak", "archive", "archived",
        "login", "logins", "signin", "account", "accounts", "acct",
        "credential", "credentials", "creds", "password", "passwords", "passwd", "pwd",
        "note", "notes", "info", "details",
        "the", "of", "and", "for", "my", "a", "an", "to", "in", "on", "at",
    )

    private val GENERIC_CATEGORY_WORDS: Set<String> = setOf(
        "bank", "banking", "netbanking", "online", "web", "website", "site",
        "portal", "app", "mobile", "mail", "email", "service", "services",
        "official", "main", "primary", "com", "net", "org", "io", "co", "in",
    )

    private val PLACEHOLDER_USERNAMES: Set<String> = setOf(
        "username", "user", "your-username", "your_username", "your username",
        "email", "your-email", "your_email", "your email", "email@example.com",
        "user@example.com", "name@example.com", "your-email@example.com",
        "login", "account", "tbd", "todo", "n/a", "na", "none", "placeholder",
    )

    private val TWO_PART_PUBLIC_SUFFIXES: Set<String> = setOf(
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

    /**
     * Normalize a raw URL or hostname to its registrable domain (e.g.
     * `"https://www.hdfcbank.com/login"` -> `"hdfcbank.com"`,
     * `"netbanking.hdfcbank.co.in"` -> `"hdfcbank.co.in"`,
     * `"bank.com:443"` -> `"bank.com"`,
     * `"localhost:8443"` -> `"localhost:8443"`).
     * Returns `null` for bare `"localhost"`, bare public suffixes (`"co.in"`),
     * emails, unsafe schemes, control characters, or invalid hostnames.
     */
    fun normalizeDomainForAudit(rawUrlOrHost: String?): String? {
        if (rawUrlOrHost == null || CONTROL_CHAR_RE.containsMatchIn(rawUrlOrHost)) return null
        val trimmed = rawUrlOrHost.trim()
        if (trimmed.isEmpty()) return null

        val schemeMatch = SCHEME_RE.find(trimmed)
        val afterColon = if (schemeMatch != null) trimmed.substring(schemeMatch.value.length) else ""
        val portMatch = if (schemeMatch != null) PORT_AFTER_COLON_RE.find(afterColon) else null
        val portNum = portMatch?.groupValues?.get(1)?.toIntOrNull()?.takeIf { it in 1..65535 }

        val isLocalhostWithPort = schemeMatch != null &&
            schemeMatch.groupValues[1].equals("localhost", ignoreCase = true) &&
            portNum != null
        val isSchemelessHostPort = schemeMatch != null &&
            (schemeMatch.groupValues[1].contains('.') || isLocalhostWithPort) &&
            portNum != null

        val candidateUrl: String
        if (schemeMatch != null && !isSchemelessHostPort) {
            val scheme = schemeMatch.groupValues[1].lowercase()
            if (scheme != "http" && scheme != "https") return null
            candidateUrl = trimmed
        } else {
            val authority = trimmed.removePrefix("//").substringBefore('/').substringBefore('?').substringBefore('#')
            if (trimmed.any { it.isWhitespace() } || authority.contains('@')) return null
            candidateUrl = if (trimmed.startsWith("//")) "https:$trimmed" else "https://$trimmed"
        }

        val parsedHostAndPort = extractHostAndPort(candidateUrl) ?: return null
        val hostname = parsedHostAndPort.first.lowercase().trimEnd('.')
        val parsedPort = parsedHostAndPort.second
        if (hostname.isEmpty()) return null

        // Preserve explicit localhost:<port> (e.g. localhost:8443) while rejecting bare "localhost".
        if (hostname == "localhost") {
            return if (parsedPort != null) "localhost:$parsedPort" else null
        }

        if (isValidIpv4(hostname)) return hostname

        if (!hostname.contains('.') || !VALID_HOST_CHARS_RE.matches(hostname)) return null

        val parts = hostname.split('.')
        if (parts.size < 2 || parts.any { it.isEmpty() || it.startsWith('-') || it.endsWith('-') }) {
            return null
        }

        val tld = parts.last()
        if (!VALID_TLD_RE.matches(tld)) return null

        val lastTwo = "${parts[parts.size - 2]}.$tld"
        if (lastTwo in TWO_PART_PUBLIC_SUFFIXES) {
            if (parts.size < 3) return null
            return "${parts[parts.size - 3]}.$lastTwo"
        }
        return lastTwo
    }

    /**
     * Normalize a note title into lowercase identifying tokens, stripping accents,
     * punctuation, copy/version markers, and generic boilerplate noise words.
     */
    fun normalizeTitleTokens(title: String?): List<String> {
        if (title.isNullOrBlank()) return emptyList()
        var normalized = Normalizer.normalize(title, Normalizer.Form.NFKD)
        normalized = COMBINING_DIACRITICS_RE.replace(normalized, "").lowercase()
        normalized = COPY_SUFFIX_RE.replace(normalized, " ")
        normalized = COPY_TAIL_NUMBER_RE.replace(normalized, " ")
        normalized = normalized.replace("'", "").replace("\u2019", "")
        normalized = normalized.replace(Regex("[^a-z0-9]+"), " ").trim()
        if (normalized.isEmpty()) return emptyList()

        val seen = HashSet<String>()
        val filtered = ArrayList<String>()
        for (tok in normalized.split(Regex("\\s+"))) {
            if (tok.isEmpty() || tok in TITLE_NOISE_WORDS) continue
            if (seen.add(tok)) filtered.add(tok)
        }
        return filtered
    }

    /**
     * Compute title similarity in `[0.0, 1.0]` combining normalized token Jaccard,
     * distinctive brand-token containment, and Levenshtein typo ratio while preventing
     * false positives on distinct brands sharing only generic category words.
     */
    fun computeTitleSimilarity(a: String?, b: String?): Double {
        val tokensA = normalizeTitleTokens(a)
        val tokensB = normalizeTitleTokens(b)
        if (tokensA.isEmpty() || tokensB.isEmpty()) return 0.0

        if (tokensA.joinToString("") == tokensB.joinToString("")) return 1.0

        val setA = tokensA.toSet()
        val setB = tokensB.toSet()
        val interCount = setA.count { it in setB }
        val unionCount = setA.size + setB.size - interCount
        val jaccard = if (unionCount > 0) interCount.toDouble() / unionCount else 0.0

        val distA = tokensA.filter { it !in GENERIC_CATEGORY_WORDS }
        val distB = tokensB.filter { it !in GENERIC_CATEGORY_WORDS }
        if (distA.isEmpty() || distB.isEmpty()) {
            return round4(jaccard * 0.5)
        }

        val distSetA = distA.toSet()
        val distSetB = distB.toSet()
        val distInter = distSetA.count { it in distSetB }
        val distUnion = distSetA.size + distSetB.size - distInter
        val distJaccard = if (distUnion > 0) distInter.toDouble() / distUnion else 0.0

        if (distInter == 0) {
            if (distA.size == 1 && distB.size == 1) {
                val s1 = distA[0]
                val s2 = distB[0]
                val minLen = minOf(s1.length, s2.length)
                val maxLen = maxOf(s1.length, s2.length)
                if (minLen >= 5 && maxLen > 0) {
                    val dist = levenshteinDistance(s1, s2)
                    val levRatio = 1.0 - dist.toDouble() / maxLen.toDouble()
                    if (levRatio >= 0.8) {
                        return round4(minOf(0.95, levRatio * (0.9 + 0.1 * jaccard)))
                    }
                }
            }
            return round4(minOf(0.35, jaccard * 0.5))
        }

        if (distJaccard == 1.0) {
            return round4(0.85 + 0.15 * jaccard)
        }

        val shorter = if (distA.size <= distB.size) distA else distB
        val longer = if (distA.size <= distB.size) distB else distA
        val longerSet = if (distA.size <= distB.size) distSetB else distSetA

        val isPrefix = shorter.indices.all { idx -> longer[idx] == shorter[idx] }
        val isSubset = shorter.all { it in longerSet }

        var score = 0.7 * distJaccard + 0.3 * jaccard
        if (isPrefix && shorter.size >= 2) {
            score = maxOf(score, 0.78)
        } else if (isPrefix && shorter.size == 1) {
            score = minOf(0.72, score + 0.15)
        } else if (isSubset && shorter.size >= 2) {
            score = maxOf(score, 0.76)
        }

        return round4(score.coerceIn(0.0, 1.0))
    }

    /**
     * Scan vault entries locally in RAM and group duplicate / near-duplicate login entries
     * into deduplicated clusters using Union-Find across 3 signals:
     *   1. [DuplicateReason.SAME_DOMAIN]
     *   2. [DuplicateReason.SAME_USERNAME_SERVICE]
     *   3. [DuplicateReason.SIMILAR_TITLE]
     *
     * Strictly skips locked sensitive entries and binary `data:` uploads.
     */
    fun findDuplicateLoginClusters(entries: List<DuplicateNoteInput>): DuplicateAuditReport {
        if (entries.isEmpty()) {
            return DuplicateAuditReport(
                clusters = emptyList(),
                scannedCount = 0,
                skippedSensitiveCount = 0,
                skippedBinaryCount = 0,
            )
        }

        var skippedSensitive = 0
        var skippedBinary = 0
        val profiles = ArrayList<NoteProfile>(entries.size)

        for (entry in entries) {
            if ((entry.isSensitive && !entry.isUnlocked) || SensitiveNote.isSensitiveContent(entry.html)) {
                skippedSensitive++
                continue
            }
            if (entry.isBinary || entry.html.trimStart().startsWith("data:")) {
                skippedBinary++
                continue
            }
            profiles.add(extractNoteProfile(entry))
        }

        val n = profiles.size
        if (n < 2) {
            return DuplicateAuditReport(
                clusters = emptyList(),
                scannedCount = n,
                skippedSensitiveCount = skippedSensitive,
                skippedBinaryCount = skippedBinary,
            )
        }

        data class Edge(val i: Int, val j: Int, val reason: DuplicateReason, val detail: String)

        val uf = UnionFind(n)
        val edges = ArrayList<Edge>()

        for (i in 0 until n) {
            val a = profiles[i]
            for (j in i + 1 until n) {
                val b = profiles[j]

                // Signal 1: same_domain
                val sharedDomain = a.domains.firstOrNull { it in b.domainSet }
                if (sharedDomain != null) {
                    uf.union(i, j)
                    edges.add(Edge(i, j, DuplicateReason.SAME_DOMAIN, sharedDomain))
                    continue
                }

                // Signal 2: same_username_service
                var sharedUserDisplay: String? = null
                for ((normUser, displayUser) in a.usernameMap) {
                    if (normUser in b.usernameMap) {
                        sharedUserDisplay = displayUser
                        break
                    }
                }
                if (sharedUserDisplay != null &&
                    a.distinctiveTokens.isNotEmpty() &&
                    b.distinctiveTokens.isNotEmpty() &&
                    a.distinctiveTokens.any { it in b.distinctiveSet }
                ) {
                    uf.union(i, j)
                    edges.add(Edge(i, j, DuplicateReason.SAME_USERNAME_SERVICE, sharedUserDisplay))
                    continue
                }

                // Signal 3: similar_title
                val sim = computeTitleSimilarity(a.name, b.name)
                if (sim >= SIMILAR_TITLE_THRESHOLD) {
                    uf.union(i, j)
                    edges.add(Edge(i, j, DuplicateReason.SIMILAR_TITLE, ""))
                }
            }
        }

        val componentMembers = LinkedHashMap<Int, MutableList<Int>>()
        for (i in 0 until n) {
            componentMembers.getOrPut(uf.find(i)) { ArrayList() }.add(i)
        }

        val componentEdges = LinkedHashMap<Int, MutableList<Edge>>()
        for (edge in edges) {
            componentEdges.getOrPut(uf.find(edge.i)) { ArrayList() }.add(edge)
        }

        val clusters = ArrayList<DuplicateCluster>()
        for ((root, memberIndices) in componentMembers) {
            if (memberIndices.size < 2) continue
            val compEdges = componentEdges[root].orEmpty()
            if (compEdges.isEmpty()) continue

            var bestReason = DuplicateReason.SIMILAR_TITLE
            for (edge in compEdges) {
                if (edge.reason.priority < bestReason.priority) {
                    bestReason = edge.reason
                }
            }

            val items = memberIndices
                .map { profiles[it] }
                .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
                .map { p ->
                    DuplicateClusterItem(
                        id = p.id,
                        name = p.name,
                        domain = p.primaryDomain,
                        username = p.primaryUsername,
                        isSensitive = p.isSensitive,
                        html = p.html,
                    )
                }

            val matchDetail = when (bestReason) {
                DuplicateReason.SAME_DOMAIN -> compEdges
                    .filter { it.reason == DuplicateReason.SAME_DOMAIN && it.detail.isNotEmpty() }
                    .map { it.detail }
                    .distinct()
                    .joinToString(", ")
                DuplicateReason.SAME_USERNAME_SERVICE -> compEdges
                    .filter { it.reason == DuplicateReason.SAME_USERNAME_SERVICE && it.detail.isNotEmpty() }
                    .map { it.detail }
                    .distinct()
                    .joinToString(", ")
                DuplicateReason.SIMILAR_TITLE -> {
                    val preview = items.take(3).joinToString(" / ") { it.name.ifBlank { "(Untitled)" } }
                    if (items.size > 3) "$preview (+${items.size - 3})" else preview
                }
            }

            val stableKey = items.map { it.id.ifEmpty { it.name } }.sorted().joinToString("|")
            clusters.add(
                DuplicateCluster(
                    id = "dup_${bestReason.wireName}_$stableKey",
                    reason = bestReason,
                    reasonLabel = bestReason.label,
                    matchDetail = matchDetail,
                    items = items,
                ),
            )
        }

        clusters.sortWith(
            compareBy<DuplicateCluster> { it.reason.priority }
                .thenByDescending { it.items.size }
                .thenBy(String.CASE_INSENSITIVE_ORDER) { it.matchDetail },
        )

        return DuplicateAuditReport(
            clusters = clusters,
            scannedCount = n,
            skippedSensitiveCount = skippedSensitive,
            skippedBinaryCount = skippedBinary,
        )
    }

    /**
     * Build a lossless Safe Merge preview combining the primary entry's content with
     * every unique line from secondary entries without duplicating identical lines or
     * dropping any unique information.
     */
    fun buildSafeMergePreview(
        items: List<DuplicateClusterItem>,
        primaryId: String? = null,
    ): SafeMergePreview {
        if (items.isEmpty()) {
            return SafeMergePreview(
                mergedTitle = "",
                mergedHtml = "",
                mergedLines = emptyList(),
                addedLineCount = 0,
                deduplicatedLineCount = 0,
                sourceIds = emptyList(),
            )
        }

        val primary = items.firstOrNull { primaryId != null && it.id == primaryId } ?: items.first()
        val secondaries = items.filterNot { it === primary }

        val primarySanitized = HtmlCodec.sanitizeHtml(primary.html)
        val primaryLines = LineDiff.htmlToDiffLines(primarySanitized)
        val seenNormalized = HashSet<String>()
        val mergedLines = ArrayList<String>(primaryLines.size)

        for (line in primaryLines) {
            val norm = normalizeLineKey(line)
            if (norm.isNotEmpty()) seenNormalized.add(norm)
            mergedLines.add(line)
        }

        val htmlOut = StringBuilder(primarySanitized)
        var addedLines = 0
        var deduplicatedLines = 0

        for (sec in secondaries) {
            val secLines = LineDiff.htmlToDiffLines(HtmlCodec.sanitizeHtml(sec.html))
            val uniqueForSec = ArrayList<String>()
            for (line in secLines) {
                val norm = normalizeLineKey(line)
                if (norm.isEmpty()) continue
                if (seenNormalized.add(norm)) {
                    uniqueForSec.add(line)
                    mergedLines.add(line)
                    addedLines++
                } else {
                    deduplicatedLines++
                }
            }
            if (uniqueForSec.isNotEmpty()) {
                val headingTitle = escapeHtml(sec.name.ifBlank { "Merged Entry" })
                if (htmlOut.isNotEmpty()) htmlOut.append("\n<hr>\n")
                htmlOut.append("<h4>Merged from ").append(headingTitle).append("</h4>\n")
                for (uLine in uniqueForSec) {
                    htmlOut.append("<div>").append(escapeHtml(uLine)).append("</div>\n")
                }
            }
        }

        return SafeMergePreview(
            mergedTitle = primary.name.ifBlank { "Merged Note" },
            mergedHtml = HtmlCodec.sanitizeHtml(htmlOut.toString().trim()),
            mergedLines = mergedLines,
            addedLineCount = addedLines,
            deduplicatedLineCount = deduplicatedLines,
            sourceIds = items.map { it.id },
        )
    }

    // ---- Internal Helpers ---------------------------------------------------

    private data class NoteProfile(
        val id: String,
        val name: String,
        val html: String,
        val isSensitive: Boolean,
        val domains: List<String>,
        val domainSet: Set<String>,
        val primaryDomain: String,
        val usernameMap: Map<String, String>,
        val primaryUsername: String,
        val distinctiveTokens: List<String>,
        val distinctiveSet: Set<String>,
    )

    private class UnionFind(n: Int) {
        private val parent = IntArray(n) { it }
        private val rank = IntArray(n)

        fun find(start: Int): Int {
            var x = start
            while (parent[x] != x) {
                parent[x] = parent[parent[x]]
                x = parent[x]
            }
            return x
        }

        fun union(a: Int, b: Int) {
            val ra = find(a)
            val rb = find(b)
            if (ra == rb) return
            when {
                rank[ra] < rank[rb] -> parent[ra] = rb
                rank[ra] > rank[rb] -> parent[rb] = ra
                else -> {
                    parent[rb] = ra
                    rank[ra]++
                }
            }
        }
    }

    private fun extractNoteProfile(entry: DuplicateNoteInput): NoteProfile {
        val name = entry.name.trim()
        val lines = LineDiff.htmlToDiffLines(entry.html)
        val labeledDomains = ArrayList<String>()
        val otherDomains = ArrayList<String>()
        val seenDomains = HashSet<String>()
        val usernameMap = LinkedHashMap<String, String>()

        for (line in lines) {
            if (line.isEmpty()) continue
            val kv = splitKeyValueLine(line)
            val isUrlLabeled = kv != null && URL_LABEL_RE.matches(kv.first)

            for (d in extractDomainsFromLine(line, kv)) {
                if (seenDomains.add(d)) {
                    if (isUrlLabeled) labeledDomains.add(d) else otherDomains.add(d)
                }
            }

            if (
                kv != null &&
                !SmartNoteParser.isPreviousPasswordLabel(kv.first) &&
                !NON_USERNAME_LABEL_RE.containsMatchIn(kv.first) &&
                USERNAME_LABEL_RE.matches(kv.first)
            ) {
                val rawUser = kv.second.trim()
                if (!isPlaceholderUsername(rawUser)) {
                    val normUser = rawUser.lowercase()
                    if (normUser !in usernameMap) {
                        usernameMap[normUser] = rawUser
                    }
                }
            }
        }

        val domains = labeledDomains + otherDomains
        val titleTokens = normalizeTitleTokens(name)
        val distinctive = titleTokens.filter { it !in GENERIC_CATEGORY_WORDS }

        return NoteProfile(
            id = entry.id,
            name = name,
            html = entry.html,
            isSensitive = entry.isSensitive,
            domains = domains,
            domainSet = domains.toSet(),
            primaryDomain = domains.firstOrNull().orEmpty(),
            usernameMap = usernameMap,
            primaryUsername = usernameMap.values.firstOrNull().orEmpty(),
            distinctiveTokens = distinctive,
            distinctiveSet = distinctive.toSet(),
        )
    }

    private fun extractDomainsFromLine(line: String, kv: Pair<String, String>?): List<String> {
        val domains = ArrayList<String>()
        val seen = HashSet<String>()
        fun pushDomain(d: String?) {
            if (d != null && seen.add(d)) domains.add(d)
        }

        val blocked = UNSAFE_SCHEME_SPAN_RE.findAll(line).map { it.range }.toList()
        for (m in HTTP_URL_RE.findAll(line)) {
            val rawUrl = trimTrailingUrlPunctuation(m.value)
            val start = m.range.first
            val end = start + rawUrl.length
            if (blocked.any { start < it.last + 1 && end > it.first }) continue
            pushDomain(normalizeDomainForAudit(rawUrl))
        }

        if (kv != null && URL_LABEL_RE.matches(kv.first)) {
            val firstTok = kv.second.split(Regex("\\s+")).firstOrNull().orEmpty()
            val valToken = trimTrailingUrlPunctuation(firstTok)
            if (valToken.isNotEmpty()) {
                pushDomain(normalizeDomainForAudit(valToken))
            }
        }
        return domains
    }

    private fun extractHostAndPort(url: String): Pair<String, Int?>? {
        // Parse authority directly so trailing-dot hosts like "https://example.org.:8080/a" work cleanly.
        val afterScheme = url.substringAfter("://", missingDelimiterValue = "")
        if (afterScheme.isEmpty()) return null
        val authEnd = afterScheme.indexOfAny(charArrayOf('/', '?', '#')).let {
            if (it < 0) afterScheme.length else it
        }
        val authority = afterScheme.substring(0, authEnd)
        if (authority.isEmpty() || authority.any { it.isWhitespace() }) return null
        val hostPort = authority.substringAfterLast('@')
        if (hostPort.isEmpty() || hostPort.startsWith('[')) return null

        val colonIdx = hostPort.indexOf(':')
        val host: String
        val port: Int?
        if (colonIdx >= 0) {
            host = hostPort.substring(0, colonIdx)
            val portStr = hostPort.substring(colonIdx + 1)
            if (portStr.isEmpty()) {
                port = null
            } else {
                val parsed = portStr.toIntOrNull() ?: return null
                if (parsed !in 0..65535) return null
                port = parsed
            }
        } else {
            host = hostPort
            port = null
        }

        // Cross-check with URI when no trailing dot to guard against malformed authorities.
        if (!host.endsWith('.')) {
            val checkUri = runCatching { URI(url) }.getOrNull() ?: return null
            if (checkUri.rawAuthority.isNullOrBlank()) return null
        }

        return host to port
    }

    private fun isValidIpv4(host: String): Boolean {
        if (!IPV4_RE.matches(host)) return false
        return host.split('.').all { octet ->
            val n = octet.toIntOrNull()
            n != null && n in 0..255
        }
    }

    private fun splitKeyValueLine(line: String): Pair<String, String>? {
        val trimmed = line.trim()
        if (trimmed.isEmpty() || SCHEME_LINE_PREFIX_RE.containsMatchIn(trimmed)) return null
        val m = KV_LINE_RE.matchEntire(trimmed) ?: return null
        val label = m.groupValues[1].trim()
        val sep = m.groupValues[2]
        val value = m.groupValues[3].trim()
        if (sep == ":" && value.startsWith("//")) return null
        if (sep == ":" && TIME_KEY_RE.matches(label) && TIME_VAL_RE.containsMatchIn(value)) return null
        if (label.isEmpty() || value.isEmpty()) return null
        return label to value
    }

    private fun trimTrailingUrlPunctuation(raw: String): String {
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
            break
        }
        return s
    }

    private fun isPlaceholderUsername(valStr: String): Boolean {
        val trimmed = valStr.trim()
        if (trimmed.length < 2) return true
        if (Regex("^[•●▪◦·*\\-_.]+$").matches(trimmed)) return true
        if (Regex("^<[^>]+>$").matches(trimmed) || Regex("^\\[[^\\]]+\\]$").matches(trimmed)) return true
        if (Regex("^(?:https?|ftp|mailto|tel|upi|otpauth):", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)) {
            return true
        }
        if (trimmed.contains("||")) return true
        if (trimmed.lowercase() in PLACEHOLDER_USERNAMES) return true
        return false
    }

    private fun levenshteinDistance(a: String, b: String): Int {
        val m = a.length
        val n = b.length
        if (m == 0) return n
        if (n == 0) return m

        var prev = IntArray(n + 1) { it }
        var curr = IntArray(n + 1)
        for (i in 1..m) {
            curr[0] = i
            val ca = a[i - 1]
            for (j in 1..n) {
                val cost = if (ca == b[j - 1]) 0 else 1
                curr[j] = min(min(prev[j] + 1, curr[j - 1] + 1), prev[j - 1] + cost)
            }
            val tmp = prev
            prev = curr
            curr = tmp
        }
        return prev[n]
    }

    private fun round4(v: Double): Double = (v * 10_000.0).roundToLong() / 10_000.0

    private fun normalizeLineKey(line: String): String =
        line.trim().replace(Regex("\\s+"), " ").lowercase()

    private fun escapeHtml(str: String): String =
        str.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
}
