package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.audit.AuditNoteInput
import com.ddastoor.enotesmgr.core.audit.BreachAudit
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.login.DomainMatchType
import com.ddastoor.enotesmgr.core.login.InteractiveLoginMapper
import com.ddastoor.enotesmgr.core.login.LoginConfidence
import com.ddastoor.enotesmgr.core.login.LoginFieldSlot
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.login.ParsedLoginDraft
import com.ddastoor.enotesmgr.core.login.RemainingBlockInput
import com.ddastoor.enotesmgr.core.login.VaultLoginScanInput
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LoginParserAndMapperTest {

    companion object {
        private const val RASTER_PNG_DATA_URL =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        private const val SAMPLE_AUDIO_DATA_URL =
            "data:audio/webm;base64,GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQRChYECGFOAZwH/////////"
        private const val NOTES_HEADER = "<div><strong>Notes:</strong></div>"
    }

    // ========================================================================
    // 1. Domain Parsing, Public Suffixes & Anti-Phishing
    // ========================================================================

    @Test
    fun loopbackHostAcceptsOnlyStrictLocalhostAndIpv4Loopback() {
        val valid = listOf("localhost", "LOCALHOST", "localhost.", " 127.0.0.1 ", "127.0.0.1")
        for (h in valid) {
            assertTrue("Expected isLoopbackHost($h) == true", LoginParser.isLoopbackHost(h))
        }

        val invalid = listOf(
            "::1", "[::1]", "127.0.0.2", "127.1", "0.0.0.0", "127.0.0.1.",
            "localhost.evil.com", "sub.localhost", "localhost:8000",
            "localhost\u0000", "local host", "", "   ", null,
        )
        for (h in invalid) {
            assertFalse("Expected isLoopbackHost($h) == false", LoginParser.isLoopbackHost(h))
        }
    }

    @Test
    fun validDomainsAndMultiLabelPublicSuffixesParseAccurately() {
        val cases = listOf(
            Triple("https://example.com", "example.com", "example.com"),
            Triple("http://LOGIN.EXAMPLE.COM:8080/auth?next=/home#top", "login.example.com", "example.com"),
            Triple("example.com.", "example.com", "example.com"),
            Triple("https://NETBANKING.HDFCBANK.CO.IN:8443/NetBanking/", "netbanking.hdfcbank.co.in", "hdfcbank.co.in"),
            Triple("hdfcbank.co.in", "hdfcbank.co.in", "hdfcbank.co.in"),
            Triple("portal.uidai.org.in.", "portal.uidai.org.in", "uidai.org.in"),
            Triple("https://incometax.gov.in/iec/foportal", "incometax.gov.in", "incometax.gov.in"),
            Triple("http://ONLINE.BARCLAYS.CO.UK:443/signin", "online.barclays.co.uk", "barclays.co.uk"),
            Triple("my.commbank.com.au/netbank", "my.commbank.com.au", "commbank.com.au"),
            Triple("https://auth.rakuten.co.jp.", "auth.rakuten.co.jp", "rakuten.co.jp"),
            Triple("internet.dbs.com.sg:443", "internet.dbs.com.sg", "dbs.com.sg"),
            Triple("https://acesso.ITAU.COM.BR/login", "acesso.itau.com.br", "itau.com.br"),
            Triple("a.b.c.hdfcbank.co.in:9443/path", "a.b.c.hdfcbank.co.in", "hdfcbank.co.in"),
            Triple("HTTPS://PORTAL.HDFCBANK.CO.IN:1/minport", "portal.hdfcbank.co.in", "hdfcbank.co.in"),
            Triple("https://maxport.example.com:65535/ok", "maxport.example.com", "example.com"),
            Triple("https://my.govt.nz.example.co.nz", "my.govt.nz.example.co.nz", "example.co.nz"),
            Triple("portal.iitb.ac.in", "portal.iitb.ac.in", "iitb.ac.in"),
            Triple("https://auth.example.co.za/signin", "auth.example.co.za", "example.co.za"),
            Triple("https://id.naver.co.kr/login", "id.naver.co.kr", "naver.co.kr"),
            Triple("https://portal.sat.gob.mx/app", "portal.sat.gob.mx", "sat.gob.mx"),
        )
        for ((input, expectedHost, expectedReg) in cases) {
            assertEquals("extractHostname($input)", expectedHost, LoginParser.extractHostname(input))
            assertEquals("extractRegistrableDomain($input)", expectedReg, LoginParser.extractRegistrableDomain(input))
        }

        // Loopback URLs extract exact loopback hostname and return null registrable domain
        val loopbacks = listOf(
            "http://localhost:8000/www/" to "localhost",
            "localhost:3000" to "localhost",
            "LOCALHOST." to "localhost",
            "http://127.0.0.1:8080/app" to "127.0.0.1",
            "127.0.0.1:5173" to "127.0.0.1",
            "https://127.0.0.1/login" to "127.0.0.1",
        )
        for ((input, expectedHost) in loopbacks) {
            assertEquals(expectedHost, LoginParser.extractHostname(input))
            assertNull(LoginParser.extractRegistrableDomain(input))
        }
        assertEquals("app.localhost", LoginParser.extractHostname("app.localhost"))
        assertNull(LoginParser.extractRegistrableDomain("app.localhost"))

        // normalizeUrlCandidate schemeless host:port & unsafe rejection
        val normPort = LoginParser.normalizeUrlCandidate("hdfcbank.co.in:8443/NetBanking")
        assertNotNull(normPort)
        assertEquals("https://hdfcbank.co.in:8443/NetBanking", normPort!!.website)
        assertEquals("hdfcbank.co.in", normPort.domain)
        assertEquals("hdfcbank.co.in", normPort.host)
        assertNull(LoginParser.normalizeUrlCandidate("javascript:alert(1)"))
        assertNull(LoginParser.normalizeUrlCandidate("data:text/html,<script>alert(1)</script>"))
        assertNull(LoginParser.normalizeUrlCandidate("file:///etc/passwd"))
        assertNull(LoginParser.normalizeUrlCandidate("alice@chase.com"))
    }

    @Test
    fun antiPhishingDomainAndAutofillMatchingRejectsAllLookalikesAndSpoofs() {
        // Positive matches
        val positivePairs = listOf(
            "chase.com" to "app.chase.com",
            "https://secure.chase.com/web/auth" to "https://chase.com",
            "netbanking.hdfcbank.co.in" to "hdfcbank.co.in",
            "hdfcbank.co.in" to "https://netbanking.hdfcbank.co.in:8443/NetBanking/",
            "cards.hdfcbank.co.in." to "HDFCBANK.CO.IN",
            "localhost" to "localhost:8000",
            "http://localhost:3000/login" to "http://LOCALHOST:9000/www/",
            "127.0.0.1" to "127.0.0.1:8080",
            "online.barclays.co.uk" to "https://barclays.co.uk/login",
            "login.commbank.com.au" to "www.commbank.com.au",
            "portal.incometax.gov.in" to "incometax.gov.in",
            "my.uidai.org.in" to "uidai.org.in",
            "now.hdfc.bank.in" to "https://netbanking.hdfc.bank.in/NetBanking/",
            "netbanking.hdfc.bank.in" to "hdfc.bank.in",
            "portal.bajaj.fin.in" to "bajaj.fin.in",
            "ib.itau.b.br" to "itau.b.br",
        )
        for ((entry, target) in positivePairs) {
            assertTrue("matchDomainToLogin($target, $entry)", LoginParser.matchDomainToLogin(target, entry))
            assertTrue("domainsMatchForAutofill($entry, $target)", LoginParser.domainsMatchForAutofill(entry, target))
        }

        // Strict anti-phishing rejections
        val phishingPairs = listOf(
            "chase.com" to "evil-chase.com",
            "chase.com" to "chase.com.evil.net",
            "chase.com" to "https://chase.com.evil.net/login",
            "bank.co.in" to "other.co.in",
            "hdfcbank.co.in" to "hdfcbank-login.co.in",
            "hdfcbank.co.in" to "hdfcbank.co.in.evil.com",
            "hdfcbank.com" to "myhdfcbank.com",
            "hdfcbank.com" to "evil-hdfcbank.com",
            "hdfcbank.co.in" to "hdfcbank.com",
            "now.hdfc.bank.in" to "omni.axis.bank.in",
            "now.hdfc.bank.in" to "retail.sbi.bank.in",
            "omni.axis.bank.in" to "retail.sbi.bank.in",
            "now.hdfc.bank.in" to "bank.in",
            "bank.in" to "bank.in",
            "portal.bajaj.fin.in" to "login.tata.fin.in",
            "fin.in" to "fin.in",
            "ib.itau.b.br" to "ib.bradesco.b.br",
            "b.br" to "b.br",
            "co.in" to "co.in",
            "co.uk" to "co.uk",
            "co.uk" to "barclays.co.uk",
            "localhost" to "127.0.0.1",
            "localhost" to "localhost.evil.com",
            "127.0.0.1" to "127.0.0.2",
            "192.168.1.1" to "192.168.1.1",
            "10.0.0.1" to "10.0.0.1",
            "[::1]" to "[::1]",
            "127.0.0.1" to "0x7f000001",
            "127.0.0.1" to "2130706433",
            "xn--hdfcbank-12a.com" to "xn--hdfcbank-12a.com",
            "sub.xn--p1ai.org" to "sub.xn--p1ai.org",
            "chase.com" to "https://chase.com@evil.com",
            "chase.com" to "alice@chase.com",
            "chase.com" to "javascript:alert(1)",
        )
        for ((entry, target) in phishingPairs) {
            assertFalse("anti-phishing matchDomainToLogin($target, $entry)", LoginParser.matchDomainToLogin(target, entry))
            assertFalse("anti-phishing domainsMatchForAutofill($entry, $target)", LoginParser.domainsMatchForAutofill(entry, target))
        }

        // Verified Android app package hints (Wave 4 AutofillService interop)
        assertTrue(
            LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = "https://secure.chase.com",
                targetOriginOrHost = "com.chase.sig.android",
                appPackageHints = listOf("chase.com"),
            ),
        )
        assertFalse(
            "Phishing entry must never match verified appPackageHints",
            LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = "https://evil-chase.com",
                targetOriginOrHost = "com.chase.sig.android",
                appPackageHints = listOf("chase.com"),
            ),
        )
        assertFalse(
            "Explicit mismatched web origin must NEVER be overridden by appPackageHints",
            LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = "https://chase.com",
                targetOriginOrHost = "https://chase.com.evil.net/login",
                appPackageHints = listOf("chase.com"),
            ),
        )
        assertTrue(
            LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = "androidapp://com.chase.sig.android",
                targetOriginOrHost = "com.chase.sig.android",
            ),
        )
        assertFalse(
            LoginParser.domainsMatchForAutofill(
                entryUrlOrDomain = "androidapp://com.chase.sig.android",
                targetOriginOrHost = "com.chase.sig.android.evil",
            ),
        )
    }

    @Test
    fun adversarialInvalidHostInputsReturnNull() {
        val bareSuffixes = listOf(
            "co.in", "org.in", "gov.in", "co.uk", "com.au", "co.jp",
            "com.sg", "com.br", "bank.in", "fin.in", "b.br",
            "https://bank.in/login", "https://fin.in/", "https://co.in/login", "https://co.uk.",
        )
        for (suffix in bareSuffixes) {
            assertNull("bare suffix $suffix", LoginParser.extractRegistrableDomain(suffix))
        }

        val badInputs = listOf(
            "192.168.1.1", "http://192.168.1.1:8080/admin", "10.0.0.1", "172.16.0.1", "127.0.0.2", "0.0.0.0",
            "[::1]", "http://[::1]:8000/", "::1", "http://[2001:db8::1]/",
            "0x7f000001", "http://0x7f000001/", "2130706433", "http://2130706433/",
            "127.1", "0177.0.0.1", "0x7f.0.0.1", "127.0.0.1.",
            "xn--hdfcbank-12a.com", "https://xn--hdfcbank-12a.com/login", "sub.xn--p1ai.org", "XN--80AK6AA92E.COM",
            "https://\u0430\u0440\u0440\u04cf\u0435.com", "hdfcbank\u3002co.in",
            "javascript:alert(1)", "javascript://hdfcbank.com/%0aalert(1)",
            "data:text/html,<script>alert(1)</script>", "file:///etc/passwd",
            "chrome://extensions", "chrome-extension://abcdefghijklmnop/popup.html",
            "about:blank", "mailto:a@b.com", "otpauth://totp/HDFC:alice?secret=JBSWY3DPEHPK3PXP",
            "ftp://hdfcbank.com/pub", "blob:https://hdfcbank.com/uuid", "vbscript:msgbox(1)",
            "alice@hdfcbank.com", "https://hdfcbank.com@evil.com", "https://user:pass@hdfcbank.com/login",
            "hdfcbank.co.in@evil.com", "https://hdfcbank.com\\@evil.com", "hdfcbank.com\\evil.com",
            "\\\\evil.com", "//evil.com", "/relative/path",
            "hdfcbank.com\u0000.evil.com", "hdfcbank.com\n", "hdfcbank.com\t", "hdfcbank .com",
            "hdfcbank.com:0", "hdfcbank.com:65536", "hdfcbank.com:abc", "hdfcbank.com::443",
            "hdfcbank..com", "-hdfcbank.com", "hdfcbank-.com", "hdfcbank.com..", "foo.123",
            "a".repeat(64) + ".com", ("a".repeat(50) + ".").repeat(5) + "com",
            "", "   ", null,
        )
        for (bad in badInputs) {
            assertNull("extractHostname($bad)", LoginParser.extractHostname(bad))
            assertNull("extractRegistrableDomain($bad)", LoginParser.extractRegistrableDomain(bad))
        }
    }

    @Test
    fun titleBrandMatchingAndDomainSearchScoringRespectSecurityInvariants() {
        val positive = listOf(
            Triple("HDFC Bank", "netbanking.hdfcbank.co.in", "hdfcbank"),
            Triple("HDFC Bank", "now.hdfc.bank.in", "hdfc"),
            Triple("Axis Bank", "omni.axis.bank.in", "axis"),
            Triple("HDFC", "hdfcbank.com", "hdfcbank"),
            Triple("GitHub", "github.com", "github"),
            Triple("My GitHub Personal Login", "gist.github.com", "github"),
            Triple("ICICI Bank", "icicibank.co.in", "icicibank"),
            Triple("Caf\u00e9's GitHub Credentials", "github.com", "github"),
        )
        for ((title, host, expectedBrand) in positive) {
            val res = LoginParser.matchTitleBrandToHostname(title, host)
            assertTrue(res.matched)
            assertEquals("title", res.matchType)
            assertEquals(expectedBrand, res.brand)
        }

        val rejected = listOf(
            "Bank" to "bank.com",
            "Login" to "login.com",
            "Portal" to "portal.co.in",
            "AB" to "ab.com",
            "SBI Bank" to "hdfcbank.com",
            "Axis Bank" to "now.hdfc.bank.in",
            "SBI - State Bank Of India" to "now.hdfc.bank.in",
            "HDFC Bank" to "bank.in",
            "HDFC Bank" to "hdfcbank-login.co.in",
            "HDFC" to "hdfcevil.com",
            "HDFC" to "hdfcbank.co.in.evil.com",
            "localhost" to "localhost",
            "HDFC" to "co.in",
            "HDFC" to "xn--hdfc-12a.com",
            "" to "github.com",
        )
        for ((title, host) in rejected) {
            val res = LoginParser.matchTitleBrandToHostname(title, host)
            assertFalse("Expected rejected ($title, $host)", res.matched)
            assertNull(res.brand)
        }

        // scoreDomainSearchMatch strict ranking: DOMAIN (3) > TITLE (2) > LITERAL (1) > NONE (0)
        val domainHit = LoginParser.scoreDomainSearchMatch(
            "netbanking.hdfcbank.co.in",
            "Banking Note",
            "<div>Website: https://hdfcbank.co.in/login</div><div>Username: alice</div><div>Password: Secret!1</div>",
        )
        val titleHit = LoginParser.scoreDomainSearchMatch(
            "netbanking.hdfcbank.co.in",
            "HDFC Bank",
            "<div>Customer ID: 55112233</div>",
        )
        val literalHit = LoginParser.scoreDomainSearchMatch(
            "hdfcbank.co.in",
            "Misc Travel Checklist",
            "<div>Remember to check hdfcbank.co.in forex card charges before flying</div>",
        )
        val noHit = LoginParser.scoreDomainSearchMatch(
            "hdfcbank.co.in",
            "Grocery List",
            "<div>Milk, Bread, Apples</div>",
        )
        assertEquals(3, domainHit.rank)
        assertEquals(DomainMatchType.DOMAIN, domainHit.matchType)
        assertEquals(2, titleHit.rank)
        assertEquals(DomainMatchType.TITLE, titleHit.matchType)
        assertEquals(1, literalHit.rank)
        assertEquals(DomainMatchType.LITERAL, literalHit.matchType)
        assertFalse(noHit.matched)
        assertEquals(0, noHit.rank)

        // Multi-line Website -> domain and standalone safe link earn rank 3
        val mlHit = LoginParser.scoreDomainSearchMatch("netbanking.hdfcbank.co.in", "My Note", "Website\nhdfcbank.co.in")
        assertEquals(3, mlHit.rank)
        assertEquals(DomainMatchType.DOMAIN, mlHit.matchType)

        val linkHit = LoginParser.scoreDomainSearchMatch(
            "hdfcbank.co.in",
            "Help Links",
            """<div><a href="https://portal.hdfcbank.co.in/help">Help</a></div>""",
        )
        assertEquals(3, linkHit.rank)

        // Hard security invariant: NEVER inspects locked Sensitive Note envelopes or binary data: payloads
        val lockedEnvelope = SensitiveNote.wrapSensitive("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=")
        val adversarialEnvelope = SensitiveNote.SENSITIVE_PREFIX + "Website: https://hdfcbank.co.in\nPassword: Secret"
        assertFalse(LoginParser.scoreDomainSearchMatch("hdfcbank.co.in", "Private Locker", lockedEnvelope).matched)
        assertFalse(LoginParser.scoreDomainSearchMatch("hdfcbank.co.in", "Private Locker", adversarialEnvelope).matched)
        assertFalse(
            LoginParser.scoreDomainSearchMatch(
                "hdfcbank.co.in",
                "Scanned Statement",
                "data:application/pdf;name=hdfcbank.co.in;base64,JVBERi0xLjQK",
            ).matched,
        )
    }

    // ========================================================================
    // 2. Smart Free-Flowing Login Parser (Labeled, Multi-Line, Unlabeled, Multi-Login)
    // ========================================================================

    @Test
    fun parsesUnlabeledThreeLineScreenshotBlockAndPreservesExtraLines() {
        val shotHtml = "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"

        // Conservative default (includeUnlabeled = false) does not guess unlabeled credentials
        val defaultRes = LoginParser.extractAllLoginsFromHtml(shotHtml, "Test Note")
        assertFalse(defaultRes.hasCredentials)
        assertTrue(defaultRes.logins.isEmpty())

        // Opt-in parseLoginsFromNote & buildLoginConversionPlan detect exact credentials
        val parsed = LoginParser.parseLoginsFromNote("Test Note", shotHtml)
        assertTrue(parsed.hasCredentials)
        assertFalse(parsed.isAlreadyLoginTemplate)
        assertEquals(1, parsed.logins.size)
        assertEquals("Ddastoor", parsed.logins[0].username)
        assertEquals("Pajuhf187", parsed.logins[0].password)
        assertEquals("", parsed.logins[0].website)
        assertTrue(parsed.logins[0].inferred)
        assertEquals(listOf("This is a test"), parsed.verbatimLines)
        assertEquals("This is a test", parsed.remainingVerbatimText)

        val plan = LoginParser.buildLoginConversionPlan(shotHtml, "Test Note")
        assertTrue(plan.canConvert)
        val verbatimSection = plan.html.substringAfter(NOTES_HEADER, "")
        assertTrue(verbatimSection.contains("This is a test"))
        assertFalse(verbatimSection.contains("Ddastoor"))
        assertFalse(verbatimSection.contains("Pajuhf187"))

        // 3-line unlabeled block with bare domain
        val threeLine = LoginParser.buildLoginConversionPlan("hdfcbank.co.in\nDdastoor\nPajuhf187", "Bank")
        assertTrue(threeLine.canConvert)
        assertEquals("https://hdfcbank.co.in", threeLine.logins[0].website)
        assertEquals("hdfcbank.co.in", threeLine.logins[0].domain)
        assertEquals("Ddastoor", threeLine.logins[0].username)
        assertEquals("Pajuhf187", threeLine.logins[0].password)
        assertTrue(threeLine.remainingBlocks.isEmpty())

        // Unlabeled email + password with preserved prose line
        val emailPlan = LoginParser.buildLoginConversionPlan("Some note\nalice@example.com\nS3cr3t!Pass", "Email Cred")
        assertTrue(emailPlan.canConvert)
        assertEquals("alice@example.com", emailPlan.logins[0].username)
        assertEquals("S3cr3t!Pass", emailPlan.logins[0].password)
        assertEquals(1, emailPlan.remainingBlocks.size)
        assertTrue(emailPlan.remainingBlocks[0].contains("Some note"))

        // Standalone .secret-mask & ||...|| unlabeled passwords
        val maskedHtml = """<div>Memo line</div><div>Ddastoor</div><div><span class="secret-mask">alphaonly</span></div>"""
        val maskedPlan = LoginParser.buildLoginConversionPlan(maskedHtml, "Masked")
        assertTrue(maskedPlan.canConvert)
        assertEquals("Ddastoor", maskedPlan.logins[0].username)
        assertEquals("alphaonly", maskedPlan.logins[0].password)

        val pipePlan = LoginParser.buildLoginConversionPlan("Memo line\nDdastoor\n||alphaonly||", "PipeMasked")
        assertTrue(pipePlan.canConvert)
        assertEquals("alphaonly", pipePlan.logins[0].password)
    }

    @Test
    fun parsesSameLineDashPairsMultilinePairsTablesListsAndBareEmailGrouping() {
        // Labeled same-line with colon, equals, AND spaced dash ("User ID - bob")
        val sameLineDash = listOf(
            "Website - https://chase.com",
            "User ID - bob",
            "Pass - s3cr3t!9",
            "2FA: otpauth://totp/Chase:bob?secret=JBSWY3DPEHPK3PXP&issuer=Chase",
        ).joinToString("\n")
        val dashRes = LoginParser.parseLoginsFromNote("Chase", sameLineDash, includeUnlabeled = false)
        assertTrue(dashRes.hasCredentials)
        assertEquals(1, dashRes.logins.size)
        assertEquals("chase.com", dashRes.logins[0].domain)
        assertEquals("bob", dashRes.logins[0].username)
        assertEquals("s3cr3t!9", dashRes.logins[0].password)
        assertEquals("JBSWY3DPEHPK3PXP", dashRes.logins[0].totpSpec?.secret)

        // Multi-line Label -> Value (no colons & with colons + host:port + 2FA)
        val mlNoColon = "Website\nhdfcbank.co.in\nUsername\nDdastoor\nPassword\nPajuhf187\nKeep this memo"
        val mlRes = LoginParser.extractAllLoginsFromHtml(mlNoColon, "ML")
        assertTrue(mlRes.hasCredentials)
        assertEquals("https://hdfcbank.co.in", mlRes.logins[0].website)
        assertEquals("Ddastoor", mlRes.logins[0].username)
        assertEquals("Pajuhf187", mlRes.logins[0].password)
        assertTrue(mlRes.remainingBlocks.joinToString("\n").contains("Keep this memo"))

        val mlColon = "Website:\nhdfcbank.co.in:8443\nLogin ID:\nDdastoor\nPassword:\nPajuhf187\n2FA:\nJBSWY3DPEHPK3PXP"
        val mlColonRes = LoginParser.extractAllLoginsFromHtml(mlColon, "MLColon")
        assertEquals("https://hdfcbank.co.in:8443", mlColonRes.logins[0].website)
        assertEquals("hdfcbank.co.in", mlColonRes.logins[0].domain)
        assertEquals("Ddastoor", mlColonRes.logins[0].username)
        assertEquals("Pajuhf187", mlColonRes.logins[0].password)
        assertEquals("JBSWY3DPEHPK3PXP", mlColonRes.logins[0].totpSpec?.secret)

        // Label followed by another label must NOT consume second label as value
        val ltlRes = LoginParser.extractAllLoginsFromHtml("Username:\nPassword:\nPajuhf187", "EmptyUser")
        assertEquals(1, ltlRes.logins.size)
        assertEquals("", ltlRes.logins[0].username)
        assertEquals("Pajuhf187", ltlRes.logins[0].password)

        // Bare email BEFORE and RIGHT AFTER Password:
        val bareBefore = LoginParser.extractAllLoginsFromHtml(
            "<div>https://notion.so</div><div>jane.before@acme.org</div><div>Password: Not!onBefore1</div>",
            "Notion",
        )
        assertEquals("jane.before@acme.org", bareBefore.logins[0].username)
        assertEquals("Not!onBefore1", bareBefore.logins[0].password)

        val bareAfter = LoginParser.extractAllLoginsFromHtml(
            "<div>https://linear.app</div><div>Password: Lin!earAfter2</div><div>ops.after@acme.org</div>",
            "Linear",
        )
        assertEquals("ops.after@acme.org", bareAfter.logins[0].username)
        assertEquals("Lin!earAfter2", bareAfter.logins[0].password)

        // Same-line delimited pairs (/, |, -, spaces, tab, &nbsp;&nbsp;)
        val pairCases = listOf(
            listOf("Ddastoor / Pajuhf187", "Ddastoor", "Pajuhf187", ""),
            listOf("alice@gmail.com | MyPass!99", "alice@gmail.com", "MyPass!99", ""),
            listOf("cust_99 - S3cr3t#1", "cust_99", "S3cr3t#1", ""),
            listOf("alice@example.com   Pajuhf187", "alice@example.com", "Pajuhf187", ""),
            listOf("alice@example.com\tPajuhf187", "alice@example.com", "Pajuhf187", ""),
            listOf("<div>alice@example.com&nbsp;&nbsp;Pajuhf187</div>", "alice@example.com", "Pajuhf187", ""),
            listOf("hdfcbank.co.in\nDdastoor / Pajuhf187", "Ddastoor", "Pajuhf187", "hdfcbank.co.in"),
        )
        for ((input, expUser, expPass, expDomain) in pairCases) {
            val p = LoginParser.buildLoginConversionPlan(input, "Pair")
            assertTrue("Expected canConvert for $input", p.canConvert)
            assertEquals(expUser, p.logins[0].username)
            assertEquals(expPass, p.logins[0].password)
            assertEquals(expDomain, p.logins[0].domain)
            assertTrue(p.logins[0].inferred)
        }

        // HTML <table> & <ul><li>
        val tableHtml = """
            <table><tbody>
              <tr><th>Website</th><td><a href="https://github.com/login">GitHub</a></td></tr>
              <tr><td>Username</td><td>octo.dev@acme.io</td></tr>
              <tr><td>Password</td><td><span class="secret-mask">Gh!Table#99</span></td></tr>
              <tr><td>Org Team</td><td>Platform Security</td></tr>
            </tbody></table>
        """.trimIndent()
        val tableRes = LoginParser.extractAllLoginsFromHtml(tableHtml, "GitHub Table")
        assertEquals("github.com", tableRes.logins[0].domain)
        assertEquals("octo.dev@acme.io", tableRes.logins[0].username)
        assertEquals("Gh!Table#99", tableRes.logins[0].password)
        assertTrue(tableRes.remainingBlocks.joinToString("\n").contains("<table><tbody>"))
        assertTrue(tableRes.remainingBlocks.joinToString("\n").contains("Platform Security"))

        val listHtml = """
            <ul>
              <li>URL: https://gitlab.com/users/sign_in</li>
              <li>User: alice.gitlab</li>
              <li>Pwd: Gl${'$'}Bullet77</li>
              <li>SSH Fingerprint: SHA256:xyz987</li>
            </ul>
        """.trimIndent()
        val listRes = LoginParser.extractAllLoginsFromHtml(listHtml, "GitLab")
        assertEquals("gitlab.com", listRes.logins[0].domain)
        assertEquals("alice.gitlab", listRes.logins[0].username)
        assertEquals("Gl\$Bullet77", listRes.logins[0].password)
        assertTrue(listRes.remainingBlocks.joinToString("\n").contains("<ul><li>SSH Fingerprint: SHA256:xyz987</li></ul>"))
    }

    @Test
    fun antiFalsePositiveUnlabeledHeuristicsAndPlaceholderGuards() {
        val validPasswords = listOf(
            "Pajuhf187", "MySecret!", "S3cr3t!Pass", "987654!@", "||Pajuhf187||", "<P@ss&1!>", "My.Pass1",
        )
        for (pw in validPasswords) {
            assertTrue("Expected password $pw", LoginParser.isLikelyUnlabeledPassword(pw))
        }

        val rejectedPasswords = listOf(
            "Ddastoor", "Apples", "This is a test", "ab123", "123456", "2026",
            "\$100", "INR50000", "99.99%", "2026-12-29", "12/29/2026", "14:30",
            "+91-9876543210", "1800-123-4567", "HDFC0001234", "ABCDE1234F",
            "statement.pdf", "backup.zip", "vault.sensitive", "hdfcbank.co.in",
            "https://example.com", "alice@example.com", "••••••", "********",
            "xxxx1234", "your-password", "#personal", "v1.2.3", "/etc/passwd",
        )
        for (pw in rejectedPasswords) {
            assertFalse("Expected rejected password $pw", LoginParser.isLikelyUnlabeledPassword(pw))
        }

        val validUsers = listOf("Ddastoor", "alice@example.com", "cust_99", "88224466", "john.doe", "octo-dev")
        for (u in validUsers) {
            assertTrue("Expected username $u", LoginParser.isLikelyUnlabeledUsername(u))
        }

        val rejectedUsers = listOf(
            "hdfcbank.co.in", "github.com", "localhost", "statement.pdf", "HDFC0001234", "ABCDE1234F",
            "2026-12-29", "1800-123-4567", "2026", "99.50", "the", "test", "notes", "milk", "bread",
            "email@example.com", "username", "password", "This is a test", "ab", "P@ssw0rd",
        )
        for (u in rejectedUsers) {
            assertFalse("Expected rejected username $u", LoginParser.isLikelyUnlabeledUsername(u))
        }

        // Full negative notes yield zero logins
        val negativeItems = listOf(
            "This is a test\nRemember to buy groceries\nPick up laundry",
            "Milk\nEggs\nBread\nApples",
            "Branch: Mumbai\nIFSC: HDFC0001234\nPAN: ABCDE1234F\nPhone: 1800-123-4567",
            "Mumbai\nHDFC0001234\nABCDE1234F\n1800-123-4567\n+91-9876543210",
            "Meeting\n2026-12-29\n14:30\n123456\nstatement.pdf",
            "CVV: 842\nCard PIN: 4829\nATM PIN: 9104\nPAN: ABCDE1234F\nPassport: Z9876543\nAadhaar: 2345 6789 0123",
            "12 / 29",
            "Branch: Mumbai / Pajuhf187",
            "alice - 2026-12-29",
        )
        for (body in negativeItems) {
            val plan = LoginParser.buildLoginConversionPlan(body, "NonLogin")
            assertFalse("Expected canConvert=false for $body", plan.canConvert)
            assertTrue(plan.logins.isEmpty())
        }

        // Complex real password with angle brackets accepted while placeholders rejected
        val complexRes = LoginParser.extractAllLoginsFromHtml(
            "<div>Website: https://vault.example.com</div><div>Username: realuser</div><div>Password: &lt;P@ss&amp;1!&gt;</div>",
            "Complex",
        )
        assertEquals("<P@ss&1!>", complexRes.logins[0].password)

        val placeholderHtml = listOf(
            "<div>Website: https://example.com</div>",
            "<div>Password: ••••••••••••</div>",
            "<div>Password: your-password</div>",
            "<div>Password: &lt;your-password&gt;</div>",
            "<div>Username: email@example.com</div>",
        ).joinToString("\n")
        assertFalse(LoginParser.extractAllLoginsFromHtml(placeholderHtml, "Empty").hasCredentials)
    }

    @Test
    fun extractsMultiLoginSingleNoteAcrossHeadingsHrRepeatedFieldsAndBlankClusters() {
        val multiHeadingHtml = """
            <h3>Personal Banking</h3>
            <div>Website: https://netbanking.hdfcbank.co.in</div>
            <div>Customer ID: personal_101</div>
            <div>Password: Pers#Pass!101</div>
            <div>TOTP: JBSWY3DPEHPK3PXP</div>
            <div>Branch: Koramangala Personal</div>
            <h3>Corporate Banking</h3>
            <div>Website: https://enets.hdfcbank.co.in</div>
            <div>User ID: corp_admin_202</div>
            <div>Password: Corp#Pass!202</div>
            <div>TOTP: MFRGGZDFMZTWQ2LK</div>
            <div>RM Phone: +91-9876543210</div>
        """.trimIndent()
        val mhRes = LoginParser.extractAllLoginsFromHtml(multiHeadingHtml, "HDFC Accounts")
        assertEquals(2, mhRes.logins.size)
        assertEquals("Personal Banking", mhRes.logins[0].label)
        assertEquals("personal_101", mhRes.logins[0].username)
        assertEquals("Pers#Pass!101", mhRes.logins[0].password)
        assertEquals("JBSWY3DPEHPK3PXP", mhRes.logins[0].totpSpec?.secret)
        assertEquals("Corporate Banking", mhRes.logins[1].label)
        assertEquals("corp_admin_202", mhRes.logins[1].username)
        assertEquals("Corp#Pass!202", mhRes.logins[1].password)
        assertEquals("MFRGGZDFMZTWQ2LK", mhRes.logins[1].totpSpec?.secret)
        assertTrue(mhRes.remainingVerbatimText.contains("Koramangala Personal"))
        assertTrue(mhRes.remainingVerbatimText.contains("+91-9876543210"))

        val multiHrHtml = listOf(
            "<div>Website: https://personal.icicibank.co.in</div>",
            "<div>Username: icici_p</div>",
            "<div>Password: IciciPers#1</div>",
            "<hr>",
            "<div>Website: https://corp.icicibank.co.in</div>",
            "<div>Username: icici_c</div>",
            "<div>Password: IciciCorp#2</div>",
        ).joinToString("\n")
        val hrRes = LoginParser.extractAllLoginsFromHtml(multiHrHtml, "ICICI")
        assertEquals(2, hrRes.logins.size)
        assertEquals("icici_p", hrRes.logins[0].username)
        assertEquals("icici_c", hrRes.logins[1].username)

        val multiRepeatHtml = listOf(
            "<div>Website: https://aws.amazon.com</div>",
            "<div>Username: dev-root</div>",
            "<div>Password: AwsDev!111</div>",
            "<div>Website: https://console.cloud.google.com</div>",
            "<div>Username: gcp-ops@acme.io</div>",
            "<div>Password: GcpOps!222</div>",
        ).joinToString("\n")
        val repRes = LoginParser.extractAllLoginsFromHtml(multiRepeatHtml, "Cloud")
        assertEquals(2, repRes.logins.size)
        assertEquals("amazon.com", repRes.logins[0].domain)
        assertEquals("google.com", repRes.logins[1].domain)

        // Blank-line clusters + lone TOTP after blank line attaches to preceding login
        val blankClusters = listOf(
            "Website: https://first.example.com",
            "Username: first_user",
            "Password: First!Pass1",
            "",
            "TOTP: JBSWY3DPEHPK3PXP",
            "",
            "Website: https://second.example.org",
            "Username: second_user",
            "Password: Second!Pass2",
        ).joinToString("\r\n")
        val blankRes = LoginParser.extractAllLoginsFromHtml(blankClusters, "Clusters")
        assertEquals(2, blankRes.logins.size)
        assertEquals("JBSWY3DPEHPK3PXP", blankRes.logins[0].totpSpec?.secret)
        assertNull(blankRes.logins[1].totpSpec)
    }

    // ========================================================================
    // 3. Lossless Conversion, Void-Tag Safety, Safe Links & XSS Sanitization
    // ========================================================================

    @Test
    fun losslessConversionPreservesMediaLinksSecretsAndRoundTripsCleanly() {
        val richMessy = listOf(
            "<div>Website: https://netbanking.hdfcbank.co.in/NetBanking/</div>",
            "<div>Customer ID: 55443322</div>",
            "<div>Password: ||LiveBank#2026||</div>",
            "<div>TOTP: JBSWY3DPEHPK3PXP</div>",
            "<div>Customer Care: +91-1800-202-6161</div>",
            "<div>IFSC: HDFC0000240</div>",
            "<div>Security Question 1: Name of first school?</div>",
            """<div class="media-embed" contenteditable="false"><img src="$RASTER_PNG_DATA_URL" alt="branch-qr"></div>""",
            """<div class="media-embed" contenteditable="false"><audio src="$SAMPLE_AUDIO_DATA_URL" controls=""></audio></div>""",
            """<div><a href="https://www.hdfcbank.com/personal/need-help/contact-us">HDFC Help Desk</a></div>""",
            "<div>Previous password (2026-01-01): ||OldPass123||</div>",
            "<div>Card PIN: 4321</div>",
            "<div>PAN: ABCDE1234F</div>",
        ).joinToString("\n")

        val plan = LoginParser.convertNoteToLoginTemplate("HDFC Bank", richMessy)
        assertTrue(plan.canConvert)
        assertFalse(plan.alreadyStructured)
        assertEquals(1, plan.logins.size)
        assertEquals("55443322", plan.logins[0].username)
        assertEquals("LiveBank#2026", plan.logins[0].password)
        assertEquals("JBSWY3DPEHPK3PXP", plan.logins[0].totpSpec?.secret)

        val verbatimSection = plan.html.substringAfter(NOTES_HEADER, "")
        assertTrue(verbatimSection.contains("Customer Care: +91-1800-202-6161"))
        assertTrue(verbatimSection.contains("IFSC: HDFC0000240"))
        assertTrue(verbatimSection.contains("Security Question 1: Name of first school?"))
        assertTrue(verbatimSection.contains("""<img src="$RASTER_PNG_DATA_URL" alt="branch-qr">"""))
        assertTrue(verbatimSection.contains("""<audio src="$SAMPLE_AUDIO_DATA_URL" controls=""></audio>"""))
        assertTrue(
            verbatimSection.contains(
                """<a href="https://www.hdfcbank.com/personal/need-help/contact-us" rel="noopener noreferrer">HDFC Help Desk</a>""",
            ),
        )
        assertTrue(verbatimSection.contains("Previous password (2026-01-01): ||OldPass123||"))
        assertTrue(verbatimSection.contains("Card PIN: 4321"))
        assertTrue(verbatimSection.contains("PAN: ABCDE1234F"))

        // Structured template detection & round-trip re-parsing
        assertTrue(LoginParser.isAlreadyStructuredLogin(plan.html))
        val reparsed = LoginParser.parseLoginsFromNote("HDFC Bank", plan.html)
        assertTrue(reparsed.isAlreadyLoginTemplate)
        assertTrue(reparsed.hasCredentials)
        assertEquals(1, reparsed.logins.size)
        assertEquals("https://netbanking.hdfcbank.co.in/NetBanking/", reparsed.logins[0].website)
        assertEquals("55443322", reparsed.logins[0].username)
        assertEquals("LiveBank#2026", reparsed.logins[0].password)
        assertEquals("JBSWY3DPEHPK3PXP", reparsed.logins[0].totpSpec?.secret)

        // Built-in Login Template detected as structured
        val builtinLogin = NoteTemplates.byId("login")!!
        assertTrue(LoginParser.isAlreadyStructuredLogin(builtinLogin.html))
        assertFalse(LoginParser.isAlreadyStructuredLogin(NoteTemplates.byId("bank")!!.html))
        assertFalse(LoginParser.isAlreadyStructuredLogin(plan.html + "\n<div>Password: StrayUnmasked99</div>"))
        assertFalse(LoginParser.isAlreadyStructuredLogin(plan.html + "\n<div>Password</div>\n<div>StrayNextLine99</div>"))
    }

    @Test
    fun voidTagsPreserveTrailingTextAndAllXssPayloadsAreNeutralized() {
        val adversarialHtml = listOf(
            "<div>Website: https://safe.example.com</div>",
            "<div>Username: secuser</div>",
            "<div>Password: SecPass!2026</div>",
            "<script>alert(1)</script>",
            """<SCRIPT src="https://evil.com/pwn.js">evil()</SCRIPT>""",
            "<img src=x onerror=alert(1)>",
            """<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+">""",
            "<svg onload=alert(1)><script>alert(2)</script></svg>",
            """<iframe src="https://evil.com">framed</iframe>""",
            """<a href="javascript:alert(1)" onclick="alert(2)">Safe Link Text</a>""",
            """<a href="https://docs.example.com/help" onclick="alert(3)">Good Help Link</a>""",
            """<div onmouseover="alert(1)" style="background:url(javascript:alert(1))">Safe visible note</div>""",
            """<embed src="https://evil.com/x.swf">trailing text after embed""",
            """<meta http-equiv="refresh" content="0;url=javascript:alert(1)">trailing text after meta""",
            """<link rel="stylesheet" href="https://evil.com/a.css">trailing text after link""",
            """<base href="https://evil.com/">trailing text after base""",
            """<img src="$RASTER_PNG_DATA_URL" alt="ok">trailing text after img""",
            "before br<br>trailing text after br",
            "<hr>trailing text after hr",
        ).joinToString("\n")

        val xssPlan = LoginParser.buildLoginConversionPlan(adversarialHtml, "XSS Test")
        val lower = xssPlan.html.lowercase()
        val forbidden = listOf(
            "<script", "<svg", "<iframe", "<embed", "<meta", "<link", "<base",
            "onerror=", "onload=", "onclick=", "onmouseover=",
            "javascript:", "data:image/svg", "style=", "alert(1)", "alert(2)", "alert(3)",
        )
        for (tok in forbidden) {
            assertFalse("Forbidden XSS token found: $tok", lower.contains(tok))
        }

        // Trailing text after void tags & safe link preserved!
        assertTrue(xssPlan.html.contains("trailing text after embed"))
        assertTrue(xssPlan.html.contains("trailing text after meta"))
        assertTrue(xssPlan.html.contains("trailing text after link"))
        assertTrue(xssPlan.html.contains("trailing text after base"))
        assertTrue(xssPlan.html.contains("trailing text after img"))
        assertTrue(xssPlan.html.contains("trailing text after br"))
        assertTrue(xssPlan.html.contains("trailing text after hr"))
        assertTrue(xssPlan.html.contains("Safe visible note"))
        assertTrue(xssPlan.html.contains("Safe Link Text"))
        assertTrue(
            xssPlan.html.contains("""<a href="https://docs.example.com/help" rel="noopener noreferrer">Good Help Link</a>"""),
        )

        // XSS inside edited login fields is strictly escaped
        val escapedHtml = LoginParser.renderLoginTemplateHtml(
            entries = listOf(
                ParsedLoginDraft(
                    label = "<script>bad()</script>",
                    website = "https://example.com",
                    username = "\"><img src=x onerror=alert(1)>",
                    password = "<b>notbold</b>",
                ),
            ),
            noteTitle = "Inject",
        )
        assertFalse(escapedHtml.lowercase().contains("<script"))
        assertFalse(escapedHtml.lowercase().contains("<img"))
        assertTrue(escapedHtml.contains("<h3>&lt;script&gt;bad()&lt;/script&gt;</h3>"))
        assertTrue(escapedHtml.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"))
        assertTrue(escapedHtml.contains("""<span class="secret-mask">&lt;b&gt;notbold&lt;/b&gt;</span>"""))

        // Strict allowlist on <span class="secret-mask"> strips arbitrary classes/events
        val maskedInput = listOf(
            "<div>Website: https://hdfcbank.co.in</div>",
            "<div>Username: Ddastoor</div>",
            """<div>Password: <span class="secret-mask">ActivePass#1!</span></div>""",
            """<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask evil-class" onclick="alert(1)">OldSecret1</span></div>""",
            """<div>Extra: <span class="media-embed arbitrary">kept text</span></div>""",
        ).joinToString("\n")
        val maskedPlan = LoginParser.buildLoginConversionPlan(maskedInput, "HDFC Masked")
        val maskedVerbatim = maskedPlan.html.substringAfter(NOTES_HEADER, "")
        assertTrue(
            maskedVerbatim.contains(
                """<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">OldSecret1</span></div>""",
            ),
        )
        assertFalse(maskedVerbatim.contains("evil-class"))
        assertFalse(maskedVerbatim.contains("arbitrary"))
        assertTrue(maskedVerbatim.contains("<span>kept text</span>"))
    }

    // ========================================================================
    // 4. Interactive 1-Tap / Highlight-to-Assign Mapper (Undo, Reset, Swap, Substring)
    // ========================================================================

    @Test
    fun interactiveMapperSupportsTapLineAssignSubstringHighlightSwapUndoAndReset() {
        val shotHtml = "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"
        val mapper = InteractiveLoginMapper(shotHtml, "Test Note")

        val init = mapper.getState()
        assertEquals(1, init.entries.size)
        assertEquals("Ddastoor", init.entries[0].username)
        assertEquals("Pajuhf187", init.entries[0].password)
        assertEquals(listOf("This is a test", "Ddastoor", "Pajuhf187"), init.sourceLines)
        assertEquals("This is a test\nDdastoor\nPajuhf187", init.sourceText)
        assertEquals(2, init.assignedCount)
        assertEquals(1, init.remainingBlocks.size)
        assertEquals("This is a test", init.remainingBlocks[0].text)
        assertFalse(init.canUndo)

        // 1-tap line assign swaps username cleanly and returns prior block to Notes
        val swapToLine0 = mapper.assignLineToField(0, LoginFieldSlot.USERNAME, 0)
        assertTrue(swapToLine0.ok)
        assertEquals(listOf(1), swapToLine0.returnedBlockIndices)
        assertEquals("This is a test", mapper.getState().entries[0].username)
        assertEquals(listOf("Ddastoor"), mapper.getState().remainingBlocks.map { it.text })
        assertTrue(mapper.canUndo)

        // Undo restores exact prior state
        assertTrue(mapper.undo())
        assertEquals("Ddastoor", mapper.getState().entries[0].username)
        assertEquals(listOf("This is a test"), mapper.getState().remainingBlocks.map { it.text })
        assertFalse(mapper.canUndo)

        // 2-tap lossless swap on guessed-wrong note ("Info\nPassLike99\nMyHandle1")
        val swapMapper = InteractiveLoginMapper("Info\nPassLike99\nMyHandle1", "SwapGuess")
        assertEquals("PassLike99", swapMapper.getState().entries[0].username)
        assertEquals("MyHandle1", swapMapper.getState().entries[0].password)

        val tap1 = swapMapper.assignLineToField(0, LoginFieldSlot.PASSWORD, 1)
        assertTrue(tap1.ok)
        assertTrue(tap1.returnedBlockIndices.contains(2))
        assertEquals("PassLike99", swapMapper.getState().entries[0].password)
        assertEquals("", swapMapper.getState().entries[0].username)

        val tap2 = swapMapper.assignLineToField(0, LoginFieldSlot.USERNAME, 2)
        assertTrue(tap2.ok)
        assertEquals("MyHandle1", swapMapper.getState().entries[0].username)
        assertEquals("PassLike99", swapMapper.getState().entries[0].password)
        val swappedHtml = swapMapper.buildConvertedHtml(preserveVerbatimBlock = true)
        val swappedVerbatim = swappedHtml.substringAfter(NOTES_HEADER, "")
        assertTrue(swappedVerbatim.contains("Info"))
        assertFalse(swappedVerbatim.contains("PassLike99"))
        assertFalse(swappedVerbatim.contains("MyHandle1"))

        // Reset restores original auto-detected guess and is itself undoable
        swapMapper.resetToAutoDetected()
        assertEquals("PassLike99", swapMapper.getState().entries[0].username)
        assertEquals("MyHandle1", swapMapper.getState().entries[0].password)
        assertTrue(swapMapper.undo())
        assertEquals("MyHandle1", swapMapper.getState().entries[0].username)
        assertEquals("PassLike99", swapMapper.getState().entries[0].password)
    }

    @Test
    fun interactiveMapperHighlightSubstringLabelExtraNotesMultiLoginAndErrors() {
        val sentenceHtml = "<div>My bank login is ddastoor and call 1800-123-4567</div><div>OldHandle</div><div>Personal Portal</div>"
        val mapper = InteractiveLoginMapper(sentenceHtml, "Sentence Note")

        mapper.assignLineToField(0, LoginFieldSlot.USERNAME, 1)
        assertEquals("OldHandle", mapper.getState().entries[0].username)

        // Highlight arbitrary substring inside longer sentence -> releases OldHandle AND keeps full sentence in Notes
        val subRes = mapper.assignSelectionToField(0, LoginFieldSlot.USERNAME, "  ddastoor  ")
        assertTrue(subRes.ok)
        assertEquals("ddastoor", subRes.value)
        assertTrue(subRes.keptInNotes)
        assertTrue(subRes.returnedBlockIndices.contains(1))
        assertEquals("ddastoor", mapper.getState().entries[0].username)

        // Assign line 2 to LABEL and verify heading updates cleanly
        val labelRes = mapper.assignLineToField(0, LoginFieldSlot.LABEL, 2)
        assertTrue(labelRes.ok)
        assertEquals("Personal Portal", mapper.getState().entries[0].label)

        // Assign custom selection to EXTRA_NOTES
        val extraRes = mapper.assignSelectionToField(0, LoginFieldSlot.EXTRA_NOTES, "VIP desk ext 404")
        assertTrue(extraRes.ok)
        assertTrue(extraRes.keptInNotes)

        val convertedWithNotes = mapper.buildConvertedHtml(preserveVerbatimBlock = true)
        assertTrue(convertedWithNotes.contains("<h3>Personal Portal</h3>"))
        val verbatimSection = convertedWithNotes.substringAfter(NOTES_HEADER, "")
        assertTrue(verbatimSection.contains("My bank login is ddastoor and call 1800-123-4567"))
        assertTrue(verbatimSection.contains("OldHandle"))
        assertTrue(verbatimSection.contains("VIP desk ext 404"))

        val convertedWithoutNotes = mapper.buildConvertedHtml(preserveVerbatimBlock = false)
        assertFalse(convertedWithoutNotes.contains(NOTES_HEADER))
        assertTrue(convertedWithoutNotes.contains("ddastoor"))

        // Multi-login add / switch / remove & re-indexing
        val multi = InteractiveLoginMapper("<div>personal_u</div><div>corp_u</div><div>admin_u</div><div>Keep me</div>", "Multi")
        assertEquals(1, multi.addBlankLoginBlock())
        assertEquals(2, multi.addBlankLoginBlock())
        assertEquals(2, multi.setActiveEntry(99))
        assertEquals(0, multi.setActiveEntry(-5))

        multi.assignLineToField(0, LoginFieldSlot.USERNAME, 0)
        multi.assignLineToField(1, LoginFieldSlot.USERNAME, 1)
        multi.assignLineToField(2, LoginFieldSlot.USERNAME, 2)

        val remMid = multi.removeLoginBlock(1)
        assertTrue(remMid.ok)
        assertTrue(remMid.returnedBlockIndices.contains(1))
        val afterMid = multi.getState()
        assertEquals(2, afterMid.entries.size)
        assertEquals("personal_u", afterMid.entries[0].username)
        assertEquals("admin_u", afterMid.entries[1].username)
        assertEquals(1, afterMid.blocks[2].assignments[0].entryIndex)
        assertEquals(listOf("corp_u", "Keep me"), afterMid.remainingBlocks.map { it.text })

        // Removing last remaining card clears fields instead of leaving 0 cards
        multi.removeLoginBlock(1)
        val remLast = multi.removeLoginBlock(0)
        assertTrue(remLast.ok)
        assertEquals(1, multi.getState().entries.size)
        assertEquals("", multi.getState().entries[0].username)
        assertEquals(4, multi.getState().remainingBlocks.size)

        // Same-line pair tracks both fields on block 0 & returns cleanly
        val pairMapper = InteractiveLoginMapper("<div>Ddastoor / Pajuhf187</div><div>Keep memo</div>", "Pair")
        assertEquals(2, pairMapper.getState().blocks[0].assignments.size)
        val retPair = pairMapper.returnBlockToNotes(0)
        assertTrue(retPair.ok)
        assertEquals(2, retPair.clearedFields.size)
        assertEquals("", pairMapper.getState().entries[0].username)
        assertEquals("", pairMapper.getState().entries[0].password)

        // Image block & invalid inputs rejected cleanly without throwing
        val imgMapper = InteractiveLoginMapper(
            """<div>Website: hdfcbank.co.in</div><div class="media-embed" contenteditable="false"><img src="$RASTER_PNG_DATA_URL" alt="qr"></div>""",
            "ImgTest",
        )
        assertTrue(imgMapper.getState().blocks[1].isImage)
        assertEquals("image_block", imgMapper.assignLineToField(0, LoginFieldSlot.USERNAME, 1).reason)
        assertEquals("image_block", imgMapper.assignSubstring(1, "text", 0, LoginFieldSlot.USERNAME).reason)
        assertEquals("empty_selection", imgMapper.assignSelectionToField(0, LoginFieldSlot.USERNAME, "   ").reason)
        assertEquals("invalid_block", imgMapper.assignLineToField(0, LoginFieldSlot.USERNAME, 99).reason)
        assertEquals("invalid_entry", imgMapper.assignLineToField(99, LoginFieldSlot.USERNAME, 0).reason)
    }

    // ========================================================================
    // 5. Rotate Password (#30) <-> LoginParser <-> BreachAudit Interop
    // ========================================================================

    @Test
    fun multiLoginConvertThenRotateBothLoginsInteropWithZeroStalePlaintext() {
        val twoLoginSource = listOf(
            "<h4>Personal</h4>",
            "<div>Website: https://personal.hdfcbank.co.in</div>",
            "<div>Username: pers_user</div>",
            "<div>Password: PassOne#1</div>",
            "<hr>",
            "<h4>Corporate</h4>",
            "<div>Website: https://corp.hdfcbank.co.in</div>",
            "<div>Username: corp_user</div>",
            "<div>Password: PassTwo#2</div>",
            "<div>Branch: Mumbai</div>",
        ).joinToString("\n")

        val converted = LoginParser.convertNoteToLoginTemplate("HDFC Multi", twoLoginSource)
        assertTrue(converted.canConvert)
        assertEquals(2, converted.logins.size)
        assertTrue(LoginParser.isAlreadyStructuredLogin(converted.html))

        // SmartNoteParser.findRotatablePasswords locates BOTH active logins cleanly
        val rotatable = SmartNoteParser.findRotatablePasswords(converted.html)
        assertEquals(2, rotatable.size)

        // Rotate login #1 (targetOccurrence = 0)
        val rot1 = SmartNoteParser.rotatePasswordInHtml(
            html = converted.html,
            newPassword = "NewPers#1!Strong",
            dateStr = "2026-12-29",
            targetOccurrence = 0,
        )
        assertTrue(rot1.updated)
        assertEquals("PassOne#1", rot1.oldPassword)
        assertTrue(rot1.archivedOld)
        val beforeArchive1 = rot1.html.substringBefore("Previous password")
        assertFalse("Zero stale plaintext for login #1", beforeArchive1.contains("PassOne#1"))
        assertTrue(beforeArchive1.contains("""<span class="secret-mask">NewPers#1!Strong</span>"""))
        assertTrue(beforeArchive1.contains("""<span class="secret-mask">PassTwo#2</span>"""))
        assertTrue(rot1.html.contains("""Previous password (2026-12-29):</strong> <span class="secret-mask">PassOne#1</span>"""))

        val ext1 = LoginParser.extractAllLoginsFromHtml(rot1.html, "HDFC Multi")
        assertEquals(2, ext1.logins.size)
        assertEquals("NewPers#1!Strong", ext1.logins[0].password)
        assertEquals("PassTwo#2", ext1.logins[1].password)
        assertTrue(LoginParser.isAlreadyStructuredLogin(rot1.html))

        // Rotate login #2 (targetOccurrence = 1)
        val rot2 = SmartNoteParser.rotatePasswordInHtml(
            html = rot1.html,
            newPassword = "NewCorp#2!Strong",
            dateStr = "2026-12-30",
            targetOccurrence = 1,
        )
        assertTrue(rot2.updated)
        assertEquals("PassTwo#2", rot2.oldPassword)
        assertTrue(rot2.archivedOld)
        val beforeArchive2 = rot2.html.substringBefore("Previous password")
        assertFalse("Zero stale plaintext for login #1", beforeArchive2.contains("PassOne#1"))
        assertFalse("Zero stale plaintext for login #2", beforeArchive2.contains("PassTwo#2"))
        assertTrue(beforeArchive2.contains("""<span class="secret-mask">NewPers#1!Strong</span>"""))
        assertTrue(beforeArchive2.contains("""<span class="secret-mask">NewCorp#2!Strong</span>"""))
        assertTrue(rot2.html.contains("""Previous password (2026-12-29):</strong> <span class="secret-mask">PassOne#1</span>"""))
        assertTrue(rot2.html.contains("""Previous password (2026-12-30):</strong> <span class="secret-mask">PassTwo#2</span>"""))

        // Still exact 2 rotatable passwords & exact 2 extracted logins (archived Previous password never counted!)
        assertEquals(2, SmartNoteParser.findRotatablePasswords(rot2.html).size)
        val ext2 = LoginParser.extractAllLoginsFromHtml(rot2.html, "HDFC Multi")
        assertEquals(2, ext2.logins.size)
        assertEquals("NewPers#1!Strong", ext2.logins[0].password)
        assertEquals("NewCorp#2!Strong", ext2.logins[1].password)
        assertTrue(ext2.remainingBlocks.joinToString("\n").contains("""<span class="secret-mask">PassOne#1</span>"""))
        assertTrue(ext2.remainingBlocks.joinToString("\n").contains("""<span class="secret-mask">PassTwo#2</span>"""))
        assertTrue(LoginParser.isAlreadyStructuredLogin(rot2.html))

        // BreachAudit ignores archived Previous password entries cleanly
        val audit = BreachAudit.runLocalPasswordAudit(
            listOf(
                AuditNoteInput(id = "multi-1", name = "HDFC Multi", text = rot2.html),
                AuditNoteInput(id = "probe-old", name = "Probe", text = "<div>Password: PassOne#1</div>"),
            ),
        )
        val multiCandidates = audit.candidates.filter { it.noteId == "multi-1" }
        assertEquals(2, multiCandidates.size)
        assertTrue(multiCandidates.none { it.value == "PassOne#1" || it.value == "PassTwo#2" })
        assertTrue(audit.reusedGroups.isEmpty())
    }

    @Test
    fun rotateBeforeConvertAndMultilineRotateRoundTripCleanly() {
        // Rotate messy note FIRST -> Convert SECOND (via both buildLoginConversionPlan and InteractiveLoginMapper)
        val messy = listOf(
            "<div>Website: hdfcbank.co.in</div>",
            "<div>Username: Ddastoor</div>",
            "<div>Password: ||OldWeak123||</div>",
            "<div>Branch: Mumbai</div>",
        ).joinToString("\n")
        val rotated = SmartNoteParser.rotatePasswordInHtml(messy, "StrongRot#2026!", dateStr = "2026-12-29")
        assertTrue(rotated.updated)
        assertFalse(LoginParser.isAlreadyStructuredLogin(rotated.html))

        val convAfterRot = LoginParser.buildLoginConversionPlan(rotated.html, "HDFC Messy")
        assertTrue(convAfterRot.canConvert)
        assertEquals("StrongRot#2026!", convAfterRot.logins[0].password)
        val convVerbatim = convAfterRot.html.substringAfter(NOTES_HEADER, "")
        assertTrue(
            convVerbatim.contains(
                """<div><strong>Previous password (2026-12-29):</strong> <span class="secret-mask">OldWeak123</span></div>""",
            ),
        )
        assertTrue(convVerbatim.contains("Branch: Mumbai"))
        assertTrue(LoginParser.isAlreadyStructuredLogin(convAfterRot.html))

        val mapperAfterRot = InteractiveLoginMapper(rotated.html, "HDFC Messy")
        assertEquals("StrongRot#2026!", mapperAfterRot.getState().entries[0].password)
        assertTrue(
            mapperAfterRot.buildConvertedHtml().substringAfter(NOTES_HEADER, "").contains(
                """<span class="secret-mask">OldWeak123</span>""",
            ),
        )

        // Multi-line note: 1x Rotate -> 2x Rotate -> Convert
        val fullMl = "Website\nhdfcbank.co.in\nUsername\nDdastoor\nPassword\nPajuhf187"
        val r1 = SmartNoteParser.rotatePasswordInHtml(fullMl, "MlFirst#1!", dateStr = "2026-12-29")
        val r2 = SmartNoteParser.rotatePasswordInHtml(r1.html, "MlSecond#2!", dateStr = "2026-12-30")
        val mlConv = LoginParser.buildLoginConversionPlan(r2.html, "FullML")
        assertTrue(mlConv.canConvert)
        assertEquals("hdfcbank.co.in", mlConv.logins[0].domain)
        assertEquals("Ddastoor", mlConv.logins[0].username)
        assertEquals("MlSecond#2!", mlConv.logins[0].password)
        assertTrue(mlConv.html.contains("""Previous password (2026-12-29):</strong> <span class="secret-mask">Pajuhf187</span>"""))
        assertTrue(mlConv.html.contains("""Previous password (2026-12-30):</strong> <span class="secret-mask">MlFirst#1!</span>"""))
        assertTrue(LoginParser.isAlreadyStructuredLogin(mlConv.html))

        // Negative guard: deleted active password + archived Previous password NEVER promotes archive
        val deletedActive = listOf(
            "<div>Ddastoor</div>",
            """<div><strong>Previous password (2026-12-29):</strong> <span class="secret-mask">OldWeak123</span></div>""",
        ).joinToString("\n")
        assertFalse(LoginParser.parseLoginsFromNote("DeletedActive", deletedActive).hasCredentials)
        assertFalse(LoginParser.buildLoginConversionPlan(deletedActive, "DeletedActive").canConvert)
    }

    // ========================================================================
    // 6. Batch Vault Scanner (Exclusions, Confidence Ranking & Masked Previews)
    // ========================================================================

    @Test
    fun batchVaultScannerExcludesSensitiveBinaryTrashedAndStructuredAndMasksPasswords() {
        val highSecret = "UltraHighSecret!9988"
        val medSecret = "MediumEmailSecret!77"
        val lowSecret = "Pajuhf187"
        val lockedSensSecret = "LockedSensitiveMustNeverAppear!11"

        val entries = listOf(
            // 1. Locked sensitive by flag -> MUST SKIP
            VaultLoginScanInput(
                id = "sens-flag",
                name = "Locked Bank Vault",
                content = "<div>Website: https://chase.com</div><div>Username: alice</div><div>Password: $lockedSensSecret</div>",
                isSensitive = true,
                isSensitiveUnlocked = false,
            ),
            // 2. Raw sensitive envelope even with flag=false -> MUST SKIP
            VaultLoginScanInput(
                id = "sens-env",
                name = "Raw Sensitive Envelope",
                content = SensitiveNote.wrapSensitive("U0VDUkVUX0VOVkVMT1BFX0RBVEE="),
                isSensitive = false,
            ),
            // 3. Binary PDF -> MUST SKIP
            VaultLoginScanInput(
                id = "bin-pdf",
                name = "Statement.pdf",
                content = "data:application/pdf;base64,JVBERi0xLjQK",
                isBinary = true,
                fileType = "pdf",
            ),
            // 4. Non-richtext fileType -> MUST SKIP
            VaultLoginScanInput(
                id = "bin-img",
                name = "Passport.jpg",
                content = "<div>Website: https://example.com</div><div>Password: Fake!1</div>",
                fileType = "image",
            ),
            // 5. Trashed entry -> MUST SKIP
            VaultLoginScanInput(
                id = "trashed-1",
                name = "Old Deleted Login",
                content = "<div>Website: https://old.example.com</div><div>Username: old</div><div>Password: OldPass!1</div>",
                isTrashed = true,
            ),
            // 6. Already structured Login Template -> MUST SKIP
            VaultLoginScanInput(
                id = "already-structured",
                name = "Clean GitHub Login",
                content = listOf(
                    "<h3>Login / Account</h3>",
                    "<div><strong>Website:</strong> https://github.com</div>",
                    "<div><strong>Username:</strong> octo</div>",
                    """<div><strong>Password:</strong> <span class="secret-mask">CleanPass!1</span></div>""",
                    "<div><strong>Notes:</strong></div>",
                ).joinToString("\n"),
            ),
            // 7. Zero-confidence non-login note -> MUST SKIP
            VaultLoginScanInput(
                id = "grocery",
                name = "Groceries",
                content = "<div>Milk</div><div>Bread</div><div>Apples</div>",
            ),
            // 8. LOW confidence (unlabeled handle + password, no website/email)
            VaultLoginScanInput(
                id = "cand-low",
                name = "Quick Scratch",
                content = "<div>This is a test</div><div>Ddastoor</div><div>$lowSecret</div>",
            ),
            // 9. MEDIUM confidence (unlabeled email + password)
            VaultLoginScanInput(
                id = "cand-med",
                name = "Email Draft",
                content = "<div>Memo</div><div>alice@acme.org</div><div>$medSecret</div>",
            ),
            // 10. HIGH confidence (explicit labeled Website + Username + Password + 2FA)
            VaultLoginScanInput(
                id = "cand-high",
                name = "HDFC NetBanking",
                content = listOf(
                    "<div>Website: https://netbanking.hdfcbank.co.in</div>",
                    "<div>Customer ID: 55443322</div>",
                    "<div>Password: $highSecret</div>",
                    "<div>TOTP: JBSWY3DPEHPK3PXP</div>",
                ).joinToString("\n"),
            ),
        )

        val report = LoginParser.scanEntriesForLoginConversion(entries)
        assertEquals(10, report.totalScanned)
        assertEquals(2, report.skippedSensitiveCount)
        assertEquals(2, report.skippedBinaryCount)
        assertEquals(1, report.skippedTrashedCount)
        assertEquals(1, report.skippedAlreadyStructuredCount)
        assertEquals(1, report.skippedNoCredentialsCount)
        assertEquals(3, report.candidates.size)

        // Strict priority ordering: HIGH -> MEDIUM -> LOW
        assertEquals("cand-high", report.candidates[0].entryId)
        assertEquals(LoginConfidence.HIGH, report.candidates[0].confidence)
        assertEquals(listOf("hdfcbank.co.in"), report.candidates[0].detectedDomains)

        assertEquals("cand-med", report.candidates[1].entryId)
        assertEquals(LoginConfidence.MEDIUM, report.candidates[1].confidence)

        assertEquals("cand-low", report.candidates[2].entryId)
        assertEquals(LoginConfidence.LOW, report.candidates[2].confidence)

        // Passwords MUST be strictly masked in every previewSummary (zero plaintext secret leakage!)
        val allPreviews = report.candidates.joinToString("\n") { it.previewSummary }
        assertFalse(allPreviews.contains(highSecret))
        assertFalse(allPreviews.contains(medSecret))
        assertFalse(allPreviews.contains(lowSecret))
        assertFalse(allPreviews.contains(lockedSensSecret))
        assertTrue(report.candidates[0].previewSummary.contains("hdfcbank.co.in"))
        assertTrue(report.candidates[0].previewSummary.contains("55443322"))
        assertTrue(report.candidates[0].previewSummary.contains("••••••"))
        assertTrue(report.candidates[0].previewSummary.contains("2FA"))
    }

    @Test
    fun interactiveMapperLabelStrippingManualEditAndRemainingBlocksOverride() {
        val labelStripHtml = listOf(
            "<div>Website: hdfcbank.co.in</div>",
            "<div>User ID: alice_clean</div>",
            "<div>Password = ||PipeSecret!1||</div>",
            "<div>2FA Secret: ||JBSWY3DPEHPK3PXP||</div>",
            """<div><a href="https://github.com/login">GitHub Portal</a></div>""",
        ).joinToString("\n")
        val mapper = InteractiveLoginMapper(labelStripHtml, "LabelStrip")
        mapper.returnBlockToNotes(0)
        mapper.returnBlockToNotes(1)
        mapper.returnBlockToNotes(2)
        mapper.returnBlockToNotes(3)

        val rWeb = mapper.assignWholeBlock(0, 0, LoginFieldSlot.WEBSITE)
        val rUser = mapper.assignWholeBlock(1, 0, LoginFieldSlot.USERNAME)
        val rPass = mapper.assignWholeBlock(2, 0, LoginFieldSlot.PASSWORD)
        val rTotp = mapper.assignWholeBlock(3, 0, LoginFieldSlot.TOTP)
        assertTrue(rWeb.ok && rWeb.value == "hdfcbank.co.in")
        assertTrue(rUser.ok && rUser.value == "alice_clean")
        assertTrue(rPass.ok && rPass.value == "PipeSecret!1")
        assertTrue(rTotp.ok && rTotp.value == "JBSWY3DPEHPK3PXP")
        assertEquals("JBSWY3DPEHPK3PXP", mapper.getState().entries[0].totpRaw)

        // Standalone anchor link extracts safe href for WEBSITE
        val rAnchor = mapper.assignWholeBlock(4, 0, LoginFieldSlot.WEBSITE)
        assertTrue(rAnchor.ok && rAnchor.value == "https://github.com/login")

        // Clearing password manually returns block 2 to Notes
        val clearPw = mapper.updateFieldDirectly(0, LoginFieldSlot.PASSWORD, "   ")
        assertTrue(clearPw.ok)
        assertTrue(clearPw.returnedBlockIndices.contains(2))

        // Manual non-empty edit is preserved if original block is later returned to Notes
        mapper.updateFieldDirectly(0, LoginFieldSlot.USERNAME, "alice_edited")
        val retUser = mapper.returnBlockToNotes(1)
        assertTrue(retUser.ok)
        assertTrue(retUser.clearedFields.isEmpty())
        assertEquals("alice_edited", mapper.getState().entries[0].username)

        // Direct remainingBlocksOverride with XSS sanitization & <ul>/<table><tbody> wrapping
        val customPlan = LoginParser.buildLoginConversionPlan(
            html = "<div>Website: https://example.com</div><div>Username: alice</div><div>Password: Secret!1</div><div>AutoNote</div>",
            noteTitle = "CustomRem",
            editedEntries = listOf(
                ParsedLoginDraft(
                    label = "CustomRem",
                    website = "https://example.com",
                    username = "alice",
                    password = "Secret!1",
                ),
            ),
            remainingBlocksOverride = listOf(
                RemainingBlockInput(text = "Custom Note A", html = "<div>Custom Note A<script>evil()</script></div>"),
                RemainingBlockInput(text = "Bullet 1", html = "<li>Bullet 1</li>"),
                RemainingBlockInput(text = "Row 1", html = "<tr><td>Branch</td><td>Mumbai</td></tr>"),
            ),
        )
        val customVerbatim = customPlan.html.substringAfter(NOTES_HEADER, "")
        assertTrue(customPlan.canConvert)
        assertTrue(customVerbatim.contains("Custom Note A"))
        assertFalse(customVerbatim.lowercase().contains("<script"))
        assertFalse(customVerbatim.contains("AutoNote"))
        assertTrue(customVerbatim.contains("<ul><li>Bullet 1</li></ul>"))
        assertTrue(customVerbatim.contains("<table><tbody><tr><td>Branch</td><td>Mumbai</td></tr></tbody></table>"))
    }
}

