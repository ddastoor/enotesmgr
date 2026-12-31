package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.audit.AuditNoteInput
import com.ddastoor.enotesmgr.core.audit.BreachAudit
import com.ddastoor.enotesmgr.core.audit.CandidatePassword
import com.ddastoor.enotesmgr.core.audit.DuplicateAudit
import com.ddastoor.enotesmgr.core.audit.DuplicateNoteInput
import com.ddastoor.enotesmgr.core.audit.DuplicateReason
import com.ddastoor.enotesmgr.core.audit.HibpHttpResponse
import com.ddastoor.enotesmgr.core.audit.HibpRangeFetcher
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.deaddrop.DeadDropBuilder
import com.ddastoor.enotesmgr.core.deaddrop.WasmDeadDropAssets
import com.ddastoor.enotesmgr.core.diff.DiffLineType
import com.ddastoor.enotesmgr.core.diff.LineDiff
import com.ddastoor.enotesmgr.core.expiry.ExpiryRadar
import com.ddastoor.enotesmgr.core.expiry.ExpirySource
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.smart.CharCellKind
import com.ddastoor.enotesmgr.core.smart.LineActionType
import com.ddastoor.enotesmgr.core.smart.NoteBodyRef
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.NoteTitleRef
import com.ddastoor.enotesmgr.core.smart.ReadOnlyTokenType
import com.ddastoor.enotesmgr.core.smart.RelayRole
import com.ddastoor.enotesmgr.core.smart.SmartFieldType
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.smart.TotpSpec
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.core.templates.TemplateValidationResult
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.time.Instant

class SmartNoteAndAuditTest {

    companion object {
        private val crypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }
        private val BARE_PRODUCT_NAME_RE = Regex("e" + "Notes(?!Mgr| Manager)")
    }

    // ========================================================================
    // 1. SmartNoteParser — Password Rotation (same-line, multi-line, multi-login)
    // ========================================================================

    @Test
    fun rotatePasswordHandlesStructuredInlineAndArchivesOldSafely() {
        val structured = listOf(
            "<h3>Login / Account</h3>",
            "<div><strong>Website:</strong> https://bank.example.com</div>",
            "<div><strong>Username:</strong> alice</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">OldPass&lt;1&gt;</span></div>",
        ).joinToString("\n")

        val res = SmartNoteParser.rotatePasswordInHtml(
            html = structured,
            newPassword = "NewPass\"<2>&'",
            dateStr = "2026-12-29",
        )
        assertTrue(res.updated)
        assertEquals("OldPass<1>", res.oldPassword)
        assertTrue(res.archivedOld)
        assertEquals("2026-12-29", res.dateStr)
        assertTrue(res.html.contains("<span class=\"secret-mask\">NewPass&quot;&lt;2&gt;&amp;&#39;</span>"))
        assertTrue(res.html.contains("<div><strong>Previous password (2026-12-29):</strong> <span class=\"secret-mask\">OldPass&lt;1&gt;</span></div>"))
        assertFalse(res.html.contains("<2>"))
    }

    @Test
    fun rotatePasswordHandlesMultilinePasswordWithZeroStalePlaintext() {
        // Case A: standalone <div>Password</div><div>Pajuhf187</div>
        val mlNoColon = "<div>Password</div><div>Pajuhf187</div>"
        val rotA = SmartNoteParser.rotatePasswordInHtml(mlNoColon, "RotMl#1!", dateStr = "2026-12-29")
        assertTrue(rotA.updated)
        assertEquals("Pajuhf187", rotA.oldPassword)
        assertTrue(rotA.archivedOld)
        assertTrue(rotA.html.contains("<div>Password</div><div><span class=\"secret-mask\">RotMl#1!</span></div>"))
        assertTrue(rotA.html.contains("Previous password (2026-12-29):</strong> <span class=\"secret-mask\">Pajuhf187</span>"))

        // Case B: <div><strong>Password:</strong></div><div>Pajuhf187</div>
        val mlBoldColon = "<div><strong>Password:</strong></div><div>Pajuhf187</div>"
        val rotB = SmartNoteParser.rotatePasswordInHtml(mlBoldColon, "RotMl#2!", dateStr = "2026-12-29")
        val beforeArchive = rotB.html.substringBefore("Previous password")
        assertTrue(rotB.updated)
        assertEquals("Pajuhf187", rotB.oldPassword)
        assertFalse("Must leave zero stale plaintext on next line", beforeArchive.contains("Pajuhf187"))
        assertTrue(rotB.html.contains("<div><strong>Password:</strong></div><div><span class=\"secret-mask\">RotMl#2!</span></div>"))

        // Case C: full multiline plain note rotated twice in sequence
        val fullMl = "Website\nhdfcbank.co.in\nUsername\nDdastoor\nPassword\nPajuhf187"
        val rot1 = SmartNoteParser.rotatePasswordInHtml(fullMl, "MlFirst#1!", dateStr = "2026-12-29")
        val rot2 = SmartNoteParser.rotatePasswordInHtml(rot1.html, "MlSecond#2!", dateStr = "2026-12-30")
        assertTrue(rot1.updated && rot1.oldPassword == "Pajuhf187")
        assertTrue(rot2.updated && rot2.oldPassword == "MlFirst#1!")
        assertTrue(rot2.html.contains("MlSecond#2!"))
        assertTrue(rot2.html.contains("Previous password (2026-12-29):"))
        assertTrue(rot2.html.contains("Previous password (2026-12-30):"))
    }

    @Test
    fun rotatePasswordSupportsMultiLoginTargetOccurrenceAndFaultCases() {
        val multiLogin = listOf(
            "<h4>Personal Login</h4>",
            "<div><strong>Username:</strong> pers_user</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">PassOne#1</span></div>",
            "<hr>",
            "<h4>Corporate Login</h4>",
            "<div><strong>Username:</strong> corp_user</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">PassTwo#2</span></div>",
        ).joinToString("\n")

        val found = SmartNoteParser.findRotatablePasswords(multiLogin)
        assertEquals(2, found.size)
        assertEquals(0, found[0].occurrenceIndex)
        assertEquals(1, found[1].occurrenceIndex)

        val r0 = SmartNoteParser.rotatePasswordInHtml(multiLogin, "NewPers#1!", dateStr = "2026-12-29", targetOccurrence = 0)
        assertTrue(r0.updated)
        assertEquals("PassOne#1", r0.oldPassword)
        assertTrue(r0.html.contains("NewPers#1!"))
        assertTrue(r0.html.contains("PassTwo#2"))

        val r1 = SmartNoteParser.rotatePasswordInHtml(r0.html, "NewCorp#2!", dateStr = "2026-12-30", targetOccurrence = 1)
        assertTrue(r1.updated)
        assertEquals("PassTwo#2", r1.oldPassword)
        assertTrue(r1.html.contains("NewPers#1!"))
        assertTrue(r1.html.contains("NewCorp#2!"))

        // Out-of-range & negative targetOccurrence
        val outOfRange = SmartNoteParser.rotatePasswordInHtml(multiLogin, "Nope#1!", targetOccurrence = 5)
        assertFalse(outOfRange.updated)
        assertEquals("no_password_line", outOfRange.reason)

        val negativeOcc = SmartNoteParser.rotatePasswordInHtml(multiLogin, "Nope#1!", targetOccurrence = -1)
        assertFalse(negativeOcc.updated)
        assertEquals("no_password_line", negativeOcc.reason)

        // Fault & guard cases
        assertEquals("empty_new_password", SmartNoteParser.rotatePasswordInHtml(multiLogin, "   ").reason)
        assertEquals("no_password_line", SmartNoteParser.rotatePasswordInHtml("", "ValidPass#1!").reason)
        assertEquals("no_password_line", SmartNoteParser.rotatePasswordInHtml("data:application/pdf;base64,JVBERi0x", "ValidPass#1!").reason)
        assertEquals("no_password_line", SmartNoteParser.rotatePasswordInHtml("<div>Just a grocery list</div>", "ValidPass#1!").reason)
        assertEquals(
            "no_password_line",
            SmartNoteParser.rotatePasswordInHtml("<div>Previous password (2025-01-01):</div><div>OldArch1!</div>", "New#1!").reason,
        )

        // Placeholder is NOT archived; <hr> is NEVER crossed
        val placeholderRot = SmartNoteParser.rotatePasswordInHtml("<div>Password:</div><div>••••••</div>", "RealFirst#1!", dateStr = "2026-12-29")
        assertTrue(placeholderRot.updated)
        assertFalse(placeholderRot.archivedOld)

        val hrGuard = SmartNoteParser.rotatePasswordInHtml("<div>Password:</div><hr><div>KeepMe</div>", "InlineOnly#1!", dateStr = "2026-12-29")
        assertTrue(hrGuard.updated)
        assertTrue(hrGuard.html.contains("<hr><div>KeepMe</div>"))

        // Malformed unclosed HTML does not crash
        val malformed = "<div><strong>Password: unclosed_pw_123"
        val rotMalformed = SmartNoteParser.rotatePasswordInHtml(malformed, "FixedPass#99!", dateStr = "2026-12-29")
        assertTrue(rotMalformed.updated)
        assertEquals("unclosed_pw_123", rotMalformed.oldPassword)
    }

    // ========================================================================
    // 2. SmartNoteParser — Fields, Relay, Inline Tokens, TOTP, Cards, Wi-Fi, TOC, Split, Grid, Sort
    // ========================================================================

    @Test
    fun quickCopyFieldsAndTwoStepLoginRelayOrderCorrectly() {
        val html = listOf(
            "<div><strong>Website:</strong> https://portal.example.com/login</div>",
            "<div><strong>Username:</strong> alice@example.com</div>",
            "<div><strong>Previous password (2025-11-01):</strong> <span class=\"secret-mask\">OldArchived!</span></div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">ActivePass#99</span></div>",
            "<div><strong>2FA:</strong> otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&amp;issuer=Example</div>",
            "<div><strong>API Key:</strong> ||sk_live_abc123456||</div>",
            "<div><strong>Support Phone:</strong> +1-800-555-0199</div>",
            "<div><strong>IBAN:</strong> DE89370400440532013000</div>",
        ).joinToString("\n")

        val fields = SmartNoteParser.extractQuickCopyFields(html)
        assertEquals(8, fields.size)
        assertEquals(SmartFieldType.URL, fields[0].fieldType)
        assertEquals(0, fields[0].lineIndex)
        assertEquals(SmartFieldType.USERNAME, fields[1].fieldType)
        assertTrue(fields[2].isPreviousPassword)
        assertEquals(SmartFieldType.PASSWORD, fields[3].fieldType)
        assertEquals(SmartFieldType.TOTP, fields[4].fieldType)
        assertNotNull(fields[4].totpSpec)
        assertEquals(SmartFieldType.API_KEY, fields[5].fieldType)
        assertTrue(fields[5].isMasked)
        assertEquals(SmartFieldType.PHONE, fields[6].fieldType)
        assertEquals(SmartFieldType.IBAN_ACCOUNT, fields[7].fieldType)

        // 2-Step Login Relay: Username (1) -> Active Password (3) -> 2FA (4), strictly skipping Previous password (2)
        val relay = SmartNoteParser.buildLoginRelaySequenceFromFields(fields)
        assertEquals(3, relay.steps.size)
        assertEquals(RelayRole.USERNAME, relay.steps[0].role)
        assertEquals(1, relay.steps[0].rowIndex)
        assertEquals(RelayRole.PASSWORD, relay.steps[1].role)
        assertEquals(3, relay.steps[1].rowIndex)
        assertEquals(RelayRole.TOTP, relay.steps[2].role)
        assertEquals(4, relay.steps[2].rowIndex)

        assertEquals(RelayRole.PASSWORD, relay.getNextAfter(1)?.role)
        assertEquals(RelayRole.TOTP, relay.getNextAfter(3)?.role)
        assertNull(relay.getNextAfter(4))
        assertNull(relay.getNextAfter(99))

        // Login Combo also skips archived Previous password
        val combo = SmartNoteParser.detectLoginComboFromHtml(html)
        assertNotNull(combo)
        assertEquals("https://portal.example.com/login", combo!!.url)
        assertEquals("alice@example.com", combo.username)
        assertEquals("ActivePass#99", combo.password)
    }

    @Test
    fun totpParsingAndRfc6238MultiHashVectorsMatchStandard() {
        // RFC 6238 test secret ("12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        val sha1Secret = TotpEngine.base32Encode("12345678901234567890".toByteArray(StandardCharsets.US_ASCII))
        val sha256Secret = TotpEngine.base32Encode("12345678901234567890123456789012".toByteArray(StandardCharsets.US_ASCII))
        val sha512Secret = TotpEngine.base32Encode(
            "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(StandardCharsets.US_ASCII),
        )

        val uriSha1 = "otpauth://totp/Bank:alice%40example.com?secret=$sha1Secret&issuer=Bank&algorithm=SHA1&digits=8&period=30"
        val spec1 = SmartNoteParser.parseOtpAuthUri(uriSha1)
        assertNotNull(spec1)
        assertEquals("Bank", spec1!!.issuer)
        assertEquals("alice@example.com", spec1.label)
        assertEquals("94287082", SmartNoteParser.computeTotpCode(spec1, timeMs = 59_000L))

        val spec256 = TotpSpec(label = "t", issuer = "t", secret = sha256Secret, digits = 8, period = 30, algorithm = "SHA256")
        assertEquals("46119246", SmartNoteParser.computeTotpCode(spec256, timeMs = 59_000L))

        val spec512 = TotpSpec(label = "t", issuer = "t", secret = sha512Secret, digits = 8, period = 30, algorithm = "SHA512")
        assertEquals("90693936", SmartNoteParser.computeTotpCode(spec512, timeMs = 59_000L))

        // Labeled Base32 with ||...|| mask
        val labeled = SmartNoteParser.parseTotpLine("GitHub 2FA: ||JBSW Y3DP EHPK 3PXP||")
        assertNotNull(labeled)
        assertEquals("JBSWY3DPEHPK3PXP", labeled!!.secret)
        assertEquals("GitHub", labeled.issuer)

        // Reject HOTP, bad Base32, lowercase prose, unsupported algo, malformed UTF-8 percent encoding
        assertNull(SmartNoteParser.parseOtpAuthUri("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP"))
        assertNull(SmartNoteParser.parseOtpAuthUri("otpauth://totp/Test?secret=NOT!BASE32"))
        assertNull(SmartNoteParser.parseOtpAuthUri("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"))
        assertNull(SmartNoteParser.parseOtpAuthUri("otpauth://totp/Bad%FFPath?secret=JBSWY3DPEHPK3PXP"))
        assertNull(SmartNoteParser.parseTotpLine("2FA: enabled on my phone"))
    }

    @Test
    fun smartInlineTokensTagsWikiLinksMaskedSpansAndUnsafeSchemeBlocking() {
        val sample = "Visit https://example.com/#frag or [[Bank Vault]] with ||s3cr3t|| #banking #2fa_prod color #ff00aa and javascript:alert(1) plus blob:https://evil.com/x"
        val tokens = SmartNoteParser.tokenizeReadOnlyText(
            sample,
            includeMaskedSecrets = true,
            includeInlineTags = true,
        )
        // Strict lossless invariant
        assertEquals(sample, tokens.joinToString("") { it.raw })
        assertTrue(tokens.any { it.type == ReadOnlyTokenType.URL && it.href == "https://example.com/#frag" })
        assertTrue(tokens.any { it.type == ReadOnlyTokenType.WIKI && it.target == "Bank Vault" })
        assertTrue(tokens.any { it.type == ReadOnlyTokenType.MASKED_SECRET && it.secretValue == "s3cr3t" })
        assertTrue(tokens.any { it.type == ReadOnlyTokenType.TAG && it.tag == "banking" })
        // Hex color and unsafe schemes remain plain TEXT
        assertFalse(tokens.any { it.type == ReadOnlyTokenType.TAG && it.tag == "ff00aa" })
        assertFalse(tokens.any { it.type == ReadOnlyTokenType.URL && (it.href?.contains("evil.com") == true || it.href?.contains("javascript") == true) })

        val tags = SmartNoteParser.extractInlineTags("# Heading\nPay bill #Finance #tax-2026 #ff00aa https://x.com/#anchor #finance")
        assertEquals(listOf("Finance", "tax-2026"), tags)

        val spans = SmartNoteParser.extractMaskedSpans("PIN: ||4829|| and code ||AB|CD||")
        assertEquals(2, spans.size)
        assertEquals("4829", spans[0].secret)
        assertEquals("AB|CD", spans[1].secret)
        assertEquals("PIN: •••••••• and code ••••••••", SmartNoteParser.maskInlineSecrets("PIN: ||4829|| and code ||AB|CD||"))

        // Wiki-links, autocomplete suggestions, backlinks, and safe $ replacement
        val refs = listOf(
            NoteTitleRef("1", "HDFC Netbanking"),
            NoteTitleRef("2", "Bank Cards"),
            NoteTitleRef("3", "Personal Banking"),
        )
        assertEquals("1", SmartNoteParser.resolveWikiTarget("hdfc netbanking", refs)?.id)
        val suggestions = SmartNoteParser.suggestWikiTargets("bank", refs)
        assertEquals(listOf("2", "3", "1"), suggestions.map { it.id }) // prefix "Bank Cards" ranks first

        val backlinks = SmartNoteParser.findBacklinks(
            "HDFC Netbanking",
            listOf(
                NoteBodyRef("1", "HDFC Netbanking", "Self [[HDFC Netbanking]]"),
                NoteBodyRef("2", "Bank Cards", "Linked to [[hdfc netbanking]]"),
            ),
        )
        assertEquals(listOf("2"), backlinks.map { it.id })

        val renamed = SmartNoteParser.replaceWikiLinksInText("See [[Old Name]] today", "old name", "Price \$100")
        assertEquals("See [[Price \$100]] today", renamed)
    }

    @Test
    fun characterGridHandlesUnicodeSurrogatesAndAllCharacterClasses() {
        val grid = SmartNoteParser.buildCharacterGrid("A b9!🔐")
        assertEquals(6, grid.size)
        assertEquals(1, grid[0].index)
        assertEquals(CharCellKind.UPPER, grid[0].kind)
        assertEquals(CharCellKind.SPACE, grid[1].kind)
        assertEquals(CharCellKind.LOWER, grid[2].kind)
        assertEquals(CharCellKind.DIGIT, grid[3].kind)
        assertEquals(CharCellKind.SYMBOL, grid[4].kind)
        assertEquals(6, grid[5].index)
        assertEquals("🔐", grid[5].char)
        assertEquals(CharCellKind.SYMBOL, grid[5].kind)
        assertTrue(SmartNoteParser.buildCharacterGrid("").isEmpty())
        assertTrue(SmartNoteParser.buildCharacterGrid(null).isEmpty())
    }

    @Test
    fun tocHeadingsSplitSelectionWifiAndCardsWorkWithEdgeCases() {
        val docHtml = listOf(
            "<h1>Vault Guide</h1>",
            "<div><strong>Account Details</strong></div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">HiddenPw123</span></div>",
            "<div>### Backup Plan</div>",
            "<div>=== Recovery ===</div>",
            "<div>--- Emergency Contacts ---</div>",
        ).joinToString("\n")

        val headings = SmartNoteParser.extractNoteHeadings(docHtml)
        assertEquals(
            listOf("Vault Guide", "Account Details", "Backup Plan", "Recovery", "Emergency Contacts"),
            headings.map { it.label },
        )
        assertEquals(listOf(1, 2, 3, 2, 3), headings.map { it.level })
        assertTrue(headings.zipWithNext().all { (a, b) -> a.lineIndex <= b.lineIndex })

        // Split selection preserves formatting and rejects empty/collapsed selections
        val editorText = "**Keep Line**\n**Split Section**\nPassword: ||TopSecret1!||\nTail Line"
        val start = editorText.indexOf("**Split Section**")
        val end = editorText.indexOf("\nTail Line")
        val split = SmartNoteParser.splitNoteSelection(editorText, start, end, sourceTitle = "Main")
        assertNotNull(split)
        assertTrue(split!!.extractedHtml.contains("<b>Split Section</b>"))
        assertTrue(split.extractedHtml.contains("class=\"secret-mask\""))
        assertFalse(split.sourceHtml.contains("TopSecret1!"))
        assertTrue(split.sourceHtml.contains("Keep Line"))
        assertTrue(split.sourceHtml.contains("Tail Line"))
        assertNull(SmartNoteParser.splitNoteSelection(editorText, 5, 5))
        assertNull(SmartNoteParser.splitNoteSelection("   \n  ", 0, 5))

        // Duplicate name avoids nested (copy) (copy)
        assertEquals(
            "Bank Entry (copy 2)",
            SmartNoteParser.buildDuplicateNoteName("Bank Entry (copy)", listOf("Bank Entry", "bank entry (copy)")),
        )

        // Wi-Fi QR escaping & length check
        val wifi = SmartNoteParser.detectWifiBlock("SSID: Home;WiFi:5G\nPassword: P@ss\"word\\1\nHidden: yes")
        assertNotNull(wifi)
        assertEquals("WIFI:T:WPA;S:Home\\;WiFi\\:5G;P:P@ss\\\"word\\\\1;H:true;;", wifi!!.payload)
        assertFalse(wifi.tooLong)
        assertTrue(SmartNoteParser.buildWifiQrPayload("S".repeat(220), "pw")!!.tooLong)

        // Cards & Luhn
        val visa = SmartNoteParser.detectCardCandidate("Card: 4111-1111-1111-1111")
        assertNotNull(visa)
        assertTrue(visa!!.luhnValid)
        assertEquals("Visa", visa.brand)
        assertEquals("4111 1111 1111 1111", visa.formatted)

        val invalidCards = SmartNoteParser.findInvalidLuhnCards(
            "Card: 4111 1111 1111 1112\nPAN Card: 4111 1111 1111 1112\nPhone: +1 4111 1111 1111 111",
        )
        assertEquals(1, invalidCards.size)
        assertEquals(1, invalidCards[0].lineNum)
    }

    @Test
    fun sortAndFilterVaultEntriesRespectPinnedAndModes() {
        val entries = listOf(
            DriveFileEntry("b", "Beta", modifiedTime = "2026-12-01T10:00:00Z"),
            DriveFileEntry("a", "Alpha", modifiedTime = "2026-12-20T10:00:00Z", appProperties = mapOf("Sensitive" to "yes")),
            DriveFileEntry("c", "Gamma", modifiedTime = "2026-12-10T10:00:00Z"),
        )
        val alphaPinned = SmartNoteParser.sortVaultEntries(entries, NoteSortMode.ALPHA_ASC, pinnedIds = listOf("c"))
        assertEquals(listOf("c", "a", "b"), alphaPinned.map { it.id })

        val desc = SmartNoteParser.sortVaultEntries(entries, NoteSortMode.ALPHA_DESC)
        assertEquals(listOf("c", "b", "a"), desc.map { it.id })

        val newest = SmartNoteParser.sortVaultEntries(entries, NoteSortMode.MODIFIED_NEWEST)
        assertEquals(listOf("a", "c", "b"), newest.map { it.id })

        val expirySort = SmartNoteParser.sortVaultEntries(
            entries,
            NoteSortMode.EXPIRY_SOONEST,
            expiryDaysByNoteId = mapOf("b" to 5, "a" to 40),
        )
        assertEquals(listOf("b", "a", "c"), expirySort.map { it.id })

        val filtered = SmartNoteParser.filterVaultEntries(
            entries = entries,
            noteTags = mapOf("a" to listOf("Finance"), "b" to listOf("Work")),
            requiredTag = "finance",
            sensitiveOnly = true,
        )
        assertEquals(listOf("a"), filtered.map { it.id })
    }

    // ========================================================================
    // 3. LineDiff — LCS, Hunks, HTML Extraction & Fallback
    // ========================================================================

    @Test
    fun lineDiffCoversEmptyIdenticalAddedRemovedUnicodeHtmlAndFallback() {
        val empty = LineDiff.computeLineDiff("", "")
        assertFalse(empty.hasChanges)
        assertTrue(empty.lines.isEmpty())
        assertTrue(empty.hunks.isEmpty())

        val same = LineDiff.computeLineDiff("a\nb\nc", "a\r\nb\r\nc\n")
        assertFalse(same.hasChanges)
        assertEquals(3, same.unchangedCount)

        val allAdded = LineDiff.computeLineDiff("", "x\ny")
        assertEquals(2, allAdded.addedCount)
        assertEquals(0, allAdded.removedCount)
        assertEquals(1, allAdded.hunks.size)

        val allRemoved = LineDiff.computeLineDiff("x\ny", "")
        assertEquals(0, allRemoved.addedCount)
        assertEquals(2, allRemoved.removedCount)

        val mixed = LineDiff.computeLineDiff(
            "Header\nOld line 🔒\nMiddle\nFooter",
            "Header\nNew line 🔓\nAdded 日本語\nMiddle\nFooter",
        )
        assertEquals(2, mixed.addedCount)
        assertEquals(1, mixed.removedCount)
        assertEquals(3, mixed.unchangedCount)
        assertTrue(mixed.lines.any { it.type == DiffLineType.REMOVED && it.text == "Old line 🔒" })
        assertTrue(mixed.lines.any { it.type == DiffLineType.ADDED && it.text == "Added 日本語" })
        assertEquals(1, mixed.hunks.size)

        // Large-diff fallback protects RAM/CPU
        val bigOld = (1..40).map { "old-$it" }
        val bigNew = (1..40).map { "new-$it" }
        val fallback = LineDiff.computeLineDiff(bigOld, bigNew, maxCells = 100)
        assertTrue(fallback.usedFallback)
        assertEquals(40, fallback.removedCount)
        assertEquals(40, fallback.addedCount)

        // Safe HTML extraction drops <script> and formats checklists/images/tables
        val htmlDiff = LineDiff.computeHtmlDiff(
            "<div>Hello<script>evil()</script></div><div class=\"checklist-row\"><input type=\"checkbox\" /> Task</div>",
            "<div>Hello</div><div class=\"checklist-row\"><input type=\"checkbox\" checked /> Task</div><img alt=\"ID\" src=\"data:image/png;base64,AA==\">",
        )
        assertFalse(htmlDiff.lines.any { it.text.contains("evil") })
        assertTrue(htmlDiff.lines.any { it.type == DiffLineType.REMOVED && it.text == "[ ] Task" })
        assertTrue(htmlDiff.lines.any { it.type == DiffLineType.ADDED && it.text == "[x] Task" })
        assertTrue(htmlDiff.lines.any { it.type == DiffLineType.ADDED && it.text == "[Image: ID]" })
    }

    // ========================================================================
    // 4. ExpiryRadar — Dates, Classification, Vault Collection & Zero-Secret ICS
    // ========================================================================

    @Test
    fun expiryRadarValidatesDatesClassifiesUrgencyAndBuildsZeroSecretIcs() {
        // Strict leap-year & calendar validation
        assertTrue(ExpiryRadar.isValidIsoDate("2024-02-29"))
        assertTrue(ExpiryRadar.isValidIsoDate("2028-02-29"))
        assertFalse(ExpiryRadar.isValidIsoDate("2026-02-29"))
        assertFalse(ExpiryRadar.isValidIsoDate("2026-04-31"))
        assertFalse(ExpiryRadar.isValidIsoDate("not-a-date"))

        assertEquals("2024-02-29", ExpiryRadar.normalizeDateToken("02/24"))
        assertEquals("2026-02-28", ExpiryRadar.normalizeDateToken("02/26"))
        assertEquals("2028-12-31", ExpiryRadar.normalizeDateToken("12/2028"))

        // Classification boundaries
        val today = "2026-06-01"
        assertEquals(ExpiryStatus.EXPIRED, ExpiryRadar.classifyExpiry("2026-05-31", today)!!.status)
        assertEquals(-1, ExpiryRadar.classifyExpiry("2026-05-31", today)!!.daysRemaining)
        assertEquals(ExpiryStatus.URGENT_30_DAYS, ExpiryRadar.classifyExpiry("2026-07-01", today)!!.status)
        assertEquals(ExpiryStatus.UPCOMING_90_DAYS, ExpiryRadar.classifyExpiry("2026-07-02", today)!!.status)
        assertEquals(ExpiryStatus.UPCOMING_90_DAYS, ExpiryRadar.classifyExpiry("2026-08-30", today)!!.status)
        assertEquals(ExpiryStatus.OK, ExpiryRadar.classifyExpiry("2026-08-31", today)!!.status)
        assertNull(ExpiryRadar.classifyExpiry("2026-02-29", today))

        // Extraction + vault collection merging explicit & inline while skipping locked sensitive envelopes
        val extracted = ExpiryRadar.extractExpiriesFromText(
            "<div>Passport Expires: 2026-06-15</div><div>Exp: 08/26</div><div>Renewal: ||2027-01-10||</div>",
        )
        assertEquals(3, extracted.size)
        assertTrue(ExpiryRadar.extractExpiriesFromText(SensitiveNote.wrapSensitive("YWJjZA==")).isEmpty())

        val settings = SettingsJson(
            noteExpiries = mapOf(
                "n1" to NoteExpiryMeta(entries = listOf(NoteExpiryEntry(date = "2026-06-15", label = "Passport"))),
            ),
        )
        val report = ExpiryRadar.collectVaultExpiries(
            entries = listOf(DriveFileEntry("n1", "My Passport"), DriveFileEntry("n2", "Secret Vault")),
            settings = settings,
            decryptedTexts = mapOf(
                "n1" to "Expires: 2026-06-15\nVisa Valid Until: 2026-05-01",
                "n2" to SensitiveNote.wrapSensitive("YWJjZA=="),
            ),
            todayIso = today,
        )
        assertEquals(2, report.totalCount)
        assertEquals(1, report.expiredCount)
        assertEquals(1, report.urgentCount)
        assertEquals(ExpirySource.EXTRACTED, report.items[0].source) // 2026-05-01 soonest
        assertEquals(ExpirySource.EXPLICIT, report.items[1].source)  // 2026-06-15 explicit deduped

        // RFC 5545 .ics verification: strict CRLF, escaping, 75-octet folding, zero secret leakage
        val longTitle = "Renewal; Passport, \\ Backup — " + "🔒".repeat(25)
        val ics = ExpiryRadar.buildSafeCalendarIcs(
            title = longTitle,
            isoDate = "2026-12-31",
            alarmDaysBefore = 14,
            nowUtc = Instant.parse("2026-06-01T12:00:00Z"),
        )
        assertTrue(ics.startsWith("BEGIN:VCALENDAR\r\n"))
        assertTrue(ics.endsWith("END:VCALENDAR\r\n"))
        assertFalse("Strict CRLF only", Regex("(?<!\\r)\\n").containsMatchIn(ics))
        assertTrue(ics.contains("DTSTART;VALUE=DATE:20261231\r\n"))
        assertTrue(ics.contains("DTEND;VALUE=DATE:20270101\r\n"))
        assertTrue(ics.contains("TRIGGER:-P14D\r\n"))
        assertTrue(ics.contains("\\;"))
        assertTrue(ics.contains("\\,"))
        assertTrue(ics.contains("\\\\"))
        assertFalse(BARE_PRODUCT_NAME_RE.containsMatchIn(ics))
        for (foldedLine in ics.split("\r\n")) {
            assertTrue(
                "Every ICS line must be <= 75 UTF-8 octets",
                foldedLine.toByteArray(StandardCharsets.UTF_8).size <= 75,
            )
        }

        try {
            ExpiryRadar.buildSafeCalendarIcs("Bad", "2026-02-29")
            fail("Expected invalid ISO date to throw")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    // ========================================================================
    // 5. BreachAudit — Strength, Reuse & HIBP k-Anonymity
    // ========================================================================

    @Test
    fun breachAuditScoresWeakReusedAndVerifiesStrictKAnonymity() = runBlocking {
        // Local audit skips locked sensitive notes & archived Previous password lines
        val rotated = SmartNoteParser.rotatePasswordInHtml(
            "<div>Password: password123</div>",
            "V7\$rT9@nK2!qW5#x",
            dateStr = "2026-12-29",
        )
        val local = BreachAudit.runLocalPasswordAudit(
            listOf(
                AuditNoteInput("n1", "Rotated Bank", rotated.html),
                AuditNoteInput("n2", "Reuse A", "<div>Password: SharedWeak1</div><div>PIN: 1234</div>"),
                AuditNoteInput("n3", "Reuse B", "<div>Passcode: SharedWeak1</div>"),
                AuditNoteInput("n4", "Locked Sens", SensitiveNote.wrapSensitive("YWJjZA==")),
            ),
        )
        assertEquals(4, local.totalChecked)
        assertFalse("Archived weak password must not be flagged", local.weak.any { it.noteId == "n1" })
        assertTrue(local.weak.any { it.noteId == "n2" && it.isPin })
        assertEquals(1, local.reusedGroups.size)
        assertEquals(2, local.reusedGroups[0].count)
        assertEquals(64, local.reusedGroups[0].hash.length)
        assertFalse(local.reusedGroups[0].hash.contains("SharedWeak1"))

        // HIBP k-anonymity check
        val pwnedPw = "password123" // SHA-1: CBFDAC6008F9CAB4083784CBD1874F76618D2A97
        val cleanPw = "Z9!qW2#eR5\$tY8^uI1*"
        val pwnedSha1 = BreachAudit.sha1HexUpper(pwnedPw)
        val cleanSha1 = BreachAudit.sha1HexUpper(cleanPw)
        assertEquals("CBFDAC6008F9CAB4083784CBD1874F76618D2A97", pwnedSha1)

        val observedUrls = ArrayList<String>()
        val observedHeaders = ArrayList<Map<String, String>>()
        val fakeFetcher = HibpRangeFetcher { url, headers ->
            observedUrls.add(url)
            observedHeaders.add(headers)
            assertTrue("Only 5-char prefix allowed: $url", Regex("^https://api\\.pwnedpasswords\\.com/range/[0-9A-F]{5}$").matches(url))
            assertFalse("Full SHA-1 must never leave device", url.contains(pwnedSha1) || url.contains(cleanSha1))
            assertFalse("Plaintext must never leave device", url.contains(pwnedPw) || url.contains(cleanPw))
            assertEquals("true", headers["Add-Padding"])

            val prefix = url.substringAfterLast('/')
            val body = when (prefix) {
                pwnedSha1.substring(0, 5) -> "${pwnedSha1.substring(5)}:3861493\r\n00000000000000000000000000000000000:0\r\n"
                cleanSha1.substring(0, 5) -> "${cleanSha1.substring(5)}:0\r\nMALFORMED_LINE\r\n"
                else -> ""
            }
            HibpHttpResponse(statusCode = 200, body = body)
        }

        val candidates = listOf(
            CandidatePassword("n1", "Email", "Password", pwnedPw, false),
            CandidatePassword("n2", "Dup Email", "Password", pwnedPw, false), // deduplicates prefix!
            CandidatePassword("n3", "Vault", "Password", cleanPw, false),
        )
        val report = BreachAudit.runHibpBreachCheck(candidates, fetcher = fakeFetcher)
        assertEquals(2, report.prefixesQueried)
        assertEquals(3, report.checkedCount)
        assertEquals(2, report.breached.size)
        assertEquals(3861493, report.breached[0].count)

        // Fault paths: 429, 500, timeout, empty input
        val emptyReport = BreachAudit.runHibpBreachCheck(emptyList(), fetcher = fakeFetcher)
        assertEquals(0, emptyReport.prefixesQueried)

        for (code in listOf(429, 500)) {
            try {
                BreachAudit.runHibpBreachCheck(
                    candidates.take(1),
                    fetcher = HibpRangeFetcher { _, _ -> HibpHttpResponse(code, "error") },
                )
                fail("Expected HTTP $code failure")
            } catch (e: IllegalStateException) {
                assertTrue(e.message!!.contains(code.toString()))
            }
        }

        try {
            BreachAudit.runHibpBreachCheck(
                candidates.take(1),
                fetcher = HibpRangeFetcher { _, _ -> throw SocketTimeoutException("timed out") },
            )
            fail("Expected timeout exception")
        } catch (_: IOException) {
            // expected
        }
    }

    // ========================================================================
    // 6. DuplicateAudit — Domains, Schemeless host:port, Clustering & Safe Merge
    // ========================================================================

    @Test
    fun duplicateAuditNormalizesDomainsClustersAndBuildsLosslessSafeMerge() {
        assertEquals("hdfcbank.com", DuplicateAudit.normalizeDomainForAudit("https://www.hdfcbank.com/login?next=/home"))
        assertEquals("hdfcbank.co.in", DuplicateAudit.normalizeDomainForAudit("netbanking.hdfcbank.co.in"))
        assertEquals("hdfc.bank.in", DuplicateAudit.normalizeDomainForAudit("https://now.hdfc.bank.in/auth"))
        assertEquals("axis.bank.in", DuplicateAudit.normalizeDomainForAudit("https://omni.axis.bank.in/login"))
        assertEquals("sbi.bank.in", DuplicateAudit.normalizeDomainForAudit("https://retail.sbi.bank.in/retail/login.htm"))
        assertEquals("bajaj.fin.in", DuplicateAudit.normalizeDomainForAudit("https://portal.bajaj.fin.in/signin"))
        assertEquals("itau.b.br", DuplicateAudit.normalizeDomainForAudit("https://ib.itau.b.br/login"))
        assertEquals("barclays.co.uk", DuplicateAudit.normalizeDomainForAudit("https://secure.barclays.co.uk/olb/auth"))
        assertEquals("bank.com", DuplicateAudit.normalizeDomainForAudit("bank.com:443"))
        assertEquals("hdfcbank.co.in", DuplicateAudit.normalizeDomainForAudit("sub.hdfcbank.co.in:8443/login"))
        assertEquals("localhost:8443", DuplicateAudit.normalizeDomainForAudit("localhost:8443"))
        assertEquals("localhost:8443", DuplicateAudit.normalizeDomainForAudit("http://localhost:8443/admin"))
        assertEquals("192.168.1.10", DuplicateAudit.normalizeDomainForAudit("http://192.168.1.10:8080/admin"))
        assertEquals("example.org", DuplicateAudit.normalizeDomainForAudit("https://example.org.:8080/a/b"))

        // Reject invalid / bare public suffixes / bare localhost / emails / unsafe schemes
        assertNull(DuplicateAudit.normalizeDomainForAudit("localhost"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("co.in"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("bank.in"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("fin.in"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("b.br"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("co.uk"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("user@example.com"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("javascript:alert(1)"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("ftp://files.example.com"))
        assertNull(DuplicateAudit.normalizeDomainForAudit("https://example.com\ninjected"))

        // Title similarity avoids false positives on generic category words
        assertTrue(DuplicateAudit.computeTitleSimilarity("HDFC Bank", "HDFC Netbanking (copy 2)") >= 0.75)
        assertTrue(DuplicateAudit.computeTitleSimilarity("Bank of America", "Bank of India") < 0.75)

        val audit = DuplicateAudit.findDuplicateLoginClusters(
            listOf(
                DuplicateNoteInput("1", "HDFC Main", "<div>Website: https://netbanking.hdfcbank.co.in</div><div>Username: alice</div><div>Branch: Mumbai</div>"),
                DuplicateNoteInput("2", "HDFC Old", "<div>Website: hdfcbank.co.in:443</div><div>Username: alice</div><div>RM Phone: +919876543210</div>"),
                DuplicateNoteInput("3", "Local Router A", "<div>Website: localhost:8443</div><div>Username: admin</div>"),
                DuplicateNoteInput("4", "Local Router B", "<div>Website: http://localhost:8443/login</div><div>Username: root</div>"),
                DuplicateNoteInput("5", "Locked Secret", SensitiveNote.wrapSensitive("YWJjZA=="), isSensitive = true, isUnlocked = false),
                DuplicateNoteInput("6", "Photo", "data:image/png;base64,iVBORw0KGgo=", isBinary = true),
                DuplicateNoteInput("7", "HDFC Bank", "<div>Website: https://now.hdfc.bank.in/auth</div><div>Username: 22999919</div>"),
                DuplicateNoteInput("8", "Axis Bank", "<div>Website: https://omni.axis.bank.in/login</div><div>Username: 878788732</div>"),
                DuplicateNoteInput("9", "SBI - State Bank Of India", "<div>Website: https://retail.sbi.bank.in/retail/login.htm</div><div>Username: ddastoor</div>"),
            ),
        )
        assertEquals(7, audit.scannedCount)
        assertEquals(1, audit.skippedSensitiveCount)
        assertEquals(1, audit.skippedBinaryCount)
        assertEquals(2, audit.clusters.size)
        assertTrue(audit.clusters.all { it.reason == DuplicateReason.SAME_DOMAIN })

        // Safe Merge combines unique lines without losing data or duplicating shared lines
        val hdfcCluster = audit.clusters.first { it.matchDetail == "hdfcbank.co.in" }
        val merge = DuplicateAudit.buildSafeMergePreview(hdfcCluster.items, primaryId = "1")
        assertEquals("HDFC Main", merge.mergedTitle)
        assertTrue(merge.mergedLines.any { it.contains("Branch: Mumbai") })
        assertTrue(merge.mergedLines.any { it.contains("RM Phone: +919876543210") })
        assertTrue(merge.deduplicatedLineCount >= 1) // shared "Username: alice" deduplicated
        assertTrue(merge.addedLineCount >= 1)
    }

    // ========================================================================
    // 7. DeadDropBuilder — WebCrypto & WASM Round-Trip, Expiry & XSS Escaping
    // ========================================================================

    @Test
    fun deadDropBuilderRoundTripsWebCryptoAndWasmWithExpiryAndXssProtection() {
        // Validation & generator
        assertFalse(DeadDropBuilder.validatePassphrase("").ok)
        assertFalse(DeadDropBuilder.validatePassphrase("        ").ok)
        assertFalse(DeadDropBuilder.validatePassphrase("short7!").ok)
        assertTrue(DeadDropBuilder.validatePassphrase("valid8!!").ok)
        val genPass = DeadDropBuilder.generatePassphrase()
        assertTrue(DeadDropBuilder.validatePassphrase(genPass.value).ok)

        val evilTitle = "Emergency / Info </script><img src=x onerror=alert(1)>"
        val secretHtml = "<div><strong>Safe Combo:</strong> 42-19-88</div><div>Breakout </script> test</div>"
        val pass = "Amber-Falcon-9274!"
        val expiresAt = "2027-01-01T00:00:00Z"

        // Mode A: Standalone WebCrypto AES-256-GCM + PBKDF2-SHA256
        val webCryptoFile = DeadDropBuilder.createWebCryptoDeadDrop(
            title = evilTitle,
            noteHtmlOrText = secretHtml,
            passphrase = pass,
            createdIso = "2026-12-29T12:00:00Z",
            expiresAtIso = expiresAt,
            iterations = 20_000, // fast deterministic unit test work factor (>= MIN_PBKDF2_ITERATIONS)
        )
        assertTrue(webCryptoFile.filename.endsWith("-deaddrop.html"))
        assertFalse(Regex("[/\\\\<>:*?\"|]").containsMatchIn(webCryptoFile.filename))
        assertTrue(webCryptoFile.html.contains(DeadDropBuilder.DEAD_DROP_WEBCRYPTO_CSP))
        assertFalse("Must never leak plaintext", webCryptoFile.html.contains("42-19-88"))
        assertFalse("Must never leak passphrase", webCryptoFile.html.contains(pass))
        assertFalse("Zero bare product name", BARE_PRODUCT_NAME_RE.containsMatchIn(webCryptoFile.html))
        assertFalse("Zero innerHTML sink", Regex("\\binnerHTML\\b").containsMatchIn(webCryptoFile.html))

        // Exactly ONE <script>...</script> block — zero premature </script> breakout!
        val scriptMatches = Regex("<script>([\\s\\S]*?)</script>").findAll(webCryptoFile.html).toList()
        assertEquals(1, scriptMatches.size)

        // Decrypt before expiry succeeds
        val decrypted = DeadDropBuilder.decryptWebCryptoDeadDropHtml(
            html = webCryptoFile.html,
            passphrase = pass,
            nowInstant = Instant.parse("2026-12-30T00:00:00Z"),
        )
        assertEquals(1, decrypted.v)
        assertEquals(evilTitle, decrypted.title)
        assertEquals("html", decrypted.kind)
        assertEquals(secretHtml, decrypted.body)
        assertEquals(expiresAt, decrypted.expiresAt)

        // Wrong passphrase rejected
        try {
            DeadDropBuilder.decryptWebCryptoDeadDropHtml(
                html = webCryptoFile.html,
                passphrase = "Wrong-Passphrase-999!",
                nowInstant = Instant.parse("2026-12-30T00:00:00Z"),
            )
            fail("Expected wrong passphrase rejection")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Expired Dead Drop rejected when enforceExpiry = true
        try {
            DeadDropBuilder.decryptWebCryptoDeadDropHtml(
                html = webCryptoFile.html,
                passphrase = pass,
                nowInstant = Instant.parse("2027-01-02T00:00:00Z"),
                enforceExpiry = true,
            )
            fail("Expected expired Dead Drop rejection")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("expired", ignoreCase = true))
        }

        // Tampered ciphertext rejected by AES-GCM tag
        val origEnv = DeadDropBuilder.extractWebCryptoEnvelope(webCryptoFile.html)!!
        val tamperedCipher = if (origEnv.ciphertext.startsWith("A")) "B" + origEnv.ciphertext.drop(1) else "A" + origEnv.ciphertext.drop(1)
        try {
            DeadDropBuilder.decryptWebCryptoEnvelope(
                origEnv.copy(ciphertext = tamperedCipher),
                passphrase = pass,
                nowInstant = Instant.parse("2026-12-30T00:00:00Z"),
            )
            fail("Expected GCM tag authentication failure")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Mode B: Exact Web WASM Argon2id + XSalsa20-Poly1305 parity
        val mockAssets = WasmDeadDropAssets(
            cryptoWasmB64 = "AGFzbQE=",
            wasiShimJs = "export class WASI {} // </script> test",
            cryptoJs = "import { WASI } from './wasi.js'; export const cryptoReady = Promise.resolve(); export function decryptData(){}",
        )
        val wasmFile = DeadDropBuilder.createWasmDeadDrop(
            title = evilTitle,
            noteHtmlOrText = secretHtml,
            passphrase = pass,
            assets = mockAssets,
            crypto = crypto,
            createdIso = "2026-12-29T12:00:00Z",
        )
        assertTrue(wasmFile.html.contains(DeadDropBuilder.DEAD_DROP_WASM_CSP))
        assertEquals(1, Regex("<script>([\\s\\S]*?)</script>").findAll(wasmFile.html).count())
        val wasmDecrypted = DeadDropBuilder.decryptWasmDeadDropHtml(wasmFile.html, pass, crypto)
        assertEquals(secretHtml, wasmDecrypted.body)
        assertEquals(evilTitle, wasmDecrypted.title)
    }

    // ========================================================================
    // 8. NoteTemplates — Built-Ins, Extended Presets & Secret-Stripping Custom Templates
    // ========================================================================

    @Test
    fun noteTemplatesPreserveBuiltinsStripSecretsAndValidateCustomTemplates() {
        // Built-ins preserve exact 5 Web items and trigger zero secret warnings
        assertEquals(5, NoteTemplates.ALL.size)
        assertEquals(listOf("login", "bank", "server", "identity", "recovery"), NoteTemplates.ALL.map { it.id })
        for (tpl in NoteTemplates.ALL_PRESETS) {
            val report = NoteTemplates.detectTemplateSecrets(tpl.html)
            assertFalse("Preset ${tpl.id} should contain zero live secrets", report.hasSecrets)
        }
        assertNotNull(NoteTemplates.byId("wifi"))
        assertNotNull(NoteTemplates.byId("license"))
        assertNotNull(NoteTemplates.byId("bank_account"))
        assertNotNull(NoteTemplates.byId("scratchpad"))

        // Secret detection & automatic stripping from a real note
        val liveNoteHtml = listOf(
            "<h3>Bank Login</h3>",
            "<div><strong>Website:</strong> https://bank.example.com</div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">MyLivePass!99</span></div>",
            "<div><strong>API Key:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">sk_live_987654321</code></span></div>",
            "<div><strong>Card Number:</strong> 4111 1111 1111 1111</div>",
            "<div><strong>CVV:</strong> 842</div>",
            "<div><strong>2FA:</strong> otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP</div>",
            "<div><strong>Inline PIN:</strong> ||7391||</div>",
        ).joinToString("\n")

        val detected = NoteTemplates.detectTemplateSecrets(liveNoteHtml)
        assertTrue(detected.hasSecrets)
        assertTrue(detected.count >= 5)
        for (w in detected.warnings) {
            assertFalse("Warning must never echo secret values", w.contains("MyLivePass!99") || w.contains("4111") || w.contains("JBSWY3DPEHPK3PXP"))
        }

        val created = NoteTemplates.createCustomTemplateFromNote(
            name = "My Bank Template",
            noteHtml = liveNoteHtml,
            stripDetectedSecrets = true,
        )
        assertTrue(created.strippedSecrets)
        assertTrue(created.validation is TemplateValidationResult.Valid)
        val saved = (created.validation as TemplateValidationResult.Valid).template
        assertTrue(Regex("^tpl_\\d+_[a-f0-9]{12}$").matches(saved.id))
        assertFalse(saved.html.contains("MyLivePass!99"))
        assertFalse(saved.html.contains("sk_live_987654321"))
        assertFalse(saved.html.contains("4111 1111 1111 1111"))
        assertFalse(saved.html.contains("842"))
        assertFalse(saved.html.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(saved.html.contains("7391"))
        assertFalse("Stripped template must not emit raw || delimiters", saved.html.contains("||"))
        assertTrue(saved.html.contains("<span class=\"secret-mask\">••••••••••••</span>"))
        assertTrue(saved.html.contains("https://bank.example.com"))
        assertTrue(saved.html.contains("class=\"mono-inline\""))

        val normalizedPlaceholder = NoteTemplates.stripTemplateSecrets("<div><strong>Token:</strong> ||token-placeholder||</div>")
        assertFalse(normalizedPlaceholder.contains("||"))
        assertTrue(normalizedPlaceholder.contains("<span class=\"secret-mask\">token-placeholder</span>"))

        // Re-scanning stripped template confirms zero remaining live secrets
        assertFalse(NoteTemplates.detectTemplateSecrets(saved.html).hasSecrets)

        // Validation guards: XSS stripped, built-in overwrite blocked, name > 60 blocked, > 16KB blocked, > 25 cap enforced
        val xssRes = NoteTemplates.validateCustomTemplate(
            name = "XSS Test",
            html = "<div>Hello<script>alert(1)</script><img src=\"data:image/svg+xml;base64,AA==\" onerror=\"x()\"></div>",
        )
        assertTrue(xssRes is TemplateValidationResult.Valid)
        val cleanXss = (xssRes as TemplateValidationResult.Valid).template.html
        assertFalse(Regex("<script|onerror|image/svg", RegexOption.IGNORE_CASE).containsMatchIn(cleanXss))

        assertTrue(NoteTemplates.validateCustomTemplate("Bad", "<div>ok</div>", id = "login") is TemplateValidationResult.Invalid)
        assertTrue(NoteTemplates.validateCustomTemplate("A".repeat(61), "<div>ok</div>") is TemplateValidationResult.Invalid)
        assertTrue(NoteTemplates.validateCustomTemplate("Empty", "<div>   </div>") is TemplateValidationResult.Invalid)
        assertTrue(NoteTemplates.validateCustomTemplate("Huge", "<div>${"x".repeat(17_000)}</div>") is TemplateValidationResult.Invalid)

        val twentyFive = (1..25).map { idx ->
            CustomTemplateEntry(id = "tpl_$idx", name = "Tpl $idx", html = "<div>Body $idx</div>", createdAt = "2026-12-29T00:00:00Z")
        }
        assertTrue(NoteTemplates.validateCustomTemplate("26th", "<div>Body</div>", existingTemplates = twentyFive) is TemplateValidationResult.Invalid)
        assertTrue(NoteTemplates.validateCustomTemplate("Updated 1", "<div>Updated</div>", existingTemplates = twentyFive, id = "tpl_1") is TemplateValidationResult.Valid)

        // Template instantiation escapes substituted values safely
        val instantiated = NoteTemplates.instantiateTemplate(
            "<div><strong>Host:</strong> {{host}}</div>",
            mapOf("host" to "<script>x</script>"),
        )
        assertEquals("<div><strong>Host:</strong> &lt;script&gt;x&lt;/script&gt;</div>", instantiated)

        // Normalization drops invalid/duplicate/oversized entries and caps cleanly at 25
        val rawCustom = listOf(
            CustomTemplateEntry("tpl_a", "Valid A", "<div>Alpha</div>", "2026-12-29T00:00:00Z"),
            CustomTemplateEntry("tpl_a", "Dup A", "<div>Duplicate</div>", "2026-12-29T00:00:00Z"),
            CustomTemplateEntry("login", "Reserved Builtin", "<div>Nope</div>", "2026-12-29T00:00:00Z"),
            CustomTemplateEntry("tpl_empty", "Empty", "<div>   </div>", "2026-12-29T00:00:00Z"),
        )
        val norm = NoteTemplates.normalizeCustomTemplates(rawCustom)
        assertEquals(1, norm.size)
        assertEquals("tpl_a", norm[0].id)
        assertEquals(6, NoteTemplates.listAllTemplates(norm).size)
    }

    @Test
    fun lineActionsAndSectionSplitCoverAllSmartActionTypes() {
        val urlActions = SmartNoteParser.extractLineActions("Website: https://example.com/app")
        assertTrue(urlActions.any { it.type == LineActionType.OPEN && it.href == "https://example.com/app" })

        val mailActions = SmartNoteParser.extractLineActions("Email: support@example.com")
        assertTrue(mailActions.any { it.type == LineActionType.MAIL && it.href == "mailto:support@example.com" })

        val callActions = SmartNoteParser.extractLineActions("Helpline: +1 (800) 555-0199")
        assertTrue(callActions.any { it.type == LineActionType.CALL && it.href == "tel:+18005550199" })

        val upiActions = SmartNoteParser.extractLineActions("UPI: alice@okaxis")
        assertTrue(upiActions.any { it.type == LineActionType.UPI && it.vpa == "alice@okaxis" })

        val mapsActions = SmartNoteParser.extractLineActions("Office Address: 1600 Amphitheatre Parkway")
        assertTrue(mapsActions.any { it.type == LineActionType.MAPS && it.href.startsWith("https://www.google.com/maps/search/") })

        val unsafeActions = SmartNoteParser.extractLineActions("Link: javascript:alert(1) blob:https://evil.com/1")
        assertTrue(unsafeActions.isEmpty())

        // Split by TOC section
        val multiSecHtml = listOf(
            "<h2>Section A</h2>",
            "<div>Keep A</div>",
            "<h2>Section B</h2>",
            "<div>Move B</div>",
            "<h2>Section C</h2>",
            "<div>Keep C</div>",
        ).joinToString("\n")
        val secSplit = SmartNoteParser.splitNoteBySection(multiSecHtml, headingIndex = 1, sourceTitle = "All")
        assertNotNull(secSplit)
        assertEquals("Section B", secSplit!!.suggestedTitle)
        assertTrue(secSplit.extractedPlainText.contains("Move B"))
        assertFalse(secSplit.sourceHtml.contains("Move B"))
        assertTrue(secSplit.sourceHtml.contains("Keep A"))
        assertTrue(secSplit.sourceHtml.contains("Keep C"))
        assertNull(SmartNoteParser.splitNoteBySection(multiSecHtml, headingIndex = 99))
    }
}
