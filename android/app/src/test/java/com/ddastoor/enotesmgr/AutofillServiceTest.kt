package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.autofill.AutofillAuthActivity
import com.ddastoor.enotesmgr.autofill.AutofillAuthHolder
import com.ddastoor.enotesmgr.autofill.AutofillCandidateMatcher
import com.ddastoor.enotesmgr.autofill.AutofillFieldKind
import com.ddastoor.enotesmgr.autofill.AutofillFormType
import com.ddastoor.enotesmgr.autofill.AutofillMatchStrength
import com.ddastoor.enotesmgr.autofill.AutofillNodeSnapshot
import com.ddastoor.enotesmgr.autofill.AutofillSessionBridge
import com.ddastoor.enotesmgr.autofill.AutofillStructureParser
import com.ddastoor.enotesmgr.autofill.AutofillUnlockPolicy
import com.ddastoor.enotesmgr.autofill.AutofillVaultEntry
import com.ddastoor.enotesmgr.autofill.AutofillWindowSnapshot
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.login.LoginParser
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.share.IncomingSharePayload
import com.ddastoor.enotesmgr.core.share.LauncherShortcutAction
import com.ddastoor.enotesmgr.core.share.ShareErrorCode
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
import com.ddastoor.enotesmgr.core.share.ShareParseResult
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatSignals
import com.ddastoor.enotesmgr.viewmodel.MainUiActionEvent
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

@OptIn(ExperimentalCoroutinesApi::class)
class AutofillServiceTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val sharedCrypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }

        private val unsafeInstance: Any by lazy {
            val cls = Class.forName("sun.misc.Unsafe")
            val field = cls.getDeclaredField("theUnsafe")
            field.isAccessible = true
            field.get(null)!!
        }

        @Suppress("UNCHECKED_CAST")
        private fun <T> allocateWithoutConstructor(clazz: Class<T>): T {
            val method = unsafeInstance.javaClass.getMethod("allocateInstance", Class::class.java)
            return method.invoke(unsafeInstance, clazz) as T
        }

        private fun setField(target: Any, name: String, value: Any?) {
            var cls: Class<*>? = target.javaClass
            while (cls != null) {
                try {
                    val f = cls.getDeclaredField(name)
                    f.isAccessible = true
                    f.set(target, value)
                    return
                } catch (_: NoSuchFieldException) {
                    cls = cls.superclass
                }
            }
            error("Field '$name' not found on ${target.javaClass.name}")
        }

        @Suppress("UNCHECKED_CAST")
        private fun <T> getField(target: Any, name: String): T {
            var cls: Class<*>? = target.javaClass
            while (cls != null) {
                try {
                    val f = cls.getDeclaredField(name)
                    f.isAccessible = true
                    return f.get(target) as T
                } catch (_: NoSuchFieldException) {
                    cls = cls.superclass
                }
            }
            error("Field '$name' not found on ${target.javaClass.name}")
        }

        private fun buildMinimalJpegWithExif(): ByteArray {
            val out = ByteArrayOutputStream()
            // SOI
            out.write(0xFF)
            out.write(0xD8)
            // APP1 EXIF segment ("Exif\0\0GPS_LAT_SECRET")
            val exifPayload = "Exif\u0000\u0000GPS_LAT_37.7749".toByteArray(StandardCharsets.US_ASCII)
            val app1Len = exifPayload.size + 2
            out.write(0xFF)
            out.write(0xE1)
            out.write((app1Len shr 8) and 0xFF)
            out.write(app1Len and 0xFF)
            out.write(exifPayload)
            // Minimal SOS header + 2 scan bytes + EOI
            out.write(0xFF)
            out.write(0xDA)
            out.write(0x00)
            out.write(0x04)
            out.write(0x01)
            out.write(0x00)
            out.write(0x11)
            out.write(0x22)
            out.write(0xFF)
            out.write(0xD9)
            return out.toByteArray()
        }

        private fun buildMinimalPng(): ByteArray = byteArrayOf(
            0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        )
    }

    // =========================================================================
    // 1. AutofillStructureParser: Honeypot, Visibility & Decoy Shield
    // =========================================================================

    @Test
    fun `structure parser skips invisible zero-size disabled and decoy honeypot nodes`() {
        val root = AutofillNodeSnapshot(
            idKey = "root",
            className = "android.widget.LinearLayout",
            children = listOf(
                // Invisible username
                AutofillNodeSnapshot(
                    idKey = "inv_user",
                    visibility = AutofillNodeSnapshot.VISIBILITY_INVISIBLE,
                    autofillHints = listOf("username"),
                    className = "android.widget.EditText",
                ),
                // Gone password
                AutofillNodeSnapshot(
                    idKey = "gone_pass",
                    visibility = AutofillNodeSnapshot.VISIBILITY_GONE,
                    autofillHints = listOf("password"),
                    className = "android.widget.EditText",
                ),
                // Near-zero alpha trap
                AutofillNodeSnapshot(
                    idKey = "alpha_trap",
                    alpha = 0.005f,
                    autofillHints = listOf("password"),
                    className = "android.widget.EditText",
                ),
                // Zero-width/zero-height offscreen trap
                AutofillNodeSnapshot(
                    idKey = "zero_size",
                    width = 0,
                    height = 48,
                    autofillHints = listOf("username"),
                    className = "android.widget.EditText",
                ),
                // Disabled input
                AutofillNodeSnapshot(
                    idKey = "disabled_pw",
                    isEnabled = false,
                    autofillHints = listOf("password"),
                    className = "android.widget.EditText",
                ),
                // IMPORTANT_FOR_AUTOFILL_NO
                AutofillNodeSnapshot(
                    idKey = "not_important",
                    importantForAutofill = AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_NO,
                    autofillHints = listOf("username"),
                    className = "android.widget.EditText",
                ),
                // Excluded container subtree
                AutofillNodeSnapshot(
                    idKey = "excluded_container",
                    importantForAutofill = AutofillNodeSnapshot.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS,
                    children = listOf(
                        AutofillNodeSnapshot(
                            idKey = "nested_in_excluded",
                            autofillHints = listOf("password"),
                            className = "android.widget.EditText",
                        ),
                    ),
                ),
                // Decoy keywords: honeypot, trap, fake, hidden, captcha, search, query, coupon, promo, newsletter
                AutofillNodeSnapshot(idKey = "d1", idEntry = "honeypot_user", autofillHints = listOf("username"), className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d2", idEntry = "hp_trap_pass", autofillHints = listOf("password"), className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d3", idEntry = "fakePassword", autofillHints = listOf("password"), className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d4", hint = "Hidden email", autofillHints = listOf("emailAddress"), className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d5", hint = "Enter Captcha", className = "android.widget.EditText", inputType = AutofillNodeSnapshot.TYPE_CLASS_TEXT),
                AutofillNodeSnapshot(idKey = "d6", idEntry = "search_box", hint = "Search products", className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d7", idEntry = "query_input", className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d8", hint = "Coupon code", className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d9", hint = "Promo code", className = "android.widget.EditText"),
                AutofillNodeSnapshot(idKey = "d10", hint = "Newsletter email", autofillHints = listOf("emailAddress"), className = "android.widget.EditText"),
                // HTML hidden input
                AutofillNodeSnapshot(
                    idKey = "html_hidden",
                    htmlTag = "input",
                    htmlAttributes = mapOf("type" to "hidden", "name" to "password"),
                ),
                // REAL visible login inputs
                AutofillNodeSnapshot(
                    idKey = "real_user",
                    autofillHints = listOf("username"),
                    hint = "Email or Username",
                    className = "android.widget.EditText",
                ),
                AutofillNodeSnapshot(
                    idKey = "real_pass",
                    inputType = AutofillNodeSnapshot.TYPE_CLASS_TEXT or AutofillNodeSnapshot.TYPE_TEXT_VARIATION_PASSWORD,
                    hint = "Password",
                    className = "android.widget.EditText",
                ),
            ),
        )

        val parsed = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot("com.instagram.android", root),
        )

        assertTrue(parsed.isSupported)
        assertEquals(AutofillFormType.USERNAME_AND_PASSWORD, parsed.formType)
        assertEquals("real_user", parsed.usernameField?.idKey)
        assertEquals("real_pass", parsed.passwordField?.idKey)
        assertEquals(1, parsed.allUsernameFields.size)
        assertEquals(1, parsed.allPasswordFields.size)
    }

    // =========================================================================
    // 2. Verified Browser Allowlist, Anti-Spoofing & Origin Hardening
    // =========================================================================

    @Test
    fun `non-browser app spoofing webDomain has webDomain strictly ignored`() {
        val root = AutofillNodeSnapshot(
            idKey = "root",
            webScheme = "https",
            webDomain = "chase.com",
            children = listOf(
                AutofillNodeSnapshot(
                    idKey = "u",
                    autofillHints = listOf("username"),
                    webScheme = "https",
                    webDomain = "chase.com",
                    className = "android.widget.EditText",
                ),
                AutofillNodeSnapshot(
                    idKey = "p",
                    autofillHints = listOf("password"),
                    webScheme = "https",
                    webDomain = "chase.com",
                    className = "android.widget.EditText",
                ),
            ),
        )

        val parsed = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot("com.evil.phishingapp", root),
        )

        assertTrue(parsed.isSupported)
        assertFalse(parsed.isVerifiedBrowser)
        assertNull(parsed.webDomain)
        assertNull(parsed.webScheme)
        assertNull(parsed.webOrigin)
        assertEquals("androidapp://com.evil.phishingapp", parsed.targetIdentifier)
    }

    @Test
    fun `verified browsers accept https and loopback but reject http javascript file data about and punycode`() {
        fun browserWindow(pkg: String, scheme: String?, domain: String?): AutofillWindowSnapshot =
            AutofillWindowSnapshot(
                activityPackageName = pkg,
                rootNode = AutofillNodeSnapshot(
                    idKey = "webroot",
                    webScheme = scheme,
                    webDomain = domain,
                    children = listOf(
                        AutofillNodeSnapshot(
                            idKey = "email",
                            htmlTag = "input",
                            htmlAttributes = mapOf("type" to "email", "autocomplete" to "username"),
                        ),
                        AutofillNodeSnapshot(
                            idKey = "pw",
                            htmlTag = "input",
                            htmlAttributes = mapOf("type" to "password", "autocomplete" to "current-password"),
                        ),
                    ),
                ),
            )

        // Accepted verified browsers + https
        val chromeHttps = AutofillStructureParser.parseWindowSnapshot(
            browserWindow("com.android.chrome", "https", "netbanking.hdfcbank.co.in"),
        )
        assertTrue(chromeHttps.isSupported)
        assertTrue(chromeHttps.isVerifiedBrowser)
        assertEquals("https://netbanking.hdfcbank.co.in", chromeHttps.webOrigin)

        val firefoxHttps = AutofillStructureParser.parseWindowSnapshot(
            browserWindow("org.mozilla.firefox", "https", "github.com"),
        )
        assertTrue(firefoxHttps.isSupported)
        assertEquals("https://github.com", firefoxHttps.webOrigin)

        // Accepted loopback http
        val braveLocalhost = AutofillStructureParser.parseWindowSnapshot(
            browserWindow("com.brave.browser", "http", "localhost"),
        )
        assertTrue(braveLocalhost.isSupported)
        assertEquals("http://localhost", braveLocalhost.webOrigin)

        val edgeLoopback = AutofillStructureParser.parseWindowSnapshot(
            browserWindow("com.microsoft.emmx", "http", "127.0.0.1"),
        )
        assertTrue(edgeLoopback.isSupported)
        assertEquals("http://127.0.0.1", edgeLoopback.webOrigin)

        // Rejected unsafe origins
        val unsafeCases = listOf(
            "http" to "chase.com",
            "http" to "example.com",
            "javascript" to "alert(1)",
            "file" to "/etc/passwd",
            "data" to "text/html,<script>1</script>",
            "about" to "blank",
            "https" to "xn--pypal-4ve.com",
            "https" to "192.168.1.50",
            null to null,
        )
        for ((scheme, domain) in unsafeCases) {
            val res = AutofillStructureParser.parseWindowSnapshot(
                browserWindow("com.android.chrome", scheme, domain),
            )
            assertFalse("Expected rejection for ($scheme, $domain)", res.isSupported)
        }
    }

    @Test
    fun `verified browser rejects cross-origin credential harvesting form`() {
        val root = AutofillNodeSnapshot(
            idKey = "root",
            children = listOf(
                AutofillNodeSnapshot(
                    idKey = "u",
                    webScheme = "https",
                    webDomain = "chase.com",
                    htmlTag = "input",
                    htmlAttributes = mapOf("type" to "email"),
                ),
                AutofillNodeSnapshot(
                    idKey = "p",
                    webScheme = "https",
                    webDomain = "evil-harvester.net",
                    htmlTag = "input",
                    htmlAttributes = mapOf("type" to "password"),
                ),
            ),
        )
        val parsed = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot("com.android.chrome", root),
        )
        assertFalse(parsed.isSupported)
        assertEquals("CROSS_ORIGIN_FORM", parsed.rejectionReason)
    }

    @Test
    fun `self package com ddastoor enotesmgr is strictly refused`() {
        val root = AutofillNodeSnapshot(
            idKey = "root",
            children = listOf(
                AutofillNodeSnapshot(
                    idKey = "master_pw",
                    autofillHints = listOf("password"),
                    className = "android.widget.EditText",
                ),
            ),
        )
        val parsed = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(AutofillStructureParser.OWN_PACKAGE_NAME, root),
        )
        assertFalse(parsed.isSupported)
        assertEquals("SELF_PACKAGE_BLOCKED", parsed.rejectionReason)
    }

    @Test
    fun `supports 2-step bank login forms username-only password-only and otp field`() {
        val step1 = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.chase.sig.android",
                AutofillNodeSnapshot(
                    idKey = "r",
                    children = listOf(
                        AutofillNodeSnapshot(
                            idKey = "cust_id",
                            hint = "Customer ID or Username",
                            className = "android.widget.EditText",
                        ),
                    ),
                ),
            ),
        )
        assertTrue(step1.isSupported)
        assertEquals(AutofillFormType.USERNAME_ONLY, step1.formType)
        assertEquals("cust_id", step1.usernameField?.idKey)
        assertNull(step1.passwordField)

        val step2 = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.chase.sig.android",
                AutofillNodeSnapshot(
                    idKey = "r",
                    children = listOf(
                        AutofillNodeSnapshot(
                            idKey = "mpin",
                            inputType = AutofillNodeSnapshot.TYPE_CLASS_NUMBER or AutofillNodeSnapshot.TYPE_NUMBER_VARIATION_PASSWORD,
                            hint = "Password",
                            className = "android.widget.EditText",
                        ),
                        AutofillNodeSnapshot(
                            idKey = "otp",
                            autofillHints = listOf("smsOTPCode"),
                            className = "android.widget.EditText",
                        ),
                    ),
                ),
            ),
        )
        assertTrue(step2.isSupported)
        assertEquals(AutofillFormType.PASSWORD_ONLY, step2.formType)
        assertNull(step2.usernameField)
        assertEquals("mpin", step2.passwordField?.idKey)
        assertEquals(AutofillFieldKind.OTP_CODE, step2.otpField?.kind)
    }

    // =========================================================================
    // 3. AutofillCandidateMatcher: Anti-Phishing, Sensitive Exclusion & 2FA
    // =========================================================================

    @Test
    fun `matches curated Android apps and androidapp exact URIs while rejecting phishing lookalikes`() {
        val entries = listOf(
            AutofillVaultEntry(
                entryId = "n_chase",
                entryName = "Chase Bank",
                plaintextContent = "<div>Website: https://secure.chase.com</div><div>Username: alice_chase</div><div>Password: ChaseSecret!99</div>",
            ),
            AutofillVaultEntry(
                entryId = "n_insta",
                entryName = "Instagram Personal",
                plaintextContent = "<div>Website: https://instagram.com</div><div>Username: alice.gram</div><div>Password: InstaSecret#42</div><div>2FA: JBSWY3DPEHPK3PXP</div>",
            ),
            AutofillVaultEntry(
                entryId = "n_custom",
                entryName = "Internal VPN",
                plaintextContent = "<div>Website: androidapp://com.acme.corp.vpn</div><div>Username: alice@acme.io</div><div>Password: VpnPassword$88</div>",
            ),
        )

        // Official Chase app
        val chaseReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.chase.sig.android",
                AutofillNodeSnapshot(
                    idKey = "r",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", autofillHints = listOf("username"), className = "android.widget.EditText"),
                        AutofillNodeSnapshot(idKey = "p", autofillHints = listOf("password"), className = "android.widget.EditText"),
                    ),
                ),
            ),
        )
        val chaseMatches = AutofillCandidateMatcher.matchCandidates(chaseReq, entries)
        assertEquals(1, chaseMatches.size)
        assertEquals("n_chase", chaseMatches[0].entryId)
        assertEquals(AutofillMatchStrength.CURATED_PACKAGE_DOMAIN, chaseMatches[0].strength)
        assertFalse(chaseMatches[0].displaySubtitle.contains("ChaseSecret!99"))

        // Official Instagram app + live TOTP extraction + zero password in subtitle
        val instaReq = chaseReq.copy(
            packageName = "com.instagram.android",
            targetIdentifier = "androidapp://com.instagram.android",
        )
        val instaMatches = AutofillCandidateMatcher.matchCandidates(instaReq, entries)
        assertEquals(1, instaMatches.size)
        assertEquals("alice.gram", instaMatches[0].username)
        assertNotNull(instaMatches[0].totpSpec)
        assertTrue(instaMatches[0].displaySubtitle.contains("2FA"))
        assertFalse(instaMatches[0].displaySubtitle.contains("InstaSecret#42"))
        assertFalse(instaMatches[0].displayTitle.contains("InstaSecret#42"))
        val totpCode = AutofillCandidateMatcher.computeLiveTotp(instaMatches[0], timeMs = 59_000L)
        assertNotNull(totpCode)
        assertEquals(6, totpCode!!.length)
        assertTrue(totpCode.all { it.isDigit() })

        // Exact androidapp:// match
        val vpnReq = chaseReq.copy(
            packageName = "com.acme.corp.vpn",
            targetIdentifier = "androidapp://com.acme.corp.vpn",
        )
        val vpnMatches = AutofillCandidateMatcher.matchCandidates(vpnReq, entries)
        assertEquals(1, vpnMatches.size)
        assertEquals(AutofillMatchStrength.EXACT_ANDROID_APP, vpnMatches[0].strength)

        // Phishing lookalike app package com.evil.chase -> 0 matches!
        val evilPkgReq = chaseReq.copy(
            packageName = "com.evil.chase",
            targetIdentifier = "androidapp://com.evil.chase",
        )
        assertTrue(AutofillCandidateMatcher.matchCandidates(evilPkgReq, entries).isEmpty())

        // Phishing web domains evil-chase.com & chase.com.evil.net -> 0 matches!
        for (phishHost in listOf("evil-chase.com", "chase.com.evil.net")) {
            val phishReq = chaseReq.copy(
                packageName = "com.android.chrome",
                isVerifiedBrowser = true,
                webScheme = "https",
                webDomain = phishHost,
                webOrigin = "https://$phishHost",
                targetIdentifier = "https://$phishHost",
            )
            assertTrue(
                "Phishing host $phishHost must NEVER match Chase!",
                AutofillCandidateMatcher.matchCandidates(phishReq, entries).isEmpty(),
            )
        }
    }

    @Test
    fun `sensitive notes trashed notes and binary notes are STRICTLY excluded from autofill`() {
        val entries = listOf(
            // Locked Sensitive Note (flag)
            AutofillVaultEntry(
                entryId = "sens_locked",
                entryName = "GitHub Secret",
                plaintextContent = "<div>Website: https://github.com</div><div>Username: alice</div><div>Password: TopSecret1!</div>",
                isSensitive = true,
                isSensitiveUnlocked = false,
            ),
            // Unlocked Sensitive Note (flag) — STILL strictly excluded!
            AutofillVaultEntry(
                entryId = "sens_unlocked",
                entryName = "GitHub Secret Unlocked",
                plaintextContent = "<div>Website: https://github.com</div><div>Username: alice2</div><div>Password: TopSecret2!</div>",
                isSensitive = true,
                isSensitiveUnlocked = true,
            ),
            // Sensitive Note detected by envelope prefix even if flag omitted!
            AutofillVaultEntry(
                entryId = "sens_prefix",
                entryName = "GitHub Envelope",
                plaintextContent = "${SensitiveNote.SENSITIVE_PREFIX}QUJDREVGR0hJSktMTU5PUA==",
                isSensitive = false,
            ),
            // Trashed note
            AutofillVaultEntry(
                entryId = "trashed_gh",
                entryName = "GitHub Old",
                plaintextContent = "<div>Website: https://github.com</div><div>Username: old</div><div>Password: OldSecret1!</div>",
                isTrashed = true,
            ),
            // Binary/PDF note
            AutofillVaultEntry(
                entryId = "pdf_gh",
                entryName = "github.com.pdf",
                plaintextContent = "data:application/pdf;base64,JVBERi0xLjc=",
                isBinary = true,
                fileType = "pdf",
            ),
        )

        val ghReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.android.chrome",
                AutofillNodeSnapshot(
                    idKey = "r",
                    webScheme = "https",
                    webDomain = "github.com",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", htmlTag = "input", htmlAttributes = mapOf("type" to "email")),
                        AutofillNodeSnapshot(idKey = "p", htmlTag = "input", htmlAttributes = mapOf("type" to "password")),
                    ),
                ),
            ),
        )

        val matched = AutofillCandidateMatcher.matchCandidates(ghReq, entries)
        assertTrue("Sensitive, trashed, and binary notes must NEVER be matched!", matched.isEmpty())

        // AutofillSessionBridge also refuses to store Sensitive Notes!
        val bridge = AutofillSessionBridge()
        bridge.updateUnlockedSession("primary", entries)
        assertTrue(bridge.isUnlocked)
        assertEquals(0, bridge.entryCount)
        assertTrue(bridge.matchForRequest(ghReq).isEmpty())
    }

    @Test
    fun `autofill session bridge clears immediately on lock and save candidate validates and renders cleanly`() {
        val bridge = AutofillSessionBridge()
        val normalEntry = AutofillVaultEntry(
            entryId = "gh_1",
            entryName = "GitHub",
            plaintextContent = "<div>Website: https://github.com</div><div>Username: dev@example.com</div><div>Password: DevPass#2026</div>",
        )
        bridge.updateUnlockedSession("primary", listOf(normalEntry))
        assertEquals(1, bridge.entryCount)

        // Marking an existing note as sensitive immediately removes it from bridge
        bridge.upsertEntry(normalEntry.copy(isSensitive = true))
        assertEquals(0, bridge.entryCount)

        bridge.upsertEntry(normalEntry)
        assertEquals(1, bridge.entryCount)

        val ghReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.android.chrome",
                AutofillNodeSnapshot(
                    idKey = "r",
                    webScheme = "https",
                    webDomain = "github.com",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", htmlTag = "input", htmlAttributes = mapOf("type" to "email"), autofillValueText = "newuser@example.com"),
                        AutofillNodeSnapshot(idKey = "p", htmlTag = "input", htmlAttributes = mapOf("type" to "password"), autofillValueText = "NewStrong#2026"),
                    ),
                ),
            ),
        )

        // SaveInfo validation happy path
        val candidate = AutofillCandidateMatcher.buildSaveCandidate(
            parsed = ghReq,
            usernameValue = ghReq.usernameField?.currentText,
            passwordValue = ghReq.passwordField?.currentText,
        )
        assertNotNull(candidate)
        assertEquals("https://github.com", candidate!!.websiteDisplay)
        assertEquals("newuser@example.com", candidate.username)
        assertEquals("NewStrong#2026", candidate.password)
        assertEquals("Github", candidate.suggestedTitle)

        // Formatted Login Template HTML parses cleanly back with LoginParser!
        val rendered = AutofillCandidateMatcher.formatLoginNoteHtml(candidate, "GitHub")
        val parsedBack = LoginParser.parseLoginsFromNote("GitHub", rendered)
        assertEquals(1, parsedBack.logins.size)
        assertEquals("newuser@example.com", parsedBack.logins[0].username)
        assertEquals("NewStrong#2026", parsedBack.logins[0].password)
        assertEquals("github.com", parsedBack.logins[0].domain)

        // SaveInfo validation rejects empty, masked bullets, control chars, oversized, and self package
        assertNull(AutofillCandidateMatcher.buildSaveCandidate(ghReq, "user", ""))
        assertNull(AutofillCandidateMatcher.buildSaveCandidate(ghReq, "user", "••••••••"))
        assertNull(AutofillCandidateMatcher.buildSaveCandidate(ghReq, "user\u0000", "ValidPass1!"))
        assertNull(AutofillCandidateMatcher.buildSaveCandidate(ghReq, "user", "a".repeat(1025)))
        assertNull(
            AutofillCandidateMatcher.buildSaveCandidate(
                ghReq.copy(packageName = AutofillStructureParser.OWN_PACKAGE_NAME),
                "user",
                "ValidPass1!",
            ),
        )

        // Staging pending save survives clearSession(clearPendingSave = false) but clears on clearAll()
        bridge.setPendingSave(candidate)
        bridge.clearSession(clearPendingSave = false)
        assertFalse(bridge.isUnlocked)
        assertEquals(0, bridge.entryCount)
        assertNotNull(bridge.peekPendingSave())

        bridge.clearAll()
        assertNull(bridge.peekPendingSave())
    }

    // =========================================================================
    // 4. ShareIntentParser: Happy Paths & Fault / Security Paths
    // =========================================================================

    @Test
    fun `share parser handles valid text exif-stripped images pdf and all 4 launcher shortcuts`() {
        // Plain text with control char sanitization
        val textRes = ShareIntentParser.validateSharedText("Line 1\u0000\r\nLine 2\tOK", "  Meeting Notes \n ")
        assertTrue(textRes is ShareParseResult.Success)
        val textPayload = (textRes as ShareParseResult.Success).payload as IncomingSharePayload.PlainText
        assertEquals("Line 1\nLine 2\tOK", textPayload.text)
        assertEquals("Meeting Notes", textPayload.subject)

        // Multiple images: JPEG with EXIF APP1 is stripped cleanly + PNG accepted
        val rawJpegWithExif = buildMinimalJpegWithExif()
        assertTrue(MediaCaptureHelper.hasJpegExifApp1(rawJpegWithExif))
        val imgRes = ShareIntentParser.validateSharedImageBatch(
            listOf(
                Triple("receipt.jpg", "image/jpeg", rawJpegWithExif),
                Triple("badge.png", "image/png", buildMinimalPng()),
            ),
            subject = "Receipts",
        )
        assertTrue(imgRes is ShareParseResult.Success)
        val imgs = (imgRes as ShareParseResult.Success).payload as IncomingSharePayload.Images
        assertEquals(2, imgs.items.size)
        assertTrue(imgs.items[0].exifStripped)
        val decodedCleanJpeg = Base64.getDecoder().decode(imgs.items[0].dataUrl.substringAfter("base64,"))
        assertFalse("EXIF APP1 must be 100% stripped from shared JPEG!", MediaCaptureHelper.hasJpegExifApp1(decodedCleanJpeg))

        // Valid PDF
        val pdfBytes = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF".toByteArray(StandardCharsets.US_ASCII)
        val pdfRes = ShareIntentParser.validateSharedPdf("../statement", pdfBytes, "Bank Statement")
        assertTrue(pdfRes is ShareParseResult.Success)
        val pdfPayload = (pdfRes as ShareParseResult.Success).payload as IncomingSharePayload.PdfDocument
        assertTrue(pdfPayload.fileName.endsWith(".pdf"))
        assertFalse(pdfPayload.fileName.contains(".."))

        // All 4 static launcher shortcuts
        assertEquals(LauncherShortcutAction.QUICK_SEARCH, ShareIntentParser.parseShortcutAction(ShareIntentParser.ACTION_SHORTCUT_QUICK_SEARCH))
        assertEquals(LauncherShortcutAction.QUICK_SCRATCHPAD, ShareIntentParser.parseShortcutAction(ShareIntentParser.ACTION_SHORTCUT_QUICK_SCRATCHPAD))
        assertEquals(LauncherShortcutAction.NEW_NOTE, ShareIntentParser.parseShortcutAction(ShareIntentParser.ACTION_SHORTCUT_NEW_NOTE))
        assertEquals(LauncherShortcutAction.LOCK_VAULT, ShareIntentParser.parseShortcutAction(ShareIntentParser.ACTION_SHORTCUT_LOCK_VAULT))
        assertNull(ShareIntentParser.parseShortcutAction("android.intent.action.MAIN"))
        assertNull(ShareIntentParser.parseShortcutAction(null))
    }

    @Test
    fun `share parser rejects oversized text oversized or corrupt pdf svg unsafe uri schemes and too many images`() {
        // Empty text & oversized text (>512 KB)
        val emptyText = ShareIntentParser.validateSharedText("   \n\t  ")
        assertEquals(ShareErrorCode.EMPTY_PAYLOAD, (emptyText as ShareParseResult.Error).code)

        val hugeText = ShareIntentParser.validateSharedText("A".repeat(ShareIntentParser.MAX_SHARED_TEXT_BYTES + 1))
        assertEquals(ShareErrorCode.TEXT_TOO_LARGE, (hugeText as ShareParseResult.Error).code)

        // Unsafe URI schemes (only content:// is allowed)
        assertTrue(ShareIntentParser.isSafeShareUriScheme("content"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme("file"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme("javascript"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme("data"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme("http"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme("https"))
        assertFalse(ShareIntentParser.isSafeShareUriScheme(null))

        // Unsupported MIME types including SVG
        assertNull(ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND, "text/plain"))
        assertNull(ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND, "image/jpeg"))
        assertNull(ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND, "application/pdf"))
        assertNull(ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND_MULTIPLE, "image/*"))
        assertEquals(ShareErrorCode.UNSUPPORTED_MIME, ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND, "image/svg+xml"))
        assertEquals(ShareErrorCode.UNSUPPORTED_MIME, ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND, "text/html"))
        assertEquals(ShareErrorCode.UNSUPPORTED_MIME, ShareIntentParser.validateShareMimeType(Intent.ACTION_SEND_MULTIPLE, "application/pdf"))

        // Too many images (>10)
        val elevenImages = (1..11).map { Triple("img$it.png", "image/png", buildMinimalPng()) }
        val tooMany = ShareIntentParser.validateSharedImageBatch(elevenImages)
        assertEquals(ShareErrorCode.TOO_MANY_IMAGES, (tooMany as ShareParseResult.Error).code)

        // SVG bytes disguised with image/svg+xml
        val svgRes = ShareIntentParser.validateSharedImageBytes(
            "xss.svg",
            "image/svg+xml",
            "<svg onload=alert(1)></svg>".toByteArray(),
        )
        assertTrue(svgRes.isFailure)

        // Corrupt PDF magic + bytes zeroed on rejection
        val badPdfBytes = "<html>not a pdf</html>".toByteArray()
        val badPdf = ShareIntentParser.validateSharedPdf("evil.pdf", badPdfBytes)
        assertEquals(ShareErrorCode.INVALID_PDF, (badPdf as ShareParseResult.Error).code)
        assertTrue("Rejected PDF bytes should be zeroed!", badPdfBytes.all { it == 0.toByte() })

        // Empty PDF
        val emptyPdf = ShareIntentParser.validateSharedPdf("empty.pdf", ByteArray(0))
        assertEquals(ShareErrorCode.EMPTY_PAYLOAD, (emptyPdf as ShareParseResult.Error).code)

        // Bounded stream reader enforces cap
        val capped = ShareIntentParser.readBoundedStream(ByteArrayInputStream(ByteArray(2048)), maxBytes = 1024)
        assertNull(capped)
        val okStream = ShareIntentParser.readBoundedStream(ByteArrayInputStream(ByteArray(512)), maxBytes = 1024)
        assertEquals(512, okStream?.size)
    }

    // =========================================================================
    // 5. VaultViewModel End-to-End Unlock Gating for Shortcuts, Share & Autofill
    // =========================================================================

    private class NoOpContext : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
    }

    private class TestBlobProtector : BlobProtector {
        override fun wrap(plaintext: String): String =
            "testwrap:" + Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))

        override fun unwrap(wrapped: String): String =
            String(Base64.getDecoder().decode(wrapped.removePrefix("testwrap:")), StandardCharsets.UTF_8)

        override fun destroyAllKeys() {}
        override fun hardwareBackingDescription(): String = "Test Keystore"
    }

    private data class OfflineVmHarness(
        val vm: VaultViewModel,
        val bridge: AutofillSessionBridge,
        val localVault: LocalVaultRepository,
        val bgScope: CoroutineScope,
        val capturedErrors: MutableList<Throwable>,
    ) : AutoCloseable {
        override fun close() {
            runCatching { vm.viewModelScope.cancel() }
            runCatching { bgScope.cancel() }
        }
    }

    private suspend fun TestScope.awaitCondition(
        timeoutMs: Long = 10_000L,
        diagnostics: (() -> String)? = null,
        predicate: () -> Boolean,
    ) {
        val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
        while (!predicate()) {
            testScheduler.runCurrent()
            if (predicate()) return
            if (System.nanoTime() > deadlineNs) {
                val diag = diagnostics?.invoke().orEmpty()
                throw AssertionError("Timed out after ${timeoutMs}ms waiting for condition. $diag")
            }
            Thread.sleep(15L)
        }
    }

    private suspend fun buildOfflineVaultHarness(
        testScope: TestScope,
        masterPassword: String = "MasterPass!2026",
        filePassword: String = "VaultKeySecret#999",
    ): OfflineVmHarness {
        val noOpContext = allocateWithoutConstructor(NoOpContext::class.java)
        val blobDir = tempFolder.newFolder("blobs_${System.nanoTime()}")
        val store = InMemoryVaultMetadataStore()
        val localVault = LocalVaultRepository(
            store = store,
            blobDir = blobDir,
            blobProtector = TestBlobProtector(),
            crypto = sharedCrypto,
        )

        val fpChars = filePassword.toCharArray()
        val masterChars = masterPassword.toCharArray()
        val configCipher = sharedCrypto.encryptVerified(
            VaultJson.encodeToString(ConfigJson.serializer(), ConfigJson(file_password = filePassword)),
            masterChars,
        )
        val settings = SettingsJson(offlineEditOutbox = true)
        val settingsCipher = sharedCrypto.encryptData(settings.toCanonicalJsonString(), fpChars)

        val normalHtml = "<div>Website: https://github.com</div><div>Username: alice@gh.io</div><div>Password: GhSecret!77</div>"
        val normalCipher = sharedCrypto.encryptData(normalHtml, fpChars)
        val sensInner = SensitiveNote.wrapSensitive(
            sharedCrypto.encryptVerified(
                "<div>Website: https://github.com</div><div>Username: secret_admin</div><div>Password: NuclearPassword!99</div>",
                "NotePass123!".toCharArray(),
            ),
        )
        val sensCipher = sharedCrypto.encryptData(sensInner, fpChars)

        val normalEntry = DriveFileEntry(
            id = "note_gh",
            name = "GitHub Login",
            appProperties = NoteExport.newNoteMeta(sensitive = false),
            cached = true,
        )
        val sensEntry = DriveFileEntry(
            id = "note_sens",
            name = "GitHub Admin Sensitive",
            appProperties = NoteExport.newNoteMeta(sensitive = true),
            cached = true,
        )

        localVault.syncVaultFromDrive(
            filePassword = fpChars,
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            settingsJson = settings,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = listOf(normalEntry, sensEntry),
            downloadFn = { id, _ -> if (id == "note_gh") normalCipher else sensCipher },
            totpEnabled = false,
            accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        )

        val bgScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val networkFlow = MutableStateFlow(false)
        val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
        setField(networkMonitor, "_isOnline", networkFlow)
        setField(networkMonitor, "isOnline", networkFlow.asStateFlow())
        setField(networkMonitor, "registered", AtomicBoolean(false))

        val clipFlow = MutableStateFlow<ClipboardCountdown?>(null)
        val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
        setField(clipboard, "appContext", noOpContext)
        setField(clipboard, "scope", bgScope)
        setField(clipboard, "clockMs", { 1_000L })
        setField(clipboard, "lock", Any())
        setField(clipboard, "_countdown", clipFlow)
        setField(clipboard, "countdown", clipFlow.asStateFlow())

        val screenProtection = ScreenProtectionMonitor(appContext = null, clockMs = { 1_000L })
        val bridge = AutofillSessionBridge()
        val container = allocateWithoutConstructor(AppContainer::class.java)
        val sessionSecurity = SessionSecurityController(
            scope = bgScope,
            onLockVault = {
                getField<(() -> Unit)?>(container, "onLockVaultCallback")?.invoke()
            },
            onRelockSensitiveNote = {
                getField<(() -> Unit)?>(container, "onRelockSensitiveNoteCallback")?.invoke()
            },
            clockMs = { 1_000L },
        )

        setField(container, "appContext", noOpContext)
        setField(container, "appScope", bgScope)
        setField(container, "cryptoEngine", sharedCrypto)
        setField(container, "keystoreManager", AndroidKeystoreManager())
        setField(container, "driveApiClient", DriveApiClient())
        setField(container, "googleDriveAuthManager", GoogleDriveAuthManager())
        setField(container, "localVaultRepository", localVault)
        setField(container, "clipboardManager", clipboard)
        setField(container, "networkMonitor", networkMonitor)
        setField(container, "integrityChecker", IntegrityChecker)
        setField(container, "screenProtectionMonitor", screenProtection)
        setField(container, "autofillSessionBridge", bridge)
        setField(container, "sessionSecurity", sessionSecurity)

        val vm = VaultViewModel(container)
        val capturedErrors = java.util.concurrent.CopyOnWriteArrayList<Throwable>()
        val errHandler = CoroutineExceptionHandler { _, throwable ->
            val isExpectedAndroidStub = throwable is RuntimeException &&
                throwable.message?.contains("not mocked", ignoreCase = true) == true
            if (!isExpectedAndroidStub) {
                capturedErrors.add(throwable)
            }
        }
        setField(vm.viewModelScope, "coroutineContext", vm.viewModelScope.coroutineContext + errHandler)
        vm.graduatedIntegrityEvaluator = { hardBlock ->
            IntegrityChecker.evaluateThreatPolicy(ThreatSignals(), hardBlockRootAndUsb = hardBlock)
        }
        vm.switchToOfflineUnlock()
        testScope.awaitCondition(
            diagnostics = {
                "state=${vm.uiState.value.screen}/${vm.uiState.value.mode} err=${vm.uiState.value.inlineError} busy=${vm.uiState.value.busyMessage} exceptions=$capturedErrors"
            },
        ) { vm.uiState.value.screen == VaultScreen.UNLOCK }
        return OfflineVmHarness(vm, bridge, localVault, bgScope, capturedErrors)
    }

    @Test
    fun `custom androidapp save candidate round-trips through Login Template HTML back into exact autofill match`() {
        val vpnReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.acme.corp.vpn",
                AutofillNodeSnapshot(
                    idKey = "r",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", autofillHints = listOf("username"), className = "android.widget.EditText", autofillValueText = "alice@acme.io"),
                        AutofillNodeSnapshot(idKey = "p", autofillHints = listOf("password"), className = "android.widget.EditText", autofillValueText = "VpnSecret!42"),
                    ),
                ),
            ),
        )
        val saveCand = AutofillCandidateMatcher.buildSaveCandidate(
            parsed = vpnReq,
            usernameValue = vpnReq.usernameField?.currentText,
            passwordValue = vpnReq.passwordField?.currentText,
        )
        assertNotNull(saveCand)
        assertEquals("androidapp://com.acme.corp.vpn", saveCand!!.websiteDisplay)

        val html = AutofillCandidateMatcher.formatLoginNoteHtml(saveCand, "Acme VPN")
        assertTrue(html.contains("androidapp://com.acme.corp.vpn"))

        val savedEntry = AutofillVaultEntry(
            entryId = "saved_vpn",
            entryName = "Acme VPN",
            plaintextContent = html,
        )
        val matched = AutofillCandidateMatcher.matchCandidates(vpnReq, listOf(savedEntry))
        assertEquals(1, matched.size)
        assertEquals(AutofillMatchStrength.EXACT_ANDROID_APP, matched[0].strength)
        assertEquals("alice@acme.io", matched[0].username)
        assertEquals("VpnSecret!42", matched[0].password)
        assertEquals("saved_vpn", AutofillCandidateMatcher.findExistingNoteForSave(saveCand, listOf(savedEntry))?.entryId)
    }

    @Test
    fun `viewmodel unlock gates shortcuts share target autofill save and immediately wipes autofill bridge on lock`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        val harness = buildOfflineVaultHarness(this)
        try {
            val (vm, bridge, localVault) = harness
            assertEquals(VaultScreen.UNLOCK, vm.uiState.value.screen)
            assertFalse(bridge.isUnlocked)

            // 1. Queue QUICK_SEARCH shortcut & incoming plain-text Share while LOCKED -> MUST stay gated!
            vm.handleLauncherShortcut(LauncherShortcutAction.QUICK_SEARCH)
            vm.handleIncomingShareResult(
                ShareIntentParser.validateSharedText("Remember to call bank", "Reminder"),
            )
            // Stage pending Autofill Save while LOCKED -> MUST stay gated!
            val ghParsed = AutofillStructureParser.parseWindowSnapshot(
                AutofillWindowSnapshot(
                    "com.android.chrome",
                    AutofillNodeSnapshot(
                        idKey = "r",
                        webScheme = "https",
                        webDomain = "example.org",
                        children = listOf(
                            AutofillNodeSnapshot(idKey = "u", htmlTag = "input", htmlAttributes = mapOf("type" to "email")),
                            AutofillNodeSnapshot(idKey = "p", htmlTag = "input", htmlAttributes = mapOf("type" to "password")),
                        ),
                    ),
                ),
            )
            val stagedSave = AutofillCandidateMatcher.buildSaveCandidate(ghParsed, "bob@example.org", "BobSecret!2026")!!
            bridge.setPendingSave(stagedSave)
            vm.checkPendingAutofillSavePrompt()

            assertEquals(VaultScreen.UNLOCK, vm.uiState.value.screen)
            assertNull(vm.uiState.value.pendingMainActionEvent)
            assertNull(vm.uiState.value.pendingSharePrompt)
            assertNull(vm.uiState.value.pendingAutofillSavePrompt)

            // 2. Unlock vault -> all queued actions fire & bridge hydrates ONLY normal note (excluding Sensitive Note!)
            vm.unlockWithMasterPassword("MasterPass!2026", trustDevice = true)
            awaitCondition(
                diagnostics = {
                    "screen=${vm.uiState.value.screen} mode=${vm.uiState.value.mode} err=${vm.uiState.value.inlineError} busy=${vm.uiState.value.busyMessage} bridgeUnlocked=${bridge.isUnlocked} bridgeCount=${bridge.entryCount} errors=${harness.capturedErrors}"
                },
            ) { vm.uiState.value.screen == VaultScreen.MAIN && bridge.isUnlocked && bridge.entryCount == 1 }

            assertEquals(VaultScreen.MAIN, vm.uiState.value.screen)
            assertEquals(MainUiActionEvent.OPEN_QUICK_SEARCH, vm.uiState.value.pendingMainActionEvent)
            assertNotNull(vm.uiState.value.pendingSharePrompt)
            assertEquals("Reminder", vm.uiState.value.pendingSharePrompt?.suggestedTitle)
            assertNotNull(vm.uiState.value.pendingAutofillSavePrompt)
            assertEquals("https://example.org", vm.uiState.value.pendingAutofillSavePrompt?.websiteDisplay)
            assertEquals(stagedSave.password.length, vm.uiState.value.pendingAutofillSavePrompt?.passwordLength)
            // Verify zero plaintext password leaked into VaultUiState string representation!
            assertFalse(vm.uiState.value.pendingAutofillSavePrompt.toString().contains("BobSecret!2026"))

            // Bridge MUST contain normal GitHub note and STRICTLY EXCLUDE Sensitive Note!
            assertTrue(bridge.isUnlocked)
            assertEquals(1, bridge.entryCount)
            val ghReq = ghParsed.copy(
                webDomain = "github.com",
                webOrigin = "https://github.com",
                targetIdentifier = "https://github.com",
            )
            val ghMatches = bridge.matchForRequest(ghReq)
            assertEquals(1, ghMatches.size)
            assertEquals("note_gh", ghMatches[0].entryId)
            assertEquals("alice@gh.io", ghMatches[0].username)

            // 3. Confirm saving shared content & autofill save offline (outbox) cleanly!
            vm.saveIncomingShareAsNewNote("Shared Bank Reminder")
            awaitCondition(
                diagnostics = {
                    "entries=${vm.uiState.value.entries.map { it.name }} err=${vm.uiState.value.inlineError} alert=${vm.uiState.value.alertDialog} errors=${harness.capturedErrors}"
                },
            ) { vm.uiState.value.entries.any { it.name == "Shared Bank Reminder" } }
            assertNull(vm.uiState.value.pendingSharePrompt)

            vm.confirmAutofillSaveAsNewNote("Example Org Login")
            awaitCondition(
                diagnostics = {
                    "entries=${vm.uiState.value.entries.map { it.name }} err=${vm.uiState.value.inlineError} alert=${vm.uiState.value.alertDialog} errors=${harness.capturedErrors}"
                },
            ) { vm.uiState.value.entries.any { it.name == "Example Org Login" } }
            assertNull(vm.uiState.value.pendingAutofillSavePrompt)
            assertNull(bridge.peekPendingSave())

            // 4. Toggle autofillSavePromptEnabled pref persists in LocalVaultRepository!
            assertTrue(localVault.isAutofillSavePromptEnabled())
            vm.setAutofillSavePromptEnabled(false)
            awaitCondition { !vm.uiState.value.localSecurityPrefs.autofillSavePromptEnabled }
            assertFalse(localVault.isAutofillSavePromptEnabled())
            assertFalse(localVault.getLocalSecurityPrefs().autofillSavePromptEnabled)

            // 5. LOCK_VAULT shortcut immediately locks & wipes AutofillSessionBridge!
            vm.handleLauncherShortcut(LauncherShortcutAction.LOCK_VAULT)
            awaitCondition { vm.uiState.value.screen == VaultScreen.UNLOCK }
            assertFalse(bridge.isUnlocked)
            assertEquals(0, bridge.entryCount)
        } finally {
            harness.close()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun `new note and quick scratchpad shortcuts queue when locked and fire after unlock`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        val harness = buildOfflineVaultHarness(this)
        try {
            val vm = harness.vm
            vm.handleLauncherShortcut(LauncherShortcutAction.NEW_NOTE)
            assertNull(vm.uiState.value.pendingMainActionEvent)

            vm.unlockWithMasterPassword("MasterPass!2026", trustDevice = true)
            awaitCondition(
                diagnostics = {
                    "screen=${vm.uiState.value.screen} mode=${vm.uiState.value.mode} err=${vm.uiState.value.inlineError} busy=${vm.uiState.value.busyMessage} errors=${harness.capturedErrors}"
                },
            ) { vm.uiState.value.screen == VaultScreen.MAIN }
            assertEquals(MainUiActionEvent.OPEN_NEW_NOTE, vm.uiState.value.pendingMainActionEvent)
            vm.consumeMainActionEvent()
            assertNull(vm.uiState.value.pendingMainActionEvent)

            // Trigger QUICK_SCRATCHPAD while unlocked
            vm.handleLauncherShortcut(LauncherShortcutAction.QUICK_SCRATCHPAD)
            awaitCondition(
                diagnostics = {
                    "scratchpad=${vm.uiState.value.scratchpadState} errors=${harness.capturedErrors}"
                },
            ) { vm.uiState.value.scratchpadState.isOpen }
            assertTrue(vm.uiState.value.scratchpadState.isOpen)
            assertTrue("Unexpected errors: ${harness.capturedErrors}", harness.capturedErrors.isEmpty())
        } finally {
            harness.close()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun `autofill save update existing note rotates password updates bridge and refuses sensitive note`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        val harness = buildOfflineVaultHarness(this)
        try {
            val (vm, bridge) = harness

            // Stage a GitHub login update while vault is STILL LOCKED to verify hydration-race fix!
            val ghReq = AutofillStructureParser.parseWindowSnapshot(
                AutofillWindowSnapshot(
                    "com.android.chrome",
                    AutofillNodeSnapshot(
                        idKey = "r",
                        webScheme = "https",
                        webDomain = "github.com",
                        children = listOf(
                            AutofillNodeSnapshot(idKey = "u", htmlTag = "input", htmlAttributes = mapOf("type" to "email")),
                            AutofillNodeSnapshot(idKey = "p", htmlTag = "input", htmlAttributes = mapOf("type" to "password")),
                        ),
                    ),
                ),
            )
            val rotatedSave = AutofillCandidateMatcher.buildSaveCandidate(ghReq, "alice@gh.io", "RotatedGhPass!999")!!
            bridge.setPendingSave(rotatedSave)

            vm.unlockWithMasterPassword("MasterPass!2026", trustDevice = true)
            awaitCondition(
                diagnostics = {
                    "screen=${vm.uiState.value.screen} prompt=${vm.uiState.value.pendingAutofillSavePrompt} bridgeCount=${bridge.entryCount}"
                },
            ) {
                vm.uiState.value.screen == VaultScreen.MAIN &&
                    vm.uiState.value.pendingAutofillSavePrompt?.matchingNoteId == "note_gh"
            }

            assertEquals("GitHub Login", vm.uiState.value.pendingAutofillSavePrompt?.matchingNoteName)
            assertEquals("RotatedGhPass!999".length, vm.uiState.value.pendingAutofillSavePrompt?.passwordLength)
            assertFalse(vm.uiState.value.pendingAutofillSavePrompt.toString().contains("RotatedGhPass!999"))

            // Confirm updating existing GitHub note -> rotates password & immediately refreshes bridge!
            vm.confirmAutofillUpdateExistingNote("note_gh")
            awaitCondition(
                diagnostics = {
                    "matches=${bridge.matchForRequest(ghReq).map { it.password }} toast=${vm.uiState.value.toastMessage} err=${harness.capturedErrors}"
                },
            ) { bridge.matchForRequest(ghReq).firstOrNull()?.password == "RotatedGhPass!999" }
            assertNull(vm.uiState.value.pendingAutofillSavePrompt)
            assertNull(bridge.peekPendingSave())

            // Attempt to update a Sensitive Note via Autofill MUST be refused and staged candidate wiped!
            bridge.setPendingSave(rotatedSave)
            vm.checkPendingAutofillSavePrompt()
            assertNotNull(vm.uiState.value.pendingAutofillSavePrompt)
            vm.confirmAutofillUpdateExistingNote("note_sens")
            assertNull(vm.uiState.value.pendingAutofillSavePrompt)
            assertNull(bridge.peekPendingSave())
            assertTrue(vm.uiState.value.toastMessage?.contains("Sensitive", ignoreCase = true) == true)

            // Dismissing autofill save prompt clears staged credentials from bridge!
            bridge.setPendingSave(rotatedSave)
            vm.checkPendingAutofillSavePrompt()
            assertNotNull(vm.uiState.value.pendingAutofillSavePrompt)
            vm.dismissAutofillSavePrompt()
            assertNull(vm.uiState.value.pendingAutofillSavePrompt)
            assertNull(bridge.peekPendingSave())
            assertTrue("Unexpected errors: ${harness.capturedErrors}", harness.capturedErrors.isEmpty())
        } finally {
            harness.close()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun `incoming share append to note scratchpad dismiss wipe sensitive refusal and error path`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        val harness = buildOfflineVaultHarness(this)
        try {
            val vm = harness.vm
            // Fault path while locked: ShareParseResult.Error surfaces toast safely without prompting
            vm.handleIncomingShareResult(
                ShareParseResult.Error(ShareErrorCode.UNSUPPORTED_MIME, "Unsupported shared file type."),
            )
            assertNull(vm.uiState.value.pendingSharePrompt)
            assertEquals("Unsupported shared file type.", vm.uiState.value.toastMessage)

            vm.unlockWithMasterPassword("MasterPass!2026", trustDevice = true)
            awaitCondition { vm.uiState.value.screen == VaultScreen.MAIN && harness.bridge.entryCount == 1 }

            // Append plain text to existing normal note while unlocked
            vm.handleIncomingShareResult(
                ShareIntentParser.validateSharedText("Recovery hint: backup token on YubiKey", "2FA Info"),
            )
            assertNotNull(vm.uiState.value.pendingSharePrompt)

            // Refusal when attempting to append to a Sensitive Note (keeps prompt open so user can pick another)
            vm.appendIncomingShareToNote("note_sens")
            assertTrue(vm.uiState.value.toastMessage?.contains("Sensitive", ignoreCase = true) == true)
            assertNotNull(vm.uiState.value.pendingSharePrompt)

            // Append to normal note succeeds
            vm.appendIncomingShareToNote("note_gh")
            awaitCondition(
                diagnostics = { "toast=${vm.uiState.value.toastMessage} busy=${vm.uiState.value.busyMessage}" },
            ) { vm.uiState.value.toastMessage?.contains("Appended shared content", ignoreCase = true) == true }
            assertNull(vm.uiState.value.pendingSharePrompt)

            // Append plain text to Scratchpad while offline triggers safe online-only guard & clears prompt
            vm.handleIncomingShareResult(
                ShareIntentParser.validateSharedText("Call dentist at 4pm", "Todo"),
            )
            assertNotNull(vm.uiState.value.pendingSharePrompt)
            vm.appendIncomingShareToScratchpad()
            assertNull(vm.uiState.value.pendingSharePrompt)
            assertEquals("Appending to Scratchpad requires an online connection.", vm.uiState.value.toastMessage)

            // Offline PDF share save refuses safely and wipes RAM bytes
            val offlinePdfBytes = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF".toByteArray(StandardCharsets.US_ASCII)
            val offlinePdfRes = ShareIntentParser.validateSharedPdf("offline.pdf", offlinePdfBytes) as ShareParseResult.Success
            val offlinePdfPayload = offlinePdfRes.payload as IncomingSharePayload.PdfDocument
            vm.handleIncomingShareResult(offlinePdfRes)
            assertNotNull(vm.uiState.value.pendingSharePrompt)
            vm.saveIncomingShareAsNewNote("Offline Statement")
            assertNull(vm.uiState.value.pendingSharePrompt)
            assertTrue(vm.uiState.value.toastMessage?.contains("online", ignoreCase = true) == true)
            assertTrue("Rejected offline PDF share must zero RAM bytes!", offlinePdfPayload.bytes.all { it == 0.toByte() })

            // Dismissing PDF share wipes byte array in RAM
            val pdfBytes = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF".toByteArray(StandardCharsets.US_ASCII)
            val pdfRes = ShareIntentParser.validateSharedPdf("statement.pdf", pdfBytes) as ShareParseResult.Success
            val pdfPayload = pdfRes.payload as IncomingSharePayload.PdfDocument
            vm.handleIncomingShareResult(pdfRes)
            assertNotNull(vm.uiState.value.pendingSharePrompt)
            vm.dismissIncomingShare()
            assertNull(vm.uiState.value.pendingSharePrompt)
            assertTrue("Dismissing PDF share must zero RAM bytes!", pdfPayload.bytes.all { it == 0.toByte() })
            assertTrue("Unexpected errors: ${harness.capturedErrors}", harness.capturedErrors.isEmpty())
        } finally {
            harness.close()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun `autofill auth activity hides master password input and blocks password submission in biometrics only mode`() {
        val bioPlan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.BIOMETRICS, bioPlan.effectiveMode)
        assertFalse(bioPlan.showMasterPasswordInput)
        assertTrue(bioPlan.showStandaloneBiometricButton)
        assertEquals("Unlock with Biometrics", bioPlan.primaryButtonLabel)

        val activity = allocateWithoutConstructor(AutofillAuthActivity::class.java)
        val holder = AutofillAuthHolder().apply {
            unlockPlan = bioPlan
            masterPassword = "MasterPass!2026"
        }
        val meta = TrustedDeviceMeta(
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            lastSyncAt = 1_767_000_000_000L,
            ttlDays = 30,
            maxFileMb = 25,
            deviceEpoch = 1,
            failedMasterAttempts = 0,
            failedTotpAttempts = 0,
            totpEnabledHint = false,
            configCipher = "cfg",
            settingsCipher = null,
            biometricWrappedFilePassword = "wrapped",
            biometricIv = "iv",
        )
        setField(activity, "holder", holder)
        setField(activity, "trustedMeta", meta)

        val submitMethod = AutofillAuthActivity::class.java.getDeclaredMethod("submitMasterPasswordUnlock")
        submitMethod.isAccessible = true
        submitMethod.invoke(activity)

        assertEquals(
            "Biometrics Only unlock is active. Tap Unlock with Biometrics.",
            holder.errorMessage,
        )
        assertFalse(holder.isBusy)
    }

    @Test
    fun `isolates rbi bank in domains in mobile browser autofill and matches native hdfc app to bank in notes`() {
        val entries = listOf(
            AutofillVaultEntry(
                entryId = "n_axis",
                entryName = "Axis Bank",
                plaintextContent = "<div>Website: https://omni.axis.bank.in/login</div><div>Username: 878788732</div><div>Password: AxisSecret!1</div>",
            ),
            AutofillVaultEntry(
                entryId = "n_hdfc",
                entryName = "HDFC Bank",
                plaintextContent = "<div>Website: https://now.hdfc.bank.in/auth</div><div>Username: 22999919</div><div>Password: HdfcSecret!2</div>",
            ),
            AutofillVaultEntry(
                entryId = "n_sbi",
                entryName = "SBI - State Bank Of India",
                plaintextContent = "<div>Website: https://retail.sbi.bank.in/retail/login.htm</div><div>Username: ddastoor</div><div>Password: SbiSecret!3</div>",
            ),
        )

        // Chrome browser on now.hdfc.bank.in MUST return ONLY HDFC Bank (excludes Axis Bank & SBI)
        val chromeHdfcReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.android.chrome",
                AutofillNodeSnapshot(
                    idKey = "r",
                    webScheme = "https",
                    webDomain = "now.hdfc.bank.in",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", autofillHints = listOf("username"), className = "android.widget.EditText"),
                        AutofillNodeSnapshot(idKey = "p", autofillHints = listOf("password"), className = "android.widget.EditText"),
                    ),
                ),
            ),
        )
        val chromeHdfcMatches = AutofillCandidateMatcher.matchCandidates(chromeHdfcReq, entries)
        assertEquals(1, chromeHdfcMatches.size)
        assertEquals("n_hdfc", chromeHdfcMatches[0].entryId)
        assertEquals("22999919", chromeHdfcMatches[0].username)

        // Native HDFC Android app matches a note whose URL migrated to now.hdfc.bank.in
        val nativeHdfcReq = AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                "com.snapf.hdfcbank",
                AutofillNodeSnapshot(
                    idKey = "r",
                    children = listOf(
                        AutofillNodeSnapshot(idKey = "u", autofillHints = listOf("username"), className = "android.widget.EditText"),
                        AutofillNodeSnapshot(idKey = "p", autofillHints = listOf("password"), className = "android.widget.EditText"),
                    ),
                ),
            ),
        )
        val nativeHdfcMatches = AutofillCandidateMatcher.matchCandidates(nativeHdfcReq, entries)
        assertEquals(1, nativeHdfcMatches.size)
        assertEquals("n_hdfc", nativeHdfcMatches[0].entryId)
        assertEquals(AutofillMatchStrength.CURATED_PACKAGE_DOMAIN, nativeHdfcMatches[0].strength)
    }
}
