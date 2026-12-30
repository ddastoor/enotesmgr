package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.autofill.AutofillCandidateMatcher
import com.ddastoor.enotesmgr.autofill.AutofillFormType
import com.ddastoor.enotesmgr.autofill.AutofillMatchCandidate
import com.ddastoor.enotesmgr.autofill.AutofillMatchStrength
import com.ddastoor.enotesmgr.autofill.AutofillNodeSnapshot
import com.ddastoor.enotesmgr.autofill.AutofillSessionBridge
import com.ddastoor.enotesmgr.autofill.AutofillStructureParser
import com.ddastoor.enotesmgr.autofill.AutofillVaultEntry
import com.ddastoor.enotesmgr.autofill.AutofillWindowSnapshot
import com.ddastoor.enotesmgr.autofill.ENotesMgrAutofillService
import com.ddastoor.enotesmgr.autofill.ParsedAutofillRequest
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ProcMapsHardTamperScan
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatAction
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import java.io.BufferedReader
import java.io.File
import java.io.StringReader
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.w3c.dom.Element

@OptIn(ExperimentalCoroutinesApi::class)
class AutofillAnrHardeningTest {

    @After
    fun tearDown() {
        IntegrityChecker.clearFastCacheForTesting()
    }

    // =========================================================================
    // Category 1 — Static Guardrails, Lazy Cold-Start Crypto, Autofill Grace
    // Window & Session Expiry
    // =========================================================================

    @Test
    fun `category1 static guardrails forbid runBlocking enforce sub-2500ms deadlines and omit noHistory`() {
        val serviceFile = locateAndroidAppFile(
            "src/main/java/com/ddastoor/enotesmgr/autofill/ENotesMgrAutofillService.kt",
        )
        val authActivityFile = locateAndroidAppFile(
            "src/main/java/com/ddastoor/enotesmgr/autofill/AutofillAuthActivity.kt",
        )
        val manifestFile = locateAndroidAppFile("src/main/AndroidManifest.xml")

        val serviceSource = serviceFile.readText(Charsets.UTF_8)
        val authActivitySource = authActivityFile.readText(Charsets.UTF_8)

        assertFalse(
            "ENotesMgrAutofillService.kt must contain ZERO occurrences of runBlocking",
            serviceSource.contains("runBlocking"),
        )
        assertFalse(
            "AutofillAuthActivity.kt must contain ZERO occurrences of runBlocking",
            authActivitySource.contains("runBlocking"),
        )

        assertTrue(
            "FILL_DEADLINE_MS (${ENotesMgrAutofillService.FILL_DEADLINE_MS}) must be > 0 and < 2500 ms",
            ENotesMgrAutofillService.FILL_DEADLINE_MS in 1L until 2_500L,
        )
        assertTrue(
            "SAVE_DEADLINE_MS (${ENotesMgrAutofillService.SAVE_DEADLINE_MS}) must be > 0 and < 2500 ms",
            ENotesMgrAutofillService.SAVE_DEADLINE_MS in 1L until 2_500L,
        )

        val dbf = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
        }
        val doc = dbf.newDocumentBuilder().parse(manifestFile)
        val androidNs = "http://schemas.android.com/apk/res/android"
        val activities = doc.getElementsByTagName("activity")
        var autofillAuthElement: Element? = null
        for (i in 0 until activities.length) {
            val elem = activities.item(i) as? Element ?: continue
            val name = elem.getAttributeNS(androidNs, "name")
            if (name.endsWith("AutofillAuthActivity")) {
                autofillAuthElement = elem
                break
            }
        }

        val authElem = requireNotNull(autofillAuthElement) {
            "AndroidManifest.xml must declare AutofillAuthActivity"
        }
        val noHistoryAttr = authElem.getAttributeNS(androidNs, "noHistory")
        assertFalse(
            "AndroidManifest.xml must NOT declare android:noHistory=\"true\" on AutofillAuthActivity",
            noHistoryAttr.equals("true", ignoreCase = true),
        )
        assertEquals("true", authElem.getAttributeNS(androidNs, "excludeFromRecents"))
        assertEquals("false", authElem.getAttributeNS(androidNs, "exported"))
    }

    @Test
    fun `category1 sodiumCryptoEngine lazy defers native init until first encrypt or decrypt`() {
        val initCount = AtomicInteger(0)
        val engine = SodiumCryptoEngine.lazy {
            initCount.incrementAndGet()
            LazySodiumJava(SodiumJava())
        }

        assertEquals(
            "SodiumCryptoEngine.lazy must not initialize libsodium during construction",
            0,
            initCount.get(),
        )
        // Pure JVM SHA-256 also avoids initializing native libsodium.
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            engine.sha256Hex("abc"),
        )
        assertEquals(0, initCount.get())

        val plaintext = "eNotesMgr lazy crypto round-trip ✓ Instagram 2FA"
        val password = "LazyCryptoTestPassword!2026".toCharArray()
        try {
            val cipher = engine.encryptData(plaintext, password)
            assertEquals(1, initCount.get())

            val decrypted = engine.decryptData(cipher, password)
            assertEquals(1, initCount.get())
            assertEquals(plaintext, decrypted)
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun `category1 sessionSecurityController autofill return grace window defers immediate lock and respects stopSession`() =
        runTest {
            var lockCount = 0
            var screenshotRevokeCount = 0
            val baseClockMs = 10_000L

            val controller = SessionSecurityController(
                scope = backgroundScope,
                onLockVault = { lockCount++ },
                clockMs = { baseClockMs + testScheduler.currentTime },
                sessionTimeoutSeconds = 300,
                backgroundLockSeconds = 0, // Immediate background lock
            )
            controller.registerTempScreenshotRevoker { screenshotRevokeCount++ }

            controller.startSession()
            controller.grantAutofillReturnGraceWindow(5_000L)

            // Backgrounding during grace window immediately raises privacy curtain & revokes
            // temporary screenshot allowance, but does NOT synchronously wipe/lock the vault.
            controller.onAppBackgrounded()
            assertTrue(controller.isPrivacyCurtainVisible.value)
            assertEquals(1, screenshotRevokeCount)
            assertEquals(0, lockCount)

            // Returning within +2,000 ms keeps the vault unlocked.
            advanceTimeBy(2_000L)
            runCurrent()
            assertEquals(0, lockCount)
            controller.onAppForegrounded()
            assertFalse(controller.isPrivacyCurtainVisible.value)
            assertEquals(0, lockCount)

            // Backgrounding again with a fresh 5,000 ms grace window and advancing past +5,000 ms
            // automatically triggers onLockVault.
            controller.grantAutofillReturnGraceWindow(5_000L)
            controller.onAppBackgrounded()
            assertTrue(controller.isPrivacyCurtainVisible.value)
            assertEquals(2, screenshotRevokeCount)
            assertEquals(0, lockCount)

            advanceTimeBy(4_999L)
            runCurrent()
            assertEquals(0, lockCount)

            advanceTimeBy(1L)
            runCurrent()
            assertEquals(1, lockCount)

            // Explicit stopSession() clears any active grace window immediately so user lock is never delayed.
            controller.startSession()
            controller.grantAutofillReturnGraceWindow(5_000L)
            controller.stopSession()

            controller.startSession()
            controller.onAppBackgrounded()
            assertEquals(
                "Grace window must have been cleared by stopSession() so immediate background lock fires right away",
                2,
                lockCount,
            )

            // clearAutofillReturnGraceWindow() also cancels grace immediately.
            controller.startSession()
            controller.grantAutofillReturnGraceWindow(5_000L)
            controller.clearAutofillReturnGraceWindow()
            controller.onAppBackgrounded()
            assertEquals(3, lockCount)
        }

    @Test
    fun `category1 autofillSessionBridge cold-start inactivity auto-lock tracks fake clock and touchActivity`() {
        var nowMs = 5_000L
        val bridge = AutofillSessionBridge(clockMs = { nowMs })

        assertFalse(bridge.isUnlocked)
        assertFalse(bridge.isSessionExpired())

        bridge.markSessionUnlocked(accountKey = "primary", sessionTimeoutSeconds = 60)
        assertTrue(bridge.isUnlocked)
        assertFalse(bridge.isSessionExpired())

        // At +59,000 ms: still active.
        nowMs += 59_000L
        assertFalse(bridge.isSessionExpired())

        // touchActivity() resets the inactivity clock to nowMs.
        bridge.touchActivity()
        nowMs += 59_000L
        assertFalse(bridge.isSessionExpired())

        // At +60,000 ms after last activity: expired.
        nowMs += 1_000L
        assertTrue(bridge.isSessionExpired())

        // Explicit clearSession() resets lock state.
        bridge.clearSession(clearPendingSave = false)
        assertFalse(bridge.isUnlocked)
        assertFalse(bridge.isSessionExpired())
    }

    // =========================================================================
    // Category 2 — 8-Thread Concurrency Stress & Bounded PendingIntent Slot Codes
    // =========================================================================

    @Test
    fun `category2 eight-thread concurrent read-write stress test maintains zero exceptions and consistency`() {
        val bridge = AutofillSessionBridge()
        val initialEntries = (0 until 40).map { idx ->
            when (idx) {
                0 -> buildLoginEntry(
                    id = "entry_00",
                    name = "Instagram Primary",
                    website = "https://instagram.com",
                    username = "alice.gram",
                    password = "InstaPass!00",
                )
                1 -> buildLoginEntry(
                    id = "entry_01",
                    name = "GitHub Work",
                    website = "https://github.com",
                    username = "dev@example.com",
                    password = "GitPass!01",
                )
                else -> {
                    val tag = idx.toString().padStart(2, '0')
                    buildLoginEntry(
                        id = "entry_$tag",
                        name = "Service $tag",
                        website = "https://service$tag.example.com",
                        username = "user_$tag",
                        password = "Pass_$tag!#",
                    )
                }
            }
        }
        bridge.updateUnlockedSession("primary", initialEntries)
        assertEquals(40, bridge.entryCount)

        val instaRequest = buildInstagramRequest()
        val instaSaveCandidate = requireNotNull(
            AutofillCandidateMatcher.buildSaveCandidate(
                parsed = instaRequest,
                usernameValue = "alice.gram",
                passwordValue = "InstaPass!00",
            ),
        )

        val readyLatch = CountDownLatch(8)
        val startBarrier = CountDownLatch(1)
        val doneLatch = CountDownLatch(8)
        val seenUnlocked = AtomicBoolean(false)
        val errors = CopyOnWriteArrayList<Throwable>()
        val pool = Executors.newFixedThreadPool(8)

        try {
            // 4 Reader threads × 250 iterations
            repeat(4) { readerIdx ->
                pool.submit {
                    try {
                        readyLatch.countDown()
                        startBarrier.await(10, TimeUnit.SECONDS)
                        for (iter in 0 until 250) {
                            val matches = bridge.matchForRequest(instaRequest)
                            for (m in matches) {
                                assertFalse(
                                    "Sensitive entry must never leak during concurrent reads",
                                    m.entryId.startsWith("sens_"),
                                )
                            }
                            val all = bridge.extractAllEligibleLogins(
                                query = if ((iter + readerIdx) % 3 == 0) "insta" else "",
                            )
                            for (c in all) {
                                assertFalse(c.entryId.startsWith("sens_"))
                            }
                            val snapshot = bridge.snapshotEntries()
                            for (e in snapshot) {
                                assertFalse(e.isSensitive)
                            }
                            if (bridge.isUnlocked) {
                                seenUnlocked.set(true)
                            }
                            val existingForSave = bridge.findExistingNoteForSave(instaSaveCandidate)
                            if (existingForSave != null) {
                                assertFalse(existingForSave.isSensitive)
                            }
                        }
                    } catch (t: Throwable) {
                        errors.add(t)
                    } finally {
                        doneLatch.countDown()
                    }
                }
            }

            // 4 Writer threads × 250 iterations
            repeat(4) { writerIdx ->
                pool.submit {
                    try {
                        readyLatch.countDown()
                        startBarrier.await(10, TimeUnit.SECONDS)
                        for (iter in 0 until 250) {
                            val dynamicId = "dyn_${writerIdx}_${iter % 10}"
                            when (iter % 7) {
                                0 -> bridge.upsertEntry(
                                    buildLoginEntry(
                                        id = dynamicId,
                                        name = "Instagram Dynamic $writerIdx",
                                        website = "https://instagram.com",
                                        username = "dyn_${writerIdx}_$iter",
                                        password = "DynPass!$iter",
                                    ),
                                )
                                1 -> bridge.upsertEntry(
                                    buildLoginEntry(
                                        id = "sens_${writerIdx}_$iter",
                                        name = "Sensitive Instagram",
                                        website = "https://instagram.com",
                                        username = "secret_user",
                                        password = "SecretPassword!99",
                                        isSensitive = true,
                                    ),
                                )
                                2 -> bridge.removeEntry(dynamicId)
                                3 -> bridge.markSessionUnlocked("primary", 300)
                                4 -> bridge.publishUnlockedPartial(
                                    accountKey = "primary",
                                    entries = listOf(initialEntries[0], initialEntries[1]),
                                    sessionTimeoutSeconds = 300,
                                )
                                5 -> bridge.touchActivity()
                                6 -> if (iter % 28 == 6) {
                                    bridge.clearSession(clearPendingSave = false)
                                } else {
                                    bridge.updateUnlockedSession("primary", initialEntries)
                                }
                            }
                        }
                    } catch (t: Throwable) {
                        errors.add(t)
                    } finally {
                        doneLatch.countDown()
                    }
                }
            }

            assertTrue("All 8 worker threads must reach the start barrier", readyLatch.await(10, TimeUnit.SECONDS))
            startBarrier.countDown()
            assertTrue("All 8 concurrent stress threads must finish without deadlock", doneLatch.await(30, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }

        if (errors.isNotEmpty()) {
            val detail = errors.joinToString("\n") { it.stackTraceToString() }
            fail("Concurrent 8-thread stress test threw ${errors.size} exception(s):\n$detail")
        }
        assertTrue("Reader threads must observe unlocked state during stress run", seenUnlocked.get())

        // Clean post-test consistency verification.
        bridge.updateUnlockedSession("primary", initialEntries)
        assertTrue(bridge.isUnlocked)
        assertEquals(40, bridge.entryCount)
        val postMatches = bridge.matchForRequest(instaRequest)
        assertEquals(1, postMatches.size)
        assertEquals("entry_00", postMatches[0].entryId)

        bridge.clearAll()
        assertFalse(bridge.isUnlocked)
        assertEquals(0, bridge.entryCount)
        assertTrue(bridge.snapshotEntries().isEmpty())
    }

    @Test
    fun `category2 pendingIntent slot request codes remain strictly bounded across 50 rapid fill requests`() {
        val authRange = ENotesMgrAutofillService.REQ_CODE_AUTH_BASE..
            (ENotesMgrAutofillService.REQ_CODE_AUTH_BASE + ENotesMgrAutofillService.MAX_DATASETS)
        val inlineRange = ENotesMgrAutofillService.REQ_CODE_INLINE_ATTRIB_BASE..
            (ENotesMgrAutofillService.REQ_CODE_INLINE_ATTRIB_BASE + ENotesMgrAutofillService.MAX_DATASETS)

        val seenAuthCodes = HashSet<Int>()
        val seenInlineCodes = HashSet<Int>()

        repeat(50) {
            for (slot in 0..20) {
                val authCode = ENotesMgrAutofillService.authRequestCodeForSlot(slot)
                val inlineCode = ENotesMgrAutofillService.inlineAttribRequestCodeForSlot(slot)

                assertTrue(
                    "authRequestCodeForSlot($slot)=$authCode outside $authRange",
                    authCode in authRange,
                )
                assertTrue(
                    "inlineAttribRequestCodeForSlot($slot)=$inlineCode outside $inlineRange",
                    inlineCode in inlineRange,
                )
                seenAuthCodes.add(authCode)
                seenInlineCodes.add(inlineCode)
            }
        }

        // Exact slot cardinality bounded to MAX_DATASETS + 1 (0..MAX_DATASETS), disjoint from each other & save prompt.
        val expectedUniqueCount = ENotesMgrAutofillService.MAX_DATASETS + 1
        assertEquals(expectedUniqueCount, seenAuthCodes.size)
        assertEquals(expectedUniqueCount, seenInlineCodes.size)
        assertTrue((seenAuthCodes intersect seenInlineCodes).isEmpty())
        assertFalse(ENotesMgrAutofillService.REQ_CODE_SAVE_PROMPT in seenAuthCodes)
        assertFalse(ENotesMgrAutofillService.REQ_CODE_SAVE_PROMPT in seenInlineCodes)

        // Negative slots clamp cleanly to base.
        assertEquals(ENotesMgrAutofillService.REQ_CODE_AUTH_BASE, ENotesMgrAutofillService.authRequestCodeForSlot(-1))
        assertEquals(
            ENotesMgrAutofillService.REQ_CODE_INLINE_ATTRIB_BASE,
            ENotesMgrAutofillService.inlineAttribRequestCodeForSlot(-1),
        )
    }

    // =========================================================================
    // Category 3 — Instagram Deep Hidden-Subtree Pruning & Multi-Window Parser
    // =========================================================================

    @Test
    fun `category3 instagram 5000-node tree with 4500 hidden Litho nodes prunes fast and detects visible login fields`() {
        val children = ArrayList<AutofillNodeSnapshot>(3_200)

        // 1. 2,600 flat GONE Litho nodes (> MAX_TRAVERSAL_NODES=2500 on their own, proving hidden
        //    nodes do not consume visible-node budget).
        for (i in 0 until 2_600) {
            children.add(
                AutofillNodeSnapshot(
                    idKey = "gone_flat_$i",
                    visibility = AutofillNodeSnapshot.VISIBILITY_GONE,
                    className = "com.facebook.litho.LithoView",
                    autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                ),
            )
        }

        // 2. 400 flat INVISIBLE Litho nodes.
        for (i in 0 until 400) {
            children.add(
                AutofillNodeSnapshot(
                    idKey = "inv_flat_$i",
                    visibility = AutofillNodeSnapshot.VISIBILITY_INVISIBLE,
                    className = "com.facebook.litho.LithoView",
                    autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                ),
            )
        }

        // 3. 30 nested GONE Litho containers × 25 descendants (780 hidden nodes including decoy inputs).
        for (c in 0 until 30) {
            val nested = (0 until 25).map { k ->
                AutofillNodeSnapshot(
                    idKey = "gone_nested_${c}_$k",
                    visibility = AutofillNodeSnapshot.VISIBILITY_VISIBLE,
                    className = if (k == 0) "android.widget.EditText" else "com.facebook.litho.LithoView",
                    autofillHints = if (k == 0) listOf("password") else emptyList(),
                )
            }
            children.add(
                AutofillNodeSnapshot(
                    idKey = "gone_container_$c",
                    visibility = AutofillNodeSnapshot.VISIBILITY_GONE,
                    className = "android.widget.FrameLayout",
                    children = nested,
                ),
            )
        }

        // 4. 15 nested INVISIBLE containers × 20 descendants (315 hidden nodes).
        for (c in 0 until 15) {
            val nested = (0 until 20).map { k ->
                AutofillNodeSnapshot(
                    idKey = "inv_nested_${c}_$k",
                    className = "android.widget.TextView",
                )
            }
            children.add(
                AutofillNodeSnapshot(
                    idKey = "inv_container_$c",
                    visibility = AutofillNodeSnapshot.VISIBILITY_INVISIBLE,
                    className = "android.widget.LinearLayout",
                    children = nested,
                ),
            )
        }

        // 5. 15 alpha=0f containers × 15 descendants (240 hidden nodes).
        for (c in 0 until 15) {
            val nested = (0 until 15).map { k ->
                AutofillNodeSnapshot(
                    idKey = "alpha0_nested_${c}_$k",
                    className = if (k == 0) "android.widget.EditText" else "android.view.View",
                    autofillHints = if (k == 0) listOf("username") else emptyList(),
                )
            }
            children.add(
                AutofillNodeSnapshot(
                    idKey = "alpha0_container_$c",
                    alpha = 0f,
                    className = "android.widget.FrameLayout",
                    children = nested,
                ),
            )
        }

        // 6. 10 aria-hidden="true" containers × 15 descendants (160 hidden nodes).
        for (c in 0 until 10) {
            val nested = (0 until 15).map { k ->
                AutofillNodeSnapshot(
                    idKey = "aria_nested_${c}_$k",
                    className = "android.view.View",
                )
            }
            children.add(
                AutofillNodeSnapshot(
                    idKey = "aria_container_$c",
                    htmlAttributes = mapOf("aria-hidden" to "true"),
                    className = "android.view.ViewGroup",
                    children = nested,
                ),
            )
        }

        // 7. 10 display:none containers × 15 descendants (160 hidden nodes).
        for (c in 0 until 10) {
            val nested = (0 until 15).map { k ->
                AutofillNodeSnapshot(
                    idKey = "dispnone_nested_${c}_$k",
                    className = "android.view.View",
                )
            }
            children.add(
                AutofillNodeSnapshot(
                    idKey = "dispnone_container_$c",
                    htmlAttributes = mapOf("style" to "display:none; color:transparent"),
                    className = "android.view.ViewGroup",
                    children = nested,
                ),
            )
        }

        // 8. 400 visible non-input Litho chrome nodes before the login inputs.
        for (i in 0 until 400) {
            children.add(
                AutofillNodeSnapshot(
                    idKey = "visible_chrome_$i",
                    className = "com.facebook.litho.LithoView",
                    autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                ),
            )
        }

        // 9. Visible Instagram login form at the end of the tree.
        children.add(
            AutofillNodeSnapshot(
                idKey = "ig_login_container",
                className = "android.widget.LinearLayout",
                autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                children = listOf(
                    AutofillNodeSnapshot(
                        idKey = "ig_visible_username",
                        className = "android.widget.EditText",
                        autofillHints = listOf("username"),
                        hint = "Phone number, username or email",
                        isFocused = true,
                        width = 900,
                        height = 120,
                    ),
                    AutofillNodeSnapshot(
                        idKey = "ig_visible_password",
                        className = "android.widget.EditText",
                        inputType = AutofillNodeSnapshot.TYPE_CLASS_TEXT or
                            AutofillNodeSnapshot.TYPE_TEXT_VARIATION_PASSWORD,
                        hint = "Password",
                        width = 900,
                        height = 120,
                    ),
                ),
            ),
        )

        val root = AutofillNodeSnapshot(
            idKey = "ig_root",
            className = "android.widget.FrameLayout",
            autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
            children = children,
        )
        val totalNodes = countTreeNodes(root)
        assertTrue("Expected >= 5,000 total nodes, got $totalNodes", totalNodes >= 5_000)
        // Hidden subtree count: 2600 flat GONE + 400 flat INVISIBLE + 30*26 nested GONE
        // + 15*21 nested INVISIBLE + 15*16 alpha=0 + 10*16 aria-hidden + 10*16 display:none = 4,655
        val hiddenNodes = totalNodes - (1 + 400 + 3)
        assertTrue("Expected >= 4,500 hidden Litho/container nodes, got $hiddenNodes", hiddenNodes >= 4_500)

        val window = AutofillWindowSnapshot(
            activityPackageName = "com.instagram.android",
            rootNode = root,
        )

        // First call (cold / JIT warm-up) — also verify exact output and reasonable cold speed.
        val coldStartNs = System.nanoTime()
        val coldParsed = AutofillStructureParser.parseWindowSnapshot(window)
        val coldElapsedMs = (System.nanoTime() - coldStartNs) / 1_000_000.0
        assertTrue(coldParsed.isSupported)
        assertEquals(AutofillFormType.USERNAME_AND_PASSWORD, coldParsed.formType)
        assertEquals("ig_visible_username", coldParsed.usernameField?.idKey)
        assertEquals("ig_visible_password", coldParsed.passwordField?.idKey)
        assertEquals(1, coldParsed.allUsernameFields.size)
        assertEquals(1, coldParsed.allPasswordFields.size)
        assertTrue("Cold parse took ${coldElapsedMs}ms (expected < 500ms)", coldElapsedMs < 500.0)

        // Warm measured call — must complete in < 50 ms.
        val warmStartNs = System.nanoTime()
        val warmParsed = AutofillStructureParser.parseWindowSnapshot(window)
        val warmElapsedMs = (System.nanoTime() - warmStartNs) / 1_000_000.0

        assertTrue(warmParsed.isSupported)
        assertEquals(AutofillFormType.USERNAME_AND_PASSWORD, warmParsed.formType)
        assertEquals("ig_visible_username", warmParsed.usernameField?.idKey)
        assertEquals("ig_visible_password", warmParsed.passwordField?.idKey)
        assertTrue(
            "Warm 5,000-node hidden-pruned Instagram parse took ${warmElapsedMs}ms (must be < 50ms)",
            warmElapsedMs < 50.0,
        )
    }

    @Test
    fun `category3 multi-window instagram modal beats feed and stale login while snackbar falls back to login`() {
        val feedWin = AutofillWindowSnapshot(
            activityPackageName = "com.instagram.android",
            rootNode = AutofillNodeSnapshot(
                idKey = "feed_root",
                className = "android.widget.FrameLayout",
                autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                children = listOf(
                    AutofillNodeSnapshot(
                        idKey = "feed_header",
                        className = "android.widget.TextView",
                        text = "Instagram Feed",
                        autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                    ),
                    AutofillNodeSnapshot(
                        idKey = "feed_search",
                        idEntry = "search_edit_text",
                        hint = "Search",
                        className = "android.widget.EditText",
                    ),
                ),
            ),
        )

        val modalWin = AutofillWindowSnapshot(
            activityPackageName = "com.instagram.android",
            rootNode = AutofillNodeSnapshot(
                idKey = "modal_root",
                className = "android.widget.FrameLayout",
                autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                children = listOf(
                    AutofillNodeSnapshot(
                        idKey = "modal_username",
                        autofillHints = listOf("username"),
                        hint = "Username",
                        isFocused = true,
                        className = "android.widget.EditText",
                    ),
                    AutofillNodeSnapshot(
                        idKey = "modal_password",
                        inputType = AutofillNodeSnapshot.TYPE_CLASS_TEXT or
                            AutofillNodeSnapshot.TYPE_TEXT_VARIATION_PASSWORD,
                        hint = "Password",
                        className = "android.widget.EditText",
                    ),
                ),
            ),
        )

        // Case 1: Feed (bottom) + Login modal (topmost) -> selects modal's login fields.
        val modalResult = AutofillStructureParser.parseWindowSnapshots(listOf(feedWin, modalWin))
        assertTrue(modalResult.isSupported)
        assertEquals(AutofillFormType.USERNAME_AND_PASSWORD, modalResult.formType)
        assertEquals("modal_username", modalResult.usernameField?.idKey)
        assertEquals("modal_password", modalResult.passwordField?.idKey)

        // Case 2: Background stale unfocused login (bottom) + Focused login modal (topmost) -> topmost wins.
        val staleBgLoginWin = AutofillWindowSnapshot(
            activityPackageName = "com.instagram.android",
            rootNode = AutofillNodeSnapshot(
                idKey = "stale_root",
                className = "android.widget.FrameLayout",
                autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                children = listOf(
                    AutofillNodeSnapshot(
                        idKey = "stale_username",
                        autofillHints = listOf("username"),
                        isFocused = false,
                        className = "android.widget.EditText",
                    ),
                    AutofillNodeSnapshot(
                        idKey = "stale_password",
                        autofillHints = listOf("password"),
                        isFocused = false,
                        className = "android.widget.EditText",
                    ),
                ),
            ),
        )
        val focusedWins = AutofillStructureParser.parseWindowSnapshots(listOf(staleBgLoginWin, modalWin))
        assertTrue(focusedWins.isSupported)
        assertEquals("modal_username", focusedWins.usernameField?.idKey)
        assertEquals("modal_password", focusedWins.passwordField?.idKey)

        // Case 3: Login form (bottom) + Transient snackbar/toast (topmost, NO_LOGIN_FIELDS) -> falls back to Window 0.
        val snackbarWin = AutofillWindowSnapshot(
            activityPackageName = "com.instagram.android",
            rootNode = AutofillNodeSnapshot(
                idKey = "snackbar_root",
                className = "android.widget.FrameLayout",
                autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                children = listOf(
                    AutofillNodeSnapshot(
                        idKey = "snackbar_msg",
                        className = "android.widget.TextView",
                        text = "Switched account",
                        autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                    ),
                ),
            ),
        )
        val fallbackResult = AutofillStructureParser.parseWindowSnapshots(listOf(staleBgLoginWin, snackbarWin))
        assertTrue(fallbackResult.isSupported)
        assertEquals(AutofillFormType.USERNAME_AND_PASSWORD, fallbackResult.formType)
        assertEquals("stale_username", fallbackResult.usernameField?.idKey)
        assertEquals("stale_password", fallbackResult.passwordField?.idKey)
    }

    @Test
    fun `category3 cooperative isCancelled aborts visible tree traversal cleanly early`() {
        // Note: AutofillStructureParser polls isCancelled() at entry and every 32 inspected nodes.
        // Subcase A: 1,000-node visible tree aborting early after 10 checks (~320 nodes).
        val tree1000 = buildLargeVisibleTree(nonLoginNodeCount = 998)
        val checks1000 = AtomicInteger(0)
        val aborted1000 = AutofillStructureParser.parseWindowSnapshot(
            window = AutofillWindowSnapshot("com.instagram.android", tree1000),
            isCancelled = { checks1000.incrementAndGet() >= 10 },
        )
        assertFalse(aborted1000.isSupported)
        assertEquals("CANCELLED", aborted1000.rejectionReason)
        assertTrue(
            "1,000-node tree must abort early near check 10 (actual=${checks1000.get()})",
            checks1000.get() in 10..12,
        )

        // Subcase B: 2,000-node visible tree flipping isCancelled to true after 40 checks (~1,280 nodes).
        val tree2000 = buildLargeVisibleTree(nonLoginNodeCount = 1_998)
        val checks2000 = AtomicInteger(0)
        val aborted2000 = AutofillStructureParser.parseWindowSnapshot(
            window = AutofillWindowSnapshot("com.instagram.android", tree2000),
            isCancelled = { checks2000.incrementAndGet() >= 40 },
        )
        assertFalse(aborted2000.isSupported)
        assertEquals("CANCELLED", aborted2000.rejectionReason)
        assertTrue(
            "2,000-node tree must abort early near check 40 (actual=${checks2000.get()})",
            checks2000.get() in 40..42,
        )
    }

    // =========================================================================
    // Category 4 — Large 200-Note Vault + Multi-MB Embedded Media Performance
    // (< 10 ms) & Strict Sensitive Exclusion
    // =========================================================================

    @Test
    fun `category4 200-note vault with multi-MB embedded media matches in under 10ms and strictly excludes sensitive notes`() {
        val twoMbJpegB64 = "A".repeat(2_097_152)
        val audioWebmB64 = "B".repeat(262_144)
        val instaTotpUri = "otpauth://totp/Instagram:alice.gram?secret=JBSWY3DPEHPK3PXP&issuer=Instagram"

        val instagramWithPhotoHtml = buildString {
            append("<h3>Instagram</h3>")
            append("<p><img src=\"data:image/jpeg;base64,")
            append(twoMbJpegB64)
            append("\" alt=\"recovery-card\" /></p>")
            append("<div><strong>Website:</strong> https://instagram.com</div>")
            append("<div><strong>Username:</strong> alice.gram</div>")
            append("<div><strong>Password:</strong> InstaStrong!2026</div>")
            append("<div><strong>2FA:</strong> ")
            append(instaTotpUri)
            append("</div>")
        }

        // Verify linear-time stripper removes multi-MB media while preserving login & TOTP verbatim.
        val stripped = AutofillCandidateMatcher.stripEmbeddedMediaDataUris(instagramWithPhotoHtml)
        assertTrue("Stripped content should be < 1 KB, got ${stripped.length}", stripped.length < 1_024)
        assertFalse(stripped.contains("data:image/jpeg", ignoreCase = true))
        assertTrue(stripped.contains("instagram.com"))
        assertTrue(stripped.contains("alice.gram"))
        assertTrue(stripped.contains("InstaStrong!2026"))
        assertTrue(stripped.contains(instaTotpUri))

        val entries = ArrayList<AutofillVaultEntry>(200)
        val excludedIds = HashSet<String>()

        // 10 multi-MB JPEG notes (index 0 = Instagram with 2 MB photo + TOTP; 1..9 = other sites).
        entries.add(
            AutofillVaultEntry(
                entryId = "ig_media_note",
                entryName = "Instagram",
                plaintextContent = instagramWithPhotoHtml,
            ),
        )
        for (i in 1 until 10) {
            val html = "<img src=\"data:image/jpeg;base64,$twoMbJpegB64\" />" +
                "<div>Website: https://media$i.example.com</div>" +
                "<div>Username: media_user_$i</div>" +
                "<div>Password: MediaPass!$i</div>"
            entries.add(
                AutofillVaultEntry(
                    entryId = "media_photo_$i",
                    entryName = "Media Login $i",
                    plaintextContent = html,
                ),
            )
        }

        // 2 notes with embedded data:audio/webm;base64,... blobs.
        for (i in 1..2) {
            val html = "<audio src=\"data:audio/webm;base64,$audioWebmB64\"></audio>" +
                "<div>Website: https://audio$i.example.com</div>" +
                "<div>Username: voice_user_$i</div>" +
                "<div>Password: VoicePass!$i</div>"
            val strippedAudio = AutofillCandidateMatcher.stripEmbeddedMediaDataUris(html)
            assertFalse(strippedAudio.contains("data:audio/webm", ignoreCase = true))
            assertTrue(strippedAudio.contains("audio$i.example.com"))
            entries.add(
                AutofillVaultEntry(
                    entryId = "audio_note_$i",
                    entryName = "Audio Note $i",
                    plaintextContent = html,
                ),
            )
        }

        // 10 Sensitive Notes: 5 flagged isSensitive=true (locked & unlocked) + 5 unflagged envelope-prefixed.
        for (i in 1..5) {
            val id = "sens_flag_$i"
            excludedIds.add(id)
            entries.add(
                AutofillVaultEntry(
                    entryId = id,
                    entryName = "Instagram Sensitive Flag $i",
                    plaintextContent = "<div>Website: https://instagram.com</div>" +
                        "<div>Username: sens_flag_user_$i</div>" +
                        "<div>Password: SensFlagPass!$i</div>",
                    isSensitive = true,
                    isSensitiveUnlocked = (i % 2 == 0),
                ),
            )
        }
        for (i in 1..5) {
            val id = "sens_prefix_$i"
            excludedIds.add(id)
            entries.add(
                AutofillVaultEntry(
                    entryId = id,
                    entryName = "Instagram Sensitive Envelope $i",
                    plaintextContent = "${SensitiveNote.SENSITIVE_PREFIX}QUJDREVGR0hJSktMTU5PUA==\n" +
                        "Website: https://instagram.com\nUsername: sens_env_$i\nPassword: SensEnvPass!$i",
                    isSensitive = false,
                ),
            )
        }

        // 5 trashed notes with matching Instagram credentials (must be excluded).
        for (i in 1..5) {
            val id = "trashed_ig_$i"
            excludedIds.add(id)
            entries.add(
                AutofillVaultEntry(
                    entryId = id,
                    entryName = "Instagram Trashed $i",
                    plaintextContent = "<div>Website: https://instagram.com</div>" +
                        "<div>Username: trashed_user_$i</div>" +
                        "<div>Password: TrashedPass!$i</div>",
                    isTrashed = true,
                ),
            )
        }

        // 5 binary PDF notes (must be excluded).
        for (i in 1..5) {
            val id = "pdf_note_$i"
            excludedIds.add(id)
            entries.add(
                AutofillVaultEntry(
                    entryId = id,
                    entryName = "instagram_backup_$i.pdf",
                    plaintextContent = "data:application/pdf;base64,JVBERi0xLjc=",
                    isBinary = true,
                    fileType = "pdf",
                ),
            )
        }

        // 168 regular non-matching login notes.
        for (i in 1..168) {
            val tag = i.toString().padStart(3, '0')
            entries.add(
                buildLoginEntry(
                    id = "regular_$tag",
                    name = "Account $tag",
                    website = "https://account$tag.example.org",
                    username = "acct_user_$tag",
                    password = "AcctPass_$tag!",
                ),
            )
        }

        assertEquals(200, entries.size)
        assertEquals(20, excludedIds.size)

        val bridge = AutofillSessionBridge()
        bridge.updateUnlockedSession("primary", entries)
        assertEquals(180, bridge.entryCount)

        val instagramReq = buildInstagramRequest()

        // Warm-up calls before timed measurements so JIT compilation & post-build GC settle.
        var lastMatches = emptyList<AutofillMatchCandidate>()
        repeat(5) {
            lastMatches = bridge.matchForRequest(instagramReq)
        }
        assertEquals(1, lastMatches.size)

        // Measure 10 consecutive calls — average & median must complete well under 10 ms even on shared CI VMs.
        val callDurationsMs = DoubleArray(10)
        for (i in 0 until 10) {
            val startNs = System.nanoTime()
            lastMatches = bridge.matchForRequest(instagramReq)
            callDurationsMs[i] = (System.nanoTime() - startNs) / 1_000_000.0
        }
        val sorted = callDurationsMs.sortedArray()
        val avgMs = callDurationsMs.average()
        val medianMs = (sorted[4] + sorted[5]) / 2.0
        val maxMs = sorted.last()
        assertTrue(
            "matchForRequest over 200-note vault was avg=${avgMs}ms median=${medianMs}ms max=${maxMs}ms; must be < 10ms",
            avgMs < 10.0 && medianMs < 10.0,
        )

        // Verify exact Instagram candidate with intact username, password, and TOTP.
        assertEquals(1, lastMatches.size)
        val igCandidate = lastMatches[0]
        assertEquals("ig_media_note", igCandidate.entryId)
        assertEquals("alice.gram", igCandidate.username)
        assertEquals("InstaStrong!2026", igCandidate.password)
        assertEquals(AutofillMatchStrength.CURATED_PACKAGE_DOMAIN, igCandidate.strength)
        assertNotNull(igCandidate.totpSpec)
        assertEquals("JBSWY3DPEHPK3PXP", igCandidate.totpSpec?.secret)
        assertFalse(igCandidate.displaySubtitle.contains("InstaStrong!2026"))
        val liveCode = requireNotNull(AutofillCandidateMatcher.computeLiveTotp(igCandidate, timeMs = 59_000L))
        assertEquals(6, liveCode.length)
        assertTrue(liveCode.all { it.isDigit() })

        // Verify strict exclusion across matchForRequest, extractAllEligibleLogins, snapshotEntries, and findExistingNoteForSave.
        val wideMatches = bridge.matchForRequest(instagramReq, maxResults = 50)
        assertTrue(wideMatches.none { it.entryId in excludedIds })

        val allEligible = bridge.extractAllEligibleLogins(query = "", maxResults = 500)
        assertEquals(180, allEligible.size)
        assertTrue(allEligible.none { it.entryId in excludedIds })

        val instaFiltered = bridge.extractAllEligibleLogins(query = "instagram", maxResults = 50)
        assertEquals(listOf("ig_media_note"), instaFiltered.map { it.entryId })

        assertTrue(bridge.snapshotEntries().none { it.entryId in excludedIds })

        val saveCandidate = requireNotNull(
            AutofillCandidateMatcher.buildSaveCandidate(
                parsed = instagramReq,
                usernameValue = "alice.gram",
                passwordValue = "NewInstaPass!2026",
            ),
        )
        assertEquals("ig_media_note", bridge.findExistingNoteForSave(saveCandidate)?.entryId)
        bridge.removeEntry("ig_media_note")
        assertNull(
            "Sensitive, trashed, and binary Instagram notes must NEVER be returned by findExistingNoteForSave",
            bridge.findExistingNoteForSave(saveCandidate),
        )
    }

    // =========================================================================
    // Category 5 — Tier-1 Target-First Decryption, Shared Deduplicated Hydration
    // Coordinator & Streaming IntegrityChecker.assessHardTamperFast
    // =========================================================================

    @Test
    fun `category5 tier1 target-first decryption decrypts Instagram first ahead of 50 unrelated notes`() =
        runBlocking {
            val entries = ArrayList<DriveFileEntry>(51)
            for (i in 1..50) {
                val tag = i.toString().padStart(2, '0')
                entries.add(
                    DriveFileEntry(
                        id = "note_$tag",
                        name = "Note $tag",
                        cached = true,
                        localKey = "key_note_$tag",
                    ),
                )
            }
            entries.add(
                DriveFileEntry(
                    id = "note_instagram",
                    name = "Instagram",
                    cached = true,
                    localKey = "key_instagram",
                ),
            )

            val instagramReq = buildInstagramRequest()

            val split = AutofillCandidateMatcher.prioritizeEntriesForTarget(entries, instagramReq)
            assertEquals(listOf("note_instagram"), split.tier1.map { it.id })
            assertEquals(50, split.tier2.size)
            assertTrue(split.tier2.none { it.id == "note_instagram" })

            val bridge = AutofillSessionBridge()
            val decryptionOrder = Collections.synchronizedList(ArrayList<String>())
            val unrelatedCompleted = AtomicInteger(0)
            val coordinatorScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val filePw = "Tier1TestPassword!2026".toCharArray()

            try {
                val handle = bridge.startOrJoinHydration(
                    scope = coordinatorScope,
                    accountKey = "acct_tier1",
                    entries = entries,
                    trashedIds = emptySet(),
                    targetRequest = instagramReq,
                    sessionTimeoutSeconds = 300,
                    filePassword = filePw,
                    readCipher = { localKey, _ -> localKey },
                    decryptCipher = { cipher, _ ->
                        decryptionOrder.add(cipher)
                        if (cipher == "key_instagram") {
                            "<div>Website: https://instagram.com</div>" +
                                "<div>Username: tier1_insta</div>" +
                                "<div>Password: Tier1Secret!99</div>"
                        } else {
                            Thread.sleep(5L)
                            unrelatedCompleted.incrementAndGet()
                            "<div>Website: https://$cipher.example.com</div>" +
                                "<div>Username: user_$cipher</div>" +
                                "<div>Password: Pass_$cipher!</div>"
                        }
                    },
                    maxParallelism = 2,
                )
                filePw.fill('\u0000')

                assertFalse(handle.joinedExisting)

                // Wait for Tier-1 readiness — Instagram must already be decrypted & matchable!
                withTimeout(10_000L) {
                    handle.tier1Ready.await()
                }
                assertEquals("key_instagram", decryptionOrder.firstOrNull())
                assertTrue(
                    "Instagram Tier-1 must complete before all 50 unrelated notes finish (unrelatedDone=${unrelatedCompleted.get()})",
                    unrelatedCompleted.get() < 50,
                )
                assertTrue(bridge.isUnlocked)
                val immediateMatches = bridge.matchForRequest(instagramReq)
                assertEquals(1, immediateMatches.size)
                assertEquals("note_instagram", immediateMatches[0].entryId)
                assertEquals("tier1_insta", immediateMatches[0].username)
                assertEquals("Tier1Secret!99", immediateMatches[0].password)

                // Wait for all 51 notes to finish cleanly.
                withTimeout(15_000L) {
                    handle.allCompleted.await()
                }
                withTimeout(5_000L) {
                    bridge.hydrationProgress.first { !it.active }
                }

                assertEquals(51, bridge.entryCount)
                assertFalse(bridge.hydrationProgress.value.active)
                assertTrue(bridge.hydrationProgress.value.tier1Done)
                assertEquals(51, bridge.hydrationProgress.value.decryptedCount)
            } finally {
                coordinatorScope.cancel()
            }
        }

    @Test
    fun `category5 shared deduplicated hydration joins in-flight run with zero duplicate decryptions and cancels cleanly on clearSession`() =
        runBlocking {
            val bridge = AutofillSessionBridge()
            val instagramReq = buildInstagramRequest()
            val entries30 = (1..29).map { i ->
                val tag = i.toString().padStart(2, '0')
                DriveFileEntry(
                    id = "shared_$tag",
                    name = "Shared Note $tag",
                    cached = true,
                    localKey = "key_shared_$tag",
                )
            } + DriveFileEntry(
                id = "shared_instagram",
                name = "Instagram",
                cached = true,
                localKey = "key_shared_instagram",
            )

            val decryptCounts = ConcurrentHashMap<String, AtomicInteger>()
            val firstDecryptEntered = CountDownLatch(1)
            val allowDecryptsToProceed = CountDownLatch(1)
            val coordinatorScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

            try {
                // Hydration #1 (VaultViewModel side, targetRequest = null)
                val pw1 = "SharedHydrationPw!1".toCharArray()
                val handle1 = bridge.startOrJoinHydration(
                    scope = coordinatorScope,
                    accountKey = "acct_shared",
                    entries = entries30,
                    trashedIds = emptySet(),
                    targetRequest = null,
                    sessionTimeoutSeconds = 300,
                    filePassword = pw1,
                    readCipher = { localKey, _ -> localKey },
                    decryptCipher = { cipher, _ ->
                        decryptCounts.computeIfAbsent(cipher) { AtomicInteger(0) }.incrementAndGet()
                        firstDecryptEntered.countDown()
                        allowDecryptsToProceed.await(10, TimeUnit.SECONDS)
                        if (cipher == "key_shared_instagram") {
                            "<div>Website: https://instagram.com</div>" +
                                "<div>Username: shared_insta</div>" +
                                "<div>Password: SharedPass!2026</div>"
                        } else {
                            "<div>Website: https://$cipher.example.com</div>" +
                                "<div>Username: u_$cipher</div>" +
                                "<div>Password: p_$cipher</div>"
                        }
                    },
                    maxParallelism = 2,
                )
                pw1.fill('\u0000')
                assertFalse(handle1.joinedExisting)
                assertTrue(bridge.isUnlocked)
                assertTrue(
                    "Hydration #1 must enter decryptCipher before #2 joins",
                    firstDecryptEntered.await(5, TimeUnit.SECONDS),
                )

                // Hydration #2 (AutofillAuthActivity side, same accountKey, targetRequest = instagramReq)
                val pw2 = "SharedHydrationPw!1".toCharArray()
                val handle2 = bridge.startOrJoinHydration(
                    scope = coordinatorScope,
                    accountKey = "acct_shared",
                    entries = entries30,
                    trashedIds = emptySet(),
                    targetRequest = instagramReq,
                    sessionTimeoutSeconds = 300,
                    filePassword = pw2,
                    readCipher = { localKey, _ -> localKey },
                    decryptCipher = { _, _ ->
                        fail("Joined hydration #2 must NEVER invoke its own decryptCipher")
                        ""
                    },
                    maxParallelism = 2,
                )
                pw2.fill('\u0000')

                assertTrue("Hydration #2 must join existing in-flight run", handle2.joinedExisting)
                assertTrue(
                    "Bridge must already be unlocked immediately without waiting for all 30 notes",
                    bridge.isUnlocked,
                )

                // Release the gate and await full completion.
                allowDecryptsToProceed.countDown()
                withTimeout(10_000L) {
                    handle1.allCompleted.await()
                    handle2.allCompleted.await()
                }
                withTimeout(5_000L) {
                    bridge.hydrationProgress.first { !it.active }
                }

                assertEquals(30, decryptCounts.size)
                for ((key, counter) in decryptCounts) {
                    assertEquals(
                        "Note $key must be decrypted EXACTLY once (no duplicate decryption storm)",
                        1,
                        counter.get(),
                    )
                }
                assertEquals(30, bridge.entryCount)
                assertEquals("shared_instagram", bridge.matchForRequest(instagramReq).firstOrNull()?.entryId)

                // Part B: clearSession() mid-hydration cancels remaining decryptions, clears state,
                // and deterministically zeroes the coordinator's internal password copy.
                bridge.clearSession(clearPendingSave = true)

                val entries40 = (1..40).map { i ->
                    val tag = i.toString().padStart(2, '0')
                    DriveFileEntry(
                        id = "cancel_$tag",
                        name = "Cancel Note $tag",
                        cached = true,
                        localKey = "key_cancel_$tag",
                    )
                }
                val cancelDecryptCount = AtomicInteger(0)
                val cancelEntered = CountDownLatch(1)
                val releaseCancelWorker = CountDownLatch(1)
                val workerExited = CountDownLatch(1)
                val capturedInternalPw = AtomicReference<CharArray?>(null)
                val pwCancel = "WipeMeOnClearSession!2026".toCharArray()

                val cancelHandle = bridge.startOrJoinHydration(
                    scope = coordinatorScope,
                    accountKey = "acct_cancel",
                    entries = entries40,
                    trashedIds = emptySet(),
                    targetRequest = null,
                    sessionTimeoutSeconds = 300,
                    filePassword = pwCancel,
                    readCipher = { localKey, _ -> localKey },
                    decryptCipher = { cipher, pw ->
                        cancelDecryptCount.incrementAndGet()
                        capturedInternalPw.compareAndSet(null, pw)
                        cancelEntered.countDown()
                        try {
                            releaseCancelWorker.await(5, TimeUnit.SECONDS)
                        } finally {
                            workerExited.countDown()
                        }
                        "<div>Website: https://$cipher.example.com</div><div>Username: u</div><div>Password: p</div>"
                    },
                    maxParallelism = 1,
                )
                pwCancel.fill('\u0000')

                assertTrue(cancelEntered.await(5, TimeUnit.SECONDS))
                bridge.clearSession(clearPendingSave = false)
                releaseCancelWorker.countDown()
                assertTrue(workerExited.await(5, TimeUnit.SECONDS))

                assertFalse(bridge.isUnlocked)
                assertEquals(0, bridge.entryCount)
                assertTrue(bridge.snapshotEntries().isEmpty())
                assertTrue(cancelHandle.allCompleted.isCancelled)

                // Wait deterministically for the finally/invokeOnCompletion password wipe to complete.
                val internalCopy = requireNotNull(capturedInternalPw.get()) {
                    "Coordinator must pass internal password copy to decryptCipher"
                }
                val deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
                while (!internalCopy.all { it == '\u0000' } && System.nanoTime() < deadlineNs) {
                    Thread.sleep(5L)
                }
                assertTrue(
                    "Internal password copy must be deterministically zeroed after clearSession()",
                    internalCopy.all { it == '\u0000' },
                )
                assertTrue(
                    "Remaining decryptions must be cancelled immediately (decrypted=${cancelDecryptCount.get()} of 40)",
                    cancelDecryptCount.get() < 40,
                )
            } finally {
                allowDecryptsToProceed.countDown()
                coordinatorScope.cancel()
            }
        }

    @Test
    fun `category5 streaming proc maps and proc status scanners early-exit without reading remaining stream`() {
        // 1. Frida on line 3 (0-indexed line 2) of a 10,000-line /proc/self/maps stream.
        CountingLineReader(totalLines = 10_000) { idx ->
            when (idx) {
                2 -> "7a100000-7a120000 r-xp 00000000 fd:01 1234 /data/local/tmp/frida-agent-64.so"
                else -> "7f8b000000-7f8b010000 r-xp 00000000 00:00 0 /system/lib64/libc.so"
            }
        }.use { reader ->
            val scan = IntegrityChecker.scanProcMapsForHardTamper(reader, earlyExitOnFirstMatch = true)
            assertTrue(scan.fridaDetected)
            assertFalse(scan.xposedDetected)
            assertTrue("Expected early exit <= 5 lines, read ${reader.linesRead}", reader.linesRead <= 5)
            assertEquals(3, reader.linesRead)
        }

        // 2. Xposed / LSPosed / Substrate indicators trigger early-exit on line 4 of 10,000-line stream.
        for (indicatorPath in listOf(
            "/data/adb/lspd/liblsposed.so",
            "/system/framework/XposedBridge.jar",
            "/vendor/lib64/libsubstrate.so",
        )) {
            CountingLineReader(totalLines = 10_000) { idx ->
                when (idx) {
                    3 -> "7a200000-7a210000 r-xp 00000000 fd:01 5678 $indicatorPath"
                    else -> "7f8b000000-7f8b010000 r-xp 00000000 00:00 0 /system/lib64/libm.so"
                }
            }.use { reader ->
                val scan = IntegrityChecker.scanProcMapsForHardTamper(reader, earlyExitOnFirstMatch = true)
                assertFalse(scan.fridaDetected)
                assertTrue("Expected xposedDetected for $indicatorPath", scan.xposedDetected)
                assertTrue("Expected early exit <= 5 lines, read ${reader.linesRead}", reader.linesRead <= 5)
                assertEquals(4, reader.linesRead)
            }
        }

        // 3. Clean maps returns (false, false).
        CountingLineReader(totalLines = 50) { _ ->
            "7f8b000000-7f8b010000 r-xp 00000000 00:00 0 /system/lib64/libc.so"
        }.use { reader ->
            val scan = IntegrityChecker.scanProcMapsForHardTamper(reader, earlyExitOnFirstMatch = true)
            assertFalse(scan.fridaDetected)
            assertFalse(scan.xposedDetected)
            assertEquals(50, reader.linesRead)
        }

        // 4. /proc/self/status TracerPid: 4242 returns true and stops immediately at that line.
        CountingLineReader(totalLines = 500) { idx ->
            when (idx) {
                0 -> "Name:\tcom.ddastoor.enotesmgr"
                1 -> "State:\tS (sleeping)"
                2 -> "Pid:\t1234"
                3 -> "TracerPid:\t4242"
                else -> "VmSize:\t102400 kB"
            }
        }.use { reader ->
            assertTrue(IntegrityChecker.scanProcStatusTracerPidActive(reader))
            assertEquals(4, reader.linesRead)
        }

        // 5. /proc/self/status TracerPid: 0 returns false and stops immediately at that line.
        CountingLineReader(totalLines = 500) { idx ->
            when (idx) {
                0 -> "Name:\tcom.ddastoor.enotesmgr"
                1 -> "State:\tS (sleeping)"
                2 -> "Pid:\t1234"
                3 -> "TracerPid:\t0"
                else -> "VmSize:\t102400 kB"
            }
        }.use { reader ->
            assertFalse(IntegrityChecker.scanProcStatusTracerPidActive(reader))
            assertEquals(4, reader.linesRead)
        }
    }

    @Test
    fun `category5 assessHardTamperFast enforces 5-second TTL cache and hard-blocks all active tampering signals`() {
        assertEquals(5_000L, IntegrityChecker.FAST_HARD_TAMPER_CACHE_TTL_MS)
        IntegrityChecker.clearFastCacheForTesting()

        var probeCount = 0
        fun invokeCleanAt(nowMs: Long) = IntegrityChecker.assessHardTamperFastInternal(
            nowMs = nowMs,
            debuggerProbe = {
                probeCount++
                false
            },
            tracerPidProbe = { false },
            procMapsProbe = { ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false) },
            fridaPathExistsProbe = { false },
            xposedClassProbe = { false },
        )

        // Call at t = 1,000 ms -> cache miss, runs probe.
        val first = invokeCleanAt(1_000L)
        assertTrue(first.isClean)
        assertEquals(ThreatAction.ALLOW, first.action)
        assertTrue(first.hardBlockFindings.isEmpty())
        assertEquals(1, probeCount)

        // Call at t = 3,500 ms (within 5,000 ms TTL) -> cache hit, probeCount stays 1!
        val second = invokeCleanAt(3_500L)
        assertTrue(second.isClean)
        assertEquals(1, probeCount)

        // Call at t = 6,000 ms (>= 5,000 ms later) -> cache expired, re-probes!
        val third = invokeCleanAt(6_000L)
        assertTrue(third.isClean)
        assertEquals(2, probeCount)

        // Hard-tamper detection cases: debugger, TracerPid, Frida in maps, Xposed class.
        IntegrityChecker.clearFastCacheForTesting()
        val debuggerBlocked = IntegrityChecker.assessHardTamperFastInternal(
            nowMs = 10_000L,
            debuggerProbe = { true },
            tracerPidProbe = { false },
            procMapsProbe = { ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false) },
            fridaPathExistsProbe = { false },
            xposedClassProbe = { false },
        )
        assertEquals(ThreatAction.HARD_BLOCK, debuggerBlocked.action)
        assertTrue(debuggerBlocked.hardBlockFindings.any { it.code == IntegrityChecker.CODE_DEBUGGER_ATTACHED })

        IntegrityChecker.clearFastCacheForTesting()
        val tracerBlocked = IntegrityChecker.assessHardTamperFastInternal(
            nowMs = 10_000L,
            debuggerProbe = { false },
            tracerPidProbe = { true },
            procMapsProbe = { ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false) },
            fridaPathExistsProbe = { false },
            xposedClassProbe = { false },
        )
        assertEquals(ThreatAction.HARD_BLOCK, tracerBlocked.action)
        assertTrue(tracerBlocked.hardBlockFindings.any { it.code == IntegrityChecker.CODE_TRACER_PID_ACTIVE })

        IntegrityChecker.clearFastCacheForTesting()
        val fridaBlocked = IntegrityChecker.assessHardTamperFastInternal(
            nowMs = 10_000L,
            debuggerProbe = { false },
            tracerPidProbe = { false },
            procMapsProbe = { ProcMapsHardTamperScan(fridaDetected = true, xposedDetected = false) },
            fridaPathExistsProbe = { false },
            xposedClassProbe = { false },
        )
        assertEquals(ThreatAction.HARD_BLOCK, fridaBlocked.action)
        assertTrue(fridaBlocked.hardBlockFindings.any { it.code == IntegrityChecker.CODE_FRIDA_DETECTED })

        IntegrityChecker.clearFastCacheForTesting()
        val xposedBlocked = IntegrityChecker.assessHardTamperFastInternal(
            nowMs = 10_000L,
            debuggerProbe = { false },
            tracerPidProbe = { false },
            procMapsProbe = { ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false) },
            fridaPathExistsProbe = { false },
            xposedClassProbe = { true },
        )
        assertEquals(ThreatAction.HARD_BLOCK, xposedBlocked.action)
        assertTrue(xposedBlocked.hardBlockFindings.any { it.code == IntegrityChecker.CODE_XPOSED_DETECTED })
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private class CountingLineReader(
        private val totalLines: Int,
        private val lineProvider: (Int) -> String,
    ) : BufferedReader(StringReader("")) {
        var linesRead: Int = 0
            private set

        override fun readLine(): String? {
            if (linesRead >= totalLines) return null
            val current = linesRead
            linesRead++
            return lineProvider(current)
        }
    }

    private fun locateAndroidAppFile(relativeUnderApp: String): File {
        val startDir = File(System.getProperty("user.dir") ?: ".").canonicalFile
        val candidates = ArrayList<File>()
        var dir: File? = startDir
        repeat(5) {
            val current = dir ?: return@repeat
            candidates.add(File(current, relativeUnderApp))
            candidates.add(File(current, "app/$relativeUnderApp"))
            candidates.add(File(current, "android/app/$relativeUnderApp"))
            dir = current.parentFile
        }
        return candidates.firstOrNull { it.isFile }
            ?: error("Could not locate $relativeUnderApp from user.dir=$startDir")
    }

    private fun buildInstagramRequest(): ParsedAutofillRequest =
        AutofillStructureParser.parseWindowSnapshot(
            AutofillWindowSnapshot(
                activityPackageName = "com.instagram.android",
                rootNode = AutofillNodeSnapshot(
                    idKey = "ig_req_root",
                    className = "android.widget.LinearLayout",
                    autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                    children = listOf(
                        AutofillNodeSnapshot(
                            idKey = "ig_req_user",
                            autofillHints = listOf("username"),
                            className = "android.widget.EditText",
                            isFocused = true,
                        ),
                        AutofillNodeSnapshot(
                            idKey = "ig_req_pass",
                            autofillHints = listOf("password"),
                            inputType = AutofillNodeSnapshot.TYPE_CLASS_TEXT or
                                AutofillNodeSnapshot.TYPE_TEXT_VARIATION_PASSWORD,
                            className = "android.widget.EditText",
                        ),
                    ),
                ),
            ),
        )

    private fun buildLoginEntry(
        id: String,
        name: String,
        website: String,
        username: String,
        password: String,
        isSensitive: Boolean = false,
    ): AutofillVaultEntry = AutofillVaultEntry(
        entryId = id,
        entryName = name,
        plaintextContent = "<div>Website: $website</div><div>Username: $username</div><div>Password: $password</div>",
        isSensitive = isSensitive,
    )

    private fun buildLargeVisibleTree(nonLoginNodeCount: Int): AutofillNodeSnapshot {
        val children = ArrayList<AutofillNodeSnapshot>(nonLoginNodeCount + 2)
        for (i in 0 until nonLoginNodeCount) {
            children.add(
                AutofillNodeSnapshot(
                    idKey = "vis_node_$i",
                    className = "android.widget.TextView",
                    autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
                ),
            )
        }
        children.add(
            AutofillNodeSnapshot(
                idKey = "tail_user",
                autofillHints = listOf("username"),
                className = "android.widget.EditText",
            ),
        )
        children.add(
            AutofillNodeSnapshot(
                idKey = "tail_pass",
                autofillHints = listOf("password"),
                className = "android.widget.EditText",
            ),
        )
        return AutofillNodeSnapshot(
            idKey = "vis_root",
            className = "android.widget.LinearLayout",
            autofillType = AutofillNodeSnapshot.AUTOFILL_TYPE_NONE,
            children = children,
        )
    }

    private fun countTreeNodes(node: AutofillNodeSnapshot): Int {
        var total = 1
        for (child in node.children) {
            total += countTreeNodes(child)
        }
        return total
    }
}
