package com.ddastoor.enotesmgr

import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.viewModelScope
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import com.ddastoor.enotesmgr.autofill.AutofillSessionBridge
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.ocr.OcrEngine
import com.ddastoor.enotesmgr.core.ocr.OcrResult
import com.ddastoor.enotesmgr.core.ocr.formatAppendedOcrBlock
import com.ddastoor.enotesmgr.core.passkeys.PasskeyPolicy
import com.ddastoor.enotesmgr.core.passkeys.PasskeyRecord
import com.ddastoor.enotesmgr.core.passkeys.PasskeyRepository
import com.ddastoor.enotesmgr.core.passkeys.PasskeySessionBridge
import com.ddastoor.enotesmgr.core.passkeys.PasskeysStoreJson
import com.ddastoor.enotesmgr.core.passkeys.WebAuthnCryptoEngine
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.DeviceMetaEntity
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultDatabase
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.local.RoomVaultMetadataStore
import com.ddastoor.enotesmgr.data.model.PASSKEYS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/**
 * Comprehensive Phase 6 Wave D verification suite for:
 * - #5 On-Device Offline OCR (`OnDeviceOcrEngine`, `formatAppendedOcrBlock`, `VaultViewModel` flows)
 * - #15 Android 14+ Passkeys (`WebAuthnCryptoEngine` ES256 + CBOR, `PasskeyModels`,
 *   `PasskeyRepository` Drive + encrypted Room `passkeys_cache`, `MIGRATION_3_4`, zero-secret SQLite,
 *   and `forgetDevice` wipe)
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class WaveDOcrAndPasskeysTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val sharedCrypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }

        private val jsonParser = Json { ignoreUnknownKeys = true }

        private const val TINY_PNG_DATA_URL =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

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
    }

    // =========================================================================
    // 1. WebAuthnCryptoEngine ES256 Create + Sign Round-Trip & Signature Check
    // =========================================================================

    @Test
    fun webAuthnCryptoEngine_createAndSignRoundTrip_independentlyVerifiesDerEcdsaSignature() {
        val userId = WebAuthnCryptoEngine.base64UrlEncode("user-alice-001".toByteArray(StandardCharsets.UTF_8))
        val createChallenge = WebAuthnCryptoEngine.base64UrlEncode("create-challenge-bytes-123".toByteArray())
        val origin = "https://example.com"

        val created = WebAuthnCryptoEngine.createPasskey(
            rpId = "example.com",
            rpName = "Example",
            userIdBase64Url = userId,
            userName = "alice@example.com",
            userDisplayName = "Alice",
            challengeBase64Url = createChallenge,
            origin = origin,
            nowIso = "2027-01-02T12:00:00Z",
        )

        val regObj = jsonParser.parseToJsonElement(created.registrationResponseJson).jsonObject
        assertEquals(created.record.credentialId, regObj["id"]!!.jsonPrimitive.content)
        assertEquals(created.record.credentialId, regObj["rawId"]!!.jsonPrimitive.content)
        assertEquals("public-key", regObj["type"]!!.jsonPrimitive.content)
        assertEquals("platform", regObj["authenticatorAttachment"]!!.jsonPrimitive.content)

        val regResp = regObj["response"]!!.jsonObject
        assertEquals(-7, regResp["publicKeyAlgorithm"]!!.jsonPrimitive.int)
        assertEquals(
            listOf("internal", "hybrid"),
            regResp["transports"]!!.jsonArray.map { it.jsonPrimitive.content },
        )

        val regClientData = String(
            WebAuthnCryptoEngine.base64UrlDecode(regResp["clientDataJSON"]!!.jsonPrimitive.content),
            StandardCharsets.UTF_8,
        )
        val regClientObj = jsonParser.parseToJsonElement(regClientData).jsonObject
        assertEquals("webauthn.create", regClientObj["type"]!!.jsonPrimitive.content)
        assertEquals(createChallenge, regClientObj["challenge"]!!.jsonPrimitive.content)
        assertEquals(origin, regClientObj["origin"]!!.jsonPrimitive.content)

        // Sign an assertion and independently verify the ASN.1 DER ECDSA signature using X509 SPKI!
        val signChallenge = WebAuthnCryptoEngine.base64UrlEncode("sign-challenge-bytes-456".toByteArray())
        val signed = WebAuthnCryptoEngine.signAssertion(
            record = created.record,
            challengeBase64Url = signChallenge,
            origin = origin,
            requestedRpId = "example.com",
            nowIso = "2027-01-02T12:05:00Z",
        )

        val authObj = jsonParser.parseToJsonElement(signed.authenticationResponseJson).jsonObject
        assertEquals(created.record.credentialId, authObj["id"]!!.jsonPrimitive.content)
        assertEquals("public-key", authObj["type"]!!.jsonPrimitive.content)

        val authResp = authObj["response"]!!.jsonObject
        val clientDataBytes = WebAuthnCryptoEngine.base64UrlDecode(authResp["clientDataJSON"]!!.jsonPrimitive.content)
        val authDataBytes = WebAuthnCryptoEngine.base64UrlDecode(authResp["authenticatorData"]!!.jsonPrimitive.content)
        val signatureDer = WebAuthnCryptoEngine.base64UrlDecode(authResp["signature"]!!.jsonPrimitive.content)
        assertEquals(userId, authResp["userHandle"]!!.jsonPrimitive.content)

        val spkiBytes = Base64.getDecoder().decode(created.record.publicKeySpki)
        val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes))
        val clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientDataBytes)

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pubKey)
        verifier.update(authDataBytes)
        verifier.update(clientDataHash)
        assertTrue("Expected real DER ECDSA signature to verify against SPKI public key", verifier.verify(signatureDer))

        // Verify tampered payload fails cryptographic verification
        val tamperedAuthData = authDataBytes.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
        val tamperVerifier = Signature.getInstance("SHA256withECDSA")
        tamperVerifier.initVerify(pubKey)
        tamperVerifier.update(tamperedAuthData)
        tamperVerifier.update(clientDataHash)
        assertFalse("Tampered authenticatorData must fail ECDSA verification", tamperVerifier.verify(signatureDer))
    }

    // =========================================================================
    // 2. CBOR AttestationObject, AuthenticatorData & COSE EC2 P-256 Verification
    // =========================================================================

    @Test
    fun webAuthnCryptoEngine_attestationObjectCborDecodesFmtNoneAuthDataAndCoseP256Key() {
        val created = WebAuthnCryptoEngine.createPasskey(
            rpId = "vault.example.org",
            rpName = "Vault Org",
            userIdBase64Url = WebAuthnCryptoEngine.base64UrlEncode("u-42".toByteArray()),
            userName = "bob@vault.example.org",
            userDisplayName = "Bob",
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("chal-cbor".toByteArray()),
            origin = "https://vault.example.org",
            nowIso = "2027-01-02T12:00:00Z",
        )

        val regResp = jsonParser.parseToJsonElement(created.registrationResponseJson)
            .jsonObject["response"]!!.jsonObject
        val attObjBytes = WebAuthnCryptoEngine.base64UrlDecode(regResp["attestationObject"]!!.jsonPrimitive.content)

        val decodedAttObj = decodeCbor(attObjBytes)
        assertTrue(decodedAttObj is CborVal.MapVal)
        val attMap = (decodedAttObj as CborVal.MapVal).entries

        assertEquals(CborVal.TextVal("none"), attMap[CborVal.TextVal("fmt")])
        assertEquals(CborVal.MapVal(emptyMap()), attMap[CborVal.TextVal("attStmt")])
        val authData = (attMap[CborVal.TextVal("authData")] as CborVal.BytesVal).bytes

        // Verify rpIdHash (32 bytes)
        val expectedRpHash = MessageDigest.getInstance("SHA-256")
            .digest("vault.example.org".toByteArray(StandardCharsets.UTF_8))
        assertArrayEquals(expectedRpHash, authData.copyOfRange(0, 32))

        // Verify flags 0x5D (UP|UV|BE|BS|AT)
        assertEquals(0x5D.toByte(), authData[32])

        // Verify signCount == 0 (4 bytes big-endian)
        assertEquals(0, ByteBuffer.wrap(authData, 33, 4).int)

        // Verify 16-byte zero AAGUID
        assertArrayEquals(ByteArray(16), authData.copyOfRange(37, 53))

        // Verify 2-byte big-endian credentialId length == 32 & exact credentialId bytes
        val credIdLen = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
        assertEquals(32, credIdLen)
        val expectedCredId = WebAuthnCryptoEngine.base64UrlDecode(created.record.credentialId)
        assertArrayEquals(expectedCredId, authData.copyOfRange(55, 55 + credIdLen))

        // Decode trailing COSE EC2 P-256 key CBOR map {1: 2, 3: -7, -1: 1, -2: x32, -3: y32}
        val coseKeyBytes = authData.copyOfRange(55 + credIdLen, authData.size)
        val coseVal = decodeCbor(coseKeyBytes) as CborVal.MapVal
        assertEquals(CborVal.IntVal(2L), coseVal.entries[CborVal.IntVal(1L)])
        assertEquals(CborVal.IntVal(-7L), coseVal.entries[CborVal.IntVal(3L)])
        assertEquals(CborVal.IntVal(1L), coseVal.entries[CborVal.IntVal(-1L)])
        val xBytes = (coseVal.entries[CborVal.IntVal(-2L)] as CborVal.BytesVal).bytes
        val yBytes = (coseVal.entries[CborVal.IntVal(-3L)] as CborVal.BytesVal).bytes
        assertEquals(32, xBytes.size)
        assertEquals(32, yBytes.size)

        // Cross-check COSE x & y coordinates against the SPKI ECPublicKey point!
        val spkiPub = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(created.record.publicKeySpki))) as ECPublicKey
        assertArrayEquals(WebAuthnCryptoEngine.bigIntToFixedUnsignedBytes(spkiPub.w.affineX, 32), xBytes)
        assertArrayEquals(WebAuthnCryptoEngine.bigIntToFixedUnsignedBytes(spkiPub.w.affineY, 32), yBytes)
    }

    // =========================================================================
    // 3. Monotonic signCount, clientDataHashOverride & RP ID Mismatch Rejection
    // =========================================================================

    @Test
    fun webAuthnCryptoEngine_signAssertionIncrementsSignCountHandlesHashOverrideAndRejectsRpMismatch() {
        val created = WebAuthnCryptoEngine.createPasskey(
            rpId = "example.com",
            rpName = "Example",
            userIdBase64Url = WebAuthnCryptoEngine.base64UrlEncode("u-1".toByteArray()),
            userName = "alice@example.com",
            userDisplayName = "Alice",
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("c-0".toByteArray()),
            origin = "https://example.com",
            nowIso = "2027-01-02T12:00:00Z",
        )
        assertEquals(0L, created.record.signCount)

        // Assertion #1: 0 -> 1 (case-insensitive + trailing dot allowed)
        val sign1 = WebAuthnCryptoEngine.signAssertion(
            record = created.record,
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("c-1".toByteArray()),
            origin = "https://example.com",
            requestedRpId = "EXAMPLE.COM.",
            nowIso = "2027-01-02T12:01:00Z",
        )
        assertEquals(1L, sign1.updatedRecord.signCount)
        assertEquals("2027-01-02T12:01:00Z", sign1.updatedRecord.lastUsedAt)
        val authData1 = WebAuthnCryptoEngine.base64UrlDecode(
            jsonParser.parseToJsonElement(sign1.authenticationResponseJson)
                .jsonObject["response"]!!.jsonObject["authenticatorData"]!!.jsonPrimitive.content,
        )
        assertEquals(0x1D.toByte(), authData1[32])
        assertEquals(1, ByteBuffer.wrap(authData1, 33, 4).int)

        // Assertion #2: 1 -> 2 with explicit 32-byte clientDataHashOverride (Chrome/browser path)
        val customHash = MessageDigest.getInstance("SHA-256")
            .digest("browser-computed-client-data-json".toByteArray(StandardCharsets.UTF_8))
        val sign2 = WebAuthnCryptoEngine.signAssertion(
            record = sign1.updatedRecord,
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("c-2".toByteArray()),
            origin = "https://example.com",
            requestedRpId = "example.com",
            clientDataHashOverride = customHash,
            nowIso = "2027-01-02T12:02:00Z",
        )
        assertEquals(2L, sign2.updatedRecord.signCount)
        val resp2 = jsonParser.parseToJsonElement(sign2.authenticationResponseJson)
            .jsonObject["response"]!!.jsonObject
        val authData2 = WebAuthnCryptoEngine.base64UrlDecode(resp2["authenticatorData"]!!.jsonPrimitive.content)
        val sig2 = WebAuthnCryptoEngine.base64UrlDecode(resp2["signature"]!!.jsonPrimitive.content)
        assertEquals(2, ByteBuffer.wrap(authData2, 33, 4).int)

        val pubKey = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(created.record.publicKeySpki)))
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pubKey)
        verifier.update(authData2)
        verifier.update(customHash)
        assertTrue("Signature with clientDataHashOverride must verify against override hash", verifier.verify(sig2))

        // RP ID mismatch MUST be rejected (anti-spoofing)
        assertFalse(WebAuthnCryptoEngine.matchesRpId("example.com", "evil-example.com"))
        assertFalse(WebAuthnCryptoEngine.matchesRpId("example.com", "sub.example.com"))
        assertFalse(WebAuthnCryptoEngine.matchesRpId("example.com", "example.com.attacker.net"))
        assertTrue(WebAuthnCryptoEngine.matchesRpId("example.com", "EXAMPLE.COM."))

        var rejectedMismatch = false
        try {
            WebAuthnCryptoEngine.signAssertion(
                record = sign2.updatedRecord,
                challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("c-evil".toByteArray()),
                origin = "https://evil-example.com",
                requestedRpId = "evil-example.com",
            )
        } catch (_: IllegalArgumentException) {
            rejectedMismatch = true
        }
        assertTrue("signAssertion must reject mismatched rpId evil-example.com", rejectedMismatch)
    }

    // =========================================================================
    // 4. PasskeyModels Canonical Schema & Zero-Secret Filtering
    // =========================================================================

    @Test
    fun passkeyModels_canonicalSchemaMatchesWebContractAndNeverLeaksPrivateKey() {
        val created = WebAuthnCryptoEngine.createPasskey(
            rpId = "example.com",
            rpName = "Example",
            userIdBase64Url = "dXNlci0x",
            userName = "alice@example.com",
            userDisplayName = "Alice",
            challengeBase64Url = "Y2hhbGxlbmdl",
            origin = "https://example.com",
            nowIso = "2027-01-02T12:00:00Z",
        )
        val store = PasskeysStoreJson(version = 1, passkeys = listOf(created.record))
        val serialized = PasskeysStoreJson.toJson(store)
        val rootObj = jsonParser.parseToJsonElement(serialized).jsonObject

        assertEquals(setOf("version", "passkeys"), rootObj.keys)
        assertEquals(1, rootObj["version"]!!.jsonPrimitive.int)

        val itemObj = rootObj["passkeys"]!!.jsonArray.first().jsonObject
        val expectedKeys = setOf(
            "credentialId",
            "rpId",
            "rpName",
            "userId",
            "userName",
            "userDisplayName",
            "privateKeyPkcs8",
            "publicKeySpki",
            "algorithm",
            "signCount",
            "createdAt",
            "lastUsedAt",
            "transports",
        )
        assertEquals(expectedKeys, itemObj.keys)

        // Round-trip deserialization (including unknown future fields ignored safely)
        val withExtraField = serialized.replace("\"version\":1", "\"version\":1,\"futureField\":\"ok\"")
        val parsed = PasskeysStoreJson.fromJson(withExtraField)
        assertEquals(store, parsed)

        // ZERO-SECRET INVARIANT: toSafeSummary(), toString(), and filterPasskeys() never expose/match privateKeyPkcs8!
        val secretSnippet = created.record.privateKeyPkcs8.substring(12, 28)
        assertFalse("PasskeyRecord.toString() must redact privateKeyPkcs8", created.record.toString().contains(secretSnippet))
        val summary = created.record.toSafeSummary()
        assertFalse("SafePasskeySummary must never contain privateKeyPkcs8", summary.toString().contains(secretSnippet))
        assertTrue(PasskeyPolicy.filterPasskeys(listOf(summary), "alice").size == 1)
        assertTrue(PasskeyPolicy.filterPasskeys(listOf(summary), "example.com").size == 1)
        assertTrue(
            "filterPasskeys must NEVER match privateKeyPkcs8",
            PasskeyPolicy.filterPasskeys(listOf(summary), secretSnippet).isEmpty(),
        )
        assertTrue(
            "filterPasskeyRecords must NEVER match privateKeyPkcs8",
            PasskeyPolicy.filterPasskeyRecords(listOf(created.record), secretSnippet).isEmpty(),
        )
    }

    // =========================================================================
    // 5. PasskeyRepository Drive + Real SQLite Room MIGRATION_3_4 + forgetDevice
    // =========================================================================

    @Test
    fun passkeyRepository_driveAndRealRoomMigration3To4_zeroPlaintextSqliteAndForgetDeviceWipesCache() {
        val app = ApplicationProvider.getApplicationContext<Application>()

        // Part A: Verify lossless Room MIGRATION_3_4 on a real SQLite v3 database
        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(app)
                .name(null)
                .callback(
                    object : SupportSQLiteOpenHelper.Callback(3) {
                        override fun onCreate(db: SupportSQLiteDatabase) {
                            db.execSQL(
                                "CREATE TABLE `expiry_notification_schedule` (`dueDateEpochDay` INTEGER NOT NULL, `itemCount` INTEGER NOT NULL, PRIMARY KEY(`dueDateEpochDay`))",
                            )
                            db.execSQL("INSERT INTO `expiry_notification_schedule` VALUES (20900, 2)")
                        }

                        override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
                    },
                )
                .build(),
        )
        helper.writableDatabase.use { db ->
            LocalVaultDatabase.MIGRATION_3_4.migrate(db)
            val cols = mutableListOf<String>()
            db.query("PRAGMA table_info(`passkeys_cache`)").use { c ->
                val nameIdx = c.getColumnIndex("name")
                while (c.moveToNext()) cols.add(c.getString(nameIdx))
            }
            assertEquals(listOf("accountKey", "wrappedPasskeysCipher", "updatedAt"), cols)
            // Existing v3 table untouched!
            db.query("SELECT `dueDateEpochDay`, `itemCount` FROM `expiry_notification_schedule`").use { c ->
                assertTrue(c.moveToFirst())
                assertEquals(20900L, c.getLong(0))
                assertEquals(2, c.getInt(1))
            }
        }
        helper.close()

        // Part B: Real on-disk Room v4 database + MockWebServer Drive + zero plaintext bytes inspection
        val dbFile = File(tempFolder.newFolder("room_passkeys_db"), "passkeys_v4_test.db")
        val blobDir = tempFolder.newFolder("room_passkeys_blobs")
        val roomDb = Room.databaseBuilder(app, LocalVaultDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                LocalVaultDatabase.MIGRATION_1_2,
                LocalVaultDatabase.MIGRATION_2_3,
                LocalVaultDatabase.MIGRATION_3_4,
            )
            .allowMainThreadQueries()
            .build()
        val driveServer = FakeDriveServer()
        driveServer.start()

        try {
            val driveApi = DriveApiClient(
                baseUrl = driveServer.apiBaseUrl,
                uploadBaseUrl = driveServer.uploadBaseUrl,
            )
            driveApi.accessToken = "tok-passkeys"
            val localVault = LocalVaultRepository(
                store = RoomVaultMetadataStore(roomDb),
                blobDir = blobDir,
                blobProtector = FakeBlobProtector(),
                crypto = sharedCrypto,
            )
            val repo = PasskeyRepository(
                driveApi = driveApi,
                localVault = localVault,
                crypto = sharedCrypto,
            )
            val filePassword = "VaultFilePassword#2027".toCharArray()

            runBlocking {
                val folders = driveApi.ensureFolders(recheckDelayMs = 0L)

                // 1. loadPasskeys when Config/passkeys.json does not exist returns empty AND never creates file!
                val initial = repo.loadPasskeys(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    driveToken = "tok-passkeys",
                    configFolderId = folders.config,
                )
                assertTrue(initial.passkeys.isEmpty())
                assertTrue(
                    "Config/passkeys.json MUST NOT be created on read!",
                    driveApi.findChild(folders.config, PASSKEYS_FILE_NAME) == null,
                )

                // 2. Create & store passkey online -> persists to Drive Config/passkeys.json AND encrypted Room cache!
                val created = repo.createAndStorePasskey(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    rpId = "bank-secret-rp.example.com",
                    rpName = "Secret Bank",
                    userIdBase64Url = WebAuthnCryptoEngine.base64UrlEncode("uid-bank-9".toByteArray()),
                    userName = "alice@bank-secret.example.com",
                    userDisplayName = "Alice Secret",
                    challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("chal-bank".toByteArray()),
                    origin = "https://bank-secret-rp.example.com",
                    driveToken = "tok-passkeys",
                    configFolderId = folders.config,
                )

                val driveEntry = driveApi.findChild(folders.config, PASSKEYS_FILE_NAME)
                assertNotNull("Expected Config/passkeys.json on Drive after creating passkey", driveEntry)
                assertEquals("passkeys", driveEntry!!.appProperties["FileType"])
                assertEquals("app", driveEntry.appProperties["CreationMethod"])

                val remoteCipher = driveApi.downloadText(driveEntry.id)
                val remotePlain = sharedCrypto.decryptData(remoteCipher, filePassword)
                assertTrue(remotePlain.contains("bank-secret-rp.example.com"))

                // 3. Inspect RAW SQLite bytes on disk (including WAL) -> ZERO plaintext secrets or rpId!
                roomDb.openHelper.writableDatabase.query("PRAGMA wal_checkpoint(FULL)").close()
                val rawDbBytes = buildString {
                    listOf(dbFile, File("${dbFile.absolutePath}-wal"), File("${dbFile.absolutePath}-shm"))
                        .filter { it.isFile }
                        .forEach { append(String(it.readBytes(), StandardCharsets.ISO_8859_1)) }
                }
                assertTrue("Expected non-empty SQLite database file", rawDbBytes.isNotEmpty())
                assertFalse("SQLite MUST NOT contain plaintext privateKeyPkcs8!", rawDbBytes.contains(created.record.privateKeyPkcs8))
                assertFalse("SQLite MUST NOT contain plaintext rpId!", rawDbBytes.contains("bank-secret-rp.example.com"))
                assertFalse("SQLite MUST NOT contain plaintext userName!", rawDbBytes.contains("alice@bank-secret.example.com"))
                assertFalse("SQLite MUST NOT contain plaintext credentialId!", rawDbBytes.contains(created.record.credentialId))

                // 4. Offline fallback loads directly from double-wrapped Room passkeys_cache!
                val offlineLoaded = repo.loadPasskeys(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    driveToken = null,
                    configFolderId = null,
                )
                assertEquals(1, offlineLoaded.passkeys.size)
                assertEquals(created.record.credentialId, offlineLoaded.passkeys.first().credentialId)

                // 5. signAndRecordUsage updates signCount in Drive + Room cache
                val signed = repo.signAndRecordUsage(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    requestedRpId = "bank-secret-rp.example.com",
                    credentialId = created.record.credentialId,
                    challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("chal-sign".toByteArray()),
                    origin = "https://bank-secret-rp.example.com",
                    driveToken = "tok-passkeys",
                    configFolderId = folders.config,
                )
                assertEquals(1L, signed.updatedRecord.signCount)

                val reloadedAfterSign = repo.loadPasskeys(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    driveToken = null,
                    configFolderId = null,
                )
                assertEquals(1L, reloadedAfterSign.passkeys.first().signCount)

                // 6. forgetDevice MUST wipe passkeys_cache completely!
                roomDb.deviceMetaDao().upsert(
                    DeviceMetaEntity(
                        id = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                        accountEmail = "alice@example.com",
                        username = "alice",
                        fullName = "Alice",
                        lastSyncAt = 1_000L,
                        ttlDays = 30,
                        maxFileMb = 25,
                        deviceEpoch = 0,
                        failedMasterAttempts = 0,
                        failedTotpAttempts = 0,
                        totpEnabledHint = false,
                        wrappedConfigCipher = "fakewrap:v1:e30=",
                        wrappedSettingsCipher = null,
                        biometricWrappedFilePassword = null,
                        biometricIv = null,
                        updatedAt = 1_000L,
                    ),
                )
                localVault.forgetDevice(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
                assertTrue(
                    "passkeys_cache MUST be wiped on forgetDevice",
                    roomDb.passkeysCacheDao().getPasskeysCache(LocalVaultRepository.PRIMARY_ACCOUNT_KEY) == null,
                )
                val afterWipe = repo.loadPasskeys(
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    filePassword = filePassword,
                    driveToken = null,
                    configFolderId = null,
                )
                assertTrue(afterWipe.passkeys.isEmpty())
            }
        } finally {
            roomDb.close()
            driveServer.shutdown()
        }
    }

    // =========================================================================
    // 6. On-Device OCR Fake Integration + VaultViewModel OCR & Passkeys Flows
    // =========================================================================

    @Test
    fun ocrFormattingAndVaultViewModel_ocrAndPasskeysManagerEndToEnd() = runVmTest { _, harness, awaitUntil ->
        // Pure formatAppendedOcrBlock checks
        assertEquals("", formatAppendedOcrBlock("   \n\t  "))
        assertEquals(
            "--- Extracted Text (OCR) ---\nInvoice #4921\nTotal: \$42.50",
            formatAppendedOcrBlock("  Invoice #4921\r\nTotal: \$42.50  "),
        )

        val vm = harness.vm
        val masterPwd = "WaveDMaster#2027"
        var nextOcrResult: OcrResult = OcrResult.Unavailable("Offline model not yet downloaded.")
        vm.ocrEngine = object : OcrEngine {
            override suspend fun recognizeText(imageBytes: ByteArray): OcrResult = nextOcrResult
        }

        // Boot & setup vault
        vm.initialize()
        awaitUntil { vm.uiState.value.screen == VaultScreen.LOGIN && !vm.uiState.value.isInitializing }
        vm.onGoogleTokenAcquired("tok-waved")
        awaitUntil { vm.uiState.value.screen == VaultScreen.SETUP && vm.uiState.value.busyMessage == null }
        vm.completeSetup(masterPassword = masterPwd, confirmPassword = masterPwd, trustDevice = true)
        awaitUntil { vm.uiState.value.recoveryCodesFlow != null }
        vm.confirmRecoveryCodesSaved()
        awaitUntil { vm.uiState.value.screen == VaultScreen.MAIN && vm.uiState.value.busyMessage == null }

        // Setup must NEVER create Config/passkeys.json!
        val configFolderId = getField<com.ddastoor.enotesmgr.data.model.VaultFolders?>(vm, "vaultFolders")!!.config
        assertTrue(
            "Setup must NEVER create Config/passkeys.json",
            harness.driveApi.findChild(configFolderId, PASSKEYS_FILE_NAME) == null,
        )

        // 1. OCR Unavailable graceful fallback
        vm.runOcrOnImageDataUrl(TINY_PNG_DATA_URL, sourceTitle = "receipt.png", appendDirectlyToCurrentNote = false)
        awaitUntil { vm.uiState.value.ocrDialogState.isOpen && !vm.uiState.value.ocrDialogState.isRunning }
        assertTrue(vm.uiState.value.ocrDialogState.isError)
        assertTrue(vm.uiState.value.ocrDialogState.statusMessage!!.contains("Offline model"))
        vm.closeOcrDialog()

        // 2. OCR Empty graceful fallback
        nextOcrResult = OcrResult.Empty
        vm.runOcrOnImageDataUrl(TINY_PNG_DATA_URL, sourceTitle = "blank.png", appendDirectlyToCurrentNote = false)
        awaitUntil { vm.uiState.value.ocrDialogState.isOpen && !vm.uiState.value.ocrDialogState.isRunning }
        assertFalse(vm.uiState.value.ocrDialogState.isError)
        assertTrue(vm.uiState.value.ocrDialogState.statusMessage!!.contains("No readable text"))
        vm.closeOcrDialog()

        // 3. OCR Success on uploaded image -> Create Note from Text!
        nextOcrResult = OcrResult.Success(text = "Passport No: X982341\nExpires: 2032-08-15", blockCount = 2)
        val tinyPngBytes = WebAuthnCryptoEngine.base64UrlDecode(
            TINY_PNG_DATA_URL.substringAfter("base64,").replace('+', '-').replace('/', '_').trimEnd('='),
        )
        vm.uploadFile(fileName = "passport-scan.png", bytes = tinyPngBytes, sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "passport-scan.png" && vm.uiState.value.busyMessage == null }

        vm.runOcrOnOpenUploadedImage()
        awaitUntil {
            vm.uiState.value.ocrDialogState.isOpen &&
                !vm.uiState.value.ocrDialogState.isRunning &&
                vm.uiState.value.ocrDialogState.extractedText.contains("X982341")
        }
        assertEquals(2, vm.uiState.value.ocrDialogState.blockCount)

        vm.createNoteFromOcrText(vm.uiState.value.ocrDialogState.extractedText)
        awaitUntil {
            vm.uiState.value.busyMessage == null &&
                !vm.uiState.value.ocrDialogState.isOpen &&
                vm.uiState.value.openNote?.name == "passport-scan (OCR)"
        }
        val createdNotePlain = HtmlCodec.extractPlainText(
            HtmlCodec.serializeBlocksToHtml(vm.uiState.value.openNote!!.blocks),
        )
        assertTrue(createdNotePlain.contains("Passport No: X982341"))

        // 4. OCR Extract & Append directly below embedded image inside an open rich-text note!
        vm.createNewNote(name = "Receipt Binder", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "Receipt Binder" && vm.uiState.value.busyMessage == null }
        vm.updateBlocks(
            listOf(
                NoteBlock.ParagraphBlock(id = "intro", segments = listOf(StyledSegment("Store receipt:"))),
                NoteBlock.ImageEmbedBlock(id = "img1", dataUrl = TINY_PNG_DATA_URL, alt = "Receipt"),
                NoteBlock.ParagraphBlock(id = "footer", segments = listOf(StyledSegment("End of note"))),
            ),
        )
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }
        if (vm.uiState.value.openNote?.editMode == true) {
            vm.toggleEditMode()
        }

        nextOcrResult = OcrResult.Success(text = "Coffee Beans \$14.99", blockCount = 1)
        vm.runOcrOnImageDataUrl(
            dataUrl = TINY_PNG_DATA_URL,
            sourceTitle = "Receipt Binder",
            appendDirectlyToCurrentNote = true,
        )
        awaitUntil {
            vm.uiState.value.busyMessage == null &&
                vm.uiState.value.openNote?.blocks?.any { b ->
                    b is NoteBlock.ParagraphBlock && b.segments.any { it.text.contains("Coffee Beans") }
                } == true
        }
        val finalBlocks = vm.uiState.value.openNote!!.blocks
        val imgIdx = finalBlocks.indexOfFirst { it is NoteBlock.ImageEmbedBlock }
        val ocrHeaderIdx = finalBlocks.indexOfFirst { b ->
            b is NoteBlock.ParagraphBlock && b.segments.any { it.text.contains("Extracted Text (OCR)") }
        }
        val footerIdx = finalBlocks.indexOfFirst { b ->
            b is NoteBlock.ParagraphBlock && b.segments.any { it.text == "End of note" }
        }
        assertTrue("OCR text should be inserted directly below embedded photo (before footer)", imgIdx in 0 until ocrHeaderIdx && ocrHeaderIdx < footerIdx)

        // 5. Passkeys Manager in VaultViewModel: loads SafePasskeySummary & deletes cleanly!
        val fp = getField<CharArray?>(vm, "filePasswordChars")!!.copyOf()
        val createdPk = harness.container.passkeyRepository.createAndStorePasskey(
            accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
            filePassword = fp,
            rpId = "github.com",
            rpName = "GitHub",
            userIdBase64Url = WebAuthnCryptoEngine.base64UrlEncode("gh-user".toByteArray()),
            userName = "dev@github.example",
            userDisplayName = "Dev User",
            challengeBase64Url = WebAuthnCryptoEngine.base64UrlEncode("gh-chal".toByteArray()),
            origin = "https://github.com",
            driveToken = "tok-waved",
            configFolderId = configFolderId,
        )
        fp.fill('\u0000')

        vm.openPasskeysManager()
        awaitUntil {
            vm.uiState.value.passkeysState.isOpen &&
                !vm.uiState.value.passkeysState.isLoading &&
                vm.uiState.value.passkeysState.items.size == 1
        }
        val summary = vm.uiState.value.passkeysState.items.first()
        assertEquals("github.com", summary.rpId)
        assertEquals("dev@github.example", summary.userName)
        assertTrue(harness.container.passkeySessionBridge.matchingSummaries("github.com").size == 1)

        vm.deletePasskeyFromManager(createdPk.record.credentialId)
        awaitUntil {
            !vm.uiState.value.passkeysState.isLoading &&
                vm.uiState.value.passkeysState.items.isEmpty()
        }
        assertTrue(harness.container.passkeySessionBridge.allSummaries().isEmpty())
        vm.closePasskeysManager()
    }

    // =========================================================================
    // Compact RFC 8949 CBOR Decoder (for independent attestationObject tests)
    // =========================================================================

    private sealed interface CborVal {
        data class IntVal(val value: Long) : CborVal
        data class BytesVal(val bytes: ByteArray) : CborVal {
            override fun equals(other: Any?): Boolean = other is BytesVal && bytes.contentEquals(other.bytes)
            override fun hashCode(): Int = bytes.contentHashCode()
        }

        data class TextVal(val text: String) : CborVal
        data class ArrayVal(val items: List<CborVal>) : CborVal
        data class MapVal(val entries: Map<CborVal, CborVal>) : CborVal
    }

    private fun decodeCbor(bytes: ByteArray): CborVal {
        var pos = 0

        fun readLen(additional: Int): Long = when {
            additional < 24 -> additional.toLong()
            additional == 24 -> (bytes[pos++].toInt() and 0xFF).toLong()
            additional == 25 -> {
                val v = ((bytes[pos].toInt() and 0xFF) shl 8) or (bytes[pos + 1].toInt() and 0xFF)
                pos += 2
                v.toLong()
            }
            additional == 26 -> {
                val v = ByteBuffer.wrap(bytes, pos, 4).int.toLong() and 0xFFFF_FFFFL
                pos += 4
                v
            }
            additional == 27 -> {
                val v = ByteBuffer.wrap(bytes, pos, 8).long
                pos += 8
                v
            }
            else -> error("Unsupported CBOR additional info: $additional")
        }

        fun readValue(): CborVal {
            val head = bytes[pos++].toInt() and 0xFF
            val major = head ushr 5
            val add = head and 0x1F
            return when (major) {
                0 -> CborVal.IntVal(readLen(add))
                1 -> CborVal.IntVal(-1L - readLen(add))
                2 -> {
                    val len = readLen(add).toInt()
                    val slice = bytes.copyOfRange(pos, pos + len)
                    pos += len
                    CborVal.BytesVal(slice)
                }
                3 -> {
                    val len = readLen(add).toInt()
                    val text = String(bytes, pos, len, StandardCharsets.UTF_8)
                    pos += len
                    CborVal.TextVal(text)
                }
                4 -> {
                    val count = readLen(add).toInt()
                    CborVal.ArrayVal(List(count) { readValue() })
                }
                5 -> {
                    val count = readLen(add).toInt()
                    val map = LinkedHashMap<CborVal, CborVal>(count)
                    repeat(count) {
                        val k = readValue()
                        val v = readValue()
                        map[k] = v
                    }
                    CborVal.MapVal(map)
                }
                else -> error("Unsupported CBOR major type: $major")
            }
        }

        val result = readValue()
        assertEquals("CBOR payload should be fully consumed", bytes.size, pos)
        return result
    }

    // =========================================================================
    // Test Harness (TempDirContext + FakeDriveServer + WaveDHarness)
    // =========================================================================

    private class TempDirContext(
        private val fakeCacheDir: File,
        private val fakeNoBackupDir: File,
        private val fakeFilesDir: File,
    ) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
        override fun getCacheDir(): File = fakeCacheDir
        override fun getNoBackupFilesDir(): File = fakeNoBackupDir
        override fun getFilesDir(): File = fakeFilesDir
    }

    private class FakeBlobProtector : BlobProtector {
        override fun wrap(plaintext: String): String {
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "fakewrap:v1:$encoded"
        }

        override fun unwrap(wrapped: String): String {
            require(wrapped.startsWith("fakewrap:v1:")) { "Invalid wrapped blob" }
            val b64 = wrapped.removePrefix("fakewrap:v1:")
            return String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() = Unit

        override fun hardwareBackingDescription(): String = "Test Keystore"
    }

    private class FakeDriveServer {
        data class Node(
            val id: String,
            var name: String,
            var mimeType: String,
            var parentId: String,
            var content: String = "",
            var appProperties: MutableMap<String, String> = linkedMapOf(),
            var modifiedTime: String = "2027-01-02T12:00:00Z",
        )

        private val server = MockWebServer()
        private val idSeq = AtomicInteger(1)
        private val nodes = LinkedHashMap<String, Node>()

        val apiBaseUrl: String get() = server.url("/drive/v3").toString()
        val uploadBaseUrl: String get() = server.url("/upload/drive/v3").toString()

        fun start() {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = synchronized(nodes) {
                    handle(request)
                }
            }
            server.start()
        }

        fun shutdown() = server.shutdown()

        private fun handle(request: RecordedRequest): MockResponse {
            val url = request.requestUrl ?: return MockResponse().setResponseCode(400)
            val path = url.encodedPath
            val method = request.method ?: "GET"

            if (method == "GET" && path == "/drive/v3/about") {
                val body = buildJsonObject {
                    putJsonObject("user") {
                        put("emailAddress", "waved@example.com")
                        put("displayName", "Wave D Tester")
                    }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), body))
            }

            if (method == "GET" && path == "/drive/v3/files") {
                val q = url.queryParameter("q").orEmpty()
                val parentId = extractQueryParent(q)
                val nameFilter = extractQueryName(q)
                val folderOnly = q.contains("application/vnd.google-apps.folder")
                val matches = nodes.values.filter { n ->
                    (parentId == null || n.parentId == parentId) &&
                        (nameFilter == null || n.name == nameFilter) &&
                        (!folderOnly || n.mimeType == DriveApiClient.FOLDER_MIME)
                }
                val body = buildJsonObject {
                    putJsonArray("files") {
                        matches.forEach { n ->
                            add(
                                buildJsonObject {
                                    put("id", n.id)
                                    put("name", n.name)
                                    put("mimeType", n.mimeType)
                                    put("modifiedTime", n.modifiedTime)
                                    put("size", n.content.toByteArray(StandardCharsets.UTF_8).size.toString())
                                    put("md5Checksum", md5Hex(n.content))
                                    if (n.appProperties.isNotEmpty()) {
                                        putJsonObject("appProperties") {
                                            n.appProperties.forEach { (k, v) -> put(k, v) }
                                        }
                                    }
                                },
                            )
                        }
                    }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), body))
            }

            if (method == "POST" && path == "/drive/v3/files") {
                val bodyObj = VaultJson.parseToJsonElement(request.body.readUtf8()).jsonObject
                val name = (bodyObj["name"] as? JsonPrimitive)?.content.orEmpty()
                val mime = (bodyObj["mimeType"] as? JsonPrimitive)?.content ?: DriveApiClient.FOLDER_MIME
                val parent = (bodyObj["parents"] as? JsonArray)?.firstOrNull()
                    ?.let { (it as? JsonPrimitive)?.content } ?: "appDataFolder"
                val id = "drv-${idSeq.getAndIncrement()}"
                nodes[id] = Node(id = id, name = name, mimeType = mime, parentId = parent)
                return jsonResponse("""{"id":"$id","name":"$name"}""")
            }

            if (method == "POST" && path == "/upload/drive/v3/files") {
                val (metaObj, content) = parseMultipart(request)
                val name = (metaObj["name"] as? JsonPrimitive)?.content.orEmpty()
                val mime = (metaObj["mimeType"] as? JsonPrimitive)?.content ?: "text/plain"
                val parent = (metaObj["parents"] as? JsonArray)?.firstOrNull()
                    ?.let { (it as? JsonPrimitive)?.content } ?: "appDataFolder"
                val props = linkedMapOf<String, String>()
                (metaObj["appProperties"] as? JsonObject)?.forEach { (k, v) ->
                    (v as? JsonPrimitive)?.content?.let { props[k] = it }
                }
                val id = "drv-${idSeq.getAndIncrement()}"
                nodes[id] = Node(id = id, name = name, mimeType = mime, parentId = parent, content = content, appProperties = props)
                return jsonResponse("""{"id":"$id","name":"$name"}""")
            }

            val uploadPrefix = "/upload/drive/v3/files/"
            if (method == "PATCH" && path.startsWith(uploadPrefix)) {
                val fileId = path.removePrefix(uploadPrefix)
                val node = nodes[fileId] ?: return MockResponse().setResponseCode(404)
                val uploadType = url.queryParameter("uploadType")
                if (uploadType == "media") {
                    node.content = request.body.readUtf8()
                } else {
                    val (metaObj, content) = parseMultipart(request)
                    node.content = content
                    (metaObj["appProperties"] as? JsonObject)?.forEach { (k, v) ->
                        (v as? JsonPrimitive)?.content?.let { node.appProperties[k] = it }
                    }
                }
                return jsonResponse("""{"id":"${node.id}","name":"${node.name}"}""")
            }

            val filePrefix = "/drive/v3/files/"
            if (path.startsWith(filePrefix)) {
                val fileId = path.removePrefix(filePrefix)
                val node = nodes[fileId] ?: return MockResponse().setResponseCode(404)
                return when {
                    method == "GET" && url.queryParameter("alt") == "media" -> MockResponse().setResponseCode(200).setBody(node.content)
                    method == "DELETE" -> {
                        nodes.remove(fileId)
                        MockResponse().setResponseCode(204)
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }

            return MockResponse().setResponseCode(404)
        }

        private fun parseMultipart(request: RecordedRequest): Pair<JsonObject, String> {
            val ct = request.getHeader("Content-Type").orEmpty()
            val boundary = ct.substringAfter("boundary=").trim()
            val raw = request.body.readUtf8()
            val parts = raw.split("--$boundary").filter { it.isNotBlank() && !it.startsWith("--") }
            val metaPart = parts.getOrNull(0).orEmpty().substringAfter("\r\n\r\n").trimEnd('\r', '\n')
            val contentPart = parts.getOrNull(1).orEmpty().substringAfter("\r\n\r\n").removeSuffix("\r\n")
            val metaObj = if (metaPart.isBlank()) buildJsonObject { } else VaultJson.parseToJsonElement(metaPart).jsonObject
            return metaObj to contentPart
        }

        private fun extractQueryParent(q: String): String? =
            Regex("""'((?:[^'\\]|\\.)*)' in parents""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun extractQueryName(q: String): String? =
            Regex("""name='((?:[^'\\]|\\.)*)'""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun md5Hex(content: String): String {
            val digest = MessageDigest.getInstance("MD5").digest(content.toByteArray(StandardCharsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun jsonResponse(body: String): MockResponse =
            MockResponse().setResponseCode(200).addHeader("Content-Type", "application/json; charset=utf-8").setBody(body)
    }

    private inner class WaveDHarness(
        val driveServer: FakeDriveServer,
        val cacheDir: File,
        val noBackupDir: File,
        val blobDir: File,
    ) : AutoCloseable {
        val context: Context = TempDirContext(cacheDir, noBackupDir, blobDir.parentFile ?: blobDir)
        val store = InMemoryVaultMetadataStore()
        val blobProtector = FakeBlobProtector()
        var sessionClockMs: Long = 1_000L
        val sessionScheduler = TestCoroutineScheduler()
        val sessionScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(sessionScheduler))
        val driveApi = DriveApiClient(baseUrl = driveServer.apiBaseUrl, uploadBaseUrl = driveServer.uploadBaseUrl)
        val localVault = LocalVaultRepository(store = store, blobDir = blobDir, blobProtector = blobProtector, crypto = sharedCrypto)
        val networkOnlineFlow = MutableStateFlow(true)
        val unexpectedErrors = CopyOnWriteArrayList<Throwable>()

        val screenProtectionMonitor: ScreenProtectionMonitor
        val sessionSecurity: SessionSecurityController
        val container: AppContainer
        val vm: VaultViewModel

        init {
            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboardCountdown = MutableStateFlow<ClipboardCountdown?>(null)
            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            setField(clipboard, "appContext", context)
            setField(clipboard, "scope", sessionScope)
            setField(clipboard, "clockMs", { sessionClockMs })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipboardCountdown)
            setField(clipboard, "countdown", clipboardCountdown.asStateFlow())
            clipboard.testClipboardWriter = { true }
            clipboard.testClipboardClearer = {}

            screenProtectionMonitor = ScreenProtectionMonitor(appContext = null, clockMs = { sessionClockMs })
            container = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = { getField<(() -> Unit)?>(container, "onLockVaultCallback")?.invoke() },
                onRelockSensitiveNote = { getField<(() -> Unit)?>(container, "onRelockSensitiveNoteCallback")?.invoke() },
                clockMs = { sessionClockMs },
            )
            sessionSecurity.registerTempScreenshotRevoker { screenProtectionMonitor.revokeTemporaryScreenshots() }

            setField(container, "appContext", context)
            setField(container, "appScope", sessionScope)
            setField(container, "cryptoEngine", sharedCrypto)
            setField(container, "keystoreManager", AndroidKeystoreManager())
            setField(container, "driveApiClient", driveApi)
            setField(container, "googleDriveAuthManager", GoogleDriveAuthManager())
            setField(container, "localVaultRepository", localVault)
            setField(container, "clipboardManager", clipboard)
            setField(container, "networkMonitor", networkMonitor)
            setField(container, "integrityChecker", IntegrityChecker)
            setField(container, "screenProtectionMonitor", screenProtectionMonitor)
            setField(container, "autofillSessionBridge", AutofillSessionBridge())
            setField(container, "_passkeySessionBridge", PasskeySessionBridge())
            setField(
                container,
                "_passkeyRepository",
                PasskeyRepository(driveApi = driveApi, localVault = localVault, crypto = sharedCrypto),
            )
            setField(container, "sessionSecurity", sessionSecurity)

            vm = VaultViewModel(container)
            val handler = CoroutineExceptionHandler { _, throwable ->
                val isExpectedAndroidStub = throwable is RuntimeException &&
                    throwable.message?.contains("not mocked", ignoreCase = true) == true
                if (!isExpectedAndroidStub) unexpectedErrors.add(throwable)
            }
            val vmScope = vm.viewModelScope
            setField(vmScope, "coroutineContext", vmScope.coroutineContext + handler)
        }

        fun assertNoErrors() {
            if (unexpectedErrors.isNotEmpty()) {
                throw AssertionError("Unexpected coroutine error(s): $unexpectedErrors", unexpectedErrors.first())
            }
        }

        override fun close() {
            runCatching {
                val clearMethod = androidx.lifecycle.ViewModel::class.java
                    .getDeclaredMethod("clear\$lifecycle_viewmodel_release")
                clearMethod.isAccessible = true
                clearMethod.invoke(vm)
            }
            sessionScope.cancel()
        }
    }

    private fun runVmTest(
        block: suspend (TestScope, WaveDHarness, suspend (predicate: () -> Boolean) -> Unit) -> Unit,
    ) = runTest(timeout = 90.seconds) {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        val server = FakeDriveServer()
        server.start()
        val harness = WaveDHarness(
            driveServer = server,
            cacheDir = tempFolder.newFolder("waved_cache_${System.nanoTime()}"),
            noBackupDir = tempFolder.newFolder("waved_nobackup_${System.nanoTime()}"),
            blobDir = tempFolder.newFolder("waved_blobs_${System.nanoTime()}"),
        )
        try {
            val awaitUntil: suspend (() -> Boolean) -> Unit = { predicate ->
                val deadline = System.nanoTime() + 25_000_000_000L
                while (!predicate() && System.nanoTime() < deadline) {
                    testScheduler.advanceTimeBy(50L)
                    testScheduler.runCurrent()
                    harness.sessionScheduler.advanceTimeBy(50L)
                    harness.sessionScheduler.runCurrent()
                    if (predicate()) break
                    Thread.sleep(10L)
                }
                testScheduler.runCurrent()
                harness.sessionScheduler.runCurrent()
                assertTrue(
                    "Timed out waiting for VaultViewModel state predicate; screen=${harness.vm.uiState.value.screen}, busy=${harness.vm.uiState.value.busyMessage}, error=${harness.vm.uiState.value.inlineError}, alert=${harness.vm.uiState.value.alertDialog}, openNote=${harness.vm.uiState.value.openNote?.name}, entries=${harness.vm.uiState.value.entries.map { it.name }}, toast=${harness.vm.uiState.value.toastMessage}, unexpected=${harness.unexpectedErrors}",
                    predicate(),
                )
            }
            block(this, harness, awaitUntil)
            harness.assertNoErrors()
        } finally {
            harness.close()
            server.shutdown()
            Dispatchers.resetMain()
        }
    }
}
