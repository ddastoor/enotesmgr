package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.EditDraftEntity
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LOCKOUT_SCHEMA_V1
import com.ddastoor.enotesmgr.data.model.LockoutFileJson
import com.ddastoor.enotesmgr.data.model.LockoutStateRecord
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.OVERRIDE_SCHEMA_V1
import com.ddastoor.enotesmgr.data.model.OfflineOutboxOp
import com.ddastoor.enotesmgr.data.model.OverrideFileJson
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TRASH_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.TrashedNoteMeta
import com.ddastoor.enotesmgr.data.model.TrustedDeviceEntry
import com.ddastoor.enotesmgr.data.model.VaultFolders
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.security.BlobProtector
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class CrossPlatformInteropTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val crypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }
    }

    private class FakeBlobProtector : BlobProtector {
        var destroyCalls: Int = 0
            private set
        var isDestroyed: Boolean = false
            private set

        override fun wrap(plaintext: String): String {
            isDestroyed = false
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(Charsets.UTF_8))
            return "$PREFIX$encoded"
        }

        override fun unwrap(wrapped: String): String {
            check(!isDestroyed) { "Keystore key was destroyed" }
            require(wrapped.startsWith(PREFIX)) { "Blob was not wrapped with BlobProtector" }
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix(PREFIX))
            return String(decoded, Charsets.UTF_8)
        }

        override fun destroyAllKeys() {
            destroyCalls++
            isDestroyed = true
        }

        override fun hardwareBackingDescription(): String = "Test Fake Keystore"

        companion object {
            const val PREFIX = "fakewrap:v1:"
        }
    }

    @Test
    fun freshDefaultSettingsOmitsAllDefaultAndEmptyKeysForZeroByteParity() {
        val fresh = SettingsJson()
        val canonical = fresh.toCanonicalJsonString()
        assertEquals("""{"session_timeout_seconds":300,"app_theme":"Light"}""", canonical)

        val encodedBySerializer = VaultJson.encodeToString(SettingsJson.serializer(), fresh)
        assertEquals(canonical, encodedBySerializer)

        val decoded = SettingsJson.fromJson(canonical)
        assertEquals(300, decoded.session_timeout_seconds)
        assertEquals("Light", decoded.app_theme)
        assertEquals("all", decoded.offlineCacheScope)
        assertTrue(decoded.offlineSelectedIds.isEmpty())
        assertFalse(decoded.offlineEditOutbox)
        assertEquals("alpha", decoded.noteSortOrder)
        assertFalse(decoded.stripGalleryExif)
        assertEquals(30, decoded.trashDays)
        assertTrue(decoded.trashedNotes.isEmpty())
        assertTrue(decoded.noteExpiries.isEmpty())
        assertFalse(decoded.shoulderSurfingDefault)
        assertEquals(5, decoded.maxFailedAttempts)
        assertFalse(decoded.requireOverrideOnNewDevice)
        assertNull(decoded.scratchpadNoteId)
        assertTrue(decoded.customTemplates.isEmpty())
        assertFalse(decoded.extensionBridgeDisabled)
        assertTrue(decoded.trustedDevices.isEmpty())
        assertTrue(decoded.adminDeviceIds.isEmpty())
        assertTrue(decoded.extraFields.isEmpty())

        // VaultFolders remains backward compatible with optional trashFolderId
        val legacyFolders = VaultFolders(manager = "m1", entries = "e1", config = "c1", recovery = "r1")
        assertNull(legacyFolders.trashFolderId)
        val withTrash = legacyFolders.copy(trashFolderId = "t1")
        assertEquals("t1", withTrash.trashFolderId)
    }

    @Test
    fun settingsJsonLosslessRoundTripAcrossAll28KeysPlusUnknownFutureKeys() {
        val webAuthoredJson = "\uFEFF" + """
            {
              "session_timeout_seconds": 900,
              "app_theme": "Dark",
              "offline_cache_ttl_days": 14,
              "offline_max_file_mb": 10,
              "device_epoch": 3,
              "sensitive_relock_seconds": 15,
              "background_lock_seconds": 30,
              "blur_on_window_blur": true,
              "note_font_size": "Large",
              "pinned_ids": ["n1", "n2"],
              "note_tags": {"n1": ["banking", "urgent"]},
              "totp": {"enabled": true, "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30},
              "offline_cache_scope": "selected",
              "offline_selected_ids": ["n1", "n3"],
              "offline_edit_outbox": true,
              "note_sort_order": "recent",
              "strip_gallery_exif": true,
              "trash_days": 7,
              "trashed_notes": {
                "t1": {"name": "Old Lease.txt", "deletedAt": "2026-12-01T10:00:00Z", "sensitive": true}
              },
              "note_expiries": {
                "n1": [
                  {"date": "2027-01-15", "label": "Passport"},
                  {"date": "2028-06-30", "label": "Visa"}
                ],
                "n2": {"date": "2027-09-01", "label": "Card Renewal"}
              },
              "shoulder_surfing_default": true,
              "max_failed_attempts": 3,
              "require_override_on_new_device": true,
              "scratchpad_note_id": "n-scratch-1",
              "custom_templates": [
                {"id": "tpl_1700_abc", "name": "SSH Key", "html": "<div><strong>Host:</strong> </div>", "createdAt": "2026-11-01T00:00:00Z"}
              ],
              "extension_bridge_disabled": true,
              "trusted_devices": {
                "dev-pc-1": {
                  "label": "Mac · Chrome",
                  "platform": "Mac",
                  "isMobile": false,
                  "trustedAt": 1700000000000,
                  "lastSyncAt": 1700000500000,
                  "epoch": 3,
                  "revokedAt": null,
                  "browserDeviceId": "brw-pc-1"
                },
                "dev-lost-phone": {
                  "label": "Pixel 8",
                  "platform": "Android",
                  "isMobile": true,
                  "trustedAt": 1700000000000,
                  "lastSyncAt": 1700000100000,
                  "epoch": 3,
                  "revokedAt": 1700000900000,
                  "browserDeviceId": "brw-phone-old"
                }
              },
              "admin_device_ids": ["brw-pc-1"],
              "sidebar_collapsed": true,
              "future_web_flag": true,
              "future_nested_obj": {"mode": "strict", "version": 4, "items": ["a", "b"]}
            }
        """.trimIndent()

        // Both SettingsJson.fromJson and VaultJson.decodeFromString(SettingsJson.serializer(), ...) must match identically
        val parsed = SettingsJson.fromJson(webAuthoredJson)
        val parsedViaSerializer = VaultJson.decodeFromString(SettingsJson.serializer(), webAuthoredJson.removePrefix("\uFEFF"))
        assertEquals(parsed, parsedViaSerializer)

        // Verify all 28 typed fields
        assertEquals(900, parsed.session_timeout_seconds)
        assertEquals("Dark", parsed.app_theme)
        assertEquals(14, parsed.offline_cache_ttl_days)
        assertEquals(10, parsed.offline_max_file_mb)
        assertEquals(3, parsed.device_epoch)
        assertEquals(15, parsed.sensitive_relock_seconds)
        assertEquals(30, parsed.background_lock_seconds)
        assertEquals(true, parsed.blur_on_window_blur)
        assertEquals("Large", parsed.note_font_size)
        assertEquals(listOf("n1", "n2"), parsed.pinned_ids)
        assertEquals(mapOf("n1" to listOf("banking", "urgent")), parsed.note_tags)
        assertEquals(TotpConfig(secret = "JBSWY3DPEHPK3PXP"), parsed.totp)
        assertEquals("selected", parsed.offlineCacheScope)
        assertEquals(listOf("n1", "n3"), parsed.offlineSelectedIds)
        assertTrue(parsed.offlineEditOutbox)
        assertEquals("recent", parsed.noteSortOrder)
        assertTrue(parsed.stripGalleryExif)
        assertEquals(7, parsed.trashDays)
        assertEquals(
            TrashedNoteMeta(name = "Old Lease.txt", deletedAt = "2026-12-01T10:00:00Z", sensitive = true),
            parsed.trashedNotes["t1"],
        )
        assertEquals(2, parsed.noteExpiries["n1"]?.allEntries()?.size)
        assertEquals("2027-01-15", parsed.noteExpiries["n1"]?.date)
        assertEquals("Passport", parsed.noteExpiries["n1"]?.label)
        assertEquals(
            listOf(NoteExpiryEntry("2027-01-15", "Passport"), NoteExpiryEntry("2028-06-30", "Visa")),
            parsed.noteExpiries["n1"]?.allEntries(),
        )
        assertEquals("2027-09-01", parsed.noteExpiries["n2"]?.date)
        assertTrue(parsed.shoulderSurfingDefault)
        assertEquals(3, parsed.maxFailedAttempts)
        assertTrue(parsed.requireOverrideOnNewDevice)
        assertEquals("n-scratch-1", parsed.scratchpadNoteId)
        assertEquals(1, parsed.customTemplates.size)
        assertEquals(
            CustomTemplateEntry(
                id = "tpl_1700_abc",
                name = "SSH Key",
                html = "<div><strong>Host:</strong> </div>",
                createdAt = "2026-11-01T00:00:00Z",
            ),
            parsed.customTemplates[0],
        )
        assertTrue(parsed.extensionBridgeDisabled)
        assertEquals(2, parsed.trustedDevices.size)
        assertNull(parsed.trustedDevices["dev-pc-1"]?.revokedAt)
        assertEquals(1_700_000_900_000L, parsed.trustedDevices["dev-lost-phone"]?.revokedAt)
        assertEquals(listOf("brw-pc-1"), parsed.adminDeviceIds)

        // Verify unknown future keys captured verbatim in extraFields
        assertEquals(JsonPrimitive(true), parsed.extraFields["sidebar_collapsed"])
        assertEquals(JsonPrimitive(true), parsed.extraFields["future_web_flag"])
        val nested = parsed.extraFields["future_nested_obj"] as? JsonObject
        assertNotNull(nested)
        assertEquals("strict", nested!!["mode"]?.jsonPrimitive?.content)
        assertEquals(4, nested["version"]?.jsonPrimitive?.int)
        assertEquals(listOf("a", "b"), nested["items"]?.jsonArray?.map { it.jsonPrimitive.content })

        // Simulate Android editing one setting and saving back -> ZERO keys lost!
        val updatedOnAndroid = parsed.copy(app_theme = "Light")
        val reserialized = updatedOnAndroid.toCanonicalJsonString()
        val rawObj = VaultJson.parseToJsonElement(reserialized).jsonObject

        assertEquals("Light", rawObj["app_theme"]?.jsonPrimitive?.content)
        assertEquals(true, rawObj["extension_bridge_disabled"]?.jsonPrimitive?.boolean)
        assertEquals(true, rawObj["sidebar_collapsed"]?.jsonPrimitive?.boolean)
        assertEquals(true, rawObj["future_web_flag"]?.jsonPrimitive?.boolean)
        assertEquals("strict", rawObj["future_nested_obj"]?.jsonObject?.get("mode")?.jsonPrimitive?.content)
        assertEquals(2, rawObj["note_expiries"]?.jsonObject?.get("n1")?.jsonArray?.size)

        val reparsed = SettingsJson.fromJson(reserialized)
        assertEquals(updatedOnAndroid, reparsed)

        // Single-entry NoteExpiryMeta serializes cleanly to canonical Web array format
        val singleExpirySettings = SettingsJson(
            noteExpiries = mapOf("n9" to NoteExpiryMeta(date = "2027-03-01", label = "Driver License")),
        )
        val singleExpiryRoundTrip = SettingsJson.fromJson(singleExpirySettings.toCanonicalJsonString())
        assertEquals("2027-03-01", singleExpiryRoundTrip.noteExpiries["n9"]?.date)
        assertEquals("Driver License", singleExpiryRoundTrip.noteExpiries["n9"]?.label)

        // Trash days == 0 (Off / immediate permanent delete) must be preserved explicitly
        val trashOff = SettingsJson(trashDays = 0)
        val trashOffJson = trashOff.toCanonicalJsonString()
        assertTrue(trashOffJson.contains(""""trash_days":0"""))
        assertEquals(0, SettingsJson.fromJson(trashOffJson).trashDays)

        // Prototype-pollution keys are stripped on parse & serialize
        val poisoned = SettingsJson.fromJson(
            """{"session_timeout_seconds":300,"app_theme":"Light","__proto__":{"polluted":true},"constructor":"bad","safe_future":123}""",
        )
        assertFalse(poisoned.extraFields.containsKey("__proto__"))
        assertFalse(poisoned.extraFields.containsKey("constructor"))
        assertEquals(JsonPrimitive(123), poisoned.extraFields["safe_future"])
    }

    @Test
    fun deviceRevocationHandlesGlobalEpochPerDeviceTombstoneAndBrowserTombstone() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_revocation")
        val protector = FakeBlobProtector()
        val repo = LocalVaultRepository(store, blobDir, protector, crypto, clock = { 1_750_000_000_000L })

        val browserId = repo.getOrCreateBrowserDeviceId()
        assertTrue(browserId.startsWith("brw-"))
        assertEquals(browserId, repo.getBrowserDeviceId())
        assertEquals(browserId, repo.getOrCreateBrowserDeviceId())

        val meta = repo.saveTrustedConfigAndSettings(
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            configCipher = "cfg-cipher",
            deviceEpoch = 2,
            deviceLabel = "Pixel 9 Pro",
        )
        val firstDeviceId = meta.deviceId!!
        assertTrue(firstDeviceId.startsWith("dev-"))

        // 1. Active device (revokedAt == null) and another revoked device -> NOT revoked
        val activeSettings = SettingsJson(
            device_epoch = 2,
            trustedDevices = mapOf(
                firstDeviceId to TrustedDeviceEntry(
                    label = "Pixel 9 Pro",
                    platform = "Android",
                    isMobile = true,
                    epoch = 2,
                    revokedAt = null,
                    browserDeviceId = browserId,
                ),
                "dev-other-phone" to TrustedDeviceEntry(
                    label = "Old Phone",
                    platform = "Android",
                    isMobile = true,
                    epoch = 2,
                    revokedAt = 1_750_000_010_000L,
                ),
            ),
        )
        val notRevoked = repo.isDeviceRevoked(activeSettings)
        assertFalse(notRevoked.revoked)
        assertNull(notRevoked.reason)
        assertEquals(firstDeviceId, notRevoked.deviceId)

        // 2. Global device_epoch bump -> revoked with reason = "epoch"
        val epochBumped = activeSettings.copy(device_epoch = 3)
        val epochRes = repo.isDeviceRevoked(epochBumped)
        assertTrue(epochRes.revoked)
        assertEquals("epoch", epochRes.reason)
        assertEquals(firstDeviceId, epochRes.deviceId)

        // 3. Per-device revokedAt tombstone WITHOUT bumping device_epoch -> revoked with reason = "device_revoked"
        val perDeviceRevoked = SettingsJson(
            device_epoch = 2,
            trustedDevices = mapOf(
                firstDeviceId to TrustedDeviceEntry(
                    label = "Pixel 9 Pro",
                    platform = "Android",
                    isMobile = true,
                    epoch = 2,
                    revokedAt = 1_750_000_123_456L,
                    browserDeviceId = browserId,
                ),
            ),
        )
        val perDeviceRes = repo.isDeviceRevoked(perDeviceRevoked)
        assertTrue(perDeviceRes.revoked)
        assertEquals("device_revoked", perDeviceRes.reason)
        assertEquals(firstDeviceId, perDeviceRes.deviceId)
        assertEquals(1_750_000_123_456L, perDeviceRes.revokedAt)

        // 4. browserDeviceId tombstone when local deviceId is absent from registry -> revoked
        val browserTombstoneSettings = SettingsJson(
            device_epoch = 2,
            trustedDevices = mapOf(
                "dev-previous-cycle" to TrustedDeviceEntry(
                    label = "Old Cycle",
                    platform = "Android",
                    isMobile = true,
                    epoch = 2,
                    revokedAt = 1_750_000_555_000L,
                    browserDeviceId = browserId,
                ),
            ),
        )
        val browserRes = repo.isDeviceRevoked(browserTombstoneSettings)
        assertTrue(browserRes.revoked)
        assertEquals("device_revoked", browserRes.reason)
        assertEquals(browserId, browserRes.deviceId)
        assertEquals(1_750_000_555_000L, browserRes.revokedAt)

        // 5. forgetDevice() preserves brw-* browserDeviceId, and re-trusting mints a fresh dev-* ID
        repo.forgetDevice()
        assertEquals(browserId, repo.getBrowserDeviceId())
        val retrusted = repo.saveTrustedConfigAndSettings(
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            configCipher = "cfg-cipher-2",
            deviceEpoch = 2,
        )
        assertNotNull(retrusted.deviceId)
        assertNotEquals(firstDeviceId, retrusted.deviceId)

        // 6. Nuclear forgetAllDevices() clears brw-* browserDeviceId
        repo.forgetAllDevices()
        assertNull(repo.getBrowserDeviceId())
    }

    @Test
    fun editDraftsRefuseProtectedNotesDoubleEncryptAutoDeleteCorruptAndWipeOnForget() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_drafts")
        val protector = FakeBlobProtector()
        val now = 1_760_000_000_000L
        val repo = LocalVaultRepository(store, blobDir, protector, crypto, clock = { now })
        val filePwd = "DraftVault!Key789".toCharArray()

        // Trust device, authorize override, save lockout state, create browser ID, enqueue outbox
        val browserId = repo.getOrCreateBrowserDeviceId()
        repo.saveTrustedConfigAndSettings(
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            configCipher = "cfg-cipher",
        )
        repo.setOverrideAuthorized(true, email = "Alice@Example.com")
        assertTrue(repo.isOverrideAuthorized(email = "alice@example.com"))

        repo.saveLockoutState(
            LockoutStateRecord(
                accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                failedCount = 2,
                locked = false,
                cooldownUntil = now + 5_000L,
                lastFailedAt = now,
                failedTimestamps = listOf(now - 10_000L, now),
            ),
        )

        // 1. HARD REFUSAL for Sensitive Notes — never touches disk/Room
        val sensSaved = repo.saveEditDraft(
            noteId = "sens-note-1",
            noteName = "Seed Phrase",
            contentHtml = "<p>alpha bravo charlie delta</p>",
            baseHash = "hash-sens",
            isSensitive = true,
            filePassword = filePwd,
        )
        assertFalse(sensSaved)
        assertNull(store.getEditDraft("primary:sens-note-1"))
        assertNull(repo.loadEditDraft("sens-note-1", filePwd))

        // 2. Normal note draft is double-encrypted (CryptoEngine + BlobProtector) with zero plaintext leakage
        val normalSaved = repo.saveEditDraft(
            noteId = "note-101",
            noteName = "Quarterly Plan",
            contentHtml = "<p>TOP_SECRET_DRAFT_LINE_XYZ</p>",
            baseHash = "sha256-base-1",
            isSensitive = false,
            filePassword = filePwd,
        )
        assertTrue(normalSaved)
        val rawDraft = store.getEditDraft("primary:note-101")
        assertNotNull(rawDraft)
        assertTrue(rawDraft!!.wrappedCipher.startsWith(FakeBlobProtector.PREFIX))
        assertFalse(rawDraft.wrappedCipher.contains("Quarterly Plan"))
        assertFalse(rawDraft.wrappedCipher.contains("TOP_SECRET_DRAFT_LINE_XYZ"))

        // Unwrap outer layer -> inner layer must STILL be encrypted Libsodium ciphertext (no plaintext)
        val innerLayer = protector.unwrap(rawDraft.wrappedCipher)
        assertFalse(innerLayer.contains("TOP_SECRET_DRAFT_LINE_XYZ"))

        val loaded = repo.loadEditDraft("note-101", filePwd)
        assertNotNull(loaded)
        assertEquals("note-101", loaded!!.noteId)
        assertEquals("Quarterly Plan", loaded.noteName)
        assertEquals("<p>TOP_SECRET_DRAFT_LINE_XYZ</p>", loaded.contentHtml)
        assertEquals("sha256-base-1", loaded.baseHash)
        assertEquals(now, loaded.savedAt)

        // 3. Corrupted draft record auto-deletes and returns null cleanly without throwing
        store.saveEditDraft(
            EditDraftEntity(
                draftKey = "primary:note-corrupt",
                accountKey = "primary",
                noteId = "note-corrupt",
                updatedAt = now,
                wrappedCipher = "${FakeBlobProtector.PREFIX}NOT_VALID_LIBSODIUM_CIPHER",
            ),
        )
        assertNotNull(store.getEditDraft("primary:note-corrupt"))
        assertNull(repo.loadEditDraft("note-corrupt", filePwd))
        assertNull("Corrupted draft must be auto-deleted on load", store.getEditDraft("primary:note-corrupt"))

        // 4. Enqueue double-encrypted OfflineOutboxOp
        val op = repo.enqueueOfflineOutboxOp(
            op = OfflineOutboxOp(
                opId = "op-1",
                opType = OfflineOutboxOp.OP_UPDATE,
                noteId = "note-101",
                noteName = "Quarterly Plan",
                cipher = "CIPHER_BODY_1",
                baseModifiedTime = "2026-12-01T00:00:00Z",
                baseMd5 = "md5-abc",
            ),
            filePassword = filePwd,
        )
        val rawOutbox = store.getOutboxOps("primary")
        assertEquals(1, rawOutbox.size)
        assertFalse(rawOutbox[0].wrappedPayload.contains("Quarterly Plan"))
        assertFalse(rawOutbox[0].wrappedPayload.contains("CIPHER_BODY_1"))
        val listedOps = repo.listOfflineOutboxOps(filePwd)
        assertEquals(listOf(op), listedOps)

        // 5. forgetDevice() wipes meta, manifest, blobs, outbox, drafts, override_auth:* while keeping lockout_state & browser_device_id!
        repo.forgetDevice()
        assertNull(store.getDeviceMeta("primary"))
        assertNull(store.getManifest("primary"))
        assertEquals(0, repo.countOfflineOutboxOps("primary"))
        assertTrue(repo.listEditDraftNoteIds("primary").isEmpty())
        assertFalse(repo.isOverrideAuthorized("primary"))
        assertFalse(repo.isOverrideAuthorized(email = "alice@example.com"))
        assertEquals(browserId, repo.getBrowserDeviceId())
        val survivingLockout = repo.getLockoutState("primary")
        assertEquals(2, survivingLockout.failedCount)
        assertEquals(listOf(now - 10_000L, now), survivingLockout.failedTimestamps)
    }

    @Test
    fun driveAuxFilesTrashMoveAndReadMergeWriteSettingsInterop() = runBlocking {
        // Verify cross-platform LockoutFileJson & OverrideFileJson codecs
        val webLockoutRaw = """
            {
              "schema": "$LOCKOUT_SCHEMA_V1",
              "failedAttempts": 4,
              "locked": true,
              "lockedAt": "2026-12-20T12:00:00Z",
              "cooldownUntil": 1766232030000,
              "failedEvents": [
                {"at": "2026-12-20T11:59:00Z", "source": "online", "deviceHint": "Chrome"}
              ],
              "updatedAt": 1766232000000
            }
        """.trimIndent()
        val parsedWebLockout = LockoutFileJson.fromJson(webLockoutRaw)
        assertNotNull(parsedWebLockout)
        assertEquals(4, parsedWebLockout!!.failedCount)
        assertTrue(parsedWebLockout.locked)
        assertNotNull(parsedWebLockout.lockedAt)
        assertEquals(1, parsedWebLockout.failedTimestamps.size)

        val androidLockout = LockoutFileJson(
            failedCount = 3,
            locked = true,
            lockedAt = 1_760_000_000_000L,
            lastFailedAt = 1_760_000_000_000L,
            failedTimestamps = listOf(1_759_999_990_000L, 1_760_000_000_000L),
            maxAttempts = 3,
            deviceLabel = "Pixel 9",
        )
        val roundTrippedLockout = LockoutFileJson.fromJson(androidLockout.toJsonString())!!
        assertEquals(3, roundTrippedLockout.failedCount)
        assertTrue(roundTrippedLockout.locked)
        assertEquals("Pixel 9", roundTrippedLockout.deviceLabel)
        // Web compatibility check: serialized JSON also includes failedAttempts & failedEvents
        assertTrue(androidLockout.toJsonString().contains(""""failedAttempts":3"""))

        // OverrideFileJson supports both JSON schema and Web's raw ciphertext fallback
        val ovJson = OverrideFileJson(
            schema = OVERRIDE_SCHEMA_V1,
            salt = "salt-b64",
            verifier = "verifier-b64",
            createdAt = 1_760_000_000_000L,
            updatedAt = 1_760_000_000_100L,
        )
        assertEquals(ovJson, OverrideFileJson.fromJson(ovJson.toJsonString()))
        val rawWebOverride = OverrideFileJson.fromJson("RAW_LIBSODIUM_OVERRIDE_CIPHER==")!!
        assertEquals("RAW_LIBSODIUM_OVERRIDE_CIPHER==", rawWebOverride.verifier)

        // MockWebServer test for lazy Trash (single-flight), moveFile, lockout.json, override.json, & readMergeWriteSettings
        MockWebServer().use { server ->
            val filesById = ConcurrentHashMap<String, String>()
            val fileIdByKey = ConcurrentHashMap<String, String>()
            val trashCreateCalls = AtomicInteger(0)
            val movedCalls = AtomicInteger(0)
            val filePwd = "ReadMerge!Key123".toCharArray()

            // Seed remote settings.json with a PC-only unknown key
            val initialRemoteSettings = """
                {
                  "session_timeout_seconds": 600,
                  "app_theme": "Dark",
                  "extension_bridge_disabled": true,
                  "pc_only_future_flag": "keep-me"
                }
            """.trimIndent()
            val settingsFileId = "file-settings-1"
            filesById[settingsFileId] = crypto.encryptVerified(initialRemoteSettings, filePwd)
            fileIdByKey["cfg-folder $SETTINGS_FILE_NAME"] = settingsFileId

            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val url = request.requestUrl!!
                    val path = url.encodedPath
                    val method = request.method.orEmpty()
                    val q = url.queryParameter("q").orEmpty()

                    return when {
                        method == "GET" && path.endsWith("/files") && q.contains("name='$TRASH_FOLDER_NAME'") -> {
                            val id = fileIdByKey["mgr-1 $TRASH_FOLDER_NAME"]
                            if (id == null) {
                                jsonResponse("""{"files":[]}""")
                            } else {
                                jsonResponse("""{"files":[{"id":"$id","name":"$TRASH_FOLDER_NAME","mimeType":"${DriveApiClient.FOLDER_MIME}"}]}""")
                            }
                        }
                        method == "POST" && path.endsWith("/files") && url.queryParameter("uploadType") == null -> {
                            val body = request.body.readUtf8()
                            if (body.contains(""""name":"$TRASH_FOLDER_NAME"""")) {
                                Thread.sleep(50L)
                                val count = trashCreateCalls.incrementAndGet()
                                val id = "trash-folder-$count"
                                fileIdByKey["mgr-1 $TRASH_FOLDER_NAME"] = id
                                jsonResponse("""{"id":"$id","name":"$TRASH_FOLDER_NAME"}""")
                            } else {
                                jsonResponse("""{"id":"folder-other","name":"Other"}""")
                            }
                        }
                        method == "PATCH" && path.endsWith("/files/note-42") && url.queryParameter("addParents") != null -> {
                            movedCalls.incrementAndGet()
                            assertEquals("trash-folder-1", url.queryParameter("addParents"))
                            assertEquals("entries-1", url.queryParameter("removeParents"))
                            jsonResponse("""{"id":"note-42","name":"Old Note.txt","parents":["trash-folder-1"]}""")
                        }
                        method == "GET" && path.endsWith("/files") -> {
                            val nameMatch = Regex("name='([^']+)'").find(q)?.groupValues?.get(1).orEmpty()
                            val parentMatch = Regex("'([^']+)' in parents").find(q)?.groupValues?.get(1).orEmpty()
                            val existingId = fileIdByKey["$parentMatch $nameMatch"]
                            if (existingId == null) {
                                jsonResponse("""{"files":[]}""")
                            } else {
                                jsonResponse("""{"files":[{"id":"$existingId","name":"$nameMatch"}]}""")
                            }
                        }
                        method == "GET" && path.contains("/files/") && url.queryParameter("alt") == "media" -> {
                            val fileId = path.substringAfterLast("/files/")
                            val content = filesById[fileId]
                                ?: return MockResponse().setResponseCode(404)
                            MockResponse().setResponseCode(200).setBody(content)
                        }
                        method == "POST" && path.endsWith("/files") && url.queryParameter("uploadType") == "multipart" -> {
                            val raw = request.body.readUtf8()
                            val name = Regex(""""name":"([^"]+)"""").find(raw)?.groupValues?.get(1).orEmpty()
                            val parent = Regex(""""parents":\["([^"]+)"""").find(raw)?.groupValues?.get(1).orEmpty()
                            val content = extractMultipartTextPayload(raw)
                            val newId = "aux-${name.replace(".", "_")}"
                            filesById[newId] = content
                            fileIdByKey["$parent $name"] = newId
                            jsonResponse("""{"id":"$newId","name":"$name"}""")
                        }
                        method == "PATCH" && path.contains("/files/") -> {
                            val fileId = path.substringAfterLast("/files/")
                            val raw = request.body.readUtf8()
                            val content = if (url.queryParameter("uploadType") == "multipart") {
                                extractMultipartTextPayload(raw)
                            } else {
                                raw
                            }
                            filesById[fileId] = content
                            jsonResponse("""{"id":"$fileId","name":"updated"}""")
                        }
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(
                baseUrl = server.url("/drive/v3").toString(),
                uploadBaseUrl = server.url("/upload/drive/v3").toString(),
            )
            drive.accessToken = "tok-aux"

            // Lazy findTrashFolder returns null without creating
            assertNull(drive.findTrashFolder("mgr-1"))
            assertEquals(0, trashCreateCalls.get())

            // Concurrent ensureTrashFolder deduplicates into a single creation
            val trashIds = awaitAll(
                async { drive.ensureTrashFolder("mgr-1") },
                async { drive.ensureTrashFolder("mgr-1") },
                async { drive.ensureTrashFolder("mgr-1") },
            )
            assertEquals(listOf("trash-folder-1", "trash-folder-1", "trash-folder-1"), trashIds)
            assertEquals(1, trashCreateCalls.get())

            // moveFile patches addParents & removeParents
            val moved = drive.moveFile("note-42", addParentId = "trash-folder-1", removeParentId = "entries-1")
            assertEquals("note-42", moved.id)
            assertEquals(1, movedCalls.get())

            // lockout.json & override.json round-trip
            assertNull(drive.readLockoutFile("cfg-folder"))
            drive.upsertLockoutFile("cfg-folder", androidLockout)
            val remoteLockout = drive.readLockoutFile("cfg-folder")
            assertEquals(3, remoteLockout?.failedCount)
            assertTrue(remoteLockout?.locked == true)

            assertNull(drive.readOverrideFile("cfg-folder"))
            drive.upsertOverrideFile("cfg-folder", ovJson)
            val remoteOverride = drive.readOverrideFile("cfg-folder")
            assertEquals(ovJson, remoteOverride)

            // Read-Merge-Write settings preserves unknown PC key while applying Android edit
            val (merged, _) = drive.readMergeWriteSettings(
                configFolderId = "cfg-folder",
                decryptFn = { cipher -> crypto.decryptData(cipher, filePwd) },
                encryptFn = { plain -> crypto.encryptVerified(plain, filePwd) },
                mergeFn = { cur -> cur.copy(trashDays = 90) },
            )
            assertEquals(90, merged.trashDays)
            assertTrue(merged.extensionBridgeDisabled)
            assertEquals(JsonPrimitive("keep-me"), merged.extraFields["pc_only_future_flag"])
            val persistedPlain = crypto.decryptData(filesById[settingsFileId]!!, filePwd)
            assertTrue(persistedPlain.contains(""""pc_only_future_flag":"keep-me""""))
            assertTrue(persistedPlain.contains(""""trash_days":90"""))
        }
    }

    @Test
    fun multiAccountSlotsIsolateMetadataBlobsDraftsAndOutboxCleanly() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_multi_acct")
        val protector = FakeBlobProtector()
        val repo = LocalVaultRepository(store, blobDir, protector, crypto, clock = { 1_770_000_000_000L })
        val pwdA = "AccountA!Key111".toCharArray()
        val pwdB = "AccountB!Key222".toCharArray()

        val keyA = repo.createAccountKey("alice@example.com")
        assertEquals(LocalVaultRepository.PRIMARY_ACCOUNT_KEY, keyA)
        repo.syncVaultFromDrive(
            filePassword = pwdA,
            configCipher = "cfg-A",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = listOf(DriveFileEntry(id = "a1", name = "A Note", modifiedTime = "2026-12-01T00:00:00Z")),
            downloadFn = { _, _ -> "CIPHER_A1" },
            accountKey = keyA,
        )

        val keyB = repo.createAccountKey("bob@example.com")
        assertTrue(keyB.startsWith("acct:"))
        repo.syncVaultFromDrive(
            filePassword = pwdB,
            configCipher = "cfg-B",
            accountEmail = "bob@example.com",
            username = "bob",
            fullName = "Bob",
            entriesList = listOf(DriveFileEntry(id = "b1", name = "B Note", modifiedTime = "2026-12-01T00:00:00Z")),
            downloadFn = { _, _ -> "CIPHER_B1" },
            accountKey = keyB,
        )

        assertEquals(keyA, repo.resolveAccountKeyByEmail("ALICE@EXAMPLE.COM"))
        assertEquals(keyB, repo.resolveAccountKeyByEmail("bob@example.com"))
        assertEquals(2, repo.listTrustedAccounts().size)

        // Forgetting Account B leaves Account A's metadata, manifest, blobs, and Keystore keys intact!
        repo.forgetDevice(keyB)
        assertNull(repo.getTrustedDeviceMeta(keyB))
        assertNotNull(repo.getTrustedDeviceMeta(keyA))
        assertFalse(protector.isDestroyed)
        val manifestA = repo.readDecryptedManifest(pwdA, keyA)!!
        assertEquals("CIPHER_A1", repo.readCachedEntryCipher(manifestA.entries.single().localKey!!, keyA))
    }

    private fun jsonResponse(body: String): MockResponse =
        MockResponse()
            .setResponseCode(200)
            .addHeader("Content-Type", "application/json; charset=utf-8")
            .setBody(body)

    private fun extractMultipartTextPayload(rawMultipart: String): String {
        val marker = "Content-Type: text/plain\r\n\r\n"
        val start = rawMultipart.indexOf(marker)
        if (start < 0) return rawMultipart
        val after = rawMultipart.substring(start + marker.length)
        val end = after.indexOf("\r\n--")
        return if (end >= 0) after.substring(0, end) else after
    }
}
