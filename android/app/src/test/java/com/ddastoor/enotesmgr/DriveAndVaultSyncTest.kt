package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptVerified
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.drive.DriveAppMetadata
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.security.BlobProtector
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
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
import java.io.File
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class DriveAndVaultSyncTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val crypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }
    }

    private class FakeBlobProtector : BlobProtector {
        var wrapCalls: Int = 0
            private set
        var unwrapCalls: Int = 0
            private set
        var destroyCalls: Int = 0
            private set
        var isDestroyed: Boolean = false
            private set

        override fun wrap(plaintext: String): String {
            isDestroyed = false
            wrapCalls++
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(Charsets.UTF_8))
            return "$PREFIX$encoded"
        }

        override fun unwrap(wrapped: String): String {
            check(!isDestroyed) { "Keystore key was destroyed" }
            require(wrapped.startsWith(PREFIX)) { "Blob was not wrapped with BlobProtector" }
            unwrapCalls++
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
    fun ensureFoldersCreatesTreeAfterDoubleCheckAndHandlesTransientMiss() = runBlocking {
        // Part 1: Fresh account — double-checks eNotes Manager before creating tree
        MockWebServer().use { server ->
            val createdFolders = CopyOnWriteArrayList<String>()
            val managerQueries = AtomicInteger(0)

            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.requestUrl?.encodedPath.orEmpty()
                    val q = request.requestUrl?.queryParameter("q").orEmpty()
                    return when {
                        request.method == "GET" && path.endsWith("/files") && q.contains("eNotes Manager") -> {
                            managerQueries.incrementAndGet()
                            jsonResponse("""{"files":[]}""")
                        }
                        request.method == "POST" && path.endsWith("/files") -> {
                            val body = request.body.readUtf8()
                            val name = Regex(""""name"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1) ?: "unknown"
                            createdFolders.add(name)
                            val id = "id_${name.lowercase().replace(" ", "_")}"
                            jsonResponse("""{"id":"$id","name":"$name"}""")
                        }
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(baseUrl = server.url("/drive/v3").toString())
            drive.accessToken = "tok-fresh"

            val folders = drive.ensureFolders(recheckDelayMs = 1L)
            assertEquals(2, managerQueries.get())
            assertEquals("id_enotes_manager", folders.manager)
            assertEquals("id_entries", folders.entries)
            assertEquals("id_config", folders.config)
            assertEquals("id_recovery", folders.recovery)
            assertEquals(listOf("eNotes Manager", "Entries", "Config", "Recovery"), createdFolders)
        }

        // Part 2: Transient Drive miss on first lookup recovers on second look without creating duplicates
        MockWebServer().use { server ->
            val managerLookups = AtomicInteger(0)
            val postCalls = AtomicInteger(0)

            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val q = request.requestUrl?.queryParameter("q").orEmpty()
                    if (request.method == "POST") {
                        postCalls.incrementAndGet()
                        return jsonResponse("""{"id":"unexpected","name":"unexpected"}""")
                    }
                    return when {
                        q.contains("name='eNotes Manager'") -> {
                            if (managerLookups.incrementAndGet() == 1) {
                                jsonResponse("""{"files":[]}""")
                            } else {
                                jsonResponse("""{"files":[{"id":"mgr-existing","name":"eNotes Manager"}]}""")
                            }
                        }
                        q.contains("name='Entries'") -> jsonResponse("""{"files":[{"id":"ent-1","name":"Entries"}]}""")
                        q.contains("name='Config'") -> jsonResponse("""{"files":[{"id":"cfg-1","name":"Config"}]}""")
                        q.contains("name='Recovery'") -> jsonResponse("""{"files":[{"id":"rec-1","name":"Recovery"}]}""")
                        else -> jsonResponse("""{"files":[]}""")
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(baseUrl = server.url("/drive/v3").toString())
            drive.accessToken = "tok-recover"

            val folders = drive.ensureFolders(recheckDelayMs = 1L)
            assertEquals(2, managerLookups.get())
            assertEquals(0, postCalls.get())
            assertEquals("mgr-existing", folders.manager)
            assertEquals("ent-1", folders.entries)
            assertEquals("cfg-1", folders.config)
            assertEquals("rec-1", folders.recovery)
        }
    }

    @Test
    fun ensureFoldersDisambiguatesDuplicateTreesAndSubfolders() = runBlocking {
        MockWebServer().use { server ->
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val q = request.requestUrl?.queryParameter("q").orEmpty()
                    return when {
                        q.contains("name='eNotes Manager'") -> jsonResponse(
                            """{"files":[{"id":"mgr-decoy","name":"eNotes Manager"},{"id":"mgr-real","name":"eNotes Manager"}]}""",
                        )
                        // Decoy manager has an Entries folder with 2 files, but NO config.json
                        q.contains("name='Config'") && q.contains("'mgr-decoy' in parents") ->
                            jsonResponse("""{"files":[{"id":"cfg-decoy","name":"Config"}]}""")
                        q.contains("name='$CONFIG_FILE_NAME'") && q.contains("'cfg-decoy' in parents") ->
                            jsonResponse("""{"files":[]}""")
                        q.contains("name='Entries'") && q.contains("'mgr-decoy' in parents") ->
                            jsonResponse("""{"files":[{"id":"ent-decoy","name":"Entries"}]}""")
                        q.contains("'ent-decoy' in parents") ->
                            jsonResponse("""{"files":[{"id":"d1","name":"Decoy1"},{"id":"d2","name":"Decoy2"}]}""")

                        // Real manager has Config/config.json + duplicate Entries folders (1 vs 3 notes)
                        q.contains("name='Config'") && q.contains("'mgr-real' in parents") ->
                            jsonResponse("""{"files":[{"id":"cfg-real","name":"Config"}]}""")
                        q.contains("name='$CONFIG_FILE_NAME'") && q.contains("'cfg-real' in parents") ->
                            jsonResponse("""{"files":[{"id":"cfg-file","name":"config.json"}]}""")
                        q.contains("name='Entries'") && q.contains("'mgr-real' in parents") -> jsonResponse(
                            """{"files":[{"id":"ent-small","name":"Entries"},{"id":"ent-full","name":"Entries"}]}""",
                        )
                        q.contains("'ent-small' in parents") ->
                            jsonResponse("""{"files":[{"id":"s1","name":"One"}]}""")
                        q.contains("'ent-full' in parents") -> jsonResponse(
                            """{"files":[{"id":"r1","name":"A"},{"id":"r2","name":"B"},{"id":"r3","name":"C"}]}""",
                        )
                        q.contains("name='Recovery'") && q.contains("'mgr-real' in parents") ->
                            jsonResponse("""{"files":[{"id":"rec-real","name":"Recovery"}]}""")
                        else -> jsonResponse("""{"files":[]}""")
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(baseUrl = server.url("/drive/v3").toString())
            drive.accessToken = "tok-disambig"

            val folders = drive.ensureFolders(recheckDelayMs = 1L)
            assertEquals("mgr-real", folders.manager)
            assertEquals("ent-full", folders.entries)
            assertEquals("cfg-real", folders.config)
            assertEquals("rec-real", folders.recovery)
        }
    }

    @Test
    fun singleFlight401RefreshDeduplicatesConcurrentRequestsAndPreservesSavePayload() = runBlocking {
        MockWebServer().use { server ->
            val capturedUploadBody = CopyOnWriteArrayList<String>()
            val capturedUploadAuth = CopyOnWriteArrayList<String>()
            val patchCount = AtomicInteger(0)
            val findChildCount = AtomicInteger(0)

            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val auth = request.getHeader("Authorization")
                    if (auth != "Bearer fresh-token") {
                        return MockResponse().setResponseCode(401).setBody("""{"error":"unauthorized"}""")
                    }
                    val path = request.requestUrl?.encodedPath.orEmpty()
                    val uploadType = request.requestUrl?.queryParameter("uploadType")
                    return when {
                        path.endsWith("/about") -> jsonResponse(
                            """{"user":{"emailAddress":"alice@example.com","displayName":"Alice Doe"}}""",
                        )
                        request.method == "GET" && path.endsWith("/files") -> {
                            val q = request.requestUrl?.queryParameter("q").orEmpty()
                            if (q.contains("name='note.txt'")) {
                                findChildCount.incrementAndGet()
                            }
                            jsonResponse("""{"files":[]}""")
                        }
                        request.method == "POST" && path.endsWith("/files") && uploadType == "multipart" -> {
                            capturedUploadAuth.add(auth)
                            capturedUploadBody.add(request.body.readUtf8())
                            jsonResponse("""{"id":"file-saved-1","name":"note.txt"}""")
                        }
                        request.method == "PATCH" && path.endsWith("/files/file-saved-1") -> {
                            patchCount.incrementAndGet()
                            jsonResponse("""{"id":"file-saved-1","name":"note.txt"}""")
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
            drive.accessToken = "expired-token"

            val refreshInvocations = AtomicInteger(0)
            drive.setAuthRefreshHandler {
                refreshInvocations.incrementAndGet()
                delay(120L)
                "fresh-token"
            }

            val encryptedPayload = "ENCRYPTED_NOTE_PAYLOAD_BASE64_XYZ=="
            val props = DriveAppMetadata.createAppMeta("note")

            val results = awaitAll(
                async { drive.getUserInfo() },
                async { drive.listChildren("folder-entries") },
                async { drive.upsertTextFile("note.txt", encryptedPayload, "folder-entries", props) },
            )

            assertEquals(1, refreshInvocations.get())
            assertEquals("fresh-token", drive.accessToken)

            val userInfo = results[0] as com.ddastoor.enotesmgr.data.model.UserInfo
            assertEquals("alice@example.com", userInfo.emailAddress)
            assertEquals("alice", userInfo.username)

            val saved = results[2] as DriveFileEntry
            assertEquals("file-saved-1", saved.id)
            assertEquals(1, capturedUploadBody.size)
            assertEquals("Bearer fresh-token", capturedUploadAuth.single())
            assertTrue(capturedUploadBody.single().contains(encryptedPayload))
            assertTrue(capturedUploadBody.single().contains(""""FileType":"note""""))
            assertTrue(capturedUploadBody.single().contains(""""CreationMethod":"app""""))

            // Second upsert hits upsertIdCache directly via PATCH without another findChild lookup
            val findCountBefore = findChildCount.get()
            val updated = drive.upsertTextFile("note.txt", "UPDATED_PAYLOAD", "folder-entries", props)
            assertEquals("file-saved-1", updated.id)
            assertEquals(findCountBefore, findChildCount.get())
            assertEquals(1, patchCount.get())

            // getUserInfoWithToken bypasses the 401 refresh hook completely
            var caught401 = false
            try {
                drive.getUserInfoWithToken("bad-direct-token")
            } catch (e: DriveApiException) {
                caught401 = e.statusCode == 401
            }
            assertTrue(caught401)
            assertEquals(1, refreshInvocations.get())
        }
    }

    @Test
    fun listFileRevisionsAndDownloadRevisionText() = runBlocking {
        MockWebServer().use { server ->
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    val path = request.requestUrl?.encodedPath.orEmpty()
                    val alt = request.requestUrl?.queryParameter("alt")
                    return when {
                        path.endsWith("/files/note-42/revisions") -> jsonResponse(
                            """
                            {
                              "revisions": [
                                {"id": "rev-1", "modifiedTime": "2026-01-01T10:00:00Z", "size": "120"},
                                {"id": "rev-2", "modifiedTime": "2026-01-02T10:00:00Z", "size": "240"},
                                {"id": "rev-3", "modifiedTime": "2026-01-03T10:00:00Z", "size": 360}
                              ]
                            }
                            """.trimIndent(),
                        )
                        path.endsWith("/files/note-42/revisions/rev-2") && alt == "media" ->
                            MockResponse().setResponseCode(200).setBody("REV_2_CIPHERTEXT_B64")
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(baseUrl = server.url("/drive/v3").toString())
            drive.accessToken = "tok-rev"

            val revisions = drive.listFileRevisions("note-42", pageSize = 25)
            assertEquals(listOf("rev-3", "rev-2", "rev-1"), revisions.map { it.id })
            assertEquals(360L, revisions[0].size)
            assertEquals(240L, revisions[1].size)
            assertEquals("2026-01-02T10:00:00Z", revisions[1].modifiedTime)

            val rev2Content = drive.downloadRevisionText("note-42", "rev-2")
            assertEquals("REV_2_CIPHERTEXT_B64", rev2Content)
        }
    }

    @Test
    fun incrementalSyncCachesBlobsWithZeroPlaintextLeakageAndPrunesStaleBlobs() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("vault_blobs_sync")
        val protector = FakeBlobProtector()
        var now = 1_700_000_000_000L
        val repo = LocalVaultRepository(
            store = store,
            blobDir = blobDir,
            blobProtector = protector,
            crypto = crypto,
            clock = { now },
        )

        val masterPwd = "Master!Pass123"
        val filePwd = "FileVault!Key456".toCharArray()
        val configCipher = crypto.encryptVerified(
            VaultJson.encodeToString(ConfigJson.serializer(), ConfigJson(String(filePwd))),
            masterPwd,
        )
        val settingsObj = SettingsJson(
            session_timeout_seconds = 600,
            app_theme = "Dark",
            offline_cache_ttl_days = 14,
            offline_max_file_mb = 25,
            device_epoch = 1,
        )
        val settingsCipher = crypto.encryptVerified(settingsObj.toCanonicalJsonString(), filePwd)

        val note1Plain = "TOP_SECRET_BANK_ROUTING_999111"
        val note2Plain = "PASSPORT_NUMBER_AB123456"
        val note2UpdatedPlain = "PASSPORT_NUMBER_UPDATED_ZZ999"
        val note3Plain = "EMERGENCY_BACKUP_CODES"

        val note1Cipher = crypto.encryptVerified(note1Plain, filePwd)
        val note2Cipher = crypto.encryptVerified(note2Plain, filePwd)
        val note2UpdatedCipher = crypto.encryptVerified(note2UpdatedPlain, filePwd)
        val note3Cipher = crypto.encryptVerified(note3Plain, filePwd)

        val downloadedIds1 = mutableListOf<String>()
        val entries1 = listOf(
            DriveFileEntry(
                id = "drive-id-1",
                name = "Swiss Bank Accounts.txt",
                appProperties = mapOf("FileType" to "note"),
                modifiedTime = "2026-06-01T12:00:00Z",
                size = note1Cipher.length.toLong(),
                md5Checksum = "md5-n1-v1",
            ),
            DriveFileEntry(
                id = "drive-id-2",
                name = "Passport Scan.pdf",
                appProperties = mapOf("FileType" to "note"),
                modifiedTime = "2026-06-01T12:05:00Z",
                size = note2Cipher.length.toLong(),
                md5Checksum = "md5-n2-v1",
            ),
        )

        val sync1 = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            settingsJson = settingsObj,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            entriesList = entries1,
            downloadFn = { id, _ ->
                downloadedIds1.add(id)
                if (id == "drive-id-1") note1Cipher else note2Cipher
            },
        )

        assertEquals(listOf("drive-id-1", "drive-id-2"), downloadedIds1)
        assertEquals(2, sync1.syncedCount)
        assertEquals(2, sync1.downloadedCount)
        assertEquals(0, sync1.skippedLargeCount)
        assertEquals(0, sync1.removedCount)
        assertTrue(repo.isDeviceTrustedFor("ALICE@EXAMPLE.COM"))

        // Verify zero plaintext leakage across raw Room entities and blobDir files
        val rawMeta = store.getDeviceMeta()!!
        val rawManifest = store.getManifest()!!
        assertTrue(rawMeta.wrappedConfigCipher.startsWith(FakeBlobProtector.PREFIX))
        assertTrue(rawMeta.wrappedSettingsCipher!!.startsWith(FakeBlobProtector.PREFIX))
        assertTrue(rawManifest.wrappedManifestCipher.startsWith(FakeBlobProtector.PREFIX))
        assertNotEquals(configCipher, rawMeta.wrappedConfigCipher)
        assertNotEquals(settingsCipher, rawMeta.wrappedSettingsCipher)

        val rawSurface = buildString {
            append(rawMeta.toString())
            append(rawManifest.toString())
            blobDir.listFiles().orEmpty().forEach { file ->
                append(file.name)
                append(file.readText(Charsets.UTF_8))
            }
        }
        assertFalse(rawSurface.contains("Swiss Bank"))
        assertFalse(rawSurface.contains("Passport Scan"))
        assertFalse(rawSurface.contains("TOP_SECRET_BANK_ROUTING"))
        assertFalse(rawSurface.contains("PASSPORT_NUMBER"))
        assertFalse(rawSurface.contains("drive-id-1"))
        assertFalse(rawSurface.contains("drive-id-2"))

        // Verify manifest decrypts & cached blobs match original plaintext
        val manifest1 = repo.readDecryptedManifest(filePwd)!!
        val n1Key = manifest1.entries.first { it.id == "drive-id-1" }.localKey!!
        val n2KeyOld = manifest1.entries.first { it.id == "drive-id-2" }.localKey!!
        assertEquals(note1Plain, crypto.decryptData(repo.readCachedEntryCipher(n1Key)!!, filePwd))
        assertEquals(note2Plain, crypto.decryptData(repo.readCachedEntryCipher(n2KeyOld)!!, filePwd))

        // Incremental Sync #2: n1 unchanged, n2 updated, n3 added
        now += 60_000L
        val downloadedIds2 = mutableListOf<String>()
        val entries2 = listOf(
            entries1[0],
            entries1[1].copy(
                modifiedTime = "2026-06-02T12:05:00Z",
                md5Checksum = "md5-n2-v2",
                size = note2UpdatedCipher.length.toLong(),
            ),
            DriveFileEntry(
                id = "drive-id-3",
                name = "Recovery Checklist.txt",
                modifiedTime = "2026-06-02T12:10:00Z",
                md5Checksum = "md5-n3-v1",
                size = note3Cipher.length.toLong(),
            ),
        )
        val sync2 = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            settingsJson = settingsObj,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            entriesList = entries2,
            downloadFn = { id, _ ->
                downloadedIds2.add(id)
                when (id) {
                    "drive-id-2" -> note2UpdatedCipher
                    "drive-id-3" -> note3Cipher
                    else -> error("Should not re-download unchanged note $id")
                }
            },
        )
        assertEquals(listOf("drive-id-2", "drive-id-3"), downloadedIds2)
        assertEquals(3, sync2.syncedCount)
        assertEquals(2, sync2.downloadedCount)
        assertEquals(n1Key, sync2.manifest.entries.first { it.id == "drive-id-1" }.localKey)
        val n2KeyNew = sync2.manifest.entries.first { it.id == "drive-id-2" }.localKey!!
        assertNotEquals(n2KeyOld, n2KeyNew)
        assertFalse(File(blobDir, n2KeyOld).exists())
        assertEquals(note2UpdatedPlain, crypto.decryptData(repo.readCachedEntryCipher(n2KeyNew)!!, filePwd))

        // Incremental Sync #3: n3 deleted -> pruned from blobDir
        now += 60_000L
        val n3Key = sync2.manifest.entries.first { it.id == "drive-id-3" }.localKey!!
        val sync3 = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            settingsJson = settingsObj,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice Doe",
            entriesList = entries2.take(2),
            downloadFn = { id, _ -> error("No downloads expected for $id") },
        )
        assertEquals(1, sync3.removedCount)
        assertEquals(0, sync3.downloadedCount)
        assertFalse(File(blobDir, n3Key).exists())
        assertEquals(2, repo.getCachedVaultStats().cachedEntryCount)

        // Incremental local mutations: rename, upsert, delete, biometric wrap, local prefs
        val renamed = repo.cacheRenamedNote(filePwd, "drive-id-1", "Renamed Bank Notes.txt")
        assertEquals("Renamed Bank Notes.txt", renamed?.name)
        assertTrue(repo.cacheDeletedNote(filePwd, "drive-id-2"))
        assertEquals(1, repo.getCachedVaultStats().cachedEntryCount)

        val upserted = repo.cacheUpsertedNote(
            filePassword = filePwd,
            entry = DriveFileEntry(id = "drive-id-4", name = "Quick Note.txt"),
            cipher = note3Cipher,
        )
        assertNotNull(upserted?.localKey)
        assertEquals(2, repo.getCachedVaultStats().cachedEntryCount)

        assertTrue(repo.saveBiometricWrappedFilePassword("wrapped-fp", "iv-b64"))
        assertEquals("wrapped-fp", repo.getTrustedDeviceMeta()?.biometricWrappedFilePassword)
        assertTrue(repo.clearBiometricWrappedFilePassword())
        assertNull(repo.getTrustedDeviceMeta()?.biometricWrappedFilePassword)

        repo.saveLocalSecurityPrefs(LocalSecurityPrefs(requireMasterWithBiometrics = true, blockOnRootTamper = true))
        assertEquals(
            LocalSecurityPrefs(requireMasterWithBiometrics = true, blockOnRootTamper = true),
            repo.getLocalSecurityPrefs(),
        )
    }

    @Test
    fun configurableOfflineFileSizeCapDefaultCustomAndUnlimited() = runBlocking {
        // Default 25 MB & 0 Unlimited helpers
        assertEquals(25, LocalVaultRepository.resolveMaxOfflineFileMb(null))
        assertEquals(25L * 1024L * 1024L, LocalVaultRepository.resolveMaxOfflineFileBytes(null))
        assertEquals(0, LocalVaultRepository.resolveMaxOfflineFileMb(SettingsJson(offline_max_file_mb = 0)))
        assertEquals(Long.MAX_VALUE, LocalVaultRepository.resolveMaxOfflineFileBytes(SettingsJson(offline_max_file_mb = 0)))

        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("vault_blobs_caps")
        val protector = FakeBlobProtector()
        val repo = LocalVaultRepository(store, blobDir, protector, crypto)
        val filePwd = "CapTest!Pwd123".toCharArray()
        val smallCipher = "A".repeat(400)
        val largeCipher = "B".repeat(2048)

        val entries = listOf(
            DriveFileEntry(id = "meta-large", name = "BigByMeta.pdf", size = 2048L, modifiedTime = "2026-06-01T00:00:00Z"),
            DriveFileEntry(id = "body-large", name = "BigByBody.pdf", size = null, modifiedTime = "2026-06-01T00:00:00Z"),
            DriveFileEntry(id = "small-ok", name = "Small.txt", size = 400L, modifiedTime = "2026-06-01T00:00:00Z"),
        )

        // Custom 1024 B cap: skips meta-large pre-download & body-large post-download, caches small-ok
        val downloadedCustomCap = mutableListOf<String>()
        val resCustom = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "cap@example.com",
            username = "cap",
            fullName = "Cap User",
            entriesList = entries,
            maxFileBytes = 1024L,
            downloadFn = { id, _ ->
                downloadedCustomCap.add(id)
                if (id == "small-ok") smallCipher else largeCipher
            },
        )
        assertFalse("meta-large should be skipped before download", "meta-large" in downloadedCustomCap)
        assertEquals(1, resCustom.syncedCount)
        assertEquals(2, resCustom.skippedLargeCount)
        val metaLarge = resCustom.manifest.entries.first { it.id == "meta-large" }
        val bodyLarge = resCustom.manifest.entries.first { it.id == "body-large" }
        val smallOk = resCustom.manifest.entries.first { it.id == "small-ok" }
        assertFalse(metaLarge.cached)
        assertEquals("too_large", metaLarge.skipReason)
        assertNull(metaLarge.localKey)
        assertFalse(bodyLarge.cached)
        assertEquals("too_large", bodyLarge.skipReason)
        assertNull(bodyLarge.localKey)
        assertTrue(smallOk.cached)
        assertNotNull(smallOk.localKey)
        assertEquals(1, repo.getCachedVaultStats().cachedEntryCount)

        // Unlimited (0 MB / maxFileBytes = 0L): caches all entries including oversized ones
        val resUnlimited = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            settingsJson = SettingsJson(offline_max_file_mb = 0),
            accountEmail = "cap@example.com",
            username = "cap",
            fullName = "Cap User",
            entriesList = entries,
            maxFileBytes = 0L,
            downloadFn = { id, _ -> if (id == "small-ok") smallCipher else largeCipher },
        )
        assertEquals(3, resUnlimited.syncedCount)
        assertEquals(0, resUnlimited.skippedLargeCount)
        assertTrue(resUnlimited.manifest.entries.all { it.cached && it.localKey != null })
        assertEquals(3, repo.getCachedVaultStats().cachedEntryCount)
    }

    @Test
    fun tenFailedMasterAttemptsWipeLocalVaultAndDestroyKeys() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("vault_blobs_wipe")
        val protector = FakeBlobProtector()
        val repo = LocalVaultRepository(store, blobDir, protector, crypto)
        val filePwd = "Wipe!Test987".toCharArray()

        repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "wipe@example.com",
            username = "wipe",
            fullName = "Wipe User",
            entriesList = listOf(DriveFileEntry(id = "e1", name = "Secret.txt", modifiedTime = "2026-06-01T00:00:00Z")),
            downloadFn = { _, _ -> "CIPHER_CONTENT" },
        )
        assertEquals(1, blobDir.listFiles()?.size)

        // Verify reset works before hitting threshold
        assertEquals(1 to false, repo.recordFailedMasterAttempt())
        assertEquals(2 to false, repo.recordFailedMasterAttempt())
        repo.resetFailedMasterAttempts()
        assertEquals(0, repo.getTrustedDeviceMeta()?.failedMasterAttempts)

        // 1..9 do not wipe
        for (attempt in 1 until LocalVaultRepository.MAX_FAILED_MASTER_ATTEMPTS) {
            val (count, wiped) = repo.recordFailedMasterAttempt()
            assertEquals(attempt, count)
            assertFalse(wiped)
            assertNotNull(store.getDeviceMeta())
            assertEquals(1, blobDir.listFiles()?.size)
        }

        // 10th attempt triggers automatic full local cache wipe + key destruction
        val (finalCount, wiped) = repo.recordFailedMasterAttempt()
        assertEquals(10, finalCount)
        assertTrue(wiped)
        assertNull(store.getDeviceMeta())
        assertNull(store.getManifest())
        assertEquals(0, blobDir.listFiles()?.size ?: 0)
        assertEquals(1, protector.destroyCalls)
        assertTrue(protector.isDestroyed)
        assertFalse(repo.getCachedVaultStats().trusted)
    }

    @Test
    fun totpLockoutTtlExpiryDeviceEpochMismatchAndSettingsCanonicalJson() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("vault_blobs_policy")
        val protector = FakeBlobProtector()
        val syncTime = 1_750_000_000_000L
        val repo = LocalVaultRepository(store, blobDir, protector, crypto, clock = { syncTime })

        repo.saveTrustedConfigAndSettings(
            accountEmail = "policy@example.com",
            username = "policy",
            fullName = "Policy User",
            configCipher = "cfg-cipher",
            settingsCipher = "set-cipher",
            ttlDays = 30,
            maxFileMb = 25,
            deviceEpoch = 2,
            totpEnabled = true,
            lastSyncAt = syncTime,
        )

        // 5-attempt TOTP lockout (locks out at 5 without wiping local vault)
        for (attempt in 1..4) {
            assertEquals(attempt to false, repo.recordFailedTotpAttempt())
        }
        assertEquals(5 to true, repo.recordFailedTotpAttempt())
        assertNotNull(repo.getTrustedDeviceMeta())
        repo.resetFailedTotpAttempts()
        assertEquals(0, repo.getTrustedDeviceMeta()?.failedTotpAttempts)

        // TTL expiry checks (30d default, 7d custom, 0 Never)
        val meta = repo.getTrustedDeviceMeta()!!
        val msPerDay = 24L * 60L * 60L * 1000L
        assertFalse(LocalVaultRepository.isTrustedVaultExpired(meta, nowMs = syncTime + 30L * msPerDay))
        assertTrue(LocalVaultRepository.isTrustedVaultExpired(meta, nowMs = syncTime + 30L * msPerDay + 1L))

        val sevenDayMeta = meta.copy(ttlDays = LocalVaultRepository.resolveTtlDays(SettingsJson(offline_cache_ttl_days = 7)))
        assertFalse(LocalVaultRepository.isTrustedVaultExpired(sevenDayMeta, nowMs = syncTime + 7L * msPerDay))
        assertTrue(LocalVaultRepository.isTrustedVaultExpired(sevenDayMeta, nowMs = syncTime + 7L * msPerDay + 1L))

        val neverExpireMeta = meta.copy(ttlDays = 0)
        assertFalse(LocalVaultRepository.isTrustedVaultExpired(neverExpireMeta, nowMs = syncTime + 1000L * msPerDay))

        // device_epoch mismatch detection
        assertFalse(LocalVaultRepository.isDeviceEpochRevoked(meta, SettingsJson(device_epoch = 2)))
        assertTrue(LocalVaultRepository.isDeviceEpochRevoked(meta, SettingsJson(device_epoch = 3)))
        if (LocalVaultRepository.isDeviceEpochRevoked(meta, SettingsJson(device_epoch = 3))) {
            repo.forgetDevice()
        }
        assertNull(store.getDeviceMeta())
        assertTrue(protector.isDestroyed)

        // SettingsJson canonical JSON parity (defaults emitted, optional unset keys omitted)
        val defaultJson = SettingsJson().toCanonicalJsonString()
        assertEquals("""{"session_timeout_seconds":300,"app_theme":"Light"}""", defaultJson)

        val richSettings = SettingsJson(
            session_timeout_seconds = 900,
            app_theme = "Dark",
            offline_cache_ttl_days = 14,
            device_epoch = 4,
            pinned_ids = listOf("n1", "", "n1", "n2"),
            note_tags = mapOf("n1" to listOf("work", "work", ""), "n2" to listOf("  ")),
            totp = TotpConfig(secret = "JBSWY3DPEHPK3PXP"),
        )
        val richJson = richSettings.toCanonicalJsonString()
        assertTrue(richJson.contains(""""session_timeout_seconds":900"""))
        assertTrue(richJson.contains(""""app_theme":"Dark""""))
        assertTrue(richJson.contains(""""pinned_ids":["n1","n2"]"""))
        assertTrue(richJson.contains(""""note_tags":{"n1":["work"]}"""))
        assertTrue(richJson.contains(""""algorithm":"SHA1""""))
        assertFalse(richJson.contains("offline_max_file_mb"))
        val roundTripped = VaultJson.decodeFromString(SettingsJson.serializer(), richJson)
        assertEquals(900, roundTripped.session_timeout_seconds)
        assertEquals(listOf("n1", "n2"), roundTripped.pinned_ids)
        assertEquals(mapOf("n1" to listOf("work")), roundTripped.note_tags)
        assertEquals("JBSWY3DPEHPK3PXP", roundTripped.totp?.secret)
    }

    private fun jsonResponse(body: String): MockResponse =
        MockResponse()
            .setResponseCode(200)
            .addHeader("Content-Type", "application/json; charset=utf-8")
            .setBody(body)
}
