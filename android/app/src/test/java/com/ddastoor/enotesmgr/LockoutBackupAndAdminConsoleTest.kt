package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.backup.BackupEntryRecord
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.backup.CsvDialect
import com.ddastoor.enotesmgr.core.backup.CsvImportException
import com.ddastoor.enotesmgr.core.backup.CsvImportRecord
import com.ddastoor.enotesmgr.core.backup.CsvImporter
import com.ddastoor.enotesmgr.core.backup.VaultBackupCodec
import com.ddastoor.enotesmgr.core.backup.VaultBackupException
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptData
import com.ddastoor.enotesmgr.core.device.AdminAccessDecision
import com.ddastoor.enotesmgr.core.device.DeviceConsolePolicy
import com.ddastoor.enotesmgr.core.device.EscapeHatchMethod
import com.ddastoor.enotesmgr.core.device.EscapeHatchSession
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.lockout.LockoutRecord
import com.ddastoor.enotesmgr.data.model.LockoutFileJson
import com.ddastoor.enotesmgr.data.model.LockoutIntrusionEvent
import com.ddastoor.enotesmgr.data.model.LockoutStateRecord
import com.ddastoor.enotesmgr.data.model.OVERRIDE_SCHEMA_V1
import com.ddastoor.enotesmgr.data.model.OverrideFileJson
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedDeviceEntry
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.time.Instant

class LockoutBackupAndAdminConsoleTest {

    companion object {
        private val crypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }
    }

    // =========================================================================
    // 1. VaultBackupCodec (.enotesmgr-backup.json — Web & CLI v1 schema parity)
    // =========================================================================

    @Test
    fun backupRoundTripMatchesWebAndCliSchemaWithRealLibsodiumCrypto() {
        val fname = VaultBackupCodec.buildBackupFilename(Instant.parse("2026-12-27T13:05:00Z"))
        assertEquals("enotesmgr-backup-2026-12-27.enotesmgr-backup.json", fname)

        val backupMaster = "BackupMaster#2026"
        val backupFp = "33333333-4444-5555-6666-777777777777"
        val configCipher = crypto.encryptData(
            """{"file_password":"$backupFp","auth_version":2}""",
            backupMaster,
        )
        val settingsCipher = crypto.encryptData(
            """{"session_timeout_seconds":300,"app_theme":"Dark"}""",
            backupFp,
        )
        val secretAlpha = "UNIQUE_ALPHA_SECRET_49102"
        val secretBeta = "UNIQUE_BETA_SECRET_88219"
        val secretTrash = "UNIQUE_TRASH_SECRET_77331"

        val alphaCipher = crypto.encryptData("<p>$secretAlpha</p>", backupFp)
        val betaInner = crypto.encryptData("<p>$secretBeta</p>", "SensPass!1")
        val betaCipher = crypto.encryptData(SensitiveNote.wrapSensitive(betaInner), backupFp)
        val trashCipher = crypto.encryptData("<p>$secretTrash</p>", backupFp)

        val exportedJson = VaultBackupCodec.exportBackupJson(
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            accountEmailHint = "  alice@example.com  ",
            entries = listOf(
                BackupEntryRecord(
                    name = "Alpha Record",
                    cipher = alphaCipher,
                    appProperties = mapOf("FileType" to "Text", "__proto__" to "ignored", "Custom" to "ok"),
                    modifiedTime = "2026-12-26T10:00:00.000Z",
                ),
                BackupEntryRecord(
                    name = "Beta Locked",
                    cipher = betaCipher,
                    appProperties = mapOf("FileType" to "Text", "Sensitive" to "true"),
                    modifiedTime = "2026-12-26T11:00:00.000Z",
                ),
            ),
            trash = listOf(
                BackupEntryRecord(
                    name = "Old Trash Item",
                    cipher = trashCipher,
                    appProperties = mapOf("FileType" to "Text"),
                ),
            ),
            exportedAt = Instant.parse("2026-12-27T12:00:00Z"),
        )

        // Zero plaintext leakage check
        assertFalse(exportedJson.contains(backupMaster))
        assertFalse(exportedJson.contains(backupFp))
        assertFalse(exportedJson.contains(secretAlpha))
        assertFalse(exportedJson.contains(secretBeta))
        assertFalse(exportedJson.contains(secretTrash))
        assertFalse(exportedJson.contains("__proto__"))

        // Exact top-level Web/CLI schema structure
        val rawObj = Json.parseToJsonElement(exportedJson).jsonObject
        assertEquals("enotesmgr-backup-v1", rawObj["schema"]!!.jsonPrimitive.content)
        assertEquals("alice@example.com", rawObj["accountEmailHint"]!!.jsonPrimitive.content)
        assertEquals(2, rawObj["counts"]!!.jsonObject["entries"]!!.jsonPrimitive.int)
        assertEquals(1, rawObj["counts"]!!.jsonObject["trash"]!!.jsonPrimitive.int)
        assertEquals(configCipher, rawObj["config"]!!.jsonObject["cipher"]!!.jsonPrimitive.content)
        assertEquals(settingsCipher, rawObj["settings"]!!.jsonObject["cipher"]!!.jsonPrimitive.content)
        assertEquals(2, rawObj["entries"]!!.jsonArray.size)
        assertEquals(1, rawObj["trash"]!!.jsonArray.size)

        // Parse with UTF-8 BOM prepended
        val parsed = VaultBackupCodec.parseAndValidateBackupJson("\uFEFF$exportedJson")
        assertEquals(VaultBackupCodec.BACKUP_SCHEMA_VERSION, parsed.schema)
        assertEquals("alice@example.com", parsed.accountEmailHint)
        assertEquals(2, parsed.counts.entries)
        assertEquals(1, parsed.counts.trash)
        assertEquals(configCipher, parsed.config.cipher)
        assertEquals(settingsCipher, parsed.settings?.cipher)
        assertEquals("ok", parsed.entries[0].appProperties?.get("Custom"))
        assertNull(parsed.entries[0].appProperties?.get("__proto__"))
        assertEquals("Old Trash Item", parsed.trash[0].name)

        // Verify Master Password against encrypted config.json via real Libsodium
        val verified = VaultBackupCodec.verifyBackupMasterPassword(parsed, backupMaster, crypto)
        assertEquals(backupFp, verified.filePassword)
        assertEquals(2, verified.configJson["auth_version"]!!.jsonPrimitive.int)

        assertThrowsBackupException("incorrect master password") {
            VaultBackupCodec.verifyBackupMasterPassword(parsed, "WrongMaster!99", crypto)
        }
        assertThrowsBackupException("incorrect master password") {
            VaultBackupCodec.verifyBackupMasterPassword(parsed, "", crypto)
        }

        // Null settings emits explicit JSON null and round-trips cleanly
        val noSettingsJson = VaultBackupCodec.exportBackupJson(
            configCipher = configCipher,
            settingsCipher = null,
            entries = emptyList(),
            trash = emptyList(),
            exportedAtIso = "2026-12-27T12:00:00.000Z",
        )
        assertTrue(Json.parseToJsonElement(noSettingsJson).jsonObject["settings"] is JsonNull)
        val parsedNoSettings = VaultBackupCodec.parseAndValidateBackupJson(noSettingsJson)
        assertNull(parsedNoSettings.settings)
        assertTrue(VaultBackupCodec.looksLikeBackupJson("my.enotesmgr-backup.json", null))
        assertTrue(VaultBackupCodec.looksLikeBackupJson(null, noSettingsJson))
        assertFalse(VaultBackupCodec.looksLikeBackupJson("plain.txt", "hello world"))
    }

    @Test
    fun backupRejectsPlaintextLeakCorruptedJsonWrongVersionTruncatedOversizedAndPathTraversal() {
        val validCipher = "BASE64_CIPHER_BLOB_ABCDEF0123456789=="

        // Plaintext contamination guards on export
        assertThrowsBackupException("plaintext") {
            VaultBackupCodec.exportBackupJson(configCipher = """{"file_password":"abc"}""")
        }
        assertThrowsBackupException("plaintext") {
            VaultBackupCodec.exportBackupJson(
                configCipher = validCipher,
                settingsCipher = """{"app_theme":"Dark"}""",
            )
        }
        assertThrowsBackupException("plaintext") {
            VaultBackupCodec.exportBackupJson(
                configCipher = validCipher,
                entries = listOf(BackupEntryRecord(name = "Bad", cipher = "<p>hello</p>")),
            )
        }
        assertThrowsBackupException("plaintext") {
            VaultBackupCodec.exportBackupJson(
                configCipher = validCipher,
                entries = listOf(
                    BackupEntryRecord(name = "Unwrapped", cipher = "<<eNotesMgr-sensitive-v1>>abc"),
                ),
            )
        }

        // Corrupted / invalid JSON / wrong schema / missing sections / truncated counts / oversized
        assertThrowsBackupException("empty") { VaultBackupCodec.parseAndValidateBackupJson("   ") }
        assertThrowsBackupException("not valid json") { VaultBackupCodec.parseAndValidateBackupJson("{broken") }
        assertThrowsBackupException("top level") { VaultBackupCodec.parseAndValidateBackupJson("[1,2,3]") }
        assertThrowsBackupException("missing schema") {
            VaultBackupCodec.parseAndValidateBackupJson("""{"config":{"cipher":"$validCipher"},"entries":[],"trash":[]}""")
        }
        assertThrowsBackupException("unsupported backup schema") {
            VaultBackupCodec.parseAndValidateBackupJson(
                """{"schema":"enotesmgr-backup-v99","config":{"cipher":"$validCipher"},"entries":[],"trash":[]}""",
            )
        }
        assertThrowsBackupException("missing encrypted config") {
            VaultBackupCodec.parseAndValidateBackupJson(
                """{"schema":"enotesmgr-backup-v1","entries":[],"trash":[]}""",
            )
        }
        assertThrowsBackupException("entries list") {
            VaultBackupCodec.parseAndValidateBackupJson(
                """{"schema":"enotesmgr-backup-v1","config":{"cipher":"$validCipher"},"trash":[]}""",
            )
        }
        assertThrowsBackupException("count mismatch") {
            VaultBackupCodec.parseAndValidateBackupJson(
                """{"schema":"enotesmgr-backup-v1","counts":{"entries":5,"trash":0},"config":{"cipher":"$validCipher"},"entries":[],"trash":[]}""",
            )
        }
        assertThrowsBackupException("plaintext") {
            VaultBackupCodec.parseAndValidateBackupJson(
                """{"schema":"enotesmgr-backup-v1","config":{"cipher":"$validCipher"},"entries":[{"name":"X","cipher":"<script>alert(1)</script>"}],"trash":[]}""",
            )
        }

        val validJson = VaultBackupCodec.exportBackupJson(
            configCipher = validCipher,
            entries = listOf(BackupEntryRecord(name = "Safe Entry", cipher = validCipher)),
        )
        assertThrowsBackupException("maximum allowed size") {
            VaultBackupCodec.parseAndValidateBackupJson(validJson, maxBytes = 64)
        }

        // Path-traversal entry names MUST be rejected on both export and parse
        val hostileNames = listOf(
            ".",
            "..",
            "../etc/passwd",
            "..\\Windows\\System32\\cmd.exe",
            "folder/../secret",
            "/etc/shadow",
            "C:\\Users\\victim\\file.txt",
            "bad\u0000null",
            "ctrl\u0007char",
        )
        for (badName in hostileNames) {
            assertThrowsBackupException("unsafe|safe string") {
                VaultBackupCodec.exportBackupJson(
                    configCipher = validCipher,
                    entries = listOf(BackupEntryRecord(name = badName, cipher = validCipher)),
                )
            }
            val rawWithHostile = """
                {
                  "schema": "enotesmgr-backup-v1",
                  "config": {"cipher": "$validCipher"},
                  "settings": null,
                  "entries": [{"name": ${Json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(badName))}, "cipher": "$validCipher"}],
                  "trash": []
                }
            """.trimIndent()
            assertThrowsBackupException("unsafe|safe string") {
                VaultBackupCodec.parseAndValidateBackupJson(rawWithHostile)
            }
        }
    }

    @Test
    fun backupRestorePlanHandlesMergeOverwriteIdenticalAndDuplicates() {
        val c1 = "CIPHER_ONE_AAAAAA"
        val c2 = "CIPHER_TWO_BBBBBB"
        val c3 = "CIPHER_THREE_CCCC"
        val backupJson = VaultBackupCodec.exportBackupJson(
            configCipher = "CFG_CIPHER_123",
            entries = listOf(
                BackupEntryRecord(name = "Alpha", cipher = c1, modifiedTime = "2026-01-01T00:00:00Z"),
                BackupEntryRecord(name = "Alpha", cipher = c2, modifiedTime = "2026-02-01T00:00:00Z"),
                BackupEntryRecord(name = "Same", cipher = c3),
                BackupEntryRecord(name = "Fresh", cipher = c1),
                BackupEntryRecord(name = "Fresh", cipher = c2),
            ),
        )
        val parsed = VaultBackupCodec.parseAndValidateBackupJson(backupJson)

        // Web-parity merge without cipher map
        val mergePlan = VaultBackupCodec.planRestore(
            parsedBackup = parsed,
            existingEntryNames = listOf("Alpha", "Same"),
            mode = BackupRestoreMode.MERGE,
        )
        assertEquals(1, mergePlan.toCreate.size)
        assertEquals("Fresh", mergePlan.toCreate[0].name)
        assertEquals(c1, mergePlan.toCreate[0].cipher)
        assertEquals(0, mergePlan.toOverwrite.size)
        assertEquals(0, mergePlan.identical.size)
        assertEquals(4, mergePlan.skipped.size)

        // Web-parity overwrite without cipher map (prefers latest duplicate inside backup)
        val overwritePlan = VaultBackupCodec.planRestore(
            parsedBackup = parsed,
            existingEntryNames = listOf("Alpha", "Same"),
            mode = BackupRestoreMode.OVERWRITE,
        )
        assertEquals(1, overwritePlan.toCreate.size)
        assertEquals("Fresh", overwritePlan.toCreate[0].name)
        assertEquals(c2, overwritePlan.toCreate[0].cipher)
        assertEquals(2, overwritePlan.toOverwrite.size)
        assertEquals("Alpha", overwritePlan.toOverwrite[0].name)
        assertEquals(c2, overwritePlan.toOverwrite[0].cipher)
        assertEquals("Same", overwritePlan.toOverwrite[1].name)
        assertEquals(2, overwritePlan.skipped.size)

        // Non-destructive diff with existing ciphers detects identical entries & avoids redundant writes
        val diffOverwrite = VaultBackupCodec.planRestore(
            parsedBackup = parsed,
            existingEntryCiphers = mapOf("Alpha" to "DIFFERENT_CLOUD_CIPHER", "Same" to c3),
            mode = BackupRestoreMode.OVERWRITE,
        )
        assertEquals(1, diffOverwrite.toCreate.size)
        assertEquals(1, diffOverwrite.toOverwrite.size)
        assertEquals("Alpha", diffOverwrite.toOverwrite[0].name)
        assertEquals(1, diffOverwrite.identical.size)
        assertEquals("Same", diffOverwrite.identical[0].name)
        assertEquals(2, diffOverwrite.skipped.size)
        assertEquals(
            parsed.entries.size,
            diffOverwrite.toCreate.size + diffOverwrite.toOverwrite.size + diffOverwrite.identical.size + diffOverwrite.skipped.size,
        )

        assertThrowsBackupException("unsupported restore mode") {
            BackupRestoreMode.fromWireName("wipe")
        }
    }

    // =========================================================================
    // 2. CsvImporter (4-Dialect Password Manager CSV Import)
    // =========================================================================

    @Test
    fun csvRfc4180ParserHandlesBomCrlfMultilineEscapedQuotesAndSafetyBounds() {
        val trickyCsv = "\uFEFFname,url,username,password,note\r\n" +
            "\"Bank, Inc.\",https://bank.example,\"alice@example.com\",\"p\"\"w,1\",\"Line 1\r\nLine 2\"\r\n" +
            "\r\n"
        val table = CsvImporter.parseCsvRfc4180(trickyCsv)
        assertEquals(listOf("name", "url", "username", "password", "note"), table.headers)
        assertEquals(1, table.rows.size)
        assertEquals("Bank, Inc.", table.rows[0][0])
        assertEquals("""p"w,1""", table.rows[0][3])
        assertEquals("Line 1\nLine 2", table.rows[0][4])

        // Unterminated quoted field throws clear error
        assertThrowsCsvException("unterminated") {
            CsvImporter.parseCsvRfc4180("name,password\n\"unterminated,secret")
        }

        // Size & row bounds
        assertThrowsCsvException("maximum allowed size") {
            CsvImporter.parseCsvRfc4180(trickyCsv, maxBytes = 20)
        }
        assertThrowsCsvException("row limit") {
            CsvImporter.parseCsvRfc4180("name,url,username,password\na,u,x,1\nb,u,y,2\nc,u,z,3", maxRows = 2)
        }
    }

    @Test
    fun csvImporterDetectsAndParsesAllFourDialectsPlusGeneric() {
        // 1. Bitwarden: logins + secure note + unsupported card skipped + duplicate disambiguation + fallback URL title + fields merge
        val bitwardenCsv = listOf(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            "Work,0,login,GitHub,Primary dev account,PIN: 1234,0,https://github.com,alice@work.example,GhPass!1,otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            "Personal,0,login,GitHub,,,0,https://github.com,alice@home.example,GhPass!2,",
            "Personal,0,login,GitHub,,,0,https://github.com,alice@home.example,GhPass!3,",
            "Personal,0,note,Wi-Fi Recovery,\"SSID: HomeNet\nPIN: 4455\",,0,,,,",
            "Wallet,0,card,Visa Card,Should skip card,,0,,,,",
            "Web,0,login,,Fallback title from host,,0,https://www.portal.example.org/login,user1,Pass99!,",
        ).joinToString("\n")
        val bw = CsvImporter.parsePasswordManagerCsv(bitwardenCsv)
        assertEquals(CsvDialect.BITWARDEN, bw.dialect)
        assertEquals(5, bw.records.size)
        assertEquals(1, bw.skippedCount)
        assertEquals("GitHub (alice@work.example)", bw.records[0].title)
        assertEquals("Primary dev account\nPIN: 1234", bw.records[0].notes)
        assertTrue(bw.records[0].totp.startsWith("otpauth://totp/GitHub:alice"))
        assertEquals("GitHub (alice@home.example)", bw.records[1].title)
        assertEquals("GitHub (alice@home.example) (2)", bw.records[2].title)
        assertEquals("Wi-Fi Recovery", bw.records[3].title)
        assertEquals("SSID: HomeNet\nPIN: 4455", bw.records[3].notes)
        assertEquals("portal.example.org", bw.records[4].title)
        assertTrue(bw.warnings.any { it.contains("non-login", ignoreCase = true) })
        assertTrue(bw.warnings.any { it.contains("duplicate", ignoreCase = true) })

        // 2. 1Password (Title/Url/OTPAuth AND lowercase title/website/otp)
        val op1 = CsvImporter.parsePasswordManagerCsv(
            "Title,Url,Username,Password,OTPAuth,Notes\nCloud,https://cloud.example,bob,OpPass1,JBSWY3DPEHPK3PXP,Prod",
        )
        assertEquals(CsvDialect.ONE_PASSWORD, op1.dialect)
        assertEquals("JBSWY3DPEHPK3PXP", op1.records[0].totp)
        assertEquals("Prod", op1.records[0].notes)

        val op2 = CsvImporter.parsePasswordManagerCsv(
            "title,website,username,password,otp,notes\nMail,https://mail.example,bob@ex.com,OpPass2,ABCDEF234567,Inbox",
        )
        assertEquals(CsvDialect.ONE_PASSWORD, op2.dialect)
        assertEquals("ABCDEF234567", op2.records[0].totp)
        assertEquals("https://mail.example", op2.records[0].url)

        // 3. Chrome / Edge / Brave
        val chrome = CsvImporter.parsePasswordManagerCsv(
            "name,url,username,password,note\nAcme,https://acme.example,bob,S3cr3t!,Billing",
        )
        assertEquals(CsvDialect.CHROME, chrome.dialect)
        assertEquals("Billing", chrome.records[0].notes)
        assertEquals("S3cr3t!", chrome.records[0].password)

        // 4. KeePassXC + classic KeePass 2.x
        val keepass = CsvImporter.parsePasswordManagerCsv(
            "Group,Title,Username,Password,URL,Notes,TOTP\nRoot/Dev,SSH,root,KpPass,https://ssh.example,Box,JBSWY3DPEHPK3PXP",
        )
        assertEquals(CsvDialect.KEEPASS, keepass.dialect)
        assertEquals("Root/Dev", keepass.records[0].folder)
        assertEquals("JBSWY3DPEHPK3PXP", keepass.records[0].totp)

        val keepassClassic = CsvImporter.parsePasswordManagerCsv(
            "Account,Login Name,Password,Web Site,Comments\nRouter,admin,R0uter!,http://192.168.1.1,Home",
        )
        assertEquals(CsvDialect.KEEPASS, keepassClassic.dialect)
        assertEquals("Router", keepassClassic.records[0].title)
        assertEquals("Home", keepassClassic.records[0].notes)

        // 5. Generic fallback + warning
        val generic = CsvImporter.parsePasswordManagerCsv(
            "Service,Email,Pass\nForum,me@example.com,ForumPw1",
        )
        assertEquals(CsvDialect.GENERIC, generic.dialect)
        assertEquals("Forum", generic.records[0].title)
        assertTrue(generic.warnings.any { it.contains("generic", ignoreCase = true) })

        // Unrecognized headers rejected
        assertThrowsCsvException("unrecognized") {
            CsvImporter.parsePasswordManagerCsv("foo,bar,baz\n1,2,3")
        }
        assertThrowsCsvException("empty") {
            CsvImporter.parsePasswordManagerCsv("   \r\n  ")
        }
    }

    @Test
    fun csvImporterEscapesXssPayloadsAndMasksPipePasswordsSafely() {
        val xssRecord = CsvImportRecord(
            id = "csv-1",
            title = """<script>alert("t")</script>""",
            folder = """Work & "Ops"""",
            url = """https://evil.example/?a=1&b="><img src=x onerror=alert(1)>""",
            username = "<b>alice</b>",
            password = "Normal<Pass>&1",
            totp = "JBSWY3DPEHPK3PXP",
            notes = "Line 1 <svg onload=alert(1)>\n\nLine 3",
        )
        val html = CsvImporter.formatRecordAsHtml(xssRecord)
        assertFalse(html.contains("<script>"))
        assertFalse(html.contains("<img"))
        assertFalse(html.contains("<svg"))
        assertTrue(html.contains("<h3>&lt;script&gt;alert(&quot;t&quot;)&lt;/script&gt;</h3>"))
        assertTrue(html.contains("""<div>Password: <span class="secret-mask">Normal&lt;Pass&gt;&amp;1</span></div>"""))
        assertFalse(html.contains("||Normal"))
        assertTrue(html.contains("<div>TOTP: JBSWY3DPEHPK3PXP</div>"))
        assertTrue(html.contains("<div>Notes: Line 1 &lt;svg onload=alert(1)&gt;</div>"))
        assertTrue(html.contains("<div><br></div>"))
        assertTrue(html.contains("<div>Line 3</div>"))

        // Password containing literal '|' falls back to <span class="secret-mask">
        val pipeHtml = CsvImporter.formatRecordAsHtml(
            CsvImportRecord(
                id = "csv-2",
                title = "Pipe Pass",
                url = "",
                username = "",
                password = "abc|def<1>",
                totp = "",
                notes = "",
                folder = "",
            ),
        )
        assertTrue(pipeHtml.contains("""<div>Password: <span class="secret-mask">abc|def&lt;1&gt;</span></div>"""))
        assertFalse(pipeHtml.contains("||abc|def"))

        val combined = CsvImporter.formatCombinedRecordsAsHtml(
            records = listOf(
                CsvImportRecord("csv-1", "One", "", "u1", "p1", "", "", ""),
                CsvImportRecord("csv-2", "Two", "", "u2", "p2", "", "", ""),
            ),
            title = "Imported <Test>",
        )
        assertTrue(combined.startsWith("<h2>Imported &lt;Test&gt;</h2>"))
        assertTrue(combined.contains("\n<hr>\n"))
        assertTrue(combined.contains("<h3>One</h3>"))
        assertTrue(combined.contains("<h3>Two</h3>"))
    }

    // =========================================================================
    // 3. LockoutManager (Progressive Lockout, Override .key & Panic/Duress)
    // =========================================================================

    @Test
    fun lockoutCooldownScheduleThresholdsAndStateTransitionsMatchWeb() {
        assertEquals(listOf(0L, 0L, 2_000L, 5_000L, 15_000L, 30_000L), LockoutManager.COOLDOWN_SCHEDULE_MS.toList())
        assertEquals(0L, LockoutManager.computeCooldownMs(0))
        assertEquals(0L, LockoutManager.computeCooldownMs(-2))
        assertEquals(0L, LockoutManager.computeCooldownMs(1))
        assertEquals(0L, LockoutManager.computeCooldownMs(2))
        assertEquals(2_000L, LockoutManager.computeCooldownMs(3))
        assertEquals(5_000L, LockoutManager.computeCooldownMs(4))
        assertEquals(15_000L, LockoutManager.computeCooldownMs(5))
        assertEquals(30_000L, LockoutManager.computeCooldownMs(6))
        assertEquals(30_000L, LockoutManager.computeCooldownMs(12))

        assertEquals("0s", LockoutManager.formatCooldown(0L))
        assertEquals("0s", LockoutManager.formatCooldown(-500L))
        assertEquals("2s", LockoutManager.formatCooldown(1_500L))
        assertEquals("30s", LockoutManager.formatCooldown(30_000L))
        assertEquals("1m 00s", LockoutManager.formatCooldown(60_000L))
        assertEquals("2m 05s", LockoutManager.formatCooldown(125_000L))

        // Threshold clamping strictly to {3, 5, 10}
        assertEquals(3, LockoutManager.resolveMaxFailedAttempts(SettingsJson(maxFailedAttempts = 3)))
        assertEquals(5, LockoutManager.resolveMaxFailedAttempts(SettingsJson(maxFailedAttempts = 5)))
        assertEquals(10, LockoutManager.resolveMaxFailedAttempts(SettingsJson(maxFailedAttempts = 10)))
        assertEquals(5, LockoutManager.resolveMaxFailedAttempts(SettingsJson(maxFailedAttempts = 7)))
        assertEquals(5, LockoutManager.resolveMaxFailedAttempts(null as SettingsJson?))
        assertEquals(5, LockoutManager.resolveMaxFailedAttempts(0))

        // Progressive transitions with threshold=3, verifying earliest lockedAt preservation
        val t0 = Instant.parse("2026-12-27T10:00:00Z").toEpochMilli()
        var rec = LockoutManager.createEmptyLockoutRecord()
        var lockedAt3: String? = null
        for (i in 1..6) {
            val res = LockoutManager.applyFailedAttempt(
                record = rec,
                source = if (i % 2 == 0) "offline" else "android",
                threshold = 3,
                nowMs = t0 + i * 1_000L,
                deviceHint = if (i == 2) "Pixel 9" else "",
            )
            assertEquals(i, res.record.failedAttempts)
            assertEquals(i >= 3, res.thresholdReached)
            assertEquals(i >= 3, res.shouldWipeLocalVault)
            assertEquals(i >= 3, res.record.locked)
            if (i == 3) lockedAt3 = res.record.lockedAt
            if (i > 3) assertEquals(lockedAt3, res.record.lockedAt)
            rec = res.record
        }
        assertEquals("Pixel 9", rec.failedEvents[1].deviceHint)
        assertNull(rec.failedEvents[0].deviceHint)

        // Intrusion log strictly bounded to 20 most recent events
        var many = LockoutManager.createEmptyLockoutRecord()
        for (i in 1..25) {
            many = LockoutManager.applyFailedAttempt(
                record = many,
                threshold = 10,
                nowMs = t0 + i * 1_000L,
            ).record
        }
        assertEquals(25, many.failedAttempts)
        assertEquals(LockoutManager.MAX_INTRUSION_EVENTS, many.failedEvents.size)
        assertEquals(Instant.ofEpochMilli(t0 + 6_000L).toString(), many.failedEvents.first().at)
        assertEquals(Instant.ofEpochMilli(t0 + 25_000L).toString(), many.failedEvents.last().at)
    }

    @Test
    fun lockoutCloudLocalMonotonicMergeDriveJsonAndPrivacySafeMessaging() {
        val t0 = Instant.parse("2026-12-27T11:00:00Z").toEpochMilli()
        val sharedEvent = LockoutIntrusionEvent(
            at = "2026-12-27T11:00:05Z",
            source = "online",
            deviceHint = "Phone",
        )
        val localRec = LockoutRecord(
            failedAttempts = 3,
            locked = true,
            lockedAt = "2026-12-27T11:05:00Z",
            cooldownUntil = t0 + 50_000L,
            failedEvents = listOf(
                LockoutIntrusionEvent(at = "2026-12-27T11:00:10Z", source = "offline"),
                sharedEvent,
            ),
            updatedAt = t0 + 10_000L,
        )
        val driveRec = LockoutRecord(
            failedAttempts = 5,
            locked = true,
            lockedAt = "2026-12-27T11:00:02Z",
            cooldownUntil = t0 + 20_000L,
            failedEvents = listOf(
                sharedEvent,
                LockoutIntrusionEvent(at = "2026-12-27T11:00:01Z", source = "online"),
            ),
            updatedAt = t0 + 25_000L,
        )

        val merged = LockoutManager.mergeLockoutRecords(localRec, driveRec)
        assertEquals(5, merged.failedAttempts)
        assertTrue(merged.locked)
        assertEquals("2026-12-27T11:00:02Z", merged.lockedAt)
        assertEquals(t0 + 50_000L, merged.cooldownUntil)
        assertEquals(t0 + 25_000L, merged.updatedAt)
        assertEquals(3, merged.failedEvents.size)
        assertEquals("2026-12-27T11:00:01Z", merged.failedEvents[0].at)
        assertEquals("2026-12-27T11:00:05Z", merged.failedEvents[1].at)
        assertEquals("2026-12-27T11:00:10Z", merged.failedEvents[2].at)

        // Drive JSON round-trip (compatible with both Web lockout.js & Android LockoutFileJson)
        val serialized = LockoutManager.serializeDriveLockout(merged)
        val parsed = LockoutManager.parseDriveLockout("\uFEFF$serialized")
        assertEquals(merged, parsed)
        val androidModel = LockoutFileJson.fromJson(serialized)
        assertNotNull(androidModel)
        assertEquals(5, androidModel!!.failedCount)
        assertTrue(androidModel.locked)

        // Room LockoutStateRecord <-> Drive LockoutFileJson merge helper
        val localState = LockoutStateRecord(
            accountKey = "primary",
            failedCount = 2,
            locked = false,
            cooldownUntil = t0 + 60_000L,
            lastFailedAt = t0 + 5_000L,
            failedTimestamps = listOf(t0 + 4_000L, t0 + 5_000L),
        )
        val mergedModels = LockoutManager.mergeLocalAndDrive(localState, androidModel)
        assertEquals(5, mergedModels.failedAttempts)
        assertTrue(mergedModels.locked)
        assertEquals(t0 + 60_000L, mergedModels.cooldownUntil)

        // Invalid Drive lockout JSON rejections
        assertNull(LockoutManager.parseDriveLockout(""))
        assertNull(LockoutManager.parseDriveLockout("{broken"))
        assertNull(LockoutManager.parseDriveLockout("""{"schema":"wrong-v1","failedAttempts":1,"locked":false}"""))
        assertNull(LockoutManager.parseDriveLockout("""{"schema":"enotesmgr-lockout-v1","failedAttempts":-1,"locked":false}"""))
        assertNull(LockoutManager.parseDriveLockout("""{"schema":"enotesmgr-lockout-v1","failedAttempts":"3","locked":false}"""))
        assertNull(LockoutManager.parseDriveLockout("""{"schema":"enotesmgr-lockout-v1","failedAttempts":1,"locked":"yes"}"""))
        assertNull(LockoutManager.parseDriveLockout("""{"schema":"enotesmgr-lockout-v1","failedAttempts":1,"locked":false,"failedEvents":"bad"}"""))

        // Clear lockout preserving intrusion events, then dismiss
        val cleared = LockoutManager.clearLockoutPreservingEvents(merged, nowMs = t0 + 90_000L)
        assertEquals(0, cleared.failedAttempts)
        assertFalse(cleared.locked)
        assertNull(cleared.lockedAt)
        assertEquals(0L, cleared.cooldownUntil)
        assertEquals(3, cleared.failedEvents.size)

        val dismissed = LockoutManager.dismissIntrusionEvents(cleared, nowMs = t0 + 95_000L)
        assertTrue(dismissed.failedEvents.isEmpty())

        // Privacy-safe lockout message never leaks remaining attempts, threshold, email, or duress
        val lockedMsgOnline = LockoutManager.buildPrivacySafeMessage(merged, isOnline = true, nowMs = t0 + 40_000L)
        assertEquals("Vault Locked", lockedMsgOnline.title)
        assertTrue(lockedMsgOnline.body.contains("Recovery Code"))
        assertTrue(lockedMsgOnline.body.contains("Local Override Key"))
        assertFalse(lockedMsgOnline.body.contains("duress", ignoreCase = true))
        assertFalse(lockedMsgOnline.body.contains("panic", ignoreCase = true))
        assertFalse(lockedMsgOnline.body.contains("remaining", ignoreCase = true))
        assertFalse(lockedMsgOnline.body.contains("5"))
        assertEquals("Too many failed attempts. Try again in 10s.", lockedMsgOnline.cooldownBanner)

        val lockedMsgOffline = LockoutManager.buildPrivacySafeMessage(merged, isOnline = false, nowMs = t0 + 90_000L)
        assertTrue(lockedMsgOffline.body.contains("Sign in with Google"))
        assertNull(lockedMsgOffline.cooldownBanner)
    }

    @Test
    fun overrideKeyGenerationDotKeyParsingAndRealLibsodiumVerification() {
        val key1 = LockoutManager.generateOverrideKey()
        val key2 = LockoutManager.generateOverrideKey()
        val pattern = Regex("^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}$")
        assertTrue("Expected 8x4 hyphenated Base32 key: $key1", pattern.matches(key1))
        assertEquals(39, key1.length)
        assertNotEquals(key1, key2)

        val norm1 = LockoutManager.normalizeOverrideKey(key1)
        assertEquals(32, norm1.length)
        assertEquals(norm1, LockoutManager.normalizeOverrideKey(key1.lowercase().replace("-", " ")))

        // Reject invalid Base32 characters / truncated keys
        assertThrowsIllegalArgument { LockoutManager.normalizeOverrideKey("0189-INVALID-KEY") }
        assertThrowsIllegalArgument { LockoutManager.normalizeOverrideKey(norm1.substring(0, 31)) }

        // .key file format round-trip matching Web verbatim
        val keyFile = LockoutManager.buildOverrideKeyFileContent(key1)
        assertTrue(keyFile.contains("# eNotesMgr Lockout Override Key"))
        assertTrue(keyFile.contains("KEY=$key1"))
        assertFalse(keyFile.contains("file_password"))
        assertEquals(key1, LockoutManager.parseOverrideKeyFileContent(keyFile))
        assertEquals(
            key1,
            LockoutManager.parseOverrideKeyFileContent("\uFEFF# comment\r\nkey = ${key1.lowercase()}\r\n"),
        )
        assertEquals(key1, LockoutManager.parseOverrideKeyFileContent("# raw key\n$norm1\n"))
        assertNull(LockoutManager.parseOverrideKeyFileContent("# broken\nKEY=SHORT-BAD\n"))
        assertNull(LockoutManager.parseOverrideKeyFileContent(""))

        // Real Libsodium verifier creation & cross-format verification
        val verifierCipher = LockoutManager.createOverrideVerifier(key1, crypto)
        assertFalse(verifierCipher.contains("enotesmgr-lockout-override"))
        assertFalse(verifierCipher.contains(norm1))

        val decryptedVerifier = crypto.decryptData(verifierCipher, norm1)
        val decryptedObj = Json.parseToJsonElement(decryptedVerifier).jsonObject
        assertEquals(1, decryptedObj["v"]!!.jsonPrimitive.int)
        assertEquals("enotesmgr-lockout-override", decryptedObj["purpose"]!!.jsonPrimitive.content)
        assertFalse(decryptedVerifier.contains("file_password"))

        assertTrue(LockoutManager.verifyOverrideKey(verifierCipher, key1, crypto))
        assertTrue(LockoutManager.verifyOverrideKey(verifierCipher, key1.lowercase().replace("-", " "), crypto))
        assertTrue(LockoutManager.verifyOverrideKey(verifierCipher, norm1, crypto))
        assertTrue(LockoutManager.verifyOverrideKey(verifierCipher, keyFile, crypto))

        // Also verifies cleanly when wrapped inside OverrideFileJson
        val wrappedOverrideFile = OverrideFileJson(
            schema = OVERRIDE_SCHEMA_V1,
            salt = "",
            verifier = verifierCipher,
            createdAt = 1_760_000_000_000L,
            updatedAt = 1_760_000_000_000L,
        ).toJsonString()
        assertTrue(LockoutManager.verifyOverrideKey(wrappedOverrideFile, key1, crypto))

        // Rejects wrong, truncated, malformed, or rotated keys
        assertFalse(LockoutManager.verifyOverrideKey(verifierCipher, key2, crypto))
        assertFalse(LockoutManager.verifyOverrideKey(verifierCipher, key1.dropLast(2), crypto))
        assertFalse(LockoutManager.verifyOverrideKey(verifierCipher, "not-a-key", crypto))
        assertFalse(LockoutManager.verifyOverrideKey("corrupted-cipher", key1, crypto))

        val rotatedVerifier = LockoutManager.createOverrideVerifier(key2, crypto)
        assertFalse(LockoutManager.verifyOverrideKey(rotatedVerifier, key1, crypto))
        assertTrue(LockoutManager.verifyOverrideKey(rotatedVerifier, key2, crypto))
    }

    @Test
    fun duressPasswordValidationVerificationDomainSeparationAndSilentWipe() = runBlocking {
        val masterPw = "RealMasterPassword!99"
        val duressPw = "PanicDuressCode#42"

        // Validation rules: >= 4 chars, not 16 digits, must differ from Master Password
        assertNotNull(LockoutManager.validateDuressPassword("abc", masterPw))
        assertNotNull(LockoutManager.validateDuressPassword("1234567890123456", masterPw))
        assertNotNull(LockoutManager.validateDuressPassword(masterPw, masterPw))
        assertNull(LockoutManager.validateDuressPassword(duressPw, masterPw))

        assertThrowsIllegalArgument {
            LockoutManager.createDuressVerifier(masterPw, crypto, masterPassword = masterPw)
        }
        assertThrowsIllegalArgument {
            LockoutManager.createDuressVerifier("123", crypto)
        }

        val duressCipher = LockoutManager.createDuressVerifier(duressPw, crypto, masterPassword = masterPw)
        assertFalse(duressCipher.contains(duressPw))
        assertFalse(duressCipher.contains("enotesmgr-duress-wipe"))

        assertTrue(LockoutManager.verifyDuressPassword(duressCipher, duressPw, crypto))
        assertFalse(LockoutManager.verifyDuressPassword(duressCipher, masterPw, crypto))
        assertFalse(LockoutManager.verifyDuressPassword(duressCipher, "$duressPw ", crypto))
        assertFalse(LockoutManager.verifyDuressPassword(duressCipher, "", crypto))
        assertFalse(LockoutManager.verifyDuressPassword(null, duressPw, crypto))
        assertFalse(LockoutManager.verifyDuressPassword("corrupted-cipher", duressPw, crypto))

        // Strict cross-purpose domain separation: override verifier != duress verifier
        val sharedKey = LockoutManager.generateOverrideKey()
        val sharedNorm = LockoutManager.normalizeOverrideKey(sharedKey)
        val overrideCipher = LockoutManager.createOverrideVerifier(sharedKey, crypto)
        val duressFromSameSecret = LockoutManager.createDuressVerifier(sharedNorm, crypto)
        assertFalse(LockoutManager.verifyDuressPassword(overrideCipher, sharedNorm, crypto))
        assertFalse(LockoutManager.verifyOverrideKey(duressFromSameSecret, sharedKey, crypto))

        // Silent local wipe executes all local cleanup steps even if one throws & never mentions duress
        val wipedSteps = mutableListOf<String>()
        val wipeResult = LockoutManager.executeDuressSilentWipe(
            wipeLocalVault = { wipedSteps.add("room_and_keystore") },
            clearLockoutStates = { throw IllegalStateException("simulated transient failure") },
            clearOverrideAuth = { wipedSteps.add("override_auth") },
            clearClipboard = { wipedSteps.add("clipboard") },
            wipeEphemeralFiles = { wipedSteps.add("ephemeral_files") },
        )
        assertTrue(wipeResult.wiped)
        assertEquals(1, wipeResult.stepFailures)
        assertEquals(LockoutManager.NEUTRAL_DURESS_MESSAGE, wipeResult.neutralMessage)
        assertFalse(wipeResult.neutralMessage.contains("duress", ignoreCase = true))
        assertFalse(wipeResult.neutralMessage.contains("wipe", ignoreCase = true))
        assertEquals(listOf("room_and_keystore", "override_auth", "clipboard", "ephemeral_files"), wipedSteps)
    }

    // =========================================================================
    // 4. DeviceConsolePolicy (v18 Strict PC-Only Admin Console & Revocation)
    // =========================================================================

    @Test
    fun androidStrictlyBlocksAdminConsoleByDefaultEvenWithSpoofedFlags() {
        val pcAdminSettings = SettingsJson(
            adminDeviceIds = listOf("brw-pc-admin", "brw-android-injected"),
            trustedDevices = mapOf(
                "dev-pc-admin" to TrustedDeviceEntry(
                    label = "Home PC · Chrome",
                    platform = "Windows PC",
                    isMobile = false,
                    trustedAt = 1_000L,
                    lastSyncAt = 2_000L,
                    epoch = 1,
                    revokedAt = null,
                    browserDeviceId = "brw-pc-admin",
                ),
                "dev-android" to TrustedDeviceEntry(
                    label = "Android Native · Pixel 9",
                    platform = "Android",
                    isMobile = true,
                    trustedAt = 1_100L,
                    lastSyncAt = 2_100L,
                    epoch = 1,
                    revokedAt = null,
                    browserDeviceId = "brw-android-injected",
                ),
            ),
        )

        // Android ALWAYS blocked — even when unconfigured, even when isMobileClient=false, even if ID is in adminDeviceIds!
        val unconfiguredAndroid = DeviceConsolePolicy.evaluateAdminAccess(
            settings = SettingsJson(),
            browserDeviceId = "brw-android",
            isAndroidPlatform = true,
            isMobileClient = false,
        )
        assertEquals(AdminAccessDecision.BLOCKED_MOBILE, unconfiguredAndroid.decision)
        assertFalse(unconfiguredAndroid.allowed)
        assertEquals("mobile_blocked_unconfigured", unconfiguredAndroid.mode)
        assertTrue(unconfiguredAndroid.message.contains(DeviceConsolePolicy.PC_ADMIN_CONSOLE_URL))

        val injectedAndroid = DeviceConsolePolicy.evaluateAdminAccess(
            settings = pcAdminSettings,
            browserDeviceId = "brw-android-injected",
            trustedDeviceId = "dev-android",
            isAndroidPlatform = true,
            isMobileClient = false,
        )
        assertEquals(AdminAccessDecision.BLOCKED_MOBILE, injectedAndroid.decision)
        assertFalse(injectedAndroid.allowed)
        assertFalse(injectedAndroid.canDesignateThisDevice)

        // Android can NEVER persist itself into admin_device_ids
        val designateAttempt = DeviceConsolePolicy.designateAdminDevice(
            settings = SettingsJson(),
            browserDeviceId = "brw-android",
            isAndroidPlatform = true,
        )
        assertFalse(designateAttempt.ok)
        assertEquals("android_cannot_be_admin", designateAttempt.reason)

        // Cross-platform Web policy parity (isAndroidPlatform = false): designated PC allowed, desktop-site spoof blocked
        val pcAccess = DeviceConsolePolicy.evaluateAdminAccess(
            settings = pcAdminSettings,
            browserDeviceId = "brw-pc-admin",
            trustedDeviceId = "dev-pc-admin",
            isAndroidPlatform = false,
            isMobileClient = false,
        )
        assertEquals(AdminAccessDecision.ALLOWED_ADMIN, pcAccess.decision)
        assertTrue(pcAccess.allowed)
        assertTrue(pcAccess.isDesignatedAdmin)

        val spoofedNonAdmin = DeviceConsolePolicy.evaluateAdminAccess(
            settings = pcAdminSettings,
            browserDeviceId = "brw-unknown-phone",
            isAndroidPlatform = false,
            isMobileClient = false,
        )
        assertEquals(AdminAccessDecision.BLOCKED_LOCKED_TO_ADMIN, spoofedNonAdmin.decision)
        assertFalse(spoofedNonAdmin.allowed)
    }

    @Test
    fun escapeHatchUnlocksTemporarilyViaRecoveryCodeOrOverrideKeyAndExpiresOnLock() {
        var nowMs = 1_760_000_000_000L
        val session = EscapeHatchSession(clock = { nowMs }, maxSessionTtlMs = 60_000L)
        val settings = SettingsJson(adminDeviceIds = listOf("brw-pc-admin"))
        val expectedFilePwd = "file-password-secret-uuid".toCharArray()

        // Invalid format & wrong recovery code stay blocked
        assertFalse(
            session.unlockWithRecoveryCode("not-16-digits", expectedFilePwd) { "file-password-secret-uuid" },
        )
        assertFalse(
            session.unlockWithRecoveryCode("1234567890123456", expectedFilePwd) { "wrong-file-password" },
        )
        assertFalse(session.isUnlocked())

        // Valid 16-digit recovery code (spaced/hyphenated) unlocks volatile RAM session
        assertTrue(
            session.unlockWithRecoveryCode("1234-5678-9012-3456", expectedFilePwd) { clean ->
                if (clean == "1234567890123456") "file-password-secret-uuid" else null
            },
        )
        assertTrue(session.isUnlocked())
        assertEquals(EscapeHatchMethod.RECOVERY_CODE, session.activeMethod())

        val hatchAccess = DeviceConsolePolicy.evaluateAdminAccess(
            settings = settings,
            escapeHatchSession = session,
            isAndroidPlatform = true,
        )
        assertEquals(AdminAccessDecision.ALLOWED_ESCAPE_HATCH, hatchAccess.decision)
        assertTrue(hatchAccess.allowed)
        assertFalse(hatchAccess.canDesignateThisDevice) // Android NEVER persists to admin_device_ids

        // Lock / background invalidates Escape Hatch immediately
        session.invalidate()
        assertFalse(session.isUnlocked())
        assertEquals(
            AdminAccessDecision.BLOCKED_MOBILE,
            DeviceConsolePolicy.evaluateAdminAccess(settings = settings, escapeHatchSession = session).decision,
        )

        // Local Override Key & .key file unlock Escape Hatch, and TTL expiration auto-invalidates
        val overrideKey = LockoutManager.generateOverrideKey()
        val keyFileText = LockoutManager.buildOverrideKeyFileContent(overrideKey)
        val overrideCipher = LockoutManager.createOverrideVerifier(overrideKey, crypto)

        assertFalse(session.unlockWithOverrideKey(overrideCipher, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-2222-3333", crypto))
        assertTrue(session.unlockWithOverrideKey(overrideCipher, keyFileText, crypto))
        assertEquals(EscapeHatchMethod.OVERRIDE_KEY, session.activeMethod())

        // Advance clock past TTL -> auto-expired
        nowMs += 61_000L
        assertFalse(session.isUnlocked())
        assertNull(session.activeMethod())
    }

    @Test
    fun trustedDeviceMutationsRevocationSelfProtectionAntiResurrectionPruningAndCap() {
        val base = SettingsJson(
            app_theme = "Dark",
            extraFields = mapOf("pc_future_flag" to JsonPrimitive("keep-me")),
        )

        // Register PC Admin + Work Laptop + Android Phone
        var s = DeviceConsolePolicy.registerOrTouchTrustedDevice(
            settings = base,
            deviceId = "dev-home-pc",
            browserDeviceId = "brw-home-pc",
            label = "Windows PC · Chrome",
            platform = "Windows PC",
            isMobile = false,
            epoch = 0,
            nowMs = 1_000L,
        )
        s = DeviceConsolePolicy.designateAdminDevice(
            settings = s,
            browserDeviceId = "brw-home-pc",
            isAndroidPlatform = false,
        ).settings!!
        s = DeviceConsolePolicy.registerOrTouchTrustedDevice(
            settings = s,
            deviceId = "dev-work-mac",
            browserDeviceId = "brw-work-mac",
            label = "Mac · Chrome",
            platform = "Mac",
            isMobile = false,
            epoch = 0,
            nowMs = 2_000L,
        )
        s = DeviceConsolePolicy.registerCurrentAndroidDevice(
            settings = s,
            deviceId = "dev-pixel-9",
            browserDeviceId = "brw-pixel-9",
            model = "Pixel 9",
            manufacturer = "Google",
            apiLevel = 35,
            epoch = 0,
            nowMs = 3_000L,
        )

        assertEquals(true, s.trustedDevices["dev-pixel-9"]?.isMobile)
        assertEquals("Android", s.trustedDevices["dev-pixel-9"]?.platform)
        assertEquals("Android Native · Google Pixel 9 (API 35)", s.trustedDevices["dev-pixel-9"]?.label)
        assertEquals(JsonPrimitive("keep-me"), s.extraFields["pc_future_flag"])

        // User rename preserved across subsequent touches unless forceLabel=true
        assertEquals("DailyPixel", DeviceConsolePolicy.sanitizeDeviceLabel("Daily\u0007Pixel"))
        val renamed = DeviceConsolePolicy.renameTrustedDevice(s, "dev-pixel-9", "  My\tDaily\nPixel\u0007  ")
        assertTrue(renamed.ok)
        assertEquals("My Daily Pixel", renamed.label)
        val touched = DeviceConsolePolicy.registerCurrentAndroidDevice(
            settings = renamed.settings!!,
            deviceId = "dev-pixel-9",
            browserDeviceId = "brw-pixel-9",
            model = "Pixel 9",
            nowMs = 3_500L,
        )
        assertEquals("My Daily Pixel", touched.trustedDevices["dev-pixel-9"]?.label)
        assertEquals(3_000L, touched.trustedDevices["dev-pixel-9"]?.trustedAt)
        assertEquals(3_500L, touched.trustedDevices["dev-pixel-9"]?.lastSyncAt)
        s = touched

        // Self-revocation blocked by default, permitted only with explicit confirmation
        val selfBlock = DeviceConsolePolicy.revokeSingleDevice(
            settings = s,
            targetDeviceId = "dev-home-pc",
            actorDeviceId = "dev-home-pc",
            actorBrowserDeviceId = "brw-home-pc",
            nowMs = 4_000L,
        )
        assertFalse(selfBlock.ok)
        assertEquals("cannot_revoke_self", selfBlock.reason)

        val selfConfirmed = DeviceConsolePolicy.revokeSingleDevice(
            settings = s,
            targetDeviceId = "dev-home-pc",
            actorDeviceId = "dev-home-pc",
            allowSelfRevocation = true,
            nowMs = 4_000L,
        )
        assertTrue(selfConfirmed.ok)

        // Targeted single-device revoke kills ONLY lost phone WITHOUT bumping device_epoch
        val singleRev = DeviceConsolePolicy.revokeSingleDevice(
            settings = s,
            targetDeviceId = "dev-pixel-9",
            actorDeviceId = "dev-home-pc",
            actorBrowserDeviceId = "brw-home-pc",
            nowMs = 4_000L,
        )
        assertTrue(singleRev.ok)
        s = singleRev.settings!!
        assertNull(s.device_epoch)
        assertTrue(
            DeviceConsolePolicy.evaluateLocalDeviceRevocation(s, "dev-pixel-9", "brw-pixel-9", 0).revoked,
        )
        assertFalse(
            DeviceConsolePolicy.evaluateLocalDeviceRevocation(s, "dev-home-pc", "brw-home-pc", 0).revoked,
        )
        assertFalse(
            DeviceConsolePolicy.evaluateLocalDeviceRevocation(s, "dev-work-mac", "brw-work-mac", 0).revoked,
        )

        // Anti-resurrection: revoked phone CANNOT clear its own revokedAt or erase its tombstone (even 100 days later!)
        val hijack = DeviceConsolePolicy.registerOrTouchTrustedDevice(
            settings = s,
            deviceId = "dev-pixel-9",
            label = "Hijacked",
            nowMs = 4_000L + 100L * 24L * 60L * 60L * 1000L,
        )
        assertEquals(4_000L, hijack.trustedDevices["dev-pixel-9"]?.revokedAt)
        val eraseAttempt = DeviceConsolePolicy.removeOwnDeviceRecord(hijack, "dev-pixel-9")
        assertEquals(4_000L, eraseAttempt.trustedDevices["dev-pixel-9"]?.revokedAt)

        // Global revokeAllOtherDevices bumps device_epoch & keeps active Home PC trusted
        val globalRev = DeviceConsolePolicy.revokeAllOtherDevices(
            settings = s,
            keepDeviceId = "dev-home-pc",
            actorBrowserDeviceId = "brw-home-pc",
            keepCurrentTrusted = true,
            nowMs = 5_000L,
        )
        assertTrue(globalRev.ok)
        assertEquals(1, globalRev.nextEpoch)
        val afterGlobal = globalRev.settings!!
        assertEquals(1, afterGlobal.device_epoch)
        assertEquals("epoch", DeviceConsolePolicy.evaluateLocalDeviceRevocation(afterGlobal, "dev-work-mac", "brw-work-mac", 0).reason)
        assertFalse(DeviceConsolePolicy.evaluateLocalDeviceRevocation(afterGlobal, "dev-home-pc", "brw-home-pc", 1).revoked)

        // Console listing sort: current -> active by lastSyncAt desc -> revoked by revokedAt desc
        val sorted = DeviceConsolePolicy.listConsoleDevices(
            settings = afterGlobal,
            localTrustedDeviceId = "dev-home-pc",
            localBrowserDeviceId = "brw-home-pc",
        )
        assertEquals("dev-home-pc", sorted.first().deviceId)
        assertTrue(sorted.first().isCurrent)
        assertTrue(sorted.first().isAdmin)
        assertTrue(sorted.drop(1).all { it.isRevoked && !it.isAdmin })

        // Surrogate-pair-safe 48-char label truncation
        val emojiBoundary = "A".repeat(47) + "\uD83D\uDCF1Phone"
        assertEquals("A".repeat(47), DeviceConsolePolicy.sanitizeDeviceLabel(emojiBoundary))

        // 90-day tombstone pruning & 30-device registry cap preserving active admins
        val tNow = 1_700_000_000_000L
        val capMap = LinkedHashMap<String, TrustedDeviceEntry>()
        capMap["admin-1"] = TrustedDeviceEntry(label = "Admin", platform = "Windows PC", isMobile = false, trustedAt = 1L, lastSyncAt = 1L, epoch = 1, revokedAt = null)
        capMap["rev-expired"] = TrustedDeviceEntry(label = "Old", platform = "Android", isMobile = true, trustedAt = 1L, lastSyncAt = 2L, epoch = 1, revokedAt = tNow - DeviceConsolePolicy.REVOKED_TOMBSTONE_TTL_MS - 1L)
        capMap["rev-recent"] = TrustedDeviceEntry(label = "Recent Rev", platform = "Android", isMobile = true, trustedAt = 2L, lastSyncAt = 5_000L, epoch = 1, revokedAt = tNow - 5_000L)
        for (i in 0 until 28) {
            capMap["dev-${i.toString().padStart(2, '0')}"] = TrustedDeviceEntry(
                label = "Dev $i",
                platform = "Android",
                isMobile = true,
                trustedAt = 50L + i,
                lastSyncAt = 100L + i,
                epoch = 1,
                revokedAt = null,
            )
        }
        val cappedSettings = DeviceConsolePolicy.registerOrTouchTrustedDevice(
            settings = SettingsJson(adminDeviceIds = listOf("admin-1"), trustedDevices = capMap),
            deviceId = "dev-new-31",
            label = "New Device",
            nowMs = tNow,
        )
        assertEquals(DeviceConsolePolicy.MAX_TRUSTED_DEVICES_REGISTRY, cappedSettings.trustedDevices.size)
        assertFalse("rev-expired" in cappedSettings.trustedDevices)
        assertFalse("rev-recent" in cappedSettings.trustedDevices)
        assertTrue("admin-1" in cappedSettings.trustedDevices)
        assertTrue("dev-new-31" in cappedSettings.trustedDevices)

        // Adding another device when 0 revoked tombstones remain evicts oldest non-admin (dev-00), NEVER active admin-1!
        val cappedSettings2 = DeviceConsolePolicy.registerOrTouchTrustedDevice(
            settings = cappedSettings,
            deviceId = "dev-new-32",
            label = "New Device 2",
            nowMs = tNow + 1L,
        )
        assertEquals(DeviceConsolePolicy.MAX_TRUSTED_DEVICES_REGISTRY, cappedSettings2.trustedDevices.size)
        assertFalse("dev-00" in cappedSettings2.trustedDevices)
        assertTrue("admin-1" in cappedSettings2.trustedDevices)
        assertTrue("dev-new-32" in cappedSettings2.trustedDevices)

        // Zero-byte fresh settings.json parity: register -> removeOwnDeviceRecord omits trusted_devices
        val fresh = SettingsJson()
        val withOne = DeviceConsolePolicy.registerOrTouchTrustedDevice(fresh, deviceId = "dev-only", label = "Phone", nowMs = 1_000L)
        val backToFresh = DeviceConsolePolicy.removeOwnDeviceRecord(withOne, "dev-only")
        assertEquals(fresh.toCanonicalJsonString(), backToFresh.toCanonicalJsonString())
    }

    @Test
    fun v18ReTrustHistoricalBrowserDeviceIdTombstoneDoesNotFalselyRevokeActiveDevice() {
        // Phone initially trusted as dev-phone-old (browserDeviceId = brw-pixel-9) and revoked by PC
        val settingsWithOldRevokedAndNewActive = SettingsJson(
            device_epoch = 1,
            trustedDevices = mapOf(
                "dev-phone-old" to TrustedDeviceEntry(
                    label = "Pixel 9 (Old Trust)",
                    platform = "Android",
                    isMobile = true,
                    trustedAt = 1_000L,
                    lastSyncAt = 2_000L,
                    epoch = 1,
                    revokedAt = 5_000L,
                    browserDeviceId = "brw-pixel-9",
                ),
            ),
        )

        // Before re-trust: old deviceId AND browserDeviceId-only check are BOTH revoked
        val oldCheck = DeviceConsolePolicy.evaluateLocalDeviceRevocation(
            settings = settingsWithOldRevokedAndNewActive,
            localDeviceId = "dev-phone-old",
            localBrowserDeviceId = "brw-pixel-9",
            localDeviceEpoch = 1,
        )
        assertTrue(oldCheck.revoked)
        assertEquals("device_revoked", oldCheck.reason)
        assertEquals(5_000L, oldCheck.revokedAt)

        // Phone wipes local vault, re-authenticates online, and registers fresh dev-phone-new
        val reTrustedSettings = DeviceConsolePolicy.registerCurrentAndroidDevice(
            settings = settingsWithOldRevokedAndNewActive,
            deviceId = "dev-phone-new",
            browserDeviceId = "brw-pixel-9",
            model = "Pixel 9",
            epoch = 1,
            nowMs = 9_000L,
            freshReTrust = true,
        )

        // Newly re-trusted active dev-phone-new MUST NOT falsely trip on historical dev-phone-old tombstone!
        val newDeviceCheck = DeviceConsolePolicy.evaluateLocalDeviceRevocation(
            settings = reTrustedSettings,
            localDeviceId = "dev-phone-new",
            localBrowserDeviceId = "brw-pixel-9",
            localDeviceEpoch = 1,
        )
        assertFalse(
            "Active re-trusted deviceId must not falsely trigger revocation from older same-browser tombstone",
            newDeviceCheck.revoked,
        )
        assertNull(newDeviceCheck.reason)

        // Meanwhile, a stolen clone still holding dev-phone-old MUST STILL be revoked!
        val staleCloneCheck = DeviceConsolePolicy.evaluateLocalDeviceRevocation(
            settings = reTrustedSettings,
            localDeviceId = "dev-phone-old",
            localBrowserDeviceId = "brw-pixel-9",
            localDeviceEpoch = 1,
        )
        assertTrue(staleCloneCheck.revoked)
        assertEquals("device_revoked", staleCloneCheck.reason)
        assertEquals(5_000L, staleCloneCheck.revokedAt)

        // Also verify freshReTrust clears any legacy tombstone keyed literally by browserDeviceId
        val legacyKeyedSettings = SettingsJson(
            device_epoch = 1,
            trustedDevices = mapOf(
                "brw-pixel-9" to TrustedDeviceEntry(
                    label = "Legacy Keyed",
                    platform = "Android",
                    isMobile = true,
                    trustedAt = 1_000L,
                    lastSyncAt = 1_500L,
                    epoch = 1,
                    revokedAt = 3_000L,
                ),
            ),
        )
        val afterLegacyReTrust = DeviceConsolePolicy.registerCurrentAndroidDevice(
            settings = legacyKeyedSettings,
            deviceId = "dev-phone-fresh",
            browserDeviceId = "brw-pixel-9",
            model = "Pixel 9",
            epoch = 1,
            nowMs = 10_000L,
            freshReTrust = true,
        )
        assertFalse(
            DeviceConsolePolicy.evaluateLocalDeviceRevocation(
                settings = afterLegacyReTrust,
                localDeviceId = "dev-phone-fresh",
                localBrowserDeviceId = "brw-pixel-9",
                localDeviceEpoch = 1,
            ).revoked,
        )
    }

    // =========================================================================
    // Test Assertion Helpers
    // =========================================================================

    private fun assertThrowsBackupException(expectedPattern: String, block: () -> Unit) {
        try {
            block()
            fail("Expected VaultBackupException matching /$expectedPattern/")
        } catch (e: VaultBackupException) {
            val regex = Regex(expectedPattern, RegexOption.IGNORE_CASE)
            assertTrue(
                "Unexpected VaultBackupException message: '${e.message}' (expected /$expectedPattern/)",
                regex.containsMatchIn(e.message.orEmpty()),
            )
        }
    }

    private fun assertThrowsCsvException(expectedPattern: String, block: () -> Unit) {
        try {
            block()
            fail("Expected CsvImportException matching /$expectedPattern/")
        } catch (e: CsvImportException) {
            val regex = Regex(expectedPattern, RegexOption.IGNORE_CASE)
            assertTrue(
                "Unexpected CsvImportException message: '${e.message}' (expected /$expectedPattern/)",
                regex.containsMatchIn(e.message.orEmpty()),
            )
        }
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            fail("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
