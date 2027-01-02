package com.ddastoor.enotesmgr.data.local

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Transaction
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

internal const val PRIMARY_ROW_ID: String = "primary"

/**
 * Trusted-device metadata row stored in Room.
 * Primary key `id` holds the account slot key (`"primary"` or `"acct:<uuid>"`).
 * Security invariant: NEVER stores plaintext note names, note bodies, tags, pins, or Google OAuth tokens.
 * `wrappedConfigCipher`, `wrappedSettingsCipher`, and `duressCipher` hold Libsodium ciphertexts
 * double-wrapped via `BlobProtector`.
 */
@Entity(tableName = "device_meta")
data class DeviceMetaEntity(
    @PrimaryKey val id: String = PRIMARY_ROW_ID,
    val schemaVersion: Int = 1,
    val accountEmail: String,
    val username: String,
    val fullName: String,
    val lastSyncAt: Long,
    val ttlDays: Int,
    val maxFileMb: Int,
    val deviceEpoch: Int,
    val failedMasterAttempts: Int,
    val failedTotpAttempts: Int,
    val totpEnabledHint: Boolean,
    val wrappedConfigCipher: String,
    val wrappedSettingsCipher: String?,
    val biometricWrappedFilePassword: String?,
    val biometricIv: String?,
    val updatedAt: Long,
    val deviceId: String? = null,
    val deviceLabel: String? = null,
    @ColumnInfo(defaultValue = "'all'")
    val offlineCacheScope: String = "all",
    @ColumnInfo(defaultValue = "0")
    val offlineEditOutbox: Boolean = false,
    @ColumnInfo(defaultValue = "5")
    val maxFailedAttempts: Int = 5,
    val duressCipher: String? = null,
)

/**
 * Encrypted vault manifest row stored in Room (keyed by account slot `id`).
 * Holds ONLY a single `BlobProtector`-wrapped Libsodium `encryptVerified` ciphertext containing
 * note names, Drive IDs, appProperties, sync metadata, and opaque local blob UUIDs.
 */
@Entity(tableName = "vault_manifest")
data class VaultManifestEntity(
    @PrimaryKey val id: String = PRIMARY_ROW_ID,
    val wrappedManifestCipher: String,
    val updatedAt: Long,
)

/**
 * Device-local Android security preferences & persistent local key-value slots
 * (e.g., `"primary"` security toggles, `"browser_device_id"`, `"active_account_key"`,
 * `"override_auth:<accountKey>"`, `"override_auth:email:<email>"`). Never synced to Google Drive.
 */
@Entity(tableName = "local_prefs")
data class LocalPrefsEntity(
    @PrimaryKey val id: String = PRIMARY_ROW_ID,
    val requireMasterWithBiometrics: Boolean = false,
    val blockOnRootTamper: Boolean = false,
    val prefValue: String? = null,
)

/**
 * Double-encrypted offline edit outbox queue row.
 * `wrappedPayload` holds a `BlobProtector`-wrapped Libsodium `encryptVerified` ciphertext
 * so zero plaintext note names or note contents ever touch SQLite.
 */
@Entity(
    tableName = "offline_outbox",
    indices = [Index(value = ["accountKey"], name = "index_offline_outbox_accountKey")],
)
data class OfflineOutboxEntity(
    @PrimaryKey val opId: String,
    val accountKey: String,
    val noteId: String,
    val opType: String,
    val wrappedPayload: String,
    val createdAt: Long,
    val updatedAt: Long,
)

/**
 * Decoupled brute-force lockout & intrusion state row per account slot.
 * Intentionally separated from `device_meta` so lockout flags, cooldowns, and intrusion
 * timestamps survive local offline vault wipes (`forgetDevice`).
 */
@Entity(tableName = "lockout_state")
data class LockoutStateEntity(
    @PrimaryKey val accountKey: String = PRIMARY_ROW_ID,
    val failedCount: Int = 0,
    val locked: Boolean = false,
    val cooldownUntil: Long = 0L,
    val lockedAt: Long? = null,
    val lastFailedAt: Long? = null,
    val failedTimestampsJson: String = "[]",
)

/**
 * Double-encrypted crash-recovery edit draft row for standard (non-sensitive) notes.
 * Sensitive Notes are strictly excluded and never persisted here.
 */
@Entity(
    tableName = "edit_drafts",
    indices = [Index(value = ["accountKey"], name = "index_edit_drafts_accountKey")],
)
data class EditDraftEntity(
    @PrimaryKey val draftKey: String,
    val accountKey: String,
    val noteId: String,
    val updatedAt: Long,
    val wrappedCipher: String,
)

/**
 * Zero-secret local schedule for opt-in daily Expiry Radar notifications (#3).
 * Security invariant: stores ONLY `(dueDateEpochDay, itemCount)` — STRICTLY ZERO note titles,
 * labels, IDs, or decrypted metadata!
 */
@Entity(tableName = "expiry_notification_schedule")
data class ExpiryScheduleEntity(
    @PrimaryKey val dueDateEpochDay: Long,
    val itemCount: Int,
)

/**
 * Double-encrypted offline passkeys cache row stored in Room per account slot (#15).
 * Security invariant: `wrappedPasskeysCipher` holds ONLY a `BlobProtector`-wrapped Libsodium
 * `encryptVerified` ciphertext of `Config/passkeys.json` — strictly ZERO plaintext `privateKeyPkcs8`,
 * `rpId`, `userName`, or credential IDs ever touch SQLite. Wiped on `forgetDevice`.
 */
@Entity(tableName = "passkeys_cache")
data class PasskeysCacheEntity(
    @PrimaryKey val accountKey: String = PRIMARY_ROW_ID,
    val wrappedPasskeysCipher: String,
    val updatedAt: Long,
)

@Dao
interface DeviceMetaDao {
    @Query("SELECT * FROM device_meta WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): DeviceMetaEntity?

    @Query("SELECT * FROM device_meta WHERE id = :accountKey LIMIT 1")
    suspend fun getById(accountKey: String): DeviceMetaEntity?

    @Query("SELECT * FROM device_meta")
    suspend fun getAll(): List<DeviceMetaEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: DeviceMetaEntity)

    @Query("DELETE FROM device_meta WHERE id = :accountKey")
    suspend fun deleteById(accountKey: String)

    @Query("DELETE FROM device_meta")
    suspend fun clear()
}

@Dao
interface VaultManifestDao {
    @Query("SELECT * FROM vault_manifest WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): VaultManifestEntity?

    @Query("SELECT * FROM vault_manifest WHERE id = :accountKey LIMIT 1")
    suspend fun getById(accountKey: String): VaultManifestEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: VaultManifestEntity)

    @Query("DELETE FROM vault_manifest WHERE id = :accountKey")
    suspend fun deleteById(accountKey: String)

    @Query("DELETE FROM vault_manifest")
    suspend fun clear()
}

@Dao
interface LocalPrefsDao {
    @Query("SELECT * FROM local_prefs WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): LocalPrefsEntity?

    @Query("SELECT * FROM local_prefs WHERE id = :id LIMIT 1")
    suspend fun getById(id: String): LocalPrefsEntity?

    @Query("SELECT * FROM local_prefs")
    suspend fun getAll(): List<LocalPrefsEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: LocalPrefsEntity)

    @Query("DELETE FROM local_prefs WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM local_prefs")
    suspend fun clear()
}

@Dao
interface OfflineOutboxDao {
    @Query("SELECT * FROM offline_outbox WHERE accountKey = :accountKey ORDER BY createdAt ASC, opId ASC")
    suspend fun getByAccount(accountKey: String): List<OfflineOutboxEntity>

    @Query("SELECT COUNT(*) FROM offline_outbox WHERE accountKey = :accountKey")
    suspend fun countByAccount(accountKey: String): Int

    @Query("SELECT * FROM offline_outbox ORDER BY createdAt ASC, opId ASC")
    suspend fun getAll(): List<OfflineOutboxEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: OfflineOutboxEntity)

    @Query("DELETE FROM offline_outbox WHERE opId = :opId")
    suspend fun deleteById(opId: String)

    @Query("DELETE FROM offline_outbox WHERE accountKey = :accountKey")
    suspend fun deleteByAccount(accountKey: String)

    @Query("DELETE FROM offline_outbox")
    suspend fun clear()
}

@Dao
interface LockoutStateDao {
    @Query("SELECT * FROM lockout_state WHERE accountKey = :accountKey LIMIT 1")
    suspend fun getByAccount(accountKey: String): LockoutStateEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: LockoutStateEntity)

    @Query("DELETE FROM lockout_state WHERE accountKey = :accountKey")
    suspend fun deleteByAccount(accountKey: String)

    @Query("DELETE FROM lockout_state")
    suspend fun clear()
}

@Dao
interface EditDraftDao {
    @Query("SELECT * FROM edit_drafts WHERE draftKey = :draftKey LIMIT 1")
    suspend fun getByKey(draftKey: String): EditDraftEntity?

    @Query("SELECT * FROM edit_drafts WHERE accountKey = :accountKey ORDER BY updatedAt DESC")
    suspend fun getByAccount(accountKey: String): List<EditDraftEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: EditDraftEntity)

    @Query("DELETE FROM edit_drafts WHERE draftKey = :draftKey")
    suspend fun deleteByKey(draftKey: String)

    @Query("DELETE FROM edit_drafts WHERE accountKey = :accountKey")
    suspend fun deleteByAccount(accountKey: String)

    @Query("DELETE FROM edit_drafts")
    suspend fun clear()
}

@Dao
interface ExpiryScheduleDao {
    @Query("SELECT * FROM expiry_notification_schedule ORDER BY dueDateEpochDay ASC")
    suspend fun getAll(): List<ExpiryScheduleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entries: List<ExpiryScheduleEntity>)

    @Query("DELETE FROM expiry_notification_schedule")
    suspend fun clear()

    @Transaction
    suspend fun replaceAll(entries: List<ExpiryScheduleEntity>) {
        clear()
        if (entries.isNotEmpty()) {
            upsertAll(entries)
        }
    }
}

@Dao
interface PasskeysCacheDao {
    @Query("SELECT * FROM passkeys_cache WHERE accountKey = :accountKey LIMIT 1")
    suspend fun getPasskeysCache(accountKey: String): PasskeysCacheEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertPasskeysCache(entity: PasskeysCacheEntity)

    @Query("DELETE FROM passkeys_cache WHERE accountKey = :accountKey")
    suspend fun deletePasskeysCache(accountKey: String)

    @Query("DELETE FROM passkeys_cache")
    suspend fun clearAllPasskeysCache()
}

@Database(
    entities = [
        DeviceMetaEntity::class,
        VaultManifestEntity::class,
        LocalPrefsEntity::class,
        OfflineOutboxEntity::class,
        LockoutStateEntity::class,
        EditDraftEntity::class,
        ExpiryScheduleEntity::class,
        PasskeysCacheEntity::class,
    ],
    version = 4,
    exportSchema = false,
)
abstract class LocalVaultDatabase : RoomDatabase() {
    abstract fun deviceMetaDao(): DeviceMetaDao
    abstract fun vaultManifestDao(): VaultManifestDao
    abstract fun localPrefsDao(): LocalPrefsDao
    abstract fun offlineOutboxDao(): OfflineOutboxDao
    abstract fun lockoutStateDao(): LockoutStateDao
    abstract fun editDraftDao(): EditDraftDao
    abstract fun expiryScheduleDao(): ExpiryScheduleDao
    abstract fun passkeysCacheDao(): PasskeysCacheDao

    companion object {
        const val DB_NAME: String = "enotesmgr_local_vault.db"

        /**
         * Lossless Room v1 → v2 migration preserving all existing trusted-device metadata,
         * encrypted manifests, and local security preferences while adding Phase 3–5 columns
         * and decoupled `offline_outbox`, `lockout_state`, and `edit_drafts` tables.
         */
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `device_meta` ADD COLUMN `deviceId` TEXT")
                db.execSQL("ALTER TABLE `device_meta` ADD COLUMN `deviceLabel` TEXT")
                db.execSQL(
                    "ALTER TABLE `device_meta` ADD COLUMN `offlineCacheScope` TEXT NOT NULL DEFAULT 'all'",
                )
                db.execSQL(
                    "ALTER TABLE `device_meta` ADD COLUMN `offlineEditOutbox` INTEGER NOT NULL DEFAULT 0",
                )
                db.execSQL(
                    "ALTER TABLE `device_meta` ADD COLUMN `maxFailedAttempts` INTEGER NOT NULL DEFAULT 5",
                )
                db.execSQL("ALTER TABLE `device_meta` ADD COLUMN `duressCipher` TEXT")

                db.execSQL("ALTER TABLE `local_prefs` ADD COLUMN `prefValue` TEXT")

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `offline_outbox` (
                        `opId` TEXT NOT NULL,
                        `accountKey` TEXT NOT NULL,
                        `noteId` TEXT NOT NULL,
                        `opType` TEXT NOT NULL,
                        `wrappedPayload` TEXT NOT NULL,
                        `createdAt` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`opId`)
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_offline_outbox_accountKey` ON `offline_outbox` (`accountKey`)",
                )

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `lockout_state` (
                        `accountKey` TEXT NOT NULL,
                        `failedCount` INTEGER NOT NULL,
                        `locked` INTEGER NOT NULL,
                        `cooldownUntil` INTEGER NOT NULL,
                        `lockedAt` INTEGER,
                        `lastFailedAt` INTEGER,
                        `failedTimestampsJson` TEXT NOT NULL,
                        PRIMARY KEY(`accountKey`)
                    )
                    """.trimIndent(),
                )

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `edit_drafts` (
                        `draftKey` TEXT NOT NULL,
                        `accountKey` TEXT NOT NULL,
                        `noteId` TEXT NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        `wrappedCipher` TEXT NOT NULL,
                        PRIMARY KEY(`draftKey`)
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_edit_drafts_accountKey` ON `edit_drafts` (`accountKey`)",
                )
            }
        }

        /**
         * Lossless Room v2 -> v3 migration adding the zero-secret `expiry_notification_schedule`
         * table storing ONLY `(dueDateEpochDay, itemCount)` for opt-in WorkManager reminders (#3).
         */
        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `expiry_notification_schedule` (
                        `dueDateEpochDay` INTEGER NOT NULL,
                        `itemCount` INTEGER NOT NULL,
                        PRIMARY KEY(`dueDateEpochDay`)
                    )
                    """.trimIndent(),
                )
            }
        }

        /**
         * Lossless Room v3 -> v4 migration adding the double-encrypted `passkeys_cache` table
         * for Android 14+ Passkeys offline fallback (#15). Leaves all existing tables untouched.
         */
        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `passkeys_cache` (
                        `accountKey` TEXT NOT NULL,
                        `wrappedPasskeysCipher` TEXT NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`accountKey`)
                    )
                    """.trimIndent(),
                )
            }
        }

        @Volatile
        private var instance: LocalVaultDatabase? = null

        fun getInstance(context: Context): LocalVaultDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    LocalVaultDatabase::class.java,
                    DB_NAME,
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .build()
                    .also { instance = it }
            }
        }
    }
}
