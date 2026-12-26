package com.ddastoor.enotesmgr.data.local

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase

internal const val PRIMARY_ROW_ID: String = "primary"

/**
 * Trusted-device metadata row stored in Room.
 * Security invariant: NEVER stores plaintext note names, note bodies, tags, pins, or Google OAuth tokens.
 * `wrappedConfigCipher` and `wrappedSettingsCipher` hold Libsodium ciphertexts double-wrapped via `BlobProtector`.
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
)

/**
 * Encrypted vault manifest row stored in Room.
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
 * Device-local Android security preferences. Never synced to Google Drive.
 */
@Entity(tableName = "local_prefs")
data class LocalPrefsEntity(
    @PrimaryKey val id: String = PRIMARY_ROW_ID,
    val requireMasterWithBiometrics: Boolean = false,
    val blockOnRootTamper: Boolean = false,
)

@Dao
interface DeviceMetaDao {
    @Query("SELECT * FROM device_meta WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): DeviceMetaEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: DeviceMetaEntity)

    @Query("DELETE FROM device_meta")
    suspend fun clear()
}

@Dao
interface VaultManifestDao {
    @Query("SELECT * FROM vault_manifest WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): VaultManifestEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: VaultManifestEntity)

    @Query("DELETE FROM vault_manifest")
    suspend fun clear()
}

@Dao
interface LocalPrefsDao {
    @Query("SELECT * FROM local_prefs WHERE id = 'primary' LIMIT 1")
    suspend fun getPrimary(): LocalPrefsEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: LocalPrefsEntity)

    @Query("DELETE FROM local_prefs")
    suspend fun clear()
}

@Database(
    entities = [
        DeviceMetaEntity::class,
        VaultManifestEntity::class,
        LocalPrefsEntity::class,
    ],
    version = 1,
    exportSchema = false,
)
abstract class LocalVaultDatabase : RoomDatabase() {
    abstract fun deviceMetaDao(): DeviceMetaDao
    abstract fun vaultManifestDao(): VaultManifestDao
    abstract fun localPrefsDao(): LocalPrefsDao

    companion object {
        const val DB_NAME: String = "enotesmgr_local_vault.db"

        @Volatile
        private var instance: LocalVaultDatabase? = null

        fun getInstance(context: Context): LocalVaultDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    LocalVaultDatabase::class.java,
                    DB_NAME,
                ).build().also { instance = it }
            }
        }
    }
}
