package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.autofill.AutofillUnlockPolicy
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.data.local.DeviceMetaEntity
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalPrefsEntity
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.local.PRIMARY_ROW_ID
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.BlobProtector
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Unit tests for [VaultUnlockMode] persistence, legacy upgrade fallback,
 * [LocalSecurityPrefs] backward compatibility, and [AutofillUnlockPolicy] decisions.
 */
class UnlockModeTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun newRepo(store: InMemoryVaultMetadataStore = InMemoryVaultMetadataStore()): Pair<InMemoryVaultMetadataStore, LocalVaultRepository> {
        val repo = LocalVaultRepository(
            store = store,
            blobDir = File(tempFolder.root, "blobs_${System.nanoTime()}"),
            blobProtector = object : BlobProtector {
                override fun wrap(plaintext: String): String = plaintext
                override fun unwrap(wrapped: String): String = wrapped
                override fun destroyAllKeys() {}
                override fun hardwareBackingDescription(): String = "Test Keystore"
            },
            crypto = object : VaultCrypto {
                override fun encryptData(plaintext: String, password: CharArray): String = plaintext
                override fun encryptVerified(plaintext: String, password: CharArray): String = plaintext
                override fun decryptData(base64Cipher: String, password: CharArray): String = base64Cipher
                override fun sha256Hex(input: String): String = "0"
            },
        )
        return store to repo
    }

    private fun sampleDeviceMeta(
        accountKey: String = PRIMARY_ROW_ID,
        biometricWrapped: String? = null,
        biometricIv: String? = null,
    ): DeviceMetaEntity = DeviceMetaEntity(
        id = accountKey,
        accountEmail = "alice@example.com",
        username = "alice",
        fullName = "Alice Example",
        lastSyncAt = 1_767_000_000_000L,
        ttlDays = 30,
        maxFileMb = 25,
        deviceEpoch = 0,
        failedMasterAttempts = 0,
        failedTotpAttempts = 0,
        totpEnabledHint = false,
        wrappedConfigCipher = "cfg-cipher",
        wrappedSettingsCipher = null,
        biometricWrappedFilePassword = biometricWrapped,
        biometricIv = biometricIv,
        updatedAt = 1_767_000_000_000L,
    )

    // -------------------------------------------------------------------------
    // 1. VaultUnlockMode Wire Values & LocalSecurityPrefs Synchronization
    // -------------------------------------------------------------------------

    @Test
    fun vaultUnlockMode_fromWireValueParsesAllModesAndRejectsInvalid() {
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, VaultUnlockMode.fromWireValue("master_password_only"))
        assertEquals(VaultUnlockMode.BIOMETRICS, VaultUnlockMode.fromWireValue("  BIOMETRICS "))
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, VaultUnlockMode.fromWireValue("Master_And_Biometrics"))
        assertNull(VaultUnlockMode.fromWireValue(null))
        assertNull(VaultUnlockMode.fromWireValue(""))
        assertNull(VaultUnlockMode.fromWireValue("pin_only"))

        assertEquals("Master Password Only", VaultUnlockMode.MASTER_PASSWORD_ONLY.displayLabel)
        assertEquals("Biometrics Only", VaultUnlockMode.BIOMETRICS.displayLabel)
        assertEquals("Master Password + Biometrics", VaultUnlockMode.MASTER_AND_BIOMETRICS.displayLabel)
    }

    @Test
    fun localSecurityPrefs_backwardCompatibleDefaultsAndWithUnlockModeSync() {
        val defaultPrefs = LocalSecurityPrefs()
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, defaultPrefs.unlockMode)
        assertFalse(defaultPrefs.requireMasterWithBiometrics)

        val legacyTwoFactor = LocalSecurityPrefs(requireMasterWithBiometrics = true)
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, legacyTwoFactor.unlockMode)
        assertTrue(legacyTwoFactor.requireMasterWithBiometrics)

        val bioOnly = defaultPrefs.withUnlockMode(VaultUnlockMode.BIOMETRICS)
        assertEquals(VaultUnlockMode.BIOMETRICS, bioOnly.unlockMode)
        assertFalse(bioOnly.requireMasterWithBiometrics)

        val both = bioOnly.withUnlockMode(VaultUnlockMode.MASTER_AND_BIOMETRICS)
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, both.unlockMode)
        assertTrue(both.requireMasterWithBiometrics)

        val reset = both.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, reset.unlockMode)
        assertFalse(reset.requireMasterWithBiometrics)
    }

    // -------------------------------------------------------------------------
    // 2. PREF_UNLOCK_MODE Persistence & Legacy Upgrade Fallbacks
    // -------------------------------------------------------------------------

    @Test
    fun localVaultRepository_persistsAllThreeUnlockModesWithoutSchemaMigration() = runTest {
        val (store, repo) = newRepo()

        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, repo.getLocalSecurityPrefs().unlockMode)

        repo.saveLocalSecurityPrefs(LocalSecurityPrefs().withUnlockMode(VaultUnlockMode.BIOMETRICS))
        assertEquals("biometrics", store.getPref(LocalVaultRepository.PREF_UNLOCK_MODE)?.prefValue)
        val readBio = repo.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.BIOMETRICS, readBio.unlockMode)
        assertFalse(readBio.requireMasterWithBiometrics)

        repo.saveLocalSecurityPrefs(readBio.withUnlockMode(VaultUnlockMode.MASTER_AND_BIOMETRICS))
        assertEquals("master_and_biometrics", store.getPref(LocalVaultRepository.PREF_UNLOCK_MODE)?.prefValue)
        val readBoth = repo.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, readBoth.unlockMode)
        assertTrue(readBoth.requireMasterWithBiometrics)

        repo.saveLocalSecurityPrefs(readBoth.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY))
        assertEquals("master_password_only", store.getPref(LocalVaultRepository.PREF_UNLOCK_MODE)?.prefValue)
        val readMaster = repo.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, readMaster.unlockMode)
        assertFalse(readMaster.requireMasterWithBiometrics)
    }

    @Test
    fun localVaultRepository_legacyMigrationFallsBackAccuratelyWhenPrefUnset() = runTest {
        // Case 1: Legacy requireMasterWithBiometrics = true -> MASTER_AND_BIOMETRICS
        val (store1, repo1) = newRepo()
        store1.saveLocalPrefs(
            LocalPrefsEntity(
                id = PRIMARY_ROW_ID,
                requireMasterWithBiometrics = true,
                blockOnRootTamper = false,
            ),
        )
        val migratedBoth = repo1.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, migratedBoth.unlockMode)
        assertTrue(migratedBoth.requireMasterWithBiometrics)

        // Case 2: Legacy requireMasterWithBiometrics = false + active DeviceMetaEntity has biometricWrappedFilePassword -> BIOMETRICS
        val (store2, repo2) = newRepo()
        store2.saveDeviceMeta(
            sampleDeviceMeta(
                biometricWrapped = "wrapped-secret-b64",
                biometricIv = "iv-b64",
            ),
        )
        val migratedBio = repo2.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.BIOMETRICS, migratedBio.unlockMode)
        assertFalse(migratedBio.requireMasterWithBiometrics)

        // Case 3: Neither set -> MASTER_PASSWORD_ONLY
        val (_, repo3) = newRepo()
        val migratedMaster = repo3.getLocalSecurityPrefs()
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, migratedMaster.unlockMode)
        assertFalse(migratedMaster.requireMasterWithBiometrics)

        // Case 4: Corrupted PREF_UNLOCK_MODE string falls back safely to legacy check
        store2.savePref(LocalPrefsEntity(id = LocalVaultRepository.PREF_UNLOCK_MODE, prefValue = "corrupted_garbage"))
        assertEquals(VaultUnlockMode.BIOMETRICS, repo2.getLocalSecurityPrefs().unlockMode)
    }

    // -------------------------------------------------------------------------
    // 3. AutofillUnlockPolicy Decisions & Constant-Time 2FA Comparison
    // -------------------------------------------------------------------------

    @Test
    fun autofillUnlockPolicy_masterPasswordOnly_neverAutoPromptsAndHidesBiometrics() {
        val plan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.MASTER_PASSWORD_ONLY,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, plan.effectiveMode)
        assertFalse(plan.shouldAutoPromptBiometric)
        assertFalse(plan.showStandaloneBiometricButton)
        assertTrue(plan.showMasterPasswordInput)
        assertFalse(plan.showTwoFactorBadge)
        assertFalse(plan.requireBiometricAfterMaster)
        assertFalse(plan.keyInvalidatedFallback)
        assertEquals("Unlock", plan.primaryButtonLabel)
        assertTrue(AutofillUnlockPolicy.defaultPlan().showMasterPasswordInput)
    }

    @Test
    fun autofillUnlockPolicy_biometrics_autoPromptsOnlyWhenNotLockedOrCoolingDown() {
        val ready = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.BIOMETRICS, ready.effectiveMode)
        assertTrue(ready.shouldAutoPromptBiometric)
        assertTrue(ready.showStandaloneBiometricButton)
        assertFalse(ready.showMasterPasswordInput)
        assertFalse(ready.showTwoFactorBadge)
        assertFalse(ready.requireBiometricAfterMaster)
        assertFalse(ready.keyInvalidatedFallback)
        assertEquals("Unlock with Biometrics", ready.primaryButtonLabel)

        val coolingDown = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 5_000L,
        )
        assertEquals(VaultUnlockMode.BIOMETRICS, coolingDown.effectiveMode)
        assertFalse(coolingDown.shouldAutoPromptBiometric)
        assertTrue(coolingDown.showStandaloneBiometricButton)
        assertFalse(coolingDown.showMasterPasswordInput)

        val lockedOut = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = true,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, lockedOut.effectiveMode)
        assertFalse(lockedOut.shouldAutoPromptBiometric)
        assertFalse(lockedOut.showStandaloneBiometricButton)
        assertTrue(lockedOut.showMasterPasswordInput)
    }

    @Test
    fun autofillUnlockPolicy_masterAndBiometrics_enforcesTwoFactorWithoutBypassButton() {
        val plan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.MASTER_AND_BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.MASTER_AND_BIOMETRICS, plan.effectiveMode)
        assertFalse(plan.shouldAutoPromptBiometric)
        assertFalse(plan.showStandaloneBiometricButton)
        assertTrue(plan.showMasterPasswordInput)
        assertTrue(plan.showTwoFactorBadge)
        assertTrue(plan.requireBiometricAfterMaster)
        assertFalse(plan.keyInvalidatedFallback)
        assertEquals("Continue to Biometrics", plan.primaryButtonLabel)
    }

    @Test
    fun autofillUnlockPolicy_keyInvalidatedFallbackResetsSafelyToMasterPassword() {
        for (mode in listOf(VaultUnlockMode.BIOMETRICS, VaultUnlockMode.MASTER_AND_BIOMETRICS)) {
            val invalidated = AutofillUnlockPolicy.resolve(
                configuredMode = mode,
                hasHardwareBiometrics = true,
                hasWrappedBiometricBlob = true,
                hasKeystoreBiometricKey = false,
                isLockedOut = false,
                cooldownRemainingMs = 0L,
            )
            assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, invalidated.effectiveMode)
            assertTrue("Expected keyInvalidatedFallback=true for $mode", invalidated.keyInvalidatedFallback)
            assertFalse(invalidated.shouldAutoPromptBiometric)
            assertFalse(invalidated.showStandaloneBiometricButton)
            assertTrue(invalidated.showMasterPasswordInput)
            assertFalse(invalidated.showTwoFactorBadge)
            assertFalse(invalidated.requireBiometricAfterMaster)
            assertEquals("Unlock", invalidated.primaryButtonLabel)
        }

        // Hardware unavailable (no invalidation, just unavailable hardware) -> safe Master Password fallback
        val noHardware = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.MASTER_AND_BIOMETRICS,
            hasHardwareBiometrics = false,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertEquals(VaultUnlockMode.MASTER_PASSWORD_ONLY, noHardware.effectiveMode)
        assertFalse(noHardware.keyInvalidatedFallback)
        assertTrue(noHardware.showMasterPasswordInput)
        assertFalse(noHardware.requireBiometricAfterMaster)
        assertEquals("Unlock", noHardware.primaryButtonLabel)
    }

    @Test
    fun autofillUnlockPolicy_verifyTwoFactorFilePasswordsMatch_constantTimeChecks() {
        assertTrue(
            AutofillUnlockPolicy.verifyTwoFactorFilePasswordsMatch(
                "file-secret-key-42".toCharArray(),
                "file-secret-key-42".toCharArray(),
            ),
        )
        assertFalse(
            AutofillUnlockPolicy.verifyTwoFactorFilePasswordsMatch(
                "file-secret-key-42".toCharArray(),
                "file-secret-key-43".toCharArray(),
            ),
        )
        assertFalse(
            AutofillUnlockPolicy.verifyTwoFactorFilePasswordsMatch(
                "short".toCharArray(),
                "shorter".toCharArray(),
            ),
        )
        assertFalse(
            AutofillUnlockPolicy.verifyTwoFactorFilePasswordsMatch(
                CharArray(0),
                CharArray(0),
            ),
        )
    }
}
