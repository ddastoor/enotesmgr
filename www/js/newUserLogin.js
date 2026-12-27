// The "new user login" routine (instructions/new-user-login.md). Runs after a
// new user finishes setup: creates config + settings, persists them encrypted,
// always generates recovery codes, then enters the main page.

import {
    state,
    DEFAULT_SETTINGS,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
} from "./state.js";
import { navigate } from "./app.js";
import { upsertTextFile } from "./drive.js";
import { appMetaProps } from "./lib/meta.js";
import { encryptData, encryptVerified } from "./crypto/crypto.js";
import { withStatus } from "./lib/dialogs.js";
import { maybeShowRecoveryReminder, generateRecoveryCodesWithUI } from "./recoveryReminder.js";
import {
    isLocalVaultSupported,
    resolveAccountKeyForEmail,
    setActiveAccountKey,
    forgetDevice,
    saveTrustedConfigAndSettings,
    writeEncryptedManifest,
    resolveTtlDays,
} from "./lib/localVault.js";

export async function runNewUserLogin(masterPassword, { trustDevice = false } = {}) {
    let configFile;
    let settingsFile;

    await withStatus("Setting up your account...", async () => {
        // Build fresh settings + config json.
        state.mode = "online";
        state.settingsJson = { ...DEFAULT_SETTINGS };
        state.configJson = { file_password: crypto.randomUUID() };

        // Verify the config re-decrypts before we persist it, so we never write
        // a config.json that the master password can't open.
        configFile = encryptVerified(JSON.stringify(state.configJson), masterPassword);
        settingsFile = encryptData(JSON.stringify(state.settingsJson), state.configJson.file_password);

        await upsertTextFile(CONFIG_FILE_NAME, configFile, state.folders.config, appMetaProps("config"));
        await upsertTextFile(SETTINGS_FILE_NAME, settingsFile, state.folders.config, appMetaProps("settings"));
    });

    // Recovery codes are always generated (you're never left without any). If
    // this fails, the account is still set up: the main page then requires new
    // codes before the app can be used (see recoveryReminder.js), with retry.
    await generateRecoveryCodesWithUI(); // downloads the codes file + asks the user to confirm it's saved

    // Only touch IndexedDB when the user explicitly opted into trusting this device.
    // Multi-account (#20): resolve an isolated per-account key so trusting a new
    // account preserves any other trusted accounts already stored on this browser.
    if (trustDevice && isLocalVaultSupported()) {
        try {
            const acctKey = await resolveAccountKeyForEmail(state.userEmail);
            await forgetDevice(acctKey); // clear any stale entries for this account's slot only
            const now = Date.now();
            await saveTrustedConfigAndSettings({
                accountKey: acctKey,
                accountEmail: state.userEmail,
                username: state.username,
                fullName: state.fullName,
                configCipher: configFile,
                settingsCipher: settingsFile,
                settingsJson: state.settingsJson,
                ttlDays: resolveTtlDays(state.settingsJson),
                totpEnabled: false,
                lastSyncAt: now,
            });
            await writeEncryptedManifest(
                { schemaVersion: 1, syncedAt: now, totpEnabled: false, entries: [] },
                state.configJson.file_password,
                acctKey
            );
            await setActiveAccountKey(acctKey);
            state.activeAccountKey = acctKey;
            state.trustedDevice = true;
            state.lastSyncAt = now;
            state.offlineOutboxEnabled = Boolean(state.settingsJson && state.settingsJson.offline_edit_outbox);
            state.pendingOutboxCount = 0;
        } catch (vaultErr) {
            console.error("Failed to initialize offline vault during setup", vaultErr);
            state.trustedDevice = false;
            state.lastSyncAt = null;
        }
    }

    navigate("main");
    await maybeShowRecoveryReminder();
    return { configCipher: configFile, settingsCipher: settingsFile };
}
