// Shared Offline-to-Online Reconnect helper for eNotesMgr (used by main.js and settings.js).
//
// Consolidates every fail-closed security check from offline mode before upgrading
// an offline session to online Google Drive access:
//   1. Session & background-lock timer suspension during Google OAuth
//   2. Account-hinted OAuth token acquisition & strict case-insensitive email match
//   3. Non-destructive Drive folder discovery (double-checked before treating as wiped)
//   4. Remote config.json & settings.json verification:
//      - file_password key rotation detection (via settings.json & remoteConfig)
//      - device_epoch remote revocation check (isDeviceEpochRevoked)
//      - master password re-verification on remote config.json change
//      - live TOTP 2FA verification (up to 5 attempts) when enabled/changed remotely
//   5. Optional pre-sync offline outbox flush hook (with conflict resolution)
//   6. Full vault sync via syncVaultFromDrive with safe zero-secret error reporting

import {
    logout,
    applyTheme,
    applyNoteFontSize,
    suspendSessionTimer,
    resumeSessionTimer,
    clearSoftLockAccessToken,
} from "../app.js";
import {
    state,
    filePassword,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    getUserInfo,
    getUserInfoWithToken,
    findChild,
    findChildren,
    listChildren,
    listChildrenForSync,
    downloadText,
    upsertTextFile,
} from "../drive.js";
import { DRIVE_ROOT_PARENT } from "./driveConfig.js";
import { appMetaProps } from "./meta.js";
import { requestAccessTokenWithHint } from "./google.js";
import { decryptData, encryptVerified } from "../crypto/crypto.js";
import {
    showStatus,
    withStatus,
    showAlert,
    showPasswordPrompt,
    showTotpPrompt,
} from "./dialogs.js";
import {
    getTrustedDeviceMeta,
    getBrowserDeviceId,
    getOrCreateBrowserDeviceId,
    forgetDevice,
    syncVaultFromDrive,
    formatSafeSyncError,
    isDeviceRevoked,
    cacheUpdatedSettings,
    recordFailedTotpAttempt,
    resetFailedTotpAttempts,
    countOfflineOutboxOps,
} from "./localVault.js";
import {
    detectDefaultDeviceInfo,
    isDeviceRevokedBySettings,
    registerOrTouchTrustedDevice,
    normalizeTrustedDevicesMap,
} from "./deviceConsole.js";
import { verifyTotp } from "./totp.js";

const MANAGER_FOLDER = "eNotes Manager";
const SUBFOLDERS = Object.freeze({
    entries: "Entries",
    config: "Config",
    recovery: "Recovery",
});
const RECHECK_DELAY_MS = 1200;
const DEVICE_TOUCH_THROTTLE_MS = 5 * 60 * 1000;

let reconnecting = false;
const onlineUpgradeListeners = new Set();

/**
 * Subscribe to successful online-upgrade / silent-sync events across pages.
 * Returns an unsubscribe function.
 *
 * @param {(payload: object) => void} listener
 * @returns {() => void}
 */
export function onOnlineUpgrade(listener) {
    if (typeof listener !== "function") {
        return () => {};
    }
    onlineUpgradeListeners.add(listener);
    return () => {
        onlineUpgradeListeners.delete(listener);
    };
}

/**
 * Notify all subscribed listeners that the session has upgraded or synced online.
 *
 * @param {object} [payload]
 */
export function emitOnlineUpgrade(payload = {}) {
    const snapshot = payload && typeof payload === "object" ? { ...payload } : {};
    for (const listener of Array.from(onlineUpgradeListeners)) {
        try {
            listener(snapshot);
        } catch (_) {}
    }
}

function isAuthStatusError(err) {
    const status = err && typeof err.status === "number" ? err.status : null;
    return status === 401 || status === 403;
}

function buildEntrySignatureMap(list) {
    const map = new Map();
    for (const e of list) {
        if (!e || !e.id) continue;
        map.set(e.id, `${e.modifiedTime || ""}:${e.md5Checksum || ""}`);
    }
    return map;
}

function normalizeSignatureString(sig) {
    if (!sig) return "";
    return sig.split("|").filter(Boolean).sort().join("|");
}

function hasRemoteEntriesChanged(prevEntrySignature, remoteList) {
    if (prevEntrySignature === undefined || prevEntrySignature === null) {
        return true;
    }
    if (prevEntrySignature instanceof Map) {
        const nextMap = buildEntrySignatureMap(remoteList);
        if (prevEntrySignature.size !== nextMap.size) return true;
        for (const [id, val] of nextMap.entries()) {
            if (!prevEntrySignature.has(id)) return true;
            const prevVal = prevEntrySignature.get(id);
            if (prevVal !== val && prevVal !== val.replace(":", "|")) {
                return true;
            }
        }
        return false;
    }
    if (typeof prevEntrySignature === "string") {
        const remoteSig = remoteList
            .filter((e) => e && e.id)
            .map((e) => `${e.id}:${e.modifiedTime || ""}:${e.md5Checksum || ""}`)
            .sort()
            .join("|");
        return normalizeSignatureString(prevEntrySignature) !== remoteSig;
    }
    return true;
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Best-effort fresh read-merge-write helper that registers or touches the
 * current trusted device in Drive Config/settings.json without clobbering
 * concurrent changes or resurrecting a revoked device.
 *
 * Strictly a no-op unless the session is online AND this browser is trusted.
 */
export async function registerCurrentTrustedDeviceOnDrive({
    deviceId,
    label = null,
    epoch = undefined,
    accountKey = undefined,
    force = false,
} = {}) {
    if (state.mode !== "online" || !state.trustedDevice) {
        return { ok: false, skipped: true, reason: "not_online_trusted" };
    }
    const fp = filePassword();
    if (!fp || !state.folders || !state.folders.config) {
        return { ok: false, skipped: true, reason: "missing_context" };
    }
    const cleanDeviceId = typeof deviceId === "string" ? deviceId.trim() : "";
    if (!cleanDeviceId) {
        return { ok: false, skipped: true, reason: "missing_device_id" };
    }

    const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
    if (!sf) {
        return { ok: false, skipped: true, reason: "settings_missing" };
    }
    const remoteCipher = await downloadText(sf.id);
    let remoteSettings;
    try {
        remoteSettings = JSON.parse(decryptData(remoteCipher, fp));
    } catch (_) {
        return { ok: false, skipped: true, reason: "settings_decrypt_failed" };
    }
    if (!remoteSettings || typeof remoteSettings !== "object" || Array.isArray(remoteSettings)) {
        return { ok: false, skipped: true, reason: "settings_invalid" };
    }

    const browserDeviceId = await getOrCreateBrowserDeviceId().catch(() => null);
    const info = detectDefaultDeviceInfo(globalThis);
    const effectiveEpoch =
        typeof epoch === "number" && Number.isFinite(epoch) && epoch >= 0
            ? Math.floor(epoch)
            : typeof state.settingsJson?.device_epoch === "number" &&
                Number.isFinite(state.settingsJson.device_epoch) &&
                state.settingsJson.device_epoch >= 0
                ? Math.floor(state.settingsJson.device_epoch)
                : 0;

    // Anti-tamper invariant: if this deviceId (or its epoch, or a direct browserDeviceId key)
    // has already been revoked remotely, NEVER overwrite settings.json. Passing browserDeviceId: null
    // to isDeviceRevokedBySettings allows a legitimately re-trusted browser with a brand-new
    // dev-* deviceId to register alongside historical tombstones from an earlier trust cycle
    // (which remain preserved untouched).
    const trustedMap = normalizeTrustedDevicesMap(remoteSettings.trusted_devices);
    const revCheck = isDeviceRevokedBySettings(remoteSettings, {
        deviceId: cleanDeviceId,
        browserDeviceId: null,
        deviceEpoch: effectiveEpoch,
    });
    const directBrowserRevoked = Boolean(
        browserDeviceId &&
        Object.prototype.hasOwnProperty.call(trustedMap, browserDeviceId) &&
        trustedMap[browserDeviceId].revokedAt
    );
    if (revCheck.revoked || directBrowserRevoked) {
        return { ok: false, revoked: true, reason: revCheck.reason || "device_revoked" };
    }

    const existing = Object.prototype.hasOwnProperty.call(trustedMap, cleanDeviceId)
        ? trustedMap[cleanDeviceId]
        : null;
    const now = Date.now();
    const needsWrite = Boolean(
        force ||
        !existing ||
        existing.epoch !== effectiveEpoch ||
        (browserDeviceId && existing.browserDeviceId !== browserDeviceId) ||
        !existing.lastSyncAt ||
        now - existing.lastSyncAt >= DEVICE_TOUCH_THROTTLE_MS
    );

    if (!needsWrite) {
        return { ok: true, skipped: true, settingsJson: remoteSettings, settingsCipher: remoteCipher };
    }

    const nextSettings = registerOrTouchTrustedDevice(remoteSettings, {
        deviceId: cleanDeviceId,
        browserDeviceId,
        label: label || info.label,
        platform: info.platform,
        isMobile: info.isMobile,
        epoch: effectiveEpoch,
        now,
    });

    const nextCipher = encryptVerified(JSON.stringify(nextSettings), fp);
    await upsertTextFile(SETTINGS_FILE_NAME, nextCipher, state.folders.config, appMetaProps("settings"));
    state.settingsJson = nextSettings;
    state.settingsCipher = nextCipher;

    await cacheUpdatedSettings({
        accountKey: accountKey || state.activeAccountKey,
        filePassword: fp,
        settingsCipher: nextCipher,
        settingsJson: nextSettings,
    }).catch(() => {});

    return {
        ok: true,
        updated: true,
        settingsJson: nextSettings,
        settingsCipher: nextCipher,
    };
}

/**
 * Return true while an offline-to-online reconnect sequence is currently active.
 * @returns {boolean}
 */
export function isReconnecting() {
    return reconnecting;
}

/**
 * Build a user-facing, zero-secret partial-sync warning message when some notes
 * could not be downloaded during offline vault sync.
 *
 * @param {object|null|undefined} syncResult
 * @returns {string}
 */
export function formatPartialSyncWarning(syncResult) {
    const failed = syncResult && typeof syncResult.partialFailures === "number"
        ? syncResult.partialFailures
        : 0;
    const syncedCount = syncResult && typeof syncResult.syncedCount === "number"
        ? syncResult.syncedCount
        : 0;
    const total =
        syncResult && syncResult.manifest && Array.isArray(syncResult.manifest.entries)
            ? syncResult.manifest.entries.length
            : syncedCount + failed;
    const noteWord = failed === 1 ? "note" : "notes";
    const reason =
        (syncResult && typeof syncResult.lastFailureReason === "string" && syncResult.lastFailureReason) ||
        "network connection interrupted";
    return (
        `Synced ${syncedCount}/${total} notes offline \u2014 ${failed} ${noteWord} could not be downloaded ` +
        `right now (${reason}). Retry Sync Now in Settings to fetch the remaining ${noteWord}.`
    );
}

async function findAllConfirmed(parentId, name, folderOnly = false) {
    const found = await findChildren(parentId, name, folderOnly);
    if (found.length) return found;
    await pause(RECHECK_DELAY_MS);
    return findChildren(parentId, name, folderOnly);
}

async function pickFullestFolder(folders) {
    let best = folders[0];
    let bestCount = -1;
    for (const f of folders) {
        const count = (await listChildren(f.id)).length;
        if (count > bestCount) {
            best = f;
            bestCount = count;
        }
    }
    return best;
}

async function pickManagerWithData(managers) {
    let best = managers[0];
    let bestScore = -1;
    for (const m of managers) {
        let score = 0;
        const config = (await findChildren(m.id, SUBFOLDERS.config, true))[0];
        if (config && (await findChildren(config.id, CONFIG_FILE_NAME)).length) score += 1e6;
        const entries = (await findChildren(m.id, SUBFOLDERS.entries, true))[0];
        if (entries) score += (await listChildren(entries.id)).length;
        if (score > bestScore) {
            best = m;
            bestScore = score;
        }
    }
    return best;
}

/**
 * Non-destructively locate the existing "eNotes Manager" Drive folder hierarchy
 * without creating any folders. Double-checks empty results after a short pause
 * so momentary Drive hiccups are never mistaken for a remote vault wipe.
 *
 * Returns `{ manager, entries, config, recovery }` or `null` if the vault tree
 * (or its required Config/Entries folders) does not exist on Google Drive.
 *
 * @returns {Promise<{ manager: string, entries: string, config: string, recovery: string|null } | null>}
 */
export async function findFolders() {
    const managers = await findAllConfirmed(DRIVE_ROOT_PARENT, MANAGER_FOLDER, true);
    if (!managers || managers.length === 0) return null;

    const manager =
        managers.length === 1 ? managers[0].id : (await pickManagerWithData(managers)).id;

    const [configFound, entriesFound, recoveryFound] = await Promise.all([
        findAllConfirmed(manager, SUBFOLDERS.config, true),
        findAllConfirmed(manager, SUBFOLDERS.entries, true),
        findChildren(manager, SUBFOLDERS.recovery, true),
    ]);
    if (!configFound || configFound.length === 0) return null;
    if (!entriesFound || entriesFound.length === 0) return null;

    const [config, entries, recovery] = await Promise.all([
        configFound.length === 1
            ? Promise.resolve(configFound[0].id)
            : pickFullestFolder(configFound).then((f) => f.id),
        entriesFound.length === 1
            ? Promise.resolve(entriesFound[0].id)
            : pickFullestFolder(entriesFound).then((f) => f.id),
        recoveryFound && recoveryFound.length === 1
            ? Promise.resolve(recoveryFound[0].id)
            : recoveryFound && recoveryFound.length > 1
                ? pickFullestFolder(recoveryFound).then((f) => f.id)
                : Promise.resolve(null),
    ]);

    return { manager, entries, config, recovery };
}

async function defaultVerifyRemoteTotp({ totp, accountKey, maxAttempts = MAX_FAILED_TOTP_ATTEMPTS }) {
    const secret = totp && totp.secret;
    const totpPeriod =
        typeof totp?.period === "number" && totp.period > 0 ? totp.period : 30;
    const totpDigits =
        Number.isInteger(totp?.digits) && totp.digits >= 1 && totp.digits <= 10
            ? totp.digits
            : 6;
    const totpAlgorithm =
        typeof totp?.algorithm === "string" && totp.algorithm ? totp.algorithm : undefined;

    let lockedOut = false;
    let localAttempts = 0;

    const ok = await showTotpPrompt({
        title: "Two-Factor Authentication",
        message: `Enter the ${totpDigits}-digit code from your authenticator app to connect and sync.`,
        okLabel: "Verify",
        onVerify: async (code) => {
            const valid = await verifyTotp(secret, code, {
                period: totpPeriod,
                digits: totpDigits,
                ...(totpAlgorithm ? { algorithm: totpAlgorithm } : {}),
            });
            if (valid) {
                await resetFailedTotpAttempts(accountKey).catch(() => {});
                return { ok: true };
            }
            localAttempts++;
            const res = await recordFailedTotpAttempt(accountKey).catch(() => ({
                attempts: localAttempts,
                lockedOut: localAttempts >= maxAttempts,
            }));
            const effectiveAttempts = Math.max(localAttempts, Number(res?.attempts) || 0);
            if (res?.lockedOut || effectiveAttempts >= maxAttempts) {
                lockedOut = true;
                return { abort: true };
            }
            const remaining = Math.max(0, maxAttempts - effectiveAttempts);
            return {
                error:
                    remaining > 0
                        ? `Invalid code. ${remaining} attempt(s) remaining.`
                        : "Invalid code.",
            };
        },
    });

    return { ok: ok === true, lockedOut };
}

/**
 * Upgrade an active offline session to online Google Drive mode while running
 * the complete suite of fail-closed security verifications.
 *
 * @param {object} [options]
 * @param {string} [options.accountKey]
 * @param {string} [options.expectedEmail]
 * @param {(ctx: { accountKey: string, filePassword: string, folders: object, settingsJson: object|null }) => Promise<any>} [options.onFlushOutbox]
 * @param {(err: unknown) => void} [options.onOutboxError]
 * @param {(progress: { done: number, total: number }) => void} [options.onProgress]
 * @param {(ctx: { totp: object, driveSettings: object, accountKey: string, maxAttempts: number }) => Promise<boolean | { ok: boolean, lockedOut?: boolean }>} [options.verifyRemoteTotpFn]
 * @param {() => Promise<{ manager: string, entries: string, config: string, recovery: string|null } | null>} [options.findFoldersFn]
 * @param {boolean} [options.suppressPartialAlert=false]
 * @param {(syncResult: object, message: string) => Promise<void>} [options.onPartialFailure]
 * @param {boolean} [options.applyUi=true]
 * @returns {Promise<
 *   | { ok: true, syncResult: object, entries: Array<object>, flushResult: any, settingsJson: object|null, configCipher: string, settingsCipher: string|null }
 *   | { ok: false, reason: string, loggedOut?: boolean }
 * >}
 */
export async function reconnectOfflineSession(options = {}) {
    if (state.mode !== "offline") {
        return { ok: false, reason: "not_offline" };
    }
    if (reconnecting) {
        return { ok: false, reason: "already_connecting" };
    }

    reconnecting = true;
    const acctKey = options.accountKey || state.activeAccountKey;
    const expectedEmail =
        typeof options.expectedEmail === "string"
            ? options.expectedEmail
            : state.userEmail || "";
    const findFoldersFn =
        typeof options.findFoldersFn === "function" ? options.findFoldersFn : findFolders;
    const verifyRemoteTotpFn =
        typeof options.verifyRemoteTotpFn === "function"
            ? options.verifyRemoteTotpFn
            : defaultVerifyRemoteTotp;
    const prevFolders = state.folders ? { ...state.folders } : {
        manager: null,
        entries: null,
        config: null,
        recovery: null,
    };

    try {
        // 1. Obtain Google OAuth token while suspending inactivity & background-lock timers.
        let token;
        try {
            suspendSessionTimer();
            try {
                token = await requestAccessTokenWithHint(expectedEmail);
            } finally {
                resumeSessionTimer();
            }
        } catch (err) {
            console.error(err);
            await showAlert(
                "Google sign-in was cancelled or failed. Staying in offline mode.",
                "Sign-in failed"
            );
            return { ok: false, reason: "oauth_failed" };
        }
        if (!token) {
            await showAlert(
                "Google sign-in was cancelled or failed. Staying in offline mode.",
                "Sign-in failed"
            );
            return { ok: false, reason: "oauth_cancelled" };
        }

        // 2. Temporarily set accessToken to verify the signed-in Google account matches.
        state.accessToken = token;
        let userInfo;
        try {
            userInfo = await withStatus("Connecting to Google Drive...", () => getUserInfo());
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert(
                "Could not reach Google Drive. Staying in offline mode.",
                "Connection failed"
            );
            return { ok: false, reason: "connection_failed" };
        }

        const signedInEmail = (userInfo && userInfo.emailAddress) || "";
        if (
            !signedInEmail ||
            !expectedEmail ||
            signedInEmail.toLowerCase() !== expectedEmail.toLowerCase()
        ) {
            state.accessToken = null;
            await showAlert(
                `Signed-in Google account (${signedInEmail || "unknown"}) does not match the offline vault account (${expectedEmail}). Staying in offline mode.`,
                "Account mismatch"
            );
            return { ok: false, reason: "account_mismatch" };
        }
        if (userInfo.displayName) {
            state.fullName = userInfo.displayName;
            if (typeof document !== "undefined") {
                const fnEl = document.getElementById("fullname");
                if (fnEl) fnEl.textContent = state.fullName;
            }
        }

        // 3. Discover Drive folders non-destructively — if account was wiped remotely, wipe local cache and log out.
        let folders;
        try {
            folders = await withStatus("Connecting to Google Drive...", () => findFoldersFn());
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            await showAlert(
                "Could not access your Google Drive folders. Staying in offline mode.",
                "Connection failed"
            );
            return { ok: false, reason: "folders_failed" };
        }

        if (!folders || !folders.config || !folders.entries) {
            state.accessToken = null;
            await forgetDevice(acctKey).catch(() => {});
            await showAlert(
                "Your eNotesMgr vault was not found on Google Drive. This device's offline cache has been cleared \u2014 please sign in again.",
                "Vault not found"
            );
            logout({ forceLogin: true });
            return { ok: false, reason: "vault_not_found", loggedOut: true };
        }

        state.folders = {
            manager: folders.manager ?? null,
            entries: folders.entries,
            config: folders.config,
            recovery: folders.recovery ?? null,
        };

        // 4. Fetch Drive Config/config.json and Config/settings.json before granting online access.
        let meta;
        let configFiles;
        let driveConfigCipher = null;
        let driveSettingsCipher = null;
        try {
            meta = await getTrustedDeviceMeta(acctKey);
            await withStatus("Verifying vault...", async () => {
                const [foundConfigs, settingsFile] = await Promise.all([
                    findChildren(state.folders.config, CONFIG_FILE_NAME),
                    findChild(state.folders.config, SETTINGS_FILE_NAME),
                ]);
                configFiles = foundConfigs;
                const configDownloadP =
                    configFiles.length === 1
                        ? downloadText(configFiles[0].id)
                        : configFiles.length > 1
                            ? Promise.all(configFiles.map((f) => downloadText(f.id))).then(
                                  (ciphers) =>
                                      (meta && meta.configCipher && ciphers.find((c) => c === meta.configCipher)) ||
                                      ciphers[0]
                              )
                            : Promise.resolve(null);
                const settingsDownloadP = settingsFile
                    ? downloadText(settingsFile.id)
                    : Promise.resolve(null);
                [driveConfigCipher, driveSettingsCipher] = await Promise.all([
                    configDownloadP,
                    settingsDownloadP,
                ]);
            });
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            state.folders = prevFolders;
            await showAlert(
                "Could not verify your Google Drive vault. Staying in offline mode.",
                "Verification failed"
            );
            return { ok: false, reason: "verification_failed" };
        }

        if (!configFiles || configFiles.length === 0 || !driveConfigCipher) {
            state.accessToken = null;
            await forgetDevice(acctKey).catch(() => {});
            await showAlert(
                "Your eNotesMgr configuration file was not found on Google Drive. This device's offline cache has been cleared \u2014 please sign in again.",
                "Vault not found"
            );
            logout({ forceLogin: true });
            return { ok: false, reason: "config_not_found", loggedOut: true };
        }

        const currentFp = filePassword();

        // 5a. Fail-closed on Drive settings.json decryption: if it exists and fails to
        // decrypt with the current file_password, the vault key was rotated remotely.
        let driveSettings = null;
        if (driveSettingsCipher !== null) {
            try {
                driveSettings = JSON.parse(decryptData(driveSettingsCipher, currentFp));
            } catch (_) {
                state.accessToken = null;
                await forgetDevice(acctKey).catch(() => {});
                await showAlert(
                    "Your vault encryption key changed on Google Drive. Please sign in again.",
                    "Encryption key changed"
                );
                logout({ forceLogin: true });
                return { ok: false, reason: "key_rotated", loggedOut: true };
            }
        }

        // 5b. Remote device-epoch & per-device revocation check.
        const revCheck = await isDeviceRevoked(driveSettings, acctKey).catch(() => ({
            revoked: false,
            reason: null,
        }));
        const browserDeviceIdForRev = await getBrowserDeviceId().catch(() => null);
        const driveEpoch =
            typeof driveSettings?.device_epoch === "number" ? driveSettings.device_epoch : 0;
        const localEpoch =
            meta && typeof meta.deviceEpoch === "number" ? meta.deviceEpoch : 0;
        const policyRevCheck = isDeviceRevokedBySettings(driveSettings, {
            deviceId: meta?.deviceId || null,
            browserDeviceId: browserDeviceIdForRev,
            deviceEpoch: localEpoch,
        });
        if (revCheck?.revoked || policyRevCheck.revoked || driveEpoch > localEpoch) {
            state.accessToken = null;
            await forgetDevice(acctKey).catch(() => {});
            await showAlert(
                "This device was revoked from another session. Offline data on this device has been cleared.",
                "Device revoked"
            );
            logout({ forceLogin: true });
            return { ok: false, reason: "device_revoked", loggedOut: true };
        }

        // 5c. If Drive's config.json changed remotely (or local configCipher is absent),
        // require the current master password and verify file_password did not rotate.
        if (!meta || !meta.configCipher || driveConfigCipher !== meta.configCipher) {
            let verified = false;
            let promptError = "";
            while (!verified) {
                const enteredMaster = await showPasswordPrompt(
                    "Your master password or vault configuration changed on Google Drive. Enter your current master password to connect and sync:",
                    {
                        title: "Verify Master Password",
                        okLabel: "Verify",
                        error: promptError,
                    }
                );
                if (enteredMaster === null) {
                    state.accessToken = null;
                    state.folders = prevFolders;
                    return { ok: false, reason: "master_password_cancelled" };
                }
                let remoteConfig = null;
                try {
                    remoteConfig = await withStatus("Verifying...", async () =>
                        JSON.parse(decryptData(driveConfigCipher, enteredMaster))
                    );
                } catch (_) {
                    remoteConfig = null;
                }
                if (
                    !remoteConfig ||
                    typeof remoteConfig.file_password !== "string" ||
                    !remoteConfig.file_password
                ) {
                    promptError = "Incorrect master password. Please try again.";
                    continue;
                }
                if (remoteConfig.file_password !== currentFp) {
                    state.accessToken = null;
                    await forgetDevice(acctKey).catch(() => {});
                    await showAlert(
                        "Your vault encryption key changed on Google Drive. Please sign in again.",
                        "Encryption key changed"
                    );
                    logout({ forceLogin: true });
                    return { ok: false, reason: "key_rotated", loggedOut: true };
                }
                verified = true;
            }
        }

        // 5d. If 2FA is enabled on Drive and either wasn't verified in this session or its
        // secret changed remotely, require a live TOTP code before going online.
        const driveTotpEnabled = Boolean(
            driveSettings && driveSettings.totp && driveSettings.totp.enabled
        );
        const driveTotpSecret = driveSettings && driveSettings.totp && driveSettings.totp.secret;
        const localTotpSecret =
            state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.secret;
        if (driveTotpEnabled && (!state.totpVerified || driveTotpSecret !== localTotpSecret)) {
            if (!driveTotpSecret) {
                state.accessToken = null;
                state.folders = prevFolders;
                await showAlert(
                    "Two-factor authentication configuration on Google Drive is invalid. Staying in offline mode.",
                    "Two-Factor Authentication"
                );
                return { ok: false, reason: "totp_invalid_config" };
            }

            const rawRes = await verifyRemoteTotpFn({
                totp: driveSettings.totp,
                driveSettings,
                accountKey: acctKey,
                maxAttempts: MAX_FAILED_TOTP_ATTEMPTS,
            });
            const totpOk =
                typeof rawRes === "boolean" ? rawRes : Boolean(rawRes && rawRes.ok === true);
            const totpLockedOut = Boolean(rawRes && typeof rawRes === "object" && rawRes.lockedOut);

            if (!totpOk) {
                state.accessToken = null;
                state.folders = prevFolders;
                if (totpLockedOut) {
                    await showAlert(
                        "Too many invalid authenticator codes. Please sign in again later.",
                        "Two-Factor Authentication"
                    );
                    logout({ forceLogin: true });
                    return { ok: false, reason: "totp_locked_out", loggedOut: true };
                }
                return { ok: false, reason: "totp_cancelled" };
            }
            state.totpVerified = true;
        }

        // 6. Optional pre-sync offline outbox flush hook (runs BEFORE pulling fresh state from Drive).
        const effectiveSettings = driveSettings || state.settingsJson;
        let flushResult = null;
        if (typeof options.onFlushOutbox === "function") {
            try {
                flushResult = await options.onFlushOutbox({
                    accountKey: acctKey,
                    filePassword: currentFp,
                    folders: state.folders,
                    settingsJson: effectiveSettings,
                });
            } catch (flushErr) {
                console.error("Offline outbox flush failed", flushErr);
                state.accessToken = null;
                state.folders = prevFolders;
                state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(
                    () => state.pendingOutboxCount
                );
                if (typeof options.onOutboxError === "function") {
                    try {
                        options.onOutboxError(flushErr);
                    } catch (_) {}
                }
                const safeReason = formatSafeSyncError(flushErr);
                await showAlert(
                    `Could not upload your pending offline edits (${safeReason}). Staying in offline mode.`,
                    "Sync failed"
                );
                return { ok: false, reason: "outbox_flush_failed" };
            }
        }

        // 7. Sync vault from Drive with progress and zero-secret error handling.
        let remoteEntries = null;
        let syncResult = null;
        try {
            await withStatus("Syncing with Google Drive...", async () => {
                try {
                    remoteEntries = await listChildrenForSync(state.folders.entries);
                } catch (listErr) {
                    if (listErr && typeof listErr === "object" && !listErr.syncStep) {
                        listErr.syncStep = "listEntries";
                    }
                    throw listErr;
                }
                syncResult = await syncVaultFromDrive({
                    accountKey: acctKey,
                    filePassword: currentFp,
                    configCipher: driveConfigCipher,
                    settingsCipher: driveSettingsCipher,
                    settingsJson: effectiveSettings,
                    accountEmail: expectedEmail || state.userEmail,
                    username: state.username,
                    fullName: state.fullName,
                    entriesList: remoteEntries,
                    downloadFn: (id, item) =>
                        downloadText(id, {
                            sizeBytes: item?.sizeBytes,
                            onRateLimit: item?.onRateLimit,
                        }),
                    onProgress: (progress) => {
                        if (typeof options.onProgress === "function") {
                            options.onProgress(progress);
                        } else if (progress && progress.total > 0) {
                            showStatus(`Syncing offline vault (${progress.done}/${progress.total})...`);
                        }
                    },
                    totpEnabled: Boolean(
                        effectiveSettings && effectiveSettings.totp && effectiveSettings.totp.enabled
                    ),
                });
            });
        } catch (err) {
            console.error(err);
            state.accessToken = null;
            state.folders = prevFolders;
            const safeReason = formatSafeSyncError(err);
            await showAlert(
                `Could not sync with Google Drive (${safeReason}). Staying in offline mode.`,
                "Sync failed"
            );
            return { ok: false, reason: "sync_failed" };
        }

        // 8. Commit online session state, apply updated theme/font, and report any partial sync failures.
        state.mode = "online";
        state.accessToken = token;
        state.folders = {
            manager: folders.manager ?? null,
            entries: folders.entries,
            config: folders.config,
            recovery: folders.recovery ?? null,
        };
        state.trustedDevice = true;
        state.activeAccountKey = acctKey;
        state.settingsJson = effectiveSettings;
        state.configCipher = driveConfigCipher;
        state.settingsCipher = driveSettingsCipher;
        state.offlineOutboxEnabled = Boolean(
            effectiveSettings && effectiveSettings.offline_edit_outbox
        );
        state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);
        state.lastSyncAt = Date.now();

        let finalSettings = effectiveSettings;
        let finalSettingsCipher = driveSettingsCipher;
        if (syncResult && syncResult.deviceId) {
            try {
                const regRes = await registerCurrentTrustedDeviceOnDrive({
                    deviceId: syncResult.deviceId,
                    label: syncResult.deviceLabel || undefined,
                    epoch:
                        typeof effectiveSettings?.device_epoch === "number"
                            ? effectiveSettings.device_epoch
                            : 0,
                    accountKey: acctKey,
                });
                if (regRes && regRes.ok && regRes.updated && regRes.settingsJson) {
                    finalSettings = regRes.settingsJson;
                    if (regRes.settingsCipher) finalSettingsCipher = regRes.settingsCipher;
                }
            } catch (regErr) {
                console.error("Failed to register trusted device after reconnect", regErr);
            }
        }

        if (options.applyUi !== false && typeof document !== "undefined") {
            applyTheme();
            applyNoteFontSize();
        }

        if (syncResult && syncResult.partialFailures > 0) {
            const warningMsg = formatPartialSyncWarning(syncResult);
            if (typeof options.onPartialFailure === "function") {
                await options.onPartialFailure(syncResult, warningMsg);
            } else if (options.suppressPartialAlert !== true) {
                await showAlert(warningMsg, "Offline sync partially complete");
            }
        }

        emitOnlineUpgrade({
            source: "manual",
            entries: remoteEntries || [],
            flushedCount:
                flushResult && typeof flushResult.flushedCount === "number"
                    ? flushResult.flushedCount
                    : 0,
            conflictCount:
                flushResult && typeof flushResult.conflictCount === "number"
                    ? flushResult.conflictCount
                    : 0,
            settingsJson: finalSettings,
        });

        return {
            ok: true,
            syncResult,
            entries: remoteEntries || [],
            flushResult,
            settingsJson: finalSettings,
            configCipher: driveConfigCipher,
            settingsCipher: finalSettingsCipher,
        };
    } finally {
        reconnecting = false;
    }
}

/**
 * Non-blocking background sync using the EXISTING in-RAM `state.accessToken`.
 *
 * Strictly guarantees:
 *   - ZERO `requestAccessToken` popups (uses `getUserInfoWithToken` first so an
 *     expired token returns `{ ok: false, reason: "oauth_required", retryable: false }`)
 *   - ZERO blocking `withStatus` spinner modals
 *   - ZERO `showAlert` dialogs on transient failures
 *   - Full fail-closed security checks: email match, vault folder existence,
 *     remote key rotation, device revocation, remote config.json change, and
 *     newly-enabled/changed remote TOTP.
 *
 * @param {object} [options]
 * @returns {Promise<
 *   | { ok: true, entries: Array<object>, flushedCount: number, conflictCount: number, openNoteRemoteChanged: boolean, remoteOpenEntry: object|null, settingsJson: object|null, syncResult: object|null }
 *   | { ok: false, reason: string, retryable: boolean, loggedOut?: boolean }
 * >}
 */
export async function silentSyncOnlineSession(options = {}) {
    if (reconnecting) {
        return { ok: false, reason: "already_connecting", retryable: true };
    }
    const token = state.accessToken;
    const currentFp = filePassword();
    if (!token) {
        return { ok: false, reason: "oauth_required", retryable: false };
    }
    if (!currentFp) {
        return { ok: false, reason: "logged_out", retryable: false };
    }

    reconnecting = true;
    const acctKey = options.accountKey || state.activeAccountKey;
    const expectedEmail =
        typeof options.expectedEmail === "string"
            ? options.expectedEmail
            : state.userEmail || "";
    const getUserInfoFn =
        typeof options.getUserInfoFn === "function"
            ? options.getUserInfoFn
            : () => getUserInfoWithToken(token);
    const findFoldersFn =
        typeof options.findFoldersFn === "function" ? options.findFoldersFn : findFolders;
    const listEntriesFn =
        typeof options.listChildrenForSyncFn === "function"
            ? options.listChildrenForSyncFn
            : listChildrenForSync;
    const syncVaultFn =
        typeof options.syncVaultFn === "function" ? options.syncVaultFn : syncVaultFromDrive;
    const wasOfflineMode = state.mode === "offline";
    const prevSettingsJsonStr = JSON.stringify(state.settingsJson || null);

    try {
        // 1. Verify existing in-RAM OAuth token without invoking interactive 401 refresh popups.
        let userInfo;
        try {
            userInfo = await getUserInfoFn();
        } catch (err) {
            if (isAuthStatusError(err)) {
                state.accessToken = null;
                clearSoftLockAccessToken();
                return { ok: false, reason: "oauth_required", retryable: false };
            }
            return { ok: false, reason: "network_error", retryable: true };
        }

        const signedInEmail = (userInfo && userInfo.emailAddress) || "";
        if (
            !signedInEmail ||
            !expectedEmail ||
            signedInEmail.toLowerCase() !== expectedEmail.toLowerCase()
        ) {
            state.accessToken = null;
            clearSoftLockAccessToken();
            return { ok: false, reason: "account_mismatch", retryable: false };
        }
        if (userInfo.displayName) {
            state.fullName = userInfo.displayName;
            if (typeof document !== "undefined") {
                const fnEl = document.getElementById("fullname");
                if (fnEl) fnEl.textContent = state.fullName;
            }
        }

        // 2. Ensure Drive folders exist (fail closed identically to reconnectOfflineSession if wiped).
        let folders;
        try {
            folders = await findFoldersFn();
        } catch (err) {
            if (isAuthStatusError(err)) {
                state.accessToken = null;
                clearSoftLockAccessToken();
                return { ok: false, reason: "oauth_required", retryable: false };
            }
            return { ok: false, reason: "network_error", retryable: true };
        }

        if (!folders || !folders.config || !folders.entries) {
            state.accessToken = null;
            clearSoftLockAccessToken();
            await forgetDevice(acctKey).catch(() => {});
            logout({ forceLogin: true });
            return { ok: false, reason: "vault_not_found", retryable: false, loggedOut: true };
        }

        // 3. Fetch remote Config/config.json and Config/settings.json silently.
        let meta = null;
        let configFiles = null;
        let driveConfigCipher = null;
        let driveSettingsCipher = null;
        try {
            meta = await getTrustedDeviceMeta(acctKey).catch(() => null);
            const [foundConfigs, settingsFile] = await Promise.all([
                findChildren(folders.config, CONFIG_FILE_NAME),
                findChild(folders.config, SETTINGS_FILE_NAME),
            ]);
            configFiles = foundConfigs;
            const preferredConfigCipher = state.configCipher || (meta && meta.configCipher) || null;
            const configDownloadP =
                configFiles.length === 1
                    ? downloadText(configFiles[0].id)
                    : configFiles.length > 1
                        ? Promise.all(configFiles.map((f) => downloadText(f.id))).then(
                              (ciphers) =>
                                  (preferredConfigCipher &&
                                      ciphers.find((c) => c === preferredConfigCipher)) ||
                                  ciphers[0]
                          )
                        : Promise.resolve(null);
            const settingsDownloadP = settingsFile
                ? downloadText(settingsFile.id)
                : Promise.resolve(null);
            [driveConfigCipher, driveSettingsCipher] = await Promise.all([
                configDownloadP,
                settingsDownloadP,
            ]);
        } catch (err) {
            if (isAuthStatusError(err)) {
                state.accessToken = null;
                clearSoftLockAccessToken();
                return { ok: false, reason: "oauth_required", retryable: false };
            }
            return { ok: false, reason: "network_error", retryable: true };
        }

        if (!configFiles || configFiles.length === 0 || !driveConfigCipher) {
            state.accessToken = null;
            clearSoftLockAccessToken();
            await forgetDevice(acctKey).catch(() => {});
            logout({ forceLogin: true });
            return { ok: false, reason: "vault_not_found", retryable: false, loggedOut: true };
        }

        // 3a. Fail-closed on Drive settings.json decryption (vault key rotation check).
        let driveSettings = null;
        if (driveSettingsCipher !== null) {
            try {
                driveSettings = JSON.parse(decryptData(driveSettingsCipher, currentFp));
            } catch (_) {
                state.accessToken = null;
                clearSoftLockAccessToken();
                await forgetDevice(acctKey).catch(() => {});
                logout({ forceLogin: true });
                return { ok: false, reason: "revoked", retryable: false, loggedOut: true };
            }
        }

        // 3b. Fail-closed device revocation & epoch check.
        const revCheck = await isDeviceRevoked(driveSettings, acctKey).catch(() => ({
            revoked: false,
            reason: null,
        }));
        const browserDeviceIdForRev = await getBrowserDeviceId().catch(() => null);
        const driveEpoch =
            typeof driveSettings?.device_epoch === "number" ? driveSettings.device_epoch : 0;
        const isLocallyTrusted = Boolean(state.trustedDevice || (meta && meta.configCipher));
        const localEpoch = isLocallyTrusted
            ? (meta && typeof meta.deviceEpoch === "number" ? meta.deviceEpoch : 0)
            : (typeof state.settingsJson?.device_epoch === "number"
                ? state.settingsJson.device_epoch
                : 0);
        const policyRevCheck = isDeviceRevokedBySettings(driveSettings, {
            deviceId: meta?.deviceId || null,
            browserDeviceId: isLocallyTrusted ? browserDeviceIdForRev : null,
            deviceEpoch: localEpoch,
        });
        if (revCheck?.revoked || policyRevCheck.revoked || driveEpoch > localEpoch) {
            state.accessToken = null;
            clearSoftLockAccessToken();
            await forgetDevice(acctKey).catch(() => {});
            logout({ forceLogin: true });
            return { ok: false, reason: "revoked", retryable: false, loggedOut: true };
        }

        // 3c. Remote config.json change requires interactive Master Password re-verification.
        const knownConfigCipher = state.configCipher || (meta && meta.configCipher) || null;
        if (wasOfflineMode) {
            if (!knownConfigCipher || driveConfigCipher !== knownConfigCipher) {
                return { ok: false, reason: "password_required", retryable: false };
            }
        } else if (knownConfigCipher && driveConfigCipher !== knownConfigCipher) {
            return { ok: false, reason: "password_required", retryable: false };
        }

        // 3d. Remote TOTP newly enabled or secret rotated requires interactive 2FA verification.
        const driveTotpEnabled = Boolean(
            driveSettings && driveSettings.totp && driveSettings.totp.enabled
        );
        const driveTotpSecret = driveSettings && driveSettings.totp && driveSettings.totp.secret;
        const localTotpSecret =
            state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.secret;
        if (driveTotpEnabled && (!state.totpVerified || driveTotpSecret !== localTotpSecret)) {
            return { ok: false, reason: "totp_required", retryable: false };
        }

        // 4. Flush pending offline outbox (if any) via caller hook before pulling Drive entries.
        const effectiveSettings = driveSettings || state.settingsJson;
        let flushedCount = 0;
        let conflictCount = 0;
        if (typeof options.flushOutboxFn === "function") {
            try {
                const flushRes = await options.flushOutboxFn({
                    accountKey: acctKey,
                    filePassword: currentFp,
                    folders: {
                        manager: folders.manager ?? null,
                        entries: folders.entries,
                        config: folders.config,
                        recovery: folders.recovery ?? null,
                    },
                    settingsJson: effectiveSettings,
                });
                if (flushRes && typeof flushRes === "object") {
                    if (typeof flushRes.flushedCount === "number" && flushRes.flushedCount > 0) {
                        flushedCount = flushRes.flushedCount;
                    }
                    if (typeof flushRes.conflictCount === "number" && flushRes.conflictCount > 0) {
                        conflictCount = flushRes.conflictCount;
                    }
                }
            } catch (flushErr) {
                if (isAuthStatusError(flushErr)) {
                    state.accessToken = null;
                    clearSoftLockAccessToken();
                    return { ok: false, reason: "oauth_required", retryable: false };
                }
                return { ok: false, reason: "network_error", retryable: true };
            }
        }

        // 5. List remote entries and check whether a dirty open note changed on Drive.
        let remoteEntries;
        try {
            remoteEntries = await listEntriesFn(folders.entries);
        } catch (listErr) {
            if (isAuthStatusError(listErr)) {
                state.accessToken = null;
                clearSoftLockAccessToken();
                return { ok: false, reason: "oauth_required", retryable: false };
            }
            return { ok: false, reason: "network_error", retryable: true };
        }

        const safeEntries = Array.isArray(remoteEntries) ? remoteEntries : [];
        const openNoteId =
            typeof options.openNoteId === "string" && options.openNoteId ? options.openNoteId : null;
        const remoteOpenEntry = openNoteId
            ? safeEntries.find((e) => e && e.id === openNoteId) || null
            : null;
        const isOpenNoteDirty =
            typeof options.isOpenNoteDirtyFn === "function"
                ? Boolean(options.isOpenNoteDirtyFn())
                : false;
        const openNoteModifiedTime =
            typeof options.openNoteModifiedTime === "string" && options.openNoteModifiedTime
                ? options.openNoteModifiedTime
                : null;
        const openNoteDateTimeModified =
            typeof options.openNoteDateTimeModified === "string" && options.openNoteDateTimeModified
                ? options.openNoteDateTimeModified
                : null;

        let openNoteRemoteChanged = Boolean(
            isOpenNoteDirty &&
            openNoteId &&
            remoteOpenEntry &&
            (
                (openNoteModifiedTime &&
                    remoteOpenEntry.modifiedTime &&
                    remoteOpenEntry.modifiedTime !== openNoteModifiedTime) ||
                (!openNoteModifiedTime &&
                    openNoteDateTimeModified &&
                    remoteOpenEntry.appProperties &&
                    remoteOpenEntry.appProperties.DateTimeModified &&
                    remoteOpenEntry.appProperties.DateTimeModified !== openNoteDateTimeModified)
            )
        );
        if (
            !openNoteRemoteChanged &&
            isOpenNoteDirty &&
            openNoteId &&
            remoteOpenEntry &&
            !openNoteModifiedTime &&
            typeof options.openNoteSavedHtml === "string" &&
            !(remoteOpenEntry.appProperties && remoteOpenEntry.appProperties.Sensitive === "yes")
        ) {
            try {
                const remoteCipher = await downloadText(remoteOpenEntry.id);
                const remotePlain = decryptData(remoteCipher, currentFp);
                const remoteBody =
                    remoteOpenEntry.appProperties && remoteOpenEntry.appProperties.FileType
                        ? remotePlain
                        : remotePlain.replace(/^[\s\S]*?\r?\n\r?\n/, "");
                if (remoteBody !== options.openNoteSavedHtml) {
                    openNoteRemoteChanged = true;
                }
            } catch (_) {
                /* best-effort conflict probe */
            }
        }

        // 6. Commit online session state.
        state.mode = "online";
        state.folders = {
            manager: folders.manager ?? null,
            entries: folders.entries,
            config: folders.config,
            recovery: folders.recovery ?? null,
        };
        state.activeAccountKey = acctKey;
        state.settingsJson = effectiveSettings;
        state.configCipher = driveConfigCipher;
        state.settingsCipher = driveSettingsCipher;
        state.offlineOutboxEnabled = Boolean(
            effectiveSettings && effectiveSettings.offline_edit_outbox
        );
        state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);
        state.lastSyncAt = Date.now();

        // 7. Refresh trusted-device offline cache in the background when trusted.
        let syncResult = null;
        let finalSettings = effectiveSettings;
        if (state.trustedDevice) {
            try {
                syncResult = await syncVaultFn({
                    accountKey: acctKey,
                    filePassword: currentFp,
                    configCipher: driveConfigCipher,
                    settingsCipher: driveSettingsCipher,
                    settingsJson: effectiveSettings,
                    accountEmail: expectedEmail || state.userEmail,
                    username: state.username,
                    fullName: state.fullName,
                    entriesList: safeEntries,
                    downloadFn: (id, item) =>
                        downloadText(id, {
                            sizeBytes: item?.sizeBytes,
                            onRateLimit: item?.onRateLimit,
                        }),
                    totpEnabled: Boolean(
                        effectiveSettings && effectiveSettings.totp && effectiveSettings.totp.enabled
                    ),
                });
                if (syncResult && syncResult.deviceId) {
                    const regRes = await registerCurrentTrustedDeviceOnDrive({
                        deviceId: syncResult.deviceId,
                        label: syncResult.deviceLabel || undefined,
                        epoch:
                            typeof effectiveSettings?.device_epoch === "number"
                                ? effectiveSettings.device_epoch
                                : 0,
                        accountKey: acctKey,
                    }).catch(() => null);
                    if (regRes && regRes.ok && regRes.updated && regRes.settingsJson) {
                        finalSettings = regRes.settingsJson;
                    }
                }
            } catch (syncErr) {
                console.warn("Silent trusted-device cache refresh skipped:", formatSafeSyncError(syncErr));
            }
        }

        if (options.applyUi !== false && typeof document !== "undefined") {
            applyTheme();
            applyNoteFontSize();
        }

        const remoteEntriesChanged = hasRemoteEntriesChanged(options.prevEntrySignature, safeEntries);
        const settingsChanged = Boolean(
            driveSettings !== null &&
            prevSettingsJsonStr !== JSON.stringify(effectiveSettings || null)
        );
        const changed = Boolean(
            remoteEntriesChanged ||
            settingsChanged ||
            flushedCount > 0 ||
            openNoteRemoteChanged === true
        );

        emitOnlineUpgrade({
            source: "silent",
            entries: safeEntries,
            flushedCount,
            conflictCount,
            openNoteRemoteChanged,
            remoteOpenEntry,
            settingsJson: finalSettings,
            changed,
            upgradedFromOffline: wasOfflineMode,
        });

        return {
            ok: true,
            entries: safeEntries,
            flushedCount,
            conflictCount,
            openNoteRemoteChanged,
            remoteOpenEntry,
            settingsJson: finalSettings,
            syncResult,
            changed,
            upgradedFromOffline: wasOfflineMode,
        };
    } finally {
        reconnecting = false;
    }
}
