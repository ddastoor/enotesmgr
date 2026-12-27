import { navigate, logout, applyTheme, applyNoteFontSize } from "../app.js";
import {
    state,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    DEFAULT_SETTINGS,
    MAX_FAILED_MASTER_ATTEMPTS,
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    findChild,
    listChildren,
    listChildrenForSync,
    downloadText,
    upsertTextFile,
    deleteFile,
} from "../drive.js";
import { appMetaProps } from "../lib/meta.js";
import { cryptoReady, decryptData, encryptVerified } from "../crypto/crypto.js";
import {
    withStatus,
    flashStatus,
    showAlert,
    showConfirm,
    showYesNo,
    showTotpPrompt,
    buildModal,
} from "../lib/dialogs.js";
import { verifyTotp } from "../lib/totp.js";
import {
    isLocalVaultSupported,
    getActiveAccountKey,
    setActiveAccountKey,
    resolveAccountKeyForEmail,
    listTrustedAccounts,
    getTrustedDeviceMeta,
    isDeviceTrustedFor,
    isTrustedVaultExpired,
    forgetDevice,
    recordFailedMasterAttempt,
    resetFailedMasterAttempts,
    recordFailedTotpAttempt,
    resetFailedTotpAttempts,
    readDecryptedManifest,
    syncVaultFromDrive,
    cacheUpdatedConfig,
    loadWebAuthnKeyRecord,
    deleteWebAuthnKeyRecord,
    countOfflineOutboxOps,
} from "../lib/localVault.js";
import { isWebAuthnSupported, assertWebAuthnPrf } from "../lib/webauthn.js";
import { listRecoveryFiles, findRecoveryFile } from "../recovery.js";
import { maybeShowRecoveryReminder, requireCodesAfterReset } from "../recoveryReminder.js";
import { promptResetPassword } from "./resetMasterPassword.js";

let backGuard = null;
let offlineEscHandler = null;
let renderGen = 0;
let submitting = false;

function hasOpenOverlay() {
    return Boolean(document.querySelector("#overlay-root > .modal-backdrop, #overlay-root > .drawer-backdrop"));
}

export function render(container, params = {}) {
    const gen = ++renderGen;
    submitting = false;
    removeBackGuard();
    removeOfflineEscHandler();

    const mode = params && params.mode === "offline"
        ? "offline"
        : state.accessToken
            ? "online"
            : params && params.mode === "online"
                ? "online"
                : "online";

    if (mode === "offline") {
        renderOffline(container, gen);
    } else {
        renderOnline(container, gen);
    }
}

export function teardown() {
    renderGen++;
    submitting = false;
    removeBackGuard();
    removeOfflineEscHandler();
}

// ---- Online mode render -----------------------------------------------------

function renderOnline(container, gen) {
    const trustOptInHtml = isLocalVaultSupported()
        ? `
                <label class="trust-optin">
                    <input id="mp-trust-device" type="checkbox" />
                    <span>Trust this device (offline read-only access)</span>
                </label>`
        : "";

    container.innerHTML = `
        <div class="page page-centered unlock-page">
            <div class="auth-card">
                <h2 class="page-heading">Unlock eNotesMgr</h2>
                <p class="muted">Enter your master password (or recovery code if you've forgotten your master password)</p>

                <div class="mp-input-wrap">
                    <input id="mp-input" type="password" class="text-input" autocomplete="off"
                           placeholder="Master password or recovery code" />
                    <button id="mp-go" type="button" class="mp-go-btn" aria-label="Unlock" title="Unlock"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
                </div>
${trustOptInHtml}

                <div id="mp-error" class="inline-error"></div>

                <div class="button-row">
                    <button id="mp-cancel" class="btn btn-tonal">Cancel</button>
                    <button id="mp-unlock" class="btn btn-filled">Unlock</button>
                </div>
            </div>
        </div>`;

    const input = container.querySelector("#mp-input");
    const err = container.querySelector("#mp-error");
    const trustCb = container.querySelector("#mp-trust-device");

    let wasTrustedForThisAccount = false;
    let userToggledTrust = false;
    let trustInitDone = !trustCb || !state.userEmail;
    if (trustCb) {
        trustCb.addEventListener("change", () => { userToggledTrust = true; });
        if (state.userEmail) {
            isDeviceTrustedFor(state.userEmail)
                .then((trusted) => {
                    if (gen !== renderGen || !trustCb.isConnected) return;
                    wasTrustedForThisAccount = trusted;
                    if (!userToggledTrust) trustCb.checked = trusted;
                })
                .catch(() => {})
                .finally(() => {
                    if (gen === renderGen) trustInitDone = true;
                });
        }
    }

    setTimeout(() => { if (input.isConnected) input.focus(); }, 0);

    const getTrustState = () => ({
        wasTrusted: wasTrustedForThisAccount,
        userToggled: userToggledTrust,
        initDone: trustInitDone,
    });
    const doSubmit = () => submitOnline(input, err, trustCb, getTrustState);
    container.querySelector("#mp-unlock").addEventListener("click", doSubmit);
    container.querySelector("#mp-go").addEventListener("click", doSubmit);
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") doSubmit();
    });
    container.querySelector("#mp-cancel").addEventListener("click", () => exitToLogin());

    installBackGuard();
}

// ---- Trusted local (offline) mode render ------------------------------------

async function renderOffline(container, gen) {
    removeOfflineEscHandler();
    let accounts = [];
    let activeKey = "primary";
    let meta = null;
    try {
        accounts = await listTrustedAccounts();
        activeKey = await getActiveAccountKey();
        if (accounts.length > 0 && !accounts.some((a) => a.accountKey === activeKey)) {
            activeKey = accounts[0].accountKey;
            await setActiveAccountKey(activeKey);
        }
        meta = await getTrustedDeviceMeta(activeKey);
    } catch (e) {
        console.error("Failed to read trusted device metadata", e);
    }
    if (gen !== renderGen || !container.isConnected) return;

    if (!meta || !meta.configCipher) {
        navigate("login");
        return;
    }
    if (isTrustedVaultExpired(meta)) {
        const ttlDays = meta.ttlDays;
        try {
            await forgetDevice(activeKey);
        } catch (_) {}
        if (gen !== renderGen) return;
        navigate("login", {
            notice: `Offline access on this device expired after ${ttlDays} days without Google sign-in. Please sign in with Google.`,
        });
        return;
    }

    state.activeAccountKey = activeKey;

    let waRecord = null;
    try {
        waRecord = await loadWebAuthnKeyRecord(activeKey);
    } catch (_) {
        waRecord = null;
    }
    if (gen !== renderGen || !container.isConnected) return;

    container.innerHTML = `
        <div class="page page-centered unlock-page">
            <div class="auth-card">
                <h2 class="page-heading">Unlock eNotesMgr</h2>
                <div id="mp-offline-badge" class="offline-badge">Offline-ready on this device</div>
                <div id="mp-account-email" class="mp-account-email"></div>
                <p class="muted">Enter your master password to unlock your cached notes.</p>

                <div class="mp-input-wrap">
                    <input id="mp-input" type="password" class="text-input" autocomplete="off"
                           placeholder="Master password" />
                    <button id="mp-go" type="button" class="mp-go-btn" aria-label="Unlock" title="Unlock"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
                </div>

                <div id="mp-error" class="inline-error"></div>

                <button id="mp-unlock" class="btn btn-filled full-width">Unlock</button>

                <div class="mp-secondary-actions">
                    <button id="mp-google-signin" type="button" class="btn-link">Sign in with Google</button>
                    <button id="mp-add-account" type="button" class="btn-link">Use another Google account</button>
                    <button id="mp-forget-device" type="button" class="btn-link">Forget this device</button>
                </div>
            </div>
        </div>`;

    const card = container.querySelector(".auth-card");
    const emailEl = container.querySelector("#mp-account-email");
    emailEl.textContent = meta.accountEmail || "";

    // Multi-Account / Multi-Vault Switcher (#20): render account pills when > 1 trusted accounts exist.
    if (accounts.length > 1) {
        const switcher = document.createElement("div");
        switcher.id = "mp-account-switcher";
        switcher.className = "account-switcher";
        switcher.setAttribute("role", "tablist");
        switcher.setAttribute("aria-label", "Trusted vaults");

        for (const acct of accounts) {
            const pill = document.createElement("button");
            pill.type = "button";
            const isActive = acct.accountKey === activeKey;
            pill.className = "account-pill" + (isActive ? " is-active" : "");
            pill.dataset.accountKey = acct.accountKey;
            pill.setAttribute("role", "tab");
            pill.setAttribute("aria-selected", String(isActive));

            const labelSpan = document.createElement("span");
            labelSpan.className = "account-pill-email";
            labelSpan.textContent = acct.accountEmail || acct.username || acct.accountKey;
            pill.appendChild(labelSpan);

            if (acct.pendingOutboxCount > 0) {
                const badge = document.createElement("span");
                badge.className = "account-pill-badge";
                badge.textContent = String(acct.pendingOutboxCount);
                pill.appendChild(badge);
            }

            pill.addEventListener("click", async () => {
                if (submitting || acct.accountKey === activeKey) return;
                try {
                    await setActiveAccountKey(acct.accountKey);
                    state.activeAccountKey = acct.accountKey;
                } catch (e) {
                    console.error("Failed to switch active account", e);
                    return;
                }
                if (gen === renderGen && container.isConnected) {
                    renderOffline(container, gen);
                }
            });
            switcher.appendChild(pill);
        }

        card.insertBefore(switcher, emailEl);
    }

    const input = container.querySelector("#mp-input");
    const err = container.querySelector("#mp-error");
    const unlockBtn = container.querySelector("#mp-unlock");

    // WebAuthn PRF Biometric / Passkey Quick-Unlock (#7) — Master Password above stays canonical fallback.
    if (waRecord && waRecord.mode === "unlock" && isWebAuthnSupported()) {
        const waBtn = document.createElement("button");
        waBtn.id = "btn-webauthn-unlock";
        waBtn.type = "button";
        waBtn.className = "btn btn-tonal full-width mp-webauthn-btn";
        waBtn.textContent = "🔑 Unlock with Passkey / Fingerprint";
        waBtn.addEventListener("click", () => {
            submitOfflineWebAuthn(waRecord, activeKey, meta, err, gen);
        });
        unlockBtn.insertAdjacentElement("afterend", waBtn);
    }

    setTimeout(() => { if (input.isConnected) input.focus(); }, 0);

    const doSubmit = () => submitOffline(input, err, gen, activeKey);
    unlockBtn.addEventListener("click", doSubmit);
    container.querySelector("#mp-go").addEventListener("click", doSubmit);
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") doSubmit();
    });

    container.querySelector("#mp-google-signin").addEventListener("click", () => {
        navigate("login");
    });

    container.querySelector("#mp-add-account").addEventListener("click", () => {
        navigate("login");
    });

    container.querySelector("#mp-forget-device").addEventListener("click", async () => {
        const confirmed = await showConfirm(
            "Remove the encrypted offline vault and trusted-device status from this browser? Your notes in Google Drive are not affected.",
            "Forget this device"
        );
        if (!confirmed || gen !== renderGen) return;
        try {
            await forgetDevice(activeKey);
        } catch (e) {
            console.error("Failed to forget device", e);
        }
        if (gen !== renderGen) return;
        const remaining = await listTrustedAccounts().catch(() => []);
        if (gen !== renderGen) return;
        if (remaining.length > 0 && container.isConnected) {
            renderOffline(container, gen);
        } else {
            logout({ forceLogin: true });
        }
    });

    offlineEscHandler = (e) => {
        if (e.key !== "Escape") return;
        if (hasOpenOverlay()) return;
        input.value = "";
        err.textContent = "";
    };
    document.addEventListener("keydown", offlineEscHandler);
}

// ---- Back / Escape guards ---------------------------------------------------

// Leaving the online unlock screen in any way other than a successful unlock invalidates auth.
function exitToLogin() {
    removeBackGuard();
    logout();
}

function installBackGuard() {
    history.pushState({ mp: true }, "");
    backGuard = () => exitToLogin();
    window.addEventListener("popstate", backGuard);
    document.addEventListener("keydown", escHandler);
}

function escHandler(e) {
    if (e.key === "Escape" && !hasOpenOverlay()) exitToLogin();
}

function removeBackGuard() {
    if (backGuard) {
        window.removeEventListener("popstate", backGuard);
        document.removeEventListener("keydown", escHandler);
        backGuard = null;
    }
}

function removeOfflineEscHandler() {
    if (offlineEscHandler) {
        document.removeEventListener("keydown", offlineEscHandler);
        offlineEscHandler = null;
    }
}

// ---- Shared TOTP & WebAuthn 2FA verification steps --------------------------

// Returns "ok" when verified, "cancelled" if the user cancelled the prompt, or
// "locked_out" when MAX_FAILED_TOTP_ATTEMPTS invalid codes were submitted.
async function verifyTotpStep(totpCfg, { isOffline, accountKey } = {}) {
    let onlineAttempts = 0;
    const period = typeof totpCfg.period === "number" && totpCfg.period > 0 ? totpCfg.period : 30;
    const digits = Number.isInteger(totpCfg.digits) && totpCfg.digits >= 1 && totpCfg.digits <= 10 ? totpCfg.digits : 6;

    const result = await showTotpPrompt({
        title: "Two-Factor Authentication",
        message: "Enter the 6-digit code from your authenticator app.",
        okLabel: "Verify",
        onVerify: async (code) => {
            let valid = false;
            try {
                valid = await verifyTotp(totpCfg.secret, code, { period, digits });
            } catch (e) {
                console.error("TOTP verification error", e);
                return { ok: false, abort: true, error: "Two-Factor Authentication error." };
            }
            if (valid) {
                if (isOffline) {
                    try { await resetFailedTotpAttempts(accountKey); } catch (_) {}
                }
                return { ok: true };
            }

            let attempts;
            if (isOffline) {
                const rec = await recordFailedTotpAttempt(accountKey);
                attempts = rec.attempts;
            } else {
                attempts = ++onlineAttempts;
            }

            if (attempts >= MAX_FAILED_TOTP_ATTEMPTS) {
                return { ok: false, abort: true, error: "Too many invalid codes." };
            }
            const remaining = MAX_FAILED_TOTP_ATTEMPTS - attempts;
            return {
                ok: false,
                error: `Invalid 6-digit code (${remaining} attempts remaining).`,
            };
        },
    });

    if (result === true) return "ok";
    if (result === false) return "locked_out";
    return "cancelled";
}

// Hardware 2FA prompt when WebAuthn PRF is enrolled in "2fa" mode (#7).
// Returns true when assertion succeeds, false when cancelled.
async function verifyWebAuthn2faStep(waRecord, expectedEmail) {
    const body = document.createElement("div");
    body.id = "webauthn-2fa-modal";
    body.className = "modal-text";

    const msg = document.createElement("p");
    msg.textContent = "Touch your security key or verify with your passkey / fingerprint to complete Hardware 2FA.";
    body.appendChild(msg);

    const errEl = document.createElement("div");
    errEl.id = "webauthn-2fa-error";
    errEl.className = "inline-error";
    body.appendChild(errEl);

    let verifying = false;
    const onVerify = () => {
        if (verifying) return undefined;
        verifying = true;
        errEl.textContent = "";
        return (async () => {
            try {
                const res = await assertWebAuthnPrf(waRecord, { expectedEmail });
                if (res && res.mode === "2fa" && res.verified === true) {
                    return true;
                }
                verifying = false;
                errEl.textContent = "Hardware 2FA verification failed. Please try again.";
                return undefined;
            } catch (e) {
                verifying = false;
                if (e && e.code === "PRF_UNSUPPORTED") {
                    errEl.textContent = e.message;
                } else if (e && (e.name === "NotAllowedError" || e.code === "WEBAUTHN_CANCELLED")) {
                    errEl.textContent = "Passkey prompt was cancelled. Tap Verify with Passkey to try again.";
                } else {
                    errEl.textContent = (e && e.message) || "Hardware 2FA verification failed. Please try again.";
                }
                return undefined;
            }
        })();
    };

    const res = await buildModal({
        title: "Hardware 2FA Required",
        body,
        buttons: [
            { label: "Cancel", value: false, variant: "btn-tonal", isCancel: true },
            { label: "Verify with Passkey", variant: "btn-filled", primary: true, onClick: onVerify },
        ],
    });
    return res === true;
}

// ---- Online submission ------------------------------------------------------

async function submitOnline(input, err, trustCb, getTrustState) {
    if (submitting) return;
    err.textContent = "";
    const value = input.value;
    if (!value) return; // empty: do nothing

    submitting = true;
    try {
        // Exactly 16 digits (numbers only) means a recovery code. Anything with a
        // non-digit character — or any other length — is treated as a master password.
        const isRecoveryCode = /^\d{16}$/.test(value);
        if (isRecoveryCode) {
            await handleRecoveryCode(value, err);
        } else {
            await handleMasterPassword(value, err, trustCb, getTrustState);
        }
    } finally {
        submitting = false;
    }
}

// Load and decrypt config.json. Normally there is exactly one (unchanged path).
// If duplicates exist (Drive allows same-named files), be careful - one of them
// may be the ONLY key to the user's notes (see instructions/data-storage.md):
//   - use the copy whose file password actually opens the existing notes
//     (else the oldest by DateTimeCreated, else the first);
//   - delete only EXACT duplicates of it (same file password);
//   - never delete a copy that doesn't open with this master password, or that
//     holds a different file password.
// Returns { configJson, configCipher, otherOpenedKeys }, or throws NO_CONFIG / DECRYPT_FAILED.
async function loadConfigJson(masterPassword) {
    const configFiles = (await listChildren(state.folders.config))
        .filter((f) => f.name === CONFIG_FILE_NAME);

    if (configFiles.length === 0) throw new Error("NO_CONFIG");

    if (configFiles.length === 1) {
        const cipher = await downloadText(configFiles[0].id);
        try {
            const json = JSON.parse(decryptData(cipher, masterPassword));
            return { configJson: json, configCipher: cipher, otherOpenedKeys: [] };
        } catch (_) {
            throw new Error("DECRYPT_FAILED");
        }
    }

    // Several copies: which ones open with this master password?
    const opened = [];
    for (const f of configFiles) {
        try {
            const cipher = await downloadText(f.id);
            const json = JSON.parse(decryptData(cipher, masterPassword));
            if (json && typeof json.file_password === "string" && json.file_password) {
                opened.push({ file: f, json, cipher });
            }
        } catch (_) {
            /* not this password's copy - left alone */
        }
    }
    if (opened.length === 0) throw new Error("DECRYPT_FAILED"); // keep all, delete none

    const keeper = await pickConfigToUse(opened);

    for (const o of opened) {
        if (o !== keeper && o.json.file_password === keeper.json.file_password) {
            try {
                await deleteFile(o.file.id); // an exact duplicate: safe to remove
            } catch (delErr) {
                console.error("Failed to delete duplicate config.json", delErr);
            }
        }
    }
    const otherOpenedKeys = [
        ...new Set(
            opened
                .filter((o) => o.json.file_password !== keeper.json.file_password)
                .map((o) => o.json.file_password)
        ),
    ];
    return { configJson: keeper.json, configCipher: keeper.cipher, otherOpenedKeys };
}

// Of several config.json copies that open with the master password, the one to
// use: the one whose file password opens the existing notes (up to 5 notes are
// tried); otherwise the oldest (DateTimeCreated); otherwise the first.
async function pickConfigToUse(opened) {
    const byAge = [...opened].sort((a, b) =>
        ((a.file.appProperties || {}).DateTimeCreated || "9999").localeCompare((b.file.appProperties || {}).DateTimeCreated || "9999"));
    const distinctKeys = [...new Set(opened.map((o) => o.json.file_password))];
    if (distinctKeys.length === 1) return byAge[0];

    const notes = (await listChildren(state.folders.entries)).slice(0, 5);
    for (const note of notes) {
        let cipher;
        try { cipher = await downloadText(note.id); } catch (_) { continue; }
        const opens = distinctKeys.filter((key) => {
            try { decryptData(cipher, key); return true; } catch (_) { return false; }
        });
        if (opens.length === 1) return byAge.find((o) => o.json.file_password === opens[0]);
    }
    return byAge[0];
}

async function handleMasterPassword(masterPassword, err, trustCb, getTrustState) {
    let cfg;
    let configCipher;
    let settings = { ...DEFAULT_SETTINGS };
    let settingsCipher = null;

    try {
        await withStatus("Unlocking...", async () => {
            const loaded = await loadConfigJson(masterPassword);
            cfg = loaded.configJson;
            configCipher = loaded.configCipher;
            const otherOpenedKeys = loaded.otherOpenedKeys;

            // Fail-closed settings.json loading: if settings.json exists on Drive,
            // it MUST download and decrypt cleanly so TOTP can never be silently dropped.
            const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
            if (sf) {
                try {
                    settingsCipher = await downloadText(sf.id);
                } catch (dlErr) {
                    console.error("Failed to download settings.json", dlErr);
                    throw new Error("SETTINGS_LOAD_FAILED");
                }
                try {
                    settings = JSON.parse(decryptData(settingsCipher, cfg.file_password));
                } catch (decErr) {
                    // Only tolerate unreadable settings.json when duplicate config.json
                    // copies with different keys exist and settings.json provably decrypts
                    // with one of those other keys without TOTP enabled (accidental re-setup).
                    let matchedNonTotpOtherKey = false;
                    for (const otherKey of otherOpenedKeys) {
                        try {
                            const otherSettings = JSON.parse(decryptData(settingsCipher, otherKey));
                            if (!(otherSettings && otherSettings.totp && otherSettings.totp.enabled)) {
                                matchedNonTotpOtherKey = true;
                                break;
                            }
                        } catch (_) {}
                    }
                    if (matchedNonTotpOtherKey) {
                        console.error("Could not read settings with keeper key; using defaults", decErr);
                        settings = { ...DEFAULT_SETTINGS };
                        settingsCipher = null;
                    } else {
                        console.error("Failed to decrypt settings.json", decErr);
                        throw new Error("SETTINGS_LOAD_FAILED");
                    }
                }
            }
        });
    } catch (e) {
        if (e.message === "DECRYPT_FAILED") {
            err.textContent = "Decryption failed. Please check your master password";
        } else if (e.message === "NO_CONFIG") {
            err.textContent = "Your config file is missing. Enter one of your recovery codes to restore access to your notes.";
        } else if (e.message === "SETTINGS_LOAD_FAILED") {
            err.textContent = "Could not load your encrypted settings from Google Drive. Please try again.";
        } else {
            console.error(e);
            err.textContent = "Something went wrong. Please try again.";
        }
        return;
    }

    // Look up whether this account already has an isolated trusted slot on this browser.
    let existingAcctKey = null;
    let existingMeta = null;
    if (isLocalVaultSupported() && state.userEmail) {
        try {
            const accounts = await listTrustedAccounts();
            const match = accounts.find(
                (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
            if (match) {
                existingAcctKey = match.accountKey;
                existingMeta = await getTrustedDeviceMeta(existingAcctKey);
            }
        } catch (_) {}
    }

    const trustedForThis = Boolean(existingMeta && existingMeta.configCipher);
    const revokedRemotely = Boolean(
        trustedForThis &&
        typeof settings?.device_epoch === "number" &&
        (existingMeta.deviceEpoch || 0) < settings.device_epoch
    );

    // TOTP gate BEFORE assigning state.configJson / state.settingsJson.
    const totpEnabled = Boolean(settings && settings.totp && settings.totp.enabled);
    if (totpEnabled) {
        if (!settings.totp.secret) {
            err.textContent = "Two-Factor Authentication settings are invalid. Please use a recovery code to restore access.";
            return;
        }
        const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: false });
        if (totpOutcome === "locked_out") {
            await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
            exitToLogin();
            return;
        }
        if (totpOutcome !== "ok") {
            return; // cancelled: do not populate state or navigate
        }
    }

    // Hardware 2FA gate (#7) when enrolled in "2fa" mode on this trusted browser.
    if (existingAcctKey && !revokedRemotely) {
        let waRecord = null;
        try {
            waRecord = await loadWebAuthnKeyRecord(existingAcctKey);
        } catch (_) {
            waRecord = null;
        }
        if (waRecord && waRecord.mode === "2fa") {
            if (!isWebAuthnSupported()) {
                err.textContent = "Hardware 2FA passkey is required but WebAuthn is not supported in this browser.";
                return;
            }
            const ok2fa = await verifyWebAuthn2faStep(waRecord, state.userEmail);
            if (!ok2fa) return;
        }
    }

    state.mode = "online";
    state.configJson = cfg;
    state.settingsJson = settings;
    state.totpVerified = totpEnabled;
    state.shoulderSurfing = Boolean(settings && settings.shoulder_surfing_default === true);
    state.offlineOutboxEnabled = Boolean(settings && settings.offline_edit_outbox);
    state.pendingOutboxCount = 0;

    // Handle optional trusted-device offline cache sync or removal (isolated per account).
    if (isLocalVaultSupported()) {
        const trustState = typeof getTrustState === "function"
            ? getTrustState()
            : { wasTrusted: false, userToggled: false, initDone: true };
        const trustChecked = Boolean(
            trustCb && (trustCb.checked || (!trustState.initDone && !trustState.userToggled && trustedForThis))
        );

        if (trustChecked) {
            try {
                const acctKey = existingAcctKey || (await resolveAccountKeyForEmail(state.userEmail));
                if (revokedRemotely) {
                    await forgetDevice(acctKey);
                }
                await withStatus("Syncing offline vault...", async () => {
                    const entriesList = await listChildrenForSync(state.folders.entries);
                    await syncVaultFromDrive({
                        accountKey: acctKey,
                        filePassword: cfg.file_password,
                        configCipher,
                        settingsCipher,
                        settingsJson: settings,
                        accountEmail: state.userEmail,
                        username: state.username,
                        fullName: state.fullName,
                        entriesList,
                        downloadFn: (id) => downloadText(id),
                        totpEnabled,
                    });
                });
                await setActiveAccountKey(acctKey);
                state.activeAccountKey = acctKey;
                state.trustedDevice = true;
                state.lastSyncAt = Date.now();
                state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);
                if (revokedRemotely) {
                    await flashStatus("This device was revoked remotely — refreshed offline cache.");
                }
            } catch (syncErr) {
                console.error("Initial offline vault sync failed", syncErr);
                state.trustedDevice = revokedRemotely ? false : trustedForThis;
                state.lastSyncAt = !revokedRemotely && trustedForThis ? existingMeta.lastSyncAt : null;
                if (existingAcctKey && state.trustedDevice) {
                    state.activeAccountKey = existingAcctKey;
                }
                await showAlert(
                    "Could not finish syncing the offline vault right now. You are signed in online and can retry syncing from Settings.",
                    "Offline sync incomplete"
                );
            }
        } else if (existingAcctKey && (revokedRemotely || trustedForThis || trustState.wasTrusted)) {
            try {
                await forgetDevice(existingAcctKey);
            } catch (forgetErr) {
                console.error("Failed to forget device on untrust", forgetErr);
            }
            state.trustedDevice = false;
            state.lastSyncAt = null;
        } else {
            state.trustedDevice = false;
            state.lastSyncAt = null;
        }
    }

    removeBackGuard();
    applyTheme();
    applyNoteFontSize();
    navigate("main");
    await maybeShowRecoveryReminder();
}

// ---- Offline submission (Master Password & WebAuthn PRF) --------------------

async function submitOfflineWebAuthn(waRecord, activeKey, meta, err, gen) {
    if (submitting) return;
    err.textContent = "";
    submitting = true;
    try {
        let assertion;
        try {
            assertion = await assertWebAuthnPrf(waRecord, { expectedEmail: meta.accountEmail });
        } catch (e) {
            if (gen !== renderGen) return;
            if (e && e.code === "PRF_UNSUPPORTED") {
                err.textContent = e.message;
            } else if (e && (e.name === "NotAllowedError" || e.code === "WEBAUTHN_CANCELLED")) {
                err.textContent = "Passkey unlock cancelled. Try again or enter your master password.";
            } else {
                err.textContent = "Passkey unlock failed. Try again or enter your master password.";
            }
            return;
        }
        if (gen !== renderGen) return;

        const fp = assertion && assertion.filePassword;
        if (typeof fp !== "string" || !fp.length) {
            err.textContent = "Passkey unlock did not return a valid vault key. Please use your master password.";
            return;
        }

        let settings = { ...DEFAULT_SETTINGS };
        let manifest = null;
        try {
            await withStatus("Unlocking...", async () => {
                await cryptoReady;
                if (meta.settingsCipher) {
                    settings = JSON.parse(decryptData(meta.settingsCipher, fp));
                }
                manifest = await readDecryptedManifest(fp, activeKey);
            });
        } catch (decErr) {
            console.error("Failed to decrypt offline vault with passkey key", decErr);
            err.textContent = "Passkey could not decrypt this offline vault. Please unlock with your master password.";
            return;
        }
        if (gen !== renderGen) return;

        if (!manifest) {
            err.textContent = "Offline vault data is missing. Please sign in with Google to re-sync.";
            return;
        }

        await resetFailedMasterAttempts(activeKey).catch(() => {});

        // Cross-check TOTP integrity across settings, metadata hint, and manifest.
        const totpRequired = Boolean(
            (settings && settings.totp && settings.totp.enabled) ||
            meta.totpEnabledHint ||
            (manifest && manifest.totpEnabled)
        );
        if (totpRequired) {
            if (!(settings && settings.totp && settings.totp.secret)) {
                err.textContent = "Two-Factor Authentication data is missing or invalid. Please sign in with Google.";
                return;
            }
            const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: true, accountKey: activeKey });
            if (totpOutcome === "locked_out") {
                await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
                logout();
                return;
            }
            if (totpOutcome !== "ok") {
                return;
            }
        }

        state.mode = "offline";
        state.trustedDevice = true;
        state.activeAccountKey = activeKey;
        state.userEmail = meta.accountEmail || "";
        state.username = meta.username || (meta.accountEmail ? meta.accountEmail.split("@")[0] : "user");
        state.fullName = meta.fullName || "";
        state.lastSyncAt = meta.lastSyncAt ?? null;
        state.configJson = { file_password: fp };
        state.settingsJson = settings || { ...DEFAULT_SETTINGS };
        state.totpVerified = Boolean(settings && settings.totp && settings.totp.enabled);
        state.shoulderSurfing = Boolean(state.settingsJson && state.settingsJson.shoulder_surfing_default === true);
        state.offlineOutboxEnabled = Boolean(meta.offlineOutboxEnabled || (state.settingsJson && state.settingsJson.offline_edit_outbox));
        state.pendingOutboxCount = await countOfflineOutboxOps(activeKey).catch(() => 0);

        removeOfflineEscHandler();
        applyTheme();
        applyNoteFontSize();
        navigate("main");
    } finally {
        submitting = false;
    }
}

async function submitOffline(input, err, gen, activeKeyParam) {
    if (submitting) return;
    err.textContent = "";
    const pwd = input.value;
    if (!pwd) return;

    // 16 digits is a recovery code — requires online Google sign-in; do not
    // count it as a failed master password attempt.
    if (/^\d{16}$/.test(pwd)) {
        err.textContent = "Recovery codes require an internet connection. Tap Sign in with Google first.";
        return;
    }

    submitting = true;
    try {
        const activeKey = activeKeyParam || (await getActiveAccountKey());
        let meta = null;
        try {
            meta = await getTrustedDeviceMeta(activeKey);
        } catch (e) {
            console.error("Failed to load trusted device metadata", e);
        }
        if (gen !== renderGen) return;

        if (!meta || !meta.configCipher) {
            navigate("login");
            return;
        }
        if (isTrustedVaultExpired(meta)) {
            const ttlDays = meta.ttlDays;
            try { await forgetDevice(activeKey); } catch (_) {}
            if (gen !== renderGen) return;
            navigate("login", {
                notice: `Offline access on this device expired after ${ttlDays} days without Google sign-in. Please sign in with Google.`,
            });
            return;
        }

        let cfg = null;
        let decryptOk = false;
        await withStatus("Unlocking...", async () => {
            await cryptoReady;
            try {
                const parsed = JSON.parse(decryptData(meta.configCipher, pwd));
                if (parsed && typeof parsed.file_password === "string" && parsed.file_password) {
                    cfg = parsed;
                    decryptOk = true;
                }
            } catch (_) {
                decryptOk = false;
            }
        });
        if (gen !== renderGen) return;

        if (!decryptOk) {
            const { attempts, wiped } = await recordFailedMasterAttempt(activeKey);
            if (gen !== renderGen) return;
            if (wiped) {
                await showAlert(
                    "Too many failed attempts. Offline data on this device was cleared. Please sign in with Google.",
                    "Offline vault cleared"
                );
                navigate("login", { notice: "Offline vault cleared after 10 failed unlock attempts." });
                return;
            }
            if (attempts >= 7) {
                err.textContent =
                    `Wrong master password. ${MAX_FAILED_MASTER_ATTEMPTS - attempts} attempts remaining before offline data on this device is cleared.`;
            } else {
                err.textContent = "Wrong master password.";
            }
            return;
        }

        await resetFailedMasterAttempts(activeKey);

        // Fail-closed decryption of cached settings.json (when present).
        let settings = { ...DEFAULT_SETTINGS };
        if (meta.settingsCipher) {
            try {
                settings = JSON.parse(decryptData(meta.settingsCipher, cfg.file_password));
            } catch (decErr) {
                console.error("Failed to decrypt offline settings", decErr);
                err.textContent = "Could not decrypt offline settings. Please sign in with Google to re-sync.";
                return;
            }
        }

        // Fail-closed decryption of vault_manifest.
        let manifest;
        try {
            manifest = await readDecryptedManifest(cfg.file_password, activeKey);
        } catch (manErr) {
            console.error("Failed to decrypt offline vault manifest", manErr);
            err.textContent = "Could not decrypt offline vault. Please sign in with Google to re-sync.";
            return;
        }
        if (!manifest) {
            err.textContent = "Offline vault data is missing. Please sign in with Google to re-sync.";
            return;
        }

        // Cross-check TOTP integrity across settings, metadata hint, and manifest.
        const totpRequired = Boolean(
            (settings && settings.totp && settings.totp.enabled) ||
            meta.totpEnabledHint ||
            (manifest && manifest.totpEnabled)
        );
        if (totpRequired) {
            if (!(settings && settings.totp && settings.totp.secret)) {
                err.textContent = "Two-Factor Authentication data is missing or invalid. Please sign in with Google.";
                return;
            }
            const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: true, accountKey: activeKey });
            if (totpOutcome === "locked_out") {
                await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
                logout();
                return;
            }
            if (totpOutcome !== "ok") {
                return; // cancelled: do not populate state or navigate
            }
        }

        // Hardware 2FA gate (#7) when enrolled in "2fa" mode for this offline vault.
        let waRecord = null;
        try {
            waRecord = await loadWebAuthnKeyRecord(activeKey);
        } catch (_) {
            waRecord = null;
        }
        if (waRecord && waRecord.mode === "2fa") {
            if (!isWebAuthnSupported()) {
                err.textContent = "Hardware 2FA passkey is required but WebAuthn is not supported in this browser.";
                return;
            }
            const ok2fa = await verifyWebAuthn2faStep(waRecord, meta.accountEmail);
            if (!ok2fa) return;
        }

        state.mode = "offline";
        state.trustedDevice = true;
        state.activeAccountKey = activeKey;
        state.userEmail = meta.accountEmail || "";
        state.username = meta.username || (meta.accountEmail ? meta.accountEmail.split("@")[0] : "user");
        state.fullName = meta.fullName || "";
        state.lastSyncAt = meta.lastSyncAt ?? null;
        state.configJson = cfg;
        state.settingsJson = settings || { ...DEFAULT_SETTINGS };
        state.totpVerified = Boolean(settings && settings.totp && settings.totp.enabled);
        state.shoulderSurfing = Boolean(state.settingsJson && state.settingsJson.shoulder_surfing_default === true);
        state.offlineOutboxEnabled = Boolean(meta.offlineOutboxEnabled || (state.settingsJson && state.settingsJson.offline_edit_outbox));
        state.pendingOutboxCount = await countOfflineOutboxOps(activeKey).catch(() => 0);

        removeOfflineEscHandler();
        applyTheme();
        applyNoteFontSize();
        navigate("main");
    } finally {
        submitting = false;
    }
}

// ---- Recovery code reset (online only) --------------------------------------

async function handleRecoveryCode(code, err) {
    // Are there any recovery files at all?
    let recoveryFiles;
    try {
        recoveryFiles = await withStatus("Checking...", () => listRecoveryFiles());
    } catch (e) {
        console.error(e);
        err.textContent = "Something went wrong. Please try again.";
        return;
    }
    if (recoveryFiles.length === 0) {
        await showAlert(
            "Sorry, you're out of luck - you don't have any recovery codes left. Try your best to remember your master password!!",
            "No recovery codes"
        );
        exitToLogin();
        return;
    }

    // Try the code against each recovery file (slow Argon2id decryption, by
    // design - see recovery.js). None decrypting = wrong or already-used code.
    let found;
    try {
        found = await withStatus("Verifying...", () => findRecoveryFile(code, recoveryFiles));
    } catch (e) {
        console.error(e);
        err.textContent = "Something went wrong. Please try again.";
        return;
    }
    if (!found) {
        err.textContent = "Invalid recovery code";
        return;
    }
    const { file: recoveryFile, recoveryJson } = found;

    // Code valid: ask user for a new master password. The reset page installs
    // its own exit guards, so release ours while it is shown.
    removeBackGuard();
    const newMaster = await promptResetPassword();
    if (newMaster === null) {
        logout();
        return;
    }

    // Check if TOTP is enabled in settings.json before modifying Drive so the
    // user can choose to keep or disable TOTP (or cancel cleanly without using the code).
    let currentSettings = null;
    let currentSettingsCipher = null;
    let disableTotp = false;
    try {
        await withStatus("Checking settings...", async () => {
            const settingsMeta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
            if (settingsMeta) {
                currentSettingsCipher = await downloadText(settingsMeta.id);
                currentSettings = JSON.parse(decryptData(currentSettingsCipher, recoveryJson.file_password));
            }
        });
    } catch (e) {
        console.error("Failed to inspect settings during recovery reset", e);
        currentSettings = null;
        currentSettingsCipher = null;
    }

    if (currentSettings && currentSettings.totp && currentSettings.totp.enabled) {
        const totpChoice = await showYesNo(
            "Two-Factor Auth (TOTP) is enabled on this account.\n\nKeep TOTP enabled? Choose Disable if you lost your authenticator app.",
            "Two-Factor Auth (TOTP)",
            { yesLabel: "Keep TOTP", noLabel: "Disable TOTP" }
        );
        if (totpChoice === "cancel") {
            exitToLogin();
            return;
        }
        if (totpChoice === "no") {
            disableTotp = true;
        }
    }

    // 1) Reset the master password (and disable TOTP in settings.json if requested).
    //    The code is NOT used up yet, so if this fails the user can simply try again.
    let configFile;
    let updatedSettingsCipher = currentSettingsCipher;
    let updatedSettingsJson = currentSettings;
    try {
        await withStatus("Resetting master password...", async () => {
            state.configJson = recoveryJson;
            // Verify the re-encrypted config decrypts with the new master password
            // before overwriting config.json, so a bad write can't lock the user out.
            configFile = encryptVerified(JSON.stringify(state.configJson), newMaster);
            await upsertTextFile(CONFIG_FILE_NAME, configFile, state.folders.config, appMetaProps("config"));

            if (disableTotp) {
                const nextSettings = { ...currentSettings };
                delete nextSettings.totp;
                updatedSettingsCipher = encryptVerified(JSON.stringify(nextSettings), recoveryJson.file_password);
                await upsertTextFile(SETTINGS_FILE_NAME, updatedSettingsCipher, state.folders.config, appMetaProps("settings"));
                updatedSettingsJson = nextSettings;
            }
        });
    } catch (e) {
        console.error(e);
        // The reset page is still on screen (the unlock page's inline error area
        // is gone), so report in a popup, then start over at login. The code was
        // not used up, so the user can simply try again.
        await showAlert(
            e && e.message === "ENCRYPT_VERIFY_FAILED"
                ? "Could not securely reset your password (encryption self-check failed). Your old config was left untouched and your recovery code was not used up - please try again."
                : "Something went wrong resetting your password. Your recovery code was not used up - please try again.",
            "Reset failed"
        );
        exitToLogin();
        return;
    }

    // If this device is trusted for this account, update the cached configCipher
    // (and settingsCipher/TOTP flag if disabled) so offline unlock uses the new master password,
    // and clear any local WebAuthn passkey record so stale credentials cannot linger.
    if (isLocalVaultSupported() && state.userEmail) {
        try {
            const accounts = await listTrustedAccounts();
            const match = accounts.find(
                (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
            if (match) {
                await cacheUpdatedConfig({
                    accountKey: match.accountKey,
                    filePassword: recoveryJson.file_password,
                    configCipher: configFile,
                    settingsCipher: disableTotp ? updatedSettingsCipher : undefined,
                    settingsJson: disableTotp ? updatedSettingsJson : undefined,
                    totpEnabled: disableTotp ? false : undefined,
                });
                await deleteWebAuthnKeyRecord(match.accountKey).catch(() => {});
            }
        } catch (cacheErr) {
            console.error("Failed to update local offline config cache after password reset", cacheErr);
        }
    }

    // 2) Never let a recovery reset leave you with 0 or 1 codes: if you then
    //    forgot the new password too, you'd be locked out for good. So require
    //    10 new codes now, BEFORE this code is used up. If that fails and the
    //    user finishes anyway, the code is kept (not used up) as a way back in.
    const remainingAfterUse = recoveryFiles.length - 1;
    let keepCode = false;
    if (remainingAfterUse <= 1) {
        keepCode = !(await requireCodesAfterReset(remainingAfterUse));
    }

    // 3) Exhaust the code by deleting its recovery file (unless kept above).
    //    Reflect the settings too (non-fatal: the session ends right after).
    let exhausted = !keepCode;
    await withStatus("Finishing...", async () => {
        if (!keepCode) {
            try {
                await deleteFile(recoveryFile.id);
            } catch (e) {
                // 404: already gone - a new set was just generated above, which
                // replaced (deleted) all previous codes, this one included.
                if (!(e && e.status === 404)) {
                    console.error("Failed to exhaust recovery code", e);
                    exhausted = false;
                }
            }
        }
        if (updatedSettingsJson) {
            state.settingsJson = updatedSettingsJson;
        } else {
            try {
                const settingsMeta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
                if (settingsMeta) {
                    const settingsCipher = await downloadText(settingsMeta.id);
                    state.settingsJson = JSON.parse(decryptData(settingsCipher, recoveryJson.file_password));
                }
            } catch (e) {
                console.error("Failed to load settings", e);
            }
        }
    });

    await showAlert(
        keepCode
            ? "Your master password has been reset. You can now use your new master password to login. New recovery codes could not be generated, so the recovery code you just used was NOT used up and still works. Please generate new recovery codes after you log in."
            : exhausted
                ? "Recovery code used successfully and exhausted. Your master password has been reset. You can now use your new master password to login"
                : "Your master password has been reset. You can now use your new master password to login. However, this recovery code could not be marked as used, so please Wipe and re-Generate your recovery codes after logging in.",
        "Master password reset"
    );
    exitToLogin();
}
