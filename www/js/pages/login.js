import { navigate, logout } from "../app.js";
import { state } from "../state.js";
import { requestAccessToken } from "../lib/google.js";
import { withStatus, showAlert, buildModal } from "../lib/dialogs.js";
import { loadUserInfo, ensureFolders, isNewUser, existingData } from "../flow.js";
import { cryptoReady } from "../crypto/crypto.js";
import {
    isLocalVaultSupported,
    listTrustedAccounts,
    getTrustedDeviceMeta,
    isTrustedVaultExpired,
} from "../lib/localVault.js";
import {
    shouldShowAndroidAppDownload,
    triggerAndroidApkDownload,
} from "../lib/androidDownload.js";

let renderGen = 0;

export function render(container, params = {}) {
    const gen = ++renderGen;
    container.innerHTML = `
        <div class="page page-centered">
            <div class="auth-card">
                <h1 class="brand-title">eNotesMgr</h1>
                <p class="tagline">Your notes, securely stored on Google Drive.</p>
                <button id="login-btn" class="btn btn-filled btn-google">
                    <span class="g-icon">G</span>
                    Login with Google
                </button>
            </div>
        </div>`;

    const card = container.querySelector(".auth-card");
    const loginBtn = container.querySelector("#login-btn");

    if (params && params.notice) {
        const noticeEl = document.createElement("p");
        noticeEl.id = "login-notice";
        noticeEl.className = "auth-notice";
        noticeEl.textContent = params.notice;
        card.insertBefore(noticeEl, loginBtn);
    }

    loginBtn.addEventListener("click", () => onLogin(loginBtn));

    let downloadAndroidBtn = null;
    if (shouldShowAndroidAppDownload()) {
        downloadAndroidBtn = document.createElement("button");
        downloadAndroidBtn.id = "btn-login-download-android";
        downloadAndroidBtn.type = "button";
        downloadAndroidBtn.className = "btn btn-tonal full-width btn-android-download";
        downloadAndroidBtn.textContent = "Download Native Android App";
        downloadAndroidBtn.title = "Download the signed Native Android APK (eNotesMgr-release.apk)";
        downloadAndroidBtn.addEventListener("click", async () => {
            await triggerAndroidApkDownload({ showAlertFn: showAlert });
        });
        card.appendChild(downloadAndroidBtn);
    }

    if (isLocalVaultSupported() && !(params && params.skipOfflineCheck)) {
        (async () => {
            let hasValidOffline = false;
            const meta = await getTrustedDeviceMeta();
            if (meta && meta.configCipher && !isTrustedVaultExpired(meta)) {
                hasValidOffline = true;
            } else {
                const accounts = await listTrustedAccounts();
                for (const acct of accounts) {
                    const m = await getTrustedDeviceMeta(acct.accountKey).catch(() => null);
                    if (m && m.configCipher && !isTrustedVaultExpired(m)) {
                        hasValidOffline = true;
                        break;
                    }
                }
            }
            if (gen !== renderGen || !card.isConnected || !hasValidOffline) return;
            if (card.querySelector("#login-back-offline")) return;
            const backBtn = document.createElement("button");
            backBtn.id = "login-back-offline";
            backBtn.type = "button";
            backBtn.className = "btn btn-tonal full-width";
            backBtn.textContent = "Unlock offline on this device";
            backBtn.addEventListener("click", () => {
                navigate("masterPassword", { mode: "offline" });
            });
            if (downloadAndroidBtn && downloadAndroidBtn.parentNode === card) {
                card.insertBefore(backBtn, downloadAndroidBtn);
            } else {
                card.appendChild(backBtn);
            }
        })().catch(() => {});
    }
}

export function teardown() {
    renderGen++;
}

async function onLogin(loginBtn) {
    if (loginBtn.disabled) return;
    loginBtn.disabled = true;
    try {
        let token;
        try {
            token = await requestAccessToken({ prompt: "select_account" });
        } catch (err) {
            await showAlert("Google sign-in was cancelled or failed. Please try again.", "Sign-in failed");
            return;
        }
        state.accessToken = token;
        state.mode = "online";

        try {
            await withStatus("Loading...", async () => {
                await cryptoReady; // ensure WASM crypto is ready for the session
                await loadUserInfo();
                await ensureFolders();
            });

            const newUser = await withStatus("Loading...", () => isNewUser());
            if (!newUser) {
                state.mode = "online";
                navigate("masterPassword", { mode: "online" });
                return;
            }
            // No config.json. Only a genuinely empty account gets the setup page:
            // setting up over existing data would create a second config.json with
            // a NEW key, next to the real one (see instructions/data-storage.md).
            const data = await withStatus("Loading...", () => existingData());
            if (data.recoveryCodes > 0) {
                await showAlert(
                    "Your eNotesMgr data was found in Google Drive, but its config file is missing or couldn't be read. " +
                    "Nothing has been changed. If this was a temporary Google Drive problem, simply log in again. " +
                    "Otherwise, enter one of your recovery codes on the next screen: it restores access to all your notes.",
                    "Config file missing"
                );
                state.mode = "online";
                navigate("masterPassword", { mode: "online" });
            } else if (data.notes > 0) {
                const choice = await buildModal({
                    title: "Config file missing",
                    body: Object.assign(document.createElement("div"), {
                        className: "modal-text",
                        textContent:
                            `You have ${data.notes} note(s) in Google Drive, but their config file is missing and there are no recovery codes, ` +
                            "so they can't be opened. If this is a temporary Google Drive problem, log out and try again later. " +
                            "Setting up a new account will NOT delete those notes, but they can't be opened with it.",
                    }),
                    buttons: [
                        { label: "Log out", value: "logout", primary: true, variant: "btn-filled", isCancel: true },
                        { label: "Set up a new account", value: "setup", variant: "btn-tonal" },
                    ],
                });
                if (choice === "setup") {
                    state.mode = "online";
                    navigate("setup", { mode: "online" });
                } else {
                    logout({ forceLogin: true });
                }
            } else {
                state.mode = "online";
                navigate("setup", { mode: "online" }); // a genuinely new user
            }
        } catch (err) {
            console.error(err);
            await showAlert("Could not access your Google Drive. Please try logging in again.", "Error");
        }
    } finally {
        if (loginBtn && loginBtn.isConnected) loginBtn.disabled = false;
    }
}
