import { navigate, logout } from "../app.js";
import { state } from "../state.js";
import { showAlert, showConfirm, flashStatus } from "../lib/dialogs.js";
import { wipeAppData } from "../wipeAppData.js";
import { decryptSensitiveFile } from "../sensitiveDecrypt.js";
import { forgetDevice } from "../lib/localVault.js";
import { copySecretWithAutoClear } from "../lib/clipboard.js";
import { showPasswordGeneratorModal } from "../lib/pwgen.js";

const isMobile = () => window.matchMedia("(max-width: 768px)").matches;

// Download the prebuilt Node export CLI. It's a static same-origin file
// (www/enotesmgr-export-cli.js); a download anchor saves it without loading it
// into JS memory. PC only (it's a command-line tool — see ../../instructions).
function downloadExportUtility() {
    const a = document.createElement("a");
    a.href = "enotesmgr-export-cli.js";
    a.download = "enotesmgr-export-cli.js";
    document.body.appendChild(a);
    a.click();
    a.remove();
}

// Hand the current Drive access token to the export CLI's online mode (token
// hand-off — see ../../export-cli.md). The token is the live session token the
// app itself uses; the CLI pastes it and calls Drive directly, so the CLI needs
// no OAuth. Valid ~1 hour. PC only.
async function copyExportToken() {
    const token = state.accessToken;
    if (!token) {
        await showAlert("No active session token — please log in again.", "Export token");
        return;
    }
    const copied = await copySecretWithAutoClear(token, {
        label: "Export token copied",
        seconds: 30,
    });
    await showAlert(
        copied
            ? "Export token copied to the clipboard (auto-clears in 30s).\n\nIn a terminal run:\n  node enotesmgr-export-cli.js -m on\n\nand paste the token when prompted. It is valid for about 1 hour."
            : "Copy this export token and paste it into the CLI ('node enotesmgr-export-cli.js -m on') when prompted:\n\n" + token,
        "Export token"
    );
}

// Left vertical menu pane that slides in from the left. Rendered into
// #overlay-root so it floats above the current page.
export function openMenu({ confirmLeave } = {}) {
    const rootEl = document.getElementById("overlay-root");
    const isOffline = state.mode === "offline";
    const offlineClass = isOffline ? " is-disabled" : "";
    const offlineDisabledAttr = isOffline ? " disabled" : "";

    // Shown on both mobile and PC whenever this browser holds a trusted offline vault.
    const forgetItem = state.trustedDevice ? `
                <li>
                    <button class="drawer-item drawer-item-danger" data-action="forget-device" title="Remove the encrypted offline cache and trusted-device status from this browser">
                        Forget this device
                    </button>
                </li>` : "";

    // The export utility is a desktop command-line tool, so its download item is
    // shown on PC only (not mobile).
    const exportItem = isMobile() ? "" : `
                <li class="drawer-section">Tools (PC only)</li>
                <li>
                    <button class="drawer-item" data-action="dl-export" title="Download the command-line export utility (enotesmgr-export-cli.js)">
                        Download Export Utility
                    </button>
                </li>
                <li>
                    <button class="drawer-item${offlineClass}" data-action="copy-token"${offlineDisabledAttr} title="Copy a token for the export utility's online mode">
                        Copy Export Token
                    </button>
                </li>
                <li>
                    <button class="drawer-item" data-action="decrypt-sensitive" title="Decrypt a sensitive note file (.sensitive) exported by the export utility. Stays on this device: nothing is sent to Google Drive">
                        Decrypt Sensitive File
                    </button>
                </li>`;

    // "Wipe all App Data" is destructive and desktop-only (PC only).
    const wipeItem = isMobile() ? "" : `
                <li class="drawer-section">Danger Zone (PC only)</li>
                <li>
                    <button class="drawer-item drawer-item-danger${offlineClass}" data-action="wipe-data"${offlineDisabledAttr} title="Permanently delete the eNotes Manager folder and all its contents from Google Drive">
                        Wipe all App Data
                    </button>
                </li>`;

    const backdrop = document.createElement("div");
    backdrop.className = "drawer-backdrop";
    backdrop.innerHTML = `
        <nav class="drawer">
            <button class="btn btn-tonal drawer-dismiss">Dismiss</button>
            <ul class="drawer-list">
                <li>
                    <button class="drawer-item${offlineClass}" data-action="recovery"${offlineDisabledAttr} title="Generate Recovery Codes">
                        Recovery Codes
                    </button>
                </li>
                <li>
                    <button class="drawer-item" data-action="pw-gen" title="Generate a strong random password or passphrase">
                        Password Generator
                    </button>
                </li>${forgetItem}${exportItem}${wipeItem}
            </ul>
        </nav>`;

    function close() {
        document.removeEventListener("keydown", onKey);
        backdrop.remove();
    }
    function onKey(e) {
        if (!backdrop.isConnected) {
            document.removeEventListener("keydown", onKey);
            return;
        }
        if (e.key === "Escape") close();
    }

    backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) close(); // click outside the pane
    });
    backdrop.querySelector(".drawer-dismiss").addEventListener("click", close);
    backdrop.querySelector('[data-action="recovery"]').addEventListener("click", async () => {
        if (isOffline) return;
        close();
        if (typeof confirmLeave === "function" && !(await confirmLeave())) return;
        navigate("recoveryCodes");
    });
    backdrop.querySelector('[data-action="pw-gen"]').addEventListener("click", () => {
        close();
        showPasswordGeneratorModal({ canInsert: false });
    });
    const forgetBtn = backdrop.querySelector('[data-action="forget-device"]');
    if (forgetBtn) forgetBtn.addEventListener("click", async () => {
        close();
        if (isOffline && typeof confirmLeave === "function" && !(await confirmLeave())) return;
        const confirmed = await showConfirm(
            "Remove the encrypted offline vault and trusted-device status from this browser? Your notes in Google Drive are not affected.",
            "Forget this device"
        );
        if (!confirmed) return;
        try {
            await forgetDevice();
        } catch (e) {
            console.error("Failed to forget device", e);
            await showAlert("Could not clear local offline data. Please try again.", "Error");
            return;
        }
        state.trustedDevice = false;
        state.lastSyncAt = null;
        if (state.mode === "offline") {
            logout({ forceLogin: true });
        } else {
            await flashStatus("Device forgotten");
        }
    });
    const exportBtn = backdrop.querySelector('[data-action="dl-export"]');
    if (exportBtn) exportBtn.addEventListener("click", () => {
        close();
        downloadExportUtility();
    });
    const tokenBtn = backdrop.querySelector('[data-action="copy-token"]');
    if (tokenBtn) tokenBtn.addEventListener("click", () => {
        if (isOffline) return;
        close();
        copyExportToken();
    });
    const sensitiveBtn = backdrop.querySelector('[data-action="decrypt-sensitive"]');
    if (sensitiveBtn) sensitiveBtn.addEventListener("click", () => {
        close();
        decryptSensitiveFile();
    });
    const wipeBtn = backdrop.querySelector('[data-action="wipe-data"]');
    if (wipeBtn) wipeBtn.addEventListener("click", async () => {
        if (isOffline) return;
        close();
        if (typeof confirmLeave === "function" && !(await confirmLeave())) return;
        wipeAppData();
    });
    document.addEventListener("keydown", onKey);

    rootEl.appendChild(backdrop);
    // Trigger slide-in animation.
    requestAnimationFrame(() => backdrop.classList.add("open"));
}
