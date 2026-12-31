// "Wipe all App Data" flow (PC only — wired from the More options menu).
//
// Permanently deletes the entire "eNotes Manager" folder (and everything inside
// it: notes, config, recovery codes) from the user's Google Drive, after the
// user confirms and re-enters their master password. On success the session is
// dropped and the user is returned to the login screen; their next login starts
// a fresh new-user setup (no config.json exists anymore).

import { state, CONFIG_FILE_NAME } from "./state.js";
import { listChildren, downloadText, deleteFile } from "./drive.js";
import { decryptData } from "./crypto/crypto.js";
import { showConfirm, showPasswordPrompt, showAlert, withStatus } from "./lib/dialogs.js";
import {
    forgetDevice,
    forgetAllDevices,
    listTrustedAccounts,
    clearLockoutState,
    setOverrideAuthorized,
    GLOBAL_LOCKOUT_SCOPE,
} from "./lib/localVault.js";
import { logout } from "./app.js";

// The master password is never held in memory (only the file_password is), so we
// verify it the same way unlock does: try to decrypt config.json with it.
// Returns true if any config.json copy decrypts with this password.
async function verifyMasterPassword(masterPassword) {
    const configFiles = (await listChildren(state.folders.config))
        .filter((f) => f.name === CONFIG_FILE_NAME);
    for (const f of configFiles) {
        try {
            JSON.parse(decryptData(await downloadText(f.id), masterPassword));
            return true;
        } catch (_) {
            /* not this copy / wrong password — try the next */
        }
    }
    return false;
}

export async function wipeAppData() {
    if (state.mode === "offline") {
        await showAlert("Connect to Google first to wipe your Google Drive data.", "Wipe all App Data");
        return;
    }

    // a) Confirm.
    const confirmed = await showConfirm(
        "This permanently deletes your entire 'eNotes Manager' folder and ALL its contents (notes, config and recovery codes) from Google Drive. This cannot be undone. Are you sure?",
        "Wipe all App Data"
    );
    if (!confirmed) return;

    // b) Re-enter the master password; only proceed if it is correct.
    //    Use showPasswordPrompt (never trims whitespace) so leading/trailing spaces are preserved.
    const masterPassword = await showPasswordPrompt("Enter your master password to confirm:", {
        title: "Wipe all App Data",
    });
    if (!masterPassword) return; // cancelled

    let ok;
    try {
        ok = await withStatus("Verifying...", () => verifyMasterPassword(masterPassword));
    } catch (e) {
        console.error(e);
        await showAlert("Something went wrong. Your app data was NOT deleted.", "Error");
        return;
    }
    if (!ok) {
        await showAlert("Incorrect master password. Your app data was NOT deleted.", "Wipe all App Data");
        return;
    }

    // c) Delete the whole "eNotes Manager" tree. Deleting the folder removes all
    //    of its descendants in one call.
    try {
        await withStatus("Wiping all app data...", () => deleteFile(state.folders.manager));
    } catch (e) {
        console.error(e);
        await showAlert("Could not delete your app data. Please try again.", "Error");
        return;
    }

    // Also clear the active account's local offline vault and lockout state in
    // IndexedDB, preserving any other isolated accounts cached on this browser.
    // When no other trusted accounts remain, wipe all stores including lockout_state.
    const acctKeyToForget = state.activeAccountKey;
    const emailScope = state.userEmail ? "email:" + state.userEmail.trim().toLowerCase() : null;
    try {
        await forgetDevice(acctKeyToForget);
        await clearLockoutState(acctKeyToForget);
        await clearLockoutState(GLOBAL_LOCKOUT_SCOPE);
        await setOverrideAuthorized(false, acctKeyToForget);
        if (emailScope) {
            await setOverrideAuthorized(false, emailScope);
        }
        const remaining = await listTrustedAccounts().catch(() => []);
        if (remaining.length === 0) {
            await forgetAllDevices({ clearLockout: true });
        }
    } catch (e) {
        console.error("Failed to clear local offline vault during wipe", e);
    }

    await showAlert("You have to setup your eNotes Manager again", "App data wiped");
    logout({ forceLogin: true }); // drops the session and returns to the login screen
}
