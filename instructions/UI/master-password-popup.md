


Master password page {

        modes {
            This page operates in two modes depending on how the user arrived (see ../user-authentication.md):
            - Online mode: arrived after signing in with Google OAuth. Decrypts config.json and settings.json from Google Drive and lands in online read-write mode.
            - Trusted Local mode: arrived directly on app load when this browser holds a valid, non-expired trusted local IndexedDB vault. Skips Google OAuth, decrypts the cached config.json and settings.json locally, and lands in offline read-only mode (with a one-click "Connect & Sync Google" bar on the main page).
        }

        layout {
            The page shows a single card containing, top to bottom: a heading "Unlock eNotesMgr", (in Trusted Local mode: an "Offline-ready on this device" badge and the trusted account's email address), the introductory text, the master password edit box, (in Online mode: an unchecked-by-default "Trust this device" opt-in checkbox, or pre-checked/hidden if already trusted for this account), an inline error area, a row with the 'Cancel' and 'Unlock' buttons, and (in Trusted Local mode) a secondary link row below the buttons with 'Sign in with Google instead' and 'Forget this device'.

            The "Unlock eNotesMgr" heading must NOT use the default plain/dark text color (it looks dull). Instead give it a lively pastel gradient fill — the same gradient treatment used for the "eNotesMgr" brand title on the main page (a left-to-right pastel blend of the deep accent purple into pastel pink into pastel blue, applied as a clipped gradient on the text). This must look good in both light and dark themes (use the theme's pastel/accent color variables so it adapts). This styling applies on both desktop and mobile, and only to this card's heading.

            if (on desktop / PC) {
                The card is centered both horizontally and vertically in the viewport (the existing default look).
            }
            if (on mobile) {
                The card is moved up — positioned toward the top of the screen instead of vertically centered (still horizontally centered).
                The card is also made vertically more compact than on desktop: reduced top/bottom padding, tighter spacing between the items inside the card, and a slightly smaller introductory text, so it occupies less vertical height.
                This compact + top-aligned treatment must apply ONLY to this "Unlock eNotesMgr" card, not to the other similar-looking cards (login, setup, reset-master-password).

                Inline "go" button inside the master password edit box (mobile only) {
                    Show a small round button docked inside the master password edit box at its right-hand edge, vertically centered within the box. It displays a right-pointing arrow ("->").
                    Clicking/tapping it performs the EXACT same action as the 'Unlock' button (the submit action described below) — it is just a convenient shortcut next to the field.
                    Render the arrow as an inline SVG (not a unicode/emoji character) so it always renders crisply on mobile, consistent with the logout icon rule in ./main-page.md.
                    Give the edit box enough right-side padding that the typed text never slides underneath this button.
                    This button appears ONLY on mobile; on desktop it is not shown (the 'Unlock' button alone is used there).
                }
            }
        }

        contents {

            In Trusted Local mode {
                Offline-ready pill badge ("Offline-ready on this device").
                Trusted account email label directly below the heading.
                Secondary actions row below the Unlock button {
                    'Sign in with Google instead': goes to the Login page (keeping the trusted local vault intact) so the user can perform an online Google Sign-In or use a recovery code.
                    'Forget this device': asks for confirmation, wipes the local IndexedDB vault ('forgetDevice'), and redirects to the Login page.
                }
            }

            An introductory text like {
                In Online mode: "Enter your master password (or recovery code if you've forgotten your master password)"
                In Trusted Local mode: "Enter your master password to unlock your cached notes on this device"
            }

            Master password edit box {
                on enter {
                    perform submit action
                }
            }

            'Trust this device' checkbox (Online mode only) {
                Unchecked by default (opt-in) when the browser is not already trusted for this account.
                When checked (or when already trusted for this account), after a successful unlock the encrypted local IndexedDB vault is created/refreshed and synced from Google Drive.
            }

            button 'Unlock' {
                on click {
                    perform submit action
                }
            }
            
            button 'Cancel' {

                on click {
                    Redirect to UI @ ./login-page.md
                }

            }

            submit action {
                if (the master password edit box is not empty) {
                    
                    If the entry in the master password edit box is made up of exactly 16 digits (numbers only, nothing else), treat it as a recovery code. Else (it contains any non-digit character, or is any other length) treat it as the master password.


                    if (it's a recovery code) {

                        if (currently in Trusted Local mode) {
                            Recovery codes require Google Drive access. Inform the user to click 'Sign in with Google instead' to use a recovery code, and stay on this page.
                        }
                        
                        if (recovery file count == 0) {

                            Display an error message "Sorry, you're out of luck - you don't have any recovery codes left. Try your best to remember your master password!!". Once the user dismisses this message, end the session and redirect to UI @ ./login-page.md

                        }
                        else if (the recovery code does not successfully decrypt ANY recovery file - try to decrypt each recovery file in turn with the recovery code; there is no code -> file name mapping, see ./menu/menu-items/recovery-codes.md 'Recovery file naming') {
                            Display an error message "Invalid recovery code" and stay on this page.

                        }
                        else { 
                            (The recovery file corresponding to the recovery code is the one it successfully decrypted above.)
                            If (decryption fails) {
                                Display an error message "Invalid recovery code" and stay on this page.
                            }
                            else {
                                recovery json = it's decrypted contents
                                master password = fetch the new master password from the UI @ ./reset-master-password-popup.md
                                config json = recovery json
                                Encrypt config json using master password = config file. Use the "verified encrypt" operation (see ../crypto.md): do the encryption and its self-check BEFORE writing, so a failed self-check aborts the reset and leaves the existing config.json untouched. On such a failure, show an error like "Could not securely reset your password (encryption self-check failed). Your old config was left untouched - please try again." and do not proceed.
                                Save config file to google drive. If this fails (or the self-check fails), show the error in a popup, do NOT use up the recovery code, and redirect to UI @ ./login-page.md so the user can try again.
                                Never leave the user with 0 or 1 recovery codes after this reset (if they then forgot the new master password too, they'd be locked out for good) {
                                    if (recovery file count, not counting the one being used, is 0 or 1) {
                                        Show a popup that can only be answered with 'Generate now' - title "Generate new recovery codes", text: ("That was your last recovery code. " if 0 left, else "That leaves you with only 1 recovery code. ") + "If you forgot your new master password too, you would be locked out for good, so generate 10 new recovery codes now."
                                        Run 'Generate a new set of recovery codes' (./menu/menu-items/recovery-codes.md) BEFORE using up the current code. The new set replaces all previous codes - the one just used included - once the user confirms the new file is saved.
                                        If generating fails, offer 'Try again' or 'Finish without new codes'. On 'Finish without new codes', do NOT use up (delete) the recovery code just used - it stays valid as a way back in - and say so in the final message: "Your master password has been reset. You can now use your new master password to login. New recovery codes could not be generated, so the recovery code you just used was NOT used up and still works. Please generate new recovery codes after you log in."
                                    }
                                }
                                Use "file_password" to decrypt the settings file = settings json
                                If (settings json has Two-Factor Auth (TOTP) enabled) {
                                    Prompt the user whether to Keep TOTP enabled or Disable TOTP (so a user who lost their authenticator device can regain access via recovery code).
                                    If the user chooses Disable TOTP, clear TOTP from settings json, re-encrypt settings.json, and save it to Google Drive (and update the trusted local cache if this device is trusted).
                                }
                                If this browser is trusted for this account, update the cached config.json (and settings.json if changed) in the local IndexedDB vault so the new master password works offline too.
                                Reflect the settings json values immediately.
                                Display a message "Recovery code used successfully and exhausted. Your master password has been reset. You can now use your new master password to login"
                                Delete recovery file corresponding to this recovery code (this "exhausts" the code: it now decrypts nothing and is rejected as invalid). Do this only AFTER the new config file has been saved, so a failed save does not use up the code. If the delete fails, the password reset still succeeded - say so, and tell the user to Wipe and re-Generate their recovery codes.
                                Redirect to UI @ ./login-page.md
                            }
                        }

                    }
                    else {
                        if (Trusted Local mode) {
                            Read the locally cached config.json ciphertext from IndexedDB and decrypt it using the master password.
                            if (decryption fails) {
                                Increment the persisted failedMasterAttempts counter in IndexedDB.
                                if (failedMasterAttempts reaches 10) {
                                    Automatically wipe the entire local IndexedDB vault ('forgetDevice'), inform the user that the local cache was wiped after too many failed attempts, and redirect to UI @ ./login-page.md.
                                }
                                else {
                                    Display "Decryption failed. Please check your master password" (with remaining attempts warning when appropriate) and stay on this page.
                                }
                            }
                            else {
                                Reset failedMasterAttempts to 0.
                                Decrypt the locally cached settings.json with file_password (fail-closed: if settings.json exists locally or totpEnabledHint is true and settings.json cannot be decrypted, do NOT silently fall back to defaults — block the unlock and ask the user to sign in with Google).
                            }
                        }
                        else (Online mode) {
                            Fetch the config file and settings file from google drive

                            Load + decrypt the config file using the master password, handling the (normally impossible) case of duplicate config.json files {
                                Look at how many config.json files exist in the config folder.

                                if (there is exactly one config.json) {
                                    Decrypt it using the master password.
                                    if (decryption fails) { it's a decryption failure (see below). }
                                }
                                else if (there is more than one config.json) {
                                    Careful: one of the copies may be the ONLY key to the user's notes (see ../data-storage.md "Never lose existing data").
                                    Try to decrypt each config.json copy with the master password.
                                    if (none of them decrypt) {
                                        Treat it as a decryption failure and DELETE NOTHING (it is likely just a wrong master password, so we must not destroy any copy).
                                    }
                                    else {
                                        Of the copies that decrypt, use the one whose file password opens the existing notes (try up to 5 notes); if that doesn't decide it, the oldest (DateTimeCreated); else the first.
                                        DELETE only exact duplicates of it (copies that decrypt to the SAME file password). NEVER delete a copy that doesn't decrypt with this master password, or that holds a different file password.
                                    }
                                }
                                if (there is no config.json at all) {
                                    Display "Your config file is missing. Enter one of your recovery codes to restore access to your notes." and stay on this page.
                                }
                            }

                            if (decryption fails) {
                                Display an error message "Decryption failed. Please check your master password", and stay on this page.
                            }
                            else {
                                config json = decrypted contents of config file
                                Fetch and decrypt settings.json using "file_password" (fail-closed when settings.json exists in Drive: if downloading or decrypting an existing settings.json fails, abort unlock with an error instead of silently falling back to defaults, so TOTP 2FA cannot be bypassed by a network glitch or tampered settings read; only use default settings when no settings.json file exists in Drive at all).
                            }
                        }

                        Optional Two-Factor Auth (TOTP) step (both Online and Trusted Local modes) {
                            if (settings json has TOTP enabled) {
                                Prompt for the 6-digit authenticator code (RFC 6238, ±1 step window).
                                Up to 5 consecutive failed TOTP attempts are allowed; on the 5th failed attempt, lock out the unlock, clear in-memory keys/session, and redirect to UI @ ./login-page.md.
                                If the user cancels / presses Escape on the TOTP prompt, clear in-memory keys/session and abort the unlock.
                                On a valid TOTP code, reset the failed TOTP attempt counter and mark totpVerified = true.
                            }
                        }

                        Finalize unlock {
                            The app should reflect the settings json values immediately.
                            In Online mode, if "Trust this device" was checked (or this browser is already trusted for this account), save the trusted config/settings and sync the encrypted local vault.
                            Redirect to UI @ ./main-page.md
                        }
                    }

                } 
                else {
                    Do nothing and stay on this page.
                }

            }

        }

    }

    
    If the user presses cancel OR presses the escape key OR presses the browser back button OR gets out of the popup in any other way, the app should invalidate the session (and Google auth if online) and redirect to the login page.


}