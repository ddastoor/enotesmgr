


Settings page {
    Title: Settings

    contents {
        A vertically scrollable area {
            contents {

                [

                'Session Timeout Seconds' {
                        The user's google session time in seconds
                        type: edit box that accepts only numbers 
                        default value: 300

                        validation {
                            minimum value is 60
                            maximum value is 3600
                        }

                        app behavior {
                            After no user activity for 'session timeout seconds', log out
                            The inactivity is measured in real (wall-clock) time, so time spent with the device asleep, the tab in the background, or the page in the browser's back/forward cache counts too: on any activity, or when the page becomes visible / focused / restored again, if 'session timeout seconds' have already passed since the last activity, log out instead of restarting the countdown.
                        } 

                    }

                'App Theme' {
                    type: dropdown 
                    default value: "Light"
                    
                    options {
                        "Light"
                        "Dark"
                    }

                    app behavior {
                        refreshes the app with the selected theme
                        In theme=dark, keep all labels/text contrasty per the "Dark theme contrast" rule in ./ui.md.
                    }

                }

                'Note Font Size' (note_font_size in settings json) {
                    type: dropdown
                    default value: "Normal"
                    options { "Compact", "Normal", "Large" }
                    app behavior {
                        Applies immediately via `data-font-size` on `<html>` (`compact` = 13.5px, `normal` = 16px, `large` = 18px in `#editor`).
                    }
                }

                'Security & Privacy' controls {
                    'Sensitive-Note Auto-Re-Lock' (sensitive_relock_seconds in settings json) {
                        type: dropdown
                        default value: 30 seconds
                        options include 15s, 30s, 60s, 120s, and Off (0).
                        app behavior {
                            While a sensitive note is open, automatically closes and clears it from screen after the configured wall-clock inactivity duration without logging out the full session.
                        }
                    }

                    'Lock-on-Background Timer' (lock_on_background_seconds in settings json) {
                        type: dropdown
                        options include Off (0), Immediate (0s/1s), 15s, 30s, 60s, 120s.
                        app behavior {
                            If the page stays hidden/backgrounded past this wall-clock threshold, immediately lock the app on return (clearing in-memory keys and active clipboard secret timers).
                        }
                    }

                    'Privacy Curtain on Window Blur (Desktop)' (privacy_curtain_on_blur in settings json) {
                        type: checkbox (optional, unchecked by default)
                        app behavior {
                            The frosted Privacy Curtain always shields content when the tab/app is hidden; enabling this option also raises the curtain whenever the desktop browser window loses focus.
                        }
                    }

                    'Change Master Password' button (online only) {
                        1. Re-verify the current Master Password against `config.json`.
                        2. Prompt for and confirm a new Master Password.
                        3. Re-encrypt `config.json` with the new Master Password (preserving `file_password` so notes remain untouched), save to Google Drive, and update the trusted device's wrapped `configCipher` in IndexedDB if trusted.
                    }
                }

                'Offline & Trusted Device' section {
                    Displays current device trust status (whether this browser holds an encrypted local offline vault, last synced timestamp, and cached note count / any skipped oversized notes).

                    'Offline Cache Auto-Expiry' (offline_cache_ttl_days in settings json) {
                        type: dropdown
                        default value: 30 days
                        options include common durations (e.g. 7 days, 14 days, 30 days, 90 days) and "Never" (0 = no automatic expiry).
                        Saved in settings json and mirrored to the trusted browser's local vault metadata so expiry is enforced on next load.
                    }

                    'Offline File Size Limit' (offline_max_file_mb in settings json) {
                        type: dropdown
                        default value: 25 MB
                        options: 2 MB, 10 MB, 25 MB, No limit (0).
                        Controls the maximum ciphertext size cached per note in IndexedDB during sync (notes larger than the limit stay listed with `skipReason = "too_large"` and require online Connect & Sync to open).
                    }

                    Action buttons {
                        - 'Trust this device' (when online & not yet trusted) / 'Sync Now' (when online & already trusted):
                            Opts this browser into trusted offline access or performs an immediate encrypted vault sync from Google Drive (files up to the configured `offline_max_file_mb` cap).
                        - 'Forget this device' (when trusted, available both online and offline):
                            Asks for confirmation and wipes the local IndexedDB vault for this browser without touching Google Drive data. If currently in an offline-only session, logs out to the Login page.
                        - 'Revoke All Trusted Devices' (Lost-Phone Kill Switch, online only):
                            Re-verifies the Master Password, increments `device_epoch` in encrypted `settings.json` on Google Drive (keeping only this device's local epoch synced if trusted), and forces every other trusted browser/phone to automatically wipe its local IndexedDB vault and log out on its next sync/connect.
                    }
                }

                'Two-Factor Auth (TOTP)' section (optional) {
                    Displays current TOTP 2FA status (Enabled / Disabled) and a short explanatory note that TOTP protects unlocking the app UI (both online and offline) and that Recovery Codes can disable/reset it if the authenticator app is lost.

                    - 'Enable Two-Factor Auth' button (when online & TOTP is disabled) {
                        1. Re-verify the user's Master Password first.
                        2. Generate a cryptographically random 160-bit Base32 secret locally, render a locally generated SVG QR code on a permanent white card (even in Dark theme so phone cameras scan reliably), and display the formatted Base32 secret with a Copy button for manual entry.
                        3. Require the user to enter a live valid 6-digit TOTP code from their authenticator app to confirm enrollment before saving.
                        4. Save TOTP configuration inside encrypted settings.json on Google Drive (and update the trusted local vault if this browser is trusted).
                    }

                    - 'Disable Two-Factor Auth' button (when online & TOTP is enabled) {
                        1. Re-verify BOTH the user's Master Password AND a live valid 6-digit TOTP code from the authenticator app.
                        2. Clear TOTP from settings.json, re-encrypt and save to Google Drive (and update the trusted local vault if this browser is trusted).
                    }

                    While offline, Enable/Disable TOTP controls are disabled (online Drive access is required to update encrypted settings.json).
                }

                'Vault Hygiene Summary' card (`.hygiene-grid`) {
                    Read-only security posture summary displaying concise status rows (`.hygiene-row`) with green OK (`.hygiene-badge-ok`) or amber Warning (`.hygiene-badge-warn`) badges for key protections:
                        - Two-Factor Auth (TOTP) enabled/disabled
                        - Recovery Codes remaining count (when online)
                        - Trusted Device & Offline Sync freshness
                        - Sensitive-Note Auto-Re-Lock & Lock-on-Background status
                }

                ]
            }
            
        }

        Save button {
            Disabled while offline (saving settings.json requires Google Drive access).
            On click:
                validate all fields using the validation rules above
                if validation fails, show error message and do not proceed
                if validation succeeds, update settings json with the new values from the edit fields (preserving TOTP configuration, `device_epoch`, and encrypted note metadata/tags/pins)
                encrypt settings json using the file password
                save encrypted settings json to google drive (and update the trusted local vault if this browser is trusted)
                app should reflect the changed settings values immediately from settings json
                Redirect to UI @ ./main-page.md
        }

        Cancel button {
            On click:
                Redirect to UI @ ./main-page.md without changing anything
        }

        Pressing the Escape key dismisses the settings page exactly like the Cancel button (redirect to UI @ ./main-page.md without changing anything).
    }

    on load {
        populate all settings page editable fields at once with the values from the settings json in memory
        if (online) {
            fetch settings json from config folder. Decrypt it using the file password to get settings json.
            populate all settings page editable fields with the values from settings json

            While that fetch is under way (the lookup in Drive, then the download with "Loading..." on screen), the editable fields and the Save button are disabled - so the settings can't be changed or saved until the fetched values are in. (Otherwise the fetched values would silently overwrite a change made meanwhile, and a Save made meanwhile would be undone in memory - stored in Drive but not used by the app until the next login.) Cancel and Escape work all the time.
            If the fetch fails, the fields keep the values from memory and are enabled (the settings can still be changed and saved).
            If the page is left before the fetch is done, its result is ignored: it changes nothing (not the settings in memory, not the page now shown) - a lookup still under way doesn't go on to download.
        }
        else (offline) {
            Keep editable Drive-backed settings and Save disabled (displaying an offline hint), while still allowing Cancel / Escape and 'Forget this device' (if trusted).
        }
    }

}


