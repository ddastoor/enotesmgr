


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

                'Offline & Trusted Device' section {
                    Displays current device trust status (whether this browser holds an encrypted local offline vault, last synced timestamp, and cached note count / any >2 MiB skipped notes).

                    'Offline Cache Auto-Expiry' (offline_cache_ttl_days in settings json) {
                        type: dropdown
                        default value: 30 days
                        options include common durations (e.g. 7 days, 14 days, 30 days, 90 days) and "Never" (0 = no automatic expiry).
                        Saved in settings json and mirrored to the trusted browser's local vault metadata so expiry is enforced on next load.
                    }

                    Action buttons {
                        - 'Trust this device' (when online & not yet trusted) / 'Sync Now' (when online & already trusted):
                            Opts this browser into trusted offline access or performs an immediate encrypted vault sync from Google Drive (files up to 2 MiB each).
                        - 'Forget this device' (when trusted, available both online and offline):
                            Asks for confirmation and wipes the local IndexedDB vault for this browser without touching Google Drive data. If currently in an offline-only session, logs out to the Login page.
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

                ]
            }
            
        }

        Save button {
            Disabled while offline (saving settings.json requires Google Drive access).
            On click:
                validate all fields using the validation rules above
                if validation fails, show error message and do not proceed
                if validation succeeds, update settings json with the new values from the edit fields (preserving TOTP configuration)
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


