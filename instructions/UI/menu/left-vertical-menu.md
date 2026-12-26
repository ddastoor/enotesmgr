

    On both PC and mobiles, a scrollable vertical menu pane, when displayed, should come into view from the left side of the screen, and when dismissed, should disappear {

        contents {
            A button with label 'Dismiss' \(first item\) {
                on click { Dismiss the menu pane }
            }
            Unsaved-changes check {
                Before executing any menu action that navigates away from the main page or wipes local/Drive data ('Recovery Codes', 'Forget this device', 'Wipe all App Data'), check whether the currently open rich text note has real unsaved edits (SHA-256 comparison against last-saved content; see ../main-page.md). If unsaved edits exist, prompt Save / Discard / Cancel first; if the user cancels (or a save fails), abort the menu action and keep the edits.
            }

            Offline mode disabled states {
                When the app is running in offline/cached mode (no active Google Drive session), menu items that require Google Drive or a live OAuth access token ('Recovery Codes', 'Copy Export Token', 'Wipe all App Data') MUST be disabled (styled dimmed with clear tooltips explaining online access is required). Local-only items ('Password Generator' on PC & mobile, 'Forget this device' when trusted, 'Download Export Utility' on PC, 'Decrypt Sensitive File' on PC) remain enabled offline.
            }

            A scrollable list of menu items displayed vertically {
                [
                    
                     <!-- recovery codes  -->
                    {
                        menu item: "Recovery Codes" {
                            tooltip: "Generate Recovery Codes"
                            disabled when offline (requires Google Drive).
                            on click {
                                Dismiss the menu pane
                                Run unsaved-changes check (if cancelled, stop).
                                Redirect to UI @ ./menu/menu-items/recovery-codes.md
                            }
                        }
                    }

                    <!-- password generator (PC & mobile, online & offline) -->
                    {
                        menu item: "Password Generator" {
                            Available on BOTH PC and mobile, in BOTH online and offline modes (runs 100% locally via WebCrypto CSPRNG).
                            tooltip: "Generate strong random passwords or Diceware passphrases"
                            on click {
                                Dismiss the menu pane
                                Open the Password Generator modal (Random Password and Diceware Passphrase tabs, length/character-set/word-count controls, live entropy readout, Regenerate, and Copy with 30-second clipboard auto-clear).
                            }
                        }
                    }

                    <!-- forget trusted device (PC & mobile, shown only when browser is trusted) -->
                    {
                        menu item: "Forget this device" {
                            Shown on BOTH PC and mobile whenever this browser is currently trusted (holds an encrypted local IndexedDB vault). Hidden when the browser is not trusted.
                            tooltip: "Remove the locally cached encrypted vault from this browser (does not affect Google Drive)"
                            on click {
                                Dismiss the menu pane
                                Run unsaved-changes check (if cancelled, stop).
                                Ask the user to confirm removing the local cached vault from this browser.
                                On confirm: wipe the local IndexedDB vault ('forgetDevice'). If currently in an offline-only session, log out to the Login page; if online, remain in the online session without a local cache.
                            }
                        }
                    }


                    <!-- export CLI tools (PC only - see ../../export-cli.md) -->
                    {
                        menu item: "Download Export Utility" {
                            PC only - this item is NOT shown on mobile \(it is a desktop command-line tool\). A non-clickable section label "Tools (PC only)" precedes it.
                            tooltip: "Download the command-line export utility (enotesmgr-export-cli.js)"
                            on click {
                                Dismiss the menu pane
                                Download the prebuilt self-contained 'enotesmgr-export-cli.js' tool to the user's device. See ../../export-cli.md.
                            }
                        }
                    }
                    {
                        menu item: "Copy Export Token" {
                            PC only - NOT shown on mobile.
                            disabled when offline (no active Google Drive OAuth token).
                            tooltip: "Copy a token for the export utility's online mode"
                            on click {
                                Dismiss the menu pane
                                If there is no active session token, inform the user to log in again and stop.
                                Otherwise copy the app's current Google Drive access token to the clipboard using the 30-second clipboard auto-clear helper (showing the floating countdown toast with Clear now / Keep; if the clipboard is unavailable, show the token so it can be copied manually), and tell the user to paste it into the export utility's online mode \(node enotesmgr-export-cli.js -m on\). The token is valid for about an hour. This is the 'token hand-off' that lets the CLI access Drive without doing its own OAuth - see ../../export-cli.md.
                            }
                        }
                    }
                    {
                        menu item: "Decrypt Sensitive File" {
                            PC only - NOT shown on mobile. In the "Tools (PC only)" section, after "Copy Export Token".
                            tooltip: "Decrypt a sensitive note file (.sensitive) exported by the export utility. Stays on this device: nothing is sent to Google Drive"
                            on click {
                                Dismiss the menu pane
                                Open a file dialog. For the picked file: find the sensitive envelope in it \(a '.sensitive' file from the export utility, or an older utility's '.html' of a sensitive note\); if there is none, say the file is not a sensitive note exported by eNotesMgr and stop.
                                Ask for that note's password \(wrong password: ask again\), decrypt it with the WASM crypto, and download the result named and formatted per ../../export-cli.md "Output rules" \(e.g. 'bank.sensitive' -> 'bank.html', 'photo.png.sensitive' -> 'photo.png'\).
                                Entirely local and stateless: NO Google Drive calls, and nothing in the app changes. See ../../sensitive-notes.md.
                            }
                        }
                    }

                    <!-- wipe all app data (PC only - destructive) -->
                    {
                        menu item: "Wipe all App Data" {
                            PC only - this item is NOT shown on mobile \(it is a destructive desktop action\). A non-clickable section label "Danger Zone (PC only)" precedes it, and the item is styled as a danger/destructive item.
                            disabled when offline (requires Google Drive).
                            tooltip: "Permanently delete the eNotes Manager folder and all its contents from Google Drive"
                            on click {
                                Dismiss the menu pane
                                Run unsaved-changes check (if cancelled, stop).
                                Run the wipe-all-app-data flow \(see ./menu/menu-items/wipe-app-data.md\).
                            }
                        }
                    }





                ]
            }
        }

        when escape is pressed { Dismiss the menu pane }

    }





