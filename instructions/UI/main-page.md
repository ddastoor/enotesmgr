


Main page {

    Keyboard shortcuts (PC only) for this page are defined in ./keyboard-shortcuts.md.

    on reaching this page right after a login (whether via master password or as a new user) {
        if (in online mode) {
            Check the 'recovery file count'.
            if (recovery file count <= 1 \(i.e. 1 or 0\)) {
                Redirect to UI @ ./one-or-zero-recovery-code-left-popup.md (shown as a popup over this page) - MANDATORY: generate new codes or log out.
            }
        }
        This check only runs on the online login that lands here; navigating back to the main page from within an authenticated session (e.g. returning from the settings or recovery-codes page) does NOT re-trigger it.
    }

    Unsaved-changes exit guards {
        Whenever an open rich text note is in Edit mode, real dirtiness is determined via the smart SHA-256 check (comparing the SHA-256 hash of the current serialized editor content against the stored last-saved baseline hash; if they match, there are NO unsaved edits and no prompt is shown).

        If real unsaved edits exist, prompt the user with Save / Discard / Cancel before leaving or mutating:
            - Save: saves the note to Google Drive (and updates the local vault if trusted), updates the baseline hash & snapshot, and proceeds. (If saving fails, cancel the exit and stay on the note with edits intact.)
            - Discard: immediately reverts the editor DOM to the last saved content snapshot (instant local revert, no Drive re-fetch needed), clears dirty state, and proceeds.
            - Cancel: aborts the navigation/action and stays in Edit mode with edits intact.

        Guards covered:
            - Every in-app exit or note-changing action: selecting another note from the File selector dropdown or Search popup, Refresh, New, Upload, Sensitive New, Sensitive Upload, Rename, Delete, toggling Edit -> Read-Only, Settings button, Left Vertical Menu actions (Recovery Codes, Forget this device, Wipe all App Data), and Logout button.
            - Browser tab close / reload: a `beforeunload` warning is active while real unsaved edits exist.
            - Browser Back button: a `popstate` guard intercepts Back navigation while real unsaved edits exist and runs the Save / Discard / Cancel check.
            - Inactivity session timeout exception: when wall-clock `session_timeout_seconds` expires, the app locks and logs out IMMEDIATELY without blocking on an unsaved-changes confirmation modal (security always takes precedence).
    }

    contents {

        header area {
            Title: "eNotesMgr" (gradient styled)
            
            Settings button {
                position: to the right of title
                tooltip: "Settings"
                on click {
                    Run unsaved-changes exit guard (if cancelled, stay on the current note).
                    Redirect to UI @ ./settings-page.md
                }
            }

            'More Options' button {
                tooltip: "More options"
                position: to the right of settings button
                on click {
                    Redirect to UI @ ./menu/left-vertical-menu.md
                }
            }

            Lock Now button {
                tooltip: "Lock now (L)"
                position: in the header actions alongside Settings / More Options / Logout
                keyboard shortcut (PC): `L` (when not in the rich text area) — see ./keyboard-shortcuts.md
                on click {
                    Run unsaved-changes exit guard (if cancelled, stay on the current note).
                    Immediately lock the session: clear in-memory keys/notes and any active clipboard secret timer, and return to the Unlock page (on a trusted device) or Login page (on an untrusted device).
                }
            }

            Logout button {
                tooltip: "Logout"
                position: to the right of "More Options" button

                icon {
                    A "logout / sign-out" icon: a circular outline with a short arrow pointing left and exiting out through the left side of the circle (the Remix Icon "logout-circle-line" glyph).

                    It MUST be implemented as an inline SVG embedded directly in the button (vector paths), NOT as a unicode/emoji character or an icon-font glyph. This is deliberate: a power/symbol unicode character (e.g. ⏻) is missing from many mobile system fonts and renders as a broken "tofu" box, whereas an inline SVG renders identically on PC and mobile with no font dependency.

                    The SVG must use fill="currentColor" so it inherits the icon button's text color and therefore looks correct in both light and dark themes. Size it to about 22px square inside the circular 44px icon button, and keep it centered within the button.

                    accessibility: the button has an aria-label of "Logout" and the SVG is aria-hidden.
                }

                on click {
                    Run unsaved-changes exit guard (if cancelled, stay on the current note).
                    log out
                }
            }

            Username display {
                shows the logged-in google user's username once a user logs in {
                    for e.g. if my email address is abc@gmail.com, then display 'abc'
                }
                position: below the title and above the toolbar
                font style: bold
                color: some nice pastel color that contrasts well with the title.
            }

            Fullname display {
                shows the logged-in google user's full name once a user logs in 
                position: below the username and above the toolbar
                font style: bold
                color: some nice pastel color that contrasts well with the title.
            }

            Keyboard shortcuts hint {
                PC only - not shown on mobile.
                position: directly below the Fullname display.
                text: "(? for keyboard shortcuts)" (including the surrounding parentheses).
                font style: bold and small.
                color: blue. It must contrast well with the Fullname display's color (the full name is a pastel teal). Use a blue that stays readable in both light and dark themes (a deeper blue in light theme, a lighter blue in dark theme).
                Purpose: hints the user that pressing '?' opens the keyboard shortcuts help (see ./keyboard-shortcuts.md).
            }

        }

        Offline / Cached status bar {
            Position: directly below the header area and above the toolbar.
            Visibility: shown ONLY when in offline/cached mode (unlocked from a trusted device's local IndexedDB vault without an active Google OAuth token); hidden (`hidden`) when online.

            Contents {
                - Status text indicating offline read-only mode, the last sync timestamp, and (when applicable) the count of oversized notes skipped from local caching.
                - Back-online sync nudge: when the browser detects network connectivity returning (`online` event) while in offline/cached mode, highlight the status bar and nudge the user to click 'Connect & Sync Google'.
                - 'Connect & Sync Google' button {
                    on click {
                        Initiate a hint-assisted Google OAuth sign-in (pre-filling the trusted account's email address).
                        Verify the signed-in Google account matches the unlocked account, verify `device_epoch` (auto-wiping if revoked remotely), upgrade the session to online read-write mode, synchronize Drive changes into the encrypted local IndexedDB vault, hide the offline bar, refresh the file selector list, and re-enable online editing/toolbar controls.
                    }
                }
            }

            Configurable offline file size cap (25 MB default) {
                During sync from Google Drive, any individual entry whose ciphertext exceeds the configured `offline_max_file_mb` limit (25 MB default; configurable in Settings as 2 / 10 / 25 MB / No limit) is NOT stored in IndexedDB. It remains listed in the encrypted vault manifest with `cached = false` and `skipReason = "too_large"`.
                Selecting an uncached note while offline displays a clear message in the note area — stating that the file exceeds the configured `<N> MB` offline cache limit when a numeric cap (> 0) is active, or that the file is not yet cached offline when set to `No limit` (`0`) — asking the user to click 'Connect & Sync Google' to view or download it (and disables Download). Upon returning online via 'Connect & Sync Google', any stale offline viewer notice is cleared before loading the note from Drive.
            }
        }


        Toolbar area (glassmorphism style) {

            contents {

                File selector dropdown {
                    Lists all note entries from entries folder (or from the decrypted local vault manifest when offline), sorted alphabetically.
                    A note whose metadata has "Sensitive" = "yes" (see ../sensitive-notes.md) is listed as its name followed by a padlock " 🔒"; every other note is listed by its name only, as before.
                    Always keep this list sorted alphabetically even when notes are added or removed.
                    The first entry of the list ahould be a dummy entry "" that displays by default
                    On file selection {
                        If (an existing note is already loaded \(i.e., file selector was not showing dummy entry ""\) ) {
                            If (the creationmethod field is "new" \(and not "upload"\) and the current rich text editor contents have real unsaved edits per the smart SHA-256 check) {
                                Ask the user whether to Save, Discard, or Cancel (the same Save / Discard / Cancel prompt used by the unsaved-changes exit guard). If Save, save the current note. If Discard, discard edits.
                                If Cancel (or the save fails), put the file selector back on the current note and stay on it, keeping the unsaved edits.
                            }
                        }
                        trigger load the note functionality
                    }
                }

                Search button {
                    Position: right next to the file selector dropdown. On both PC and mobile.
                    label/icon: a magnifying glass icon (rendered as an inline SVG, not a unicode/emoji character, consistent with the logout icon rule above).
                    tooltip: "Search notes"
                    on click {
                        Redirect to UI @ ./note-search-popup.md (shown as a popup over this page).
                        When that popup returns a chosen note name, set the file selector dropdown's selected entry to that name and trigger the usual file selection operation (i.e. the same as if the user had picked it directly from the dropdown - see 'load the note' functionality).
                        If the popup is cancelled, do nothing.
                    }
                }

                Refresh button {
                    label: the clockwise round-arrow character "↻" (Unicode U+21BB, CLOCKWISE OPEN CIRCLE ARROW). aria-label "Refresh".
                    tooltip: "Refresh the current note"
                    disabled if {
                        no note is currently selected (the dummy "" entry) OR in offline mode; only enabled online when a note is loaded
                    }
                    on click {
                        Run unsaved-changes exit guard (if cancelled, keep the note on screen as it was).
                        Re-fetch the currently selected note file from entries folder, decrypt it using the file password and display the contents in the rich text editor (in Read-Only mode by default) or media viewer depending on the type of file that was selected.
                        For a sensitive note its note password is asked again first (see ../sensitive-notes.md 'Opening a sensitive note'); Cancel or a wrong password leaves the note on screen as it was.
                    }
                }

                New button {
                    label: "New"
                    tooltip: "Create a new note"
                    disabled if { in offline mode }
                    on click {
                        Run unsaved-changes exit guard if an existing rich text note has unsaved edits (if cancelled, do not proceed).

                        Ask the user to give a filename for the new note. When this filename prompt opens, the cursor/focus must be inside the (empty) filename edit box, ready to type.

                        Strip any extension from the filename if the user enters one. For e.g. if the user enters 'mynote.txt', then the actual filename used should be 'mynote'.
                        
                        If the filename already exists in entries folder, show an error message 'Filename already exists' and do not proceed. 
                        
                        If (user entered a new unique filename) {

                            Set the note meta data {
                                "DateTimeCreated" = current date and time in [date]T[time] format
                                "DateTimeModified" = same as "DateTimeCreated"
                                "CreationMethod" = "new"
                                "FileType" = "richtext"
                            }

                            
                            Set the actual note contents to empty.

                            Update the file selector dropdown with the new filename

                            The 'un-encrypted note entry content' is the actual note contents only (no metadata section, no separating newline).
                            Encrypt this with the file password and save it to the entries folder (and update the encrypted local IndexedDB vault if this browser is trusted). Write the note metadata to the entry's Google Drive custom file properties (appProperties) — see ./note-meta-data.md. Then re-fetch and display according to 'Note Display Methods based on FileType' (see ./note-meta-data.md)

                            Brand-new notes start in Edit mode (NOT Read-Only): after the new rich text note is created and displayed, immediately enter Edit mode (`contenteditable="true"`, formatting controls visible, Save/Rename/Delete unlocked) and put the cursor/focus into the rich text editing area so the user can start typing right away.
                            

                        }
                        
                    }
                }

                Upload Button {
                    label: "↑U"
                    tooltip: "Upload"
                    disabled if { in offline mode }
                    on click {

                        Run unsaved-changes exit guard if an existing rich text note has unsaved edits (if cancelled, do not proceed).

                        Popup a file dialog for the user to upload the file.

                        Determine the uploaded file's type by its CONTENT (magic number), NOT by its filename extension or the browser-provided File.type — see 'File type detection (magic number)'. ANY file type may be uploaded — there is no longer any type-based rejection. The detected type is recorded as best the magic number allows: "image" or "audio" for those media types, the detected MIME type string for any other recognised signature, or "UNKNOWN" when no signature is recognised (see 'File type detection (magic number)' and ./note-meta-data.md).

                        If the filename to be uploaded is already present in entries folder, show an error message 'Filename already exists' and do not proceed. 
                        
                        If (user selected a new unique filename) {
                            Set the note metadata {
                                "DateTimeCreated" = current date and time in [date]T[time] format
                                "DateTimeModified" = same as "DateTimeCreated"
                                "CreationMethod" = "upload"
                                "FileType" = the file's type as detected by content (magic number): "image"/"audio", else the detected MIME type string, else "UNKNOWN" — see 'File type detection (magic number)' and ./note-meta-data.md
                            }

                            
                            Set the actual note contents to the uploaded file contents.

                            Update the file selector dropdown with the new filename

                            The 'un-encrypted note entry content' is the actual note contents only (no metadata section, no separating newline).
                            Encrypt this with the file password and save it to the entries folder (and update the encrypted local IndexedDB vault if this browser is trusted and ciphertext is within the configured `offline_max_file_mb` limit). Write the note metadata to the entry's Google Drive custom file properties (appProperties) — see ./note-meta-data.md. Then re-fetch and display according to 'Note Display Methods based on FileType' (see ./note-meta-data.md)
                            

                        }

                        
                    }
                }

                Download button {
                    label: "↓D" (a down-arrow character "↓" followed by "D"). Position: immediately to the right of the Upload button.
                    tooltip: "Download"
                    disabled if {
                        no note is currently selected (the dummy "" entry), OR (in offline mode) the selected note is not cached locally (`cached === false`, e.g. skipped because it exceeded the configured `offline_max_file_mb` cap)
                    }
                    on click {
                        Download the currently loaded note to the user's device in UNENCRYPTED form, re-using the export utility's output logic so the downloaded file is identical to what that utility would write \(see ../../export-cli.md "Output rules"\) {
                            if (the note is a sensitive note - see ../sensitive-notes.md) {
                                First warn that the downloaded file will NOT be encrypted (anyone who gets it can read it) and ask OK / Cancel; Cancel downloads nothing.
                            }
                            Obtain the note's decrypted content {
                                if (it is a rich text note) { use the current on-screen rich text editor content (so any unsaved edits are included). }
                                else (it is an uploaded file - image, audio, or any other type) { fetch the note file from the entries folder (or from the encrypted local IndexedDB vault when offline) and decrypt it with the file password (and, for a sensitive note, then with its note password) to get its content (a data: URL). }
                            }
                            if (it is a rich text note) {
                                Download a standalone '<note-name>.html' that renders the note exactly how the editor displayed it (the same html the export utility produces), embedding a strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:;">` header so exported HTML never executes scripts or loads remote assets.
                            } else {
                                Download the decoded original bytes under the note's own name (keeping its extension, or deriving one from the data: URL's MIME type when the name has none). This applies to ALL uploaded file types, not just media.
                            }
                        }
                    }
                }

                Save button {
                    label: "Save"
                    tooltip: "Save the current note"
                    disabled if {
                        in offline mode OR no note is currently selected OR the note file is an uploaded file (CreationMethod = "upload") OR the current rich text note is in Read-Only mode
                    }
                    on click {
                        save the current note functionality

                        Save stays in Edit mode: after the save operation succeeds, remain in Edit mode (keeping formatting controls visible, `#editor-wrap.is-editing`, and the updated baseline SHA-256 hash & saved snapshot) so the user can continue editing without having to re-enable Edit mode.
                    }
                }

                Rename button {
                    label: "Rename"
                    tooltip: "Rename the current note"
                    disabled if {
                        in offline mode OR no note is currently selected OR (for a rich text note) currently in Read-Only mode
                    }

                    on click {
                        Run unsaved-changes exit guard if real unsaved edits exist (or preserve consistent state; if cancelled, do not proceed).
                        Ask the user to enter a new name for the current note. When this rename prompt opens, the cursor/focus must be inside the edit box, pre-filled with the current name AND with that whole existing name selected/highlighted, so the user can immediately overtype it.

                        If (user entered a new unique filename) {
                            Rename the current note's filename to the new filename in the entries folder (and update the encrypted local IndexedDB vault if this browser is trusted)
                            Update the file selector dropdown with the new filename
                        }
                        else {
                            Show an error message 'Filename already exists' and do not proceed. 
                        }
                    }
                }

                Sensitive 'New' button {
                    On both PC and mobile. Position: after the Rename button, followed by the sensitive 'Upload' button, then Delete.
                    label: a padlock icon (inline SVG) followed by "New". Styled amber so it stands apart from the ordinary New button.
                    tooltip: "Create a new SENSITIVE note (protected by an extra password of its own)"
                    keyboard shortcut (PC): Alt+N - see ./keyboard-shortcuts.md
                    disabled if { in offline mode }
                    on click {
                        Run unsaved-changes exit guard if an existing rich text note has unsaved edits (if cancelled, do not proceed).
                        Create a new sensitive rich text note - see ../sensitive-notes.md 'Creating a sensitive note'. Brand-new sensitive notes start in Edit mode with focus in the rich text editor. (The ordinary New button is unchanged.)
                    }
                }

                Sensitive 'Upload' button {
                    On both PC and mobile. Position: immediately to the right of the sensitive 'New' button.
                    label: a padlock icon (inline SVG) followed by "↑U". Styled amber like the sensitive 'New' button.
                    tooltip: "Upload a file as a SENSITIVE note (protected by an extra password of its own)"
                    keyboard shortcut (PC): Alt+U - see ./keyboard-shortcuts.md
                    disabled if { in offline mode }
                    on click {
                        Run unsaved-changes exit guard if an existing rich text note has unsaved edits (if cancelled, do not proceed).
                        Upload a file as a new sensitive note - see ../sensitive-notes.md 'Creating a sensitive note'. (The ordinary Upload button is unchanged.)
                    }
                }

                There is no way to turn an existing note into a sensitive note or back (a note is sensitive or not from its creation).

                Delete button {
                    label: "Delete"
                    tooltip: "Delete the current note"
                    disabled if {
                        in offline mode OR no note is currently selected OR (for a rich text note) currently in Read-Only mode
                    }
                    on click {
                        delete the current note functionality (also removing it from the encrypted local IndexedDB vault if this browser is trusted) and clear out the editor area/media viewer area (whichever is currently visible) and select the dummy file entry in the file selector dropdown
                    }
                }

                Disable and enable the above buttons appropriately based on online/offline mode, per-note Read-Only vs Edit mode, and the file meta data keys "FileType" and "CreationMethod" for the current note.
                Specifically:
                    - In offline mode: Refresh, New, Upload, Save, Rename, Sensitive New, Sensitive Upload, and Delete are all disabled; File selector, Search, and Download (for cached notes within the configured offline limit) stay enabled.
                    - For a rich text note in Read-Only mode (default when opening an existing note): Save, Rename, and Delete are locked/disabled until the user switches the note into Edit mode.
                    - Additionally, the Save button is always disabled for the dummy file entry and for CreationMethod = "upload".

            }

            'load the note' functionality {
                
                In online mode: fetch the selected file from entries folder and decrypt the file using the file password.
                In offline mode: look up the entry in the decrypted local vault manifest. If `cached` is false (e.g. `skipReason === "too_large"`), show a clear message in the note area — stating that the file exceeds the configured `<N> MB` offline cache limit when a numeric cap (> 0) is active, or that the file is not yet cached offline when set to `No limit` (`0`) — instructing the user to click 'Connect & Sync Google' to view or download it, and stop. Otherwise read the ciphertext from `vault_entries[localKey]` in IndexedDB and decrypt it using the file password. When returning online, clear any stale offline viewer notice before loading the note from Drive.

                If the result is a sensitive note's envelope, ask for its note password - every time the note is selected (file selector or search) - and decrypt with it as well (see ../sensitive-notes.md 'Opening a sensitive note'). If that prompt is cancelled or the password is wrong, abort: keep the note that is shown and put the file selector back on it. While a sensitive note is open the file selector shows it as "<name> 🔒".

                Sensitive-Note Auto-Re-Lock (30s default): while a sensitive note is open, track wall-clock time spent hidden/backgrounded via `visibilitychange` (unless session timers are suspended, e.g. during a file picker) against `sensitive_relock_seconds` (options: `0` Off, `15`, `30` default, `60` seconds in Settings). When the page returns to `visible` after staying hidden for at least the configured duration, automatically close and clear the sensitive note from screen (wiping its in-memory note password, resetting the selector to "", and flashing "Sensitive note locked", without logging out the full session), so viewing it again requires re-entering its extra note password.

                See ./note-meta-data.md and use it to display the note in the app using the right display controls according to note meta data keys FileType and CreationMethod

                Per-note Read-Only default: when loading an existing rich text note, ALWAYS open it in Read-Only mode by default (`contenteditable="false"`, formatting controls hidden, Save/Rename/Delete locked, embed `✕` buttons hidden, do NOT auto-focus the editor for editing). Sanitize rendered HTML through the strict allowlist sanitizer (`sanitize.js`) and capture both the baseline SHA-256 content hash and the saved-content snapshot so switching to Edit mode and discarding can revert instantaneously without re-fetching. (Only brand-new notes created via New / Sensitive New start in Edit mode with cursor focus in the editor.)

            }

            'save the current note' functionality {

                Skip-unchanged optimization (avoid pointless Google Drive writes) {
                    Goal: if the note content has not actually changed since it was last loaded or last saved, the save must be a complete no-op — no metadata change, no encryption, and NO write/round-trip to Google Drive.

                    How to detect "unchanged" {
                        Maintain a stored "last saved content hash" (and matching saved-content snapshot for instant Discard revert) for the currently loaded note: a SHA-256 hash (hex) computed over the note CONTENT (which is the entire un-encrypted note entry content, since metadata is no longer embedded in the file — see ./note-meta-data.md; metadata now lives in the entry's Google Drive custom file properties).

                        The hash must be computed over the exact same content serialization that a save would write (sanitized editor content with runtime-only decorations such as embedded-media ✕ delete buttons, selection highlights, `.find-hit` search marks, `.secret-revealed` states, and `.secret-copy-btn` inline buttons removed). Compute the load-time/baseline hash and the save-time hash through that same serialization so that an unchanged note hashes identically. (Rationale: when content is loaded into the editor the browser may normalize the HTML, so hashing the raw stored bytes vs the editor's re-serialized content could differ even with no edit; using one consistent serialization avoids that.)

                        Set/refresh this stored hash and saved-content snapshot:
                            - when a rich text note is loaded/opened (baseline = hash of the loaded content),
                            - when a brand-new rich text note is created (baseline = hash of its empty content),
                            - after every successful real save (baseline = hash of the content just saved).
                        When no rich text note is loaded (dummy entry selected, or a media/image/audio note), there is no stored hash.
                    }

                    On a save request, recompute the SHA-256 of the current content and compare it to the stored "last saved content hash":
                        if (the two hashes are equal) {
                            Do nothing — no DateTimeModified update, no encryption, no Drive write (this is the no-op).
                            If the save was triggered by the user explicitly clicking the Save button, briefly flash the transient status message "Nothing to save.." in the centered status overlay for about 600 ms (short, just long enough to read) and then auto-hide it. This informational flash shows NO spinner (nothing is actually working). Do NOT show this flash for internal/automatic saves such as the "save before switching notes?" flow.
                        }
                        else {
                            Proceed with the actual save below, and update the stored "last saved content hash" and saved-content snapshot to the new content afterwards.
                        }
                }

                Actual save (only when the content changed) {
                    Set the modified 'DateTimeModified' metadata key to current date and time in the same format as mentioned in metadata keys, and write it to the entry's Google Drive custom file properties (appProperties) — see ./note-meta-data.md.

                    Update the actual note content (sanitized via `sanitize.js` before encrypting).

                    Encrypt the current file (whether an audio, image, or rich text file) using the file password and save the encrypted contents to the currently selected file in entries folder. Show the transient status "Saving..." while the save operation is in progress.

                    If this browser is trusted, also update the note entry in the encrypted local IndexedDB vault (keeping ciphertext within the configured `offline_max_file_mb` limit; larger notes are marked uncached).

                    For a sensitive note the content is first encrypted with its note password, and that result with the file password - see ../sensitive-notes.md 'Saving a sensitive note'.

                    See ./note-meta-data.md for logic related to 'On Saving the note, just before encrypting the note file contents'
                }
            }


            'File type detection (magic number)' {
                Wherever the app needs to determine the type of a user-provided file — namely the Upload button — it MUST detect the type from the file's CONTENT (its magic-number / file signature, like the Linux `file` command), NOT from the filename extension and NOT from the browser-provided File.type (which is itself only derived from the extension and is unreliable / spoofable).

                Use a no-build, browser-side JavaScript magic-number library for this (the JS equivalent of libmagic / `file`), able to recognise at least images, audio, video, PDF and MS Office documents by their binary signature. Requirements {
                    - It must be vendored locally as a pre-bundled ES module, with NO bundler / npm build step, following the same local-vendoring pattern already used for the WASI shim (the wasi-shim-vendor folder). Do NOT load it from a live CDN — the app stays self-contained / offline-capable.
                    - Detection must read only the leading bytes of the file (so it stays memory-bounded even for large files).
                }

                Record the detected type as the note's "FileType" (see ./note-meta-data.md) as best the magic number allows {
                    - a MIME starting with image/ \=\> "image"; a MIME starting with audio/ \=\> "audio" (these two are the specially-displayed media types, each with its own in-app viewer).
                    - any other recognised signature \=\> store the detected MIME type string itself as the FileType (e.g. "application/pdf", "video/mp4").
                    - no recognised signature at all \=\> "UNKNOWN".
                }
                The image/audio mapping is the SINGLE place to extend when adding a new IN-APP VIEWER later (e.g. video / PDF): add a row mapping its MIME to a short FileType and add a matching viewer in the note display area; until then such files keep their raw MIME FileType and are simply not rendered (see the Media viewer's "download to view" behaviour below).

                Everything with a real binary signature is identified by content; anything else is "UNKNOWN".
            }


        }


        Note display area {
            contents {

                Rich text editor {
                    Browser spellcheck is turned OFF in the editor (spellcheck="false"): "enhanced" / cloud spell checkers (Chrome, Edge) send typed text to their servers, and notes hold passwords.

                    Per-note Read-Only / Edit mode {
                        - Default state when opening any existing rich text note: Read-Only (`contenteditable="false"`, `#editor-wrap.is-readonly`, `#editor.is-readonly`), so viewing, scrolling, or selecting/copying passwords never triggers accidental edits or pops up the mobile keyboard.
                        - Brand-new notes created via 'New' or Sensitive 'New' start in Edit mode immediately with focus inside the editor.
                        - In Read-Only mode:
                            - Formatting controls (`.editor-format-controls`: Undo, Redo, Bold, Italic, Underline, Insert Image, Insert Audio) are hidden (`hidden`).
                            - Main toolbar `Save`, `Rename`, and `Delete` are locked/disabled.
                            - Embedded media `✕` delete buttons are hidden on BOTH PC and mobile (`#editor-wrap.is-readonly .embed-del { display: none !important; }`) and Delete/Backspace cannot remove embeds; selecting/copying text, playing audio, and tapping embedded images on mobile to view them continue to work normally.
                        - In Edit mode (`contenteditable="true"`, `#editor-wrap.is-editing`):
                            - Clear primary border + subtle focus-like outer ring around `#editor-wrap` in both Light and Dark themes makes Edit mode unmistakable.
                            - Formatting controls (`.editor-format-controls`) are revealed, `Save` / `Rename` / `Delete` are unlocked, and embed selection & `✕` deletion are enabled.
                            - Saving keeps the note in Edit mode (updating the baseline SHA-256 hash and saved snapshot).
                        - Toggling Edit -> Read-Only (via the mode toggle button or PC shortcut `E`):
                            - Uses the smart SHA-256 check against the stored baseline hash.
                            - If unchanged, switches directly back to Read-Only with no prompt.
                            - If unsaved changes exist, prompts Save / Discard / Cancel: Save persists to Drive (and local cache if trusted) then switches to Read-Only; Discard instantaneously reverts the editor DOM to the last saved content snapshot (no Drive re-fetch) and switches to Read-Only; Cancel stays in Edit mode.
                        - In offline mode: notes stay strictly Read-Only; the mode toggle pill displays an amber-tinted Offline Read-Only indicator and cannot enter Edit mode until 'Connect & Sync Google' succeeds.
                    }

                    Toolbar with {
                        Clean Read-Only / persistent bar controls {
                            - Read-Only / Edit mode toggle button (`.edit-toggle-btn`) {
                                Position: at the far left of the editor toolbar (before the formatting controls wrapper).
                                Keyboard shortcut (PC): `E` (when not focused inside the editor) — see ./keyboard-shortcuts.md.
                                Visual states:
                                    - Read-Only: subtle surface pill with clear border and accent label.
                                    - Editing (`.is-editing`): vivid primary accent fill with white text.
                                    - Offline (`.is-offline`): subtle amber-tinted pill indicating offline read-only.
                            }
                            - Find button (`#btn-note-find`, `.icon-btn-sm`) {
                                Opens/toggles the In-Note Find bar (`#in-note-find`, PC shortcut `Ctrl+F`).
                            }
                            - Copy Lines toggle button (Read-Only mode) {
                                Toggles One-Tap Quick-Copy Mode (`#quick-copy-view`), replacing `#editor` with tappable line cards for effortless one-tap copying on mobile and PC.
                            }
                            - `ⓘ Note Info & Actions` button (`#btn-note-info`, `.icon-btn-sm`) {
                                Opens the unified Note Info & Actions modal (Metadata, Pin `★`, Encrypted Tags `🏷`, and online Drive Revisions `🕒`).
                            }
                        }

                        Formatting controls wrapper (`.editor-format-controls`, hidden in Read-Only mode, visible only in Edit mode) {
                        Undo button {
                            Label: ↶
                            tooltip: "Undo"
                            Position: first inside the formatting controls, before Redo and the other formatting buttons (Undo first, then Redo, then the rest).

                            Behavior {
                                Clicking it undoes the last change made in the rich text editor — typed/deleted text as well as inserted or deleted embedded image/audio containers — by stepping back through the editor's native edit history.
                                It must operate on the SAME single edit history that the keyboard shortcuts and all other edit actions use, so the button and the keyboard always stay in sync (one shared undo/redo stack).
                                The undo history is per-note and resets when a different note is loaded/opened (a freshly loaded note starts with an empty history).
                            }
                        }

                        Redo button {
                            Label: ↷
                            tooltip: "Redo"
                            Position: immediately to the right of the Undo button.

                            Behavior {
                                Clicking it re-applies the most recently undone change, using the same shared edit history as the Undo button and the keyboard shortcuts.
                            }
                        }

                        Undo/Redo keyboard shortcuts {
                            if (on PC) {
                                Ctrl+Z (or Cmd+Z on Mac) performs Undo.
                                Ctrl+Y (or Cmd+Y), and also Ctrl+Shift+Z (or Cmd+Shift+Z), perform Redo.
                                These shortcuts must drive the exact same shared edit history as the Undo/Redo toolbar buttons, so pressing a shortcut and clicking a button are interchangeable and never diverge.
                            }
                            if (on mobile) {
                                There are no undo/redo keyboard shortcuts (mobile has no reliable undo key); the Undo and Redo toolbar buttons are the only way to undo/redo.
                                On mobile the Undo and Redo buttons must be rendered small and compact so they take up minimal toolbar space, noticeably smaller than the other toolbar buttons.
                            }
                        }

                        Bold button 
                        Italic button
                        Underline button
                        Monospace button (`</>`) — wraps/toggles selected text in inline monospace (`.mono-inline`, slashed-zero digits so `0`/`O` and `1`/`l` stay distinct).
                        Bullet List & Checklist buttons — insert/toggle bulleted lists or interactive checklist rows (`.checklist-row` with `.checklist-box` checkboxes whose checked state persists on save).
                        Insert Date button — inserts the current formatted date at the caret.
                        Hide Secret button — wraps/unwraps selected text in an inline secret span (`.secret-mask`; typing `||secret||` is also supported).
                        Templates button — opens the Templates Picker modal (`.template-options`, `.template-option-btn`) to insert one of the 5 structured note templates (`Login / Account`, `Bank / Credit Card`, `Server / API Key`, `ID / Passport`, `Recovery Kit`).
                        Password Generator button — opens the local WebCrypto CSPRNG Password Generator modal (Random Password / Diceware Passphrase tabs, entropy readout, copy with 30s auto-clear, or insert directly at the editor caret).

                        Insert Image button {
                            Label: 🖼️
                            tooltip: "Insert Image from local device"

                            The user should be able to upload an image from his local device and insert it into the rich text editor at the cursor's current position in an embedded "container" (like microsoft OLE image container), so that I can simply select the embedded image viewer and press delete to remove the image, from the rich text editor at the place it was inserted, not from the user's device.


                            if (on PC) {
                                The inserted image should be at the original 100% picture resolution, not expanded or distorted.
                            }
                            else if (on mobile) {
                                The inserted image should be at a fixed resolution that looks good and fits on a mobile screens, not expanded or distorted.

                                Additionally, when I tap the image, it should open in a new browser window where I can view and download it.
                            }

                        }

                        Insert Audio button {
                            Label: 🔊
                            tooltip: "Insert Audio from local device"

                            The user should be able to upload an audio file from his local device and insert it into the rich text editor at the cursor's current position, where it should be shown as an embedded audio player inside an embedded "container" (similar to OLE audio container), so that I can simply select the embedded audio player and press delete to remove the audio file from the rich text editor at the place it was inserted, not from the user's device.
                            
                            
                        }

                        }

                    }

                    In-Note Find (`#in-note-find`, PC shortcut `Ctrl+F`) {
                        Compact search bar directly beneath `.editor-toolbar` containing `#find-input`, live match counter `#find-count` (`tabular-nums`), previous/next buttons (`#find-prev`, `#find-next`), and close button (`#find-close` / `Escape`).
                        Highlights all matches with `.find-hit` and the active scrolled-into-view match with `.find-hit-active` (high contrast in both Light and Dark themes). Search highlight marks are runtime-only and stripped before hashing/saving.
                    }

                    One-Tap Quick-Copy Mode (`#quick-copy-view`) {
                        Available in Read-Only mode via the `Copy Lines` toolbar button. Replaces `#editor` with a scrollable list of `.quick-copy-row` cards parsed from the note's lines:
                            - Lines matching `Key: Value` split into a muted label (`.quick-copy-label`) and monospace value (`.quick-copy-value`) with prominent `Copy` (copies the value) and `Line` (copies the entire line) buttons.
                            - Plain lines display a single `Copy` button.
                        Every copy triggers the 30-second clipboard auto-clear helper (`clipboard.js`) with a bottom floating countdown toast (`#clipboard-toast`: `Clear now` / `Keep`, automatic tab-return clear fallback if backgrounded, and automatic clear on lock/logout).
                    }

                    Inline Secret Masking (`.secret-mask`) {
                        - Created via the Edit toolbar `Hide Secret` button or `||secret||` syntax.
                        - In Read-Only mode: `.secret-mask` renders blurred (`filter: blur(6px)`). Tapping/clicking reveals it (`.secret-revealed`) for 10 seconds before automatically re-blurring. An adjacent inline `.secret-copy-btn` copies the secret silently (without revealing it on screen) using 30s clipboard auto-clear.
                        - In Edit mode (`contenteditable="true"`): `.secret-mask` renders unblurred with a dashed outline so secrets can be edited cleanly.
                    }

                    Paste HTML Sanitization & Tightened CSP {
                        - Pasting an image (e.g. a screenshot, or any image on the clipboard) into the rich text editor while in Edit mode inserts it at the cursor inside the SAME embedded `.media-embed` container as the Insert Image button (with identical selection/✕ deletion and PC vs mobile rules).
                        - Pasting HTML content is sanitized through the strict allowlist sanitizer (`sanitize.js`) using an inert `DOMParser` before insertion (stripping scripts, event handlers, `<svg>`, `<iframe>`, external URLs, remote images, and styles while preserving safe rich-text formatting, lists, tables, checklists, `.mono-inline`, and `.secret-mask`). Plain text paste continues to work cleanly.
                        - App-level Content-Security-Policy (`www/index.html`) tightens `img-src 'self' data: blob:` (blocking remote `https:` tracking pixels in notes).
                    }

                    Embedded media selection and deletion {
                        Embedded images and audio players are inserted as non-editable "containers", so the text caret cannot enter them and the browser will NOT delete them on its own. The app must handle this explicitly.

                        In Read-Only mode, ALL embed deletion controls (both the ✕ delete buttons on PC and mobile and keyboard Delete/Backspace) are hidden and disabled so viewing a note can never accidentally delete embedded media.

                        if (on PC, in Edit mode) {
                            There are two ways to delete an embedded image or audio container, both of which remove it only from the note, not from the user's device:

                            1. Select-and-delete with the keyboard {
                                Clicking an embedded image or audio container selects it and shows a clear selection highlight (an accent outline) around that container.
                                While an embed is selected, pressing Delete or Backspace removes that embed from the rich text editor.
                                The Delete/Backspace handling must work even when the embed container (which is non-editable) does not hold the text caret/keyboard focus.
                                Clicking elsewhere in the editor, or outside the editor, clears the selection highlight.
                            }

                            2. The ✕ delete button {
                                Each embedded image or audio container shows a small ✕ delete button at its top-right corner. The button appears when the user hovers over the container or when the container is selected, and is hidden otherwise.
                                Clicking the ✕ button removes that embed immediately.
                            }

                            For an embedded audio container, its play/pause controls must still work normally even though the container can be selected and shows the ✕ button.

                            Deleting an embed (by either method) must be undoable with Ctrl+Z, exactly like deleting plain text — pressing Ctrl+Z brings the deleted image/audio container back. So the deletion has to go through the editor's normal undo history, not a raw DOM removal that the browser's undo cannot track.

                            The ✕ delete button and the selection highlight are runtime-only decorations: they must NEVER be persisted into the saved note content.
                        }

                        if (on mobile, in Edit mode) {
                            On mobile, tapping an embedded image opens it in a new browser tab and long-pressing it brings up the browser's own image menu (download etc.), so those gestures are reserved and are NOT used for deletion.

                            To delete an embedded image or audio container while in Edit mode, each container shows a ✕ delete button at its top-right corner that is ALWAYS visible in Edit mode (there is no hover on mobile) and sized large enough to tap comfortably. (In Read-Only mode, the ✕ button is hidden.)

                            Tapping the ✕ button first asks the user to confirm ("Remove this image?" / "Remove this audio?"), and only removes the embed if confirmed. The confirmation is required because mobile has no easy undo (unlike Ctrl+Z on PC). Deletion removes the embed only from the note, not from the user's device.

                            For an embedded audio container, its play/pause controls must still work normally even though the container shows the ✕ button.

                            The ✕ delete button is a runtime-only decoration: it must NEVER be persisted into the saved note content.
                        }
                    }

                    Rich text editing area {
                        should have a vertical and horizontal scrollbar if needed both on PC and mobile.
                        should have a placeholder text "Write your note here..."
                        text remains cleanly selectable and copyable in Read-Only mode (`user-select: text`).
                        respects the Note Font Size setting (`Compact`, `Normal`, `Large` via `:root[data-font-size]`).
                    }
                    
                }

                Unified `ⓘ Note Info & Actions` modal (`#btn-note-info` / `#btn-media-info`) {
                    Available for both rich text notes (via `#btn-note-info` in the editor toolbar) and uploaded media notes (via `#btn-media-info` positioned in the top-right corner of `#media-viewer`).
                    Contents:
                        - Metadata grid (`.info-meta-grid`): note name, Created/Modified timestamps, CreationMethod, FileType, Sensitive status, and local cache status.
                        - Pin (`★`) toggle: pins/unpins the note (stored in encrypted `settings.json`, online only) so it appears in the Pinned section of Search.
                        - Encrypted Tags (`🏷`, `.info-tags-list`, `.tag-chip`, `.tag-chip-del`): view, add, or remove note tags stored strictly inside encrypted `settings.json` (never written to plaintext Drive `appProperties`; editing requires online mode).
                        - Drive Revisions (`🕒`, `.revisions-list`, `.revision-row`, `.revision-preview`, online only): lists recent historical Google Drive revisions for the note, allows decrypting and previewing a prior revision (sanitized), and restoring it.
                }


                Media viewer {
                    should have a vertical and horizontal scrollbar if needed both on PC and mobile.
                    includes a top-right `ⓘ` Note Info & Actions button (`#btn-media-info`, `.icon-btn-sm`) over the viewer surface.

                    hidden by default, shown when an UPLOADED note (image, audio, or any other uploaded file type) is selected instead of the text editor

                    if (it's an image file) {
                        The image should be displayed at its original 100% resolution without being expanded or distorted. If the image is larger than the display area, it should be scrollable, else it should be centered in the display area.
                    }
                    else if (it's an audio file) {
                        display the embedded audio player
                    }
                    else {
                        It is an uploaded file that is neither image nor audio (a detected non-media MIME type, or "UNKNOWN"). Do NOT display the file's contents. Instead just show, centered in the media viewer, the message "Download this note to view".
                    }
                }
            }
        }

    }

}

