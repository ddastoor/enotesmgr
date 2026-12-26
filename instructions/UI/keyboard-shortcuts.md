

Main page keyboard shortcuts {

    Applies to the main page (./main-page.md) only.

    These keyboard shortcuts are PC-only. On mobile they are not active at all.

    Global conditions (apply to every shortcut below) {
        - They are only active while the main page is showing.
        - They are suppressed whenever any other popup / dialog / menu is open over the main page UI
          (e.g. the search popup, the recovery reminder popup, the menu pane, a rename/new/confirm dialog, the shortcuts-help popup, etc).
          A transient "loading/saving" status spinner does NOT count as a popup.
        - "not in the rich text area" means the text caret / focus is NOT inside the rich text editor.
          When focus is inside the rich text editor, those shortcuts that require "not in the rich text area" must NOT fire and the key must behave normally (e.g. typing '/' inserts a '/').
        - When a shortcut fires, prevent the browser's default handling of that key (e.g. Ctrl+S must not trigger the browser "save page", Ctrl+K must not focus the browser's search/address bar).
        - The letter shortcuts are case-insensitive.
        - "like pressing the <X> button" means: do exactly what clicking that toolbar button on the main page does, including respecting whether that button is currently disabled (a disabled button's shortcut does nothing).
    }

    Shortcuts {

        '/' or 'Ctrl+K' {
            focus condition: not in the rich text area.
            action: open the note search functionality (same as pressing the Search button - see ./note-search-popup.md).
        }

        'Ctrl+S' {
            focus condition: anywhere (including inside the rich text editor).
            action: like pressing the Save button.
        }

        'Ctrl+F' {
            focus condition: anywhere while a rich text note is open (including inside the rich text editor).
            action: open and focus the In-Note Find bar (`#in-note-find`), preventing the browser's default page-find overlay.
        }

        'N' {
            focus condition: not in the rich text area.
            action: like pressing the New button.
        }

        'U' {
            focus condition: not in the rich text area.
            action: like pressing the Upload button.
        }

        'Alt+N' {
            focus condition: not in the rich text area.
            action: like pressing the sensitive 'New' button (padlock) - create a new sensitive note, see ../sensitive-notes.md.
            note: matched on the physical N key (KeyboardEvent.code "KeyN"): on a Mac Option+N types an accent, so e.key is not "n". Not active in the rich text area, so Option+N still types accents (ñ) there.
        }

        'Alt+U' {
            focus condition: not in the rich text area.
            action: like pressing the sensitive 'Upload' button (padlock) - upload a file as a sensitive note, see ../sensitive-notes.md.
            note: matched on the physical U key (KeyboardEvent.code "KeyU"), for the same reason as Alt+N.
        }

        'E' {
            focus condition: not in the rich text area.
            action: toggle Read-Only / Edit mode for the currently open rich text note (same as clicking the Read-Only / Edit mode pill button in the editor toolbar; does nothing when offline, when no rich text note is open, or when the toggle is disabled).
        }

        'R' {
            focus condition: not in the rich text area.
            action: like pressing the Rename button.
        }

        'D' {
            focus condition: not in the rich text area.
            action: like pressing the Download button (download the current note).
        }

        'S' {
            focus condition: not in the rich text area.
            action: like pressing the settings button.
        }

        'M' {
            focus condition: not in the rich text area.
            action: like pressing the 'More options' button.
        }

        'L' {
            focus condition: not in the rich text area.
            action: lock the app immediately (same as clicking the header Lock Now button).
        }

        'X' {
            focus condition: not in the rich text area.
            action: like pressing the Delete button.
        }

        'Q' {
            focus condition: not in the rich text area.
            action: like pressing the Logout button.
        }

        '?' {
            focus condition: not in the rich text area.
            action: show the keyboard shortcuts help popup - see ./keyboard-shortcuts-help-popup.md.
        }

        'Escape' {
            focus condition: anywhere (including inside the rich text editor, and while a button / text input / dropdown control has focus).
            action: move focus out onto the main page - i.e. remove focus from whatever element currently has it (the rich text editor, a button, a text/dropdown control, etc.) so nothing on the page is focused. It does nothing beyond dropping focus.
            note: per the Global conditions above, this only applies when no popup / dialog / menu is open over the main page; when one is open, Escape is handled by that popup (to close it), not by this shortcut.
        }

    }

}
