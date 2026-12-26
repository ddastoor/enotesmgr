

Note search popup {

    Purpose: quickly find a note entry by name and select it. Opened from the 'Search button' next to the file selector dropdown on the main page (see ./main-page.md). Applies to both PC and mobile.

    layout {
        A modal dialog shown over the main page (centered, like the other modal dialogs), top to bottom:
            1. a search edit box at the top
            2. an optional encrypted tag filter bar (`.search-tag-bar` with `.search-tag-chip` pills; hidden when no tags exist)
            3. a search mode bar (`.search-mode-bar`) with an on-demand RAM Full-Text Search toggle/action
            4. below it, a vertical scrollable list of note entry names (grouped with `.search-section-header` dividers for Recent, Pinned, and All Notes)
            5. below the list, a 'Cancel' button.

        On open, put the cursor (focus) in the search edit box.
    }

    contents {

        Search edit box {
            placeholder: "Search notes..."

            The list below reflects what is typed here:
                In title mode (default): as the user types or deletes text, filter the list to show only the note entries whose name contains the typed text (case-insensitive substring match), intersected with any active tag filter chip.
                A blank entry, or one that is only spaces, is treated as the empty string => show all matching note entries.

            When focus enters / returns to the search edit box, select its whole text (so the user can immediately overtype).
        }

        Encrypted tag filter chips (`.search-tag-bar`) {
            Displays all unique encrypted tags defined across notes (stored inside encrypted `settings.json`, never in plaintext Drive `appProperties`).
            Tapping/clicking a `.search-tag-chip` activates (`.active`) or clears the tag filter so only notes bearing that tag are listed; combinable with both title search and full-text search.
        }

        On-Demand RAM Full-Text Search (`.search-mode-bar`) {
            Opt-in action/mode that decrypts and searches normal (non-sensitive) rich text note contents strictly in RAM (never writes plaintext indexes to disk or IndexedDB).
            Sensitive notes (those protected by an extra per-note password) are ALWAYS skipped during full-text content scanning so extra note passwords are never prompted or weakened; they still match by note title.
            Matching content results display a short highlighted context snippet (`.search-snippet`) underneath the note name.
        }

        Note entries list {
            Contents: all note entry names from the entries folder (or local vault manifest offline), EXCEPT the dummy "" entry.
            Section grouping (`.search-section-header`, non-selectable):
                - Recent (RAM-only): up to the last 5 notes opened in the current session (`state.recentNoteIds`, strictly in RAM and cleared on lock/logout), shown at the top when no search query is typed.
                - Pinned (`★`): notes marked as pinned in encrypted settings/metadata, grouped prominently above the full alphabetical list.
                - All Notes: remaining notes sorted alphabetically.
            A sensitive note (see ../sensitive-notes.md) is listed as its name followed by a padlock " 🔒" - exactly the notes the file selector shows with a padlock. The padlock is not part of the name: filtering matches the name only, and selecting the entry returns the plain name.
            It is a scrollable vertical list. One entry is the "highlighted" (active) entry at a time, shown with a clear highlight.
            After every (re)filter, the highlight defaults to the first entry in the (filtered) list.
            If nothing matches the current search text / tag filter, show a "No matching notes" message instead of the list items.
        }

        Cancel button {
            on click { Close the popup and return to caller without selecting anything. }
        }
    }

    keyboard / selection behavior {
        From the search edit box:
            Pressing Down arrow or Enter (when the list is non-empty) moves focus into the list and highlights the first entry.

        In the list:
            Up / Down arrows move the highlight (Home / End jump to first / last).
            Pressing Up arrow while the first entry is highlighted moves focus back up into the search edit box.
            Pressing Enter on the highlighted entry, OR double-clicking an entry (on PC), selects that entry.

        Tab / Shift-Tab move focus between the search edit box, the list, and the Cancel button in order; Shift-Tab from the list returns to the search edit box (which then selects its whole text as above).

        Escape, or clicking outside the dialog, cancels (same as Cancel).

        When an entry is selected (by any of the means above), close the popup and return that entry's name to the caller.
    }

    mobile ergonomics {
        The dialog, search box, list and buttons must be comfortably sized and usable on mobile.
        On mobile a single tap on a list entry selects it directly (there is no hover or reliable double-click on mobile).
        The list rows are larger / taller for comfortable tapping, and the list is scrollable.
    }

}
