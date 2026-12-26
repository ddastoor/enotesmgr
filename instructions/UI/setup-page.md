
'Setup page' {

    Card heading: "eNotesMgr"

    contents {

        Master password edit box with corresponding label "Master password:"
        Re-enter master password edit box with corresponding label "Re-enter master password:"
        
        A short note: "10 recovery codes will be generated and downloaded. Use them if you ever forget your master password." (There is NO "Generate Recovery codes" checkbox: recovery codes are always generated - the user is never left without any, see ./one-or-zero-recovery-code-left-popup.md.)

        'Trust this device' opt-in checkbox {
            Unchecked by default (opt-in only).
            Label explains that trusting this browser skips Google Sign-In next time and keeps an encrypted offline read-only copy of notes on this device (intended for personal devices, not shared computers).
            If checked when setup completes, initialize and store the encrypted local IndexedDB vault for this browser (see ../user-authentication.md).
        }

        'Finish Setup' button {
            on click {
                if (all validation rules pass) { Redirect to UI @ ./new-user-login.md }
                else { Show meaningful validation errors to the user. }
            }
        }
    
    }

    Validation Rules {

        The master password should be at least 8 characters long and contain at least 1 digit in it. It must NOT be exactly 16 digits (all numbers, nothing else): the master password popup treats exactly 16 digits as a recovery code, so such a master password could never be used to log in.

        The master password edit box contents and the re-enter master password edit box contents should always be identical, failing which the user should not be allowed to proceed to the next step, with a meaningful inline text validation error.
    }

}




