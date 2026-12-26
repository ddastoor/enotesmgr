
User Authentication {
    The user should be able to login using their google account using google oauth.
    The first time the user tries to login to the app, he is asked for the ususal google oauth consent screen. 
    
    When the user logs out, don't remove his access from google accounts, just invalidate the session.

    The google account should remember this consent for future logins unless the user explicitly revokes the app's linkage to their google account.

    In-memory-only Google OAuth tokens {
        Google OAuth access tokens MUST remain strictly in memory for the current session only.
        They are NEVER written to localStorage, sessionStorage, cookies, or IndexedDB.
    }

    Trusted Device opt-in & Encrypted Offline Vault {
        Trusting a browser is strictly opt-in (unchecked by default on setup and unlock, or enabled explicitly from Settings -> Offline & Trusted Device). Users should only enable this on personal devices, never on shared or public computers.

        When a browser is trusted {
            On subsequent visits to the app, skip the Google OAuth login screen and go straight to the Master Password unlock page in Trusted Local mode (opening an offline read-only session from the encrypted local vault without requiring Google Sign-In or network connectivity).

            Encrypted IndexedDB vault ('enotesmgr-vault') {
                - device_meta["primary"]: stores only non-sensitive device state (account email, username, full name, lastSyncAt, configured TTL days, failed Master Password / TOTP attempt counters, totpEnabledHint) and the encrypted config.json and settings.json ciphertexts. It MUST NEVER store plaintext note names, note metadata, or OAuth tokens.
                - vault_manifest["primary"]: a single ciphertext blob encrypted with file_password (using verified encryption), holding note names, appProperties metadata, sync timestamps/sizes/checksums, and per-entry random UUID localKeys.
                - vault_entries[localKey]: encrypted note ciphertext blobs copied verbatim from Google Drive (files over 2 MiB are skipped from local caching; sensitive notes stay double-encrypted with their own extra note password).
            }

            Configurable auto-expiry (TTL) {
                Default offline cache TTL is 30 days since the last successful Google Drive sync (configurable in Settings, including a "Never" option).
                If the local vault has expired past its configured TTL when the app loads, automatically wipe the local IndexedDB vault and redirect to the Login page with a notice.
            }

            10-failed-master-password auto-wipe {
                On a trusted device, consecutive failed Master Password unlock attempts are persisted in device_meta.
                After 10 consecutive failed Master Password attempts, automatically wipe the entire local IndexedDB vault ('forgetDevice') and redirect to the Login page so an attacker with access to the device cannot brute-force the cached vault indefinitely.
                A successful unlock resets the counter to 0.
            }

            Hint-assisted Connect & Sync {
                From an offline/cached session on a trusted device, clicking "Connect & Sync Google" initiates a Google OAuth sign-in pre-hinted with the trusted account's email address (GIS login hint) to obtain a fresh in-memory Drive access token, upgrade the session to full online read-write mode, and synchronize the encrypted local vault with Google Drive.
            }
        }
    }

    Optional Two-Factor Authentication (TOTP 2FA) {
        Users may optionally enable RFC 6238 / RFC 4226 TOTP two-factor authentication (HMAC-SHA1, 6-digit codes, 30-second period, ±1 time-step verification window, constant-time code comparison) from Settings while online.
        The 160-bit Base32 TOTP secret is stored inside the encrypted settings.json file (never in plaintext).

        Unlock enforcement & 5-attempt lockout {
            Whenever TOTP is enabled, unlocking the app (in both online mode and Trusted Local mode) requires verifying a valid 6-digit authenticator code after the Master Password succeeds.
            Up to 5 consecutive failed TOTP verification attempts trigger a lockout that aborts the unlock and invalidates the session (returning to Login / clearing in-memory keys). A valid code resets the failed TOTP counter.
        }

        Recovery Code reset {
            If the user loses their authenticator app, entering a valid 16-digit Recovery Code on the Master Password page (online) resets the Master Password and prompts the user whether to keep TOTP enabled or disable TOTP during recovery.
        }
    }
}