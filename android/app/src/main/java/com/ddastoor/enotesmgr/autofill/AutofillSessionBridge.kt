package com.ddastoor.enotesmgr.autofill

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Volatile, thread-safe in-RAM bridge held in `AppContainer` between the unlocked vault session
 * and Android's [ENotesMgrAutofillService] / [AutofillAuthActivity].
 *
 * Security invariants:
 * - Strictly RAM-only: never persisted to SQLite, SharedPreferences, Bundles, or files.
 * - Strictly filters out Sensitive Notes (`isSensitive` or `SensitiveNote.isSensitiveContent`),
 *   trashed notes, and binary/PDF notes on every write.
 * - Immediately cleared on `lockNow()`, `logout()`, account switch, remote revocation,
 *   `forgetThisDevice()`, duress wipe, or process teardown.
 */
class AutofillSessionBridge {
    private val lock = Any()

    @Volatile
    private var unlocked: Boolean = false

    @Volatile
    private var accountKey: String? = null

    private val entriesById = LinkedHashMap<String, AutofillVaultEntry>()

    private val _pendingSave = MutableStateFlow<AutofillSaveCandidate?>(null)
    val pendingSave: StateFlow<AutofillSaveCandidate?> = _pendingSave.asStateFlow()

    val isUnlocked: Boolean
        get() = unlocked

    val activeAccountKey: String?
        get() = accountKey

    val entryCount: Int
        get() = synchronized(lock) { entriesById.size }

    /**
     * Replace the unlocked autofill entry cache with strictly eligible non-sensitive entries.
     */
    fun updateUnlockedSession(
        accountKey: String,
        entries: List<AutofillVaultEntry>,
    ) {
        synchronized(lock) {
            entriesById.clear()
            for (entry in entries) {
                if (AutofillCandidateMatcher.isEntryEligibleForAutofill(entry)) {
                    entriesById[entry.entryId] = entry
                }
            }
            this.accountKey = accountKey
            this.unlocked = true
        }
    }

    /**
     * Upsert a single decrypted note snapshot while unlocked. If the entry is sensitive, trashed,
     * or binary, it is strictly excluded (and any prior entry for that ID is removed).
     */
    fun upsertEntry(entry: AutofillVaultEntry) {
        synchronized(lock) {
            if (!unlocked) return
            if (AutofillCandidateMatcher.isEntryEligibleForAutofill(entry)) {
                entriesById[entry.entryId] = entry
            } else {
                entriesById.remove(entry.entryId)
            }
        }
    }

    /**
     * Remove a deleted or trashed note from the volatile autofill snapshot.
     */
    fun removeEntry(entryId: String) {
        synchronized(lock) {
            entriesById.remove(entryId)
        }
    }

    /**
     * Snapshot currently eligible unlocked entries (empty when locked).
     */
    fun snapshotEntries(): List<AutofillVaultEntry> = synchronized(lock) {
        if (!unlocked) emptyList() else entriesById.values.toList()
    }

    /**
     * Match unlocked non-sensitive vault entries against [request]. Returns empty list when locked.
     */
    fun matchForRequest(
        request: ParsedAutofillRequest,
        maxResults: Int = AutofillCandidateMatcher.DEFAULT_MAX_RESULTS,
    ): List<AutofillMatchCandidate> {
        val snapshot = snapshotEntries()
        if (snapshot.isEmpty()) return emptyList()
        return AutofillCandidateMatcher.matchCandidates(
            request = request,
            entries = snapshot,
            maxResults = maxResults,
        )
    }

    /**
     * Stage a validated `onSaveRequest` login candidate strictly in volatile RAM until confirmed
     * or discarded inside `MainActivity`.
     */
    fun setPendingSave(candidate: AutofillSaveCandidate?) {
        synchronized(lock) {
            _pendingSave.value = candidate
        }
    }

    fun peekPendingSave(): AutofillSaveCandidate? = synchronized(lock) { _pendingSave.value }

    fun consumePendingSave(): AutofillSaveCandidate? = synchronized(lock) {
        val current = _pendingSave.value
        _pendingSave.value = null
        current
    }

    /**
     * Immediately clear all decrypted vault entries from RAM on lock/background timeout.
     * Optionally clears any staged `onSaveRequest` candidate too.
     */
    fun clearSession(clearPendingSave: Boolean = false) {
        synchronized(lock) {
            unlocked = false
            accountKey = null
            entriesById.clear()
            if (clearPendingSave) {
                _pendingSave.value = null
            }
        }
    }

    /**
     * Full security wipe on account switch, remote revocation, duress wipe, or full logout.
     */
    fun clearAll() {
        clearSession(clearPendingSave = true)
    }
}
