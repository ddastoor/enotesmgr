package com.ddastoor.enotesmgr.autofill

import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.security.SessionSecurityController
import java.util.Arrays
import java.util.Collections
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Immutable lock-free snapshot of the unlocked autofill credential index held in volatile RAM.
 */
data class AutofillIndexSnapshot(
    val unlocked: Boolean = false,
    val accountKey: String? = null,
    val entriesById: Map<String, IndexedAutofillEntry> = emptyMap(),
    val lastActivityElapsedMs: Long = 0L,
    val sessionTimeoutSeconds: Int = SessionSecurityController.DEFAULT_SESSION_TIMEOUT_SECONDS,
)

/**
 * Observable progress of background target-first autofill hydration.
 */
data class HydrationProgress(
    val active: Boolean = false,
    val accountKey: String? = null,
    val decryptedCount: Int = 0,
    val totalCount: Int = 0,
    val tier1Done: Boolean = false,
)

/**
 * Handle returned by [AutofillSessionBridge.startOrJoinHydration] allowing callers to await
 * fast Tier-1 target-note readiness or full vault hydration without duplicating decryption work.
 */
data class HydrationHandle(
    val joinedExisting: Boolean,
    val tier1Ready: Deferred<Unit>,
    val allCompleted: Deferred<Unit>,
)

/**
 * Volatile, thread-safe, lock-free-read in-RAM bridge held in `AppContainer` between the unlocked
 * vault session and Android's [ENotesMgrAutofillService] / [AutofillAuthActivity].
 *
 * Performance & ANR-hardening invariants:
 * - All read paths (`isUnlocked`, `activeAccountKey`, `entryCount`, `snapshotEntries`,
 *   `matchForRequest`, `extractAllEligibleLogins`, `findExistingNoteForSave`, `isSessionExpired`)
 *   read a single immutable [AutofillIndexSnapshot] from an [AtomicReference] with zero locking
 *   and zero HTML/regex parsing.
 * - Pre-parsing ([AutofillCandidateMatcher.indexEntry]) always executes OUTSIDE `writeLock`.
 * - [startOrJoinHydration] deduplicates concurrent hydration callers for the same account,
 *   hydrates Tier-1 target-matching notes first, dynamically reprioritizes remaining Tier-2
 *   notes on new target requests, and bounds CPU parallelism for Argon2id decryption.
 *
 * Security invariants:
 * - Strictly RAM-only: never persisted to SQLite, SharedPreferences, Bundles, or files.
 * - Strictly filters out Sensitive Notes (`isSensitive` or `SensitiveNote.isSensitiveContent`),
 *   trashed notes, and binary/PDF notes on every write and during hydration.
 * - Exclusively copies and deterministically zeroes `filePassword` char arrays in `finally`.
 * - Immediately cancels active hydration and wipes RAM on `clearSession()` / `clearAll()`.
 */
class AutofillSessionBridge @JvmOverloads constructor(
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private val writeLock = Any()
    private val pendingSaveLock = Any()
    private val hydrationLock = Any()

    private val snapshotRef = AtomicReference(AutofillIndexSnapshot())
    private val priorityTargetRef = AtomicReference<ParsedAutofillRequest?>(null)

    private val savePromptEnabledRef = AtomicBoolean(true)
    private val savePromptPrefInitializedRef = AtomicBoolean(false)

    private val _pendingSave = MutableStateFlow<AutofillSaveCandidate?>(null)
    val pendingSave: StateFlow<AutofillSaveCandidate?> = _pendingSave.asStateFlow()

    private val _hydrationProgress = MutableStateFlow(HydrationProgress())
    val hydrationProgress: StateFlow<HydrationProgress> = _hydrationProgress.asStateFlow()

    private class ActiveHydration(
        val accountKey: String,
        val tier1Ready: CompletableDeferred<Unit>,
        val allCompleted: CompletableDeferred<Unit>,
        @Volatile var job: Job? = null,
    ) {
        fun isLive(): Boolean {
            if (allCompleted.isCompleted) return false
            val j = job ?: return true
            return !j.isCancelled && !j.isCompleted
        }
    }

    private var activeHydration: ActiveHydration? = null

    val isUnlocked: Boolean
        get() = snapshotRef.get().unlocked

    val activeAccountKey: String?
        get() = snapshotRef.get().accountKey

    val entryCount: Int
        get() = snapshotRef.get().entriesById.size

    /**
     * Mark the bridge session unlocked immediately for [accountKey] (preserving existing entries
     * when staying on the same account, or clearing when switching accounts) and refresh activity.
     */
    fun markSessionUnlocked(
        accountKey: String,
        sessionTimeoutSeconds: Int = snapshotRef.get().sessionTimeoutSeconds,
    ) {
        cancelHydrationIfDifferentAccount(accountKey)
        markSessionUnlockedInternal(accountKey, sessionTimeoutSeconds)
    }

    private fun markSessionUnlockedInternal(
        accountKey: String,
        sessionTimeoutSeconds: Int,
    ) {
        val clampedTimeout = clampSessionTimeout(sessionTimeoutSeconds)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            val nextEntries = if (current.accountKey == accountKey) {
                current.entriesById
            } else {
                emptyMap()
            }
            snapshotRef.set(
                AutofillIndexSnapshot(
                    unlocked = true,
                    accountKey = accountKey,
                    entriesById = nextEntries,
                    lastActivityElapsedMs = clockMs(),
                    sessionTimeoutSeconds = clampedTimeout,
                ),
            )
        }
    }

    /**
     * Replace the unlocked autofill entry cache with strictly eligible non-sensitive entries.
     * Indexing executes outside `writeLock` before atomically publishing the immutable snapshot.
     */
    fun updateUnlockedSession(
        accountKey: String,
        entries: List<AutofillVaultEntry>,
    ) {
        cancelHydrationIfDifferentAccount(accountKey)
        val indexedMap = LinkedHashMap<String, IndexedAutofillEntry>(entries.size)
        for (entry in entries) {
            val indexed = AutofillCandidateMatcher.indexEntry(entry)
            if (indexed != null) {
                indexedMap[indexed.entryId] = indexed
            }
        }
        val immutableEntries = Collections.unmodifiableMap(indexedMap)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            snapshotRef.set(
                current.copy(
                    unlocked = true,
                    accountKey = accountKey,
                    entriesById = immutableEntries,
                    lastActivityElapsedMs = clockMs(),
                ),
            )
        }
    }

    /**
     * Mark session unlocked and merge/upsert a batch of decrypted entries into the index
     * (strictly filtering sensitive, trashed, and binary notes).
     */
    fun publishUnlockedPartial(
        accountKey: String,
        entries: List<AutofillVaultEntry>,
        sessionTimeoutSeconds: Int = snapshotRef.get().sessionTimeoutSeconds,
    ) {
        cancelHydrationIfDifferentAccount(accountKey)
        val toUpsert = LinkedHashMap<String, IndexedAutofillEntry>(entries.size)
        val toRemove = HashSet<String>()
        for (entry in entries) {
            val indexed = AutofillCandidateMatcher.indexEntry(entry)
            if (indexed != null) {
                toUpsert[indexed.entryId] = indexed
                toRemove.remove(indexed.entryId)
            } else {
                toRemove.add(entry.entryId)
                toUpsert.remove(entry.entryId)
            }
        }
        val clampedTimeout = clampSessionTimeout(sessionTimeoutSeconds)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            val merged = if (current.accountKey == accountKey) {
                LinkedHashMap(current.entriesById)
            } else {
                LinkedHashMap()
            }
            for (id in toRemove) {
                merged.remove(id)
            }
            merged.putAll(toUpsert)
            snapshotRef.set(
                AutofillIndexSnapshot(
                    unlocked = true,
                    accountKey = accountKey,
                    entriesById = Collections.unmodifiableMap(merged),
                    lastActivityElapsedMs = clockMs(),
                    sessionTimeoutSeconds = clampedTimeout,
                ),
            )
        }
    }

    /**
     * Upsert a single decrypted note snapshot while unlocked. If the entry is sensitive, trashed,
     * or binary, it is strictly excluded (and any prior entry for that ID is removed).
     */
    fun upsertEntry(entry: AutofillVaultEntry) {
        if (!snapshotRef.get().unlocked) return
        val indexed = AutofillCandidateMatcher.indexEntry(entry)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            if (!current.unlocked) return
            val nextMap = LinkedHashMap(current.entriesById)
            if (indexed != null) {
                nextMap[indexed.entryId] = indexed
            } else {
                nextMap.remove(entry.entryId)
            }
            snapshotRef.set(
                current.copy(
                    entriesById = Collections.unmodifiableMap(nextMap),
                    lastActivityElapsedMs = clockMs(),
                ),
            )
        }
    }

    /**
     * Upsert an already-indexed entry only if the bridge is still unlocked for [accountKey].
     */
    fun upsertIndexedEntry(accountKey: String, indexed: IndexedAutofillEntry) {
        val eligible = AutofillCandidateMatcher.isEntryEligibleForAutofill(indexed.entry)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            if (!current.unlocked || current.accountKey != accountKey) return
            val nextMap = LinkedHashMap(current.entriesById)
            if (eligible) {
                nextMap[indexed.entryId] = indexed
            } else {
                nextMap.remove(indexed.entryId)
            }
            snapshotRef.set(
                current.copy(
                    entriesById = Collections.unmodifiableMap(nextMap),
                ),
            )
        }
    }

    /**
     * Remove a deleted or trashed note from the volatile autofill snapshot.
     */
    fun removeEntry(entryId: String) {
        synchronized(writeLock) {
            val current = snapshotRef.get()
            if (!current.entriesById.containsKey(entryId)) return
            val nextMap = LinkedHashMap(current.entriesById)
            nextMap.remove(entryId)
            snapshotRef.set(
                current.copy(
                    entriesById = Collections.unmodifiableMap(nextMap),
                ),
            )
        }
    }

    /**
     * Refresh the monotonic activity timestamp when unlocked.
     */
    fun touchActivity() {
        synchronized(writeLock) {
            val current = snapshotRef.get()
            if (!current.unlocked) return
            snapshotRef.set(current.copy(lastActivityElapsedMs = clockMs()))
        }
    }

    /**
     * Update the enforced session inactivity timeout (clamped to valid controller bounds).
     */
    fun updateSessionTimeoutSeconds(seconds: Int) {
        val clamped = clampSessionTimeout(seconds)
        synchronized(writeLock) {
            val current = snapshotRef.get()
            snapshotRef.set(current.copy(sessionTimeoutSeconds = clamped))
        }
    }

    /**
     * Lock-free wall-clock inactivity expiry check.
     */
    fun isSessionExpired(nowMs: Long = clockMs()): Boolean {
        val snap = snapshotRef.get()
        return snap.unlocked &&
            snap.lastActivityElapsedMs > 0L &&
            (nowMs - snap.lastActivityElapsedMs) >= snap.sessionTimeoutSeconds * 1000L
    }

    /**
     * Lock-free snapshot of currently eligible unlocked entries (empty when locked).
     */
    fun snapshotEntries(): List<AutofillVaultEntry> {
        val snap = snapshotRef.get()
        return if (!snap.unlocked) emptyList() else snap.entriesById.values.map { it.entry }
    }

    /**
     * Lock-free match of pre-indexed unlocked entries against [request] (empty when locked).
     */
    fun matchForRequest(
        request: ParsedAutofillRequest,
        maxResults: Int = AutofillCandidateMatcher.DEFAULT_MAX_RESULTS,
    ): List<AutofillMatchCandidate> {
        val snap = snapshotRef.get()
        if (!snap.unlocked || snap.entriesById.isEmpty()) return emptyList()
        return AutofillCandidateMatcher.matchIndexedCandidates(
            request = request,
            indexedEntries = snap.entriesById.values,
            maxResults = maxResults,
        )
    }

    /**
     * Lock-free picker extraction over pre-indexed unlocked entries (zero HTML parsing).
     */
    fun extractAllEligibleLogins(
        query: String = "",
        formType: AutofillFormType = AutofillFormType.USERNAME_AND_PASSWORD,
        maxResults: Int = 25,
    ): List<AutofillMatchCandidate> {
        val snap = snapshotRef.get()
        if (!snap.unlocked || snap.entriesById.isEmpty()) return emptyList()
        return AutofillCandidateMatcher.extractAllEligibleLoginsFromIndex(
            indexedEntries = snap.entriesById.values,
            query = query,
            formType = formType,
            maxResults = maxResults,
        )
    }

    /**
     * Lock-free lookup of an existing unlocked note matching [candidate] (zero HTML parsing).
     */
    fun findExistingNoteForSave(candidate: AutofillSaveCandidate): AutofillVaultEntry? {
        val snap = snapshotRef.get()
        if (!snap.unlocked || snap.entriesById.isEmpty()) return null
        return AutofillCandidateMatcher.findExistingIndexedNoteForSave(
            candidate = candidate,
            indexedEntries = snap.entriesById.values,
        )
    }

    fun getCachedSavePromptEnabled(): Boolean = savePromptEnabledRef.get()

    fun hasSavePromptPrefInitialized(): Boolean = savePromptPrefInitializedRef.get()

    fun setCachedSavePromptEnabled(enabled: Boolean) {
        savePromptEnabledRef.set(enabled)
        savePromptPrefInitializedRef.set(true)
    }

    fun isHydratingAccount(accountKey: String): Boolean = synchronized(hydrationLock) {
        val active = activeHydration
        active != null && active.accountKey == accountKey && active.isLive()
    }

    /**
     * Dynamically nudge an in-flight hydration to pull remaining entries matching [request]
     * to the front of its decryption queue.
     */
    fun requestPriorityTarget(request: ParsedAutofillRequest) {
        priorityTargetRef.set(request)
    }

    /**
     * Start a deduplicated, Tier-1 target-first background hydration for [accountKey], or join
     * an already-running hydration for the same account without launching duplicate decryption work.
     */
    fun startOrJoinHydration(
        scope: CoroutineScope,
        accountKey: String,
        entries: List<DriveFileEntry>,
        trashedIds: Set<String>,
        targetRequest: ParsedAutofillRequest?,
        sessionTimeoutSeconds: Int,
        filePassword: CharArray,
        readCipher: suspend (localKey: String, accountKey: String) -> String?,
        decryptCipher: (cipher: String, password: CharArray) -> String,
        maxParallelism: Int = 2,
        onTier1Ready: (suspend () -> Unit)? = null,
        onAllComplete: (suspend () -> Unit)? = null,
    ): HydrationHandle {
        var existingToJoin: ActiveHydration? = null
        var cancelledOther: ActiveHydration? = null

        val tier1Ready = CompletableDeferred<Unit>()
        val allCompleted = CompletableDeferred<Unit>()
        val newActive = ActiveHydration(
            accountKey = accountKey,
            tier1Ready = tier1Ready,
            allCompleted = allCompleted,
        )

        synchronized(hydrationLock) {
            val active = activeHydration
            if (active != null && active.isLive()) {
                if (active.accountKey == accountKey) {
                    if (targetRequest != null) {
                        priorityTargetRef.set(targetRequest)
                    }
                    existingToJoin = active
                } else {
                    cancelledOther = active
                    activeHydration = null
                }
            }
            if (existingToJoin == null) {
                activeHydration = newActive
                // Atomically mark unlocked before releasing hydrationLock so a concurrent
                // clearSession() can never race ahead of unlock publication.
                markSessionUnlockedInternal(accountKey, sessionTimeoutSeconds)
            }
        }

        cancelledOther?.let { other ->
            other.job?.cancel()
            if (!other.tier1Ready.isCompleted) other.tier1Ready.cancel()
            if (!other.allCompleted.isCompleted) other.allCompleted.cancel()
        }

        existingToJoin?.let { active ->
            if (onTier1Ready != null) {
                scope.launch {
                    val ok = try {
                        active.tier1Ready.await()
                        true
                    } catch (_: CancellationException) {
                        false
                    }
                    if (ok && isStillUnlockedFor(accountKey)) {
                        try {
                            onTier1Ready.invoke()
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (_: Throwable) {
                            // Best-effort join callback
                        }
                    }
                }
            }
            if (onAllComplete != null) {
                scope.launch {
                    val ok = try {
                        active.allCompleted.await()
                        true
                    } catch (_: CancellationException) {
                        false
                    }
                    if (ok && isStillUnlockedFor(accountKey)) {
                        try {
                            onAllComplete.invoke()
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (_: Throwable) {
                            // Best-effort join callback
                        }
                    }
                }
            }
            return HydrationHandle(
                joinedExisting = true,
                tier1Ready = active.tier1Ready,
                allCompleted = active.allCompleted,
            )
        }

        // 1. Copy filePassword for exclusive ownership inside coordinator (caller may wipe immediately)
        val fpCopy = filePassword.copyOf()
        val fpWiped = AtomicBoolean(false)
        fun wipeFp() {
            if (fpWiped.compareAndSet(false, true)) {
                Arrays.fill(fpCopy, '\u0000')
            }
        }

        // 2. Strictly filter eligible cached non-sensitive rich-text entries
        val eligibleEntries = entries.filter { entry ->
            entry.id !in trashedIds &&
                !entry.appProperties["Sensitive"].equals("yes", ignoreCase = true) &&
                entry.appProperties["FileType"]?.trim()?.lowercase(Locale.ROOT).let { ft ->
                    ft.isNullOrEmpty() || ft == "richtext"
                } &&
                entry.cached &&
                !entry.localKey.isNullOrBlank()
        }

        // 3. Split into Tier-1 (target-matching) and Tier-2 (remaining)
        priorityTargetRef.set(null)
        val split = AutofillCandidateMatcher.prioritizeEntriesForTarget(eligibleEntries, targetRequest)
        val parallelism = maxParallelism.coerceIn(1, 4)
        val workerDispatcher = createBoundedWorkerDispatcher(parallelism)

        val job = scope.launch(start = CoroutineStart.LAZY) {
            val totalCount = eligibleEntries.size
            val decryptedCounter = AtomicInteger(0)
            try {
                _hydrationProgress.value = HydrationProgress(
                    active = totalCount > 0,
                    accountKey = accountKey,
                    decryptedCount = 0,
                    totalCount = totalCount,
                    tier1Done = split.tier1.isEmpty(),
                )

                suspend fun hydrateSingleEntry(entry: DriveFileEntry): Boolean {
                    if (!isStillUnlockedFor(accountKey)) return false
                    val localKey = entry.localKey?.takeIf { it.isNotBlank() } ?: return false

                    val cipher = try {
                        readCipher(localKey, accountKey)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        null
                    } ?: return false

                    if (!isStillUnlockedFor(accountKey)) return false

                    val plain = try {
                        decryptCipher(cipher, fpCopy)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        null
                    } ?: return false

                    // Defense-in-depth inner payload verification: strictly exclude Sensitive & binary notes!
                    if (SensitiveNote.isSensitiveContent(plain)) return false
                    val (_, body) = HtmlCodec.parseLegacyNote(plain)
                    if (SensitiveNote.isSensitiveContent(body)) return false
                    if (NoteExport.inferNoteType(body) != "richtext") return false

                    val vaultEntry = AutofillVaultEntry(
                        entryId = entry.id,
                        entryName = entry.name,
                        plaintextContent = body,
                        isSensitive = false,
                        isTrashed = false,
                        isBinary = false,
                        fileType = "richtext",
                    )
                    val indexed = AutofillCandidateMatcher.indexEntry(vaultEntry) ?: return false
                    upsertIndexedEntry(accountKey, indexed)
                    return true
                }

                // 4. Hydrate Tier-1 entries FIRST
                if (split.tier1.isNotEmpty()) {
                    val tier1Lock = Any()
                    val tier1Queue = ArrayDeque(split.tier1)
                    val tier1Workers = minOf(parallelism, split.tier1.size)
                    coroutineScope {
                        repeat(tier1Workers) {
                            launch(workerDispatcher) {
                                while (isActive && isStillUnlockedFor(accountKey)) {
                                    val next = synchronized(tier1Lock) {
                                        if (tier1Queue.isEmpty()) null else tier1Queue.removeFirst()
                                    } ?: break
                                    if (hydrateSingleEntry(next)) {
                                        val done = decryptedCounter.incrementAndGet()
                                        _hydrationProgress.update { prev ->
                                            if (!prev.active || prev.accountKey != accountKey) {
                                                prev
                                            } else {
                                                prev.copy(decryptedCount = maxOf(prev.decryptedCount, done))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (!isActive || !isStillUnlockedFor(accountKey)) return@launch

                _hydrationProgress.update { prev ->
                    if (prev.accountKey == accountKey) prev.copy(tier1Done = true) else prev
                }
                tier1Ready.complete(Unit)
                if (onTier1Ready != null) {
                    try {
                        onTier1Ready.invoke()
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        // Best-effort callback
                    }
                }

                // 5. Hydrate remaining Tier-2 entries with dynamic priority-target promotion
                if (split.tier2.isNotEmpty() && isActive && isStillUnlockedFor(accountKey)) {
                    val tier2Lock = Any()
                    val remainingQueue = ArrayDeque(split.tier2)
                    val tier2Workers = minOf(parallelism, split.tier2.size)
                    coroutineScope {
                        repeat(tier2Workers) {
                            launch(workerDispatcher) {
                                while (isActive && isStillUnlockedFor(accountKey)) {
                                    val next = synchronized(tier2Lock) {
                                        if (remainingQueue.isEmpty()) {
                                            null
                                        } else {
                                            val newTarget = priorityTargetRef.getAndSet(null)
                                            if (newTarget != null && remainingQueue.size > 1) {
                                                val reprioritized = AutofillCandidateMatcher.prioritizeEntriesForTarget(
                                                    entries = remainingQueue.toList(),
                                                    targetRequest = newTarget,
                                                )
                                                if (reprioritized.tier1.isNotEmpty()) {
                                                    remainingQueue.clear()
                                                    remainingQueue.addAll(reprioritized.tier1)
                                                    remainingQueue.addAll(reprioritized.tier2)
                                                }
                                            }
                                            remainingQueue.removeFirst()
                                        }
                                    } ?: break
                                    if (hydrateSingleEntry(next)) {
                                        val done = decryptedCounter.incrementAndGet()
                                        _hydrationProgress.update { prev ->
                                            if (!prev.active || prev.accountKey != accountKey) {
                                                prev
                                            } else {
                                                prev.copy(decryptedCount = maxOf(prev.decryptedCount, done))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (!isActive || !isStillUnlockedFor(accountKey)) return@launch

                allCompleted.complete(Unit)
                if (onAllComplete != null) {
                    try {
                        onAllComplete.invoke()
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        // Best-effort callback
                    }
                }
            } finally {
                wipeFp()
                if (!tier1Ready.isCompleted) {
                    tier1Ready.cancel()
                }
                if (!allCompleted.isCompleted) {
                    allCompleted.cancel()
                }
                synchronized(hydrationLock) {
                    if (activeHydration === newActive) {
                        activeHydration = null
                        _hydrationProgress.update { prev ->
                            if (prev.accountKey == accountKey) {
                                prev.copy(active = false, tier1Done = true)
                            } else {
                                prev
                            }
                        }
                    }
                }
            }
        }

        val shouldStart = synchronized(hydrationLock) {
            if (activeHydration === newActive) {
                newActive.job = job
                true
            } else {
                false
            }
        }

        job.invokeOnCompletion {
            wipeFp()
            if (!tier1Ready.isCompleted) {
                tier1Ready.cancel()
            }
            if (!allCompleted.isCompleted) {
                allCompleted.cancel()
            }
            synchronized(hydrationLock) {
                if (activeHydration === newActive) {
                    activeHydration = null
                }
            }
        }

        if (shouldStart) {
            job.start()
        } else {
            job.cancel()
            wipeFp()
        }

        return HydrationHandle(
            joinedExisting = false,
            tier1Ready = tier1Ready,
            allCompleted = allCompleted,
        )
    }

    /**
     * Stage a validated `onSaveRequest` login candidate strictly in volatile RAM until confirmed
     * or discarded inside `MainActivity`.
     */
    fun setPendingSave(candidate: AutofillSaveCandidate?) {
        synchronized(pendingSaveLock) {
            _pendingSave.value = candidate
        }
    }

    fun peekPendingSave(): AutofillSaveCandidate? = _pendingSave.value

    fun consumePendingSave(): AutofillSaveCandidate? = synchronized(pendingSaveLock) {
        val current = _pendingSave.value
        _pendingSave.value = null
        current
    }

    /**
     * Immediately cancel active hydration and clear all decrypted vault entries from RAM on
     * lock/background timeout. Optionally clears any staged `onSaveRequest` candidate too.
     */
    fun clearSession(clearPendingSave: Boolean = false) {
        cancelActiveHydration()
        priorityTargetRef.set(null)
        _hydrationProgress.value = HydrationProgress()
        synchronized(writeLock) {
            val current = snapshotRef.get()
            snapshotRef.set(
                AutofillIndexSnapshot(
                    unlocked = false,
                    accountKey = null,
                    entriesById = emptyMap(),
                    lastActivityElapsedMs = 0L,
                    sessionTimeoutSeconds = current.sessionTimeoutSeconds,
                ),
            )
        }
        if (clearPendingSave) {
            synchronized(pendingSaveLock) {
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

    private fun isStillUnlockedFor(accountKey: String): Boolean {
        val snap = snapshotRef.get()
        return snap.unlocked && snap.accountKey == accountKey
    }

    private fun cancelActiveHydration() {
        val active = synchronized(hydrationLock) {
            val current = activeHydration
            activeHydration = null
            current
        }
        if (active != null) {
            active.job?.cancel()
            if (!active.tier1Ready.isCompleted) active.tier1Ready.cancel()
            if (!active.allCompleted.isCompleted) active.allCompleted.cancel()
        }
    }

    private fun cancelHydrationIfDifferentAccount(accountKey: String) {
        val toCancel = synchronized(hydrationLock) {
            val current = activeHydration
            if (current != null && current.accountKey != accountKey) {
                activeHydration = null
                current
            } else {
                null
            }
        }
        if (toCancel != null) {
            toCancel.job?.cancel()
            if (!toCancel.tier1Ready.isCompleted) toCancel.tier1Ready.cancel()
            if (!toCancel.allCompleted.isCompleted) toCancel.allCompleted.cancel()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun createBoundedWorkerDispatcher(parallelism: Int): CoroutineDispatcher =
        Dispatchers.Default.limitedParallelism(parallelism)

    private fun clampSessionTimeout(seconds: Int): Int =
        seconds.coerceIn(
            SessionSecurityController.MIN_SESSION_TIMEOUT_SECONDS,
            SessionSecurityController.MAX_SESSION_TIMEOUT_SECONDS,
        )
}
