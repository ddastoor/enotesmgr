package com.ddastoor.enotesmgr.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.R
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.IntegrityChecker
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Native Android [AutofillService] for eNotesMgr supporting:
 * - Fully asynchronous, non-blocking [onFillRequest] & [onSaveRequest] execution with strict
 *   bounded deadlines, cooperative [CancellationSignal] aborts, and lifecycle cleanup.
 * - Android 11+ Inline Keyboard Chips (`InlinePresentation` via `InlineSuggestionUi`) + classic dropdown fallback.
 * - Locked-vault `Unlock eNotesMgr` auth dataset launching [AutofillAuthActivity].
 * - Unlocked anti-phishing ranked credential datasets (up to 5 matches, strictly excluding Sensitive Notes).
 * - Automatic live 2FA copy (30s `EXTRA_IS_SENSITIVE`) via [AutofillAuthActivity] trampoline when candidate has TOTP.
 * - Optional `SaveInfo` ("Save / Update Login") routed safely to [MainActivity] confirmation dialog via
 *   volatile RAM and API 28+ BAL-safe [IntentSender].
 */
class ENotesMgrAutofillService : AutofillService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    internal var workerDispatcher: CoroutineDispatcher = Dispatchers.Default
    internal var ioDispatcher: CoroutineDispatcher = Dispatchers.IO
    internal var fillDeadlineMs: Long = FILL_DEADLINE_MS
    internal var saveDeadlineMs: Long = SAVE_DEADLINE_MS
    internal var sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT }
    internal var tamperChecker: (Context) -> GraduatedThreatAssessment = {
        IntegrityChecker.assessHardTamperFast(it)
    }
    internal var containerProvider: () -> AppContainer? = {
        (application as? ENotesMgrApp)?.container
    }
    internal var structureParser: (AssistStructure, String, () -> Boolean) -> LiveAutofillParseResult =
        { structure, pkg, cancelled ->
            AutofillStructureParser.parseAssistStructure(structure, pkg, cancelled)
        }
    internal var savePromptLoader: suspend (AppContainer) -> Boolean? = { container ->
        runCatching { container.localVaultRepository.isAutofillSavePromptEnabled() }.getOrNull()
    }
    internal var saveIntentSenderFactory: (Context, Intent) -> IntentSender? = { ctx, intent ->
        runCatching {
            PendingIntent.getActivity(
                ctx,
                REQ_CODE_SAVE_PROMPT,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            ).intentSender
        }.getOrNull()
    }
    internal var fallbackActivityStarter: (Intent) -> Unit = { intent ->
        runCatching { startActivity(intent) }
    }

    override fun onDisconnected() {
        super.onDisconnected()
        serviceScope.coroutineContext[Job]?.cancelChildren()
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            runCatching { callback.onSuccess(null) }
            return
        }

        val completed = AtomicBoolean(false)
        fun completeSuccess(response: FillResponse?) {
            if (completed.compareAndSet(false, true)) {
                runCatching { callback.onSuccess(response) }
            }
        }

        if (!serviceScope.isActive) {
            completeSuccess(null)
            return
        }

        val cancelled = AtomicBoolean(false)
        val isCancelledCheck: () -> Boolean = { cancelled.get() || cancellationSignal.isCanceled }
        val ownPackage = resolveOwnPackageName()

        val job = serviceScope.launch(workerDispatcher, start = CoroutineStart.LAZY) {
            var response: FillResponse? = null
            try {
                response = withTimeoutOrNull(fillDeadlineMs) {
                    val workerCancelledCheck: () -> Boolean = {
                        isCancelledCheck() || !coroutineContext.isActive
                    }
                    val container = containerProvider() ?: return@withTimeoutOrNull null
                    if (workerCancelledCheck()) return@withTimeoutOrNull null

                    // Unconditional fast binder-free anti-tampering guard (Frida, Xposed, debugger, TracerPid).
                    if (tamperChecker(this@ENotesMgrAutofillService).hardBlockFindings.isNotEmpty()) {
                        return@withTimeoutOrNull null
                    }
                    if (workerCancelledCheck()) return@withTimeoutOrNull null

                    val structure = request.fillContexts.lastOrNull()?.structure
                        ?: return@withTimeoutOrNull null

                    val liveParse = structureParser(structure, ownPackage, workerCancelledCheck)
                    val parsed = liveParse.parsed
                    if (workerCancelledCheck() || !parsed.isSupported || parsed.formType == AutofillFormType.NONE) {
                        return@withTimeoutOrNull null
                    }

                    val usernameId = parsed.usernameField?.idKey?.let { liveParse.idMap[it] }
                    val passwordId = parsed.passwordField?.idKey?.let { liveParse.idMap[it] }
                    val otpId = parsed.otpField?.idKey?.let { liveParse.idMap[it] }
                    if (usernameId == null && passwordId == null && otpId == null) {
                        return@withTimeoutOrNull null
                    }

                    val bridge = container.autofillSessionBridge
                    if (bridge.isUnlocked && bridge.isSessionExpired()) {
                        bridge.clearSession(clearPendingSave = false)
                    }

                    val savePromptEnabled = resolveSavePromptEnabled(container, bridge)
                    if (workerCancelledCheck()) return@withTimeoutOrNull null

                    val inlineRequest: InlineSuggestionsRequest? =
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && sdkIntProvider() >= Build.VERSION_CODES.R) {
                            request.inlineSuggestionsRequest
                        } else {
                            null
                        }

                    buildFillResponse(
                        parsed = parsed,
                        usernameId = usernameId,
                        passwordId = passwordId,
                        otpId = otpId,
                        inlineRequest = inlineRequest,
                        bridge = bridge,
                        savePromptEnabled = savePromptEnabled,
                        isCancelledCheck = workerCancelledCheck,
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                response = null
            } finally {
                val finalResponse = if (isCancelledCheck() || !coroutineContext.isActive) null else response
                completeSuccess(finalResponse)
            }
        }

        val deadlineJob = serviceScope.launch(workerDispatcher, start = CoroutineStart.LAZY) {
            delay(fillDeadlineMs)
            cancelled.set(true)
            job.cancel()
            completeSuccess(null)
        }

        job.invokeOnCompletion {
            deadlineJob.cancel()
            completeSuccess(null)
        }

        cancellationSignal.setOnCancelListener {
            cancelled.set(true)
            deadlineJob.cancel()
            job.cancel()
            completeSuccess(null)
        }
        if (cancellationSignal.isCanceled) {
            cancelled.set(true)
            deadlineJob.cancel()
            job.cancel()
            completeSuccess(null)
            return
        }

        deadlineJob.start()
        job.start()
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val completed = AtomicBoolean(false)

        fun completeSaveSuccess(intentSender: IntentSender? = null) {
            if (completed.compareAndSet(false, true)) {
                runCatching {
                    if (intentSender != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        callback.onSuccess(intentSender)
                    } else {
                        callback.onSuccess()
                    }
                }
            }
        }

        fun completeSaveFailure(message: String) {
            if (completed.compareAndSet(false, true)) {
                runCatching { callback.onFailure(message) }
            }
        }

        if (!serviceScope.isActive) {
            completeSaveSuccess(null)
            return
        }

        val timedOut = AtomicBoolean(false)
        val ownPackage = resolveOwnPackageName()

        val job = serviceScope.launch(workerDispatcher, start = CoroutineStart.LAZY) {
            try {
                withTimeoutOrNull(saveDeadlineMs) {
                    val workerCancelledCheck: () -> Boolean = {
                        timedOut.get() || !coroutineContext.isActive
                    }
                    val container = containerProvider()
                    if (container == null) {
                        completeSaveSuccess(null)
                        return@withTimeoutOrNull
                    }

                    val tamperAssessment = tamperChecker(this@ENotesMgrAutofillService)
                    if (tamperAssessment.hardBlockFindings.isNotEmpty()) {
                        completeSaveFailure("Blocked for device security.")
                        return@withTimeoutOrNull
                    }

                    val bridge = container.autofillSessionBridge
                    val savePromptEnabled = resolveSavePromptEnabled(container, bridge)
                    if (!savePromptEnabled) {
                        completeSaveSuccess(null)
                        return@withTimeoutOrNull
                    }

                    val structure = request.fillContexts.lastOrNull()?.structure
                    if (structure == null) {
                        completeSaveSuccess(null)
                        return@withTimeoutOrNull
                    }

                    val liveParse = structureParser(structure, ownPackage, workerCancelledCheck)
                    val parsed = liveParse.parsed
                    if (workerCancelledCheck() || !parsed.isSupported) {
                        completeSaveSuccess(null)
                        return@withTimeoutOrNull
                    }

                    val saveCandidate = AutofillCandidateMatcher.buildSaveCandidate(
                        parsed = parsed,
                        usernameValue = parsed.usernameField?.currentText,
                        passwordValue = parsed.passwordField?.currentText,
                    )
                    if (saveCandidate == null) {
                        completeSaveSuccess(null)
                        return@withTimeoutOrNull
                    }

                    // Stage strictly in volatile RAM — never pass raw password in Intent extras.
                    bridge.setPendingSave(saveCandidate)

                    val launchIntent = Intent(this@ENotesMgrAutofillService, MainActivity::class.java).apply {
                        action = ShareIntentParser.ACTION_AUTOFILL_SAVE_PROMPT
                        addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                                Intent.FLAG_ACTIVITY_CLEAR_TOP,
                        )
                    }

                    if (sdkIntProvider() >= Build.VERSION_CODES.P) {
                        val intentSender = saveIntentSenderFactory(this@ENotesMgrAutofillService, launchIntent)
                        completeSaveSuccess(intentSender)
                    } else {
                        fallbackActivityStarter(launchIntent)
                        completeSaveSuccess(null)
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // Fail closed below in finally
            } finally {
                completeSaveSuccess(null)
            }
        }

        val deadlineJob = serviceScope.launch(workerDispatcher, start = CoroutineStart.LAZY) {
            delay(saveDeadlineMs)
            timedOut.set(true)
            job.cancel()
            completeSaveSuccess(null)
        }

        job.invokeOnCompletion {
            deadlineJob.cancel()
            completeSaveSuccess(null)
        }

        deadlineJob.start()
        job.start()
    }

    private fun resolveOwnPackageName(): String =
        runCatching { packageName }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: AutofillStructureParser.OWN_PACKAGE_NAME

    private suspend fun resolveSavePromptEnabled(
        container: AppContainer,
        bridge: AutofillSessionBridge,
    ): Boolean {
        val cached = bridge.getCachedSavePromptEnabled()
        if (bridge.hasSavePromptPrefInitialized()) {
            return cached
        }
        val loaded = withTimeoutOrNull(SAVE_PROMPT_PREF_LOAD_TIMEOUT_MS) {
            withContext(ioDispatcher) {
                try {
                    savePromptLoader(container)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                    null
                }
            }
        }
        if (loaded != null) {
            bridge.setCachedSavePromptEnabled(loaded)
            return loaded
        }
        return cached
    }

    private fun buildFillResponse(
        parsed: ParsedAutofillRequest,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        otpId: AutofillId?,
        inlineRequest: InlineSuggestionsRequest?,
        bridge: AutofillSessionBridge,
        savePromptEnabled: Boolean,
        isCancelledCheck: () -> Boolean,
    ): FillResponse? {
        val responseBuilder = FillResponse.Builder()

        if (!bridge.isUnlocked) {
            val unlockDataset = buildAuthDataset(
                context = this,
                title = "Unlock eNotesMgr",
                subtitle = "Tap to verify & autofill",
                mode = AutofillAuthActivity.MODE_UNLOCK_AND_FILL,
                parsed = parsed,
                usernameId = usernameId,
                passwordId = passwordId,
                otpId = otpId,
                inlineRequest = inlineRequest,
                inlineIndex = 0,
            )
            if (unlockDataset != null) {
                responseBuilder.addDataset(unlockDataset)
            }
        } else {
            val candidates = bridge.matchForRequest(parsed, maxResults = MAX_DATASETS)
            var inlineSlot = 0

            for ((idx, candidate) in candidates.withIndex()) {
                if (isCancelledCheck()) return null
                val dataset = if (candidate.totpSpec != null || candidate.requiresOriginVerification) {
                    // Route via instant AutofillAuthActivity trampoline for live TOTP auto-copy or origin check.
                    buildAuthDataset(
                        context = this,
                        title = candidate.displayTitle,
                        subtitle = candidate.displaySubtitle,
                        mode = if (candidate.requiresOriginVerification) {
                            AutofillAuthActivity.MODE_PICK_ANY
                        } else {
                            AutofillAuthActivity.MODE_FILL_AND_COPY_TOTP
                        },
                        parsed = parsed,
                        usernameId = usernameId,
                        passwordId = passwordId,
                        otpId = otpId,
                        inlineRequest = inlineRequest,
                        inlineIndex = inlineSlot,
                        candidateEntryId = candidate.entryId,
                        candidateIndex = idx,
                    )
                } else {
                    buildDirectFillDataset(
                        context = this,
                        candidate = candidate,
                        usernameId = usernameId,
                        passwordId = passwordId,
                        otpId = otpId,
                        inlineRequest = inlineRequest,
                        inlineIndex = inlineSlot,
                    )
                }
                if (dataset != null) {
                    responseBuilder.addDataset(dataset)
                    inlineSlot++
                }
            }

            if (inlineSlot == 0) {
                val searchDataset = buildAuthDataset(
                    context = this,
                    title = "Search eNotesMgr",
                    subtitle = "No exact match · Pick a login",
                    mode = AutofillAuthActivity.MODE_PICK_ANY,
                    parsed = parsed,
                    usernameId = usernameId,
                    passwordId = passwordId,
                    otpId = otpId,
                    inlineRequest = inlineRequest,
                    inlineIndex = 0,
                )
                if (searchDataset != null) {
                    responseBuilder.addDataset(searchDataset)
                }
            }
        }

        if (savePromptEnabled) {
            buildSaveInfo(usernameId = usernameId, passwordId = passwordId)?.let { info ->
                responseBuilder.setSaveInfo(info)
            }
        }

        return if (isCancelledCheck()) {
            null
        } else {
            runCatching { responseBuilder.build() }.getOrNull()
        }
    }

    companion object {
        internal const val MAX_DATASETS: Int = 5
        internal const val FILL_DEADLINE_MS: Long = 2_400L
        internal const val SAVE_DEADLINE_MS: Long = 2_400L
        internal const val SAVE_PROMPT_PREF_LOAD_TIMEOUT_MS: Long = 300L

        internal const val REQ_CODE_AUTH_BASE: Int = 2000
        internal const val REQ_CODE_INLINE_ATTRIB_BASE: Int = 2100
        internal const val REQ_CODE_SAVE_PROMPT: Int = 2200

        internal fun authRequestCodeForSlot(slotIndex: Int): Int =
            REQ_CODE_AUTH_BASE + slotIndex.coerceIn(0, MAX_DATASETS)

        internal fun inlineAttribRequestCodeForSlot(slotIndex: Int): Int =
            REQ_CODE_INLINE_ATTRIB_BASE + slotIndex.coerceIn(0, MAX_DATASETS)

        internal fun createDropdownRemoteViews(
            context: Context,
            title: String,
            subtitle: String,
        ): RemoteViews = RemoteViews(context.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }

        @RequiresApi(Build.VERSION_CODES.R)
        @SuppressLint("RestrictedApi")
        internal fun createInlinePresentation(
            context: Context,
            inlineRequest: InlineSuggestionsRequest?,
            slotIndex: Int,
            title: String,
            subtitle: String,
        ): InlinePresentation? {
            if (inlineRequest == null) return null
            val maxSuggestions = inlineRequest.maxSuggestionCount
            if (maxSuggestions <= 0 || slotIndex >= maxSuggestions) return null
            val specs = inlineRequest.inlinePresentationSpecs
            if (specs.isEmpty()) return null
            val spec = specs[slotIndex.coerceAtMost(specs.lastIndex)]

            val attributionIntent = PendingIntent.getActivity(
                context,
                inlineAttribRequestCodeForSlot(slotIndex),
                Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

            return runCatching {
                val icon = Icon.createWithResource(context, R.mipmap.ic_launcher_round)
                val slice = InlineSuggestionUi.newContentBuilder(attributionIntent)
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setStartIcon(icon)
                    .setContentDescription("$title $subtitle")
                    .build()
                    .slice
                InlinePresentation(slice, spec, false)
            }.getOrNull()
        }

        internal fun buildDirectFillDataset(
            context: Context,
            candidate: AutofillMatchCandidate,
            usernameId: AutofillId?,
            passwordId: AutofillId?,
            otpId: AutofillId?,
            inlineRequest: InlineSuggestionsRequest? = null,
            inlineIndex: Int = 0,
            liveOtpCode: String? = null,
        ): Dataset? {
            val remoteViews = createDropdownRemoteViews(
                context = context,
                title = candidate.displayTitle,
                subtitle = candidate.displaySubtitle,
            )
            val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                createInlinePresentation(
                    context = context,
                    inlineRequest = inlineRequest,
                    slotIndex = inlineIndex,
                    title = candidate.displayTitle,
                    subtitle = candidate.displaySubtitle,
                )
            } else {
                null
            }

            var hasField = false
            val resolvedOtp = liveOtpCode ?: if (otpId != null) {
                AutofillCandidateMatcher.computeLiveTotp(candidate)
            } else {
                null
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentationsBuilder = Presentations.Builder()
                    .setMenuPresentation(remoteViews)
                if (inlinePresentation != null) {
                    presentationsBuilder.setInlinePresentation(inlinePresentation)
                }
                val builder = Dataset.Builder(presentationsBuilder.build())
                if (usernameId != null && candidate.username.isNotBlank()) {
                    builder.setField(
                        usernameId,
                        Field.Builder().setValue(AutofillValue.forText(candidate.username)).build(),
                    )
                    hasField = true
                }
                if (passwordId != null && candidate.password.isNotBlank()) {
                    builder.setField(
                        passwordId,
                        Field.Builder().setValue(AutofillValue.forText(candidate.password)).build(),
                    )
                    hasField = true
                }
                if (otpId != null && !resolvedOtp.isNullOrBlank()) {
                    builder.setField(
                        otpId,
                        Field.Builder().setValue(AutofillValue.forText(resolvedOtp)).build(),
                    )
                    hasField = true
                }
                return if (hasField) builder.build() else null
            }

            @Suppress("DEPRECATION")
            val builder = Dataset.Builder(remoteViews)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                @Suppress("DEPRECATION")
                builder.setInlinePresentation(inlinePresentation)
            }
            if (usernameId != null && candidate.username.isNotBlank()) {
                @Suppress("DEPRECATION")
                builder.setValue(usernameId, AutofillValue.forText(candidate.username))
                hasField = true
            }
            if (passwordId != null && candidate.password.isNotBlank()) {
                @Suppress("DEPRECATION")
                builder.setValue(passwordId, AutofillValue.forText(candidate.password))
                hasField = true
            }
            if (otpId != null && !resolvedOtp.isNullOrBlank()) {
                @Suppress("DEPRECATION")
                builder.setValue(otpId, AutofillValue.forText(resolvedOtp))
                hasField = true
            }
            return if (hasField) builder.build() else null
        }

        internal fun buildAuthDataset(
            context: Context,
            title: String,
            subtitle: String,
            mode: String,
            parsed: ParsedAutofillRequest,
            usernameId: AutofillId?,
            passwordId: AutofillId?,
            otpId: AutofillId?,
            inlineRequest: InlineSuggestionsRequest?,
            inlineIndex: Int,
            candidateEntryId: String? = null,
            candidateIndex: Int = -1,
        ): Dataset? {
            val remoteViews = createDropdownRemoteViews(context, title, subtitle)
            val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                createInlinePresentation(
                    context = context,
                    inlineRequest = inlineRequest,
                    slotIndex = inlineIndex,
                    title = title,
                    subtitle = subtitle,
                )
            } else {
                null
            }

            // Explicit Intent required for FLAG_MUTABLE on Android 14+ (Autofill framework attaches extras).
            val authIntent = Intent(context, AutofillAuthActivity::class.java).apply {
                putExtra(AutofillAuthActivity.EXTRA_MODE, mode)
                putExtra(AutofillAuthActivity.EXTRA_TARGET_PACKAGE, parsed.packageName)
                putExtra(AutofillAuthActivity.EXTRA_IS_VERIFIED_BROWSER, parsed.isVerifiedBrowser)
                putExtra(AutofillAuthActivity.EXTRA_WEB_SCHEME, parsed.webScheme)
                putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
                putExtra(AutofillAuthActivity.EXTRA_WEB_ORIGIN, parsed.webOrigin)
                putExtra(AutofillAuthActivity.EXTRA_FORM_TYPE, parsed.formType.name)
                usernameId?.let { putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, it) }
                passwordId?.let { putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, it) }
                otpId?.let { putExtra(AutofillAuthActivity.EXTRA_OTP_ID, it) }
                candidateEntryId?.let { putExtra(AutofillAuthActivity.EXTRA_CANDIDATE_ENTRY_ID, it) }
                if (candidateIndex >= 0) {
                    putExtra(AutofillAuthActivity.EXTRA_CANDIDATE_INDEX, candidateIndex)
                }
            }

            val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                authRequestCodeForSlot(inlineIndex),
                authIntent,
                pendingFlags,
            )

            val boundIds = listOfNotNull(usernameId, passwordId, otpId)
            if (boundIds.isEmpty()) return null

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val presentationsBuilder = Presentations.Builder()
                    .setMenuPresentation(remoteViews)
                if (inlinePresentation != null) {
                    presentationsBuilder.setInlinePresentation(inlinePresentation)
                }
                val builder = Dataset.Builder(presentationsBuilder.build())
                for (id in boundIds) {
                    builder.setField(id, Field.Builder().build())
                }
                builder.setAuthentication(pendingIntent.intentSender)
                return builder.build()
            }

            @Suppress("DEPRECATION")
            val builder = Dataset.Builder(remoteViews)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                @Suppress("DEPRECATION")
                builder.setInlinePresentation(inlinePresentation)
            }
            for (id in boundIds) {
                @Suppress("DEPRECATION")
                builder.setValue(id, null)
            }
            builder.setAuthentication(pendingIntent.intentSender)
            return builder.build()
        }

        internal fun buildSaveInfo(
            usernameId: AutofillId?,
            passwordId: AutofillId?,
        ): SaveInfo? {
            if (passwordId == null) return null
            val saveTypes = if (usernameId != null) {
                SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
            } else {
                SaveInfo.SAVE_DATA_TYPE_PASSWORD
            }
            val builder = SaveInfo.Builder(saveTypes, arrayOf(passwordId))
            if (usernameId != null) {
                builder.setOptionalIds(arrayOf(usernameId))
            }
            return builder.build()
        }
    }
}
