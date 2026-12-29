package com.ddastoor.enotesmgr.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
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
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.R
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
import com.ddastoor.enotesmgr.security.IntegrityChecker
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

/**
 * Native Android [AutofillService] for eNotesMgr supporting:
 * - Android 11+ Inline Keyboard Chips (`InlinePresentation` via `InlineSuggestionUi`) + classic dropdown fallback.
 * - Locked-vault `Unlock eNotesMgr` auth dataset launching [AutofillAuthActivity].
 * - Unlocked anti-phishing ranked credential datasets (up to 5 matches, strictly excluding Sensitive Notes).
 * - Automatic live 2FA copy (30s `EXTRA_IS_SENSITIVE`) via [AutofillAuthActivity] trampoline when candidate has TOTP.
 * - Optional `SaveInfo` ("Save / Update Login") routed safely to [MainActivity] confirmation dialog via volatile RAM.
 */
class ENotesMgrAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val container = (application as? ENotesMgrApp)?.container
        if (container == null) {
            callback.onSuccess(null)
            return
        }

        // Unconditional anti-tampering guard (Frida, Xposed, active debugger, TracerPid).
        val tamperAssessment = IntegrityChecker.assessGraduated(this, hardBlockRootAndUsb = false)
        if (tamperAssessment.hardBlockFindings.isNotEmpty()) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val liveParse = AutofillStructureParser.parseAssistStructure(structure, packageName)
        val parsed = liveParse.parsed
        if (!parsed.isSupported || parsed.formType == AutofillFormType.NONE) {
            callback.onSuccess(null)
            return
        }

        val usernameId = parsed.usernameField?.idKey?.let { liveParse.idMap[it] }
        val passwordId = parsed.passwordField?.idKey?.let { liveParse.idMap[it] }
        val otpId = parsed.otpField?.idKey?.let { liveParse.idMap[it] }
        if (usernameId == null && passwordId == null && otpId == null) {
            callback.onSuccess(null)
            return
        }

        val inlineRequest: InlineSuggestionsRequest? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest
        } else {
            null
        }

        val savePromptEnabled = runCatching {
            runBlocking(Dispatchers.IO) { container.localVaultRepository.isAutofillSavePromptEnabled() }
        }.getOrDefault(true)

        val responseBuilder = FillResponse.Builder()
        val bridge = container.autofillSessionBridge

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

            if (candidates.isEmpty()) {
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

        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        runCatching { callback.onSuccess(responseBuilder.build()) }
            .onFailure { callback.onSuccess(null) }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val container = (application as? ENotesMgrApp)?.container
        if (container == null) {
            callback.onSuccess()
            return
        }

        val tamperAssessment = IntegrityChecker.assessGraduated(this, hardBlockRootAndUsb = false)
        if (tamperAssessment.hardBlockFindings.isNotEmpty()) {
            callback.onFailure("Blocked for device security.")
            return
        }

        val savePromptEnabled = runCatching {
            runBlocking(Dispatchers.IO) { container.localVaultRepository.isAutofillSavePromptEnabled() }
        }.getOrDefault(true)
        if (!savePromptEnabled) {
            callback.onSuccess()
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }

        val liveParse = AutofillStructureParser.parseAssistStructure(structure, packageName)
        val parsed = liveParse.parsed
        if (!parsed.isSupported) {
            callback.onSuccess()
            return
        }

        val saveCandidate = AutofillCandidateMatcher.buildSaveCandidate(
            parsed = parsed,
            usernameValue = parsed.usernameField?.currentText,
            passwordValue = parsed.passwordField?.currentText,
        )
        if (saveCandidate == null) {
            callback.onSuccess()
            return
        }

        // Stage strictly in volatile RAM — never pass raw password in Intent extras.
        container.autofillSessionBridge.setPendingSave(saveCandidate)

        runCatching {
            val launchIntent = Intent(this, MainActivity::class.java).apply {
                action = ShareIntentParser.ACTION_AUTOFILL_SAVE_PROMPT
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP,
                )
            }
            startActivity(launchIntent)
        }
        callback.onSuccess()
    }

    companion object {
        private const val MAX_DATASETS: Int = 5
        private val pendingIntentCounter = AtomicInteger(1000)

        internal fun nextRequestCode(): Int = pendingIntentCounter.incrementAndGet()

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
                nextRequestCode(),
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

        private fun buildAuthDataset(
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
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT
            } else {
                PendingIntent.FLAG_CANCEL_CURRENT
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                nextRequestCode(),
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

        private fun buildSaveInfo(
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
