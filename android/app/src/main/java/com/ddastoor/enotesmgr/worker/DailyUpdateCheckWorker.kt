package com.ddastoor.enotesmgr.worker

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.core.update.AppUpdateChecker
import com.ddastoor.enotesmgr.core.update.UpdateCheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Optional quiet once-daily WorkManager worker checking `android-latest` on GitHub Releases (#1).
 * Runs ONLY when the user opts in via Settings (`dailyUpdateCheckEnabled = true`).
 * Never downloads APKs automatically and never transmits vault data.
 */
class DailyUpdateCheckWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? ENotesMgrApp ?: return Result.success()
        val repo = app.container.localVaultRepository
        val prefs = runCatching { repo.getLocalSecurityPrefs() }.getOrNull() ?: return Result.success()
        if (!prefs.dailyUpdateCheckEnabled) {
            return Result.success()
        }

        val checkResult = withContext(Dispatchers.IO) {
            AppUpdateChecker.checkForUpdate()
        }
        val now = System.currentTimeMillis()
        when (checkResult) {
            is UpdateCheckResult.UpdateAvailable -> {
                runCatching {
                    repo.saveLocalSecurityPrefs(
                        prefs.copy(
                            lastUpdateCheckAtMs = now,
                            latestKnownReleaseTag = checkResult.release.tagName,
                            latestKnownReleaseVersion = checkResult.release.versionName,
                        ),
                    )
                }
            }
            is UpdateCheckResult.UpToDate -> {
                runCatching {
                    repo.saveLocalSecurityPrefs(
                        prefs.copy(
                            lastUpdateCheckAtMs = now,
                            latestKnownReleaseTag = null,
                            latestKnownReleaseVersion = checkResult.latestVersion,
                        ),
                    )
                }
            }
            is UpdateCheckResult.Error -> Unit
        }
        return Result.success()
    }

    companion object {
        const val UNIQUE_WORK_NAME: String = "enotesmgr_daily_update_check"

        fun syncSchedule(context: Context, enabled: Boolean) {
            runCatching {
                val wm = WorkManager.getInstance(context.applicationContext)
                if (enabled) {
                    val constraints = Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build()
                    val request = PeriodicWorkRequestBuilder<DailyUpdateCheckWorker>(
                        24L,
                        TimeUnit.HOURS,
                    )
                        .setConstraints(constraints)
                        .build()
                    wm.enqueueUniquePeriodicWork(
                        UNIQUE_WORK_NAME,
                        ExistingPeriodicWorkPolicy.UPDATE,
                        request,
                    )
                } else {
                    wm.cancelUniqueWork(UNIQUE_WORK_NAME)
                }
            }
        }
    }
}
