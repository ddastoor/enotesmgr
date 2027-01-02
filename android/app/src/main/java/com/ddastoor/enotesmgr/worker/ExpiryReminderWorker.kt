package com.ddastoor.enotesmgr.worker

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.R
import com.ddastoor.enotesmgr.core.expiry.ExpiryNotificationPolicy
import com.ddastoor.enotesmgr.core.expiry.ExpiryScheduleEntry
import com.ddastoor.enotesmgr.data.local.LocalVaultDatabase
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import java.time.LocalDate
import java.util.concurrent.TimeUnit

/**
 * Daily zero-secret WorkManager worker for opt-in Expiry Radar notifications (#3).
 *
 * Security invariants:
 * - Reads ONLY `expiry_notification_schedule(dueDateEpochDay, itemCount)` from Room.
 * - Performs ZERO decryption and works safely while the vault is locked.
 * - Posts strictly generic text (`VISIBILITY_PRIVATE`, zero note titles/labels/IDs).
 */
class ExpiryReminderWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val db = LocalVaultDatabase.getInstance(applicationContext)
        val enabledPref = db.localPrefsDao()
            .getById(LocalVaultRepository.PREF_EXPIRY_NOTIFICATIONS)
            ?.prefValue
            ?.trim()
            ?.equals("true", ignoreCase = true) == true
        if (!enabledPref) {
            return Result.success()
        }

        val rows = db.expiryScheduleDao().getAll()
        if (rows.isEmpty()) {
            return Result.success()
        }

        val schedule = rows.map {
            ExpiryScheduleEntry(
                dueDateEpochDay = it.dueDateEpochDay,
                itemCount = it.itemCount,
            )
        }
        val message = ExpiryNotificationPolicy.computeNotificationMessage(
            schedule = schedule,
            todayEpochDay = LocalDate.now().toEpochDay(),
        ) ?: return Result.success()

        postZeroSecretNotification(applicationContext, message)
        return Result.success()
    }

    companion object {
        const val UNIQUE_WORK_NAME: String = "enotesmgr_expiry_reminder_daily"
        private const val REQUEST_CODE_OPEN_APP: Int = 4103

        fun syncSchedule(context: Context, enabled: Boolean) {
            runCatching {
                val wm = WorkManager.getInstance(context.applicationContext)
                if (enabled) {
                    val request = PeriodicWorkRequestBuilder<ExpiryReminderWorker>(
                        24L,
                        TimeUnit.HOURS,
                    ).build()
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

        fun postZeroSecretNotification(context: Context, message: String): Boolean {
            if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                return false
            }

            ensureChannel(context)

            val launchIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                REQUEST_CODE_OPEN_APP,
                launchIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )

            val notification = NotificationCompat.Builder(
                context,
                ExpiryNotificationPolicy.NOTIFICATION_CHANNEL_ID,
            )
                .setSmallIcon(R.drawable.ic_tile_lock)
                .setContentTitle("eNotesMgr")
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent)
                .build()

            return runCatching {
                NotificationManagerCompat.from(context).notify(
                    ExpiryNotificationPolicy.NOTIFICATION_ID,
                    notification,
                )
                true
            }.getOrDefault(false)
        }

        private fun ensureChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                ?: return
            val channel = NotificationChannel(
                ExpiryNotificationPolicy.NOTIFICATION_CHANNEL_ID,
                ExpiryNotificationPolicy.NOTIFICATION_CHANNEL_NAME,
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = "Generic zero-secret reminders when items in eNotesMgr are expiring soon."
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(channel)
        }
    }
}
