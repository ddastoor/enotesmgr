package com.ddastoor.enotesmgr.core.expiry

import java.time.LocalDate

/**
 * Zero-secret schedule entry persisted locally for opt-in daily expiry reminders (#3).
 * Security invariant: carries ONLY `(dueDateEpochDay, itemCount)` — STRICTLY ZERO note titles,
 * labels, IDs, or decrypted metadata!
 */
data class ExpiryScheduleEntry(
    val dueDateEpochDay: Long,
    val itemCount: Int,
)

/**
 * Pure zero-secret scheduling & notification copy policy for Expiry Radar notifications (#3).
 */
object ExpiryNotificationPolicy {
    val REMINDER_LEAD_DAYS: Set<Int> = setOf(30, 14, 7, 1, 0)
    const val NOTIFICATION_CHANNEL_ID: String = "enotesmgr_expiry_reminders"
    const val NOTIFICATION_CHANNEL_NAME: String = "Expiry Reminders"
    const val NOTIFICATION_ID: Int = 4103

    /**
     * Aggregate expiry items into a strictly zero-secret list of `(dueDateEpochDay, itemCount)`
     * covering dates on or after [todayEpochDay]. All note titles, labels, and IDs are discarded.
     */
    fun buildZeroSecretSchedule(
        items: List<VaultExpiryItem>,
        todayEpochDay: Long = LocalDate.now().toEpochDay(),
    ): List<ExpiryScheduleEntry> {
        val countsByDay = LinkedHashMap<Long, Int>()
        for (item in items) {
            val parsed = runCatching { LocalDate.parse(item.date.trim()) }.getOrNull() ?: continue
            val epochDay = parsed.toEpochDay()
            if (epochDay < todayEpochDay) continue
            countsByDay[epochDay] = (countsByDay[epochDay] ?: 0) + 1
        }
        return countsByDay.entries
            .sortedBy { it.key }
            .map { (day, count) ->
                ExpiryScheduleEntry(
                    dueDateEpochDay = day,
                    itemCount = count,
                )
            }
    }

    /**
     * Compute a strictly generic, zero-secret notification message ONLY when at least one
     * scheduled entry falls on a configured lead day (`30, 14, 7, 1, 0` days away).
     * Returns `null` on all other days so the user is never spammed.
     */
    fun computeNotificationMessage(
        schedule: List<ExpiryScheduleEntry>,
        todayEpochDay: Long = LocalDate.now().toEpochDay(),
    ): String? {
        var matchingLeadItems = 0
        for (entry in schedule) {
            if (entry.itemCount <= 0) continue
            val daysUntil = entry.dueDateEpochDay - todayEpochDay
            if (daysUntil in 0L..30L && daysUntil.toInt() in REMINDER_LEAD_DAYS) {
                matchingLeadItems += entry.itemCount
            }
        }
        if (matchingLeadItems <= 0) return null
        return if (matchingLeadItems == 1) {
            "eNotesMgr: 1 item expiring soon — open to review"
        } else {
            "eNotesMgr: $matchingLeadItems items expiring soon — open to review"
        }
    }
}
