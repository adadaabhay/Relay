package dev.silentbridge.share

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import dev.silentbridge.R

/**
 * Pure slot tracker guaranteeing AT MOST ONE active transfer notification (G3 3.3, F06, F14).
 * Zero idle notifications after completion, cancel, or user Stop.
 */
class NotificationSlotTracker {
    var activeNotificationId: Int? = null
        private set
    var totalDistinctIdsEverUsed: Int = 0
        private set
    var lastTitle: String? = null
        private set

    fun activeCount(): Int = if (activeNotificationId == null) 0 else 1

    fun postOrUpdate(title: String): Int {
        if (activeNotificationId == null) {
            activeNotificationId = SINGLE_NOTIFICATION_ID
            totalDistinctIdsEverUsed = maxOf(totalDistinctIdsEverUsed, 1)
        }
        lastTitle = title
        return SINGLE_NOTIFICATION_ID
    }

    fun clear() {
        activeNotificationId = null
        lastTitle = null
    }

    companion object {
        const val SINGLE_NOTIFICATION_ID: Int = 1001
        const val CHANNEL_ID: String = "silentbridge.transfer"
    }
}

/**
 * API 24-35 compatible single-slot transfer notification controller.
 * Only active during an explicit user-initiated transfer; immediately canceled on stop/finish.
 */
class TransferNotificationController(
    private val context: Context,
) {
    private val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private val tracker = NotificationSlotTracker()

    fun activeCount(): Int = tracker.activeCount()

    fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val existing = manager.getNotificationChannel(NotificationSlotTracker.CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    NotificationSlotTracker.CHANNEL_ID,
                    context.getString(R.string.g3_notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                )
                channel.setShowBadge(false)
                manager.createNotificationChannel(channel)
            }
        }
    }

    fun showOrUpdate(title: String, detail: String, progressPercent: Int? = null): Notification {
        ensureChannel()
        val id = tracker.postOrUpdate(title)
        val builder = NotificationCompat.Builder(context, NotificationSlotTracker.CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle(title)
            .setContentText(detail)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)

        if (progressPercent != null) {
            builder.setProgress(100, progressPercent.coerceIn(0, 100), false)
        }
        val notification = builder.build()
        try {
            manager.notify(id, notification)
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS denied on API 33+; fail honestly without crashing.
        }
        return notification
    }

    fun clear() {
        tracker.clear()
        manager.cancel(NotificationSlotTracker.SINGLE_NOTIFICATION_ID)
    }
}
