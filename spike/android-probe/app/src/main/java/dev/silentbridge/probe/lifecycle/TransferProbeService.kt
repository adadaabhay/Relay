package dev.silentbridge.probe.lifecycle

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.silentbridge.probe.MainActivity
import dev.silentbridge.probe.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * G0 0.3 Lifecycle Probe foreground service.
 * - Uses START_NOT_STICKY so explicit user Stop or process kill NEVER auto-restarts.
 * - Paces a deterministic fixture so 60s Wi-Fi drop, screen off, Stop, or kill occur mid-transfer.
 * - Tracks notification lifetime, selected network, last confirmed byte, and stop reason.
 * - Handles API 35+ onTimeout(startId, fgsType) cleanly (F06).
 */
class TransferProbeService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var workerJob: Job? = null
    private lateinit var networkTracker: NetworkTracker
    private lateinit var eventLog: ProbeEventLog
    private var notificationShownAtMillis: Long = 0L
    private val stoppedExplicitly = AtomicBoolean(false)

    override fun onCreate() {
        super.onCreate()
        eventLog = ProbeEventLog(this)
        networkTracker = NetworkTracker(this) { snap ->
            eventLog.record("NET", snap.summary)
            persistState(networkSummary = snap.summary)
        }
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == null) {
            eventLog.record("FGS", "onStartCommand(null) ignored; START_NOT_STICKY prevents auto-restart")
            stopSelf(startId)
            return START_NOT_STICKY
        }

        if (action == ACTION_STOP) {
            handleExplicitStop("USER_STOP")
            return START_NOT_STICKY
        }

        if (action != ACTION_START_SEND && action != ACTION_START_ACCEPT) {
            eventLog.record("FGS", "Unknown action ignored: $action")
            stopSelf(startId)
            return START_NOT_STICKY
        }

        stoppedExplicitly.set(false)
        val totalBytes = intent.getLongExtra(EXTRA_TOTAL_BYTES, DEFAULT_PACED_TOTAL_BYTES)
        val chunkBytes = intent.getLongExtra(EXTRA_CHUNK_BYTES, DEFAULT_PACED_CHUNK_BYTES)
        val paceDelayMs = intent.getLongExtra(EXTRA_PACE_DELAY_MS, DEFAULT_PACE_DELAY_MS)
        val direction = if (action == ACTION_START_SEND) "SEND" else "ACCEPT"

        val notifPermissionGranted = hasPostNotificationPermission()
        val notification = buildNotification("$direction active — 0 / ${totalBytes / (1024 * 1024)} MiB")
        startForegroundCompat(notification)
        notificationShownAtMillis = System.currentTimeMillis()
        networkTracker.start()

        eventLog.record(
            "FGS",
            "Started $direction (notifPerm=$notifPermissionGranted, net=${networkTracker.snapshot().summary})",
        )
        persistState(
            running = true,
            lastStopReason = "NONE",
            explicitUserStop = false,
            lastConfirmedByte = 0L,
            notificationShownAt = notificationShownAtMillis,
            notificationRemovedAt = 0L,
            networkSummary = networkTracker.snapshot().summary,
        )

        workerJob?.cancel()
        workerJob = serviceScope.launch {
            var confirmed = 0L
            while (isActive && !stoppedExplicitly.get() && confirmed < totalBytes) {
                delay(paceDelayMs)
                if (!isActive || stoppedExplicitly.get()) break
                confirmed = minOf(totalBytes, confirmed + chunkBytes)
                persistState(lastConfirmedByte = confirmed)
                eventLog.record(
                    "PACE",
                    "$direction confirmed=$confirmed/$totalBytes net=${networkTracker.snapshot().primaryKind}",
                )
                updateNotification("$direction — ${confirmed / (1024 * 1024)} / ${totalBytes / (1024 * 1024)} MiB")
            }

            if (confirmed >= totalBytes && !stoppedExplicitly.get()) {
                eventLog.record("FGS", "$direction completed cleanly at $confirmed bytes")
                finishAndStop("COMPLETED")
            }
        }

        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // API 35+ foreground service timeout callback (F06).
        eventLog.record("FGS", "onTimeout(startId=$startId, fgsType=$fgsType)")
        finishAndStop("SYSTEM_TIMEOUT_API35")
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        workerJob?.cancel()
        networkTracker.stop()
        if (notificationShownAtMillis > 0L) {
            val removedAt = System.currentTimeMillis()
            val lifetimeMs = removedAt - notificationShownAtMillis
            eventLog.record("NOTIF", "Removed; lifetimeMs=$lifetimeMs")
            persistState(running = false, notificationRemovedAt = removedAt)
            notificationShownAtMillis = 0L
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun handleExplicitStop(reason: String) {
        stoppedExplicitly.set(true)
        workerJob?.cancel()
        eventLog.record("FGS", "Explicit Stop requested ($reason); auto-restart disabled")
        persistState(running = false, lastStopReason = reason, explicitUserStop = true)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun finishAndStop(reason: String) {
        workerJob?.cancel()
        persistState(running = false, lastStopReason = reason)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun hasPostNotificationPermission(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun updateNotification(text: String) {
        if (!hasPostNotificationPermission()) return
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, TransferProbeService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, getString(R.string.action_stop), stopPending)
            .build()
    }

    private fun persistState(
        running: Boolean? = null,
        lastStopReason: String? = null,
        explicitUserStop: Boolean? = null,
        lastConfirmedByte: Long? = null,
        notificationShownAt: Long? = null,
        notificationRemovedAt: Long? = null,
        networkSummary: String? = null,
    ) {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
        running?.let { prefs.putBoolean(KEY_RUNNING, it) }
        lastStopReason?.let { prefs.putString(KEY_STOP_REASON, it) }
        explicitUserStop?.let { prefs.putBoolean(KEY_EXPLICIT_USER_STOP, it) }
        lastConfirmedByte?.let { prefs.putLong(KEY_LAST_CONFIRMED_BYTE, it) }
        notificationShownAt?.let { prefs.putLong(KEY_NOTIF_SHOWN_AT, it) }
        notificationRemovedAt?.let { prefs.putLong(KEY_NOTIF_REMOVED_AT, it) }
        networkSummary?.let { prefs.putString(KEY_NETWORK_SUMMARY, it) }
        prefs.apply()
    }

    companion object {
        const val CHANNEL_ID = "probe_transfer_channel"
        const val NOTIFICATION_ID = 4001
        const val ACTION_START_SEND = "dev.silentbridge.probe.action.START_SEND"
        const val ACTION_START_ACCEPT = "dev.silentbridge.probe.action.START_ACCEPT"
        const val ACTION_STOP = "dev.silentbridge.probe.action.STOP"

        const val EXTRA_TOTAL_BYTES = "extra_total_bytes"
        const val EXTRA_CHUNK_BYTES = "extra_chunk_bytes"
        const val EXTRA_PACE_DELAY_MS = "extra_pace_delay_ms"

        const val DEFAULT_PACED_TOTAL_BYTES = 128L * 1024L * 1024L // 128 MiB
        const val DEFAULT_PACED_CHUNK_BYTES = 1L * 1024L * 1024L // 1 MiB
        const val DEFAULT_PACE_DELAY_MS = 1_500L // ~192s total so 60s drop/screen-off happens mid-run

        const val PREFS_NAME = "probe_lifecycle_prefs"
        const val KEY_RUNNING = "running"
        const val KEY_STOP_REASON = "stop_reason"
        const val KEY_EXPLICIT_USER_STOP = "explicit_user_stop"
        const val KEY_LAST_CONFIRMED_BYTE = "last_confirmed_byte"
        const val KEY_NOTIF_SHOWN_AT = "notif_shown_at"
        const val KEY_NOTIF_REMOVED_AT = "notif_removed_at"
        const val KEY_NETWORK_SUMMARY = "network_summary"

        fun sendStartIntent(context: Context, isSend: Boolean): Intent =
            Intent(context, TransferProbeService::class.java).apply {
                action = if (isSend) ACTION_START_SEND else ACTION_START_ACCEPT
            }

        fun stopIntent(context: Context): Intent =
            Intent(context, TransferProbeService::class.java).apply {
                action = ACTION_STOP
            }
    }
}
