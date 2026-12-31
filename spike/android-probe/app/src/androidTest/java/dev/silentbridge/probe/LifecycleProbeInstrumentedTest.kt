package dev.silentbridge.probe

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.widget.Button
import androidx.core.content.ContextCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.probe.lifecycle.ExitReasonRecorder
import dev.silentbridge.probe.lifecycle.NetworkTracker
import dev.silentbridge.probe.lifecycle.ShareUriInspector
import dev.silentbridge.probe.lifecycle.TransferProbeService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LifecycleProbeInstrumentedTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun networkTrackerSnapshotsAndStopsCleanly() {
        val tracker = NetworkTracker(context)
        tracker.start()
        val snap = tracker.snapshot()
        assertNotNull(snap.primaryKind)
        assertTrue(snap.summary.isNotEmpty())
        tracker.stop()
    }

    @Test
    fun exitReasonRecorderAcceptsEmptyHistoryButReportsQueryErrors() {
        val entries = ExitReasonRecorder.readRecentExitReasons(context, maxEntries = 5)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            assertEquals("UNAVAILABLE_BELOW_API_30", entries.single().reasonLabel)
        } else {
            assertTrue(entries.size <= 5)
            entries.forEach { assertTrue(it.reasonLabel, it.reasonCode >= 0) }
        }
    }

    @Test
    fun inspectTemporaryGrant() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.containsKey("relayDocument"))
        val uri = Uri.parse(requireNotNull(args.getString("relayDocument")))
        require(uri.scheme == "content" && uri.authority == "media")
        fun awaitStatus(expected: ShareUriInspector.Status): ShareUriInspector.InspectionResult {
            repeat(36) {
                val result = ShareUriInspector.inspect(context, uri)
                if (result.status == expected) return result
                Thread.sleep(250)
            }
            error("Expected $expected, observed ${ShareUriInspector.inspect(context, uri).detail}")
        }
        val readable = awaitStatus(ShareUriInspector.Status.ACCESSIBLE_SEEKABLE)
        assertEquals(128L, readable.statSizeBytes)
        awaitStatus(ShareUriInspector.Status.EXPIRED_OR_DENIED)
    }

    @Test
    fun shareUriInspectorRejectsMissingOrUnownedUri() {
        val badUri = Uri.parse("content://dev.silentbridge.nonexistent.provider/expired/item")
        val result = ShareUriInspector.inspect(context, badUri)
        assertTrue(
            result.status == ShareUriInspector.Status.EXPIRED_OR_DENIED ||
                result.status == ShareUriInspector.Status.MISSING_TARGET ||
                result.status == ShareUriInspector.Status.ERROR,
        )
    }

    @Test
    fun observePacedService() {
        val action = InstrumentationRegistry.getArguments().getString("relayAction")
        assumeTrue(action != null)
        val button = when (action) {
            "send" -> R.id.btn_send
            "accept" -> R.id.btn_accept
            else -> error("Expected send or accept")
        }
        val prefs = context.getSharedPreferences(TransferProbeService.PREFS_NAME, Context.MODE_PRIVATE)
        val power = context.getSystemService(PowerManager::class.java)
        val tracker = NetworkTracker(context)
        tracker.start()
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                scenario.onActivity { check(it.findViewById<Button>(button).performClick()) }
                val duration = requireNotNull(InstrumentationRegistry.getArguments().getString("relaySeconds")).toInt()
                require(duration in 3..150)
                repeat(duration) { second ->
                    Thread.sleep(1000)
                    check(prefs.getBoolean(TransferProbeService.KEY_RUNNING, false))
                    val bytes = prefs.getLong(TransferProbeService.KEY_SIMULATED_BYTES, -1)
                    val net = tracker.snapshot().primaryKind
                    if (second % 5 == 0 || second == duration - 1) {
                        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
                            putString("paced", "$action ${second + 1}s $net screen=${power.isInteractive} simulated=$bytes")
                        })
                    }
                }
                scenario.onActivity { check(it.findViewById<Button>(R.id.btn_stop).performClick()) }
                Thread.sleep(1000)
                assertEquals("USER_STOP", prefs.getString(TransferProbeService.KEY_STOP_REASON, null))
                assertFalse(prefs.getBoolean(TransferProbeService.KEY_RUNNING, true))
                val lifetime = prefs.getLong(TransferProbeService.KEY_NOTIF_REMOVED_AT, 0) -
                    prefs.getLong(TransferProbeService.KEY_NOTIF_SHOWN_AT, 0)
                check(lifetime > 0)
                InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
                    putLong("notificationLifetimeMs", lifetime)
                })
            }
        } finally {
            tracker.stop()
        }
    }

    @Test
    fun explicitStopMarksUserStopAndDoesNotAutoRestart() {
        val start = TransferProbeService.sendStartIntent(context, isSend = true).apply {
            putExtra(TransferProbeService.EXTRA_TOTAL_BYTES, 16L * 1024L * 1024L)
            putExtra(TransferProbeService.EXTRA_CHUNK_BYTES, 1L * 1024L * 1024L)
            putExtra(TransferProbeService.EXTRA_PACE_DELAY_MS, 2_000L)
        }
        ContextCompat.startForegroundService(context, start)
        Thread.sleep(600L)
        context.startService(TransferProbeService.stopIntent(context))
        Thread.sleep(800L)

        val prefs = context.getSharedPreferences(TransferProbeService.PREFS_NAME, Context.MODE_PRIVATE)
        assertFalse(prefs.getBoolean(TransferProbeService.KEY_RUNNING, true))
        assertTrue(prefs.getBoolean(TransferProbeService.KEY_EXPLICIT_USER_STOP, false))
        assertEquals("USER_STOP", prefs.getString(TransferProbeService.KEY_STOP_REASON, null))
    }
}
