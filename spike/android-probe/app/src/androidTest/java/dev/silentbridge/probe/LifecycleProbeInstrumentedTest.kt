package dev.silentbridge.probe

import android.content.Context
import android.net.Uri
import androidx.core.content.ContextCompat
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
    fun exitReasonRecorderDoesNotCrashOnAnyApiLevel() {
        val entries = ExitReasonRecorder.readRecentExitReasons(context)
        assertTrue(entries.isNotEmpty())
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
