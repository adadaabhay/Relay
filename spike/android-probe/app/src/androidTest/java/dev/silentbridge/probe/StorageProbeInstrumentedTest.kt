package dev.silentbridge.probe

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.LargeTest
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.probe.core.DeterministicGenerator
import dev.silentbridge.probe.core.StageState
import dev.silentbridge.probe.storage.StorageProbeRunner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class StorageProbeInstrumentedTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun appPrivateSmokeWriteCheckpointPublishAndVerify() {
        val runner = StorageProbeRunner(context)
        val report = runner.runWriteCheckpointPublish(
            storagePath = StorageProbeRunner.StoragePath.APP_PRIVATE,
            totalBytes = 16L * 1024L * 1024L,
            cleanupPublishedAfterVerify = true,
        )
        assertEquals(report.detail, StorageProbeRunner.Outcome.PASS, report.outcome)
        assertTrue(report.hashMatched)
        assertEquals(0, report.untrackedStagingCount)
        assertTrue(report.checkpointOffsetBytes > report.requestedBytes / 2L)
    }

    @LargeTest
    @Test
    fun appPrivateFull1GiBG0Probe() {
        verifyFullFile(StorageProbeRunner.StoragePath.APP_PRIVATE)
    }

    @LargeTest
    @SdkSuppress(minSdkVersion = 29)
    @Test
    fun mediaStorePendingFull1GiBG0Probe() {
        verifyFullFile(StorageProbeRunner.StoragePath.MEDIA_STORE_PENDING)
    }

    private fun verifyFullFile(path: StorageProbeRunner.StoragePath) {
        val runner = StorageProbeRunner(context)
        val report = runner.runWriteCheckpointPublish(
            storagePath = path,
            totalBytes = DeterministicGenerator.G0_FILE_SIZE_BYTES,
            cleanupPublishedAfterVerify = true,
        )
        assertEquals(report.detail, StorageProbeRunner.Outcome.PASS, report.outcome)
        assertEquals(DeterministicGenerator.G0_FILE_SIZE_BYTES, report.publishedBytes)
        assertTrue(report.checkpointOffsetBytes > report.requestedBytes / 2L)
        assertEquals(report.checkpointOffsetBytes, report.reopenedBytesVerified)
        assertTrue(report.hashMatched)
        assertEquals(0, report.untrackedStagingCount)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("storage", path.name)
            putLong("checkpointBytes", report.checkpointOffsetBytes)
            putLong("writeNanos", report.writeNanos)
            putLong("flushNanos", report.flushNanos)
            putLong("hashNanos", report.hashNanos)
            putLong("publishNanos", report.publishNanos)
            putString("sha256", report.observedSha256Hex)
        })
    }

    @Test
    fun cancelLeavesZeroFinalAndZeroUntrackedStaging() {
        val runner = StorageProbeRunner(context)
        val report = runner.runCancelTest()
        assertEquals(report.detail, StorageProbeRunner.Outcome.PASS, report.outcome)
        assertEquals(StageState.CANCELED, report.finalState)
        assertEquals(0, report.untrackedStagingCount)
    }

    @Test
    fun deniedDestinationBlocksCleanly() {
        val runner = StorageProbeRunner(context)
        val report = runner.runDeniedDestinationTest()
        assertEquals(report.detail, StorageProbeRunner.Outcome.PASS, report.outcome)
        assertEquals(StageState.BLOCKED, report.finalState)
        assertEquals(0, report.untrackedStagingCount)
    }
}
