package dev.silentbridge.probe

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.LargeTest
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
        val runner = StorageProbeRunner(context)
        val report = runner.runWriteCheckpointPublish(
            storagePath = StorageProbeRunner.StoragePath.APP_PRIVATE,
            totalBytes = DeterministicGenerator.G0_FILE_SIZE_BYTES,
            cleanupPublishedAfterVerify = true,
        )
        assertEquals(report.detail, StorageProbeRunner.Outcome.PASS, report.outcome)
        assertEquals(DeterministicGenerator.G0_FILE_SIZE_BYTES, report.publishedBytes)
        assertTrue(report.hashMatched)
        assertEquals(0, report.untrackedStagingCount)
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
