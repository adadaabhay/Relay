package dev.silentbridge.probe.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StagingStateMachineTest {
    @Test
    fun happyPathWriteCheckpointReopenPublish() {
        var s = StageSnapshot()
        s = StagingStateMachine.transition(s, StageEvent.Start("t1", "t1.part"))
        assertEquals(StageState.PREFLIGHT, s.state)

        s = StagingStateMachine.transition(s, StageEvent.PreflightPassed)
        assertEquals(StageState.STAGING, s.state)

        s = StagingStateMachine.transition(s, StageEvent.CheckpointSaved(600L))
        assertEquals(StageState.CHECKPOINTED, s.state)
        assertEquals(600L, s.durableOffsetBytes)

        s = StagingStateMachine.transition(s, StageEvent.PauseForReopen)
        s = StagingStateMachine.transition(s, StageEvent.ReopenVerified(600L))
        assertEquals(StageState.STAGING, s.state)

        s = StagingStateMachine.transition(s, StageEvent.AllBytesWritten)
        assertEquals(StageState.HASHING, s.state)

        s = StagingStateMachine.transition(s, StageEvent.HashVerified("abcd"))
        s = StagingStateMachine.transition(s, StageEvent.PrepareCommit)
        assertEquals(StageState.PREPARED, s.state)

        s = StagingStateMachine.transition(s, StageEvent.PublishSucceeded("final.bin"))
        assertEquals(StageState.PUBLISHED, s.state)
        assertNull(s.activeStagingPath)
        assertTrue(s.trackedStagingPaths.isEmpty())
    }

    @Test
    fun cancelBeforePreparedIsIdempotentAndCleansTracking() {
        var s = StagingStateMachine.transition(StageSnapshot(), StageEvent.Start("t2", "t2.part"))
        s = StagingStateMachine.transition(s, StageEvent.PreflightPassed)
        s = StagingStateMachine.transition(s, StageEvent.CheckpointSaved(128L))
        s = StagingStateMachine.transition(s, StageEvent.RequestCancel)
        assertEquals(StageState.CANCELING, s.state)

        // Repeated cancel stays CANCELING.
        s = StagingStateMachine.transition(s, StageEvent.RequestCancel)
        assertEquals(StageState.CANCELING, s.state)

        s = StagingStateMachine.transition(s, StageEvent.CancelCleanedUp)
        assertEquals(StageState.CANCELED, s.state)
        assertTrue(s.trackedStagingPaths.isEmpty())

        // Repeated cancel after CANCELED never resurrects.
        s = StagingStateMachine.transition(s, StageEvent.RequestCancel)
        assertEquals(StageState.CANCELED, s.state)
    }

    @Test
    fun cancelAtPreparedMovesToReviewInsteadOfDeleting() {
        var s = StagingStateMachine.transition(StageSnapshot(), StageEvent.Start("t3", "t3.part"))
        s = StagingStateMachine.transition(s, StageEvent.PreflightPassed)
        s = StagingStateMachine.transition(s, StageEvent.AllBytesWritten)
        s = StagingStateMachine.transition(s, StageEvent.HashVerified("deadbeef"))
        s = StagingStateMachine.transition(s, StageEvent.PrepareCommit)
        assertEquals(StageState.PREPARED, s.state)

        s = StagingStateMachine.transition(s, StageEvent.RequestCancel)
        assertEquals(StageState.REVIEW, s.state)
    }

    @Test
    fun preflightFailureBlocksAndLeavesNoTrackedStaging() {
        var s = StagingStateMachine.transition(StageSnapshot(), StageEvent.Start("t4", "t4.part"))
        s = StagingStateMachine.transition(s, StageEvent.PreflightFailed("denied"))
        assertEquals(StageState.BLOCKED, s.state)
        assertTrue(s.trackedStagingPaths.isEmpty())
    }

    @Test
    fun checkpointRegressionFailsInBothStagingAndCheckpointedStates() {
        var s = StagingStateMachine.transition(StageSnapshot(), StageEvent.Start("t5", "t5.part"))
        s = StagingStateMachine.transition(s, StageEvent.PreflightPassed)
        s = StagingStateMachine.transition(s, StageEvent.CheckpointSaved(1024L))
        assertEquals(StageState.CHECKPOINTED, s.state)

        val regressedInCheckpointed = StagingStateMachine.transition(s, StageEvent.CheckpointSaved(512L))
        assertEquals(StageState.FAILED, regressedInCheckpointed.state)

        val resumed = StagingStateMachine.transition(s, StageEvent.ReopenVerified(1024L))
        assertEquals(StageState.STAGING, resumed.state)
        val regressedInStaging = StagingStateMachine.transition(resumed, StageEvent.CheckpointSaved(512L))
        assertEquals(StageState.FAILED, regressedInStaging.state)
    }

    @Test
    fun detectsUntrackedStagingFiles() {
        val untracked = StagingStateMachine.findUntrackedStaging(
            trackedPaths = setOf("active.part"),
            actualEntries = listOf("active.part", "orphan2.part", "orphan1.part"),
        )
        assertEquals(listOf("orphan1.part", "orphan2.part"), untracked)
    }
}
