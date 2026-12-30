package dev.silentbridge.probe.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CheckpointMathTest {
    private val twoMiB = 2 * 1024 * 1024

    @Test
    fun zeroByteFileHasNoPhantomChunk() {
        assertEquals(0L, CheckpointMath.chunkCount(0L, twoMiB))
        assertEquals(0L, CheckpointMath.checkpointBeyondHalfway(0L, twoMiB))
        assertEquals(
            CheckpointMath.ResumeDecision.Complete(0L),
            CheckpointMath.validateResume(0L, 0L, 0L),
        )
    }

    @Test
    fun boundarySizesMatchF10Arithmetic() {
        assertEquals(1L, CheckpointMath.chunkCount(1L, twoMiB))
        assertEquals(1L, CheckpointMath.chunkCount(twoMiB.toLong() - 1L, twoMiB))
        assertEquals(1L, CheckpointMath.chunkCount(twoMiB.toLong(), twoMiB))
        assertEquals(2L, CheckpointMath.chunkCount(twoMiB.toLong() + 1L, twoMiB))

        // Exact constraint-review.md arithmetic for 7,000,000,000 bytes (F10).
        val sevenGb = 7_000_000_000L
        assertEquals(3338L, CheckpointMath.chunkCount(sevenGb, twoMiB))
        val last = CheckpointMath.chunkRange(sevenGb, twoMiB, 3337L)
        assertEquals(6_998_196_224L, last.offset)
        assertEquals(1_803_776, last.length)
    }

    @Test
    fun checkpointIsStrictlyBeyondHalfwayFor1GiB() {
        val total = DeterministicGenerator.G0_FILE_SIZE_BYTES
        val checkpoint = CheckpointMath.checkpointBeyondHalfway(total, twoMiB)
        assertTrue(CheckpointMath.isBeyondHalfway(checkpoint, total))
        assertFalse(CheckpointMath.isBeyondHalfway(total / 2L, total))
        assertEquals(514L * 1024L * 1024L, checkpoint)
    }

    @Test
    fun validateResumeRejectsTruncatedAndOutOfRangeOffsets() {
        assertTrue(
            CheckpointMath.validateResume(512L, 256L, 1024L) is CheckpointMath.ResumeDecision.Invalid
        )
        assertTrue(
            CheckpointMath.validateResume(2048L, 2048L, 1024L) is CheckpointMath.ResumeDecision.Invalid
        )
        assertTrue(
            CheckpointMath.validateResume(-1L, 0L, 1024L) is CheckpointMath.ResumeDecision.Invalid
        )
        assertEquals(
            CheckpointMath.ResumeDecision.ResumeFrom(512L),
            CheckpointMath.validateResume(512L, 600L, 1024L),
        )
        assertEquals(
            CheckpointMath.ResumeDecision.Complete(1024L),
            CheckpointMath.validateResume(1024L, 1024L, 1024L),
        )
    }
}
