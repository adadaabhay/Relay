package dev.silentbridge.probe.core

/**
 * 64-bit safe chunking and checkpoint/resume offset math (F10, F11).
 */
object CheckpointMath {
    data class ChunkRange(val index: Long, val offset: Long, val length: Int)

    sealed class ResumeDecision {
        data class ResumeFrom(val verifiedOffset: Long) : ResumeDecision()
        data class Complete(val totalBytes: Long) : ResumeDecision()
        data class Invalid(val reason: String) : ResumeDecision()
    }

    fun chunkCount(totalBytes: Long, chunkSizeBytes: Int): Long {
        require(totalBytes >= 0L) { "totalBytes must be non-negative: $totalBytes" }
        require(chunkSizeBytes > 0) { "chunkSizeBytes must be positive: $chunkSizeBytes" }
        if (totalBytes == 0L) return 0L
        return ((totalBytes - 1L) / chunkSizeBytes.toLong()) + 1L
    }

    fun chunkRange(totalBytes: Long, chunkSizeBytes: Int, chunkIndex: Long): ChunkRange {
        val count = chunkCount(totalBytes, chunkSizeBytes)
        require(chunkIndex in 0L until count) {
            "chunkIndex $chunkIndex out of bounds for count $count"
        }
        val offset = chunkIndex * chunkSizeBytes.toLong()
        val remaining = totalBytes - offset
        val length = if (remaining < chunkSizeBytes.toLong()) remaining.toInt() else chunkSizeBytes
        return ChunkRange(chunkIndex, offset, length)
    }

    /**
     * Returns a chunk-aligned checkpoint offset strictly beyond halfway (or [totalBytes] if tiny).
     */
    fun checkpointBeyondHalfway(totalBytes: Long, chunkSizeBytes: Int): Long {
        require(totalBytes >= 0L) { "totalBytes must be non-negative: $totalBytes" }
        require(chunkSizeBytes > 0) { "chunkSizeBytes must be positive: $chunkSizeBytes" }
        if (totalBytes == 0L) return 0L
        val target = (totalBytes / 2L) + 1L
        val chunkIndex = (target + chunkSizeBytes.toLong() - 1L) / chunkSizeBytes.toLong()
        val aligned = chunkIndex * chunkSizeBytes.toLong()
        return minOf(aligned, totalBytes)
    }

    fun isBeyondHalfway(offset: Long, totalBytes: Long): Boolean {
        if (totalBytes <= 0L) return offset == 0L
        return offset > totalBytes / 2L
    }

    /**
     * Validates a persisted checkpoint offset against the actual reopened staging length.
     * Never resumes past the actual durable bytes on disk (F11).
     */
    fun validateResume(
        durableOffset: Long,
        actualFileLength: Long,
        totalBytes: Long,
    ): ResumeDecision {
        if (totalBytes < 0L) return ResumeDecision.Invalid("Negative totalBytes: $totalBytes")
        if (durableOffset < 0L) return ResumeDecision.Invalid("Negative durableOffset: $durableOffset")
        if (actualFileLength < 0L) return ResumeDecision.Invalid("Negative actualFileLength: $actualFileLength")
        if (durableOffset > totalBytes) {
            return ResumeDecision.Invalid("durableOffset $durableOffset exceeds totalBytes $totalBytes")
        }
        if (actualFileLength < durableOffset) {
            return ResumeDecision.Invalid(
                "Staging file truncated: actual=$actualFileLength < durableOffset=$durableOffset"
            )
        }
        return if (durableOffset == totalBytes) {
            ResumeDecision.Complete(totalBytes)
        } else {
            ResumeDecision.ResumeFrom(durableOffset)
        }
    }
}
