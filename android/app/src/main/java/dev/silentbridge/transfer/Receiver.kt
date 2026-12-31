package dev.silentbridge.transfer

import dev.silentbridge.protocol.AckStatus
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ChunkAck
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.Finish
import dev.silentbridge.protocol.Offer
import dev.silentbridge.protocol.Receipt
import dev.silentbridge.protocol.ReviewReason
import dev.silentbridge.protocol.SourceMode
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * Receiver pipeline enforcing bounded windowing, chunk verification, explicit fd.sync(),
 * durable-offset separation, and pre-publication full-file independent SHA-256 (G2 2.3, F10–F12).
 */
class Receiver(
    private val peerId: String,
    private val offer: Offer,
    private val handle: StagingHandle,
    private val journal: Journal,
    private val agreedWindowChunks: Int = BridgeConstants.MAX_WINDOW_CHUNKS,
    private val agreedWindowBytes: ULong = BridgeConstants.MAX_WINDOW_BYTES.toULong(),
    initialDurableOffset: ULong = 0uL,
) {
    /** Bytes received & written to OS staging file (may exceed durableOffset while buffered). */
    var bytesWritten: ULong = initialDurableOffset
        private set

    /** Verified + fd.sync() flushed + journal-committed offset safe to resume after crash. */
    var durableOffset: ULong = initialDurableOffset
        private set

    private var bufferedChunksSinceFlush: Int = 0
    private var bufferedBytesSinceFlush: ULong = 0uL
    private var nextExpectedChunkIndex: ULong = requireNotNull(ChunkMath.resumeChunkIndex(offer, initialDurableOffset)) {
        "initialDurableOffset must be a chunk boundary or EOF: $initialDurableOffset"
    }
    private var streamDiscardedForRetry: Boolean = false

    private val raf: RandomAccessFile

    init {
        require(agreedWindowChunks in 1..BridgeConstants.MAX_WINDOW_CHUNKS) {
            "agreedWindowChunks out of bounds: $agreedWindowChunks"
        }
        require(agreedWindowBytes in offer.chunkBytes.toULong()..BridgeConstants.MAX_WINDOW_BYTES.toULong()) {
            "agreedWindowBytes out of bounds: $agreedWindowBytes"
        }
        require(handle.stagingFile.isFile) { "Missing staging file" }
        raf = RandomAccessFile(handle.stagingFile, "rw")
        try {
            val length = raf.length().toULong()
            require(length >= initialDurableOffset) { "Staging file is shorter than the durable offset" }
            if (length > initialDurableOffset) {
                raf.setLength(initialDurableOffset.toLong())
                raf.fd.sync()
            }
        } catch (failure: Exception) {
            raf.close()
            throw failure
        }
    }

    /**
     * G2 2.3 contract:
     * acceptChunk(id, offset, bytes, digest) -> ChunkAck (Progress | RetryFrom(offset) | Blocked)
     */
    fun acceptChunk(
        transferId: String,
        chunkIndex: ULong,
        offsetBytes: ULong,
        data: ByteArray,
        chunkSha256: ByteArray,
    ): ChunkAck {
        if (transferId != offer.transferId) {
            return blockedAck(ErrorCode.ERROR_INVALID_OFFSET, "transfer_id mismatch")
        }

        val boundsErr = ChunkMath.validateChunkBounds(
            totalBytes = offer.totalBytes,
            chunkBytes = offer.chunkBytes,
            totalChunks = offer.totalChunks,
            chunkIndex = chunkIndex,
            offsetBytes = offsetBytes,
            length = data.size.toULong(),
        )
        if (boundsErr != null) {
            return blockedAck(boundsErr, "chunk bounds validation failed: $boundsErr")
        }

        // The retry was already requested. Report the unchanged checkpoint for stale
        // chunks so one damaged window consumes only one retry.
        if (streamDiscardedForRetry && offsetBytes > durableOffset) {
            return progressAck()
        }
        if (offsetBytes == durableOffset) {
            streamDiscardedForRetry = false
        }

        // Enforce strict sequential ordering inside the uncommitted window.
        if (chunkIndex != nextExpectedChunkIndex || offsetBytes != bytesWritten) {
            return retryFromDurable("out-of-order chunk $chunkIndex at $offsetBytes (expected $nextExpectedChunkIndex at $bytesWritten)")
        }

        // Enforce window cap (8 chunks / 16 MiB) before buffering more uncommitted data.
        if (bufferedChunksSinceFlush >= agreedWindowChunks ||
            bufferedBytesSinceFlush + data.size.toULong() > agreedWindowBytes
        ) {
            return blockedAck(ErrorCode.ERROR_QUOTA_EXCEEDED, "in-flight uncommitted window exceeded")
        }

        // Verify chunk SHA-256 BEFORE advancing bytesWritten or durableOffset.
        val actualDigest = MessageDigest.getInstance("SHA-256").digest(data)
        if (chunkSha256.size != BridgeConstants.DIGEST_BYTES ||
            !MessageDigest.isEqual(actualDigest, chunkSha256)
        ) {
            return if (offer.sourceMode == SourceMode.SOURCE_RESUMABLE) {
                streamDiscardedForRetry = true
                bytesWritten = durableOffset
                nextExpectedChunkIndex = requireNotNull(ChunkMath.resumeChunkIndex(offer, durableOffset))
                bufferedChunksSinceFlush = 0
                bufferedBytesSinceFlush = 0uL
                raf.setLength(durableOffset.toLong())
                retryFromDurable("chunk $chunkIndex SHA-256 mismatch; retry from durable offset $durableOffset")
            } else {
                blockedAck(ErrorCode.ERROR_DIGEST_MISMATCH, "restart-only source chunk $chunkIndex SHA-256 mismatch")
            }
        }

        // Write verified chunk bytes to OS buffer (durableOffset does NOT advance until fd.sync() + DB commit!).
        raf.seek(offsetBytes.toLong())
        raf.write(data)
        bytesWritten = offsetBytes + data.size.toULong()
        nextExpectedChunkIndex = chunkIndex + 1uL
        bufferedChunksSinceFlush += 1
        bufferedBytesSinceFlush += data.size.toULong()

        val nextLength = minOf(offer.chunkBytes.toULong(), offer.totalBytes - bytesWritten)
        if (bufferedChunksSinceFlush == agreedWindowChunks || bufferedBytesSinceFlush + nextLength > agreedWindowBytes) {
            return flushAndCheckpoint(System.currentTimeMillis())
        }
        return progressAck()
    }

    /**
     * Exact durability barrier (plan.md#4.2 step 4):
     *   1. Flush staged bytes via fd.sync()
     *   2. Commit updated durableOffset in Journal
     * Never advances durableOffset if fd.sync() fails.
     */
    fun flushAndCheckpoint(nowUtcMs: Long): ChunkAck {
        raf.fd.sync()
        journal.advanceDurableOffset(peerId, offer.transferId, bytesWritten, nowUtcMs)
        durableOffset = bytesWritten
        bufferedChunksSinceFlush = 0
        bufferedBytesSinceFlush = 0uL
        return progressAck()
    }

    private fun progressAck(): ChunkAck = ChunkAck(
        transferId = offer.transferId,
        status = AckStatus.ACK_PROGRESS,
        bytesWritten = bytesWritten,
        durableOffset = durableOffset,
    )

    /**
     * Pre-publication independent SHA-256 check, PREPARED barrier, consent re-check,
     * atomic publish, and COMMITTED receipt persistence (plan.md#4.2 steps 5–8).
     */
    fun acceptFinish(
        finish: Finish,
        consentActive: Boolean,
        nowUtcMs: Long,
        mediaStoreAdapter: MediaStorePendingAdapter? = null,
    ): FinishOutcome {
        if (finish.transferId != offer.transferId) {
            return FinishOutcome.Rejected(ErrorCode.ERROR_SIZE_CONFLICT, "finish transfer_id mismatch")
        }
        if (bytesWritten != offer.totalBytes || nextExpectedChunkIndex != offer.totalChunks) {
            return FinishOutcome.Rejected(
                ErrorCode.ERROR_SIZE_CONFLICT,
                "staged $bytesWritten bytes in $nextExpectedChunkIndex chunks, expected ${offer.totalBytes} in ${offer.totalChunks}",
            )
        }

        // Flush staged bytes before full-file independent hash verification.
        flushAndCheckpoint(nowUtcMs)

        // Independent hash over actual staged object on disk (never trust claimed digest alone).
        val stagedSha256 = computeFileSha256(handle.stagingFile)
        val finishErr = ChunkMath.validateFinish(
            offerTotalBytes = offer.totalBytes,
            offerTotalChunks = offer.totalChunks,
            offerExpectedFileSha256 = offer.expectedFileSha256.takeIf { it.isNotEmpty() },
            finishTotalBytes = finish.totalBytes,
            finishTotalChunks = finish.totalChunks,
            finishFinalSha256 = finish.finalFileSha256,
            stagedFileSha256 = stagedSha256,
        )
        if (finishErr != null) {
            return FinishOutcome.Rejected(finishErr, "finish verification failed: $finishErr")
        }

        // Step 6: Commit PREPARED barrier BEFORE issuing rename / IS_PENDING=0!
        journal.markPrepared(
            peerId = peerId,
            transferId = offer.transferId,
            stagingIdentity = handle.objectIdentity,
            finalPath = handle.finalFile.absolutePath,
            expectedBytes = offer.totalBytes,
            expectedFileSha256 = stagedSha256,
            nowUtcMs = nowUtcMs,
        )

        // Release the staging handle before atomic rename (required on Windows and avoids stale FDs).
        try {
            raf.close()
        } catch (_: java.io.IOException) {
            // Best-effort close prior to atomic publication.
        }

        // Step 7: Re-check consent & perform atomic no-replace publication.
        return when (val pub = Inbox.publishAtomically(handle, consentActive, mediaStoreAdapter)) {
            is PublishResult.Published -> {
                // Step 8: Commit COMMITTED row + enforce 500-receipt retention.
                val receipt = journal.markCommitted(
                    peerId = peerId,
                    transferId = offer.transferId,
                    finalFileSha256 = stagedSha256,
                    totalBytes = offer.totalBytes,
                    finalObjectIdentity = pub.objectIdentity,
                    nowUtcMs = nowUtcMs,
                )
                FinishOutcome.Committed(receipt)
            }
            is PublishResult.Blocked -> {
                journal.markReview(peerId, offer.transferId, pub.reviewReason, pub.detail, nowUtcMs)
                FinishOutcome.NeedsReview(pub.reviewReason, pub.detail)
            }
        }
    }

    fun close() {
        raf.close()
    }

    private fun retryFromDurable(detail: String): ChunkAck = ChunkAck(
        transferId = offer.transferId,
        status = AckStatus.ACK_RETRY_FROM,
        bytesWritten = bytesWritten,
        durableOffset = durableOffset,
        retryFromOffset = durableOffset,
        detail = detail,
    )

    private fun blockedAck(code: ErrorCode, detail: String): ChunkAck = ChunkAck(
        transferId = offer.transferId,
        status = AckStatus.ACK_BLOCKED,
        bytesWritten = bytesWritten,
        durableOffset = durableOffset,
        errorCode = code,
        detail = detail,
    )

    companion object {
        fun computeFileSha256(file: File): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            FileInputStream(file).use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n > 0) md.update(buf, 0, n)
                }
            }
            return md.digest()
        }
    }
}

sealed interface FinishOutcome {
    data class Committed(val receipt: Receipt) : FinishOutcome
    data class Rejected(val errorCode: ErrorCode, val detail: String) : FinishOutcome
    data class NeedsReview(val reviewReason: ReviewReason, val detail: String) : FinishOutcome
}
