package dev.silentbridge.transfer

import dev.silentbridge.protocol.AckStatus
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ChunkAck
import dev.silentbridge.protocol.ChunkData
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.EnvelopePayload
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.Finish
import dev.silentbridge.protocol.Offer
import dev.silentbridge.protocol.Receipt
import dev.silentbridge.protocol.SourceMode
import java.security.MessageDigest

sealed interface SenderStep {
    data class SendControl(val payload: EnvelopePayload) : SenderStep
    data class SendChunk(val chunk: ChunkData) : SenderStep
    data class SendFinish(val finish: Finish) : SenderStep
    data object WaitForAck : SenderStep
    data object Complete : SenderStep
    data class Failed(val errorCode: ErrorCode, val detail: String) : SenderStep
}

/** Sends a bounded window and waits for a matching receipt after Finish. */
class Sender(
    private val peerId: String,
    val offer: Offer,
    private val journal: Journal,
    private val sourceReader: (offsetBytes: ULong, lengthBytes: Int) -> ByteArray,
    private val agreedWindowChunks: Int = BridgeConstants.MAX_WINDOW_CHUNKS,
    private val agreedWindowBytes: ULong = BridgeConstants.MAX_WINDOW_BYTES.toULong(),
    startOffsetBytes: ULong = 0uL,
    nowUtcMs: Long = 0L,
) {
    private val pendingControl = ArrayDeque<EnvelopePayload>()
    private var nextChunkIndex: ULong = requireNotNull(ChunkMath.resumeChunkIndex(offer, startOffsetBytes)) {
        "startOffsetBytes must be a chunk boundary or EOF: $startOffsetBytes"
    }
    private var nextOffsetBytes: ULong = startOffsetBytes
    private var durableChunks: ULong = nextChunkIndex
    private var durableOffset: ULong = startOffsetBytes
    private var sentDigest: ByteArray? = null
    private var receiptAccepted: Boolean = false
    private var acknowledgedWritten: ULong = startOffsetBytes
    private var retryCount: Int = 0
    private var lastPayloadProgressUtcMs: Long = nowUtcMs
    private var canceled: Boolean = false

    init {
        require(offer.totalChunks == ChunkMath.plan(offer.totalBytes, offer.chunkBytes).totalChunks) {
            "Offered chunk count does not match the file size"
        }
        require(agreedWindowChunks in 1..BridgeConstants.MAX_WINDOW_CHUNKS)
        require(agreedWindowBytes in offer.chunkBytes.toULong()..BridgeConstants.MAX_WINDOW_BYTES.toULong())
        require(startOffsetBytes == 0uL || offer.sourceMode == SourceMode.SOURCE_RESUMABLE) {
            "This source cannot resume at a nonzero offset"
        }
    }

    /**
     * Step 1 of exact commit order (plan.md#4.2):
     * Store outbound (transfer_id, peer_id, manifest_sha256, source_ref) in journal
     * BEFORE transmitting the first Offer.
     */
    fun recordAndGetOffer(sourceRef: String, nowUtcMs: Long): Offer {
        journal.recordOutboundOffer(
            peerId = peerId,
            transferId = offer.transferId,
            manifestSha256 = offer.manifestSha256,
            sourceRef = sourceRef,
            totalBytes = offer.totalBytes,
            nowUtcMs = nowUtcMs,
        )
        return offer
    }

    /** Queue a control message (Cancel, Ping, Pong, etc.) to preempt bulk ChunkData frames. */
    fun enqueueControl(control: EnvelopePayload) {
        pendingControl.addLast(control)
    }

    fun requestLocalCancel() {
        canceled = true
    }

    fun onControlFrameReceived() {
        // Intentionally does NOT update lastPayloadProgressUtcMs (F07 stall hygiene).
    }

    fun isStalled(nowUtcMs: Long): Boolean {
        if (receiptAccepted || canceled) return false
        val timeoutMs = BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS * 1_000L
        return (nowUtcMs - lastPayloadProgressUtcMs) >= timeoutMs
    }

    fun nextStep(finalFileSha256: ByteArray, nowUtcMs: Long): SenderStep {
        // Priority 1: Control frames always preempt bulk data so Cancel stays responsive.
        if (pendingControl.isNotEmpty()) {
            return SenderStep.SendControl(pendingControl.removeFirst())
        }
        if (canceled) {
            return SenderStep.Failed(ErrorCode.ERROR_REVOKED, "canceled locally")
        }
        if (receiptAccepted) return SenderStep.Complete
        if (isStalled(nowUtcMs)) {
            return SenderStep.Failed(
                ErrorCode.ERROR_STALLED_TIMEOUT,
                "no payload progress for ${BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS}s",
            )
        }

        // Emit Finish after all chunks, then wait for the matching receipt.
        if (nextChunkIndex == offer.totalChunks) {
            if (sentDigest != null) return SenderStep.WaitForAck
            if (finalFileSha256.size != BridgeConstants.DIGEST_BYTES) {
                return SenderStep.Failed(ErrorCode.ERROR_DIGEST_MISMATCH, "finish digest must be 32 bytes")
            }
            val finish = Finish(
                transferId = offer.transferId,
                totalBytes = offer.totalBytes,
                finalFileSha256 = finalFileSha256.copyOf(),
                totalChunks = offer.totalChunks,
            )
            sentDigest = finalFileSha256.copyOf()
            lastPayloadProgressUtcMs = nowUtcMs
            return SenderStep.SendFinish(finish)
        }

        val remaining = offer.totalBytes - nextOffsetBytes
        val chunkLen = minOf(offer.chunkBytes.toULong(), remaining)

        // Respect bounded uncommitted window (8 chunks / 16 MiB).
        if (nextChunkIndex - durableChunks >= agreedWindowChunks.toULong() ||
            nextOffsetBytes - durableOffset + chunkLen > agreedWindowBytes
        ) {
            return SenderStep.WaitForAck
        }

        val bytes = sourceReader(nextOffsetBytes, chunkLen.toInt())
        if (bytes.size.toULong() != chunkLen) {
            return SenderStep.Failed(ErrorCode.ERROR_SOURCE_CHANGED, "source returned ${bytes.size} bytes, expected $chunkLen")
        }
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes)
        val chunk = ChunkData(
            transferId = offer.transferId,
            chunkIndex = nextChunkIndex,
            offsetBytes = nextOffsetBytes,
            data = bytes,
            chunkSha256 = sha,
        )

        nextChunkIndex += 1uL
        nextOffsetBytes += chunkLen
        lastPayloadProgressUtcMs = nowUtcMs
        return SenderStep.SendChunk(chunk)
    }

    fun onReceipt(receipt: Receipt): SenderStep {
        if (canceled) return SenderStep.Failed(ErrorCode.ERROR_REVOKED, "canceled locally")
        val digest = sentDigest
            ?: return SenderStep.Failed(ErrorCode.ERROR_INVALID_FRAME, "receipt received before Finish")
        if (receipt.transferId != offer.transferId) {
            return SenderStep.Failed(ErrorCode.ERROR_INVALID_FRAME, "receipt transfer_id mismatch")
        }
        if (receipt.totalBytes != offer.totalBytes) {
            return SenderStep.Failed(ErrorCode.ERROR_SIZE_CONFLICT, "receipt size mismatch")
        }
        if (receipt.finalFileSha256.size != BridgeConstants.DIGEST_BYTES ||
            !MessageDigest.isEqual(receipt.finalFileSha256, digest)
        ) {
            return SenderStep.Failed(ErrorCode.ERROR_DIGEST_MISMATCH, "receipt digest mismatch")
        }
        receiptAccepted = true
        return SenderStep.Complete
    }

    fun onAck(ack: ChunkAck, nowUtcMs: Long): SenderStep? {
        if (receiptAccepted) {
            return SenderStep.Failed(ErrorCode.ERROR_INVALID_FRAME, "acknowledgment received after receipt")
        }
        if (ack.transferId != offer.transferId) {
            return SenderStep.Failed(ErrorCode.ERROR_INVALID_OFFSET, "ack transfer_id mismatch")
        }
        when (ack.status) {
            AckStatus.ACK_PROGRESS -> {
                val durableIndex = ChunkMath.resumeChunkIndex(offer, ack.durableOffset)
                if (durableIndex == null || ack.durableOffset > ack.bytesWritten || ack.bytesWritten > nextOffsetBytes) {
                    return SenderStep.Failed(ErrorCode.ERROR_INVALID_OFFSET, "acknowledgment exceeds sent data or splits a chunk")
                }
                if (ack.durableOffset > durableOffset) {
                    durableOffset = ack.durableOffset
                    durableChunks = durableIndex
                    lastPayloadProgressUtcMs = nowUtcMs
                }
                if (ack.bytesWritten > acknowledgedWritten) {
                    acknowledgedWritten = ack.bytesWritten
                    lastPayloadProgressUtcMs = nowUtcMs
                }
                return null
            }
            AckStatus.ACK_RETRY_FROM -> {
                val retryChunkIndex = ChunkMath.resumeChunkIndex(offer, ack.retryFromOffset)
                    ?: return SenderStep.Failed(ErrorCode.ERROR_INVALID_OFFSET, "invalid retry offset ${ack.retryFromOffset}")
                if (ack.retryFromOffset !in durableOffset..nextOffsetBytes) {
                    return SenderStep.Failed(ErrorCode.ERROR_INVALID_OFFSET, "retry offset outside current window")
                }
                if (retryCount >= BridgeConstants.MAX_RECONNECT_ATTEMPTS) {
                    return SenderStep.Failed(
                        ErrorCode.ERROR_STALLED_TIMEOUT,
                        "chunk retry budget (${BridgeConstants.MAX_RECONNECT_ATTEMPTS}) exhausted",
                    )
                }
                retryCount += 1
                durableOffset = ack.retryFromOffset
                nextOffsetBytes = ack.retryFromOffset
                nextChunkIndex = retryChunkIndex
                durableChunks = retryChunkIndex
                sentDigest = null
                acknowledgedWritten = ack.retryFromOffset
                lastPayloadProgressUtcMs = nowUtcMs
                return null
            }
            AckStatus.ACK_BLOCKED, AckStatus.ACK_STATUS_UNSPECIFIED -> {
                return SenderStep.Failed(ack.errorCode, ack.detail)
            }
        }
    }
}
