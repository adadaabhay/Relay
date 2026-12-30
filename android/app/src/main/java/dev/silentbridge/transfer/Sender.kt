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
import java.security.MessageDigest

sealed interface SenderStep {
    data class SendControl(val payload: EnvelopePayload) : SenderStep
    data class SendChunk(val chunk: ChunkData) : SenderStep
    data class SendFinish(val finish: Finish) : SenderStep
    data object WaitForAck : SenderStep
    data object Complete : SenderStep
    data class Failed(val errorCode: ErrorCode, val detail: String) : SenderStep
}

/**
 * Bounded-window sender coordinator (G2 2.3, F07, F10, F11).
 *
 * Guarantees:
 * - Outbound record is persisted BEFORE sending first Offer (via prepareOffer()).
 * - Interleaved control frames (Cancel, Ping, Pong, RevokeNotice) ALWAYS preempt bulk chunks.
 * - In-flight window strictly bounded by agreedWindowChunks (<= 8) & agreedWindowBytes (<= 16 MiB).
 * - Short final windows and exact-multiple empty final windows emit Finish without deadlocking.
 * - Payload-progress stall timeout (30s) ignores unrelated Ping/Pong control frames.
 * - Retries from ACK_RETRY_FROM are bounded by MAX_RECONNECT_ATTEMPTS (4).
 */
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
    private var nextChunkIndex: ULong =
        if (offer.chunkBytes == 0u) 0uL else startOffsetBytes / offer.chunkBytes.toULong()
    private var nextOffsetBytes: ULong = startOffsetBytes
    private var inFlightChunks: Int = 0
    private var inFlightBytes: ULong = 0uL
    private var durableOffset: ULong = startOffsetBytes
    private var finishSent: Boolean = false
    private var retryCount: Int = 0
    private var lastPayloadProgressUtcMs: Long = nowUtcMs
    private var canceled: Boolean = false

    init {
        require(agreedWindowChunks in 1..BridgeConstants.MAX_WINDOW_CHUNKS)
        require(agreedWindowBytes <= BridgeConstants.MAX_WINDOW_BYTES.toULong())
        require(startOffsetBytes == 0uL || (offer.chunkBytes > 0u && startOffsetBytes % offer.chunkBytes.toULong() == 0uL)) {
            "startOffsetBytes must align to chunkBytes"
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
        if (finishSent || canceled) return false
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
        if (isStalled(nowUtcMs)) {
            return SenderStep.Failed(
                ErrorCode.ERROR_STALLED_TIMEOUT,
                "no payload progress for ${BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS}s",
            )
        }

        // Priority 2: Valid 0-byte file completes with zero chunks (no phantom chunk).
        if (offer.totalBytes == 0uL) {
            return if (!finishSent) {
                finishSent = true
                SenderStep.SendFinish(Finish(offer.transferId, 0uL, finalFileSha256, 0uL))
            } else {
                SenderStep.Complete
            }
        }

        // Priority 3: All chunks transmitted -> emit ordered Finish immediately even on short/empty final window.
        if (nextChunkIndex >= offer.totalChunks) {
            return if (!finishSent) {
                finishSent = true
                SenderStep.SendFinish(
                    Finish(
                        transferId = offer.transferId,
                        totalBytes = offer.totalBytes,
                        finalFileSha256 = finalFileSha256,
                        totalChunks = offer.totalChunks,
                    ),
                )
            } else if (durableOffset < offer.totalBytes && inFlightChunks > 0) {
                SenderStep.WaitForAck
            } else {
                SenderStep.Complete
            }
        }

        val plan = ChunkMath.plan(offer.totalBytes, offer.chunkBytes)
        val remaining = offer.totalBytes - nextOffsetBytes
        val chunkLen = minOf(plan.chunkBytes.toULong(), remaining)

        // Respect bounded uncommitted window (8 chunks / 16 MiB).
        if (inFlightChunks >= agreedWindowChunks || inFlightBytes + chunkLen > agreedWindowBytes) {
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
        inFlightChunks += 1
        inFlightBytes += chunkLen
        lastPayloadProgressUtcMs = nowUtcMs
        return SenderStep.SendChunk(chunk)
    }

    fun onAck(ack: ChunkAck, nowUtcMs: Long): SenderStep? {
        if (ack.transferId != offer.transferId) {
            return SenderStep.Failed(ErrorCode.ERROR_INVALID_OFFSET, "ack transfer_id mismatch")
        }
        when (ack.status) {
            AckStatus.ACK_PROGRESS -> {
                if (ack.durableOffset > durableOffset) {
                    val delta = ack.durableOffset - durableOffset
                    durableOffset = ack.durableOffset
                    inFlightBytes = if (delta >= inFlightBytes) 0uL else inFlightBytes - delta
                    inFlightChunks = ((nextOffsetBytes - durableOffset) / offer.chunkBytes.toULong()).toInt()
                    lastPayloadProgressUtcMs = nowUtcMs
                } else if (ack.bytesWritten > durableOffset) {
                    // Window flush can proceed even before durableOffset catches up.
                    lastPayloadProgressUtcMs = nowUtcMs
                }
                return null
            }
            AckStatus.ACK_RETRY_FROM -> {
                if (retryCount >= BridgeConstants.MAX_RECONNECT_ATTEMPTS) {
                    return SenderStep.Failed(
                        ErrorCode.ERROR_STALLED_TIMEOUT,
                        "chunk retry budget (${BridgeConstants.MAX_RECONNECT_ATTEMPTS}) exhausted",
                    )
                }
                retryCount += 1
                durableOffset = ack.retryFromOffset
                nextOffsetBytes = ack.retryFromOffset
                nextChunkIndex = if (offer.chunkBytes == 0u) 0uL else ack.retryFromOffset / offer.chunkBytes.toULong()
                inFlightChunks = 0
                inFlightBytes = 0uL
                finishSent = false
                lastPayloadProgressUtcMs = nowUtcMs
                return null
            }
            AckStatus.ACK_BLOCKED, AckStatus.ACK_STATUS_UNSPECIFIED -> {
                return SenderStep.Failed(ack.errorCode, ack.detail)
            }
        }
    }
}
