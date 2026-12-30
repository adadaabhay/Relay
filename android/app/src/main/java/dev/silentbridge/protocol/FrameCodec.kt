package dev.silentbridge.protocol

import java.io.ByteArrayOutputStream

/**
 * Result of outer frame decoding:
 * decodeFrame(bytes) -> Envelope | FrameError
 */
sealed interface FrameDecodeResult {
    data class Ok(
        val envelope: Envelope,
        val consumedBytes: Int,
    ) : FrameDecodeResult

    data class FrameError(
        val code: FrameErrorCode,
        val detail: String,
    ) : FrameDecodeResult
}

data class FrameHeader(
    val frameType: Byte,
    val payloadLengthUnsigned: ULong,
)

/**
 * Outer stream framing codec:
 *   [frame_type: 1 B][payload_len: 4 B big-endian uint32][protobuf Envelope: len B]
 *
 * Strictly enforces pre-allocation validation: invalid frame_type, length == 0,
 * and length > MAX_FRAME_BYTES (4 MiB) are rejected BEFORE allocating any payload buffer.
 */
object FrameCodec {

    fun encodeFrame(envelope: Envelope, adapter: EnvelopeWireAdapter = ProtoCodec): ByteArray {
        val payload = adapter.encode(envelope)
        require(payload.isNotEmpty()) { "Envelope payload must not be empty" }
        require(payload.size <= BridgeConstants.MAX_FRAME_BYTES) {
            "Envelope payload exceeds MAX_FRAME_BYTES (${payload.size} > ${BridgeConstants.MAX_FRAME_BYTES})"
        }
        val out = ByteArray(BridgeConstants.FRAME_HEADER_BYTES + payload.size)
        out[0] = BridgeConstants.FRAME_TYPE_ENVELOPE
        val len = payload.size
        out[1] = ((len ushr 24) and 0xFF).toByte()
        out[2] = ((len ushr 16) and 0xFF).toByte()
        out[3] = ((len ushr 8) and 0xFF).toByte()
        out[4] = (len and 0xFF).toByte()
        System.arraycopy(payload, 0, out, BridgeConstants.FRAME_HEADER_BYTES, len)
        return out
    }

    /**
     * Validates a 5-byte frame header without allocating a payload buffer.
     * Returns FrameHeader if valid, or FrameDecodeResult.FrameError immediately.
     */
    fun inspectHeader(
        bytes: ByteArray,
        offset: Int = 0,
        length: Int = bytes.size - offset,
    ): Any {
        if (length < BridgeConstants.FRAME_HEADER_BYTES) {
            return FrameDecodeResult.FrameError(
                FrameErrorCode.INCOMPLETE_HEADER,
                "header bytes available=$length < ${BridgeConstants.FRAME_HEADER_BYTES}",
            )
        }
        val frameType = bytes[offset]
        if (frameType != BridgeConstants.FRAME_TYPE_ENVELOPE) {
            return FrameDecodeResult.FrameError(
                FrameErrorCode.INVALID_FRAME_TYPE,
                "invalid frame_type=0x${(frameType.toInt() and 0xFF).toString(16)}",
            )
        }
        // Compute unsigned 32-bit big-endian length in ULong to avoid signed int32 wrap
        // for 0x80000000 or 0xFFFFFFFF.
        val b0 = (bytes[offset + 1].toInt() and 0xFF).toULong()
        val b1 = (bytes[offset + 2].toInt() and 0xFF).toULong()
        val b2 = (bytes[offset + 3].toInt() and 0xFF).toULong()
        val b3 = (bytes[offset + 4].toInt() and 0xFF).toULong()
        val payloadLen = (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3

        if (payloadLen == 0uL) {
            return FrameDecodeResult.FrameError(
                FrameErrorCode.EMPTY_PAYLOAD,
                "payload_len must be > 0",
            )
        }
        if (payloadLen > BridgeConstants.MAX_FRAME_BYTES.toULong()) {
            return FrameDecodeResult.FrameError(
                FrameErrorCode.OVERSIZED_PAYLOAD,
                "payload_len=$payloadLen exceeds MAX_FRAME_BYTES=${BridgeConstants.MAX_FRAME_BYTES}",
            )
        }
        return FrameHeader(frameType, payloadLen)
    }

    /**
     * Decodes a single frame starting at [offset] within [bytes] (bounded by [length]).
     */
    fun decodeFrame(
        bytes: ByteArray,
        offset: Int = 0,
        length: Int = bytes.size - offset,
        adapter: EnvelopeWireAdapter = ProtoCodec,
    ): FrameDecodeResult {
        require(offset >= 0 && length >= 0 && offset + length <= bytes.size) {
            "Invalid slice: offset=$offset length=$length size=${bytes.size}"
        }
        val headerOrErr = inspectHeader(bytes, offset, length)
        if (headerOrErr is FrameDecodeResult.FrameError) {
            return headerOrErr
        }
        val header = headerOrErr as FrameHeader
        val payloadLenInt = header.payloadLengthUnsigned.toInt()
        val totalRequired = BridgeConstants.FRAME_HEADER_BYTES + payloadLenInt
        if (length < totalRequired) {
            return FrameDecodeResult.FrameError(
                FrameErrorCode.INCOMPLETE_PAYLOAD,
                "frame bytes available=$length < required=$totalRequired",
            )
        }
        val payload = bytes.copyOfRange(
            offset + BridgeConstants.FRAME_HEADER_BYTES,
            offset + totalRequired,
        )
        return try {
            val envelope = adapter.decode(payload)
            FrameDecodeResult.Ok(envelope, totalRequired)
        } catch (e: ProtoDecodeException) {
            FrameDecodeResult.FrameError(
                FrameErrorCode.INVALID_PROTOBUF,
                e.message ?: "invalid protobuf payload",
            )
        }
    }
}

/**
 * Incremental streaming decoder handling 1..4 byte split headers, byte-at-a-time feeds,
 * coalesced multi-frame buffers, and pre-allocation rejection of invalid headers.
 */
class StreamingFrameDecoder(
    private val adapter: EnvelopeWireAdapter = ProtoCodec,
) {
    private val buffer = ByteArrayOutputStream()
    private var fatalError: FrameDecodeResult.FrameError? = null

    val bufferedBytes: Int
        get() = buffer.size()

    val isFaulted: Boolean
        get() = fatalError != null

    /**
     * Feeds [chunk] into the stream buffer and extracts all complete frames available.
     * Returns a pair of (decodedFrames, errorIfAny).
     * Non-fatal INCOMPLETE_HEADER / INCOMPLETE_PAYLOAD wait for subsequent feed() calls.
     * Fatal errors (INVALID_FRAME_TYPE, EMPTY_PAYLOAD, OVERSIZED_PAYLOAD, INVALID_PROTOBUF)
     * reject immediately without allocating oversized payload buffers and latch until reset().
     */
    fun feed(
        chunk: ByteArray,
        offset: Int = 0,
        length: Int = chunk.size - offset,
    ): Pair<List<Envelope>, FrameDecodeResult.FrameError?> {
        fatalError?.let { return emptyList<Envelope>() to it }
        require(offset >= 0 && length >= 0 && offset + length <= chunk.size) {
            "Invalid chunk slice: offset=$offset length=$length size=${chunk.size}"
        }
        if (length > 0) {
            // Bound buffer growth before copying oversized payloads: consume in slices
            // up to maxBuffered so large coalesced streams of valid frames succeed while
            // any single oversized frame header is rejected pre-allocation.
            val maxBuffered = BridgeConstants.FRAME_HEADER_BYTES + BridgeConstants.MAX_FRAME_BYTES
            var inPos = offset
            val inEnd = offset + length
            val allFrames = ArrayList<Envelope>()
            var lastError: FrameDecodeResult.FrameError? = null

            while (inPos < inEnd) {
                val room = maxBuffered - buffer.size()
                if (room <= 0) {
                    val err = FrameDecodeResult.FrameError(
                        FrameErrorCode.OVERSIZED_PAYLOAD,
                        "stream buffer exceeded max frame size",
                    )
                    fatalError = err
                    buffer.reset()
                    return allFrames to err
                }
                val take = minOf(room, inEnd - inPos)
                buffer.write(chunk, inPos, take)
                inPos += take

                val (decoded, err) = drainBuffer()
                allFrames.addAll(decoded)
                lastError = err
                if (fatalError != null) {
                    return allFrames to err
                }
            }
            return allFrames to lastError
        }

        return drainBuffer()
    }

    private fun drainBuffer(): Pair<List<Envelope>, FrameDecodeResult.FrameError?> {
        val snapshot = buffer.toByteArray()
        val frames = ArrayList<Envelope>()
        var cursor = 0
        var stopError: FrameDecodeResult.FrameError? = null

        while (cursor <= snapshot.size) {
            val remaining = snapshot.size - cursor
            if (remaining == 0) break

            when (val res = FrameCodec.decodeFrame(snapshot, cursor, remaining, adapter)) {
                is FrameDecodeResult.Ok -> {
                    frames.add(res.envelope)
                    cursor += res.consumedBytes
                }
                is FrameDecodeResult.FrameError -> {
                    if (res.code == FrameErrorCode.INCOMPLETE_HEADER ||
                        res.code == FrameErrorCode.INCOMPLETE_PAYLOAD
                    ) {
                        stopError = res
                    } else {
                        fatalError = res
                        stopError = res
                        buffer.reset()
                        return frames to res
                    }
                    break
                }
            }
        }

        // Retain only unconsumed tail bytes.
        buffer.reset()
        if (cursor < snapshot.size) {
            buffer.write(snapshot, cursor, snapshot.size - cursor)
        }
        return frames to stopError
    }

    /**
     * Checks end-of-stream state: returns any trailing incomplete error or null if cleanly aligned.
     */
    fun finish(): FrameDecodeResult.FrameError? {
        fatalError?.let { return it }
        if (buffer.size() == 0) return null
        val snapshot = buffer.toByteArray()
        val headerOrErr = FrameCodec.inspectHeader(snapshot, 0, snapshot.size)
        return if (headerOrErr is FrameDecodeResult.FrameError) {
            headerOrErr
        } else {
            FrameDecodeResult.FrameError(
                FrameErrorCode.INCOMPLETE_PAYLOAD,
                "EOF with ${snapshot.size} trailing bytes buffered",
            )
        }
    }

    fun reset() {
        buffer.reset()
        fatalError = null
    }
}
