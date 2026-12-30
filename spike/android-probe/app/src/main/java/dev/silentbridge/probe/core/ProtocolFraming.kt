package dev.silentbridge.probe.core

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/**
 * Minimal length-prefixed binary framing used ONLY by the G0 TLS 1 MiB interop probe.
 * Rejects invalid or oversized lengths BEFORE allocating payload buffers (F10).
 */
object ProtocolFraming {
    const val HEADER_BYTES: Int = 5 // 1 byte type + 4 byte big-endian length
    const val MAX_FRAME_PAYLOAD_BYTES: Int = 4 * 1024 * 1024 // 4 MiB hard cap

    enum class FrameType(val tag: Byte) {
        HELLO(1),
        FIXTURE_CHUNK(2),
        FIXTURE_DONE(3),
        VERIFY_OK(4),
        ERROR(5),
        STOP(6),
        ;

        companion object {
            fun fromTag(tag: Byte): FrameType? = entries.firstOrNull { it.tag == tag }
        }
    }

    data class Frame(val type: FrameType, val payload: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Frame) return false
            return type == other.type && payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int = 31 * type.hashCode() + payload.contentHashCode()
    }

    sealed class FrameError {
        data class UnknownType(val tag: Byte) : FrameError()
        data class InvalidLength(val declaredLength: Int) : FrameError()
        data object TruncatedHeader : FrameError()
        data object TruncatedPayload : FrameError()
    }

    sealed class DecodeResult {
        data class Ok(val frame: Frame) : DecodeResult()
        data class Error(val error: FrameError) : DecodeResult()
        data object NeedMoreData : DecodeResult()
    }

    fun encode(type: FrameType, payload: ByteArray = ByteArray(0)): ByteArray {
        require(payload.size <= MAX_FRAME_PAYLOAD_BYTES) {
            "Payload exceeds cap: ${payload.size} > $MAX_FRAME_PAYLOAD_BYTES"
        }
        val out = ByteArray(HEADER_BYTES + payload.size)
        out[0] = type.tag
        out[1] = ((payload.size ushr 24) and 0xFF).toByte()
        out[2] = ((payload.size ushr 16) and 0xFF).toByte()
        out[3] = ((payload.size ushr 8) and 0xFF).toByte()
        out[4] = (payload.size and 0xFF).toByte()
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, out, HEADER_BYTES, payload.size)
        }
        return out
    }

    fun writeFrame(output: OutputStream, type: FrameType, payload: ByteArray = ByteArray(0)) {
        output.write(encode(type, payload))
        output.flush()
    }

    /**
     * Reads one complete frame from [input]. Returns null on clean EOF before the header begins.
     * Validates length before allocating the payload array.
     */
    fun readFrame(input: InputStream): Frame? {
        val first = input.read()
        if (first == -1) return null
        val header = ByteArray(HEADER_BYTES)
        header[0] = first.toByte()
        readFully(input, header, 1, HEADER_BYTES - 1)
        val type = FrameType.fromTag(header[0])
            ?: throw IllegalArgumentException("Unknown frame type tag: ${header[0]}")
        val length = readIntBE(header, 1)
        if (length < 0 || length > MAX_FRAME_PAYLOAD_BYTES) {
            throw IllegalArgumentException("Invalid frame payload length: $length")
        }
        val payload = if (length == 0) ByteArray(0) else ByteArray(length)
        if (length > 0) {
            readFully(input, payload, 0, length)
        }
        return Frame(type, payload)
    }

    private fun readFully(input: InputStream, dest: ByteArray, offset: Int, length: Int) {
        var readTotal = 0
        while (readTotal < length) {
            val n = input.read(dest, offset + readTotal, length - readTotal)
            if (n == -1) throw EOFException("Stream ended after $readTotal of $length bytes")
            readTotal += n
        }
    }

    private fun readIntBE(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)

    /**
     * Incremental decoder for fragmented and coalesced byte streams.
     */
    class FrameDecoder {
        private var buffer = ByteArray(0)

        fun push(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset) {
            if (length <= 0) return
            val merged = ByteArray(buffer.size + length)
            System.arraycopy(buffer, 0, merged, 0, buffer.size)
            System.arraycopy(bytes, offset, merged, buffer.size, length)
            buffer = merged
        }

        fun nextFrame(): DecodeResult {
            if (buffer.size < HEADER_BYTES) return DecodeResult.NeedMoreData
            val type = FrameType.fromTag(buffer[0])
                ?: return DecodeResult.Error(FrameError.UnknownType(buffer[0]))
            val length = readIntBE(buffer, 1)
            if (length < 0 || length > MAX_FRAME_PAYLOAD_BYTES) {
                return DecodeResult.Error(FrameError.InvalidLength(length))
            }
            val totalFrameSize = HEADER_BYTES + length
            if (buffer.size < totalFrameSize) return DecodeResult.NeedMoreData
            val payload = if (length == 0) ByteArray(0) else buffer.copyOfRange(HEADER_BYTES, totalFrameSize)
            buffer = if (buffer.size == totalFrameSize) {
                ByteArray(0)
            } else {
                buffer.copyOfRange(totalFrameSize, buffer.size)
            }
            return DecodeResult.Ok(Frame(type, payload))
        }

        fun finishCheck(): FrameError? = when {
            buffer.isEmpty() -> null
            buffer.size < HEADER_BYTES -> FrameError.TruncatedHeader
            else -> FrameError.TruncatedPayload
        }

        fun bufferedBytes(): Int = buffer.size
    }
}
