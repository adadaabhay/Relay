package dev.silentbridge.probe.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class ProtocolFramingTest {
    @Test
    fun handlesOneByteFragmentationAndCoalescedFrames() {
        val f1 = ProtocolFraming.encode(ProtocolFraming.FrameType.HELLO, "G0".toByteArray())
        val f2 = ProtocolFraming.encode(ProtocolFraming.FrameType.FIXTURE_DONE)
        val combined = f1 + f2

        val decoder = ProtocolFraming.FrameDecoder()
        val decoded = mutableListOf<ProtocolFraming.Frame>()
        for (i in combined.indices) {
            decoder.push(combined, i, 1)
            when (val res = decoder.nextFrame()) {
                is ProtocolFraming.DecodeResult.Ok -> decoded.add(res.frame)
                is ProtocolFraming.DecodeResult.Error -> throw AssertionError("Unexpected error: $res")
                ProtocolFraming.DecodeResult.NeedMoreData -> Unit
            }
        }
        assertEquals(2, decoded.size)
        assertEquals(ProtocolFraming.FrameType.HELLO, decoded[0].type)
        assertEquals("G0", String(decoded[0].payload))
        assertEquals(ProtocolFraming.FrameType.FIXTURE_DONE, decoded[1].type)
        assertEquals(0, decoded[1].payload.size)
        assertNull(decoder.finishCheck())
    }

    @Test
    fun rejectsOversizedLengthBeforeAllocating() {
        // Declared length = 10 MiB (> 4 MiB cap), with zero payload bytes supplied.
        val badHeader = byteArrayOf(
            ProtocolFraming.FrameType.FIXTURE_CHUNK.tag,
            0x00,
            0xA0.toByte(),
            0x00,
            0x00,
        )
        val decoder = ProtocolFraming.FrameDecoder()
        decoder.push(badHeader)
        val res = decoder.nextFrame()
        assertTrue(res is ProtocolFraming.DecodeResult.Error)
        val err = (res as ProtocolFraming.DecodeResult.Error).error
        assertTrue(err is ProtocolFraming.FrameError.InvalidLength)
    }

    @Test
    fun detectsNegativeLengthAndUnknownType() {
        val negative = byteArrayOf(
            ProtocolFraming.FrameType.HELLO.tag,
            0xFF.toByte(),
            0xFF.toByte(),
            0xFF.toByte(),
            0xFF.toByte(),
        )
        val d1 = ProtocolFraming.FrameDecoder()
        d1.push(negative)
        assertTrue(
            (d1.nextFrame() as ProtocolFraming.DecodeResult.Error).error is ProtocolFraming.FrameError.InvalidLength
        )

        val unknown = byteArrayOf(99, 0, 0, 0, 0)
        val d2 = ProtocolFraming.FrameDecoder()
        d2.push(unknown)
        assertTrue(
            (d2.nextFrame() as ProtocolFraming.DecodeResult.Error).error is ProtocolFraming.FrameError.UnknownType
        )
    }

    @Test
    fun detectsTruncatedHeaderAndPayload() {
        val d1 = ProtocolFraming.FrameDecoder()
        d1.push(byteArrayOf(1, 0, 0))
        assertEquals(ProtocolFraming.DecodeResult.NeedMoreData, d1.nextFrame())
        assertEquals(ProtocolFraming.FrameError.TruncatedHeader, d1.finishCheck())

        val d2 = ProtocolFraming.FrameDecoder()
        d2.push(byteArrayOf(ProtocolFraming.FrameType.HELLO.tag, 0, 0, 0, 4, 1, 2))
        assertEquals(ProtocolFraming.DecodeResult.NeedMoreData, d2.nextFrame())
        assertEquals(ProtocolFraming.FrameError.TruncatedPayload, d2.finishCheck())
    }

    @Test
    fun readFrameHandlesCleanEof() {
        assertNull(ProtocolFraming.readFrame(ByteArrayInputStream(ByteArray(0))))
    }
}
