package dev.silentbridge.probe.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class DeterministicGeneratorTest {
    @Test
    fun fill_isDeterministicAndOffsetIndependent() {
        val whole = ByteArray(1024)
        DeterministicGenerator.fill(whole, 0, 0L, whole.size)

        val unalignedSlice = ByteArray(317)
        DeterministicGenerator.fill(unalignedSlice, 0, 123L, unalignedSlice.size)

        assertArrayEquals(whole.copyOfRange(123, 123 + 317), unalignedSlice)
        for (i in unalignedSlice.indices) {
            assertEquals(unalignedSlice[i], DeterministicGenerator.byteAt(123L + i))
        }
    }

    @Test
    fun fill_handlesOffsetsAboveIntMaxValue() {
        val highOffset = 7_000_000_000L
        val a = ByteArray(64)
        val b = ByteArray(64)
        DeterministicGenerator.fill(a, 0, highOffset, a.size)
        DeterministicGenerator.fill(b, 0, highOffset, b.size)
        assertArrayEquals(a, b)

        // Adjacent 8-byte blocks differ (not trivially repeating).
        val shifted = ByteArray(64)
        DeterministicGenerator.fill(shifted, 0, highOffset + 8L, shifted.size)
        assertFalse(a.contentEquals(shifted))
    }

    @Test
    fun fill_zeroLengthIsNoOp() {
        val buf = byteArrayOf(7, 8, 9)
        DeterministicGenerator.fill(buf, 1, 50L, 0)
        assertArrayEquals(byteArrayOf(7, 8, 9), buf)
    }

    @Test
    fun constantsMatchG0Spec() {
        assertEquals(1_073_741_824L, DeterministicGenerator.G0_FILE_SIZE_BYTES)
        assertEquals(1_048_576, DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES)
        assertEquals(2 * 1024 * 1024, DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES)
    }
}
