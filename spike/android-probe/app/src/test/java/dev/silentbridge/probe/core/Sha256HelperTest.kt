package dev.silentbridge.probe.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class Sha256HelperTest {
    @Test
    fun knownVectorsMatchStandardSha256() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Sha256Helper.hashBytes(ByteArray(0)),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Sha256Helper.hashBytes("abc".toByteArray(Charsets.UTF_8)),
        )
    }

    @Test
    fun matchesConstraintReviewExperimentVector() {
        // research/constraint-review.md: 8,192 repetitions of 0..255 followed by byte 33.
        val size = 2_097_153
        val data = ByteArray(size) { i ->
            if (i < size - 1) (i and 0xFF).toByte() else 33.toByte()
        }
        val (readCount, digest) = Sha256Helper.hashStream(ByteArrayInputStream(data), bufferSize = 4096)
        assertEquals(size.toLong(), readCount)
        assertEquals(
            "2d1100bf1b2a1aa5b37f4f90b3fb81e251ae4c5a0d6b8a9910537ec1bac2b0d4",
            digest,
        )
    }

    @Test
    fun constantTimeCompareValidatesCaseAndRejectsMalformed() {
        val h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        assertTrue(Sha256Helper.equalsConstantTimeHex(h, h.uppercase()))
        assertFalse(Sha256Helper.equalsConstantTimeHex(h, h.dropLast(1) + "0"))
        assertFalse(Sha256Helper.equalsConstantTimeHex(h, "not-hex"))
    }
}
