package dev.silentbridge.probe.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityPinningTest {
    @Test
    fun acceptsMatchingFingerprintWithColonAndCaseNormalization() {
        val cert = TestX509Factory.createSelfSignedEc()
        val fp = IdentityPinning.fingerprintHex(cert)
        val formatted = fp.uppercase().chunked(2).joinToString(":")

        val result = IdentityPinning.verifyPeerCertificate(arrayOf(cert), formatted)
        assertEquals(IdentityPinning.PinResult.Trusted(fp), result)
    }

    @Test
    fun rejectsMissingCertificateAndMissingExpectedIdentity() {
        val cert = TestX509Factory.createSelfSignedEc()
        val fp = IdentityPinning.fingerprintHex(cert)

        assertEquals(
            IdentityPinning.PinResult.MissingCertificate,
            IdentityPinning.verifyPeerCertificate(null, fp),
        )
        assertEquals(
            IdentityPinning.PinResult.MissingCertificate,
            IdentityPinning.verifyPeerCertificate(emptyArray(), fp),
        )
        assertEquals(
            IdentityPinning.PinResult.MissingExpectedIdentity,
            IdentityPinning.verifyPeerCertificate(arrayOf(cert), null),
        )
        assertEquals(
            IdentityPinning.PinResult.MissingExpectedIdentity,
            IdentityPinning.verifyPeerCertificate(arrayOf(cert), "   "),
        )
        assertTrue(
            IdentityPinning.verifyPeerCertificate(arrayOf(cert), "abcd") is IdentityPinning.PinResult.InvalidExpectedIdentity
        )
    }

    @Test
    fun rejectsWrongPeerCertificate() {
        val certA = TestX509Factory.createSelfSignedEc("PeerA")
        val certB = TestX509Factory.createSelfSignedEc("PeerB")
        val fpA = IdentityPinning.fingerprintHex(certA)

        val result = IdentityPinning.verifyPeerCertificate(arrayOf(certB), fpA)
        assertTrue(result is IdentityPinning.PinResult.IdentityMismatch)
    }

    @Test
    fun rejectsExpiredCertificate() {
        val now = System.currentTimeMillis()
        val expired = TestX509Factory.createSelfSignedEc(
            notBeforeMillis = now - 10 * 86_400_000L,
            notAfterMillis = now - 86_400_000L,
        )
        val fp = IdentityPinning.fingerprintHex(expired)

        val result = IdentityPinning.verifyPeerCertificate(arrayOf(expired), fp, nowMillis = now)
        assertTrue(result is IdentityPinning.PinResult.ValidityError)
    }
}
