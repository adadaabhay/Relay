package dev.silentbridge.probe.core

import java.security.MessageDigest
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Out-of-band SHA-256 X.509 certificate fingerprint pinning for G0 TLS interop (F02, F03).
 * Explicitly rejects missing certificates, missing expected pins, and mismatched identities.
 */
object IdentityPinning {
    const val SHA256_HEX_LENGTH: Int = 64

    sealed class PinResult {
        data class Trusted(val fingerprintHex: String) : PinResult()
        data object MissingCertificate : PinResult()
        data object MissingExpectedIdentity : PinResult()
        data class InvalidExpectedIdentity(val raw: String) : PinResult()
        data class ValidityError(val message: String) : PinResult()
        data class IdentityMismatch(val actualHex: String, val expectedHex: String) : PinResult()
    }

    /** Computes lowercase 64-char SHA-256 hex fingerprint of the certificate DER encoding. */
    fun fingerprintHex(cert: X509Certificate): String = Sha256Helper.hashBytes(cert.encoded)

    /** Normalizes hex fingerprints by removing ':', '-', and whitespace and lowercasing. */
    fun normalizeHex(raw: String): String =
        raw.filterNot { it == ':' || it == '-' || it.isWhitespace() }.lowercase()

    fun isValidFingerprint(normalizedHex: String): Boolean =
        normalizedHex.length == SHA256_HEX_LENGTH && Sha256Helper.parseHex(normalizedHex) != null

    fun verifyPeerCertificate(
        chain: Array<out X509Certificate>?,
        expectedFingerprintHex: String?,
        nowMillis: Long = System.currentTimeMillis(),
    ): PinResult {
        if (chain.isNullOrEmpty()) {
            return PinResult.MissingCertificate
        }
        if (expectedFingerprintHex.isNullOrBlank()) {
            return PinResult.MissingExpectedIdentity
        }
        val expectedNormalized = normalizeHex(expectedFingerprintHex)
        val expectedBytes = if (expectedNormalized.length == SHA256_HEX_LENGTH) {
            Sha256Helper.parseHex(expectedNormalized)
        } else {
            null
        } ?: return PinResult.InvalidExpectedIdentity(expectedFingerprintHex)

        val leaf = chain[0]
        try {
            leaf.checkValidity(Date(nowMillis))
        } catch (e: CertificateExpiredException) {
            return PinResult.ValidityError("Certificate expired (check device clock): ${e.message}")
        } catch (e: CertificateNotYetValidException) {
            return PinResult.ValidityError("Certificate not yet valid (check device clock): ${e.message}")
        }

        val actualBytes = Sha256Helper.newDigest().digest(leaf.encoded)
        val actualHex = Sha256Helper.toHex(actualBytes)
        return if (MessageDigest.isEqual(actualBytes, expectedBytes)) {
            PinResult.Trusted(actualHex)
        } else {
            PinResult.IdentityMismatch(actualHex = actualHex, expectedHex = expectedNormalized)
        }
    }
}
