package dev.silentbridge.probe.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Test-only minimal DER encoder generating real self-signed EC P-256 X.509 certificates
 * for JVM unit tests without external crypto dependencies.
 */
object TestX509Factory {
    private val OID_ECDSA_WITH_SHA256 = byteArrayOf(
        0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02,
    )
    private val OID_COMMON_NAME = byteArrayOf(0x55, 0x04, 0x03)

    fun createSelfSignedEc(
        cn: String = "SilentBridgeProbeTest",
        notBeforeMillis: Long = System.currentTimeMillis() - 3_600_000L,
        notAfterMillis: Long = System.currentTimeMillis() + 86_400_000L,
    ): X509Certificate {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val pair = kpg.generateKeyPair()

        val sigAlg = derSequence(derOid(OID_ECDSA_WITH_SHA256))
        val name = derSequence(
            derSet(
                derSequence(
                    derOid(OID_COMMON_NAME),
                    derUtf8String(cn),
                )
            )
        )
        val validity = derSequence(
            derUtcTime(Date(notBeforeMillis)),
            derUtcTime(Date(notAfterMillis)),
        )
        val tbs = derSequence(
            derExplicit(0, derInteger(BigInteger.valueOf(2))), // v3
            derInteger(BigInteger.valueOf(System.nanoTime().let { if (it > 0) it else -it })),
            sigAlg,
            name,
            validity,
            name,
            pair.public.encoded,
        )

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(tbs)
        val sigBytes = signer.sign()

        val certDer = derSequence(
            tbs,
            sigAlg,
            derBitString(sigBytes),
        )
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun derSequence(vararg parts: ByteArray): ByteArray = derTag(0x30, concat(*parts))
    private fun derSet(vararg parts: ByteArray): ByteArray = derTag(0x31, concat(*parts))
    private fun derExplicit(tagNum: Int, content: ByteArray): ByteArray = derTag(0xA0 or tagNum, content)
    private fun derOid(oid: ByteArray): ByteArray = derTag(0x06, oid)
    private fun derUtf8String(text: String): ByteArray = derTag(0x0C, text.toByteArray(Charsets.UTF_8))
    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())
    private fun derBitString(bytes: ByteArray): ByteArray = derTag(0x03, byteArrayOf(0x00) + bytes)

    private fun derUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return derTag(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len < 0x100 -> {
                out.write(0x81)
                out.write(len)
            }
            len < 0x10000 -> {
                out.write(0x82)
                out.write(len ushr 8)
                out.write(len and 0xFF)
            }
            else -> throw IllegalArgumentException("DER length too large: $len")
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        parts.forEach { out.write(it) }
        return out.toByteArray()
    }
}
