package dev.silentbridge.session

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import dev.silentbridge.protocol.BridgeConstants
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.security.auth.x500.X500Principal

enum class KeyBacking {
    STRONGBOX,
    TEE,
    SOFTWARE,
    UNKNOWN,
}

data class IdentityReport(
    val alias: String,
    val certSha256Hex: String,
    val backing: KeyBacking,
    val commonName: String,
    val notBeforeUtcMs: Long,
    val notAfterUtcMs: Long,
)

interface DeviceIdentityProvider {
    fun privateKey(): PrivateKey
    fun certificate(): X509Certificate
    fun certificateSha256(): ByteArray
    fun report(): IdentityReport
}

object CertFingerprint {
    fun sha256(cert: X509Certificate): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded)

    fun sha256Hex(cert: X509Certificate): String =
        BridgeConstants.bytesToHex(sha256(cert))

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean =
        a.size == BridgeConstants.DIGEST_BYTES &&
            b.size == BridgeConstants.DIGEST_BYTES &&
            MessageDigest.isEqual(a, b)

    fun constantTimeEqualsHex(aHex: String, bHex: String): Boolean {
        val normA = aHex.trim().lowercase()
        val normB = bHex.trim().lowercase()
        if (normA.length != BridgeConstants.DIGEST_BYTES * 2 ||
            normB.length != BridgeConstants.DIGEST_BYTES * 2
        ) {
            return false
        }
        return MessageDigest.isEqual(
            BridgeConstants.hexToBytes(normA),
            BridgeConstants.hexToBytes(normB),
        )
    }

    /** Neutral-CN check to guarantee TLS 1.2 handshake certs expose no personal fields (F03). */
    fun hasNeutralCommonName(cert: X509Certificate): Boolean {
        val dn = cert.subjectX500Principal.name
        return dn == "CN=${BridgeConstants.NEUTRAL_CERT_CN}"
    }
}

/**
 * Android Keystore EC P-256 device identity helper (F02, F03).
 *
 * - Uses a neutral CN ("SB-Device") with zero personal metadata.
 * - Prefers StrongBox on API 28+ when available, falls back transparently to TEE/software.
 * - NEVER requires StrongBox.
 * - Reports the actual hardware backing level via KeyInfo.
 */
class AndroidKeystoreIdentity(
    private val alias: String = DEFAULT_ALIAS,
) : DeviceIdentityProvider {

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Synchronized
    fun ensureCreated(): IdentityReport {
        val ks = loadKeyStore()
        if (!ks.containsAlias(alias)) {
            generateKeyPair(tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        }
        return report()
    }

    @Synchronized
    fun deleteIdentity() {
        val ks = loadKeyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    override fun privateKey(): PrivateKey {
        val ks = loadKeyStore()
        if (!ks.containsAlias(alias)) {
            generateKeyPair(tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            ks.load(null)
        }
        return ks.getKey(alias, null) as? PrivateKey
            ?: error("Missing Android Keystore private key for alias=$alias")
    }

    override fun certificate(): X509Certificate {
        val ks = loadKeyStore()
        if (!ks.containsAlias(alias)) {
            generateKeyPair(tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            ks.load(null)
        }
        return ks.getCertificate(alias) as? X509Certificate
            ?: error("Missing Android Keystore certificate for alias=$alias")
    }

    override fun certificateSha256(): ByteArray = CertFingerprint.sha256(certificate())

    override fun report(): IdentityReport {
        val cert = certificate()
        val key = privateKey()
        val backing = queryKeyBacking(key)
        return IdentityReport(
            alias = alias,
            certSha256Hex = BridgeConstants.bytesToHex(CertFingerprint.sha256(cert)),
            backing = backing,
            commonName = cert.subjectX500Principal.name,
            notBeforeUtcMs = cert.notBefore.time,
            notAfterUtcMs = cert.notAfter.time,
        )
    }

    private fun generateKeyPair(tryStrongBox: Boolean) {
        val nowMs = System.currentTimeMillis()
        val notBefore = Date(nowMs - CLOCK_SKEW_MARGIN_MS)
        val notAfter = Date(nowMs + CERT_LIFETIME_MS)
        val subject = X500Principal("CN=${BridgeConstants.NEUTRAL_CERT_CN}")

        fun buildSpec(strongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                // TLS signs a precomputed digest. Certificate generation still uses SHA-256.
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
                .setCertificateSubject(subject)
                .setCertificateSerialNumber(BigInteger.ONE)
                .setCertificateNotBefore(notBefore)
                .setCertificateNotAfter(notAfter)

            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            return builder.build()
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        if (tryStrongBox) {
            try {
                kpg.initialize(buildSpec(strongBox = true))
                kpg.generateKeyPair()
                return
            } catch (_: Exception) {
                // StrongBox unavailable on this device: fall back to TEE/software (never require StrongBox).
            }
        }
        kpg.initialize(buildSpec(strongBox = false))
        kpg.generateKeyPair()
    }

    private fun queryKeyBacking(key: PrivateKey): KeyBacking {
        return try {
            val factory = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(key, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyBacking.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeyBacking.TEE
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeyBacking.SOFTWARE
                    else -> KeyBacking.UNKNOWN
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) KeyBacking.TEE else KeyBacking.SOFTWARE
            }
        } catch (_: Exception) {
            KeyBacking.UNKNOWN
        }
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_ALIAS = "silentbridge.device.identity.v1"
        private const val CLOCK_SKEW_MARGIN_MS = 24L * 60L * 60L * 1000L
        private const val CERT_LIFETIME_MS = 10L * 365L * 24L * 60L * 60L * 1000L
    }
}
