package dev.silentbridge.probe.tls

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import dev.silentbridge.probe.core.IdentityPinning
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Generates or loads a disposable test EC P-256 identity in AndroidKeyStore (G0 0.4, F02, F03).
 * Uses a generic non-personal subject ("CN=SilentBridgeProbe") and never requires StrongBox.
 */
object EphemeralIdentity {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val DEFAULT_ALIAS = "silentbridge_g0_probe_identity"
    private const val VALIDITY_MILLIS = 7L * 24L * 60L * 60L * 1000L // 7-day disposable test cert

    data class IdentityMaterial(
        val alias: String,
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
        val fingerprintHex: String,
        val hardwareBackingSummary: String,
    )

    fun loadOrCreate(alias: String = DEFAULT_ALIAS): IdentityMaterial {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existingKey = keyStore.getKey(alias, null) as? PrivateKey
        val existingCert = keyStore.getCertificate(alias) as? X509Certificate

        if (existingKey != null && existingCert != null) {
            return IdentityMaterial(
                alias = alias,
                privateKey = existingKey,
                certificate = existingCert,
                fingerprintHex = IdentityPinning.fingerprintHex(existingCert),
                hardwareBackingSummary = describeBacking(existingKey),
            )
        }

        val now = System.currentTimeMillis()
        // Backdate notBefore slightly to tolerate minor lab clock skew during testing.
        val notBefore = Date(now - 60L * 60L * 1000L)
        val notAfter = Date(now + VALIDITY_MILLIS)

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            // TLS signs a precomputed digest. Certificate generation still uses SHA-256.
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
            .setCertificateSubject(X500Principal("CN=SilentBridgeProbe"))
            .setCertificateSerialNumber(BigInteger.valueOf(now))
            .setCertificateNotBefore(notBefore)
            .setCertificateNotAfter(notAfter)
            .build()

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()

        keyStore.load(null)
        val privateKey = keyStore.getKey(alias, null) as PrivateKey
        val certificate = keyStore.getCertificate(alias) as X509Certificate
        return IdentityMaterial(
            alias = alias,
            privateKey = privateKey,
            certificate = certificate,
            fingerprintHex = IdentityPinning.fingerprintHex(certificate),
            hardwareBackingSummary = describeBacking(privateKey),
        )
    }

    fun deleteAlias(alias: String = DEFAULT_ALIAS) {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun describeBacking(privateKey: PrivateKey): String = runCatching {
        val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
        val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                else -> "UNKNOWN(${info.securityLevel})"
            }
        } else {
            if (info.isInsideSecureHardware) "SECURE_HARDWARE" else "SOFTWARE"
        }
    }.getOrElse { "UNKNOWN(${it::class.simpleName})" }
}
