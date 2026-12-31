package dev.silentbridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.session.AndroidKeystoreIdentity
import dev.silentbridge.session.CertFingerprint
import dev.silentbridge.session.FileTrustStore
import dev.silentbridge.session.KeyBacking
import dev.silentbridge.session.TrustRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.Signature

/**
 * Physical-device instrumented test scaffold (Gate G1 1.2).
 *
 * REQUIRES: JDK 17+, Android SDK 35, Gradle 8.11.1+, and a real physical Android device.
 * Run with: .\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
 * Never claim physical device results from emulator or build logs.
 */
@RunWith(AndroidJUnit4::class)
class DevicePairingInstrumentedTest {

    @Test
    fun androidKeystoreCreatesNeutralCnIdentityAndReportsBacking() {
        val alias = "silentbridge.g1.instrumented.test"
        val identity = AndroidKeystoreIdentity(alias)
        try {
            identity.deleteIdentity()
            val report = identity.ensureCreated()
            assertEquals("CN=${BridgeConstants.NEUTRAL_CERT_CN}", report.commonName)
            assertTrue(CertFingerprint.hasNeutralCommonName(identity.certificate()))
            assertEquals(BridgeConstants.DIGEST_BYTES * 2, report.certSha256Hex.length)
            // Android TLS signs an already computed digest through the Keystore provider.
            val digest = identity.certificateSha256()
            val signer = Signature.getInstance("NONEwithECDSA")
            signer.initSign(identity.privateKey())
            signer.update(digest)
            val signature = signer.sign()
            val verifier = Signature.getInstance("NONEwithECDSA")
            verifier.initVerify(identity.certificate().publicKey)
            verifier.update(digest)
            assertTrue(verifier.verify(signature))
            assertTrue(
                "Expected backing reported without requiring StrongBox",
                report.backing in setOf(KeyBacking.STRONGBOX, KeyBacking.TEE, KeyBacking.SOFTWARE, KeyBacking.UNKNOWN),
            )
        } finally {
            identity.deleteIdentity()
        }
    }

    @Test
    fun appPrivateTrustStorePersistsAtomicallyAndRevokesOffline() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val storeFile = File(context.noBackupFilesDir, "g1-test-trust.tsv")
        storeFile.delete()
        try {
            val store = FileTrustStore(storeFile)
            store.put(TrustRecord("test-peer", "d".repeat(64), System.currentTimeMillis()))
            val reloaded = FileTrustStore(storeFile).get("test-peer")
            assertNotNull(reloaded)
            store.revoke("test-peer", System.currentTimeMillis())
            assertTrue(FileTrustStore(storeFile).get("test-peer")!!.revoked)
        } finally {
            storeFile.delete()
            File(context.noBackupFilesDir, "g1-test-trust.tsv.tmp").delete()
        }
    }
}
