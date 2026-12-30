package dev.silentbridge

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.session.DefaultSocketConnector
import dev.silentbridge.session.DenyReason
import dev.silentbridge.session.PeerVerifyResult
import dev.silentbridge.session.PlatformTlsConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import javax.net.ssl.KeyManagerFactory

/**
 * Physical-device instrumented test scaffold (Gate G1 1.3).
 *
 * REQUIRES: JDK 17+, Android SDK 35, Gradle 8.11.1+, and a real physical Android device.
 * Run with: .\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
 * Covers API 24-28 TLS 1.2 compat vs API 29+ TLS 1.3 preference, optional Network.socketFactory
 * binding, explicit missing-cert rejection, and MainActivity stable accessibility IDs.
 */
@RunWith(AndroidJUnit4::class)
class DeviceConnectionInstrumentedTest {

    @Test
    fun platformTlsSelectsSupportedProtocolAndRejectsMissingSession() {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            val emptyKs = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()).apply {
                load(null, null)
            }
            init(emptyKs, CharArray(0))
        }
        val ctx = PlatformTlsConfig.createContext(kmf)
        val supported = ctx.supportedSSLParameters.protocols.toSet()
        assertTrue("TLSv1.2 must always be available on API 24+", "TLSv1.2" in supported)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            assertTrue("TLSv1.3 expected on API 29+", "TLSv1.3" in supported)
        }

        val rejected = PlatformTlsConfig.verifyPeerCertificate(session = null, expectedPinSha256Hex = null)
        assertTrue(rejected is PeerVerifyResult.Rejected)
        assertEquals(DenyReason.MISSING_CERT, (rejected as PeerVerifyResult.Rejected).reason)
    }

    @Test
    fun socketConnectorAcceptsOptionalNetworkBinding() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val connector = DefaultSocketConnector.forNetwork(activeNetwork)
        assertNotNull(connector)
    }

    @Test
    fun mainActivityExposesStableAccessibilityIds() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals(MainActivity.A11Y_ROOT, activity.findViewById<android.view.View>(R.id.sb_root).contentDescription)
                assertEquals(MainActivity.A11Y_STATUS, activity.findViewById<android.view.View>(R.id.sb_status_text).contentDescription)
                assertEquals(MainActivity.A11Y_PAIR_CODE, activity.findViewById<android.view.View>(R.id.sb_btn_pair_code).contentDescription)
                assertEquals(MainActivity.A11Y_PAIR_QR, activity.findViewById<android.view.View>(R.id.sb_btn_pair_qr).contentDescription)
                assertEquals(MainActivity.A11Y_CONNECT, activity.findViewById<android.view.View>(R.id.sb_btn_connect).contentDescription)
                assertEquals(MainActivity.A11Y_STOP, activity.findViewById<android.view.View>(R.id.sb_btn_stop).contentDescription)
                assertEquals(MainActivity.A11Y_REVOKE, activity.findViewById<android.view.View>(R.id.sb_btn_revoke).contentDescription)
            }
        }
    }
}
