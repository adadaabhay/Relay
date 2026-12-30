package dev.silentbridge.control

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.silentbridge.R
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Physical-device instrumented test scaffold (Gates G5 & G6).
 *
 * REQUIRES: JDK 17+, Android SDK 35, Gradle 8.11.1+, and a real physical Android device.
 * Run with: .\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
 */
@RunWith(AndroidJUnit4::class)
class DeviceG5G6InstrumentedTest {

    @Test
    fun remotePanelExposesTargetAndVisibleLocalStopAction() {
        ActivityScenario.launch(RemotePanelActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals(RemotePanelActivity.A11Y_ROOT, activity.findViewById<android.view.View>(R.id.sb_control_root).contentDescription)
                assertEquals(RemotePanelActivity.A11Y_TARGET, activity.findViewById<android.view.View>(R.id.sb_control_target).contentDescription)
                assertEquals(RemotePanelActivity.A11Y_STATUS, activity.findViewById<android.view.View>(R.id.sb_control_status).contentDescription)
                assertEquals(RemotePanelActivity.A11Y_PLAY_PAUSE, activity.findViewById<android.view.View>(R.id.sb_control_btn_play_pause).contentDescription)
                assertEquals(RemotePanelActivity.A11Y_STOP, activity.findViewById<android.view.View>(R.id.sb_control_btn_stop).contentDescription)
            }
        }
    }
}
