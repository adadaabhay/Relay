package dev.silentbridge.share

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.silentbridge.R
import dev.silentbridge.browse.BrowseActivity
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Physical-device instrumented test scaffold (Gates G3 & G4).
 *
 * REQUIRES: JDK 17+, Android SDK 35, Gradle 8.11.1+, and a real physical Android device.
 * Run with: .\android\gradlew.bat -p .\android :app:connectedDebugAndroidTest
 */
@RunWith(AndroidJUnit4::class)
class DeviceShareBrowseInstrumentedTest {

    @Test
    fun shareActivityExposesStableAccessibilityIds() {
        ActivityScenario.launch(ShareActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals(ShareActivity.A11Y_ROOT, activity.findViewById<android.view.View>(R.id.sb_share_root).contentDescription)
                assertEquals(ShareActivity.A11Y_SUMMARY, activity.findViewById<android.view.View>(R.id.sb_share_summary).contentDescription)
                assertEquals(ShareActivity.A11Y_PEER_STATUS, activity.findViewById<android.view.View>(R.id.sb_share_peer_status).contentDescription)
                assertEquals(ShareActivity.A11Y_SEND, activity.findViewById<android.view.View>(R.id.sb_share_btn_send).contentDescription)
                assertEquals(ShareActivity.A11Y_CANCEL, activity.findViewById<android.view.View>(R.id.sb_share_btn_cancel).contentDescription)
            }
        }
    }

    @Test
    fun browseActivityExposesStableAccessibilityIdsAndPullApprovalButtons() {
        ActivityScenario.launch(BrowseActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals(BrowseActivity.A11Y_ROOT, activity.findViewById<android.view.View>(R.id.sb_browse_root).contentDescription)
                assertEquals(BrowseActivity.A11Y_STATUS, activity.findViewById<android.view.View>(R.id.sb_browse_status).contentDescription)
                assertEquals(BrowseActivity.A11Y_PICK_ROOT, activity.findViewById<android.view.View>(R.id.sb_browse_btn_pick_root).contentDescription)
                assertEquals(BrowseActivity.A11Y_NEXT_PAGE, activity.findViewById<android.view.View>(R.id.sb_browse_btn_next_page).contentDescription)
                assertEquals(BrowseActivity.A11Y_COPY, activity.findViewById<android.view.View>(R.id.sb_browse_btn_copy).contentDescription)
                assertEquals(BrowseActivity.A11Y_APPROVE_PULL, activity.findViewById<android.view.View>(R.id.sb_browse_btn_approve_pull).contentDescription)
                assertEquals(BrowseActivity.A11Y_DECLINE_PULL, activity.findViewById<android.view.View>(R.id.sb_browse_btn_decline_pull).contentDescription)
            }
        }
    }
}
