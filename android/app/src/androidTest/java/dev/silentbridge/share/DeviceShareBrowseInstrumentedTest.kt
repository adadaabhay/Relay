package dev.silentbridge.share

import android.content.ContentValues
import android.content.ClipData
import android.content.Intent
import android.os.Bundle
import android.provider.MediaStore
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.R
import dev.silentbridge.browse.BrowseActivity
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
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
    @SdkSuppress(minSdkVersion = 29)
    fun grantThenRevokeTestDocument() {
        assumeTrue(InstrumentationRegistry.getArguments().containsKey("relayGrantTest"))
        val runner = InstrumentationRegistry.getInstrumentation()
        val context = runner.targetContext
        val resolver = context.contentResolver
        val item = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "relay-grant-${System.nanoTime()}.bin")
            put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        val target = "dev.silentbridge.probe"
        val read = Intent.FLAG_GRANT_READ_URI_PERMISSION
        try {
            checkNotNull(resolver.openOutputStream(item)).use { it.write(ByteArray(128)) }
            check(resolver.update(item, ContentValues().apply {
                put(MediaStore.MediaColumns.IS_PENDING, 0)
            }, null, null) == 1)
            // Launching instrumentation restarts its target. Issue the grant after startup.
            runner.sendStatus(2, Bundle().apply { putString("document", item.toString()) })
            Thread.sleep(5_000)
            ActivityScenario.launch(dev.silentbridge.MainActivity::class.java).use { scenario ->
                scenario.onActivity { activity ->
                    activity.startActivity(Intent(Intent.ACTION_SEND).apply {
                        setClassName(target, "$target.MainActivity")
                        type = "application/octet-stream"
                        putExtra(Intent.EXTRA_STREAM, item)
                        clipData = ClipData.newRawUri("fixture", item)
                        addFlags(read or Intent.FLAG_ACTIVITY_NEW_TASK)
                    })
                }
            }
            Thread.sleep(6_000)
            context.revokeUriPermission(item, read)
            runner.sendStatus(2, Bundle().apply { putString("revoked", "true") })
            Thread.sleep(5_000)
            checkNotNull(resolver.openInputStream(item)).use { check(it.readBytes().size == 128) }
        } finally {
            check(resolver.delete(item, null, null) == 1)
        }
    }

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
