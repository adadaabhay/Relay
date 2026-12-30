package dev.silentbridge.probe

import android.widget.Button
import androidx.test.ext.junit.rules.ActivityScenarioRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainActivityUiTest {
    @get:Rule
    val scenarioRule = ActivityScenarioRule(MainActivity::class.java)

    @Test
    fun primaryActionButtonsExistWithStableIds() {
        scenarioRule.scenario.onActivity { activity ->
            val ids = listOf(R.id.btn_send, R.id.btn_accept, R.id.btn_stop, R.id.btn_verify)
            for (id in ids) {
                val button = activity.findViewById<Button>(id)
                assertNotNull("Missing button for id=$id", button)
                assertTrue("Button should be clickable for id=$id", button.isClickable)
            }
        }
    }
}
