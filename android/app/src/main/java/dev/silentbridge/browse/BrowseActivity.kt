package dev.silentbridge.browse

import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import dev.silentbridge.R

/**
 * Approved-folder picker, paginated browse UI, copy action, and visible PC-pull confirmation
 * screen (G4 4.2, F15). Not exported; launched strictly by explicit user navigation.
 */
class BrowseActivity : AppCompatActivity() {

    private lateinit var statusText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val paddingPx = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            id = R.id.sb_browse_root
            orientation = LinearLayout.VERTICAL
            setPadding(paddingPx, paddingPx, paddingPx, paddingPx)
            contentDescription = A11Y_ROOT
        }

        root.addView(
            TextView(this).apply {
                text = getString(R.string.g4_browse_title)
                textSize = 20f
            },
        )

        statusText = TextView(this).apply {
            id = R.id.sb_browse_status
            contentDescription = A11Y_STATUS
            text = "No folder approved"
        }
        root.addView(statusText)

        root.addView(actionButton(R.id.sb_browse_btn_pick_root, R.string.g4_browse_pick_root, A11Y_PICK_ROOT))
        root.addView(actionButton(R.id.sb_browse_btn_next_page, R.string.g4_browse_next_page, A11Y_NEXT_PAGE))
        root.addView(actionButton(R.id.sb_browse_btn_copy, R.string.g4_browse_copy, A11Y_COPY))
        root.addView(actionButton(R.id.sb_browse_btn_approve_pull, R.string.g4_browse_pull_approve, A11Y_APPROVE_PULL))
        root.addView(actionButton(R.id.sb_browse_btn_decline_pull, R.string.g4_browse_pull_decline, A11Y_DECLINE_PULL))

        setContentView(root)
    }

    private fun actionButton(viewId: Int, labelRes: Int, a11yId: String): Button =
        Button(this).apply {
            id = viewId
            text = getString(labelRes)
            contentDescription = a11yId
            isEnabled = false
        }

    companion object {
        const val A11Y_ROOT = "silentbridge.browse.root"
        const val A11Y_STATUS = "silentbridge.browse.status"
        const val A11Y_PICK_ROOT = "silentbridge.browse.pick_root"
        const val A11Y_NEXT_PAGE = "silentbridge.browse.next_page"
        const val A11Y_COPY = "silentbridge.browse.copy"
        const val A11Y_APPROVE_PULL = "silentbridge.browse.approve_pull"
        const val A11Y_DECLINE_PULL = "silentbridge.browse.decline_pull"
    }
}
