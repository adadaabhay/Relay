package dev.silentbridge

import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import dev.silentbridge.session.SessionState
import dev.silentbridge.session.SessionStatus

/**
 * Minimal G1 placeholder screen built with framework views (no Compose, no layout bloat).
 * Exposes stable resource and accessibility IDs for later UI automation.
 * No background work or network polling is started on launch.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val paddingPx = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            id = R.id.sb_root
            orientation = LinearLayout.VERTICAL
            setPadding(paddingPx, paddingPx, paddingPx, paddingPx)
            contentDescription = A11Y_ROOT
        }

        val titleText = TextView(this).apply {
            text = getString(R.string.g1_placeholder_title)
            textSize = 20f
        }
        root.addView(titleText)

        statusText = TextView(this).apply {
            id = R.id.sb_status_text
            text = getString(R.string.g1_status_idle)
            contentDescription = A11Y_STATUS
        }
        root.addView(statusText)

        root.addView(createActionButton(R.id.sb_btn_pair_code, R.string.g1_action_pair_code, A11Y_PAIR_CODE))
        root.addView(createActionButton(R.id.sb_btn_pair_qr, R.string.g1_action_pair_qr, A11Y_PAIR_QR))
        root.addView(createActionButton(R.id.sb_btn_connect, R.string.g1_action_connect, A11Y_CONNECT))
        root.addView(createActionButton(R.id.sb_btn_stop, R.string.g1_action_stop, A11Y_STOP))
        root.addView(createActionButton(R.id.sb_btn_revoke, R.string.g1_action_revoke, A11Y_REVOKE))

        setContentView(root)
        renderStatus(SessionState())
    }

    private fun createActionButton(viewId: Int, labelRes: Int, a11yId: String): Button =
        Button(this).apply {
            id = viewId
            text = getString(labelRes)
            contentDescription = a11yId
            isEnabled = false // G1 UI wiring follows physical device G0 sign-off.
        }

    fun renderStatus(state: SessionState) {
        val label = when (state.status) {
            SessionStatus.IDLE -> getString(R.string.g1_status_idle)
            else -> "${state.status.name} (attempts=${state.episodeAttempts})"
        }
        statusText.text = label
    }

    companion object {
        const val A11Y_ROOT = "silentbridge.main.root"
        const val A11Y_STATUS = "silentbridge.main.status"
        const val A11Y_PAIR_CODE = "silentbridge.action.pair_code"
        const val A11Y_PAIR_QR = "silentbridge.action.pair_qr"
        const val A11Y_CONNECT = "silentbridge.action.connect"
        const val A11Y_STOP = "silentbridge.action.stop"
        const val A11Y_REVOKE = "silentbridge.action.revoke"
    }
}
