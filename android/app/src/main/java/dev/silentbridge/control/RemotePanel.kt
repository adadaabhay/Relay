package dev.silentbridge.control

import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import dev.silentbridge.R
import dev.silentbridge.protocol.ControlContinuousInput
import dev.silentbridge.protocol.ControlDiscreteCommand
import dev.silentbridge.protocol.ControlState
import dev.silentbridge.protocol.InputEventKind

data class RemoteControlSession(
    val sessionId: String,
    val targetLabel: String,
    val state: ControlState = ControlState.CONTROL_INACTIVE,
    val pcApproved: Boolean = false,
    val pcUnlocked: Boolean = false,
    val connected: Boolean = false,
    val foregroundFocused: Boolean = false,
    val queued: Boolean = false,
    val expiresAtUtcMs: Long = 0L,
    /** G6 6.2 safety gate: continuous input is WITHHELD until hold-and-disconnect tests pass. */
    val continuousInputQualified: Boolean = false,
    val continuousGranted: Boolean = false,
)

sealed interface ApplyInputResult {
    data class Applied(val releaseAllEmitted: Boolean = false) : ApplyInputResult
    data class Paused(val reason: String, val releasedHeldInputs: Int) : ApplyInputResult
}

data class HeldInputKey(
    val kind: InputEventKind,
    val code: UInt,
)

/**
 * Remote control safety & held-input state controller (G6 6.1–6.2, F17).
 *
 * Guarantees:
 * - Zero input when unapproved, queued, locked, disconnected, unfocused, or expired.
 * - Continuous touchpad/keyboard withheld by default unless continuousInputQualified == true.
 * - Tracks every held key/mouse button and emits guaranteed release on pause/stop/disconnect/expiry.
 * - Never replays missed inputs or bypasses OS privilege boundaries.
 */
class RemoteControlController {
    private val heldInputs = LinkedHashSet<HeldInputKey>()

    val heldCount: Int
        @Synchronized get() = heldInputs.size

    @Synchronized
    fun applyDiscrete(
        session: RemoteControlSession,
        command: ControlDiscreteCommand,
        nowUtcMs: Long,
    ): ApplyInputResult {
        val gateReason = checkAuthority(session, nowUtcMs)
        if (gateReason != null) {
            return ApplyInputResult.Paused(gateReason, releaseAllHeldInputs())
        }
        if (command.sessionId != session.sessionId) {
            return ApplyInputResult.Paused("session mismatch", releaseAllHeldInputs())
        }
        return ApplyInputResult.Applied()
    }

    /**
     * G6 6.2 contract:
     * apply(session, input) -> Applied | Paused(reason)
     */
    @Synchronized
    fun apply(
        session: RemoteControlSession,
        input: ControlContinuousInput,
        nowUtcMs: Long,
    ): ApplyInputResult {
        if (input.kind == InputEventKind.INPUT_RELEASE_ALL) {
            releaseAllHeldInputs()
            return ApplyInputResult.Applied(releaseAllEmitted = true)
        }
        val gateReason = checkAuthority(session, nowUtcMs)
        if (gateReason != null) {
            return ApplyInputResult.Paused(gateReason, releaseAllHeldInputs())
        }
        if (input.sessionId != session.sessionId) {
            return ApplyInputResult.Paused("session mismatch", releaseAllHeldInputs())
        }
        if (!session.continuousInputQualified || !session.continuousGranted) {
            return ApplyInputResult.Paused(
                "continuous input withheld until hold-and-disconnect tests qualify",
                releaseAllHeldInputs(),
            )
        }

        if (input.kind == InputEventKind.INPUT_KEY || input.kind == InputEventKind.INPUT_MOUSE_BUTTON) {
            val key = HeldInputKey(input.kind, input.code)
            if (input.pressed) {
                heldInputs.add(key)
            } else {
                heldInputs.remove(key)
            }
        }
        return ApplyInputResult.Applied()
    }

    /** Clears internal held-input tracking and returns count of inputs requiring OS release. */
    @Synchronized
    fun releaseAllHeldInputs(): Int {
        val count = heldInputs.size
        heldInputs.clear()
        return count
    }

    private fun checkAuthority(session: RemoteControlSession, nowUtcMs: Long): String? = when {
        session.queued -> "input blocked while queued"
        !session.pcApproved -> "PC approval required"
        !session.pcUnlocked -> "target PC is locked"
        !session.connected -> "disconnected"
        !session.foregroundFocused -> "control panel unfocused"
        session.state != ControlState.CONTROL_ACTIVE -> "control session inactive (${session.state})"
        nowUtcMs >= session.expiresAtUtcMs -> "control session expired"
        else -> null
    }
}

/**
 * Minimal remote-control panel showing the target PC label and a visible local Stop action (G6).
 * Non-exported; launched strictly inside an active PC-approved session.
 */
class RemotePanelActivity : AppCompatActivity() {

    private lateinit var statusText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val paddingPx = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            id = R.id.sb_control_root
            orientation = LinearLayout.VERTICAL
            setPadding(paddingPx, paddingPx, paddingPx, paddingPx)
            contentDescription = A11Y_ROOT
        }

        root.addView(
            TextView(this).apply {
                id = R.id.sb_control_target
                contentDescription = A11Y_TARGET
                text = "Target: (no approved PC)"
            },
        )

        statusText = TextView(this).apply {
            id = R.id.sb_control_status
            contentDescription = A11Y_STATUS
            text = "Inactive"
        }
        root.addView(statusText)

        root.addView(
            Button(this).apply {
                id = R.id.sb_control_btn_play_pause
                text = getString(R.string.g6_control_play_pause)
                contentDescription = A11Y_PLAY_PAUSE
                isEnabled = false
            },
        )

        root.addView(
            Button(this).apply {
                id = R.id.sb_control_btn_stop
                text = getString(R.string.g6_control_stop)
                contentDescription = A11Y_STOP
                setOnClickListener { finish() }
            },
        )

        setContentView(root)
    }

    companion object {
        const val A11Y_ROOT = "silentbridge.control.root"
        const val A11Y_TARGET = "silentbridge.control.target"
        const val A11Y_STATUS = "silentbridge.control.status"
        const val A11Y_PLAY_PAUSE = "silentbridge.control.play_pause"
        const val A11Y_STOP = "silentbridge.control.stop"
    }
}
