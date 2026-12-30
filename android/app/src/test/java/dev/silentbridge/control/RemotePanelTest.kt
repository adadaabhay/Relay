package dev.silentbridge.control

import dev.silentbridge.protocol.ControlContinuousInput
import dev.silentbridge.protocol.ControlDiscreteCommand
import dev.silentbridge.protocol.ControlState
import dev.silentbridge.protocol.DiscreteAction
import dev.silentbridge.protocol.InputEventKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RemotePanelTest {

    private fun activeSession(
        qualified: Boolean = false,
        granted: Boolean = false,
        approved: Boolean = true,
        unlocked: Boolean = true,
        connected: Boolean = true,
        focused: Boolean = true,
        queued: Boolean = false,
        expiresAt: Long = 10_000L,
    ) = RemoteControlSession(
        sessionId = "ctl-1",
        targetLabel = "Lab PC",
        state = ControlState.CONTROL_ACTIVE,
        pcApproved = approved,
        pcUnlocked = unlocked,
        connected = connected,
        foregroundFocused = focused,
        queued = queued,
        expiresAtUtcMs = expiresAt,
        continuousInputQualified = qualified,
        continuousGranted = granted,
    )

    @Test
    fun blocksDiscreteAndContinuousWhenUnapprovedQueuedLockedDisconnectedOrExpired() {
        val ctl = RemoteControlController()
        val cmd = ControlDiscreteCommand("ctl-1", DiscreteAction.ACTION_PLAY_PAUSE, 1_000uL)

        assertTrue(ctl.applyDiscrete(activeSession(approved = false), cmd, 1_000L) is ApplyInputResult.Paused)
        assertTrue(ctl.applyDiscrete(activeSession(queued = true), cmd, 1_000L) is ApplyInputResult.Paused)
        assertTrue(ctl.applyDiscrete(activeSession(unlocked = false), cmd, 1_000L) is ApplyInputResult.Paused)
        assertTrue(ctl.applyDiscrete(activeSession(connected = false), cmd, 1_000L) is ApplyInputResult.Paused)
        assertTrue(ctl.applyDiscrete(activeSession(focused = false), cmd, 1_000L) is ApplyInputResult.Paused)
        assertTrue(ctl.applyDiscrete(activeSession(expiresAt = 500L), cmd, 1_000L) is ApplyInputResult.Paused)

        // Approved, unlocked, connected, focused, unexpired discrete action succeeds.
        assertTrue(ctl.applyDiscrete(activeSession(), cmd, 1_000L) is ApplyInputResult.Applied)
    }

    @Test
    fun continuousInputWithheldUnlessQualifiedAndReleasesAllHeldOnDrop() {
        val ctl = RemoteControlController()
        val pressCtrl = ControlContinuousInput("ctl-1", InputEventKind.INPUT_KEY, 0, 0, 17u, pressed = true, sentAtUtcMs = 1_000uL)
        val pressMouse = ControlContinuousInput("ctl-1", InputEventKind.INPUT_MOUSE_BUTTON, 0, 0, 1u, pressed = true, sentAtUtcMs = 1_001uL)

        // Withheld by default when unqualified.
        val withheld = ctl.apply(activeSession(qualified = false, granted = true), pressCtrl, 1_000L)
        assertTrue(withheld is ApplyInputResult.Paused)
        assertEquals(0, ctl.heldCount)

        // Qualified + granted tracks held keys & buttons.
        val qSession = activeSession(qualified = true, granted = true)
        assertTrue(ctl.apply(qSession, pressCtrl, 1_000L) is ApplyInputResult.Applied)
        assertTrue(ctl.apply(qSession, pressMouse, 1_001L) is ApplyInputResult.Applied)
        assertEquals(2, ctl.heldCount)

        // Disconnect / lock / background immediately clears ALL held inputs with zero stuck keys.
        val drop = ctl.apply(activeSession(qualified = true, granted = true, connected = false), pressCtrl, 1_002L)
        assertTrue(drop is ApplyInputResult.Paused)
        assertEquals(2, (drop as ApplyInputResult.Paused).releasedHeldInputs)
        assertEquals(0, ctl.heldCount)

        // Explicit release-all also succeeds cleanly.
        val rel = ctl.apply(qSession, ControlContinuousInput("ctl-1", InputEventKind.INPUT_RELEASE_ALL), 1_003L)
        assertTrue(rel is ApplyInputResult.Applied && rel.releaseAllEmitted)
    }
}
