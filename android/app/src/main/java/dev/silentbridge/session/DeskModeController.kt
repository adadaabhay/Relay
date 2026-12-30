package dev.silentbridge.session

import dev.silentbridge.protocol.DeskState

data class DeskModeSnapshot(
    val state: DeskState = DeskState.DESK_INACTIVE,
    val expiresAtUtcMs: Long? = null,
    val reason: String = "",
)

data class DeskTransitionResult(
    val snapshot: DeskModeSnapshot,
    val expiredBrowseGrants: Boolean,
    val expiredTextOffers: Boolean,
    /** Independently accepted file transfers MUST retain their own lifecycle (G5 5.2). */
    val activeFileTransfersPreserved: Boolean = true,
)

/**
 * Explicit, time-bounded Desk mode lifecycle controller (G5 5.2, F06, F14–F16).
 *
 * When Desk mode expires, stops, backgrounds, or locks:
 * - Browse grants and text offers expire immediately.
 * - Any independently accepted file transfer retains its own lifecycle untouched.
 */
class DeskModeController {
    var snapshot: DeskModeSnapshot = DeskModeSnapshot()
        private set

    @Synchronized
    fun start(durationMs: Long, nowUtcMs: Long): DeskTransitionResult {
        require(durationMs > 0L) { "Desk mode durationMs must be > 0" }
        snapshot = DeskModeSnapshot(
            state = DeskState.DESK_ACTIVE,
            expiresAtUtcMs = nowUtcMs + durationMs,
            reason = "started by user",
        )
        return DeskTransitionResult(snapshot, expiredBrowseGrants = false, expiredTextOffers = false)
    }

    @Synchronized
    fun stop(reason: String = "stopped by user"): DeskTransitionResult =
        end(DeskState.DESK_STOPPED, reason)

    @Synchronized
    fun onBackgrounded(): DeskTransitionResult =
        if (snapshot.state == DeskState.DESK_ACTIVE) {
            end(DeskState.DESK_EXPIRED, "app backgrounded")
        } else {
            DeskTransitionResult(snapshot, expiredBrowseGrants = false, expiredTextOffers = false)
        }

    @Synchronized
    fun onDeviceLocked(): DeskTransitionResult =
        if (snapshot.state == DeskState.DESK_ACTIVE) {
            end(DeskState.DESK_EXPIRED, "device locked")
        } else {
            DeskTransitionResult(snapshot, expiredBrowseGrants = false, expiredTextOffers = false)
        }

    @Synchronized
    fun checkExpiry(nowUtcMs: Long): DeskTransitionResult {
        val exp = snapshot.expiresAtUtcMs
        return if (snapshot.state == DeskState.DESK_ACTIVE && exp != null && nowUtcMs >= exp) {
            end(DeskState.DESK_EXPIRED, "visible timer expired")
        } else {
            DeskTransitionResult(snapshot, expiredBrowseGrants = false, expiredTextOffers = false)
        }
    }

    @Synchronized
    fun isActive(nowUtcMs: Long): Boolean {
        val exp = snapshot.expiresAtUtcMs
        return snapshot.state == DeskState.DESK_ACTIVE && (exp == null || nowUtcMs < exp)
    }

    private fun end(newState: DeskState, reason: String): DeskTransitionResult {
        snapshot = DeskModeSnapshot(state = newState, expiresAtUtcMs = null, reason = reason)
        return DeskTransitionResult(
            snapshot = snapshot,
            expiredBrowseGrants = true,
            expiredTextOffers = true,
            activeFileTransfersPreserved = true,
        )
    }
}
