package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.IncompatibleReason
import dev.silentbridge.protocol.NegotiationResult

enum class SessionStatus {
    IDLE,
    RESOLVING,
    CONNECTING,
    NEGOTIATING,
    AUTHENTICATED,
    SUSPENDED,
    RETRY_WAIT,
    STOPPED,
    REVOKED,
}

enum class CloseReason {
    USER_STOP,
    LINK_LOST,
    STALLED_TIMEOUT,
    HANDSHAKE_FAILED,
    INCOMPATIBLE_VERSION,
    AUTH_FAILED,
    PEER_SLEEPING,
    REVOKED,
    RETRY_BUDGET_EXHAUSTED,
}

data class SessionState(
    val status: SessionStatus = SessionStatus.IDLE,
    val peerId: String? = null,
    val episodeId: Long = 0L,
    /** Persisted retry budget counter across Android worker rescheduling (F07). */
    val episodeAttempts: Int = 0,
    val activeRetryTimerScheduled: Boolean = false,
    val activeStallTimerScheduled: Boolean = false,
    val selectedEndpoint: EndpointAddress? = null,
    val agreedSession: NegotiationResult.AgreedSession? = null,
    val lastCloseReason: CloseReason? = null,
    val detail: String = "",
) {
    val hasActiveTimers: Boolean
        get() = activeRetryTimerScheduled || activeStallTimerScheduled
}

sealed interface SessionEvent {
    data class StartSession(
        val peerId: String,
        val userEndpoint: EndpointAddress? = null,
    ) : SessionEvent

    data class EndpointResolved(val endpoint: EndpointAddress) : SessionEvent
    data object ResolveFailed : SessionEvent
    data object TransportConnected : SessionEvent
    data class TransportFailed(val detail: String = "") : SessionEvent
    data class NegotiationSucceeded(val agreed: NegotiationResult.AgreedSession) : SessionEvent
    data class NegotiationFailed(val reason: IncompatibleReason, val detail: String = "") : SessionEvent
    data object AuthenticationFailed : SessionEvent

    /** Only payload progress resets the stall timer (F07). */
    data class PayloadProgress(val bytesAdvanced: ULong) : SessionEvent

    /** Ping/Pong and other control frames MUST NOT reset the stalled-stream timer. */
    data object ControlFrameReceived : SessionEvent
    data object StallTimeout : SessionEvent

    data class LinkLost(val detail: String = "") : SessionEvent
    data class PeerSuspended(val detail: String = "") : SessionEvent
    data class NetworkChanged(val detail: String = "") : SessionEvent

    /** Fired strictly by the single retry owner timer. */
    data class RetryTimerFired(val episodeId: Long, val attempt: Int) : SessionEvent

    data object UserStop : SessionEvent
    data class PeerRevoked(val peerId: String) : SessionEvent

    /** Clears REVOKED only after a brand-new out-of-band pairing succeeds. */
    data class ResetAfterFreshPair(val peerId: String) : SessionEvent
}

sealed interface SessionEffect {
    data class ResolveEndpoint(val peerId: String, val userEndpoint: EndpointAddress?) : SessionEffect
    data class OpenTransport(val peerId: String, val endpoint: EndpointAddress) : SessionEffect
    data object StartHandshake : SessionEffect
    data class CloseTransport(val reason: CloseReason) : SessionEffect
    data class ScheduleRetryTimer(val episodeId: Long, val attempt: Int, val delayMs: Long) : SessionEffect
    data object CancelRetryTimer : SessionEffect
    data class ResetStallTimer(val timeoutSeconds: Int) : SessionEffect
    data object CancelStallTimer : SessionEffect
    data class InvalidatePeerGrants(val peerId: String) : SessionEffect
    data class NotifyUser(val message: String) : SessionEffect
}

/**
 * Pure, deterministic session state machine (G1 1.3, F04, F05, F07).
 *
 * transition(state, event) -> Pair<nextState, effects>
 *
 * Guarantees:
 * - Single retry owner (only this machine emits ScheduleRetryTimer).
 * - At most MAX_RECONNECT_ATTEMPTS (4) automatic reconnect attempts per episode.
 * - Duplicate network callbacks do not reset or multiply retry timers.
 * - Ping/Pong control frames never reset stalled-stream timeout.
 * - Zero timers while IDLE, STOPPED, REVOKED, or after retry budget exhaustion.
 * - Immediate teardown and permanent rejection after PeerRevoked until fresh pairing.
 */
object SessionStateMachine {

    fun computeRetryDelayMs(attempt: Int): Long {
        val clamped = attempt.coerceIn(1, BridgeConstants.MAX_RECONNECT_ATTEMPTS)
        return 1_000L shl (clamped - 1) // 1s, 2s, 4s, 8s
    }

    fun transition(state: SessionState, event: SessionEvent): Pair<SessionState, List<SessionEffect>> {
        // Offline revocation dominates every non-fresh-pair event.
        if (event is SessionEvent.PeerRevoked) {
            val targetPeer = state.peerId ?: event.peerId
            if (state.peerId == null || state.peerId == event.peerId) {
                val effects = ArrayList<SessionEffect>()
                if (state.activeRetryTimerScheduled) effects.add(SessionEffect.CancelRetryTimer)
                if (state.activeStallTimerScheduled) effects.add(SessionEffect.CancelStallTimer)
                if (state.status != SessionStatus.IDLE && state.status != SessionStatus.STOPPED && state.status != SessionStatus.REVOKED) {
                    effects.add(SessionEffect.CloseTransport(CloseReason.REVOKED))
                }
                effects.add(SessionEffect.InvalidatePeerGrants(targetPeer))
                effects.add(SessionEffect.NotifyUser("Peer revoked; session closed"))
                return state.copy(
                    status = SessionStatus.REVOKED,
                    activeRetryTimerScheduled = false,
                    activeStallTimerScheduled = false,
                    agreedSession = null,
                    lastCloseReason = CloseReason.REVOKED,
                    detail = "peer revoked",
                ) to effects
            }
            return state to emptyList()
        }

        if (state.status == SessionStatus.REVOKED) {
            return if (event is SessionEvent.ResetAfterFreshPair && event.peerId == state.peerId) {
                SessionState(status = SessionStatus.IDLE, peerId = event.peerId) to emptyList()
            } else {
                state to listOf(SessionEffect.NotifyUser("Rejected: peer is revoked"))
            }
        }

        // Explicit user Stop always wins and schedules zero timers.
        if (event is SessionEvent.UserStop) {
            val effects = ArrayList<SessionEffect>()
            if (state.activeRetryTimerScheduled) effects.add(SessionEffect.CancelRetryTimer)
            if (state.activeStallTimerScheduled) effects.add(SessionEffect.CancelStallTimer)
            if (state.status in setOf(
                    SessionStatus.CONNECTING,
                    SessionStatus.NEGOTIATING,
                    SessionStatus.AUTHENTICATED,
                    SessionStatus.SUSPENDED,
                )
            ) {
                effects.add(SessionEffect.CloseTransport(CloseReason.USER_STOP))
            }
            return state.copy(
                status = SessionStatus.STOPPED,
                activeRetryTimerScheduled = false,
                activeStallTimerScheduled = false,
                agreedSession = null,
                lastCloseReason = CloseReason.USER_STOP,
                detail = "stopped by user",
            ) to effects
        }

        return when (state.status) {
            SessionStatus.IDLE, SessionStatus.STOPPED -> when (event) {
                is SessionEvent.StartSession -> {
                    val nextEpisode = state.episodeId + 1L
                    val nextState = SessionState(
                        status = SessionStatus.RESOLVING,
                        peerId = event.peerId,
                        episodeId = nextEpisode,
                        episodeAttempts = 0, // Explicit user session starts a fresh episode.
                        selectedEndpoint = event.userEndpoint,
                    )
                    nextState to listOf(SessionEffect.ResolveEndpoint(event.peerId, event.userEndpoint))
                }
                // Zero idle work: ignore network/retry/stall events when IDLE or STOPPED.
                else -> state to emptyList()
            }

            SessionStatus.RESOLVING -> when (event) {
                is SessionEvent.EndpointResolved -> {
                    val peerId = state.peerId ?: return state to emptyList()
                    state.copy(
                        status = SessionStatus.CONNECTING,
                        selectedEndpoint = event.endpoint,
                    ) to listOf(SessionEffect.OpenTransport(peerId, event.endpoint))
                }
                is SessionEvent.ResolveFailed -> scheduleRetryOrExhaust(state, CloseReason.LINK_LOST, "endpoint unreachable")
                is SessionEvent.LinkLost -> scheduleRetryOrExhaust(state, CloseReason.LINK_LOST, event.detail)
                else -> state to emptyList()
            }

            SessionStatus.CONNECTING -> when (event) {
                is SessionEvent.TransportConnected -> state.copy(
                    status = SessionStatus.NEGOTIATING,
                ) to listOf(SessionEffect.StartHandshake)
                is SessionEvent.TransportFailed -> scheduleRetryOrExhaust(state, CloseReason.LINK_LOST, event.detail)
                is SessionEvent.LinkLost -> scheduleRetryOrExhaust(state, CloseReason.LINK_LOST, event.detail)
                is SessionEvent.PeerSuspended -> state.copy(
                    status = SessionStatus.SUSPENDED,
                    activeStallTimerScheduled = false,
                    lastCloseReason = CloseReason.PEER_SLEEPING,
                    detail = event.detail,
                ) to listOf(SessionEffect.CloseTransport(CloseReason.PEER_SLEEPING))
                else -> state to emptyList()
            }

            SessionStatus.NEGOTIATING -> when (event) {
                is SessionEvent.NegotiationSucceeded -> state.copy(
                    status = SessionStatus.AUTHENTICATED,
                    agreedSession = event.agreed,
                    activeRetryTimerScheduled = false,
                    activeStallTimerScheduled = true,
                    lastCloseReason = null,
                    detail = "authenticated",
                ) to listOf(
                    SessionEffect.CancelRetryTimer,
                    SessionEffect.ResetStallTimer(BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS),
                )
                is SessionEvent.NegotiationFailed -> {
                    // Incompatible major/limits will not fix themselves via retries.
                    state.copy(
                        status = SessionStatus.STOPPED,
                        activeRetryTimerScheduled = false,
                        activeStallTimerScheduled = false,
                        lastCloseReason = CloseReason.INCOMPATIBLE_VERSION,
                        detail = "${event.reason}: ${event.detail}",
                    ) to listOf(
                        SessionEffect.CloseTransport(CloseReason.INCOMPATIBLE_VERSION),
                        SessionEffect.NotifyUser("Incompatible peer: ${event.reason}"),
                    )
                }
                is SessionEvent.AuthenticationFailed -> {
                    // Never auto-retry failed peer identity authentication.
                    state.copy(
                        status = SessionStatus.STOPPED,
                        activeRetryTimerScheduled = false,
                        activeStallTimerScheduled = false,
                        lastCloseReason = CloseReason.AUTH_FAILED,
                        detail = "peer authentication failed",
                    ) to listOf(
                        SessionEffect.CloseTransport(CloseReason.AUTH_FAILED),
                        SessionEffect.NotifyUser("Authentication failed"),
                    )
                }
                is SessionEvent.LinkLost -> scheduleRetryOrExhaust(state, CloseReason.HANDSHAKE_FAILED, event.detail)
                is SessionEvent.TransportFailed -> scheduleRetryOrExhaust(state, CloseReason.HANDSHAKE_FAILED, event.detail)
                else -> state to emptyList()
            }

            SessionStatus.AUTHENTICATED -> when (event) {
                is SessionEvent.PayloadProgress -> state.copy(
                    activeStallTimerScheduled = true,
                ) to listOf(SessionEffect.ResetStallTimer(BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS))

                // Control frames (Ping/Pong) MUST NOT reset stall timeout (F07).
                is SessionEvent.ControlFrameReceived -> state to emptyList()

                is SessionEvent.StallTimeout -> scheduleRetryOrExhaust(
                    state,
                    CloseReason.STALLED_TIMEOUT,
                    "no payload progress within ${BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS}s",
                    closeTransport = true,
                )
                is SessionEvent.LinkLost -> scheduleRetryOrExhaust(
                    state,
                    CloseReason.LINK_LOST,
                    event.detail,
                    closeTransport = true,
                )
                is SessionEvent.NetworkChanged -> scheduleRetryOrExhaust(
                    state,
                    CloseReason.LINK_LOST,
                    "network changed: ${event.detail}",
                    closeTransport = true,
                )
                is SessionEvent.PeerSuspended -> state.copy(
                    status = SessionStatus.SUSPENDED,
                    activeStallTimerScheduled = false,
                    agreedSession = null,
                    lastCloseReason = CloseReason.PEER_SLEEPING,
                    detail = event.detail,
                ) to listOf(
                    SessionEffect.CancelStallTimer,
                    SessionEffect.CloseTransport(CloseReason.PEER_SLEEPING),
                )
                else -> state to emptyList()
            }

            SessionStatus.SUSPENDED -> when (event) {
                is SessionEvent.NetworkChanged -> scheduleRetryOrExhaust(state, CloseReason.PEER_SLEEPING, event.detail)
                is SessionEvent.StartSession -> {
                    val nextEpisode = state.episodeId + 1L
                    SessionState(
                        status = SessionStatus.RESOLVING,
                        peerId = event.peerId,
                        episodeId = nextEpisode,
                        episodeAttempts = 0,
                        selectedEndpoint = event.userEndpoint,
                    ) to listOf(SessionEffect.ResolveEndpoint(event.peerId, event.userEndpoint))
                }
                else -> state to emptyList()
            }

            SessionStatus.RETRY_WAIT -> when (event) {
                is SessionEvent.RetryTimerFired -> {
                    // Ignore stale timers from a previous episode or duplicate attempt.
                    if (event.episodeId != state.episodeId || event.attempt != state.episodeAttempts) {
                        state to emptyList()
                    } else {
                        val peerId = state.peerId ?: return state to emptyList()
                        state.copy(
                            status = SessionStatus.RESOLVING,
                            activeRetryTimerScheduled = false,
                        ) to listOf(SessionEffect.ResolveEndpoint(peerId, state.selectedEndpoint))
                    }
                }
                // Duplicate network callbacks / link-lost events while waiting MUST NOT
                // reset or multiply retry timers (F07).
                is SessionEvent.NetworkChanged,
                is SessionEvent.LinkLost,
                is SessionEvent.TransportFailed -> state to emptyList()

                is SessionEvent.StartSession -> {
                    val nextEpisode = state.episodeId + 1L
                    val effects = mutableListOf<SessionEffect>()
                    if (state.activeRetryTimerScheduled) effects.add(SessionEffect.CancelRetryTimer)
                    effects.add(SessionEffect.ResolveEndpoint(event.peerId, event.userEndpoint))
                    SessionState(
                        status = SessionStatus.RESOLVING,
                        peerId = event.peerId,
                        episodeId = nextEpisode,
                        episodeAttempts = 0,
                        selectedEndpoint = event.userEndpoint,
                    ) to effects
                }
                else -> state to emptyList()
            }

            SessionStatus.REVOKED -> state to emptyList()
        }
    }

    private fun scheduleRetryOrExhaust(
        state: SessionState,
        reason: CloseReason,
        detail: String,
        closeTransport: Boolean = false,
    ): Pair<SessionState, List<SessionEffect>> {
        val effects = ArrayList<SessionEffect>()
        if (state.activeStallTimerScheduled) {
            effects.add(SessionEffect.CancelStallTimer)
        }
        if (closeTransport) {
            effects.add(SessionEffect.CloseTransport(reason))
        }

        if (state.episodeAttempts >= BridgeConstants.MAX_RECONNECT_ATTEMPTS) {
            if (state.activeRetryTimerScheduled) {
                effects.add(SessionEffect.CancelRetryTimer)
            }
            effects.add(SessionEffect.NotifyUser("Reconnect limit (${BridgeConstants.MAX_RECONNECT_ATTEMPTS}) reached; retry manually"))
            return state.copy(
                status = SessionStatus.STOPPED,
                activeRetryTimerScheduled = false,
                activeStallTimerScheduled = false,
                agreedSession = null,
                lastCloseReason = CloseReason.RETRY_BUDGET_EXHAUSTED,
                detail = detail,
            ) to effects
        }

        val nextAttempt = state.episodeAttempts + 1
        val delayMs = computeRetryDelayMs(nextAttempt)
        effects.add(SessionEffect.ScheduleRetryTimer(state.episodeId, nextAttempt, delayMs))
        return state.copy(
            status = SessionStatus.RETRY_WAIT,
            episodeAttempts = nextAttempt,
            activeRetryTimerScheduled = true,
            activeStallTimerScheduled = false,
            agreedSession = null,
            lastCloseReason = reason,
            detail = detail,
        ) to effects
    }
}
