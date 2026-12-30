package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.CapabilityFlag
import dev.silentbridge.protocol.NegotiationResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionStateMachineTest {

    private val agreed = NegotiationResult.AgreedSession(
        agreedMajor = 1u,
        agreedMinor = 0u,
        agreedCapabilities = setOf(CapabilityFlag.CAP_FILE_TRANSFER, CapabilityFlag.CAP_RESUME),
        agreedChunkBytes = BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt(),
        agreedWindowBytes = BridgeConstants.MAX_WINDOW_BYTES.toUInt(),
    )
    private val ep = EndpointAddress("192.0.2.10", 50123)

    private fun connectAndAuthenticate(initial: SessionState): SessionState {
        var s = initial
        s = SessionStateMachine.transition(s, SessionEvent.EndpointResolved(ep)).first
        assertEquals(SessionStatus.CONNECTING, s.status)
        s = SessionStateMachine.transition(s, SessionEvent.TransportConnected).first
        assertEquals(SessionStatus.NEGOTIATING, s.status)
        s = SessionStateMachine.transition(s, SessionEvent.NegotiationSucceeded(agreed)).first
        assertEquals(SessionStatus.AUTHENTICATED, s.status)
        return s
    }

    @Test
    fun twentyAuthorizedReconnectionsAfterSleepAndNetworkChange() {
        var state = SessionStateMachine.transition(
            SessionState(),
            SessionEvent.StartSession("peer-1", ep),
        ).first
        state = connectAndAuthenticate(state)

        repeat(20) { cycle ->
            val evt = if (cycle % 2 == 0) {
                SessionEvent.PeerSuspended("sleep-$cycle")
            } else {
                SessionEvent.NetworkChanged("net-$cycle")
            }
            val (afterDrop, dropEffects) = SessionStateMachine.transition(state, evt)
            assertTrue(dropEffects.any { it is SessionEffect.CloseTransport })

            if (cycle % 2 == 0) {
                assertEquals(SessionStatus.SUSPENDED, afterDrop.status)
                // Authorized wake triggers fresh session.
                state = SessionStateMachine.transition(afterDrop, SessionEvent.StartSession("peer-1", ep)).first
            } else {
                assertEquals(SessionStatus.RETRY_WAIT, afterDrop.status)
                val timer = dropEffects.filterIsInstance<SessionEffect.ScheduleRetryTimer>().single()
                state = SessionStateMachine.transition(
                    afterDrop,
                    SessionEvent.RetryTimerFired(timer.episodeId, timer.attempt),
                ).first
            }
            state = connectAndAuthenticate(state)
        }
        assertEquals(SessionStatus.AUTHENTICATED, state.status)
    }

    @Test
    fun retryCapFourWithDuplicateNetworkCallbacksAndSingleRetryOwner() {
        var state = SessionStateMachine.transition(
            SessionState(),
            SessionEvent.StartSession("peer-1", ep),
        ).first

        var scheduledTimers = 0
        repeat(BridgeConstants.MAX_RECONNECT_ATTEMPTS) { expectedAttemptIdx ->
            val expectedAttempt = expectedAttemptIdx + 1
            val (waiting, effects) = SessionStateMachine.transition(state, SessionEvent.ResolveFailed)
            assertEquals(SessionStatus.RETRY_WAIT, waiting.status)
            assertEquals(expectedAttempt, waiting.episodeAttempts)
            val timers = effects.filterIsInstance<SessionEffect.ScheduleRetryTimer>()
            assertEquals("single retry owner must emit exactly 1 timer", 1, timers.size)
            scheduledTimers++

            // Flood 20 duplicate network callbacks while waiting: zero extra timers, budget unchanged.
            var flooded = waiting
            repeat(20) {
                val (next, floodEffects) = SessionStateMachine.transition(flooded, SessionEvent.NetworkChanged("dup-$it"))
                assertEquals(waiting.episodeAttempts, next.episodeAttempts)
                assertTrue(floodEffects.isEmpty())
                flooded = next
            }

            // Fire the single owned timer.
            val t = timers.single()
            state = SessionStateMachine.transition(flooded, SessionEvent.RetryTimerFired(t.episodeId, t.attempt)).first
            assertEquals(SessionStatus.RESOLVING, state.status)
        }

        assertEquals(BridgeConstants.MAX_RECONNECT_ATTEMPTS, scheduledTimers)

        // Fifth failure stops with zero timers scheduled.
        val (exhausted, exhaustEffects) = SessionStateMachine.transition(state, SessionEvent.ResolveFailed)
        assertEquals(SessionStatus.STOPPED, exhausted.status)
        assertEquals(CloseReason.RETRY_BUDGET_EXHAUSTED, exhausted.lastCloseReason)
        assertFalse(exhausted.hasActiveTimers)
        assertTrue(exhaustEffects.none { it is SessionEffect.ScheduleRetryTimer })
    }

    @Test
    fun zeroIdlePollingAndUserStopStaysStopped() {
        val idle = SessionState()
        assertFalse(idle.hasActiveTimers)
        val (afterNet, netEffects) = SessionStateMachine.transition(idle, SessionEvent.NetworkChanged("wifi"))
        assertEquals(SessionStatus.IDLE, afterNet.status)
        assertTrue(netEffects.isEmpty())

        var active = SessionStateMachine.transition(idle, SessionEvent.StartSession("peer-1", ep)).first
        active = connectAndAuthenticate(active)

        val (stopped, stopEffects) = SessionStateMachine.transition(active, SessionEvent.UserStop)
        assertEquals(SessionStatus.STOPPED, stopped.status)
        assertFalse(stopped.hasActiveTimers)
        assertTrue(stopEffects.any { it is SessionEffect.CloseTransport })
        assertTrue(stopEffects.any { it is SessionEffect.CancelStallTimer })

        // Subsequent network changes never restart a user-stopped session.
        val (stillStopped, moreEffects) = SessionStateMachine.transition(stopped, SessionEvent.NetworkChanged("reconnect"))
        assertEquals(SessionStatus.STOPPED, stillStopped.status)
        assertTrue(moreEffects.isEmpty())
    }

    @Test
    fun stalledStreamIgnoresPingPongControlFrames() {
        var active = SessionStateMachine.transition(SessionState(), SessionEvent.StartSession("peer-1", ep)).first
        active = connectAndAuthenticate(active)

        val (_, ctrlEffects) = SessionStateMachine.transition(active, SessionEvent.ControlFrameReceived)
        assertTrue("Ping/Pong must not reset stall timer", ctrlEffects.isEmpty())

        val (_, progressEffects) = SessionStateMachine.transition(active, SessionEvent.PayloadProgress(1024uL))
        assertTrue(progressEffects.any { it is SessionEffect.ResetStallTimer })

        val (afterStall, stallEffects) = SessionStateMachine.transition(active, SessionEvent.StallTimeout)
        assertEquals(SessionStatus.RETRY_WAIT, afterStall.status)
        assertEquals(CloseReason.STALLED_TIMEOUT, afterStall.lastCloseReason)
        assertTrue(stallEffects.any { it is SessionEffect.CloseTransport })
        assertTrue(stallEffects.any { it is SessionEffect.ScheduleRetryTimer })
    }

    @Test
    fun revocationClosesImmediatelyAndRejectsReconnectUntilFreshPair() {
        var active = SessionStateMachine.transition(SessionState(), SessionEvent.StartSession("peer-1", ep)).first
        active = connectAndAuthenticate(active)

        val (revoked, revokeEffects) = SessionStateMachine.transition(active, SessionEvent.PeerRevoked("peer-1"))
        assertEquals(SessionStatus.REVOKED, revoked.status)
        assertFalse(revoked.hasActiveTimers)
        assertTrue(revokeEffects.any { it is SessionEffect.CloseTransport })
        assertTrue(revokeEffects.any { it is SessionEffect.InvalidatePeerGrants })

        // Attempting StartSession while revoked is rejected.
        val (stillRevoked, rejectEffects) = SessionStateMachine.transition(revoked, SessionEvent.StartSession("peer-1", ep))
        assertEquals(SessionStatus.REVOKED, stillRevoked.status)
        assertTrue(rejectEffects.none { it is SessionEffect.ResolveEndpoint || it is SessionEffect.OpenTransport })

        // Fresh pairing explicitly clears REVOKED back to IDLE.
        val (reset, _) = SessionStateMachine.transition(stillRevoked, SessionEvent.ResetAfterFreshPair("peer-1"))
        assertEquals(SessionStatus.IDLE, reset.status)
    }

    @Test
    fun endpointResolverPrefersUserSelectedThenRememberedThenDiscovery() {
        val store = InMemoryTrustStore()
        val remembered = EndpointAddress("192.0.2.20", 5000)
        val userEp = EndpointAddress("192.0.2.10", 5000)
        val discovered = EndpointAddress("192.0.2.30", 5000)
        store.put(TrustRecord("peer-1", "a".repeat(64), 1L, rememberedEndpoints = listOf(remembered)))

        var discoveryCalled = 0
        val discovery = object : EndpointDiscovery {
            override fun discoverOnce(peerId: String, timeoutMs: Long): List<EndpointAddress> {
                discoveryCalled++
                return listOf(discovered)
            }
        }

        val withUser = EndpointResolver.resolve("peer-1", userEp, store, discovery)
        assertEquals(EndpointSource.USER_SELECTED, withUser.first().source)
        assertEquals(0, discoveryCalled)

        val withRemembered = EndpointResolver.resolve("peer-1", null, store, discovery)
        assertEquals(EndpointSource.REMEMBERED, withRemembered.first().source)
        assertEquals(0, discoveryCalled)

        val withDiscovery = EndpointResolver.resolve("peer-2", null, store, discovery)
        assertEquals(EndpointSource.DISCOVERED, withDiscovery.first().source)
        assertEquals(1, discoveryCalled)
    }
}
