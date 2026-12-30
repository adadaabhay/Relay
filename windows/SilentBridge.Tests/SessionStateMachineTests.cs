using System.Net;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using Xunit;

namespace SilentBridge.Tests;

public sealed class SessionStateMachineTests
{
    private static readonly IPEndPoint Ep = new(IPAddress.Loopback, 42424);
    private static readonly NegotiationResult.AgreedSession Agreed = new(
        1, 0, [CapabilityFlag.CapFileTransfer, CapabilityFlag.CapResume],
        BridgeConstants.DefaultChunkBytes, BridgeConstants.MaxWindowBytes, false);

    [Fact]
    public void TwentyAuthorizedReconnections_AfterSleepAndNetworkChange_AllRecoverCleanly()
    {
        var ctx = new SessionContext(SessionState.Idle);
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.StartConnect("peer-1", Ep));
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.TcpTlsConnected(Ep));
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.NegotiationSucceeded(Agreed));
        Assert.Equal(SessionState.Authenticated, ctx.State);

        for (int i = 0; i < 20; i++)
        {
            if (i % 2 == 0)
            {
                (ctx, var sleepFx) = SessionStateMachine.Transition(ctx, new SessionEvent.SystemSleeping("S0"));
                Assert.Equal(SessionState.Suspended, ctx.State);
                Assert.False(ctx.HasActiveRetryTimer);
                Assert.False(ctx.HasActiveStallTimer);
                Assert.Contains(sleepFx, fx => fx is SessionEffect.Disconnect);

                (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.SystemWoke());
                Assert.Equal(SessionState.Resolving, ctx.State);
            }
            else
            {
                (ctx, var netFx) = SessionStateMachine.Transition(ctx, new SessionEvent.NetworkChanged($"wifi-{i}"));
                Assert.Equal(SessionState.RetryWait, ctx.State);
                Assert.Contains(netFx, fx => fx is SessionEffect.StartRetryTimer);

                (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.RetryTimerFired());
                Assert.Equal(SessionState.Resolving, ctx.State);
            }

            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.EndpointResolved(Ep));
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.TcpTlsConnected(Ep));
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.NegotiationSucceeded(Agreed));
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.VerifiedPayloadProgress(1000L + i));

            Assert.Equal(SessionState.Authenticated, ctx.State);
            Assert.Equal(0, ctx.ReconnectAttempts);
        }
    }

    [Fact]
    public void RetryCap_IsFourAttempts_AndHandshakeWithoutProgressDoesNotResetBudget()
    {
        var ctx = new SessionContext(SessionState.Idle);
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.StartConnect("peer-1", Ep));

        for (int attempt = 1; attempt <= BridgeConstants.MaxReconnectAttempts; attempt++)
        {
            (ctx, var fx) = SessionStateMachine.Transition(ctx, new SessionEvent.LinkLost($"drop-{attempt}"));
            Assert.Equal(SessionState.RetryWait, ctx.State);
            Assert.Equal(attempt, ctx.ReconnectAttempts);
            Assert.Equal(1, fx.OfType<SessionEffect.StartRetryTimer>().Count());

            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.RetryTimerFired());
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.EndpointResolved(Ep));
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.TcpTlsConnected(Ep));
            // Handshake succeeds without verified payload progress -> budget MUST NOT reset (F07).
            (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.NegotiationSucceeded(Agreed));
            Assert.Equal(attempt, ctx.ReconnectAttempts);
        }

        // 5th drop stops cleanly with zero active timers.
        (ctx, var finalFx) = SessionStateMachine.Transition(ctx, new SessionEvent.LinkLost("drop-5"));
        Assert.Equal(SessionState.Stopped, ctx.State);
        Assert.False(ctx.HasActiveRetryTimer);
        Assert.False(ctx.HasActiveStallTimer);
        Assert.DoesNotContain(finalFx, fx => fx is SessionEffect.StartRetryTimer);
    }

    [Fact]
    public void SingleRetryOwner_DuplicateNetworkCallbacksDoNotMultiplyTimers()
    {
        var ctx = new SessionContext(SessionState.Idle);
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.StartConnect("peer-1", Ep));
        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.LinkLost("initial"));
        Assert.Equal(SessionState.RetryWait, ctx.State);
        Assert.Equal(1, ctx.ReconnectAttempts);

        for (int i = 0; i < 20; i++)
        {
            (ctx, var fx) = SessionStateMachine.Transition(ctx, new SessionEvent.NetworkChanged($"dup-{i}"));
            Assert.Equal(SessionState.RetryWait, ctx.State);
            Assert.Equal(1, ctx.ReconnectAttempts);
            Assert.DoesNotContain(fx, f => f is SessionEffect.StartRetryTimer);
        }

        Assert.Equal(20, ctx.IgnoredDuplicateCallbacks);
    }

    [Fact]
    public void IdleAndStopped_HaveZeroPollingTimers()
    {
        var idle = new SessionContext(SessionState.Idle);
        var (afterNet, netFx) = SessionStateMachine.Transition(idle, new SessionEvent.NetworkChanged("wifi"));
        Assert.Equal(SessionState.Idle, afterNet.State);
        Assert.False(afterNet.HasActiveRetryTimer);
        Assert.False(afterNet.HasActiveStallTimer);
        Assert.Empty(netFx);

        var (stopped, stopFx) = SessionStateMachine.Transition(
            new SessionContext(SessionState.Authenticated, "peer-1", Ep, HasActiveStallTimer: true),
            new SessionEvent.UserStop());
        Assert.Equal(SessionState.Stopped, stopped.State);
        Assert.False(stopped.HasActiveRetryTimer);
        Assert.False(stopped.HasActiveStallTimer);
        Assert.Contains(stopFx, f => f is SessionEffect.CancelStallTimer);
    }

    [Fact]
    public void StalledStreamTimeout_FiresEvenAfterControlKeepalives()
    {
        var ctx = new SessionContext(SessionState.Authenticated, "peer-1", Ep, HasActiveStallTimer: true);
        (ctx, var kaFx) = SessionStateMachine.Transition(ctx, new SessionEvent.ControlKeepaliveReceived(100));
        Assert.Empty(kaFx);

        (ctx, var stallFx) = SessionStateMachine.Transition(ctx, new SessionEvent.StalledStreamTimeout());
        Assert.Equal(SessionState.RetryWait, ctx.State);
        Assert.Contains(stallFx, f => f is SessionEffect.Disconnect);
        Assert.Contains(stallFx, f => f is SessionEffect.StartRetryTimer);
    }

    [Fact]
    public void Revocation_BlocksAllReconnectsUntilFreshPairing()
    {
        var ctx = new SessionContext(SessionState.Authenticated, "peer-1", Ep, HasActiveStallTimer: true);
        (ctx, var revFx) = SessionStateMachine.Transition(ctx, new SessionEvent.PeerRevoked("peer-1"));
        Assert.Equal(SessionState.Revoked, ctx.State);
        Assert.True(ctx.IsRevoked);
        Assert.False(ctx.HasActiveRetryTimer);
        Assert.False(ctx.HasActiveStallTimer);
        Assert.Contains(revFx, f => f is SessionEffect.InvalidateGrants);
        Assert.Contains(revFx, f => f is SessionEffect.Disconnect);

        (ctx, var retryFx) = SessionStateMachine.Transition(ctx, new SessionEvent.UserRetry());
        Assert.Equal(SessionState.Revoked, ctx.State);
        Assert.Contains(retryFx, f => f is SessionEffect.ReportError);

        (ctx, _) = SessionStateMachine.Transition(ctx, new SessionEvent.FreshPairingCompleted("peer-1"));
        Assert.Equal(SessionState.Idle, ctx.State);
        Assert.False(ctx.IsRevoked);
    }
}
