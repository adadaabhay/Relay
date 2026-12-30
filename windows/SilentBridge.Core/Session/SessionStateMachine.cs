using System.Net;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Session;

public enum SessionState
{
    Idle = 0,
    Resolving = 1,
    Connecting = 2,
    Negotiating = 3,
    Authenticated = 4,
    Suspended = 5,
    RetryWait = 6,
    Stopped = 7,
    Revoked = 8,
}

public sealed record RememberedRoute(
    string PeerId,
    string Host,
    int Port,
    long LastSucceededUtcMs
);

public interface IEndpointResolver
{
    Task<IPEndPoint?> ResolveAsync(
        string peerId,
        IPEndPoint? userSelectedEndpoint,
        IReadOnlyList<RememberedRoute> rememberedRoutes,
        CancellationToken cancellationToken);
}

public interface IBoundedDiscovery
{
    Task<IReadOnlyList<IPEndPoint>> DiscoverOnceAsync(
        string peerId,
        TimeSpan timeout,
        CancellationToken cancellationToken);
}

public sealed record SessionContext(
    SessionState State,
    string? PeerId = null,
    IPEndPoint? ActiveEndpoint = null,
    int ReconnectAttempts = 0,
    int MaxReconnectAttempts = BridgeConstants.MaxReconnectAttempts,
    bool HasActiveRetryTimer = false,
    bool HasActiveStallTimer = false,
    bool IsRevoked = false,
    ulong? DeskExpiresAtUtcMs = null,
    long? LastPayloadProgressUtcMs = null,
    int IgnoredDuplicateCallbacks = 0
);

public abstract record SessionEvent
{
    public sealed record StartConnect(string PeerId, IPEndPoint? UserEndpoint = null) : SessionEvent;
    public sealed record EndpointResolved(IPEndPoint Endpoint) : SessionEvent;
    public sealed record ResolveFailed(string Reason) : SessionEvent;
    public sealed record TcpTlsConnected(IPEndPoint Endpoint) : SessionEvent;
    public sealed record NegotiationSucceeded(NegotiationResult.AgreedSession Session) : SessionEvent;
    public sealed record NegotiationFailed(IncompatibleReason Reason, string Detail) : SessionEvent;
    public sealed record AuthenticationFailed(AuthDenyReason Reason, string Detail) : SessionEvent;
    public sealed record VerifiedPayloadProgress(long UtcMs) : SessionEvent;
    public sealed record ControlKeepaliveReceived(long UtcMs) : SessionEvent;
    public sealed record StalledStreamTimeout : SessionEvent;
    public sealed record LinkLost(string Reason) : SessionEvent;
    public sealed record NetworkChanged(string Summary) : SessionEvent;
    public sealed record SystemSleeping(string Reason) : SessionEvent;
    public sealed record SystemWoke : SessionEvent;
    public sealed record RetryTimerFired : SessionEvent;
    public sealed record UserStop : SessionEvent;
    public sealed record UserRetry : SessionEvent;
    public sealed record PeerRevoked(string PeerId) : SessionEvent;
    public sealed record FreshPairingCompleted(string PeerId) : SessionEvent;
    public sealed record DeskModeStarted(ulong ExpiresAtUtcMs) : SessionEvent;
    public sealed record DeskModeExpired : SessionEvent;
}

public abstract record SessionEffect
{
    public sealed record ResolveEndpoint(string PeerId, IPEndPoint? UserEndpoint) : SessionEffect;
    public sealed record ConnectTcpTls(IPEndPoint Endpoint) : SessionEffect;
    public sealed record SendHello : SessionEffect;
    public sealed record StartRetryTimer(int AttemptNumber, TimeSpan Delay) : SessionEffect;
    public sealed record CancelRetryTimer : SessionEffect;
    public sealed record StartStallTimer(TimeSpan Timeout) : SessionEffect;
    public sealed record CancelStallTimer : SessionEffect;
    public sealed record Disconnect(string Reason) : SessionEffect;
    public sealed record InvalidateGrants(string PeerId) : SessionEffect;
    public sealed record ExpireDeskOffers : SessionEffect;
    public sealed record NotifyStateChanged(SessionState Previous, SessionState Next) : SessionEffect;
    public sealed record ReportError(string Reason) : SessionEffect;
}

/// <summary>
/// Pure, deterministic session state machine with a single retry owner, strict reconnect cap
/// (<see cref="BridgeConstants.MaxReconnectAttempts"/> = 4), zero polling while idle/stopped/revoked,
/// independent stalled-stream timeout, and immediate revocation teardown.
/// Authority: plan.md §3.2, HANDOFF.md G1 1.3, research/constraint-review.md F04, F05, F07.
/// </summary>
public static class SessionStateMachine
{
    public static TimeSpan ComputeBackoff(int attemptNumber)
    {
        // Exponential backoff bounded cleanly: 1s, 2s, 4s, 8s (attempts 1..4).
        int clamped = Math.Clamp(attemptNumber, 1, BridgeConstants.MaxReconnectAttempts);
        return TimeSpan.FromSeconds(1 << (clamped - 1));
    }

    public static (SessionContext NextState, IReadOnlyList<SessionEffect> Effects) Transition(
        SessionContext ctx,
        SessionEvent evt)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        ArgumentNullException.ThrowIfNull(evt);

        var effects = new List<SessionEffect>();

        // Global highest-priority event: offline or remote revocation immediately kills everything.
        if (evt is SessionEvent.PeerRevoked revoked)
        {
            if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
            if (ctx.HasActiveStallTimer) effects.Add(new SessionEffect.CancelStallTimer());
            effects.Add(new SessionEffect.InvalidateGrants(revoked.PeerId));
            effects.Add(new SessionEffect.Disconnect("Peer revoked."));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Revoked));
            return (ctx with
            {
                State = SessionState.Revoked,
                PeerId = revoked.PeerId,
                IsRevoked = true,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
                ActiveEndpoint = null,
                DeskExpiresAtUtcMs = null,
            }, effects);
        }

        // Only explicit fresh pairing clears Revoked state.
        if (ctx.State == SessionState.Revoked || ctx.IsRevoked)
        {
            if (evt is SessionEvent.FreshPairingCompleted paired)
            {
                effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Idle));
                return (new SessionContext(SessionState.Idle, PeerId: paired.PeerId), effects);
            }

            effects.Add(new SessionEffect.ReportError("Session is revoked; fresh pairing is required."));
            return (ctx, effects);
        }

        // Explicit user Stop always wins and cancels every timer cleanly.
        if (evt is SessionEvent.UserStop)
        {
            if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
            if (ctx.HasActiveStallTimer) effects.Add(new SessionEffect.CancelStallTimer());
            if (ctx.State is SessionState.Connecting or SessionState.Negotiating or SessionState.Authenticated or SessionState.Suspended)
            {
                effects.Add(new SessionEffect.Disconnect("Stopped by user."));
            }
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Stopped));
            return (ctx with
            {
                State = SessionState.Stopped,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
                ActiveEndpoint = null,
            }, effects);
        }

        // Desk mode lifecycle applies while authenticated.
        if (evt is SessionEvent.DeskModeStarted deskStart && ctx.State == SessionState.Authenticated)
        {
            return (ctx with { DeskExpiresAtUtcMs = deskStart.ExpiresAtUtcMs }, effects);
        }

        if (evt is SessionEvent.DeskModeExpired)
        {
            if (ctx.DeskExpiresAtUtcMs.HasValue)
            {
                effects.Add(new SessionEffect.ExpireDeskOffers());
                return (ctx with { DeskExpiresAtUtcMs = null }, effects);
            }
            return (ctx, effects);
        }

        // Control keepalives NEVER reset the stalled-stream timer or retry budget (F07).
        if (evt is SessionEvent.ControlKeepaliveReceived)
        {
            return (ctx, effects);
        }

        // Verified payload progress resets the reconnect episode counter and stall timer.
        if (evt is SessionEvent.VerifiedPayloadProgress progress && ctx.State == SessionState.Authenticated)
        {
            effects.Add(new SessionEffect.StartStallTimer(TimeSpan.FromSeconds(BridgeConstants.StalledStreamTimeoutSeconds)));
            return (ctx with
            {
                ReconnectAttempts = 0,
                LastPayloadProgressUtcMs = progress.UtcMs,
                HasActiveStallTimer = true,
            }, effects);
        }

        return ctx.State switch
        {
            SessionState.Idle => HandleIdle(ctx, evt, effects),
            SessionState.Stopped => HandleStopped(ctx, evt, effects),
            SessionState.Resolving => HandleResolving(ctx, evt, effects),
            SessionState.Connecting => HandleConnecting(ctx, evt, effects),
            SessionState.Negotiating => HandleNegotiating(ctx, evt, effects),
            SessionState.Authenticated => HandleAuthenticated(ctx, evt, effects),
            SessionState.Suspended => HandleSuspended(ctx, evt, effects),
            SessionState.RetryWait => HandleRetryWait(ctx, evt, effects),
            _ => (ctx, effects),
        };
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleIdle(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects)
    {
        if (evt is SessionEvent.StartConnect start)
        {
            var nextState = start.UserEndpoint is not null ? SessionState.Connecting : SessionState.Resolving;
            if (start.UserEndpoint is not null)
            {
                effects.Add(new SessionEffect.ConnectTcpTls(start.UserEndpoint));
            }
            else
            {
                effects.Add(new SessionEffect.ResolveEndpoint(start.PeerId, null));
            }
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, nextState));
            return (ctx with
            {
                State = nextState,
                PeerId = start.PeerId,
                ActiveEndpoint = start.UserEndpoint,
                ReconnectAttempts = 0,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
            }, effects);
        }

        // Idle state ignores duplicate network callbacks / timers — zero polling.
        if (evt is SessionEvent.NetworkChanged)
        {
            return (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects);
        }

        return (ctx, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleStopped(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects)
    {
        // Only explicit user action restarts a stopped session (zero auto-retry after cap or Stop).
        if (evt is SessionEvent.UserRetry && ctx.PeerId is not null)
        {
            effects.Add(new SessionEffect.ResolveEndpoint(ctx.PeerId, ctx.ActiveEndpoint));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Resolving));
            return (ctx with
            {
                State = SessionState.Resolving,
                ReconnectAttempts = 0,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
            }, effects);
        }

        if (evt is SessionEvent.StartConnect start)
        {
            return HandleIdle(ctx with { State = SessionState.Idle }, start, effects);
        }

        if (evt is SessionEvent.NetworkChanged or SessionEvent.RetryTimerFired or SessionEvent.SystemWoke)
        {
            return (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects);
        }

        return (ctx, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleResolving(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects) => evt switch
    {
        SessionEvent.EndpointResolved resolved => TransitionToConnecting(ctx, resolved.Endpoint, effects),
        SessionEvent.ResolveFailed fail => ScheduleRetryOrStop(ctx, fail.Reason, effects),
        SessionEvent.SystemSleeping => EnterSuspended(ctx, effects),
        SessionEvent.NetworkChanged => (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects),
        _ => (ctx, effects),
    };

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleConnecting(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects) => evt switch
    {
        SessionEvent.TcpTlsConnected connected => TransitionToNegotiating(ctx, connected.Endpoint, effects),
        SessionEvent.LinkLost lost => ScheduleRetryOrStop(ctx, lost.Reason, effects),
        SessionEvent.AuthenticationFailed authFail => StopWithError(ctx, authFail.Detail, effects),
        SessionEvent.SystemSleeping => EnterSuspended(ctx, effects),
        SessionEvent.NetworkChanged => (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects),
        _ => (ctx, effects),
    };

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleNegotiating(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects) => evt switch
    {
        SessionEvent.NegotiationSucceeded => TransitionToAuthenticated(ctx, effects),
        SessionEvent.NegotiationFailed fail => StopWithError(ctx, $"Incompatible session: {fail.Reason} ({fail.Detail})", effects),
        SessionEvent.LinkLost lost => ScheduleRetryOrStop(ctx, lost.Reason, effects),
        SessionEvent.SystemSleeping => EnterSuspended(ctx, effects),
        _ => (ctx, effects),
    };

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleAuthenticated(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects) => evt switch
    {
        SessionEvent.StalledStreamTimeout => ScheduleRetryOrStop(ctx, "Payload stream stalled past timeout.", effects, disconnect: true),
        SessionEvent.LinkLost lost => ScheduleRetryOrStop(ctx, lost.Reason, effects, disconnect: true),
        SessionEvent.NetworkChanged changed => ScheduleRetryOrStop(ctx, $"Network changed: {changed.Summary}", effects, disconnect: true),
        SessionEvent.SystemSleeping => EnterSuspended(ctx, effects),
        _ => (ctx, effects),
    };

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleSuspended(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects)
    {
        if (evt is SessionEvent.SystemWoke)
        {
            if (ctx.PeerId is null)
            {
                effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Idle));
                return (ctx with { State = SessionState.Idle }, effects);
            }

            effects.Add(new SessionEffect.ResolveEndpoint(ctx.PeerId, ctx.ActiveEndpoint));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Resolving));
            return (ctx with
            {
                State = SessionState.Resolving,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
            }, effects);
        }

        if (evt is SessionEvent.NetworkChanged or SessionEvent.LinkLost or SessionEvent.RetryTimerFired)
        {
            return (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects);
        }

        return (ctx, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) HandleRetryWait(
        SessionContext ctx, SessionEvent evt, List<SessionEffect> effects)
    {
        if (evt is SessionEvent.RetryTimerFired)
        {
            if (ctx.PeerId is null)
            {
                effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Stopped));
                return (ctx with { State = SessionState.Stopped, HasActiveRetryTimer = false }, effects);
            }
            effects.Add(new SessionEffect.ResolveEndpoint(ctx.PeerId, ctx.ActiveEndpoint));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Resolving));
            return (ctx with { State = SessionState.Resolving, HasActiveRetryTimer = false }, effects);
        }

        // Single retry owner: duplicate NetworkChanged / LinkLost NEVER spawn extra timers or reset budget.
        if (evt is SessionEvent.NetworkChanged or SessionEvent.LinkLost)
        {
            return (ctx with { IgnoredDuplicateCallbacks = ctx.IgnoredDuplicateCallbacks + 1 }, effects);
        }

        if (evt is SessionEvent.SystemSleeping)
        {
            return EnterSuspended(ctx, effects);
        }

        if (evt is SessionEvent.UserRetry && ctx.PeerId is not null)
        {
            if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
            effects.Add(new SessionEffect.ResolveEndpoint(ctx.PeerId, ctx.ActiveEndpoint));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Resolving));
            return (ctx with
            {
                State = SessionState.Resolving,
                ReconnectAttempts = 0,
                HasActiveRetryTimer = false,
            }, effects);
        }

        return (ctx, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) TransitionToConnecting(
        SessionContext ctx, IPEndPoint endpoint, List<SessionEffect> effects)
    {
        effects.Add(new SessionEffect.ConnectTcpTls(endpoint));
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Connecting));
        return (ctx with { State = SessionState.Connecting, ActiveEndpoint = endpoint }, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) TransitionToNegotiating(
        SessionContext ctx, IPEndPoint endpoint, List<SessionEffect> effects)
    {
        effects.Add(new SessionEffect.SendHello());
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Negotiating));
        return (ctx with { State = SessionState.Negotiating, ActiveEndpoint = endpoint }, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) TransitionToAuthenticated(
        SessionContext ctx, List<SessionEffect> effects)
    {
        // Note: ReconnectAttempts is intentionally NOT reset here — only VerifiedPayloadProgress
        // or explicit UserRetry resets the episode budget (prevents handshake-only reset loops, F07).
        effects.Add(new SessionEffect.StartStallTimer(TimeSpan.FromSeconds(BridgeConstants.StalledStreamTimeoutSeconds)));
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Authenticated));
        return (ctx with { State = SessionState.Authenticated, HasActiveStallTimer = true, HasActiveRetryTimer = false }, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) EnterSuspended(
        SessionContext ctx, List<SessionEffect> effects)
    {
        if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
        if (ctx.HasActiveStallTimer) effects.Add(new SessionEffect.CancelStallTimer());
        if (ctx.State is SessionState.Connecting or SessionState.Negotiating or SessionState.Authenticated)
        {
            effects.Add(new SessionEffect.Disconnect("System entering sleep."));
        }
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Suspended));
        return (ctx with { State = SessionState.Suspended, HasActiveRetryTimer = false, HasActiveStallTimer = false }, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) ScheduleRetryOrStop(
        SessionContext ctx, string reason, List<SessionEffect> effects, bool disconnect = false)
    {
        if (ctx.HasActiveStallTimer) effects.Add(new SessionEffect.CancelStallTimer());
        if (disconnect) effects.Add(new SessionEffect.Disconnect(reason));

        if (ctx.ReconnectAttempts >= ctx.MaxReconnectAttempts)
        {
            if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
            effects.Add(new SessionEffect.ReportError($"Reconnect cap ({ctx.MaxReconnectAttempts}) reached: {reason}"));
            effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Stopped));
            return (ctx with
            {
                State = SessionState.Stopped,
                HasActiveRetryTimer = false,
                HasActiveStallTimer = false,
            }, effects);
        }

        int nextAttempt = ctx.ReconnectAttempts + 1;
        effects.Add(new SessionEffect.StartRetryTimer(nextAttempt, ComputeBackoff(nextAttempt)));
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.RetryWait));
        return (ctx with
        {
            State = SessionState.RetryWait,
            ReconnectAttempts = nextAttempt,
            HasActiveRetryTimer = true,
            HasActiveStallTimer = false,
        }, effects);
    }

    private static (SessionContext, IReadOnlyList<SessionEffect>) StopWithError(
        SessionContext ctx, string reason, List<SessionEffect> effects)
    {
        if (ctx.HasActiveRetryTimer) effects.Add(new SessionEffect.CancelRetryTimer());
        if (ctx.HasActiveStallTimer) effects.Add(new SessionEffect.CancelStallTimer());
        effects.Add(new SessionEffect.Disconnect(reason));
        effects.Add(new SessionEffect.ReportError(reason));
        effects.Add(new SessionEffect.NotifyStateChanged(ctx.State, SessionState.Stopped));
        return (ctx with
        {
            State = SessionState.Stopped,
            HasActiveRetryTimer = false,
            HasActiveStallTimer = false,
        }, effects);
    }
}
