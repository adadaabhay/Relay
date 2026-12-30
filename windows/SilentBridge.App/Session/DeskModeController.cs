using SilentBridge.App.Sharing;
using SilentBridge.Core.Browse;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;

namespace SilentBridge.App.Session;

public sealed record DeskTerminationSummary(
    DeskState NewState,
    string Reason,
    IReadOnlyList<string> RevokedBrowseGrantIds,
    bool TextOffersExpired,
    IReadOnlyList<string> PreservedActiveTransferIds
);

/// <summary>
/// Manages explicit, time-bounded Desk mode wired to <see cref="SessionStateMachine"/>.
/// When Desk mode expires, stops, backgrounds, or locks:
/// - Active browse grants and pending in-app text offers terminate immediately.
/// - Independently accepted file transfers RETAIN their own lifecycle untouched.
/// Authority: plan.md §5.3, HANDOFF.md G5 5.2, research/constraint-review.md F06, F14–F16.
/// </summary>
public sealed class DeskModeController
{
    private readonly object _gate = new();
    private readonly SharedRoot _sharedRoot;
    private readonly TextHandoff _textHandoff;
    private readonly TimeProvider _time;

    private DeskState _state = DeskState.DeskInactive;
    private ulong _expiresAtUtcMs;
    private readonly HashSet<string> _deskBrowseGrants = new(StringComparer.Ordinal);
    private readonly HashSet<string> _acceptedFileTransfers = new(StringComparer.Ordinal);

    public DeskState State { get { lock (_gate) return _state; } }
    public ulong ExpiresAtUtcMs { get { lock (_gate) return _expiresAtUtcMs; } }
    public bool IsActive { get { lock (_gate) return _state == DeskState.DeskActive; } }

    public DeskModeController(SharedRoot sharedRoot, TextHandoff textHandoff, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(sharedRoot);
        ArgumentNullException.ThrowIfNull(textHandoff);
        _sharedRoot = sharedRoot;
        _textHandoff = textHandoff;
        _time = timeProvider ?? TimeProvider.System;
    }

    public (SessionContext NextSession, DeskModeState WireState) Start(SessionContext session, TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero || duration > TimeSpan.FromHours(8))
        {
            throw new ArgumentOutOfRangeException(nameof(duration), "Desk mode duration must be in (0, 8 hours].");
        }

        ulong expiresMs = (ulong)_time.GetUtcNow().Add(duration).ToUnixTimeMilliseconds();
        var (nextSession, _) = SessionStateMachine.Transition(session, new SessionEvent.DeskModeStarted(expiresMs));

        lock (_gate)
        {
            _state = DeskState.DeskActive;
            _expiresAtUtcMs = expiresMs;
        }

        return (nextSession, new DeskModeState(DeskState.DeskActive, expiresMs, "Desk mode started."));
    }

    public void TrackDeskBrowseGrant(string grantId)
    {
        lock (_gate) _deskBrowseGrants.Add(grantId);
    }

    /// <summary>
    /// Registers an accepted file transfer whose lifecycle is independent of Desk mode expiry.
    /// </summary>
    public void TrackAcceptedFileTransfer(string transferId)
    {
        lock (_gate) _acceptedFileTransfers.Add(transferId);
    }

    public void CompleteAcceptedFileTransfer(string transferId)
    {
        lock (_gate) _acceptedFileTransfers.Remove(transferId);
    }

    public DeskTerminationSummary? CheckExpiry(ref SessionContext session)
    {
        ulong nowMs = (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        bool expired;
        lock (_gate)
        {
            expired = _state == DeskState.DeskActive && nowMs >= _expiresAtUtcMs;
        }
        if (!expired) return null;

        var (next, _) = SessionStateMachine.Transition(session, new SessionEvent.DeskModeExpired());
        session = next;
        return TerminateInternal(DeskState.DeskExpired, "Desk mode expired.");
    }

    public DeskTerminationSummary Stop(ref SessionContext session, string reason = "Stopped by user.")
    {
        var (next, _) = SessionStateMachine.Transition(session, new SessionEvent.DeskModeExpired());
        session = next;
        return TerminateInternal(DeskState.DeskStopped, reason);
    }

    public DeskTerminationSummary OnBackgrounded(ref SessionContext session) =>
        Stop(ref session, "App backgrounded; Desk mode ended.");

    public DeskTerminationSummary OnLocked(ref SessionContext session) =>
        Stop(ref session, "Device locked; Desk mode ended.");

    private DeskTerminationSummary TerminateInternal(DeskState newState, string reason)
    {
        string[] grantsToRevoke;
        string[] preservedTransfers;
        lock (_gate)
        {
            _state = newState;
            _expiresAtUtcMs = 0;
            grantsToRevoke = _deskBrowseGrants.ToArray();
            _deskBrowseGrants.Clear();
            preservedTransfers = _acceptedFileTransfers.ToArray();
        }

        foreach (string grantId in grantsToRevoke)
        {
            _sharedRoot.RevokeGrant(grantId, reason);
        }
        _textHandoff.ExpireAllOffers();

        return new DeskTerminationSummary(
            NewState: newState,
            Reason: reason,
            RevokedBrowseGrantIds: grantsToRevoke,
            TextOffersExpired: true,
            PreservedActiveTransferIds: preservedTransfers);
    }
}
