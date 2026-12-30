using SilentBridge.Core.Sharing;

namespace SilentBridge.App.Tray;

public sealed record ActiveTransferNotification(
    string TransferId,
    string DisplayName,
    ulong BytesCompleted,
    ulong TotalBytes,
    string StatusText
);

public sealed record PeerAutoAcceptPolicy(
    bool Enabled,
    ulong? MaxBytesPerTransfer
);

/// <summary>
/// Quiet Windows tray session controller (cross-target-checkable headless model).
/// - Manual acceptance is the default.
/// - Optional per-peer auto-accept limit is immediately revocable.
/// - ZERO reconnect popups (suppressed unconditionally).
/// - AT MOST 1 active transfer notification slot (replaces in place, cleared on stop/complete).
/// - ZERO idle polling timers when quiescent.
/// Authority: plan.md §5.1, HANDOFF.md G3 3.1 & 3.3, research/constraint-review.md F06, F07, F14.
/// </summary>
public sealed class TrayHost
{
    private readonly object _gate = new();
    private readonly Dictionary<string, PeerAutoAcceptPolicy> _policies = new(StringComparer.Ordinal);
    private readonly Outbox _outbox;

    private ActiveTransferNotification? _activeNotification;
    private int _suppressedReconnectPopups;
    private bool _isWindowOpen;

    public bool IsWindowOpen
    {
        get { lock (_gate) return _isWindowOpen; }
    }

    public ActiveTransferNotification? ActiveNotification
    {
        get { lock (_gate) return _activeNotification; }
    }

    public int ActiveNotificationCount
    {
        get { lock (_gate) return _activeNotification is null ? 0 : 1; }
    }

    public int SuppressedReconnectPopupCount
    {
        get { lock (_gate) return _suppressedReconnectPopups; }
    }

    /// <summary>Idle design guarantee: zero background timers or polling loops.</summary>
    public int ActiveIdleTimerCount => 0;

    public TrayHost(Outbox outbox)
    {
        ArgumentNullException.ThrowIfNull(outbox);
        _outbox = outbox;
    }

    public void OpenWindow()
    {
        lock (_gate) _isWindowOpen = true;
    }

    public void CloseWindow()
    {
        lock (_gate) _isWindowOpen = false;
    }

    public PeerAutoAcceptPolicy GetAutoAcceptPolicy(string peerId)
    {
        lock (_gate)
        {
            return _policies.TryGetValue(peerId, out var policy)
                ? policy
                : new PeerAutoAcceptPolicy(Enabled: false, MaxBytesPerTransfer: null);
        }
    }

    public void SetAutoAcceptPolicy(string peerId, ulong maxBytesPerTransfer)
    {
        if (string.IsNullOrWhiteSpace(peerId)) throw new ArgumentException("PeerId cannot be empty.", nameof(peerId));
        lock (_gate)
        {
            _policies[peerId] = new PeerAutoAcceptPolicy(Enabled: true, MaxBytesPerTransfer: maxBytesPerTransfer);
        }
        _outbox.RestoreAutoReceiptConsent(peerId);
    }

    public void RevokeAutoAccept(string peerId)
    {
        lock (_gate)
        {
            _policies[peerId] = new PeerAutoAcceptPolicy(Enabled: false, MaxBytesPerTransfer: null);
        }
        _outbox.RevokeAutoReceiptConsent(peerId);
    }

    /// <summary>
    /// Quiet desktop rule (G3 3.3): never show reconnect popups or toast storms.
    /// Always returns <see langword="false"/>.
    /// </summary>
    public bool TryShowReconnectPopup(string peerId, int attemptNumber)
    {
        lock (_gate)
        {
            _suppressedReconnectPopups++;
            return false;
        }
    }

    /// <summary>
    /// Updates the single active transfer notification slot (never stacks multiple notifications).
    /// </summary>
    public void UpdateActiveTransferNotification(string transferId, string displayName, ulong bytesCompleted, ulong totalBytes, string statusText)
    {
        lock (_gate)
        {
            _activeNotification = new ActiveTransferNotification(transferId, displayName, bytesCompleted, totalBytes, statusText);
        }
    }

    public void ClearTransferNotification(string? transferId = null)
    {
        lock (_gate)
        {
            if (transferId is null || _activeNotification?.TransferId == transferId)
            {
                _activeNotification = null;
            }
        }
    }
}
