using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;

namespace SilentBridge.Core.Sharing;

public enum OfferResolutionState
{
    Waiting = 0,
    NeedsPermission = 1,
    Ready = 2,
    Canceled = 3,
    AlreadyCommitted = 4,
}

public sealed record OfferResolution(
    OfferResolutionState State,
    string OfferId,
    string Diagnosis,
    string? TransferId = null,
    Receipt? Receipt = null
);

public sealed record QueuedOffer(
    string OfferId,
    string PeerId,
    string PeerFingerprintHex,
    string DisplayName,
    ulong TotalBytes,
    string ExpectedManifestSha256Hex,
    string LocalSourceRef,
    long CreatedAtUtcMs,
    bool AutoReceiptRequested = false,
    bool IsCanceled = false,
    bool CancelPendingOnline = false,
    string? AcceptedTransferId = null,
    Receipt? CommittedReceipt = null
);

public sealed record AcceptOfferResult(
    bool Accepted,
    string TransferId,
    bool WasDuplicateClick,
    string Diagnosis
);

/// <summary>
/// Outbound share offer queue and resolution engine.
/// - Double-click Accept is strictly idempotent (one transfer ID, one destination).
/// - Offline queuing NEVER wakes a dormant phone and NEVER reports "Delivered".
/// - Interrupted/offline cancel reports "Checking status" until resolved online.
/// - Detects changed queued files, stale peer identities, per-peer inbox limits,
///   and revoked automatic-receipt consent.
/// Authority: plan.md §5.1, HANDOFF.md G3 3.2, research/constraint-review.md F04, F07, F13, F14.
/// </summary>
public sealed class Outbox
{
    private readonly object _gate = new();
    private readonly Dictionary<string, QueuedOffer> _offers = new(StringComparer.Ordinal);
    private readonly HashSet<string> _revokedAutoReceiptPeers = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;

    public Outbox(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    public QueuedOffer Enqueue(
        string offerId,
        string peerId,
        string peerFingerprintHex,
        string displayName,
        ulong totalBytes,
        string expectedManifestSha256Hex,
        string localSourceRef,
        bool autoReceiptRequested = false)
    {
        if (string.IsNullOrWhiteSpace(offerId)) throw new ArgumentException("OfferId cannot be empty.", nameof(offerId));
        if (string.IsNullOrWhiteSpace(peerId)) throw new ArgumentException("PeerId cannot be empty.", nameof(peerId));

        lock (_gate)
        {
            if (_offers.TryGetValue(offerId, out var existing))
            {
                return existing;
            }

            var offer = new QueuedOffer(
                OfferId: offerId,
                PeerId: peerId,
                PeerFingerprintHex: peerFingerprintHex.Trim().ToLowerInvariant(),
                DisplayName: displayName,
                TotalBytes: totalBytes,
                ExpectedManifestSha256Hex: expectedManifestSha256Hex.Trim().ToLowerInvariant(),
                LocalSourceRef: localSourceRef,
                CreatedAtUtcMs: _time.GetUtcNow().ToUnixTimeMilliseconds(),
                AutoReceiptRequested: autoReceiptRequested);

            _offers[offerId] = offer;
            return offer;
        }
    }

    public QueuedOffer? GetOffer(string offerId)
    {
        lock (_gate)
        {
            return _offers.TryGetValue(offerId, out var offer) ? offer : null;
        }
    }

    /// <summary>
    /// Idempotent Accept handling double-taps/double-clicks: always returns the same
    /// transfer ID and creates at most one destination reservation.
    /// </summary>
    public AcceptOfferResult Accept(string offerId, string newTransferId)
    {
        lock (_gate)
        {
            if (!_offers.TryGetValue(offerId, out var offer))
            {
                return new AcceptOfferResult(false, string.Empty, false, "Offer not found.");
            }
            if (offer.CommittedReceipt is not null)
            {
                return new AcceptOfferResult(true, offer.AcceptedTransferId ?? newTransferId, true, "Already delivered; no resend needed.");
            }
            if (offer.IsCanceled)
            {
                return new AcceptOfferResult(false, string.Empty, false, "Offer was canceled.");
            }
            if (offer.AcceptedTransferId is not null)
            {
                return new AcceptOfferResult(true, offer.AcceptedTransferId, true, "Already accepted; reusing existing transfer.");
            }

            _offers[offerId] = offer with { AcceptedTransferId = newTransferId };
            return new AcceptOfferResult(true, newTransferId, false, "Accepted for single transfer.");
        }
    }

    /// <summary>
    /// Cancels a queued offer. When offline, marks <c>CancelPendingOnline</c> so UI displays
    /// "Checking status" until resolved in a live session (F13).
    /// </summary>
    public OfferResolution Cancel(string offerId, bool isOnline)
    {
        lock (_gate)
        {
            if (!_offers.TryGetValue(offerId, out var offer))
            {
                return new OfferResolution(OfferResolutionState.Canceled, offerId, "Offer not found or already removed.");
            }

            if (offer.CommittedReceipt is not null)
            {
                return new OfferResolution(
                    OfferResolutionState.AlreadyCommitted,
                    offerId,
                    "Already delivered before cancel completed.",
                    offer.AcceptedTransferId,
                    offer.CommittedReceipt);
            }

            if (!isOnline && offer.AcceptedTransferId is not null)
            {
                _offers[offerId] = offer with { CancelPendingOnline = true };
                return new OfferResolution(
                    OfferResolutionState.Waiting,
                    offerId,
                    "Checking status",
                    offer.AcceptedTransferId);
            }

            _offers[offerId] = offer with { IsCanceled = true, CancelPendingOnline = false };
            return new OfferResolution(OfferResolutionState.Canceled, offerId, "Offer canceled.");
        }
    }

    public void MarkCommitted(string offerId, Receipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        lock (_gate)
        {
            if (_offers.TryGetValue(offerId, out var offer))
            {
                _offers[offerId] = offer with
                {
                    CommittedReceipt = receipt,
                    CancelPendingOnline = false,
                    IsCanceled = false,
                    AcceptedTransferId = receipt.TransferId,
                };
            }
        }
    }

    public void RevokeAutoReceiptConsent(string peerId)
    {
        lock (_gate)
        {
            _revokedAutoReceiptPeers.Add(peerId);
        }
    }

    public void RestoreAutoReceiptConsent(string peerId)
    {
        lock (_gate)
        {
            _revokedAutoReceiptPeers.Remove(peerId);
        }
    }

    /// <summary>
    /// Resolves the actionable status of an offer: Waiting, NeedsPermission, Ready, Canceled, or AlreadyCommitted.
    /// Never reports "Delivered" for a queued/offline item.
    /// </summary>
    public OfferResolution ResolveOffer(
        string offerId,
        PeerIdentity? currentPeer,
        bool isPeerOnline,
        bool sourceReadable,
        string? currentSourceManifestSha256Hex,
        ulong? perPeerInboxLimitBytes = null,
        bool autoReceiptAllowed = false)
    {
        QueuedOffer? offer;
        bool autoReceiptRevoked;
        lock (_gate)
        {
            if (!_offers.TryGetValue(offerId, out offer))
            {
                return new OfferResolution(OfferResolutionState.Canceled, offerId, "Offer not found.");
            }
            autoReceiptRevoked = _revokedAutoReceiptPeers.Contains(offer.PeerId);
        }

        if (offer.CommittedReceipt is not null)
        {
            return new OfferResolution(
                OfferResolutionState.AlreadyCommitted,
                offerId,
                "Already committed; receipt retained.",
                offer.AcceptedTransferId,
                offer.CommittedReceipt);
        }

        if (offer.IsCanceled)
        {
            return new OfferResolution(OfferResolutionState.Canceled, offerId, "Offer was canceled.");
        }

        if (offer.CancelPendingOnline)
        {
            return new OfferResolution(
                OfferResolutionState.Waiting,
                offerId,
                "Checking status",
                offer.AcceptedTransferId);
        }

        // Stale or revoked peer identity requires re-pairing before sending.
        if (currentPeer is null || currentPeer.Revoked ||
            !string.Equals(currentPeer.CertificateSha256Hex, offer.PeerFingerprintHex, StringComparison.OrdinalIgnoreCase))
        {
            return new OfferResolution(
                OfferResolutionState.NeedsPermission,
                offerId,
                "Peer identity changed or was revoked; re-pair to continue.");
        }

        // Changed or unreadable queued file requires fresh user selection.
        if (!sourceReadable || currentSourceManifestSha256Hex is null ||
            !string.Equals(currentSourceManifestSha256Hex.Trim(), offer.ExpectedManifestSha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            return new OfferResolution(
                OfferResolutionState.NeedsPermission,
                offerId,
                "Queued file changed or became unreadable; select it again.");
        }

        // Revoked auto-receipt consent requires explicit manual approval.
        if (offer.AutoReceiptRequested && (autoReceiptRevoked || !autoReceiptAllowed))
        {
            return new OfferResolution(
                OfferResolutionState.NeedsPermission,
                offerId,
                "Automatic receipt was revoked; approve this transfer manually.");
        }

        // Optional per-peer inbox byte limit.
        if (perPeerInboxLimitBytes.HasValue && offer.TotalBytes > perPeerInboxLimitBytes.Value)
        {
            return new OfferResolution(
                OfferResolutionState.NeedsPermission,
                offerId,
                $"File exceeds the {perPeerInboxLimitBytes.Value}-byte peer inbox limit; approve manually.");
        }

        if (!isPeerOnline)
        {
            return new OfferResolution(
                OfferResolutionState.Waiting,
                offerId,
                "Waiting for peer to open SilentBridge.");
        }

        return new OfferResolution(
            OfferResolutionState.Ready,
            offerId,
            "Ready to send.",
            offer.AcceptedTransferId);
    }
}
