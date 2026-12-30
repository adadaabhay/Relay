using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using SilentBridge.Core.Sharing;
using SilentBridge.Core.Transfer;

namespace SilentBridge.App.Sharing;

public sealed record SendToPreviewItem(
    string ItemToken,
    string SanitizedDisplayName,
    ulong? SizeBytes,
    bool IsAvailable,
    string? Warning = null
);

public sealed record SendToSubmissionResult(
    IReadOnlyList<SendToPreviewItem> PreviewItems,
    bool PeerPaired,
    bool PeerAvailable,
    bool Delivered,
    string StatusMessage,
    IReadOnlyList<string> QueuedOfferIds
);

/// <summary>
/// Windows SendTo entrypoint accepting user-selected single or multi-select file references.
/// - Treats externally supplied names and metadata as untrusted (sanitizes and validates names).
/// - Builds preview metadata without reading whole files unprompted.
/// - Never wakes a dormant peer and NEVER labels queued items as "Delivered" (F14).
/// Authority: plan.md §5.1, HANDOFF.md G3 3.1, research/constraint-review.md F08, F14.
/// </summary>
public static class SendTo
{
    public static IReadOnlyList<SendToPreviewItem> BuildPreview(IEnumerable<string> selectedPaths)
    {
        ArgumentNullException.ThrowIfNull(selectedPaths);
        var items = new List<SendToPreviewItem>();

        foreach (string rawPath in selectedPaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                items.Add(new SendToPreviewItem(Guid.NewGuid().ToString("N"), "invalid.bin", null, false, "Empty path reference."));
                continue;
            }

            string rawName = Path.GetFileName(rawPath);
            string sanitized = Source.SanitizeDisplayName(rawName);
            string? warning = null;
            if (!Inbox.ValidateSafeFileName(sanitized, out string nameErr))
            {
                warning = $"Untrusted filename requires rename on receive: {nameErr}";
            }

            bool exists = File.Exists(rawPath);
            ulong? size = null;
            if (exists)
            {
                try
                {
                    size = (ulong)new FileInfo(rawPath).Length;
                }
                catch
                {
                    exists = false;
                    warning = "File metadata unavailable.";
                }
            }
            else
            {
                warning ??= "File is missing or inaccessible.";
            }

            items.Add(new SendToPreviewItem(
                ItemToken: Guid.NewGuid().ToString("N"),
                SanitizedDisplayName: sanitized,
                SizeBytes: size,
                IsAvailable: exists,
                Warning: warning));
        }

        return items;
    }

    public static SendToSubmissionResult SubmitSelection(
        IEnumerable<string> selectedPaths,
        PeerIdentity? targetPeer,
        bool isPeerOnline,
        Outbox outbox,
        Func<string, string?> manifestDigestProvider)
    {
        ArgumentNullException.ThrowIfNull(outbox);
        ArgumentNullException.ThrowIfNull(manifestDigestProvider);

        var pathList = selectedPaths.ToList();
        var preview = BuildPreview(pathList);

        if (targetPeer is null || targetPeer.Revoked)
        {
            return new SendToSubmissionResult(
                preview,
                PeerPaired: false,
                PeerAvailable: false,
                Delivered: false,
                StatusMessage: "No paired peer available; pair a device before sending.",
                QueuedOfferIds: []);
        }

        var offerIds = new List<string>();
        for (int i = 0; i < pathList.Count; i++)
        {
            var item = preview[i];
            if (!item.IsAvailable || !item.SizeBytes.HasValue)
            {
                continue;
            }

            string? digestHex = manifestDigestProvider(pathList[i]);
            if (string.IsNullOrEmpty(digestHex))
            {
                continue;
            }

            string offerId = $"offer-{Guid.NewGuid():N}";
            outbox.Enqueue(
                offerId: offerId,
                peerId: targetPeer.PeerId,
                peerFingerprintHex: targetPeer.CertificateSha256Hex,
                displayName: item.SanitizedDisplayName,
                totalBytes: item.SizeBytes.Value,
                expectedManifestSha256Hex: digestHex,
                localSourceRef: pathList[i]);
            offerIds.Add(offerId);
        }

        string status = offerIds.Count == 0
            ? "No readable files to queue."
            : isPeerOnline
                ? $"{offerIds.Count} item(s) ready to send."
                : $"{offerIds.Count} item(s) queued — waiting for peer to open SilentBridge.";

        return new SendToSubmissionResult(
            preview,
            PeerPaired: true,
            PeerAvailable: isPeerOnline,
            Delivered: false,
            StatusMessage: status,
            QueuedOfferIds: offerIds);
    }
}
