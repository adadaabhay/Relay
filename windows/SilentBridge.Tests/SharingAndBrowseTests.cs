using System.Security.Cryptography;
using SilentBridge.App.Browse;
using SilentBridge.App.Sharing;
using SilentBridge.App.Tray;
using SilentBridge.Core.Browse;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using SilentBridge.Core.Sharing;
using SilentBridge.Core.Transfer;
using Xunit;

namespace SilentBridge.Tests;

public sealed class SharingAndBrowseTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly string _sharedDir;
    private readonly string _inboxDir;

    public SharingAndBrowseTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"sb-g34-{Guid.NewGuid():N}");
        _sharedDir = Path.Combine(_tempRoot, "shared");
        _inboxDir = Path.Combine(_tempRoot, "inbox");
        Directory.CreateDirectory(_sharedDir);
        Directory.CreateDirectory(_inboxDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true);
        }
        catch
        {
            // Ignore cleanup failure on disposable temp dir.
        }
    }

    private static PeerIdentity MakePeer(string id = "peer-1", string? fp = null, bool revoked = false) =>
        new(id, fp ?? new string('a', 64), 1735550000000, revoked);

    #region G3 Sharing & Quiet Tray

    [Fact]
    public void Outbox_ResolveOffer_CoversAllStatesAndEdgeCases()
    {
        var outbox = new Outbox();
        var peer = MakePeer();
        string digest = new string('1', 64);

        outbox.Enqueue("o-1", "peer-1", peer.CertificateSha256Hex, "doc.pdf", 5_000, digest, "C:\\dummy\\doc.pdf", autoReceiptRequested: true);

        // Offline peer -> Waiting (never Delivered)
        var waiting = outbox.ResolveOffer("o-1", peer, isPeerOnline: false, sourceReadable: true, digest, perPeerInboxLimitBytes: 10_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.Waiting, waiting.State);

        // Online + valid + within limit -> Ready
        var ready = outbox.ResolveOffer("o-1", peer, isPeerOnline: true, sourceReadable: true, digest, perPeerInboxLimitBytes: 10_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.Ready, ready.State);

        // Changed queued file -> NeedsPermission
        var changed = outbox.ResolveOffer("o-1", peer, isPeerOnline: true, sourceReadable: true, new string('2', 64), perPeerInboxLimitBytes: 10_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.NeedsPermission, changed.State);

        // Stale peer fingerprint -> NeedsPermission
        var stalePeer = MakePeer(fp: new string('b', 64));
        var staleRes = outbox.ResolveOffer("o-1", stalePeer, isPeerOnline: true, sourceReadable: true, digest, perPeerInboxLimitBytes: 10_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.NeedsPermission, staleRes.State);

        // Over per-peer inbox limit -> NeedsPermission
        var overLimit = outbox.ResolveOffer("o-1", peer, isPeerOnline: true, sourceReadable: true, digest, perPeerInboxLimitBytes: 1_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.NeedsPermission, overLimit.State);

        // Revoked auto-receipt -> NeedsPermission
        outbox.RevokeAutoReceiptConsent("peer-1");
        var revokedAuto = outbox.ResolveOffer("o-1", peer, isPeerOnline: true, sourceReadable: true, digest, perPeerInboxLimitBytes: 10_000, autoReceiptAllowed: true);
        Assert.Equal(OfferResolutionState.NeedsPermission, revokedAuto.State);

        // Double-click Accept is strictly idempotent -> one transfer ID
        var a1 = outbox.Accept("o-1", "tx-single");
        var a2 = outbox.Accept("o-1", "tx-duplicate");
        Assert.True(a1.Accepted);
        Assert.False(a1.WasDuplicateClick);
        Assert.True(a2.WasDuplicateClick);
        Assert.Equal("tx-single", a2.TransferId);

        // Interrupted/offline cancel -> Waiting ("Checking status")
        var offlineCancel = outbox.Cancel("o-1", isOnline: false);
        Assert.Equal(OfferResolutionState.Waiting, offlineCancel.State);
        Assert.Equal("Checking status", offlineCancel.Diagnosis);

        // Committed receipt wins -> AlreadyCommitted
        outbox.MarkCommitted("o-1", new Receipt("tx-single", SHA256.HashData([]), 5_000, 1735550000100, true));
        var committed = outbox.ResolveOffer("o-1", peer, isPeerOnline: false, sourceReadable: false, null);
        Assert.Equal(OfferResolutionState.AlreadyCommitted, committed.State);
    }

    [Fact]
    public void SendToAndTray_UntrustedNames_ZeroReconnectPopups_SingleNotificationCap()
    {
        string goodFile = Path.Combine(_tempRoot, "photo.jpg");
        File.WriteAllBytes(goodFile, [1, 2, 3, 4]);

        var outbox = new Outbox();
        var peer = MakePeer();
        var result = SendTo.SubmitSelection(
            [goodFile, Path.Combine(_tempRoot, "CON.txt")],
            peer,
            isPeerOnline: false,
            outbox,
            _ => new string('3', 64));

        Assert.False(result.Delivered);
        Assert.Single(result.QueuedOfferIds);
        Assert.Contains(result.PreviewItems, i => i.Warning is not null);

        var tray = new TrayHost(outbox);
        Assert.False(tray.GetAutoAcceptPolicy("peer-1").Enabled);
        Assert.Equal(0, tray.ActiveIdleTimerCount);

        // Quiet desktop: zero reconnect popups ever.
        Assert.False(tray.TryShowReconnectPopup("peer-1", 1));
        Assert.False(tray.TryShowReconnectPopup("peer-1", 2));
        Assert.Equal(2, tray.SuppressedReconnectPopupCount);

        // Single active notification slot replaces in place.
        tray.UpdateActiveTransferNotification("tx-1", "a.bin", 10, 100, "Sending");
        tray.UpdateActiveTransferNotification("tx-2", "b.bin", 50, 100, "Sending");
        Assert.Equal(1, tray.ActiveNotificationCount);
        Assert.Equal("tx-2", tray.ActiveNotification?.TransferId);
        tray.ClearTransferNotification("tx-2");
        Assert.Equal(0, tray.ActiveNotificationCount);
    }

    #endregion

    #region G4 Browse Approved Folders

    [Fact]
    public void SharedRoot_RejectsOverlappingInboxDestination()
    {
        var root = new SharedRoot();
        Assert.Throws<InvalidOperationException>(() =>
            root.RegisterGrant("peer-1", _sharedDir, _sharedDir));
        Assert.Throws<InvalidOperationException>(() =>
            root.RegisterGrant("peer-1", _sharedDir, Path.Combine(_sharedDir, "sub-inbox")));
    }

    [Fact]
    public void SharedRoot_Pages10000Entries_AndDetectsRenameWhilePaging()
    {
        var fakeProvider = new FakeLargeBrowseProvider(_sharedDir, entryCount: 10_000);
        var root = new SharedRoot(fakeProvider);
        var grant = root.RegisterGrant("peer-1", _sharedDir, _inboxDir);

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        string cursor = "";
        int pages = 0;

        while (true)
        {
            var res = Assert.IsType<BrowseListResult.Page>(
                root.List("peer-1", grant.GrantId, SharedRoot.RootParentId, cursor, BridgeConstants.MaxBrowsePageSize));
            pages++;
            Assert.True(res.Response.Entries.Count <= BridgeConstants.MaxBrowsePageSize);

            foreach (var entry in res.Response.Entries)
            {
                // Wire handles must be opaque — never leak OS root path.
                Assert.DoesNotContain(_sharedDir, entry.ItemId, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(":\\", entry.ItemId);
                Assert.True(seenIds.Add(entry.ItemId));
            }

            if (string.IsNullOrEmpty(res.Response.NextCursor)) break;
            cursor = res.Response.NextCursor;

            if (pages == 2)
            {
                // Snapshot a mid-paging cursor to verify rename invalidation below.
                string staleCursor = cursor;
                root.NotifyDirectoryMutated(grant.GrantId);
                var staleRes = Assert.IsType<BrowseListResult.AccessDenied>(
                    root.List("peer-1", grant.GrantId, SharedRoot.RootParentId, staleCursor));
                Assert.Equal(ErrorCode.ErrorSourceChanged, staleRes.ErrorCode);
                break;
            }
        }

        Assert.Equal(400, seenIds.Count); // 2 complete pages of 200 before simulated rename.

        // Restarting cleanly from empty cursor after rename pages all 10,000 entries in 50 pages.
        seenIds.Clear();
        cursor = "";
        pages = 0;
        while (true)
        {
            var res = Assert.IsType<BrowseListResult.Page>(
                root.List("peer-1", grant.GrantId, SharedRoot.RootParentId, cursor, BridgeConstants.MaxBrowsePageSize));
            pages++;
            foreach (var entry in res.Response.Entries) seenIds.Add(entry.ItemId);
            if (string.IsNullOrEmpty(res.Response.NextCursor)) break;
            cursor = res.Response.NextCursor;
        }
        Assert.Equal(50, pages);
        Assert.Equal(10_000, seenIds.Count);
    }

    [Fact]
    public void SharedRoot_MidReadRevoke_ExpiredSession_Traversal_AndPullConfirmation()
    {
        string filePath = Path.Combine(_sharedDir, "only-this.txt");
        File.WriteAllText(filePath, "requested-data");

        var root = new SharedRoot();
        var picker = new FolderPicker(root);
        var grant = picker.ApproveRoot("peer-1", _sharedDir, _inboxDir, requiresLocalConfirmation: true);

        var page = Assert.IsType<BrowseListResult.Page>(picker.LoadPage("peer-1", grant.GrantId, SharedRoot.RootParentId));
        var entry = Assert.Single(page.Response.Entries);
        Assert.Equal("only-this.txt", entry.Name);

        // PC pull requires explicit confirmation first.
        var unconfirmed = picker.RequestCopyToInbox("peer-1", grant.GrantId, entry.ItemId, userConfirmed: false);
        Assert.False(unconfirmed.Allowed);
        Assert.True(unconfirmed.RequiresUserConfirmation);

        // Confirmed open returns requested file source only.
        var confirmed = picker.RequestCopyToInbox("peer-1", grant.GrantId, entry.ItemId, userConfirmed: true);
        Assert.True(confirmed.Allowed);
        Assert.NotNull(confirmed.Source);
        using var active = confirmed.Source.OpenReadStream();
        Assert.Equal((int)'r', active.ReadByte());

        // Raw path / traversal handle is denied.
        Assert.IsType<BrowseOpenResult.AccessDenied>(root.Open("peer-1", grant.GrantId, "../inbox/secret.txt", true));
        Assert.IsType<BrowseOpenResult.AccessDenied>(root.Open("peer-1", grant.GrantId, filePath, true));

        // Revoking root clears page cache and denies old handle immediately.
        picker.RevokeRoot(grant.GrantId);
        Assert.Throws<UnauthorizedAccessException>(() => active.ReadByte());
        Assert.Throws<UnauthorizedAccessException>(() => confirmed.Source.OpenReadStream());
        Assert.True(confirmed.Source.IsGrantExpired);
        Assert.Empty(picker.GetCachedPage(grant.GrantId));
        Assert.IsType<BrowseOpenResult.AccessDenied>(root.Open("peer-1", grant.GrantId, entry.ItemId, true));
        Assert.IsType<BrowseListResult.AccessDenied>(root.List("peer-1", grant.GrantId, SharedRoot.RootParentId));

        // Expired session denies access.
        var expired = root.RegisterGrant("peer-1", _sharedDir, _inboxDir, expiresAtUtc: DateTimeOffset.UtcNow.AddSeconds(-1));
        var denied = Assert.IsType<BrowseListResult.AccessDenied>(root.List("peer-1", expired.GrantId, SharedRoot.RootParentId));
        Assert.Equal(ErrorCode.ErrorExpired, denied.ErrorCode);
    }

    private sealed class FakeLargeBrowseProvider(string rootPath, int entryCount) : IBrowseDirectoryProvider
    {
        private readonly IReadOnlyList<SharedDirectoryItem> _items = Enumerable.Range(0, entryCount)
            .Select(i => new SharedDirectoryItem(
                Path.Combine(rootPath, $"file-{i:D5}.bin"),
                $"file-{i:D5}.bin",
                false,
                (ulong)(i + 1),
                1735550000000))
            .ToArray();

        public IReadOnlyList<SharedDirectoryItem> EnumerateChildren(string directoryPath) => _items;
        public bool Exists(string path) => true;
        public bool IsReparsePoint(string path) => false;
        public ISourceDescriptor OpenFileSource(string filePath) => throw new NotSupportedException();
    }

    #endregion
}
