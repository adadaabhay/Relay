using System.Security.Cryptography;
using System.Text;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Transfer;

namespace SilentBridge.Core.Browse;

public sealed record SharedDirectoryItem(
    string LocalPath,
    string Name,
    bool IsDirectory,
    ulong SizeBytes,
    ulong ModifiedAtUtcMs,
    bool IsReparsePoint = false
);

public interface IBrowseDirectoryProvider
{
    IReadOnlyList<SharedDirectoryItem> EnumerateChildren(string directoryPath);
    bool Exists(string path);
    bool IsReparsePoint(string path);
    ISourceDescriptor OpenFileSource(string filePath);
}

/// <summary>
/// Real local filesystem directory provider enforcing reparse-point checks and metadata-only listing.
/// </summary>
public sealed class FileSystemBrowseProvider : IBrowseDirectoryProvider
{
    public IReadOnlyList<SharedDirectoryItem> EnumerateChildren(string directoryPath)
    {
        var list = new List<SharedDirectoryItem>();
        foreach (var entry in Directory.EnumerateFileSystemEntries(directoryPath))
        {
            var attrs = File.GetAttributes(entry);
            bool isDir = (attrs & FileAttributes.Directory) != 0;
            bool isReparse = (attrs & FileAttributes.ReparsePoint) != 0;
            ulong size = 0;
            ulong modMs = 0;
            try
            {
                if (isDir)
                {
                    modMs = (ulong)new DateTimeOffset(Directory.GetLastWriteTimeUtc(entry)).ToUnixTimeMilliseconds();
                }
                else
                {
                    var fi = new FileInfo(entry);
                    size = (ulong)fi.Length;
                    modMs = (ulong)new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds();
                }
            }
            catch
            {
                // Keep entry visible without leaking exception text or OS path.
            }

            list.Add(new SharedDirectoryItem(entry, Path.GetFileName(entry), isDir, size, modMs, isReparse));
        }

        list.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return list;
    }

    public bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    public bool IsReparsePoint(string path) => Inbox.IsReparsePoint(path);

    public ISourceDescriptor OpenFileSource(string filePath) => new FileSourceDescriptor(filePath);
}

public sealed record SharedGrant(
    string GrantId,
    string PeerId,
    string RootPath,
    ulong CatalogVersion,
    bool Revoked,
    DateTimeOffset? ExpiresAtUtc,
    bool RequiresLocalConfirmation = false
);

public abstract record BrowseListResult
{
    public sealed record Page(BrowseListResponse Response) : BrowseListResult;
    public sealed record AccessDenied(ErrorCode ErrorCode, string Detail) : BrowseListResult;
}

public abstract record BrowseOpenResult
{
    public sealed record Opened(BrowseOpenResponse Response, ISourceDescriptor? Source) : BrowseOpenResult;
    public sealed record AccessDenied(ErrorCode ErrorCode, string Detail) : BrowseOpenResult;
}

/// <summary>
/// Scoped, revocable folder-browsing authority using opaque local handles and versioned cursors.
/// - NEVER exposes raw OS absolute paths on the wire.
/// - Enforces strict confinement (blocks sibling traversal and symlinks/reparse points).
/// - Enforces destination independence (shared root cannot overlap transfer inbox destination).
/// - Pages bounded by <see cref="BridgeConstants.MaxBrowsePageSize"/> (200) for 10,000+ entries.
/// - Detects mutations/renames mid-paging via versioned cursors.
/// - Revocation invalidates all cached opaque handles immediately (incl. mid-read).
/// Authority: plan.md §5.2, HANDOFF.md G4 4.1 & 4.2, research/constraint-review.md F09, F15.
/// </summary>
public sealed class SharedRoot
{
    public const string RootParentId = "root";

    private readonly object _gate = new();
    private readonly IBrowseDirectoryProvider _provider;
    private readonly TimeProvider _time;
    private readonly Dictionary<string, SharedGrant> _grants = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Dictionary<string, string>> _handlesByGrant = new(StringComparer.Ordinal);

    public SharedRoot(IBrowseDirectoryProvider? provider = null, TimeProvider? timeProvider = null)
    {
        _provider = provider ?? new FileSystemBrowseProvider();
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Registers a revocable shared root for a peer.
    /// Rejects any root that overlaps or contains the transfer inbox destination (F09, F15).
    /// </summary>
    public SharedGrant RegisterGrant(
        string peerId,
        string rootPath,
        string transferInboxDestinationPath,
        DateTimeOffset? expiresAtUtc = null,
        bool requiresLocalConfirmation = false)
    {
        if (string.IsNullOrWhiteSpace(peerId)) throw new ArgumentException("PeerId cannot be empty.", nameof(peerId));
        if (string.IsNullOrWhiteSpace(rootPath)) throw new ArgumentException("RootPath cannot be empty.", nameof(rootPath));

        string rootFull = Path.GetFullPath(rootPath);
        string inboxFull = Path.GetFullPath(transferInboxDestinationPath);

        if (PathsOverlap(rootFull, inboxFull))
        {
            throw new InvalidOperationException("Shared folder root must be independent of the transfer inbox destination.");
        }

        if (_provider.IsReparsePoint(rootFull))
        {
            throw new InvalidOperationException("Shared folder root cannot be a symlink or reparse point.");
        }

        string grantId = $"gr-{Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()}";
        var grant = new SharedGrant(
            GrantId: grantId,
            PeerId: peerId,
            RootPath: rootFull,
            CatalogVersion: 1,
            Revoked: false,
            ExpiresAtUtc: expiresAtUtc,
            RequiresLocalConfirmation: requiresLocalConfirmation);

        lock (_gate)
        {
            _grants[grantId] = grant;
            _handlesByGrant[grantId] = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                [RootParentId] = rootFull,
            };
        }

        return grant;
    }

    /// <summary>
    /// Bumps catalog version when directory contents change (e.g., rename while paging)
    /// so stale page cursors fail fast instead of duplicating or skipping entries.
    /// </summary>
    public void NotifyDirectoryMutated(string grantId)
    {
        lock (_gate)
        {
            if (_grants.TryGetValue(grantId, out var g) && !g.Revoked)
            {
                _grants[grantId] = g with { CatalogVersion = g.CatalogVersion + 1 };
            }
        }
    }

    public BrowseGrantRevoked RevokeGrant(string grantId, string reason = "Revoked by user.")
    {
        lock (_gate)
        {
            if (_grants.TryGetValue(grantId, out var g))
            {
                _grants[grantId] = g with { Revoked = true };
            }
            _handlesByGrant.Remove(grantId);
        }

        return new BrowseGrantRevoked(grantId, (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds(), reason);
    }

    public void RevokeAllForPeer(string peerId)
    {
        lock (_gate)
        {
            foreach (var g in _grants.Values.Where(x => x.PeerId == peerId).ToArray())
            {
                _grants[g.GrantId] = g with { Revoked = true };
                _handlesByGrant.Remove(g.GrantId);
            }
        }
    }

    public BrowseListResult List(
        string peerId,
        string grantId,
        string parentId,
        string cursor = "",
        uint requestedPageSize = BridgeConstants.MaxBrowsePageSize)
    {
        SharedGrant grant;
        string? dirPath;
        lock (_gate)
        {
            if (!TryGetActiveGrantLocked(peerId, grantId, out grant, out var deny))
            {
                return new BrowseListResult.AccessDenied(deny.Code, deny.Detail);
            }

            string lookupParent = string.IsNullOrEmpty(parentId) ? RootParentId : parentId;
            if (!_handlesByGrant.TryGetValue(grantId, out var handles) ||
                !handles.TryGetValue(lookupParent, out dirPath))
            {
                return new BrowseListResult.AccessDenied(ErrorCode.ErrorGrantDenied, "Unknown or revoked parent handle.");
            }
        }

        if (!IsConfinedOrRoot(grant.RootPath, dirPath) || _provider.IsReparsePoint(dirPath))
        {
            return new BrowseListResult.AccessDenied(ErrorCode.ErrorGrantDenied, "Requested folder escapes approved root.");
        }

        uint pageSize = requestedPageSize == 0
            ? BridgeConstants.MaxBrowsePageSize
            : Math.Min(requestedPageSize, BridgeConstants.MaxBrowsePageSize);

        int offset = 0;
        if (!string.IsNullOrEmpty(cursor))
        {
            if (!TryParseCursor(cursor, out ulong cursorVersion, out offset))
            {
                return new BrowseListResult.AccessDenied(ErrorCode.ErrorInvalidFrame, "Malformed browse cursor.");
            }
            if (cursorVersion != grant.CatalogVersion)
            {
                return new BrowseListResult.AccessDenied(
                    ErrorCode.ErrorSourceChanged,
                    "Folder changed while paging; refresh listing from the beginning.");
            }
        }

        var children = _provider.EnumerateChildren(dirPath);
        var entries = new List<BrowseEntry>();
        int taken = 0;
        int idx = offset;

        lock (_gate)
        {
            // Re-check revocation mid-read (F15).
            if (!TryGetActiveGrantLocked(peerId, grantId, out var liveGrant, out var deny))
            {
                return new BrowseListResult.AccessDenied(deny.Code, deny.Detail);
            }
            if (liveGrant.CatalogVersion != grant.CatalogVersion)
            {
                return new BrowseListResult.AccessDenied(ErrorCode.ErrorSourceChanged, "Folder changed mid-read; refresh listing.");
            }

            var handles = _handlesByGrant[grantId];
            while (idx < children.Count && taken < pageSize)
            {
                var child = children[idx++];
                // Skip symlinks/reparse points escaping the approved root.
                if (child.IsReparsePoint || !Inbox.IsStrictlyInsideRoot(grant.RootPath, Path.GetFullPath(child.LocalPath)))
                {
                    continue;
                }

                string itemId = MakeOpaqueHandle(grantId, child.LocalPath);
                handles[itemId] = Path.GetFullPath(child.LocalPath);
                entries.Add(new BrowseEntry(itemId, child.Name, child.IsDirectory, child.SizeBytes, child.ModifiedAtUtcMs));
                taken++;
            }

            string nextCursor = idx < children.Count ? FormatCursor(liveGrant.CatalogVersion, idx) : string.Empty;
            return new BrowseListResult.Page(new BrowseListResponse(
                GrantId: grantId,
                ParentId: string.IsNullOrEmpty(parentId) ? RootParentId : parentId,
                Entries: entries,
                NextCursor: nextCursor,
                CatalogVersion: liveGrant.CatalogVersion,
                AccessDenied: false));
        }
    }

    public BrowseOpenResult Open(string peerId, string grantId, string itemId, bool localUserConfirmedPull = false)
    {
        SharedGrant grant;
        string? itemPath;
        lock (_gate)
        {
            if (!TryGetActiveGrantLocked(peerId, grantId, out grant, out var deny))
            {
                return new BrowseOpenResult.AccessDenied(deny.Code, deny.Detail);
            }

            if (string.IsNullOrEmpty(itemId) ||
                itemId == RootParentId ||
                !_handlesByGrant.TryGetValue(grantId, out var handles) ||
                !handles.TryGetValue(itemId, out itemPath))
            {
                return new BrowseOpenResult.AccessDenied(ErrorCode.ErrorGrantDenied, "Unknown or revoked item handle.");
            }
        }

        string fullPath = Path.GetFullPath(itemPath);
        if (!Inbox.IsStrictlyInsideRoot(grant.RootPath, fullPath) || _provider.IsReparsePoint(fullPath) || !_provider.Exists(fullPath))
        {
            return new BrowseOpenResult.AccessDenied(ErrorCode.ErrorGrantDenied, "Item is missing or outside the approved root.");
        }

        bool GrantActive()
        {
            lock (_gate)
            {
                return TryGetActiveGrantLocked(peerId, grantId, out var current, out _) &&
                    current.CatalogVersion == grant.CatalogVersion;
            }
        }

        var src = _provider.OpenFileSource(fullPath);
        if (grant.RequiresLocalConfirmation && !localUserConfirmedPull)
        {
            return new BrowseOpenResult.Opened(
                new BrowseOpenResponse(
                    GrantId: grantId,
                    ItemId: itemId,
                    Allowed: false,
                    RequiresLocalConfirmation: true,
                    SizeBytes: src.KnownSizeBytes ?? 0,
                    Detail: "Explicit local confirmation required before sending file."),
                Source: null);
        }

        if (!GrantActive())
            return new BrowseOpenResult.AccessDenied(ErrorCode.ErrorGrantDenied, "Folder access changed while opening item.");

        return new BrowseOpenResult.Opened(
            new BrowseOpenResponse(
                GrantId: grantId,
                ItemId: itemId,
                Allowed: true,
                RequiresLocalConfirmation: false,
                SizeBytes: src.KnownSizeBytes ?? 0),
            Source: new GrantedSource(src, GrantActive));
    }

    private sealed class GrantedSource(ISourceDescriptor source, Func<bool> active) : ISourceDescriptor
    {
        public string DisplayName => source.DisplayName;
        public string MimeTypeHint => source.MimeTypeHint;
        public bool IsReadable => !IsGrantExpired && source.IsReadable;
        public bool IsSeekable => source.IsSeekable;
        public bool HasKnownSize => source.HasKnownSize;
        public bool IsCloudPlaceholder => source.IsCloudPlaceholder;
        public bool IsGrantExpired => !active() || source.IsGrantExpired;
        public ulong? KnownSizeBytes => source.KnownSizeBytes;

        private void RequireAccess()
        {
            if (IsGrantExpired) throw new UnauthorizedAccessException("Shared folder access expired or was revoked.");
        }

        public Stream OpenReadStream()
        {
            RequireAccess();
            return new GrantedStream(source.OpenReadStream(), RequireAccess);
        }
    }

    private sealed class GrantedStream(Stream inner, Action requireAccess) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            requireAccess();
            return inner.Read(buffer);
        }
        public override void Flush() => inner.Flush();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }

    private bool TryGetActiveGrantLocked(string peerId, string grantId, out SharedGrant grant, out (ErrorCode Code, string Detail) deny)
    {
        if (!_grants.TryGetValue(grantId, out grant!))
        {
            deny = (ErrorCode.ErrorGrantDenied, "Browse grant not found.");
            return false;
        }
        if (!string.Equals(grant.PeerId, peerId, StringComparison.Ordinal))
        {
            deny = (ErrorCode.ErrorUnauthorized, "Grant belongs to a different peer.");
            return false;
        }
        if (grant.Revoked)
        {
            deny = (ErrorCode.ErrorRevoked, "Browse grant has been revoked.");
            return false;
        }
        if (grant.ExpiresAtUtc.HasValue && _time.GetUtcNow() >= grant.ExpiresAtUtc.Value)
        {
            deny = (ErrorCode.ErrorExpired, "Browse session has expired.");
            return false;
        }
        deny = default;
        return true;
    }

    private static bool IsConfinedOrRoot(string rootFull, string candidateFull)
    {
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string r = rootFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string c = candidateFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return string.Equals(r, c, cmp) || Inbox.IsStrictlyInsideRoot(r, c);
    }

    private static bool PathsOverlap(string a, string b) =>
        IsConfinedOrRoot(a, b) || IsConfinedOrRoot(b, a);

    private static string MakeOpaqueHandle(string grantId, string fullPath)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{grantId}|{fullPath}"));
        return $"item-{Convert.ToHexString(hash)[..16].ToLowerInvariant()}";
    }

    private static string FormatCursor(ulong version, int offset) =>
        Convert.ToBase64String(Encoding.ASCII.GetBytes($"v{version}:{offset}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool TryParseCursor(string cursor, out ulong version, out int offset)
    {
        version = 0;
        offset = 0;
        try
        {
            string padded = cursor.Replace('-', '+').Replace('_', '/');
            while (padded.Length % 4 != 0) padded += "=";
            string decoded = Encoding.ASCII.GetString(Convert.FromBase64String(padded));
            if (!decoded.StartsWith('v')) return false;
            int colon = decoded.IndexOf(':');
            if (colon <= 1) return false;
            return ulong.TryParse(decoded.AsSpan(1, colon - 1), out version) &&
                   int.TryParse(decoded.AsSpan(colon + 1), out offset) &&
                   offset >= 0;
        }
        catch
        {
            return false;
        }
    }
}
