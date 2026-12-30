using SilentBridge.Core.Browse;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Transfer;

namespace SilentBridge.App.Browse;

public sealed record CopyToInboxActionResult(
    bool Allowed,
    bool RequiresUserConfirmation,
    string Message,
    ISourceDescriptor? Source = null
);

/// <summary>
/// UI-facing folder-picker and paginated browse controller over <see cref="SharedRoot"/>.
/// Clears cached pages immediately upon revocation and requires explicit user confirmation
/// before opening a pulled file for copy.
/// Authority: plan.md §5.2, HANDOFF.md G4 4.2, research/constraint-review.md F15.
/// </summary>
public sealed class FolderPicker
{
    private readonly SharedRoot _sharedRoot;
    private readonly Dictionary<string, List<BrowseEntry>> _cachedPages = new(StringComparer.Ordinal);

    public FolderPicker(SharedRoot sharedRoot)
    {
        ArgumentNullException.ThrowIfNull(sharedRoot);
        _sharedRoot = sharedRoot;
    }

    public SharedGrant ApproveRoot(
        string peerId,
        string rootPath,
        string inboxDestinationPath,
        TimeSpan? sessionLifetime = null,
        bool requiresLocalConfirmation = true)
    {
        DateTimeOffset? expires = sessionLifetime.HasValue
            ? DateTimeOffset.UtcNow.Add(sessionLifetime.Value)
            : null;
        return _sharedRoot.RegisterGrant(peerId, rootPath, inboxDestinationPath, expires, requiresLocalConfirmation);
    }

    public BrowseListResult LoadPage(string peerId, string grantId, string parentId, string cursor = "", uint pageSize = BridgeConstants.MaxBrowsePageSize)
    {
        var result = _sharedRoot.List(peerId, grantId, parentId, cursor, pageSize);
        if (result is BrowseListResult.Page page)
        {
            _cachedPages[grantId] = page.Response.Entries.ToList();
        }
        else
        {
            _cachedPages.Remove(grantId);
        }
        return result;
    }

    public IReadOnlyList<BrowseEntry> GetCachedPage(string grantId) =>
        _cachedPages.TryGetValue(grantId, out var list) ? list : [];

    public CopyToInboxActionResult RequestCopyToInbox(string peerId, string grantId, string itemId, bool userConfirmed)
    {
        var open = _sharedRoot.Open(peerId, grantId, itemId, localUserConfirmedPull: userConfirmed);
        return open switch
        {
            BrowseOpenResult.Opened o when o.Response.RequiresLocalConfirmation =>
                new CopyToInboxActionResult(false, true, "Confirm copy on this device before transferring."),
            BrowseOpenResult.Opened o when o.Response.Allowed && o.Source is not null =>
                new CopyToInboxActionResult(true, false, "Approved for transfer.", o.Source),
            BrowseOpenResult.AccessDenied d =>
                new CopyToInboxActionResult(false, false, $"Access denied: {d.Detail}"),
            _ => new CopyToInboxActionResult(false, false, "Unable to open item."),
        };
    }

    public BrowseGrantRevoked RevokeRoot(string grantId)
    {
        _cachedPages.Remove(grantId);
        return _sharedRoot.RevokeGrant(grantId);
    }
}
