using System.Text.Json;
using System.Text.Json.Serialization;

namespace SilentBridge.Core.Session;

/// <summary>
/// Persisted non-personal record of a paired peer.
/// Contains ZERO usernames, emails, hostnames, or OS paths.
/// </summary>
public sealed record PeerIdentity(
    [property: JsonPropertyName("peer_id")] string PeerId,
    [property: JsonPropertyName("cert_sha256_hex")] string CertificateSha256Hex,
    [property: JsonPropertyName("paired_at_utc_ms")] long PairedAtUtcMs,
    [property: JsonPropertyName("revoked")] bool Revoked = false,
    [property: JsonPropertyName("revoked_at_utc_ms")] long? RevokedAtUtcMs = null,
    [property: JsonPropertyName("enrolled_via_qr")] bool EnrolledViaQr = false
);

public interface ITrustStore
{
    PeerIdentity? GetPeer(string peerId);
    PeerIdentity? FindByFingerprint(string certSha256Hex);
    IReadOnlyList<PeerIdentity> ListPeers();
    void SavePeer(PeerIdentity peer);
    bool RevokePeer(string peerId, DateTimeOffset revokedAtUtc);
    bool IsRevoked(string peerId);
    bool IsFingerprintTrusted(string certSha256Hex);
    void DeletePeer(string peerId);
}

/// <summary>
/// In-memory trust store suitable for deterministic unit tests and ephemeral sessions.
/// </summary>
public sealed class InMemoryTrustStore : ITrustStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, PeerIdentity> _peers = new(StringComparer.Ordinal);

    public PeerIdentity? GetPeer(string peerId)
    {
        if (string.IsNullOrEmpty(peerId)) return null;
        lock (_gate)
        {
            return _peers.TryGetValue(peerId, out var peer) ? peer : null;
        }
    }

    public PeerIdentity? FindByFingerprint(string certSha256Hex)
    {
        if (string.IsNullOrWhiteSpace(certSha256Hex)) return null;
        string normalized = NormalizeHex(certSha256Hex);
        lock (_gate)
        {
            return _peers.Values.FirstOrDefault(p =>
                string.Equals(NormalizeHex(p.CertificateSha256Hex), normalized, StringComparison.Ordinal));
        }
    }

    public IReadOnlyList<PeerIdentity> ListPeers()
    {
        lock (_gate)
        {
            return _peers.Values.ToArray();
        }
    }

    public void SavePeer(PeerIdentity peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ValidatePeer(peer);
        lock (_gate)
        {
            _peers[peer.PeerId] = peer with { CertificateSha256Hex = NormalizeHex(peer.CertificateSha256Hex) };
        }
    }

    public bool RevokePeer(string peerId, DateTimeOffset revokedAtUtc)
    {
        if (string.IsNullOrEmpty(peerId)) return false;
        lock (_gate)
        {
            if (!_peers.TryGetValue(peerId, out var existing))
            {
                return false;
            }
            _peers[peerId] = existing with
            {
                Revoked = true,
                RevokedAtUtcMs = revokedAtUtc.ToUnixTimeMilliseconds(),
            };
            return true;
        }
    }

    public bool IsRevoked(string peerId)
    {
        var peer = GetPeer(peerId);
        return peer is { Revoked: true };
    }

    public bool IsFingerprintTrusted(string certSha256Hex)
    {
        var peer = FindByFingerprint(certSha256Hex);
        return peer is { Revoked: false };
    }

    public void DeletePeer(string peerId)
    {
        if (string.IsNullOrEmpty(peerId)) return;
        lock (_gate)
        {
            _peers.Remove(peerId);
        }
    }

    internal static string NormalizeHex(string hex) => hex.Trim().ToLowerInvariant();

    internal static void ValidatePeer(PeerIdentity peer)
    {
        if (string.IsNullOrWhiteSpace(peer.PeerId))
        {
            throw new ArgumentException("PeerId cannot be empty.", nameof(peer));
        }
        string fp = NormalizeHex(peer.CertificateSha256Hex);
        if (fp.Length != 64 || !fp.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        {
            throw new ArgumentException("CertificateSha256Hex must be 64 lowercase hex characters.", nameof(peer));
        }
    }
}

/// <summary>
/// Atomic JSON file-backed local trust store (zero personal fields, zero external packages).
/// Writes to a same-directory temporary file, flushes to disk, then replaces atomically.
/// Safe against partial writes and crashes mid-update.
/// </summary>
public sealed class FileTrustStore : ITrustStore
{
    private const int CurrentSchemaVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _filePath;
    private readonly object _gate = new();
    private readonly Dictionary<string, PeerIdentity> _peers = new(StringComparer.Ordinal);

    public string FilePath => _filePath;

    public FileTrustStore(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("Trust store path cannot be empty.", nameof(filePath));
        }

        _filePath = Path.GetFullPath(filePath);
        LoadLocked();
    }

    public PeerIdentity? GetPeer(string peerId)
    {
        if (string.IsNullOrEmpty(peerId)) return null;
        lock (_gate)
        {
            return _peers.TryGetValue(peerId, out var peer) ? peer : null;
        }
    }

    public PeerIdentity? FindByFingerprint(string certSha256Hex)
    {
        if (string.IsNullOrWhiteSpace(certSha256Hex)) return null;
        string normalized = InMemoryTrustStore.NormalizeHex(certSha256Hex);
        lock (_gate)
        {
            return _peers.Values.FirstOrDefault(p =>
                string.Equals(p.CertificateSha256Hex, normalized, StringComparison.Ordinal));
        }
    }

    public IReadOnlyList<PeerIdentity> ListPeers()
    {
        lock (_gate)
        {
            return _peers.Values.ToArray();
        }
    }

    public void SavePeer(PeerIdentity peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        InMemoryTrustStore.ValidatePeer(peer);
        lock (_gate)
        {
            _peers[peer.PeerId] = peer with
            {
                CertificateSha256Hex = InMemoryTrustStore.NormalizeHex(peer.CertificateSha256Hex),
            };
            PersistLocked();
        }
    }

    public bool RevokePeer(string peerId, DateTimeOffset revokedAtUtc)
    {
        if (string.IsNullOrEmpty(peerId)) return false;
        lock (_gate)
        {
            if (!_peers.TryGetValue(peerId, out var existing))
            {
                return false;
            }
            _peers[peerId] = existing with
            {
                Revoked = true,
                RevokedAtUtcMs = revokedAtUtc.ToUnixTimeMilliseconds(),
            };
            PersistLocked();
            return true;
        }
    }

    public bool IsRevoked(string peerId)
    {
        var peer = GetPeer(peerId);
        return peer is { Revoked: true };
    }

    public bool IsFingerprintTrusted(string certSha256Hex)
    {
        var peer = FindByFingerprint(certSha256Hex);
        return peer is { Revoked: false };
    }

    public void DeletePeer(string peerId)
    {
        if (string.IsNullOrEmpty(peerId)) return;
        lock (_gate)
        {
            if (_peers.Remove(peerId))
            {
                PersistLocked();
            }
        }
    }

    private void LoadLocked()
    {
        if (!File.Exists(_filePath))
        {
            return;
        }

        string json = File.ReadAllText(_filePath);
        TrustStoreDocument? doc;
        try
        {
            doc = JsonSerializer.Deserialize<TrustStoreDocument>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Trust store file '{_filePath}' is corrupted or truncated.", ex);
        }

        if (doc is null || doc.SchemaVersion != CurrentSchemaVersion)
        {
            throw new InvalidDataException($"Unsupported trust store schema version in '{_filePath}'.");
        }

        _peers.Clear();
        if (doc.Peers is null) return;
        foreach (var peer in doc.Peers)
        {
            InMemoryTrustStore.ValidatePeer(peer);
            _peers[peer.PeerId] = peer with
            {
                CertificateSha256Hex = InMemoryTrustStore.NormalizeHex(peer.CertificateSha256Hex),
            };
        }
    }

    private void PersistLocked()
    {
        string? dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var doc = new TrustStoreDocument(
            SchemaVersion: CurrentSchemaVersion,
            Peers: _peers.Values.OrderBy(p => p.PeerId, StringComparer.Ordinal).ToArray());

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(doc, JsonOptions);
        string tmpPath = $"{_filePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(utf8);
                fs.Flush(flushToDisk: true);
            }

            // Same-directory atomic replacement (overwrite=true supported on netcoreapp3.0+/net10.0;
            // on net48, wrap a temp backup swap instead).
            File.Move(tmpPath, _filePath, overwrite: true);
        }
        catch
        {
            TryDeleteQuietly(tmpPath);
            throw;
        }
    }

    private static void TryDeleteQuietly(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup of abandoned temp file.
        }
    }

    private sealed record TrustStoreDocument(
        [property: JsonPropertyName("schema_version")] int SchemaVersion,
        [property: JsonPropertyName("peers")] PeerIdentity[]? Peers
    );
}
