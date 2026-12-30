using System.Security.Cryptography;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Transfer;

public sealed record SourceManifest(
    string DisplayName,
    ulong TotalBytes,
    uint ChunkBytes,
    ulong TotalChunks,
    byte[] ChunkDigests,
    byte[] ManifestSha256,
    byte[] ExpectedFileSha256,
    SourceMode SourceMode,
    ulong CreatedAtUtcMs,
    ulong? ResumeLimitBytes,
    string MimeTypeHint = ""
);

public interface ISourceDescriptor
{
    string DisplayName { get; }
    string MimeTypeHint { get; }
    bool IsReadable { get; }
    bool IsSeekable { get; }
    bool HasKnownSize { get; }
    bool IsCloudPlaceholder { get; }
    bool IsGrantExpired { get; }
    ulong? KnownSizeBytes { get; }
    Stream OpenReadStream();
}

public abstract record SourcePrepareResult
{
    public sealed record Resumable(SourceManifest Manifest) : SourcePrepareResult;
    public sealed record RestartOnly(ulong? LimitRequiredBytes, string Reason) : SourcePrepareResult;
    public sealed record Blocked(ErrorCode ErrorCode, string Reason) : SourcePrepareResult;
}

/// <summary>
/// File-backed source descriptor over a real local path (never exposes OS absolute path on the wire).
/// Detects missing files, cloud placeholders (Offline / RecallOnDataAccess), and reparse points.
/// </summary>
public sealed class FileSourceDescriptor : ISourceDescriptor
{
    private const FileAttributes CloudRecallAttributes = (FileAttributes)0x00400000; // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    private const FileAttributes CloudRecallOnOpen = (FileAttributes)0x00040000;     // FILE_ATTRIBUTE_RECALL_ON_OPEN

    public string FullPath { get; }
    public string DisplayName { get; }
    public string MimeTypeHint { get; }
    public bool IsReadable { get; }
    public bool IsSeekable => IsReadable;
    public bool HasKnownSize { get; }
    public bool IsCloudPlaceholder { get; }
    public bool IsGrantExpired { get; }
    public ulong? KnownSizeBytes { get; }

    public FileSourceDescriptor(string path, string? mimeTypeHint = null, bool isGrantExpired = false)
    {
        FullPath = Path.GetFullPath(path);
        DisplayName = Path.GetFileName(FullPath);
        MimeTypeHint = mimeTypeHint ?? string.Empty;
        IsGrantExpired = isGrantExpired;

        if (!File.Exists(FullPath) || isGrantExpired)
        {
            IsReadable = false;
            HasKnownSize = false;
            KnownSizeBytes = null;
            IsCloudPlaceholder = false;
            return;
        }

        var info = new FileInfo(FullPath);
        var attrs = info.Attributes;
        IsCloudPlaceholder =
            (attrs & FileAttributes.Offline) != 0 ||
            (attrs & CloudRecallAttributes) != 0 ||
            (attrs & CloudRecallOnOpen) != 0;

        IsReadable = !IsCloudPlaceholder;
        HasKnownSize = true;
        KnownSizeBytes = (ulong)info.Length;
    }

    public Stream OpenReadStream()
    {
        if (!IsReadable)
        {
            throw new IOException($"Source '{DisplayName}' is not readable or grant expired.");
        }
        return new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    }
}

/// <summary>
/// Prepares and verifies transfer sources with content-digest identity so changed bytes
/// with identical (name, size, mtime) are detected and never silently resumed.
/// Authority: plan.md §4.1, HANDOFF.md G2 2.1, research/constraint-review.md F08, F10.
/// </summary>
public static class Source
{
    public static SourcePrepareResult Prepare(
        ISourceDescriptor source,
        uint chunkBytes = BridgeConstants.DefaultChunkBytes,
        ulong? restartOnlyLimitBytes = null,
        ulong? createdAtUtcMs = null)
    {
        ArgumentNullException.ThrowIfNull(source);

        if (chunkBytes == 0 || chunkBytes > BridgeConstants.DefaultChunkBytes)
        {
            return new SourcePrepareResult.Blocked(
                ErrorCode.ErrorInvalidLimits,
                $"Chunk size {chunkBytes} must be in [1, {BridgeConstants.DefaultChunkBytes}].");
        }

        if (source.IsGrantExpired)
        {
            return new SourcePrepareResult.Blocked(
                ErrorCode.ErrorGrantDenied,
                "Source read grant has expired; user must reselect the file.");
        }

        if (source.IsCloudPlaceholder)
        {
            return new SourcePrepareResult.Blocked(
                ErrorCode.ErrorSourceChanged,
                "Cloud placeholder files are not fetched silently; download locally first.");
        }

        if (!source.IsReadable)
        {
            return new SourcePrepareResult.Blocked(
                ErrorCode.ErrorSourceChanged,
                "Source file is missing or unreadable.");
        }

        if (!source.IsSeekable || !source.HasKnownSize || !source.KnownSizeBytes.HasValue)
        {
            if (source.KnownSizeBytes.HasValue &&
                restartOnlyLimitBytes.HasValue &&
                source.KnownSizeBytes.Value > restartOnlyLimitBytes.Value)
            {
                return new SourcePrepareResult.Blocked(
                    ErrorCode.ErrorQuotaExceeded,
                    $"Non-seekable source size {source.KnownSizeBytes.Value} exceeds restart-only limit {restartOnlyLimitBytes.Value}.");
            }
            if (!restartOnlyLimitBytes.HasValue || restartOnlyLimitBytes.Value == 0)
            {
                return new SourcePrepareResult.RestartOnly(
                    LimitRequiredBytes: null,
                    Reason: "Non-seekable or unknown-size source requires an explicit restart-only byte limit.");
            }
            return new SourcePrepareResult.RestartOnly(
                LimitRequiredBytes: restartOnlyLimitBytes.Value,
                Reason: "Source is restart-only; resume is unavailable.");
        }

        ulong totalBytes = source.KnownSizeBytes.Value;
        var plan = ChunkMath.ComputeChunkPlan(totalBytes, chunkBytes);
        string safeName = SanitizeDisplayName(source.DisplayName);
        ulong ts = createdAtUtcMs ?? (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        if (totalBytes == 0)
        {
            byte[] emptyHash = SHA256.HashData([]);
            return new SourcePrepareResult.Resumable(new SourceManifest(
                DisplayName: safeName,
                TotalBytes: 0,
                ChunkBytes: chunkBytes,
                TotalChunks: 0,
                ChunkDigests: [],
                ManifestSha256: emptyHash,
                ExpectedFileSha256: (byte[])emptyHash.Clone(),
                SourceMode: SourceMode.SourceResumable,
                CreatedAtUtcMs: ts,
                ResumeLimitBytes: restartOnlyLimitBytes,
                MimeTypeHint: source.MimeTypeHint));
        }

        byte[] chunkDigests = new byte[checked((int)plan.DigestIndexBytes)];
        using var fileHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var manifestHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var stream = source.OpenReadStream();

        byte[] buffer = new byte[Math.Min(chunkBytes, totalBytes)];
        for (ulong idx = 0; idx < plan.TotalChunks; idx++)
        {
            var (_, expectedLen) = ChunkMath.GetChunkSlice(totalBytes, chunkBytes, idx);
            ReadExact(stream, buffer.AsSpan(0, (int)expectedLen));

            byte[] chunkHash = SHA256.HashData(buffer.AsSpan(0, (int)expectedLen));
            chunkHash.CopyTo(chunkDigests.AsSpan(checked((int)(idx * BridgeConstants.DigestBytes)), BridgeConstants.DigestBytes));
            manifestHasher.AppendData(chunkHash);
            fileHasher.AppendData(buffer.AsSpan(0, (int)expectedLen));
        }

        // Verify source did not grow past expected size while hashing.
        if (stream.ReadByte() != -1)
        {
            return new SourcePrepareResult.Blocked(
                ErrorCode.ErrorSourceChanged,
                "Source length changed during manifest preparation.");
        }

        return new SourcePrepareResult.Resumable(new SourceManifest(
            DisplayName: safeName,
            TotalBytes: totalBytes,
            ChunkBytes: chunkBytes,
            TotalChunks: plan.TotalChunks,
            ChunkDigests: chunkDigests,
            ManifestSha256: manifestHasher.GetHashAndReset(),
            ExpectedFileSha256: fileHasher.GetHashAndReset(),
            SourceMode: SourceMode.SourceResumable,
            CreatedAtUtcMs: ts,
            ResumeLimitBytes: restartOnlyLimitBytes,
            MimeTypeHint: source.MimeTypeHint));
    }

    /// <summary>
    /// Re-verifies chunk digests up to <paramref name="durableOffsetBytes"/> (and full manifest when
    /// resuming) so bytes modified with identical (name, size, mtime) are ALWAYS caught (F08).
    /// </summary>
    public static bool VerifyResumableContentUnchanged(
        ISourceDescriptor source,
        SourceManifest expectedManifest,
        ulong durableOffsetBytes)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(expectedManifest);

        if (!source.IsReadable || source.IsGrantExpired || source.IsCloudPlaceholder || !source.IsSeekable)
        {
            return false;
        }

        if (!source.KnownSizeBytes.HasValue || source.KnownSizeBytes.Value != expectedManifest.TotalBytes)
        {
            return false;
        }

        if (expectedManifest.TotalBytes == 0)
        {
            return durableOffsetBytes == 0;
        }

        var rePrepared = Prepare(source, expectedManifest.ChunkBytes, expectedManifest.ResumeLimitBytes, expectedManifest.CreatedAtUtcMs);
        if (rePrepared is not SourcePrepareResult.Resumable actual)
        {
            return false;
        }

        if (!CryptographicOperations.FixedTimeEquals(actual.Manifest.ManifestSha256, expectedManifest.ManifestSha256))
        {
            return false;
        }

        if (!CryptographicOperations.FixedTimeEquals(actual.Manifest.ExpectedFileSha256, expectedManifest.ExpectedFileSha256))
        {
            return false;
        }

        // Also check prefix chunk digests covering durableOffsetBytes explicitly.
        if (durableOffsetBytes > 0)
        {
            ulong coveredChunks = ((durableOffsetBytes - 1UL) / expectedManifest.ChunkBytes) + 1UL;
            int prefixBytes = checked((int)(coveredChunks * BridgeConstants.DigestBytes));
            if (prefixBytes > expectedManifest.ChunkDigests.Length || prefixBytes > actual.Manifest.ChunkDigests.Length)
            {
                return false;
            }
            if (!CryptographicOperations.FixedTimeEquals(
                    actual.Manifest.ChunkDigests.AsSpan(0, prefixBytes),
                    expectedManifest.ChunkDigests.AsSpan(0, prefixBytes)))
            {
                return false;
            }
        }

        return true;
    }

    public static (byte[] Data, byte[] ChunkSha256) ReadChunk(
        ISourceDescriptor source,
        SourceManifest manifest,
        ulong chunkIndex)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(manifest);

        var (offset, length) = ChunkMath.GetChunkSlice(manifest.TotalBytes, manifest.ChunkBytes, chunkIndex);
        using var stream = source.OpenReadStream();
        stream.Seek(checked((long)offset), SeekOrigin.Begin);

        byte[] data = new byte[length];
        ReadExact(stream, data);
        byte[] hash = SHA256.HashData(data);

        int digestPos = checked((int)(chunkIndex * BridgeConstants.DigestBytes));
        var expectedDigest = manifest.ChunkDigests.AsSpan(digestPos, BridgeConstants.DigestBytes);
        if (!CryptographicOperations.FixedTimeEquals(hash, expectedDigest))
        {
            throw new IOException($"Source content changed at chunk {chunkIndex} (offset {offset}).");
        }

        return (data, hash);
    }

    public static string SanitizeDisplayName(string rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return "file.bin";
        }
        // Take only basename across both Windows and POSIX separators; never leak OS path.
        string name = rawName;
        int sep = name.LastIndexOfAny(['/', '\\']);
        if (sep >= 0)
        {
            name = name[(sep + 1)..];
        }
        return string.IsNullOrWhiteSpace(name) ? "file.bin" : name;
    }

    private static void ReadExact(Stream stream, Span<byte> destination)
    {
        int totalRead = 0;
        while (totalRead < destination.Length)
        {
            int n = stream.Read(destination[totalRead..]);
            if (n == 0)
            {
                throw new EndOfStreamException($"Unexpected EOF after {totalRead}/{destination.Length} bytes.");
            }
            totalRead += n;
        }
    }
}
