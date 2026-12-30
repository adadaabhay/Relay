using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Transfer;

public sealed record FileObjectIdentity(
    [property: JsonPropertyName("volume_serial")] ulong VolumeSerial,
    [property: JsonPropertyName("file_index_high")] ulong FileIndexHigh,
    [property: JsonPropertyName("file_index_low")] ulong FileIndexLow,
    [property: JsonPropertyName("size_bytes")] ulong SizeBytes,
    [property: JsonPropertyName("is_synthetic")] bool IsSynthetic = false
);

public sealed record TargetDirectory(
    string RootPath,
    string StagingRootPath,
    ulong SafetyMarginBytes = BridgeConstants.MaxWindowBytes,
    ulong? AvailableFreeBytesOverride = null,
    string? FileSystemFormatOverride = null
);

public sealed record StagingHandle(
    string TransferId,
    string StagingPath,
    string FinalPath,
    string DisplayName,
    ulong TotalBytes,
    FileObjectIdentity StagingIdentity
);

public abstract record ReserveResult
{
    public sealed record Reserved(StagingHandle Handle) : ReserveResult;
    public sealed record Blocked(ErrorCode ErrorCode, string Reason) : ReserveResult;
}

public abstract record PublishResult
{
    public sealed record Published(string FinalPath, FileObjectIdentity FinalIdentity) : PublishResult;
    public sealed record ConsentRevoked(string Reason) : PublishResult;
    public sealed record DestinationConflict(string Reason) : PublishResult;
    public sealed record LockedOrBlocked(string Reason) : PublishResult;
}

/// <summary>
/// Safe destination reservation, confinement, filesystem-limit preflight, and atomic no-replace publication.
/// Authority: plan.md §4.1 & §4.2, HANDOFF.md G2 2.2, research/constraint-review.md F09.
/// </summary>
public static class Inbox
{
    private const ulong Fat32MaxFileBytes = 0xFFFF_FFFFUL; // 4 GiB - 1

    private static readonly HashSet<string> ReservedWindowsBaseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    /// <summary>
    /// Validates and confines a receiver target name, checks filesystem limits and free space,
    /// rejects collisions without overwriting, and creates an isolated same-volume staging file.
    /// </summary>
    public static ReserveResult Reserve(Offer offer, TargetDirectory target)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentNullException.ThrowIfNull(target);

        if (string.IsNullOrWhiteSpace(offer.TransferId))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorSizeConflict, "Offer transfer_id cannot be empty.");
        }

        if (!ValidateSafeFileName(offer.DisplayName, out string nameError))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, nameError);
        }

        string rootFull;
        string stagingRootFull;
        try
        {
            rootFull = Path.GetFullPath(target.RootPath);
            stagingRootFull = Path.GetFullPath(target.StagingRootPath);
        }
        catch (Exception ex)
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, $"Invalid target path: {ex.Message}");
        }

        if (!Directory.Exists(rootFull))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Destination directory does not exist.");
        }

        if (IsReparsePoint(rootFull))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Destination root cannot be a symlink or reparse point.");
        }

        if (Directory.Exists(stagingRootFull) && IsReparsePoint(stagingRootFull))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Staging root cannot be a symlink or reparse point.");
        }

        // Enforce path confinement strictly inside rootFull.
        string finalPath = Path.GetFullPath(Path.Combine(rootFull, offer.DisplayName));
        if (!IsStrictlyInsideRoot(rootFull, finalPath))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Target path escapes approved destination root.");
        }

        // Reject case-insensitive sibling collisions and existing objects (no-overwrite invariant).
        if (File.Exists(finalPath) || Directory.Exists(finalPath) || HasCaseInsensitiveSiblingCollision(rootFull, offer.DisplayName))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "A file or folder with that name already exists; overwrite is forbidden.");
        }

        if (IsReparsePoint(finalPath))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Destination path is a reparse point or symlink.");
        }

        // Filesystem max file size check (e.g. FAT32 cannot hold >= 4 GiB objects).
        string? fsFormat = target.FileSystemFormatOverride ?? TryGetFileSystemFormat(rootFull);
        if (fsFormat is not null &&
            (fsFormat.Equals("FAT32", StringComparison.OrdinalIgnoreCase) || fsFormat.Equals("FAT", StringComparison.OrdinalIgnoreCase)) &&
            offer.TotalBytes > Fat32MaxFileBytes)
        {
            return new ReserveResult.Blocked(
                ErrorCode.ErrorDestinationBlocked,
                $"Destination filesystem ({fsFormat}) cannot represent a {offer.TotalBytes}-byte file (max {Fat32MaxFileBytes} B).");
        }

        // Same-volume check between staging and final root prevents silent copy-on-move.
        string? rootDrive = Path.GetPathRoot(rootFull);
        string? stagingDrive = Path.GetPathRoot(stagingRootFull);
        if (!string.Equals(rootDrive, stagingDrive, StringComparison.OrdinalIgnoreCase))
        {
            return new ReserveResult.Blocked(
                ErrorCode.ErrorDestinationBlocked,
                "Staging directory must reside on the same volume as the destination directory.");
        }

        // Free space preflight with overflow-safe safety margin check.
        ulong? freeBytes = target.AvailableFreeBytesOverride ?? TryGetAvailableFreeSpace(rootFull);
        if (freeBytes.HasValue)
        {
            if (ulong.MaxValue - offer.TotalBytes < target.SafetyMarginBytes)
            {
                return new ReserveResult.Blocked(
                    ErrorCode.ErrorInsufficientSpace,
                    $"Offer size {offer.TotalBytes} plus safety margin {target.SafetyMarginBytes} overflows uint64.");
            }
            ulong required = offer.TotalBytes + target.SafetyMarginBytes;
            if (freeBytes.Value < required)
            {
                return new ReserveResult.Blocked(
                    ErrorCode.ErrorInsufficientSpace,
                    $"Insufficient space: need {required} B (incl. margin), available {freeBytes.Value} B.");
            }
        }

        // Create same-volume private staging file atomically.
        string safeTxId = SanitizeStagingToken(offer.TransferId);
        string stagingPath = Path.GetFullPath(Path.Combine(stagingRootFull, $"{safeTxId}.staging"));
        if (!IsStrictlyInsideRoot(stagingRootFull, stagingPath))
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, "Staging path escapes staging root.");
        }

        try
        {
            Directory.CreateDirectory(stagingRootFull);
            using (var fs = new FileStream(stagingPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.Flush(flushToDisk: true);
            }

            var identity = GetFileObjectIdentity(stagingPath)
                ?? throw new IOException("Could not determine staging file identity.");

            return new ReserveResult.Reserved(new StagingHandle(
                TransferId: offer.TransferId,
                StagingPath: stagingPath,
                FinalPath: finalPath,
                DisplayName: offer.DisplayName,
                TotalBytes: offer.TotalBytes,
                StagingIdentity: identity));
        }
        catch (IOException ex)
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, $"Could not reserve staging object: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            return new ReserveResult.Blocked(ErrorCode.ErrorDestinationBlocked, $"Destination write access denied: {ex.Message}");
        }
    }

    /// <summary>
    /// Validates an untrusted wire filename against traversal, ADS, BiDi controls, and Windows reserved names.
    /// </summary>
    public static bool ValidateSafeFileName(string name, out string error)
    {
        if (string.IsNullOrEmpty(name))
        {
            error = "Filename cannot be empty.";
            return false;
        }

        if (name is "." or ".." || name.Contains('/') || name.Contains('\\') || name.Contains(':'))
        {
            error = "Filename contains forbidden path separator, drive prefix, or alternate data stream marker.";
            return false;
        }

        if (name.EndsWith('.') || name.EndsWith(' '))
        {
            error = "Filename cannot end with a trailing dot or space.";
            return false;
        }

        foreach (char ch in name)
        {
            if (char.IsControl(ch) || IsBidiControl(ch))
            {
                error = "Filename contains forbidden control or bidirectional override characters.";
                return false;
            }
            if (ch is '<' or '>' or '"' or '|' or '?' or '*')
            {
                error = "Filename contains forbidden Windows path characters.";
                return false;
            }
        }

        // Reject Windows reserved device names both bare ("CON") and with extensions ("CON.txt", "nul.tar.gz").
        int firstDot = name.IndexOf('.');
        string baseName = firstDot >= 0 ? name[..firstDot] : name;
        if (ReservedWindowsBaseNames.Contains(baseName.TrimEnd(' ')))
        {
            error = $"Filename uses reserved Windows device name '{baseName}'.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    /// <summary>
    /// Atomically publishes a prepared staging file to its final destination without overwriting.
    /// Re-checks consent immediately before move (revoking consent while PREPARED blocks publication).
    /// On lock/sharing violations, never infers the locking process name (F09).
    /// </summary>
    public static PublishResult PublishAtomically(StagingHandle handle, bool consentStillValid)
    {
        ArgumentNullException.ThrowIfNull(handle);

        if (!consentStillValid)
        {
            return new PublishResult.ConsentRevoked("Consent was revoked while transfer was PREPARED; publication blocked.");
        }

        if (!File.Exists(handle.StagingPath))
        {
            return new PublishResult.DestinationConflict("Staging object is missing before publication.");
        }

        if (File.Exists(handle.FinalPath) || Directory.Exists(handle.FinalPath))
        {
            return new PublishResult.DestinationConflict("Another file already exists at the destination; overwrite refused.");
        }

        try
        {
            File.Move(handle.StagingPath, handle.FinalPath, overwrite: false);
            var finalIdentity = GetFileObjectIdentity(handle.FinalPath) ?? handle.StagingIdentity;
            return new PublishResult.Published(handle.FinalPath, finalIdentity);
        }
        catch (IOException ex) when (File.Exists(handle.FinalPath))
        {
            return new PublishResult.DestinationConflict($"Destination collision during atomic publish: {ex.Message}");
        }
        catch (IOException ex)
        {
            // Honest error — never claim which external program holds a lock (F09).
            return new PublishResult.LockedOrBlocked($"Destination unavailable or locked; staging retained for recovery. ({ex.HResult:X8})");
        }
        catch (UnauthorizedAccessException ex)
        {
            return new PublishResult.LockedOrBlocked($"Access denied during publication; staging retained for recovery. ({ex.HResult:X8})");
        }
    }

    /// <summary>
    /// Independently streams and hashes a file on disk using SHA-256.
    /// Never compares two copies of the protocol's claimed digest.
    /// </summary>
    public static byte[] ComputeIndependentSha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[128 * 1024];
        int read;
        while ((read = fs.Read(buf)) > 0)
        {
            hasher.AppendData(buf.AsSpan(0, read));
        }
        return hasher.GetHashAndReset();
    }

    /// <summary>
    /// Retrieves persistent object identity (Windows volume serial + 64-bit file index via
    /// <c>GetFileInformationByHandle</c>, or safe synthetic fallback on non-Windows).
    /// </summary>
    public static FileObjectIdentity? GetFileObjectIdentity(string path)
    {
        if (!File.Exists(path)) return null;

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (OperatingSystem.IsWindows())
            {
                if (GetFileInformationByHandle(fs.SafeFileHandle, out var info))
                {
                    ulong size = ((ulong)info.FileSizeHigh << 32) | info.FileSizeLow;
                    return new FileObjectIdentity(
                        VolumeSerial: info.VolumeSerialNumber,
                        FileIndexHigh: info.FileIndexHigh,
                        FileIndexLow: info.FileIndexLow,
                        SizeBytes: size,
                        IsSynthetic: false);
                }
            }

            var fi = new FileInfo(path);
            return new FileObjectIdentity(
                VolumeSerial: (ulong)(Path.GetPathRoot(path)?.GetHashCode(StringComparison.OrdinalIgnoreCase) ?? 0),
                FileIndexHigh: (ulong)fi.CreationTimeUtc.Ticks,
                FileIndexLow: (ulong)fi.FullName.GetHashCode(StringComparison.OrdinalIgnoreCase),
                SizeBytes: (ulong)fi.Length,
                IsSynthetic: true);
        }
        catch
        {
            return null;
        }
    }

    public static bool SameObjectIdentity(FileObjectIdentity expected, FileObjectIdentity actual) =>
        expected.VolumeSerial == actual.VolumeSerial &&
        expected.FileIndexHigh == actual.FileIndexHigh &&
        expected.FileIndexLow == actual.FileIndexLow;

    public static bool IsStrictlyInsideRoot(string rootFull, string candidateFull)
    {
        string normalizedRoot = rootFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return candidateFull.StartsWith(normalizedRoot, comparison) &&
               candidateFull.Length > normalizedRoot.Length;
    }

    public static bool IsReparsePoint(string path)
    {
        try
        {
            if (!File.Exists(path) && !Directory.Exists(path)) return false;
            var attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool HasCaseInsensitiveSiblingCollision(string rootFull, string fileName)
    {
        try
        {
            foreach (var entry in Directory.EnumerateFileSystemEntries(rootFull))
            {
                if (string.Equals(Path.GetFileName(entry), fileName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Surface real errors during FileMode.CreateNew / Move.
        }
        return false;
    }

    private static string? TryGetFileSystemFormat(string rootFull)
    {
        try
        {
            string? driveRoot = Path.GetPathRoot(rootFull);
            return string.IsNullOrEmpty(driveRoot) ? null : new DriveInfo(driveRoot).DriveFormat;
        }
        catch
        {
            return null;
        }
    }

    private static ulong? TryGetAvailableFreeSpace(string rootFull)
    {
        try
        {
            string? driveRoot = Path.GetPathRoot(rootFull);
            return string.IsNullOrEmpty(driveRoot) ? null : (ulong)new DriveInfo(driveRoot).AvailableFreeSpace;
        }
        catch
        {
            return null;
        }
    }

    private static string SanitizeStagingToken(string transferId)
    {
        Span<char> chars = stackalloc char[Math.Min(transferId.Length, 48)];
        int idx = 0;
        foreach (char c in transferId)
        {
            if (idx >= chars.Length) break;
            chars[idx++] = char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '_';
        }
        string hashSuffix = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(transferId)))[..8].ToLowerInvariant();
        return idx == 0 ? hashSuffix : $"{new string(chars[..idx])}-{hashSuffix}";
    }

    private static bool IsBidiControl(char c) =>
        c is '\u200E' or '\u200F' or '\u061C' ||
        (c >= '\u202A' && c <= '\u202E') ||
        (c >= '\u2066' && c <= '\u2069');

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out BY_HANDLE_FILE_INFORMATION lpFileInformation);
}
