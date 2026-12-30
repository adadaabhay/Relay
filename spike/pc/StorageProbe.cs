using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace SilentBridge.Probe;

public sealed record StorageProbeResult(
    string TargetRoot,
    string FinalFileName,
    long TotalBytes,
    long CheckpointOffset,
    int ChunkSize,
    TimeSpan WritePart1,
    TimeSpan FlushPart1,
    TimeSpan ReopenVerifyPrefix,
    TimeSpan WritePart2,
    TimeSpan FlushPart2,
    TimeSpan Publish,
    TimeSpan IndependentHash,
    string ExpectedSha256Hex,
    string ActualSha256Hex,
    int FinalObjectCount,
    int RemainingStagingCount,
    bool Passed);

public sealed record StorageNegativeCheckResult(
    string Name,
    bool Passed,
    string Detail);

internal sealed record CheckpointState(
    long TotalBytes,
    long DurableOffset,
    string PrefixSha256Hex,
    string StagingFileName,
    string FinalFileName,
    DateTimeOffset UpdatedUtc);

/// <summary>
/// Gate G0 item 0.2 storage probe (F08, F09, F11).
/// Exercises preflight space/format/name checks, durable 64-bit random-access writes,
/// checkpoint beyond halfway, close + reopen + prefix verification, finish, flush,
/// same-directory atomic no-overwrite publication, independent SHA-256 verification,
/// cancellation cleanup, and denied/invalid destination rejection.
/// </summary>
public static class StorageProbe
{
    public const long DefaultTotalBytes = 1_073_741_824L; // 1 GiB
    public const int DefaultChunkSize = 2 * 1024 * 1024;  // 2 MiB
    private const long SafetyMarginBytes = 32L * 1024 * 1024; // 32 MiB extra headroom
    private const long Fat32MaxFileBytes = (1L << 32) - 1; // 4 GiB - 1

    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static void ValidateFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
            throw new ArgumentException("Destination file name cannot be empty.", nameof(fileName));

        if (fileName.IndexOfAny(new[] { '\\', '/', ':', '*', '?', '"', '<', '>', '|' }) >= 0)
            throw new ArgumentException($"Destination file name '{fileName}' contains disallowed path or stream characters.", nameof(fileName));

        if (fileName.EndsWith('.') || fileName.EndsWith(' '))
            throw new ArgumentException($"Destination file name '{fileName}' cannot end with a dot or space on Windows.", nameof(fileName));

        if (fileName is "." or "..")
            throw new ArgumentException($"Destination file name '{fileName}' is invalid.", nameof(fileName));

        foreach (char c in fileName)
        {
            if (char.IsControl(c) || c is '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E' or '\u2066' or '\u2067' or '\u2068' or '\u2069')
                throw new ArgumentException($"Destination file name '{fileName}' contains control or bidirectional override characters.", nameof(fileName));
        }

        int dotIndex = fileName.IndexOf('.');
        string stem = dotIndex >= 0 ? fileName[..dotIndex] : fileName;
        if (ReservedDeviceNames.Contains(stem.TrimEnd(' ')))
            throw new ArgumentException($"Destination file name '{fileName}' uses a Windows reserved device name.", nameof(fileName));
    }

    public static void PreflightDestination(string targetRoot, string finalFileName, long totalBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetRoot);
        ArgumentOutOfRangeException.ThrowIfNegative(totalBytes);
        ValidateFileName(finalFileName);

        string fullRoot = Path.GetFullPath(targetRoot);
        if (File.Exists(fullRoot))
            throw new IOException($"Destination directory '{fullRoot}' is blocked by an existing file.");

        Directory.CreateDirectory(fullRoot);

        var dirInfo = new DirectoryInfo(fullRoot);
        if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"Destination directory '{fullRoot}' is a reparse point / symlink; refusing unconfined write.");

        string? rootDrive = Path.GetPathRoot(fullRoot);
        if (string.IsNullOrEmpty(rootDrive))
            throw new IOException($"Cannot determine volume root for '{fullRoot}'.");

        var drive = new DriveInfo(rootDrive);
        if (!drive.IsReady)
            throw new IOException($"Volume '{rootDrive}' is not ready.");

        if (string.Equals(drive.DriveFormat, "FAT32", StringComparison.OrdinalIgnoreCase) && totalBytes > Fat32MaxFileBytes)
            throw new IOException($"FAT32 volume '{rootDrive}' cannot store {totalBytes} bytes (max {Fat32MaxFileBytes}).");

        long requiredBytes = totalBytes + SafetyMarginBytes;
        if (drive.AvailableFreeSpace < requiredBytes)
            throw new IOException($"Insufficient free space on '{rootDrive}': available={drive.AvailableFreeSpace} bytes, required={requiredBytes} bytes.");

        string finalPath = Path.GetFullPath(Path.Combine(fullRoot, finalFileName));
        string normalizedRoot = fullRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!finalPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
            throw new IOException($"Resolved destination path '{finalPath}' escapes target root '{fullRoot}'.");

        if (File.Exists(finalPath) || Directory.Exists(finalPath))
            throw new IOException($"Destination '{finalPath}' already exists; refusing to overwrite.");
    }

    public static StorageProbeResult Run(
        string targetRoot,
        string finalFileName = "probe-1gib.bin",
        long totalBytes = DefaultTotalBytes,
        int chunkSize = DefaultChunkSize,
        CancellationToken cancellationToken = default,
        Action<long>? onChunkWritten = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(chunkSize);
        PreflightDestination(targetRoot, finalFileName, totalBytes);

        string fullRoot = Path.GetFullPath(targetRoot);
        string stagingFileName = $".{finalFileName}.staging";
        string checkpointFileName = $".{finalFileName}.checkpoint.json";
        string stagingPath = Path.Combine(fullRoot, stagingFileName);
        string checkpointPath = Path.Combine(fullRoot, checkpointFileName);
        string finalPath = Path.Combine(fullRoot, finalFileName);

        // Choose checkpoint strictly beyond halfway (aligned to chunkSize when possible).
        long half = totalBytes / 2;
        long checkpointOffset = Math.Min(totalBytes, ((half / chunkSize) + 1) * chunkSize);
        if (checkpointOffset <= half && totalBytes > 0)
            checkpointOffset = Math.Min(totalBytes, half + 1);

        byte[] buffer = new byte[(int)Math.Min(Math.Max(totalBytes, 1), chunkSize)];
        var write1Sw = new Stopwatch();
        var flush1Sw = new Stopwatch();
        var reopenVerifySw = new Stopwatch();
        var write2Sw = new Stopwatch();
        var flush2Sw = new Stopwatch();
        var publishSw = new Stopwatch();
        var hashSw = new Stopwatch();

        try
        {
            // Phase 1: Write [0, checkpointOffset), flush durably, persist checkpoint, close handle completely.
            string part1ShaHex;
            using (var prefixHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            using (SafeFileHandle handle = File.OpenHandle(
                stagingPath,
                FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.None,
                FileOptions.RandomAccess))
            {
                write1Sw.Start();
                long offset = 0;
                while (offset < checkpointOffset)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int count = (int)Math.Min(buffer.Length, checkpointOffset - offset);
                    Span<byte> slice = buffer.AsSpan(0, count);
                    DeterministicData.Fill(slice, offset);
                    RandomAccess.Write(handle, slice, offset);
                    prefixHasher.AppendData(slice);
                    offset += count;
                    onChunkWritten?.Invoke(offset);
                }
                write1Sw.Stop();

                flush1Sw.Start();
                RandomAccess.FlushToDisk(handle);
                flush1Sw.Stop();

                part1ShaHex = Convert.ToHexStringLower(prefixHasher.GetHashAndReset());
            }

            WriteCheckpointAtomic(
                checkpointPath,
                new CheckpointState(totalBytes, checkpointOffset, part1ShaHex, stagingFileName, finalFileName, DateTimeOffset.UtcNow));

            // Phase 2: Reopen beyond halfway, independently verify persisted prefix against checkpoint, write remainder.
            CheckpointState? loaded = JsonSerializer.Deserialize<CheckpointState>(File.ReadAllText(checkpointPath));
            if (loaded is null || loaded.DurableOffset != checkpointOffset || loaded.TotalBytes != totalBytes)
                throw new InvalidDataException("Checkpoint state mismatch after reopen.");

            using (SafeFileHandle handle = File.OpenHandle(
                stagingPath,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.None,
                FileOptions.RandomAccess))
            {
                reopenVerifySw.Start();
                long diskLength = RandomAccess.GetLength(handle);
                if (diskLength < loaded.DurableOffset)
                    throw new InvalidDataException($"Staging length {diskLength} is behind checkpoint {loaded.DurableOffset}.");

                using (var verifyHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    long vOffset = 0;
                    while (vOffset < loaded.DurableOffset)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        int count = (int)Math.Min(buffer.Length, loaded.DurableOffset - vOffset);
                        Span<byte> slice = buffer.AsSpan(0, count);
                        int read = RandomAccess.Read(handle, slice, vOffset);
                        if (read <= 0)
                            throw new EndOfStreamException($"Unexpected EOF while verifying prefix at offset {vOffset}.");
                        verifyHasher.AppendData(slice[..read]);
                        vOffset += read;
                    }
                    string diskPrefixHex = Convert.ToHexStringLower(verifyHasher.GetHashAndReset());
                    if (!CryptographicOperations.FixedTimeEquals(
                        Convert.FromHexString(diskPrefixHex),
                        Convert.FromHexString(loaded.PrefixSha256Hex)))
                    {
                        throw new InvalidDataException("Persisted prefix hash does not match checkpoint digest.");
                    }
                }
                reopenVerifySw.Stop();

                write2Sw.Start();
                long offset = loaded.DurableOffset;
                while (offset < totalBytes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int count = (int)Math.Min(buffer.Length, totalBytes - offset);
                    Span<byte> slice = buffer.AsSpan(0, count);
                    DeterministicData.Fill(slice, offset);
                    RandomAccess.Write(handle, slice, offset);
                    offset += count;
                }
                write2Sw.Stop();

                flush2Sw.Start();
                RandomAccess.FlushToDisk(handle);
                flush2Sw.Stop();
            }

            // Phase 3: Same-directory atomic no-overwrite publication.
            publishSw.Start();
            File.Move(stagingPath, finalPath, overwrite: false);
            publishSw.Stop();

            // Remove checkpoint metadata after publication succeeded.
            if (File.Exists(checkpointPath))
                File.Delete(checkpointPath);
        }
        catch (OperationCanceledException)
        {
            SafeDelete(stagingPath);
            SafeDelete(checkpointPath);
            SafeDelete(checkpointPath + ".tmp");
            throw;
        }

        // Phase 4: Independent SHA-256 over the actual published file vs generator expectation.
        hashSw.Start();
        byte[] actualHash = DeterministicData.ComputeFileSha256(finalPath, chunkSize);
        hashSw.Stop();

        byte[] expectedHash = DeterministicData.ComputeExpectedSha256(totalBytes, chunkSize);
        bool hashMatches = CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);

        string[] entries = Directory.GetFileSystemEntries(fullRoot);
        int finalCount = entries.Count(e => string.Equals(Path.GetFileName(e), finalFileName, StringComparison.OrdinalIgnoreCase));
        int stagingCount = entries.Count(e =>
        {
            string n = Path.GetFileName(e);
            return n.Contains(".staging", StringComparison.OrdinalIgnoreCase)
                || n.Contains(".checkpoint", StringComparison.OrdinalIgnoreCase)
                || n.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);
        });

        long actualLen = new FileInfo(finalPath).Length;
        bool passed = hashMatches && actualLen == totalBytes && finalCount == 1 && stagingCount == 0;

        return new StorageProbeResult(
            fullRoot,
            finalFileName,
            totalBytes,
            checkpointOffset,
            chunkSize,
            write1Sw.Elapsed,
            flush1Sw.Elapsed,
            reopenVerifySw.Elapsed,
            write2Sw.Elapsed,
            flush2Sw.Elapsed,
            publishSw.Elapsed,
            hashSw.Elapsed,
            Convert.ToHexStringLower(expectedHash),
            Convert.ToHexStringLower(actualHash),
            finalCount,
            stagingCount,
            passed);
    }

    public static IReadOnlyList<StorageNegativeCheckResult> RunNegativeChecks(string baseTempDir)
    {
        var results = new List<StorageNegativeCheckResult>();

        // 1. Cancel mid-write (after chunk 1 is actually written to staging on disk) -> zero final objects, zero untracked staging.
        string cancelDir = Path.Combine(baseTempDir, "cancel-case");
        using (var cts = new CancellationTokenSource())
        {
            long bytesBeforeCancel = 0;
            bool canceled = false;
            try
            {
                Run(
                    cancelDir,
                    "canceled.bin",
                    totalBytes: 8L * 1024 * 1024,
                    chunkSize: 1024 * 1024,
                    cts.Token,
                    onChunkWritten: written =>
                    {
                        bytesBeforeCancel = written;
                        cts.Cancel();
                    });
            }
            catch (OperationCanceledException)
            {
                canceled = true;
            }
            int leftovers = Directory.Exists(cancelDir) ? Directory.GetFileSystemEntries(cancelDir).Length : 0;
            results.Add(new StorageNegativeCheckResult(
                "Cancel mid-write cleans staging",
                canceled && bytesBeforeCancel > 0 && leftovers == 0,
                $"canceled={canceled}, bytesWrittenBeforeCancel={bytesBeforeCancel}, leftovers={leftovers}"));
        }

        // 2. Denied destination (existing file blocks target directory path).
        string blockerPath = Path.Combine(baseTempDir, "not-a-directory");
        File.WriteAllText(blockerPath, "blocker");
        bool deniedBlocked = false;
        string deniedDetail = string.Empty;
        try
        {
            PreflightDestination(blockerPath, "out.bin", 1024);
        }
        catch (IOException ex)
        {
            deniedBlocked = true;
            deniedDetail = ex.Message;
        }
        results.Add(new StorageNegativeCheckResult(
            "Denied/blocked destination rejected",
            deniedBlocked,
            deniedDetail));

        // 3. No-overwrite destination check (existing target must not be replaced).
        string collisionDir = Path.Combine(baseTempDir, "collision-case");
        Directory.CreateDirectory(collisionDir);
        string existing = Path.Combine(collisionDir, "existing.bin");
        File.WriteAllText(existing, "keep-me");
        bool collisionBlocked = false;
        try
        {
            PreflightDestination(collisionDir, "existing.bin", 1024);
        }
        catch (IOException)
        {
            collisionBlocked = true;
        }
        bool contentPreserved = string.Equals(File.ReadAllText(existing), "keep-me", StringComparison.Ordinal);
        results.Add(new StorageNegativeCheckResult(
            "No-overwrite preserves existing file",
            collisionBlocked && contentPreserved,
            $"blocked={collisionBlocked}, preserved={contentPreserved}"));

        // 4. Unsafe Windows names (reserved device name with extension, ADS colon, bidi override, traversal).
        string[] badNames = { "NUL.txt", "CON", "evil:stream.bin", "bad\u202Etxt.bin", "..\\escape.bin", "trailing." };
        int rejected = 0;
        foreach (string bad in badNames)
        {
            try
            {
                ValidateFileName(bad);
            }
            catch (ArgumentException)
            {
                rejected++;
            }
        }
        results.Add(new StorageNegativeCheckResult(
            "Unsafe Windows destination names rejected",
            rejected == badNames.Length,
            $"rejected={rejected}/{badNames.Length}"));

        return results;
    }

    private static void WriteCheckpointAtomic(string path, CheckpointState state)
    {
        string tmpPath = path + ".tmp";
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(state);
        using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(json);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmpPath, path, overwrite: true);
    }

    private static void SafeDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
