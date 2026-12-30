using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SilentBridge.Probe;

/// <summary>
/// Offset-addressable deterministic byte generator for G0 storage and TLS probes.
/// Produces identical bytes for any given 64-bit byte offset without storing the file in memory
/// and without relying on mutable stream state.
/// </summary>
public static class DeterministicData
{
    public const ulong DefaultSeed = 0x517EB21D6E000001UL;
    public const ulong ClientToServerSeed = 0x1111222233334444UL;
    public const ulong ServerToClientSeed = 0x5555666677778888UL;

    private const ulong GoldenGamma = 0x9E3779B97F4A7C15UL;
    private const ulong Mix1 = 0xBF58476D1CE4E5B9UL;
    private const ulong Mix2 = 0x94D049BB133111EBUL;

    /// <summary>
    /// Fills <paramref name="destination"/> with deterministic bytes corresponding to
    /// stream offsets [<paramref name="startOffset"/>, <paramref name="startOffset"/> + length).
    /// Matches Android <c>DeterministicGenerator.kt</c> bit-for-bit.
    /// </summary>
    public static void Fill(Span<byte> destination, long startOffset, ulong seed = DefaultSeed)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(startOffset);

        int written = 0;
        long currentOffset = startOffset;

        while (written < destination.Length)
        {
            ulong blockIndex = (ulong)currentOffset >> 3;
            int intraOffset = (int)(currentOffset & 7L);
            ulong word = Mix64(unchecked(seed + blockIndex * GoldenGamma));

            if (intraOffset == 0 && destination.Length - written >= 8)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(written, 8), word);
                written += 8;
                currentOffset += 8;
                continue;
            }

            Span<byte> tmp = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(tmp, word);
            int copy = Math.Min(8 - intraOffset, destination.Length - written);
            tmp.Slice(intraOffset, copy).CopyTo(destination.Slice(written, copy));
            written += copy;
            currentOffset += copy;
        }
    }

    /// <summary>
    /// Independently computes the SHA-256 digest of the deterministic sequence
    /// of length <paramref name="totalBytes"/> directly from the generator (without reading disk).
    /// </summary>
    public static byte[] ComputeExpectedSha256(
        long totalBytes,
        int chunkSize = 2 * 1024 * 1024,
        ulong seed = DefaultSeed)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(totalBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(chunkSize);

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[(int)Math.Min(totalBytes, chunkSize)];
        long offset = 0;

        while (offset < totalBytes)
        {
            int count = (int)Math.Min(buffer.Length, totalBytes - offset);
            Span<byte> slice = buffer.AsSpan(0, count);
            Fill(slice, offset, seed);
            hasher.AppendData(slice);
            offset += count;
        }

        return hasher.GetHashAndReset();
    }

    /// <summary>
    /// Computes SHA-256 by streaming an existing file from disk independently.
    /// </summary>
    public static byte[] ComputeFileSha256(string path, int bufferSize = 2 * 1024 * 1024)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize,
            FileOptions.SequentialScan);
        return SHA256.HashData(stream);
    }

    private static ulong Mix64(ulong z)
    {
        unchecked
        {
            z = (z ^ (z >> 30)) * Mix1;
            z = (z ^ (z >> 27)) * Mix2;
            return z ^ (z >> 31);
        }
    }
}
