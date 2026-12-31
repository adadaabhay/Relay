using System.Security.Cryptography;

namespace SilentBridge.Core.Protocol;

public sealed record ChunkPlan(
    ulong TotalBytes,
    uint ChunkBytes,
    ulong TotalChunks,
    ulong? FinalChunkOffset,
    uint FinalChunkLength,
    ulong DigestIndexBytes
);

public sealed record WindowPlan(
    ulong TotalChunks,
    uint WindowChunks,
    ulong TrailingChunksInFinalWindow,
    uint FinalChunkLength,
    bool MustFinalizeWithoutFullWindow
);

/// <summary>
/// Pure unsigned 64-bit chunk planning and conflict validation.
/// Zero signed-32-bit arithmetic anywhere — handles 0-byte (no phantom chunk) through 7+ GB files safely.
/// </summary>
public static class ChunkMath
{
    public static ChunkPlan ComputeChunkPlan(ulong totalBytes, uint chunkBytes = BridgeConstants.DefaultChunkBytes)
    {
        if (chunkBytes == 0 || chunkBytes > BridgeConstants.DefaultChunkBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(chunkBytes),
                $"chunkBytes must be in [1, {BridgeConstants.DefaultChunkBytes}].");
        }

        if (totalBytes == 0)
        {
            return new ChunkPlan(
                TotalBytes: 0,
                ChunkBytes: chunkBytes,
                TotalChunks: 0,
                FinalChunkOffset: null,
                FinalChunkLength: 0,
                DigestIndexBytes: 0);
        }

        ulong cb = chunkBytes;
        ulong totalChunks = ((totalBytes - 1UL) / cb) + 1UL;
        ulong finalChunkIndex = totalChunks - 1UL;
        ulong finalOffset = checked(finalChunkIndex * cb);
        uint finalLength = (uint)(totalBytes - finalOffset);
        ulong digestIndexBytes = checked(totalChunks * (ulong)BridgeConstants.DigestBytes);

        return new ChunkPlan(
            TotalBytes: totalBytes,
            ChunkBytes: chunkBytes,
            TotalChunks: totalChunks,
            FinalChunkOffset: finalOffset,
            FinalChunkLength: finalLength,
            DigestIndexBytes: digestIndexBytes);
    }

    internal static ulong? ResumeChunkIndex(ulong totalBytes, uint chunkBytes, ulong offset)
    {
        if (chunkBytes is 0 or > BridgeConstants.DefaultChunkBytes || offset > totalBytes)
        {
            return null;
        }
        // The last durable chunk can be shorter than the negotiated chunk size.
        if (offset == totalBytes)
        {
            return ComputeChunkPlan(totalBytes, chunkBytes).TotalChunks;
        }
        return offset % chunkBytes == 0 ? offset / chunkBytes : null;
    }

    public static (ulong Offset, uint Length) GetChunkSlice(ulong totalBytes, uint chunkBytes, ulong chunkIndex)
    {
        var plan = ComputeChunkPlan(totalBytes, chunkBytes);
        if (chunkIndex >= plan.TotalChunks)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkIndex), $"chunkIndex {chunkIndex} out of range [0, {plan.TotalChunks}).");
        }

        ulong offset = checked(chunkIndex * (ulong)chunkBytes);
        uint length = chunkIndex == plan.TotalChunks - 1UL ? plan.FinalChunkLength : chunkBytes;
        return (offset, length);
    }

    /// <summary>
    /// Validates an incoming ChunkData against its Offer bounds.
    /// Returns <see langword="null"/> when valid, or the exact <see cref="ErrorCode"/> on conflict.
    /// </summary>
    public static ErrorCode? ValidateChunkBounds(
        ulong offerTotalBytes,
        uint offerChunkBytes,
        ulong offerTotalChunks,
        ulong chunkIndex,
        ulong offsetBytes,
        uint dataLength)
    {
        if (offerTotalBytes == 0 || offerTotalChunks == 0)
        {
            // Phantom chunk on a zero-byte file is always an invalid offset.
            return ErrorCode.ErrorInvalidOffset;
        }

        if (offerChunkBytes == 0 || offerChunkBytes > BridgeConstants.DefaultChunkBytes)
        {
            return ErrorCode.ErrorInvalidLimits;
        }

        var expectedPlan = ComputeChunkPlan(offerTotalBytes, offerChunkBytes);
        if (expectedPlan.TotalChunks != offerTotalChunks)
        {
            return ErrorCode.ErrorSizeConflict;
        }

        if (chunkIndex >= offerTotalChunks)
        {
            return ErrorCode.ErrorInvalidOffset;
        }

        var (expectedOffset, expectedLength) = GetChunkSlice(offerTotalBytes, offerChunkBytes, chunkIndex);
        if (offsetBytes != expectedOffset)
        {
            return ErrorCode.ErrorInvalidOffset;
        }

        if (dataLength == 0 || dataLength != expectedLength)
        {
            return ErrorCode.ErrorSizeConflict;
        }

        return null;
    }

    /// <summary>
    /// Validates a <see cref="Finish"/> end-record against the <see cref="Offer"/> and
    /// independently computed staged SHA-256 digest.
    /// Uses constant-time digest comparison.
    /// </summary>
    public static ErrorCode? ValidateFinish(
        ulong offerTotalBytes,
        ulong offerTotalChunks,
        ReadOnlySpan<byte> offerExpectedFileSha256,
        ulong finishTotalBytes,
        ulong finishTotalChunks,
        ReadOnlySpan<byte> finishFinalFileSha256,
        ReadOnlySpan<byte> stagedSha256)
    {
        if (finishTotalBytes != offerTotalBytes || finishTotalChunks != offerTotalChunks)
        {
            return ErrorCode.ErrorSizeConflict;
        }

        if (finishFinalFileSha256.Length != BridgeConstants.DigestBytes ||
            stagedSha256.Length != BridgeConstants.DigestBytes)
        {
            return ErrorCode.ErrorDigestMismatch;
        }

        if (offerExpectedFileSha256.Length != 0)
        {
            if (offerExpectedFileSha256.Length != BridgeConstants.DigestBytes ||
                !CryptographicOperations.FixedTimeEquals(finishFinalFileSha256, offerExpectedFileSha256))
            {
                return ErrorCode.ErrorDigestMismatch;
            }
        }

        if (!CryptographicOperations.FixedTimeEquals(finishFinalFileSha256, stagedSha256))
        {
            return ErrorCode.ErrorDigestMismatch;
        }

        return null;
    }

    public static WindowPlan ComputeWindowPlan(
        ulong totalBytes,
        uint chunkBytes = BridgeConstants.DefaultChunkBytes,
        uint windowChunks = BridgeConstants.MaxWindowChunks)
    {
        if (windowChunks == 0 || windowChunks > BridgeConstants.MaxWindowChunks)
        {
            throw new ArgumentOutOfRangeException(nameof(windowChunks), $"windowChunks must be in [1, {BridgeConstants.MaxWindowChunks}].");
        }

        var plan = ComputeChunkPlan(totalBytes, chunkBytes);
        ulong trailing = plan.TotalChunks == 0 ? 0UL : plan.TotalChunks % (ulong)windowChunks;

        return new WindowPlan(
            TotalChunks: plan.TotalChunks,
            WindowChunks: windowChunks,
            TrailingChunksInFinalWindow: trailing,
            FinalChunkLength: plan.FinalChunkLength,
            MustFinalizeWithoutFullWindow: true);
    }

    /// <summary>
    /// Validates deliberate text handoff payload size (≤ 32 KiB UTF-8) and 60 s offer TTL.
    /// </summary>
    public static ErrorCode? ValidateTextOffer(
        ReadOnlySpan<byte> utf8Text,
        ulong createdAtUtcMs,
        ulong expiresAtUtcMs,
        ulong nowUtcMs)
    {
        if (utf8Text.Length > BridgeConstants.MaxTextBytes)
        {
            return ErrorCode.ErrorQuotaExceeded;
        }

        ulong maxExpiry = createdAtUtcMs + ((ulong)BridgeConstants.TextOfferTtlSeconds * 1000UL);
        if (expiresAtUtcMs <= createdAtUtcMs || expiresAtUtcMs > maxExpiry)
        {
            return ErrorCode.ErrorExpired;
        }

        if (nowUtcMs >= expiresAtUtcMs)
        {
            return ErrorCode.ErrorExpired;
        }

        return null;
    }
}
