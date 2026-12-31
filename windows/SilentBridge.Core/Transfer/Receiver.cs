using System.Security.Cryptography;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Transfer;

public abstract record AcceptChunkResult
{
    public sealed record Progress(ChunkAck Ack) : AcceptChunkResult;
    public sealed record RetryFrom(ChunkAck Ack) : AcceptChunkResult;
    public sealed record Blocked(ChunkAck Ack) : AcceptChunkResult;
}

/// <summary>
/// Bounded-window chunk receiver distinguishing <c>bytes_written</c> from <c>durable_offset</c>.
/// Guarantees disk flush before advancing durable offset, validates every chunk SHA-256 and
/// offset boundary, discards uncommitted windows on corruption, and supports prefix integrity
/// verification on crash reopen.
/// Authority: plan.md §4.1 & §4.2, HANDOFF.md G2 2.3, research/constraint-review.md F07, F10, F11.
/// </summary>
public sealed class Receiver : IDisposable
{
    private readonly Offer _offer;
    private readonly StagingHandle _staging;
    private readonly uint _maxWindowBytes;
    private readonly uint _maxWindowChunks;
    private readonly FileStream _stream;
    private readonly Action<ulong>? _persistDurableOffset;

    private ulong _bytesWritten;
    private ulong _durableOffset;
    private ulong _nextChunkIndex;
    private uint _uncommittedChunks;
    private uint _uncommittedBytes;
    private int _retryCount;
    private long _lastPayloadProgressUtcMs;
    private bool _disposed;

    public string TransferId => _offer.TransferId;
    public ulong BytesWritten => _bytesWritten;
    public ulong DurableOffset => _durableOffset;
    public ulong NextChunkIndex => _nextChunkIndex;
    public long LastPayloadProgressUtcMs => _lastPayloadProgressUtcMs;
    public uint UncommittedWindowChunks => _uncommittedChunks;
    public uint UncommittedWindowBytes => _uncommittedBytes;

    public Receiver(
        Offer offer,
        StagingHandle staging,
        ulong initialDurableOffset = 0,
        uint maxWindowBytes = BridgeConstants.MaxWindowBytes,
        uint maxWindowChunks = BridgeConstants.MaxWindowChunks,
        Action<ulong>? persistDurableOffset = null,
        long? nowUtcMs = null)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentNullException.ThrowIfNull(staging);

        _offer = offer;
        _staging = staging;
        _maxWindowBytes = Math.Min(maxWindowBytes, BridgeConstants.MaxWindowBytes);
        _maxWindowChunks = Math.Min(maxWindowChunks, BridgeConstants.MaxWindowChunks);
        _persistDurableOffset = persistDurableOffset;

        _nextChunkIndex = ChunkMath.ResumeChunkIndex(offer.TotalBytes, offer.ChunkBytes, initialDurableOffset)
            ?? throw new ArgumentOutOfRangeException(nameof(initialDurableOffset), initialDurableOffset,
                "Resume offset must be a chunk boundary or end of file.");
        _durableOffset = initialDurableOffset;
        _bytesWritten = initialDurableOffset;
        _stream = new FileStream(staging.StagingPath, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            if ((ulong)_stream.Length < initialDurableOffset)
            {
                throw new InvalidDataException("Staging file is shorter than the durable offset.");
            }
            if ((ulong)_stream.Length > initialDurableOffset)
            {
                _stream.SetLength(checked((long)initialDurableOffset));
                _stream.Flush(flushToDisk: true);
            }
            _stream.Seek(checked((long)initialDurableOffset), SeekOrigin.Begin);
        }
        catch
        {
            _stream.Dispose();
            throw;
        }
        _lastPayloadProgressUtcMs = nowUtcMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    public AcceptChunkResult AcceptChunk(
        string transferId,
        ulong chunkIndex,
        ulong offsetBytes,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> claimedDigestSha256,
        bool flushNow = false,
        long? nowUtcMs = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!string.Equals(transferId, _offer.TransferId, StringComparison.Ordinal))
        {
            return new AcceptChunkResult.Blocked(new ChunkAck(
                transferId, AckStatus.AckBlocked, _bytesWritten, _durableOffset, 0,
                ErrorCode.ErrorUnauthorized, "Transfer ID mismatch."));
        }

        var boundsErr = ChunkMath.ValidateChunkBounds(
            _offer.TotalBytes, _offer.ChunkBytes, _offer.TotalChunks,
            chunkIndex, offsetBytes, (uint)data.Length);
        if (boundsErr.HasValue)
        {
            return new AcceptChunkResult.Blocked(new ChunkAck(
                _offer.TransferId, AckStatus.AckBlocked, _bytesWritten, _durableOffset, 0,
                boundsErr.Value, $"Chunk bounds check failed: {boundsErr.Value}."));
        }

        // Reject out-of-order chunks or overflows beyond the uncommitted window.
        if (chunkIndex != _nextChunkIndex || offsetBytes != _bytesWritten)
        {
            return BuildRetryFrom(ErrorCode.ErrorInvalidOffset, $"Expected chunk {_nextChunkIndex} at offset {_bytesWritten}.");
        }

        if (_uncommittedChunks >= _maxWindowChunks || (ulong)_uncommittedBytes + (ulong)data.Length > _maxWindowBytes)
        {
            // Force a flush checkpoint before accepting more data if caller didn't trigger one.
            FlushCheckpoint();
        }

        // Verify SHA-256 of chunk bytes BEFORE writing.
        if (claimedDigestSha256.Length != BridgeConstants.DigestBytes)
        {
            return BuildRetryFrom(ErrorCode.ErrorDigestMismatch, "Chunk digest length != 32.");
        }

        byte[] actualHash = SHA256.HashData(data);
        if (!CryptographicOperations.FixedTimeEquals(actualHash, claimedDigestSha256))
        {
            return DiscardWindowAndRetryFrom(ErrorCode.ErrorDigestMismatch, $"Chunk {chunkIndex} SHA-256 mismatch; discarding uncommitted window.");
        }

        // Write bytes to staging (bytes_written advances; durable_offset does NOT advance until Flush+Commit).
        _stream.Seek(checked((long)offsetBytes), SeekOrigin.Begin);
        _stream.Write(data);
        _bytesWritten += (ulong)data.Length;
        _nextChunkIndex++;
        _uncommittedChunks++;
        _uncommittedBytes += (uint)data.Length;
        _lastPayloadProgressUtcMs = nowUtcMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        bool isFinalChunk = _nextChunkIndex == _offer.TotalChunks;
        // A byte window need not be a multiple of the chunk size. Checkpoint before
        // the sender would have to wait for room to send the next chunk.
        ulong nextLength = Math.Min(_offer.ChunkBytes, _offer.TotalBytes - _bytesWritten);
        bool windowFull = _uncommittedChunks >= _maxWindowChunks || _uncommittedBytes + nextLength > _maxWindowBytes;
        if (flushNow || windowFull || isFinalChunk)
        {
            FlushCheckpoint();
        }

        return new AcceptChunkResult.Progress(new ChunkAck(
            TransferId: _offer.TransferId,
            Status: AckStatus.AckProgress,
            BytesWritten: _bytesWritten,
            DurableOffset: _durableOffset,
            RetryFromOffset: 0,
            ErrorCode: ErrorCode.ErrorUnspecified,
            Detail: string.Empty));
    }

    /// <summary>
    /// Flushes staged bytes to disk FIRST, then invokes the journal callback to advance
    /// <see cref="DurableOffset"/>. Never reports durable progress ahead of disk (F11).
    /// </summary>
    public void FlushCheckpoint()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_bytesWritten == _durableOffset)
        {
            return;
        }

        _stream.Flush(flushToDisk: true);
        _persistDurableOffset?.Invoke(_bytesWritten);

        _durableOffset = _bytesWritten;
        _uncommittedChunks = 0;
        _uncommittedBytes = 0;
        _retryCount = 0;
    }

    /// <summary>
    /// Validates <see cref="Finish"/> against the <see cref="Offer"/> and an INDEPENDENT SHA-256
    /// computed directly over the flushed staging file on disk.
    /// </summary>
    public ErrorCode? FinalizeAndVerify(Finish finish)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(finish);

        if (!string.Equals(finish.TransferId, _offer.TransferId, StringComparison.Ordinal))
        {
            return ErrorCode.ErrorUnauthorized;
        }

        FlushCheckpoint();

        if (_bytesWritten != _offer.TotalBytes || _nextChunkIndex != _offer.TotalChunks)
        {
            return ErrorCode.ErrorSizeConflict;
        }

        // Flush OS buffers before independent full-file read.
        _stream.Flush(flushToDisk: true);
        byte[] stagedSha256 = Inbox.ComputeIndependentSha256(_staging.StagingPath);

        return ChunkMath.ValidateFinish(
            _offer.TotalBytes,
            _offer.TotalChunks,
            _offer.ExpectedFileSha256,
            finish.TotalBytes,
            finish.TotalChunks,
            finish.FinalFileSha256,
            stagedSha256);
    }

    /// <summary>
    /// Control keepalives do NOT refresh payload stall timestamp (F07).
    /// </summary>
    public bool IsStalled(long nowUtcMs) =>
        nowUtcMs - _lastPayloadProgressUtcMs >= (long)BridgeConstants.StalledStreamTimeoutSeconds * 1000L;

    /// <summary>
    /// Verifies previously committed prefix bytes on reopen after a crash/power loss (F11).
    /// If an earlier verified chunk is corrupted or truncated, returns false so recovery moves to Review
    /// rather than resuming over bad bytes.
    /// </summary>
    public static bool VerifyPrefixIntegrity(
        string stagingPath,
        ulong durableOffset,
        uint chunkBytes,
        ReadOnlySpan<byte> expectedChunkDigests)
    {
        if (!File.Exists(stagingPath) || chunkBytes is 0 or > BridgeConstants.DefaultChunkBytes)
            return false;
        if (durableOffset == 0) return true;

        int index = 0;
        try
        {
            foreach (var hash in HashChunks(stagingPath, 0, durableOffset, chunkBytes))
            {
                if (expectedChunkDigests.Length - index < hash.Length ||
                    !CryptographicOperations.FixedTimeEquals(hash, expectedChunkDigests.Slice(index, hash.Length)))
                    return false;
                index += hash.Length;
            }
        }
        catch (EndOfStreamException)
        {
            return false;
        }
        return true;
    }

    internal static IEnumerable<byte[]> HashChunks(string path, ulong start, ulong end, uint chunkBytes)
    {
        if (start == end) yield break;
        ArgumentOutOfRangeException.ThrowIfZero(chunkBytes);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        file.Position = checked((long)start);
        byte[] buffer = new byte[Math.Min(chunkBytes, end - start)];
        for (ulong offset = start; offset < end;)
        {
            int length = (int)Math.Min(chunkBytes, end - offset);
            file.ReadExactly(buffer, 0, length);
            yield return SHA256.HashData(buffer.AsSpan(0, length));
            offset += (uint)length;
        }
    }

    private AcceptChunkResult DiscardWindowAndRetryFrom(ErrorCode code, string detail)
    {
        // Truncate uncommitted window back to last durable boundary (F11).
        _stream.SetLength(checked((long)_durableOffset));
        _stream.Flush(flushToDisk: true);
        _stream.Seek(checked((long)_durableOffset), SeekOrigin.Begin);

        _bytesWritten = _durableOffset;
        _nextChunkIndex = ChunkMath.ResumeChunkIndex(_offer.TotalBytes, _offer.ChunkBytes, _durableOffset)
            ?? throw new InvalidDataException("Invalid durable offset during retry.");
        _uncommittedChunks = 0;
        _uncommittedBytes = 0;

        if (_offer.SourceMode == SourceMode.SourceRestartOnly)
        {
            return new AcceptChunkResult.Blocked(new ChunkAck(
                _offer.TransferId, AckStatus.AckBlocked, _bytesWritten, _durableOffset, 0,
                code, "Restart-only source cannot retry from durable offset."));
        }

        _retryCount++;
        if (_retryCount > BridgeConstants.MaxReconnectAttempts)
        {
            return new AcceptChunkResult.Blocked(new ChunkAck(
                _offer.TransferId, AckStatus.AckBlocked, _bytesWritten, _durableOffset, _durableOffset,
                code, $"Retry cap ({BridgeConstants.MaxReconnectAttempts}) exceeded: {detail}"));
        }

        return BuildRetryFrom(code, detail);
    }

    private AcceptChunkResult BuildRetryFrom(ErrorCode code, string detail) =>
        new AcceptChunkResult.RetryFrom(new ChunkAck(
            TransferId: _offer.TransferId,
            Status: AckStatus.AckRetryFrom,
            BytesWritten: _bytesWritten,
            DurableOffset: _durableOffset,
            RetryFromOffset: _durableOffset,
            ErrorCode: code,
            Detail: detail));

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _stream.Dispose();
    }
}
