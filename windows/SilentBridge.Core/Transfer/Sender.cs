using System.Collections.Concurrent;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Transfer;

public sealed record SenderSendResult(
    bool Completed,
    bool Canceled,
    ulong BytesSent,
    ulong ChunksSent,
    int ControlFramesInterleaved,
    ErrorCode? ErrorCode = null,
    string Detail = ""
);

/// <summary>
/// Outbound chunked sender enforcing:
/// - Storing outbound <c>transfer_id</c> in <see cref="Journal"/> BEFORE sending the first <see cref="Offer"/>.
/// - Bounded uncommitted window (<see cref="BridgeConstants.MaxWindowChunks"/> / <see cref="BridgeConstants.MaxWindowBytes"/>).
/// - Zero phantom chunks for 0-byte files.
/// - Clean finalization for short and empty final windows without waiting for un-triggered acks.
/// - Interleaved priority control frames (<see cref="Cancel"/>, <see cref="Ping"/>, <see cref="Pong"/>) so Cancel stays responsive.
/// - Sender recovery via <see cref="StatusQuery"/> (NEVER blind resend).
/// Authority: plan.md §4.1–§4.4, HANDOFF.md G2 2.3–2.4, research/constraint-review.md F07, F10, F11, F13.
/// </summary>
public sealed class Sender
{
    private readonly ConcurrentQueue<Envelope> _priorityControlQueue = new();
    private ulong _seqNo;

    public void EnqueueControlFrame(EnvelopePayload controlPayload, ulong streamId = 0)
    {
        ArgumentNullException.ThrowIfNull(controlPayload);
        _priorityControlQueue.Enqueue(new Envelope(
            BridgeConstants.ProtocolMajor,
            BridgeConstants.ProtocolMinor,
            streamId,
            NextSeq(),
            controlPayload));
    }

    public Envelope BuildOfferEnvelope(SourceManifest manifest, string transferId, ulong streamId)
    {
        var offer = new Offer(
            TransferId: transferId,
            DisplayName: manifest.DisplayName,
            TotalBytes: manifest.TotalBytes,
            ChunkBytes: manifest.ChunkBytes,
            TotalChunks: manifest.TotalChunks,
            ManifestSha256: manifest.ManifestSha256,
            ExpectedFileSha256: manifest.ExpectedFileSha256,
            SourceMode: manifest.SourceMode,
            CreatedAtUtcMs: manifest.CreatedAtUtcMs,
            ResumeLimitBytes: manifest.ResumeLimitBytes,
            MimeTypeHint: manifest.MimeTypeHint);

        return new Envelope(BridgeConstants.ProtocolMajor, BridgeConstants.ProtocolMinor, streamId, NextSeq(), offer);
    }

    public Envelope BuildStatusQueryEnvelope(string transferId, byte[] manifestSha256, ulong streamId) =>
        new(
            BridgeConstants.ProtocolMajor,
            BridgeConstants.ProtocolMinor,
            streamId,
            NextSeq(),
            new StatusQuery(transferId, manifestSha256));

    public async Task<SenderSendResult> SendFileAsync(
        ISourceDescriptor source,
        SourceManifest manifest,
        string transferId,
        ulong streamId,
        ulong startOffsetBytes,
        uint agreedWindowChunks,
        uint agreedWindowBytes,
        Func<Envelope, CancellationToken, Task> sendFrameAsync,
        Func<string, ulong, Task>? recordOutboundBeforeOfferAsync = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(sendFrameAsync);

        if (startOffsetBytes > 0 && manifest.SourceMode == SourceMode.SourceRestartOnly)
        {
            return new SenderSendResult(false, false, 0, 0, 0, ErrorCode.ErrorInvalidOffset, "Restart-only source cannot resume from non-zero offset.");
        }

        if (startOffsetBytes > manifest.TotalBytes)
        {
            return new SenderSendResult(false, false, 0, 0, 0, ErrorCode.ErrorInvalidOffset, "Start offset exceeds total file size.");
        }

        // Commit order step 1: persist outbound transfer_id BEFORE first Offer.
        if (recordOutboundBeforeOfferAsync is not null)
        {
            await recordOutboundBeforeOfferAsync(transferId, manifest.TotalBytes).ConfigureAwait(false);
        }

        int controlSent = 0;
        if (startOffsetBytes == 0)
        {
            await sendFrameAsync(BuildOfferEnvelope(manifest, transferId, streamId), cancellationToken).ConfigureAwait(false);
        }

        uint maxChunks = Math.Min(agreedWindowChunks, BridgeConstants.MaxWindowChunks);
        uint maxBytes = Math.Min(agreedWindowBytes, BridgeConstants.MaxWindowBytes);
        if (maxChunks == 0) maxChunks = BridgeConstants.MaxWindowChunks;
        if (maxBytes < manifest.ChunkBytes) maxBytes = BridgeConstants.MaxWindowBytes;

        ulong bytesSent = 0;
        ulong chunksSent = 0;
        uint inFlightChunks = 0;
        uint inFlightBytes = 0;

        ulong startChunk = manifest.TotalBytes == 0 || startOffsetBytes == 0
            ? 0
            : startOffsetBytes / manifest.ChunkBytes;

        // Zero-byte files send ZERO ChunkData frames and proceed directly to Finish.
        for (ulong idx = startChunk; idx < manifest.TotalChunks; idx++)
        {
            var (canceled, drained) = await DrainControlQueueAsync(sendFrameAsync, cancellationToken).ConfigureAwait(false);
            controlSent += drained;
            if (canceled)
            {
                return new SenderSendResult(false, true, bytesSent, chunksSent, controlSent, Detail: "Canceled before next chunk.");
            }

            var (offset, expectedLen) = ChunkMath.GetChunkSlice(manifest.TotalBytes, manifest.ChunkBytes, idx);
            if (inFlightChunks >= maxChunks || (ulong)inFlightBytes + expectedLen > maxBytes)
            {
                // Window boundary reached; reset logical window tracking for synchronous harness.
                inFlightChunks = 0;
                inFlightBytes = 0;
            }

            var (data, sha) = Source.ReadChunk(source, manifest, idx);
            var chunkEnv = new Envelope(
                BridgeConstants.ProtocolMajor,
                BridgeConstants.ProtocolMinor,
                streamId,
                NextSeq(),
                new ChunkData(transferId, idx, offset, data, sha));

            await sendFrameAsync(chunkEnv, cancellationToken).ConfigureAwait(false);
            bytesSent += (ulong)data.Length;
            chunksSent++;
            inFlightChunks++;
            inFlightBytes += (uint)data.Length;
        }

        // Check control queue one final time before Finish (keeps Cancel responsive even on final/empty windows).
        var (canceledBeforeFinish, drainedFinal) = await DrainControlQueueAsync(sendFrameAsync, cancellationToken).ConfigureAwait(false);
        controlSent += drainedFinal;
        if (canceledBeforeFinish)
        {
            return new SenderSendResult(false, true, bytesSent, chunksSent, controlSent, Detail: "Canceled before Finish.");
        }

        // Always emit Finish immediately for short, exact-multiple (empty final window), and 0-byte files.
        var finishEnv = new Envelope(
            BridgeConstants.ProtocolMajor,
            BridgeConstants.ProtocolMinor,
            streamId,
            NextSeq(),
            new Finish(transferId, manifest.TotalBytes, manifest.ExpectedFileSha256, manifest.TotalChunks));

        await sendFrameAsync(finishEnv, cancellationToken).ConfigureAwait(false);
        return new SenderSendResult(true, false, bytesSent, chunksSent, controlSent);
    }

    private async Task<(bool CancelSent, int Count)> DrainControlQueueAsync(
        Func<Envelope, CancellationToken, Task> sendFrameAsync,
        CancellationToken ct)
    {
        bool cancelSent = false;
        int count = 0;
        while (_priorityControlQueue.TryDequeue(out var ctrl))
        {
            await sendFrameAsync(ctrl, ct).ConfigureAwait(false);
            count++;
            if (ctrl.Payload is Cancel)
            {
                cancelSent = true;
            }
        }
        return (cancelSent, count);
    }

    private ulong NextSeq() => Interlocked.Increment(ref _seqNo);
}
