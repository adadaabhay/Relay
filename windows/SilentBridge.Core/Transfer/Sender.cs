using System.Security.Cryptography;
using System.Threading.Channels;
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

/// <summary>One active transfer per sender. Only a matching receiver receipt confirms completion.</summary>
public sealed class Sender
{
    private readonly Channel<(ulong StreamId, EnvelopePayload Payload)> _controls =
        Channel.CreateUnbounded<(ulong, EnvelopePayload)>();
    private ulong _seqNo;

    public void EnqueueControlFrame(EnvelopePayload controlPayload, ulong streamId = 0)
    {
        ArgumentNullException.ThrowIfNull(controlPayload);
        if (!_controls.Writer.TryWrite((streamId, controlPayload)))
        {
            throw new InvalidOperationException("Cannot enqueue transfer control frame.");
        }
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
        Func<CancellationToken, Task<Envelope?>> receiveFrameAsync,
        Func<string, ulong, Task> recordOutboundBeforeOfferAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(sendFrameAsync);
        ArgumentNullException.ThrowIfNull(receiveFrameAsync);
        ArgumentNullException.ThrowIfNull(recordOutboundBeforeOfferAsync);

        ulong bytesSent = 0;
        ulong chunksSent = 0;
        int controlSent = 0;
        SenderSendResult Failed(ErrorCode code, string detail) =>
            new(false, false, bytesSent, chunksSent, controlSent, code, detail);

        if (agreedWindowChunks is 0 or > BridgeConstants.MaxWindowChunks ||
            agreedWindowBytes < manifest.ChunkBytes || agreedWindowBytes > BridgeConstants.MaxWindowBytes)
            return Failed(ErrorCode.ErrorInvalidLimits, "The negotiated window must accommodate one chunk and respect both caps.");

        if (ChunkMath.ResumeChunkIndex(manifest.TotalBytes, manifest.ChunkBytes, startOffsetBytes) is not ulong nextChunk ||
            (startOffsetBytes > 0 && manifest.SourceMode != SourceMode.SourceResumable))
            return Failed(ErrorCode.ErrorInvalidOffset, $"Cannot resume at offset {startOffsetBytes}.");

        if (manifest.ExpectedFileSha256.Length != BridgeConstants.DigestBytes ||
            manifest.TotalChunks != ChunkMath.ComputeChunkPlan(manifest.TotalBytes, manifest.ChunkBytes).TotalChunks)
            return Failed(ErrorCode.ErrorSizeConflict, "Invalid source manifest digest length or chunk count.");

        byte[] expectedHash = manifest.ExpectedFileSha256.ToArray();
        SenderSendResult Confirm(Receipt receipt)
        {
            if (receipt.TransferId != transferId)
                return Failed(ErrorCode.ErrorInvalidFrame, "Receipt transfer ID mismatch.");
            if (receipt.TotalBytes != manifest.TotalBytes)
                return Failed(ErrorCode.ErrorSizeConflict, "Receipt size mismatch.");
            if (!CryptographicOperations.FixedTimeEquals(receipt.FinalFileSha256, expectedHash))
                return Failed(ErrorCode.ErrorDigestMismatch, "Receipt digest mismatch.");
            return new SenderSendResult(true, false, bytesSent, chunksSent, controlSent);
        }

        // A nonzero starting offset comes from a previously reconciled StatusReply.
        bool accepted = startOffsetBytes != 0;
        bool finishSent = false;
        ulong sentThrough = startOffsetBytes;
        ulong durable = startOffsetBytes;
        ulong durableChunks = nextChunk;
        if (!accepted)
            await recordOutboundBeforeOfferAsync(transferId, manifest.TotalBytes).ConfigureAwait(false);

        var stall = TimeSpan.FromSeconds(BridgeConstants.StalledStreamTimeoutSeconds);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var ct = deadline.Token;
        deadline.CancelAfter(stall);
        Task<Envelope?>? pendingRead = null;
        Task<bool>? controlReady = null;

        Task SendAsync(ulong id, EnvelopePayload payload) =>
            sendFrameAsync(new Envelope(BridgeConstants.ProtocolMajor, BridgeConstants.ProtocolMinor, id, NextSeq(), payload), ct);

        try
        {
            if (!accepted)
                await sendFrameAsync(BuildOfferEnvelope(manifest, transferId, streamId), ct).ConfigureAwait(false);

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                while (_controls.Reader.TryRead(out var control))
                {
                    await SendAsync(control.StreamId, control.Payload).ConfigureAwait(false);
                    controlSent++;
                    if (control.Payload is Cancel cancel && cancel.TransferId == transferId)
                        return new SenderSendResult(false, true, bytesSent, chunksSent, controlSent, Detail: "Cancel sent.");
                }

                if (accepted && !finishSent && nextChunk == manifest.TotalChunks)
                {
                    await SendAsync(streamId, new Finish(transferId, manifest.TotalBytes, expectedHash.ToArray(), nextChunk)).ConfigureAwait(false);
                    finishSent = true;
                    deadline.CancelAfter(stall);
                }

                ulong length = Math.Min(manifest.ChunkBytes, manifest.TotalBytes - sentThrough);
                if (accepted && length > 0 && nextChunk - durableChunks < agreedWindowChunks &&
                    sentThrough - durable + length <= agreedWindowBytes)
                {
                    var (data, hash) = Source.ReadChunk(source, manifest, nextChunk);
                    await SendAsync(streamId, new ChunkData(transferId, nextChunk, sentThrough, data, hash)).ConfigureAwait(false);
                    bytesSent += length;
                    chunksSent++;
                    nextChunk++;
                    sentThrough += length;
                    deadline.CancelAfter(stall);
                    continue;
                }

                // Preserve a single outstanding read while local controls preempt the wait.
                pendingRead ??= receiveFrameAsync(ct);
                controlReady ??= _controls.Reader.WaitToReadAsync(ct).AsTask();
                if (await Task.WhenAny(controlReady, pendingRead).ConfigureAwait(false) == controlReady)
                {
                    await controlReady.ConfigureAwait(false);
                    controlReady = null;
                    continue;
                }
                var frame = await pendingRead.ConfigureAwait(false);
                pendingRead = null;
                if (frame is null)
                    return Failed(ErrorCode.ErrorInvalidFrame, "Peer disconnected before confirmation. Check status before retrying.");
                if (frame.Payload is Ping ping)
                {
                    await SendAsync(frame.StreamId, new Pong(ping.Nonce, ping.SentAtUtcMs)).ConfigureAwait(false);
                    controlSent++;
                    continue;
                }
                if (frame.Payload is Pong) continue;
                if (frame.StreamId != streamId)
                    return Failed(ErrorCode.ErrorInvalidFrame, "Reply belongs to another stream.");

                switch (frame.Payload)
                {
                    case OfferReply reply when !accepted && reply.TransferId == transferId:
                        if (reply.Decision == OfferDecision.OfferWaitApproval) continue;
                        if (reply.Decision == OfferDecision.OfferAlreadyCommitted && reply.ExistingReceipt is not null)
                            return Confirm(reply.ExistingReceipt);
                        if (reply.Decision is not (OfferDecision.OfferAccept or OfferDecision.OfferResume))
                            return Failed(reply.ErrorCode == ErrorCode.ErrorUnspecified ? ErrorCode.ErrorUnauthorized : reply.ErrorCode,
                                $"Offer was not accepted ({reply.Decision}). {reply.Detail}");
                        if ((reply.Decision == OfferDecision.OfferAccept && reply.ResumeOffsetBytes != 0) ||
                            (reply.ResumeOffsetBytes > 0 && manifest.SourceMode != SourceMode.SourceResumable) ||
                            ChunkMath.ResumeChunkIndex(manifest.TotalBytes, manifest.ChunkBytes, reply.ResumeOffsetBytes) is not ulong index)
                            return Failed(ErrorCode.ErrorInvalidOffset, "Invalid offer resume offset.");
                        nextChunk = durableChunks = index;
                        sentThrough = durable = reply.ResumeOffsetBytes;
                        accepted = true;
                        deadline.CancelAfter(stall);
                        break;

                    case ChunkAck ack when accepted && ack.TransferId == transferId:
                        if (ack.Status != AckStatus.AckProgress)
                            return Failed(ack.ErrorCode == ErrorCode.ErrorUnspecified ? ErrorCode.ErrorInvalidFrame : ack.ErrorCode,
                                $"Receiver reported {ack.Status}. Reconcile status before retrying. {ack.Detail}");
                        if (ack.DurableOffset < durable || ack.DurableOffset > ack.BytesWritten || ack.BytesWritten > sentThrough ||
                            ChunkMath.ResumeChunkIndex(manifest.TotalBytes, manifest.ChunkBytes, ack.DurableOffset) is not ulong count)
                            return Failed(ErrorCode.ErrorInvalidOffset, "Invalid durable progress acknowledgment.");
                        if (ack.DurableOffset > durable)
                        {
                            durable = ack.DurableOffset;
                            durableChunks = count;
                            deadline.CancelAfter(stall);
                        }
                        break;
                    case Receipt receipt when finishSent:
                        return Confirm(receipt);
                    case BridgeError error:
                        return Failed(error.Code, error.Message);
                    case Cancel cancel when cancel.TransferId == transferId:
                        return new SenderSendResult(false, true, bytesSent, chunksSent, controlSent, Detail: cancel.Reason);
                    default:
                        return Failed(ErrorCode.ErrorInvalidFrame, "Unexpected reply for the current transfer.");
                }
            }
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            return Failed(ErrorCode.ErrorStalledTimeout, "Transfer stalled. Check status before retrying.");
        }
        finally
        {
            await deadline.CancelAsync().ConfigureAwait(false);
        }
    }

    private ulong NextSeq() => Interlocked.Increment(ref _seqNo);
}
