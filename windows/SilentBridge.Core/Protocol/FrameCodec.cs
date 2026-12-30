using System.Buffers.Binary;

namespace SilentBridge.Core.Protocol;

public readonly record struct FrameHeader(byte FrameType, uint PayloadLength);

public abstract record FrameDecodeResult
{
    public sealed record Ok(Envelope Envelope, int ConsumedBytes) : FrameDecodeResult;
    public sealed record Error(FrameErrorCode Code, string Detail) : FrameDecodeResult;
}

/// <summary>
/// Outer 5-byte framing encoder/decoder: <c>[frame_type:1][payload_len:4 BE uint32][Envelope]</c>.
/// Rejects invalid frame types, empty payloads, and payloads exceeding <see cref="BridgeConstants.MaxFrameBytes"/>
/// BEFORE any payload buffer allocation occurs.
/// </summary>
public static class FrameCodec
{
    /// <summary>
    /// Validates the 5-byte frame header without allocating.
    /// Safe against signed-32-bit wrap (<c>0x80000000</c> and <c>0xFFFFFFFF</c> are checked as <c>uint</c>).
    /// </summary>
    public static bool TryParseHeader(ReadOnlySpan<byte> buffer, out FrameHeader header, out FrameErrorCode error, out string detail)
    {
        header = default;

        if (buffer.Length < BridgeConstants.FrameHeaderBytes)
        {
            error = FrameErrorCode.IncompleteHeader;
            detail = $"Expected {BridgeConstants.FrameHeaderBytes} header bytes, got {buffer.Length}.";
            return false;
        }

        byte frameType = buffer[0];
        uint payloadLength = BinaryPrimitives.ReadUInt32BigEndian(buffer.Slice(1, 4));

        if (frameType != BridgeConstants.FrameTypeEnvelope)
        {
            error = FrameErrorCode.InvalidFrameType;
            detail = $"Invalid frame type 0x{frameType:X2}; production sessions accept only 0x{BridgeConstants.FrameTypeEnvelope:X2}.";
            return false;
        }

        if (payloadLength == 0)
        {
            error = FrameErrorCode.EmptyPayload;
            detail = "Frame payload length cannot be 0.";
            return false;
        }

        if (payloadLength > BridgeConstants.MaxFrameBytes)
        {
            error = FrameErrorCode.OversizedPayload;
            detail = $"Declared payload length {payloadLength} exceeds MAX_FRAME_BYTES ({BridgeConstants.MaxFrameBytes}).";
            return false;
        }

        header = new FrameHeader(frameType, payloadLength);
        error = FrameErrorCode.FrameErrorUnspecified;
        detail = string.Empty;
        return true;
    }

    public static byte[] EncodeFrame(Envelope envelope)
    {
        byte[] payload = ProtoCodec.EncodeEnvelope(envelope);
        if (payload.Length == 0)
        {
            throw new InvalidOperationException("Encoded Envelope payload cannot be empty.");
        }
        if ((uint)payload.Length > BridgeConstants.MaxFrameBytes)
        {
            throw new InvalidOperationException($"Encoded Envelope length {payload.Length} exceeds MAX_FRAME_BYTES ({BridgeConstants.MaxFrameBytes}).");
        }

        byte[] frame = new byte[BridgeConstants.FrameHeaderBytes + payload.Length];
        frame[0] = BridgeConstants.FrameTypeEnvelope;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1, 4), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(BridgeConstants.FrameHeaderBytes));
        return frame;
    }

    public static FrameDecodeResult DecodeFrame(ReadOnlySpan<byte> buffer)
    {
        if (!TryParseHeader(buffer, out var header, out var headerErr, out var detail))
        {
            return new FrameDecodeResult.Error(headerErr, detail);
        }

        // Compute total size in ulong so uint.MaxValue cannot wrap.
        ulong totalBytes = (ulong)BridgeConstants.FrameHeaderBytes + header.PayloadLength;
        if ((ulong)buffer.Length < totalBytes)
        {
            return new FrameDecodeResult.Error(
                FrameErrorCode.IncompletePayload,
                $"Expected {totalBytes} total bytes, got {buffer.Length}.");
        }

        var payloadSpan = buffer.Slice(BridgeConstants.FrameHeaderBytes, (int)header.PayloadLength);
        try
        {
            var envelope = ProtoCodec.DecodeEnvelope(payloadSpan);
            return new FrameDecodeResult.Ok(envelope, (int)totalBytes);
        }
        catch (ProtoDecodeException ex)
        {
            return new FrameDecodeResult.Error(FrameErrorCode.InvalidProtobuf, ex.Message);
        }
    }
}

/// <summary>
/// Incremental streaming frame decoder handling 1..4 byte split headers, byte-at-a-time feeds,
/// coalesced multi-frame buffers, and pre-allocation header rejection.
/// Never allocates a payload buffer larger than <see cref="BridgeConstants.MaxFrameBytes"/>.
/// </summary>
public sealed class StreamingFrameDecoder
{
    private readonly byte[] _headerBuf = new byte[BridgeConstants.FrameHeaderBytes];
    private int _headerFilled;
    private byte[]? _payloadBuf;
    private int _payloadLength;
    private int _payloadFilled;

    private FrameDecodeResult.Error? _terminalError;

    public FrameDecodeResult.Error? TerminalError => _terminalError;
    public bool HasTerminalError => _terminalError is not null;

    /// <summary>
    /// Feeds arbitrary incoming bytes and outputs all complete decoded frames in order.
    /// Returns <see langword="true"/> if no terminal framing/protobuf error occurred,
    /// or <see langword="false"/> once a fatal error is latched in <see cref="TerminalError"/>.
    /// </summary>
    public bool Feed(ReadOnlySpan<byte> incoming, List<Envelope> decodedFrames)
    {
        ArgumentNullException.ThrowIfNull(decodedFrames);

        if (_terminalError is not null)
        {
            return false;
        }

        int offset = 0;
        while (offset < incoming.Length)
        {
            if (_payloadBuf is null)
            {
                int needHeader = BridgeConstants.FrameHeaderBytes - _headerFilled;
                int take = Math.Min(needHeader, incoming.Length - offset);
                incoming.Slice(offset, take).CopyTo(_headerBuf.AsSpan(_headerFilled, take));
                _headerFilled += take;
                offset += take;

                if (_headerFilled < BridgeConstants.FrameHeaderBytes)
                {
                    return true;
                }

                if (!FrameCodec.TryParseHeader(_headerBuf, out var header, out var err, out var detail))
                {
                    // Reject invalid frame type / empty / oversized BEFORE allocating _payloadBuf.
                    _terminalError = new FrameDecodeResult.Error(err, detail);
                    return false;
                }

                _payloadLength = (int)header.PayloadLength;
                _payloadBuf = new byte[_payloadLength];
                _payloadFilled = 0;
            }
            else
            {
                int needPayload = _payloadLength - _payloadFilled;
                int take = Math.Min(needPayload, incoming.Length - offset);
                incoming.Slice(offset, take).CopyTo(_payloadBuf.AsSpan(_payloadFilled, take));
                _payloadFilled += take;
                offset += take;

                if (_payloadFilled < _payloadLength)
                {
                    return true;
                }

                try
                {
                    var envelope = ProtoCodec.DecodeEnvelope(_payloadBuf.AsSpan(0, _payloadLength));
                    decodedFrames.Add(envelope);
                }
                catch (ProtoDecodeException ex)
                {
                    _terminalError = new FrameDecodeResult.Error(FrameErrorCode.InvalidProtobuf, ex.Message);
                    _payloadBuf = null;
                    return false;
                }

                // Reset for the next coalesced frame.
                _headerFilled = 0;
                _payloadBuf = null;
                _payloadLength = 0;
                _payloadFilled = 0;
            }
        }

        return true;
    }

    /// <summary>
    /// Reports the incomplete-frame error code if EOF is reached mid-stream.
    /// Returns <see langword="null"/> when cleanly aligned on a frame boundary.
    /// </summary>
    public FrameDecodeResult.Error? CheckEof()
    {
        if (_terminalError is not null)
        {
            return _terminalError;
        }
        if (_headerFilled > 0 && _payloadBuf is null)
        {
            return new FrameDecodeResult.Error(
                FrameErrorCode.IncompleteHeader,
                $"EOF with {_headerFilled}/{BridgeConstants.FrameHeaderBytes} header bytes.");
        }
        if (_payloadBuf is not null)
        {
            return new FrameDecodeResult.Error(
                FrameErrorCode.IncompletePayload,
                $"EOF with {_payloadFilled}/{_payloadLength} payload bytes.");
        }
        return null;
    }
}
