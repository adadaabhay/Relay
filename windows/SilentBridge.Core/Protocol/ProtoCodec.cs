using System.Buffers.Binary;
using System.Text;

namespace SilentBridge.Core.Protocol;

/// <summary>
/// Exception raised when proto3 wire bytes or required semantic invariants are invalid.
/// </summary>
public sealed class ProtoDecodeException : Exception
{
    public ProtoDecodeException(string message) : base(message) { }
}

/// <summary>
/// Self-contained, bounded proto3 wire encoder/decoder matching <c>proto/bridge.proto</c> verbatim.
///
/// Design note: Zero external NuGet dependencies so <c>SilentBridge.Core</c> builds offline
/// and decodes <c>spec/vectors/frames/*.bin</c> directly. Once <c>protoc</c> / <c>Grpc.Tools</c>
/// are available, generated <c>SilentBridge.Proto.V1.Envelope</c> serialization can plug in at
/// the <see cref="EncodeEnvelope"/> / <see cref="DecodeEnvelope"/> boundary without altering
/// <see cref="FrameCodec"/>, <see cref="Negotiation"/>, or <see cref="ChunkMath"/>.
/// </summary>
public static class ProtoCodec
{
    private const int WireTypeVarint = 0;
    private const int WireTypeFixed64 = 1;
    private const int WireTypeLengthDelimited = 2;
    private const int WireTypeFixed32 = 5;

    private const int MaxNestingDepth = 16;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly HashSet<int> KnownEnvelopePayloadTags =
    [
        BridgeConstants.EnvelopeFieldTags.Hello,
        BridgeConstants.EnvelopeFieldTags.HelloAck,
        BridgeConstants.EnvelopeFieldTags.Ping,
        BridgeConstants.EnvelopeFieldTags.Pong,
        BridgeConstants.EnvelopeFieldTags.Error,
        BridgeConstants.EnvelopeFieldTags.Goodbye,
        BridgeConstants.EnvelopeFieldTags.PeerSleeping,
        BridgeConstants.EnvelopeFieldTags.RevokeNotice,
        BridgeConstants.EnvelopeFieldTags.DeskModeState,
        BridgeConstants.EnvelopeFieldTags.PairRequest,
        BridgeConstants.EnvelopeFieldTags.PairChallenge,
        BridgeConstants.EnvelopeFieldTags.PairConfirm,
        BridgeConstants.EnvelopeFieldTags.PairResult,
        BridgeConstants.EnvelopeFieldTags.Offer,
        BridgeConstants.EnvelopeFieldTags.OfferReply,
        BridgeConstants.EnvelopeFieldTags.ChunkData,
        BridgeConstants.EnvelopeFieldTags.ChunkAck,
        BridgeConstants.EnvelopeFieldTags.Finish,
        BridgeConstants.EnvelopeFieldTags.StatusQuery,
        BridgeConstants.EnvelopeFieldTags.StatusReply,
        BridgeConstants.EnvelopeFieldTags.Cancel,
        BridgeConstants.EnvelopeFieldTags.CancelReply,
        BridgeConstants.EnvelopeFieldTags.Receipt,
        BridgeConstants.EnvelopeFieldTags.BrowseListRequest,
        BridgeConstants.EnvelopeFieldTags.BrowseListResponse,
        BridgeConstants.EnvelopeFieldTags.BrowseOpenRequest,
        BridgeConstants.EnvelopeFieldTags.BrowseOpenResponse,
        BridgeConstants.EnvelopeFieldTags.BrowseGrantRevoked,
        BridgeConstants.EnvelopeFieldTags.TextOffer,
        BridgeConstants.EnvelopeFieldTags.TextAck,
        BridgeConstants.EnvelopeFieldTags.ControlSessionRequest,
        BridgeConstants.EnvelopeFieldTags.ControlSessionResponse,
        BridgeConstants.EnvelopeFieldTags.ControlDiscreteCommand,
        BridgeConstants.EnvelopeFieldTags.ControlContinuousInput,
        BridgeConstants.EnvelopeFieldTags.ControlStop,
        BridgeConstants.EnvelopeFieldTags.ControlStatus,
    ];

    public static byte[] EncodeEnvelope(Envelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(envelope.Payload);

        var writer = new ProtoWriter();
        writer.WriteUInt32Field(BridgeConstants.EnvelopeFieldTags.ProtocolMajor, envelope.ProtocolMajor);
        writer.WriteUInt32Field(BridgeConstants.EnvelopeFieldTags.ProtocolMinor, envelope.ProtocolMinor);
        writer.WriteUInt64Field(BridgeConstants.EnvelopeFieldTags.StreamId, envelope.StreamId);
        writer.WriteUInt64Field(BridgeConstants.EnvelopeFieldTags.SeqNo, envelope.SeqNo);

        var payloadBytes = EncodePayload(envelope.Payload);
        writer.WriteBytesFieldAlways(envelope.Payload.FieldTag, payloadBytes);
        return writer.ToArray();
    }

    public static Envelope DecodeEnvelope(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            throw new ProtoDecodeException("Envelope payload cannot be empty.");
        }

        if (data.Length > BridgeConstants.MaxFrameBytes)
        {
            throw new ProtoDecodeException($"Envelope payload length {data.Length} exceeds MAX_FRAME_BYTES.");
        }

        uint major = 0;
        uint minor = 0;
        ulong streamId = 0;
        ulong seqNo = 0;
        int payloadTag = -1;
        EnvelopePayload? payload = null;
        int payloadHitCount = 0;

        var reader = new ProtoReader(data, depth: 0);
        while (!reader.IsAtEnd)
        {
            var (fieldNum, wireType) = reader.ReadTag();
            switch (fieldNum)
            {
                case BridgeConstants.EnvelopeFieldTags.ProtocolMajor:
                    RequireWireType(fieldNum, wireType, WireTypeVarint);
                    major = reader.ReadUInt32();
                    break;
                case BridgeConstants.EnvelopeFieldTags.ProtocolMinor:
                    RequireWireType(fieldNum, wireType, WireTypeVarint);
                    minor = reader.ReadUInt32();
                    break;
                case BridgeConstants.EnvelopeFieldTags.StreamId:
                    RequireWireType(fieldNum, wireType, WireTypeVarint);
                    streamId = reader.ReadUInt64();
                    break;
                case BridgeConstants.EnvelopeFieldTags.SeqNo:
                    RequireWireType(fieldNum, wireType, WireTypeVarint);
                    seqNo = reader.ReadUInt64();
                    break;
                default:
                    if (KnownEnvelopePayloadTags.Contains(fieldNum))
                    {
                        RequireWireType(fieldNum, wireType, WireTypeLengthDelimited);
                        var subBytes = reader.ReadLengthDelimitedSpan();
                        payloadHitCount++;
                        payloadTag = fieldNum;
                        payload = DecodePayload(fieldNum, subBytes, reader.Depth + 1);
                    }
                    else
                    {
                        reader.SkipField(wireType);
                    }
                    break;
            }
        }

        if (payloadHitCount != 1 || payload is null || payloadTag < 0)
        {
            throw new ProtoDecodeException($"Expected exactly 1 Envelope payload field, got {payloadHitCount}.");
        }

        return new Envelope(major, minor, streamId, seqNo, payload);
    }

    #region Payload Encoders

    private static byte[] EncodePayload(EnvelopePayload payload)
    {
        var w = new ProtoWriter();
        switch (payload)
        {
            // Control (10..18)
            case Hello m:
                w.WriteUInt32Field(1, m.ProtocolMajor);
                w.WriteUInt32Field(2, m.ProtocolMinor);
                w.WritePackedEnums(3, m.Capabilities);
                w.WriteUInt32Field(4, m.MaxChunkBytes);
                w.WriteUInt32Field(5, m.MaxWindowBytes);
                w.WriteBytesField(6, m.SessionNonce);
                w.WriteBoolField(7, m.EnrollmentOnly);
                break;

            case HelloAck m:
                w.WriteBoolField(1, m.Accepted);
                w.WriteUInt32Field(2, m.AgreedMajor);
                w.WriteUInt32Field(3, m.AgreedMinor);
                w.WritePackedEnums(4, m.AgreedCapabilities);
                w.WriteUInt32Field(5, m.AgreedChunkBytes);
                w.WriteUInt32Field(6, m.AgreedWindowBytes);
                w.WriteEnumField(7, (int)m.IncompatibleReason);
                w.WriteStringField(8, m.Detail);
                break;

            case Ping m:
                w.WriteUInt64Field(1, m.Nonce);
                w.WriteUInt64Field(2, m.SentAtUtcMs);
                break;

            case Pong m:
                w.WriteUInt64Field(1, m.Nonce);
                w.WriteUInt64Field(2, m.EchoedAtUtcMs);
                break;

            case BridgeError m:
                w.WriteEnumField(1, (int)m.Code);
                w.WriteStringField(2, m.Message);
                w.WriteStringField(3, m.TransferId);
                w.WriteBoolField(4, m.Fatal);
                break;

            case Goodbye m:
                w.WriteStringField(1, m.Reason);
                break;

            case PeerSleeping m:
                w.WriteUInt64Field(1, m.EstimatedWaitMs);
                w.WriteStringField(2, m.Reason);
                break;

            case RevokeNotice m:
                w.WriteStringField(1, m.Reason);
                w.WriteUInt64Field(2, m.RevokedAtUtcMs);
                break;

            case DeskModeState m:
                w.WriteEnumField(1, (int)m.State);
                w.WriteUInt64Field(2, m.ExpiresAtUtcMs);
                w.WriteStringField(3, m.Reason);
                break;

            // Pairing (20..23)
            case PairRequest m:
                RequireDigestLength(m.DeviceCertSha256, "PairRequest.device_cert_sha256");
                w.WriteStringField(1, m.InvitationId);
                w.WriteBytesField(2, m.DeviceCertSha256);
                w.WriteBytesField(3, m.ClientNonce);
                w.WriteBoolField(4, m.UsesQr);
                break;

            case PairChallenge m:
                RequireDigestLength(m.DeviceCertSha256, "PairChallenge.device_cert_sha256");
                w.WriteStringField(1, m.InvitationId);
                w.WriteBytesField(2, m.DeviceCertSha256);
                w.WriteBytesField(3, m.ServerNonce);
                w.WriteStringField(4, m.VerificationCode);
                w.WriteUInt64Field(5, m.ExpiresAtUtcMs);
                break;

            case PairConfirm m:
                RequireDigestLength(m.TranscriptSha256, "PairConfirm.transcript_sha256");
                w.WriteStringField(1, m.InvitationId);
                w.WriteBoolField(2, m.Approved);
                w.WriteBytesField(3, m.TranscriptSha256);
                break;

            case PairResult m:
                w.WriteBoolField(1, m.Paired);
                w.WriteEnumField(2, (int)m.ErrorCode);
                w.WriteStringField(3, m.Detail);
                w.WriteUInt64Field(4, m.PairedAtUtcMs);
                break;

            // File Transfer (30..39)
            case Offer m:
                RequireDigestLength(m.ManifestSha256, "Offer.manifest_sha256");
                if (m.ExpectedFileSha256.Length != 0)
                {
                    RequireDigestLength(m.ExpectedFileSha256, "Offer.expected_file_sha256");
                }
                if ((m.TotalBytes == 0) != (m.TotalChunks == 0))
                {
                    throw new ProtoDecodeException("Offer invariant failed: total_chunks == 0 iff total_bytes == 0.");
                }
                w.WriteStringField(1, m.TransferId);
                w.WriteStringField(2, m.DisplayName);
                w.WriteUInt64Field(3, m.TotalBytes);
                w.WriteUInt32Field(4, m.ChunkBytes);
                w.WriteUInt64Field(5, m.TotalChunks);
                w.WriteBytesField(6, m.ManifestSha256);
                w.WriteBytesField(7, m.ExpectedFileSha256);
                w.WriteEnumField(8, (int)m.SourceMode);
                w.WriteUInt64Field(9, m.CreatedAtUtcMs);
                if (m.ResumeLimitBytes.HasValue)
                {
                    w.WriteUInt64FieldAlways(10, m.ResumeLimitBytes.Value);
                }
                w.WriteStringField(11, m.MimeTypeHint);
                break;

            case OfferReply m:
                w.WriteStringField(1, m.TransferId);
                w.WriteEnumField(2, (int)m.Decision);
                w.WriteUInt64Field(3, m.ResumeOffsetBytes);
                w.WriteEnumField(4, (int)m.ErrorCode);
                w.WriteStringField(5, m.Detail);
                if (m.ExistingReceipt is not null)
                {
                    w.WriteBytesFieldAlways(6, EncodeReceipt(m.ExistingReceipt));
                }
                break;

            case ChunkData m:
                RequireDigestLength(m.ChunkSha256, "ChunkData.chunk_sha256");
                if (m.Data.Length == 0 || m.Data.Length > BridgeConstants.DefaultChunkBytes)
                {
                    throw new ProtoDecodeException($"ChunkData.data length {m.Data.Length} must be in [1, {BridgeConstants.DefaultChunkBytes}].");
                }
                w.WriteStringField(1, m.TransferId);
                w.WriteUInt64Field(2, m.ChunkIndex);
                w.WriteUInt64Field(3, m.OffsetBytes);
                w.WriteBytesField(4, m.Data);
                w.WriteBytesField(5, m.ChunkSha256);
                break;

            case ChunkAck m:
                w.WriteStringField(1, m.TransferId);
                w.WriteEnumField(2, (int)m.Status);
                w.WriteUInt64Field(3, m.BytesWritten);
                w.WriteUInt64Field(4, m.DurableOffset);
                w.WriteUInt64Field(5, m.RetryFromOffset);
                w.WriteEnumField(6, (int)m.ErrorCode);
                w.WriteStringField(7, m.Detail);
                break;

            case Finish m:
                RequireDigestLength(m.FinalFileSha256, "Finish.final_file_sha256");
                if ((m.TotalBytes == 0) != (m.TotalChunks == 0))
                {
                    throw new ProtoDecodeException("Finish invariant failed: total_chunks == 0 iff total_bytes == 0.");
                }
                w.WriteStringField(1, m.TransferId);
                w.WriteUInt64Field(2, m.TotalBytes);
                w.WriteBytesField(3, m.FinalFileSha256);
                w.WriteUInt64Field(4, m.TotalChunks);
                break;

            case StatusQuery m:
                RequireDigestLength(m.ManifestSha256, "StatusQuery.manifest_sha256");
                w.WriteStringField(1, m.TransferId);
                w.WriteBytesField(2, m.ManifestSha256);
                break;

            case StatusReply m:
                w.WriteStringField(1, m.TransferId);
                w.WriteEnumField(2, (int)m.State);
                w.WriteUInt64Field(3, m.DurableOffset);
                if (m.Receipt is not null)
                {
                    w.WriteBytesFieldAlways(4, EncodeReceipt(m.Receipt));
                }
                w.WriteEnumField(5, (int)m.ReviewReason);
                w.WriteEnumField(6, (int)m.ErrorCode);
                w.WriteStringField(7, m.Detail);
                break;

            case Cancel m:
                w.WriteStringField(1, m.TransferId);
                w.WriteStringField(2, m.Reason);
                w.WriteUInt64Field(3, m.RequestedAtUtcMs);
                break;

            case CancelReply m:
                w.WriteStringField(1, m.TransferId);
                w.WriteEnumField(2, (int)m.Outcome);
                if (m.Receipt is not null)
                {
                    w.WriteBytesFieldAlways(3, EncodeReceipt(m.Receipt));
                }
                w.WriteEnumField(4, (int)m.ReviewReason);
                w.WriteStringField(5, m.Detail);
                break;

            case Receipt m:
                return EncodeReceipt(m);

            // Browse (40..44)
            case BrowseListRequest m:
                w.WriteStringField(1, m.GrantId);
                w.WriteStringField(2, m.ParentId);
                w.WriteStringField(3, m.Cursor);
                w.WriteUInt32Field(4, m.PageSize);
                break;

            case BrowseListResponse m:
                w.WriteStringField(1, m.GrantId);
                w.WriteStringField(2, m.ParentId);
                foreach (var entry in m.Entries)
                {
                    w.WriteBytesFieldAlways(3, EncodeBrowseEntry(entry));
                }
                w.WriteStringField(4, m.NextCursor);
                w.WriteUInt64Field(5, m.CatalogVersion);
                w.WriteBoolField(6, m.AccessDenied);
                w.WriteEnumField(7, (int)m.ErrorCode);
                w.WriteStringField(8, m.Detail);
                break;

            case BrowseOpenRequest m:
                w.WriteStringField(1, m.GrantId);
                w.WriteStringField(2, m.ItemId);
                break;

            case BrowseOpenResponse m:
                if (m.ManifestSha256 is { Length: > 0 })
                {
                    RequireDigestLength(m.ManifestSha256, "BrowseOpenResponse.manifest_sha256");
                }
                w.WriteStringField(1, m.GrantId);
                w.WriteStringField(2, m.ItemId);
                w.WriteBoolField(3, m.Allowed);
                w.WriteBoolField(4, m.RequiresLocalConfirmation);
                w.WriteUInt64Field(5, m.SizeBytes);
                if (m.ManifestSha256 is { Length: > 0 })
                {
                    w.WriteBytesField(6, m.ManifestSha256);
                }
                w.WriteEnumField(7, (int)m.ErrorCode);
                w.WriteStringField(8, m.Detail);
                break;

            case BrowseGrantRevoked m:
                w.WriteStringField(1, m.GrantId);
                w.WriteUInt64Field(2, m.RevokedAtUtcMs);
                w.WriteStringField(3, m.Reason);
                break;

            // Text Handoff (50..51)
            case TextOffer m:
                w.WriteStringField(1, m.TextId);
                w.WriteBytesField(2, m.Utf8Text);
                w.WriteUInt64Field(3, m.CreatedAtUtcMs);
                w.WriteUInt64Field(4, m.ExpiresAtUtcMs);
                w.WriteBoolField(5, m.MarkedSensitive);
                break;

            case TextAck m:
                w.WriteStringField(1, m.TextId);
                w.WriteBoolField(2, m.Accepted);
                w.WriteEnumField(3, (int)m.ErrorCode);
                w.WriteStringField(4, m.Detail);
                break;

            // Remote Control (60..65)
            case ControlSessionRequest m:
                w.WriteStringField(1, m.SessionId);
                w.WriteBoolField(2, m.RequestContinuousInput);
                w.WriteUInt64Field(3, m.RequestedDurationMs);
                break;

            case ControlSessionResponse m:
                w.WriteStringField(1, m.SessionId);
                w.WriteEnumField(2, (int)m.State);
                w.WriteBoolField(3, m.ContinuousGranted);
                w.WriteUInt64Field(4, m.ExpiresAtUtcMs);
                w.WriteEnumField(5, (int)m.ErrorCode);
                w.WriteStringField(6, m.Detail);
                break;

            case ControlDiscreteCommand m:
                w.WriteStringField(1, m.SessionId);
                w.WriteEnumField(2, (int)m.Action);
                w.WriteUInt64Field(3, m.SentAtUtcMs);
                break;

            case ControlContinuousInput m:
                w.WriteStringField(1, m.SessionId);
                w.WriteEnumField(2, (int)m.Kind);
                w.WriteInt32Field(3, m.DeltaX);
                w.WriteInt32Field(4, m.DeltaY);
                w.WriteUInt32Field(5, m.Code);
                w.WriteBoolField(6, m.Pressed);
                w.WriteUInt64Field(7, m.SentAtUtcMs);
                break;

            case ControlStop m:
                w.WriteStringField(1, m.SessionId);
                w.WriteStringField(2, m.Reason);
                break;

            case ControlStatus m:
                w.WriteStringField(1, m.SessionId);
                w.WriteEnumField(2, (int)m.State);
                w.WriteStringField(3, m.PausedReason);
                w.WriteUInt64Field(4, m.RemainingMs);
                break;

            default:
                throw new ProtoDecodeException($"Unsupported EnvelopePayload type: {payload.GetType().Name}");
        }

        return w.ToArray();
    }

    private static byte[] EncodeReceipt(Receipt m)
    {
        RequireDigestLength(m.FinalFileSha256, "Receipt.final_file_sha256");
        var w = new ProtoWriter();
        w.WriteStringField(1, m.TransferId);
        w.WriteBytesField(2, m.FinalFileSha256);
        w.WriteUInt64Field(3, m.TotalBytes);
        w.WriteUInt64Field(4, m.CommittedAtUtcMs);
        w.WriteBoolField(5, m.AlreadyCommitted);
        return w.ToArray();
    }

    private static byte[] EncodeBrowseEntry(BrowseEntry e)
    {
        var w = new ProtoWriter();
        w.WriteStringField(1, e.ItemId);
        w.WriteStringField(2, e.Name);
        w.WriteBoolField(3, e.IsDirectory);
        w.WriteUInt64Field(4, e.SizeBytes);
        w.WriteUInt64Field(5, e.ModifiedAtUtcMs);
        return w.ToArray();
    }

    #endregion

    #region Payload Decoders

    private static EnvelopePayload DecodePayload(int fieldTag, ReadOnlySpan<byte> data, int depth)
    {
        if (depth > MaxNestingDepth)
        {
            throw new ProtoDecodeException("Maximum protobuf nesting depth exceeded.");
        }

        var r = new ProtoReader(data, depth);
        return fieldTag switch
        {
            BridgeConstants.EnvelopeFieldTags.Hello => DecodeHello(ref r),
            BridgeConstants.EnvelopeFieldTags.HelloAck => DecodeHelloAck(ref r),
            BridgeConstants.EnvelopeFieldTags.Ping => DecodePing(ref r),
            BridgeConstants.EnvelopeFieldTags.Pong => DecodePong(ref r),
            BridgeConstants.EnvelopeFieldTags.Error => DecodeError(ref r),
            BridgeConstants.EnvelopeFieldTags.Goodbye => DecodeGoodbye(ref r),
            BridgeConstants.EnvelopeFieldTags.PeerSleeping => DecodePeerSleeping(ref r),
            BridgeConstants.EnvelopeFieldTags.RevokeNotice => DecodeRevokeNotice(ref r),
            BridgeConstants.EnvelopeFieldTags.DeskModeState => DecodeDeskModeState(ref r),
            BridgeConstants.EnvelopeFieldTags.PairRequest => DecodePairRequest(ref r),
            BridgeConstants.EnvelopeFieldTags.PairChallenge => DecodePairChallenge(ref r),
            BridgeConstants.EnvelopeFieldTags.PairConfirm => DecodePairConfirm(ref r),
            BridgeConstants.EnvelopeFieldTags.PairResult => DecodePairResult(ref r),
            BridgeConstants.EnvelopeFieldTags.Offer => DecodeOffer(ref r),
            BridgeConstants.EnvelopeFieldTags.OfferReply => DecodeOfferReply(ref r),
            BridgeConstants.EnvelopeFieldTags.ChunkData => DecodeChunkData(ref r),
            BridgeConstants.EnvelopeFieldTags.ChunkAck => DecodeChunkAck(ref r),
            BridgeConstants.EnvelopeFieldTags.Finish => DecodeFinish(ref r),
            BridgeConstants.EnvelopeFieldTags.StatusQuery => DecodeStatusQuery(ref r),
            BridgeConstants.EnvelopeFieldTags.StatusReply => DecodeStatusReply(ref r),
            BridgeConstants.EnvelopeFieldTags.Cancel => DecodeCancel(ref r),
            BridgeConstants.EnvelopeFieldTags.CancelReply => DecodeCancelReply(ref r),
            BridgeConstants.EnvelopeFieldTags.Receipt => DecodeReceipt(ref r),
            BridgeConstants.EnvelopeFieldTags.BrowseListRequest => DecodeBrowseListRequest(ref r),
            BridgeConstants.EnvelopeFieldTags.BrowseListResponse => DecodeBrowseListResponse(ref r),
            BridgeConstants.EnvelopeFieldTags.BrowseOpenRequest => DecodeBrowseOpenRequest(ref r),
            BridgeConstants.EnvelopeFieldTags.BrowseOpenResponse => DecodeBrowseOpenResponse(ref r),
            BridgeConstants.EnvelopeFieldTags.BrowseGrantRevoked => DecodeBrowseGrantRevoked(ref r),
            BridgeConstants.EnvelopeFieldTags.TextOffer => DecodeTextOffer(ref r),
            BridgeConstants.EnvelopeFieldTags.TextAck => DecodeTextAck(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlSessionRequest => DecodeControlSessionRequest(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlSessionResponse => DecodeControlSessionResponse(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlDiscreteCommand => DecodeControlDiscreteCommand(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlContinuousInput => DecodeControlContinuousInput(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlStop => DecodeControlStop(ref r),
            BridgeConstants.EnvelopeFieldTags.ControlStatus => DecodeControlStatus(ref r),
            _ => throw new ProtoDecodeException($"Unknown Envelope payload tag: {fieldTag}"),
        };
    }

    private static Hello DecodeHello(ref ProtoReader r)
    {
        uint major = 0, minor = 0, maxChunk = 0, maxWindow = 0;
        var caps = new List<CapabilityFlag>();
        byte[] nonce = [];
        bool enrollmentOnly = false;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); major = r.ReadUInt32(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); minor = r.ReadUInt32(); break;
                case 3: ReadRepeatedEnum(ref r, wt, caps); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); maxChunk = r.ReadUInt32(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); maxWindow = r.ReadUInt32(); break;
                case 6: RequireWireType(f, wt, WireTypeLengthDelimited); nonce = r.ReadBytes(); break;
                case 7: RequireWireType(f, wt, WireTypeVarint); enrollmentOnly = r.ReadBool(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new Hello(major, minor, caps, maxChunk, maxWindow, nonce, enrollmentOnly);
    }

    private static HelloAck DecodeHelloAck(ref ProtoReader r)
    {
        bool accepted = false;
        uint agreedMajor = 0, agreedMinor = 0, agreedChunk = 0, agreedWindow = 0;
        var caps = new List<CapabilityFlag>();
        var reason = IncompatibleReason.IncompatibleReasonUnspecified;
        string detail = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); accepted = r.ReadBool(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); agreedMajor = r.ReadUInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); agreedMinor = r.ReadUInt32(); break;
                case 4: ReadRepeatedEnum(ref r, wt, caps); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); agreedChunk = r.ReadUInt32(); break;
                case 6: RequireWireType(f, wt, WireTypeVarint); agreedWindow = r.ReadUInt32(); break;
                case 7: RequireWireType(f, wt, WireTypeVarint); reason = (IncompatibleReason)r.ReadInt32(); break;
                case 8: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new HelloAck(accepted, agreedMajor, agreedMinor, caps, agreedChunk, agreedWindow, reason, detail);
    }

    private static Ping DecodePing(ref ProtoReader r)
    {
        ulong nonce = 0, sentAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); nonce = r.ReadUInt64(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); sentAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new Ping(nonce, sentAt);
    }

    private static Pong DecodePong(ref ProtoReader r)
    {
        ulong nonce = 0, echoedAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); nonce = r.ReadUInt64(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); echoedAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new Pong(nonce, echoedAt);
    }

    private static BridgeError DecodeError(ref ProtoReader r)
    {
        var code = ErrorCode.ErrorUnspecified;
        string msg = "", txId = "";
        bool fatal = false;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); code = (ErrorCode)r.ReadInt32(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); msg = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); fatal = r.ReadBool(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BridgeError(code, msg, txId, fatal);
    }

    private static Goodbye DecodeGoodbye(ref ProtoReader r)
    {
        string reason = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            if (f == 1) { RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); }
            else r.SkipField(wt);
        }
        return new Goodbye(reason);
    }

    private static PeerSleeping DecodePeerSleeping(ref ProtoReader r)
    {
        ulong waitMs = 0;
        string reason = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); waitMs = r.ReadUInt64(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new PeerSleeping(waitMs, reason);
    }

    private static RevokeNotice DecodeRevokeNotice(ref ProtoReader r)
    {
        string reason = "";
        ulong revokedAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); revokedAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new RevokeNotice(reason, revokedAt);
    }

    private static DeskModeState DecodeDeskModeState(ref ProtoReader r)
    {
        var state = DeskState.DeskInactive;
        ulong expires = 0;
        string reason = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); state = (DeskState)r.ReadInt32(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); expires = r.ReadUInt64(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new DeskModeState(state, expires, reason);
    }

    private static PairRequest DecodePairRequest(ref ProtoReader r)
    {
        string inv = "";
        byte[] cert = [], nonce = [];
        bool usesQr = false;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); inv = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); cert = r.ReadBytes(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); nonce = r.ReadBytes(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); usesQr = r.ReadBool(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(cert, "PairRequest.device_cert_sha256");
        return new PairRequest(inv, cert, nonce, usesQr);
    }

    private static PairChallenge DecodePairChallenge(ref ProtoReader r)
    {
        string inv = "", code = "";
        byte[] cert = [], nonce = [];
        ulong expires = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); inv = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); cert = r.ReadBytes(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); nonce = r.ReadBytes(); break;
                case 4: RequireWireType(f, wt, WireTypeLengthDelimited); code = r.ReadString(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); expires = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(cert, "PairChallenge.device_cert_sha256");
        return new PairChallenge(inv, cert, nonce, code, expires);
    }

    private static PairConfirm DecodePairConfirm(ref ProtoReader r)
    {
        string inv = "";
        bool approved = false;
        byte[] transcript = [];
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); inv = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); approved = r.ReadBool(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); transcript = r.ReadBytes(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(transcript, "PairConfirm.transcript_sha256");
        return new PairConfirm(inv, approved, transcript);
    }

    private static PairResult DecodePairResult(ref ProtoReader r)
    {
        bool paired = false;
        var err = ErrorCode.ErrorUnspecified;
        string detail = "";
        ulong pairedAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeVarint); paired = r.ReadBool(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); pairedAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new PairResult(paired, err, detail, pairedAt);
    }

    private static Offer DecodeOffer(ref ProtoReader r)
    {
        string txId = "", displayName = "", mime = "";
        ulong totalBytes = 0, totalChunks = 0, createdAt = 0;
        uint chunkBytes = 0;
        byte[] manifest = [], expected = [];
        bool hasExpected = false;
        var mode = SourceMode.SourceModeUnspecified;
        ulong? resumeLimit = null;

        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); displayName = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); totalBytes = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); chunkBytes = r.ReadUInt32(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); totalChunks = r.ReadUInt64(); break;
                case 6: RequireWireType(f, wt, WireTypeLengthDelimited); manifest = r.ReadBytes(); break;
                case 7: RequireWireType(f, wt, WireTypeLengthDelimited); expected = r.ReadBytes(); hasExpected = true; break;
                case 8: RequireWireType(f, wt, WireTypeVarint); mode = (SourceMode)r.ReadInt32(); break;
                case 9: RequireWireType(f, wt, WireTypeVarint); createdAt = r.ReadUInt64(); break;
                case 10: RequireWireType(f, wt, WireTypeVarint); resumeLimit = r.ReadUInt64(); break;
                case 11: RequireWireType(f, wt, WireTypeLengthDelimited); mime = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }

        RequireDigestLength(manifest, "Offer.manifest_sha256");
        if (hasExpected && expected.Length != 0)
        {
            RequireDigestLength(expected, "Offer.expected_file_sha256");
        }
        if ((totalBytes == 0) != (totalChunks == 0))
        {
            throw new ProtoDecodeException("Offer invariant failed: total_chunks == 0 iff total_bytes == 0.");
        }

        return new Offer(txId, displayName, totalBytes, chunkBytes, totalChunks, manifest, expected, mode, createdAt, resumeLimit, mime);
    }

    private static OfferReply DecodeOfferReply(ref ProtoReader r)
    {
        string txId = "", detail = "";
        var decision = OfferDecision.OfferDecisionUnspecified;
        ulong resumeOffset = 0;
        var err = ErrorCode.ErrorUnspecified;
        Receipt? receipt = null;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); decision = (OfferDecision)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); resumeOffset = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 5: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                case 6:
                    RequireWireType(f, wt, WireTypeLengthDelimited);
                    var sub = new ProtoReader(r.ReadLengthDelimitedSpan(), r.Depth + 1);
                    receipt = DecodeReceipt(ref sub);
                    break;
                default: r.SkipField(wt); break;
            }
        }
        return new OfferReply(txId, decision, resumeOffset, err, detail, receipt);
    }

    private static ChunkData DecodeChunkData(ref ProtoReader r)
    {
        string txId = "";
        ulong index = 0, offset = 0;
        byte[] data = [], sha = [];
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); index = r.ReadUInt64(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); offset = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeLengthDelimited); data = r.ReadBytes(); break;
                case 5: RequireWireType(f, wt, WireTypeLengthDelimited); sha = r.ReadBytes(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(sha, "ChunkData.chunk_sha256");
        return new ChunkData(txId, index, offset, data, sha);
    }

    private static ChunkAck DecodeChunkAck(ref ProtoReader r)
    {
        string txId = "", detail = "";
        var status = AckStatus.AckStatusUnspecified;
        ulong written = 0, durable = 0, retryFrom = 0;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); status = (AckStatus)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); written = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); durable = r.ReadUInt64(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); retryFrom = r.ReadUInt64(); break;
                case 6: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 7: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ChunkAck(txId, status, written, durable, retryFrom, err, detail);
    }

    private static Finish DecodeFinish(ref ProtoReader r)
    {
        string txId = "";
        ulong totalBytes = 0, totalChunks = 0;
        byte[] sha = [];
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); totalBytes = r.ReadUInt64(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); sha = r.ReadBytes(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); totalChunks = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(sha, "Finish.final_file_sha256");
        if ((totalBytes == 0) != (totalChunks == 0))
        {
            throw new ProtoDecodeException("Finish invariant failed: total_chunks == 0 iff total_bytes == 0.");
        }
        return new Finish(txId, totalBytes, sha, totalChunks);
    }

    private static StatusQuery DecodeStatusQuery(ref ProtoReader r)
    {
        string txId = "";
        byte[] manifest = [];
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); manifest = r.ReadBytes(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(manifest, "StatusQuery.manifest_sha256");
        return new StatusQuery(txId, manifest);
    }

    private static StatusReply DecodeStatusReply(ref ProtoReader r)
    {
        string txId = "", detail = "";
        var state = TransferState.TransferUnknown;
        ulong durable = 0;
        Receipt? receipt = null;
        var review = ReviewReason.ReviewReasonUnspecified;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); state = (TransferState)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); durable = r.ReadUInt64(); break;
                case 4:
                    RequireWireType(f, wt, WireTypeLengthDelimited);
                    var sub = new ProtoReader(r.ReadLengthDelimitedSpan(), r.Depth + 1);
                    receipt = DecodeReceipt(ref sub);
                    break;
                case 5: RequireWireType(f, wt, WireTypeVarint); review = (ReviewReason)r.ReadInt32(); break;
                case 6: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 7: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new StatusReply(txId, state, durable, receipt, review, err, detail);
    }

    private static Cancel DecodeCancel(ref ProtoReader r)
    {
        string txId = "", reason = "";
        ulong requestedAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); requestedAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new Cancel(txId, reason, requestedAt);
    }

    private static CancelReply DecodeCancelReply(ref ProtoReader r)
    {
        string txId = "", detail = "";
        var outcome = CancelOutcome.CancelOutcomeUnspecified;
        Receipt? receipt = null;
        var review = ReviewReason.ReviewReasonUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); outcome = (CancelOutcome)r.ReadInt32(); break;
                case 3:
                    RequireWireType(f, wt, WireTypeLengthDelimited);
                    var sub = new ProtoReader(r.ReadLengthDelimitedSpan(), r.Depth + 1);
                    receipt = DecodeReceipt(ref sub);
                    break;
                case 4: RequireWireType(f, wt, WireTypeVarint); review = (ReviewReason)r.ReadInt32(); break;
                case 5: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new CancelReply(txId, outcome, receipt, review, detail);
    }

    private static Receipt DecodeReceipt(ref ProtoReader r)
    {
        string txId = "";
        byte[] sha = [];
        ulong totalBytes = 0, committedAt = 0;
        bool already = false;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); txId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); sha = r.ReadBytes(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); totalBytes = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); committedAt = r.ReadUInt64(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); already = r.ReadBool(); break;
                default: r.SkipField(wt); break;
            }
        }
        RequireDigestLength(sha, "Receipt.final_file_sha256");
        return new Receipt(txId, sha, totalBytes, committedAt, already);
    }

    private static BrowseEntry DecodeBrowseEntry(ref ProtoReader r)
    {
        string itemId = "", name = "";
        bool isDir = false;
        ulong size = 0, modified = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); itemId = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); name = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); isDir = r.ReadBool(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); size = r.ReadUInt64(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); modified = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BrowseEntry(itemId, name, isDir, size, modified);
    }

    private static BrowseListRequest DecodeBrowseListRequest(ref ProtoReader r)
    {
        string grant = "", parent = "", cursor = "";
        uint pageSize = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); grant = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); parent = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); cursor = r.ReadString(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); pageSize = r.ReadUInt32(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BrowseListRequest(grant, parent, cursor, pageSize);
    }

    private static BrowseListResponse DecodeBrowseListResponse(ref ProtoReader r)
    {
        string grant = "", parent = "", next = "", detail = "";
        var entries = new List<BrowseEntry>();
        ulong catalogVer = 0;
        bool denied = false;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); grant = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); parent = r.ReadString(); break;
                case 3:
                    RequireWireType(f, wt, WireTypeLengthDelimited);
                    var sub = new ProtoReader(r.ReadLengthDelimitedSpan(), r.Depth + 1);
                    entries.Add(DecodeBrowseEntry(ref sub));
                    break;
                case 4: RequireWireType(f, wt, WireTypeLengthDelimited); next = r.ReadString(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); catalogVer = r.ReadUInt64(); break;
                case 6: RequireWireType(f, wt, WireTypeVarint); denied = r.ReadBool(); break;
                case 7: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 8: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BrowseListResponse(grant, parent, entries, next, catalogVer, denied, err, detail);
    }

    private static BrowseOpenRequest DecodeBrowseOpenRequest(ref ProtoReader r)
    {
        string grant = "", item = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); grant = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); item = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BrowseOpenRequest(grant, item);
    }

    private static BrowseOpenResponse DecodeBrowseOpenResponse(ref ProtoReader r)
    {
        string grant = "", item = "", detail = "";
        bool allowed = false, confirm = false;
        ulong size = 0;
        byte[]? manifest = null;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); grant = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); item = r.ReadString(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); allowed = r.ReadBool(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); confirm = r.ReadBool(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); size = r.ReadUInt64(); break;
                case 6: RequireWireType(f, wt, WireTypeLengthDelimited); manifest = r.ReadBytes(); break;
                case 7: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 8: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        if (manifest is { Length: > 0 })
        {
            RequireDigestLength(manifest, "BrowseOpenResponse.manifest_sha256");
        }
        return new BrowseOpenResponse(grant, item, allowed, confirm, size, manifest, err, detail);
    }

    private static BrowseGrantRevoked DecodeBrowseGrantRevoked(ref ProtoReader r)
    {
        string grant = "", reason = "";
        ulong revokedAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); grant = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); revokedAt = r.ReadUInt64(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new BrowseGrantRevoked(grant, revokedAt, reason);
    }

    private static TextOffer DecodeTextOffer(ref ProtoReader r)
    {
        string id = "";
        byte[] text = [];
        ulong created = 0, expires = 0;
        bool sensitive = false;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); id = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); text = r.ReadBytes(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); created = r.ReadUInt64(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); expires = r.ReadUInt64(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); sensitive = r.ReadBool(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new TextOffer(id, text, created, expires, sensitive);
    }

    private static TextAck DecodeTextAck(ref ProtoReader r)
    {
        string id = "", detail = "";
        bool accepted = false;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); id = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); accepted = r.ReadBool(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 4: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new TextAck(id, accepted, err, detail);
    }

    private static ControlSessionRequest DecodeControlSessionRequest(ref ProtoReader r)
    {
        string sid = "";
        bool reqCont = false;
        ulong dur = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); reqCont = r.ReadBool(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); dur = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlSessionRequest(sid, reqCont, dur);
    }

    private static ControlSessionResponse DecodeControlSessionResponse(ref ProtoReader r)
    {
        string sid = "", detail = "";
        var state = ControlState.ControlInactive;
        bool granted = false;
        ulong expires = 0;
        var err = ErrorCode.ErrorUnspecified;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); state = (ControlState)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); granted = r.ReadBool(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); expires = r.ReadUInt64(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); err = (ErrorCode)r.ReadInt32(); break;
                case 6: RequireWireType(f, wt, WireTypeLengthDelimited); detail = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlSessionResponse(sid, state, granted, expires, err, detail);
    }

    private static ControlDiscreteCommand DecodeControlDiscreteCommand(ref ProtoReader r)
    {
        string sid = "";
        var action = DiscreteAction.ActionUnspecified;
        ulong sentAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); action = (DiscreteAction)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); sentAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlDiscreteCommand(sid, action, sentAt);
    }

    private static ControlContinuousInput DecodeControlContinuousInput(ref ProtoReader r)
    {
        string sid = "";
        var kind = InputEventKind.InputUnspecified;
        int dx = 0, dy = 0;
        uint code = 0;
        bool pressed = false;
        ulong sentAt = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); kind = (InputEventKind)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeVarint); dx = r.ReadInt32(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); dy = r.ReadInt32(); break;
                case 5: RequireWireType(f, wt, WireTypeVarint); code = r.ReadUInt32(); break;
                case 6: RequireWireType(f, wt, WireTypeVarint); pressed = r.ReadBool(); break;
                case 7: RequireWireType(f, wt, WireTypeVarint); sentAt = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlContinuousInput(sid, kind, dx, dy, code, pressed, sentAt);
    }

    private static ControlStop DecodeControlStop(ref ProtoReader r)
    {
        string sid = "", reason = "";
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeLengthDelimited); reason = r.ReadString(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlStop(sid, reason);
    }

    private static ControlStatus DecodeControlStatus(ref ProtoReader r)
    {
        string sid = "", paused = "";
        var state = ControlState.ControlInactive;
        ulong remaining = 0;
        while (!r.IsAtEnd)
        {
            var (f, wt) = r.ReadTag();
            switch (f)
            {
                case 1: RequireWireType(f, wt, WireTypeLengthDelimited); sid = r.ReadString(); break;
                case 2: RequireWireType(f, wt, WireTypeVarint); state = (ControlState)r.ReadInt32(); break;
                case 3: RequireWireType(f, wt, WireTypeLengthDelimited); paused = r.ReadString(); break;
                case 4: RequireWireType(f, wt, WireTypeVarint); remaining = r.ReadUInt64(); break;
                default: r.SkipField(wt); break;
            }
        }
        return new ControlStatus(sid, state, paused, remaining);
    }

    #endregion

    #region Helpers

    private static void RequireWireType(int fieldNum, int actual, int expected)
    {
        if (actual != expected)
        {
            throw new ProtoDecodeException($"Field {fieldNum} expected wire type {expected}, got {actual}.");
        }
    }

    private static void RequireDigestLength(byte[] bytes, string fieldName)
    {
        if (bytes.Length != BridgeConstants.DigestBytes)
        {
            throw new ProtoDecodeException($"{fieldName} length {bytes.Length} != {BridgeConstants.DigestBytes}.");
        }
    }

    private static void ReadRepeatedEnum<TEnum>(ref ProtoReader r, int wireType, List<TEnum> target)
        where TEnum : struct, Enum
    {
        if (wireType == WireTypeVarint)
        {
            target.Add((TEnum)Enum.ToObject(typeof(TEnum), r.ReadInt32()));
        }
        else if (wireType == WireTypeLengthDelimited)
        {
            var packed = new ProtoReader(r.ReadLengthDelimitedSpan(), r.Depth + 1);
            while (!packed.IsAtEnd)
            {
                target.Add((TEnum)Enum.ToObject(typeof(TEnum), packed.ReadInt32()));
            }
        }
        else
        {
            throw new ProtoDecodeException($"Repeated enum expected wire type 0 or 2, got {wireType}.");
        }
    }

    private sealed class ProtoWriter
    {
        private readonly MemoryStream _stream = new();

        public void WriteTag(int fieldNumber, int wireType)
        {
            WriteRawVarint(((ulong)fieldNumber << 3) | (uint)wireType);
        }

        public void WriteUInt32Field(int fieldNumber, uint value)
        {
            if (value == 0) return;
            WriteTag(fieldNumber, WireTypeVarint);
            WriteRawVarint(value);
        }

        public void WriteUInt64Field(int fieldNumber, ulong value)
        {
            if (value == 0) return;
            WriteTag(fieldNumber, WireTypeVarint);
            WriteRawVarint(value);
        }

        public void WriteUInt64FieldAlways(int fieldNumber, ulong value)
        {
            WriteTag(fieldNumber, WireTypeVarint);
            WriteRawVarint(value);
        }

        public void WriteInt32Field(int fieldNumber, int value)
        {
            if (value == 0) return;
            WriteTag(fieldNumber, WireTypeVarint);
            // Proto3 negative int32 encodes as 10-byte sign-extended 64-bit two's-complement varint.
            WriteRawVarint(unchecked((ulong)(long)value));
        }

        public void WriteEnumField(int fieldNumber, int value)
        {
            if (value == 0) return;
            WriteTag(fieldNumber, WireTypeVarint);
            WriteRawVarint(unchecked((ulong)(long)value));
        }

        public void WriteBoolField(int fieldNumber, bool value)
        {
            if (!value) return;
            WriteTag(fieldNumber, WireTypeVarint);
            _stream.WriteByte(1);
        }

        public void WriteStringField(int fieldNumber, string? value)
        {
            if (string.IsNullOrEmpty(value)) return;
            var utf8 = StrictUtf8.GetBytes(value);
            WriteBytesFieldAlways(fieldNumber, utf8);
        }

        public void WriteBytesField(int fieldNumber, byte[]? value)
        {
            if (value is null || value.Length == 0) return;
            WriteBytesFieldAlways(fieldNumber, value);
        }

        public void WriteBytesFieldAlways(int fieldNumber, ReadOnlySpan<byte> value)
        {
            WriteTag(fieldNumber, WireTypeLengthDelimited);
            WriteRawVarint((ulong)value.Length);
            _stream.Write(value);
        }

        public void WritePackedEnums<TEnum>(int fieldNumber, IReadOnlyList<TEnum> values)
            where TEnum : struct, Enum
        {
            if (values.Count == 0) return;
            var inner = new ProtoWriter();
            foreach (var v in values)
            {
                inner.WriteRawVarint(unchecked((ulong)(long)Convert.ToInt32(v)));
            }
            WriteBytesFieldAlways(fieldNumber, inner.ToArray());
        }

        private void WriteRawVarint(ulong value)
        {
            while (value >= 0x80)
            {
                _stream.WriteByte((byte)((value & 0x7F) | 0x80));
                value >>= 7;
            }
            _stream.WriteByte((byte)value);
        }

        public byte[] ToArray() => _stream.ToArray();
    }

    private ref struct ProtoReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _pos;

        public int Depth { get; }
        public readonly bool IsAtEnd => _pos >= _data.Length;

        public ProtoReader(ReadOnlySpan<byte> data, int depth)
        {
            _data = data;
            _pos = 0;
            Depth = depth;
        }

        public (int FieldNumber, int WireType) ReadTag()
        {
            ulong tag = ReadRawVarint();
            ulong fieldNum = tag >> 3;
            int wireType = (int)(tag & 0x07);
            if (fieldNum == 0 || fieldNum > int.MaxValue)
            {
                throw new ProtoDecodeException($"Illegal protobuf field number: {fieldNum}.");
            }
            if (wireType is not (WireTypeVarint or WireTypeFixed64 or WireTypeLengthDelimited or WireTypeFixed32))
            {
                throw new ProtoDecodeException($"Unsupported/invalid proto3 wire type: {wireType}.");
            }
            return ((int)fieldNum, wireType);
        }

        public ulong ReadUInt64() => ReadRawVarint();

        public uint ReadUInt32() => unchecked((uint)ReadRawVarint());

        public int ReadInt32() => unchecked((int)(long)ReadRawVarint());

        public bool ReadBool() => ReadRawVarint() != 0;

        public ReadOnlySpan<byte> ReadLengthDelimitedSpan()
        {
            ulong length = ReadRawVarint();
            if (length > BridgeConstants.MaxFrameBytes || length > (ulong)(_data.Length - _pos))
            {
                throw new ProtoDecodeException($"Truncated or oversized length-delimited field: {length}.");
            }
            var slice = _data.Slice(_pos, (int)length);
            _pos += (int)length;
            return slice;
        }

        public byte[] ReadBytes() => ReadLengthDelimitedSpan().ToArray();

        public string ReadString()
        {
            var bytes = ReadLengthDelimitedSpan();
            try
            {
                return StrictUtf8.GetString(bytes);
            }
            catch (DecoderFallbackException ex)
            {
                throw new ProtoDecodeException($"Invalid UTF-8 string field: {ex.Message}");
            }
        }

        public void SkipField(int wireType)
        {
            switch (wireType)
            {
                case WireTypeVarint:
                    _ = ReadRawVarint();
                    break;
                case WireTypeFixed64:
                    if (_data.Length - _pos < 8)
                    {
                        throw new ProtoDecodeException("Truncated fixed64 field.");
                    }
                    _pos += 8;
                    break;
                case WireTypeLengthDelimited:
                    _ = ReadLengthDelimitedSpan();
                    break;
                case WireTypeFixed32:
                    if (_data.Length - _pos < 4)
                    {
                        throw new ProtoDecodeException("Truncated fixed32 field.");
                    }
                    _pos += 4;
                    break;
                default:
                    throw new ProtoDecodeException($"Unsupported/invalid proto3 wire type: {wireType}.");
            }
        }

        private ulong ReadRawVarint()
        {
            ulong value = 0;
            int shift = 0;
            for (int i = 0; i < 10; i++)
            {
                if (_pos >= _data.Length)
                {
                    throw new ProtoDecodeException("Truncated varint.");
                }
                byte b = _data[_pos++];
                if (i == 9 && b > 0x01)
                {
                    throw new ProtoDecodeException("Varint overflow (>64 bits).");
                }
                value |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0)
                {
                    return value;
                }
                shift += 7;
            }
            throw new ProtoDecodeException("Malformed varint (>10 bytes).");
        }
    }

    #endregion
}
