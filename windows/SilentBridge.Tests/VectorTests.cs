using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SilentBridge.Core.Protocol;
using Xunit;

namespace SilentBridge.Tests;

/// <summary>
/// Cross-language wire-contract tests consuming <c>spec/vectors/expected.json</c>
/// and <c>spec/vectors/frames/*.bin</c> verbatim.
/// </summary>
public sealed class VectorTests
{
    private static readonly string VectorsDir = LocateVectorsDirectory();
    private static readonly JsonDocument ExpectedDoc =
        JsonDocument.Parse(File.ReadAllText(Path.Combine(VectorsDir, "expected.json")));

    private static string LocateVectorsDirectory()
    {
        // Prefer canonical repo-relative traversal from test output directory.
        string[] candidates =
        [
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "spec", "vectors")),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "spec", "vectors")),
        ];

        foreach (string candidate in candidates)
        {
            if (File.Exists(Path.Combine(candidate, "expected.json")))
            {
                return candidate;
            }
        }

        // Walk upward defensively for custom build/test runner layouts.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string probe = Path.Combine(dir.FullName, "spec", "vectors");
            if (File.Exists(Path.Combine(probe, "expected.json")))
            {
                return probe;
            }
            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate spec/vectors/expected.json.");
    }

    private static byte[] LoadVectorBytes(string relativeFile)
    {
        string path = Path.Combine(VectorsDir, relativeFile.Replace('/', Path.DirectorySeparatorChar));
        return File.ReadAllBytes(path);
    }

    private static string Sha256Hex(byte[] bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    [Fact]
    public void ProtocolConstants_MatchExpectedJsonVerbatim()
    {
        var c = ExpectedDoc.RootElement.GetProperty("protocol_constants");
        Assert.Equal(c.GetProperty("PROTOCOL_MAJOR").GetUInt32(), BridgeConstants.ProtocolMajor);
        Assert.Equal(c.GetProperty("PROTOCOL_MINOR").GetUInt32(), BridgeConstants.ProtocolMinor);
        Assert.Equal(c.GetProperty("FRAME_HEADER_BYTES").GetInt32(), BridgeConstants.FrameHeaderBytes);
        Assert.Equal(c.GetProperty("FRAME_TYPE_ENVELOPE").GetByte(), BridgeConstants.FrameTypeEnvelope);
        Assert.Equal(c.GetProperty("MAX_FRAME_BYTES").GetUInt32(), BridgeConstants.MaxFrameBytes);
        Assert.Equal(c.GetProperty("DEFAULT_CHUNK_BYTES").GetUInt32(), BridgeConstants.DefaultChunkBytes);
        Assert.Equal(c.GetProperty("MAX_WINDOW_CHUNKS").GetUInt32(), BridgeConstants.MaxWindowChunks);
        Assert.Equal(c.GetProperty("MAX_WINDOW_BYTES").GetUInt32(), BridgeConstants.MaxWindowBytes);
        Assert.Equal(c.GetProperty("DIGEST_BYTES").GetInt32(), BridgeConstants.DigestBytes);
        Assert.Equal(c.GetProperty("MAX_TEXT_BYTES").GetInt32(), BridgeConstants.MaxTextBytes);
        Assert.Equal(c.GetProperty("TEXT_OFFER_TTL_SECONDS").GetInt32(), BridgeConstants.TextOfferTtlSeconds);
        Assert.Equal(c.GetProperty("RECEIPT_RETENTION_COUNT").GetInt32(), BridgeConstants.ReceiptRetentionCount);
        Assert.Equal(c.GetProperty("MAX_RECONNECT_ATTEMPTS").GetInt32(), BridgeConstants.MaxReconnectAttempts);
        Assert.Equal(c.GetProperty("STALLED_STREAM_TIMEOUT_SECONDS").GetInt32(), BridgeConstants.StalledStreamTimeoutSeconds);
        Assert.Equal(c.GetProperty("MAX_BROWSE_PAGE_SIZE").GetUInt32(), BridgeConstants.MaxBrowsePageSize);
        Assert.Equal(c.GetProperty("EMPTY_SHA256_HEX").GetString(), BridgeConstants.EmptySha256Hex);
    }

    [Fact]
    public void FramingVectors_AllMatchExpectedResultsAndSha256()
    {
        var vectors = ExpectedDoc.RootElement.GetProperty("framing_vectors");
        foreach (var v in vectors.EnumerateArray())
        {
            string id = v.GetProperty("id").GetString()!;

            // Exact max-frame header metadata-only vector (no 4 MiB fixture stored in repo).
            if (id == "exact_max_frame_header_metadata")
            {
                byte[] headerBytes = Convert.FromHexString(v.GetProperty("header_hex").GetString()!);
                bool ok = FrameCodec.TryParseHeader(headerBytes, out var hdr, out _, out _);
                Assert.True(ok);
                Assert.Equal(v.GetProperty("declared_length").GetUInt32(), hdr.PayloadLength);
                continue;
            }

            // Split header offsets 1..4
            if (v.TryGetProperty("split_points", out var splitsEl))
            {
                byte[] src = LoadVectorBytes(v.GetProperty("source_file").GetString()!);
                Assert.Equal(v.GetProperty("sha256").GetString(), Sha256Hex(src));
                int split = splitsEl[0].GetInt32();

                var prefixResult = FrameCodec.DecodeFrame(src.AsSpan(0, split));
                var prefixErr = Assert.IsType<FrameDecodeResult.Error>(prefixResult);
                Assert.Equal(FrameErrorCode.IncompleteHeader, prefixErr.Code);

                var stream = new StreamingFrameDecoder();
                var frames = new List<Envelope>();
                Assert.True(stream.Feed(src.AsSpan(0, split), frames));
                Assert.Empty(frames);
                Assert.Equal(FrameErrorCode.IncompleteHeader, stream.CheckEof()?.Code);

                Assert.True(stream.Feed(src.AsSpan(split), frames));
                Assert.Null(stream.CheckEof());
                Assert.Single(frames);
                Assert.IsType<Ping>(frames[0].Payload);
                continue;
            }

            // Byte-at-a-time streaming feed
            if (v.TryGetProperty("chunk_feed_size", out var feedEl))
            {
                byte[] src = LoadVectorBytes(v.GetProperty("source_file").GetString()!);
                Assert.Equal(v.GetProperty("sha256").GetString(), Sha256Hex(src));
                int feedSize = feedEl.GetInt32();
                var stream = new StreamingFrameDecoder();
                var frames = new List<Envelope>();
                for (int i = 0; i < src.Length; i += feedSize)
                {
                    int take = Math.Min(feedSize, src.Length - i);
                    Assert.True(stream.Feed(src.AsSpan(i, take), frames));
                }
                Assert.Null(stream.CheckEof());
                Assert.Single(frames);
                Assert.IsType<Hello>(frames[0].Payload);
                continue;
            }

            // Coalesced multi-frame buffer
            if (id == "coalesced_multi_frame")
            {
                byte[] buf = LoadVectorBytes(v.GetProperty("file").GetString()!);
                Assert.Equal(v.GetProperty("byte_length").GetInt32(), buf.Length);
                Assert.Equal(v.GetProperty("sha256").GetString(), Sha256Hex(buf));

                var stream = new StreamingFrameDecoder();
                var frames = new List<Envelope>();
                Assert.True(stream.Feed(buf, frames));
                Assert.Null(stream.CheckEof());
                Assert.Equal(3, frames.Count);
                Assert.IsType<Ping>(frames[0].Payload);
                Assert.IsType<Pong>(frames[1].Payload);
                Assert.IsType<Goodbye>(frames[2].Payload);
                Assert.Equal(1UL, frames[0].SeqNo);
                Assert.Equal(2UL, frames[1].SeqNo);
                Assert.Equal(3UL, frames[2].SeqNo);
                continue;
            }

            // Standard single-frame file vector
            byte[] bytes = LoadVectorBytes(v.GetProperty("file").GetString()!);
            Assert.Equal(v.GetProperty("byte_length").GetInt32(), bytes.Length);
            Assert.Equal(v.GetProperty("sha256").GetString(), Sha256Hex(bytes));

            string expectedStatus = v.GetProperty("expected_status").GetString()!;
            var result = FrameCodec.DecodeFrame(bytes);

            if (expectedStatus == "OK")
            {
                var ok = Assert.IsType<FrameDecodeResult.Ok>(result);
                Assert.Equal(bytes.Length, ok.ConsumedBytes);
                VerifyExpectedEnvelope(id, ok.Envelope, v.GetProperty("expected_envelope"));

                // Re-encode and re-decode round-trip check.
                byte[] reEncoded = FrameCodec.EncodeFrame(ok.Envelope);
                var roundTrip = Assert.IsType<FrameDecodeResult.Ok>(FrameCodec.DecodeFrame(reEncoded));
                VerifyExpectedEnvelope(id, roundTrip.Envelope, v.GetProperty("expected_envelope"));
            }
            else
            {
                var err = Assert.IsType<FrameDecodeResult.Error>(result);
                var expectedErr = ParseFrameErrorCode(v.GetProperty("expected_error").GetString()!);
                Assert.Equal(expectedErr, err.Code);

                // Verify streaming decoder also rejects identically and latches error.
                var stream = new StreamingFrameDecoder();
                var frames = new List<Envelope>();
                if (expectedErr is FrameErrorCode.IncompleteHeader or FrameErrorCode.IncompletePayload)
                {
                    Assert.True(stream.Feed(bytes, frames));
                    Assert.Equal(expectedErr, stream.CheckEof()?.Code);
                }
                else
                {
                    Assert.False(stream.Feed(bytes, frames));
                    Assert.Equal(expectedErr, stream.TerminalError?.Code);
                    Assert.Empty(frames);
                }
            }
        }
    }

    [Fact]
    public void BoundarySizes_MatchAll13EntriesIncluding7GbAndZeroByte()
    {
        var entries = ExpectedDoc.RootElement.GetProperty("boundary_sizes");
        int count = 0;

        foreach (var e in entries.EnumerateArray())
        {
            count++;
            ulong totalBytes = e.GetProperty("total_bytes").GetUInt64();
            uint chunkBytes = e.GetProperty("chunk_bytes").GetUInt32();
            ulong expectedChunks = e.GetProperty("total_chunks").GetUInt64();
            uint expectedFinalLen = e.GetProperty("final_chunk_length").GetUInt32();
            ulong expectedDigestIndex = e.GetProperty("digest_index_bytes").GetUInt64();

            var plan = ChunkMath.ComputeChunkPlan(totalBytes, chunkBytes);
            Assert.Equal(expectedChunks, plan.TotalChunks);
            Assert.Equal(expectedFinalLen, plan.FinalChunkLength);
            Assert.Equal(expectedDigestIndex, plan.DigestIndexBytes);

            if (e.GetProperty("final_chunk_offset").ValueKind == JsonValueKind.Null)
            {
                Assert.Null(plan.FinalChunkOffset);
                Assert.Throws<ArgumentOutOfRangeException>(() => ChunkMath.GetChunkSlice(totalBytes, chunkBytes, 0));
            }
            else
            {
                Assert.Equal(e.GetProperty("final_chunk_offset").GetUInt64(), plan.FinalChunkOffset);
            }

            if (totalBytes == 7_000_000_000UL)
            {
                Assert.Equal(3338UL, plan.TotalChunks);
                Assert.Equal(6_998_196_224UL, plan.FinalChunkOffset);
                Assert.Equal(1_803_776U, plan.FinalChunkLength);
                Assert.Equal(106_816UL, plan.DigestIndexBytes);
                // Confirm signed 32-bit wrap regression documented in constraint-review.md.
                Assert.Equal(-1_589_934_592, unchecked((int)totalBytes));
            }
        }

        Assert.Equal(13, count);
    }

    [Fact]
    public void NegotiationVectors_AllMatchExpectedJson()
    {
        var vectors = ExpectedDoc.RootElement.GetProperty("negotiation_vectors");
        foreach (var v in vectors.EnumerateArray())
        {
            var local = ReadHello(v.GetProperty("local"));
            var peer = ReadHello(v.GetProperty("peer"));
            var expected = v.GetProperty("expected");

            var result = Negotiation.Negotiate(local, peer);
            string kind = expected.GetProperty("result").GetString()!;

            if (kind == "AgreedSession")
            {
                var agreed = Assert.IsType<NegotiationResult.AgreedSession>(result);
                Assert.Equal(expected.GetProperty("agreed_major").GetUInt32(), agreed.AgreedMajor);
                Assert.Equal(expected.GetProperty("agreed_minor").GetUInt32(), agreed.AgreedMinor);
                Assert.Equal(expected.GetProperty("agreed_chunk_bytes").GetUInt32(), agreed.AgreedChunkBytes);
                Assert.Equal(expected.GetProperty("agreed_window_bytes").GetUInt32(), agreed.AgreedWindowBytes);

                var expCaps = expected.GetProperty("agreed_capabilities").EnumerateArray()
                    .Select(x => (CapabilityFlag)x.GetInt32()).OrderBy(c => (int)c).ToArray();
                Assert.Equal(expCaps, agreed.AgreedCapabilities);
            }
            else
            {
                var incompat = Assert.IsType<NegotiationResult.Incompatible>(result);
                Assert.Equal(ParseIncompatibleReason(expected.GetProperty("reason").GetString()!), incompat.Reason);
            }
        }
    }

    [Fact]
    public void ConflictAndWindowVectors_AllMatchExpectedJson()
    {
        var vectors = ExpectedDoc.RootElement.GetProperty("conflict_and_window_vectors");
        foreach (var v in vectors.EnumerateArray())
        {
            string id = v.GetProperty("id").GetString()!;
            var offer = v.GetProperty("offer");

            if (v.TryGetProperty("chunk", out var chunk))
            {
                var err = ChunkMath.ValidateChunkBounds(
                    offer.GetProperty("total_bytes").GetUInt64(),
                    offer.GetProperty("chunk_bytes").GetUInt32(),
                    offer.GetProperty("total_chunks").GetUInt64(),
                    chunk.GetProperty("chunk_index").GetUInt64(),
                    chunk.GetProperty("offset_bytes").GetUInt64(),
                    chunk.GetProperty("length").GetUInt32());

                Assert.Equal(ParseErrorCode(v.GetProperty("expected_error").GetString()!), err);
            }
            else if (v.TryGetProperty("finish", out var finish))
            {
                byte[] offerSha = offer.GetProperty("expected_file_sha256").ValueKind == JsonValueKind.Null
                    ? []
                    : Convert.FromHexString(offer.GetProperty("expected_file_sha256").GetString()!);
                byte[] finishSha = Convert.FromHexString(finish.GetProperty("final_file_sha256").GetString()!);
                byte[] stagedSha = Convert.FromHexString(v.GetProperty("staged_sha256").GetString()!);

                var err = ChunkMath.ValidateFinish(
                    offer.GetProperty("total_bytes").GetUInt64(),
                    offer.GetProperty("total_chunks").GetUInt64(),
                    offerSha,
                    finish.GetProperty("total_bytes").GetUInt64(),
                    finish.GetProperty("total_chunks").GetUInt64(),
                    finishSha,
                    stagedSha);

                Assert.Equal(ParseErrorCode(v.GetProperty("expected_error").GetString()!), err);
            }
            else
            {
                var win = ChunkMath.ComputeWindowPlan(
                    offer.GetProperty("total_bytes").GetUInt64(),
                    offer.GetProperty("chunk_bytes").GetUInt32(),
                    v.GetProperty("window_chunks").GetUInt32());

                Assert.Equal(v.GetProperty("trailing_chunks_in_final_window").GetUInt64(), win.TrailingChunksInFinalWindow);
                Assert.Equal(v.GetProperty("final_chunk_length").GetUInt32(), win.FinalChunkLength);
                Assert.Equal(v.GetProperty("must_finalize_without_full_window").GetBoolean(), win.MustFinalizeWithoutFullWindow);
                Assert.NotNull(id);
            }
        }
    }

    [Fact]
    public void PolicyBoundaryVectors_TextHandoffLimitAndExpiry()
    {
        var text = ExpectedDoc.RootElement.GetProperty("policy_boundary_vectors").GetProperty("text_handoff");
        int exact = text.GetProperty("accept_exact_limit_bytes").GetInt32();
        int over = text.GetProperty("reject_over_limit_bytes").GetInt32();
        ulong ttlMs = (ulong)text.GetProperty("offer_ttl_seconds").GetInt32() * 1000UL;

        byte[] exactBytes = new byte[exact];
        Array.Fill(exactBytes, (byte)'a');
        Assert.Null(ChunkMath.ValidateTextOffer(exactBytes, 1_000, 1_000 + ttlMs, 1_000 + ttlMs - 1));
        Assert.Equal(ErrorCode.ErrorExpired, ChunkMath.ValidateTextOffer(exactBytes, 1_000, 1_000 + ttlMs, 1_000 + ttlMs));

        byte[] overBytes = new byte[over];
        Assert.Equal(ErrorCode.ErrorQuotaExceeded, ChunkMath.ValidateTextOffer(overBytes, 1_000, 1_000 + ttlMs, 1_500));
    }

    [Fact]
    public void AllMessageFamilies_EncodeDecodeRoundTrip()
    {
        byte[] digest32 = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var receipt = new Receipt("tx-1", digest32, 1234, 99999, true);

        EnvelopePayload[] samples =
        [
            new Hello(1, 0, [CapabilityFlag.CapFileTransfer, CapabilityFlag.CapResume], 2_097_152, 16_777_216, [1, 2, 3], true),
            new HelloAck(true, 1, 0, [CapabilityFlag.CapFileTransfer], 2_097_152, 16_777_216, IncompatibleReason.IncompatibleReasonUnspecified, "ok"),
            new Ping(42, 1735550000000),
            new Pong(42, 1735550000001),
            new BridgeError(ErrorCode.ErrorRevoked, "revoked", "tx-1", true),
            new Goodbye("clean"),
            new PeerSleeping(5000, "s0"),
            new RevokeNotice("user", 1735550000002),
            new DeskModeState(DeskState.DeskActive, 1735550060000, "desk"),
            new PairRequest("inv-1", digest32, [9, 8, 7], true),
            new PairChallenge("inv-1", digest32, [6, 5, 4], "123456", 1735550120000),
            new PairConfirm("inv-1", true, digest32),
            new PairResult(true, ErrorCode.ErrorUnspecified, "paired", 1735550000003),
            new Offer("tx-2", "file.bin", 10, 2_097_152, 1, digest32, digest32, SourceMode.SourceResumable, 100, ResumeLimitBytes: 0, MimeTypeHint: "application/octet-stream"),
            new OfferReply("tx-2", OfferDecision.OfferAlreadyCommitted, 0, ErrorCode.ErrorUnspecified, "done", receipt),
            new ChunkData("tx-2", 0, 0, [1, 2, 3, 4], digest32),
            new ChunkAck("tx-2", AckStatus.AckProgress, 4, 4, 0, ErrorCode.ErrorUnspecified, ""),
            new Finish("tx-2", 10, digest32, 1),
            new StatusQuery("tx-2", digest32),
            new StatusReply("tx-2", TransferState.TransferCommitted, 10, receipt, ReviewReason.ReviewReasonUnspecified, ErrorCode.ErrorUnspecified, "ok"),
            new Cancel("tx-2", "user", 500),
            new CancelReply("tx-2", CancelOutcome.CancelAlreadyCommitted, receipt, ReviewReason.ReviewReasonUnspecified, "too late"),
            receipt,
            new BrowseListRequest("g-1", "p-1", "cur-1", 200),
            new BrowseListResponse("g-1", "p-1", [new BrowseEntry("i-1", "a.txt", false, 99, 1000)], "cur-2", 7, false),
            new BrowseOpenRequest("g-1", "i-1"),
            new BrowseOpenResponse("g-1", "i-1", true, true, 99, digest32),
            new BrowseGrantRevoked("g-1", 2000, "revoked"),
            new TextOffer("txt-1", Encoding.UTF8.GetBytes("hello"), 1000, 61000, true),
            new TextAck("txt-1", true),
            new ControlSessionRequest("cs-1", true, 300000),
            new ControlSessionResponse("cs-1", ControlState.ControlActive, true, 301000),
            new ControlDiscreteCommand("cs-1", DiscreteAction.ActionPlayPause, 1234),
            new ControlContinuousInput("cs-1", InputEventKind.InputPointerMove, -12, -340, 0, true, 1235),
            new ControlStop("cs-1", "local stop"),
            new ControlStatus("cs-1", ControlState.ControlPaused, "locked", 120000),
        ];

        for (int i = 0; i < samples.Length; i++)
        {
            var env = new Envelope(1, 0, (ulong)i, (ulong)(i + 1), samples[i]);
            byte[] frame = FrameCodec.EncodeFrame(env);
            var ok = Assert.IsType<FrameDecodeResult.Ok>(FrameCodec.DecodeFrame(frame));
            Assert.Equal(env.ProtocolMajor, ok.Envelope.ProtocolMajor);
            Assert.Equal(env.ProtocolMinor, ok.Envelope.ProtocolMinor);
            Assert.Equal(env.StreamId, ok.Envelope.StreamId);
            Assert.Equal(env.SeqNo, ok.Envelope.SeqNo);
            Assert.Equal(env.Payload.FieldTag, ok.Envelope.Payload.FieldTag);

            if (samples[i] is Offer origOffer)
            {
                var decOffer = Assert.IsType<Offer>(ok.Envelope.Payload);
                // Confirm proto3 optional uint64 distinguishes explicit 0 from null.
                Assert.True(decOffer.ResumeLimitBytes.HasValue);
                Assert.Equal(origOffer.ResumeLimitBytes, decOffer.ResumeLimitBytes);
            }
            else if (samples[i] is ControlContinuousInput origInput)
            {
                var decInput = Assert.IsType<ControlContinuousInput>(ok.Envelope.Payload);
                Assert.Equal(origInput.DeltaX, decInput.DeltaX);
                Assert.Equal(origInput.DeltaY, decInput.DeltaY);
            }
        }
    }

    private static void VerifyExpectedEnvelope(string id, Envelope env, JsonElement exp)
    {
        if (exp.TryGetProperty("protocol_major", out var maj)) Assert.Equal(maj.GetUInt32(), env.ProtocolMajor);
        if (exp.TryGetProperty("protocol_minor", out var min)) Assert.Equal(min.GetUInt32(), env.ProtocolMinor);
        if (exp.TryGetProperty("stream_id", out var sid)) Assert.Equal(sid.GetUInt64(), env.StreamId);
        if (exp.TryGetProperty("seq_no", out var seq)) Assert.Equal(seq.GetUInt64(), env.SeqNo);
        if (exp.TryGetProperty("payload_field", out var pf)) Assert.Equal(pf.GetInt32(), env.Payload.FieldTag);

        switch (env.Payload)
        {
            case Ping p when id == "valid_ping":
                Assert.Equal(exp.GetProperty("nonce").GetUInt64(), p.Nonce);
                Assert.Equal(exp.GetProperty("sent_at_utc_ms").GetUInt64(), p.SentAtUtcMs);
                break;
            case Hello h when id == "valid_hello":
                Assert.Equal(exp.GetProperty("max_chunk_bytes").GetUInt32(), h.MaxChunkBytes);
                Assert.Equal(exp.GetProperty("max_window_bytes").GetUInt32(), h.MaxWindowBytes);
                Assert.Equal(exp.GetProperty("capabilities").EnumerateArray().Select(c => (CapabilityFlag)c.GetInt32()).ToArray(), h.Capabilities);
                break;
            case Offer o:
                Assert.Equal(exp.GetProperty("transfer_id").GetString(), o.TransferId);
                Assert.Equal(exp.GetProperty("total_bytes").GetUInt64(), o.TotalBytes);
                Assert.Equal(exp.GetProperty("chunk_bytes").GetUInt32(), o.ChunkBytes);
                Assert.Equal(exp.GetProperty("total_chunks").GetUInt64(), o.TotalChunks);
                Assert.Equal(exp.GetProperty("manifest_sha256").GetString(), Convert.ToHexString(o.ManifestSha256).ToLowerInvariant());
                if (exp.TryGetProperty("expected_file_sha256", out var expHash))
                {
                    Assert.Equal(expHash.GetString(), Convert.ToHexString(o.ExpectedFileSha256).ToLowerInvariant());
                }
                break;
            case Finish f:
                Assert.Equal(exp.GetProperty("transfer_id").GetString(), f.TransferId);
                Assert.Equal(exp.GetProperty("total_bytes").GetUInt64(), f.TotalBytes);
                Assert.Equal(exp.GetProperty("total_chunks").GetUInt64(), f.TotalChunks);
                Assert.Equal(exp.GetProperty("final_file_sha256").GetString(), Convert.ToHexString(f.FinalFileSha256).ToLowerInvariant());
                break;
        }
    }

    private static Hello ReadHello(JsonElement el) => new(
        el.GetProperty("major").GetUInt32(),
        el.GetProperty("minor").GetUInt32(),
        el.GetProperty("capabilities").EnumerateArray().Select(c => (CapabilityFlag)c.GetInt32()).ToArray(),
        el.GetProperty("max_chunk_bytes").GetUInt32(),
        el.GetProperty("max_window_bytes").GetUInt32(),
        []);

    private static FrameErrorCode ParseFrameErrorCode(string s) => s switch
    {
        "INCOMPLETE_HEADER" => FrameErrorCode.IncompleteHeader,
        "INCOMPLETE_PAYLOAD" => FrameErrorCode.IncompletePayload,
        "INVALID_FRAME_TYPE" => FrameErrorCode.InvalidFrameType,
        "EMPTY_PAYLOAD" => FrameErrorCode.EmptyPayload,
        "OVERSIZED_PAYLOAD" => FrameErrorCode.OversizedPayload,
        "INVALID_PROTOBUF" => FrameErrorCode.InvalidProtobuf,
        _ => throw new ArgumentOutOfRangeException(nameof(s), s),
    };

    private static IncompatibleReason ParseIncompatibleReason(string s) => s switch
    {
        "INCOMPATIBLE_MAJOR_MISMATCH" => IncompatibleReason.IncompatibleMajorMismatch,
        "INCOMPATIBLE_MISSING_REQUIRED_CAPABILITY" => IncompatibleReason.IncompatibleMissingRequiredCapability,
        "INCOMPATIBLE_INVALID_LIMITS" => IncompatibleReason.IncompatibleInvalidLimits,
        _ => throw new ArgumentOutOfRangeException(nameof(s), s),
    };

    private static ErrorCode ParseErrorCode(string s) => s switch
    {
        "ERROR_INVALID_OFFSET" => ErrorCode.ErrorInvalidOffset,
        "ERROR_SIZE_CONFLICT" => ErrorCode.ErrorSizeConflict,
        "ERROR_DIGEST_MISMATCH" => ErrorCode.ErrorDigestMismatch,
        _ => throw new ArgumentOutOfRangeException(nameof(s), s),
    };
}
