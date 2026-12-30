using System.Security.Cryptography;
using System.Text.Json;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Transfer;
using Xunit;

namespace SilentBridge.Tests;

/// <summary>
/// Gate G2 transfer & recovery tests using real disposable temp directories outside the repo
/// and consuming <c>spec/vectors/recovery_vectors.json</c> verbatim.
/// Covers F08–F13 (changed sources, destination confinement/limits, window/durable-offset,
/// crash recovery double-runs, cancel races, 501-eviction, and 7 GB 10%/50%/90% resume math).
/// </summary>
public sealed class TransferTests : IDisposable
{
    private static readonly string VectorsDir = LocateVectorsDirectory();
    private static readonly JsonDocument RecoveryDoc =
        JsonDocument.Parse(File.ReadAllText(Path.Combine(VectorsDir, "recovery_vectors.json")));

    private readonly string _tempRoot;
    private readonly string _inboxDir;
    private readonly string _stagingDir;
    private readonly string _srcDir;

    public TransferTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"sb-g2-{Guid.NewGuid():N}");
        _inboxDir = Path.Combine(_tempRoot, "inbox");
        _stagingDir = Path.Combine(_tempRoot, "staging");
        _srcDir = Path.Combine(_tempRoot, "src");
        Directory.CreateDirectory(_inboxDir);
        Directory.CreateDirectory(_stagingDir);
        Directory.CreateDirectory(_srcDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup of disposable temp dir.
        }
    }

    private static string LocateVectorsDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string probe = Path.Combine(dir.FullName, "spec", "vectors");
            if (File.Exists(Path.Combine(probe, "recovery_vectors.json")))
            {
                return probe;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate spec/vectors/recovery_vectors.json.");
    }

    private static byte[] GenerateDeterministicBytes(int length, byte seed = 0x5A)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = unchecked((byte)((i + seed) & 0xFF));
        }
        return data;
    }

    private TargetDirectory MakeTarget(ulong? freeOverride = null, string? fsOverride = null) =>
        new(_inboxDir, _stagingDir, SafetyMarginBytes: 1024, AvailableFreeBytesOverride: freeOverride, FileSystemFormatOverride: fsOverride);

    private static Offer MakeOffer(string txId, string name, SourceManifest manifest) => new(
        TransferId: txId,
        DisplayName: name,
        TotalBytes: manifest.TotalBytes,
        ChunkBytes: manifest.ChunkBytes,
        TotalChunks: manifest.TotalChunks,
        ManifestSha256: manifest.ManifestSha256,
        ExpectedFileSha256: manifest.ExpectedFileSha256,
        SourceMode: manifest.SourceMode,
        CreatedAtUtcMs: manifest.CreatedAtUtcMs,
        ResumeLimitBytes: manifest.ResumeLimitBytes,
        MimeTypeHint: manifest.MimeTypeHint);

    [Fact]
    public void Source_DetectsChangedBytesWithIdenticalNameSizeAndMtime()
    {
        string filePath = Path.Combine(_srcDir, "same.bin");
        byte[] original = GenerateDeterministicBytes(65_536, 1);
        File.WriteAllBytes(filePath, original);
        DateTime fixedMtime = File.GetLastWriteTimeUtc(filePath);

        var src = new FileSourceDescriptor(filePath);
        var prepared = Assert.IsType<SourcePrepareResult.Resumable>(Source.Prepare(src, chunkBytes: 16_384));
        Assert.True(Source.VerifyResumableContentUnchanged(src, prepared.Manifest, durableOffsetBytes: 32_768));

        // Modify a single byte after checkpoint, keeping identical name, size, and mtime (F08).
        byte[] mutated = (byte[])original.Clone();
        mutated[40_000] ^= 0x01;
        File.WriteAllBytes(filePath, mutated);
        File.SetLastWriteTimeUtc(filePath, fixedMtime);

        var srcAfter = new FileSourceDescriptor(filePath);
        Assert.False(Source.VerifyResumableContentUnchanged(srcAfter, prepared.Manifest, durableOffsetBytes: 32_768));
    }

    [Fact]
    public void Source_ChangedSourceVectors_AllMatchExpectedOutcomes()
    {
        foreach (var v in RecoveryDoc.RootElement.GetProperty("changed_source_vectors").EnumerateArray())
        {
            bool seekable = v.GetProperty("seekable").GetBoolean();
            bool grantActive = v.GetProperty("grant_active").GetBoolean();
            bool isCloud = v.GetProperty("is_cloud_placeholder").GetBoolean();
            ulong size = v.GetProperty("size_bytes").GetUInt64();
            ulong? limit = v.TryGetProperty("resume_limit_bytes", out var limEl) ? limEl.GetUInt64() : null;
            string expectedKind = v.GetProperty("expected_prepare_result").GetString()!;

            if (expectedKind == "Blocked" && v.TryGetProperty("content_fingerprint_matches", out var matchEl) && !matchEl.GetBoolean())
            {
                // Covered directly by Source_DetectsChangedBytesWithIdenticalNameSizeAndMtime above.
                continue;
            }

            var fake = new FakeSourceDescriptor("fixture.bin", seekable, grantActive, isCloud, size);
            var res = Source.Prepare(fake, chunkBytes: BridgeConstants.DefaultChunkBytes, restartOnlyLimitBytes: limit);

            switch (expectedKind)
            {
                case "Resumable":
                    var ok = Assert.IsType<SourcePrepareResult.Resumable>(res);
                    Assert.Equal(SourceMode.SourceResumable, ok.Manifest.SourceMode);
                    break;
                case "RestartOnly":
                    Assert.IsType<SourcePrepareResult.RestartOnly>(res);
                    break;
                case "Blocked":
                    var blk = Assert.IsType<SourcePrepareResult.Blocked>(res);
                    var expectedCode = ParseErrorCode(v.GetProperty("expected_error_code").GetString()!);
                    Assert.Equal(expectedCode, blk.ErrorCode);
                    break;
            }
        }
    }

    [Fact]
    public void Inbox_RejectsUnsafeNames_Fat32_LowSpace_AndNeverOverwrites()
    {
        byte[] hash = SHA256.HashData([]);
        Offer BaseOffer(string name, ulong size = 100) =>
            new("tx-box", name, size, BridgeConstants.DefaultChunkBytes, size == 0 ? 0UL : 1UL, hash, hash, SourceMode.SourceResumable, 1);

        string[] unsafeNames =
        [
            "", ".", "..", "../escape.bin", "sub/file.bin", "sub\\file.bin",
            "C:file.bin", "file.txt:ads", "CON", "CON.txt", "nul.tar.gz", "LPT1.log",
            "trailing.", "trailing ", "bidi\u202Etxt.exe", "bad|name.bin",
        ];

        foreach (string bad in unsafeNames)
        {
            Assert.IsType<ReserveResult.Blocked>(Inbox.Reserve(BaseOffer(bad), MakeTarget()));
        }

        // FAT32 rejects >= 4 GiB
        Assert.IsType<ReserveResult.Blocked>(
            Inbox.Reserve(BaseOffer("big.bin", 7_000_000_000UL), MakeTarget(freeOverride: 20_000_000_000UL, fsOverride: "FAT32")));

        // Insufficient space preflight
        var lowSpace = Assert.IsType<ReserveResult.Blocked>(
            Inbox.Reserve(BaseOffer("need.bin", 5_000), MakeTarget(freeOverride: 4_000)));
        Assert.Equal(ErrorCode.ErrorInsufficientSpace, lowSpace.ErrorCode);

        // No-overwrite collision
        string existing = Path.Combine(_inboxDir, "Exists.txt");
        File.WriteAllText(existing, "keep-me");
        Assert.IsType<ReserveResult.Blocked>(Inbox.Reserve(BaseOffer("exists.txt", 10), MakeTarget()));
        Assert.Equal("keep-me", File.ReadAllText(existing));
    }

    [Fact]
    public void ReceiverAndSender_WindowCorruption_DurableOffset_CancelInterleave_AndZeroByte()
    {
        // 1. Valid 0-byte transfer sends zero ChunkData frames and completes cleanly.
        string emptyPath = Path.Combine(_srcDir, "empty.bin");
        File.WriteAllBytes(emptyPath, []);
        var emptySrc = new FileSourceDescriptor(emptyPath);
        var emptyManifest = Assert.IsType<SourcePrepareResult.Resumable>(Source.Prepare(emptySrc)).Manifest;
        var emptyOffer = MakeOffer("tx-zero", "empty.bin", emptyManifest);

        var emptyFrames = new List<Envelope>();
        var sender = new Sender();
        var recordedIds = new List<string>();
        var sendRes = sender.SendFileAsync(
            emptySrc, emptyManifest, "tx-zero", 1, 0,
            BridgeConstants.MaxWindowChunks, BridgeConstants.MaxWindowBytes,
            (env, _) => { emptyFrames.Add(env); return Task.CompletedTask; },
            (id, _) => { recordedIds.Add(id); return Task.CompletedTask; }).GetAwaiter().GetResult();

        Assert.True(sendRes.Completed);
        Assert.Equal(["tx-zero"], recordedIds);
        Assert.DoesNotContain(emptyFrames, f => f.Payload is ChunkData);
        Assert.IsType<Offer>(emptyFrames[0].Payload);
        Assert.IsType<Finish>(emptyFrames[1].Payload);

        // 2. Corrupt chunk triggers RetryFrom durable_offset (never advances past verified bytes).
        string dataPath = Path.Combine(_srcDir, "multi.bin");
        byte[] payload = GenerateDeterministicBytes(32_768, 7);
        File.WriteAllBytes(dataPath, payload);
        var dataSrc = new FileSourceDescriptor(dataPath);
        var manifest = Assert.IsType<SourcePrepareResult.Resumable>(Source.Prepare(dataSrc, chunkBytes: 16_384)).Manifest;
        var offer = MakeOffer("tx-corrupt", "multi.bin", manifest);
        var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;

        using var receiver = new Receiver(offer, staging, maxWindowBytes: 32_768, maxWindowChunks: 8);
        var (c0, h0) = Source.ReadChunk(dataSrc, manifest, 0);
        var r0 = Assert.IsType<AcceptChunkResult.Progress>(receiver.AcceptChunk("tx-corrupt", 0, 0, c0, h0, flushNow: true));
        Assert.Equal(16_384UL, r0.Ack.DurableOffset);

        var (c1, h1) = Source.ReadChunk(dataSrc, manifest, 1);
        byte[] badC1 = (byte[])c1.Clone();
        badC1[0] ^= 0xFF;
        var rBad = Assert.IsType<AcceptChunkResult.RetryFrom>(receiver.AcceptChunk("tx-corrupt", 1, 16_384, badC1, h1));
        Assert.Equal(16_384UL, rBad.Ack.RetryFromOffset);
        Assert.Equal(16_384UL, receiver.DurableOffset);
        Assert.Equal(ErrorCode.ErrorDigestMismatch, rBad.Ack.ErrorCode);

        // Retry with clean chunk succeeds and independent SHA-256 passes.
        Assert.IsType<AcceptChunkResult.Progress>(receiver.AcceptChunk("tx-corrupt", 1, 16_384, c1, h1));
        Assert.Null(receiver.FinalizeAndVerify(new Finish("tx-corrupt", manifest.TotalBytes, manifest.ExpectedFileSha256, manifest.TotalChunks)));

        // 3. Interleaved priority Cancel stops Sender before emitting remaining chunks.
        var cancelFrames = new List<Envelope>();
        sender.EnqueueControlFrame(new Cancel("tx-cancel", "user"), streamId: 2);
        var cancelRes = sender.SendFileAsync(
            dataSrc, manifest, "tx-cancel", 2, 0,
            BridgeConstants.MaxWindowChunks, BridgeConstants.MaxWindowBytes,
            (env, _) => { cancelFrames.Add(env); return Task.CompletedTask; }).GetAwaiter().GetResult();

        Assert.True(cancelRes.Canceled);
        Assert.False(cancelRes.Completed);
        Assert.Contains(cancelFrames, f => f.Payload is Cancel);
        Assert.DoesNotContain(cancelFrames, f => f.Payload is ChunkData);
    }

    [Fact]
    public void Journal_RecoveryMatrixAndDoubleRunIdempotency_MatchRecoveryVectors()
    {
        byte[] data = GenerateDeterministicBytes(8_192, 0x33);
        byte[] dataSha = SHA256.HashData(data);

        // 1. Crash after PREPARED before rename: run 1 -> FinishPublication, run 2 -> Committed
        {
            var db = new AtomicFileJournalDatabase(Path.Combine(_tempRoot, "j1.json"));
            var journal = new Journal(db);
            var offer = new Offer("tx-prep", "prep.bin", (ulong)data.Length, 16_384, 1, dataSha, dataSha, SourceMode.SourceResumable, 1);
            var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;
            File.WriteAllBytes(staging.StagingPath, data);
            journal.RecordStaging("peer-a", offer, staging);
            journal.RecordPrepared("peer-a", "tx-prep", dataSha);

            var run1 = Assert.IsType<RecoveryResult.FinishPublication>(journal.Recover("peer-a", "tx-prep", consentStillValid: true));
            Assert.True(File.Exists(staging.FinalPath));
            Assert.False(File.Exists(staging.StagingPath));
            Assert.Equal(dataSha, run1.Receipt.FinalFileSha256);

            var run2 = Assert.IsType<RecoveryResult.Committed>(journal.Recover("peer-a", "tx-prep", consentStillValid: true));
            Assert.True(run2.Receipt.AlreadyCommitted);
        }

        // 2. Crash after rename before COMMITTED DB row: run 1 -> FinishPublication, run 2 -> Committed
        {
            var db = new AtomicFileJournalDatabase(Path.Combine(_tempRoot, "j2.json"));
            var journal = new Journal(db);
            var offer = new Offer("tx-ren", "ren.bin", (ulong)data.Length, 16_384, 1, dataSha, dataSha, SourceMode.SourceResumable, 1);
            var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;
            File.WriteAllBytes(staging.StagingPath, data);
            journal.RecordStaging("peer-a", offer, staging);
            journal.RecordPrepared("peer-a", "tx-ren", dataSha);
            File.Move(staging.StagingPath, staging.FinalPath, overwrite: false); // crash right here!

            Assert.IsType<RecoveryResult.FinishPublication>(journal.Recover("peer-a", "tx-ren", consentStillValid: true));
            var run2 = Assert.IsType<RecoveryResult.Committed>(journal.Recover("peer-a", "tx-ren", consentStillValid: true));
            Assert.True(run2.Receipt.AlreadyCommitted);
        }

        // 3. Consent revoked while PREPARED -> Review(ReviewConsentRevoked), file NOT published.
        {
            var db = new InMemoryJournalDatabase();
            var journal = new Journal(db);
            var offer = new Offer("tx-rev", "rev.bin", (ulong)data.Length, 16_384, 1, dataSha, dataSha, SourceMode.SourceResumable, 1);
            var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;
            File.WriteAllBytes(staging.StagingPath, data);
            journal.RecordStaging("peer-a", offer, staging);
            journal.RecordPrepared("peer-a", "tx-rev", dataSha);

            var r1 = Assert.IsType<RecoveryResult.Review>(journal.Recover("peer-a", "tx-rev", consentStillValid: false));
            var r2 = Assert.IsType<RecoveryResult.Review>(journal.Recover("peer-a", "tx-rev", consentStillValid: false));
            Assert.Equal(ReviewReason.ReviewConsentRevoked, r1.Reason);
            Assert.Equal(ReviewReason.ReviewConsentRevoked, r2.Reason);
            Assert.False(File.Exists(staging.FinalPath));
        }

        // 4. Identical bytes in a DIFFERENT object -> Review(ReviewIdentityMismatch).
        {
            var db = new InMemoryJournalDatabase();
            var journal = new Journal(db);
            var offer = new Offer("tx-id", "id.bin", (ulong)data.Length, 16_384, 1, dataSha, dataSha, SourceMode.SourceResumable, 1);
            var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;
            File.WriteAllBytes(staging.StagingPath, data);
            journal.RecordStaging("peer-a", offer, staging);
            journal.RecordPrepared("peer-a", "tx-id", dataSha);
            File.Delete(staging.StagingPath);
            File.WriteAllBytes(staging.FinalPath, data);

            var fakeOther = new FileObjectIdentity(999, 888, 777, (ulong)data.Length, IsSynthetic: true);
            var rv = Assert.IsType<RecoveryResult.Review>(journal.Recover("peer-a", "tx-id", consentStillValid: true, identityReader: _ => fakeOther));
            Assert.Equal(ReviewReason.ReviewIdentityMismatch, rv.Reason);
        }

        // 5. Same-length changed contents -> Review(ReviewContentMismatch).
        {
            var db = new InMemoryJournalDatabase();
            var journal = new Journal(db);
            var offer = new Offer("tx-mod", "mod.bin", (ulong)data.Length, 16_384, 1, dataSha, dataSha, SourceMode.SourceResumable, 1);
            var staging = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer, MakeTarget())).Handle;
            byte[] altered = (byte[])data.Clone();
            altered[0] ^= 0xFF;
            File.WriteAllBytes(staging.StagingPath, altered);
            journal.RecordStaging("peer-a", offer, staging);
            journal.RecordPrepared("peer-a", "tx-mod", dataSha);

            var rv = Assert.IsType<RecoveryResult.Review>(journal.Recover("peer-a", "tx-mod", consentStillValid: true));
            Assert.Equal(ReviewReason.ReviewContentMismatch, rv.Reason);
        }
    }

    [Fact]
    public void Journal_CancelRaces_AndOfflineCheckingStatus()
    {
        byte[] data = GenerateDeterministicBytes(1_024, 0x11);
        byte[] sha = SHA256.HashData(data);
        var journal = new Journal(new InMemoryJournalDatabase());

        // Offline cancel displays "Checking status" without mutating state.
        var offline = journal.RequestCancel("peer-a", "tx-any", isOnline: false);
        Assert.Equal("Checking status", offline.StatusDisplay);

        // Cancel before PREPARED deletes staging and never resurrects.
        var offer1 = new Offer("tx-c-pre", "cpre.bin", (ulong)data.Length, 16_384, 1, sha, sha, SourceMode.SourceResumable, 1);
        var stage1 = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer1, MakeTarget())).Handle;
        File.WriteAllBytes(stage1.StagingPath, data);
        journal.RecordStaging("peer-a", offer1, stage1);

        Assert.Equal(CancelOutcome.CancelComplete, journal.RequestCancel("peer-a", "tx-c-pre").Outcome);
        Assert.False(File.Exists(stage1.StagingPath));
        Assert.Equal(CancelOutcome.CancelAlreadyCanceled, journal.RequestCancel("peer-a", "tx-c-pre").Outcome);
        Assert.IsType<RecoveryResult.Canceled>(journal.Recover("peer-a", "tx-c-pre"));

        // Cancel after PREPARED reconciles and does NOT blindly delete.
        var offer2 = new Offer("tx-c-post", "cpost.bin", (ulong)data.Length, 16_384, 1, sha, sha, SourceMode.SourceResumable, 1);
        var stage2 = Assert.IsType<ReserveResult.Reserved>(Inbox.Reserve(offer2, MakeTarget())).Handle;
        File.WriteAllBytes(stage2.StagingPath, data);
        journal.RecordStaging("peer-a", offer2, stage2);
        journal.RecordPrepared("peer-a", "tx-c-post", sha);

        var postCancel = journal.RequestCancel("peer-a", "tx-c-post");
        Assert.Equal(CancelOutcome.CancelAlreadyCommitted, postCancel.Outcome);
        Assert.True(File.Exists(stage2.FinalPath));
        Assert.NotNull(postCancel.Receipt);
    }

    [Fact]
    public void Journal_ReceiptEviction501_AndForeignPeerConflict()
    {
        var ev = RecoveryDoc.RootElement.GetProperty("receipt_eviction_vectors");
        int retention = ev.GetProperty("retention_count").GetInt32();
        int total = ev.GetProperty("commit_total").GetInt32();
        string owner = ev.GetProperty("owner_peer_id").GetString()!;
        string foreign = ev.GetProperty("foreign_peer_id").GetString()!;

        var journal = new Journal(new InMemoryJournalDatabase(), receiptRetentionCount: retention);
        byte[] dummySha = SHA256.HashData([]);
        byte[] otherSha = SHA256.HashData([1]);

        for (int i = 1; i <= total; i++)
        {
            string txId = $"tx-{i:D4}";
            var offer = new Offer(txId, $"{txId}.bin", 0, BridgeConstants.DefaultChunkBytes, 0, dummySha, dummySha, SourceMode.SourceResumable, 1);
            var handle = new StagingHandle(txId, Path.Combine(_stagingDir, txId), Path.Combine(_inboxDir, txId), $"{txId}.bin", 0, new FileObjectIdentity(1, 1, (ulong)i, 0, true));
            journal.RecordStaging(owner, offer, handle);
            journal.RecordCommitted(owner, txId, dummySha, 0);
        }

        // tx-0001 evicted -> Review(ReviewReceiptEvicted)
        var evicted = Assert.IsType<RecoveryResult.Review>(journal.Recover(owner, "tx-0001"));
        Assert.Equal(ReviewReason.ReviewReceiptEvicted, evicted.Reason);

        // tx-0002 & tx-0501 retained -> Committed
        Assert.IsType<RecoveryResult.Committed>(journal.Recover(owner, "tx-0002"));
        Assert.IsType<RecoveryResult.Committed>(journal.Recover(owner, "tx-0501"));

        // Foreign peer refused
        var foreignRv = Assert.IsType<RecoveryResult.Review>(journal.Recover(foreign, "tx-0501"));
        Assert.Equal(ReviewReason.ReviewMetadataConflict, foreignRv.Reason);

        // Conflicting manifest refused
        var conflictRv = Assert.IsType<RecoveryResult.Review>(journal.Recover(owner, "tx-0501", expectedManifestSha256: otherSha));
        Assert.Equal(ReviewReason.ReviewMetadataConflict, conflictRv.Reason);

        // Refuses schema downgrade
        Assert.False(JournalSchema.CanOpenOrMigrate(existingVersion: 2, targetVersion: 1));
    }

    [Fact]
    public void Interrupt7GbVectors_ExactAlignedChunkAndRemainingMath()
    {
        var section = RecoveryDoc.RootElement.GetProperty("interrupt_7gb_vectors");
        ulong totalBytes = section.GetProperty("total_bytes").GetUInt64();
        uint chunkBytes = section.GetProperty("chunk_bytes").GetUInt32();
        var plan = ChunkMath.ComputeChunkPlan(totalBytes, chunkBytes);

        Assert.Equal(section.GetProperty("total_chunks").GetUInt64(), plan.TotalChunks);
        Assert.Equal(section.GetProperty("final_chunk_offset").GetUInt64(), plan.FinalChunkOffset);
        Assert.Equal(section.GetProperty("final_chunk_length").GetUInt32(), plan.FinalChunkLength);
        Assert.Equal(section.GetProperty("digest_index_bytes").GetUInt64(), plan.DigestIndexBytes);

        foreach (var intr in section.GetProperty("interrupts").EnumerateArray())
        {
            ulong targetBytes = intr.GetProperty("target_bytes").GetUInt64();
            ulong durableChunks = targetBytes / chunkBytes;
            ulong durableOffset = durableChunks * chunkBytes;
            ulong remainingBytes = totalBytes - durableOffset;
            ulong remainingChunks = plan.TotalChunks - durableChunks;
            ulong tail = targetBytes - durableOffset;

            Assert.Equal(intr.GetProperty("durable_chunk_count").GetUInt64(), durableChunks);
            Assert.Equal(intr.GetProperty("durable_offset_bytes").GetUInt64(), durableOffset);
            Assert.Equal(intr.GetProperty("next_chunk_index").GetUInt64(), durableChunks);
            Assert.Equal(intr.GetProperty("remaining_bytes").GetUInt64(), remainingBytes);
            Assert.Equal(intr.GetProperty("remaining_chunks").GetUInt64(), remainingChunks);
            Assert.Equal(intr.GetProperty("uncommitted_tail_bytes").GetUInt64(), tail);
        }
    }

    private sealed class FakeSourceDescriptor(
        string name,
        bool seekable,
        bool grantActive,
        bool isCloud,
        ulong size) : ISourceDescriptor
    {
        public string DisplayName => name;
        public string MimeTypeHint => string.Empty;
        public bool IsReadable => grantActive && !isCloud;
        public bool IsSeekable => seekable;
        public bool HasKnownSize => true;
        public bool IsCloudPlaceholder => isCloud;
        public bool IsGrantExpired => !grantActive;
        public ulong? KnownSizeBytes => size;

        public Stream OpenReadStream() => new VirtualConstantStream(checked((long)size));
    }

    private sealed class VirtualConstantStream(long length) : Stream
    {
        private long _pos;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _pos; set => _pos = value; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= length) return 0;
            int take = (int)Math.Min(count, length - _pos);
            Array.Fill(buffer, (byte)0x2A, offset, take);
            _pos += take;
            return take;
        }
        public override long Seek(long offset, SeekOrigin origin)
        {
            _pos = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _pos + offset,
                SeekOrigin.End => length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
            return _pos;
        }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static ErrorCode ParseErrorCode(string s) => s switch
    {
        "ERROR_SOURCE_CHANGED" => ErrorCode.ErrorSourceChanged,
        "ERROR_QUOTA_EXCEEDED" => ErrorCode.ErrorQuotaExceeded,
        "ERROR_GRANT_DENIED" => ErrorCode.ErrorGrantDenied,
        _ => throw new ArgumentOutOfRangeException(nameof(s), s),
    };
}
