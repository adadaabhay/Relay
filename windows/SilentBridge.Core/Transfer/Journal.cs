using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Transfer;

/// <summary>
/// Canonical SQLite WAL schema (PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL)
/// for plugging in <c>Microsoft.Data.Sqlite</c> or Win32 <c>winsqlite3</c>.
/// </summary>
public static class JournalSchema
{
    public const int CurrentVersion = 1;

    public const string PragmaSql = """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        """;

    public const string CreateTablesSql = """
        CREATE TABLE IF NOT EXISTS schema_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            schema_version INTEGER NOT NULL,
            updated_at_utc_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS outbound_transfers (
            peer_id TEXT NOT NULL,
            transfer_id TEXT NOT NULL,
            manifest_sha256_hex TEXT NOT NULL,
            total_bytes INTEGER NOT NULL,
            source_ref TEXT NOT NULL,
            state INTEGER NOT NULL,
            created_at_utc_ms INTEGER NOT NULL,
            PRIMARY KEY (peer_id, transfer_id)
        );

        CREATE TABLE IF NOT EXISTS inbound_transfers (
            peer_id TEXT NOT NULL,
            transfer_id TEXT NOT NULL,
            manifest_sha256_hex TEXT NOT NULL,
            expected_file_sha256_hex TEXT NOT NULL,
            display_name TEXT NOT NULL,
            total_bytes INTEGER NOT NULL,
            chunk_bytes INTEGER NOT NULL,
            total_chunks INTEGER NOT NULL,
            durable_offset INTEGER NOT NULL,
            state INTEGER NOT NULL,
            review_reason INTEGER NOT NULL,
            review_detail TEXT NOT NULL,
            staging_path TEXT NOT NULL,
            final_path TEXT NOT NULL,
            staging_volume_serial INTEGER NOT NULL,
            staging_file_index_high INTEGER NOT NULL,
            staging_file_index_low INTEGER NOT NULL,
            prefix_digests_hex TEXT NOT NULL,
            committed_seq INTEGER NOT NULL,
            PRIMARY KEY (peer_id, transfer_id)
        );

        CREATE TABLE IF NOT EXISTS receipts (
            peer_id TEXT NOT NULL,
            transfer_id TEXT NOT NULL,
            committed_seq INTEGER NOT NULL,
            final_file_sha256_hex TEXT NOT NULL,
            total_bytes INTEGER NOT NULL,
            committed_at_utc_ms INTEGER NOT NULL,
            PRIMARY KEY (peer_id, transfer_id)
        );

        CREATE TABLE IF NOT EXISTS evicted_receipts (
            peer_id TEXT NOT NULL,
            transfer_id TEXT NOT NULL,
            evicted_at_utc_ms INTEGER NOT NULL,
            PRIMARY KEY (peer_id, transfer_id)
        );
        """;

    /// <summary>
    /// Refuses downgrading across an incompatible journal schema (HANDOFF.md rollback rule).
    /// </summary>
    public static bool CanOpenOrMigrate(int existingVersion, int targetVersion = CurrentVersion) =>
        existingVersion <= targetVersion && existingVersion >= 1;
}

public sealed record OutboundTransferRecord(
    [property: JsonPropertyName("peer_id")] string PeerId,
    [property: JsonPropertyName("transfer_id")] string TransferId,
    [property: JsonPropertyName("manifest_sha256_hex")] string ManifestSha256Hex,
    [property: JsonPropertyName("total_bytes")] ulong TotalBytes,
    [property: JsonPropertyName("source_ref")] string SourceRef,
    [property: JsonPropertyName("state")] TransferState State,
    [property: JsonPropertyName("created_at_utc_ms")] long CreatedAtUtcMs
);

public sealed record InboundTransferRecord(
    [property: JsonPropertyName("peer_id")] string PeerId,
    [property: JsonPropertyName("transfer_id")] string TransferId,
    [property: JsonPropertyName("manifest_sha256_hex")] string ManifestSha256Hex,
    [property: JsonPropertyName("expected_file_sha256_hex")] string ExpectedFileSha256Hex,
    [property: JsonPropertyName("display_name")] string DisplayName,
    [property: JsonPropertyName("total_bytes")] ulong TotalBytes,
    [property: JsonPropertyName("chunk_bytes")] uint ChunkBytes,
    [property: JsonPropertyName("total_chunks")] ulong TotalChunks,
    [property: JsonPropertyName("durable_offset")] ulong DurableOffset,
    [property: JsonPropertyName("state")] TransferState State,
    [property: JsonPropertyName("review_reason")] ReviewReason ReviewReason,
    [property: JsonPropertyName("review_detail")] string ReviewDetail,
    [property: JsonPropertyName("staging_path")] string StagingPath,
    [property: JsonPropertyName("final_path")] string FinalPath,
    [property: JsonPropertyName("staging_identity")] FileObjectIdentity StagingIdentity,
    [property: JsonPropertyName("prefix_digests_hex")] string PrefixDigestsHex = "",
    [property: JsonPropertyName("committed_seq")] long CommittedSeq = 0
);

public sealed record StoredReceiptRecord(
    [property: JsonPropertyName("peer_id")] string PeerId,
    [property: JsonPropertyName("transfer_id")] string TransferId,
    [property: JsonPropertyName("committed_seq")] long CommittedSeq,
    [property: JsonPropertyName("final_file_sha256_hex")] string FinalFileSha256Hex,
    [property: JsonPropertyName("total_bytes")] ulong TotalBytes,
    [property: JsonPropertyName("committed_at_utc_ms")] ulong CommittedAtUtcMs
);

public sealed record JournalSnapshot(
    [property: JsonPropertyName("schema_version")] int SchemaVersion,
    [property: JsonPropertyName("next_committed_seq")] long NextCommittedSeq,
    [property: JsonPropertyName("outbound")] List<OutboundTransferRecord> Outbound,
    [property: JsonPropertyName("inbound")] List<InboundTransferRecord> Inbound,
    [property: JsonPropertyName("receipts")] List<StoredReceiptRecord> Receipts,
    [property: JsonPropertyName("evicted_keys")] List<string> EvictedKeys
);

public interface IJournalDatabase
{
    JournalSnapshot ReadSnapshot();
    void WriteSnapshot(JournalSnapshot snapshot);
}

/// <summary>
/// Deterministic in-memory journal backing for unit tests and crash-point simulations.
/// </summary>
public sealed class InMemoryJournalDatabase : IJournalDatabase
{
    private readonly object _gate = new();
    private JournalSnapshot _snapshot = new(JournalSchema.CurrentVersion, 1, [], [], [], []);

    public JournalSnapshot ReadSnapshot()
    {
        lock (_gate)
        {
            return new JournalSnapshot(
                _snapshot.SchemaVersion,
                _snapshot.NextCommittedSeq,
                _snapshot.Outbound.ToList(),
                _snapshot.Inbound.ToList(),
                _snapshot.Receipts.ToList(),
                _snapshot.EvictedKeys.ToList());
        }
    }

    public void WriteSnapshot(JournalSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_gate)
        {
            _snapshot = new JournalSnapshot(
                snapshot.SchemaVersion,
                snapshot.NextCommittedSeq,
                snapshot.Outbound.ToList(),
                snapshot.Inbound.ToList(),
                snapshot.Receipts.ToList(),
                snapshot.EvictedKeys.ToList());
        }
    }
}

/// <summary>
/// Crash-safe zero-NuGet atomic JSON journal store (flush-to-disk + same-directory atomic replace).
/// Honors the identical commit ordering and schema version checks as <see cref="JournalSchema"/>.
/// </summary>
public sealed class AtomicFileJournalDatabase : IJournalDatabase
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly string _filePath;
    private readonly object _gate = new();

    public string FilePath => _filePath;

    public AtomicFileJournalDatabase(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("Journal path cannot be empty.", nameof(filePath));
        }
        _filePath = Path.GetFullPath(filePath);
    }

    public JournalSnapshot ReadSnapshot()
    {
        lock (_gate)
        {
            if (!File.Exists(_filePath))
            {
                return new JournalSnapshot(JournalSchema.CurrentVersion, 1, [], [], [], []);
            }

            string json = File.ReadAllText(_filePath);
            var snap = JsonSerializer.Deserialize<JournalSnapshot>(json, JsonOptions)
                ?? throw new InvalidDataException($"Journal file '{_filePath}' could not be deserialized.");

            if (!JournalSchema.CanOpenOrMigrate(snap.SchemaVersion))
            {
                throw new InvalidDataException(
                    $"Incompatible journal schema version {snap.SchemaVersion} (current {JournalSchema.CurrentVersion}). Downgrade refused.");
            }
            return snap;
        }
    }

    public void WriteSnapshot(JournalSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_gate)
        {
            string? dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
            string tmpPath = $"{_filePath}.{Guid.NewGuid():N}.tmp";
            try
            {
                using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(utf8);
                    fs.Flush(flushToDisk: true);
                }
                File.Move(tmpPath, _filePath, overwrite: true);
            }
            catch
            {
                TryDeleteQuietly(tmpPath);
                throw;
            }
        }
    }

    private static void TryDeleteQuietly(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Ignore cleanup failure on abandoned temp file.
        }
    }
}

public abstract record RecoveryResult
{
    public sealed record Resume(ulong DurableOffsetBytes) : RecoveryResult;
    public sealed record FinishPublication(Receipt Receipt) : RecoveryResult;
    public sealed record Committed(Receipt Receipt) : RecoveryResult;
    public sealed record CompleteCancel : RecoveryResult;
    public sealed record Canceled : RecoveryResult;
    public sealed record Review(ReviewReason Reason, string Detail) : RecoveryResult;
}

public sealed record CancelRequestResult(
    CancelOutcome Outcome,
    Receipt? Receipt = null,
    ReviewReason ReviewReason = ReviewReason.ReviewReasonUnspecified,
    string StatusDisplay = ""
);

/// <summary>
/// Transactional transfer journal enforcing exact commit ordering, idempotent crash recovery,
/// cancel races before/after <c>PREPARED</c>, 500-receipt retention (501-eviction -> Review),
/// and foreign/conflicting transfer-ID rejection.
/// Authority: plan.md §4.2–§4.4, HANDOFF.md G2 2.4–2.5, research/constraint-review.md F11–F13.
/// </summary>
public sealed class Journal
{
    private readonly IJournalDatabase _db;
    private readonly int _receiptRetentionCount;
    private readonly TimeProvider _time;

    public Journal(
        IJournalDatabase database,
        int receiptRetentionCount = BridgeConstants.ReceiptRetentionCount,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(database);
        if (receiptRetentionCount <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(receiptRetentionCount));
        }
        _db = database;
        _receiptRetentionCount = receiptRetentionCount;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Commit order step 1: persist outbound transfer_id BEFORE first Offer.</summary>
    public void RecordOutboundBeforeOffer(
        string peerId,
        string transferId,
        byte[] manifestSha256,
        ulong totalBytes,
        string sourceRef)
    {
        var snap = _db.ReadSnapshot();
        string hex = ToLowerHex(manifestSha256);

        int existingIdx = snap.Outbound.FindIndex(r => r.PeerId == peerId && r.TransferId == transferId);
        var record = new OutboundTransferRecord(
            peerId, transferId, hex, totalBytes, sourceRef, TransferState.TransferOffered,
            _time.GetUtcNow().ToUnixTimeMilliseconds());

        if (existingIdx >= 0) snap.Outbound[existingIdx] = record;
        else snap.Outbound.Add(record);

        _db.WriteSnapshot(snap);
    }

    public OutboundTransferRecord? GetOutbound(string peerId, string transferId) =>
        _db.ReadSnapshot().Outbound.FirstOrDefault(r => r.PeerId == peerId && r.TransferId == transferId);

    /// <summary>Commit order step 3: persist STAGING row before writing payload bytes.</summary>
    public void RecordStaging(
        string peerId,
        Offer offer,
        StagingHandle staging)
    {
        var snap = _db.ReadSnapshot();

        // Reject reuse of a transfer_id across different peers or conflicting metadata.
        var anySameId = snap.Inbound.FirstOrDefault(r => r.TransferId == offer.TransferId);
        if (anySameId is not null && (anySameId.PeerId != peerId || !string.Equals(anySameId.ManifestSha256Hex, ToLowerHex(offer.ManifestSha256), StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("Transfer ID conflict across peer or manifest metadata.");
        }

        var rec = new InboundTransferRecord(
            PeerId: peerId,
            TransferId: offer.TransferId,
            ManifestSha256Hex: ToLowerHex(offer.ManifestSha256),
            ExpectedFileSha256Hex: offer.ExpectedFileSha256.Length == 0 ? string.Empty : ToLowerHex(offer.ExpectedFileSha256),
            DisplayName: offer.DisplayName,
            TotalBytes: offer.TotalBytes,
            ChunkBytes: offer.ChunkBytes,
            TotalChunks: offer.TotalChunks,
            DurableOffset: 0,
            State: TransferState.TransferStaging,
            ReviewReason: ReviewReason.ReviewReasonUnspecified,
            ReviewDetail: string.Empty,
            StagingPath: staging.StagingPath,
            FinalPath: staging.FinalPath,
            StagingIdentity: staging.StagingIdentity);

        int idx = snap.Inbound.FindIndex(r => r.PeerId == peerId && r.TransferId == offer.TransferId);
        if (idx >= 0) snap.Inbound[idx] = rec;
        else snap.Inbound.Add(rec);

        _db.WriteSnapshot(snap);
    }

    /// <summary>Commit order step 4: call ONLY AFTER FileStream.Flush(flushToDisk: true).</summary>
    public void AdvanceDurableOffset(string peerId, string transferId, ulong newDurableOffset, string prefixDigestsHex = "")
    {
        var snap = _db.ReadSnapshot();
        int idx = snap.Inbound.FindIndex(r => r.PeerId == peerId && r.TransferId == transferId);
        if (idx < 0)
        {
            throw new KeyNotFoundException($"No inbound transfer '{transferId}' for peer '{peerId}'.");
        }
        var current = snap.Inbound[idx];
        if (newDurableOffset < current.DurableOffset)
        {
            throw new InvalidOperationException("Durable offset cannot regress.");
        }
        snap.Inbound[idx] = current with
        {
            DurableOffset = newDurableOffset,
            PrefixDigestsHex = string.IsNullOrEmpty(prefixDigestsHex) ? current.PrefixDigestsHex : prefixDigestsHex,
        };
        _db.WriteSnapshot(snap);
    }

    /// <summary>Commit order step 6: persist PREPARED barrier BEFORE atomic rename/publish.</summary>
    public void RecordPrepared(string peerId, string transferId, byte[] expectedFinalSha256)
    {
        var snap = _db.ReadSnapshot();
        int idx = snap.Inbound.FindIndex(r => r.PeerId == peerId && r.TransferId == transferId);
        if (idx < 0)
        {
            throw new KeyNotFoundException($"No inbound transfer '{transferId}' for peer '{peerId}'.");
        }
        var current = snap.Inbound[idx];
        snap.Inbound[idx] = current with
        {
            ExpectedFileSha256Hex = ToLowerHex(expectedFinalSha256),
            DurableOffset = current.TotalBytes,
            State = TransferState.TransferPrepared,
        };
        _db.WriteSnapshot(snap);
    }

    /// <summary>Commit order step 8: commit COMMITTED row + receipt and enforce 500-receipt retention.</summary>
    public Receipt RecordCommitted(string peerId, string transferId, byte[] finalFileSha256, ulong totalBytes, ulong? committedAtUtcMs = null)
    {
        var snap = _db.ReadSnapshot();
        ulong ts = committedAtUtcMs ?? (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        string shaHex = ToLowerHex(finalFileSha256);

        var existingReceipt = snap.Receipts.FirstOrDefault(r => r.PeerId == peerId && r.TransferId == transferId);
        if (existingReceipt is not null)
        {
            return new Receipt(transferId, Convert.FromHexString(existingReceipt.FinalFileSha256Hex), existingReceipt.TotalBytes, existingReceipt.CommittedAtUtcMs, AlreadyCommitted: true);
        }

        long seq = snap.NextCommittedSeq;
        snap = snap with { NextCommittedSeq = seq + 1 };

        int idx = snap.Inbound.FindIndex(r => r.PeerId == peerId && r.TransferId == transferId);
        if (idx >= 0)
        {
            snap.Inbound[idx] = snap.Inbound[idx] with
            {
                State = TransferState.TransferCommitted,
                ExpectedFileSha256Hex = shaHex,
                DurableOffset = totalBytes,
                CommittedSeq = seq,
            };
        }

        snap.Receipts.Add(new StoredReceiptRecord(peerId, transferId, seq, shaHex, totalBytes, ts));
        EnforceReceiptRetention(snap, peerId);
        _db.WriteSnapshot(snap);

        return new Receipt(transferId, (byte[])finalFileSha256.Clone(), totalBytes, ts, AlreadyCommitted: false);
    }

    /// <summary>
    /// Idempotent crash recovery implementing every row in <c>plan.md#commit-and-recovery</c> §4.3.
    /// Safe to execute repeatedly (run twice per crash point).
    /// </summary>
    public RecoveryResult Recover(
        string peerId,
        string transferId,
        bool consentStillValid = true,
        byte[]? expectedManifestSha256 = null,
        Func<string, FileObjectIdentity?>? identityReader = null)
    {
        var getIdentity = identityReader ?? Inbox.GetFileObjectIdentity;
        var snap = _db.ReadSnapshot();
        string evictionKey = MakeKey(peerId, transferId);

        // 1. Check foreign-peer reuse / metadata conflict first (F13).
        var anyById = snap.Inbound.FirstOrDefault(r => r.TransferId == transferId);
        if (anyById is not null && !string.Equals(anyById.PeerId, peerId, StringComparison.Ordinal))
        {
            return new RecoveryResult.Review(ReviewReason.ReviewMetadataConflict, "Transfer ID belongs to a different peer.");
        }

        // 2. Check evicted receipt history (501-eviction test, F13).
        if (snap.EvictedKeys.Contains(evictionKey))
        {
            return new RecoveryResult.Review(ReviewReason.ReviewReceiptEvicted, "Receipt was evicted beyond retention limit.");
        }

        // 3. Check retained receipt for already-committed transfer.
        var storedReceipt = snap.Receipts.FirstOrDefault(r => r.PeerId == peerId && r.TransferId == transferId);
        if (storedReceipt is not null)
        {
            if (anyById is not null && expectedManifestSha256 is not null &&
                !string.Equals(anyById.ManifestSha256Hex, ToLowerHex(expectedManifestSha256), StringComparison.Ordinal))
            {
                return new RecoveryResult.Review(ReviewReason.ReviewMetadataConflict, "Manifest digest conflicts with committed transfer.");
            }

            return new RecoveryResult.Committed(new Receipt(
                storedReceipt.TransferId,
                Convert.FromHexString(storedReceipt.FinalFileSha256Hex),
                storedReceipt.TotalBytes,
                storedReceipt.CommittedAtUtcMs,
                AlreadyCommitted: true));
        }

        if (anyById is null)
        {
            return new RecoveryResult.Review(ReviewReason.ReviewMissingObject, "No journal record found for transfer ID.");
        }

        var rec = anyById;
        if (expectedManifestSha256 is not null &&
            !string.Equals(rec.ManifestSha256Hex, ToLowerHex(expectedManifestSha256), StringComparison.Ordinal))
        {
            return new RecoveryResult.Review(ReviewReason.ReviewMetadataConflict, "Manifest digest conflicts with recorded transfer.");
        }

        return rec.State switch
        {
            TransferState.TransferReview => new RecoveryResult.Review(rec.ReviewReason, rec.ReviewDetail),

            TransferState.TransferCanceled => new RecoveryResult.Canceled(),

            TransferState.TransferCanceling => CompleteCancelCleanup(snap, rec),

            TransferState.TransferCommitted =>
                new RecoveryResult.Review(ReviewReason.ReviewReceiptEvicted, "Committed row present without retained receipt."),

            TransferState.TransferPrepared => ReconcilePrepared(snap, rec, consentStillValid, getIdentity),

            TransferState.TransferStaging or TransferState.TransferOffered => ReconcileStaging(snap, rec),

            _ => new RecoveryResult.Review(ReviewReason.ReviewMissingObject, $"Unrecognized transfer state: {rec.State}."),
        };
    }

    /// <summary>
    /// Handles cancellation races before and after <c>PREPARED</c> (plan.md §4.4, F13).
    /// Offline cancel reports "Checking status" without mutating remote state.
    /// </summary>
    public CancelRequestResult RequestCancel(
        string peerId,
        string transferId,
        bool isOnline = true,
        bool consentStillValid = true,
        Func<string, FileObjectIdentity?>? identityReader = null)
    {
        if (!isOnline)
        {
            return new CancelRequestResult(
                CancelOutcome.CancelOutcomeUnspecified,
                StatusDisplay: "Checking status");
        }

        var snap = _db.ReadSnapshot();
        var rec = snap.Inbound.FirstOrDefault(r => r.PeerId == peerId && r.TransferId == transferId);
        if (rec is null)
        {
            var receipt = snap.Receipts.FirstOrDefault(r => r.PeerId == peerId && r.TransferId == transferId);
            if (receipt is not null)
            {
                return new CancelRequestResult(
                    CancelOutcome.CancelAlreadyCommitted,
                    new Receipt(receipt.TransferId, Convert.FromHexString(receipt.FinalFileSha256Hex), receipt.TotalBytes, receipt.CommittedAtUtcMs, true));
            }
            return new CancelRequestResult(CancelOutcome.CancelAlreadyCanceled);
        }

        // Before PREPARED: mark CANCELING, delete staging, mark CANCELED (no resurrection).
        if (rec.State is TransferState.TransferOffered or TransferState.TransferStaging or TransferState.TransferCanceling)
        {
            int idx = snap.Inbound.FindIndex(r => r.PeerId == peerId && r.TransferId == transferId);
            snap.Inbound[idx] = rec with { State = TransferState.TransferCanceling };
            _db.WriteSnapshot(snap);

            var outcome = CompleteCancelCleanup(_db.ReadSnapshot(), snap.Inbound[idx]);
            return outcome is RecoveryResult.Canceled
                ? new CancelRequestResult(CancelOutcome.CancelAlreadyCanceled)
                : new CancelRequestResult(CancelOutcome.CancelComplete);
        }

        if (rec.State == TransferState.TransferCanceled)
        {
            return new CancelRequestResult(CancelOutcome.CancelAlreadyCanceled);
        }

        // At or after PREPARED: reconcile filesystem + DB and report real outcome (NEVER blindly delete).
        var reconciled = Recover(peerId, transferId, consentStillValid, identityReader: identityReader);
        return reconciled switch
        {
            RecoveryResult.Committed c => new CancelRequestResult(CancelOutcome.CancelAlreadyCommitted, c.Receipt),
            RecoveryResult.FinishPublication fp => new CancelRequestResult(CancelOutcome.CancelAlreadyCommitted, fp.Receipt),
            RecoveryResult.Canceled or RecoveryResult.CompleteCancel => new CancelRequestResult(CancelOutcome.CancelAlreadyCanceled),
            RecoveryResult.Review rv => new CancelRequestResult(CancelOutcome.CancelReview, ReviewReason: rv.Reason, StatusDisplay: rv.Detail),
            _ => new CancelRequestResult(CancelOutcome.CancelReview, ReviewReason: ReviewReason.ReviewMissingObject),
        };
    }

    private RecoveryResult CompleteCancelCleanup(JournalSnapshot snap, InboundTransferRecord rec)
    {
        TryDeleteFileQuietly(rec.StagingPath);
        int idx = snap.Inbound.FindIndex(r => r.PeerId == rec.PeerId && r.TransferId == rec.TransferId);
        if (idx >= 0)
        {
            snap.Inbound[idx] = rec with { State = TransferState.TransferCanceled };
            _db.WriteSnapshot(snap);
        }
        return new RecoveryResult.CompleteCancel();
    }

    private RecoveryResult ReconcileStaging(JournalSnapshot snap, InboundTransferRecord rec)
    {
        if (!File.Exists(rec.StagingPath))
        {
            return MarkReview(snap, rec, ReviewReason.ReviewMissingObject, "Staging file is missing.");
        }

        if (rec.DurableOffset > 0 && !string.IsNullOrEmpty(rec.PrefixDigestsHex))
        {
            byte[] digests = Convert.FromHexString(rec.PrefixDigestsHex);
            if (!Receiver.VerifyPrefixIntegrity(rec.StagingPath, rec.DurableOffset, rec.ChunkBytes, digests))
            {
                return MarkReview(snap, rec, ReviewReason.ReviewCorruptPrefix, "Previously verified prefix is corrupted or truncated.");
            }
        }
        else if (rec.DurableOffset > 0)
        {
            var len = (ulong)new FileInfo(rec.StagingPath).Length;
            if (len < rec.DurableOffset)
            {
                return MarkReview(snap, rec, ReviewReason.ReviewCorruptPrefix, "Staging file shorter than durable offset.");
            }
        }

        return new RecoveryResult.Resume(rec.DurableOffset);
    }

    private RecoveryResult ReconcilePrepared(
        JournalSnapshot snap,
        InboundTransferRecord rec,
        bool consentStillValid,
        Func<string, FileObjectIdentity?> getIdentity)
    {
        // Consent revoked while PREPARED blocks publication unconditionally (F12).
        if (!consentStillValid)
        {
            return MarkReview(snap, rec, ReviewReason.ReviewConsentRevoked, "Consent revoked while PREPARED; publication blocked.");
        }

        bool finalExists = File.Exists(rec.FinalPath);
        bool stagingExists = File.Exists(rec.StagingPath);

        // Case A: Already renamed/published before COMMITTED DB row.
        if (finalExists && !stagingExists)
        {
            var finalId = getIdentity(rec.FinalPath);
            if (finalId is null)
            {
                return MarkReview(snap, rec, ReviewReason.ReviewMissingObject, "Could not inspect published object identity.");
            }
            if (!Inbox.SameObjectIdentity(rec.StagingIdentity, finalId))
            {
                return MarkReview(snap, rec, ReviewReason.ReviewIdentityMismatch, "Published object has a different file identity (even if bytes match).");
            }
            if (finalId.SizeBytes != rec.TotalBytes)
            {
                return MarkReview(snap, rec, ReviewReason.ReviewContentMismatch, "Published object size does not match prepared transfer.");
            }
            byte[] actualSha = Inbox.ComputeIndependentSha256(rec.FinalPath);
            if (!CryptographicOperations.FixedTimeEquals(actualSha, Convert.FromHexString(rec.ExpectedFileSha256Hex)))
            {
                return MarkReview(snap, rec, ReviewReason.ReviewContentMismatch, "Published object SHA-256 does not match prepared transfer.");
            }

            var receipt = RecordCommitted(rec.PeerId, rec.TransferId, actualSha, rec.TotalBytes);
            return new RecoveryResult.FinishPublication(receipt);
        }

        // Case B: Another file already occupies destination while staging remains.
        if (finalExists && stagingExists)
        {
            return MarkReview(snap, rec, ReviewReason.ReviewDestinationConflict, "Another file already exists at destination.");
        }

        // Case C: Prepared before rename/publish; verify staging and finish atomic publication.
        if (!finalExists && stagingExists)
        {
            var stagingId = getIdentity(rec.StagingPath);
            if (stagingId is null || !Inbox.SameObjectIdentity(rec.StagingIdentity, stagingId))
            {
                return MarkReview(snap, rec, ReviewReason.ReviewIdentityMismatch, "Staging file identity changed while PREPARED.");
            }
            if (stagingId.SizeBytes != rec.TotalBytes)
            {
                return MarkReview(snap, rec, ReviewReason.ReviewContentMismatch, "Staging file size mismatch while PREPARED.");
            }
            byte[] actualSha = Inbox.ComputeIndependentSha256(rec.StagingPath);
            if (!CryptographicOperations.FixedTimeEquals(actualSha, Convert.FromHexString(rec.ExpectedFileSha256Hex)))
            {
                return MarkReview(snap, rec, ReviewReason.ReviewContentMismatch, "Staging file SHA-256 mismatch while PREPARED.");
            }

            var handle = new StagingHandle(rec.TransferId, rec.StagingPath, rec.FinalPath, rec.DisplayName, rec.TotalBytes, rec.StagingIdentity);
            var pub = Inbox.PublishAtomically(handle, consentStillValid: true);
            return pub switch
            {
                PublishResult.Published => new RecoveryResult.FinishPublication(
                    RecordCommitted(rec.PeerId, rec.TransferId, actualSha, rec.TotalBytes)),
                PublishResult.ConsentRevoked cr => MarkReview(snap, rec, ReviewReason.ReviewConsentRevoked, cr.Reason),
                PublishResult.DestinationConflict dc => MarkReview(snap, rec, ReviewReason.ReviewDestinationConflict, dc.Reason),
                PublishResult.LockedOrBlocked lb => MarkReview(snap, rec, ReviewReason.ReviewLockedDestination, lb.Reason),
                _ => MarkReview(snap, rec, ReviewReason.ReviewLockedDestination, "Unknown publication error."),
            };
        }

        // Case D: Both missing (user moved file away / expired pending item).
        return MarkReview(snap, rec, ReviewReason.ReviewMissingObject, "Both staging and destination objects are missing.");
    }

    private RecoveryResult.Review MarkReview(JournalSnapshot snap, InboundTransferRecord rec, ReviewReason reason, string detail)
    {
        int idx = snap.Inbound.FindIndex(r => r.PeerId == rec.PeerId && r.TransferId == rec.TransferId);
        if (idx >= 0)
        {
            snap.Inbound[idx] = rec with
            {
                State = TransferState.TransferReview,
                ReviewReason = reason,
                ReviewDetail = detail,
            };
            _db.WriteSnapshot(snap);
        }
        return new RecoveryResult.Review(reason, detail);
    }

    private void EnforceReceiptRetention(JournalSnapshot snap, string peerId)
    {
        var peerReceipts = snap.Receipts
            .Where(r => r.PeerId == peerId)
            .OrderBy(r => r.CommittedSeq)
            .ToList();

        while (peerReceipts.Count > _receiptRetentionCount)
        {
            var oldest = peerReceipts[0];
            peerReceipts.RemoveAt(0);
            snap.Receipts.RemoveAll(r => r.PeerId == oldest.PeerId && r.TransferId == oldest.TransferId);
            string key = MakeKey(oldest.PeerId, oldest.TransferId);
            if (!snap.EvictedKeys.Contains(key))
            {
                snap.EvictedKeys.Add(key);
            }
        }
    }

    private static string MakeKey(string peerId, string transferId) => $"{peerId}\0{transferId}";

    private static string ToLowerHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static void TryDeleteFileQuietly(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Keep cleanup idempotent if file is already gone.
        }
    }
}
