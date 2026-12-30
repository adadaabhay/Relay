package dev.silentbridge.transfer

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.CancelOutcome
import dev.silentbridge.protocol.Receipt
import dev.silentbridge.protocol.ReviewReason
import dev.silentbridge.protocol.StatusQuery
import dev.silentbridge.protocol.TransferState
import java.security.MessageDigest

enum class TransferDirection {
    OUTBOUND,
    INBOUND,
}

data class JournalEntry(
    val peerId: String,
    val transferId: String,
    val direction: TransferDirection,
    val manifestSha256Hex: String,
    val sourceRef: String = "",
    val state: TransferState,
    val totalBytes: ULong,
    val durableOffset: ULong = 0uL,
    val stagingIdentity: String = "",
    val finalPath: String = "",
    val expectedFileSha256Hex: String = "",
    val finalObjectIdentity: String = "",
    val committedAtUtcMs: Long? = null,
    val reviewReason: ReviewReason = ReviewReason.REVIEW_REASON_UNSPECIFIED,
    val detail: String = "",
    val receiptEvicted: Boolean = false,
    val updatedAtUtcMs: Long = 0L,
    /** Monotonic commit sequence per peer for exact 500-receipt retention ordering. */
    val commitSeq: Long = 0L,
)

/**
 * Side-effect probe used during recovery to inspect the real filesystem or MediaStore
 * without assuming in-memory state survived a crash (plan.md#4.3, F12).
 */
interface RecoveryObjectProbe {
    fun stagingExists(stagingIdentity: String): Boolean
    fun verifyStagingPrefix(stagingIdentity: String, durableOffset: ULong): Boolean
    fun deleteStaging(stagingIdentity: String): Boolean
    fun finalExists(finalPath: String): Boolean
    fun finalObjectIdentity(finalPath: String): String?
    fun finalSizeBytes(finalPath: String): ULong?
    fun finalSha256(finalPath: String): ByteArray?
    fun publishPrepared(entry: JournalEntry): PublishResult
}

sealed interface RecoveryResult {
    data class Resume(val durableOffset: ULong) : RecoveryResult
    data class FinishPublication(val receipt: Receipt) : RecoveryResult
    data class Committed(val receipt: Receipt) : RecoveryResult
    data class CompleteCancel(val detail: String) : RecoveryResult
    data object Canceled : RecoveryResult
    data class Review(val reason: ReviewReason, val detail: String) : RecoveryResult
}

data class CancelResult(
    val outcome: CancelOutcome,
    val receipt: Receipt? = null,
    val reviewReason: ReviewReason = ReviewReason.REVIEW_REASON_UNSPECIFIED,
    val detail: String = "",
)

/**
 * Persistence boundary allowing Android SQLite WAL (synchronous=FULL) in production
 * and deterministic in-memory storage in JVM unit tests.
 */
interface JournalDatabase {
    fun get(transferId: String): JournalEntry?
    fun upsert(entry: JournalEntry)
    fun listCommittedForPeer(peerId: String): List<JournalEntry>
    fun nextCommitSequence(peerId: String): Long
}

class InMemoryJournalDatabase : JournalDatabase {
    private val rows = LinkedHashMap<String, JournalEntry>()
    private val peerCommitSeq = HashMap<String, Long>()

    @Synchronized
    override fun get(transferId: String): JournalEntry? = rows[transferId]

    @Synchronized
    override fun upsert(entry: JournalEntry) {
        rows[entry.transferId] = entry
    }

    @Synchronized
    override fun listCommittedForPeer(peerId: String): List<JournalEntry> =
        rows.values
            .filter { it.peerId == peerId && it.state == TransferState.TRANSFER_COMMITTED && !it.receiptEvicted }
            .sortedBy { it.commitSeq }

    @Synchronized
    override fun nextCommitSequence(peerId: String): Long {
        val next = (peerCommitSeq[peerId] ?: 0L) + 1L
        peerCommitSeq[peerId] = next
        return next
    }
}

/**
 * Production Android SQLiteOpenHelper journal enforcing:
 * - PRAGMA journal_mode = WAL
 * - PRAGMA synchronous = FULL
 * - PRAGMA foreign_keys = ON
 * - Explicit schema versioning and migration hook (F18)
 */
class AndroidSqliteJournalDatabase(
    context: Context,
    dbName: String = DEFAULT_DB_NAME,
) : SQLiteOpenHelper(context, dbName, null, SCHEMA_VERSION), JournalDatabase {

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.setForeignKeyConstraintsEnabled(true)
        db.enableWriteAheadLogging()
        db.execSQL("PRAGMA synchronous=FULL")
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(CREATE_TABLE_TRANSFERS_SQL)
        db.execSQL(CREATE_INDEX_PEER_COMMIT_SQL)
        db.execSQL(CREATE_TABLE_META_SQL)
        val meta = ContentValues().apply {
            put("key", "schema_version")
            put("value", SCHEMA_VERSION.toString())
        }
        db.insertWithOnConflict("journal_meta", null, meta, SQLiteDatabase.CONFLICT_REPLACE)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Explicit migration policy (F18): preserve recoverable rows across upgrades.
        if (oldVersion < 1) {
            onCreate(db)
        }
        val meta = ContentValues().apply {
            put("key", "schema_version")
            put("value", newVersion.toString())
        }
        db.insertWithOnConflict("journal_meta", null, meta, SQLiteDatabase.CONFLICT_REPLACE)
    }

    override fun onDowngrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Never downgrade across an incompatible journal schema (plan.md#6).
        throw IllegalStateException("Downgrading journal schema from v$oldVersion to v$newVersion is forbidden")
    }

    @Synchronized
    override fun get(transferId: String): JournalEntry? {
        readableDatabase.rawQuery(
            "SELECT peer_id, transfer_id, direction, manifest_sha256_hex, source_ref, state, " +
                "total_bytes, durable_offset, staging_identity, final_path, expected_file_sha256_hex, " +
                "final_object_identity, committed_at_utc_ms, review_reason, detail, receipt_evicted, " +
                "updated_at_utc_ms, commit_seq FROM transfers WHERE transfer_id = ?",
            arrayOf(transferId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return JournalEntry(
                peerId = cursor.getString(0),
                transferId = cursor.getString(1),
                direction = TransferDirection.valueOf(cursor.getString(2)),
                manifestSha256Hex = cursor.getString(3),
                sourceRef = cursor.getString(4),
                state = TransferState.fromNumber(cursor.getInt(5)),
                totalBytes = cursor.getLong(6).toULong(),
                durableOffset = cursor.getLong(7).toULong(),
                stagingIdentity = cursor.getString(8),
                finalPath = cursor.getString(9),
                expectedFileSha256Hex = cursor.getString(10),
                finalObjectIdentity = cursor.getString(11),
                committedAtUtcMs = if (cursor.isNull(12)) null else cursor.getLong(12),
                reviewReason = ReviewReason.fromNumber(cursor.getInt(13)),
                detail = cursor.getString(14),
                receiptEvicted = cursor.getInt(15) != 0,
                updatedAtUtcMs = cursor.getLong(16),
                commitSeq = cursor.getLong(17),
            )
        }
    }

    @Synchronized
    override fun upsert(entry: JournalEntry) {
        val cv = ContentValues().apply {
            put("peer_id", entry.peerId)
            put("transfer_id", entry.transferId)
            put("direction", entry.direction.name)
            put("manifest_sha256_hex", entry.manifestSha256Hex)
            put("source_ref", entry.sourceRef)
            put("state", entry.state.number)
            put("total_bytes", entry.totalBytes.toLong())
            put("durable_offset", entry.durableOffset.toLong())
            put("staging_identity", entry.stagingIdentity)
            put("final_path", entry.finalPath)
            put("expected_file_sha256_hex", entry.expectedFileSha256Hex)
            put("final_object_identity", entry.finalObjectIdentity)
            if (entry.committedAtUtcMs != null) put("committed_at_utc_ms", entry.committedAtUtcMs) else putNull("committed_at_utc_ms")
            put("review_reason", entry.reviewReason.number)
            put("detail", entry.detail)
            put("receipt_evicted", if (entry.receiptEvicted) 1 else 0)
            put("updated_at_utc_ms", entry.updatedAtUtcMs)
            put("commit_seq", entry.commitSeq)
        }
        writableDatabase.insertWithOnConflict("transfers", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    @Synchronized
    override fun listCommittedForPeer(peerId: String): List<JournalEntry> {
        val out = ArrayList<JournalEntry>()
        readableDatabase.rawQuery(
            "SELECT transfer_id FROM transfers WHERE peer_id = ? AND state = ? AND receipt_evicted = 0 ORDER BY commit_seq ASC",
            arrayOf(peerId, TransferState.TRANSFER_COMMITTED.number.toString()),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                get(cursor.getString(0))?.let(out::add)
            }
        }
        return out
    }

    @Synchronized
    override fun nextCommitSequence(peerId: String): Long {
        readableDatabase.rawQuery(
            "SELECT COALESCE(MAX(commit_seq), 0) FROM transfers WHERE peer_id = ?",
            arrayOf(peerId),
        ).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getLong(0) + 1L else 1L
        }
    }

    companion object {
        const val DEFAULT_DB_NAME = "silentbridge_journal.db"
        const val SCHEMA_VERSION = 1

        private const val CREATE_TABLE_META_SQL = """
            CREATE TABLE IF NOT EXISTS journal_meta (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL
            )
        """

        private const val CREATE_TABLE_TRANSFERS_SQL = """
            CREATE TABLE IF NOT EXISTS transfers (
                transfer_id TEXT PRIMARY KEY NOT NULL,
                peer_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                manifest_sha256_hex TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                state INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                durable_offset INTEGER NOT NULL,
                staging_identity TEXT NOT NULL,
                final_path TEXT NOT NULL,
                expected_file_sha256_hex TEXT NOT NULL,
                final_object_identity TEXT NOT NULL,
                committed_at_utc_ms INTEGER,
                review_reason INTEGER NOT NULL,
                detail TEXT NOT NULL,
                receipt_evicted INTEGER NOT NULL,
                updated_at_utc_ms INTEGER NOT NULL,
                commit_seq INTEGER NOT NULL
            )
        """

        private const val CREATE_INDEX_PEER_COMMIT_SQL = """
            CREATE INDEX IF NOT EXISTS idx_transfers_peer_commit
            ON transfers(peer_id, state, receipt_evicted, commit_seq)
        """
    }
}

/**
 * Transactional transfer journal implementing plan.md#4.2 commit ordering,
 * plan.md#4.3 idempotent recovery matrix, cancellation races, and 500-receipt retention.
 */
class Journal(
    private val db: JournalDatabase,
    private val retentionCount: Int = BridgeConstants.RECEIPT_RETENTION_COUNT,
) {
    init {
        require(retentionCount > 0) { "retentionCount must be > 0" }
    }

    /** Step 1: Record outbound transfer BEFORE transmitting the first Offer. */
    @Synchronized
    fun recordOutboundOffer(
        peerId: String,
        transferId: String,
        manifestSha256: ByteArray,
        sourceRef: String,
        totalBytes: ULong,
        nowUtcMs: Long,
    ): JournalEntry {
        val manifestHex = BridgeConstants.bytesToHex(manifestSha256)
        val existing = db.get(transferId)
        if (existing != null) {
            if (existing.peerId != peerId || existing.manifestSha256Hex != manifestHex) {
                throw IllegalStateException("Transfer ID collision or metadata conflict for $transferId")
            }
            return existing
        }
        val entry = JournalEntry(
            peerId = peerId,
            transferId = transferId,
            direction = TransferDirection.OUTBOUND,
            manifestSha256Hex = manifestHex,
            sourceRef = sourceRef,
            state = TransferState.TRANSFER_OFFERED,
            totalBytes = totalBytes,
            updatedAtUtcMs = nowUtcMs,
        )
        db.upsert(entry)
        return entry
    }

    /** Step 2: Sender recovery query message builder (never blind-resend!). */
    fun buildStatusQuery(transferId: String): StatusQuery? {
        val entry = db.get(transferId) ?: return null
        return StatusQuery(
            transferId = entry.transferId,
            manifestSha256 = BridgeConstants.hexToBytes(entry.manifestSha256Hex),
        )
    }

    /** Step 3: Record STAGING identity before writing any payload bytes. */
    @Synchronized
    fun recordStaging(
        peerId: String,
        transferId: String,
        manifestSha256: ByteArray,
        stagingIdentity: String,
        finalPath: String,
        totalBytes: ULong,
        nowUtcMs: Long,
    ): JournalEntry {
        val entry = JournalEntry(
            peerId = peerId,
            transferId = transferId,
            direction = TransferDirection.INBOUND,
            manifestSha256Hex = BridgeConstants.bytesToHex(manifestSha256),
            state = TransferState.TRANSFER_STAGING,
            totalBytes = totalBytes,
            durableOffset = 0uL,
            stagingIdentity = stagingIdentity,
            finalPath = finalPath,
            updatedAtUtcMs = nowUtcMs,
        )
        db.upsert(entry)
        return entry
    }

    /** Step 4: Advance durable offset strictly AFTER fd.sync() has completed. */
    @Synchronized
    fun advanceDurableOffset(
        peerId: String,
        transferId: String,
        durableOffset: ULong,
        nowUtcMs: Long,
    ): JournalEntry {
        val entry = requireOwned(peerId, transferId)
        require(durableOffset >= entry.durableOffset) {
            "durableOffset cannot regress: ${entry.durableOffset} -> $durableOffset"
        }
        val updated = entry.copy(
            state = TransferState.TRANSFER_STAGING,
            durableOffset = durableOffset,
            updatedAtUtcMs = nowUtcMs,
        )
        db.upsert(updated)
        return updated
    }

    /** Step 6: Commit PREPARED barrier BEFORE issuing rename / MediaStore IS_PENDING=0. */
    @Synchronized
    fun markPrepared(
        peerId: String,
        transferId: String,
        stagingIdentity: String,
        finalPath: String,
        expectedBytes: ULong,
        expectedFileSha256: ByteArray,
        nowUtcMs: Long,
    ): JournalEntry {
        val entry = requireOwned(peerId, transferId)
        val updated = entry.copy(
            state = TransferState.TRANSFER_PREPARED,
            stagingIdentity = stagingIdentity,
            finalPath = finalPath,
            totalBytes = expectedBytes,
            durableOffset = expectedBytes,
            expectedFileSha256Hex = BridgeConstants.bytesToHex(expectedFileSha256),
            updatedAtUtcMs = nowUtcMs,
        )
        db.upsert(updated)
        return updated
    }

    /** Step 8: Persist COMMITTED receipt and enforce per-peer 500-receipt eviction. */
    @Synchronized
    fun markCommitted(
        peerId: String,
        transferId: String,
        finalFileSha256: ByteArray,
        totalBytes: ULong,
        finalObjectIdentity: String,
        nowUtcMs: Long,
    ): Receipt {
        val entry = requireOwned(peerId, transferId)
        if (entry.state == TransferState.TRANSFER_COMMITTED && !entry.receiptEvicted) {
            return entry.toReceipt(alreadyCommitted = true)
        }
        val seq = db.nextCommitSequence(peerId)
        val committed = entry.copy(
            state = TransferState.TRANSFER_COMMITTED,
            expectedFileSha256Hex = BridgeConstants.bytesToHex(finalFileSha256),
            totalBytes = totalBytes,
            durableOffset = totalBytes,
            finalObjectIdentity = finalObjectIdentity,
            committedAtUtcMs = nowUtcMs,
            reviewReason = ReviewReason.REVIEW_REASON_UNSPECIFIED,
            detail = "",
            receiptEvicted = false,
            updatedAtUtcMs = nowUtcMs,
            commitSeq = seq,
        )
        db.upsert(committed)

        // Enforce exact retention count (500): evict oldest beyond cap so 501st-evicted ID
        // resolves to Review(REVIEW_RECEIPT_EVICTED) instead of silently re-uploading (F13).
        val retained = db.listCommittedForPeer(peerId)
        if (retained.size > retentionCount) {
            val overflow = retained.size - retentionCount
            for (i in 0 until overflow) {
                val old = retained[i]
                db.upsert(old.copy(receiptEvicted = true, updatedAtUtcMs = nowUtcMs))
            }
        }
        return committed.toReceipt(alreadyCommitted = false)
    }

    @Synchronized
    fun markReview(
        peerId: String,
        transferId: String,
        reason: ReviewReason,
        detail: String,
        nowUtcMs: Long,
    ): JournalEntry {
        val entry = requireOwned(peerId, transferId)
        val updated = entry.copy(
            state = TransferState.TRANSFER_REVIEW,
            reviewReason = reason,
            detail = detail,
            updatedAtUtcMs = nowUtcMs,
        )
        db.upsert(updated)
        return updated
    }

    /**
     * G2 2.4 idempotent recovery contract:
     * recover(peer, id) -> Resume(offset) | FinishPublication | Committed(receipt) | CompleteCancel | Canceled | Review(reason)
     */
    @Synchronized
    fun recover(
        peerId: String,
        transferId: String,
        manifestSha256: ByteArray?,
        probe: RecoveryObjectProbe,
        consentActive: Boolean,
        nowUtcMs: Long,
    ): RecoveryResult {
        val entry = db.get(transferId)
            ?: return RecoveryResult.Review(ReviewReason.REVIEW_MISSING_OBJECT, "unknown transfer_id")

        // Reject foreign peer or conflicting manifest metadata for known transfer_id (F13).
        if (entry.peerId != peerId) {
            return RecoveryResult.Review(ReviewReason.REVIEW_METADATA_CONFLICT, "peer_id mismatch for $transferId")
        }
        if (manifestSha256 != null &&
            !BridgeConstants.bytesToHex(manifestSha256).equals(entry.manifestSha256Hex, ignoreCase = true)
        ) {
            return RecoveryResult.Review(ReviewReason.REVIEW_METADATA_CONFLICT, "manifest_sha256 conflict for $transferId")
        }

        // Evicted receipt beyond retention cap -> explicit Review (F13).
        if (entry.receiptEvicted) {
            return RecoveryResult.Review(ReviewReason.REVIEW_RECEIPT_EVICTED, "receipt evicted beyond retention count $retentionCount")
        }

        return when (entry.state) {
            TransferState.TRANSFER_OFFERED -> RecoveryResult.Resume(0uL)

            TransferState.TRANSFER_STAGING -> {
                if (!probe.stagingExists(entry.stagingIdentity)) {
                    markReview(peerId, transferId, ReviewReason.REVIEW_MISSING_OBJECT, "staging object missing", nowUtcMs)
                    RecoveryResult.Review(ReviewReason.REVIEW_MISSING_OBJECT, "staging object missing")
                } else if (!probe.verifyStagingPrefix(entry.stagingIdentity, entry.durableOffset)) {
                    markReview(peerId, transferId, ReviewReason.REVIEW_CORRUPT_PREFIX, "staged prefix failed verification", nowUtcMs)
                    RecoveryResult.Review(ReviewReason.REVIEW_CORRUPT_PREFIX, "staged prefix failed verification")
                } else {
                    RecoveryResult.Resume(entry.durableOffset)
                }
            }

            TransferState.TRANSFER_PREPARED -> reconcilePrepared(entry, probe, consentActive, nowUtcMs)

            TransferState.TRANSFER_COMMITTED -> RecoveryResult.Committed(entry.toReceipt(alreadyCommitted = true))

            TransferState.TRANSFER_CANCELING -> {
                if (entry.stagingIdentity.isNotEmpty() && probe.stagingExists(entry.stagingIdentity)) {
                    probe.deleteStaging(entry.stagingIdentity)
                }
                db.upsert(entry.copy(state = TransferState.TRANSFER_CANCELED, updatedAtUtcMs = nowUtcMs))
                RecoveryResult.CompleteCancel("cleanup completed; transfer canceled")
            }

            TransferState.TRANSFER_CANCELED -> RecoveryResult.Canceled

            TransferState.TRANSFER_REVIEW -> RecoveryResult.Review(entry.reviewReason, entry.detail)

            TransferState.TRANSFER_UNKNOWN -> RecoveryResult.Review(ReviewReason.REVIEW_MISSING_OBJECT, "unknown transfer state")
        }
    }

    /**
     * Cancel race handler (plan.md#4.4, F13):
     * - Before PREPARED: persist CANCELING, delete staging, persist CANCELED (no resurrection).
     * - At/after PREPARED: reconcile DB + filesystem via recover() and report the real outcome.
     */
    @Synchronized
    fun requestCancel(
        peerId: String,
        transferId: String,
        probe: RecoveryObjectProbe,
        consentActive: Boolean,
        nowUtcMs: Long,
    ): CancelResult {
        val entry = db.get(transferId)
            ?: return CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = ReviewReason.REVIEW_MISSING_OBJECT, detail = "unknown transfer_id")
        if (entry.peerId != peerId) {
            return CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = ReviewReason.REVIEW_METADATA_CONFLICT, detail = "foreign peer")
        }
        if (entry.receiptEvicted) {
            return CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = ReviewReason.REVIEW_RECEIPT_EVICTED, detail = "receipt evicted")
        }

        return when (entry.state) {
            TransferState.TRANSFER_CANCELED -> CancelResult(CancelOutcome.CANCEL_ALREADY_CANCELED, detail = "already canceled")
            TransferState.TRANSFER_COMMITTED -> CancelResult(
                outcome = CancelOutcome.CANCEL_ALREADY_COMMITTED,
                receipt = entry.toReceipt(alreadyCommitted = true),
                detail = "already committed before cancel",
            )
            TransferState.TRANSFER_OFFERED, TransferState.TRANSFER_STAGING, TransferState.TRANSFER_CANCELING -> {
                db.upsert(entry.copy(state = TransferState.TRANSFER_CANCELING, updatedAtUtcMs = nowUtcMs))
                if (entry.stagingIdentity.isNotEmpty() && probe.stagingExists(entry.stagingIdentity)) {
                    probe.deleteStaging(entry.stagingIdentity)
                }
                db.upsert(entry.copy(state = TransferState.TRANSFER_CANCELED, updatedAtUtcMs = nowUtcMs))
                CancelResult(CancelOutcome.CANCEL_COMPLETE, detail = "canceled and staging cleaned")
            }
            TransferState.TRANSFER_PREPARED -> when (val rec = recover(peerId, transferId, null, probe, consentActive, nowUtcMs)) {
                is RecoveryResult.Committed -> CancelResult(CancelOutcome.CANCEL_ALREADY_COMMITTED, receipt = rec.receipt)
                is RecoveryResult.FinishPublication -> CancelResult(CancelOutcome.CANCEL_ALREADY_COMMITTED, receipt = rec.receipt)
                is RecoveryResult.Canceled, is RecoveryResult.CompleteCancel -> CancelResult(CancelOutcome.CANCEL_COMPLETE)
                is RecoveryResult.Review -> CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = rec.reason, detail = rec.detail)
                is RecoveryResult.Resume -> CancelResult(CancelOutcome.CANCEL_REVIEW, detail = "unexpected resume from PREPARED")
            }
            TransferState.TRANSFER_REVIEW -> CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = entry.reviewReason, detail = entry.detail)
            TransferState.TRANSFER_UNKNOWN -> CancelResult(CancelOutcome.CANCEL_REVIEW, reviewReason = ReviewReason.REVIEW_MISSING_OBJECT)
        }
    }

    private fun reconcilePrepared(
        entry: JournalEntry,
        probe: RecoveryObjectProbe,
        consentActive: Boolean,
        nowUtcMs: Long,
    ): RecoveryResult {
        val expectedSha = BridgeConstants.hexToBytes(entry.expectedFileSha256Hex)

        // Case A: Destination already exists (crash between rename and COMMITTED DB row, or conflict).
        if (probe.finalExists(entry.finalPath)) {
            val actualSize = probe.finalSizeBytes(entry.finalPath)
            val actualIdentity = probe.finalObjectIdentity(entry.finalPath)
            val actualSha = probe.finalSha256(entry.finalPath)

            // Another file with different size.
            if (actualSize == null || actualSize != entry.totalBytes) {
                markReview(entry.peerId, entry.transferId, ReviewReason.REVIEW_DESTINATION_CONFLICT, "destination size differs", nowUtcMs)
                return RecoveryResult.Review(ReviewReason.REVIEW_DESTINATION_CONFLICT, "destination size differs")
            }
            // Same length, changed bytes.
            if (actualSha == null || !MessageDigest.isEqual(actualSha, expectedSha)) {
                markReview(entry.peerId, entry.transferId, ReviewReason.REVIEW_CONTENT_MISMATCH, "destination content digest mismatch", nowUtcMs)
                return RecoveryResult.Review(ReviewReason.REVIEW_CONTENT_MISMATCH, "destination content digest mismatch")
            }
            // Identical bytes, different file identity (same-volume rename preserves object identity).
            if (actualIdentity != null) {
                val matchesExpected = (entry.finalObjectIdentity.isNotEmpty() && actualIdentity == entry.finalObjectIdentity) ||
                    (entry.finalObjectIdentity.isEmpty() && entry.stagingIdentity.isNotEmpty() && actualIdentity == entry.stagingIdentity)
                val hasExpectedIdentity = entry.finalObjectIdentity.isNotEmpty() || entry.stagingIdentity.isNotEmpty()
                if (hasExpectedIdentity && !matchesExpected) {
                    markReview(entry.peerId, entry.transferId, ReviewReason.REVIEW_IDENTITY_MISMATCH, "different object identity at destination", nowUtcMs)
                    return RecoveryResult.Review(ReviewReason.REVIEW_IDENTITY_MISMATCH, "different object identity at destination")
                }
            }

            // Verified matching renamed object -> commit DB row and return Receipt (NO blind resend!).
            val receipt = markCommitted(
                peerId = entry.peerId,
                transferId = entry.transferId,
                finalFileSha256 = actualSha,
                totalBytes = actualSize,
                finalObjectIdentity = actualIdentity ?: entry.finalPath,
                nowUtcMs = nowUtcMs,
            )
            return RecoveryResult.FinishPublication(receipt)
        }

        // Case B: Destination does not exist yet; check consent BEFORE publishing!
        if (!consentActive) {
            markReview(entry.peerId, entry.transferId, ReviewReason.REVIEW_CONSENT_REVOKED, "consent revoked while PREPARED", nowUtcMs)
            return RecoveryResult.Review(ReviewReason.REVIEW_CONSENT_REVOKED, "consent revoked while PREPARED")
        }

        // Case C: Staging missing & final missing -> user moved file away or MediaStore pending item expired.
        if (!probe.stagingExists(entry.stagingIdentity)) {
            markReview(entry.peerId, entry.transferId, ReviewReason.REVIEW_MISSING_OBJECT, "staging and destination missing", nowUtcMs)
            return RecoveryResult.Review(ReviewReason.REVIEW_MISSING_OBJECT, "staging and destination missing")
        }

        // Case D: Prepared, staging intact, consent valid -> finish publication and commit receipt.
        return when (val pub = probe.publishPrepared(entry)) {
            is PublishResult.Published -> {
                val receipt = markCommitted(
                    peerId = entry.peerId,
                    transferId = entry.transferId,
                    finalFileSha256 = expectedSha,
                    totalBytes = entry.totalBytes,
                    finalObjectIdentity = pub.objectIdentity,
                    nowUtcMs = nowUtcMs,
                )
                RecoveryResult.FinishPublication(receipt)
            }
            is PublishResult.Blocked -> {
                markReview(entry.peerId, entry.transferId, pub.reviewReason, pub.detail, nowUtcMs)
                RecoveryResult.Review(pub.reviewReason, pub.detail)
            }
        }
    }

    private fun requireOwned(peerId: String, transferId: String): JournalEntry {
        val entry = db.get(transferId)
            ?: throw IllegalStateException("Missing journal entry for $transferId")
        if (entry.peerId != peerId) {
            throw SecurityException("Journal peer mismatch for $transferId")
        }
        return entry
    }

    private fun JournalEntry.toReceipt(alreadyCommitted: Boolean): Receipt = Receipt(
        transferId = transferId,
        finalFileSha256 = BridgeConstants.hexToBytes(expectedFileSha256Hex),
        totalBytes = totalBytes,
        committedAtUtcMs = (committedAtUtcMs ?: updatedAtUtcMs).toULong(),
        alreadyCommitted = alreadyCommitted,
    )
}
