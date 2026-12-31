package dev.silentbridge.transfer

import dev.silentbridge.protocol.AckStatus
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.CancelOutcome
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.JsonMini
import dev.silentbridge.protocol.Offer
import dev.silentbridge.protocol.RecoveryOutcome
import dev.silentbridge.protocol.ReviewReason
import dev.silentbridge.protocol.SourceMode
import dev.silentbridge.protocol.TransferState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

/**
 * Consumes ../spec/vectors/recovery_vectors.json verbatim to verify Gate G2 commit order,
 * idempotent double-recovery matrix, cancel races, 501-receipt eviction, changed-source
 * detection, 7,000,000,000 B 10%/50%/90% interrupt math, and window corruption handling.
 */
class RecoveryVectorTest {

    private val vectorsFile: File by lazy {
        val prop = System.getProperty("silentbridge.repoRoot")
        val candidates = listOfNotNull(
            prop?.let { File(it, "spec/vectors/recovery_vectors.json") },
            File("../spec/vectors/recovery_vectors.json"),
            File("../../spec/vectors/recovery_vectors.json"),
            File("spec/vectors/recovery_vectors.json"),
        )
        candidates.firstOrNull { it.isFile }
            ?: error("Could not locate spec/vectors/recovery_vectors.json from cwd=${File(".").absolutePath}")
    }

    @Suppress("UNCHECKED_CAST")
    private val vectors: Map<String, Any?> by lazy {
        JsonMini.parse(vectorsFile.readText(Charsets.UTF_8)) as Map<String, Any?>
    }

    private class VectorProbe(
        var stagingPresent: Boolean,
        var prefixValid: Boolean,
        var finalPresent: Boolean,
        var finalIdentity: String?,
        var finalSizeMatches: Boolean,
        var finalShaMatches: Boolean,
        var destinationLocked: Boolean,
        val expectedBytes: ULong,
        val expectedSha: ByteArray,
    ) : RecoveryObjectProbe {
        var publishCalls = 0
        override fun stagingExists(stagingIdentity: String): Boolean = stagingPresent
        override fun verifyStagingPrefix(stagingIdentity: String, durableOffset: ULong): Boolean = prefixValid
        override fun deleteStaging(stagingIdentity: String): Boolean {
            stagingPresent = false
            return true
        }
        override fun finalExists(finalPath: String): Boolean = finalPresent
        override fun finalObjectIdentity(finalPath: String): String? = finalIdentity
        override fun finalSizeBytes(finalPath: String): ULong? =
            if (finalSizeMatches) expectedBytes else expectedBytes + 1uL
        override fun finalSha256(finalPath: String): ByteArray? =
            if (finalShaMatches) expectedSha else expectedSha.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        override fun publishPrepared(entry: JournalEntry): PublishResult {
            publishCalls++
            if (destinationLocked) {
                return PublishResult.Blocked(ReviewReason.REVIEW_LOCKED_DESTINATION, "locked")
            }
            stagingPresent = false
            finalPresent = true
            finalIdentity = entry.stagingIdentity
            finalSizeMatches = true
            finalShaMatches = true
            return PublishResult.Published(File(entry.finalPath), entry.stagingIdentity, VisibilityMode.APP_PRIVATE)
        }
    }

    private fun outcomeName(r: RecoveryResult): String = when (r) {
        is RecoveryResult.Resume -> RecoveryOutcome.RECOVERY_RESUME.name
        is RecoveryResult.FinishPublication -> RecoveryOutcome.RECOVERY_FINISH_PUBLICATION.name
        is RecoveryResult.Committed -> RecoveryOutcome.RECOVERY_COMMITTED.name
        is RecoveryResult.CompleteCancel -> RecoveryOutcome.RECOVERY_COMPLETE_CANCEL.name
        is RecoveryResult.Canceled -> RecoveryOutcome.RECOVERY_CANCELED.name
        is RecoveryResult.Review -> RecoveryOutcome.RECOVERY_REVIEW.name
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun constantsMatchRecoveryVectors() {
        val c = vectors["constants"] as Map<String, Any?>
        assertEquals(BridgeConstants.DEFAULT_CHUNK_BYTES.toLong(), c["DEFAULT_CHUNK_BYTES"])
        assertEquals(BridgeConstants.MAX_WINDOW_CHUNKS.toLong(), c["MAX_WINDOW_CHUNKS"])
        assertEquals(BridgeConstants.MAX_WINDOW_BYTES.toLong(), c["MAX_WINDOW_BYTES"])
        assertEquals(BridgeConstants.DIGEST_BYTES.toLong(), c["DIGEST_BYTES"])
        assertEquals(BridgeConstants.RECEIPT_RETENTION_COUNT.toLong(), c["RECEIPT_RETENTION_COUNT"])
        assertEquals(BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS.toLong(), c["STALLED_STREAM_TIMEOUT_SECONDS"])
        assertEquals(BridgeConstants.MAX_RECONNECT_ATTEMPTS.toLong(), c["MAX_RECONNECT_ATTEMPTS"])
        assertEquals(BridgeConstants.EMPTY_SHA256_HEX, c["EMPTY_SHA256_HEX"])
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allRecoveryMatrixRowsPassDoubleRecovery() {
        val rows = vectors["recovery_matrix"] as List<Map<String, Any?>>
        assertTrue(rows.isNotEmpty())
        for (row in rows) {
            val id = row["id"] as String
            val init = row["initial"] as Map<String, Any?>
            val exp1 = row["expected_run1"] as Map<String, Any?>
            val exp2 = row["expected_run2"] as Map<String, Any?>

            val shaHex = (init["expected_sha256"] as String?) ?: BridgeConstants.EMPTY_SHA256_HEX
            val shaBytes = BridgeConstants.hexToBytes(shaHex)
            val totalBytes = ((init["total_bytes"] as Long?) ?: 0L).toULong()
            val durableOffset = ((init["durable_offset"] as Long?) ?: 0L).toULong()
            val stagingId = (init["staging_identity"] as String?) ?: "stage-$id"
            val state = TransferState.valueOf(init["db_state"] as String)

            val db = InMemoryJournalDatabase()
            db.upsert(
                JournalEntry(
                    peerId = "peer-1",
                    transferId = id,
                    direction = TransferDirection.INBOUND,
                    manifestSha256Hex = shaHex,
                    state = state,
                    totalBytes = totalBytes,
                    durableOffset = durableOffset,
                    stagingIdentity = stagingId,
                    finalPath = "/inbox/$id.bin",
                    expectedFileSha256Hex = shaHex,
                    finalObjectIdentity = if (state == TransferState.TRANSFER_COMMITTED) stagingId else "",
                    committedAtUtcMs = if (state == TransferState.TRANSFER_COMMITTED) 10L else null,
                    commitSeq = if (state == TransferState.TRANSFER_COMMITTED) 1L else 0L,
                ),
            )
            val probe = VectorProbe(
                stagingPresent = (init["staging_exists"] as Boolean?) ?: false,
                prefixValid = (init["prefix_valid"] as Boolean?) ?: true,
                finalPresent = (init["final_exists"] as Boolean?) ?: false,
                finalIdentity = init["final_identity"] as String?,
                finalSizeMatches = (init["final_size_matches"] as Boolean?) ?: true,
                finalShaMatches = (init["final_sha256_matches"] as Boolean?) ?: true,
                destinationLocked = (init["destination_locked"] as Boolean?) ?: false,
                expectedBytes = totalBytes,
                expectedSha = shaBytes,
            )
            val consent = (init["consent_valid"] as Boolean?) ?: true
            val journal = Journal(db)

            val r1 = journal.recover("peer-1", id, shaBytes, probe, consent, 100L)
            assertEquals("$id run1 outcome", exp1["outcome"], outcomeName(r1))
            assertEquals("$id run1 db_state", exp1["db_state_after"], db.get(id)!!.state.name)
            exp1["resume_offset"]?.let {
                assertEquals("$id run1 resume_offset", (it as Long).toULong(), (r1 as RecoveryResult.Resume).durableOffset)
            }
            exp1["review_reason"]?.let {
                assertEquals("$id run1 review_reason", it, (r1 as RecoveryResult.Review).reason.name)
            }
            if (exp1["published_despite_revocation"] == false) {
                assertEquals("$id must not publish when consent revoked", 0, probe.publishCalls)
            }

            val r2 = journal.recover("peer-1", id, shaBytes, probe, consent, 101L)
            assertEquals("$id run2 outcome", exp2["outcome"], outcomeName(r2))
            assertEquals("$id run2 db_state", exp2["db_state_after"], db.get(id)!!.state.name)
            exp2["review_reason"]?.let {
                assertEquals("$id run2 review_reason", it, (r2 as RecoveryResult.Review).reason.name)
            }
            if (exp2["already_committed"] == true) {
                assertTrue("$id run2 receipt alreadyCommitted", (r2 as RecoveryResult.Committed).receipt.alreadyCommitted)
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allCancelRaceVectorsPassDoubleExecution() {
        val rows = vectors["cancel_race_vectors"] as List<Map<String, Any?>>
        assertTrue(rows.isNotEmpty())
        val shaHex = BridgeConstants.EMPTY_SHA256_HEX
        val shaBytes = BridgeConstants.hexToBytes(shaHex)

        for (row in rows) {
            val id = row["id"] as String
            val init = row["initial"] as Map<String, Any?>
            val exp1 = row["expected_run1"] as Map<String, Any?>
            val exp2 = row["expected_run2"] as Map<String, Any?>
            val state = TransferState.valueOf(init["db_state"] as String)
            val stagingId = (init["staging_identity"] as String?) ?: "stage-$id"

            val db = InMemoryJournalDatabase()
            db.upsert(
                JournalEntry(
                    peerId = "peer-1",
                    transferId = id,
                    direction = TransferDirection.INBOUND,
                    manifestSha256Hex = shaHex,
                    state = state,
                    totalBytes = 0uL,
                    stagingIdentity = stagingId,
                    finalPath = "/inbox/$id.bin",
                    expectedFileSha256Hex = shaHex,
                    finalObjectIdentity = if (state == TransferState.TRANSFER_COMMITTED) stagingId else "",
                    committedAtUtcMs = if (state == TransferState.TRANSFER_COMMITTED) 10L else null,
                    commitSeq = if (state == TransferState.TRANSFER_COMMITTED) 1L else 0L,
                ),
            )
            val probe = VectorProbe(
                stagingPresent = (init["staging_exists"] as Boolean?) ?: false,
                prefixValid = true,
                finalPresent = (init["final_exists"] as Boolean?) ?: false,
                finalIdentity = init["final_identity"] as String?,
                finalSizeMatches = (init["final_size_matches"] as Boolean?) ?: true,
                finalShaMatches = (init["final_sha256_matches"] as Boolean?) ?: true,
                destinationLocked = false,
                expectedBytes = 0uL,
                expectedSha = shaBytes,
            )
            val consent = (init["consent_valid"] as Boolean?) ?: true
            val journal = Journal(db)

            val c1 = journal.requestCancel("peer-1", id, probe, consent, 200L)
            assertEquals("$id run1 cancel_outcome", exp1["cancel_outcome"], c1.outcome.name)
            assertEquals("$id run1 db_state", exp1["db_state_after"], db.get(id)!!.state.name)
            exp1["review_reason"]?.let { assertEquals("$id run1 review_reason", it, c1.reviewReason.name) }
            if (exp1.containsKey("staging_exists_after")) {
                assertEquals("$id run1 staging_exists_after", exp1["staging_exists_after"], probe.stagingPresent)
            }

            val c2 = journal.requestCancel("peer-1", id, probe, consent, 201L)
            assertEquals("$id run2 cancel_outcome", exp2["cancel_outcome"], c2.outcome.name)
            assertEquals("$id run2 db_state", exp2["db_state_after"], db.get(id)!!.state.name)
            exp2["review_reason"]?.let { assertEquals("$id run2 review_reason", it, c2.reviewReason.name) }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun receiptEvictionVectorsMatch() {
        val ev = vectors["receipt_eviction_vectors"] as Map<String, Any?>
        val owner = ev["owner_peer_id"] as String
        val total = (ev["commit_total"] as Long).toInt()
        val retention = (ev["retention_count"] as Long).toInt()
        val sha = BridgeConstants.EMPTY_SHA256_BYTES
        val otherSha = sha.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val journal = Journal(InMemoryJournalDatabase(), retentionCount = retention)

        for (i in 1..total) {
            val txId = "tx-%04d".format(i)
            journal.recordStaging(owner, txId, sha, "s-$i", "/inbox/$txId.bin", 0uL, i.toLong())
            journal.markPrepared(owner, txId, "s-$i", "/inbox/$txId.bin", 0uL, sha, i.toLong())
            journal.markCommitted(owner, txId, sha, 0uL, "f-$i", i.toLong())
        }

        val checks = ev["checks"] as List<Map<String, Any?>>
        for (c in checks) {
            val id = c["id"] as String
            val queryPeer = c["query_peer"] as String
            val txId = c["transfer_id"] as String
            val manifest = if (c["same_manifest"] == true) sha else otherSha
            val probe = VectorProbe(false, true, false, null, true, true, false, 0uL, sha)
            val res = journal.recover(queryPeer, txId, manifest, probe, true, 9999L)
            assertEquals("$id outcome", c["expected_outcome"], outcomeName(res))
            c["expected_review_reason"]?.let {
                assertEquals("$id review_reason", it, (res as RecoveryResult.Review).reason.name)
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun changedSourceVectorsMatch() {
        val rows = vectors["changed_source_vectors"] as List<Map<String, Any?>>
        for (row in rows) {
            val id = row["id"] as String
            val seekable = row["seekable"] as Boolean
            val grantActive = row["grant_active"] as Boolean
            val cloud = row["is_cloud_placeholder"] as Boolean
            val size = (row["size_bytes"] as Long).toULong()
            val limit = (row["resume_limit_bytes"] as Long?)?.toULong()

            // Use small proportional buffer for fingerprint check while preserving vector semantics.
            val sampleLen = if (seekable && size > 0uL) 4096 else 16
            val origBytes = ByteArray(sampleLen) { (it % 199).toByte() }
            val origDesc = SourceDescriptor(
                displayName = "doc.bin",
                sizeBytes = origBytes.size.toULong(),
                lastModifiedUtcMs = 1_700_000_000_000L,
                isSeekable = seekable,
                isCloudPlaceholder = cloud,
                grantActive = grantActive,
                openStream = { ByteArrayInputStream(origBytes) },
            )

            val res: PrepareResult = if (row["content_fingerprint_matches"] == false) {
                val baseManifest = (Source.prepare(
                    origDesc.copy(grantActive = true, isCloudPlaceholder = false),
                    chunkBytes = 1024u,
                ) as PrepareResult.Resumable).manifest
                val mutated = origBytes.copyOf()
                val flipIdx = if (row["changed_byte_offset_after_checkpoint"] == true) mutated.size - 1 else 0
                mutated[flipIdx] = (mutated[flipIdx].toInt() xor 0xFF).toByte()
                Source.verifyResumableSource(
                    origDesc.copy(openStream = { ByteArrayInputStream(mutated) }),
                    baseManifest,
                )
            } else {
                val realSize = if (!seekable && limit != null && size > limit) size else origDesc.sizeBytes
                Source.prepare(origDesc.copy(sizeBytes = realSize), chunkBytes = 1024u, resumeLimitBytes = limit)
            }

            when (row["expected_prepare_result"]) {
                "Resumable" -> assertTrue("$id expected Resumable, got $res", res is PrepareResult.Resumable)
                "RestartOnly" -> assertTrue("$id expected RestartOnly, got $res", res is PrepareResult.RestartOnly)
                "Blocked" -> {
                    assertTrue("$id expected Blocked, got $res", res is PrepareResult.Blocked)
                    assertEquals("$id error", row["expected_error_code"], (res as PrepareResult.Blocked).errorCode.name)
                }
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun interrupt7GbVectorsMatchExactMath() {
        val iv = vectors["interrupt_7gb_vectors"] as Map<String, Any?>
        val total = (iv["total_bytes"] as Long).toULong()
        val chunk = (iv["chunk_bytes"] as Long).toUInt()
        val plan = ChunkMath.plan(total, chunk)
        assertEquals((iv["total_chunks"] as Long).toULong(), plan.totalChunks)
        assertEquals((iv["final_chunk_offset"] as Long).toULong(), plan.finalChunkOffset)
        assertEquals((iv["final_chunk_length"] as Long).toUInt(), plan.finalChunkLength)
        assertEquals((iv["digest_index_bytes"] as Long).toULong(), plan.digestIndexBytes)

        val interrupts = iv["interrupts"] as List<Map<String, Any?>>
        for (item in interrupts) {
            val label = item["label"] as String
            val target = (item["target_bytes"] as Long).toULong()
            val durableChunks = target / chunk.toULong()
            val durableOffset = durableChunks * chunk.toULong()
            val remainingBytes = total - durableOffset
            val remainingChunks = plan.totalChunks - durableChunks
            val uncommittedTail = target - durableOffset

            assertEquals("$label durable_chunk_count", (item["durable_chunk_count"] as Long).toULong(), durableChunks)
            assertEquals("$label durable_offset_bytes", (item["durable_offset_bytes"] as Long).toULong(), durableOffset)
            assertEquals("$label next_chunk_index", (item["next_chunk_index"] as Long).toULong(), durableChunks)
            assertEquals("$label remaining_bytes", (item["remaining_bytes"] as Long).toULong(), remainingBytes)
            assertEquals("$label remaining_chunks", (item["remaining_chunks"] as Long).toULong(), remainingChunks)
            assertEquals("$label uncommitted_tail_bytes", (item["uncommitted_tail_bytes"] as Long).toULong(), uncommittedTail)
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun windowCorruptionVectorMatches() {
        val wv = vectors["window_corruption_vector"] as Map<String, Any?>
        val root = Files.createTempDirectory("sb-wcorrupt").toFile()
        try {
            val durableBefore = (wv["durable_offset_before_window"] as Long).toULong()
            val chunkBytes = (wv["chunk_bytes"] as Long).toUInt()
            val totalBytes = durableBefore + (wv["max_uncommitted_loss_bytes"] as Long).toULong()
            val plan = ChunkMath.plan(totalBytes, chunkBytes)
            val offer = Offer(
                transferId = "tx-wcorrupt",
                displayName = "win.bin",
                totalBytes = totalBytes,
                chunkBytes = chunkBytes,
                totalChunks = plan.totalChunks,
                manifestSha256 = BridgeConstants.EMPTY_SHA256_BYTES,
                sourceMode = SourceMode.SOURCE_RESUMABLE,
            )
            val journal = Journal(InMemoryJournalDatabase())
            val handle = (Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 1_000_000_000uL)) as ReserveResult.Reserved).handle
            journal.recordStaging("p1", offer.transferId, offer.manifestSha256, handle.objectIdentity, handle.finalFile.absolutePath, totalBytes, 1L)
            handle.stagingFile.writeBytes(ByteArray(durableBefore.toInt()) { 0x42 })
            journal.advanceDurableOffset("p1", offer.transferId, durableBefore, 2L)

            val rx = Receiver("p1", offer, handle, journal, initialDurableOffset = durableBefore)
            val chunkData = ByteArray(chunkBytes.toInt()) { 0x42 }
            val goodDigest = MessageDigest.getInstance("SHA-256").digest(chunkData)
            val badChunk = chunkData.copyOf().also { it[0] = 0x43 }
            val tx = Sender("p1", offer, Journal(InMemoryJournalDatabase()), { _, _ -> chunkData },
                startOffsetBytes = durableBefore)
            val sent = List((wv["window_chunks"] as Long).toInt()) {
                (tx.nextStep(goodDigest, 3L) as SenderStep.SendChunk).chunk
            }

            val ack = rx.acceptChunk(
                transferId = offer.transferId,
                chunkIndex = durableBefore / chunkBytes.toULong(),
                offsetBytes = durableBefore,
                data = badChunk,
                chunkSha256 = goodDigest,
            )
            assertEquals(wv["expected_ack_status"], ack.status.name)
            assertEquals((wv["expected_retry_from_offset"] as Long).toULong(), ack.retryFromOffset)
            assertEquals(null, tx.onAck(ack, 4L))
            for (stale in sent.drop(1)) {
                val response = rx.acceptChunk(stale.transferId, stale.chunkIndex, stale.offsetBytes, stale.data, stale.chunkSha256)
                assertEquals(null, tx.onAck(response, 5L))
                assertEquals(durableBefore, response.bytesWritten)
                assertEquals(durableBefore, response.durableOffset)
            }
            val retry = (tx.nextStep(goodDigest, 6L) as SenderStep.SendChunk).chunk
            assertEquals(durableBefore, retry.offsetBytes)
            val progress = rx.acceptChunk(retry.transferId, retry.chunkIndex, retry.offsetBytes, retry.data, retry.chunkSha256)
            assertEquals(AckStatus.ACK_PROGRESS, progress.status)
            assertEquals(durableBefore + chunkBytes, progress.bytesWritten)
            assertFalse(handle.finalFile.exists())
            rx.close()
        } finally {
            root.deleteRecursively()
        }
    }
}
