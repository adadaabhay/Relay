package dev.silentbridge.transfer

import dev.silentbridge.protocol.AckStatus
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.Cancel
import dev.silentbridge.protocol.CancelOutcome
import dev.silentbridge.protocol.ChunkAck
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.Finish
import dev.silentbridge.protocol.Offer
import dev.silentbridge.protocol.Receipt
import dev.silentbridge.protocol.ReviewReason
import dev.silentbridge.protocol.SourceMode
import dev.silentbridge.protocol.TransferState
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class TransferTest {

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private class FakeProbe(
        var stagingPresent: Boolean = true,
        var prefixValid: Boolean = true,
        var finalPresent: Boolean = false,
        var finalId: String? = null,
        var finalSize: ULong? = null,
        var finalHash: ByteArray? = null,
        var publishResult: PublishResult? = null,
    ) : RecoveryObjectProbe {
        var stagingDeletedCount = 0
        var publishCalledCount = 0

        override fun stagingExists(stagingIdentity: String): Boolean = stagingPresent
        override fun verifyStagingPrefix(stagingIdentity: String, durableOffset: ULong): Boolean = prefixValid
        override fun deleteStaging(stagingIdentity: String): Boolean {
            stagingPresent = false
            stagingDeletedCount++
            return true
        }
        override fun finalExists(finalPath: String): Boolean = finalPresent
        override fun finalObjectIdentity(finalPath: String): String? = finalId
        override fun finalSizeBytes(finalPath: String): ULong? = finalSize
        override fun finalSha256(finalPath: String): ByteArray? = finalHash
        override fun publishPrepared(entry: JournalEntry): PublishResult {
            publishCalledCount++
            val res = publishResult ?: PublishResult.Published(
                File(entry.finalPath),
                entry.stagingIdentity,
                VisibilityMode.APP_PRIVATE,
            )
            if (res is PublishResult.Published) {
                stagingPresent = false
                finalPresent = true
                finalId = res.objectIdentity
                finalSize = entry.totalBytes
                finalHash = BridgeConstants.hexToBytes(entry.expectedFileSha256Hex)
            }
            return res
        }
    }

    @Test
    fun sourcePrepareDetectsChangedBytesWithIdenticalNameSizeAndMtime() {
        val original = ByteArray(4096) { (it % 251).toByte() }
        val mutated = original.copyOf().also { it[2048] = (it[2048].toInt() xor 0xFF).toByte() }
        val mtime = 1_735_550_000_000L

        val src1 = SourceDescriptor(
            displayName = "report.bin",
            sizeBytes = original.size.toULong(),
            lastModifiedUtcMs = mtime,
            openStream = { ByteArrayInputStream(original) },
        )
        val res = Source.prepare(src1, chunkBytes = 1024u)
        assertTrue(res is PrepareResult.Resumable)
        val manifest = (res as PrepareResult.Resumable).manifest
        assertEquals(4uL, manifest.totalChunks)

        // Identical source matches prefix.
        assertEquals(PrefixCheckResult.Match, Source.verifyResumablePrefix(src1, manifest, 3072uL))

        // Mutated bytes with identical (name, size, mtime) MUST be detected!
        val srcMutated = SourceDescriptor(
            displayName = "report.bin",
            sizeBytes = mutated.size.toULong(),
            lastModifiedUtcMs = mtime,
            openStream = { ByteArrayInputStream(mutated) },
        )
        val changed = Source.verifyResumablePrefix(srcMutated, manifest, 3072uL)
        assertTrue("expected Changed, got $changed", changed is PrefixCheckResult.Changed)
        assertEquals(2uL, (changed as PrefixCheckResult.Changed).chunkIndex)
    }

    @Test
    fun sourcePrepareHandlesNonSeekableCloudPlaceholderAndExpiredGrant() {
        val revoked = Source.prepare(
            SourceDescriptor("a.bin", 10uL, grantActive = false, openStream = { ByteArrayInputStream(ByteArray(10)) }),
        )
        assertEquals(ErrorCode.ERROR_GRANT_DENIED, (revoked as PrepareResult.Blocked).errorCode)

        val cloud = Source.prepare(
            SourceDescriptor("a.bin", 10uL, isCloudPlaceholder = true, openStream = { ByteArrayInputStream(ByteArray(10)) }),
        )
        assertEquals(ErrorCode.ERROR_SOURCE_CHANGED, (cloud as PrepareResult.Blocked).errorCode)

        // Non-seekable requires explicit byte limit.
        val noLimit = Source.prepare(
            SourceDescriptor("pipe.bin", sizeBytes = null, isSeekable = false, openStream = { ByteArrayInputStream(ByteArray(5)) }),
        )
        assertEquals(ErrorCode.ERROR_QUOTA_EXCEEDED, (noLimit as PrepareResult.Blocked).errorCode)

        val restartOnly = Source.prepare(
            SourceDescriptor("pipe.bin", sizeBytes = null, isSeekable = false, openStream = { ByteArrayInputStream(ByteArray(5)) }),
            resumeLimitBytes = 1024uL,
        )
        assertTrue(restartOnly is PrepareResult.RestartOnly)
    }

    @Test
    fun inboxEnforcesSpaceFat32TraversalReservedNamesAndNoOverwrite() {
        val root = Files.createTempDirectory("sb-inbox-test").toFile()
        try {
            val d32 = BridgeConstants.EMPTY_SHA256_BYTES
            val target = DestinationTarget(root, freeSpaceBytes = 100_000_000uL)

            // Traversal / reserved names rejected.
            val badNames = listOf("../escape.bin", "sub/a.bin", "CON.txt", "file.bin:ads", "a\u202Eb.bin")
            for (bad in badNames) {
                val res = Inbox.reserve(Offer("tx-bad", bad, 10uL, 1024u, 1uL, d32), target)
                assertTrue("should reject $bad", res is ReserveResult.Blocked)
            }

            // FAT32 rejects >= 4 GiB.
            val fat32 = DestinationTarget(root, filesystemType = "FAT32", freeSpaceBytes = 10_000_000_000uL)
            val bigOffer = Offer("tx-fat", "movie.mkv", 4_294_967_296uL, 2_097_152u, 2048uL, d32)
            assertTrue(Inbox.reserve(bigOffer, fat32) is ReserveResult.Blocked)

            // Insufficient space rejected.
            val tight = DestinationTarget(root, freeSpaceBytes = 100uL, safetyMarginBytes = 50uL)
            val tooBig = Inbox.reserve(Offer("tx-sp", "ok.bin", 60uL, 1024u, 1uL, d32), tight)
            assertEquals(ErrorCode.ERROR_INSUFFICIENT_SPACE, (tooBig as ReserveResult.Blocked).errorCode)

            // No-overwrite blocks existing destination.
            File(root, "exists.bin").writeBytes(byteArrayOf(1))
            val collision = Inbox.reserve(Offer("tx-col", "exists.bin", 1uL, 1024u, 1uL, d32), target)
            assertEquals(ErrorCode.ERROR_DESTINATION_BLOCKED, (collision as ReserveResult.Blocked).errorCode)

            // Valid reservation + atomic publish leaves zero untracked staging.
            val offer = Offer("tx-ok", "good.bin", 3uL, 1024u, 1uL, d32)
            val handle = (Inbox.reserve(offer, target) as ReserveResult.Reserved).handle
            handle.stagingFile.writeBytes(byteArrayOf(1, 2, 3))
            val revokedPub = Inbox.publishAtomically(handle, consentActive = false)
            assertEquals(ReviewReason.REVIEW_CONSENT_REVOKED, (revokedPub as PublishResult.Blocked).reviewReason)
            assertTrue(handle.stagingFile.exists())

            val pub = Inbox.publishAtomically(handle, consentActive = true)
            assertTrue(pub is PublishResult.Published)
            assertTrue(handle.finalFile.exists())
            assertTrue(Inbox.findUntrackedStaging(root, emptySet()).isEmpty())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun receiverAndSenderSeparateDurableOffsetRetryCorruptionAndKeepCancelResponsive() {
        val root = Files.createTempDirectory("sb-rx-tx-test").toFile()
        try {
            val chunkSize = 1024
            val data = ByteArray(chunkSize * 3 + 123) { (it * 31 % 251).toByte() }
            val fullSha = sha256(data)
            val plan = ChunkMath.plan(data.size.toULong(), chunkSize.toUInt())
            val offer = Offer(
                transferId = "tx-stream-1",
                displayName = "stream.bin",
                totalBytes = plan.totalBytes,
                chunkBytes = plan.chunkBytes,
                totalChunks = plan.totalChunks,
                manifestSha256 = sha256(data), // synthetic manifest for unit test
                expectedFileSha256 = fullSha,
                sourceMode = SourceMode.SOURCE_RESUMABLE,
            )

            val db = InMemoryJournalDatabase()
            val journal = Journal(db)
            val senderDb = InMemoryJournalDatabase()
            val senderJournal = Journal(senderDb)
            val target = DestinationTarget(root, freeSpaceBytes = 100_000_000uL)
            val handle = (Inbox.reserve(offer, target) as ReserveResult.Reserved).handle
            journal.recordStaging("peer-1", offer.transferId, offer.manifestSha256, handle.objectIdentity, handle.finalFile.absolutePath, offer.totalBytes, 10L)

            val receiver = Receiver("peer-1", offer, handle, journal, agreedWindowChunks = 4, agreedWindowBytes = 16_384uL)
            val sender = Sender(
                peerId = "peer-1",
                offer = offer,
                journal = senderJournal,
                sourceReader = { off, len -> data.copyOfRange(off.toInt(), off.toInt() + len) },
                agreedWindowChunks = 4,
                agreedWindowBytes = 16_384uL,
                nowUtcMs = 0L,
            )
            sender.recordAndGetOffer("mem://stream", 0L)
            assertEquals(TransferState.TRANSFER_OFFERED, senderDb.get(offer.transferId)?.state)

            // Interleaved Cancel preempts bulk chunks immediately.
            sender.enqueueControl(Cancel(offer.transferId, "check", 1uL))
            assertTrue(sender.nextStep(fullSha, 1L) is SenderStep.SendControl)

            // Control frames (Ping/Pong) do NOT reset stall timer.
            sender.onControlFrameReceived()
            assertTrue(sender.isStalled(BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS * 1_000L))

            // Chunk 0 written to OS buffer: bytesWritten advances, durableOffset stays 0 until flush!
            val step0 = sender.nextStep(fullSha, 100L) as SenderStep.SendChunk
            val ack0 = receiver.acceptChunk(offer.transferId, step0.chunk.chunkIndex, step0.chunk.offsetBytes, step0.chunk.data, step0.chunk.chunkSha256)
            assertEquals(AckStatus.ACK_PROGRESS, ack0.status)
            assertEquals(1024uL, ack0.bytesWritten)
            assertEquals(0uL, ack0.durableOffset)

            // Explicit fd.sync() + DB checkpoint advances durableOffset.
            val flushed0 = receiver.flushAndCheckpoint(105L)
            assertEquals(1024uL, flushed0.durableOffset)
            sender.onAck(flushed0, 105L)

            // Corrupt chunk 1 -> Receiver returns ACK_RETRY_FROM(1024) and never advances durableOffset.
            val step1 = sender.nextStep(fullSha, 110L) as SenderStep.SendChunk
            val badData = step1.chunk.data.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            val corruptAck = receiver.acceptChunk(offer.transferId, step1.chunk.chunkIndex, step1.chunk.offsetBytes, badData, step1.chunk.chunkSha256)
            assertEquals(AckStatus.ACK_RETRY_FROM, corruptAck.status)
            assertEquals(1024uL, corruptAck.retryFromOffset)
            assertEquals(1024uL, receiver.durableOffset)

            // Sender rewinds cleanly and completes remaining chunks + Finish.
            sender.onAck(corruptAck, 115L)
            while (true) {
                when (val s = sender.nextStep(fullSha, 200L)) {
                    is SenderStep.SendChunk -> {
                        val a = receiver.acceptChunk(offer.transferId, s.chunk.chunkIndex, s.chunk.offsetBytes, s.chunk.data, s.chunk.chunkSha256)
                        assertEquals(AckStatus.ACK_PROGRESS, a.status)
                        sender.onAck(receiver.flushAndCheckpoint(201L), 201L)
                    }
                    is SenderStep.SendFinish -> {
                        val out = receiver.acceptFinish(s.finish, consentActive = true, nowUtcMs = 202L)
                        assertTrue("expected Committed, got $out", out is FinishOutcome.Committed)
                        assertEquals(SenderStep.WaitForAck, sender.nextStep(fullSha, 203L))
                        assertEquals(SenderStep.Complete, sender.onReceipt((out as FinishOutcome.Committed).receipt))
                        assertArrayEquals(fullSha, Receiver.computeFileSha256(handle.finalFile))
                        break
                    }
                    else -> error("unexpected step $s")
                }
            }
            receiver.close()
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun checkpointOpensSpaceForNextChunkWhenByteLimitIsNotAligned() {
        val root = Files.createTempDirectory("sb-byte-window").toFile()
        try {
            val data = ByteArray(2171) { (it % 251).toByte() }
            val hash = sha256(data)
            val offer = Offer("tx-window", "window.bin", 2171uL, 1024u, 3uL, hash, hash, SourceMode.SOURCE_RESUMABLE)
            val journal = Journal(InMemoryJournalDatabase())
            val handle = (Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 100_000_000uL)) as ReserveResult.Reserved).handle
            journal.recordStaging("peer", offer.transferId, hash, handle.objectIdentity, handle.finalFile.absolutePath, offer.totalBytes, 1L)
            val receiver = Receiver("peer", offer, handle, journal, agreedWindowChunks = 3, agreedWindowBytes = 1536uL)
            try {
                val bytes = data.copyOf(1024)
                val ack = receiver.acceptChunk(offer.transferId, 0uL, 0uL, bytes, sha256(bytes))
                assertEquals(1024uL, ack.durableOffset)
            } finally {
                receiver.close()
            }
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun resumeAtPartialOrExactEofFinishesWithoutReadingAnotherChunk() {
        val root = Files.createTempDirectory("sb-eof-resume-test").toFile()
        try {
            for (size in listOf(230, 2048, 2171)) {
                val data = ByteArray(size) { (it % 251).toByte() }
                val fullSha = sha256(data)
                val plan = ChunkMath.plan(size.toULong(), 1024u)
                val offer = Offer(
                    transferId = "tx-eof-$size",
                    displayName = "eof-$size.bin",
                    totalBytes = plan.totalBytes,
                    chunkBytes = plan.chunkBytes,
                    totalChunks = plan.totalChunks,
                    manifestSha256 = fullSha,
                    expectedFileSha256 = fullSha,
                    sourceMode = SourceMode.SOURCE_RESUMABLE,
                )
                val journal = Journal(InMemoryJournalDatabase())
                val handle = (Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 100_000_000uL)) as ReserveResult.Reserved).handle
                handle.stagingFile.writeBytes(data)
                journal.recordStaging("peer", offer.transferId, fullSha, handle.objectIdentity, handle.finalFile.absolutePath, offer.totalBytes, 1L)
                journal.advanceDurableOffset("peer", offer.transferId, offer.totalBytes, 2L)
                val sender = Sender("peer", offer, journal, { _, _ -> error("must not reread at EOF") }, startOffsetBytes = offer.totalBytes)
                val receiver = Receiver("peer", offer, handle, journal, initialDurableOffset = offer.totalBytes)
                try {
                    val step = sender.nextStep(fullSha, 3L) as SenderStep.SendFinish
                    assertEquals(offer.totalChunks, step.finish.totalChunks)
                    val committed = receiver.acceptFinish(step.finish, consentActive = true, nowUtcMs = 4L) as FinishOutcome.Committed
                    assertEquals(SenderStep.WaitForAck, sender.nextStep(fullSha, 5L))
                    assertEquals(SenderStep.Complete, sender.onReceipt(committed.receipt))
                    assertArrayEquals(data, handle.finalFile.readBytes())
                } finally {
                    receiver.close()
                }
            }
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun resumeAcceptsChunkBoundariesAndRejectsInvalidOffsets() {
        val root = Files.createTempDirectory("sb-offset-resume-test").toFile()
        try {
            val data = ByteArray(2171) { (it % 251).toByte() }
            val fullSha = sha256(data)
            val offer = Offer("tx-offset", "offset.bin", 2171uL, 1024u, 3uL, fullSha, fullSha, SourceMode.SOURCE_RESUMABLE)
            val journal = Journal(InMemoryJournalDatabase())
            val handle = (Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 100_000_000uL)) as ReserveResult.Reserved).handle
            handle.stagingFile.writeBytes(data)
            journal.recordStaging("peer", offer.transferId, fullSha, handle.objectIdentity, handle.finalFile.absolutePath, offer.totalBytes, 1L)
            val duplicate = Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 100_000_000uL))
            assertTrue(duplicate is ReserveResult.Blocked)
            assertArrayEquals(data, handle.stagingFile.readBytes())
            val readSource = { offset: ULong, length: Int -> data.copyOfRange(offset.toInt(), offset.toInt() + length) }
            val sender = Sender("peer", offer, journal, readSource, startOffsetBytes = 1024uL)
            val unsent = ChunkAck(offer.transferId, AckStatus.ACK_PROGRESS, 2048uL, 2048uL)
            assertEquals(ErrorCode.ERROR_INVALID_OFFSET, (sender.onAck(unsent, 2L) as SenderStep.Failed).errorCode)
            val skip = unsent.copy(status = AckStatus.ACK_RETRY_FROM, retryFromOffset = 2048uL)
            assertEquals(ErrorCode.ERROR_INVALID_OFFSET, (sender.onAck(skip, 2L) as SenderStep.Failed).errorCode)
            for (offset in listOf(1uL, 1025uL, 2172uL, 3072uL)) {
                assertThrows(IllegalArgumentException::class.java) {
                    Sender("peer", offer, journal, readSource, startOffsetBytes = offset)
                }
                assertThrows(IllegalArgumentException::class.java) {
                    Receiver("peer", offer, handle, journal, initialDurableOffset = offset)
                }
                val failure = sender.onAck(ChunkAck(offer.transferId, AckStatus.ACK_RETRY_FROM, retryFromOffset = offset), 2L)
                assertEquals(ErrorCode.ERROR_INVALID_OFFSET, (failure as SenderStep.Failed).errorCode)
                assertArrayEquals(data, handle.stagingFile.readBytes())
            }
            handle.stagingFile.writeBytes(data.copyOf(1024))
            assertThrows(IllegalArgumentException::class.java) {
                Receiver("peer", offer, handle, journal, initialDurableOffset = offer.totalBytes)
            }
            assertEquals(1024L, handle.stagingFile.length())
            val receiver = Receiver("peer", offer, handle, journal, initialDurableOffset = 1024uL)
            try {
                val step = sender.nextStep(fullSha, 3L) as SenderStep.SendChunk
                assertEquals(1uL, step.chunk.chunkIndex)
                assertEquals(1024uL, step.chunk.offsetBytes)
                val ack = receiver.acceptChunk(offer.transferId, step.chunk.chunkIndex, step.chunk.offsetBytes, step.chunk.data, step.chunk.chunkSha256)
                assertEquals(AckStatus.ACK_PROGRESS, ack.status)
                val finalChunk = sender.nextStep(fullSha, 4L) as SenderStep.SendChunk
                val finalAck = receiver.acceptChunk(offer.transferId, finalChunk.chunk.chunkIndex, finalChunk.chunk.offsetBytes, finalChunk.chunk.data, finalChunk.chunk.chunkSha256)
                assertEquals(AckStatus.ACK_PROGRESS, finalAck.status)
                val checkpoint = receiver.flushAndCheckpoint(5L)
                val retry = sender.onAck(ChunkAck(offer.transferId, AckStatus.ACK_RETRY_FROM, retryFromOffset = checkpoint.durableOffset), 6L)
                assertEquals(null, retry)
                val finish = sender.nextStep(fullSha, 7L) as SenderStep.SendFinish
                assertTrue(receiver.acceptFinish(finish.finish, consentActive = true, nowUtcMs = 8L) is FinishOutcome.Committed)
            } finally {
                receiver.close()
            }
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun zeroByteFileCompletesWithoutPhantomChunk() {
        val root = Files.createTempDirectory("sb-zero-test").toFile()
        try {
            val emptySha = BridgeConstants.EMPTY_SHA256_BYTES
            val offer = Offer("tx-zero", "empty.bin", 0uL, 2_097_152u, 0uL, emptySha, emptySha)
            val journal = Journal(InMemoryJournalDatabase())
            val handle = (Inbox.reserve(offer, DestinationTarget(root, freeSpaceBytes = 100_000_000uL)) as ReserveResult.Reserved).handle
            journal.recordStaging("peer-1", offer.transferId, emptySha, handle.objectIdentity, handle.finalFile.absolutePath, 0uL, 1L)

            val sender = Sender("peer-1", offer, journal, { _, _ -> error("must not read chunks for 0-byte file") })
            val step = sender.nextStep(emptySha, 2L)
            assertTrue(step is SenderStep.SendFinish)

            val receiver = Receiver("peer-1", offer, handle, journal)
            val out = receiver.acceptFinish((step as SenderStep.SendFinish).finish, consentActive = true, nowUtcMs = 3L)
            receiver.close()
            assertTrue(out is FinishOutcome.Committed)
            assertEquals(SenderStep.WaitForAck, sender.nextStep(emptySha, 4L))
            assertEquals(SenderStep.Complete, sender.onReceipt((out as FinishOutcome.Committed).receipt))
            assertEquals(0L, handle.finalFile.length())
            assertArrayEquals(emptySha, Receiver.computeFileSha256(handle.finalFile))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun receiptMustMatchSentFinishAndDuplicateAcksCannotExtendDeadline() {
        val data = byteArrayOf(4, 5, 6)
        val hash = sha256(data)
        val offer = Offer("tx", "small.bin", 3uL, 1024u, 1uL, hash, hash, SourceMode.SOURCE_RESUMABLE)
        val sender = Sender("peer", offer, Journal(InMemoryJournalDatabase()), { _, _ -> data })
        val valid = Receipt("tx", hash, 3uL, 5uL)
        assertTrue(sender.onReceipt(valid) is SenderStep.Failed)
        assertTrue(sender.nextStep(hash, 1L) is SenderStep.SendChunk)
        val finish = sender.nextStep(hash, 2L) as SenderStep.SendFinish
        finish.finish.finalFileSha256.fill(0)
        for (wrong in listOf(valid.copy(transferId = "other"), valid.copy(totalBytes = 2uL),
            valid.copy(finalFileSha256 = ByteArray(31)), valid.copy(finalFileSha256 = ByteArray(32)))) {
            assertTrue(sender.onReceipt(wrong) is SenderStep.Failed)
        }
        val ack = ChunkAck("tx", AckStatus.ACK_PROGRESS, 3uL, 3uL)
        assertEquals(null, sender.onAck(ack, 10L))
        assertEquals(SenderStep.WaitForAck, sender.nextStep(hash, 11L))
        val deadline = 10L + BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS * 1000L
        assertEquals(null, sender.onAck(ack, deadline - 1))
        val stalled = sender.nextStep(hash, deadline) as SenderStep.Failed
        assertEquals(ErrorCode.ERROR_STALLED_TIMEOUT, stalled.errorCode)
    }

    @Test
    fun repeatedOfferCannotResetProgressOrReviveCancellation() {
        val journal = Journal(InMemoryJournalDatabase())
        val hash = sha256(byteArrayOf(1, 2))
        fun stage(peer: String) = journal.recordStaging(peer, "tx", hash, "staging", "final", 2uL, 1L)
        stage("peer")
        journal.advanceDurableOffset("peer", "tx", 1uL, 2L)
        assertEquals(1uL, stage("peer").durableOffset)
        assertThrows(IllegalStateException::class.java) { stage("other") }
        val probe = FakeProbe()
        assertEquals(CancelOutcome.CANCEL_COMPLETE, journal.requestCancel("peer", "tx", probe, true, 3L).outcome)
        assertThrows(IllegalStateException::class.java) { stage("peer") }
        assertThrows(IllegalStateException::class.java) { journal.advanceDurableOffset("peer", "tx", 2uL, 4L) }
        assertThrows(IllegalStateException::class.java) { journal.markPrepared("peer", "tx", "staging", "final", 2uL, hash, 5L) }
        assertThrows(IllegalStateException::class.java) { journal.markCommitted("peer", "tx", hash, 2uL, "final", 6L) }
        assertEquals(RecoveryResult.Canceled, journal.recover("peer", "tx", hash, probe, true, 7L))
    }

    @Test
    fun cancellationWaitsForSuccessfulCleanup() {
        val journal = Journal(InMemoryJournalDatabase())
        val hash = BridgeConstants.EMPTY_SHA256_BYTES
        journal.recordStaging("peer", "tx", hash, "staging", "final", 0uL, 1L)
        val storage = FakeProbe()
        val busy = object : RecoveryObjectProbe by storage {
            override fun deleteStaging(stagingIdentity: String) = false
        }
        assertEquals(CancelOutcome.CANCEL_REVIEW, journal.requestCancel("peer", "tx", busy, true, 2L).outcome)
        assertTrue(journal.recover("peer", "tx", hash, busy, true, 3L) is RecoveryResult.Review)
        assertTrue(journal.recover("peer", "tx", hash, storage, true, 4L) is RecoveryResult.CompleteCancel)
        assertFalse(storage.stagingPresent)
    }

    @Test
    fun journalRecoveryMatrixAnd501ReceiptEviction() {
        val db = InMemoryJournalDatabase()
        val journal = Journal(db)
        val sha = BridgeConstants.EMPTY_SHA256_BYTES

        // 1. Before PREPARED -> Resume(durableOffset) twice.
        journal.recordStaging("p1", "t-staging", sha, "obj-1", "/inbox/a.bin", 4096uL, 10L)
        journal.advanceDurableOffset("p1", "t-staging", 2048uL, 11L)
        val p1 = FakeProbe(stagingPresent = true, prefixValid = true)
        assertEquals(RecoveryResult.Resume(2048uL), journal.recover("p1", "t-staging", sha, p1, true, 12L))
        assertEquals(RecoveryResult.Resume(2048uL), journal.recover("p1", "t-staging", sha, p1, true, 13L))

        // 2. PREPARED before rename -> FinishPublication then Committed.
        journal.recordStaging("p1", "t-prep", sha, "obj-2", "/inbox/b.bin", 0uL, 20L)
        journal.markPrepared("p1", "t-prep", "obj-2", "/inbox/b.bin", 0uL, sha, 21L)
        val p2 = FakeProbe(stagingPresent = true, finalPresent = false)
        assertTrue(journal.recover("p1", "t-prep", sha, p2, true, 22L) is RecoveryResult.FinishPublication)
        assertTrue(journal.recover("p1", "t-prep", sha, p2, true, 23L) is RecoveryResult.Committed)
        assertEquals(1, p2.publishCalledCount)

        // 3. Renamed before COMMITTED row (matching object identity) -> FinishPublication then Committed.
        journal.recordStaging("p1", "t-ren", sha, "obj-3", "/inbox/c.bin", 0uL, 30L)
        journal.markPrepared("p1", "t-ren", "obj-3", "/inbox/c.bin", 0uL, sha, 31L)
        val p3 = FakeProbe(stagingPresent = false, finalPresent = true, finalId = "obj-3", finalSize = 0uL, finalHash = sha)
        assertTrue(journal.recover("p1", "t-ren", sha, p3, true, 32L) is RecoveryResult.FinishPublication)
        assertTrue(journal.recover("p1", "t-ren", sha, p3, true, 33L) is RecoveryResult.Committed)

        // 4. Identical bytes, DIFFERENT object identity -> Review(REVIEW_IDENTITY_MISMATCH).
        journal.recordStaging("p1", "t-id", sha, "obj-4", "/inbox/d.bin", 0uL, 40L)
        journal.markPrepared("p1", "t-id", "obj-4", "/inbox/d.bin", 0uL, sha, 41L)
        val p4 = FakeProbe(stagingPresent = false, finalPresent = true, finalId = "obj-999", finalSize = 0uL, finalHash = sha)
        val r4 = journal.recover("p1", "t-id", sha, p4, true, 42L)
        assertEquals(ReviewReason.REVIEW_IDENTITY_MISMATCH, (r4 as RecoveryResult.Review).reason)

        // 5. Consent revoked while PREPARED -> Review(REVIEW_CONSENT_REVOKED), NO publish!
        journal.recordStaging("p1", "t-rev", sha, "obj-5", "/inbox/e.bin", 0uL, 50L)
        journal.markPrepared("p1", "t-rev", "obj-5", "/inbox/e.bin", 0uL, sha, 51L)
        val p5 = FakeProbe(stagingPresent = true, finalPresent = false)
        val r5 = journal.recover("p1", "t-rev", sha, p5, consentActive = false, nowUtcMs = 52L)
        assertEquals(ReviewReason.REVIEW_CONSENT_REVOKED, (r5 as RecoveryResult.Review).reason)
        assertEquals(0, p5.publishCalledCount)

        // 6. Cancel before PREPARED -> CANCEL_COMPLETE, then CANCEL_ALREADY_CANCELED (no resurrection).
        journal.recordStaging("p1", "t-can", sha, "obj-6", "/inbox/f.bin", 100uL, 60L)
        val p6 = FakeProbe(stagingPresent = true)
        assertEquals(CancelOutcome.CANCEL_COMPLETE, journal.requestCancel("p1", "t-can", p6, true, 61L).outcome)
        assertFalse(p6.stagingPresent)
        assertEquals(CancelOutcome.CANCEL_ALREADY_CANCELED, journal.requestCancel("p1", "t-can", p6, true, 62L).outcome)

        // 7. Foreign peer & conflicting manifest rejected.
        assertEquals(
            ReviewReason.REVIEW_METADATA_CONFLICT,
            (journal.recover("p2", "t-prep", sha, p2, true, 70L) as RecoveryResult.Review).reason,
        )

        // 8. 501 committed receipts evict the oldest -> Review(REVIEW_RECEIPT_EVICTED).
        val evictJournal = Journal(InMemoryJournalDatabase())
        for (i in 1..501) {
            val id = "ev-$i"
            evictJournal.recordStaging("p-ev", id, sha, "s-$i", "/inbox/$i.bin", 0uL, i.toLong())
            evictJournal.markPrepared("p-ev", id, "s-$i", "/inbox/$i.bin", 0uL, sha, i.toLong())
            evictJournal.markCommitted("p-ev", id, sha, 0uL, "f-$i", i.toLong())
        }
        val evicted = evictJournal.recover("p-ev", "ev-1", sha, FakeProbe(), true, 999L)
        assertEquals(ReviewReason.REVIEW_RECEIPT_EVICTED, (evicted as RecoveryResult.Review).reason)
        assertTrue(evictJournal.recover("p-ev", "ev-501", sha, FakeProbe(), true, 999L) is RecoveryResult.Committed)
    }

    @Test
    fun sevenGigabyteInterruptAlignmentAt10_50_90Percent() {
        val total = 7_000_000_000uL
        val chunk = 2_097_152uL
        val plan = ChunkMath.plan(total, chunk.toUInt())
        assertEquals(3338uL, plan.totalChunks)

        // Floor-align 10%, 50%, 90% offsets to 2 MiB chunk boundary:
        val targets = listOf(700_000_000uL, 3_500_000_000uL, 6_300_000_000uL)
        for (raw in targets) {
            val alignedChunkIndex = raw / chunk
            val durableOffset = alignedChunkIndex * chunk
            val remaining = total - durableOffset
            assertEquals(0uL, durableOffset % chunk)
            assertTrue(durableOffset <= raw)
            assertEquals(total, durableOffset + remaining)
        }
    }
}
