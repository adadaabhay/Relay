package dev.silentbridge.probe.storage

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import dev.silentbridge.probe.core.CheckpointMath
import dev.silentbridge.probe.core.DeterministicGenerator
import dev.silentbridge.probe.core.Sha256Helper
import dev.silentbridge.probe.core.StageEvent
import dev.silentbridge.probe.core.StageSnapshot
import dev.silentbridge.probe.core.StageState
import dev.silentbridge.probe.core.StagingStateMachine
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.UUID

/**
 * G0 0.2 Storage Probe supporting app-private staging/rename and MediaStore pending comparison.
 * Measures write, flush, hash, and publish timings separately and asserts zero untracked staging.
 */
class StorageProbeRunner(
    private val context: Context,
    private val baseDirOverride: File? = null,
) {
    enum class StoragePath {
        APP_PRIVATE,
        MEDIA_STORE_PENDING,
    }

    enum class Outcome {
        PASS,
        FAIL,
        BLOCKED,
        CANCELED,
    }

    data class StorageProbeReport(
        val testName: String,
        val storagePath: StoragePath,
        val outcome: Outcome,
        val finalState: StageState,
        val requestedBytes: Long,
        val checkpointOffsetBytes: Long,
        val reopenedBytesVerified: Long,
        val publishedBytes: Long,
        val expectedSha256Hex: String?,
        val observedSha256Hex: String?,
        val hashMatched: Boolean,
        val publishedRef: String?,
        val untrackedStagingCount: Int,
        val untrackedStagingEntries: List<String>,
        val writeNanos: Long,
        val resumeWriteNanos: Long,
        val flushNanos: Long,
        val hashNanos: Long,
        val publishNanos: Long,
        val totalNanos: Long,
        val detail: String,
    )

    private val rootDir: File
        get() = baseDirOverride ?: context.getExternalFilesDir(null) ?: context.filesDir

    private val stagingDir: File
        get() = File(rootDir, "probe_staging").apply { mkdirs() }

    private val publishedDir: File
        get() = File(rootDir, "probe_published").apply { mkdirs() }

    private val checkpointMetaDir: File
        get() = File(context.filesDir, "probe_checkpoints").apply { mkdirs() }

    fun availableSpaceBytes(dir: File): Long {
        val existing = generateSequence(dir) { it.parentFile }.firstOrNull { it.exists() } ?: return -1L
        return try {
            StatFs(existing.absolutePath).availableBytes
        } catch (_: IllegalArgumentException) {
            -1L
        }
    }

    fun runWriteCheckpointPublish(
        storagePath: StoragePath,
        totalBytes: Long = DeterministicGenerator.G0_FILE_SIZE_BYTES,
        chunkSizeBytes: Int = DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES,
        expectedSha256Override: String? = null,
        cleanupPublishedAfterVerify: Boolean = true,
        onProgress: (offsetBytes: Long, totalBytes: Long, phase: String) -> Unit = { _, _, _ -> },
    ): StorageProbeReport = when (storagePath) {
        StoragePath.APP_PRIVATE -> runAppPrivateProbe(
            totalBytes = totalBytes,
            chunkSizeBytes = chunkSizeBytes,
            expectedSha256Override = expectedSha256Override,
            cleanupPublishedAfterVerify = cleanupPublishedAfterVerify,
            onProgress = onProgress,
        )
        StoragePath.MEDIA_STORE_PENDING -> runMediaStorePendingProbe(
            totalBytes = totalBytes,
            chunkSizeBytes = chunkSizeBytes,
            expectedSha256Override = expectedSha256Override,
            cleanupPublishedAfterVerify = cleanupPublishedAfterVerify,
            onProgress = onProgress,
        )
    }

    private fun runAppPrivateProbe(
        totalBytes: Long,
        chunkSizeBytes: Int,
        expectedSha256Override: String?,
        cleanupPublishedAfterVerify: Boolean,
        onProgress: (Long, Long, String) -> Unit,
    ): StorageProbeReport {
        val tStart = System.nanoTime()
        val transferId = "g0-${UUID.randomUUID().toString().take(8)}"
        val stagingFile = File(stagingDir, "$transferId.part")
        val finalFile = File(publishedDir, "$transferId.bin")
        val checkpointFile = File(checkpointMetaDir, "$transferId.chk")
        val safetyMargin = 64L * 1024L * 1024L
        var state = StagingStateMachine.transition(
            StageSnapshot(),
            StageEvent.Start(transferId, stagingFile.name),
        )

        var writeNanos = 0L
        var resumeWriteNanos = 0L
        var flushNanos = 0L
        var hashNanos = 0L
        var publishNanos = 0L
        var checkpointOffset = 0L
        var reopenedVerified = 0L

        try {
            // Preflight space check (F09).
            val available = availableSpaceBytes(stagingDir)
            if (available < totalBytes + safetyMargin) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.PreflightFailed("Insufficient space: available=$available, required=${totalBytes + safetyMargin}"),
                )
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.BLOCKED,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = 0L,
                    reopenedVerified = 0L,
                    publishedBytes = 0L,
                    expectedSha256 = null,
                    observedSha256 = null,
                    publishedRef = null,
                    writeNanos = 0L,
                    resumeWriteNanos = 0L,
                    flushNanos = 0L,
                    hashNanos = 0L,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Preflight failed",
                )
            }
            state = StagingStateMachine.transition(state, StageEvent.PreflightPassed)

            checkpointOffset = CheckpointMath.checkpointBeyondHalfway(totalBytes, chunkSizeBytes)
            val buf = ByteArray(chunkSizeBytes)

            // Phase 1: write up to checkpoint strictly beyond halfway.
            val prefixDigest = Sha256Helper.newDigest()
            onProgress(0L, totalBytes, "writing_phase1")
            FileOutputStream(stagingFile).use { fos ->
                var offset = 0L
                while (offset < checkpointOffset) {
                    val len = minOf(buf.size.toLong(), checkpointOffset - offset).toInt()
                    DeterministicGenerator.fill(buf, 0, offset, len)
                    prefixDigest.update(buf, 0, len)
                    val w0 = System.nanoTime()
                    fos.write(buf, 0, len)
                    writeNanos += System.nanoTime() - w0
                    offset += len.toLong()
                    state = StagingStateMachine.transition(state, StageEvent.BytesWritten(offset))
                    onProgress(offset, totalBytes, "writing_phase1")
                }
                val f0 = System.nanoTime()
                fos.flush()
                fos.fd.sync()
                flushNanos += System.nanoTime() - f0
            }

            // Persist durable checkpoint metadata (incl. prefix SHA-256) before closing/reopening (F11).
            val prefixSha256Hex = Sha256Helper.toHex(prefixDigest.digest())
            writeCheckpointMeta(checkpointFile, transferId, checkpointOffset, prefixSha256Hex)
            state = StagingStateMachine.transition(state, StageEvent.CheckpointSaved(checkpointOffset))
            state = StagingStateMachine.transition(state, StageEvent.PauseForReopen)

            // Phase 2: reopen, validate persisted length and prefix SHA-256 against durable checkpoint.
            val checkpointMeta = readCheckpointMeta(checkpointFile)
            val persistedOffset = checkpointMeta.offsetBytes
            val actualLen = stagingFile.length()
            val decision = CheckpointMath.validateResume(persistedOffset, actualLen, totalBytes)
            if (decision !is CheckpointMath.ResumeDecision.ResumeFrom &&
                decision !is CheckpointMath.ResumeDecision.Complete
            ) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.CorruptionDetected("Resume check failed: $decision"),
                )
                stagingFile.delete()
                checkpointFile.delete()
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.FAIL,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = checkpointOffset,
                    reopenedVerified = actualLen,
                    publishedBytes = 0L,
                    expectedSha256 = null,
                    observedSha256 = null,
                    publishedRef = null,
                    writeNanos = writeNanos,
                    resumeWriteNanos = 0L,
                    flushNanos = flushNanos,
                    hashNanos = 0L,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Resume validation failed",
                )
            }
            val ph0 = System.nanoTime()
            val (prefixReadLen, reopenedPrefixHash) = Sha256Helper.hashFile(
                stagingFile,
                maxBytes = persistedOffset,
                bufferSize = chunkSizeBytes,
            )
            hashNanos += System.nanoTime() - ph0
            if (prefixReadLen != persistedOffset ||
                !Sha256Helper.equalsConstantTimeHex(reopenedPrefixHash, checkpointMeta.prefixSha256Hex)
            ) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.CorruptionDetected(
                        "Prefix SHA-256 mismatch on reopen: read=$prefixReadLen/$persistedOffset",
                    ),
                )
                stagingFile.delete()
                checkpointFile.delete()
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.FAIL,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = checkpointOffset,
                    reopenedVerified = prefixReadLen,
                    publishedBytes = 0L,
                    expectedSha256 = checkpointMeta.prefixSha256Hex,
                    observedSha256 = reopenedPrefixHash,
                    publishedRef = null,
                    writeNanos = writeNanos,
                    resumeWriteNanos = 0L,
                    flushNanos = flushNanos,
                    hashNanos = hashNanos,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Prefix SHA-256 mismatch on reopen",
                )
            }
            reopenedVerified = persistedOffset
            state = StagingStateMachine.transition(state, StageEvent.ReopenVerified(reopenedVerified))

            if (reopenedVerified < totalBytes) {
                onProgress(reopenedVerified, totalBytes, "writing_phase2")
                RandomAccessFile(stagingFile, "rw").use { raf ->
                    raf.seek(reopenedVerified)
                    var offset = reopenedVerified
                    while (offset < totalBytes) {
                        val len = minOf(buf.size.toLong(), totalBytes - offset).toInt()
                        DeterministicGenerator.fill(buf, 0, offset, len)
                        val w0 = System.nanoTime()
                        raf.write(buf, 0, len)
                        val elapsed = System.nanoTime() - w0
                        writeNanos += elapsed
                        resumeWriteNanos += elapsed
                        offset += len.toLong()
                        state = StagingStateMachine.transition(state, StageEvent.BytesWritten(offset))
                        onProgress(offset, totalBytes, "writing_phase2")
                    }
                    val f0 = System.nanoTime()
                    raf.fd.sync()
                    flushNanos += System.nanoTime() - f0
                }
            }
            state = StagingStateMachine.transition(state, StageEvent.AllBytesWritten)

            // Phase 3: compute expected SHA-256 independently and hash the staged file before commit.
            onProgress(totalBytes, totalBytes, "hashing_staging")
            val expectedHash = expectedSha256Override ?: Sha256Helper.hashGenerated(totalBytes, chunkSizeBytes)
            val h0 = System.nanoTime()
            val (stagedLen, stagedHash) = Sha256Helper.hashFile(stagingFile, bufferSize = chunkSizeBytes)
            hashNanos += System.nanoTime() - h0
            if (stagedLen != totalBytes || !Sha256Helper.equalsConstantTimeHex(stagedHash, expectedHash)) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.CorruptionDetected("Staging hash/len mismatch: len=$stagedLen/$totalBytes"),
                )
                stagingFile.delete()
                checkpointFile.delete()
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.FAIL,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = checkpointOffset,
                    reopenedVerified = reopenedVerified,
                    publishedBytes = stagedLen,
                    expectedSha256 = expectedHash,
                    observedSha256 = stagedHash,
                    publishedRef = null,
                    writeNanos = writeNanos,
                    resumeWriteNanos = resumeWriteNanos,
                    flushNanos = flushNanos,
                    hashNanos = hashNanos,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Staging digest mismatch",
                )
            }
            state = StagingStateMachine.transition(state, StageEvent.HashVerified(stagedHash))
            state = StagingStateMachine.transition(state, StageEvent.PrepareCommit)

            // Phase 4: atomic same-volume rename (no overwrite - F09).
            // Return FAIL directly so staging + checkpoint are preserved for recovery/review.
            if (finalFile.exists()) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.PublishFailed("Destination already exists: ${finalFile.name}"),
                )
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.FAIL,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = checkpointOffset,
                    reopenedVerified = reopenedVerified,
                    publishedBytes = 0L,
                    expectedSha256 = expectedHash,
                    observedSha256 = stagedHash,
                    publishedRef = null,
                    writeNanos = writeNanos,
                    resumeWriteNanos = resumeWriteNanos,
                    flushNanos = flushNanos,
                    hashNanos = hashNanos,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Destination already exists",
                )
            }
            val p0 = System.nanoTime()
            val renamed = stagingFile.renameTo(finalFile)
            publishNanos = System.nanoTime() - p0
            if (!renamed) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.PublishFailed("Atomic rename failed from ${stagingFile.name} to ${finalFile.name}"),
                )
                stagingFile.delete()
                checkpointFile.delete()
                return buildReport(
                    testName = "storage_app_private",
                    storagePath = StoragePath.APP_PRIVATE,
                    outcome = Outcome.FAIL,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = checkpointOffset,
                    reopenedVerified = reopenedVerified,
                    publishedBytes = 0L,
                    expectedSha256 = expectedHash,
                    observedSha256 = stagedHash,
                    publishedRef = null,
                    writeNanos = writeNanos,
                    resumeWriteNanos = resumeWriteNanos,
                    flushNanos = flushNanos,
                    hashNanos = hashNanos,
                    publishNanos = publishNanos,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Rename failed",
                )
            }
            state = StagingStateMachine.transition(state, StageEvent.PublishSucceeded(finalFile.absolutePath))
            checkpointFile.delete()

            // Phase 5: independent SHA-256 readback over the actual PUBLISHED file.
            onProgress(totalBytes, totalBytes, "verifying_published")
            val vh0 = System.nanoTime()
            val (publishedLen, publishedHash) = Sha256Helper.hashFile(finalFile, bufferSize = chunkSizeBytes)
            hashNanos += System.nanoTime() - vh0
            val matched = publishedLen == totalBytes &&
                Sha256Helper.equalsConstantTimeHex(publishedHash, expectedHash)

            if (cleanupPublishedAfterVerify) {
                finalFile.delete()
            }

            return buildReport(
                testName = "storage_app_private",
                storagePath = StoragePath.APP_PRIVATE,
                outcome = if (matched) Outcome.PASS else Outcome.FAIL,
                state = state,
                requestedBytes = totalBytes,
                checkpointOffset = checkpointOffset,
                reopenedVerified = reopenedVerified,
                publishedBytes = publishedLen,
                expectedSha256 = expectedHash,
                observedSha256 = publishedHash,
                publishedRef = if (cleanupPublishedAfterVerify) "${finalFile.name} (cleaned)" else finalFile.absolutePath,
                writeNanos = writeNanos,
                resumeWriteNanos = resumeWriteNanos,
                flushNanos = flushNanos,
                hashNanos = hashNanos,
                publishNanos = publishNanos,
                totalNanos = System.nanoTime() - tStart,
                detail = if (matched) "App-private publish verified" else "Published file hash mismatch",
            )
        } catch (e: Exception) {
            stagingFile.delete()
            checkpointFile.delete()
            return buildReport(
                testName = "storage_app_private",
                storagePath = StoragePath.APP_PRIVATE,
                outcome = Outcome.FAIL,
                state = state,
                requestedBytes = totalBytes,
                checkpointOffset = checkpointOffset,
                reopenedVerified = reopenedVerified,
                publishedBytes = 0L,
                expectedSha256 = expectedSha256Override,
                observedSha256 = null,
                publishedRef = null,
                writeNanos = writeNanos,
                resumeWriteNanos = resumeWriteNanos,
                flushNanos = flushNanos,
                hashNanos = hashNanos,
                publishNanos = publishNanos,
                totalNanos = System.nanoTime() - tStart,
                detail = "Exception: ${e::class.simpleName}: ${e.message}",
            )
        }
    }

    private fun runMediaStorePendingProbe(
        totalBytes: Long,
        chunkSizeBytes: Int,
        expectedSha256Override: String?,
        cleanupPublishedAfterVerify: Boolean,
        onProgress: (Long, Long, String) -> Unit,
    ): StorageProbeReport {
        val tStart = System.nanoTime()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return buildReport(
                testName = "storage_mediastore_pending",
                storagePath = StoragePath.MEDIA_STORE_PENDING,
                outcome = Outcome.BLOCKED,
                state = StageSnapshot(state = StageState.BLOCKED, reason = "IS_PENDING requires API 29+"),
                requestedBytes = totalBytes,
                checkpointOffset = 0L,
                reopenedVerified = 0L,
                publishedBytes = 0L,
                expectedSha256 = null,
                observedSha256 = null,
                publishedRef = null,
                writeNanos = 0L,
                resumeWriteNanos = 0L,
                flushNanos = 0L,
                hashNanos = 0L,
                publishNanos = 0L,
                totalNanos = System.nanoTime() - tStart,
                detail = "MediaStore IS_PENDING unsupported on API ${Build.VERSION.SDK_INT}; use APP_PRIVATE.",
            )
        }

        val resolver = context.contentResolver
        val transferId = "g0ms-${UUID.randomUUID().toString().take(8)}"
        val displayName = "$transferId.bin"
        val checkpointFile = File(checkpointMetaDir, "$transferId.chk")
        var createdUri: Uri? = null
        var state = StagingStateMachine.transition(
            StageSnapshot(),
            StageEvent.Start(transferId, displayName),
        )

        var writeNanos = 0L
        var resumeWriteNanos = 0L
        var flushNanos = 0L
        var hashNanos = 0L
        var publishNanos = 0L
        var checkpointOffset = 0L
        var reopenedVerified = 0L

        try {
            val externalDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            val available = availableSpaceBytes(externalDir)
            val safetyMargin = 64L * 1024L * 1024L
            if (available in 0L until (totalBytes + safetyMargin)) {
                state = StagingStateMachine.transition(
                    state,
                    StageEvent.PreflightFailed("Insufficient Downloads space: available=$available"),
                )
                return buildReport(
                    testName = "storage_mediastore_pending",
                    storagePath = StoragePath.MEDIA_STORE_PENDING,
                    outcome = Outcome.BLOCKED,
                    state = state,
                    requestedBytes = totalBytes,
                    checkpointOffset = 0L,
                    reopenedVerified = 0L,
                    publishedBytes = 0L,
                    expectedSha256 = null,
                    observedSha256 = null,
                    publishedRef = null,
                    writeNanos = 0L,
                    resumeWriteNanos = 0L,
                    flushNanos = 0L,
                    hashNanos = 0L,
                    publishNanos = 0L,
                    totalNanos = System.nanoTime() - tStart,
                    detail = state.reason ?: "Preflight failed",
                )
            }
            state = StagingStateMachine.transition(state, StageEvent.PreflightPassed)

            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, displayName)
                put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream")
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/SilentBridgeProbe")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            createdUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("MediaStore insert returned null")

            checkpointOffset = CheckpointMath.checkpointBeyondHalfway(totalBytes, chunkSizeBytes)
            val buf = ByteArray(chunkSizeBytes)

            // Phase 1: write up to beyond-halfway checkpoint and sync.
            val prefixDigest = Sha256Helper.newDigest()
            resolver.openFileDescriptor(createdUri, "rw").use { pfd ->
                requireNotNull(pfd) { "openFileDescriptor(rw) returned null on pending item" }
                FileOutputStream(pfd.fileDescriptor).use { fos ->
                    var offset = 0L
                    while (offset < checkpointOffset) {
                        val len = minOf(buf.size.toLong(), checkpointOffset - offset).toInt()
                        DeterministicGenerator.fill(buf, 0, offset, len)
                        prefixDigest.update(buf, 0, len)
                        val w0 = System.nanoTime()
                        fos.write(buf, 0, len)
                        writeNanos += System.nanoTime() - w0
                        offset += len.toLong()
                        onProgress(offset, totalBytes, "ms_writing_phase1")
                    }
                    val f0 = System.nanoTime()
                    fos.flush()
                    fos.fd.sync()
                    flushNanos += System.nanoTime() - f0
                }
            }
            val prefixSha256Hex = Sha256Helper.toHex(prefixDigest.digest())
            writeCheckpointMeta(checkpointFile, transferId, checkpointOffset, prefixSha256Hex)
            state = StagingStateMachine.transition(state, StageEvent.CheckpointSaved(checkpointOffset))
            state = StagingStateMachine.transition(state, StageEvent.PauseForReopen)

            // Phase 2: reopen pending URI via ParcelFileDescriptor "rw" and seek to durable offset.
            val checkpointMeta = readCheckpointMeta(checkpointFile)
            val persistedOffset = checkpointMeta.offsetBytes
            resolver.openFileDescriptor(createdUri, "rw").use { pfd ->
                requireNotNull(pfd) { "openFileDescriptor(rw) returned null on reopen" }
                FileOutputStream(pfd.fileDescriptor).use { fos ->
                    val actualLen = if (pfd.statSize >= 0L) pfd.statSize else fos.channel.size()
                    val decision = CheckpointMath.validateResume(persistedOffset, actualLen, totalBytes)
                    if (decision !is CheckpointMath.ResumeDecision.ResumeFrom &&
                        decision !is CheckpointMath.ResumeDecision.Complete
                    ) {
                        throw IllegalStateException("MediaStore resume validation failed: $decision")
                    }
                    reopenedVerified = persistedOffset
                    state = StagingStateMachine.transition(state, StageEvent.ReopenVerified(reopenedVerified))
                    fos.channel.position(reopenedVerified)
                    var offset = reopenedVerified
                    while (offset < totalBytes) {
                        val len = minOf(buf.size.toLong(), totalBytes - offset).toInt()
                        DeterministicGenerator.fill(buf, 0, offset, len)
                        val w0 = System.nanoTime()
                        fos.write(buf, 0, len)
                        val elapsed = System.nanoTime() - w0
                        writeNanos += elapsed
                        resumeWriteNanos += elapsed
                        offset += len.toLong()
                        onProgress(offset, totalBytes, "ms_writing_phase2")
                    }
                    val f0 = System.nanoTime()
                    fos.flush()
                    fos.fd.sync()
                    flushNanos += System.nanoTime() - f0
                }
            }
            state = StagingStateMachine.transition(state, StageEvent.AllBytesWritten)

            val expectedHash = expectedSha256Override ?: Sha256Helper.hashGenerated(totalBytes, chunkSizeBytes)
            val prePublishHashStart = System.nanoTime()
            val (preLen, preHash) = resolver.openInputStream(createdUri).use { input ->
                requireNotNull(input) { "openInputStream returned null before publish" }
                Sha256Helper.hashStream(input, bufferSize = chunkSizeBytes)
            }
            hashNanos += System.nanoTime() - prePublishHashStart
            if (preLen != totalBytes || !Sha256Helper.equalsConstantTimeHex(preHash, expectedHash)) {
                throw IllegalStateException("MediaStore pre-publish hash/len mismatch: $preLen/$totalBytes")
            }
            state = StagingStateMachine.transition(state, StageEvent.HashVerified(preHash))
            state = StagingStateMachine.transition(state, StageEvent.PrepareCommit)

            // Publish by clearing IS_PENDING = 0.
            val publishValues = ContentValues().apply {
                put(MediaStore.MediaColumns.IS_PENDING, 0)
            }
            val p0 = System.nanoTime()
            val updated = resolver.update(createdUri, publishValues, null, null)
            publishNanos = System.nanoTime() - p0
            if (updated != 1) {
                throw IllegalStateException("MediaStore publish update returned $updated rows")
            }
            state = StagingStateMachine.transition(state, StageEvent.PublishSucceeded(createdUri.toString()))
            checkpointFile.delete()

            // Independently re-hash the published content:// URI.
            val vh0 = System.nanoTime()
            val (pubLen, pubHash) = resolver.openInputStream(createdUri).use { input ->
                requireNotNull(input) { "openInputStream returned null after publish" }
                Sha256Helper.hashStream(input, bufferSize = chunkSizeBytes)
            }
            hashNanos += System.nanoTime() - vh0
            val matched = pubLen == totalBytes && Sha256Helper.equalsConstantTimeHex(pubHash, expectedHash)

            if (cleanupPublishedAfterVerify) {
                resolver.delete(createdUri, null, null)
            }

            return buildReport(
                testName = "storage_mediastore_pending",
                storagePath = StoragePath.MEDIA_STORE_PENDING,
                outcome = if (matched) Outcome.PASS else Outcome.FAIL,
                state = state,
                requestedBytes = totalBytes,
                checkpointOffset = checkpointOffset,
                reopenedVerified = reopenedVerified,
                publishedBytes = pubLen,
                expectedSha256 = expectedHash,
                observedSha256 = pubHash,
                publishedRef = if (cleanupPublishedAfterVerify) "mediastore://$displayName (cleaned)" else createdUri.toString(),
                writeNanos = writeNanos,
                resumeWriteNanos = resumeWriteNanos,
                flushNanos = flushNanos,
                hashNanos = hashNanos,
                publishNanos = publishNanos,
                totalNanos = System.nanoTime() - tStart,
                detail = if (matched) "MediaStore IS_PENDING publish verified" else "MediaStore hash mismatch",
            )
        } catch (e: Exception) {
            if (createdUri != null) {
                runCatching { resolver.delete(createdUri, null, null) }
            }
            checkpointFile.delete()
            return buildReport(
                testName = "storage_mediastore_pending",
                storagePath = StoragePath.MEDIA_STORE_PENDING,
                outcome = Outcome.FAIL,
                state = state,
                requestedBytes = totalBytes,
                checkpointOffset = checkpointOffset,
                reopenedVerified = reopenedVerified,
                publishedBytes = 0L,
                expectedSha256 = expectedSha256Override,
                observedSha256 = null,
                publishedRef = null,
                writeNanos = writeNanos,
                resumeWriteNanos = resumeWriteNanos,
                flushNanos = flushNanos,
                hashNanos = hashNanos,
                publishNanos = publishNanos,
                totalNanos = System.nanoTime() - tStart,
                detail = "Exception: ${e::class.simpleName}: ${e.message}",
            )
        }
    }

    /** Tests explicit Cancel before PREPARED: deletes staging and asserts 0 untracked files. */
    fun runCancelTest(totalBytes: Long = 4L * 1024L * 1024L): StorageProbeReport {
        val tStart = System.nanoTime()
        val transferId = "g0cancel-${UUID.randomUUID().toString().take(8)}"
        val stagingFile = File(stagingDir, "$transferId.part")
        val finalFile = File(publishedDir, "$transferId.bin")
        var state = StagingStateMachine.transition(
            StageSnapshot(),
            StageEvent.Start(transferId, stagingFile.name),
        )
        state = StagingStateMachine.transition(state, StageEvent.PreflightPassed)

        val buf = ByteArray(minOf(totalBytes, DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES.toLong()).toInt())
        val halfBytes = totalBytes / 2L
        FileOutputStream(stagingFile).use { fos ->
            var offset = 0L
            while (offset < halfBytes) {
                val len = minOf(buf.size.toLong(), halfBytes - offset).toInt()
                DeterministicGenerator.fill(buf, 0, offset, len)
                fos.write(buf, 0, len)
                offset += len.toLong()
            }
            fos.fd.sync()
        }
        state = StagingStateMachine.transition(state, StageEvent.CheckpointSaved(halfBytes))

        // Cancel before PREPARED and clean up.
        state = StagingStateMachine.transition(state, StageEvent.RequestCancel)
        val deleted = stagingFile.delete()
        if (deleted || !stagingFile.exists()) {
            state = StagingStateMachine.transition(state, StageEvent.CancelCleanedUp)
        }
        val untracked = StagingStateMachine.findUntrackedStaging(state.trackedStagingPaths, currentStagingEntries())
        val passed = state.state == StageState.CANCELED && !finalFile.exists() && untracked.isEmpty()

        return StorageProbeReport(
            testName = "storage_cancel",
            storagePath = StoragePath.APP_PRIVATE,
            outcome = if (passed) Outcome.PASS else Outcome.FAIL,
            finalState = state.state,
            requestedBytes = totalBytes,
            checkpointOffsetBytes = halfBytes,
            reopenedBytesVerified = 0L,
            publishedBytes = 0L,
            expectedSha256Hex = null,
            observedSha256Hex = null,
            hashMatched = false,
            publishedRef = null,
            untrackedStagingCount = untracked.size,
            untrackedStagingEntries = untracked,
            writeNanos = 0L,
            resumeWriteNanos = 0L,
            flushNanos = 0L,
            hashNanos = 0L,
            publishNanos = 0L,
            totalNanos = System.nanoTime() - tStart,
            detail = if (passed) "Canceled cleanly with 0 final and 0 untracked staging" else "Cancel cleanup incomplete",
        )
    }

    /** Tests a denied/unwritable destination path and confirms BLOCKED with 0 leftover staging. */
    fun runDeniedDestinationTest(): StorageProbeReport {
        val tStart = System.nanoTime()
        val deniedDir = File("/system/silentbridge_probe_denied_nonexistent")
        val transferId = "g0denied-${UUID.randomUUID().toString().take(8)}"
        var state = StagingStateMachine.transition(
            StageSnapshot(),
            StageEvent.Start(transferId, "${deniedDir.absolutePath}/$transferId.part"),
        )
        val targetFile = File(deniedDir, "$transferId.part")
        val writeBlocked = try {
            deniedDir.mkdirs()
            FileOutputStream(targetFile).use { it.write(byteArrayOf(1)) }
            targetFile.delete()
            false
        } catch (_: Exception) {
            true
        }
        state = if (writeBlocked) {
            StagingStateMachine.transition(
                state,
                StageEvent.PreflightFailed("Destination unwritable as expected: ${deniedDir.absolutePath}"),
            )
        } else {
            StagingStateMachine.transition(
                state,
                StageEvent.PublishFailed("Unexpectedly able to write to ${deniedDir.absolutePath}"),
            )
        }
        val untracked = StagingStateMachine.findUntrackedStaging(state.trackedStagingPaths, currentStagingEntries())
        return StorageProbeReport(
            testName = "storage_denied_destination",
            storagePath = StoragePath.APP_PRIVATE,
            outcome = if (writeBlocked && untracked.isEmpty()) Outcome.PASS else Outcome.FAIL,
            finalState = state.state,
            requestedBytes = 1L,
            checkpointOffsetBytes = 0L,
            reopenedBytesVerified = 0L,
            publishedBytes = 0L,
            expectedSha256Hex = null,
            observedSha256Hex = null,
            hashMatched = false,
            publishedRef = null,
            untrackedStagingCount = untracked.size,
            untrackedStagingEntries = untracked,
            writeNanos = 0L,
            resumeWriteNanos = 0L,
            flushNanos = 0L,
            hashNanos = 0L,
            publishNanos = 0L,
            totalNanos = System.nanoTime() - tStart,
            detail = state.reason ?: "Denied destination test completed",
        )
    }

    fun currentStagingEntries(): List<String> =
        stagingDir.list()?.toList().orEmpty().sorted()

    private data class CheckpointMeta(
        val transferId: String,
        val offsetBytes: Long,
        val prefixSha256Hex: String,
    )

    private fun writeCheckpointMeta(
        file: File,
        transferId: String,
        offsetBytes: Long,
        prefixSha256Hex: String,
    ) {
        val tmp = File(file.parentFile, "${file.name}.tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write("$transferId:$offsetBytes:$prefixSha256Hex\n".toByteArray(Charsets.UTF_8))
            fos.fd.sync()
        }
        tmp.renameTo(file)
    }

    private fun readCheckpointMeta(file: File): CheckpointMeta {
        val text = FileInputStream(file).bufferedReader(Charsets.UTF_8).use { it.readText().trim() }
        val parts = text.split(':')
        require(parts.size == 3) { "Corrupt checkpoint metadata" }
        return CheckpointMeta(
            transferId = parts[0],
            offsetBytes = parts[1].toLong(),
            prefixSha256Hex = parts[2],
        )
    }

    private fun buildReport(
        testName: String,
        storagePath: StoragePath,
        outcome: Outcome,
        state: StageSnapshot,
        requestedBytes: Long,
        checkpointOffset: Long,
        reopenedVerified: Long,
        publishedBytes: Long,
        expectedSha256: String?,
        observedSha256: String?,
        publishedRef: String?,
        writeNanos: Long,
        resumeWriteNanos: Long,
        flushNanos: Long,
        hashNanos: Long,
        publishNanos: Long,
        totalNanos: Long,
        detail: String,
    ): StorageProbeReport {
        val untracked = StagingStateMachine.findUntrackedStaging(
            state.trackedStagingPaths,
            currentStagingEntries(),
        )
        return StorageProbeReport(
            testName = testName,
            storagePath = storagePath,
            outcome = outcome,
            finalState = state.state,
            requestedBytes = requestedBytes,
            checkpointOffsetBytes = checkpointOffset,
            reopenedBytesVerified = reopenedVerified,
            publishedBytes = publishedBytes,
            expectedSha256Hex = expectedSha256,
            observedSha256Hex = observedSha256,
            hashMatched = expectedSha256 != null && observedSha256 != null &&
                Sha256Helper.equalsConstantTimeHex(expectedSha256, observedSha256),
            publishedRef = publishedRef,
            untrackedStagingCount = untracked.size,
            untrackedStagingEntries = untracked,
            writeNanos = writeNanos,
            resumeWriteNanos = resumeWriteNanos,
            flushNanos = flushNanos,
            hashNanos = hashNanos,
            publishNanos = publishNanos,
            totalNanos = totalNanos,
            detail = detail,
        )
    }
}
