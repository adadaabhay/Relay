package dev.silentbridge.transfer

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.SourceMode
import java.io.InputStream
import java.security.MessageDigest

/**
 * Source metadata & streaming opener (G2 2.1, F08, F10).
 * Implementations wrap SAF ContentResolver URIs, File objects, or synthetic test streams.
 */
data class SourceDescriptor(
    val displayName: String,
    val sizeBytes: ULong?,
    val lastModifiedUtcMs: Long? = null,
    val isSeekable: Boolean = true,
    val isCloudPlaceholder: Boolean = false,
    val grantActive: Boolean = true,
    val modeHint: SourceMode = SourceMode.SOURCE_RESUMABLE,
    val mimeTypeHint: String = "application/octet-stream",
    val openStream: () -> InputStream,
)

/**
 * Immutable content-identified manifest produced by Source.prepare() for resumable sources.
 * Stores per-chunk SHA-256 digests so content mutations with identical (name, size, mtime)
 * are detected and NEVER silently resumed (F08).
 */
data class SourceManifest(
    val sanitizedDisplayName: String,
    val totalBytes: ULong,
    val chunkBytes: UInt,
    val totalChunks: ULong,
    val chunkDigests: List<ByteArray>,
    val manifestSha256: ByteArray,
    val fileSha256: ByteArray,
    val lastModifiedUtcMs: Long?,
    val mimeTypeHint: String,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is SourceManifest &&
            sanitizedDisplayName == other.sanitizedDisplayName &&
            totalBytes == other.totalBytes &&
            chunkBytes == other.chunkBytes &&
            totalChunks == other.totalChunks &&
            chunkDigests.size == other.chunkDigests.size &&
            chunkDigests.indices.all { chunkDigests[it].contentEquals(other.chunkDigests[it]) } &&
            manifestSha256.contentEquals(other.manifestSha256) &&
            fileSha256.contentEquals(other.fileSha256) &&
            lastModifiedUtcMs == other.lastModifiedUtcMs &&
            mimeTypeHint == other.mimeTypeHint)

    override fun hashCode(): Int {
        var r = sanitizedDisplayName.hashCode()
        r = 31 * r + totalBytes.hashCode()
        r = 31 * r + chunkBytes.hashCode()
        r = 31 * r + totalChunks.hashCode()
        r = 31 * r + manifestSha256.contentHashCode()
        r = 31 * r + fileSha256.contentHashCode()
        r = 31 * r + (lastModifiedUtcMs?.hashCode() ?: 0)
        r = 31 * r + mimeTypeHint.hashCode()
        return r
    }
}

sealed interface PrepareResult {
    data class Resumable(val manifest: SourceManifest) : PrepareResult

    data class RestartOnly(
        val sanitizedDisplayName: String,
        val knownSizeBytes: ULong?,
        val limitRequiredBytes: ULong,
        val reason: String,
    ) : PrepareResult

    data class Blocked(
        val errorCode: ErrorCode,
        val reason: String,
    ) : PrepareResult
}

sealed interface PrefixCheckResult {
    data object Match : PrefixCheckResult

    data class Changed(
        val chunkIndex: ULong,
        val reason: String,
    ) : PrefixCheckResult

    data class Blocked(
        val errorCode: ErrorCode,
        val reason: String,
    ) : PrefixCheckResult
}

object Source {

    private const val MAX_DISPLAY_NAME_UTF8_BYTES = 255
    private const val READ_BUFFER_BYTES = 64 * 1024

    /**
     * G2 2.1 contract:
     * prepare(source) -> Resumable(manifest) | RestartOnly(limitRequired) | Blocked(reason)
     */
    fun prepare(
        source: SourceDescriptor,
        chunkBytes: UInt = BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt(),
        resumeLimitBytes: ULong? = null,
    ): PrepareResult {
        if (!source.grantActive) {
            return PrepareResult.Blocked(ErrorCode.ERROR_GRANT_DENIED, "source read grant is inactive or expired")
        }
        if (source.isCloudPlaceholder) {
            return PrepareResult.Blocked(ErrorCode.ERROR_SOURCE_CHANGED, "cloud placeholder cannot be silently fetched")
        }
        if (chunkBytes == 0u || chunkBytes > BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt()) {
            return PrepareResult.Blocked(ErrorCode.ERROR_INVALID_LIMITS, "invalid chunkBytes=$chunkBytes")
        }

        val cleanName = sanitizeDisplayName(source.displayName)
        if (cleanName.isEmpty()) {
            return PrepareResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "source display name is empty after sanitization")
        }

        // Non-seekable pipes, unknown sizes, or explicit RESTART_ONLY sources must enforce user limit.
        val mustRestartOnly = !source.isSeekable ||
            source.sizeBytes == null ||
            source.modeHint == SourceMode.SOURCE_RESTART_ONLY
        if (mustRestartOnly) {
            val limit = resumeLimitBytes
                ?: return PrepareResult.Blocked(
                    ErrorCode.ERROR_QUOTA_EXCEEDED,
                    "restart-only source requires an explicit user byte limit",
                )
            if (source.sizeBytes != null && source.sizeBytes > limit) {
                return PrepareResult.Blocked(
                    ErrorCode.ERROR_QUOTA_EXCEEDED,
                    "source size ${source.sizeBytes} exceeds restart-only limit $limit",
                )
            }
            val reason = when {
                !source.isSeekable -> "non-seekable source stream"
                source.sizeBytes == null -> "unknown source byte length"
                else -> "explicit restart-only source mode"
            }
            return PrepareResult.RestartOnly(
                sanitizedDisplayName = cleanName,
                knownSizeBytes = source.sizeBytes,
                limitRequiredBytes = limit,
                reason = reason,
            )
        }

        val expectedSize = source.sizeBytes!!
        if (expectedSize == 0uL) {
            return PrepareResult.Resumable(
                SourceManifest(
                    sanitizedDisplayName = cleanName,
                    totalBytes = 0uL,
                    chunkBytes = chunkBytes,
                    totalChunks = 0uL,
                    chunkDigests = emptyList(),
                    manifestSha256 = BridgeConstants.EMPTY_SHA256_BYTES.copyOf(),
                    fileSha256 = BridgeConstants.EMPTY_SHA256_BYTES.copyOf(),
                    lastModifiedUtcMs = source.lastModifiedUtcMs,
                    mimeTypeHint = source.mimeTypeHint,
                ),
            )
        }

        val fileMd = MessageDigest.getInstance("SHA-256")
        val manifestMd = MessageDigest.getInstance("SHA-256")
        val chunkMd = MessageDigest.getInstance("SHA-256")
        val chunkDigests = ArrayList<ByteArray>()
        val scratch = ByteArray(minOf(READ_BUFFER_BYTES, chunkBytes.toInt()))
        var totalRead = 0uL
        var bytesInChunk = 0L
        val chunkCap = chunkBytes.toLong()

        try {
            source.openStream().use { input ->
                while (true) {
                    val remainingInChunk = (chunkCap - bytesInChunk).toInt()
                    val toRead = minOf(scratch.size, remainingInChunk)
                    val n = input.read(scratch, 0, toRead)
                    if (n < 0) break
                    if (n == 0) continue
                    fileMd.update(scratch, 0, n)
                    chunkMd.update(scratch, 0, n)
                    bytesInChunk += n
                    totalRead += n.toULong()

                    if (bytesInChunk == chunkCap) {
                        val digest = chunkMd.digest()
                        chunkDigests.add(digest)
                        manifestMd.update(digest)
                        bytesInChunk = 0L
                    }
                }
            }
        } catch (e: Exception) {
            return PrepareResult.Blocked(ErrorCode.ERROR_SOURCE_CHANGED, "failed reading source: ${e.message}")
        }

        if (bytesInChunk > 0L) {
            val digest = chunkMd.digest()
            chunkDigests.add(digest)
            manifestMd.update(digest)
        }

        if (totalRead != expectedSize) {
            return PrepareResult.Blocked(
                ErrorCode.ERROR_SOURCE_CHANGED,
                "source length changed during prepare: expected=$expectedSize actual=$totalRead",
            )
        }

        val plan = ChunkMath.plan(totalRead, chunkBytes)
        return PrepareResult.Resumable(
            SourceManifest(
                sanitizedDisplayName = cleanName,
                totalBytes = plan.totalBytes,
                chunkBytes = plan.chunkBytes,
                totalChunks = plan.totalChunks,
                chunkDigests = chunkDigests,
                manifestSha256 = manifestMd.digest(),
                fileSha256 = fileMd.digest(),
                lastModifiedUtcMs = source.lastModifiedUtcMs,
                mimeTypeHint = source.mimeTypeHint,
            ),
        )
    }

    /**
     * Re-validates a resumable source against an expected manifest across the ENTIRE file
     * (catches mutations both in the prefix AND after a checkpoint with identical name/size/mtime).
     */
    fun verifyResumableSource(
        source: SourceDescriptor,
        expectedManifest: SourceManifest,
        resumeLimitBytes: ULong? = null,
    ): PrepareResult {
        return when (val fresh = prepare(source, expectedManifest.chunkBytes, resumeLimitBytes)) {
            is PrepareResult.Resumable -> {
                val matches = fresh.manifest.totalBytes == expectedManifest.totalBytes &&
                    fresh.manifest.totalChunks == expectedManifest.totalChunks &&
                    MessageDigest.isEqual(fresh.manifest.manifestSha256, expectedManifest.manifestSha256) &&
                    MessageDigest.isEqual(fresh.manifest.fileSha256, expectedManifest.fileSha256)
                if (matches) {
                    fresh
                } else {
                    PrepareResult.Blocked(
                        ErrorCode.ERROR_SOURCE_CHANGED,
                        "source content fingerprint differs from expected manifest",
                    )
                }
            }
            else -> fresh
        }
    }

    /**
     * Verifies that a resumable source's bytes still match the recorded per-chunk SHA-256
     * digests up to [upToOffset] (detects same name/size/mtime content edits, F08).
     */
    fun verifyResumablePrefix(
        source: SourceDescriptor,
        expectedManifest: SourceManifest,
        upToOffset: ULong,
    ): PrefixCheckResult {
        if (!source.grantActive) {
            return PrefixCheckResult.Blocked(ErrorCode.ERROR_GRANT_DENIED, "source read grant revoked")
        }
        if (source.isCloudPlaceholder) {
            return PrefixCheckResult.Blocked(ErrorCode.ERROR_SOURCE_CHANGED, "cloud placeholder unavailable")
        }
        if (source.sizeBytes == null || source.sizeBytes != expectedManifest.totalBytes) {
            return PrefixCheckResult.Changed(0uL, "source size changed: expected=${expectedManifest.totalBytes} actual=${source.sizeBytes}")
        }
        if (upToOffset == 0uL) {
            return PrefixCheckResult.Match
        }
        if (upToOffset > expectedManifest.totalBytes) {
            return PrefixCheckResult.Changed(0uL, "offset $upToOffset exceeds manifest total ${expectedManifest.totalBytes}")
        }

        val chunkCap = expectedManifest.chunkBytes.toLong()
        val chunkMd = MessageDigest.getInstance("SHA-256")
        val scratch = ByteArray(minOf(READ_BUFFER_BYTES, chunkCap.toInt()))
        var consumed = 0uL
        var chunkIndex = 0uL
        var bytesInChunk = 0L

        return try {
            source.openStream().use { input ->
                while (consumed < upToOffset) {
                    val leftOverall = upToOffset - consumed
                    val leftInChunk = (chunkCap - bytesInChunk).toULong()
                    val toRead = minOf(scratch.size.toULong(), minOf(leftOverall, leftInChunk)).toInt()
                    val n = input.read(scratch, 0, toRead)
                    if (n < 0) {
                        return PrefixCheckResult.Changed(chunkIndex, "unexpected EOF at $consumed < $upToOffset")
                    }
                    if (n == 0) continue
                    chunkMd.update(scratch, 0, n)
                    consumed += n.toULong()
                    bytesInChunk += n

                    val expectedLenForChunk = minOf(
                        expectedManifest.chunkBytes.toULong(),
                        expectedManifest.totalBytes - (chunkIndex * expectedManifest.chunkBytes.toULong()),
                    )
                    if (bytesInChunk.toULong() == expectedLenForChunk) {
                        val actualDigest = chunkMd.digest()
                        val idxInt = chunkIndex.toInt()
                        if (idxInt >= expectedManifest.chunkDigests.size ||
                            !MessageDigest.isEqual(actualDigest, expectedManifest.chunkDigests[idxInt])
                        ) {
                            return PrefixCheckResult.Changed(chunkIndex, "chunk $chunkIndex digest mismatch (content changed)")
                        }
                        chunkIndex += 1uL
                        bytesInChunk = 0L
                    }
                }
            }
            PrefixCheckResult.Match
        } catch (e: Exception) {
            PrefixCheckResult.Blocked(ErrorCode.ERROR_SOURCE_CHANGED, "failed verifying prefix: ${e.message}")
        }
    }

    /**
     * Treats external display names as untrusted: strips directories, BiDi controls,
     * control chars, and NTFS alternate-stream separators.
     */
    fun sanitizeDisplayName(raw: String): String {
        val base = raw.substringAfterLast('/').substringAfterLast('\\')
        val filtered = buildString(base.length) {
            for (ch in base) {
                val code = ch.code
                val isBidi = code in 0x202A..0x202E ||
                    code in 0x2066..0x2069 ||
                    code == 0x200E ||
                    code == 0x200F
                val isControl = code < 0x20 || code == 0x7F
                val isUnsafe = ch == ':' || ch == '/' || ch == '\\' || ch == '\u0000'
                if (!isBidi && !isControl && !isUnsafe) {
                    append(ch)
                }
            }
        }.trim().trimEnd('.')

        if (filtered == "." || filtered == ".." || filtered.isEmpty()) return ""
        val utf8 = filtered.toByteArray(Charsets.UTF_8)
        return if (utf8.size <= MAX_DISPLAY_NAME_UTF8_BYTES) {
            filtered
        } else {
            // Trim cleanly on UTF-8 char boundary.
            var end = filtered.length
            while (end > 0 && filtered.substring(0, end).toByteArray(Charsets.UTF_8).size > MAX_DISPLAY_NAME_UTF8_BYTES) {
                end--
            }
            filtered.substring(0, end)
        }
    }
}
