package dev.silentbridge.protocol

/**
 * 64-bit unsigned chunk math and transfer validation (F10).
 * Handles 0-byte files (0 chunks, no phantom chunk) through multi-gigabyte files
 * including 7,000,000,000 bytes (3,338 chunks) with zero 32-bit overflow.
 */
object ChunkMath {

    data class ChunkPlan(
        val totalBytes: ULong,
        val chunkBytes: UInt,
        val totalChunks: ULong,
        val finalChunkOffset: ULong?,
        val finalChunkLength: UInt,
        val digestIndexBytes: ULong,
    )

    data class FinalWindowInfo(
        val trailingChunksInFinalWindow: ULong,
        val finalChunkLength: UInt,
    )

    internal fun resumeChunkIndex(offer: Offer, offset: ULong): ULong? {
        if (offer.chunkBytes !in 1u..BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt() || offset > offer.totalBytes) return null
        if (offset == offer.totalBytes) return plan(offer.totalBytes, offer.chunkBytes).totalChunks
        if (offset % offer.chunkBytes.toULong() != 0uL) return null
        return offset / offer.chunkBytes.toULong()
    }

    fun plan(totalBytes: ULong, chunkBytes: UInt): ChunkPlan {
        require(chunkBytes > 0u && chunkBytes <= BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt()) {
            "chunkBytes must be in 1..${BridgeConstants.DEFAULT_CHUNK_BYTES}, got $chunkBytes"
        }

        if (totalBytes == 0uL) {
            return ChunkPlan(
                totalBytes = 0uL,
                chunkBytes = chunkBytes,
                totalChunks = 0uL,
                finalChunkOffset = null,
                finalChunkLength = 0u,
                digestIndexBytes = 0uL,
            )
        }

        val chunkSize = chunkBytes.toULong()
        val fullChunks = totalBytes / chunkSize
        val remainder = totalBytes % chunkSize
        val totalChunks = if (remainder == 0uL) fullChunks else fullChunks + 1uL
        val finalOffset = (totalChunks - 1uL) * chunkSize
        val finalLength = if (remainder == 0uL) chunkBytes else remainder.toUInt()
        val digestIndexBytes = totalChunks * BridgeConstants.DIGEST_BYTES.toULong()

        return ChunkPlan(
            totalBytes = totalBytes,
            chunkBytes = chunkBytes,
            totalChunks = totalChunks,
            finalChunkOffset = finalOffset,
            finalChunkLength = finalLength,
            digestIndexBytes = digestIndexBytes,
        )
    }

    /**
     * Validates a ChunkData header against its Offer plan.
     * Returns null when valid, or the exact ErrorCode on conflict.
     */
    fun validateChunkBounds(
        totalBytes: ULong,
        chunkBytes: UInt,
        totalChunks: ULong,
        chunkIndex: ULong,
        offsetBytes: ULong,
        length: ULong,
    ): ErrorCode? {
        if (totalBytes == 0uL || totalChunks == 0uL) {
            return ErrorCode.ERROR_INVALID_OFFSET
        }
        if (chunkIndex >= totalChunks) {
            return ErrorCode.ERROR_INVALID_OFFSET
        }
        val expectedOffset = chunkIndex * chunkBytes.toULong()
        if (offsetBytes != expectedOffset) {
            return ErrorCode.ERROR_INVALID_OFFSET
        }
        if (length == 0uL) {
            return ErrorCode.ERROR_SIZE_CONFLICT
        }
        val remaining = totalBytes - expectedOffset
        val expectedLength = minOf(chunkBytes.toULong(), remaining)
        if (length != expectedLength) {
            return ErrorCode.ERROR_SIZE_CONFLICT
        }
        return null
    }

    /**
     * Validates a Finish record against its Offer metadata and independently computed staged SHA-256.
     * Returns null when valid, or the exact ErrorCode on conflict.
     */
    fun validateFinish(
        offerTotalBytes: ULong,
        offerTotalChunks: ULong,
        offerExpectedFileSha256: ByteArray?,
        finishTotalBytes: ULong,
        finishTotalChunks: ULong,
        finishFinalSha256: ByteArray,
        stagedFileSha256: ByteArray,
    ): ErrorCode? {
        if (finishTotalBytes != offerTotalBytes || finishTotalChunks != offerTotalChunks) {
            return ErrorCode.ERROR_SIZE_CONFLICT
        }
        if (finishFinalSha256.size != BridgeConstants.DIGEST_BYTES ||
            stagedFileSha256.size != BridgeConstants.DIGEST_BYTES
        ) {
            return ErrorCode.ERROR_DIGEST_MISMATCH
        }
        if (offerExpectedFileSha256 != null && offerExpectedFileSha256.isNotEmpty()) {
            if (!offerExpectedFileSha256.contentEquals(finishFinalSha256)) {
                return ErrorCode.ERROR_DIGEST_MISMATCH
            }
        }
        if (!finishFinalSha256.contentEquals(stagedFileSha256)) {
            return ErrorCode.ERROR_DIGEST_MISMATCH
        }
        return null
    }

    /** Computes trailing chunk count in the final window so senders never deadlock waiting for a full window. */
    fun finalWindowInfo(
        totalBytes: ULong,
        chunkBytes: UInt,
        totalChunks: ULong,
        windowChunks: UInt = BridgeConstants.MAX_WINDOW_CHUNKS.toUInt(),
    ): FinalWindowInfo {
        require(windowChunks > 0u) { "windowChunks must be > 0" }
        if (totalBytes == 0uL || totalChunks == 0uL) {
            return FinalWindowInfo(trailingChunksInFinalWindow = 0uL, finalChunkLength = 0u)
        }
        val chunkPlan = plan(totalBytes, chunkBytes)
        val trailing = totalChunks % windowChunks.toULong()
        return FinalWindowInfo(
            trailingChunksInFinalWindow = trailing,
            finalChunkLength = chunkPlan.finalChunkLength,
        )
    }

    /** Validates a TextOffer UTF-8 payload byte ceiling (32,768 bytes exact max). */
    fun validateTextOfferSize(utf8Bytes: ByteArray): ErrorCode? =
        if (utf8Bytes.size > BridgeConstants.MAX_TEXT_BYTES) {
            ErrorCode.ERROR_QUOTA_EXCEEDED
        } else {
            null
        }
}
