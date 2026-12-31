package dev.silentbridge.transfer

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ChunkMath
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.Offer
import dev.silentbridge.protocol.ReviewReason
import java.io.File
import java.io.IOException

enum class VisibilityMode {
    /** App-private storage (API 24+ default fallback; removed on uninstall — disclose Export!). */
    APP_PRIVATE,

    /** MediaStore pending publication (API 29+ IS_PENDING=1 while staging -> IS_PENDING=0 on publish). */
    MEDIA_STORE_PENDING,
}

data class DestinationTarget(
    val rootDir: File,
    val visibilityMode: VisibilityMode = VisibilityMode.APP_PRIVATE,
    val filesystemType: String = "EXT4",
    val freeSpaceBytes: ULong,
    val safetyMarginBytes: ULong = 64uL * 1024uL * 1024uL,
    val canWrite: Boolean = true,
)

data class StagingHandle(
    val transferId: String,
    val stagingId: String,
    val stagingFile: File,
    val finalFile: File,
    val rootDir: File,
    val visibilityMode: VisibilityMode,
    val reservedBytes: ULong,
    val isPending: Boolean = visibilityMode == VisibilityMode.MEDIA_STORE_PENDING,
    /** Platform object identifier (e.g. MediaStore URI or canonical staging path) stored in SQLite. */
    val objectIdentity: String = stagingFile.path,
)

sealed interface ReserveResult {
    data class Reserved(val handle: StagingHandle) : ReserveResult
    data class Blocked(val errorCode: ErrorCode, val reason: String) : ReserveResult
}

sealed interface PublishResult {
    data class Published(
        val finalFile: File,
        val objectIdentity: String,
        val visibilityMode: VisibilityMode,
    ) : PublishResult

    data class Blocked(
        val reviewReason: ReviewReason,
        val detail: String,
    ) : PublishResult
}

/**
 * Abstraction for Android MediaStore pending visibility (API 29+ IS_PENDING=1 -> 0).
 * Production Android code plugs ContentResolver here; JVM unit tests use FileInbox directly.
 */
interface MediaStorePendingAdapter {
    fun createPending(displayName: String, mimeType: String): String
    fun publishPending(uri: String): Boolean
    fun deletePending(uri: String): Boolean
    fun exists(uri: String): Boolean
}

/**
 * Destination reservation, confinement, and atomic no-replace publication (G2 2.2, F09, F12).
 */
object Inbox {

    const val STAGING_DIR_NAME: String = ".sb-staging"
    private const val FAT32_MAX_BYTES: ULong = 4_294_967_295uL // 4 GiB - 1

    private val RESERVED_WINDOWS_BASENAMES: Set<String> = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )

    /**
     * G2 2.2 contract:
     * reserve(offer, target) -> StagingHandle | Blocked(reason)
     */
    fun reserve(
        offer: Offer,
        target: DestinationTarget,
        stagingId: String = "${offer.transferId}.part",
    ): ReserveResult {
        if (offer.transferId.isBlank()) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "missing transfer_id")
        }
        if (offer.manifestSha256.size != BridgeConstants.DIGEST_BYTES) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DIGEST_MISMATCH, "invalid manifest digest length")
        }
        if (offer.chunkBytes == 0u || offer.chunkBytes > BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt()) {
            return ReserveResult.Blocked(ErrorCode.ERROR_INVALID_LIMITS, "invalid chunk_bytes=${offer.chunkBytes}")
        }
        val plan = ChunkMath.plan(offer.totalBytes, offer.chunkBytes)
        if (plan.totalChunks != offer.totalChunks) {
            return ReserveResult.Blocked(ErrorCode.ERROR_SIZE_CONFLICT, "offer total_chunks mismatch")
        }

        val nameError = validateDestinationName(offer.displayName)
        if (nameError != null) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, nameError)
        }

        if (!target.canWrite) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "destination is not writable")
        }

        // FAT32 cannot hold objects >= 4 GiB.
        if (target.filesystemType.equals("FAT32", ignoreCase = true) && offer.totalBytes > FAT32_MAX_BYTES) {
            return ReserveResult.Blocked(
                ErrorCode.ERROR_DESTINATION_BLOCKED,
                "FAT32 destination cannot represent ${offer.totalBytes}-byte file",
            )
        }

        // Preflight space check including safety margin (overflow-safe ULong math).
        val requiredSpace = if (ULong.MAX_VALUE - offer.totalBytes < target.safetyMarginBytes) {
            return ReserveResult.Blocked(ErrorCode.ERROR_INSUFFICIENT_SPACE, "required space overflows uint64")
        } else {
            offer.totalBytes + target.safetyMarginBytes
        }
        if (target.freeSpaceBytes < requiredSpace) {
            return ReserveResult.Blocked(
                ErrorCode.ERROR_INSUFFICIENT_SPACE,
                "insufficient free space: available=${target.freeSpaceBytes} required=$requiredSpace",
            )
        }

        // Confinement check (blocks path traversal and symlink escapes outside rootDir).
        val canonicalRoot = try {
            if (!target.rootDir.exists() && !target.rootDir.mkdirs()) {
                return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "failed to create target root")
            }
            target.rootDir.canonicalFile
        } catch (e: IOException) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "cannot resolve rootDir: ${e.message}")
        }

        val stagingDir = File(canonicalRoot, STAGING_DIR_NAME)
        val finalCandidate = File(canonicalRoot, offer.displayName)
        val safeStagingId = Source.sanitizeDisplayName(stagingId)
        if (safeStagingId.isEmpty() || safeStagingId.contains("..")) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "invalid staging identifier")
        }
        val stagingCandidate = File(stagingDir, safeStagingId)

        if (!isConfined(canonicalRoot, finalCandidate)) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "destination escapes approved root")
        }
        if (!isConfined(canonicalRoot, stagingCandidate)) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "staging path escapes approved root")
        }

        // No-overwrite rule: refuse if another object already occupies the final name.
        if (finalCandidate.exists()) {
            return ReserveResult.Blocked(
                ErrorCode.ERROR_DESTINATION_BLOCKED,
                "destination already exists (no-overwrite policy)",
            )
        }

        // Case-insensitive collision guard for portability with Windows/FAT destinations.
        val existingSiblings = canonicalRoot.list() ?: emptyArray()
        if (existingSiblings.any { it.equals(offer.displayName, ignoreCase = true) }) {
            return ReserveResult.Blocked(
                ErrorCode.ERROR_DESTINATION_BLOCKED,
                "case-colliding destination already exists",
            )
        }

        try {
            if (!stagingDir.exists() && !stagingDir.mkdirs()) {
                return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "failed to create staging directory")
            }
            if (!stagingCandidate.createNewFile()) {
                return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "Staging file already exists. Check transfer status before retrying.")
            }
        } catch (e: IOException) {
            return ReserveResult.Blocked(ErrorCode.ERROR_DESTINATION_BLOCKED, "cannot reserve staging file: ${e.message}")
        }

        val handle = StagingHandle(
            transferId = offer.transferId,
            stagingId = safeStagingId,
            stagingFile = stagingCandidate,
            finalFile = finalCandidate,
            rootDir = canonicalRoot,
            visibilityMode = target.visibilityMode,
            reservedBytes = offer.totalBytes,
            isPending = target.visibilityMode == VisibilityMode.MEDIA_STORE_PENDING,
            objectIdentity = stagingCandidate.absolutePath,
        )
        return ReserveResult.Reserved(handle)
    }

    /**
     * Atomically publishes a staged object after re-checking consent and no-overwrite rules.
     * Caller MUST have committed SQLite PREPARED BEFORE calling publishAtomically (plan.md#4.2).
     */
    fun publishAtomically(
        handle: StagingHandle,
        consentActive: Boolean,
        mediaStoreAdapter: MediaStorePendingAdapter? = null,
    ): PublishResult {
        if (!consentActive) {
            return PublishResult.Blocked(
                ReviewReason.REVIEW_CONSENT_REVOKED,
                "consent revoked while PREPARED; publication blocked",
            )
        }
        if (!isConfined(handle.rootDir, handle.finalFile)) {
            return PublishResult.Blocked(
                ReviewReason.REVIEW_DESTINATION_CONFLICT,
                "final path escapes approved root",
            )
        }
        if (handle.finalFile.exists()) {
            return PublishResult.Blocked(
                ReviewReason.REVIEW_DESTINATION_CONFLICT,
                "another file already exists at destination",
            )
        }
        if (!handle.stagingFile.exists()) {
            return PublishResult.Blocked(
                ReviewReason.REVIEW_MISSING_OBJECT,
                "staging object missing before publication",
            )
        }

        if (handle.visibilityMode == VisibilityMode.MEDIA_STORE_PENDING && mediaStoreAdapter != null) {
            val published = mediaStoreAdapter.publishPending(handle.objectIdentity)
            if (!published) {
                return PublishResult.Blocked(
                    ReviewReason.REVIEW_MISSING_OBJECT,
                    "MediaStore pending item expired or failed to publish",
                )
            }
            return PublishResult.Published(
                finalFile = handle.finalFile,
                objectIdentity = handle.objectIdentity,
                visibilityMode = handle.visibilityMode,
            )
        }

        // Same-volume atomic rename (no overwrite).
        if (!handle.stagingFile.renameTo(handle.finalFile)) {
            return if (handle.finalFile.exists()) {
                PublishResult.Blocked(ReviewReason.REVIEW_DESTINATION_CONFLICT, "destination appeared during publish")
            } else {
                PublishResult.Blocked(ReviewReason.REVIEW_LOCKED_DESTINATION, "rename failed (destination unavailable or locked)")
            }
        }
        return PublishResult.Published(
            finalFile = handle.finalFile,
            objectIdentity = handle.finalFile.absolutePath,
            visibilityMode = handle.visibilityMode,
        )
    }

    /** Returns any staging files not tracked by active/prepared journal IDs (zero untracked staging check). */
    fun findUntrackedStaging(rootDir: File, trackedStagingIds: Set<String>): List<File> {
        val stagingDir = File(rootDir, STAGING_DIR_NAME)
        if (!stagingDir.isDirectory) return emptyList()
        val files = stagingDir.listFiles() ?: return emptyList()
        return files.filter { it.isFile && it.name !in trackedStagingIds }
    }

    fun validateDestinationName(name: String): String? {
        if (name.isEmpty()) return "empty display name"
        if (name == "." || name == "..") return "relative traversal name forbidden"
        if (name.contains('/') || name.contains('\\') || name.contains("..")) return "path traversal forbidden"
        if (name.contains(':')) return "alternate data stream / drive colon forbidden"
        if (name.any { it.code < 0x20 || it.code == 0x7F }) return "control characters forbidden"
        if (name.any {
                it.code in 0x202A..0x202E ||
                    it.code in 0x2066..0x2069 ||
                    it.code == 0x200E ||
                    it.code == 0x200F
            }
        ) {
            return "bidirectional control characters forbidden"
        }
        val baseStem = name.substringBefore('.').trim().uppercase()
        if (baseStem in RESERVED_WINDOWS_BASENAMES) {
            return "reserved device name forbidden: $name"
        }
        return null
    }

    fun isConfined(rootDir: File, candidate: File): Boolean = try {
        val rootPath = rootDir.canonicalFile.path
        val candPath = candidate.canonicalFile.path
        val prefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
        candPath.startsWith(prefix)
    } catch (_: IOException) {
        false
    }
}
