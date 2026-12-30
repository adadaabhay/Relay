package dev.silentbridge.browse

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.BrowseEntry
import dev.silentbridge.protocol.BrowseListResponse
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.transfer.SourceDescriptor
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.security.SecureRandom

data class SharedItemNode(
    val itemId: String,
    val parentId: String,
    val name: String,
    val isDirectory: Boolean,
    val sizeBytes: ULong,
    val modifiedAtUtcMs: ULong,
    /** Local-only opener; raw paths/URIs are NEVER serialized on the wire (F15). */
    val openContent: (() -> InputStream)? = null,
)

data class BrowseGrant(
    val grantId: String,
    val peerId: String,
    val rootItemId: String,
    val active: Boolean = true,
    val expiresAtUtcMs: Long? = null,
    val catalogVersion: ULong = 1uL,
)

sealed interface ListResult {
    data class Page(val response: BrowseListResponse) : ListResult
    data class AccessDenied(val errorCode: ErrorCode, val detail: String) : ListResult
}

sealed interface OpenResult {
    data class Opened(
        val source: SourceDescriptor,
        val itemId: String,
        val grantId: String,
        val requiresLocalConfirmation: Boolean,
    ) : OpenResult

    data class AccessDenied(val errorCode: ErrorCode, val detail: String) : OpenResult
}

/**
 * Approved-folder browsing scope manager (G4 4.1–4.2, F15).
 *
 * Guarantees:
 * - Opaque random handles only (never OS absolute paths or content:// URIs on wire).
 * - Versioned page cursors ("v<catalogVersion>:<offset>"); rename/mutation mid-paging fails cleanly.
 * - Bounded page size (MAX_BROWSE_PAGE_SIZE = 200) supporting 10,000-entry folders.
 * - Strict independence between shared root and transfer inbox destination.
 * - Revoking a grant immediately invalidates cached pages, handles, AND active reads mid-stream.
 * - PC-initiated pull from Android requires visible phone confirmation (never silent background transfer).
 */
class SharedRootRegistry(
    private val random: SecureRandom = SecureRandom(),
) {
    private val grants = LinkedHashMap<String, BrowseGrant>()
    private val grantItems = HashMap<String, LinkedHashMap<String, SharedItemNode>>()
    private val rootDirs = HashMap<String, File>()

    /**
     * Registers a directory root for browsing after asserting independence from [inboxRootDir].
     */
    @Synchronized
    fun registerGrant(
        peerId: String,
        sharedRootDir: File,
        inboxRootDir: File,
        items: List<SharedItemNode>? = null,
        expiresAtUtcMs: Long? = null,
    ): BrowseGrant? {
        if (!areRootsIndependent(sharedRootDir, inboxRootDir)) {
            return null
        }
        val grantId = randomHandle("g")
        val rootItemId = items?.firstOrNull { it.parentId.isEmpty() }?.itemId ?: randomHandle("root")
        val grant = BrowseGrant(
            grantId = grantId,
            peerId = peerId,
            rootItemId = rootItemId,
            active = true,
            expiresAtUtcMs = expiresAtUtcMs,
            catalogVersion = 1uL,
        )
        val map = LinkedHashMap<String, SharedItemNode>()
        if (items != null) {
            for (item in items) {
                map[item.itemId] = item
            }
        }
        grants[grantId] = grant
        grantItems[grantId] = map
        rootDirs[grantId] = sharedRootDir
        return grant
    }

    /** Registers a purely synthetic item tree (used for deterministic 10,000-entry unit tests). */
    @Synchronized
    fun registerSyntheticGrant(
        peerId: String,
        rootItemId: String,
        items: List<SharedItemNode>,
        expiresAtUtcMs: Long? = null,
    ): BrowseGrant {
        val grantId = randomHandle("g")
        val grant = BrowseGrant(
            grantId = grantId,
            peerId = peerId,
            rootItemId = rootItemId,
            active = true,
            expiresAtUtcMs = expiresAtUtcMs,
            catalogVersion = 1uL,
        )
        val map = LinkedHashMap<String, SharedItemNode>()
        for (item in items) {
            map[item.itemId] = item
        }
        grants[grantId] = grant
        grantItems[grantId] = map
        return grant
    }

    /**
     * G4 4.1 contract:
     * list(grantId, parentId, cursor) -> Page | AccessDenied
     */
    @Synchronized
    fun list(
        grantId: String,
        parentId: String,
        cursor: String = "",
        pageSize: Int = BridgeConstants.MAX_BROWSE_PAGE_SIZE,
        phoneSessionActive: Boolean = true,
        nowUtcMs: Long = 0L,
    ): ListResult {
        if (!phoneSessionActive) {
            return ListResult.AccessDenied(ErrorCode.ERROR_EXPIRED, "phone session expired")
        }
        val grant = grants[grantId]
            ?: return ListResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "unknown browse grant")
        if (!grant.active) {
            return ListResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "browse grant revoked")
        }
        if (grant.expiresAtUtcMs != null && nowUtcMs >= grant.expiresAtUtcMs) {
            return ListResult.AccessDenied(ErrorCode.ERROR_EXPIRED, "browse grant expired")
        }
        if (parentId.contains("..") || parentId.contains('/') || parentId.contains('\\')) {
            return ListResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "invalid opaque parent handle")
        }

        val items = grantItems[grantId] ?: return ListResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "grant empty")
        val children = items.values
            .filter { it.parentId == parentId }
            .sortedBy { it.name.lowercase() }

        val boundedPageSize = pageSize.coerceIn(1, BridgeConstants.MAX_BROWSE_PAGE_SIZE)
        val startOffset = if (cursor.isEmpty()) {
            0
        } else {
            val parsed = parseCursor(cursor)
                ?: return ListResult.AccessDenied(ErrorCode.ERROR_INVALID_FRAME, "malformed browse cursor")
            if (parsed.first != grant.catalogVersion) {
                return ListResult.AccessDenied(
                    ErrorCode.ERROR_SOURCE_CHANGED,
                    "folder changed while paging; refresh list",
                )
            }
            if (parsed.second < 0 || parsed.second > children.size) {
                return ListResult.AccessDenied(ErrorCode.ERROR_INVALID_OFFSET, "cursor offset out of range")
            }
            parsed.second
        }

        val endOffset = minOf(startOffset + boundedPageSize, children.size)
        val pageEntries = children.subList(startOffset, endOffset).map { node ->
            // Opaque itemId and basename ONLY — never OS paths or URIs.
            BrowseEntry(
                itemId = node.itemId,
                name = node.name,
                isDirectory = node.isDirectory,
                sizeBytes = node.sizeBytes,
                modifiedAtUtcMs = node.modifiedAtUtcMs,
            )
        }
        val nextCursor = if (endOffset < children.size) {
            formatCursor(grant.catalogVersion, endOffset)
        } else {
            ""
        }

        return ListResult.Page(
            BrowseListResponse(
                grantId = grantId,
                parentId = parentId,
                entries = pageEntries,
                nextCursor = nextCursor,
                catalogVersion = grant.catalogVersion,
                accessDenied = false,
            ),
        )
    }

    /**
     * G4 4.1 contract:
     * open(grantId, itemId) -> Source | AccessDenied
     *
     * Enforces visible phone confirmation for PC-initiated pulls from Android (F15).
     */
    @Synchronized
    fun open(
        grantId: String,
        itemId: String,
        isPcInitiatedPull: Boolean = false,
        localUserConfirmed: Boolean = false,
        phoneSessionActive: Boolean = true,
        nowUtcMs: Long = 0L,
    ): OpenResult {
        if (!phoneSessionActive) {
            return OpenResult.AccessDenied(ErrorCode.ERROR_EXPIRED, "phone session expired")
        }
        val grant = grants[grantId]
            ?: return OpenResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "unknown browse grant")
        if (!grant.active) {
            return OpenResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "browse grant revoked")
        }
        if (grant.expiresAtUtcMs != null && nowUtcMs >= grant.expiresAtUtcMs) {
            return OpenResult.AccessDenied(ErrorCode.ERROR_EXPIRED, "browse grant expired")
        }
        if (itemId.contains("..") || itemId.contains('/') || itemId.contains('\\')) {
            return OpenResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "invalid opaque item handle")
        }
        if (isPcInitiatedPull && !localUserConfirmed) {
            return OpenResult.AccessDenied(
                ErrorCode.ERROR_GRANT_DENIED,
                "visible phone confirmation required for PC-initiated pull",
            )
        }

        val item = grantItems[grantId]?.get(itemId)
            ?: return OpenResult.AccessDenied(ErrorCode.ERROR_GRANT_DENIED, "unknown item handle")
        if (item.isDirectory) {
            return OpenResult.AccessDenied(ErrorCode.ERROR_DESTINATION_BLOCKED, "cannot open directory as file")
        }

        val baseOpener = item.openContent ?: { ByteArrayInputStream(ByteArray(0)) }
        val guardedSource = SourceDescriptor(
            displayName = item.name,
            sizeBytes = item.sizeBytes,
            lastModifiedUtcMs = item.modifiedAtUtcMs.toLong(),
            grantActive = grant.active,
            openStream = {
                // Re-check revocation before AND during stream reads (F15 mid-read revoke).
                if (!isGrantActive(grantId)) {
                    throw IOException("browse grant revoked before read")
                }
                RevocationGuardedInputStream(baseOpener()) { isGrantActive(grantId) }
            },
        )
        return OpenResult.Opened(
            source = guardedSource,
            itemId = item.itemId,
            grantId = grantId,
            requiresLocalConfirmation = isPcInitiatedPull,
        )
    }

    /** Simulates rename/mutation inside an approved folder, invalidating open page cursors. */
    @Synchronized
    fun renameItem(grantId: String, itemId: String, newName: String): Boolean {
        val grant = grants[grantId] ?: return false
        val items = grantItems[grantId] ?: return false
        val existing = items[itemId] ?: return false
        items[itemId] = existing.copy(name = newName)
        grants[grantId] = grant.copy(catalogVersion = grant.catalogVersion + 1uL)
        return true
    }

    @Synchronized
    fun revokeGrant(grantId: String) {
        val grant = grants[grantId] ?: return
        grants[grantId] = grant.copy(active = false)
        grantItems.remove(grantId)
        rootDirs.remove(grantId)
    }

    @Synchronized
    fun revokeAllForPeer(peerId: String) {
        val ids = grants.values.filter { it.peerId == peerId }.map { it.grantId }
        for (id in ids) {
            revokeGrant(id)
        }
    }

    @Synchronized
    fun isGrantActive(grantId: String): Boolean = grants[grantId]?.active == true

    private fun randomHandle(prefix: String): String {
        val bytes = ByteArray(8)
        random.nextBytes(bytes)
        return "${prefix}_${BridgeConstants.bytesToHex(bytes)}"
    }

    private fun formatCursor(version: ULong, offset: Int): String = "v$version:$offset"

    private fun parseCursor(cursor: String): Pair<ULong, Int>? {
        if (!cursor.startsWith("v")) return null
        val sep = cursor.indexOf(':')
        if (sep <= 1 || sep == cursor.lastIndex) return null
        val version = cursor.substring(1, sep).toULongOrNull() ?: return null
        val offset = cursor.substring(sep + 1).toIntOrNull() ?: return null
        return version to offset
    }

    private class RevocationGuardedInputStream(
        inner: InputStream,
        private val isStillAuthorized: () -> Boolean,
    ) : FilterInputStream(inner) {
        override fun read(): Int {
            if (!isStillAuthorized()) throw IOException("browse grant revoked mid-read")
            return super.read()
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (!isStillAuthorized()) throw IOException("browse grant revoked mid-read")
            return super.read(b, off, len)
        }
    }

    companion object {
        /**
         * Ensures transfer inbox destination and approved shared root never overlap (F15).
         */
        fun areRootsIndependent(sharedRootDir: File, inboxRootDir: File): Boolean = try {
            val shared = sharedRootDir.canonicalFile.path
            val inbox = inboxRootDir.canonicalFile.path
            val sharedPrefix = if (shared.endsWith(File.separator)) shared else shared + File.separator
            val inboxPrefix = if (inbox.endsWith(File.separator)) inbox else inbox + File.separator
            shared != inbox && !shared.startsWith(inboxPrefix) && !inbox.startsWith(sharedPrefix)
        } catch (_: IOException) {
            false
        }
    }
}
