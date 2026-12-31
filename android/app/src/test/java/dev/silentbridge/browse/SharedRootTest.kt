package dev.silentbridge.browse

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files

class SharedRootTest {

    @Test
    fun tenThousandEntryFolderPagesCleanlyWithOpaqueHandles() {
        val registry = SharedRootRegistry()
        val items = (0 until 10_000).map { idx ->
            SharedItemNode(
                itemId = "item_%05d".format(idx),
                parentId = "root_1",
                name = "file_%05d.bin".format(idx),
                isDirectory = false,
                sizeBytes = 100uL,
                modifiedAtUtcMs = 1_700_000_000_000uL,
            )
        }
        val grant = registry.registerSyntheticGrant("pc-1", "root_1", items)

        var cursor = ""
        var pages = 0
        var totalSeen = 0
        do {
            val res = registry.list(grant.grantId, "root_1", cursor, BridgeConstants.MAX_BROWSE_PAGE_SIZE)
            assertTrue("expected Page, got $res", res is ListResult.Page)
            val resp = (res as ListResult.Page).response
            assertTrue(resp.entries.size <= BridgeConstants.MAX_BROWSE_PAGE_SIZE)
            // Never expose raw filesystem paths or content URIs on the wire.
            for (e in resp.entries) {
                assertFalse(e.itemId.contains("/"))
                assertFalse(e.itemId.contains("\\"))
                assertFalse(e.itemId.startsWith("content:"))
            }
            totalSeen += resp.entries.size
            cursor = resp.nextCursor
            pages++
        } while (cursor.isNotEmpty())

        assertEquals(50, pages)
        assertEquals(10_000, totalSeen)
    }

    @Test
    fun renameWhilePagingInvalidatesCursorCleanly() {
        val registry = SharedRootRegistry()
        val items = (0 until 250).map { idx ->
            SharedItemNode("i_$idx", "root", "f_%03d.txt".format(idx), false, 10uL, 1uL)
        }
        val grant = registry.registerSyntheticGrant("pc-1", "root", items)

        val page1 = (registry.list(grant.grantId, "root", "", 200) as ListResult.Page).response
        assertTrue(page1.nextCursor.isNotEmpty())

        // Rename mid-paging bumps catalog_version.
        assertTrue(registry.renameItem(grant.grantId, "i_5", "renamed.txt"))
        val stale = registry.list(grant.grantId, "root", page1.nextCursor, 200)
        assertTrue(stale is ListResult.AccessDenied)
        assertEquals(ErrorCode.ERROR_SOURCE_CHANGED, (stale as ListResult.AccessDenied).errorCode)
    }

    @Test
    fun expiredOrUnreadableItemsAreDenied() {
        val registry = SharedRootRegistry()
        val item = SharedItemNode("i", "root", "missing.txt", false, 16uL, 1uL)
        val expired = registry.registerSyntheticGrant("peer", "root", listOf(item), expiresAtUtcMs = 1L)
        assertFalse(registry.isGrantActive(expired.grantId))
        assertTrue(registry.list(expired.grantId, "root") is ListResult.AccessDenied)
        val grant = registry.registerSyntheticGrant("peer", "root", listOf(item))
        assertTrue(registry.open(grant.grantId, "i") is OpenResult.AccessDenied)
    }

    @Test
    fun midReadRevokeExpiredSessionAndPcPullConfirmationEnforced() {
        val registry = SharedRootRegistry()
        var otherFileRead = false
        val targetBytes = ByteArray(16) { it.toByte() }
        val items = listOf(
            SharedItemNode("i_target", "root", "target.bin", false, 16uL, 1uL) {
                ByteArrayInputStream(targetBytes)
            },
            SharedItemNode("i_other", "root", "other.bin", false, 16uL, 1uL) {
                otherFileRead = true
                ByteArrayInputStream(targetBytes)
            },
            SharedItemNode("i_dir", "root", "subdir", true, 0uL, 1uL),
        )
        val grant = registry.registerSyntheticGrant("pc-1", "root", items)

        // PC-initiated pull without visible phone confirmation MUST fail.
        val unconfirmedPull = registry.open(grant.grantId, "i_target", isPcInitiatedPull = true, localUserConfirmed = false)
        assertEquals(ErrorCode.ERROR_GRANT_DENIED, (unconfirmedPull as OpenResult.AccessDenied).errorCode)

        // Expired phone session denies list & open.
        assertEquals(
            ErrorCode.ERROR_EXPIRED,
            (registry.list(grant.grantId, "root", phoneSessionActive = false) as ListResult.AccessDenied).errorCode,
        )
        assertEquals(
            ErrorCode.ERROR_EXPIRED,
            (registry.open(grant.grantId, "i_target", phoneSessionActive = false) as OpenResult.AccessDenied).errorCode,
        )

        // Traversal handle & directory open denied.
        assertTrue(registry.list(grant.grantId, "../sibling") is ListResult.AccessDenied)
        assertTrue(registry.open(grant.grantId, "i_dir") is OpenResult.AccessDenied)

        // Confirmed PC pull opens ONLY requested file; revoking mid-read throws IOException immediately.
        val opened = registry.open(grant.grantId, "i_target", isPcInitiatedPull = true, localUserConfirmed = true)
        assertTrue(opened is OpenResult.Opened)
        val stream = (opened as OpenResult.Opened).source.openStream()
        val firstChunk = ByteArray(4)
        assertEquals(4, stream.read(firstChunk))
        assertFalse("unrelated file must never be read", otherFileRead)

        registry.revokeGrant(grant.grantId)
        var threwOnRevokedRead = false
        try {
            stream.read(firstChunk)
        } catch (_: IOException) {
            threwOnRevokedRead = true
        }
        assertTrue("mid-read revoke must abort stream immediately", threwOnRevokedRead)
        assertTrue(registry.list(grant.grantId, "root") is ListResult.AccessDenied)
    }

    @Test
    fun sharedRootAndTransferInboxMustBeIndependent() {
        val base = Files.createTempDirectory("sb-roots-test").toFile()
        try {
            val shared = File(base, "shared").apply { mkdirs() }
            val nested = File(shared, "inbox").apply { mkdirs() }
            val siblingInbox = File(base, "inbox").apply { mkdirs() }

            val registry = SharedRootRegistry()
            assertNull(registry.registerGrant("pc-1", shared, shared))
            assertNull(registry.registerGrant("pc-1", shared, nested))
            assertNull(registry.registerGrant("pc-1", nested, shared))
            assertNotNull(registry.registerGrant("pc-1", shared, siblingInbox))
        } finally {
            base.deleteRecursively()
        }
    }
}
