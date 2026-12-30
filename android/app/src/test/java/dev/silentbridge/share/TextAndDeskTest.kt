package dev.silentbridge.share

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.DeskState
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.TextOffer
import dev.silentbridge.session.DeskModeController
import dev.silentbridge.transfer.VisibilityMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class TextAndDeskTest {

    @Test
    fun textHandoffEnforces32KiBBoundaryAnd60sExpiryAtReceiptAndUse() {
        val mgr = TextHandoffManager()
        assertFalse("must never auto-clear OS system clipboard", mgr.shouldAutoClearSystemClipboard())

        val exact = "a".repeat(BridgeConstants.MAX_TEXT_BYTES)
        val over = exact + "b"

        // Over limit rejected on send.
        val overSend = mgr.createOffer("t-over", over, false, deviceLocked = false, peerReachable = true, nowUtcMs = 1_000L)
        assertEquals(ErrorCode.ERROR_QUOTA_EXCEEDED, (overSend as TextCreateResult.Rejected).errorCode)

        // Locked & offline rejected on send.
        assertEquals(
            ErrorCode.ERROR_GRANT_DENIED,
            (mgr.createOffer("t-lock", "secret", true, deviceLocked = true, peerReachable = true, nowUtcMs = 1_000L) as TextCreateResult.Rejected).errorCode,
        )
        assertEquals(
            ErrorCode.ERROR_EXPIRED,
            (mgr.createOffer("t-off", "secret", true, deviceLocked = false, peerReachable = false, nowUtcMs = 1_000L) as TextCreateResult.Rejected).errorCode,
        )

        // Exact 32 KiB accepted.
        val okSend = mgr.createOffer("t-ok", exact, markedSensitive = true, deviceLocked = false, peerReachable = true, nowUtcMs = 1_000L)
        assertTrue(okSend is TextCreateResult.Created)
        val offer = (okSend as TextCreateResult.Created).offer
        assertTrue(!offer.toString().contains("aaaaa"))

        // Over limit rejected on receipt.
        val badRecv = TextOffer("t-bad", over.toByteArray(StandardCharsets.UTF_8), 1_000L.toULong(), 61_000L.toULong(), false)
        assertEquals(ErrorCode.ERROR_QUOTA_EXCEEDED, (mgr.receiveOffer(badRecv, false, 1_100L) as TextReceiveResult.Rejected).errorCode)

        // Already-expired offer rejected on receipt.
        assertEquals(ErrorCode.ERROR_EXPIRED, (mgr.receiveOffer(offer, false, 61_000L) as TextReceiveResult.Rejected).errorCode)

        // Valid receipt + explicit Copy works before 60s, fails unfocused/non-user-triggered/after 60s.
        assertTrue(mgr.receiveOffer(offer, false, 1_500L) is TextReceiveResult.Accepted)
        assertEquals(
            ErrorCode.ERROR_GRANT_DENIED,
            (mgr.copyOfferExplicitly("t-ok", userTriggered = false, deviceLocked = false, hasWindowFocus = true, nowUtcMs = 2_000L) as TextCopyResult.Rejected).errorCode,
        )
        assertEquals(
            ErrorCode.ERROR_GRANT_DENIED,
            (mgr.copyOfferExplicitly("t-ok", userTriggered = true, deviceLocked = false, hasWindowFocus = false, nowUtcMs = 2_000L) as TextCopyResult.Rejected).errorCode,
        )
        val copied = mgr.copyOfferExplicitly("t-ok", userTriggered = true, deviceLocked = false, hasWindowFocus = true, nowUtcMs = 59_000L)
        assertTrue(copied is TextCopyResult.Copied)
        assertTrue((copied as TextCopyResult.Copied).markedSensitive)
        assertEquals(
            ErrorCode.ERROR_EXPIRED,
            (mgr.copyOfferExplicitly("t-ok", userTriggered = true, deviceLocked = false, hasWindowFocus = true, nowUtcMs = 61_000L) as TextCopyResult.Rejected).errorCode,
        )
    }

    @Test
    fun sameTextRecopyUsesDistinctOfferIdsAndRedactsToString() {
        val mgr = TextHandoffManager()
        val secret = "one-time-token-999"
        val r1 = (mgr.createOffer("copy-1", secret, true, false, true, 1_000L) as TextCreateResult.Created).offer
        val r2 = (mgr.createOffer("copy-2", secret, true, false, true, 46_000L) as TextCreateResult.Created).offer
        assertTrue(mgr.receiveOffer(r1, false, 1_000L) is TextReceiveResult.Accepted)
        assertTrue(mgr.receiveOffer(r2, false, 46_000L) is TextReceiveResult.Accepted)
        assertEquals(2, mgr.activeOfferCount)

        // First expires at 61s; second stays valid until 106s.
        assertEquals(1, mgr.pruneExpired(61_000L))
        assertEquals(1, mgr.activeOfferCount)
        assertTrue(mgr.copyOfferExplicitly("copy-2", true, false, true, 62_000L) is TextCopyResult.Copied)
        assertFalse(ActiveTextOffer("x", secret.toByteArray(), 0L, 1L, true).toString().contains(secret))
    }

    @Test
    fun deskModeExpiryExpiresBrowseAndTextWhilePreservingActiveFileTransfers() {
        val desk = DeskModeController()
        val textMgr = TextHandoffManager()
        val offer = (textMgr.createOffer("desk-txt", "hello", false, false, true, 10_000L) as TextCreateResult.Created).offer
        textMgr.receiveOffer(offer, false, 10_000L)

        desk.start(durationMs = 30_000L, nowUtcMs = 10_000L)
        assertTrue(desk.isActive(20_000L))

        val expired = desk.checkExpiry(40_000L)
        assertEquals(DeskState.DESK_EXPIRED, expired.snapshot.state)
        assertTrue(expired.expiredBrowseGrants)
        assertTrue(expired.expiredTextOffers)
        assertTrue("accepted file transfers must keep their own lifecycle", expired.activeFileTransfersPreserved)

        textMgr.expireAll()
        assertEquals(0, textMgr.activeOfferCount)

        // Background & lock also end Desk mode cleanly.
        desk.start(30_000L, 50_000L)
        assertEquals(DeskState.DESK_EXPIRED, desk.onBackgrounded().snapshot.state)
        desk.start(30_000L, 60_000L)
        assertEquals(DeskState.DESK_EXPIRED, desk.onDeviceLocked().snapshot.state)
    }

    @Test
    fun inboxExportGuideDisclosesUninstallLifetime() {
        val priv = InboxExportGuide.noticeFor(VisibilityMode.APP_PRIVATE)
        assertFalse(priv.survivesUninstall)
        assertTrue(priv.exportRecommended)

        val ms = InboxExportGuide.noticeFor(VisibilityMode.MEDIA_STORE_PENDING)
        assertTrue(ms.survivesUninstall)
        assertFalse(ms.exportRecommended)
    }
}
