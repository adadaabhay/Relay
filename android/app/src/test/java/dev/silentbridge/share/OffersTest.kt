package dev.silentbridge.share

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.Receipt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OffersTest {

    private val peerFp = "a".repeat(64)
    private val staleFp = "b".repeat(64)
    private val fileFp = "1".repeat(64)
    private val changedFp = "2".repeat(64)

    @Test
    fun resolveOfferCoversWaitingNeedsPermissionReadyCanceledAndCommitted() {
        val mgr = OffersManager()
        assertFalse("Unlock with app closed must never start background work", mgr.shouldAutoStartOnUnlock())

        val queued = mgr.enqueueShare(
            offerId = "off-1",
            peerId = "pc-1",
            expectedPeerCertSha256Hex = peerFp,
            untrustedDisplayName = "../../evil\u202E.txt:ads",
            untrustedMimeType = "TEXT/PLAIN; charset=utf-8",
            sizeBytes = 1024L,
            contentFingerprintHex = fileFp,
            temporaryUriRef = "content://temp/1",
            nowUtcMs = 1_000L,
        )
        assertFalse(queued.sanitizedDisplayName.contains("/"))
        assertFalse(queued.sanitizedDisplayName.contains(":"))
        assertFalse(queued.sanitizedDisplayName.contains("\u202E"))
        assertEquals("text/plain", queued.mimeTypeHint)

        // Peer unavailable -> WAITING (never Delivered).
        assertEquals(
            OfferStatus.WAITING,
            mgr.resolveOffer("off-1", peerReachable = false, authenticatedPeerCertSha256Hex = null, peerRevoked = false, currentContentFingerprintHex = fileFp, grantActive = true).status,
        )

        // Changed queued file -> NEEDS_PERMISSION.
        assertEquals(
            OfferStatus.NEEDS_PERMISSION,
            mgr.resolveOffer("off-1", peerReachable = true, authenticatedPeerCertSha256Hex = peerFp, peerRevoked = false, currentContentFingerprintHex = changedFp, grantActive = true).status,
        )

        // Stale peer identity -> NEEDS_PERMISSION.
        assertEquals(
            OfferStatus.NEEDS_PERMISSION,
            mgr.resolveOffer("off-1", peerReachable = true, authenticatedPeerCertSha256Hex = staleFp, peerRevoked = false, currentContentFingerprintHex = fileFp, grantActive = true).status,
        )

        // Revoked peer -> NEEDS_PERMISSION.
        assertEquals(
            OfferStatus.NEEDS_PERMISSION,
            mgr.resolveOffer("off-1", peerReachable = true, authenticatedPeerCertSha256Hex = peerFp, peerRevoked = true, currentContentFingerprintHex = fileFp, grantActive = true).status,
        )

        // Expired grant -> NEEDS_PERMISSION.
        assertEquals(
            OfferStatus.NEEDS_PERMISSION,
            mgr.resolveOffer("off-1", peerReachable = true, authenticatedPeerCertSha256Hex = peerFp, peerRevoked = false, currentContentFingerprintHex = fileFp, grantActive = false).status,
        )

        // All valid -> READY.
        assertEquals(
            OfferStatus.READY,
            mgr.resolveOffer("off-1", peerReachable = true, authenticatedPeerCertSha256Hex = peerFp, peerRevoked = false, currentContentFingerprintHex = fileFp, grantActive = true).status,
        )

        // Already committed -> ALREADY_COMMITTED.
        val receipt = Receipt("tx-1", BridgeConstants.EMPTY_SHA256_BYTES, 1024uL, 2_000uL, true)
        mgr.markCommitted("off-1", receipt)
        val committed = mgr.resolveOffer("off-1", peerReachable = false, authenticatedPeerCertSha256Hex = null, peerRevoked = false, currentContentFingerprintHex = fileFp, grantActive = true)
        assertEquals(OfferStatus.ALREADY_COMMITTED, committed.status)
        assertEquals(receipt, committed.receipt)
    }

    @Test
    fun doubleTapAcceptProducesOneItemAndOneDestination() {
        val mgr = OffersManager()
        mgr.enqueueShare("off-dup", "pc-1", peerFp, "photo.jpg", "image/jpeg", 500L, fileFp, "content://temp/2", 1_000L)
        var destinationsCreated = 0
        val factory = {
            destinationsCreated++
            "dest-$destinationsCreated"
        }

        val first = mgr.acceptOffer("off-dup", true, peerFp, false, fileFp, true, factory) as AcceptOfferResult.Accepted
        val second = mgr.acceptOffer("off-dup", true, peerFp, false, fileFp, true, factory) as AcceptOfferResult.Accepted

        assertEquals(1, destinationsCreated)
        assertEquals(first.destinationId, second.destinationId)
        assertFalse(first.duplicateTapIgnored)
        assertTrue(second.duplicateTapIgnored)
    }

    @Test
    fun offlineCancelShowsCheckingStatus() {
        val mgr = OffersManager()
        mgr.enqueueShare("off-c", "pc-1", peerFp, "notes.txt", "text/plain", 10L, fileFp, "content://temp/3", 1_000L)
        val canceled = mgr.cancelOffer("off-c", online = false)
        assertEquals(OfferStatus.CANCELED, canceled.status)
        assertEquals("Checking status", canceled.diagnosis)
    }

    @Test
    fun manualAcceptanceDefaultPerPeerLimitAndRevocation() {
        val mgr = OffersManager()
        // Default is manual approval.
        assertTrue(mgr.evaluateIncomingOffer("pc-1", 100L) is IncomingOfferDecision.ManualApprovalRequired)

        // Enable auto-accept with 1 MiB limit.
        mgr.setPeerInboxPolicy(PeerInboxPolicy("pc-1", autoAcceptEnabled = true, maxBytes = 1_048_576L))
        assertEquals(IncomingOfferDecision.AutoAccept, mgr.evaluateIncomingOffer("pc-1", 1_048_576L))
        assertTrue(mgr.evaluateIncomingOffer("pc-1", 1_048_577L) is IncomingOfferDecision.ManualApprovalRequired)

        // Revoking auto-accept immediately restores manual approval.
        mgr.revokeAutoAccept("pc-1")
        assertTrue(mgr.evaluateIncomingOffer("pc-1", 100L) is IncomingOfferDecision.ManualApprovalRequired)
    }

    @Test
    fun singleNotificationSlotCapAndZeroIdleAfterClear() {
        val tracker = NotificationSlotTracker()
        assertEquals(0, tracker.activeCount())
        val id1 = tracker.postOrUpdate("Sending file 1")
        val id2 = tracker.postOrUpdate("Sending file 2 (50%)")
        assertEquals(id1, id2)
        assertEquals(1, tracker.activeCount())
        assertEquals(1, tracker.totalDistinctIdsEverUsed)
        tracker.clear()
        assertEquals(0, tracker.activeCount())
    }
}
