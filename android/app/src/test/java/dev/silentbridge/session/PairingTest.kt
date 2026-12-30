package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.PairRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class PairingTest {

    private val serverFp = "a".repeat(64)
    private val clientFp = "b".repeat(64)
    private val wrongFp = "c".repeat(64)

    @Test
    fun manualCodeEnrollmentHappyPathAndAuthorizeMatrix() {
        val store = InMemoryTrustStore()
        val pairing = PairingController(store, serverFp)
        val now = 1_000_000L

        val inv = pairing.createManualInvitation(now)
        assertEquals(6, inv.enrollmentCode.length)
        assertTrue(pairing.isWindowOpen(now))

        val clientNonce = ByteArray(32) { 1 }
        val req = PairRequest(
            invitationId = inv.invitationId,
            deviceCertSha256 = BridgeConstants.hexToBytes(clientFp),
            clientNonce = clientNonce,
            usesQr = false,
        )
        val challenge = pairing.handlePairRequest(
            request = req,
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            enrollmentOnlyChannel = true,
            nowUtcMs = now + 100L,
        )
        assertNotNull(challenge)
        challenge!!

        val transcript = PairingController.computeTranscriptSha256(
            invitationId = inv.invitationId,
            clientCertSha256 = BridgeConstants.hexToBytes(clientFp),
            serverCertSha256 = BridgeConstants.hexToBytes(serverFp),
            clientNonce = clientNonce,
            serverNonce = challenge.serverNonce,
        )
        assertEquals(challenge.verificationCode, PairingController.deriveVerificationCode(transcript))

        val result = pairing.confirmAndPair(
            invitationId = inv.invitationId,
            peerId = "peer-1",
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            transcriptSha256 = transcript,
            localUserApproved = true,
            peerApproved = true,
            nowUtcMs = now + 200L,
        )
        assertTrue(result.paired)
        assertFalse("window must close after pairing", pairing.isWindowOpen(now + 201L))

        // Authorized file send succeeds.
        val allow = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp),
            operation = Operation.FILE_SEND,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_SEND)),
        )
        assertEquals(AuthDecision.Allow, allow)

        // Enrollment-only channel cannot carry product operations.
        val enrollDeny = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp, enrollmentOnlyChannel = true),
            operation = Operation.FILE_SEND,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_SEND)),
        )
        assertEquals(DenyReason.ENROLLMENT_ONLY, (enrollDeny as AuthDecision.Deny).reason)

        // Single-use invitation cannot be reused.
        val reuse = pairing.confirmAndPair(
            invitationId = inv.invitationId,
            peerId = "peer-1",
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            transcriptSha256 = transcript,
            localUserApproved = true,
            peerApproved = true,
            nowUtcMs = now + 300L,
        )
        assertFalse(reuse.paired)
    }

    @Test
    fun qrEnrollmentPayloadRoundTripAndStrictValidation() {
        val store = InMemoryTrustStore()
        val pairing = PairingController(store, serverFp)
        val inv = pairing.createQrInvitation(
            nowUtcMs = 5_000L,
            endpointHint = EndpointAddress("192.0.2.10", 50123),
        )
        val payload = inv.qrPayload
        assertNotNull(payload)

        val parsed = PairingController.parseQrPayload(payload!!)
        assertNotNull(parsed)
        parsed!!
        assertEquals(inv.invitationId, parsed.invitationId)
        assertEquals(inv.enrollmentCode, parsed.enrollmentCode)
        assertEquals(serverFp, parsed.peerCertSha256Hex)
        assertEquals(EndpointAddress("192.0.2.10", 50123), parsed.endpointHint)

        // Reject mismatched pairing mode (manual request against QR invitation).
        val modeMismatch = pairing.handlePairRequest(
            request = PairRequest(inv.invitationId, BridgeConstants.hexToBytes(clientFp), ByteArray(32), usesQr = false),
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            enrollmentOnlyChannel = true,
            nowUtcMs = 5_100L,
        )
        assertNull(modeMismatch)

        // Reject malformed, wrong version, or bad fingerprint payloads.
        assertNull(PairingController.parseQrPayload("https://example.com/pair"))
        assertNull(PairingController.parseQrPayload("silentbridge://pair?v=2&id=a&code=123456&fp=$serverFp"))
        assertNull(PairingController.parseQrPayload("silentbridge://pair?v=1&id=a&code=123456&fp=short"))
    }

    @Test
    fun rejectsClosedWindowMissingCertWrongPeerAndBulkAssociation() {
        val store = InMemoryTrustStore()
        store.put(TrustRecord("peer-1", clientFp, pairedAtUtcMs = 1_000L))
        val pairing = PairingController(store, serverFp)

        // Closed pairing window.
        val closed = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp, enrollmentOnlyChannel = true),
            operation = Operation.PAIRING,
            localGrant = null,
        )
        assertEquals(DenyReason.PAIRING_WINDOW_CLOSED, (closed as AuthDecision.Deny).reason)

        // Missing certificate.
        val missingCert = pairing.authorize(
            peer = PeerIdentity("peer-1", certSha256Hex = null, certPresent = false),
            operation = Operation.FILE_RECEIVE,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_RECEIVE)),
        )
        assertEquals(DenyReason.MISSING_CERT, (missingCert as AuthDecision.Deny).reason)

        // Wrong peer fingerprint.
        val wrongPeer = pairing.authorize(
            peer = PeerIdentity("peer-1", wrongFp),
            operation = Operation.FILE_RECEIVE,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_RECEIVE)),
        )
        assertEquals(DenyReason.WRONG_PEER, (wrongPeer as AuthDecision.Deny).reason)

        // Bulk association bound to different peer rejected.
        val wrongBulk = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp, associatedPeerId = "peer-2"),
            operation = Operation.FILE_RECEIVE,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_RECEIVE)),
        )
        assertEquals(DenyReason.BULK_ASSOCIATION_REJECTED, (wrongBulk as AuthDecision.Deny).reason)

        // Stale bulk association rejected.
        val staleBulk = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp, bulkAssociationValid = false),
            operation = Operation.FILE_SEND,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_SEND)),
        )
        assertEquals(DenyReason.BULK_ASSOCIATION_REJECTED, (staleBulk as AuthDecision.Deny).reason)

        // Inbox limit exceeded rejected.
        val overQuota = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp),
            operation = Operation.FILE_RECEIVE,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_RECEIVE), maxBytes = 100L, requestedBytes = 101L),
        )
        assertEquals(DenyReason.QUOTA_EXCEEDED, (overQuota as AuthDecision.Deny).reason)

        // Remote control without explicit approval rejected.
        val ctlDenied = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp),
            operation = Operation.CONTROL_DISCRETE,
            localGrant = LocalGrant("peer-1", setOf(Operation.CONTROL_DISCRETE), controlApproved = false),
        )
        assertEquals(DenyReason.CONTROL_UNAPPROVED, (ctlDenied as AuthDecision.Deny).reason)
    }

    @Test
    fun offlineRevokeDeniesOperationsAndClearsEndpointsAndLimits() {
        val store = InMemoryTrustStore()
        store.put(
            TrustRecord(
                peerId = "peer-1",
                certSha256Hex = clientFp,
                pairedAtUtcMs = 1_000L,
                rememberedEndpoints = listOf(EndpointAddress("192.0.2.20", 50123)),
                inboxLimitBytes = 10_000_000L,
            ),
        )
        val pairing = PairingController(store, serverFp)
        val revoked = pairing.revoke("peer-1", nowUtcMs = 2_000L)
        assertNotNull(revoked)
        assertTrue(revoked!!.revoked)
        assertTrue(revoked.rememberedEndpoints.isEmpty())
        assertNull(revoked.inboxLimitBytes)

        val deny = pairing.authorize(
            peer = PeerIdentity("peer-1", clientFp),
            operation = Operation.FILE_SEND,
            localGrant = LocalGrant("peer-1", setOf(Operation.FILE_SEND)),
        )
        assertEquals(DenyReason.REVOKED, (deny as AuthDecision.Deny).reason)
    }

    @Test
    fun expiredInvitationAndDeclinedConfirmationRejected() {
        val store = InMemoryTrustStore()
        val pairing = PairingController(store, serverFp)
        val inv = pairing.createManualInvitation(nowUtcMs = 10_000L, ttlMs = 5_000L)

        // Expired window.
        val expiredReq = pairing.handlePairRequest(
            request = PairRequest(inv.invitationId, BridgeConstants.hexToBytes(clientFp), ByteArray(32), false),
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            enrollmentOnlyChannel = true,
            nowUtcMs = 15_001L,
        )
        assertNull(expiredReq)

        // Declined confirmation closes invitation without persisting trust.
        val inv2 = pairing.createManualInvitation(nowUtcMs = 20_000L, ttlMs = 5_000L)
        val nonce = ByteArray(32) { 7 }
        val ch2 = pairing.handlePairRequest(
            request = PairRequest(inv2.invitationId, BridgeConstants.hexToBytes(clientFp), nonce, false),
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            enrollmentOnlyChannel = true,
            nowUtcMs = 20_100L,
        )!!
        val transcript = PairingController.computeTranscriptSha256(
            inv2.invitationId,
            BridgeConstants.hexToBytes(clientFp),
            BridgeConstants.hexToBytes(serverFp),
            nonce,
            ch2.serverNonce,
        )
        val declined = pairing.confirmAndPair(
            invitationId = inv2.invitationId,
            peerId = "peer-2",
            authenticatedPeerCertSha256 = BridgeConstants.hexToBytes(clientFp),
            transcriptSha256 = transcript,
            localUserApproved = false,
            peerApproved = true,
            nowUtcMs = 20_200L,
        )
        assertFalse(declined.paired)
        assertEquals(ErrorCode.ERROR_UNAUTHORIZED, declined.errorCode)
        assertNull(store.get("peer-2"))
    }

    @Test
    fun fileTrustStorePersistsAtomicallyWithNoTempLeftover() {
        val dir = Files.createTempDirectory("sb-trust-test").toFile()
        try {
            val file = File(dir, "trust.tsv")
            val store1 = FileTrustStore(file)
            store1.put(
                TrustRecord(
                    peerId = "peer-a",
                    certSha256Hex = clientFp,
                    pairedAtUtcMs = 123_456L,
                    pairingMode = PairingMode.QR,
                    rememberedEndpoints = listOf(EndpointAddress("192.0.2.5", 4242)),
                    inboxLimitBytes = 5_000_000L,
                ),
            )
            assertFalse(File(dir, "trust.tsv.tmp").exists())

            val store2 = FileTrustStore(file)
            val loaded = store2.get("peer-a")
            assertNotNull(loaded)
            assertEquals(clientFp, loaded!!.certSha256Hex)
            assertEquals(PairingMode.QR, loaded.pairingMode)
            assertEquals(listOf(EndpointAddress("192.0.2.5", 4242)), loaded.rememberedEndpoints)
            assertEquals(5_000_000L, loaded.inboxLimitBytes)

            store2.revoke("peer-a", 200_000L)
            val store3 = FileTrustStore(file)
            assertTrue(store3.get("peer-a")!!.revoked)
            assertTrue(store3.get("peer-a")!!.rememberedEndpoints.isEmpty())
            assertNull(store3.get("peer-a")!!.inboxLimitBytes)
        } finally {
            dir.deleteRecursively()
        }
    }
}
