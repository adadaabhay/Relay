package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.PairChallenge
import dev.silentbridge.protocol.PairRequest
import dev.silentbridge.protocol.PairResult
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

enum class Operation {
    PAIRING,
    FILE_SEND,
    FILE_RECEIVE,
    STATUS_QUERY,
    BROWSE_LIST,
    BROWSE_OPEN,
    TEXT_HANDOFF,
    CONTROL_DISCRETE,
    CONTROL_CONTINUOUS,
}

enum class DenyReason {
    MISSING_CERT,
    CERT_NOT_VALID,
    UNTRUSTED_PEER,
    WRONG_PEER,
    REVOKED,
    ENROLLMENT_ONLY,
    BULK_ASSOCIATION_REJECTED,
    PAIRING_WINDOW_CLOSED,
    GRANT_MISSING,
    GRANT_EXPIRED,
    QUOTA_EXCEEDED,
    CONTROL_UNAPPROVED,
}

data class PeerIdentity(
    val peerId: String?,
    val certSha256Hex: String?,
    val certPresent: Boolean = certSha256Hex != null,
    val certTimeValid: Boolean = true,
    val enrollmentOnlyChannel: Boolean = false,
    /** Bound bulk session peer ID (if request originates from a bulk data association). */
    val associatedPeerId: String? = null,
    /** True if the request attempts to reuse a stale/unrelated bulk association across peers. */
    val bulkAssociationValid: Boolean = true,
)

data class LocalGrant(
    val peerId: String,
    val allowedOperations: Set<Operation>,
    val expiresAtUtcMs: Long? = null,
    val nowUtcMs: Long = 0L,
    val maxBytes: Long? = null,
    val requestedBytes: Long? = null,
    val deskModeActive: Boolean = false,
    val controlApproved: Boolean = false,
)

sealed interface AuthDecision {
    data object Allow : AuthDecision
    data class Deny(val reason: DenyReason, val detail: String = "") : AuthDecision
}

data class PairingInvitation(
    val invitationId: String,
    val enrollmentCode: String,
    val mode: PairingMode,
    val createdAtUtcMs: Long,
    val expiresAtUtcMs: Long,
    val localCertSha256Hex: String,
    val qrPayload: String? = null,
    val consumed: Boolean = false,
    val canceled: Boolean = false,
)

data class ParsedQrPayload(
    val invitationId: String,
    val enrollmentCode: String,
    val peerCertSha256Hex: String,
    val endpointHint: EndpointAddress? = null,
)

/**
 * Pairing, trust verification, and authorization policy (G1 1.2, F02, F03).
 */
class PairingController(
    private val trustStore: TrustStore,
    private val localCertSha256Hex: String,
    private val random: SecureRandom = SecureRandom(),
) {
    private val invitations = LinkedHashMap<String, PairingInvitation>()
    private val challenges = LinkedHashMap<String, PendingChallenge>()
    private var windowOpen: Boolean = false
    private var windowExpiresAtUtcMs: Long = 0L

    private data class PendingChallenge(
        val invitationId: String,
        val mode: PairingMode,
        val clientCertSha256: ByteArray,
        val clientNonce: ByteArray,
        val serverNonce: ByteArray,
        val verificationCode: String,
        val transcriptSha256: ByteArray,
        val expiresAtUtcMs: Long,
    )

    init {
        require(localCertSha256Hex.length == BridgeConstants.DIGEST_BYTES * 2) {
            "localCertSha256Hex must be ${BridgeConstants.DIGEST_BYTES * 2} hex chars"
        }
    }

    /**
     * Core G1 1.2 authorization gate:
     * authorize(peer, operation, localGrant) -> Allow | Deny(reason)
     */
    fun authorize(
        peer: PeerIdentity?,
        operation: Operation,
        localGrant: LocalGrant?,
    ): AuthDecision {
        if (peer == null || !peer.certPresent || peer.certSha256Hex.isNullOrBlank()) {
            return AuthDecision.Deny(DenyReason.MISSING_CERT, "peer TLS certificate absent")
        }
        if (!peer.certTimeValid) {
            return AuthDecision.Deny(DenyReason.CERT_NOT_VALID, "peer certificate outside validity window")
        }

        // Enrollment-only channel isolation: never allow product operations on pairing connections.
        if (peer.enrollmentOnlyChannel && operation != Operation.PAIRING) {
            return AuthDecision.Deny(DenyReason.ENROLLMENT_ONLY, "enrollment-only channel cannot carry $operation")
        }

        // Pairing operation requires an open confirmation window (never silently trusts).
        if (operation == Operation.PAIRING) {
            if (!windowOpen) {
                return AuthDecision.Deny(DenyReason.PAIRING_WINDOW_CLOSED, "no active pairing window")
            }
            return AuthDecision.Allow
        }

        // Reject missing or mismatched bulk session associations (F02/F03).
        if (!peer.bulkAssociationValid) {
            return AuthDecision.Deny(DenyReason.BULK_ASSOCIATION_REJECTED, "stale or invalid bulk association")
        }
        val peerId = peer.peerId ?: return AuthDecision.Deny(DenyReason.UNTRUSTED_PEER, "missing peer id")
        if (peer.associatedPeerId != null && peer.associatedPeerId != peerId) {
            return AuthDecision.Deny(DenyReason.BULK_ASSOCIATION_REJECTED, "bulk association bound to different peer")
        }

        val record = trustStore.get(peerId)
            ?: return AuthDecision.Deny(DenyReason.UNTRUSTED_PEER, "peer not found in local trust store")

        if (record.revoked) {
            return AuthDecision.Deny(DenyReason.REVOKED, "peer has been revoked locally")
        }
        if (!CertFingerprint.constantTimeEqualsHex(record.certSha256Hex, peer.certSha256Hex)) {
            return AuthDecision.Deny(DenyReason.WRONG_PEER, "peer certificate fingerprint mismatch")
        }

        if (localGrant == null || localGrant.peerId != peerId) {
            return AuthDecision.Deny(DenyReason.GRANT_MISSING, "missing local grant for $operation")
        }
        if (localGrant.expiresAtUtcMs != null && localGrant.nowUtcMs >= localGrant.expiresAtUtcMs) {
            return AuthDecision.Deny(DenyReason.GRANT_EXPIRED, "local grant expired")
        }
        if (operation !in localGrant.allowedOperations) {
            return AuthDecision.Deny(DenyReason.GRANT_MISSING, "operation $operation not granted")
        }

        if (operation == Operation.FILE_RECEIVE &&
            localGrant.maxBytes != null &&
            localGrant.requestedBytes != null &&
            localGrant.requestedBytes > localGrant.maxBytes
        ) {
            return AuthDecision.Deny(DenyReason.QUOTA_EXCEEDED, "requested bytes exceed inbox grant limit")
        }

        if ((operation == Operation.CONTROL_DISCRETE || operation == Operation.CONTROL_CONTINUOUS) &&
            !localGrant.controlApproved
        ) {
            return AuthDecision.Deny(DenyReason.CONTROL_UNAPPROVED, "remote control requires explicit PC approval")
        }

        return AuthDecision.Allow
    }

    @Synchronized
    fun openWindow(nowUtcMs: Long, ttlMs: Long = DEFAULT_PAIR_TTL_MS) {
        require(ttlMs > 0L) { "ttlMs must be > 0" }
        windowOpen = true
        windowExpiresAtUtcMs = nowUtcMs + ttlMs
    }

    @Synchronized
    fun closeWindow() {
        windowOpen = false
        windowExpiresAtUtcMs = 0L
        invitations.replaceAll { _, inv -> inv.copy(canceled = true) }
        challenges.clear()
    }

    @Synchronized
    fun isWindowOpen(nowUtcMs: Long): Boolean {
        if (!windowOpen) return false
        if (nowUtcMs >= windowExpiresAtUtcMs) {
            closeWindow()
            return false
        }
        return true
    }

    @Synchronized
    fun createManualInvitation(nowUtcMs: Long, ttlMs: Long = DEFAULT_PAIR_TTL_MS): PairingInvitation {
        openWindow(nowUtcMs, ttlMs)
        val inv = PairingInvitation(
            invitationId = randomHex(8),
            enrollmentCode = randomSixDigitCode(),
            mode = PairingMode.MANUAL_CODE,
            createdAtUtcMs = nowUtcMs,
            expiresAtUtcMs = nowUtcMs + ttlMs,
            localCertSha256Hex = localCertSha256Hex.lowercase(),
        )
        invitations[inv.invitationId] = inv
        return inv
    }

    @Synchronized
    fun createQrInvitation(
        nowUtcMs: Long,
        ttlMs: Long = DEFAULT_PAIR_TTL_MS,
        endpointHint: EndpointAddress? = null,
    ): PairingInvitation {
        openWindow(nowUtcMs, ttlMs)
        val id = randomHex(8)
        val code = randomSixDigitCode()
        val fp = localCertSha256Hex.lowercase()
        val epPart = endpointHint?.let { "&ep=${it.host}:${it.port}" } ?: ""
        val qr = "silentbridge://pair?v=1&id=$id&code=$code&fp=$fp$epPart"
        val inv = PairingInvitation(
            invitationId = id,
            enrollmentCode = code,
            mode = PairingMode.QR,
            createdAtUtcMs = nowUtcMs,
            expiresAtUtcMs = nowUtcMs + ttlMs,
            localCertSha256Hex = fp,
            qrPayload = qr,
        )
        invitations[id] = inv
        return inv
    }

    @Synchronized
    fun cancelInvitation(invitationId: String) {
        val inv = invitations[invitationId] ?: return
        invitations[invitationId] = inv.copy(canceled = true)
        challenges.remove(invitationId)
    }

    @Synchronized
    fun handlePairRequest(
        request: PairRequest,
        authenticatedPeerCertSha256: ByteArray?,
        enrollmentOnlyChannel: Boolean,
        nowUtcMs: Long,
    ): PairChallenge? {
        if (!enrollmentOnlyChannel) return null
        if (!isWindowOpen(nowUtcMs)) return null
        if (authenticatedPeerCertSha256 == null || authenticatedPeerCertSha256.size != BridgeConstants.DIGEST_BYTES) {
            return null
        }
        if (!CertFingerprint.constantTimeEquals(authenticatedPeerCertSha256, request.deviceCertSha256)) {
            return null
        }
        val inv = invitations[request.invitationId] ?: return null
        if (inv.canceled || inv.consumed || nowUtcMs >= inv.expiresAtUtcMs) return null
        if (request.usesQr != (inv.mode == PairingMode.QR)) return null

        val serverNonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        val serverCertBytes = BridgeConstants.hexToBytes(localCertSha256Hex.lowercase())
        val transcript = computeTranscriptSha256(
            invitationId = inv.invitationId,
            clientCertSha256 = request.deviceCertSha256,
            serverCertSha256 = serverCertBytes,
            clientNonce = request.clientNonce,
            serverNonce = serverNonce,
        )
        val verificationCode = deriveVerificationCode(transcript)

        challenges[inv.invitationId] = PendingChallenge(
            invitationId = inv.invitationId,
            mode = inv.mode,
            clientCertSha256 = request.deviceCertSha256.copyOf(),
            clientNonce = request.clientNonce.copyOf(),
            serverNonce = serverNonce,
            verificationCode = verificationCode,
            transcriptSha256 = transcript,
            expiresAtUtcMs = inv.expiresAtUtcMs,
        )

        return PairChallenge(
            invitationId = inv.invitationId,
            deviceCertSha256 = serverCertBytes,
            serverNonce = serverNonce,
            verificationCode = verificationCode,
            expiresAtUtcMs = inv.expiresAtUtcMs.toULong(),
        )
    }

    @Synchronized
    fun confirmAndPair(
        invitationId: String,
        peerId: String,
        authenticatedPeerCertSha256: ByteArray?,
        transcriptSha256: ByteArray,
        localUserApproved: Boolean,
        peerApproved: Boolean,
        nowUtcMs: Long,
    ): PairResult {
        if (!isWindowOpen(nowUtcMs)) {
            return PairResult(paired = false, errorCode = ErrorCode.ERROR_EXPIRED, detail = "pairing window closed")
        }
        val inv = invitations[invitationId]
            ?: return PairResult(paired = false, errorCode = ErrorCode.ERROR_UNAUTHORIZED, detail = "unknown invitation")
        if (inv.canceled || inv.consumed || nowUtcMs >= inv.expiresAtUtcMs) {
            return PairResult(paired = false, errorCode = ErrorCode.ERROR_EXPIRED, detail = "invitation unavailable")
        }
        val pending = challenges[invitationId]
            ?: return PairResult(paired = false, errorCode = ErrorCode.ERROR_UNAUTHORIZED, detail = "missing challenge")
        if (!localUserApproved || !peerApproved) {
            cancelInvitation(invitationId)
            return PairResult(paired = false, errorCode = ErrorCode.ERROR_UNAUTHORIZED, detail = "user declined pairing")
        }
        if (authenticatedPeerCertSha256 == null ||
            !CertFingerprint.constantTimeEquals(authenticatedPeerCertSha256, pending.clientCertSha256)
        ) {
            cancelInvitation(invitationId)
            return PairResult(paired = false, errorCode = ErrorCode.ERROR_UNAUTHORIZED, detail = "peer cert mismatch")
        }
        if (!CertFingerprint.constantTimeEquals(transcriptSha256, pending.transcriptSha256)) {
            cancelInvitation(invitationId)
            return PairResult(paired = false, errorCode = ErrorCode.ERROR_DIGEST_MISMATCH, detail = "transcript mismatch")
        }

        // Single-use invitation consumed immediately and window closed.
        invitations[invitationId] = inv.copy(consumed = true)
        challenges.remove(invitationId)
        windowOpen = false
        windowExpiresAtUtcMs = 0L

        val record = TrustRecord(
            peerId = peerId,
            certSha256Hex = BridgeConstants.bytesToHex(pending.clientCertSha256),
            pairedAtUtcMs = nowUtcMs,
            revoked = false,
            pairingMode = pending.mode,
        )
        trustStore.put(record)
        return PairResult(paired = true, pairedAtUtcMs = nowUtcMs.toULong())
    }

    /** Offline revocation: immediately marks peer revoked and wipes grants/endpoints. */
    @Synchronized
    fun revoke(peerId: String, nowUtcMs: Long): TrustRecord? {
        closeWindow()
        return trustStore.revoke(peerId, nowUtcMs)
    }

    private fun randomHex(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        random.nextBytes(bytes)
        return BridgeConstants.bytesToHex(bytes)
    }

    private fun randomSixDigitCode(): String =
        "%06d".format(random.nextInt(1_000_000))

    companion object {
        const val DEFAULT_PAIR_TTL_MS: Long = 120_000L
        const val NONCE_BYTES: Int = 32
        private const val QR_PREFIX = "silentbridge://pair?"

        fun computeTranscriptSha256(
            invitationId: String,
            clientCertSha256: ByteArray,
            serverCertSha256: ByteArray,
            clientNonce: ByteArray,
            serverNonce: ByteArray,
        ): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("silentbridge.pair.v1|".toByteArray(StandardCharsets.UTF_8))
            md.update(invitationId.toByteArray(StandardCharsets.UTF_8))
            md.update(clientCertSha256)
            md.update(serverCertSha256)
            md.update(clientNonce)
            md.update(serverNonce)
            return md.digest()
        }

        fun deriveVerificationCode(transcriptSha256: ByteArray): String {
            val v = ((transcriptSha256[0].toInt() and 0x7F) shl 24) or
                ((transcriptSha256[1].toInt() and 0xFF) shl 16) or
                ((transcriptSha256[2].toInt() and 0xFF) shl 8) or
                (transcriptSha256[3].toInt() and 0xFF)
            return "%06d".format(v % 1_000_000)
        }

        fun parseQrPayload(payload: String): ParsedQrPayload? {
            if (!payload.startsWith(QR_PREFIX)) return null
            val query = payload.removePrefix(QR_PREFIX)
            val params = LinkedHashMap<String, String>()
            for (part in query.split('&')) {
                val eq = part.indexOf('=')
                if (eq <= 0 || eq == part.lastIndex) return null
                params[part.substring(0, eq)] = part.substring(eq + 1)
            }
            if (params["v"] != "1") return null
            val id = params["id"]?.takeIf { it.isNotBlank() } ?: return null
            val code = params["code"]?.takeIf { it.length == 6 && it.all(Char::isDigit) } ?: return null
            val fp = params["fp"]?.lowercase()
                ?.takeIf { it.length == BridgeConstants.DIGEST_BYTES * 2 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
                ?: return null
            val endpoint = params["ep"]?.let { raw ->
                val colon = raw.lastIndexOf(':')
                if (colon <= 0 || colon == raw.lastIndex) return null
                val port = raw.substring(colon + 1).toIntOrNull() ?: return null
                if (port !in 1..65535) return null
                EndpointAddress(raw.substring(0, colon), port)
            }
            return ParsedQrPayload(id, code, fp, endpoint)
        }
    }
}
