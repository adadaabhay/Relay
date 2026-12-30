package dev.silentbridge.share

import dev.silentbridge.protocol.Receipt
import dev.silentbridge.session.CertFingerprint
import dev.silentbridge.transfer.Source

enum class OfferStatus {
    WAITING,
    NEEDS_PERMISSION,
    READY,
    CANCELED,
    ALREADY_COMMITTED,
}

data class ResolvedOffer(
    val offerId: String,
    val status: OfferStatus,
    val diagnosis: String,
    val receipt: Receipt? = null,
)

/**
 * Optional, revocable per-peer inbox consent policy (G3 3.1, F14).
 * Manual acceptance is the strict default.
 */
data class PeerInboxPolicy(
    val peerId: String,
    val autoAcceptEnabled: Boolean = false,
    val maxBytes: Long? = null,
)

data class QueuedOffer(
    val offerId: String,
    val peerId: String,
    val expectedPeerCertSha256Hex: String,
    val sanitizedDisplayName: String,
    val mimeTypeHint: String,
    val sizeBytes: Long?,
    val contentFingerprintHex: String?,
    val temporaryUriRef: String,
    val createdAtUtcMs: Long,
    val grantActive: Boolean = true,
    val canceled: Boolean = false,
    val cancelPendingOffline: Boolean = false,
    val acceptedCount: Int = 0,
    val assignedDestinationId: String? = null,
    val committedReceipt: Receipt? = null,
)

sealed interface AcceptOfferResult {
    data class Accepted(val offerId: String, val destinationId: String, val duplicateTapIgnored: Boolean) : AcceptOfferResult
    data class Rejected(val status: OfferStatus, val diagnosis: String) : AcceptOfferResult
}

sealed interface IncomingOfferDecision {
    data object AutoAccept : IncomingOfferDecision
    data class ManualApprovalRequired(val reason: String) : IncomingOfferDecision
}

/**
 * Outbox/Share offer lifecycle manager (G3 3.1–3.2, F08, F13, F14).
 *
 * Guarantees:
 * - Zero background wake when the peer phone/PC is absent (never displays "Delivered" while queued).
 * - Zero auto-start on device unlock when app is closed.
 * - Double-tap Accept is idempotent (produces ONE item and ONE destination).
 * - Detects changed queued files, stale peer identities, revoked peers, and offline cancels ("Checking status").
 * - Treats externally supplied display names and MIME types as untrusted.
 */
class OffersManager {
    private val offers = LinkedHashMap<String, QueuedOffer>()
    private val inboxPolicies = HashMap<String, PeerInboxPolicy>()

    /** Android unlock with app closed MUST NEVER start background work (F14). */
    fun shouldAutoStartOnUnlock(): Boolean = false

    @Synchronized
    fun enqueueShare(
        offerId: String,
        peerId: String,
        expectedPeerCertSha256Hex: String,
        untrustedDisplayName: String,
        untrustedMimeType: String?,
        sizeBytes: Long?,
        contentFingerprintHex: String?,
        temporaryUriRef: String,
        nowUtcMs: Long,
    ): QueuedOffer {
        require(offerId.isNotBlank()) { "offerId must not be blank" }
        val cleanName = Source.sanitizeDisplayName(untrustedDisplayName).ifEmpty { "shared_item" }
        val safeMime = sanitizeMimeType(untrustedMimeType)
        val record = QueuedOffer(
            offerId = offerId,
            peerId = peerId,
            expectedPeerCertSha256Hex = expectedPeerCertSha256Hex.lowercase(),
            sanitizedDisplayName = cleanName,
            mimeTypeHint = safeMime,
            sizeBytes = sizeBytes,
            contentFingerprintHex = contentFingerprintHex?.lowercase(),
            temporaryUriRef = temporaryUriRef,
            createdAtUtcMs = nowUtcMs,
        )
        offers[offerId] = record
        return record
    }

    /**
     * G3 3.2 contract:
     * resolveOffer(id) -> WAITING | NEEDS_PERMISSION | READY | CANCELED | ALREADY_COMMITTED
     */
    @Synchronized
    fun resolveOffer(
        offerId: String,
        peerReachable: Boolean,
        authenticatedPeerCertSha256Hex: String?,
        peerRevoked: Boolean,
        currentContentFingerprintHex: String?,
        grantActive: Boolean,
    ): ResolvedOffer {
        val rec = offers[offerId]
            ?: return ResolvedOffer(offerId, OfferStatus.CANCELED, "Offer not found")

        rec.committedReceipt?.let {
            return ResolvedOffer(offerId, OfferStatus.ALREADY_COMMITTED, "Already committed", receipt = it)
        }
        if (rec.cancelPendingOffline) {
            return ResolvedOffer(offerId, OfferStatus.CANCELED, OFFLINE_CANCEL_LABEL)
        }
        if (rec.canceled) {
            return ResolvedOffer(offerId, OfferStatus.CANCELED, "Canceled")
        }
        if (peerRevoked) {
            return ResolvedOffer(offerId, OfferStatus.NEEDS_PERMISSION, "Peer revoked; pair again")
        }
        if (!grantActive || !rec.grantActive) {
            return ResolvedOffer(offerId, OfferStatus.NEEDS_PERMISSION, "File access expired; reselect item")
        }
        if (rec.contentFingerprintHex != null &&
            currentContentFingerprintHex != null &&
            !rec.contentFingerprintHex.equals(currentContentFingerprintHex, ignoreCase = true)
        ) {
            return ResolvedOffer(offerId, OfferStatus.NEEDS_PERMISSION, "File changed; review before sending")
        }
        if (!peerReachable) {
            return ResolvedOffer(offerId, OfferStatus.WAITING, "Peer unavailable; waiting for session")
        }
        if (authenticatedPeerCertSha256Hex == null ||
            !CertFingerprint.constantTimeEqualsHex(rec.expectedPeerCertSha256Hex, authenticatedPeerCertSha256Hex)
        ) {
            return ResolvedOffer(offerId, OfferStatus.NEEDS_PERMISSION, "Peer identity changed; verify pairing")
        }
        return ResolvedOffer(offerId, OfferStatus.READY, "Ready to send")
    }

    /**
     * Double-tap Accept produces strictly ONE accepted item and ONE destination (F14).
     */
    @Synchronized
    fun acceptOffer(
        offerId: String,
        peerReachable: Boolean,
        authenticatedPeerCertSha256Hex: String?,
        peerRevoked: Boolean,
        currentContentFingerprintHex: String?,
        grantActive: Boolean,
        destinationFactory: () -> String,
    ): AcceptOfferResult {
        val rec = offers[offerId]
            ?: return AcceptOfferResult.Rejected(OfferStatus.CANCELED, "Offer not found")

        if (rec.acceptedCount > 0 && rec.assignedDestinationId != null && !rec.canceled) {
            return AcceptOfferResult.Accepted(
                offerId = offerId,
                destinationId = rec.assignedDestinationId,
                duplicateTapIgnored = true,
            )
        }

        val resolved = resolveOffer(
            offerId = offerId,
            peerReachable = peerReachable,
            authenticatedPeerCertSha256Hex = authenticatedPeerCertSha256Hex,
            peerRevoked = peerRevoked,
            currentContentFingerprintHex = currentContentFingerprintHex,
            grantActive = grantActive,
        )
        if (resolved.status != OfferStatus.READY) {
            return AcceptOfferResult.Rejected(resolved.status, resolved.diagnosis)
        }

        val destId = destinationFactory()
        offers[offerId] = rec.copy(
            acceptedCount = 1,
            assignedDestinationId = destId,
        )
        return AcceptOfferResult.Accepted(offerId, destId, duplicateTapIgnored = false)
    }

    @Synchronized
    fun cancelOffer(offerId: String, online: Boolean): ResolvedOffer {
        val rec = offers[offerId]
            ?: return ResolvedOffer(offerId, OfferStatus.CANCELED, "Offer not found")
        rec.committedReceipt?.let {
            return ResolvedOffer(offerId, OfferStatus.ALREADY_COMMITTED, "Already committed", receipt = it)
        }
        val updated = rec.copy(
            canceled = true,
            cancelPendingOffline = !online,
        )
        offers[offerId] = updated
        val label = if (online) "Canceled" else OFFLINE_CANCEL_LABEL
        return ResolvedOffer(offerId, OfferStatus.CANCELED, label)
    }

    @Synchronized
    fun markCommitted(offerId: String, receipt: Receipt) {
        val rec = offers[offerId] ?: return
        offers[offerId] = rec.copy(
            committedReceipt = receipt,
            canceled = false,
            cancelPendingOffline = false,
        )
    }

    @Synchronized
    fun setPeerInboxPolicy(policy: PeerInboxPolicy) {
        require(policy.maxBytes == null || policy.maxBytes >= 0L) { "maxBytes must be >= 0" }
        inboxPolicies[policy.peerId] = policy
    }

    @Synchronized
    fun revokeAutoAccept(peerId: String) {
        val existing = inboxPolicies[peerId]
        inboxPolicies[peerId] = (existing ?: PeerInboxPolicy(peerId)).copy(autoAcceptEnabled = false, maxBytes = null)
    }

    @Synchronized
    fun evaluateIncomingOffer(peerId: String, sizeBytes: Long): IncomingOfferDecision {
        val policy = inboxPolicies[peerId]
            ?: return IncomingOfferDecision.ManualApprovalRequired("Manual approval required by default")
        if (!policy.autoAcceptEnabled) {
            return IncomingOfferDecision.ManualApprovalRequired("Automatic receipt is disabled for this peer")
        }
        val max = policy.maxBytes
        if (max != null && sizeBytes > max) {
            return IncomingOfferDecision.ManualApprovalRequired("File exceeds per-peer inbox limit ($sizeBytes > $max)")
        }
        return IncomingOfferDecision.AutoAccept
    }

    @Synchronized
    fun get(offerId: String): QueuedOffer? = offers[offerId]

    companion object {
        const val OFFLINE_CANCEL_LABEL = "Checking status"

        fun sanitizeMimeType(raw: String?): String {
            val cleaned = raw?.trim()?.lowercase()?.takeWhile { it != ';' } ?: return "application/octet-stream"
            val slash = cleaned.indexOf('/')
            if (slash <= 0 || slash == cleaned.lastIndex) return "application/octet-stream"
            val validChars = cleaned.all { it.isLetterOrDigit() || it in "/.-+_" }
            return if (validChars && cleaned.length <= 128) cleaned else "application/octet-stream"
        }
    }
}
