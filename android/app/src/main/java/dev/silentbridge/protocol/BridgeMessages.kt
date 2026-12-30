package dev.silentbridge.protocol

// Immutable Kotlin representation of proto/bridge.proto (package silentbridge.v1).
// Field numbers and enum numeric values match proto/bridge.proto verbatim.
// Uses ULong/UInt for unsigned 64-bit/32-bit wire fields so API 24-35+ behave identically
// without signed 32-bit overflow or API 26+ java.lang.Long unsigned helper calls.

enum class FrameErrorCode(val number: Int) {
    FRAME_ERROR_UNSPECIFIED(0),
    INCOMPLETE_HEADER(1),
    INCOMPLETE_PAYLOAD(2),
    INVALID_FRAME_TYPE(3),
    EMPTY_PAYLOAD(4),
    OVERSIZED_PAYLOAD(5),
    INVALID_PROTOBUF(6);

    companion object {
        fun fromNumber(n: Int): FrameErrorCode =
            entries.firstOrNull { it.number == n } ?: FRAME_ERROR_UNSPECIFIED
    }
}

enum class IncompatibleReason(val number: Int) {
    INCOMPATIBLE_REASON_UNSPECIFIED(0),
    INCOMPATIBLE_MAJOR_MISMATCH(1),
    INCOMPATIBLE_MISSING_REQUIRED_CAPABILITY(2),
    INCOMPATIBLE_INVALID_LIMITS(3);

    companion object {
        fun fromNumber(n: Int): IncompatibleReason =
            entries.firstOrNull { it.number == n } ?: INCOMPATIBLE_REASON_UNSPECIFIED
    }
}

enum class ErrorCode(val number: Int) {
    ERROR_UNSPECIFIED(0),
    ERROR_MAJOR_MISMATCH(1),
    ERROR_INVALID_LIMITS(2),
    ERROR_UNAUTHORIZED(3),
    ERROR_REVOKED(4),
    ERROR_INVALID_FRAME(5),
    ERROR_INVALID_OFFSET(6),
    ERROR_DIGEST_MISMATCH(7),
    ERROR_SIZE_CONFLICT(8),
    ERROR_DESTINATION_BLOCKED(9),
    ERROR_INSUFFICIENT_SPACE(10),
    ERROR_SOURCE_CHANGED(11),
    ERROR_STALLED_TIMEOUT(12),
    ERROR_QUOTA_EXCEEDED(13),
    ERROR_EXPIRED(14),
    ERROR_GRANT_DENIED(15),
    ERROR_INTERNAL(16);

    companion object {
        fun fromNumber(n: Int): ErrorCode =
            entries.firstOrNull { it.number == n } ?: ERROR_UNSPECIFIED
    }
}

enum class CapabilityFlag(val number: Int) {
    CAP_UNSPECIFIED(0),
    CAP_FILE_TRANSFER(1),
    CAP_RESUME(2),
    CAP_BROWSE(3),
    CAP_TEXT_HANDOFF(4),
    CAP_DESK_MODE(5),
    CAP_CONTROL_DISCRETE(6),
    CAP_CONTROL_CONTINUOUS(7);

    companion object {
        fun fromNumber(n: Int): CapabilityFlag =
            entries.firstOrNull { it.number == n } ?: CAP_UNSPECIFIED
    }
}

enum class SourceMode(val number: Int) {
    SOURCE_MODE_UNSPECIFIED(0),
    SOURCE_RESUMABLE(1),
    SOURCE_RESTART_ONLY(2);

    companion object {
        fun fromNumber(n: Int): SourceMode =
            entries.firstOrNull { it.number == n } ?: SOURCE_MODE_UNSPECIFIED
    }
}

enum class OfferDecision(val number: Int) {
    OFFER_DECISION_UNSPECIFIED(0),
    OFFER_ACCEPT(1),
    OFFER_RESUME(2),
    OFFER_DECLINE(3),
    OFFER_WAIT_APPROVAL(4),
    OFFER_ALREADY_COMMITTED(5),
    OFFER_BLOCKED(6);

    companion object {
        fun fromNumber(n: Int): OfferDecision =
            entries.firstOrNull { it.number == n } ?: OFFER_DECISION_UNSPECIFIED
    }
}

enum class AckStatus(val number: Int) {
    ACK_STATUS_UNSPECIFIED(0),
    ACK_PROGRESS(1),
    ACK_RETRY_FROM(2),
    ACK_BLOCKED(3);

    companion object {
        fun fromNumber(n: Int): AckStatus =
            entries.firstOrNull { it.number == n } ?: ACK_STATUS_UNSPECIFIED
    }
}

enum class TransferState(val number: Int) {
    TRANSFER_UNKNOWN(0),
    TRANSFER_OFFERED(1),
    TRANSFER_STAGING(2),
    TRANSFER_PREPARED(3),
    TRANSFER_COMMITTED(4),
    TRANSFER_CANCELING(5),
    TRANSFER_CANCELED(6),
    TRANSFER_REVIEW(7);

    companion object {
        fun fromNumber(n: Int): TransferState =
            entries.firstOrNull { it.number == n } ?: TRANSFER_UNKNOWN
    }
}

enum class RecoveryOutcome(val number: Int) {
    RECOVERY_OUTCOME_UNSPECIFIED(0),
    RECOVERY_RESUME(1),
    RECOVERY_FINISH_PUBLICATION(2),
    RECOVERY_COMMITTED(3),
    RECOVERY_COMPLETE_CANCEL(4),
    RECOVERY_CANCELED(5),
    RECOVERY_REVIEW(6);

    companion object {
        fun fromNumber(n: Int): RecoveryOutcome =
            entries.firstOrNull { it.number == n } ?: RECOVERY_OUTCOME_UNSPECIFIED
    }
}

enum class ReviewReason(val number: Int) {
    REVIEW_REASON_UNSPECIFIED(0),
    REVIEW_DESTINATION_CONFLICT(1),
    REVIEW_CONTENT_MISMATCH(2),
    REVIEW_IDENTITY_MISMATCH(3),
    REVIEW_MISSING_OBJECT(4),
    REVIEW_CONSENT_REVOKED(5),
    REVIEW_METADATA_CONFLICT(6),
    REVIEW_RECEIPT_EVICTED(7),
    REVIEW_SOURCE_CHANGED(8),
    REVIEW_CORRUPT_PREFIX(9),
    REVIEW_LOCKED_DESTINATION(10);

    companion object {
        fun fromNumber(n: Int): ReviewReason =
            entries.firstOrNull { it.number == n } ?: REVIEW_REASON_UNSPECIFIED
    }
}

enum class CancelOutcome(val number: Int) {
    CANCEL_OUTCOME_UNSPECIFIED(0),
    CANCEL_COMPLETE(1),
    CANCEL_ALREADY_CANCELED(2),
    CANCEL_ALREADY_COMMITTED(3),
    CANCEL_REVIEW(4);

    companion object {
        fun fromNumber(n: Int): CancelOutcome =
            entries.firstOrNull { it.number == n } ?: CANCEL_OUTCOME_UNSPECIFIED
    }
}

enum class DeskState(val number: Int) {
    DESK_INACTIVE(0),
    DESK_ACTIVE(1),
    DESK_EXPIRED(2),
    DESK_STOPPED(3);

    companion object {
        fun fromNumber(n: Int): DeskState =
            entries.firstOrNull { it.number == n } ?: DESK_INACTIVE
    }
}

enum class ControlState(val number: Int) {
    CONTROL_INACTIVE(0),
    CONTROL_AWAITING_APPROVAL(1),
    CONTROL_ACTIVE(2),
    CONTROL_PAUSED(3),
    CONTROL_STOPPED(4),
    CONTROL_EXPIRED(5);

    companion object {
        fun fromNumber(n: Int): ControlState =
            entries.firstOrNull { it.number == n } ?: CONTROL_INACTIVE
    }
}

enum class DiscreteAction(val number: Int) {
    ACTION_UNSPECIFIED(0),
    ACTION_PLAY_PAUSE(1),
    ACTION_NEXT_TRACK(2),
    ACTION_PREV_TRACK(3),
    ACTION_VOLUME_UP(4),
    ACTION_VOLUME_DOWN(5),
    ACTION_VOLUME_MUTE(6),
    ACTION_SLIDE_NEXT(7),
    ACTION_SLIDE_PREV(8);

    companion object {
        fun fromNumber(n: Int): DiscreteAction =
            entries.firstOrNull { it.number == n } ?: ACTION_UNSPECIFIED
    }
}

enum class InputEventKind(val number: Int) {
    INPUT_UNSPECIFIED(0),
    INPUT_POINTER_MOVE(1),
    INPUT_MOUSE_BUTTON(2),
    INPUT_SCROLL(3),
    INPUT_KEY(4),
    INPUT_RELEASE_ALL(5);

    companion object {
        fun fromNumber(n: Int): InputEventKind =
            entries.firstOrNull { it.number == n } ?: INPUT_UNSPECIFIED
    }
}

/** Sealed hierarchy representing Envelope.oneof payload (proto tags 10..65). */
sealed interface EnvelopePayload {
    val fieldNumber: Int
}

data class Envelope(
    val protocolMajor: UInt = BridgeConstants.PROTOCOL_MAJOR.toUInt(),
    val protocolMinor: UInt = BridgeConstants.PROTOCOL_MINOR.toUInt(),
    val streamId: ULong = 0uL,
    val seqNo: ULong = 0uL,
    val payload: EnvelopePayload,
)

// --- Control family (10..18) ---

data class Hello(
    val protocolMajor: UInt = BridgeConstants.PROTOCOL_MAJOR.toUInt(),
    val protocolMinor: UInt = BridgeConstants.PROTOCOL_MINOR.toUInt(),
    val capabilities: List<CapabilityFlag> = emptyList(),
    val maxChunkBytes: UInt = BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt(),
    val maxWindowBytes: UInt = BridgeConstants.MAX_WINDOW_BYTES.toUInt(),
    val sessionNonce: ByteArray = ByteArray(0),
    val enrollmentOnly: Boolean = false,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_HELLO

    override fun equals(other: Any?): Boolean =
        this === other || (other is Hello &&
            protocolMajor == other.protocolMajor &&
            protocolMinor == other.protocolMinor &&
            capabilities == other.capabilities &&
            maxChunkBytes == other.maxChunkBytes &&
            maxWindowBytes == other.maxWindowBytes &&
            sessionNonce.contentEquals(other.sessionNonce) &&
            enrollmentOnly == other.enrollmentOnly)

    override fun hashCode(): Int {
        var r = protocolMajor.hashCode()
        r = 31 * r + protocolMinor.hashCode()
        r = 31 * r + capabilities.hashCode()
        r = 31 * r + maxChunkBytes.hashCode()
        r = 31 * r + maxWindowBytes.hashCode()
        r = 31 * r + sessionNonce.contentHashCode()
        r = 31 * r + enrollmentOnly.hashCode()
        return r
    }
}

data class HelloAck(
    val accepted: Boolean = false,
    val agreedMajor: UInt = 0u,
    val agreedMinor: UInt = 0u,
    val agreedCapabilities: List<CapabilityFlag> = emptyList(),
    val agreedChunkBytes: UInt = 0u,
    val agreedWindowBytes: UInt = 0u,
    val incompatibleReason: IncompatibleReason = IncompatibleReason.INCOMPATIBLE_REASON_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_HELLO_ACK
}

data class Ping(
    val nonce: ULong = 0uL,
    val sentAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PING
}

data class Pong(
    val nonce: ULong = 0uL,
    val echoedAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PONG
}

data class ErrorMessage(
    val code: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val message: String = "",
    val transferId: String = "",
    val fatal: Boolean = false,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_ERROR
}

data class Goodbye(
    val reason: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_GOODBYE
}

data class PeerSleeping(
    val estimatedWaitMs: ULong = 0uL,
    val reason: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PEER_SLEEPING
}

data class RevokeNotice(
    val reason: String = "",
    val revokedAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_REVOKE_NOTICE
}

data class DeskModeState(
    val state: DeskState = DeskState.DESK_INACTIVE,
    val expiresAtUtcMs: ULong = 0uL,
    val reason: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_DESK_MODE_STATE
}

// --- Pairing family (20..23) -- enrollment-only ---

data class PairRequest(
    val invitationId: String = "",
    val deviceCertSha256: ByteArray = ByteArray(0),
    val clientNonce: ByteArray = ByteArray(0),
    val usesQr: Boolean = false,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PAIR_REQUEST

    override fun equals(other: Any?): Boolean =
        this === other || (other is PairRequest &&
            invitationId == other.invitationId &&
            deviceCertSha256.contentEquals(other.deviceCertSha256) &&
            clientNonce.contentEquals(other.clientNonce) &&
            usesQr == other.usesQr)

    override fun hashCode(): Int {
        var r = invitationId.hashCode()
        r = 31 * r + deviceCertSha256.contentHashCode()
        r = 31 * r + clientNonce.contentHashCode()
        r = 31 * r + usesQr.hashCode()
        return r
    }
}

data class PairChallenge(
    val invitationId: String = "",
    val deviceCertSha256: ByteArray = ByteArray(0),
    val serverNonce: ByteArray = ByteArray(0),
    val verificationCode: String = "",
    val expiresAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PAIR_CHALLENGE

    override fun equals(other: Any?): Boolean =
        this === other || (other is PairChallenge &&
            invitationId == other.invitationId &&
            deviceCertSha256.contentEquals(other.deviceCertSha256) &&
            serverNonce.contentEquals(other.serverNonce) &&
            verificationCode == other.verificationCode &&
            expiresAtUtcMs == other.expiresAtUtcMs)

    override fun hashCode(): Int {
        var r = invitationId.hashCode()
        r = 31 * r + deviceCertSha256.contentHashCode()
        r = 31 * r + serverNonce.contentHashCode()
        r = 31 * r + verificationCode.hashCode()
        r = 31 * r + expiresAtUtcMs.hashCode()
        return r
    }
}

data class PairConfirm(
    val invitationId: String = "",
    val approved: Boolean = false,
    val transcriptSha256: ByteArray = ByteArray(0),
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PAIR_CONFIRM

    override fun equals(other: Any?): Boolean =
        this === other || (other is PairConfirm &&
            invitationId == other.invitationId &&
            approved == other.approved &&
            transcriptSha256.contentEquals(other.transcriptSha256))

    override fun hashCode(): Int {
        var r = invitationId.hashCode()
        r = 31 * r + approved.hashCode()
        r = 31 * r + transcriptSha256.contentHashCode()
        return r
    }
}

data class PairResult(
    val paired: Boolean = false,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
    val pairedAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_PAIR_RESULT
}

// --- File transfer family (30..39) ---

data class Receipt(
    val transferId: String = "",
    val finalFileSha256: ByteArray = ByteArray(0),
    val totalBytes: ULong = 0uL,
    val committedAtUtcMs: ULong = 0uL,
    val alreadyCommitted: Boolean = false,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_RECEIPT

    override fun equals(other: Any?): Boolean =
        this === other || (other is Receipt &&
            transferId == other.transferId &&
            finalFileSha256.contentEquals(other.finalFileSha256) &&
            totalBytes == other.totalBytes &&
            committedAtUtcMs == other.committedAtUtcMs &&
            alreadyCommitted == other.alreadyCommitted)

    override fun hashCode(): Int {
        var r = transferId.hashCode()
        r = 31 * r + finalFileSha256.contentHashCode()
        r = 31 * r + totalBytes.hashCode()
        r = 31 * r + committedAtUtcMs.hashCode()
        r = 31 * r + alreadyCommitted.hashCode()
        return r
    }
}

data class Offer(
    val transferId: String = "",
    val displayName: String = "",
    val totalBytes: ULong = 0uL,
    val chunkBytes: UInt = 0u,
    val totalChunks: ULong = 0uL,
    val manifestSha256: ByteArray = ByteArray(0),
    val expectedFileSha256: ByteArray = ByteArray(0),
    val sourceMode: SourceMode = SourceMode.SOURCE_MODE_UNSPECIFIED,
    val createdAtUtcMs: ULong = 0uL,
    val resumeLimitBytes: ULong? = null,
    val mimeTypeHint: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_OFFER

    override fun equals(other: Any?): Boolean =
        this === other || (other is Offer &&
            transferId == other.transferId &&
            displayName == other.displayName &&
            totalBytes == other.totalBytes &&
            chunkBytes == other.chunkBytes &&
            totalChunks == other.totalChunks &&
            manifestSha256.contentEquals(other.manifestSha256) &&
            expectedFileSha256.contentEquals(other.expectedFileSha256) &&
            sourceMode == other.sourceMode &&
            createdAtUtcMs == other.createdAtUtcMs &&
            resumeLimitBytes == other.resumeLimitBytes &&
            mimeTypeHint == other.mimeTypeHint)

    override fun hashCode(): Int {
        var r = transferId.hashCode()
        r = 31 * r + displayName.hashCode()
        r = 31 * r + totalBytes.hashCode()
        r = 31 * r + chunkBytes.hashCode()
        r = 31 * r + totalChunks.hashCode()
        r = 31 * r + manifestSha256.contentHashCode()
        r = 31 * r + expectedFileSha256.contentHashCode()
        r = 31 * r + sourceMode.hashCode()
        r = 31 * r + createdAtUtcMs.hashCode()
        r = 31 * r + (resumeLimitBytes?.hashCode() ?: 0)
        r = 31 * r + mimeTypeHint.hashCode()
        return r
    }
}

data class OfferReply(
    val transferId: String = "",
    val decision: OfferDecision = OfferDecision.OFFER_DECISION_UNSPECIFIED,
    val resumeOffsetBytes: ULong = 0uL,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
    val existingReceipt: Receipt? = null,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_OFFER_REPLY
}

data class ChunkData(
    val transferId: String = "",
    val chunkIndex: ULong = 0uL,
    val offsetBytes: ULong = 0uL,
    val data: ByteArray = ByteArray(0),
    val chunkSha256: ByteArray = ByteArray(0),
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CHUNK_DATA

    override fun equals(other: Any?): Boolean =
        this === other || (other is ChunkData &&
            transferId == other.transferId &&
            chunkIndex == other.chunkIndex &&
            offsetBytes == other.offsetBytes &&
            data.contentEquals(other.data) &&
            chunkSha256.contentEquals(other.chunkSha256))

    override fun hashCode(): Int {
        var r = transferId.hashCode()
        r = 31 * r + chunkIndex.hashCode()
        r = 31 * r + offsetBytes.hashCode()
        r = 31 * r + data.contentHashCode()
        r = 31 * r + chunkSha256.contentHashCode()
        return r
    }
}

data class ChunkAck(
    val transferId: String = "",
    val status: AckStatus = AckStatus.ACK_STATUS_UNSPECIFIED,
    val bytesWritten: ULong = 0uL,
    val durableOffset: ULong = 0uL,
    val retryFromOffset: ULong = 0uL,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CHUNK_ACK
}

data class Finish(
    val transferId: String = "",
    val totalBytes: ULong = 0uL,
    val finalFileSha256: ByteArray = ByteArray(0),
    val totalChunks: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_FINISH

    override fun equals(other: Any?): Boolean =
        this === other || (other is Finish &&
            transferId == other.transferId &&
            totalBytes == other.totalBytes &&
            finalFileSha256.contentEquals(other.finalFileSha256) &&
            totalChunks == other.totalChunks)

    override fun hashCode(): Int {
        var r = transferId.hashCode()
        r = 31 * r + totalBytes.hashCode()
        r = 31 * r + finalFileSha256.contentHashCode()
        r = 31 * r + totalChunks.hashCode()
        return r
    }
}

data class StatusQuery(
    val transferId: String = "",
    val manifestSha256: ByteArray = ByteArray(0),
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_STATUS_QUERY

    override fun equals(other: Any?): Boolean =
        this === other || (other is StatusQuery &&
            transferId == other.transferId &&
            manifestSha256.contentEquals(other.manifestSha256))

    override fun hashCode(): Int =
        31 * transferId.hashCode() + manifestSha256.contentHashCode()
}

data class StatusReply(
    val transferId: String = "",
    val state: TransferState = TransferState.TRANSFER_UNKNOWN,
    val durableOffset: ULong = 0uL,
    val receipt: Receipt? = null,
    val reviewReason: ReviewReason = ReviewReason.REVIEW_REASON_UNSPECIFIED,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_STATUS_REPLY
}

data class Cancel(
    val transferId: String = "",
    val reason: String = "",
    val requestedAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CANCEL
}

data class CancelReply(
    val transferId: String = "",
    val outcome: CancelOutcome = CancelOutcome.CANCEL_OUTCOME_UNSPECIFIED,
    val receipt: Receipt? = null,
    val reviewReason: ReviewReason = ReviewReason.REVIEW_REASON_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CANCEL_REPLY
}

// --- Browse family (40..44) -- opaque handles only ---

data class BrowseEntry(
    val itemId: String = "",
    val name: String = "",
    val isDirectory: Boolean = false,
    val sizeBytes: ULong = 0uL,
    val modifiedAtUtcMs: ULong = 0uL,
)

data class BrowseListRequest(
    val grantId: String = "",
    val parentId: String = "",
    val cursor: String = "",
    val pageSize: UInt = 0u,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_BROWSE_LIST_REQUEST
}

data class BrowseListResponse(
    val grantId: String = "",
    val parentId: String = "",
    val entries: List<BrowseEntry> = emptyList(),
    val nextCursor: String = "",
    val catalogVersion: ULong = 0uL,
    val accessDenied: Boolean = false,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_BROWSE_LIST_RESPONSE
}

data class BrowseOpenRequest(
    val grantId: String = "",
    val itemId: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_BROWSE_OPEN_REQUEST
}

data class BrowseOpenResponse(
    val grantId: String = "",
    val itemId: String = "",
    val allowed: Boolean = false,
    val requiresLocalConfirmation: Boolean = false,
    val sizeBytes: ULong = 0uL,
    val manifestSha256: ByteArray = ByteArray(0),
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_BROWSE_OPEN_RESPONSE

    override fun equals(other: Any?): Boolean =
        this === other || (other is BrowseOpenResponse &&
            grantId == other.grantId &&
            itemId == other.itemId &&
            allowed == other.allowed &&
            requiresLocalConfirmation == other.requiresLocalConfirmation &&
            sizeBytes == other.sizeBytes &&
            manifestSha256.contentEquals(other.manifestSha256) &&
            errorCode == other.errorCode &&
            detail == other.detail)

    override fun hashCode(): Int {
        var r = grantId.hashCode()
        r = 31 * r + itemId.hashCode()
        r = 31 * r + allowed.hashCode()
        r = 31 * r + requiresLocalConfirmation.hashCode()
        r = 31 * r + sizeBytes.hashCode()
        r = 31 * r + manifestSha256.contentHashCode()
        r = 31 * r + errorCode.hashCode()
        r = 31 * r + detail.hashCode()
        return r
    }
}

data class BrowseGrantRevoked(
    val grantId: String = "",
    val revokedAtUtcMs: ULong = 0uL,
    val reason: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_BROWSE_GRANT_REVOKED
}

// --- Text handoff family (50..51) ---

data class TextOffer(
    val textId: String = "",
    val utf8Text: ByteArray = ByteArray(0),
    val createdAtUtcMs: ULong = 0uL,
    val expiresAtUtcMs: ULong = 0uL,
    val markedSensitive: Boolean = false,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_TEXT_OFFER

    // F16: Never leak text handoff content in toString() / logs.
    override fun toString(): String =
        "TextOffer(textId=$textId, byteLength=${utf8Text.size}, createdAtUtcMs=$createdAtUtcMs, " +
            "expiresAtUtcMs=$expiresAtUtcMs, markedSensitive=$markedSensitive)"

    override fun equals(other: Any?): Boolean =
        this === other || (other is TextOffer &&
            textId == other.textId &&
            utf8Text.contentEquals(other.utf8Text) &&
            createdAtUtcMs == other.createdAtUtcMs &&
            expiresAtUtcMs == other.expiresAtUtcMs &&
            markedSensitive == other.markedSensitive)

    override fun hashCode(): Int {
        var r = textId.hashCode()
        r = 31 * r + utf8Text.contentHashCode()
        r = 31 * r + createdAtUtcMs.hashCode()
        r = 31 * r + expiresAtUtcMs.hashCode()
        r = 31 * r + markedSensitive.hashCode()
        return r
    }
}

data class TextAck(
    val textId: String = "",
    val accepted: Boolean = false,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_TEXT_ACK
}

// --- Remote control family (60..65) ---

data class ControlSessionRequest(
    val sessionId: String = "",
    val requestContinuousInput: Boolean = false,
    val requestedDurationMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_SESSION_REQUEST
}

data class ControlSessionResponse(
    val sessionId: String = "",
    val state: ControlState = ControlState.CONTROL_INACTIVE,
    val continuousGranted: Boolean = false,
    val expiresAtUtcMs: ULong = 0uL,
    val errorCode: ErrorCode = ErrorCode.ERROR_UNSPECIFIED,
    val detail: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_SESSION_RESPONSE
}

data class ControlDiscreteCommand(
    val sessionId: String = "",
    val action: DiscreteAction = DiscreteAction.ACTION_UNSPECIFIED,
    val sentAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_DISCRETE_COMMAND
}

data class ControlContinuousInput(
    val sessionId: String = "",
    val kind: InputEventKind = InputEventKind.INPUT_UNSPECIFIED,
    val deltaX: Int = 0,
    val deltaY: Int = 0,
    val code: UInt = 0u,
    val pressed: Boolean = false,
    val sentAtUtcMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_CONTINUOUS_INPUT
}

data class ControlStop(
    val sessionId: String = "",
    val reason: String = "",
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_STOP
}

data class ControlStatus(
    val sessionId: String = "",
    val state: ControlState = ControlState.CONTROL_INACTIVE,
    val pausedReason: String = "",
    val remainingMs: ULong = 0uL,
) : EnvelopePayload {
    override val fieldNumber: Int = BridgeConstants.TAG_CONTROL_STATUS
}
