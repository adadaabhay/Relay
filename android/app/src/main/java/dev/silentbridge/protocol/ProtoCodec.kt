package dev.silentbridge.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Swap-in hook for generated protobuf-javalite bindings once protoc +
 * protobuf-gradle-plugin are enabled in app/build.gradle.kts.
 */
interface EnvelopeWireAdapter {
    fun encode(envelope: Envelope): ByteArray
    fun decode(bytes: ByteArray): Envelope
}

class ProtoDecodeException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Self-contained, bounded proto3 wire encoder/decoder matching proto/bridge.proto verbatim.
 * Zero external runtime dependency; ignores unknown additive proto3 fields per spec.
 */
object ProtoCodec : EnvelopeWireAdapter {

    private const val WIRE_VARINT = 0
    private const val WIRE_FIXED64 = 1
    private const val WIRE_LEN = 2
    private const val WIRE_FIXED32 = 5
    private const val MAX_NESTING_DEPTH = 16

    override fun encode(envelope: Envelope): ByteArray {
        val w = WireWriter()
        w.writeUInt32(1, envelope.protocolMajor)
        w.writeUInt32(2, envelope.protocolMinor)
        w.writeUInt64(3, envelope.streamId)
        w.writeUInt64(4, envelope.seqNo)

        val payloadBytes = encodePayload(envelope.payload)
        w.writeBytesAlways(envelope.payload.fieldNumber, payloadBytes)
        return w.toByteArray()
    }

    override fun decode(bytes: ByteArray): Envelope {
        val r = WireReader(bytes, 0, bytes.size, depth = 0)
        var major = 0u
        var minor = 0u
        var streamId = 0uL
        var seqNo = 0uL
        var payloadField: Int? = null
        var payloadSlice: ByteSlice? = null

        while (r.hasRemaining()) {
            val (fieldNum, wireType) = r.readTag()
            when (fieldNum) {
                1 -> {
                    requireWire(wireType, WIRE_VARINT, "Envelope.protocol_major")
                    major = r.readUInt32()
                }
                2 -> {
                    requireWire(wireType, WIRE_VARINT, "Envelope.protocol_minor")
                    minor = r.readUInt32()
                }
                3 -> {
                    requireWire(wireType, WIRE_VARINT, "Envelope.stream_id")
                    streamId = r.readUInt64()
                }
                4 -> {
                    requireWire(wireType, WIRE_VARINT, "Envelope.seq_no")
                    seqNo = r.readUInt64()
                }
                in PAYLOAD_TAGS -> {
                    requireWire(wireType, WIRE_LEN, "Envelope.payload#$fieldNum")
                    if (payloadField != null) {
                        throw ProtoDecodeException("Multiple Envelope payload oneof fields set: $payloadField and $fieldNum")
                    }
                    payloadField = fieldNum
                    payloadSlice = r.readSlice()
                }
                else -> r.skipField(wireType)
            }
        }

        val field = payloadField ?: throw ProtoDecodeException("Envelope missing required payload oneof field")
        val slice = payloadSlice!!
        val payload = decodePayload(field, slice.buffer, slice.offset, slice.length, depth = 1)
        return Envelope(
            protocolMajor = major,
            protocolMinor = minor,
            streamId = streamId,
            seqNo = seqNo,
            payload = payload,
        )
    }

    private fun encodePayload(p: EnvelopePayload): ByteArray {
        val w = WireWriter()
        when (p) {
            is Hello -> {
                w.writeUInt32(1, p.protocolMajor)
                w.writeUInt32(2, p.protocolMinor)
                if (p.capabilities.isNotEmpty()) {
                    val packed = WireWriter()
                    for (cap in p.capabilities) {
                        packed.writeRawVarint(cap.number.toULong())
                    }
                    w.writeBytesAlways(3, packed.toByteArray())
                }
                w.writeUInt32(4, p.maxChunkBytes)
                w.writeUInt32(5, p.maxWindowBytes)
                w.writeBytes(6, p.sessionNonce)
                w.writeBool(7, p.enrollmentOnly)
            }
            is HelloAck -> {
                w.writeBool(1, p.accepted)
                w.writeUInt32(2, p.agreedMajor)
                w.writeUInt32(3, p.agreedMinor)
                if (p.agreedCapabilities.isNotEmpty()) {
                    val packed = WireWriter()
                    for (cap in p.agreedCapabilities) {
                        packed.writeRawVarint(cap.number.toULong())
                    }
                    w.writeBytesAlways(4, packed.toByteArray())
                }
                w.writeUInt32(5, p.agreedChunkBytes)
                w.writeUInt32(6, p.agreedWindowBytes)
                w.writeEnum(7, p.incompatibleReason.number)
                w.writeString(8, p.detail)
            }
            is Ping -> {
                w.writeUInt64(1, p.nonce)
                w.writeUInt64(2, p.sentAtUtcMs)
            }
            is Pong -> {
                w.writeUInt64(1, p.nonce)
                w.writeUInt64(2, p.echoedAtUtcMs)
            }
            is ErrorMessage -> {
                w.writeEnum(1, p.code.number)
                w.writeString(2, p.message)
                w.writeString(3, p.transferId)
                w.writeBool(4, p.fatal)
            }
            is Goodbye -> w.writeString(1, p.reason)
            is PeerSleeping -> {
                w.writeUInt64(1, p.estimatedWaitMs)
                w.writeString(2, p.reason)
            }
            is RevokeNotice -> {
                w.writeString(1, p.reason)
                w.writeUInt64(2, p.revokedAtUtcMs)
            }
            is DeskModeState -> {
                w.writeEnum(1, p.state.number)
                w.writeUInt64(2, p.expiresAtUtcMs)
                w.writeString(3, p.reason)
            }
            is PairRequest -> {
                w.writeString(1, p.invitationId)
                w.writeBytes(2, p.deviceCertSha256)
                w.writeBytes(3, p.clientNonce)
                w.writeBool(4, p.usesQr)
            }
            is PairChallenge -> {
                w.writeString(1, p.invitationId)
                w.writeBytes(2, p.deviceCertSha256)
                w.writeBytes(3, p.serverNonce)
                w.writeString(4, p.verificationCode)
                w.writeUInt64(5, p.expiresAtUtcMs)
            }
            is PairConfirm -> {
                w.writeString(1, p.invitationId)
                w.writeBool(2, p.approved)
                w.writeBytes(3, p.transcriptSha256)
            }
            is PairResult -> {
                w.writeBool(1, p.paired)
                w.writeEnum(2, p.errorCode.number)
                w.writeString(3, p.detail)
                w.writeUInt64(4, p.pairedAtUtcMs)
            }
            is Offer -> {
                w.writeString(1, p.transferId)
                w.writeString(2, p.displayName)
                w.writeUInt64(3, p.totalBytes)
                w.writeUInt32(4, p.chunkBytes)
                w.writeUInt64(5, p.totalChunks)
                w.writeBytes(6, p.manifestSha256)
                w.writeBytes(7, p.expectedFileSha256)
                w.writeEnum(8, p.sourceMode.number)
                w.writeUInt64(9, p.createdAtUtcMs)
                if (p.resumeLimitBytes != null) {
                    w.writeUInt64Always(10, p.resumeLimitBytes)
                }
                w.writeString(11, p.mimeTypeHint)
            }
            is OfferReply -> {
                w.writeString(1, p.transferId)
                w.writeEnum(2, p.decision.number)
                w.writeUInt64(3, p.resumeOffsetBytes)
                w.writeEnum(4, p.errorCode.number)
                w.writeString(5, p.detail)
                if (p.existingReceipt != null) {
                    w.writeBytesAlways(6, encodeReceipt(p.existingReceipt))
                }
            }
            is ChunkData -> {
                w.writeString(1, p.transferId)
                w.writeUInt64(2, p.chunkIndex)
                w.writeUInt64(3, p.offsetBytes)
                w.writeBytes(4, p.data)
                w.writeBytes(5, p.chunkSha256)
            }
            is ChunkAck -> {
                w.writeString(1, p.transferId)
                w.writeEnum(2, p.status.number)
                w.writeUInt64(3, p.bytesWritten)
                w.writeUInt64(4, p.durableOffset)
                w.writeUInt64(5, p.retryFromOffset)
                w.writeEnum(6, p.errorCode.number)
                w.writeString(7, p.detail)
            }
            is Finish -> {
                w.writeString(1, p.transferId)
                w.writeUInt64(2, p.totalBytes)
                w.writeBytes(3, p.finalFileSha256)
                w.writeUInt64(4, p.totalChunks)
            }
            is StatusQuery -> {
                w.writeString(1, p.transferId)
                w.writeBytes(2, p.manifestSha256)
            }
            is StatusReply -> {
                w.writeString(1, p.transferId)
                w.writeEnum(2, p.state.number)
                w.writeUInt64(3, p.durableOffset)
                if (p.receipt != null) {
                    w.writeBytesAlways(4, encodeReceipt(p.receipt))
                }
                w.writeEnum(5, p.reviewReason.number)
                w.writeEnum(6, p.errorCode.number)
                w.writeString(7, p.detail)
            }
            is Cancel -> {
                w.writeString(1, p.transferId)
                w.writeString(2, p.reason)
                w.writeUInt64(3, p.requestedAtUtcMs)
            }
            is CancelReply -> {
                w.writeString(1, p.transferId)
                w.writeEnum(2, p.outcome.number)
                if (p.receipt != null) {
                    w.writeBytesAlways(3, encodeReceipt(p.receipt))
                }
                w.writeEnum(4, p.reviewReason.number)
                w.writeString(5, p.detail)
            }
            is Receipt -> return encodeReceipt(p)
            is BrowseListRequest -> {
                w.writeString(1, p.grantId)
                w.writeString(2, p.parentId)
                w.writeString(3, p.cursor)
                w.writeUInt32(4, p.pageSize)
            }
            is BrowseListResponse -> {
                w.writeString(1, p.grantId)
                w.writeString(2, p.parentId)
                for (entry in p.entries) {
                    w.writeBytesAlways(3, encodeBrowseEntry(entry))
                }
                w.writeString(4, p.nextCursor)
                w.writeUInt64(5, p.catalogVersion)
                w.writeBool(6, p.accessDenied)
                w.writeEnum(7, p.errorCode.number)
                w.writeString(8, p.detail)
            }
            is BrowseOpenRequest -> {
                w.writeString(1, p.grantId)
                w.writeString(2, p.itemId)
            }
            is BrowseOpenResponse -> {
                w.writeString(1, p.grantId)
                w.writeString(2, p.itemId)
                w.writeBool(3, p.allowed)
                w.writeBool(4, p.requiresLocalConfirmation)
                w.writeUInt64(5, p.sizeBytes)
                w.writeBytes(6, p.manifestSha256)
                w.writeEnum(7, p.errorCode.number)
                w.writeString(8, p.detail)
            }
            is BrowseGrantRevoked -> {
                w.writeString(1, p.grantId)
                w.writeUInt64(2, p.revokedAtUtcMs)
                w.writeString(3, p.reason)
            }
            is TextOffer -> {
                w.writeString(1, p.textId)
                w.writeBytes(2, p.utf8Text)
                w.writeUInt64(3, p.createdAtUtcMs)
                w.writeUInt64(4, p.expiresAtUtcMs)
                w.writeBool(5, p.markedSensitive)
            }
            is TextAck -> {
                w.writeString(1, p.textId)
                w.writeBool(2, p.accepted)
                w.writeEnum(3, p.errorCode.number)
                w.writeString(4, p.detail)
            }
            is ControlSessionRequest -> {
                w.writeString(1, p.sessionId)
                w.writeBool(2, p.requestContinuousInput)
                w.writeUInt64(3, p.requestedDurationMs)
            }
            is ControlSessionResponse -> {
                w.writeString(1, p.sessionId)
                w.writeEnum(2, p.state.number)
                w.writeBool(3, p.continuousGranted)
                w.writeUInt64(4, p.expiresAtUtcMs)
                w.writeEnum(5, p.errorCode.number)
                w.writeString(6, p.detail)
            }
            is ControlDiscreteCommand -> {
                w.writeString(1, p.sessionId)
                w.writeEnum(2, p.action.number)
                w.writeUInt64(3, p.sentAtUtcMs)
            }
            is ControlContinuousInput -> {
                w.writeString(1, p.sessionId)
                w.writeEnum(2, p.kind.number)
                w.writeInt32(3, p.deltaX)
                w.writeInt32(4, p.deltaY)
                w.writeUInt32(5, p.code)
                w.writeBool(6, p.pressed)
                w.writeUInt64(7, p.sentAtUtcMs)
            }
            is ControlStop -> {
                w.writeString(1, p.sessionId)
                w.writeString(2, p.reason)
            }
            is ControlStatus -> {
                w.writeString(1, p.sessionId)
                w.writeEnum(2, p.state.number)
                w.writeString(3, p.pausedReason)
                w.writeUInt64(4, p.remainingMs)
            }
        }
        return w.toByteArray()
    }

    private fun encodeReceipt(r: Receipt): ByteArray {
        val w = WireWriter()
        w.writeString(1, r.transferId)
        w.writeBytes(2, r.finalFileSha256)
        w.writeUInt64(3, r.totalBytes)
        w.writeUInt64(4, r.committedAtUtcMs)
        w.writeBool(5, r.alreadyCommitted)
        return w.toByteArray()
    }

    private fun encodeBrowseEntry(e: BrowseEntry): ByteArray {
        val w = WireWriter()
        w.writeString(1, e.itemId)
        w.writeString(2, e.name)
        w.writeBool(3, e.isDirectory)
        w.writeUInt64(4, e.sizeBytes)
        w.writeUInt64(5, e.modifiedAtUtcMs)
        return w.toByteArray()
    }

    private fun decodePayload(
        fieldTag: Int,
        buf: ByteArray,
        offset: Int,
        length: Int,
        depth: Int,
    ): EnvelopePayload {
        if (depth > MAX_NESTING_DEPTH) {
            throw ProtoDecodeException("Exceeded max protobuf nesting depth ($MAX_NESTING_DEPTH)")
        }
        val r = WireReader(buf, offset, length, depth)
        return when (fieldTag) {
            BridgeConstants.TAG_HELLO -> decodeHello(r)
            BridgeConstants.TAG_HELLO_ACK -> decodeHelloAck(r)
            BridgeConstants.TAG_PING -> decodePing(r)
            BridgeConstants.TAG_PONG -> decodePong(r)
            BridgeConstants.TAG_ERROR -> decodeError(r)
            BridgeConstants.TAG_GOODBYE -> decodeGoodbye(r)
            BridgeConstants.TAG_PEER_SLEEPING -> decodePeerSleeping(r)
            BridgeConstants.TAG_REVOKE_NOTICE -> decodeRevokeNotice(r)
            BridgeConstants.TAG_DESK_MODE_STATE -> decodeDeskModeState(r)
            BridgeConstants.TAG_PAIR_REQUEST -> decodePairRequest(r)
            BridgeConstants.TAG_PAIR_CHALLENGE -> decodePairChallenge(r)
            BridgeConstants.TAG_PAIR_CONFIRM -> decodePairConfirm(r)
            BridgeConstants.TAG_PAIR_RESULT -> decodePairResult(r)
            BridgeConstants.TAG_OFFER -> decodeOffer(r)
            BridgeConstants.TAG_OFFER_REPLY -> decodeOfferReply(r, depth)
            BridgeConstants.TAG_CHUNK_DATA -> decodeChunkData(r)
            BridgeConstants.TAG_CHUNK_ACK -> decodeChunkAck(r)
            BridgeConstants.TAG_FINISH -> decodeFinish(r)
            BridgeConstants.TAG_STATUS_QUERY -> decodeStatusQuery(r)
            BridgeConstants.TAG_STATUS_REPLY -> decodeStatusReply(r, depth)
            BridgeConstants.TAG_CANCEL -> decodeCancel(r)
            BridgeConstants.TAG_CANCEL_REPLY -> decodeCancelReply(r, depth)
            BridgeConstants.TAG_RECEIPT -> decodeReceipt(r)
            BridgeConstants.TAG_BROWSE_LIST_REQUEST -> decodeBrowseListRequest(r)
            BridgeConstants.TAG_BROWSE_LIST_RESPONSE -> decodeBrowseListResponse(r, depth)
            BridgeConstants.TAG_BROWSE_OPEN_REQUEST -> decodeBrowseOpenRequest(r)
            BridgeConstants.TAG_BROWSE_OPEN_RESPONSE -> decodeBrowseOpenResponse(r)
            BridgeConstants.TAG_BROWSE_GRANT_REVOKED -> decodeBrowseGrantRevoked(r)
            BridgeConstants.TAG_TEXT_OFFER -> decodeTextOffer(r)
            BridgeConstants.TAG_TEXT_ACK -> decodeTextAck(r)
            BridgeConstants.TAG_CONTROL_SESSION_REQUEST -> decodeControlSessionRequest(r)
            BridgeConstants.TAG_CONTROL_SESSION_RESPONSE -> decodeControlSessionResponse(r)
            BridgeConstants.TAG_CONTROL_DISCRETE_COMMAND -> decodeControlDiscreteCommand(r)
            BridgeConstants.TAG_CONTROL_CONTINUOUS_INPUT -> decodeControlContinuousInput(r)
            BridgeConstants.TAG_CONTROL_STOP -> decodeControlStop(r)
            BridgeConstants.TAG_CONTROL_STATUS -> decodeControlStatus(r)
            else -> throw ProtoDecodeException("Unknown Envelope payload field tag: $fieldTag")
        }
    }

    private fun decodeHello(r: WireReader): Hello {
        var major = 0u
        var minor = 0u
        val caps = ArrayList<CapabilityFlag>()
        var maxChunk = 0u
        var maxWindow = 0u
        var nonce = ByteArray(0)
        var enrollmentOnly = false
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "Hello.protocol_major"); major = r.readUInt32() }
                2 -> { requireWire(wt, WIRE_VARINT, "Hello.protocol_minor"); minor = r.readUInt32() }
                3 -> when (wt) {
                    WIRE_VARINT -> caps.add(CapabilityFlag.fromNumber(r.readInt32()))
                    WIRE_LEN -> {
                        val s = r.readSlice()
                        val pr = WireReader(s.buffer, s.offset, s.length, r.depth + 1)
                        while (pr.hasRemaining()) caps.add(CapabilityFlag.fromNumber(pr.readInt32()))
                    }
                    else -> throw ProtoDecodeException("Invalid wire type $wt for Hello.capabilities")
                }
                4 -> { requireWire(wt, WIRE_VARINT, "Hello.max_chunk_bytes"); maxChunk = r.readUInt32() }
                5 -> { requireWire(wt, WIRE_VARINT, "Hello.max_window_bytes"); maxWindow = r.readUInt32() }
                6 -> { requireWire(wt, WIRE_LEN, "Hello.session_nonce"); nonce = r.readBytes() }
                7 -> { requireWire(wt, WIRE_VARINT, "Hello.enrollment_only"); enrollmentOnly = r.readBool() }
                else -> r.skipField(wt)
            }
        }
        return Hello(major, minor, caps, maxChunk, maxWindow, nonce, enrollmentOnly)
    }

    private fun decodeHelloAck(r: WireReader): HelloAck {
        var accepted = false
        var major = 0u
        var minor = 0u
        val caps = ArrayList<CapabilityFlag>()
        var chunk = 0u
        var window = 0u
        var reason = IncompatibleReason.INCOMPATIBLE_REASON_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "HelloAck.accepted"); accepted = r.readBool() }
                2 -> { requireWire(wt, WIRE_VARINT, "HelloAck.agreed_major"); major = r.readUInt32() }
                3 -> { requireWire(wt, WIRE_VARINT, "HelloAck.agreed_minor"); minor = r.readUInt32() }
                4 -> when (wt) {
                    WIRE_VARINT -> caps.add(CapabilityFlag.fromNumber(r.readInt32()))
                    WIRE_LEN -> {
                        val s = r.readSlice()
                        val pr = WireReader(s.buffer, s.offset, s.length, r.depth + 1)
                        while (pr.hasRemaining()) caps.add(CapabilityFlag.fromNumber(pr.readInt32()))
                    }
                    else -> throw ProtoDecodeException("Invalid wire type $wt for HelloAck.agreed_capabilities")
                }
                5 -> { requireWire(wt, WIRE_VARINT, "HelloAck.agreed_chunk_bytes"); chunk = r.readUInt32() }
                6 -> { requireWire(wt, WIRE_VARINT, "HelloAck.agreed_window_bytes"); window = r.readUInt32() }
                7 -> { requireWire(wt, WIRE_VARINT, "HelloAck.incompatible_reason"); reason = IncompatibleReason.fromNumber(r.readInt32()) }
                8 -> { requireWire(wt, WIRE_LEN, "HelloAck.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return HelloAck(accepted, major, minor, caps, chunk, window, reason, detail)
    }

    private fun decodePing(r: WireReader): Ping {
        var nonce = 0uL
        var sentAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "Ping.nonce"); nonce = r.readUInt64() }
                2 -> { requireWire(wt, WIRE_VARINT, "Ping.sent_at_utc_ms"); sentAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return Ping(nonce, sentAt)
    }

    private fun decodePong(r: WireReader): Pong {
        var nonce = 0uL
        var echoedAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "Pong.nonce"); nonce = r.readUInt64() }
                2 -> { requireWire(wt, WIRE_VARINT, "Pong.echoed_at_utc_ms"); echoedAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return Pong(nonce, echoedAt)
    }

    private fun decodeError(r: WireReader): ErrorMessage {
        var code = ErrorCode.ERROR_UNSPECIFIED
        var msg = ""
        var txId = ""
        var fatal = false
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "Error.code"); code = ErrorCode.fromNumber(r.readInt32()) }
                2 -> { requireWire(wt, WIRE_LEN, "Error.message"); msg = r.readString() }
                3 -> { requireWire(wt, WIRE_LEN, "Error.transfer_id"); txId = r.readString() }
                4 -> { requireWire(wt, WIRE_VARINT, "Error.fatal"); fatal = r.readBool() }
                else -> r.skipField(wt)
            }
        }
        return ErrorMessage(code, msg, txId, fatal)
    }

    private fun decodeGoodbye(r: WireReader): Goodbye {
        var reason = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "Goodbye.reason"); reason = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return Goodbye(reason)
    }

    private fun decodePeerSleeping(r: WireReader): PeerSleeping {
        var waitMs = 0uL
        var reason = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "PeerSleeping.estimated_wait_ms"); waitMs = r.readUInt64() }
                2 -> { requireWire(wt, WIRE_LEN, "PeerSleeping.reason"); reason = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return PeerSleeping(waitMs, reason)
    }

    private fun decodeRevokeNotice(r: WireReader): RevokeNotice {
        var reason = ""
        var revokedAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "RevokeNotice.reason"); reason = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "RevokeNotice.revoked_at_utc_ms"); revokedAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return RevokeNotice(reason, revokedAt)
    }

    private fun decodeDeskModeState(r: WireReader): DeskModeState {
        var state = DeskState.DESK_INACTIVE
        var expiresAt = 0uL
        var reason = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "DeskModeState.state"); state = DeskState.fromNumber(r.readInt32()) }
                2 -> { requireWire(wt, WIRE_VARINT, "DeskModeState.expires_at_utc_ms"); expiresAt = r.readUInt64() }
                3 -> { requireWire(wt, WIRE_LEN, "DeskModeState.reason"); reason = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return DeskModeState(state, expiresAt, reason)
    }

    private fun decodePairRequest(r: WireReader): PairRequest {
        var invId = ""
        var cert = ByteArray(0)
        var nonce = ByteArray(0)
        var usesQr = false
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "PairRequest.invitation_id"); invId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "PairRequest.device_cert_sha256"); cert = r.readBytes() }
                3 -> { requireWire(wt, WIRE_LEN, "PairRequest.client_nonce"); nonce = r.readBytes() }
                4 -> { requireWire(wt, WIRE_VARINT, "PairRequest.uses_qr"); usesQr = r.readBool() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(cert, "PairRequest.device_cert_sha256", allowEmpty = false)
        return PairRequest(invId, cert, nonce, usesQr)
    }

    private fun decodePairChallenge(r: WireReader): PairChallenge {
        var invId = ""
        var cert = ByteArray(0)
        var nonce = ByteArray(0)
        var code = ""
        var expiresAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "PairChallenge.invitation_id"); invId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "PairChallenge.device_cert_sha256"); cert = r.readBytes() }
                3 -> { requireWire(wt, WIRE_LEN, "PairChallenge.server_nonce"); nonce = r.readBytes() }
                4 -> { requireWire(wt, WIRE_LEN, "PairChallenge.verification_code"); code = r.readString() }
                5 -> { requireWire(wt, WIRE_VARINT, "PairChallenge.expires_at_utc_ms"); expiresAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(cert, "PairChallenge.device_cert_sha256", allowEmpty = false)
        return PairChallenge(invId, cert, nonce, code, expiresAt)
    }

    private fun decodePairConfirm(r: WireReader): PairConfirm {
        var invId = ""
        var approved = false
        var transcript = ByteArray(0)
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "PairConfirm.invitation_id"); invId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "PairConfirm.approved"); approved = r.readBool() }
                3 -> { requireWire(wt, WIRE_LEN, "PairConfirm.transcript_sha256"); transcript = r.readBytes() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(transcript, "PairConfirm.transcript_sha256", allowEmpty = false)
        return PairConfirm(invId, approved, transcript)
    }

    private fun decodePairResult(r: WireReader): PairResult {
        var paired = false
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        var pairedAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_VARINT, "PairResult.paired"); paired = r.readBool() }
                2 -> { requireWire(wt, WIRE_VARINT, "PairResult.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_LEN, "PairResult.detail"); detail = r.readString() }
                4 -> { requireWire(wt, WIRE_VARINT, "PairResult.paired_at_utc_ms"); pairedAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return PairResult(paired, err, detail, pairedAt)
    }

    private fun decodeOffer(r: WireReader): Offer {
        var txId = ""
        var displayName = ""
        var totalBytes = 0uL
        var chunkBytes = 0u
        var totalChunks = 0uL
        var manifest = ByteArray(0)
        var expected = ByteArray(0)
        var sourceMode = SourceMode.SOURCE_MODE_UNSPECIFIED
        var createdAt = 0uL
        var resumeLimit: ULong? = null
        var mimeHint = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "Offer.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "Offer.display_name"); displayName = r.readString() }
                3 -> { requireWire(wt, WIRE_VARINT, "Offer.total_bytes"); totalBytes = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_VARINT, "Offer.chunk_bytes"); chunkBytes = r.readUInt32() }
                5 -> { requireWire(wt, WIRE_VARINT, "Offer.total_chunks"); totalChunks = r.readUInt64() }
                6 -> { requireWire(wt, WIRE_LEN, "Offer.manifest_sha256"); manifest = r.readBytes() }
                7 -> { requireWire(wt, WIRE_LEN, "Offer.expected_file_sha256"); expected = r.readBytes() }
                8 -> { requireWire(wt, WIRE_VARINT, "Offer.source_mode"); sourceMode = SourceMode.fromNumber(r.readInt32()) }
                9 -> { requireWire(wt, WIRE_VARINT, "Offer.created_at_utc_ms"); createdAt = r.readUInt64() }
                10 -> { requireWire(wt, WIRE_VARINT, "Offer.resume_limit_bytes"); resumeLimit = r.readUInt64() }
                11 -> { requireWire(wt, WIRE_LEN, "Offer.mime_type_hint"); mimeHint = r.readString() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(manifest, "Offer.manifest_sha256", allowEmpty = false)
        requireDigestLength(expected, "Offer.expected_file_sha256", allowEmpty = true)
        if ((totalBytes == 0uL) != (totalChunks == 0uL)) {
            throw ProtoDecodeException("Offer invariant failed: total_chunks == 0 iff total_bytes == 0")
        }
        return Offer(txId, displayName, totalBytes, chunkBytes, totalChunks, manifest, expected, sourceMode, createdAt, resumeLimit, mimeHint)
    }

    private fun decodeOfferReply(r: WireReader, depth: Int): OfferReply {
        var txId = ""
        var decision = OfferDecision.OFFER_DECISION_UNSPECIFIED
        var resumeOffset = 0uL
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        var existingReceipt: Receipt? = null
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "OfferReply.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "OfferReply.decision"); decision = OfferDecision.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "OfferReply.resume_offset_bytes"); resumeOffset = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_VARINT, "OfferReply.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                5 -> { requireWire(wt, WIRE_LEN, "OfferReply.detail"); detail = r.readString() }
                6 -> {
                    requireWire(wt, WIRE_LEN, "OfferReply.existing_receipt")
                    val s = r.readSlice()
                    existingReceipt = decodeReceipt(WireReader(s.buffer, s.offset, s.length, depth + 1))
                }
                else -> r.skipField(wt)
            }
        }
        return OfferReply(txId, decision, resumeOffset, err, detail, existingReceipt)
    }

    private fun decodeChunkData(r: WireReader): ChunkData {
        var txId = ""
        var chunkIndex = 0uL
        var offsetBytes = 0uL
        var data = ByteArray(0)
        var sha = ByteArray(0)
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ChunkData.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ChunkData.chunk_index"); chunkIndex = r.readUInt64() }
                3 -> { requireWire(wt, WIRE_VARINT, "ChunkData.offset_bytes"); offsetBytes = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_LEN, "ChunkData.data"); data = r.readBytes() }
                5 -> { requireWire(wt, WIRE_LEN, "ChunkData.chunk_sha256"); sha = r.readBytes() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(sha, "ChunkData.chunk_sha256", allowEmpty = false)
        return ChunkData(txId, chunkIndex, offsetBytes, data, sha)
    }

    private fun decodeChunkAck(r: WireReader): ChunkAck {
        var txId = ""
        var status = AckStatus.ACK_STATUS_UNSPECIFIED
        var written = 0uL
        var durable = 0uL
        var retryFrom = 0uL
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ChunkAck.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ChunkAck.status"); status = AckStatus.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "ChunkAck.bytes_written"); written = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_VARINT, "ChunkAck.durable_offset"); durable = r.readUInt64() }
                5 -> { requireWire(wt, WIRE_VARINT, "ChunkAck.retry_from_offset"); retryFrom = r.readUInt64() }
                6 -> { requireWire(wt, WIRE_VARINT, "ChunkAck.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                7 -> { requireWire(wt, WIRE_LEN, "ChunkAck.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return ChunkAck(txId, status, written, durable, retryFrom, err, detail)
    }

    private fun decodeFinish(r: WireReader): Finish {
        var txId = ""
        var totalBytes = 0uL
        var finalSha = ByteArray(0)
        var totalChunks = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "Finish.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "Finish.total_bytes"); totalBytes = r.readUInt64() }
                3 -> { requireWire(wt, WIRE_LEN, "Finish.final_file_sha256"); finalSha = r.readBytes() }
                4 -> { requireWire(wt, WIRE_VARINT, "Finish.total_chunks"); totalChunks = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(finalSha, "Finish.final_file_sha256", allowEmpty = false)
        if ((totalBytes == 0uL) != (totalChunks == 0uL)) {
            throw ProtoDecodeException("Finish invariant failed: total_chunks == 0 iff total_bytes == 0")
        }
        return Finish(txId, totalBytes, finalSha, totalChunks)
    }

    private fun decodeStatusQuery(r: WireReader): StatusQuery {
        var txId = ""
        var manifest = ByteArray(0)
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "StatusQuery.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "StatusQuery.manifest_sha256"); manifest = r.readBytes() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(manifest, "StatusQuery.manifest_sha256", allowEmpty = false)
        return StatusQuery(txId, manifest)
    }

    private fun decodeStatusReply(r: WireReader, depth: Int): StatusReply {
        var txId = ""
        var state = TransferState.TRANSFER_UNKNOWN
        var durable = 0uL
        var receipt: Receipt? = null
        var review = ReviewReason.REVIEW_REASON_UNSPECIFIED
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "StatusReply.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "StatusReply.state"); state = TransferState.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "StatusReply.durable_offset"); durable = r.readUInt64() }
                4 -> {
                    requireWire(wt, WIRE_LEN, "StatusReply.receipt")
                    val s = r.readSlice()
                    receipt = decodeReceipt(WireReader(s.buffer, s.offset, s.length, depth + 1))
                }
                5 -> { requireWire(wt, WIRE_VARINT, "StatusReply.review_reason"); review = ReviewReason.fromNumber(r.readInt32()) }
                6 -> { requireWire(wt, WIRE_VARINT, "StatusReply.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                7 -> { requireWire(wt, WIRE_LEN, "StatusReply.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return StatusReply(txId, state, durable, receipt, review, err, detail)
    }

    private fun decodeCancel(r: WireReader): Cancel {
        var txId = ""
        var reason = ""
        var requestedAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "Cancel.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "Cancel.reason"); reason = r.readString() }
                3 -> { requireWire(wt, WIRE_VARINT, "Cancel.requested_at_utc_ms"); requestedAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return Cancel(txId, reason, requestedAt)
    }

    private fun decodeCancelReply(r: WireReader, depth: Int): CancelReply {
        var txId = ""
        var outcome = CancelOutcome.CANCEL_OUTCOME_UNSPECIFIED
        var receipt: Receipt? = null
        var review = ReviewReason.REVIEW_REASON_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "CancelReply.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "CancelReply.outcome"); outcome = CancelOutcome.fromNumber(r.readInt32()) }
                3 -> {
                    requireWire(wt, WIRE_LEN, "CancelReply.receipt")
                    val s = r.readSlice()
                    receipt = decodeReceipt(WireReader(s.buffer, s.offset, s.length, depth + 1))
                }
                4 -> { requireWire(wt, WIRE_VARINT, "CancelReply.review_reason"); review = ReviewReason.fromNumber(r.readInt32()) }
                5 -> { requireWire(wt, WIRE_LEN, "CancelReply.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return CancelReply(txId, outcome, receipt, review, detail)
    }

    private fun decodeReceipt(r: WireReader): Receipt {
        var txId = ""
        var finalSha = ByteArray(0)
        var totalBytes = 0uL
        var committedAt = 0uL
        var already = false
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "Receipt.transfer_id"); txId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "Receipt.final_file_sha256"); finalSha = r.readBytes() }
                3 -> { requireWire(wt, WIRE_VARINT, "Receipt.total_bytes"); totalBytes = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_VARINT, "Receipt.committed_at_utc_ms"); committedAt = r.readUInt64() }
                5 -> { requireWire(wt, WIRE_VARINT, "Receipt.already_committed"); already = r.readBool() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(finalSha, "Receipt.final_file_sha256", allowEmpty = false)
        return Receipt(txId, finalSha, totalBytes, committedAt, already)
    }

    private fun decodeBrowseEntry(r: WireReader): BrowseEntry {
        var itemId = ""
        var name = ""
        var isDir = false
        var size = 0uL
        var modified = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseEntry.item_id"); itemId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "BrowseEntry.name"); name = r.readString() }
                3 -> { requireWire(wt, WIRE_VARINT, "BrowseEntry.is_directory"); isDir = r.readBool() }
                4 -> { requireWire(wt, WIRE_VARINT, "BrowseEntry.size_bytes"); size = r.readUInt64() }
                5 -> { requireWire(wt, WIRE_VARINT, "BrowseEntry.modified_at_utc_ms"); modified = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return BrowseEntry(itemId, name, isDir, size, modified)
    }

    private fun decodeBrowseListRequest(r: WireReader): BrowseListRequest {
        var grantId = ""
        var parentId = ""
        var cursor = ""
        var pageSize = 0u
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseListRequest.grant_id"); grantId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "BrowseListRequest.parent_id"); parentId = r.readString() }
                3 -> { requireWire(wt, WIRE_LEN, "BrowseListRequest.cursor"); cursor = r.readString() }
                4 -> { requireWire(wt, WIRE_VARINT, "BrowseListRequest.page_size"); pageSize = r.readUInt32() }
                else -> r.skipField(wt)
            }
        }
        return BrowseListRequest(grantId, parentId, cursor, pageSize)
    }

    private fun decodeBrowseListResponse(r: WireReader, depth: Int): BrowseListResponse {
        var grantId = ""
        var parentId = ""
        val entries = ArrayList<BrowseEntry>()
        var nextCursor = ""
        var catalogVersion = 0uL
        var denied = false
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseListResponse.grant_id"); grantId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "BrowseListResponse.parent_id"); parentId = r.readString() }
                3 -> {
                    requireWire(wt, WIRE_LEN, "BrowseListResponse.entries")
                    val s = r.readSlice()
                    entries.add(decodeBrowseEntry(WireReader(s.buffer, s.offset, s.length, depth + 1)))
                }
                4 -> { requireWire(wt, WIRE_LEN, "BrowseListResponse.next_cursor"); nextCursor = r.readString() }
                5 -> { requireWire(wt, WIRE_VARINT, "BrowseListResponse.catalog_version"); catalogVersion = r.readUInt64() }
                6 -> { requireWire(wt, WIRE_VARINT, "BrowseListResponse.access_denied"); denied = r.readBool() }
                7 -> { requireWire(wt, WIRE_VARINT, "BrowseListResponse.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                8 -> { requireWire(wt, WIRE_LEN, "BrowseListResponse.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return BrowseListResponse(grantId, parentId, entries, nextCursor, catalogVersion, denied, err, detail)
    }

    private fun decodeBrowseOpenRequest(r: WireReader): BrowseOpenRequest {
        var grantId = ""
        var itemId = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseOpenRequest.grant_id"); grantId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "BrowseOpenRequest.item_id"); itemId = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return BrowseOpenRequest(grantId, itemId)
    }

    private fun decodeBrowseOpenResponse(r: WireReader): BrowseOpenResponse {
        var grantId = ""
        var itemId = ""
        var allowed = false
        var requiresConfirm = false
        var size = 0uL
        var manifest = ByteArray(0)
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseOpenResponse.grant_id"); grantId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "BrowseOpenResponse.item_id"); itemId = r.readString() }
                3 -> { requireWire(wt, WIRE_VARINT, "BrowseOpenResponse.allowed"); allowed = r.readBool() }
                4 -> { requireWire(wt, WIRE_VARINT, "BrowseOpenResponse.requires_local_confirmation"); requiresConfirm = r.readBool() }
                5 -> { requireWire(wt, WIRE_VARINT, "BrowseOpenResponse.size_bytes"); size = r.readUInt64() }
                6 -> { requireWire(wt, WIRE_LEN, "BrowseOpenResponse.manifest_sha256"); manifest = r.readBytes() }
                7 -> { requireWire(wt, WIRE_VARINT, "BrowseOpenResponse.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                8 -> { requireWire(wt, WIRE_LEN, "BrowseOpenResponse.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        requireDigestLength(manifest, "BrowseOpenResponse.manifest_sha256", allowEmpty = true)
        return BrowseOpenResponse(grantId, itemId, allowed, requiresConfirm, size, manifest, err, detail)
    }

    private fun decodeBrowseGrantRevoked(r: WireReader): BrowseGrantRevoked {
        var grantId = ""
        var revokedAt = 0uL
        var reason = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "BrowseGrantRevoked.grant_id"); grantId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "BrowseGrantRevoked.revoked_at_utc_ms"); revokedAt = r.readUInt64() }
                3 -> { requireWire(wt, WIRE_LEN, "BrowseGrantRevoked.reason"); reason = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return BrowseGrantRevoked(grantId, revokedAt, reason)
    }

    private fun decodeTextOffer(r: WireReader): TextOffer {
        var textId = ""
        var utf8 = ByteArray(0)
        var createdAt = 0uL
        var expiresAt = 0uL
        var sensitive = false
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "TextOffer.text_id"); textId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "TextOffer.utf8_text"); utf8 = r.readBytes() }
                3 -> { requireWire(wt, WIRE_VARINT, "TextOffer.created_at_utc_ms"); createdAt = r.readUInt64() }
                4 -> { requireWire(wt, WIRE_VARINT, "TextOffer.expires_at_utc_ms"); expiresAt = r.readUInt64() }
                5 -> { requireWire(wt, WIRE_VARINT, "TextOffer.marked_sensitive"); sensitive = r.readBool() }
                else -> r.skipField(wt)
            }
        }
        if (utf8.size > BridgeConstants.MAX_TEXT_BYTES) {
            throw ProtoDecodeException("TextOffer.utf8_text exceeds MAX_TEXT_BYTES (${utf8.size} > ${BridgeConstants.MAX_TEXT_BYTES})")
        }
        return TextOffer(textId, utf8, createdAt, expiresAt, sensitive)
    }

    private fun decodeTextAck(r: WireReader): TextAck {
        var textId = ""
        var accepted = false
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "TextAck.text_id"); textId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "TextAck.accepted"); accepted = r.readBool() }
                3 -> { requireWire(wt, WIRE_VARINT, "TextAck.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                4 -> { requireWire(wt, WIRE_LEN, "TextAck.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return TextAck(textId, accepted, err, detail)
    }

    private fun decodeControlSessionRequest(r: WireReader): ControlSessionRequest {
        var sessionId = ""
        var reqCont = false
        var duration = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlSessionRequest.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ControlSessionRequest.request_continuous_input"); reqCont = r.readBool() }
                3 -> { requireWire(wt, WIRE_VARINT, "ControlSessionRequest.requested_duration_ms"); duration = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return ControlSessionRequest(sessionId, reqCont, duration)
    }

    private fun decodeControlSessionResponse(r: WireReader): ControlSessionResponse {
        var sessionId = ""
        var state = ControlState.CONTROL_INACTIVE
        var contGranted = false
        var expiresAt = 0uL
        var err = ErrorCode.ERROR_UNSPECIFIED
        var detail = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlSessionResponse.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ControlSessionResponse.state"); state = ControlState.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "ControlSessionResponse.continuous_granted"); contGranted = r.readBool() }
                4 -> { requireWire(wt, WIRE_VARINT, "ControlSessionResponse.expires_at_utc_ms"); expiresAt = r.readUInt64() }
                5 -> { requireWire(wt, WIRE_VARINT, "ControlSessionResponse.error_code"); err = ErrorCode.fromNumber(r.readInt32()) }
                6 -> { requireWire(wt, WIRE_LEN, "ControlSessionResponse.detail"); detail = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return ControlSessionResponse(sessionId, state, contGranted, expiresAt, err, detail)
    }

    private fun decodeControlDiscreteCommand(r: WireReader): ControlDiscreteCommand {
        var sessionId = ""
        var action = DiscreteAction.ACTION_UNSPECIFIED
        var sentAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlDiscreteCommand.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ControlDiscreteCommand.action"); action = DiscreteAction.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "ControlDiscreteCommand.sent_at_utc_ms"); sentAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return ControlDiscreteCommand(sessionId, action, sentAt)
    }

    private fun decodeControlContinuousInput(r: WireReader): ControlContinuousInput {
        var sessionId = ""
        var kind = InputEventKind.INPUT_UNSPECIFIED
        var dx = 0
        var dy = 0
        var code = 0u
        var pressed = false
        var sentAt = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlContinuousInput.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.kind"); kind = InputEventKind.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.delta_x"); dx = r.readInt32() }
                4 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.delta_y"); dy = r.readInt32() }
                5 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.code"); code = r.readUInt32() }
                6 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.pressed"); pressed = r.readBool() }
                7 -> { requireWire(wt, WIRE_VARINT, "ControlContinuousInput.sent_at_utc_ms"); sentAt = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return ControlContinuousInput(sessionId, kind, dx, dy, code, pressed, sentAt)
    }

    private fun decodeControlStop(r: WireReader): ControlStop {
        var sessionId = ""
        var reason = ""
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlStop.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_LEN, "ControlStop.reason"); reason = r.readString() }
                else -> r.skipField(wt)
            }
        }
        return ControlStop(sessionId, reason)
    }

    private fun decodeControlStatus(r: WireReader): ControlStatus {
        var sessionId = ""
        var state = ControlState.CONTROL_INACTIVE
        var paused = ""
        var remaining = 0uL
        while (r.hasRemaining()) {
            val (f, wt) = r.readTag()
            when (f) {
                1 -> { requireWire(wt, WIRE_LEN, "ControlStatus.session_id"); sessionId = r.readString() }
                2 -> { requireWire(wt, WIRE_VARINT, "ControlStatus.state"); state = ControlState.fromNumber(r.readInt32()) }
                3 -> { requireWire(wt, WIRE_LEN, "ControlStatus.paused_reason"); paused = r.readString() }
                4 -> { requireWire(wt, WIRE_VARINT, "ControlStatus.remaining_ms"); remaining = r.readUInt64() }
                else -> r.skipField(wt)
            }
        }
        return ControlStatus(sessionId, state, paused, remaining)
    }

    private fun requireWire(actual: Int, expected: Int, fieldName: String) {
        if (actual != expected) {
            throw ProtoDecodeException("Field $fieldName expected wire type $expected, got $actual")
        }
    }

    private fun requireDigestLength(bytes: ByteArray, fieldName: String, allowEmpty: Boolean) {
        if (allowEmpty && bytes.isEmpty()) return
        if (bytes.size != BridgeConstants.DIGEST_BYTES) {
            throw ProtoDecodeException("$fieldName length ${bytes.size} != ${BridgeConstants.DIGEST_BYTES}")
        }
    }

    private val PAYLOAD_TAGS: Set<Int> = setOf(
        BridgeConstants.TAG_HELLO,
        BridgeConstants.TAG_HELLO_ACK,
        BridgeConstants.TAG_PING,
        BridgeConstants.TAG_PONG,
        BridgeConstants.TAG_ERROR,
        BridgeConstants.TAG_GOODBYE,
        BridgeConstants.TAG_PEER_SLEEPING,
        BridgeConstants.TAG_REVOKE_NOTICE,
        BridgeConstants.TAG_DESK_MODE_STATE,
        BridgeConstants.TAG_PAIR_REQUEST,
        BridgeConstants.TAG_PAIR_CHALLENGE,
        BridgeConstants.TAG_PAIR_CONFIRM,
        BridgeConstants.TAG_PAIR_RESULT,
        BridgeConstants.TAG_OFFER,
        BridgeConstants.TAG_OFFER_REPLY,
        BridgeConstants.TAG_CHUNK_DATA,
        BridgeConstants.TAG_CHUNK_ACK,
        BridgeConstants.TAG_FINISH,
        BridgeConstants.TAG_STATUS_QUERY,
        BridgeConstants.TAG_STATUS_REPLY,
        BridgeConstants.TAG_CANCEL,
        BridgeConstants.TAG_CANCEL_REPLY,
        BridgeConstants.TAG_RECEIPT,
        BridgeConstants.TAG_BROWSE_LIST_REQUEST,
        BridgeConstants.TAG_BROWSE_LIST_RESPONSE,
        BridgeConstants.TAG_BROWSE_OPEN_REQUEST,
        BridgeConstants.TAG_BROWSE_OPEN_RESPONSE,
        BridgeConstants.TAG_BROWSE_GRANT_REVOKED,
        BridgeConstants.TAG_TEXT_OFFER,
        BridgeConstants.TAG_TEXT_ACK,
        BridgeConstants.TAG_CONTROL_SESSION_REQUEST,
        BridgeConstants.TAG_CONTROL_SESSION_RESPONSE,
        BridgeConstants.TAG_CONTROL_DISCRETE_COMMAND,
        BridgeConstants.TAG_CONTROL_CONTINUOUS_INPUT,
        BridgeConstants.TAG_CONTROL_STOP,
        BridgeConstants.TAG_CONTROL_STATUS,
    )

    private class ByteSlice(val buffer: ByteArray, val offset: Int, val length: Int)

    private class WireWriter {
        private val out = ByteArrayOutputStream()

        fun writeRawVarint(value: ULong) {
            var v = value
            while (true) {
                val low = (v and 0x7FuL).toInt()
                v = v shr 7
                if (v == 0uL) {
                    out.write(low)
                    return
                }
                out.write(low or 0x80)
            }
        }

        private fun writeTag(fieldNumber: Int, wireType: Int) {
            writeRawVarint(((fieldNumber shl 3) or wireType).toULong())
        }

        fun writeUInt64(fieldNumber: Int, value: ULong) {
            if (value == 0uL) return
            writeUInt64Always(fieldNumber, value)
        }

        fun writeUInt64Always(fieldNumber: Int, value: ULong) {
            writeTag(fieldNumber, WIRE_VARINT)
            writeRawVarint(value)
        }

        fun writeUInt32(fieldNumber: Int, value: UInt) {
            if (value == 0u) return
            writeTag(fieldNumber, WIRE_VARINT)
            writeRawVarint(value.toULong())
        }

        fun writeInt32(fieldNumber: Int, value: Int) {
            if (value == 0) return
            writeTag(fieldNumber, WIRE_VARINT)
            // Proto3 encodes negative int32 as 10-byte two's complement varint.
            writeRawVarint(value.toLong().toULong())
        }

        fun writeEnum(fieldNumber: Int, number: Int) {
            writeInt32(fieldNumber, number)
        }

        fun writeBool(fieldNumber: Int, value: Boolean) {
            if (!value) return
            writeTag(fieldNumber, WIRE_VARINT)
            out.write(1)
        }

        fun writeBytes(fieldNumber: Int, bytes: ByteArray) {
            if (bytes.isEmpty()) return
            writeBytesAlways(fieldNumber, bytes)
        }

        fun writeBytesAlways(fieldNumber: Int, bytes: ByteArray) {
            writeTag(fieldNumber, WIRE_LEN)
            writeRawVarint(bytes.size.toULong())
            out.write(bytes)
        }

        fun writeString(fieldNumber: Int, value: String) {
            if (value.isEmpty()) return
            writeBytesAlways(fieldNumber, value.toByteArray(StandardCharsets.UTF_8))
        }

        fun toByteArray(): ByteArray = out.toByteArray()
    }

    private class WireReader(
        private val buf: ByteArray,
        offset: Int,
        length: Int,
        val depth: Int,
    ) {
        private var pos = offset
        private val end = offset + length

        fun hasRemaining(): Boolean = pos < end

        fun readVarint(): ULong {
            var shift = 0
            var result = 0uL
            while (true) {
                if (pos >= end) {
                    throw ProtoDecodeException("Truncated protobuf varint")
                }
                val b = buf[pos++].toInt() and 0xFF
                if (shift == 63 && b > 1) {
                    throw ProtoDecodeException("Protobuf varint overflow (>64 bits)")
                }
                result = result or ((b and 0x7F).toULong() shl shift)
                if ((b and 0x80) == 0) {
                    return result
                }
                shift += 7
                if (shift >= 70) {
                    throw ProtoDecodeException("Protobuf varint overflow (>=70 bits)")
                }
            }
        }

        fun readTag(): Pair<Int, Int> {
            val raw = readVarint()
            if (raw > UInt.MAX_VALUE.toULong()) {
                throw ProtoDecodeException("Protobuf tag exceeds 32-bit range")
            }
            val fieldNum = (raw shr 3).toInt()
            val wireType = (raw and 0x07uL).toInt()
            if (fieldNum == 0) {
                throw ProtoDecodeException("Field number 0 is illegal in protobuf")
            }
            return fieldNum to wireType
        }

        fun readUInt64(): ULong = readVarint()

        fun readUInt32(): UInt {
            val v = readVarint()
            if (v > UInt.MAX_VALUE.toULong()) {
                throw ProtoDecodeException("uint32 field exceeds 32-bit unsigned range: $v")
            }
            return v.toUInt()
        }

        fun readInt32(): Int = readVarint().toLong().toInt()

        fun readBool(): Boolean = readVarint() != 0uL

        fun readSlice(): ByteSlice {
            val len = readVarint()
            val remaining = (end - pos).toULong()
            if (len > remaining) {
                throw ProtoDecodeException("Truncated length-delimited field: need $len, have $remaining")
            }
            val lenInt = len.toInt()
            val slice = ByteSlice(buf, pos, lenInt)
            pos += lenInt
            return slice
        }

        fun readBytes(): ByteArray {
            val s = readSlice()
            return buf.copyOfRange(s.offset, s.offset + s.length)
        }

        fun readString(): String {
            val s = readSlice()
            return try {
                val decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                decoder.decode(ByteBuffer.wrap(s.buffer, s.offset, s.length)).toString()
            } catch (e: CharacterCodingException) {
                throw ProtoDecodeException("Invalid UTF-8 in protobuf string field", e)
            }
        }

        fun skipField(wireType: Int) {
            when (wireType) {
                WIRE_VARINT -> readVarint()
                WIRE_FIXED64 -> {
                    if (end - pos < 8) throw ProtoDecodeException("Truncated fixed64")
                    pos += 8
                }
                WIRE_LEN -> readSlice()
                WIRE_FIXED32 -> {
                    if (end - pos < 4) throw ProtoDecodeException("Truncated fixed32")
                    pos += 4
                }
                else -> throw ProtoDecodeException("Unsupported/invalid proto3 wire type: $wireType")
            }
        }
    }
}
