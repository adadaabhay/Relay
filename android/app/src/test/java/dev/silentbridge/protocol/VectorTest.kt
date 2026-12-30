package dev.silentbridge.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Consumes ../spec/vectors/expected.json and binary fixtures under ../spec/vectors/frames/ directly.
 * Covers framing, split headers (1..4 & byte-by-byte), coalesced buffers, pre-allocation
 * rejection, protobuf invariants, 64-bit boundary sizes (incl. 7,000,000,000 B),
 * negotiation, conflict/window checks, policy bounds, and full-family proto3 round-trips.
 */
class VectorTest {

    private val vectorsDir: File by lazy {
        val prop = System.getProperty("silentbridge.repoRoot")
        val candidates = listOfNotNull(
            prop?.let { File(it, "spec/vectors") },
            File("../spec/vectors"),
            File("../../spec/vectors"),
            File("spec/vectors"),
        )
        candidates.firstOrNull { File(it, "expected.json").isFile }
            ?: error("Could not locate spec/vectors/expected.json from cwd=${File(".").absolutePath}")
    }

    @Suppress("UNCHECKED_CAST")
    private val expected: Map<String, Any?> by lazy {
        val json = File(vectorsDir, "expected.json").readText(Charsets.UTF_8)
        JsonMini.parse(json) as Map<String, Any?>
    }

    private fun sha256Hex(bytes: ByteArray): String =
        BridgeConstants.bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    @Test
    @Suppress("UNCHECKED_CAST")
    fun protocolConstantsMatchExpectedJson() {
        val c = expected["protocol_constants"] as Map<String, Any?>
        assertEquals(BridgeConstants.PROTOCOL_MAJOR.toLong(), c["PROTOCOL_MAJOR"])
        assertEquals(BridgeConstants.PROTOCOL_MINOR.toLong(), c["PROTOCOL_MINOR"])
        assertEquals(BridgeConstants.FRAME_HEADER_BYTES.toLong(), c["FRAME_HEADER_BYTES"])
        assertEquals(BridgeConstants.FRAME_TYPE_ENVELOPE.toLong(), c["FRAME_TYPE_ENVELOPE"])
        assertEquals(BridgeConstants.MAX_FRAME_BYTES.toLong(), c["MAX_FRAME_BYTES"])
        assertEquals(BridgeConstants.DEFAULT_CHUNK_BYTES.toLong(), c["DEFAULT_CHUNK_BYTES"])
        assertEquals(BridgeConstants.MAX_WINDOW_CHUNKS.toLong(), c["MAX_WINDOW_CHUNKS"])
        assertEquals(BridgeConstants.MAX_WINDOW_BYTES.toLong(), c["MAX_WINDOW_BYTES"])
        assertEquals(BridgeConstants.DIGEST_BYTES.toLong(), c["DIGEST_BYTES"])
        assertEquals(BridgeConstants.MAX_TEXT_BYTES.toLong(), c["MAX_TEXT_BYTES"])
        assertEquals(BridgeConstants.TEXT_OFFER_TTL_SECONDS.toLong(), c["TEXT_OFFER_TTL_SECONDS"])
        assertEquals(BridgeConstants.RECEIPT_RETENTION_COUNT.toLong(), c["RECEIPT_RETENTION_COUNT"])
        assertEquals(BridgeConstants.MAX_RECONNECT_ATTEMPTS.toLong(), c["MAX_RECONNECT_ATTEMPTS"])
        assertEquals(BridgeConstants.STALLED_STREAM_TIMEOUT_SECONDS.toLong(), c["STALLED_STREAM_TIMEOUT_SECONDS"])
        assertEquals(BridgeConstants.MAX_BROWSE_PAGE_SIZE.toLong(), c["MAX_BROWSE_PAGE_SIZE"])
        assertEquals(BridgeConstants.EMPTY_SHA256_HEX, c["EMPTY_SHA256_HEX"])
        assertEquals(BridgeConstants.EMPTY_SHA256_HEX, BridgeConstants.bytesToHex(BridgeConstants.EMPTY_SHA256_BYTES))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allFramingVectorsMatch() {
        val vectors = expected["framing_vectors"] as List<Map<String, Any?>>
        assertTrue(vectors.isNotEmpty())

        for (v in vectors) {
            val id = v["id"] as String
            if (v.containsKey("header_hex")) {
                val hdr = BridgeConstants.hexToBytes(v["header_hex"] as String)
                val res = FrameCodec.inspectHeader(hdr)
                assertTrue("$id expected header accepted", res is FrameHeader)
                assertEquals((v["declared_length"] as Long).toULong(), (res as FrameHeader).payloadLengthUnsigned)
                continue
            }

            val filePath = (v["file"] ?: v["source_file"]) as String
            val data = File(vectorsDir, filePath).readBytes()
            assertEquals("$id sha256", v["sha256"], sha256Hex(data))

            if (v.containsKey("split_points")) {
                val split = ((v["split_points"] as List<Long>)[0]).toInt()
                val decoder = StreamingFrameDecoder()
                val (frames1, err1) = decoder.feed(data, 0, split)
                assertTrue("$id should yield 0 frames before header", frames1.isEmpty())
                assertEquals("$id intermediate error", v["intermediate_error_before_header"], err1?.code?.name)
                val (frames2, err2) = decoder.feed(data, split, data.size - split)
                assertNull("$id final error should be null", err2)
                assertEquals("$id frame count", 1, frames2.size)
                assertEquals("$id payload case", v["expected_payload_case"], payloadCaseName(frames2[0].payload))
                continue
            }

            if (v.containsKey("chunk_feed_size")) {
                val step = (v["chunk_feed_size"] as Long).toInt()
                val decoder = StreamingFrameDecoder()
                val collected = ArrayList<Envelope>()
                var i = 0
                while (i < data.size) {
                    val take = minOf(step, data.size - i)
                    val (f, _) = decoder.feed(data, i, take)
                    collected.addAll(f)
                    i += take
                }
                assertNull("$id finish should have no trailing bytes", decoder.finish())
                assertEquals("$id frame count", 1, collected.size)
                assertEquals("$id payload case", v["expected_payload_case"], payloadCaseName(collected[0].payload))
                continue
            }

            if (v.containsKey("expected_frame_count")) {
                val decoder = StreamingFrameDecoder()
                val (frames, err) = decoder.feed(data)
                assertNull("$id error", err)
                assertNull("$id finish", decoder.finish())
                assertEquals("$id trailing", v["expected_trailing_bytes"], decoder.bufferedBytes.toLong())
                assertEquals("$id count", v["expected_frame_count"], frames.size.toLong())
                val cases = frames.map { payloadCaseName(it.payload) }
                val seqs = frames.map { it.seqNo.toLong() }
                assertEquals("$id cases", v["expected_payload_cases"], cases)
                assertEquals("$id seq_nos", v["expected_seq_nos"], seqs)
                continue
            }

            val res = FrameCodec.decodeFrame(data)
            if (v["expected_status"] == "ERROR") {
                assertTrue("$id expected FrameError, got $res", res is FrameDecodeResult.FrameError)
                assertEquals("$id error code", v["expected_error"], (res as FrameDecodeResult.FrameError).code.name)
            } else {
                assertTrue("$id expected Ok, got $res", res is FrameDecodeResult.Ok)
                val env = (res as FrameDecodeResult.Ok).envelope
                val expEnv = v["expected_envelope"] as Map<String, Any?>
                assertEquals("$id payload_case", expEnv["payload_case"], payloadCaseName(env.payload))
                assertEquals("$id payload_field", expEnv["payload_field"], env.payload.fieldNumber.toLong())
                expEnv["stream_id"]?.let { assertEquals("$id stream_id", it, env.streamId.toLong()) }
                expEnv["seq_no"]?.let { assertEquals("$id seq_no", it, env.seqNo.toLong()) }
                when (val p = env.payload) {
                    is Ping -> {
                        assertEquals(expEnv["nonce"], p.nonce.toLong())
                        assertEquals(expEnv["sent_at_utc_ms"], p.sentAtUtcMs.toLong())
                    }
                    is Hello -> {
                        val expCaps = (expEnv["capabilities"] as List<Long>).map { it.toInt() }
                        assertEquals(expCaps, p.capabilities.map { it.number })
                        assertEquals(expEnv["max_chunk_bytes"], p.maxChunkBytes.toLong())
                        assertEquals(expEnv["max_window_bytes"], p.maxWindowBytes.toLong())
                    }
                    is Offer -> {
                        assertEquals(expEnv["transfer_id"], p.transferId)
                        assertEquals(expEnv["total_bytes"], p.totalBytes.toLong())
                        assertEquals(expEnv["chunk_bytes"], p.chunkBytes.toLong())
                        assertEquals(expEnv["total_chunks"], p.totalChunks.toLong())
                        assertEquals(expEnv["manifest_sha256"], BridgeConstants.bytesToHex(p.manifestSha256))
                        expEnv["expected_file_sha256"]?.let {
                            assertEquals(it, BridgeConstants.bytesToHex(p.expectedFileSha256))
                        }
                    }
                    is Finish -> {
                        assertEquals(expEnv["transfer_id"], p.transferId)
                        assertEquals(expEnv["total_bytes"], p.totalBytes.toLong())
                        assertEquals(expEnv["total_chunks"], p.totalChunks.toLong())
                        assertEquals(expEnv["final_file_sha256"], BridgeConstants.bytesToHex(p.finalFileSha256))
                    }
                    else -> Unit
                }
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allBoundarySizesMatch() {
        val rows = expected["boundary_sizes"] as List<Map<String, Any?>>
        assertEquals(13, rows.size)
        for (row in rows) {
            val total = (row["total_bytes"] as Long).toULong()
            val chunkBytes = (row["chunk_bytes"] as Long).toUInt()
            val plan = ChunkMath.plan(total, chunkBytes)
            assertEquals("total=$total chunks", (row["total_chunks"] as Long).toULong(), plan.totalChunks)
            val expOffset = (row["final_chunk_offset"] as Long?)?.toULong()
            assertEquals("total=$total finalOffset", expOffset, plan.finalChunkOffset)
            assertEquals("total=$total finalLen", (row["final_chunk_length"] as Long).toUInt(), plan.finalChunkLength)
            assertEquals("total=$total digestIdx", (row["digest_index_bytes"] as Long).toULong(), plan.digestIndexBytes)
            assertEquals("total=$total i32 wrap", row["signed_int32_wrap_value"], total.toLong().toInt().toLong())
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allNegotiationVectorsMatch() {
        val vectors = expected["negotiation_vectors"] as List<Map<String, Any?>>
        for (v in vectors) {
            val id = v["id"] as String
            val local = parseHello(v["local"] as Map<String, Any?>)
            val peer = parseHello(v["peer"] as Map<String, Any?>)
            val exp = v["expected"] as Map<String, Any?>
            val res = Negotiation.negotiate(local, peer)
            if (exp["result"] == "AgreedSession") {
                assertTrue("$id expected AgreedSession, got $res", res is NegotiationResult.AgreedSession)
                val agreed = res as NegotiationResult.AgreedSession
                assertEquals("$id major", (exp["agreed_major"] as Long).toUInt(), agreed.agreedMajor)
                assertEquals("$id minor", (exp["agreed_minor"] as Long).toUInt(), agreed.agreedMinor)
                val expCaps = (exp["agreed_capabilities"] as List<Long>).map { CapabilityFlag.fromNumber(it.toInt()) }.toSet()
                assertEquals("$id caps", expCaps, agreed.agreedCapabilities)
                assertEquals("$id chunk", (exp["agreed_chunk_bytes"] as Long).toUInt(), agreed.agreedChunkBytes)
                assertEquals("$id window", (exp["agreed_window_bytes"] as Long).toUInt(), agreed.agreedWindowBytes)
            } else {
                assertTrue("$id expected Incompatible, got $res", res is NegotiationResult.Incompatible)
                assertEquals("$id reason", exp["reason"], (res as NegotiationResult.Incompatible).reason.name)
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun allConflictAndWindowVectorsMatch() {
        val vectors = expected["conflict_and_window_vectors"] as List<Map<String, Any?>>
        for (v in vectors) {
            val id = v["id"] as String
            val offer = v["offer"] as Map<String, Any?>
            val total = (offer["total_bytes"] as Long).toULong()
            val totalChunks = (offer["total_chunks"] as Long).toULong()
            val chunkBytes = ((offer["chunk_bytes"] as Long?) ?: BridgeConstants.DEFAULT_CHUNK_BYTES.toLong()).toUInt()

            when {
                v.containsKey("chunk") -> {
                    val ch = v["chunk"] as Map<String, Any?>
                    val err = ChunkMath.validateChunkBounds(
                        totalBytes = total,
                        chunkBytes = chunkBytes,
                        totalChunks = totalChunks,
                        chunkIndex = (ch["chunk_index"] as Long).toULong(),
                        offsetBytes = (ch["offset_bytes"] as Long).toULong(),
                        length = (ch["length"] as Long).toULong(),
                    )
                    assertEquals("$id error", v["expected_error"], err?.name)
                }
                v.containsKey("finish") -> {
                    val fin = v["finish"] as Map<String, Any?>
                    val expHex = offer["expected_file_sha256"] as String?
                    val err = ChunkMath.validateFinish(
                        offerTotalBytes = total,
                        offerTotalChunks = totalChunks,
                        offerExpectedFileSha256 = expHex?.let(BridgeConstants::hexToBytes),
                        finishTotalBytes = (fin["total_bytes"] as Long).toULong(),
                        finishTotalChunks = (fin["total_chunks"] as Long).toULong(),
                        finishFinalSha256 = BridgeConstants.hexToBytes(fin["final_file_sha256"] as String),
                        stagedFileSha256 = BridgeConstants.hexToBytes(v["staged_sha256"] as String),
                    )
                    assertEquals("$id error", v["expected_error"], err?.name)
                }
                v.containsKey("window_chunks") -> {
                    val win = ChunkMath.finalWindowInfo(
                        totalBytes = total,
                        chunkBytes = chunkBytes,
                        totalChunks = totalChunks,
                        windowChunks = (v["window_chunks"] as Long).toUInt(),
                    )
                    assertEquals("$id trailing", (v["trailing_chunks_in_final_window"] as Long).toULong(), win.trailingChunksInFinalWindow)
                    assertEquals("$id finalLen", (v["final_chunk_length"] as Long).toUInt(), win.finalChunkLength)
                }
            }
        }
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun textOfferBoundaryMatchesPolicyVector() {
        val policy = expected["policy_boundary_vectors"] as Map<String, Any?>
        val textPolicy = policy["text_handoff"] as Map<String, Any?>
        val exact = (textPolicy["accept_exact_limit_bytes"] as Long).toInt()
        val over = (textPolicy["reject_over_limit_bytes"] as Long).toInt()
        assertNull(ChunkMath.validateTextOfferSize(ByteArray(exact)))
        assertEquals(textPolicy["reject_error_code"], ChunkMath.validateTextOfferSize(ByteArray(over))?.name)
    }

    @Test
    fun protoRoundTripAcrossMessageFamilies() {
        val d32 = BridgeConstants.EMPTY_SHA256_BYTES
        val samples: List<EnvelopePayload> = listOf(
            Hello(1u, 0u, listOf(CapabilityFlag.CAP_FILE_TRANSFER, CapabilityFlag.CAP_RESUME), 2097152u, 16777216u, byteArrayOf(1, 2, 3), true),
            HelloAck(true, 1u, 0u, listOf(CapabilityFlag.CAP_FILE_TRANSFER), 2097152u, 16777216u, IncompatibleReason.INCOMPATIBLE_REASON_UNSPECIFIED, "ok"),
            Ping(42uL, 1735550000000uL),
            Pong(42uL, 1735550000001uL),
            ErrorMessage(ErrorCode.ERROR_REVOKED, "revoked", "tx-1", true),
            Goodbye("done"),
            PeerSleeping(5000uL, "sleep"),
            RevokeNotice("user", 1735550000002uL),
            DeskModeState(DeskState.DESK_ACTIVE, 1735550060000uL, "manual"),
            PairRequest("inv-1", d32, byteArrayOf(9, 8, 7), true),
            PairChallenge("inv-1", d32, byteArrayOf(6, 5, 4), "123456", 1735550120000uL),
            PairConfirm("inv-1", true, d32),
            PairResult(true, ErrorCode.ERROR_UNSPECIFIED, "", 1735550010000uL),
            Offer("tx-7gb", "video.mp4", 7_000_000_000uL, 2_097_152u, 3338uL, d32, d32, SourceMode.SOURCE_RESUMABLE, 100uL, 0uL, "video/mp4"),
            OfferReply("tx-7gb", OfferDecision.OFFER_ALREADY_COMMITTED, 0uL, ErrorCode.ERROR_UNSPECIFIED, "ok", Receipt("tx-7gb", d32, 7_000_000_000uL, 200uL, true)),
            ChunkData("tx-1", 0uL, 0uL, byteArrayOf(10, 20, 30), d32),
            ChunkAck("tx-1", AckStatus.ACK_PROGRESS, 30uL, 30uL, 0uL, ErrorCode.ERROR_UNSPECIFIED, ""),
            Finish("tx-1", 30uL, d32, 1uL),
            StatusQuery("tx-1", d32),
            StatusReply("tx-1", TransferState.TRANSFER_REVIEW, 0uL, null, ReviewReason.REVIEW_CONSENT_REVOKED, ErrorCode.ERROR_REVOKED, "revoked"),
            Cancel("tx-1", "user", 300uL),
            CancelReply("tx-1", CancelOutcome.CANCEL_COMPLETE, null, ReviewReason.REVIEW_REASON_UNSPECIFIED, "ok"),
            Receipt("tx-1", d32, 0uL, 400uL, false),
            BrowseListRequest("g1", "root", "c1", 200u),
            BrowseListResponse("g1", "root", listOf(BrowseEntry("i1", "notes.txt", false, 12uL, 500uL)), "c2", 7uL, false, ErrorCode.ERROR_UNSPECIFIED, ""),
            BrowseOpenRequest("g1", "i1"),
            BrowseOpenResponse("g1", "i1", true, true, 12uL, d32, ErrorCode.ERROR_UNSPECIFIED, ""),
            BrowseGrantRevoked("g1", 600uL, "revoked"),
            TextOffer("txt-1", "hello".toByteArray(Charsets.UTF_8), 10uL, 70uL, true),
            TextAck("txt-1", true, ErrorCode.ERROR_UNSPECIFIED, ""),
            ControlSessionRequest("ctl-1", true, 60_000uL),
            ControlSessionResponse("ctl-1", ControlState.CONTROL_ACTIVE, false, 60_000uL, ErrorCode.ERROR_UNSPECIFIED, ""),
            ControlDiscreteCommand("ctl-1", DiscreteAction.ACTION_PLAY_PAUSE, 700uL),
            ControlContinuousInput("ctl-1", InputEventKind.INPUT_POINTER_MOVE, -15, 22, 0u, false, 701uL),
            ControlStop("ctl-1", "stop"),
            ControlStatus("ctl-1", ControlState.CONTROL_PAUSED, "locked", 0uL),
        )

        samples.forEachIndexed { idx, payload ->
            val env = Envelope(1u, 0u, idx.toULong(), (idx + 1).toULong(), payload)
            val framed = FrameCodec.encodeFrame(env)
            val decoded = FrameCodec.decodeFrame(framed)
            assertTrue("round-trip failed for $payload: $decoded", decoded is FrameDecodeResult.Ok)
            val ok = decoded as FrameDecodeResult.Ok
            assertEquals(framed.size, ok.consumedBytes)
            assertEquals("mismatch for ${payload::class.simpleName}", env, ok.envelope)
        }

        // F16: TextOffer.toString() must not leak message bytes.
        val secretOffer = TextOffer("t1", "SUPER_SECRET_TOKEN".toByteArray(Charsets.UTF_8), 1uL, 61uL, true)
        assertTrue(!secretOffer.toString().contains("SUPER_SECRET_TOKEN"))

        // Optional presence check on Offer.resumeLimitBytes == null vs 0uL.
        val withoutLimit = Offer("tx-n", "a.bin", 0uL, 2097152u, 0uL, d32, resumeLimitBytes = null)
        val decodedWithout = FrameCodec.decodeFrame(FrameCodec.encodeFrame(Envelope(payload = withoutLimit))) as FrameDecodeResult.Ok
        assertNull((decodedWithout.envelope.payload as Offer).resumeLimitBytes)
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseHello(m: Map<String, Any?>): Hello = Hello(
        protocolMajor = (m["major"] as Long).toUInt(),
        protocolMinor = (m["minor"] as Long).toUInt(),
        capabilities = (m["capabilities"] as List<Long>).map { CapabilityFlag.fromNumber(it.toInt()) },
        maxChunkBytes = (m["max_chunk_bytes"] as Long).toUInt(),
        maxWindowBytes = (m["max_window_bytes"] as Long).toUInt(),
    )

    private fun payloadCaseName(p: EnvelopePayload): String = when (p) {
        is Hello -> "hello"
        is HelloAck -> "hello_ack"
        is Ping -> "ping"
        is Pong -> "pong"
        is ErrorMessage -> "error"
        is Goodbye -> "goodbye"
        is PeerSleeping -> "peer_sleeping"
        is RevokeNotice -> "revoke_notice"
        is DeskModeState -> "desk_mode_state"
        is PairRequest -> "pair_request"
        is PairChallenge -> "pair_challenge"
        is PairConfirm -> "pair_confirm"
        is PairResult -> "pair_result"
        is Offer -> "offer"
        is OfferReply -> "offer_reply"
        is ChunkData -> "chunk_data"
        is ChunkAck -> "chunk_ack"
        is Finish -> "finish"
        is StatusQuery -> "status_query"
        is StatusReply -> "status_reply"
        is Cancel -> "cancel"
        is CancelReply -> "cancel_reply"
        is Receipt -> "receipt"
        is BrowseListRequest -> "browse_list_request"
        is BrowseListResponse -> "browse_list_response"
        is BrowseOpenRequest -> "browse_open_request"
        is BrowseOpenResponse -> "browse_open_response"
        is BrowseGrantRevoked -> "browse_grant_revoked"
        is TextOffer -> "text_offer"
        is TextAck -> "text_ack"
        is ControlSessionRequest -> "control_session_request"
        is ControlSessionResponse -> "control_session_response"
        is ControlDiscreteCommand -> "control_discrete_command"
        is ControlContinuousInput -> "control_continuous_input"
        is ControlStop -> "control_stop"
        is ControlStatus -> "control_status"
    }
}
