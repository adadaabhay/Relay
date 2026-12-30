package dev.silentbridge.protocol

/**
 * Canonical SilentBridge v1 wire-contract constants.
 * Mirrors plan.md#wire-contract, proto/bridge.proto, and spec/vectors/expected.json verbatim.
 */
object BridgeConstants {
    const val PROTOCOL_MAJOR: Int = 1
    const val PROTOCOL_MINOR: Int = 0

    const val FRAME_HEADER_BYTES: Int = 5
    const val FRAME_TYPE_ENVELOPE: Byte = 0x01

    /** Hard cap checked BEFORE allocating any payload buffer (4 MiB). */
    const val MAX_FRAME_BYTES: Int = 4_194_304

    /** Default and maximum payload chunk bytes inside ChunkData (2 MiB). */
    const val DEFAULT_CHUNK_BYTES: Int = 2_097_152

    /** Maximum in-flight unacknowledged chunks. */
    const val MAX_WINDOW_CHUNKS: Int = 8

    /** Maximum uncommitted in-flight byte window (16 MiB). */
    const val MAX_WINDOW_BYTES: Int = 16_777_216

    /** SHA-256 digest length in bytes. */
    const val DIGEST_BYTES: Int = 32

    /** UTF-8 byte ceiling for deliberate text handoff (32 KiB). */
    const val MAX_TEXT_BYTES: Int = 32_768

    /** In-app text offer expiry (never auto-clears OS clipboard). */
    const val TEXT_OFFER_TTL_SECONDS: Int = 60

    /** Per-peer committed receipts retained (501-eviction boundary). */
    const val RECEIPT_RETENTION_COUNT: Int = 500

    /** Total automatic reconnect attempts per disconnect episode across the entire app. */
    const val MAX_RECONNECT_ATTEMPTS: Int = 4

    /** Payload-progress stall timeout, independent of Ping/Pong control frames. */
    const val STALLED_STREAM_TIMEOUT_SECONDS: Int = 30

    /** Bounded page size for approved-folder browsing. */
    const val MAX_BROWSE_PAGE_SIZE: Int = 200

    /** SHA-256 of the empty byte sequence (valid 0-byte file digest). */
    const val EMPTY_SHA256_HEX: String =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    val EMPTY_SHA256_BYTES: ByteArray = byteArrayOf(
        0xe3.toByte(), 0xb0.toByte(), 0xc4.toByte(), 0x42.toByte(),
        0x98.toByte(), 0xfc.toByte(), 0x1c.toByte(), 0x14.toByte(),
        0x9a.toByte(), 0xfb.toByte(), 0xf4.toByte(), 0xc8.toByte(),
        0x99.toByte(), 0x6f.toByte(), 0xb9.toByte(), 0x24.toByte(),
        0x27.toByte(), 0xae.toByte(), 0x41.toByte(), 0xe4.toByte(),
        0x64.toByte(), 0x9b.toByte(), 0x93.toByte(), 0x4c.toByte(),
        0xa4.toByte(), 0x95.toByte(), 0x99.toByte(), 0x1b.toByte(),
        0x78.toByte(), 0x52.toByte(), 0xb8.toByte(), 0x55.toByte(),
    )

    // Envelope oneof payload field tags (proto/bridge.proto).
    const val TAG_HELLO: Int = 10
    const val TAG_HELLO_ACK: Int = 11
    const val TAG_PING: Int = 12
    const val TAG_PONG: Int = 13
    const val TAG_ERROR: Int = 14
    const val TAG_GOODBYE: Int = 15
    const val TAG_PEER_SLEEPING: Int = 16
    const val TAG_REVOKE_NOTICE: Int = 17
    const val TAG_DESK_MODE_STATE: Int = 18

    const val TAG_PAIR_REQUEST: Int = 20
    const val TAG_PAIR_CHALLENGE: Int = 21
    const val TAG_PAIR_CONFIRM: Int = 22
    const val TAG_PAIR_RESULT: Int = 23

    const val TAG_OFFER: Int = 30
    const val TAG_OFFER_REPLY: Int = 31
    const val TAG_CHUNK_DATA: Int = 32
    const val TAG_CHUNK_ACK: Int = 33
    const val TAG_FINISH: Int = 34
    const val TAG_STATUS_QUERY: Int = 35
    const val TAG_STATUS_REPLY: Int = 36
    const val TAG_CANCEL: Int = 37
    const val TAG_CANCEL_REPLY: Int = 38
    const val TAG_RECEIPT: Int = 39

    const val TAG_BROWSE_LIST_REQUEST: Int = 40
    const val TAG_BROWSE_LIST_RESPONSE: Int = 41
    const val TAG_BROWSE_OPEN_REQUEST: Int = 42
    const val TAG_BROWSE_OPEN_RESPONSE: Int = 43
    const val TAG_BROWSE_GRANT_REVOKED: Int = 44

    const val TAG_TEXT_OFFER: Int = 50
    const val TAG_TEXT_ACK: Int = 51

    const val TAG_CONTROL_SESSION_REQUEST: Int = 60
    const val TAG_CONTROL_SESSION_RESPONSE: Int = 61
    const val TAG_CONTROL_DISCRETE_COMMAND: Int = 62
    const val TAG_CONTROL_CONTINUOUS_INPUT: Int = 63
    const val TAG_CONTROL_STOP: Int = 64
    const val TAG_CONTROL_STATUS: Int = 65

    /** Neutral TLS certificate CN so TLS 1.2 handshakes never expose personal metadata (F03). */
    const val NEUTRAL_CERT_CN: String = "SB-Device"

    /** Constant-time-friendly hex conversion (lowercase). */
    fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }

    fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Hex string must have even length" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToInt(16)
            val lo = hex[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
