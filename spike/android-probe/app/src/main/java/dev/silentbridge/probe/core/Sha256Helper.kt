package dev.silentbridge.probe.core

import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * Independent streaming SHA-256 helpers used to verify persisted objects and TLS fixtures.
 */
object Sha256Helper {
    private const val HEX_CHARS = "0123456789abcdef"

    fun newDigest(): MessageDigest = MessageDigest.getInstance("SHA-256")

    fun hashBytes(bytes: ByteArray): String = toHex(newDigest().digest(bytes))

    fun hashStream(
        input: InputStream,
        maxBytes: Long = Long.MAX_VALUE,
        bufferSize: Int = DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES,
    ): Pair<Long, String> {
        require(maxBytes >= 0L) { "maxBytes must be non-negative: $maxBytes" }
        require(bufferSize > 0) { "bufferSize must be positive: $bufferSize" }
        val digest = newDigest()
        val buf = ByteArray(bufferSize)
        var total = 0L
        while (total < maxBytes) {
            val remaining = maxBytes - total
            val toRead = if (remaining < buf.size.toLong()) remaining.toInt() else buf.size
            val read = input.read(buf, 0, toRead)
            if (read <= 0) break
            digest.update(buf, 0, read)
            total += read.toLong()
        }
        return total to toHex(digest.digest())
    }

    fun hashFile(
        file: File,
        maxBytes: Long = Long.MAX_VALUE,
        bufferSize: Int = DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES,
    ): Pair<Long, String> {
        FileInputStream(file).use { input ->
            return hashStream(input, maxBytes = maxBytes, bufferSize = bufferSize)
        }
    }

    fun hashGenerated(
        totalBytes: Long,
        chunkSize: Int = DeterministicGenerator.DEFAULT_CHUNK_SIZE_BYTES,
        seed: Long = DeterministicGenerator.DEFAULT_SEED,
    ): String {
        require(totalBytes >= 0L) { "totalBytes must be non-negative: $totalBytes" }
        require(chunkSize > 0) { "chunkSize must be positive: $chunkSize" }
        val digest = newDigest()
        val buf = ByteArray(chunkSize)
        var offset = 0L
        while (offset < totalBytes) {
            val remaining = totalBytes - offset
            val len = if (remaining < buf.size.toLong()) remaining.toInt() else buf.size
            DeterministicGenerator.fill(buf, 0, offset, len, seed)
            digest.update(buf, 0, len)
            offset += len.toLong()
        }
        return toHex(digest.digest())
    }

    fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }

    fun parseHex(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi == -1 || lo == -1) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun equalsConstantTimeHex(a: String, b: String): Boolean {
        val ba = parseHex(a.lowercase()) ?: return false
        val bb = parseHex(b.lowercase()) ?: return false
        return MessageDigest.isEqual(ba, bb)
    }
}
