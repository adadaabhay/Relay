package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets

enum class PairingMode {
    MANUAL_CODE,
    QR,
}

data class EndpointAddress(
    val host: String,
    val port: Int,
) {
    init {
        require(host.isNotBlank()) { "host must not be blank" }
        require(port in 1..65535) { "port must be in 1..65535, got $port" }
    }
}

/**
 * Local-only peer trust entry. Intentionally contains ZERO personal fields
 * (no usernames, emails, phone numbers, account IDs, or device names).
 */
data class TrustRecord(
    val peerId: String,
    val certSha256Hex: String,
    val pairedAtUtcMs: Long,
    val revoked: Boolean = false,
    val revokedAtUtcMs: Long? = null,
    val pairingMode: PairingMode = PairingMode.MANUAL_CODE,
    val rememberedEndpoints: List<EndpointAddress> = emptyList(),
    val inboxLimitBytes: Long? = null,
) {
    init {
        require(peerId.isNotBlank()) { "peerId must not be blank" }
        require(certSha256Hex.length == BridgeConstants.DIGEST_BYTES * 2) {
            "certSha256Hex must be ${BridgeConstants.DIGEST_BYTES * 2} hex chars"
        }
    }
}

interface TrustStore {
    fun get(peerId: String): TrustRecord?
    fun findByFingerprint(certSha256Hex: String): TrustRecord?
    fun listAll(): List<TrustRecord>
    fun put(record: TrustRecord)
    fun revoke(peerId: String, revokedAtUtcMs: Long): TrustRecord?
    fun updateRememberedEndpoints(peerId: String, endpoints: List<EndpointAddress>)
    fun setInboxLimit(peerId: String, limitBytes: Long?)
    fun clearAll()
}

class InMemoryTrustStore : TrustStore {
    private val records = LinkedHashMap<String, TrustRecord>()

    @Synchronized
    override fun get(peerId: String): TrustRecord? = records[peerId]

    @Synchronized
    override fun findByFingerprint(certSha256Hex: String): TrustRecord? =
        records.values.firstOrNull { CertFingerprint.constantTimeEqualsHex(it.certSha256Hex, certSha256Hex) }

    @Synchronized
    override fun listAll(): List<TrustRecord> = records.values.toList()

    @Synchronized
    override fun put(record: TrustRecord) {
        records[record.peerId] = record.copy(certSha256Hex = record.certSha256Hex.lowercase())
    }

    @Synchronized
    override fun revoke(peerId: String, revokedAtUtcMs: Long): TrustRecord? {
        val existing = records[peerId] ?: return null
        val updated = existing.copy(
            revoked = true,
            revokedAtUtcMs = revokedAtUtcMs,
            rememberedEndpoints = emptyList(),
            inboxLimitBytes = null,
        )
        records[peerId] = updated
        return updated
    }

    @Synchronized
    override fun updateRememberedEndpoints(peerId: String, endpoints: List<EndpointAddress>) {
        val existing = records[peerId] ?: return
        if (existing.revoked) return
        records[peerId] = existing.copy(rememberedEndpoints = endpoints.distinct())
    }

    @Synchronized
    override fun setInboxLimit(peerId: String, limitBytes: Long?) {
        val existing = records[peerId] ?: return
        if (existing.revoked) return
        require(limitBytes == null || limitBytes >= 0L) { "inboxLimitBytes must be >= 0" }
        records[peerId] = existing.copy(inboxLimitBytes = limitBytes)
    }

    @Synchronized
    override fun clearAll() {
        records.clear()
    }
}

/**
 * Atomic file-backed local trust store (zero external deps, zero personal fields).
 *
 * Durability: writes full payload to a same-directory temp file, calls fd.sync(),
 * closes, and atomically replaces the target file. Never leaves partial writes.
 * Paired with android:allowBackup="false" and full exclude rules so trust cannot
 * migrate through cloud backup or device transfer (F02).
 */
class FileTrustStore(
    private val storeFile: File,
) : TrustStore {

    private val records = LinkedHashMap<String, TrustRecord>()

    init {
        loadFromDisk()
    }

    @Synchronized
    override fun get(peerId: String): TrustRecord? = records[peerId]

    @Synchronized
    override fun findByFingerprint(certSha256Hex: String): TrustRecord? =
        records.values.firstOrNull { CertFingerprint.constantTimeEqualsHex(it.certSha256Hex, certSha256Hex) }

    @Synchronized
    override fun listAll(): List<TrustRecord> = records.values.toList()

    @Synchronized
    override fun put(record: TrustRecord) {
        records[record.peerId] = record.copy(certSha256Hex = record.certSha256Hex.lowercase())
        persistAtomically()
    }

    @Synchronized
    override fun revoke(peerId: String, revokedAtUtcMs: Long): TrustRecord? {
        val existing = records[peerId] ?: return null
        val updated = existing.copy(
            revoked = true,
            revokedAtUtcMs = revokedAtUtcMs,
            rememberedEndpoints = emptyList(),
            inboxLimitBytes = null,
        )
        records[peerId] = updated
        persistAtomically()
        return updated
    }

    @Synchronized
    override fun updateRememberedEndpoints(peerId: String, endpoints: List<EndpointAddress>) {
        val existing = records[peerId] ?: return
        if (existing.revoked) return
        records[peerId] = existing.copy(rememberedEndpoints = endpoints.distinct())
        persistAtomically()
    }

    @Synchronized
    override fun setInboxLimit(peerId: String, limitBytes: Long?) {
        val existing = records[peerId] ?: return
        if (existing.revoked) return
        require(limitBytes == null || limitBytes >= 0L) { "inboxLimitBytes must be >= 0" }
        records[peerId] = existing.copy(inboxLimitBytes = limitBytes)
        persistAtomically()
    }

    @Synchronized
    override fun clearAll() {
        records.clear()
        persistAtomically()
    }

    private fun loadFromDisk() {
        records.clear()
        if (!storeFile.exists()) return
        val lines = storeFile.readLines(StandardCharsets.UTF_8)
        if (lines.isEmpty()) return
        require(lines[0] == FORMAT_HEADER) { "Unexpected trust store header: ${lines[0]}" }
        for (idx in 1 until lines.size) {
            val line = lines[idx].trimEnd('\r', '\n')
            if (line.isBlank()) continue
            val rec = decodeLine(line)
            records[rec.peerId] = rec
        }
    }

    private fun persistAtomically() {
        val parent = storeFile.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw IOException("Failed to create trust store directory: $parent")
        }
        val sb = StringBuilder()
        sb.append(FORMAT_HEADER).append('\n')
        for (rec in records.values) {
            sb.append(encodeLine(rec)).append('\n')
        }
        val bytes = sb.toString().toByteArray(StandardCharsets.UTF_8)

        val tempFile = File(parent ?: File("."), "${storeFile.name}.tmp")
        FileOutputStream(tempFile).use { fos ->
            fos.write(bytes)
            fos.flush()
            fos.fd.sync()
        }

        // Replace atomically on POSIX; handle Windows fallback cleanly during JVM unit tests.
        if (!tempFile.renameTo(storeFile)) {
            if (storeFile.exists() && !storeFile.delete()) {
                tempFile.delete()
                throw IOException("Failed to replace trust store file atomically: $storeFile")
            }
            if (!tempFile.renameTo(storeFile)) {
                tempFile.delete()
                throw IOException("Failed to move temp trust store into place: $storeFile")
            }
        }
    }

    private fun encodeLine(r: TrustRecord): String {
        val eps = r.rememberedEndpoints.joinToString(",") { "${encodeField(it.host)}:${it.port}" }
        return listOf(
            encodeField(r.peerId),
            r.certSha256Hex.lowercase(),
            r.pairedAtUtcMs.toString(),
            if (r.revoked) "1" else "0",
            r.revokedAtUtcMs?.toString() ?: "",
            r.pairingMode.name,
            eps,
            r.inboxLimitBytes?.toString() ?: "",
        ).joinToString("\t")
    }

    private fun decodeLine(line: String): TrustRecord {
        val parts = line.split('\t')
        require(parts.size == 8) { "Malformed trust record column count: ${parts.size}" }
        val peerId = decodeField(parts[0])
        val fp = parts[1].lowercase()
        val pairedAt = parts[2].toLong()
        val revoked = when (parts[3]) {
            "1" -> true
            "0" -> false
            else -> throw IllegalArgumentException("Invalid revoked flag: ${parts[3]}")
        }
        val revokedAt = parts[4].takeIf { it.isNotEmpty() }?.toLong()
        val mode = PairingMode.valueOf(parts[5])
        val endpoints = if (parts[6].isEmpty()) {
            emptyList()
        } else {
            parts[6].split(',').map { token ->
                val sep = token.lastIndexOf(':')
                require(sep > 0) { "Malformed endpoint token: $token" }
                EndpointAddress(decodeField(token.substring(0, sep)), token.substring(sep + 1).toInt())
            }
        }
        val limit = parts[7].takeIf { it.isNotEmpty() }?.toLong()
        return TrustRecord(
            peerId = peerId,
            certSha256Hex = fp,
            pairedAtUtcMs = pairedAt,
            revoked = revoked,
            revokedAtUtcMs = revokedAt,
            pairingMode = mode,
            rememberedEndpoints = endpoints,
            inboxLimitBytes = limit,
        )
    }

    private fun encodeField(raw: String): String =
        raw.replace("%", "%25")
            .replace("\t", "%09")
            .replace("\n", "%0A")
            .replace("\r", "%0D")
            .replace(",", "%2C")
            .replace(":", "%3A")

    private fun decodeField(encoded: String): String {
        val out = StringBuilder(encoded.length)
        var i = 0
        while (i < encoded.length) {
            val c = encoded[i]
            if (c == '%' && i + 2 < encoded.length) {
                val code = encoded.substring(i + 1, i + 3).toInt(16)
                out.append(code.toChar())
                i += 3
            } else {
                out.append(c)
                i += 1
            }
        }
        return out.toString()
    }

    companion object {
        private const val FORMAT_HEADER = "SILENTBRIDGE_TRUST_V1"
    }
}
