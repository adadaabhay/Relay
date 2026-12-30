package dev.silentbridge.probe.tls

import android.net.Network
import dev.silentbridge.probe.core.DeterministicGenerator
import dev.silentbridge.probe.core.IdentityPinning
import dev.silentbridge.probe.core.ProtocolFraming
import dev.silentbridge.probe.core.Sha256Helper
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509KeyManager
import javax.net.ssl.X509TrustManager

/**
 * Platform TLS mutual-auth probe for G0 0.4.
 * - Prefers TLS 1.3 and permits TLS 1.2 where supported (F03, API 24-28 compatibility).
 * - Requires and verifies peer certificate presence and exact SHA-256 pin out of band.
 * - Exchanges a 1 MiB deterministic fixture both ways and verifies independent SHA-256.
 */
object TlsProbeTransport {
    private val PREFERRED_PROTOCOLS = arrayOf("TLSv1.3", "TLSv1.2")
    private const val STREAM_CHUNK_BYTES = 64 * 1024
    private const val DEFAULT_TIMEOUT_MS = 15_000

    data class TlsProbeResult(
        val passed: Boolean,
        val role: String,
        val negotiatedProtocol: String?,
        val cipherSuite: String?,
        val localHardwareBacking: String,
        val peerFingerprintHex: String?,
        val sentBytes: Int,
        val receivedBytes: Int,
        val sentSha256Hex: String?,
        val receivedSha256Hex: String?,
        val elapsedMillis: Long,
        val detail: String,
    )

    fun runClientExchange(
        identity: EphemeralIdentity.IdentityMaterial,
        host: String,
        port: Int,
        expectedPeerFingerprintHex: String?,
        fixtureSizeBytes: Int = DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES,
        bindNetwork: Network? = null,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    ): TlsProbeResult {
        val t0 = System.nanoTime()
        if (expectedPeerFingerprintHex.isNullOrBlank()) {
            return TlsProbeResult(
                passed = false,
                role = "CLIENT",
                negotiatedProtocol = null,
                cipherSuite = null,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = null,
                sentBytes = 0,
                receivedBytes = 0,
                sentSha256Hex = null,
                receivedSha256Hex = null,
                elapsedMillis = elapsedMs(t0),
                detail = "Rejected: missing expected peer identity fingerprint",
            )
        }

        val sslContext = buildSslContext(identity, expectedPeerFingerprintHex)
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            rawSocket = bindNetwork?.socketFactory?.createSocket() ?: Socket()
            rawSocket.soTimeout = timeoutMs
            rawSocket.connect(InetSocketAddress(host, port), timeoutMs)

            sslSocket = sslContext.socketFactory.createSocket(rawSocket, host, port, true) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            sslSocket.enabledProtocols = selectSupportedProtocols(sslSocket.supportedProtocols)
            sslSocket.startHandshake()

            val session = sslSocket.session
            val peerHex = verifyPostHandshakePeer(session, expectedPeerFingerprintHex)
            val input = sslSocket.inputStream
            val output = sslSocket.outputStream

            ProtocolFraming.writeFrame(output, ProtocolFraming.FrameType.HELLO, "G0-CLIENT".toByteArray())
            val helloReply = ProtocolFraming.readFrame(input)
                ?: throw IllegalStateException("Peer closed before HELLO reply")
            if (helloReply.type != ProtocolFraming.FrameType.HELLO) {
                throw IllegalStateException("Expected HELLO reply, got ${helloReply.type}")
            }

            // Bidirectional 1 MiB exchange: client sends first, then receives.
            val (sentCount, sentHash) = sendDeterministicFixture(output, fixtureSizeBytes, seed = 0x1111_2222_3333_4444L)
            val (recvCount, recvHash) = receiveAndHashFixture(input, fixtureSizeBytes)
            val expectedRecvHash = Sha256Helper.hashGenerated(
                fixtureSizeBytes.toLong(),
                chunkSize = STREAM_CHUNK_BYTES,
                seed = 0x5555_6666_7777_8888L,
            )
            val matched = recvCount == fixtureSizeBytes &&
                Sha256Helper.equalsConstantTimeHex(recvHash, expectedRecvHash)

            ProtocolFraming.writeFrame(
                output,
                if (matched) ProtocolFraming.FrameType.VERIFY_OK else ProtocolFraming.FrameType.ERROR,
                recvHash.toByteArray(Charsets.UTF_8),
            )

            TlsProbeResult(
                passed = matched,
                role = "CLIENT",
                negotiatedProtocol = session.protocol,
                cipherSuite = session.cipherSuite,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = peerHex,
                sentBytes = sentCount,
                receivedBytes = recvCount,
                sentSha256Hex = sentHash,
                receivedSha256Hex = recvHash,
                elapsedMillis = elapsedMs(t0),
                detail = if (matched) "Bidirectional TLS fixture verified" else "Received fixture hash mismatch",
            )
        } catch (e: Exception) {
            TlsProbeResult(
                passed = false,
                role = "CLIENT",
                negotiatedProtocol = sslSocket?.session?.protocol,
                cipherSuite = sslSocket?.session?.cipherSuite,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = null,
                sentBytes = 0,
                receivedBytes = 0,
                sentSha256Hex = null,
                receivedSha256Hex = null,
                elapsedMillis = elapsedMs(t0),
                detail = "TLS client failed: ${e::class.simpleName}: ${e.message}",
            )
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket?.close() }
        }
    }

    fun runSingleServerExchange(
        identity: EphemeralIdentity.IdentityMaterial,
        bindAddress: String = "0.0.0.0",
        port: Int = 0,
        expectedPeerFingerprintHex: String?,
        fixtureSizeBytes: Int = DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES,
        acceptTimeoutMs: Int = 30_000,
        onListening: (actualPort: Int) -> Unit = {},
    ): TlsProbeResult {
        val t0 = System.nanoTime()
        if (expectedPeerFingerprintHex.isNullOrBlank()) {
            return TlsProbeResult(
                passed = false,
                role = "SERVER",
                negotiatedProtocol = null,
                cipherSuite = null,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = null,
                sentBytes = 0,
                receivedBytes = 0,
                sentSha256Hex = null,
                receivedSha256Hex = null,
                elapsedMillis = elapsedMs(t0),
                detail = "Rejected: missing expected peer identity fingerprint",
            )
        }

        val sslContext = buildSslContext(identity, expectedPeerFingerprintHex)
        var serverSocket: SSLServerSocket? = null
        var clientSocket: SSLSocket? = null
        return try {
            val addr = InetAddress.getByName(bindAddress)
            serverSocket = sslContext.serverSocketFactory.createServerSocket(port, 1, addr) as SSLServerSocket
            serverSocket.soTimeout = acceptTimeoutMs
            serverSocket.needClientAuth = true
            serverSocket.enabledProtocols = selectSupportedProtocols(serverSocket.supportedProtocols)
            onListening(serverSocket.localPort)

            clientSocket = serverSocket.accept() as SSLSocket
            clientSocket.soTimeout = DEFAULT_TIMEOUT_MS
            clientSocket.startHandshake()

            val session = clientSocket.session
            val peerHex = verifyPostHandshakePeer(session, expectedPeerFingerprintHex)
            val input = clientSocket.inputStream
            val output = clientSocket.outputStream

            val hello = ProtocolFraming.readFrame(input)
                ?: throw IllegalStateException("Client closed before HELLO")
            if (hello.type != ProtocolFraming.FrameType.HELLO) {
                throw IllegalStateException("Expected HELLO, got ${hello.type}")
            }
            ProtocolFraming.writeFrame(output, ProtocolFraming.FrameType.HELLO, "G0-SERVER".toByteArray())

            // Bidirectional 1 MiB exchange: server receives client fixture, then sends its own.
            val (recvCount, recvHash) = receiveAndHashFixture(input, fixtureSizeBytes)
            val expectedRecvHash = Sha256Helper.hashGenerated(
                fixtureSizeBytes.toLong(),
                chunkSize = STREAM_CHUNK_BYTES,
                seed = 0x1111_2222_3333_4444L,
            )
            val (sentCount, sentHash) = sendDeterministicFixture(output, fixtureSizeBytes, seed = 0x5555_6666_7777_8888L)
            val verifyFrame = ProtocolFraming.readFrame(input)
            val matched = recvCount == fixtureSizeBytes &&
                Sha256Helper.equalsConstantTimeHex(recvHash, expectedRecvHash) &&
                verifyFrame?.type == ProtocolFraming.FrameType.VERIFY_OK

            TlsProbeResult(
                passed = matched,
                role = "SERVER",
                negotiatedProtocol = session.protocol,
                cipherSuite = session.cipherSuite,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = peerHex,
                sentBytes = sentCount,
                receivedBytes = recvCount,
                sentSha256Hex = sentHash,
                receivedSha256Hex = recvHash,
                elapsedMillis = elapsedMs(t0),
                detail = if (matched) "Bidirectional TLS fixture verified" else "Server fixture verify failed",
            )
        } catch (e: Exception) {
            TlsProbeResult(
                passed = false,
                role = "SERVER",
                negotiatedProtocol = clientSocket?.session?.protocol,
                cipherSuite = clientSocket?.session?.cipherSuite,
                localHardwareBacking = identity.hardwareBackingSummary,
                peerFingerprintHex = null,
                sentBytes = 0,
                receivedBytes = 0,
                sentSha256Hex = null,
                receivedSha256Hex = null,
                elapsedMillis = elapsedMs(t0),
                detail = "TLS server failed: ${e::class.simpleName}: ${e.message}",
            )
        } finally {
            runCatching { clientSocket?.close() }
            runCatching { serverSocket?.close() }
        }
    }

    private fun buildSslContext(
        identity: EphemeralIdentity.IdentityMaterial,
        expectedPeerFingerprintHex: String,
    ): SSLContext {
        val keyManager = SingleIdentityKeyManager(identity.alias, identity.privateKey, identity.certificate)
        val trustManager = PinnedPeerTrustManager(expectedPeerFingerprintHex)
        return SSLContext.getInstance("TLS").apply {
            init(arrayOf<KeyManager>(keyManager), arrayOf<TrustManager>(trustManager), SecureRandom())
        }
    }

    private fun verifyPostHandshakePeer(session: SSLSession, expectedPeerFingerprintHex: String): String {
        val certs = runCatching { session.peerCertificates }.getOrNull()
        val x509Chain = certs?.filterIsInstance<X509Certificate>()?.toTypedArray()
        return when (val pin = IdentityPinning.verifyPeerCertificate(x509Chain, expectedPeerFingerprintHex)) {
            is IdentityPinning.PinResult.Trusted -> pin.fingerprintHex
            else -> throw CertificateException("Post-handshake peer check failed: $pin")
        }
    }

    private fun selectSupportedProtocols(supported: Array<String>): Array<String> {
        val chosen = PREFERRED_PROTOCOLS.filter { it in supported }.toTypedArray()
        return if (chosen.isNotEmpty()) chosen else supported
    }

    private fun sendDeterministicFixture(
        output: OutputStream,
        totalBytes: Int,
        seed: Long,
    ): Pair<Int, String> {
        val digest = Sha256Helper.newDigest()
        val buf = ByteArray(STREAM_CHUNK_BYTES)
        var offset = 0
        while (offset < totalBytes) {
            val len = minOf(buf.size, totalBytes - offset)
            val chunk = if (len == buf.size) buf else ByteArray(len)
            DeterministicGenerator.fill(chunk, 0, offset.toLong(), len, seed)
            digest.update(chunk, 0, len)
            ProtocolFraming.writeFrame(output, ProtocolFraming.FrameType.FIXTURE_CHUNK, chunk)
            offset += len
        }
        ProtocolFraming.writeFrame(output, ProtocolFraming.FrameType.FIXTURE_DONE)
        return offset to Sha256Helper.toHex(digest.digest())
    }

    private fun receiveAndHashFixture(
        input: InputStream,
        expectedBytes: Int,
    ): Pair<Int, String> {
        val digest = Sha256Helper.newDigest()
        var received = 0
        while (true) {
            val frame = ProtocolFraming.readFrame(input)
                ?: throw IllegalStateException("Stream ended before FIXTURE_DONE at $received/$expectedBytes")
            when (frame.type) {
                ProtocolFraming.FrameType.FIXTURE_CHUNK -> {
                    received += frame.payload.size
                    if (received > expectedBytes) {
                        throw IllegalStateException("Received more bytes than expected: $received > $expectedBytes")
                    }
                    digest.update(frame.payload)
                }
                ProtocolFraming.FrameType.FIXTURE_DONE -> break
                else -> throw IllegalStateException("Unexpected frame during fixture receive: ${frame.type}")
            }
        }
        return received to Sha256Helper.toHex(digest.digest())
    }

    private fun elapsedMs(startNanos: Long): Long = (System.nanoTime() - startNanos) / 1_000_000L

    private class SingleIdentityKeyManager(
        private val alias: String,
        private val privateKey: PrivateKey,
        private val certificate: X509Certificate,
    ) : X509KeyManager {
        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
            arrayOf(alias)

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String = alias

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
            arrayOf(alias)

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String = alias

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == this.alias) arrayOf(certificate) else null

        override fun getPrivateKey(alias: String?): PrivateKey? =
            if (alias == this.alias) privateKey else null
    }

    private class PinnedPeerTrustManager(
        private val expectedPeerFingerprintHex: String,
    ) : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            verifyOrThrow(chain)
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            verifyOrThrow(chain)
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

        private fun verifyOrThrow(chain: Array<out X509Certificate>?) {
            when (val result = IdentityPinning.verifyPeerCertificate(chain, expectedPeerFingerprintHex)) {
                is IdentityPinning.PinResult.Trusted -> Unit
                else -> throw CertificateException("Peer identity rejected: $result")
            }
        }
    }
}
