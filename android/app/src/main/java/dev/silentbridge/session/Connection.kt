package dev.silentbridge.session

import android.net.Network
import dev.silentbridge.protocol.Envelope
import dev.silentbridge.protocol.FrameCodec
import dev.silentbridge.protocol.FrameDecodeResult
import dev.silentbridge.protocol.FrameErrorCode
import dev.silentbridge.protocol.Hello
import dev.silentbridge.protocol.HelloAck
import dev.silentbridge.protocol.Negotiation
import dev.silentbridge.protocol.NegotiationResult
import dev.silentbridge.protocol.StreamingFrameDecoder
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.SocketFactory
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

enum class EndpointSource {
    USER_SELECTED,
    REMEMBERED,
    DISCOVERED,
}

data class ResolvedEndpoint(
    val address: EndpointAddress,
    val source: EndpointSource,
)

/**
 * Bounded discovery interface (F04).
 * Implementations must NOT perform aggressive subnet scanning or run background loops.
 */
interface EndpointDiscovery {
    fun discoverOnce(peerId: String, timeoutMs: Long): List<EndpointAddress>
}

object EndpointResolver {
    /**
     * Exact resolution order required by plan.md#3.2:
     * 1. User-selected endpoint
     * 2. Remembered routes for this peer
     * 3. Bounded discovery
     */
    fun resolve(
        peerId: String,
        userSelected: EndpointAddress?,
        trustStore: TrustStore,
        discovery: EndpointDiscovery? = null,
        discoveryTimeoutMs: Long = 2_000L,
    ): List<ResolvedEndpoint> {
        val out = ArrayList<ResolvedEndpoint>()
        if (userSelected != null) {
            out.add(ResolvedEndpoint(userSelected, EndpointSource.USER_SELECTED))
        }
        val record = trustStore.get(peerId)
        if (record != null && !record.revoked) {
            for (ep in record.rememberedEndpoints) {
                if (out.none { it.address == ep }) {
                    out.add(ResolvedEndpoint(ep, EndpointSource.REMEMBERED))
                }
            }
        }
        if (out.isEmpty() && discovery != null && (record == null || !record.revoked)) {
            for (ep in discovery.discoverOnce(peerId, discoveryTimeoutMs)) {
                if (out.none { it.address == ep }) {
                    out.add(ResolvedEndpoint(ep, EndpointSource.DISCOVERED))
                }
            }
        }
        return out
    }
}

sealed interface PeerVerifyResult {
    data class Verified(
        val certSha256Hex: String,
        val protocol: String,
        val cipherSuite: String,
    ) : PeerVerifyResult

    data class Rejected(
        val reason: DenyReason,
        val detail: String,
        val clockSkewLikely: Boolean = false,
    ) : PeerVerifyResult
}

/**
 * Platform TLS configuration helper (F03).
 *
 * - Uses platform SSLContext (no Noise_IK, QUIC, or custom crypto).
 * - Prefers TLS 1.3; maintains TLS 1.2 compatibility (RFC 9325 suites) for API 24-28.
 * - Verifies peer certificate presence, validity window, and SHA-256 DER pin EXPLICITLY
 *   after handshake rather than trusting ClientCertificateRequired alone.
 */
object PlatformTlsConfig {

    /** Preferred protocols in priority order (API 29+ supports TLSv1.3; API 24-28 uses TLSv1.2). */
    val PREFERRED_PROTOCOLS: List<String> = listOf("TLSv1.3", "TLSv1.2")

    /** RFC 9325 TLS 1.3 & TLS 1.2 AEAD cipher suites (intersected with socket support at runtime). */
    val PREFERRED_CIPHER_SUITES: List<String> = listOf(
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    )

    /**
     * Builds a platform SSLContext wired to the caller's KeyManagerFactory and a pinning
     * TrustManager that defers identity trust to our explicit post-handshake SHA-256 pin check
     * (never relies on public CAs or Android user trust store).
     */
    fun createContext(
        keyManagerFactory: KeyManagerFactory,
        allowSelfSignedForPinning: Boolean = true,
    ): SSLContext {
        require(allowSelfSignedForPinning) { "SilentBridge uses offline pinned mutual TLS only" }
        val sslContext = SSLContext.getInstance("TLS")
        val pinDeferredTrustManager = arrayOf<TrustManager>(
            object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) {
                        throw java.security.cert.CertificateException("Missing peer client certificate")
                    }
                }

                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) {
                        throw java.security.cert.CertificateException("Missing peer server certificate")
                    }
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            },
        )
        sslContext.init(keyManagerFactory.keyManagers, pinDeferredTrustManager, null)
        return sslContext
    }

    fun configureSocket(socket: SSLSocket, isServer: Boolean) {
        val supportedProtocols = socket.supportedProtocols.toSet()
        val chosenProtocols = PREFERRED_PROTOCOLS.filter { it in supportedProtocols }
        if (chosenProtocols.isNotEmpty()) {
            socket.enabledProtocols = chosenProtocols.toTypedArray()
        }

        val supportedSuites = socket.supportedCipherSuites.toSet()
        val chosenSuites = PREFERRED_CIPHER_SUITES.filter { it in supportedSuites }
        if (chosenSuites.isNotEmpty()) {
            socket.enabledCipherSuites = chosenSuites.toTypedArray()
        }

        socket.useClientMode = !isServer
        if (isServer) {
            socket.needClientAuth = true
        }
    }

    /**
     * Explicit post-handshake verification of peer certificate presence, time validity,
     * and constant-time SHA-256 DER pin match (when expectedPinSha256Hex != null).
     */
    fun verifyPeerCertificate(
        session: SSLSession?,
        expectedPinSha256Hex: String?,
        nowUtcMs: Long = System.currentTimeMillis(),
    ): PeerVerifyResult {
        if (session == null) {
            return PeerVerifyResult.Rejected(DenyReason.MISSING_CERT, "no SSLSession")
        }
        val certs = try {
            session.peerCertificates
        } catch (_: Exception) {
            return PeerVerifyResult.Rejected(DenyReason.MISSING_CERT, "peer presented no TLS certificate")
        }
        val leaf = certs.firstOrNull() as? X509Certificate
            ?: return PeerVerifyResult.Rejected(DenyReason.MISSING_CERT, "peer leaf certificate absent or non-X509")

        try {
            leaf.checkValidity(Date(nowUtcMs))
        } catch (e: CertificateExpiredException) {
            return PeerVerifyResult.Rejected(
                DenyReason.CERT_NOT_VALID,
                "peer certificate expired: ${e.message}",
                clockSkewLikely = true,
            )
        } catch (e: CertificateNotYetValidException) {
            return PeerVerifyResult.Rejected(
                DenyReason.CERT_NOT_VALID,
                "peer certificate not yet valid: ${e.message}",
                clockSkewLikely = true,
            )
        }

        val actualHex = CertFingerprint.sha256Hex(leaf)
        if (expectedPinSha256Hex != null &&
            !CertFingerprint.constantTimeEqualsHex(expectedPinSha256Hex, actualHex)
        ) {
            return PeerVerifyResult.Rejected(
                DenyReason.WRONG_PEER,
                "peer certificate fingerprint mismatch",
            )
        }

        return PeerVerifyResult.Verified(
            certSha256Hex = actualHex,
            protocol = session.protocol,
            cipherSuite = session.cipherSuite,
        )
    }
}

interface SocketConnector {
    fun connectTcp(endpoint: EndpointAddress, connectTimeoutMs: Int): Socket
}

/**
 * TCP connector optionally bound to a specific Android Network.socketFactory
 * (essential for API 34+ UIDT jobs and local-only Wi-Fi with cellular present, F06).
 */
class DefaultSocketConnector(
    private val socketFactory: SocketFactory = SocketFactory.getDefault(),
) : SocketConnector {

    override fun connectTcp(endpoint: EndpointAddress, connectTimeoutMs: Int): Socket {
        val socket = socketFactory.createSocket()
        try {
            socket.connect(InetSocketAddress(endpoint.host, endpoint.port), connectTimeoutMs)
            return socket
        } catch (e: Exception) {
            try {
                socket.close()
            } catch (_: Exception) {
                // Ignore close error on failed connect.
            }
            throw e
        }
    }

    companion object {
        fun forNetwork(network: Network?): DefaultSocketConnector =
            DefaultSocketConnector(network?.socketFactory ?: SocketFactory.getDefault())
    }
}

sealed interface HandshakeOutcome {
    data class Success(
        val agreed: NegotiationResult.AgreedSession,
        val peerVerify: PeerVerifyResult.Verified,
    ) : HandshakeOutcome

    data class Failed(
        val closeReason: CloseReason,
        val detail: String,
    ) : HandshakeOutcome
}

/**
 * Live framed TLS connection wrapper with explicit post-handshake pinning and clean close.
 * Does NOT start background threads, retry loops, or polling timers.
 */
class BridgeConnection(
    private val sslSocket: SSLSocket,
    val verifiedPeer: PeerVerifyResult.Verified,
    private val readTimeoutMs: Int = 10_000,
) : Closeable {

    private val input: InputStream
    private val output: OutputStream
    private val decoder = StreamingFrameDecoder()
    private val pendingFrames = ArrayDeque<Envelope>()
    private val readScratch = ByteArray(16 * 1024)
    private var nextSeqNo: ULong = 1uL

    @Volatile
    var isClosed: Boolean = false
        private set

    init {
        sslSocket.soTimeout = readTimeoutMs
        input = sslSocket.inputStream
        output = sslSocket.outputStream
    }

    @Synchronized
    fun nextSequenceNumber(): ULong = nextSeqNo++

    @Synchronized
    fun sendEnvelope(envelope: Envelope) {
        check(!isClosed) { "Connection already closed" }
        val framed = FrameCodec.encodeFrame(envelope)
        output.write(framed)
        output.flush()
    }

    fun receiveEnvelope(): FrameDecodeResult {
        check(!isClosed) { "Connection already closed" }
        if (pendingFrames.isNotEmpty()) {
            return FrameDecodeResult.Ok(pendingFrames.removeFirst(), 0)
        }
        while (true) {
            val n = input.read(readScratch)
            if (n < 0) {
                return decoder.finish() ?: FrameDecodeResult.FrameError(
                    FrameErrorCode.INCOMPLETE_HEADER,
                    "EOF reached",
                )
            }
            val (afterRead, readErr) = decoder.feed(readScratch, 0, n)
            if (afterRead.isNotEmpty()) {
                for (frame in afterRead) {
                    pendingFrames.addLast(frame)
                }
                return FrameDecodeResult.Ok(pendingFrames.removeFirst(), n)
            }
            if (readErr != null &&
                readErr.code != FrameErrorCode.INCOMPLETE_HEADER &&
                readErr.code != FrameErrorCode.INCOMPLETE_PAYLOAD
            ) {
                return readErr
            }
        }
    }

    /** Client-side Hello/HelloAck exchange using pure Negotiation.negotiate. */
    fun performClientNegotiation(localHello: Hello): HandshakeOutcome {
        sendEnvelope(
            Envelope(
                protocolMajor = localHello.protocolMajor,
                protocolMinor = localHello.protocolMinor,
                streamId = 0uL,
                seqNo = nextSequenceNumber(),
                payload = localHello,
            ),
        )
        val reply = receiveEnvelope()
        if (reply is FrameDecodeResult.FrameError) {
            return HandshakeOutcome.Failed(CloseReason.HANDSHAKE_FAILED, "bad HelloAck frame: ${reply.code}")
        }
        val ack = (reply as FrameDecodeResult.Ok).envelope.payload as? HelloAck
            ?: return HandshakeOutcome.Failed(CloseReason.HANDSHAKE_FAILED, "expected HelloAck payload")
        if (!ack.accepted) {
            return HandshakeOutcome.Failed(CloseReason.INCOMPATIBLE_VERSION, "${ack.incompatibleReason}: ${ack.detail}")
        }
        val peerHello = Hello(
            protocolMajor = ack.agreedMajor,
            protocolMinor = ack.agreedMinor,
            capabilities = ack.agreedCapabilities,
            maxChunkBytes = ack.agreedChunkBytes,
            maxWindowBytes = ack.agreedWindowBytes,
        )
        return when (val neg = Negotiation.negotiate(localHello, peerHello)) {
            is NegotiationResult.AgreedSession -> HandshakeOutcome.Success(neg, verifiedPeer)
            is NegotiationResult.Incompatible -> HandshakeOutcome.Failed(CloseReason.INCOMPATIBLE_VERSION, neg.detail)
        }
    }

    override fun close() {
        if (isClosed) return
        isClosed = true
        try {
            sslSocket.close()
        } catch (_: Exception) {
            // Best-effort graceful TLS/TCP close.
        }
    }

    companion object {
        fun connectTls(
            endpoint: EndpointAddress,
            sslContext: SSLContext,
            expectedPeerPinSha256Hex: String?,
            connector: SocketConnector = DefaultSocketConnector(),
            connectTimeoutMs: Int = 5_000,
            readTimeoutMs: Int = 10_000,
            nowUtcMs: Long = System.currentTimeMillis(),
        ): Pair<BridgeConnection?, PeerVerifyResult.Rejected?> {
            val rawSocket = connector.connectTcp(endpoint, connectTimeoutMs)
            val sslSocket = try {
                sslContext.socketFactory.createSocket(
                    rawSocket,
                    endpoint.host,
                    endpoint.port,
                    true,
                ) as SSLSocket
            } catch (e: Exception) {
                try {
                    rawSocket.close()
                } catch (_: Exception) {
                }
                throw e
            }

            try {
                PlatformTlsConfig.configureSocket(sslSocket, isServer = false)
                sslSocket.soTimeout = readTimeoutMs
                sslSocket.startHandshake()

                return when (val verify = PlatformTlsConfig.verifyPeerCertificate(
                    sslSocket.session,
                    expectedPeerPinSha256Hex,
                    nowUtcMs,
                )) {
                    is PeerVerifyResult.Verified -> BridgeConnection(sslSocket, verify, readTimeoutMs) to null
                    is PeerVerifyResult.Rejected -> {
                        try {
                            sslSocket.close()
                        } catch (_: Exception) {
                        }
                        null to verify
                    }
                }
            } catch (e: Exception) {
                try {
                    sslSocket.close()
                } catch (_: Exception) {
                }
                return null to PeerVerifyResult.Rejected(
                    DenyReason.MISSING_CERT,
                    e.message ?: "TLS handshake failed",
                )
            }
        }
    }
}
