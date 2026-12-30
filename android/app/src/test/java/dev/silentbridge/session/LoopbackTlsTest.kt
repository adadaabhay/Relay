package dev.silentbridge.session

import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.CapabilityFlag
import dev.silentbridge.protocol.Envelope
import dev.silentbridge.protocol.FrameCodec
import dev.silentbridge.protocol.FrameDecodeResult
import dev.silentbridge.protocol.Hello
import dev.silentbridge.protocol.HelloAck
import dev.silentbridge.protocol.Negotiation
import dev.silentbridge.protocol.NegotiationResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.net.InetAddress
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Loopback mutual TLS tests using platform SSLContext + BridgeConnection.
 * Uses JDK keytool inside a disposable temp dir (cleaned up in finally) so zero
 * external crypto libraries or committed keys are needed.
 */
class LoopbackTlsTest {

    private data class TempIdentity(
        val keyStore: KeyStore,
        val kmf: KeyManagerFactory,
        val certSha256Hex: String,
    )

    private fun generateTempEcIdentity(dir: File, alias: String): TempIdentity {
        val p12 = File(dir, "$alias.p12")
        val password = "test-loopback-only".toCharArray()
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val proc = ProcessBuilder(
            keytool,
            "-genkeypair",
            "-alias", alias,
            "-keyalg", "EC",
            "-groupname", "secp256r1",
            "-sigalg", "SHA256withECDSA",
            "-dname", "CN=${BridgeConstants.NEUTRAL_CERT_CN}",
            "-validity", "30",
            "-storetype", "PKCS12",
            "-keystore", p12.absolutePath,
            "-storepass", String(password),
            "-keypass", String(password),
        ).redirectErrorStream(true).start()
        val out = proc.inputStream.bufferedReader().readText()
        check(proc.waitFor(15, TimeUnit.SECONDS) && proc.exitValue() == 0) {
            "keytool failed (exit=${proc.exitValue()}): $out"
        }

        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(p12).use { ks.load(it, password) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, password)
        }
        val cert = ks.getCertificate(alias) as X509Certificate
        assertTrue(CertFingerprint.hasNeutralCommonName(cert))
        return TempIdentity(ks, kmf, CertFingerprint.sha256Hex(cert))
    }

    private fun emptyKeyManagerFactory(): KeyManagerFactory {
        val emptyKs = KeyStore.getInstance("PKCS12").apply { load(null, CharArray(0)) }
        return KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(emptyKs, CharArray(0))
        }
    }

    @Test
    fun mutualTlsHappyPathNegotiatesHelloAndCleanlyCloses() {
        val dir = Files.createTempDirectory("sb-tls-ok").toFile()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val serverId = generateTempEcIdentity(dir, "server")
            val clientId = generateTempEcIdentity(dir, "client")
            val serverCtx = PlatformTlsConfig.createContext(serverId.kmf)
            val clientCtx = PlatformTlsConfig.createContext(clientId.kmf)

            val serverSocket = (serverCtx.serverSocketFactory.createServerSocket(0, 1, InetAddress.getLoopbackAddress()) as SSLServerSocket).apply {
                needClientAuth = true
                enabledProtocols = PlatformTlsConfig.PREFERRED_PROTOCOLS.filter { it in supportedProtocols }.toTypedArray()
            }
            val port = serverSocket.localPort
            val localHello = Hello(
                protocolMajor = 1u,
                protocolMinor = 0u,
                capabilities = listOf(CapabilityFlag.CAP_FILE_TRANSFER, CapabilityFlag.CAP_RESUME),
                maxChunkBytes = BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt(),
                maxWindowBytes = BridgeConstants.MAX_WINDOW_BYTES.toUInt(),
            )

            val serverFuture = executor.submit<HandshakeOutcome> {
                serverSocket.use { ss ->
                    val accepted = ss.accept() as SSLSocket
                    PlatformTlsConfig.configureSocket(accepted, isServer = true)
                    accepted.startHandshake()
                    val verify = PlatformTlsConfig.verifyPeerCertificate(accepted.session, clientId.certSha256Hex)
                    if (verify is PeerVerifyResult.Rejected) {
                        accepted.close()
                        return@submit HandshakeOutcome.Failed(CloseReason.AUTH_FAILED, verify.detail)
                    }
                    BridgeConnection(accepted, verify as PeerVerifyResult.Verified).use { conn ->
                        val msg = conn.receiveEnvelope() as FrameDecodeResult.Ok
                        val peerHello = msg.envelope.payload as Hello
                        val neg = Negotiation.negotiate(localHello, peerHello) as NegotiationResult.AgreedSession
                        conn.sendEnvelope(
                            Envelope(
                                protocolMajor = neg.agreedMajor,
                                protocolMinor = neg.agreedMinor,
                                streamId = 0uL,
                                seqNo = conn.nextSequenceNumber(),
                                payload = HelloAck(
                                    accepted = true,
                                    agreedMajor = neg.agreedMajor,
                                    agreedMinor = neg.agreedMinor,
                                    agreedCapabilities = neg.agreedCapabilities.toList(),
                                    agreedChunkBytes = neg.agreedChunkBytes,
                                    agreedWindowBytes = neg.agreedWindowBytes,
                                ),
                            ),
                        )
                        HandshakeOutcome.Success(neg, verify)
                    }
                }
            }

            val (conn, rejected) = BridgeConnection.connectTls(
                endpoint = EndpointAddress("127.0.0.1", port),
                sslContext = clientCtx,
                expectedPeerPinSha256Hex = serverId.certSha256Hex,
            )
            assertNull("expected no rejection, got $rejected", rejected)
            assertNotNull(conn)
            conn!!.use {
                val clientOutcome = it.performClientNegotiation(localHello)
                assertTrue("expected Success, got $clientOutcome", clientOutcome is HandshakeOutcome.Success)
                assertTrue(it.verifiedPeer.protocol in setOf("TLSv1.3", "TLSv1.2"))
            }
            assertTrue(conn.isClosed)
            val serverOutcome = serverFuture.get(10, TimeUnit.SECONDS)
            assertTrue("expected server Success, got $serverOutcome", serverOutcome is HandshakeOutcome.Success)
        } finally {
            executor.shutdownNow()
            dir.deleteRecursively()
        }
    }

    @Test
    fun rejectsWrongPeerPinAndMissingClientCertificate() {
        val dir = Files.createTempDirectory("sb-tls-reject").toFile()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val serverId = generateTempEcIdentity(dir, "server")
            val clientId = generateTempEcIdentity(dir, "client")
            val rogueId = generateTempEcIdentity(dir, "rogue")
            val serverCtx = PlatformTlsConfig.createContext(serverId.kmf)
            val clientCtx = PlatformTlsConfig.createContext(clientId.kmf)
            val noCertCtx = PlatformTlsConfig.createContext(emptyKeyManagerFactory())

            // Case 1: client rejects wrong server pin.
            val ss1 = (serverCtx.serverSocketFactory.createServerSocket(0, 1, InetAddress.getLoopbackAddress()) as SSLServerSocket).apply {
                needClientAuth = true
            }
            val f1 = executor.submit {
                ss1.use { ss ->
                    try {
                        (ss.accept() as SSLSocket).use { s ->
                            PlatformTlsConfig.configureSocket(s, isServer = true)
                            s.startHandshake()
                        }
                    } catch (_: Exception) {
                    }
                }
            }
            val (badConn, badReject) = BridgeConnection.connectTls(
                endpoint = EndpointAddress("127.0.0.1", ss1.localPort),
                sslContext = clientCtx,
                expectedPeerPinSha256Hex = rogueId.certSha256Hex,
            )
            assertNull(badConn)
            assertNotNull(badReject)
            assertEquals(DenyReason.WRONG_PEER, badReject!!.reason)
            f1.get(10, TimeUnit.SECONDS)

            // Case 2: server requires client cert and rejects absent client cert.
            val ss2 = (serverCtx.serverSocketFactory.createServerSocket(0, 1, InetAddress.getLoopbackAddress()) as SSLServerSocket).apply {
                needClientAuth = true
            }
            val f2 = executor.submit<PeerVerifyResult?> {
                ss2.use { ss ->
                    try {
                        (ss.accept() as SSLSocket).use { s ->
                            PlatformTlsConfig.configureSocket(s, isServer = true)
                            s.startHandshake()
                            PlatformTlsConfig.verifyPeerCertificate(s.session, clientId.certSha256Hex)
                        }
                    } catch (e: Exception) {
                        PeerVerifyResult.Rejected(DenyReason.MISSING_CERT, e.message ?: "rejected")
                    }
                }
            }
            BridgeConnection.connectTls(
                endpoint = EndpointAddress("127.0.0.1", ss2.localPort),
                sslContext = noCertCtx,
                expectedPeerPinSha256Hex = serverId.certSha256Hex,
            )
            val serverVerify = f2.get(10, TimeUnit.SECONDS)
            assertTrue("expected Rejected, got $serverVerify", serverVerify is PeerVerifyResult.Rejected)
        } finally {
            executor.shutdownNow()
            dir.deleteRecursively()
        }
    }
}
