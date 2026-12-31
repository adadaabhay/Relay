package dev.silentbridge.probe

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.probe.core.DeterministicGenerator
import dev.silentbridge.probe.tls.EphemeralIdentity
import dev.silentbridge.probe.tls.TlsProbeTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class TlsInteropInstrumentedTest {
    private val serverAlias = "g0_test_server_tmp"
    private val clientAlias = "g0_test_client_tmp"

    @After
    fun cleanupAliases() {
        EphemeralIdentity.deleteAlias(serverAlias)
        EphemeralIdentity.deleteAlias(clientAlias)
    }

    @Test
    fun mutualTlsLoopbackExchanges1MiBBothWays() {
        val serverId = EphemeralIdentity.loadOrCreate(serverAlias)
        val clientId = EphemeralIdentity.loadOrCreate(clientAlias)
        val listeningPort = AtomicInteger(0)
        val ready = CountDownLatch(1)
        val exec = Executors.newSingleThreadExecutor()

        try {
            val serverFuture = exec.submit<TlsProbeTransport.TlsProbeResult> {
                TlsProbeTransport.runSingleServerExchange(
                    identity = serverId,
                    bindAddress = "127.0.0.1",
                    port = 0,
                    expectedPeerFingerprintHex = clientId.fingerprintHex,
                    fixtureSizeBytes = DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES,
                    onListening = { port ->
                        listeningPort.set(port)
                        ready.countDown()
                    },
                )
            }
            assertTrue("Server did not bind in time", ready.await(10, TimeUnit.SECONDS))

            val clientResult = TlsProbeTransport.runClientExchange(
                identity = clientId,
                host = "127.0.0.1",
                port = listeningPort.get(),
                expectedPeerFingerprintHex = serverId.fingerprintHex,
                fixtureSizeBytes = DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES,
            )
            val serverResult = serverFuture.get(15, TimeUnit.SECONDS)

            assertTrue(
                "${clientResult.detail} / ${serverResult.detail}",
                clientResult.passed && serverResult.passed,
            )
            assertNotNull(clientResult.negotiatedProtocol)
            assertEquals(DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES, clientResult.sentBytes)
            assertEquals(DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES, clientResult.receivedBytes)
            assertEquals(clientResult.sentSha256Hex, serverResult.receivedSha256Hex)
            assertEquals(serverResult.sentSha256Hex, clientResult.receivedSha256Hex)
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun probeIdentitySurvivesReload() {
        val identity = EphemeralIdentity.loadOrCreate()
        assertEquals(identity.fingerprintHex, EphemeralIdentity.loadOrCreate().fingerprintHex)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("relayPin", identity.fingerprintHex)
            putString("keyBacking", identity.hardwareBackingSummary)
        })
    }

    @Test
    fun exchangeWithWindowsOverAdb() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.containsKey("relayPort") || args.containsKey("relayPeer"))
        val result = TlsProbeTransport.runClientExchange(
            identity = EphemeralIdentity.loadOrCreate(),
            host = "127.0.0.1",
            port = requireNotNull(args.getString("relayPort")).toInt(),
            expectedPeerFingerprintHex = requireNotNull(args.getString("relayPeer")),
        )
        assertTrue(result.detail, result.passed)
        assertEquals(DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES, result.sentBytes)
        assertEquals(DeterministicGenerator.TLS_FIXTURE_SIZE_BYTES, result.receivedBytes)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("sentHash", result.sentSha256Hex)
            putString("receivedHash", result.receivedSha256Hex)
            putString("protocol", result.negotiatedProtocol)
        })
    }

    @Test
    fun rejectsMissingAndWrongPeerIdentity() {
        val serverId = EphemeralIdentity.loadOrCreate(serverAlias)
        val clientId = EphemeralIdentity.loadOrCreate(clientAlias)

        val missingPin = TlsProbeTransport.runClientExchange(
            identity = clientId,
            host = "127.0.0.1",
            port = 1,
            expectedPeerFingerprintHex = null,
        )
        assertFalse(missingPin.passed)

        val wrongPin = "0".repeat(64)
        val listeningPort = AtomicInteger(0)
        val ready = CountDownLatch(1)
        val exec = Executors.newSingleThreadExecutor()
        try {
            val serverFuture = exec.submit<TlsProbeTransport.TlsProbeResult> {
                TlsProbeTransport.runSingleServerExchange(
                    identity = serverId,
                    bindAddress = "127.0.0.1",
                    port = 0,
                    expectedPeerFingerprintHex = clientId.fingerprintHex,
                    acceptTimeoutMs = 5_000,
                    onListening = { port ->
                        listeningPort.set(port)
                        ready.countDown()
                    },
                )
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS))
            val clientResult = TlsProbeTransport.runClientExchange(
                identity = clientId,
                host = "127.0.0.1",
                port = listeningPort.get(),
                expectedPeerFingerprintHex = wrongPin,
                timeoutMs = 5_000,
            )
            val serverResult = serverFuture.get(10, TimeUnit.SECONDS)
            assertFalse("Client must reject mismatched server identity", clientResult.passed)
            assertFalse("Server session must not succeed after rejected handshake", serverResult.passed)
        } finally {
            exec.shutdownNow()
        }
    }
}
