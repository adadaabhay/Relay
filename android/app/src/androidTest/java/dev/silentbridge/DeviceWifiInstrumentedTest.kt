package dev.silentbridge

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import dev.silentbridge.protocol.*
import dev.silentbridge.session.*
import dev.silentbridge.transfer.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.DataInputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.InetAddress
import java.security.KeyStore
import java.util.UUID
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/** Opt-in physical Wi-Fi check. ADB supplies out-of-band pins and test approvals only. */
class DeviceWifiInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val args = InstrumentationRegistry.getArguments()
    private val peer = "relay-lab-pc"

    private fun report(event: String) {
        instrumentation.sendStatus(2, Bundle().apply { putString("relayEvent", event) })
    }

    private class Channel(val socket: SSLSocket) {
        private val input = DataInputStream(socket.inputStream)
        private var seq = 0uL

        fun read(): EnvelopePayload {
            val header = ByteArray(BridgeConstants.FRAME_HEADER_BYTES)
            input.readFully(header)
            val parsed = FrameCodec.inspectHeader(header)
            check(parsed is FrameHeader) { parsed.toString() }
            val bytes = ByteArray(parsed.payloadLengthUnsigned.toInt())
            input.readFully(bytes)
            return ProtoCodec.decode(bytes).payload
        }

        fun send(payload: EnvelopePayload) {
            socket.outputStream.write(FrameCodec.encodeFrame(Envelope(streamId = 1uL, seqNo = ++seq, payload = payload)))
        }
    }

    @Test
    fun roundTrip() {
        assumeTrue(args.containsKey("relayPcPin"))
        val pcPin = requireNotNull(args.getString("relayPcPin"))
        val client = InetAddress.getByName(requireNotNull(args.getString("relayPc")))
        val local = InetAddress.getByName(requireNotNull(args.getString("relayPhone")))
        val size = requireNotNull(args.getString("relaySize")).toULong()
        val stopAfter = requireNotNull(args.getString("relayDrop")).toULong()
        require(size in 1uL..7_000_000_000uL)
        val name = "relay-lab-" + UUID.randomUUID()
        val dir = File(context.noBackupFilesDir, name)
        check(dir.mkdir())
        val identity = AndroidKeystoreIdentity(name)
        try {
            val fingerprint = identity.ensureCreated().certSha256Hex
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            check(ks.aliases().toList() == listOf(name)) { "Use an isolated lab installation" }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, null)
            val tls = PlatformTlsConfig.createContext(kmf)
            val trustFile = File(dir, "trust.tsv")
            val controller = PairingController(FileTrustStore(trustFile), fingerprint)
            val invitation = controller.createManualInvitation(System.currentTimeMillis())
            (tls.serverSocketFactory.createServerSocket(0, 1, local) as SSLServerSocket).use { listener ->
                listener.soTimeout = 30_000
                listener.needClientAuth = true
                fun connection(block: (Channel) -> Unit) {
                    (listener.accept() as SSLSocket).use { socket ->
                        check(socket.inetAddress == client)
                        socket.soTimeout = 90_000
                        socket.tcpNoDelay = true
                        PlatformTlsConfig.configureSocket(socket, true)
                        socket.startHandshake()
                        val verified = PlatformTlsConfig.verifyPeerCertificate(socket.session, pcPin)
                        check(verified is PeerVerifyResult.Verified) { verified.toString() }
                        report("TLS " + verified.protocol)
                        block(Channel(socket))
                    }
                }
                report("READY ${listener.localPort} $fingerprint ${invitation.invitationId}")
                connection { channel ->
                    val cert = BridgeConstants.hexToBytes(pcPin)
                    val request = channel.read() as PairRequest
                    check(request.invitationId == invitation.invitationId)
                    channel.send(checkNotNull(controller.handlePairRequest(request, cert, true, System.currentTimeMillis())))
                    val confirm = channel.read() as PairConfirm
                    val result = controller.confirmAndPair(confirm.invitationId, peer, cert, confirm.transcriptSha256,
                        true, confirm.approved, System.currentTimeMillis())
                    check(result.paired && FileTrustStore(trustFile).get(peer)?.certSha256Hex == pcPin)
                    check(controller.handlePairRequest(request, cert, true, System.currentTimeMillis()) == null)
                    channel.send(result)
                    report("PAIRED replay refused")
                }
                val remote = PeerIdentity(peer, pcPin)
                // Recovery cases wait a full minute before creating a new TLS session.
                listener.soTimeout = 125_000
                val grant = LocalGrant(peer, setOf(Operation.FILE_RECEIVE, Operation.FILE_SEND),
                    maxBytes = size.toLong(), requestedBytes = size.toLong())
                lateinit var offer: Offer
                lateinit var handle: StagingHandle
                var resumed = false
                do {
                    connection { channel ->
                        check(controller.authorize(remote, Operation.FILE_RECEIVE, grant) == AuthDecision.Allow)
                        AndroidSqliteJournalDatabase(context, name).use { db ->
                            val journal = Journal(db)
                            val offset = if (!resumed) {
                                offer = channel.read() as Offer
                                check(offer.totalBytes == size)
                                val target = DestinationTarget(dir, freeSpaceBytes = dir.usableSpace.toULong())
                                val reserve = Inbox.reserve(offer, target)
                                check(reserve is ReserveResult.Reserved) { reserve.toString() }
                                handle = reserve.handle
                                journal.recordStaging(peer, offer.transferId, offer.manifestSha256, handle.objectIdentity,
                                    handle.finalFile.path, size, System.currentTimeMillis())
                                channel.send(OfferReply(offer.transferId, OfferDecision.OFFER_ACCEPT))
                                0uL
                            } else {
                                val query = channel.read() as StatusQuery
                                check(query.transferId == offer.transferId && query.manifestSha256.contentEquals(offer.manifestSha256))
                                val durable = checkNotNull(db.get(offer.transferId)).durableOffset
                                check(durable > 0uL && durable < handle.stagingFile.length().toULong() && !handle.finalFile.exists())
                                channel.send(StatusReply(offer.transferId, TransferState.TRANSFER_STAGING, durable))
                                report("REOPEN $durable")
                                durable
                            }
                            val receiver = Receiver(peer, offer, handle, journal, initialDurableOffset = offset)
                            try {
                                while (true) {
                                    when (val message = channel.read()) {
                                        is ChunkData -> {
                                            val ack = receiver.acceptChunk(message.transferId, message.chunkIndex, message.offsetBytes,
                                                message.data, message.chunkSha256)
                                            check(ack.status == AckStatus.ACK_PROGRESS) { ack.detail }
                                            if (!resumed && stopAfter > 0uL && ack.bytesWritten >= stopAfter) {
                                                report("DROP ${ack.bytesWritten} ${ack.durableOffset}")
                                                resumed = true
                                                return@connection
                                            }
                                            if (ack.bytesWritten == ack.durableOffset) channel.send(ack)
                                        }
                                        is Finish -> {
                                            val end = receiver.acceptFinish(message, true, System.currentTimeMillis())
                                            check(end is FinishOutcome.Committed) { end.toString() }
                                            channel.send(end.receipt)
                                            resumed = false
                                            break
                                        }
                                        else -> error("Unexpected frame")
                                    }
                                }
                            } finally {
                                receiver.close()
                            }
                            check(handle.finalFile.length().toULong() == size && !handle.stagingFile.exists())
                            check(Receiver.computeFileSha256(handle.finalFile).contentEquals(offer.expectedFileSha256))
                            report("PUBLISHED $size")
                            check(controller.authorize(remote, Operation.FILE_SEND, grant) == AuthDecision.Allow)
                            sendBack(channel, journal, handle.finalFile, offer)
                        }
                    }
                } while (resumed)
                controller.revoke(peer, System.currentTimeMillis())
                val denied = controller.authorize(remote, Operation.FILE_SEND, grant)
                check(denied is AuthDecision.Deny && denied.reason == DenyReason.REVOKED)
                report("REVOKED")
            }
        } finally {
            identity.deleteIdentity()
            context.deleteDatabase(name)
            check(dir.deleteRecursively())
        }
    }

    private fun sendBack(channel: Channel, journal: Journal, file: File, original: Offer) {
        val offer = original.copy(transferId = "return-file")
        RandomAccessFile(file, "r").use { source ->
            val sender = Sender(peer, offer, journal, sourceReader = { offset, length ->
                source.seek(offset.toLong())
                ByteArray(length).also(source::readFully)
            }, nowUtcMs = System.currentTimeMillis())
            channel.send(sender.recordAndGetOffer(file.path, System.currentTimeMillis()))
            check((channel.read() as OfferReply).decision == OfferDecision.OFFER_ACCEPT)
            while (true) {
                when (val step = sender.nextStep(offer.expectedFileSha256, System.currentTimeMillis())) {
                    is SenderStep.SendChunk -> channel.send(step.chunk)
                    is SenderStep.SendFinish -> channel.send(step.finish)
                    SenderStep.WaitForAck -> when (val response = channel.read()) {
                        is ChunkAck -> check(sender.onAck(response, System.currentTimeMillis()) == null)
                        is Receipt -> check(sender.onReceipt(response) == SenderStep.Complete)
                        else -> error("Unexpected response")
                    }
                    SenderStep.Complete -> return
                    else -> error("Send failed: $step")
                }
            }
        }
    }
}
