using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using SilentBridge.App.Session;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using SilentBridge.Core.Transfer;
using Xunit;

namespace SilentBridge.Tests;

/// <summary>
/// Real loopback <see cref="TcpListener"/> + <see cref="SslStream"/> mutual-TLS tests.
/// Verifies pinned identity acceptance, explicit missing-cert rejection, wrong-pin rejection,
/// revoked peer rejection, and clean socket shutdown with zero firewall modifications.
/// </summary>
public sealed class LoopbackTlsTests
{
    [Theory]
    [InlineData(2, 2048)]
    [InlineData(3, 1536)]
    public async Task LoopbackMtls_FileTransfer_PublishesAndReturnsReceipt(int windowChunks, int windowBytes)
    {
        string root = Path.Combine(Path.GetTempPath(), $"sb-loopback-{Guid.NewGuid():N}");
        var serverCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var clientCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        try
        {
            string inbox = Path.Combine(root, "inbox");
            string staging = Path.Combine(root, "staging");
            Directory.CreateDirectory(inbox);
            byte[] data = Enumerable.Range(0, 4500).Select(i => unchecked((byte)(i * 31))).ToArray();
            string sourcePath = Path.Combine(root, "payload.bin");
            await File.WriteAllBytesAsync(sourcePath, data);
            var source = new FileSourceDescriptor(sourcePath);
            var manifest = Assert.IsType<SourcePrepareResult.Resumable>(Source.Prepare(source, 1024)).Manifest;
            var outbound = new Journal(new AtomicFileJournalDatabase(Path.Combine(root, "outbound.json")));
            var inbound = new Journal(new AtomicFileJournalDatabase(Path.Combine(root, "inbound.json")));
            var serverTrust = new InMemoryTrustStore();
            serverTrust.SavePeer(new PeerIdentity("client-1", DeviceIdentityManager.ComputeFingerprintHex(clientCert), 1));
            var clientTrust = new InMemoryTrustStore();
            clientTrust.SavePeer(new PeerIdentity("server-1", DeviceIdentityManager.ComputeFingerprintHex(serverCert), 1));

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var listener = new Listener(serverCert, serverTrust);
            var handled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            listener.SessionAccepted += async (session, listenerToken) =>
            {
                try
                {
                    using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, listenerToken);
                    var ct = linked.Token;
                    var first = Assert.IsType<Envelope>(await session.ReceiveNextEnvelopeAsync(ct));
                    var offer = Assert.IsType<Offer>(first.Payload);
                    var handle = Assert.IsType<ReserveResult.Reserved>(
                        Inbox.Reserve(offer, new TargetDirectory(inbox, staging, 1024))).Handle;
                    inbound.RecordStaging("client-1", offer, handle);
                    ulong seq = 1;
                    await session.SendEnvelopeAsync(new Envelope(1, 0, first.StreamId, seq++,
                        new OfferReply(offer.TransferId, OfferDecision.OfferAccept)), ct);
                    using (var receiver = new Receiver(offer, handle, maxWindowBytes: (uint)windowBytes, maxWindowChunks: (uint)windowChunks,
                        persistDurableOffset: offset => inbound.AdvanceDurableOffset("client-1", offer.TransferId, offset)))
                    {
                        for (ulong index = 0; index < offer.TotalChunks; index++)
                        {
                            var frame = Assert.IsType<Envelope>(await session.ReceiveNextEnvelopeAsync(ct));
                            var chunk = Assert.IsType<ChunkData>(frame.Payload);
                            var progress = Assert.IsType<AcceptChunkResult.Progress>(receiver.AcceptChunk(
                                chunk.TransferId, chunk.ChunkIndex, chunk.OffsetBytes, chunk.Data, chunk.ChunkSha256));
                            await session.SendEnvelopeAsync(new Envelope(1, 0, first.StreamId, seq++, progress.Ack), ct);
                        }
                        var last = Assert.IsType<Envelope>(await session.ReceiveNextEnvelopeAsync(ct));
                        var finish = Assert.IsType<Finish>(last.Payload);
                        Assert.Null(receiver.FinalizeAndVerify(finish));
                    }
                    inbound.RecordPrepared("client-1", offer.TransferId, offer.ExpectedFileSha256);
                    var published = Assert.IsType<PublishResult.Published>(Inbox.PublishAtomically(handle, consentStillValid: true));
                    Assert.Equal(data, await File.ReadAllBytesAsync(published.FinalPath, ct));
                    var receipt = inbound.RecordCommitted("client-1", offer.TransferId, offer.ExpectedFileSha256, offer.TotalBytes);
                    await session.SendEnvelopeAsync(new Envelope(1, 0, first.StreamId, seq, receipt), ct);
                    handled.TrySetResult();
                }
                catch (Exception ex)
                {
                    handled.TrySetException(ex);
                    throw;
                }
            };

            var endpoint = await listener.StartAsync(new IPEndPoint(IPAddress.Loopback, 0), timeout.Token);
            await using var client = await Listener.ConnectAsync(endpoint, clientCert, clientTrust, cancellationToken: timeout.Token);
            var sending = new Sender().SendFileAsync(source, manifest, "loopback-transfer", 1, 0, (uint)windowChunks, (uint)windowBytes,
                client.SendEnvelopeAsync, client.ReceiveNextEnvelopeAsync,
                (id, size) =>
                {
                    outbound.RecordOutboundBeforeOffer("server-1", id, manifest.ManifestSha256, size, sourcePath);
                    return Task.CompletedTask;
                }, timeout.Token);
            await Task.WhenAny(sending, handled.Task);
            if (handled.Task.IsFaulted) await handled.Task;
            var result = await sending;
            Assert.True(result.Completed, result.Detail);
            Assert.Equal((ulong)data.Length, result.BytesSent);
            Assert.Equal(manifest.TotalChunks, result.ChunksSent);
            await handled.Task.WaitAsync(timeout.Token);
            Assert.Equal(data, await File.ReadAllBytesAsync(Path.Combine(inbox, "payload.bin"), timeout.Token));
            Assert.NotNull(outbound.GetOutbound("server-1", "loopback-transfer"));
            var committed = Assert.IsType<RecoveryResult.Committed>(inbound.Recover("client-1", "loopback-transfer"));
            Assert.Equal(manifest.ExpectedFileSha256, committed.Receipt.FinalFileSha256);
            Assert.Equal((ulong)data.Length, committed.Receipt.TotalBytes);
        }
        finally
        {
            DeviceIdentityManager.DisposeTemporaryCertificate(serverCert);
            DeviceIdentityManager.DisposeTemporaryCertificate(clientCert);
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static byte[] ReadCoalescedFrames()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            string path = Path.Combine(directory.FullName, "spec", "vectors", "frames", "coalesced_3frames.bin");
            if (File.Exists(path))
            {
                return File.ReadAllBytes(path);
            }
            directory = directory.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate spec/vectors/frames/coalesced_3frames.bin.");
    }

    [Fact]
    public async Task LoopbackMtls_CoalescedFrames_AreReceivedInOrder()
    {
        byte[] frames = ReadCoalescedFrames();
        var serverCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var clientCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            var serverTrust = new InMemoryTrustStore();
            serverTrust.SavePeer(new PeerIdentity("client-1", DeviceIdentityManager.ComputeFingerprintHex(clientCert), 1));
            var clientTrust = new InMemoryTrustStore();
            clientTrust.SavePeer(new PeerIdentity("server-1", DeviceIdentityManager.ComputeFingerprintHex(serverCert), 1));

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            tcpListener.Start();
            var endpoint = (IPEndPoint)tcpListener.LocalEndpoint;

            async Task SendFramesAsync()
            {
                using var tcp = await tcpListener.AcceptTcpClientAsync(timeout.Token);
                await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCert,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
                    RemoteCertificateValidationCallback = (_, cert, _, _) =>
                        DeviceIdentityManager.VerifyPeerCertificate(cert, serverTrust, false).Accepted,
                }, timeout.Token);
                await ssl.WriteAsync(frames, timeout.Token);
                await ssl.FlushAsync(timeout.Token);
            }

            Task send = SendFramesAsync();
            await using var client = await Listener.ConnectAsync(endpoint, clientCert, clientTrust, cancellationToken: timeout.Token);
            var first = Assert.IsType<Envelope>(await client.ReceiveNextEnvelopeAsync(timeout.Token));
            var second = Assert.IsType<Envelope>(await client.ReceiveNextEnvelopeAsync(timeout.Token));
            var third = Assert.IsType<Envelope>(await client.ReceiveNextEnvelopeAsync(timeout.Token));
            Assert.IsType<Ping>(first.Payload);
            Assert.IsType<Pong>(second.Payload);
            Assert.IsType<Goodbye>(third.Payload);
            Assert.Equal(new ulong[] { 1, 2, 3 }, new[] { first.SeqNo, second.SeqNo, third.SeqNo });
            Assert.Null(await client.ReceiveNextEnvelopeAsync(timeout.Token));
            await send;
        }
        finally
        {
            tcpListener.Stop();
            DeviceIdentityManager.DisposeTemporaryCertificate(serverCert);
            DeviceIdentityManager.DisposeTemporaryCertificate(clientCert);
        }
    }

    [Fact]
    public async Task LoopbackMtls_ValidMutualPin_ExchangesHelloAndPing()
    {
        var serverCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var clientCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        try
        {
            var serverTrust = new InMemoryTrustStore();
            serverTrust.SavePeer(new PeerIdentity("client-1", DeviceIdentityManager.ComputeFingerprintHex(clientCert), 1));

            var clientTrust = new InMemoryTrustStore();
            clientTrust.SavePeer(new PeerIdentity("server-1", DeviceIdentityManager.ComputeFingerprintHex(serverCert), 1));

            await using var listener = new Listener(serverCert, serverTrust);
            var serverHelloTcs = new TaskCompletionSource<Envelope>(TaskCreationOptions.RunContinuationsAsynchronously);
            listener.SessionAccepted += async (session, ct) =>
            {
                var msg = await session.ReceiveNextEnvelopeAsync(ct);
                if (msg is not null) serverHelloTcs.TrySetResult(msg);
                var reply = new Envelope(1, 0, 0, 1, new Pong(777, 1735550000001));
                await session.SendEnvelopeAsync(reply, ct);
            };

            var bound = await listener.StartAsync(new IPEndPoint(IPAddress.Loopback, 0));
            await using var client = await Listener.ConnectAsync(bound, clientCert, clientTrust);
            Assert.True(client.NegotiatedProtocol is SslProtocols.Tls13 or SslProtocols.Tls12);

            await client.SendEnvelopeAsync(new Envelope(1, 0, 0, 1, new Ping(777, 1735550000000)));
            var receivedByServer = await serverHelloTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var ping = Assert.IsType<Ping>(receivedByServer.Payload);
            Assert.Equal(777UL, ping.Nonce);

            var reply = await client.ReceiveNextEnvelopeAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.NotNull(reply);
            var pong = Assert.IsType<Pong>(reply.Payload);
            Assert.Equal(777UL, pong.Nonce);

            await listener.StopAsync();
            Assert.False(listener.IsListening);
            Assert.Equal(0, listener.ActiveSessionCount);
        }
        finally
        {
            DeviceIdentityManager.DisposeTemporaryCertificate(serverCert);
            DeviceIdentityManager.DisposeTemporaryCertificate(clientCert);
        }
    }

    [Fact]
    public async Task LoopbackMtls_MissingClientCertificate_IsRejected()
    {
        var serverCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        try
        {
            var serverTrust = new InMemoryTrustStore();
            await using var listener = new Listener(serverCert, serverTrust);
            var bound = await listener.StartAsync(new IPEndPoint(IPAddress.Loopback, 0));

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(bound.Address, bound.Port);
            await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);

            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = BridgeConstants.NeutralCertificateCommonName,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => null!,
                });
                // On TLS 1.3 the alert can arrive on first read instead of handshake completion.
                byte[] probe = new byte[1];
                int n = await ssl.ReadAsync(probe);
                if (n == 0) throw new AuthenticationException("Server closed connection for missing client certificate.");
            });

            await listener.StopAsync();
        }
        finally
        {
            DeviceIdentityManager.DisposeTemporaryCertificate(serverCert);
        }
    }

    [Fact]
    public async Task LoopbackMtls_WrongPinAndRevokedPeer_AreRejected()
    {
        var serverCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var clientCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        var impostorCert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        try
        {
            var serverTrust = new InMemoryTrustStore();
            serverTrust.SavePeer(new PeerIdentity("client-1", DeviceIdentityManager.ComputeFingerprintHex(clientCert), 1));

            var clientTrust = new InMemoryTrustStore();
            clientTrust.SavePeer(new PeerIdentity("server-1", DeviceIdentityManager.ComputeFingerprintHex(serverCert), 1));

            await using var listener = new Listener(serverCert, serverTrust);
            var bound = await listener.StartAsync(new IPEndPoint(IPAddress.Loopback, 0));

            // Wrong client certificate (not pinned on server)
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var bad = await Listener.ConnectAsync(bound, impostorCert, clientTrust);
                _ = await bad.ReceiveNextEnvelopeAsync().WaitAsync(TimeSpan.FromSeconds(5));
            });

            // Wrong expected server pin on client side
            await Assert.ThrowsAsync<AuthenticationException>(() =>
                Listener.ConnectAsync(bound, clientCert, clientTrust, expectedServerFingerprintHex: new string('f', 64)));

            // Revoked peer must be rejected immediately
            serverTrust.RevokePeer("client-1", DateTimeOffset.UtcNow);
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var revoked = await Listener.ConnectAsync(bound, clientCert, clientTrust);
                _ = await revoked.ReceiveNextEnvelopeAsync().WaitAsync(TimeSpan.FromSeconds(5));
            });

            await listener.StopAsync();
        }
        finally
        {
            DeviceIdentityManager.DisposeTemporaryCertificate(serverCert);
            DeviceIdentityManager.DisposeTemporaryCertificate(clientCert);
            DeviceIdentityManager.DisposeTemporaryCertificate(impostorCert);
        }
    }
}
