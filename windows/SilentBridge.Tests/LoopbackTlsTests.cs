using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using SilentBridge.App.Session;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using Xunit;

namespace SilentBridge.Tests;

/// <summary>
/// Real loopback <see cref="TcpListener"/> + <see cref="SslStream"/> mutual-TLS tests.
/// Verifies pinned identity acceptance, explicit missing-cert rejection, wrong-pin rejection,
/// revoked peer rejection, and clean socket shutdown with zero firewall modifications.
/// </summary>
public sealed class LoopbackTlsTests
{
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
