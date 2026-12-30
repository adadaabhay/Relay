using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SilentBridge.Probe;

public sealed record TlsExchangeResult(
    string Role,
    string RemoteEndpoint,
    SslProtocols Protocol,
    string CipherSuite,
    int PayloadBytes,
    bool ClientCertPresent,
    bool ServerCertPresent,
    string SentSha256Hex,
    string ReceivedSha256Hex,
    bool DigestsMatch,
    TimeSpan Elapsed);

public sealed record TlsCheckResult(string Name, bool Passed, string Detail);

/// <summary>
/// Ephemeral ECDSA P-256 identity with no personal fields, persisted only via UserKeySet
/// for Windows Schannel compatibility and deleted on Dispose.
/// </summary>
public sealed class ProbeIdentity : IDisposable
{
    public X509Certificate2 Certificate { get; }
    public byte[] FingerprintBytes { get; }
    public string FingerprintHex { get; }
    private bool _disposed;

    private ProbeIdentity(X509Certificate2 certificate)
    {
        Certificate = certificate;
        FingerprintBytes = certificate.GetCertHash(HashAlgorithmName.SHA256);
        FingerprintHex = Convert.ToHexStringLower(FingerprintBytes);
    }

    public static ProbeIdentity CreateEphemeral(string roleLabel)
    {
        // Avoid personal certificate fields (F03: TLS 1.2 handshake certificates can be visible on-link).
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            $"CN=silentbridge-probe-{roleLabel}",
            ecdsa,
            HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection
                {
                    new("1.3.6.1.5.5.7.3.1"), // Server Authentication
                    new("1.3.6.1.5.5.7.3.2")  // Client Authentication
                },
                false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 ephemeral = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        byte[] pfx = ephemeral.Export(X509ContentType.Pkcs12);

        // Reload via UserKeySet so Windows Schannel can acquire the private key reliably (F03).
        var storageFlags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.EphemeralKeySet;

        X509Certificate2 loaded = X509CertificateLoader.LoadPkcs12(pfx, password: null, storageFlags);
        CryptographicOperations.ZeroMemory(pfx);
        return new ProbeIdentity(loaded);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        if (OperatingSystem.IsWindows())
        {
            try
            {
                using ECDsa? key = Certificate.GetECDsaPrivateKey();
                if (key is ECDsaCng cng && !cng.Key.IsEphemeral)
                {
                    cng.Key.Delete();
                }
            }
            catch (CryptographicException)
            {
            }
        }

        Certificate.Dispose();
    }
}

/// <summary>
/// Gate G0 item 0.4 platform TLS interoperability probe (F02, F03, F05).
/// Uses SslStream (TLS 1.3 preferred, TLS 1.2 compatibility fallback) with explicit out-of-band
/// SHA-256 certificate pinning and explicit client-certificate presence verification.
/// Exchanges a 1 MiB deterministic fixture both ways over disposable lab framing.
/// </summary>
public static class TlsProbe
{
    public const int FixtureBytes = 1024 * 1024; // 1 MiB
    private const int StreamChunkBytes = 64 * 1024; // 64 KiB chunks matching Android TlsProbeTransport
    private const int FrameHeaderBytes = 5; // [1-byte type][4-byte big-endian uint32 len]
    private const int MaxFramePayloadBytes = 4 * 1024 * 1024; // 4 MiB strict pre-allocation cap

    private enum FrameType : byte
    {
        Hello = 1,
        FixtureChunk = 2,
        FixtureDone = 3,
        VerifyOk = 4,
        Error = 5,
        Stop = 6
    }

    private sealed record ProbeFrame(FrameType Type, byte[] Payload);

    public static async Task<TlsExchangeResult> RunAcceptAsync(
        IPAddress bindAddress,
        int port,
        ProbeIdentity localIdentity,
        string? expectedPeerPinHex,
        Action<IPEndPoint>? onBound = null,
        Func<string, bool>? confirmPeerCallback = null,
        CancellationToken cancellationToken = default)
    {
        using var listener = new TcpListener(bindAddress, port);
        listener.Server.ExclusiveAddressUse = true;
        listener.Start(1);
        var bound = (IPEndPoint)listener.LocalEndpoint;
        onBound?.Invoke(bound);

        using var reg = cancellationToken.Register(listener.Stop);
        using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
        string remote = client.Client.RemoteEndPoint?.ToString() ?? "unknown";
        var sw = Stopwatch.StartNew();

        byte[]? expectedPin = ParseHexPin(expectedPeerPinHex);

        using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
        var serverOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = localIdentity.Certificate,
            ClientCertificateRequired = true, // F03: request client cert; presence ALSO checked explicitly below.
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
            RemoteCertificateValidationCallback = (_, cert, _, _) =>
                ValidatePeerCertificate(cert, expectedPin, confirmPeerCallback)
        };

        await ssl.AuthenticateAsServerAsync(serverOptions, cancellationToken);

        // Explicit presence check (ClientCertificateRequired alone is insufficient per F03).
        if (ssl.RemoteCertificate is null)
            throw new AuthenticationException("Client certificate is missing after TLS handshake.");

        ProbeFrame hello = await ReadFrameAsync(ssl, cancellationToken)
            ?? throw new EndOfStreamException("Client closed before HELLO.");
        if (hello.Type != FrameType.Hello)
            throw new InvalidDataException($"Expected HELLO frame, got {hello.Type}.");
        await WriteFrameAsync(ssl, FrameType.Hello, Encoding.UTF8.GetBytes("G0-SERVER"), cancellationToken);

        // Bidirectional 1 MiB exchange: server receives client fixture first, then sends server fixture.
        byte[] receivedDigest = await ReceiveAndHashFixtureAsync(ssl, FixtureBytes, cancellationToken);
        byte[] expectedRecvDigest = DeterministicData.ComputeExpectedSha256(
            FixtureBytes,
            StreamChunkBytes,
            DeterministicData.ClientToServerSeed);
        byte[] sentDigest = await SendFixtureAsync(ssl, FixtureBytes, DeterministicData.ServerToClientSeed, cancellationToken);

        ProbeFrame? verifyFrame = await ReadFrameAsync(ssl, cancellationToken);
        bool recvMatch = CryptographicOperations.FixedTimeEquals(receivedDigest, expectedRecvDigest);
        bool match = recvMatch && verifyFrame?.Type == FrameType.VerifyOk;
        sw.Stop();

        return new TlsExchangeResult(
            "Server/Accept",
            remote,
            ssl.SslProtocol,
            FormatCipherSuite(ssl),
            FixtureBytes,
            ClientCertPresent: ssl.RemoteCertificate is not null,
            ServerCertPresent: true,
            Convert.ToHexStringLower(sentDigest),
            Convert.ToHexStringLower(receivedDigest),
            match,
            sw.Elapsed);
    }

    public static async Task<TlsExchangeResult> RunSendAsync(
        IPAddress targetAddress,
        int port,
        ProbeIdentity? localIdentity,
        string? expectedPeerPinHex,
        Func<string, bool>? confirmPeerCallback = null,
        CancellationToken cancellationToken = default)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(targetAddress, port, cancellationToken);
        string remote = client.Client.RemoteEndPoint?.ToString() ?? "unknown";
        var sw = Stopwatch.StartNew();

        byte[]? expectedPin = ParseHexPin(expectedPeerPinHex);

        var clientCerts = new X509CertificateCollection();
        if (localIdentity is not null)
            clientCerts.Add(localIdentity.Certificate);

        using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
        var clientOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "silentbridge-probe",
            ClientCertificates = clientCerts,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
            RemoteCertificateValidationCallback = (_, cert, _, _) =>
                ValidatePeerCertificate(cert, expectedPin, confirmPeerCallback)
        };

        await ssl.AuthenticateAsClientAsync(clientOptions, cancellationToken);

        if (ssl.RemoteCertificate is null)
            throw new AuthenticationException("Server certificate is missing after TLS handshake.");

        await WriteFrameAsync(ssl, FrameType.Hello, Encoding.UTF8.GetBytes("G0-CLIENT"), cancellationToken);
        ProbeFrame helloReply = await ReadFrameAsync(ssl, cancellationToken)
            ?? throw new EndOfStreamException("Peer closed before HELLO reply.");
        if (helloReply.Type != FrameType.Hello)
            throw new InvalidDataException($"Expected HELLO reply, got {helloReply.Type}.");

        // Bidirectional 1 MiB exchange: client sends first, then receives.
        byte[] sentDigest = await SendFixtureAsync(ssl, FixtureBytes, DeterministicData.ClientToServerSeed, cancellationToken);
        byte[] receivedDigest = await ReceiveAndHashFixtureAsync(ssl, FixtureBytes, cancellationToken);
        byte[] expectedRecvDigest = DeterministicData.ComputeExpectedSha256(
            FixtureBytes,
            StreamChunkBytes,
            DeterministicData.ServerToClientSeed);
        bool match = CryptographicOperations.FixedTimeEquals(receivedDigest, expectedRecvDigest);

        string receivedHex = Convert.ToHexStringLower(receivedDigest);
        await WriteFrameAsync(
            ssl,
            match ? FrameType.VerifyOk : FrameType.Error,
            Encoding.UTF8.GetBytes(receivedHex),
            cancellationToken);
        sw.Stop();

        return new TlsExchangeResult(
            "Client/Send",
            remote,
            ssl.SslProtocol,
            FormatCipherSuite(ssl),
            FixtureBytes,
            ClientCertPresent: localIdentity is not null,
            ServerCertPresent: ssl.RemoteCertificate is not null,
            Convert.ToHexStringLower(sentDigest),
            Convert.ToHexStringLower(receivedDigest),
            match,
            sw.Elapsed);
    }

    public static async Task<IReadOnlyList<TlsCheckResult>> RunSelfTestsAsync(CancellationToken cancellationToken = default)
    {
        var results = new List<TlsCheckResult>();
        using var serverId = ProbeIdentity.CreateEphemeral("server");
        using var clientId = ProbeIdentity.CreateEphemeral("client");
        using var rogueId = ProbeIdentity.CreateEphemeral("rogue");

        // 1. Valid mutual-TLS loopback exchange (1 MiB both ways).
        try
        {
            var boundTcs = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<TlsExchangeResult> serverTask = RunAcceptAsync(
                IPAddress.Loopback, 0, serverId, clientId.FingerprintHex,
                ep => boundTcs.TrySetResult(ep), cancellationToken: cancellationToken);

            IPEndPoint ep = await boundTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            TlsExchangeResult clientRes = await RunSendAsync(
                ep.Address, ep.Port, clientId, serverId.FingerprintHex, cancellationToken: cancellationToken);
            TlsExchangeResult serverRes = await serverTask;

            bool ok = clientRes.DigestsMatch && serverRes.DigestsMatch
                   && clientRes.ClientCertPresent && serverRes.ClientCertPresent
                   && (clientRes.Protocol == SslProtocols.Tls13 || clientRes.Protocol == SslProtocols.Tls12);
            results.Add(new TlsCheckResult(
                "Mutual TLS 1 MiB bidirectional exchange",
                ok,
                $"protocol={clientRes.Protocol}, cipher={clientRes.CipherSuite}, clientMs={clientRes.Elapsed.TotalMilliseconds:F1}, serverMs={serverRes.Elapsed.TotalMilliseconds:F1}"));
        }
        catch (Exception ex)
        {
            results.Add(new TlsCheckResult("Mutual TLS 1 MiB bidirectional exchange", false, ex.Message));
        }

        // 2. Missing client certificate MUST be rejected.
        results.Add(await ExpectHandshakeFailureAsync(
            "Reject missing client certificate",
            serverId,
            expectedClientPinHex: clientId.FingerprintHex,
            clientIdentity: null,
            expectedServerPinHex: serverId.FingerprintHex,
            cancellationToken));

        // 3. Wrong server fingerprint MUST be rejected.
        results.Add(await ExpectHandshakeFailureAsync(
            "Reject wrong server identity",
            serverId,
            expectedClientPinHex: clientId.FingerprintHex,
            clientIdentity: clientId,
            expectedServerPinHex: rogueId.FingerprintHex,
            cancellationToken));

        // 4. Wrong client fingerprint MUST be rejected.
        results.Add(await ExpectHandshakeFailureAsync(
            "Reject wrong client identity",
            serverId,
            expectedClientPinHex: rogueId.FingerprintHex,
            clientIdentity: clientId,
            expectedServerPinHex: serverId.FingerprintHex,
            cancellationToken));

        // 5. Listener Stop cleanly releases bound port.
        try
        {
            using var cts = new CancellationTokenSource();
            var boundTcs = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task acceptTask = RunAcceptAsync(
                IPAddress.Loopback, 0, serverId, clientId.FingerprintHex,
                ep => boundTcs.TrySetResult(ep), cancellationToken: cts.Token);

            IPEndPoint ep = await boundTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            cts.Cancel();
            bool stoppedCleanly = false;
            try
            {
                await acceptTask;
            }
            catch (OperationCanceledException)
            {
                stoppedCleanly = true;
            }
            catch (SocketException)
            {
                stoppedCleanly = true;
            }

            bool stillListening;
            string checkSource;
            try
            {
                stillListening = IPGlobalProperties
                    .GetIPGlobalProperties()
                    .GetActiveTcpListeners()
                    .Any(l => l.Port == ep.Port && l.Address.Equals(ep.Address));
                checkSource = "IPGlobalProperties";
            }
            catch (NetworkInformationException)
            {
                // Restricted/sandboxed sessions may deny GetActiveTcpListeners(); verify release by exclusive rebind+close.
                stillListening = !CanExclusiveRebindAndClose(ep);
                checkSource = "exclusive-rebind-fallback";
            }

            results.Add(new TlsCheckResult(
                "Listener Stop releases socket",
                stoppedCleanly && !stillListening,
                $"stopped={stoppedCleanly}, stillListening={stillListening}, source={checkSource}, port={ep.Port}"));
        }
        catch (Exception ex)
        {
            results.Add(new TlsCheckResult("Listener Stop releases socket", false, ex.Message));
        }

        return results;
    }

    private static async Task<TlsCheckResult> ExpectHandshakeFailureAsync(
        string name,
        ProbeIdentity serverId,
        string expectedClientPinHex,
        ProbeIdentity? clientIdentity,
        string expectedServerPinHex,
        CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(10));
        var boundTcs = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<TlsExchangeResult> serverTask = RunAcceptAsync(
            IPAddress.Loopback, 0, serverId, expectedClientPinHex,
            ep => boundTcs.TrySetResult(ep), cancellationToken: cts.Token);

        IPEndPoint ep = await boundTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
        bool clientFailed = false;
        bool serverFailed = false;

        try
        {
            await RunSendAsync(ep.Address, ep.Port, clientIdentity, expectedServerPinHex, cancellationToken: cts.Token);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException)
        {
            clientFailed = true;
        }

        try
        {
            await serverTask;
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException or OperationCanceledException)
        {
            serverFailed = true;
        }

        return new TlsCheckResult(name, clientFailed || serverFailed, $"clientRejected={clientFailed}, serverRejected={serverFailed}");
    }

    private static bool ValidatePeerCertificate(
        X509Certificate? cert,
        byte[]? expectedPin,
        Func<string, bool>? confirmPeerCallback)
    {
        if (cert is null)
            return false;

        using var cert2 = new X509Certificate2(cert);
        DateTime now = DateTime.UtcNow;
        if (now < cert2.NotBefore.ToUniversalTime() || now > cert2.NotAfter.ToUniversalTime())
            return false;

        byte[] actualPin = cert2.GetCertHash(HashAlgorithmName.SHA256);
        if (expectedPin is not null)
            return CryptographicOperations.FixedTimeEquals(actualPin, expectedPin);

        if (confirmPeerCallback is not null)
            return confirmPeerCallback(Convert.ToHexStringLower(actualPin));

        // Fail closed when neither out-of-band pin nor explicit user confirmation exists.
        return false;
    }

    private static async Task<byte[]> SendFixtureAsync(
        SslStream stream,
        int totalBytes,
        ulong seed,
        CancellationToken cancellationToken)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[StreamChunkBytes];
        int offset = 0;

        while (offset < totalBytes)
        {
            int len = Math.Min(buf.Length, totalBytes - offset);
            ReadOnlyMemory<byte> chunk = len == buf.Length ? buf : buf.AsMemory(0, len);
            DeterministicData.Fill(buf.AsSpan(0, len), offset, seed);
            hasher.AppendData(buf.AsSpan(0, len));
            await WriteFrameAsync(stream, FrameType.FixtureChunk, chunk, cancellationToken);
            offset += len;
        }

        await WriteFrameAsync(stream, FrameType.FixtureDone, ReadOnlyMemory<byte>.Empty, cancellationToken);
        return hasher.GetHashAndReset();
    }

    private static async Task<byte[]> ReceiveAndHashFixtureAsync(
        SslStream stream,
        int expectedBytes,
        CancellationToken cancellationToken)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int received = 0;

        while (true)
        {
            ProbeFrame frame = await ReadFrameAsync(stream, cancellationToken)
                ?? throw new EndOfStreamException($"Stream ended before FIXTURE_DONE at {received}/{expectedBytes}.");

            switch (frame.Type)
            {
                case FrameType.FixtureChunk:
                    received += frame.Payload.Length;
                    if (received > expectedBytes)
                        throw new InvalidDataException($"Received more bytes than expected: {received} > {expectedBytes}.");
                    hasher.AppendData(frame.Payload);
                    break;
                case FrameType.FixtureDone:
                    if (received != expectedBytes)
                        throw new InvalidDataException($"Received incomplete fixture: {received}/{expectedBytes}.");
                    return hasher.GetHashAndReset();
                default:
                    throw new InvalidDataException($"Unexpected frame during fixture receive: {frame.Type}.");
            }
        }
    }

    private static async Task WriteFrameAsync(
        SslStream stream,
        FrameType type,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        if (payload.Length > MaxFramePayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), $"Frame payload {payload.Length} exceeds cap {MaxFramePayloadBytes}.");

        byte[] header = new byte[FrameHeaderBytes];
        header[0] = (byte)type;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(1, 4), (uint)payload.Length);

        await stream.WriteAsync(header, cancellationToken);
        if (!payload.IsEmpty)
            await stream.WriteAsync(payload, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    private static async Task<ProbeFrame?> ReadFrameAsync(SslStream stream, CancellationToken cancellationToken)
    {
        byte[] first = new byte[1];
        int n = await stream.ReadAsync(first, cancellationToken);
        if (n == 0)
            return null;

        byte[] header = new byte[FrameHeaderBytes];
        header[0] = first[0];
        await stream.ReadExactlyAsync(header.AsMemory(1, FrameHeaderBytes - 1), cancellationToken);

        byte rawTag = header[0];
        if (!Enum.IsDefined(typeof(FrameType), rawTag))
            throw new InvalidDataException($"Unknown G0 frame type tag: {rawTag}.");

        uint declaredLen = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(1, 4));
        if (declaredLen > MaxFramePayloadBytes)
            throw new InvalidDataException($"Invalid G0 frame payload length: {declaredLen} (max {MaxFramePayloadBytes}).");

        byte[] payload = declaredLen == 0 ? Array.Empty<byte>() : new byte[declaredLen];
        if (declaredLen > 0)
            await stream.ReadExactlyAsync(payload, cancellationToken);

        return new ProbeFrame((FrameType)rawTag, payload);
    }

    private static bool CanExclusiveRebindAndClose(IPEndPoint ep)
    {
        TcpListener? probe = null;
        try
        {
            probe = new TcpListener(ep.Address, ep.Port);
            probe.Server.ExclusiveAddressUse = true;
            probe.Start(1);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        finally
        {
            probe?.Stop();
        }
    }

    private static byte[]? ParseHexPin(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        string normalized = raw.Trim()
            .Replace(":", string.Empty)
            .Replace("-", string.Empty)
            .Replace(" ", string.Empty);

        if (normalized.Length != 64)
            throw new ArgumentException($"Expected 64 hex characters (32-byte SHA-256 fingerprint), got {normalized.Length}.", nameof(raw));

        try
        {
            return Convert.FromHexString(normalized);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Peer SHA-256 fingerprint contains non-hexadecimal characters.", nameof(raw), ex);
        }
    }

    private static string FormatCipherSuite(SslStream ssl)
    {
        try
        {
            return ssl.NegotiatedCipherSuite.ToString();
        }
        catch (PlatformNotSupportedException)
        {
            return $"{ssl.CipherAlgorithm}/{ssl.HashAlgorithm}";
        }
    }
}
