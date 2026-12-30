using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;

namespace SilentBridge.App.Session;

/// <summary>
/// Live mutual-TLS framed session wrapping a single <see cref="SslStream"/>.
/// Tracks the negotiated protocol, verified peer fingerprint, and clean teardown.
/// </summary>
public sealed class LiveTlsSession : IAsyncDisposable
{
    private readonly TcpClient _client;
    private readonly SslStream _sslStream;
    private readonly StreamingFrameDecoder _decoder = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private int _disposed;

    public string PeerFingerprintHex { get; }
    public string? PeerId { get; }
    public SslProtocols NegotiatedProtocol => _sslStream.SslProtocol;
    public NegotiationResult.AgreedSession? AgreedSession { get; internal set; }

    internal LiveTlsSession(TcpClient client, SslStream sslStream, string peerFingerprintHex, string? peerId)
    {
        _client = client;
        _sslStream = sslStream;
        PeerFingerprintHex = peerFingerprintHex;
        PeerId = peerId;
    }

    public async Task SendEnvelopeAsync(Envelope envelope, CancellationToken cancellationToken = default)
    {
        byte[] frame = FrameCodec.EncodeFrame(envelope);
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _sslStream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            await _sslStream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<Envelope?> ReceiveNextEnvelopeAsync(CancellationToken cancellationToken = default)
    {
        var pending = new Queue<Envelope>();
        return await ReceiveNextEnvelopeAsync(pending, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Envelope?> ReceiveNextEnvelopeAsync(Queue<Envelope> pendingFrames, CancellationToken cancellationToken = default)
    {
        if (pendingFrames.TryDequeue(out var queued))
        {
            return queued;
        }

        byte[] readBuf = new byte[16 * 1024];
        var batch = new List<Envelope>(4);

        while (true)
        {
            int read = await _sslStream.ReadAsync(readBuf, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                var eofErr = _decoder.CheckEof();
                if (eofErr is not null)
                {
                    throw new InvalidDataException($"Stream ended mid-frame: {eofErr.Code} ({eofErr.Detail}).");
                }
                return null;
            }

            if (!_decoder.Feed(readBuf.AsSpan(0, read), batch))
            {
                var err = _decoder.TerminalError!;
                throw new InvalidDataException($"Frame error: {err.Code} ({err.Detail}).");
            }

            if (batch.Count > 0)
            {
                for (int i = 1; i < batch.Count; i++)
                {
                    pendingFrames.Enqueue(batch[i]);
                }
                return batch[0];
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        try
        {
            await _sslStream.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Ignore shutdown errors on already-dropped peer socket.
        }
        _client.Dispose();
        _writeLock.Dispose();
    }
}

/// <summary>
/// User-selected-endpoint TCP + mutual-TLS listener and connector.
/// - Prefers TLS 1.3 with TLS 1.2 compatibility (rejects TLS 1.0/1.1).
/// - Explicitly verifies <see cref="SslStream.RemoteCertificate"/> presence post-handshake
///   (never relies on <c>ClientCertificateRequired</c> alone).
/// - Supports immediate teardown of active sessions when a peer is revoked.
/// - Makes ZERO firewall changes and performs ZERO peer scanning.
/// Authority: plan.md §1 & §3.2, HANDOFF.md G1 1.3, research/constraint-review.md F03, F04.
/// </summary>
public sealed class Listener : IAsyncDisposable
{
    // Prefer TLS 1.3 while retaining TLS 1.2 compatibility for Win10 1607 / Android API 24-28 (F03).
    private const SslProtocols AllowedProtocols = SslProtocols.Tls13 | SslProtocols.Tls12;

    private readonly X509Certificate2 _localCertificate;
    private readonly ITrustStore _trustStore;
    private readonly bool _allowEnrollmentOnly;
    private readonly ConcurrentDictionary<string, LiveTlsSession> _activeSessions = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private TcpListener? _tcpListener;
    private CancellationTokenSource? _acceptCts;
    private Task? _acceptLoop;

    public IPEndPoint? BoundEndpoint { get; private set; }
    public bool IsListening => _tcpListener is not null;
    public int ActiveSessionCount => _activeSessions.Count;

    public event Func<LiveTlsSession, CancellationToken, Task>? SessionAccepted;

    public Listener(X509Certificate2 localCertificate, ITrustStore trustStore, bool allowEnrollmentOnly = false)
    {
        ArgumentNullException.ThrowIfNull(localCertificate);
        ArgumentNullException.ThrowIfNull(trustStore);
        _localCertificate = localCertificate;
        _trustStore = trustStore;
        _allowEnrollmentOnly = allowEnrollmentOnly;
    }

    /// <summary>
    /// Binds to the exact user-selected endpoint (e.g. loopback or chosen LAN interface).
    /// Port 0 chooses an ephemeral port; inspect <see cref="BoundEndpoint"/> afterwards.
    /// </summary>
    public async Task<IPEndPoint> StartAsync(IPEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_tcpListener is not null)
            {
                throw new InvalidOperationException("Listener is already started.");
            }

            var listener = new TcpListener(endpoint);
            listener.Server.ExclusiveAddressUse = true;
            listener.Start();

            _tcpListener = listener;
            BoundEndpoint = (IPEndPoint)listener.LocalEndpoint;
            _acceptCts = new CancellationTokenSource();
            _acceptLoop = Task.Run(() => AcceptLoopAsync(listener, _acceptCts.Token), CancellationToken.None);
            return BoundEndpoint;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Immediately disconnects and removes all live sessions for a revoked peer.
    /// </summary>
    public async Task DisconnectRevokedPeerAsync(string peerIdOrFingerprint)
    {
        foreach (var kvp in _activeSessions)
        {
            var session = kvp.Value;
            if (string.Equals(session.PeerId, peerIdOrFingerprint, StringComparison.Ordinal) ||
                string.Equals(session.PeerFingerprintHex, peerIdOrFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                if (_activeSessions.TryRemove(kvp.Key, out var removed))
                {
                    await removed.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    /// <summary>
    /// Stops accepting new connections, closes all active TLS sessions, and releases the socket cleanly.
    /// </summary>
    public async Task StopAsync()
    {
        Task? acceptTask;
        CancellationTokenSource? cts;
        TcpListener? listener;

        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            listener = _tcpListener;
            cts = _acceptCts;
            acceptTask = _acceptLoop;
            _tcpListener = null;
            _acceptCts = null;
            _acceptLoop = null;
            BoundEndpoint = null;
        }
        finally
        {
            _lifecycleLock.Release();
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }
        listener?.Stop();
        if (acceptTask is not null)
        {
            try
            {
                await acceptTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected during clean shutdown.
            }
        }
        cts?.Dispose();

        foreach (var key in _activeSessions.Keys.ToArray())
        {
            if (_activeSessions.TryRemove(key, out var session))
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Initiates an outbound mutual-TLS connection to an explicit endpoint with pin verification.
    /// </summary>
    public static async Task<LiveTlsSession> ConnectAsync(
        IPEndPoint endpoint,
        X509Certificate2 clientCertificate,
        ITrustStore trustStore,
        string? expectedServerFingerprintHex = null,
        bool allowUnpairedForEnrollment = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(clientCertificate);
        ArgumentNullException.ThrowIfNull(trustStore);

        var tcp = new TcpClient();
        SslStream? ssl = null;
        try
        {
            await tcp.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken).ConfigureAwait(false);
            ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);

            var options = new SslClientAuthenticationOptions
            {
                TargetHost = BridgeConstants.NeutralCertificateCommonName,
                ClientCertificates = new X509CertificateCollection { clientCertificate },
                EnabledSslProtocols = AllowedProtocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCertificate,
                RemoteCertificateValidationCallback = (_, remoteCert, _, _) =>
                {
                    var check = DeviceIdentityManager.VerifyPeerCertificate(
                        remoteCert,
                        trustStore,
                        allowUnpairedForEnrollment,
                        expectedServerFingerprintHex);
                    return check.Accepted;
                },
            };

            await ssl.AuthenticateAsClientAsync(options, cancellationToken).ConfigureAwait(false);

            // Explicit post-handshake protocol & certificate presence verification (F03).
            if (ssl.SslProtocol is not (SslProtocols.Tls13 or SslProtocols.Tls12))
            {
                throw new AuthenticationException($"Disallowed TLS protocol negotiated: {ssl.SslProtocol}.");
            }

            var postCheck = DeviceIdentityManager.VerifyPeerCertificate(
                ssl.RemoteCertificate,
                trustStore,
                allowUnpairedForEnrollment,
                expectedServerFingerprintHex);
            if (!postCheck.Accepted || postCheck.FingerprintSha256Hex is null)
            {
                throw new AuthenticationException($"Server certificate check failed: {postCheck.Reason}");
            }

            var peer = trustStore.FindByFingerprint(postCheck.FingerprintSha256Hex);
            return new LiveTlsSession(tcp, ssl, postCheck.FingerprintSha256Hex, peer?.PeerId);
        }
        catch
        {
            if (ssl is not null) await ssl.DisposeAsync().ConfigureAwait(false);
            tcp.Dispose();
            throw;
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }

            _ = Task.Run(() => HandleIncomingClientAsync(client, ct), CancellationToken.None);
        }
    }

    private async Task HandleIncomingClientAsync(TcpClient client, CancellationToken ct)
    {
        SslStream? ssl = null;
        string? sessionKey = null;
        try
        {
            ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);

            var options = new SslServerAuthenticationOptions
            {
                ServerCertificate = _localCertificate,
                ClientCertificateRequired = true,
                EnabledSslProtocols = AllowedProtocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, remoteCert, _, _) =>
                {
                    var check = DeviceIdentityManager.VerifyPeerCertificate(
                        remoteCert,
                        _trustStore,
                        _allowEnrollmentOnly);
                    return check.Accepted;
                },
            };

            await ssl.AuthenticateAsServerAsync(options, ct).ConfigureAwait(false);

            // Explicit post-handshake check: ClientCertificateRequired alone does NOT guarantee presence (F03).
            if (ssl.SslProtocol is not (SslProtocols.Tls13 or SslProtocols.Tls12))
            {
                throw new AuthenticationException($"Disallowed TLS protocol negotiated: {ssl.SslProtocol}.");
            }

            var postCheck = DeviceIdentityManager.VerifyPeerCertificate(
                ssl.RemoteCertificate,
                _trustStore,
                _allowEnrollmentOnly);
            if (!postCheck.Accepted || postCheck.FingerprintSha256Hex is null)
            {
                throw new AuthenticationException($"Client certificate missing or rejected: {postCheck.Reason}");
            }

            var peer = _trustStore.FindByFingerprint(postCheck.FingerprintSha256Hex);
            var session = new LiveTlsSession(client, ssl, postCheck.FingerprintSha256Hex, peer?.PeerId);
            sessionKey = Guid.NewGuid().ToString("N");
            _activeSessions[sessionKey] = session;

            var handler = SessionAccepted;
            if (handler is not null)
            {
                await handler(session, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            if (sessionKey is not null) _activeSessions.TryRemove(sessionKey, out _);
            if (ssl is not null) await ssl.DisposeAsync().ConfigureAwait(false);
            client.Dispose();
        }
        finally
        {
            if (sessionKey is not null && _activeSessions.TryRemove(sessionKey, out var finished))
            {
                await finished.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _lifecycleLock.Dispose();
    }
}
