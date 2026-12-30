using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SilentBridge.Core.Protocol;

namespace SilentBridge.Core.Session;

public enum OperationKind
{
    Enrollment = 0,
    ControlKeepalive = 1,
    FileTransferOffer = 2,
    FileTransferData = 3,
    FileTransferStatus = 4,
    FileTransferCancel = 5,
    BrowseList = 6,
    BrowseOpen = 7,
    TextHandoff = 8,
    RemoteControlDiscrete = 9,
    RemoteControlContinuous = 10,
}

public enum AuthDenyReason
{
    MissingCertificate = 1,
    UnpairedPeer = 2,
    FingerprintMismatch = 3,
    RevokedPeer = 4,
    EnrollmentOnlyChannel = 5,
    BulkAssociationInvalid = 6,
    GrantMissing = 7,
    QuotaExceeded = 8,
    SessionLocked = 9,
    ControlNotApproved = 10,
    DeskSessionExpired = 11,
}

public abstract record AuthDecision
{
    public sealed record Allow : AuthDecision;
    public sealed record Deny(AuthDenyReason Reason, string Detail) : AuthDecision;
}

public sealed record LocalGrant(
    bool IsPaired,
    bool IsRevoked,
    bool IsEnrollmentOnlyChannel,
    bool HasValidCertificate,
    bool IsCertificatePinMatch,
    bool IsBulkAssociationStale = false,
    bool HasBrowseGrant = false,
    bool HasDeskSession = false,
    bool IsDeskSessionExpired = false,
    bool HasRemoteControlApproval = false,
    bool ContinuousInputGranted = false,
    bool IsUnlockedSession = false,
    ulong? AutoAcceptLimitBytes = null,
    ulong? RequestedTransferBytes = null
);

public sealed record CertificateCheckResult(
    bool Accepted,
    string? FingerprintSha256Hex,
    string Reason
);

public sealed record PairingInvitation(
    string InvitationId,
    bool UsesQr,
    string ServerCertSha256Hex,
    byte[] ServerNonce,
    DateTimeOffset ExpiresAtUtc,
    string ManualCode,
    string? QrPayloadUri
);

public sealed record ActivePairingSession(
    string InvitationId,
    string ClientPeerId,
    string ClientCertSha256Hex,
    bool UsesQr,
    string VerificationCode,
    byte[] TranscriptSha256,
    DateTimeOffset ExpiresAtUtc,
    bool LocalConfirmed,
    bool RemoteConfirmed
);

public abstract record PairingStepResult
{
    public sealed record Challenge(PairChallenge Message, ActivePairingSession Session) : PairingStepResult;
    public sealed record Completed(PairResult Message, PeerIdentity PairedPeer) : PairingStepResult;
    public sealed record Pending(string Detail) : PairingStepResult;
    public sealed record Rejected(ErrorCode ErrorCode, string Detail) : PairingStepResult;
}

/// <summary>
/// Authorization policy, neutral-CN ECDSA P-256 identity management, dual-confirmation pairing
/// (camera-free code and QR payload), and offline revocation.
/// Authority: plan.md §3.1, HANDOFF.md G1 1.2, research/constraint-review.md F02, F03.
/// </summary>
public static class Pairing
{
    public static readonly AuthDecision Allowed = new AuthDecision.Allow();

    /// <summary>
    /// Authorizes an operation for a peer under the current local grant.
    /// Strict default-deny policy enforcing F02 and F03.
    /// </summary>
    public static AuthDecision Authorize(PeerIdentity? peer, OperationKind operation, LocalGrant grant)
    {
        ArgumentNullException.ThrowIfNull(grant);

        // 1. Always require a present, valid TLS peer certificate (never trust ClientCertificateRequired alone).
        if (!grant.HasValidCertificate)
        {
            return new AuthDecision.Deny(AuthDenyReason.MissingCertificate, "Peer TLS certificate is missing or invalid.");
        }

        // 2. Enrollment-only channels can run ONLY pairing operations — zero product data access.
        if (grant.IsEnrollmentOnlyChannel && operation != OperationKind.Enrollment)
        {
            return new AuthDecision.Deny(
                AuthDenyReason.EnrollmentOnlyChannel,
                "Enrollment-only channel cannot carry product operations.");
        }

        // 3. Revocation immediately denies every operation (including active transfers and queued items).
        if (grant.IsRevoked || peer is { Revoked: true })
        {
            return new AuthDecision.Deny(AuthDenyReason.RevokedPeer, "Peer has been revoked.");
        }

        if (operation == OperationKind.Enrollment)
        {
            return Allowed;
        }

        // 4. All non-enrollment operations require an active paired identity with matching pinned fingerprint.
        if (peer is null || !grant.IsPaired)
        {
            return new AuthDecision.Deny(AuthDenyReason.UnpairedPeer, "Peer is not paired.");
        }

        if (!grant.IsCertificatePinMatch)
        {
            return new AuthDecision.Deny(AuthDenyReason.FingerprintMismatch, "Presented certificate does not match pinned peer identity.");
        }

        // 5. Reject stale bulk associations (e.g., reused transfer stream across peers or post-re-pair).
        if (grant.IsBulkAssociationStale && operation is OperationKind.FileTransferData or OperationKind.FileTransferOffer)
        {
            return new AuthDecision.Deny(AuthDenyReason.BulkAssociationInvalid, "Bulk transfer association is stale or bound to a different session.");
        }

        // 6. Per-operation capability and consent gates.
        return operation switch
        {
            OperationKind.ControlKeepalive or OperationKind.FileTransferStatus or OperationKind.FileTransferCancel
                => Allowed,

            OperationKind.FileTransferOffer => CheckFileOfferLimit(grant),

            OperationKind.FileTransferData => Allowed,

            OperationKind.BrowseList or OperationKind.BrowseOpen
                => !grant.HasBrowseGrant
                    ? new AuthDecision.Deny(AuthDenyReason.GrantMissing, "No active browse folder grant.")
                    : grant.IsDeskSessionExpired
                        ? new AuthDecision.Deny(AuthDenyReason.DeskSessionExpired, "Desk mode expired; browse grant is no longer active.")
                        : Allowed,

            OperationKind.TextHandoff
                => grant.IsDeskSessionExpired
                    ? new AuthDecision.Deny(AuthDenyReason.DeskSessionExpired, "Desk mode expired; text handoff is closed.")
                    : Allowed,

            OperationKind.RemoteControlDiscrete => CheckRemoteControl(grant, requireContinuous: false),

            OperationKind.RemoteControlContinuous => CheckRemoteControl(grant, requireContinuous: true),

            _ => new AuthDecision.Deny(AuthDenyReason.GrantMissing, $"Unknown operation kind: {operation}."),
        };
    }

    private static AuthDecision CheckFileOfferLimit(LocalGrant grant)
    {
        if (grant.AutoAcceptLimitBytes.HasValue &&
            grant.RequestedTransferBytes.HasValue &&
            grant.RequestedTransferBytes.Value > grant.AutoAcceptLimitBytes.Value)
        {
            return new AuthDecision.Deny(
                AuthDenyReason.QuotaExceeded,
                $"Transfer size {grant.RequestedTransferBytes.Value} exceeds peer auto-accept limit {grant.AutoAcceptLimitBytes.Value}.");
        }
        return Allowed;
    }

    private static AuthDecision CheckRemoteControl(LocalGrant grant, bool requireContinuous)
    {
        if (!grant.IsUnlockedSession)
        {
            return new AuthDecision.Deny(AuthDenyReason.SessionLocked, "Remote control is denied while desktop session is locked.");
        }
        if (grant.IsDeskSessionExpired)
        {
            return new AuthDecision.Deny(AuthDenyReason.DeskSessionExpired, "Desk mode expired; remote control session ended.");
        }
        if (!grant.HasRemoteControlApproval)
        {
            return new AuthDecision.Deny(AuthDenyReason.ControlNotApproved, "Remote control requires explicit PC approval.");
        }
        if (requireContinuous && !grant.ContinuousInputGranted)
        {
            return new AuthDecision.Deny(AuthDenyReason.ControlNotApproved, "Continuous input has not been granted for this session.");
        }
        return Allowed;
    }
}

/// <summary>
/// Neutral-CN ECDSA P-256 identity creation, fingerprinting, and explicit certificate verification.
/// </summary>
public static class DeviceIdentityManager
{
    /// <summary>
    /// Creates an ephemeral neutral-CN ECDSA P-256 self-signed certificate (zero personal fields).
    /// On Windows production hosts, back the private key with persisted per-user CNG storage
    /// (<see cref="CngKeyCreationParameters"/> + <c>CngProvider.MicrosoftSoftwareKeyStorageProvider</c>)
    /// and export/persist via <see cref="X509Store"/> or protected CNG key handle.
    /// </summary>
    public static X509Certificate2 CreateNeutralIdentityCertificate(TimeSpan? validity = null, DateTimeOffset? notBeforeUtc = null)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedName($"CN={BridgeConstants.NeutralCertificateCommonName}");
        var request = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature,
            critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [
                new Oid("1.3.6.1.5.5.7.3.1"), // Server Authentication
                new Oid("1.3.6.1.5.5.7.3.2"), // Client Authentication
            ],
            critical: false));

        var start = notBeforeUtc ?? DateTimeOffset.UtcNow.AddMinutes(-5);
        var end = start.Add(validity ?? TimeSpan.FromDays(365));
        using var generated = request.CreateSelfSigned(start, end);

        // Re-load from PFX bytes so Windows Schannel receives a usable persisted private key handle.
        // Windows Schannel rejects EphemeralKeySet keys for SslStream (F03); use UserKeySet on Windows.
        byte[] pfx = generated.Export(X509ContentType.Pfx);
        var flags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable;
        return X509CertificateLoader.LoadPkcs12(pfx, password: null, flags);
    }

    /// <summary>
    /// Disposes a test/ephemeral identity certificate and removes any Windows CNG key container
    /// created with <see cref="X509KeyStorageFlags.UserKeySet"/> so zero key material lingers.
    /// </summary>
    public static void DisposeTemporaryCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        try
        {
            if (OperatingSystem.IsWindows() && certificate.GetECDsaPrivateKey() is ECDsaCng cng)
            {
                using (cng)
                {
                    if (cng.Key.UniqueName is not null)
                    {
                        cng.Key.Delete();
                    }
                }
            }
        }
        catch
        {
            // Best-effort cleanup of disposable test key container.
        }
        finally
        {
            certificate.Dispose();
        }
    }

    public static byte[] ComputeFingerprintSha256(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return SHA256.HashData(certificate.RawData);
    }

    public static string ComputeFingerprintHex(X509Certificate2 certificate) =>
        Convert.ToHexString(ComputeFingerprintSha256(certificate)).ToLowerInvariant();

    /// <summary>
    /// Converts an <see cref="X509Certificate"/> (e.g. from <c>SslStream.RemoteCertificate</c>)
    /// to <see cref="X509Certificate2"/> safely, returning <see langword="null"/> if absent.
    /// </summary>
    public static X509Certificate2? ToCertificate2(X509Certificate? remoteCertificate)
    {
        if (remoteCertificate is null) return null;
        if (remoteCertificate is X509Certificate2 cert2) return cert2;
        return X509CertificateLoader.LoadCertificate(remoteCertificate.GetRawCertData());
    }

    /// <summary>
    /// Explicit post-handshake verification of a remote TLS certificate.
    /// Rejects missing certificates, invalid dates (clock skew), revoked peers, and unpinned peers.
    /// </summary>
    public static CertificateCheckResult VerifyPeerCertificate(
        X509Certificate? remoteCertificate,
        ITrustStore trustStore,
        bool allowUnpairedForEnrollment,
        string? expectedFingerprintHex = null,
        DateTimeOffset? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(trustStore);

        var cert = ToCertificate2(remoteCertificate);
        if (cert is null)
        {
            return new CertificateCheckResult(false, null, "Remote TLS certificate is missing.");
        }

        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var certNotBefore = cert.NotBefore.ToUniversalTime();
        var certNotAfter = cert.NotAfter.ToUniversalTime();
        if (now.UtcDateTime < certNotBefore || now.UtcDateTime > certNotAfter)
        {
            return new CertificateCheckResult(
                false,
                ComputeFingerprintHex(cert),
                "Certificate is outside its validity window; check device date and time.");
        }

        string fpHex = ComputeFingerprintHex(cert);
        if (expectedFingerprintHex is not null &&
            !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(fpHex),
                Encoding.ASCII.GetBytes(expectedFingerprintHex.Trim().ToLowerInvariant())))
        {
            return new CertificateCheckResult(false, fpHex, "Presented certificate fingerprint does not match expected pin.");
        }

        var existing = trustStore.FindByFingerprint(fpHex);
        if (existing is { Revoked: true })
        {
            return new CertificateCheckResult(false, fpHex, "Peer certificate belongs to a revoked device.");
        }

        if (existing is not null)
        {
            return new CertificateCheckResult(true, fpHex, "Pinned peer verified.");
        }

        if (allowUnpairedForEnrollment)
        {
            return new CertificateCheckResult(true, fpHex, "Unpaired certificate accepted for enrollment-only handshake.");
        }

        return new CertificateCheckResult(false, fpHex, "Peer certificate is not pinned in local trust store.");
    }
}

/// <summary>
/// Manages single-use, short-lived pairing windows (both camera-free manual code and QR payload),
/// dual confirmation, transcript verification, and offline revocation.
/// </summary>
public sealed class PairingCoordinator
{
    private readonly object _gate = new();
    private readonly ITrustStore _trustStore;
    private readonly string _localCertSha256Hex;
    private readonly TimeProvider _time;

    private PairingInvitation? _openInvitation;
    private ActivePairingSession? _activeSession;
    private readonly HashSet<string> _consumedInvitations = new(StringComparer.Ordinal);

    public event Action<string>? PeerRevoked;

    public PairingCoordinator(ITrustStore trustStore, string localCertSha256Hex, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(trustStore);
        _trustStore = trustStore;
        _localCertSha256Hex = localCertSha256Hex.Trim().ToLowerInvariant();
        if (_localCertSha256Hex.Length != 64)
        {
            throw new ArgumentException("Local certificate SHA-256 hex must be 64 characters.", nameof(localCertSha256Hex));
        }
        _time = timeProvider ?? TimeProvider.System;
    }

    public const int NonceBytes = 32;

    public PairingInvitation OpenPairingWindow(bool usesQr, TimeSpan? ttl = null, string? endpointHint = null)
    {
        var lifetime = ttl ?? TimeSpan.FromMinutes(2);
        if (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "Pairing window TTL must be in (0, 10 minutes].");
        }

        string invitationId = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        byte[] serverNonce = RandomNumberGenerator.GetBytes(NonceBytes);
        string manualCode = GenerateSixDigitCode(serverNonce);
        var expires = _time.GetUtcNow().Add(lifetime);

        // Canonical G1 QR URI: server nonce travels inside PairChallenge over TLS, never in QR.
        string? qrUri = null;
        if (usesQr)
        {
            qrUri = $"silentbridge://pair?v=1&id={invitationId}&code={manualCode}&fp={_localCertSha256Hex}";
            if (!string.IsNullOrWhiteSpace(endpointHint))
            {
                string ep = endpointHint.Trim();
                if (ep.Contains('&') || ep.Contains('?') || ep.Contains('#') || ep.Any(char.IsWhiteSpace))
                {
                    throw new ArgumentException("Endpoint hint cannot contain query separators or whitespace.", nameof(endpointHint));
                }
                qrUri += $"&ep={ep}";
            }
        }

        var invitation = new PairingInvitation(invitationId, usesQr, _localCertSha256Hex, serverNonce, expires, manualCode, qrUri);

        lock (_gate)
        {
            _openInvitation = invitation;
            _activeSession = null;
        }

        return invitation;
    }

    public void ClosePairingWindow()
    {
        lock (_gate)
        {
            _openInvitation = null;
            _activeSession = null;
        }
    }

    public PairingStepResult HandlePairRequest(
        PairRequest request,
        string presentedClientCertSha256Hex,
        string clientPeerId,
        bool enrollmentOnlyChannel = true)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!enrollmentOnlyChannel)
        {
            return new PairingStepResult.Rejected(
                ErrorCode.ErrorUnauthorized,
                "Pairing requests are accepted only on enrollment-only channels.");
        }

        lock (_gate)
        {
            if (_openInvitation is null)
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "Pairing window is closed.");
            }

            if (request.UsesQr != _openInvitation.UsesQr)
            {
                return new PairingStepResult.Rejected(
                    ErrorCode.ErrorUnauthorized,
                    "Pairing request mode does not match open invitation mode.");
            }

            var now = _time.GetUtcNow();
            if (now >= _openInvitation.ExpiresAtUtc)
            {
                _openInvitation = null;
                return new PairingStepResult.Rejected(ErrorCode.ErrorExpired, "Pairing invitation has expired.");
            }

            if (_consumedInvitations.Contains(request.InvitationId) ||
                !string.Equals(request.InvitationId, _openInvitation.InvitationId, StringComparison.Ordinal))
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "Invitation ID is invalid or already consumed.");
            }

            if (request.DeviceCertSha256.Length != BridgeConstants.DigestBytes)
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorInvalidFrame, "Client certificate fingerprint must be 32 bytes.");
            }

            string claimedHex = Convert.ToHexString(request.DeviceCertSha256).ToLowerInvariant();
            string actualHex = presentedClientCertSha256Hex.Trim().ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(claimedHex),
                    Encoding.ASCII.GetBytes(actualHex)))
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "Claimed fingerprint does not match presented TLS certificate.");
            }

            if (_trustStore.IsRevoked(clientPeerId))
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorRevoked, "Peer is revoked; remove revocation explicitly before re-pairing.");
            }

            byte[] serverCertBytes = Convert.FromHexString(_localCertSha256Hex);
            byte[] transcriptHash = ComputeTranscriptHash(
                request.InvitationId,
                request.DeviceCertSha256,
                serverCertBytes,
                request.ClientNonce,
                _openInvitation.ServerNonce);

            string verificationCode = GenerateSixDigitCode(transcriptHash);

            var challenge = new PairChallenge(
                InvitationId: _openInvitation.InvitationId,
                DeviceCertSha256: serverCertBytes,
                ServerNonce: _openInvitation.ServerNonce,
                VerificationCode: verificationCode,
                ExpiresAtUtcMs: (ulong)_openInvitation.ExpiresAtUtc.ToUnixTimeMilliseconds());

            _activeSession = new ActivePairingSession(
                InvitationId: _openInvitation.InvitationId,
                ClientPeerId: clientPeerId,
                ClientCertSha256Hex: actualHex,
                UsesQr: request.UsesQr,
                VerificationCode: verificationCode,
                TranscriptSha256: transcriptHash,
                ExpiresAtUtc: _openInvitation.ExpiresAtUtc,
                LocalConfirmed: false,
                RemoteConfirmed: false);

            return new PairingStepResult.Challenge(challenge, _activeSession);
        }
    }

    public PairingStepResult ConfirmLocal(string invitationId, bool approved)
    {
        lock (_gate)
        {
            if (_activeSession is null || !string.Equals(_activeSession.InvitationId, invitationId, StringComparison.Ordinal))
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "No active pairing session for invitation.");
            }
            if (_time.GetUtcNow() >= _activeSession.ExpiresAtUtc)
            {
                CloseLockedAndConsume(invitationId);
                return new PairingStepResult.Rejected(ErrorCode.ErrorExpired, "Pairing session expired.");
            }
            if (!approved)
            {
                CloseLockedAndConsume(invitationId);
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "Local user declined pairing.");
            }

            _activeSession = _activeSession with { LocalConfirmed = true };
            return TryFinalizeLocked();
        }
    }

    public PairingStepResult ConfirmRemote(PairConfirm confirm)
    {
        ArgumentNullException.ThrowIfNull(confirm);

        lock (_gate)
        {
            if (_activeSession is null || !string.Equals(_activeSession.InvitationId, confirm.InvitationId, StringComparison.Ordinal))
            {
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "No active pairing session for invitation.");
            }
            if (_time.GetUtcNow() >= _activeSession.ExpiresAtUtc)
            {
                CloseLockedAndConsume(confirm.InvitationId);
                return new PairingStepResult.Rejected(ErrorCode.ErrorExpired, "Pairing session expired.");
            }
            if (!confirm.Approved)
            {
                CloseLockedAndConsume(confirm.InvitationId);
                return new PairingStepResult.Rejected(ErrorCode.ErrorUnauthorized, "Remote peer declined pairing.");
            }
            if (confirm.TranscriptSha256.Length != BridgeConstants.DigestBytes ||
                !CryptographicOperations.FixedTimeEquals(confirm.TranscriptSha256, _activeSession.TranscriptSha256))
            {
                CloseLockedAndConsume(confirm.InvitationId);
                return new PairingStepResult.Rejected(ErrorCode.ErrorDigestMismatch, "Pairing transcript hash mismatch.");
            }

            _activeSession = _activeSession with { RemoteConfirmed = true };
            return TryFinalizeLocked();
        }
    }

    /// <summary>
    /// Revokes a paired peer offline immediately. Denies all future ops and notifies listeners
    /// so active sessions and grants are torn down at once.
    /// </summary>
    public bool Revoke(string peerId)
    {
        bool revoked = _trustStore.RevokePeer(peerId, _time.GetUtcNow());
        lock (_gate)
        {
            if (_activeSession is not null && string.Equals(_activeSession.ClientPeerId, peerId, StringComparison.Ordinal))
            {
                _activeSession = null;
            }
        }
        PeerRevoked?.Invoke(peerId);
        return revoked;
    }

    private PairingStepResult TryFinalizeLocked()
    {
        var s = _activeSession!;
        if (!s.LocalConfirmed || !s.RemoteConfirmed)
        {
            return new PairingStepResult.Pending("Waiting for dual confirmation from both devices.");
        }

        long nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
        var peer = new PeerIdentity(
            PeerId: s.ClientPeerId,
            CertificateSha256Hex: s.ClientCertSha256Hex,
            PairedAtUtcMs: nowMs,
            Revoked: false,
            RevokedAtUtcMs: null,
            EnrolledViaQr: s.UsesQr);

        _trustStore.SavePeer(peer);
        CloseLockedAndConsume(s.InvitationId);

        var result = new PairResult(Paired: true, ErrorCode.ErrorUnspecified, "Paired with dual confirmation.", (ulong)nowMs);
        return new PairingStepResult.Completed(result, peer);
    }

    private void CloseLockedAndConsume(string invitationId)
    {
        _consumedInvitations.Add(invitationId);
        _openInvitation = null;
        _activeSession = null;
    }

    public static byte[] ComputeTranscriptHash(
        string invitationId,
        ReadOnlySpan<byte> clientCertSha256,
        ReadOnlySpan<byte> serverCertSha256,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(Encoding.UTF8.GetBytes("silentbridge.pair.v1|"));
        hasher.AppendData(Encoding.UTF8.GetBytes(invitationId));
        hasher.AppendData(clientCertSha256);
        hasher.AppendData(serverCertSha256);
        hasher.AppendData(clientNonce);
        hasher.AppendData(serverNonce);
        return hasher.GetHashAndReset();
    }

    public static string GenerateSixDigitCode(ReadOnlySpan<byte> seed)
    {
        uint raw =
            ((uint)(seed[0] & 0x7F) << 24) |
            ((uint)seed[1] << 16) |
            ((uint)seed[2] << 8) |
            seed[3];
        uint digits = raw % 1_000_000U;
        return digits.ToString("D6");
    }
}
