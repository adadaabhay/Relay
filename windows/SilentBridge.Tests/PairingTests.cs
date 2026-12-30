using System.Security.Cryptography;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using Xunit;

namespace SilentBridge.Tests;

public sealed class PairingTests
{
    private static readonly string ServerFp = new('a', 64);
    private static readonly string ClientFp = new('b', 64);
    private static readonly byte[] ClientFpBytes = Convert.FromHexString(ClientFp);
    private static readonly byte[] WrongFpBytes = Convert.FromHexString(new string('c', 64));

    private static PeerIdentity MakePeer(string id = "peer-1", bool revoked = false) =>
        new(id, ClientFp, 1735550000000, revoked);

    private static LocalGrant MakePairedGrant() => new(
        IsPaired: true,
        IsRevoked: false,
        IsEnrollmentOnlyChannel: false,
        HasValidCertificate: true,
        IsCertificatePinMatch: true,
        HasBrowseGrant: true,
        HasDeskSession: true,
        HasRemoteControlApproval: true,
        ContinuousInputGranted: true,
        IsUnlockedSession: true);

    [Fact]
    public void Authorize_ValidPairedPeer_AllowsAllAuthorizedOperations()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant();

        foreach (var op in Enum.GetValues<OperationKind>())
        {
            Assert.IsType<AuthDecision.Allow>(Pairing.Authorize(peer, op, grant));
        }
    }

    [Fact]
    public void Authorize_MissingCertificate_DeniesEveryOperation()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant() with { HasValidCertificate = false };

        var decision = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferOffer, grant));
        Assert.Equal(AuthDenyReason.MissingCertificate, decision.Reason);
    }

    [Fact]
    public void Authorize_WrongFingerprint_DeniesProductOperations()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant() with { IsCertificatePinMatch = false };

        var decision = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferData, grant));
        Assert.Equal(AuthDenyReason.FingerprintMismatch, decision.Reason);
    }

    [Fact]
    public void Authorize_EnrollmentOnlyChannel_BlocksProductData()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant() with { IsEnrollmentOnlyChannel = true };

        Assert.IsType<AuthDecision.Allow>(Pairing.Authorize(peer, OperationKind.Enrollment, grant));
        var denied = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferOffer, grant));
        Assert.Equal(AuthDenyReason.EnrollmentOnlyChannel, denied.Reason);
    }

    [Fact]
    public void Authorize_StaleBulkAssociation_IsRejected()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant() with { IsBulkAssociationStale = true };

        var denied = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferData, grant));
        Assert.Equal(AuthDenyReason.BulkAssociationInvalid, denied.Reason);
    }

    [Fact]
    public void Authorize_AutoAcceptQuotaExceeded_IsRejected()
    {
        var peer = MakePeer();
        var grant = MakePairedGrant() with { AutoAcceptLimitBytes = 1000, RequestedTransferBytes = 1001 };

        var denied = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferOffer, grant));
        Assert.Equal(AuthDenyReason.QuotaExceeded, denied.Reason);
    }

    [Fact]
    public void Authorize_LockedSessionOrUnapprovedControl_IsRejected()
    {
        var peer = MakePeer();
        var locked = MakePairedGrant() with { IsUnlockedSession = false };
        var d1 = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.RemoteControlDiscrete, locked));
        Assert.Equal(AuthDenyReason.SessionLocked, d1.Reason);

        var noCont = MakePairedGrant() with { ContinuousInputGranted = false };
        var d2 = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.RemoteControlContinuous, noCont));
        Assert.Equal(AuthDenyReason.ControlNotApproved, d2.Reason);
    }

    [Fact]
    public void CameraFreeCodeEnrollment_RequiresDualConfirmation_AndSingleUse()
    {
        var store = new InMemoryTrustStore();
        var coord = new PairingCoordinator(store, ServerFp);
        var inv = coord.OpenPairingWindow(usesQr: false);
        Assert.Null(inv.QrPayloadUri);
        Assert.Equal(6, inv.ManualCode.Length);
        Assert.Equal(PairingCoordinator.NonceBytes, inv.ServerNonce.Length);

        var req = new PairRequest(inv.InvitationId, ClientFpBytes, RandomNumberGenerator.GetBytes(PairingCoordinator.NonceBytes), UsesQr: false);
        // Reject when not on an enrollment-only channel.
        Assert.IsType<PairingStepResult.Rejected>(coord.HandlePairRequest(req, ClientFp, "peer-cf", enrollmentOnlyChannel: false));
        // Reject mismatched QR/manual mode.
        var wrongMode = req with { UsesQr = true };
        Assert.IsType<PairingStepResult.Rejected>(coord.HandlePairRequest(wrongMode, ClientFp, "peer-cf"));

        var challenge = Assert.IsType<PairingStepResult.Challenge>(coord.HandlePairRequest(req, ClientFp, "peer-cf"));
        Assert.Equal(6, challenge.Message.VerificationCode.Length);

        // Single-side confirmation remains pending.
        Assert.IsType<PairingStepResult.Pending>(coord.ConfirmLocal(inv.InvitationId, approved: true));
        Assert.Null(store.GetPeer("peer-cf"));

        // Second-side confirmation completes pairing and persists peer.
        var confirm = new PairConfirm(inv.InvitationId, Approved: true, challenge.Session.TranscriptSha256);
        var completed = Assert.IsType<PairingStepResult.Completed>(coord.ConfirmRemote(confirm));
        Assert.True(completed.Message.Paired);
        Assert.False(completed.PairedPeer.EnrolledViaQr);
        Assert.NotNull(store.GetPeer("peer-cf"));

        // Reusing the same invitation must be rejected.
        Assert.IsType<PairingStepResult.Rejected>(coord.HandlePairRequest(req, ClientFp, "peer-cf-2"));
    }

    [Fact]
    public void QrEnrollment_PersistsNonPersonalQrPayload_AndRejectsWrongFingerprint()
    {
        var store = new InMemoryTrustStore();
        var coord = new PairingCoordinator(store, ServerFp);
        var inv = coord.OpenPairingWindow(usesQr: true, endpointHint: "127.0.0.1:42424");
        Assert.NotNull(inv.QrPayloadUri);
        Assert.Equal(
            $"silentbridge://pair?v=1&id={inv.InvitationId}&code={inv.ManualCode}&fp={ServerFp}&ep=127.0.0.1:42424",
            inv.QrPayloadUri);
        Assert.DoesNotContain("&n=", inv.QrPayloadUri);

        // Top-bit masking parity check for 6-digit verification code.
        Assert.Equal(
            PairingCoordinator.GenerateSixDigitCode([0x7F, 0x00, 0x00, 0x01]),
            PairingCoordinator.GenerateSixDigitCode([0xFF, 0x00, 0x00, 0x01]));

        var badReq = new PairRequest(inv.InvitationId, WrongFpBytes, RandomNumberGenerator.GetBytes(PairingCoordinator.NonceBytes), UsesQr: true);
        Assert.IsType<PairingStepResult.Rejected>(coord.HandlePairRequest(badReq, ClientFp, "peer-qr"));

        var goodReq = new PairRequest(inv.InvitationId, ClientFpBytes, RandomNumberGenerator.GetBytes(PairingCoordinator.NonceBytes), UsesQr: true);
        var ch = Assert.IsType<PairingStepResult.Challenge>(coord.HandlePairRequest(goodReq, ClientFp, "peer-qr"));
        Assert.IsType<PairingStepResult.Pending>(coord.ConfirmRemote(new PairConfirm(inv.InvitationId, true, ch.Session.TranscriptSha256)));
        var done = Assert.IsType<PairingStepResult.Completed>(coord.ConfirmLocal(inv.InvitationId, true));
        Assert.True(done.PairedPeer.EnrolledViaQr);
    }

    [Fact]
    public void ClosedWindowAndDeclinedConfirmation_DoNotPersistTrust()
    {
        var store = new InMemoryTrustStore();
        var coord = new PairingCoordinator(store, ServerFp);

        // Closed window
        var closedReq = new PairRequest("no-such-inv", ClientFpBytes, [1, 2, 3], UsesQr: false);
        Assert.IsType<PairingStepResult.Rejected>(coord.HandlePairRequest(closedReq, ClientFp, "peer-1"));

        // Declined local confirmation
        var inv = coord.OpenPairingWindow(usesQr: false);
        var req = new PairRequest(inv.InvitationId, ClientFpBytes, [1, 2, 3], UsesQr: false);
        Assert.IsType<PairingStepResult.Challenge>(coord.HandlePairRequest(req, ClientFp, "peer-1"));
        Assert.IsType<PairingStepResult.Rejected>(coord.ConfirmLocal(inv.InvitationId, approved: false));
        Assert.Null(store.GetPeer("peer-1"));
    }

    [Fact]
    public void OfflineRevoke_ImmediatelyDeniesOperationsAndNotifiesSubscribers()
    {
        var store = new InMemoryTrustStore();
        store.SavePeer(MakePeer("peer-rev"));
        var coord = new PairingCoordinator(store, ServerFp);

        string? revokedId = null;
        coord.PeerRevoked += id => revokedId = id;

        Assert.True(coord.Revoke("peer-rev"));
        Assert.Equal("peer-rev", revokedId);
        Assert.True(store.IsRevoked("peer-rev"));
        Assert.False(store.IsFingerprintTrusted(ClientFp));

        var peer = store.GetPeer("peer-rev");
        var decision = Assert.IsType<AuthDecision.Deny>(Pairing.Authorize(peer, OperationKind.FileTransferOffer, MakePairedGrant()));
        Assert.Equal(AuthDenyReason.RevokedPeer, decision.Reason);
    }

    [Fact]
    public void NeutralCertificate_ContainsNeutralCommonNameOnly()
    {
        using var cert = DeviceIdentityManager.CreateNeutralIdentityCertificate();
        try
        {
            Assert.Equal($"CN={BridgeConstants.NeutralCertificateCommonName}", cert.Subject);
            Assert.Equal(64, DeviceIdentityManager.ComputeFingerprintHex(cert).Length);

            var missing = DeviceIdentityManager.VerifyPeerCertificate(null, new InMemoryTrustStore(), allowUnpairedForEnrollment: true);
            Assert.False(missing.Accepted);
        }
        finally
        {
            DeviceIdentityManager.DisposeTemporaryCertificate(cert);
        }
    }

    [Fact]
    public void FileTrustStore_PersistsAtomicallyAndRejectsCorruptFile()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"sb-trust-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "trust.json");
        try
        {
            var store = new FileTrustStore(path);
            store.SavePeer(MakePeer("peer-atomic"));
            Assert.True(store.RevokePeer("peer-atomic", DateTimeOffset.UtcNow));

            var reloaded = new FileTrustStore(path);
            var peer = reloaded.GetPeer("peer-atomic");
            Assert.NotNull(peer);
            Assert.True(peer.Revoked);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));

            File.WriteAllText(path, "{ truncated json");
            Assert.Throws<InvalidDataException>(() => new FileTrustStore(path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
