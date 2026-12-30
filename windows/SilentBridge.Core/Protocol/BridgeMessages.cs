namespace SilentBridge.Core.Protocol;

// All enums and immutable record messages mirror proto/bridge.proto (package silentbridge.v1)
// verbatim. Field numbers are annotated on each property and enforced by ProtoCodec.cs.
// When Grpc.Tools / protoc bindings are enabled, generated SilentBridge.Proto.V1 types
// replace or adapt directly to these records.

#region Core Enums

public enum FrameErrorCode
{
    FrameErrorUnspecified = 0,
    IncompleteHeader = 1,
    IncompletePayload = 2,
    InvalidFrameType = 3,
    EmptyPayload = 4,
    OversizedPayload = 5,
    InvalidProtobuf = 6,
}

public enum IncompatibleReason
{
    IncompatibleReasonUnspecified = 0,
    IncompatibleMajorMismatch = 1,
    IncompatibleMissingRequiredCapability = 2,
    IncompatibleInvalidLimits = 3,
}

public enum ErrorCode
{
    ErrorUnspecified = 0,
    ErrorMajorMismatch = 1,
    ErrorInvalidLimits = 2,
    ErrorUnauthorized = 3,
    ErrorRevoked = 4,
    ErrorInvalidFrame = 5,
    ErrorInvalidOffset = 6,
    ErrorDigestMismatch = 7,
    ErrorSizeConflict = 8,
    ErrorDestinationBlocked = 9,
    ErrorInsufficientSpace = 10,
    ErrorSourceChanged = 11,
    ErrorStalledTimeout = 12,
    ErrorQuotaExceeded = 13,
    ErrorExpired = 14,
    ErrorGrantDenied = 15,
    ErrorInternal = 16,
}

public enum CapabilityFlag
{
    CapUnspecified = 0,
    CapFileTransfer = 1,
    CapResume = 2,
    CapBrowse = 3,
    CapTextHandoff = 4,
    CapDeskMode = 5,
    CapControlDiscrete = 6,
    CapControlContinuous = 7,
}

public enum SourceMode
{
    SourceModeUnspecified = 0,
    SourceResumable = 1,
    SourceRestartOnly = 2,
}

public enum OfferDecision
{
    OfferDecisionUnspecified = 0,
    OfferAccept = 1,
    OfferResume = 2,
    OfferDecline = 3,
    OfferWaitApproval = 4,
    OfferAlreadyCommitted = 5,
    OfferBlocked = 6,
}

public enum AckStatus
{
    AckStatusUnspecified = 0,
    AckProgress = 1,
    AckRetryFrom = 2,
    AckBlocked = 3,
}

public enum TransferState
{
    TransferUnknown = 0,
    TransferOffered = 1,
    TransferStaging = 2,
    TransferPrepared = 3,
    TransferCommitted = 4,
    TransferCanceling = 5,
    TransferCanceled = 6,
    TransferReview = 7,
}

public enum RecoveryOutcome
{
    RecoveryOutcomeUnspecified = 0,
    RecoveryResume = 1,
    RecoveryFinishPublication = 2,
    RecoveryCommitted = 3,
    RecoveryCompleteCancel = 4,
    RecoveryCanceled = 5,
    RecoveryReview = 6,
}

public enum ReviewReason
{
    ReviewReasonUnspecified = 0,
    ReviewDestinationConflict = 1,
    ReviewContentMismatch = 2,
    ReviewIdentityMismatch = 3,
    ReviewMissingObject = 4,
    ReviewConsentRevoked = 5,
    ReviewMetadataConflict = 6,
    ReviewReceiptEvicted = 7,
    ReviewSourceChanged = 8,
    ReviewCorruptPrefix = 9,
    ReviewLockedDestination = 10,
}

public enum CancelOutcome
{
    CancelOutcomeUnspecified = 0,
    CancelComplete = 1,
    CancelAlreadyCanceled = 2,
    CancelAlreadyCommitted = 3,
    CancelReview = 4,
}

public enum DeskState
{
    DeskInactive = 0,
    DeskActive = 1,
    DeskExpired = 2,
    DeskStopped = 3,
}

public enum ControlState
{
    ControlInactive = 0,
    ControlAwaitingApproval = 1,
    ControlActive = 2,
    ControlPaused = 3,
    ControlStopped = 4,
    ControlExpired = 5,
}

public enum DiscreteAction
{
    ActionUnspecified = 0,
    ActionPlayPause = 1,
    ActionNextTrack = 2,
    ActionPrevTrack = 3,
    ActionVolumeUp = 4,
    ActionVolumeDown = 5,
    ActionVolumeMute = 6,
    ActionSlideNext = 7,
    ActionSlidePrev = 8,
}

public enum InputEventKind
{
    InputUnspecified = 0,
    InputPointerMove = 1,
    InputMouseButton = 2,
    InputScroll = 3,
    InputKey = 4,
    InputReleaseAll = 5,
}

#endregion

#region Envelope

public abstract record EnvelopePayload
{
    public abstract int FieldTag { get; }
}

public sealed record Envelope(
    uint ProtocolMajor,     // = 1
    uint ProtocolMinor,     // = 2
    ulong StreamId,         // = 3
    ulong SeqNo,            // = 4
    EnvelopePayload Payload // oneof 10..65
);

#endregion

#region Control Family (10..18)

public sealed record Hello(
    uint ProtocolMajor,                           // = 1
    uint ProtocolMinor,                           // = 2
    IReadOnlyList<CapabilityFlag> Capabilities,   // = 3
    uint MaxChunkBytes,                           // = 4
    uint MaxWindowBytes,                          // = 5
    byte[] SessionNonce,                          // = 6
    bool EnrollmentOnly = false                   // = 7
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Hello;
}

public sealed record HelloAck(
    bool Accepted,                                    // = 1
    uint AgreedMajor,                                 // = 2
    uint AgreedMinor,                                 // = 3
    IReadOnlyList<CapabilityFlag> AgreedCapabilities, // = 4
    uint AgreedChunkBytes,                            // = 5
    uint AgreedWindowBytes,                           // = 6
    IncompatibleReason IncompatibleReason,            // = 7
    string Detail = ""                                // = 8
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.HelloAck;
}

public sealed record Ping(
    ulong Nonce,       // = 1
    ulong SentAtUtcMs  // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Ping;
}

public sealed record Pong(
    ulong Nonce,         // = 1
    ulong EchoedAtUtcMs  // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Pong;
}

public sealed record BridgeError(
    ErrorCode Code,            // = 1
    string Message = "",       // = 2
    string TransferId = "",    // = 3
    bool Fatal = false         // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Error;
}

public sealed record Goodbye(
    string Reason = "" // = 1
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Goodbye;
}

public sealed record PeerSleeping(
    ulong EstimatedWaitMs, // = 1
    string Reason = ""     // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.PeerSleeping;
}

public sealed record RevokeNotice(
    string Reason = "",       // = 1
    ulong RevokedAtUtcMs = 0  // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.RevokeNotice;
}

public sealed record DeskModeState(
    DeskState State,           // = 1
    ulong ExpiresAtUtcMs = 0,  // = 2
    string Reason = ""         // = 3
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.DeskModeState;
}

#endregion

#region Pairing Family (20..23)

public sealed record PairRequest(
    string InvitationId,       // = 1
    byte[] DeviceCertSha256,   // = 2 (32 B)
    byte[] ClientNonce,        // = 3
    bool UsesQr = false        // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.PairRequest;
}

public sealed record PairChallenge(
    string InvitationId,       // = 1
    byte[] DeviceCertSha256,   // = 2 (32 B)
    byte[] ServerNonce,        // = 3
    string VerificationCode,   // = 4
    ulong ExpiresAtUtcMs       // = 5
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.PairChallenge;
}

public sealed record PairConfirm(
    string InvitationId,     // = 1
    bool Approved,           // = 2
    byte[] TranscriptSha256  // = 3 (32 B)
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.PairConfirm;
}

public sealed record PairResult(
    bool Paired,              // = 1
    ErrorCode ErrorCode,      // = 2
    string Detail = "",       // = 3
    ulong PairedAtUtcMs = 0   // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.PairResult;
}

#endregion

#region File Transfer Family (30..39)

public sealed record Offer(
    string TransferId,               // = 1
    string DisplayName,              // = 2 (untrusted basename only)
    ulong TotalBytes,                // = 3
    uint ChunkBytes,                 // = 4
    ulong TotalChunks,               // = 5 (0 iff TotalBytes == 0)
    byte[] ManifestSha256,           // = 6 (32 B)
    byte[] ExpectedFileSha256,       // = 7 (empty or 32 B)
    SourceMode SourceMode,           // = 8
    ulong CreatedAtUtcMs,            // = 9
    ulong? ResumeLimitBytes = null,  // = 10 (proto3 optional)
    string MimeTypeHint = ""         // = 11
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Offer;
}

public sealed record OfferReply(
    string TransferId,                 // = 1
    OfferDecision Decision,            // = 2
    ulong ResumeOffsetBytes = 0,       // = 3
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 4
    string Detail = "",                // = 5
    Receipt? ExistingReceipt = null    // = 6
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.OfferReply;
}

public sealed record ChunkData(
    string TransferId,   // = 1
    ulong ChunkIndex,    // = 2
    ulong OffsetBytes,   // = 3
    byte[] Data,         // = 4 (1..agreed_chunk_bytes)
    byte[] ChunkSha256   // = 5 (32 B)
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ChunkData;
}

public sealed record ChunkAck(
    string TransferId,                 // = 1
    AckStatus Status,                  // = 2
    ulong BytesWritten,                // = 3
    ulong DurableOffset,               // = 4
    ulong RetryFromOffset = 0,         // = 5
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 6
    string Detail = ""                 // = 7
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ChunkAck;
}

public sealed record Finish(
    string TransferId,       // = 1
    ulong TotalBytes,        // = 2
    byte[] FinalFileSha256,  // = 3 (32 B)
    ulong TotalChunks        // = 4 (0 iff TotalBytes == 0)
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Finish;
}

public sealed record StatusQuery(
    string TransferId,     // = 1
    byte[] ManifestSha256  // = 2 (32 B)
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.StatusQuery;
}

public sealed record StatusReply(
    string TransferId,                 // = 1
    TransferState State,               // = 2
    ulong DurableOffset = 0,           // = 3
    Receipt? Receipt = null,           // = 4
    ReviewReason ReviewReason = ReviewReason.ReviewReasonUnspecified, // = 5
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 6
    string Detail = ""                 // = 7
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.StatusReply;
}

public sealed record Cancel(
    string TransferId,          // = 1
    string Reason = "",         // = 2
    ulong RequestedAtUtcMs = 0  // = 3
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Cancel;
}

public sealed record CancelReply(
    string TransferId,                 // = 1
    CancelOutcome Outcome,             // = 2
    Receipt? Receipt = null,           // = 3
    ReviewReason ReviewReason = ReviewReason.ReviewReasonUnspecified, // = 4
    string Detail = ""                 // = 5
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.CancelReply;
}

public sealed record Receipt(
    string TransferId,          // = 1
    byte[] FinalFileSha256,     // = 2 (32 B)
    ulong TotalBytes,           // = 3
    ulong CommittedAtUtcMs,     // = 4
    bool AlreadyCommitted = false // = 5
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.Receipt;
}

#endregion

#region Browse Family - G4 (40..44)

public sealed record BrowseEntry(
    string ItemId,            // = 1
    string Name,              // = 2
    bool IsDirectory,         // = 3
    ulong SizeBytes,          // = 4
    ulong ModifiedAtUtcMs     // = 5
);

public sealed record BrowseListRequest(
    string GrantId,      // = 1
    string ParentId,     // = 2
    string Cursor = "",  // = 3
    uint PageSize = BridgeConstants.MaxBrowsePageSize // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.BrowseListRequest;
}

public sealed record BrowseListResponse(
    string GrantId,                                   // = 1
    string ParentId,                                  // = 2
    IReadOnlyList<BrowseEntry> Entries,               // = 3
    string NextCursor = "",                           // = 4
    ulong CatalogVersion = 0,                         // = 5
    bool AccessDenied = false,                        // = 6
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 7
    string Detail = ""                                // = 8
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.BrowseListResponse;
}

public sealed record BrowseOpenRequest(
    string GrantId, // = 1
    string ItemId   // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.BrowseOpenRequest;
}

public sealed record BrowseOpenResponse(
    string GrantId,                                   // = 1
    string ItemId,                                    // = 2
    bool Allowed,                                     // = 3
    bool RequiresLocalConfirmation = false,           // = 4
    ulong SizeBytes = 0,                              // = 5
    byte[]? ManifestSha256 = null,                    // = 6 (empty or 32 B)
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 7
    string Detail = ""                                // = 8
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.BrowseOpenResponse;
}

public sealed record BrowseGrantRevoked(
    string GrantId,          // = 1
    ulong RevokedAtUtcMs = 0, // = 2
    string Reason = ""       // = 3
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.BrowseGrantRevoked;
}

#endregion

#region Text Handoff Family - G5 (50..51)

public sealed record TextOffer(
    string TextId,              // = 1
    byte[] Utf8Text,            // = 2 (<= MAX_TEXT_BYTES)
    ulong CreatedAtUtcMs,       // = 3
    ulong ExpiresAtUtcMs,       // = 4
    bool MarkedSensitive = false // = 5
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.TextOffer;
}

public sealed record TextAck(
    string TextId,                                    // = 1
    bool Accepted,                                    // = 2
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 3
    string Detail = ""                                // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.TextAck;
}

#endregion

#region Remote Control Family - G6 (60..65)

public sealed record ControlSessionRequest(
    string SessionId,                // = 1
    bool RequestContinuousInput,     // = 2
    ulong RequestedDurationMs        // = 3
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlSessionRequest;
}

public sealed record ControlSessionResponse(
    string SessionId,                                 // = 1
    ControlState State,                               // = 2
    bool ContinuousGranted = false,                   // = 3
    ulong ExpiresAtUtcMs = 0,                         // = 4
    ErrorCode ErrorCode = ErrorCode.ErrorUnspecified, // = 5
    string Detail = ""                                // = 6
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlSessionResponse;
}

public sealed record ControlDiscreteCommand(
    string SessionId,     // = 1
    DiscreteAction Action, // = 2
    ulong SentAtUtcMs = 0 // = 3
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlDiscreteCommand;
}

public sealed record ControlContinuousInput(
    string SessionId,      // = 1
    InputEventKind Kind,   // = 2
    int DeltaX = 0,        // = 3
    int DeltaY = 0,        // = 4
    uint Code = 0,         // = 5
    bool Pressed = false,  // = 6
    ulong SentAtUtcMs = 0  // = 7
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlContinuousInput;
}

public sealed record ControlStop(
    string SessionId,  // = 1
    string Reason = "" // = 2
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlStop;
}

public sealed record ControlStatus(
    string SessionId,          // = 1
    ControlState State,        // = 2
    string PausedReason = "",  // = 3
    ulong RemainingMs = 0      // = 4
) : EnvelopePayload
{
    public override int FieldTag => BridgeConstants.EnvelopeFieldTags.ControlStatus;
}

#endregion
