namespace SilentBridge.Core.Protocol;

/// <summary>
/// Canonical wire-contract constants for <c>silentbridge.v1</c>.
/// Authority: plan.md#wire-contract, proto/bridge.proto, spec/vectors/expected.json.
/// </summary>
public static class BridgeConstants
{
    public const uint ProtocolMajor = 1;
    public const uint ProtocolMinor = 0;

    /// <summary>Outer frame header: [frame_type:1][payload_len:4 big-endian uint32].</summary>
    public const int FrameHeaderBytes = 5;

    /// <summary>Only permitted outer frame type on production silentbridge.v1 sessions.</summary>
    public const byte FrameTypeEnvelope = 0x01;

    /// <summary>4 MiB hard cap enforced BEFORE allocating payload buffers.</summary>
    public const uint MaxFrameBytes = 4_194_304;

    /// <summary>2 MiB default/maximum ChunkData payload bytes.</summary>
    public const uint DefaultChunkBytes = 2_097_152;

    /// <summary>Maximum unacknowledged in-flight chunks.</summary>
    public const uint MaxWindowChunks = 8;

    /// <summary>16 MiB maximum uncommitted in-flight byte window.</summary>
    public const uint MaxWindowBytes = 16_777_216;

    /// <summary>SHA-256 digest length in bytes.</summary>
    public const int DigestBytes = 32;

    /// <summary>32 KiB maximum UTF-8 text handoff payload.</summary>
    public const int MaxTextBytes = 32_768;

    /// <summary>In-app text offer expiry in seconds (system clipboard is never auto-cleared).</summary>
    public const int TextOfferTtlSeconds = 60;

    /// <summary>Retained committed receipts per peer before eviction.</summary>
    public const int ReceiptRetentionCount = 500;

    /// <summary>Maximum automatic reconnect attempts per disconnect episode across the app.</summary>
    public const int MaxReconnectAttempts = 4;

    /// <summary>Payload-progress stall timeout in seconds (independent of Ping/Pong).</summary>
    public const int StalledStreamTimeoutSeconds = 30;

    /// <summary>Default bounded page size for folder browsing.</summary>
    public const uint MaxBrowsePageSize = 200;

    /// <summary>Lowercase hex SHA-256 digest of the empty byte sequence.</summary>
    public const string EmptySha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// <summary>Neutral TLS certificate common name (zero personal fields on TLS 1.2 wire).</summary>
    public const string NeutralCertificateCommonName = "silentbridge-device";

    /// <summary>Envelope wire field tags mirroring proto/bridge.proto verbatim.</summary>
    public static class EnvelopeFieldTags
    {
        public const int ProtocolMajor = 1;
        public const int ProtocolMinor = 2;
        public const int StreamId = 3;
        public const int SeqNo = 4;

        // Control family (10..18)
        public const int Hello = 10;
        public const int HelloAck = 11;
        public const int Ping = 12;
        public const int Pong = 13;
        public const int Error = 14;
        public const int Goodbye = 15;
        public const int PeerSleeping = 16;
        public const int RevokeNotice = 17;
        public const int DeskModeState = 18;

        // Pairing family (20..23)
        public const int PairRequest = 20;
        public const int PairChallenge = 21;
        public const int PairConfirm = 22;
        public const int PairResult = 23;

        // File transfer family (30..39)
        public const int Offer = 30;
        public const int OfferReply = 31;
        public const int ChunkData = 32;
        public const int ChunkAck = 33;
        public const int Finish = 34;
        public const int StatusQuery = 35;
        public const int StatusReply = 36;
        public const int Cancel = 37;
        public const int CancelReply = 38;
        public const int Receipt = 39;

        // Browse family - G4 (40..44)
        public const int BrowseListRequest = 40;
        public const int BrowseListResponse = 41;
        public const int BrowseOpenRequest = 42;
        public const int BrowseOpenResponse = 43;
        public const int BrowseGrantRevoked = 44;

        // Text handoff family - G5 (50..51)
        public const int TextOffer = 50;
        public const int TextAck = 51;

        // Remote control family - G6 (60..65)
        public const int ControlSessionRequest = 60;
        public const int ControlSessionResponse = 61;
        public const int ControlDiscreteCommand = 62;
        public const int ControlContinuousInput = 63;
        public const int ControlStop = 64;
        public const int ControlStatus = 65;
    }

    /// <summary>
    /// Standalone G0 probe reference constants (NEVER mixed onto production Envelope sessions).
    /// </summary>
    public static class G0ProbeReference
    {
        public const byte TagHello = 1;
        public const byte TagFixtureChunk = 2;
        public const byte TagFixtureDone = 3;
        public const byte TagVerifyOk = 4;
        public const byte TagError = 5;
        public const byte TagStop = 6;

        public const ulong SeedStorage = 0x517EB21D6E000001UL;
        public const ulong SeedClientToServer = 0x1111222233334444UL;
        public const ulong SeedServerToClient = 0x5555666677778888UL;
    }
}
