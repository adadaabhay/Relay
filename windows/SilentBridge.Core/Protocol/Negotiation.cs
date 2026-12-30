namespace SilentBridge.Core.Protocol;

public abstract record NegotiationResult
{
    public sealed record AgreedSession(
        uint AgreedMajor,
        uint AgreedMinor,
        IReadOnlyList<CapabilityFlag> AgreedCapabilities,
        uint AgreedChunkBytes,
        uint AgreedWindowBytes,
        bool EnrollmentOnly
    ) : NegotiationResult;

    public sealed record Incompatible(
        IncompatibleReason Reason,
        string Detail
    ) : NegotiationResult;
}

/// <summary>
/// Version, capability, and limit negotiation per <c>plan.md#wire-contract</c> §2.3.
/// </summary>
public static class Negotiation
{
    public static NegotiationResult Negotiate(Hello local, Hello peer)
    {
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(peer);

        // 1. Major mismatch is strictly incompatible.
        if (local.ProtocolMajor != peer.ProtocolMajor)
        {
            return new NegotiationResult.Incompatible(
                IncompatibleReason.IncompatibleMajorMismatch,
                $"Major version mismatch: local={local.ProtocolMajor}, peer={peer.ProtocolMajor}.");
        }

        // 2. Agreed minor clamps to older peer.
        uint agreedMinor = Math.Min(local.ProtocolMinor, peer.ProtocolMinor);

        // 3. Intersect known non-unspecified capabilities; CAP_FILE_TRANSFER is mandatory.
        var localSet = new HashSet<CapabilityFlag>(local.Capabilities.Where(c => c != CapabilityFlag.CapUnspecified));
        var peerSet = new HashSet<CapabilityFlag>(peer.Capabilities.Where(c => c != CapabilityFlag.CapUnspecified));
        var agreedCaps = localSet.Intersect(peerSet).OrderBy(c => (int)c).ToArray();

        if (!agreedCaps.Contains(CapabilityFlag.CapFileTransfer))
        {
            return new NegotiationResult.Incompatible(
                IncompatibleReason.IncompatibleMissingRequiredCapability,
                "Required capability CAP_FILE_TRANSFER is missing on local or peer.");
        }

        // 4. Validate chunk and window limits on both sides and the negotiated minimum.
        if (!AreLimitsValid(local.MaxChunkBytes, local.MaxWindowBytes))
        {
            return new NegotiationResult.Incompatible(
                IncompatibleReason.IncompatibleInvalidLimits,
                $"Local limits out of bounds: chunk={local.MaxChunkBytes}, window={local.MaxWindowBytes}.");
        }

        if (!AreLimitsValid(peer.MaxChunkBytes, peer.MaxWindowBytes))
        {
            return new NegotiationResult.Incompatible(
                IncompatibleReason.IncompatibleInvalidLimits,
                $"Peer limits out of bounds: chunk={peer.MaxChunkBytes}, window={peer.MaxWindowBytes}.");
        }

        uint agreedChunk = Math.Min(local.MaxChunkBytes, peer.MaxChunkBytes);
        uint agreedWindow = Math.Min(local.MaxWindowBytes, peer.MaxWindowBytes);

        if (!AreLimitsValid(agreedChunk, agreedWindow))
        {
            return new NegotiationResult.Incompatible(
                IncompatibleReason.IncompatibleInvalidLimits,
                $"Negotiated limits out of bounds: chunk={agreedChunk}, window={agreedWindow}.");
        }

        bool enrollmentOnly = local.EnrollmentOnly || peer.EnrollmentOnly;
        return new NegotiationResult.AgreedSession(
            local.ProtocolMajor,
            agreedMinor,
            agreedCaps,
            agreedChunk,
            agreedWindow,
            enrollmentOnly);
    }

    public static HelloAck ToHelloAck(NegotiationResult result) => result switch
    {
        NegotiationResult.AgreedSession agreed => new HelloAck(
            Accepted: true,
            AgreedMajor: agreed.AgreedMajor,
            AgreedMinor: agreed.AgreedMinor,
            AgreedCapabilities: agreed.AgreedCapabilities,
            AgreedChunkBytes: agreed.AgreedChunkBytes,
            AgreedWindowBytes: agreed.AgreedWindowBytes,
            IncompatibleReason: IncompatibleReason.IncompatibleReasonUnspecified,
            Detail: string.Empty),
        NegotiationResult.Incompatible incompat => new HelloAck(
            Accepted: false,
            AgreedMajor: 0,
            AgreedMinor: 0,
            AgreedCapabilities: [],
            AgreedChunkBytes: 0,
            AgreedWindowBytes: 0,
            IncompatibleReason: incompat.Reason,
            Detail: incompat.Detail),
        _ => throw new ArgumentOutOfRangeException(nameof(result)),
    };

    private static bool AreLimitsValid(uint maxChunkBytes, uint maxWindowBytes)
    {
        if (maxChunkBytes == 0 || maxChunkBytes > BridgeConstants.DefaultChunkBytes)
        {
            return false;
        }
        if (maxWindowBytes < maxChunkBytes || maxWindowBytes > BridgeConstants.MaxWindowBytes)
        {
            return false;
        }
        return true;
    }
}
