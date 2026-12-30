package dev.silentbridge.protocol

/**
 * Pure version and capability negotiation (plan.md#2.3).
 *
 * negotiate(local, peer) -> AgreedSession | Incompatible
 */
sealed interface NegotiationResult {
    data class AgreedSession(
        val agreedMajor: UInt,
        val agreedMinor: UInt,
        val agreedCapabilities: Set<CapabilityFlag>,
        val agreedChunkBytes: UInt,
        val agreedWindowBytes: UInt,
    ) : NegotiationResult

    data class Incompatible(
        val reason: IncompatibleReason,
        val detail: String,
    ) : NegotiationResult
}

object Negotiation {

    fun negotiate(local: Hello, peer: Hello): NegotiationResult {
        if (local.protocolMajor != peer.protocolMajor) {
            return NegotiationResult.Incompatible(
                reason = IncompatibleReason.INCOMPATIBLE_MAJOR_MISMATCH,
                detail = "major mismatch: local=${local.protocolMajor} peer=${peer.protocolMajor}",
            )
        }

        val agreedMinor = minOf(local.protocolMinor, peer.protocolMinor)
        val localCaps = local.capabilities.toSet()
        val peerCaps = peer.capabilities.toSet()
        val agreedCaps = localCaps.intersect(peerCaps)
            .filter { it != CapabilityFlag.CAP_UNSPECIFIED }
            .toSet()

        if (CapabilityFlag.CAP_FILE_TRANSFER !in agreedCaps) {
            return NegotiationResult.Incompatible(
                reason = IncompatibleReason.INCOMPATIBLE_MISSING_REQUIRED_CAPABILITY,
                detail = "missing required capability CAP_FILE_TRANSFER",
            )
        }

        val maxChunkCap = BridgeConstants.DEFAULT_CHUNK_BYTES.toUInt()
        val maxWindowCap = BridgeConstants.MAX_WINDOW_BYTES.toUInt()
        val agreedChunk = minOf(local.maxChunkBytes, peer.maxChunkBytes)
        if (agreedChunk == 0u || agreedChunk > maxChunkCap) {
            return NegotiationResult.Incompatible(
                reason = IncompatibleReason.INCOMPATIBLE_INVALID_LIMITS,
                detail = "invalid agreed_chunk_bytes=$agreedChunk (allowed 1..$maxChunkCap)",
            )
        }

        val agreedWindow = minOf(local.maxWindowBytes, peer.maxWindowBytes)
        if (agreedWindow < agreedChunk || agreedWindow > maxWindowCap) {
            return NegotiationResult.Incompatible(
                reason = IncompatibleReason.INCOMPATIBLE_INVALID_LIMITS,
                detail = "invalid agreed_window_bytes=$agreedWindow (allowed $agreedChunk..$maxWindowCap)",
            )
        }

        return NegotiationResult.AgreedSession(
            agreedMajor = local.protocolMajor,
            agreedMinor = agreedMinor,
            agreedCapabilities = agreedCaps,
            agreedChunkBytes = agreedChunk,
            agreedWindowBytes = agreedWindow,
        )
    }
}
