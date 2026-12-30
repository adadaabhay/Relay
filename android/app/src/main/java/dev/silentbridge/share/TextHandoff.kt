package dev.silentbridge.share

import android.content.ClipData
import android.content.ClipDescription
import android.os.Build
import android.os.PersistableBundle
import dev.silentbridge.protocol.BridgeConstants
import dev.silentbridge.protocol.ErrorCode
import dev.silentbridge.protocol.TextOffer
import java.nio.charset.StandardCharsets

data class ActiveTextOffer(
    val textId: String,
    private val utf8Text: ByteArray,
    val createdAtUtcMs: Long,
    val expiresAtUtcMs: Long,
    val markedSensitive: Boolean,
) {
    val byteLength: Int
        get() = utf8Text.size

    internal fun copyBytes(): ByteArray = utf8Text.copyOf()

    // F16: Never leak text content in toString(), logs, queues, or crash dumps.
    override fun toString(): String =
        "ActiveTextOffer(textId=$textId, byteLength=${utf8Text.size}, " +
            "createdAtUtcMs=$createdAtUtcMs, expiresAtUtcMs=$expiresAtUtcMs, markedSensitive=$markedSensitive)"
}

sealed interface TextCreateResult {
    data class Created(val offer: TextOffer) : TextCreateResult
    data class Rejected(val errorCode: ErrorCode, val detail: String) : TextCreateResult
}

sealed interface TextReceiveResult {
    data class Accepted(val textId: String, val byteLength: Int, val markedSensitive: Boolean, val expiresAtUtcMs: Long) : TextReceiveResult
    data class Rejected(val errorCode: ErrorCode, val detail: String) : TextReceiveResult
}

sealed interface TextCopyResult {
    data class Copied(val text: String, val markedSensitive: Boolean) : TextCopyResult
    data class Rejected(val errorCode: ErrorCode, val detail: String) : TextCopyResult
}

/**
 * Deliberate, bounded, expiring text handoff manager (G5 5.1, F16).
 *
 * Guarantees:
 * - Enforces MAX_TEXT_BYTES = 32,768 (UTF-8) on BOTH send and receipt.
 * - Enforces TEXT_OFFER_TTL_SECONDS = 60 on BOTH receipt and explicit Copy use.
 * - Never reads clipboard in the background, when locked, or without window focus.
 * - Never auto-overwrites or auto-clears the OS system clipboard.
 * - Supports same-text recopy with distinct textIds.
 * - Never stores or logs raw text content in history or toString().
 */
class TextHandoffManager {
    private val activeOffers = LinkedHashMap<String, ActiveTextOffer>()

    val activeOfferCount: Int
        @Synchronized get() = activeOffers.size

    /** Never auto-clear OS system clipboard (F16). */
    fun shouldAutoClearSystemClipboard(): Boolean = false

    @Synchronized
    fun createOffer(
        textId: String,
        text: String,
        markedSensitive: Boolean,
        deviceLocked: Boolean,
        peerReachable: Boolean,
        nowUtcMs: Long,
    ): TextCreateResult {
        if (deviceLocked) {
            return TextCreateResult.Rejected(ErrorCode.ERROR_GRANT_DENIED, "cannot read or send text while locked")
        }
        if (!peerReachable) {
            return TextCreateResult.Rejected(ErrorCode.ERROR_EXPIRED, "peer offline; text offer not queued")
        }
        if (textId.isBlank()) {
            return TextCreateResult.Rejected(ErrorCode.ERROR_INVALID_FRAME, "textId must not be blank")
        }
        val utf8 = text.toByteArray(StandardCharsets.UTF_8)
        if (utf8.size > BridgeConstants.MAX_TEXT_BYTES) {
            return TextCreateResult.Rejected(
                ErrorCode.ERROR_QUOTA_EXCEEDED,
                "text size ${utf8.size} exceeds MAX_TEXT_BYTES (${BridgeConstants.MAX_TEXT_BYTES})",
            )
        }
        val expiresAt = nowUtcMs + BridgeConstants.TEXT_OFFER_TTL_SECONDS * 1_000L
        return TextCreateResult.Created(
            TextOffer(
                textId = textId,
                utf8Text = utf8,
                createdAtUtcMs = nowUtcMs.toULong(),
                expiresAtUtcMs = expiresAt.toULong(),
                markedSensitive = markedSensitive,
            ),
        )
    }

    @Synchronized
    fun receiveOffer(
        offer: TextOffer,
        deviceLocked: Boolean,
        nowUtcMs: Long,
    ): TextReceiveResult {
        if (deviceLocked) {
            return TextReceiveResult.Rejected(ErrorCode.ERROR_GRANT_DENIED, "device locked")
        }
        if (offer.utf8Text.size > BridgeConstants.MAX_TEXT_BYTES) {
            return TextReceiveResult.Rejected(
                ErrorCode.ERROR_QUOTA_EXCEEDED,
                "received text exceeds MAX_TEXT_BYTES (${offer.utf8Text.size})",
            )
        }
        val expiresAt = offer.expiresAtUtcMs.toLong()
        if (nowUtcMs >= expiresAt) {
            return TextReceiveResult.Rejected(ErrorCode.ERROR_EXPIRED, "text offer expired on receipt")
        }
        val maxAllowedExpiry = nowUtcMs + BridgeConstants.TEXT_OFFER_TTL_SECONDS * 1_000L
        val effectiveExpiry = minOf(expiresAt, maxAllowedExpiry)

        // Same-text recopy with a distinct textId replaces nothing silently and stores no history after expiry.
        activeOffers[offer.textId] = ActiveTextOffer(
            textId = offer.textId,
            utf8Text = offer.utf8Text.copyOf(),
            createdAtUtcMs = offer.createdAtUtcMs.toLong(),
            expiresAtUtcMs = effectiveExpiry,
            markedSensitive = offer.markedSensitive,
        )
        return TextReceiveResult.Accepted(offer.textId, offer.utf8Text.size, offer.markedSensitive, effectiveExpiry)
    }

    /**
     * Explicit recipient Copy action — re-checks unlock, window focus, and 60s expiry at use time.
     */
    @Synchronized
    fun copyOfferExplicitly(
        textId: String,
        userTriggered: Boolean,
        deviceLocked: Boolean,
        hasWindowFocus: Boolean,
        nowUtcMs: Long,
    ): TextCopyResult {
        if (!userTriggered) {
            return TextCopyResult.Rejected(ErrorCode.ERROR_GRANT_DENIED, "explicit recipient Copy action required")
        }
        if (deviceLocked || !hasWindowFocus) {
            return TextCopyResult.Rejected(ErrorCode.ERROR_GRANT_DENIED, "requires unlocked focused window")
        }
        val record = activeOffers[textId]
            ?: return TextCopyResult.Rejected(ErrorCode.ERROR_EXPIRED, "text offer not found or expired")
        if (nowUtcMs >= record.expiresAtUtcMs) {
            activeOffers.remove(textId)
            return TextCopyResult.Rejected(ErrorCode.ERROR_EXPIRED, "text offer expired")
        }
        val text = String(record.copyBytes(), StandardCharsets.UTF_8)
        return TextCopyResult.Copied(text, record.markedSensitive)
    }

    @Synchronized
    fun pruneExpired(nowUtcMs: Long): Int {
        val expiredIds = activeOffers.values.filter { nowUtcMs >= it.expiresAtUtcMs }.map { it.textId }
        for (id in expiredIds) {
            activeOffers.remove(id)
        }
        return expiredIds.size
    }

    /** Immediately clears all in-app text offers (called on Desk mode stop/expiry/lock/background). */
    @Synchronized
    fun expireAll() {
        activeOffers.clear()
    }

    companion object {
        /**
         * Builds Android ClipData propagating sensitive-content metadata on API 33+ (F16).
         */
        fun buildClipData(label: String, text: String, markedSensitive: Boolean): ClipData {
            val clip = ClipData.newPlainText(label, text)
            if (markedSensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            return clip
        }
    }
}
