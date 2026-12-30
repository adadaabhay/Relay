package dev.silentbridge.share

import dev.silentbridge.transfer.VisibilityMode

data class InboxLifetimeNotice(
    val visibilityMode: VisibilityMode,
    val survivesUninstall: Boolean,
    val exportRecommended: Boolean,
    val userMessage: String,
)

/**
 * Surfaces honest Android inbox lifetime & Export guidance (G7, F12, F18).
 * Required because Android can uninstall the app without invoking any callback.
 */
object InboxExportGuide {

    fun noticeFor(mode: VisibilityMode): InboxLifetimeNotice = when (mode) {
        VisibilityMode.APP_PRIVATE -> InboxLifetimeNotice(
            visibilityMode = mode,
            survivesUninstall = false,
            exportRecommended = true,
            userMessage = "Files in app-private storage are deleted if SilentBridge is uninstalled. Export important files first.",
        )
        VisibilityMode.MEDIA_STORE_PENDING -> InboxLifetimeNotice(
            visibilityMode = mode,
            survivesUninstall = true,
            exportRecommended = false,
            userMessage = "Published MediaStore files remain after uninstall. Unfinished pending items expire automatically if not completed.",
        )
    }
}
