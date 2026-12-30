package dev.silentbridge.share

import android.content.ClipData
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import dev.silentbridge.R
import dev.silentbridge.transfer.Source

data class SharedItemPreview(
    val uriString: String,
    val sanitizedDisplayName: String,
    val sanitizedMimeType: String,
)

/**
 * Native Sharesheet entrypoint handling ACTION_SEND and ACTION_SEND_MULTIPLE (G3 3.1, F08, F14).
 *
 * - Treats externally supplied names, subjects, and MIME types as untrusted.
 * - Preserves temporary read URI grants only via explicit ClipData handoff to the active worker
 *   (never assumes permanent grants).
 * - Shows a lightweight preview with zero whole-file reads and zero background wake/polling.
 */
class ShareActivity : AppCompatActivity() {

    private lateinit var summaryText: TextView
    private lateinit var peerStatusText: TextView
    private var previews: List<SharedItemPreview> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        previews = extractSharedPreviews(intent)

        val paddingPx = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            id = R.id.sb_share_root
            orientation = LinearLayout.VERTICAL
            setPadding(paddingPx, paddingPx, paddingPx, paddingPx)
            contentDescription = A11Y_ROOT
        }

        val title = TextView(this).apply {
            text = getString(R.string.g3_share_title)
            textSize = 20f
        }
        root.addView(title)

        summaryText = TextView(this).apply {
            id = R.id.sb_share_summary
            contentDescription = A11Y_SUMMARY
            text = formatSummary(previews)
        }
        root.addView(summaryText)

        peerStatusText = TextView(this).apply {
            id = R.id.sb_share_peer_status
            contentDescription = A11Y_PEER_STATUS
            text = getString(R.string.g3_share_peer_unavailable)
        }
        root.addView(peerStatusText)

        root.addView(
            Button(this).apply {
                id = R.id.sb_share_btn_send
                text = getString(R.string.g3_share_send)
                contentDescription = A11Y_SEND
                isEnabled = false // Activated once a paired session is live.
            },
        )

        root.addView(
            Button(this).apply {
                id = R.id.sb_share_btn_cancel
                text = getString(R.string.g3_share_cancel)
                contentDescription = A11Y_CANCEL
                setOnClickListener { finish() }
            },
        )

        setContentView(root)
    }

    private fun extractSharedPreviews(incoming: Intent?): List<SharedItemPreview> {
        if (incoming == null) return emptyList()
        val safeMime = OffersManager.sanitizeMimeType(incoming.type)
        val rawSubject = incoming.getStringExtra(Intent.EXTRA_SUBJECT)
            ?: incoming.getStringExtra(Intent.EXTRA_TITLE)
            ?: "shared_item"
        val cleanName = Source.sanitizeDisplayName(rawSubject).ifEmpty { "shared_item" }

        return when (incoming.action) {
            Intent.ACTION_SEND -> {
                val uri = getParcelableUri(incoming, Intent.EXTRA_STREAM) ?: return emptyList()
                listOf(SharedItemPreview(uri.toString(), cleanName, safeMime))
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris = getParcelableUriList(incoming, Intent.EXTRA_STREAM)
                uris.mapIndexed { idx, uri ->
                    SharedItemPreview(uri.toString(), "${cleanName}_${idx + 1}", safeMime)
                }
            }
            else -> emptyList()
        }
    }

    private fun getParcelableUri(intent: Intent, key: String): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(key)
        }

    private fun getParcelableUriList(intent: Intent, key: String): List<Uri> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, Uri::class.java) ?: emptyList()
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra(key) ?: emptyList()
        }

    private fun formatSummary(items: List<SharedItemPreview>): String =
        if (items.isEmpty()) {
            "No supported items selected"
        } else if (items.size == 1) {
            "${items[0].sanitizedDisplayName} (${items[0].sanitizedMimeType})"
        } else {
            "${items.size} items selected (${items.first().sanitizedDisplayName}, ...)"
        }

    companion object {
        const val A11Y_ROOT = "silentbridge.share.root"
        const val A11Y_SUMMARY = "silentbridge.share.summary"
        const val A11Y_PEER_STATUS = "silentbridge.share.peer_status"
        const val A11Y_SEND = "silentbridge.share.send"
        const val A11Y_CANCEL = "silentbridge.share.cancel"

        /**
         * Packs temporary read URIs into ClipData for handoff to an active UIDT/worker job
         * (API 34+ JobInfo.Builder.setClipData, F08).
         */
        fun buildWorkerClipData(uris: List<Uri>, label: String = "silentbridge.share"): ClipData? {
            if (uris.isEmpty()) return null
            val clip = ClipData.newRawUri(label, uris.first())
            for (i in 1 until uris.size) {
                clip.addItem(ClipData.Item(uris[i]))
            }
            return clip
        }
    }
}
