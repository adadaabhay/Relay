package dev.silentbridge.share

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.silentbridge.MainActivity

/**
 * Optional, non-invasive Quick Settings tile launching a focused panel for deliberate
 * text handoff (G5 5.1, F16). Disabled unless explicitly added by the user; never reads
 * clipboard while locked or in the background.
 */
class TextHandoffTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            state = if (isLocked) Tile.STATE_UNAVAILABLE else Tile.STATE_INACTIVE
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            // Respect lock state: never read clipboard or open sensitive content while locked.
            return
        }
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra(EXTRA_LAUNCH_TEXT_HANDOFF, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            launchLegacy(intent)
        }
    }

    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun launchLegacy(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    companion object {
        const val EXTRA_LAUNCH_TEXT_HANDOFF = "dev.silentbridge.extra.LAUNCH_TEXT_HANDOFF"
    }
}
