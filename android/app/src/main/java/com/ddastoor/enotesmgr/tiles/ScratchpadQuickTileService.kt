package com.ddastoor.enotesmgr.tiles

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.R
import com.ddastoor.enotesmgr.core.share.ShareIntentParser

/**
 * Android Quick Settings Tile (#4) launching eNotesMgr directly into Quick Scratchpad.
 *
 * Security invariants:
 * - Always reports [Tile.STATE_INACTIVE] so vault lock/unlock state is NEVER leaked on the lock screen.
 * - Routes through [MainActivity] with [ACTION_OPEN_SCRATCHPAD], honoring the user's configured
 *   Unlock Method before opening Scratchpad.
 */
class ScratchpadQuickTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            label = getString(R.string.tile_scratchpad_label)
            state = Tile.STATE_INACTIVE
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        val intent = buildLaunchIntent(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                REQUEST_CODE_SCRATCHPAD_TILE,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            startActivityAndCollapsePreApi34(intent)
        }
    }

    @Suppress("DEPRECATION")
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun startActivityAndCollapsePreApi34(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    companion object {
        const val ACTION_OPEN_SCRATCHPAD: String = ShareIntentParser.ACTION_SHORTCUT_QUICK_SCRATCHPAD
        private const val REQUEST_CODE_SCRATCHPAD_TILE: Int = 4201

        fun buildLaunchIntent(context: Context): Intent =
            Intent(context, MainActivity::class.java).apply {
                action = ACTION_OPEN_SCRATCHPAD
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
            }
    }
}
