package com.ddastoor.enotesmgr.tiles

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.R

/**
 * Android Quick Settings Tile (#4) that immediately zeroizes and locks eNotesMgr in RAM.
 *
 * Security invariant: always reports [Tile.STATE_INACTIVE] and displays zero sensitive details
 * on the lock screen or notification shade.
 */
class LockVaultQuickTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            label = getString(R.string.tile_lock_vault_label)
            state = Tile.STATE_INACTIVE
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        (application as? ENotesMgrApp)?.container?.lockVaultNow()
        qsTile?.apply {
            label = getString(R.string.tile_lock_vault_label)
            state = Tile.STATE_INACTIVE
            updateTile()
        }
        Toast.makeText(applicationContext, "eNotesMgr locked", Toast.LENGTH_SHORT).show()
    }
}
