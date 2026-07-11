package com.adblocker.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.adblocker.app.vpn.AdBlockVpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            val prefs = context.getSharedPreferences("adblocker_prefs", Context.MODE_PRIVATE)
            val wasActive = prefs.getBoolean("vpn_active", false)
            if (wasActive) {
                val serviceIntent = Intent(context, AdBlockVpnService::class.java)
                ContextCompat.startForegroundService(context, serviceIntent)
            }
        }
    }
}
