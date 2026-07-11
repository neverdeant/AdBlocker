package com.adblocker.app.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.adblocker.app.data.BlocklistManager

/**
 * Actualiza la blocklist "default" descargando una lista de dominios de ads/tracking
 * mantenida por la comunidad (formato hosts). Se ejecuta periódicamente vía WorkManager.
 */
class BlocklistUpdateWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        return try {
            val manager = BlocklistManager.getInstance(applicationContext)
            val count = manager.updateFromUrl(BLOCKLIST_URL)
            if (count > 0) Result.success() else Result.retry()
        } catch (e: Exception) {
            Result.retry()
        }
    }

    companion object {
        // Lista pública mantenida por StevenBlack (hosts de ads/malware/tracking)
        const val BLOCKLIST_URL =
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
        const val WORK_NAME = "blocklist_update"
    }
}
