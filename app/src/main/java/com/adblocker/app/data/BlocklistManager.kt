package com.adblocker.app.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/**
 * Mantiene el set de dominios bloqueados completamente en memoria (ConcurrentHashMap
 * usado como set) para que el hilo que procesa paquetes VPN pueda hacer lookups O(1)
 * sin tocar disco ni la base de datos en el hot path.
 */
class BlocklistManager private constructor(private val context: Context) {

    // Set en memoria: lo único que consulta el hilo de paquetes en tiempo real.
    private val blockedDomains = ConcurrentHashMap.newKeySet<String>()

    val size: Int get() = blockedDomains.size

    fun isBlocked(domain: String): Boolean {
        // Chequea el dominio exacto y también sus dominios padre (ej: sub.ads.com -> ads.com)
        var d = domain
        while (true) {
            if (blockedDomains.contains(d)) return true
            val dotIndex = d.indexOf('.')
            if (dotIndex == -1) break
            d = d.substring(dotIndex + 1)
        }
        return false
    }

    /** Carga inicial desde la blocklist empaquetada en assets/blocklist.txt */
    suspend fun loadFromAssets() = withContext(Dispatchers.IO) {
        val db = AppDatabase.getInstance(context)
        val existing = db.blockedDomainDao().getAllDomains()
        if (existing.isNotEmpty()) {
            blockedDomains.addAll(existing)
            return@withContext
        }

        val domains = mutableListOf<BlockedDomainEntity>()
        context.assets.open("blocklist.txt").bufferedReader().useLines { lines ->
            lines.forEach { line ->
                val domain = parseHostsLine(line)
                if (domain != null) {
                    domains.add(BlockedDomainEntity(domain = domain, source = "default"))
                }
            }
        }
        db.blockedDomainDao().insertAll(domains)
        blockedDomains.addAll(domains.map { it.domain })
    }

    /** Descarga y reemplaza la blocklist "default" desde una URL remota (formato hosts). */
    suspend fun updateFromUrl(url: String): Int = withContext(Dispatchers.IO) {
        val newDomains = mutableSetOf<String>()
        URL(url).openStream().bufferedReader().useLines { lines ->
            lines.forEach { line ->
                parseHostsLine(line)?.let { newDomains.add(it) }
            }
        }
        if (newDomains.isEmpty()) return@withContext 0

        val db = AppDatabase.getInstance(context)
        db.blockedDomainDao().clearBySource("default")
        db.blockedDomainDao().insertAll(newDomains.map { BlockedDomainEntity(domain = it, source = "default") })

        blockedDomains.clear()
        blockedDomains.addAll(newDomains)
        newDomains.size
    }

    suspend fun addCustomDomain(domain: String) = withContext(Dispatchers.IO) {
        val clean = domain.trim().lowercase()
        AppDatabase.getInstance(context).blockedDomainDao()
            .insertAll(listOf(BlockedDomainEntity(domain = clean, source = "custom")))
        blockedDomains.add(clean)
    }

    suspend fun logBlock(domain: String) = withContext(Dispatchers.IO) {
        AppDatabase.getInstance(context).blockedDomainDao()
            .logBlockEvent(BlockEventEntity(domain = domain))
    }

    /**
     * Parsea una línea estilo hosts file: "0.0.0.0 ads.example.com" o "127.0.0.1 ads.example.com"
     * También soporta formato de una sola columna: "ads.example.com"
     * Ignora comentarios (#) y líneas de localhost.
     */
    private fun parseHostsLine(rawLine: String): String? {
        val line = rawLine.substringBefore('#').trim()
        if (line.isEmpty()) return null

        val parts = line.split(Regex("\\s+"))
        val domain = when (parts.size) {
            1 -> parts[0]
            else -> parts.getOrNull(1) ?: return null
        }.lowercase()

        if (domain.isEmpty() || domain == "localhost" || domain == "0.0.0.0") return null
        return domain
    }

    companion object {
        @Volatile private var INSTANCE: BlocklistManager? = null

        fun getInstance(context: Context): BlocklistManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: BlocklistManager(context.applicationContext).also { INSTANCE = it }
            }
        }
    }
}
