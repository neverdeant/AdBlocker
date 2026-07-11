package com.adblocker.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.adblocker.app.R
import com.adblocker.app.data.BlocklistManager
import com.adblocker.app.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

class AdBlockVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var running = false
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private lateinit var blocklistManager: BlocklistManager
    private lateinit var trafficForwarder: TrafficForwarder

    // Múltiples hilos escriben a la interfaz VPN (el loop principal para DNS,
    // y el hilo del Selector de TrafficForwarder para TCP/UDP), por eso
    // centralizamos y sincronizamos todas las escrituras acá.
    private var output: FileOutputStream? = null
    private val outputLock = Any()

    private fun writeToDevice(packet: ByteArray) {
        synchronized(outputLock) {
            try {
                output?.write(packet)
            } catch (_: IOException) {
                // Interfaz cerrada (VPN detenida mientras un hilo intentaba escribir); se ignora.
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        blocklistManager = BlocklistManager.getInstance(applicationContext)
        trafficForwarder = TrafficForwarder(this) { packet -> writeToDevice(packet) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (running) return
        running = true

        startForeground(NOTIFICATION_ID, buildNotification())

        serviceScope.launch {
            blocklistManager.loadFromAssets()
            establishVpnInterface()
            runPacketLoop()
        }
    }

    private fun establishVpnInterface() {
        val builder = Builder()
            .setSession("AdBlocker")
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS)
            .addRoute("0.0.0.0", 0) // captura todo el tráfico IPv4
            .setMtu(1500)
            .setBlocking(true)

        vpnInterface = builder.establish()
    }

    /**
     * Loop principal: lee paquetes IP crudos de la interfaz VPN.
     * - Si es una consulta DNS a un dominio bloqueado, respondemos localmente con 0.0.0.0
     *   sin reenviar nada a internet (bloqueo instantáneo, cero latencia extra).
     * - Si es una consulta DNS permitida, la reenviamos a un DNS real (1.1.1.1) mediante
     *   un socket UDP protegido (protect()) para evitar loop de la propia VPN.
     * - Cualquier otro paquete (TCP normal, UDP no-DNS como QUIC/STUN) se delega a
     *   `TrafficForwarder`, que mantiene su propio hilo con un Selector NIO y actúa
     *   como NAT en espacio de usuario hacia destinos reales en internet.
     */
    private suspend fun runPacketLoop() {
        val iface = vpnInterface ?: return
        val input = FileInputStream(iface.fileDescriptor)
        output = FileOutputStream(iface.fileDescriptor)
        val buffer = ByteArray(32767)

        val dnsForwarder = DnsForwarder(this)
        trafficForwarder.start()

        while (running) {
            try {
                val length = input.read(buffer)
                if (length <= 0) continue

                val query = DnsPacketParser.parseDnsQuery(buffer, length)
                if (query != null) {
                    if (blocklistManager.isBlocked(query.domain)) {
                        val response = DnsPacketParser.buildBlockedResponse(query)
                        writeToDevice(response)
                        blocklistManager.logBlock(query.domain)
                    } else {
                        // Reenvía la consulta real y escribe la respuesta de vuelta al túnel
                        dnsForwarder.forward(buffer, length, query) { responsePacket ->
                            writeToDevice(responsePacket)
                        }
                    }
                } else {
                    // No es una consulta DNS: puede ser TCP normal o UDP no-DNS (QUIC, STUN, etc.)
                    trafficForwarder.onDevicePacket(buffer.copyOf(length), length)
                }
            } catch (e: IOException) {
                if (running) e.printStackTrace()
            }
        }
    }

    private fun stopVpn() {
        running = false
        trafficForwarder.stop()
        vpnInterface?.close()
        vpnInterface = null
        output = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val channelId = "adblock_vpn_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId, "Bloqueo de anuncios activo", NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }

        val pendingIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, channelId)
            .setContentTitle("AdBlocker activo")
            .setContentText("Filtrando anuncios en segundo plano")
            .setSmallIcon(R.drawable.ic_shield)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_STOP = "com.adblocker.app.STOP"
        private const val NOTIFICATION_ID = 1
        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_DNS = "10.0.0.1"
    }
}

private fun CoroutineScope.cancel() {
    (coroutineContext[Job])?.cancel()
}
