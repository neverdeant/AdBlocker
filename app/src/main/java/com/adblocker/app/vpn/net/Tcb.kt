package com.adblocker.app.vpn.net

import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap

enum class TcbStatus { SYN_SENT, SYN_RECEIVED, ESTABLISHED, CLOSE_WAIT, LAST_ACK, CLOSING }

/**
 * Representa una conexión TCP individual entre el dispositivo (cliente detrás de la VPN)
 * y un destino real en internet. Traduce entre los segmentos TCP crudos que llegan por
 * el túnel y un `SocketChannel` real conectado al servidor de destino.
 *
 * Simplificación deliberada del MVP: no hay retransmisión, ventana deslizante real,
 * ni reordenamiento de segmentos fuera de orden — se asume una red móvil razonablemente
 * confiable donde los segmentos llegan en orden. Suficiente para navegación normal;
 * no reemplaza un stack TCP completo tipo lwIP.
 */
class Tcb(
    val key: String,
    val channel: SocketChannel,
    val clientIp: ByteArray,
    val remoteIp: ByteArray,
    val clientPort: Int,
    val remotePort: Int,
    var mySequenceNum: Long,      // secuencia que nosotros (lado servidor simulado) enviamos al cliente
    var theirSequenceNum: Long,   // última secuencia recibida del cliente
    var myAcknowledgementNum: Long,
    var status: TcbStatus
) {
    companion object {
        private val table = ConcurrentHashMap<String, Tcb>()

        fun makeKey(clientIp: ByteArray, clientPort: Int, remoteIp: ByteArray, remotePort: Int): String {
            val c = clientIp.joinToString(".") { (it.toInt() and 0xFF).toString() }
            val r = remoteIp.joinToString(".") { (it.toInt() and 0xFF).toString() }
            return "$c:$clientPort-$r:$remotePort"
        }

        fun get(key: String): Tcb? = table[key]
        fun put(tcb: Tcb) { table[tcb.key] = tcb }
        fun remove(key: String) { table.remove(key) }
        fun all(): Collection<Tcb> = table.values
    }

    fun close() {
        try { channel.close() } catch (_: Exception) {}
        remove(key)
    }
}
