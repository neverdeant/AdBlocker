package com.adblocker.app.vpn

import android.net.VpnService
import com.adblocker.app.vpn.net.IpProtocol
import com.adblocker.app.vpn.net.IpV4Header
import com.adblocker.app.vpn.net.PacketBuilder
import com.adblocker.app.vpn.net.Tcb
import com.adblocker.app.vpn.net.TcbStatus
import com.adblocker.app.vpn.net.TcpFlags
import com.adblocker.app.vpn.net.TcpHeader
import com.adblocker.app.vpn.net.UdpHeader
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.random.Random

/**
 * Reenvía tráfico TCP y UDP que NO es DNS (ya filtrado aparte por DnsPacketParser/DnsForwarder)
 * para que la VPN sea transparente: navegación, apps y streaming siguen funcionando con
 * normalidad mientras los anuncios ya quedaron cortados en la capa DNS.
 *
 * Actúa como un NAT de espacio de usuario: por cada conexión TCP nueva (SYN) o sesión UDP
 * nueva, abre un socket real hacia el destino (protegido con `VpnService.protect()` para
 * que ese tráfico no vuelva a entrar al túnel) y traduce los segmentos en ambas direcciones.
 *
 * Limitaciones deliberadas del MVP (ver README): sin retransmisión, sin ventana deslizante
 * real, sin reordenamiento de segmentos fuera de orden. Suficiente para tráfico normal de
 * navegación/apps sobre redes móviles razonablemente confiables.
 */
class TrafficForwarder(
    private val vpnService: VpnService,
    private val writeToDevice: (ByteArray) -> Unit
) {
    private val selector = Selector.open()
    private val pendingOps = ConcurrentLinkedQueue<Runnable>()
    private val udpSessions = ConcurrentHashMap<String, UdpSession>()
    @Volatile private var running = false
    private var thread: Thread? = null

    private data class UdpSession(
        val channel: DatagramChannel,
        val clientIp: ByteArray,
        val remoteIp: ByteArray,
        val clientPort: Int,
        val remotePort: Int,
        var lastUsed: Long
    )

    fun start() {
        running = true
        thread = Thread({ loop() }, "TrafficForwarder").apply { isDaemon = true; start() }
    }

    fun stop() {
        running = false
        selector.wakeup()
        Tcb.all().forEach { it.close() }
        udpSessions.values.forEach { runCatching { it.channel.close() } }
        udpSessions.clear()
    }

    /** Punto de entrada: llamado por el loop principal de lectura de la interfaz VPN. */
    fun onDevicePacket(packet: ByteArray, length: Int) {
        val ip = IpV4Header(packet, 0)
        when (ip.protocol) {
            IpProtocol.TCP -> handleTcpFromDevice(packet, length, ip)
            IpProtocol.UDP -> handleUdpFromDevice(packet, length, ip)
        }
    }

    // ---------------------------------------------------------------------
    // TCP
    // ---------------------------------------------------------------------

    private fun handleTcpFromDevice(packet: ByteArray, length: Int, ip: IpV4Header) {
        val tcp = TcpHeader(packet, ip.headerLength)
        val key = Tcb.makeKey(ip.sourceAddress, tcp.sourcePort, ip.destinationAddress, tcp.destinationPort)
        val payloadStart = tcp.headerEnd
        val payloadLength = length - payloadStart
        val payload = if (payloadLength > 0) packet.copyOfRange(payloadStart, payloadStart + payloadLength) else ByteArray(0)

        val existing = Tcb.get(key)

        if (tcp.hasFlag(TcpFlags.RST)) {
            existing?.close()
            return
        }

        if (existing == null) {
            if (tcp.hasFlag(TcpFlags.SYN) && !tcp.hasFlag(TcpFlags.ACK)) {
                openNewTcpConnection(key, ip, tcp)
            }
            // Si llega algo que no es SYN y no hay TCB, no hay nada que traducir: se ignora.
            return
        }

        when {
            tcp.hasFlag(TcpFlags.FIN) -> {
                existing.myAcknowledgementNum = tcp.sequenceNumber + 1
                // Cerramos ambos lados: suficiente para un proxy transparente en este MVP.
                val finAck = PacketBuilder.buildTcpPacket(
                    sourceIp = existing.remoteIp, destIp = existing.clientIp,
                    sourcePort = existing.remotePort, destPort = existing.clientPort,
                    seqNum = existing.mySequenceNum, ackNum = existing.myAcknowledgementNum,
                    flags = TcpFlags.FIN or TcpFlags.ACK, window = 65535
                )
                writeToDevice(finAck)
                existing.close()
            }
            payload.isNotEmpty() -> {
                pendingOps.add(Runnable {
                    try {
                        existing.channel.write(ByteBuffer.wrap(payload))
                    } catch (_: Exception) {
                        existing.close()
                        return@Runnable
                    }
                    existing.theirSequenceNum = tcp.sequenceNumber + payload.size
                    existing.myAcknowledgementNum = existing.theirSequenceNum
                    val ack = PacketBuilder.buildTcpPacket(
                        sourceIp = existing.remoteIp, destIp = existing.clientIp,
                        sourcePort = existing.remotePort, destPort = existing.clientPort,
                        seqNum = existing.mySequenceNum, ackNum = existing.myAcknowledgementNum,
                        flags = TcpFlags.ACK, window = 65535
                    )
                    writeToDevice(ack)
                })
                selector.wakeup()
            }
            existing.status == TcbStatus.SYN_RECEIVED -> {
                existing.status = TcbStatus.ESTABLISHED
            }
            // ACK puro sin datos en estado ESTABLISHED: no requiere acción (keepalive).
        }
    }

    private fun openNewTcpConnection(key: String, ip: IpV4Header, tcp: TcpHeader) {
        val destAddress = InetSocketAddress(
            ip.destinationAddress.joinToString(".") { (it.toInt() and 0xFF).toString() },
            tcp.destinationPort
        )

        val channel = try {
            SocketChannel.open().apply {
                configureBlocking(false)
                vpnService.protect(this.socket())
            }
        } catch (_: Exception) {
            return
        }

        val tcb = Tcb(
            key = key,
            channel = channel,
            clientIp = ip.sourceAddress,
            remoteIp = ip.destinationAddress,
            clientPort = tcp.sourcePort,
            remotePort = tcp.destinationPort,
            mySequenceNum = Random.nextLong(0, Int.MAX_VALUE.toLong()),
            theirSequenceNum = tcp.sequenceNumber,
            myAcknowledgementNum = tcp.sequenceNumber + 1,
            status = TcbStatus.SYN_SENT
        )
        Tcb.put(tcb)

        pendingOps.add(Runnable {
            try {
                channel.connect(destAddress)
                channel.register(selector, SelectionKey.OP_CONNECT, tcb)
            } catch (_: Exception) {
                tcb.close()
            }
        })
        selector.wakeup()
    }

    private fun finishTcpConnect(selKey: SelectionKey) {
        val tcb = selKey.attachment() as Tcb
        try {
            if (!tcb.channel.finishConnect()) return
        } catch (_: Exception) {
            tcb.close()
            return
        }

        tcb.status = TcbStatus.SYN_RECEIVED
        val synAck = PacketBuilder.buildTcpPacket(
            sourceIp = tcb.remoteIp, destIp = tcb.clientIp,
            sourcePort = tcb.remotePort, destPort = tcb.clientPort,
            seqNum = tcb.mySequenceNum, ackNum = tcb.myAcknowledgementNum,
            flags = TcpFlags.SYN or TcpFlags.ACK, window = 65535
        )
        tcb.mySequenceNum += 1
        writeToDevice(synAck)
        selKey.interestOps(SelectionKey.OP_READ)
    }

    private fun readFromRemoteTcp(selKey: SelectionKey) {
        val tcb = selKey.attachment() as Tcb
        val buffer = ByteBuffer.allocate(16384)
        val bytesRead = try {
            tcb.channel.read(buffer)
        } catch (_: Exception) {
            tcb.close()
            return
        }

        if (bytesRead == -1) {
            // El servidor remoto cerró: propagamos FIN al dispositivo.
            val fin = PacketBuilder.buildTcpPacket(
                sourceIp = tcb.remoteIp, destIp = tcb.clientIp,
                sourcePort = tcb.remotePort, destPort = tcb.clientPort,
                seqNum = tcb.mySequenceNum, ackNum = tcb.myAcknowledgementNum,
                flags = TcpFlags.FIN or TcpFlags.ACK, window = 65535
            )
            writeToDevice(fin)
            tcb.close()
            return
        }
        if (bytesRead == 0) return

        buffer.flip()
        val data = ByteArray(bytesRead)
        buffer.get(data)

        val maxPayload = 1400 // margen bajo el MTU de 1500 configurado en la VPN
        var offset = 0
        while (offset < data.size) {
            val chunkSize = minOf(maxPayload, data.size - offset)
            val chunk = data.copyOfRange(offset, offset + chunkSize)
            val packet = PacketBuilder.buildTcpPacket(
                sourceIp = tcb.remoteIp, destIp = tcb.clientIp,
                sourcePort = tcb.remotePort, destPort = tcb.clientPort,
                seqNum = tcb.mySequenceNum, ackNum = tcb.myAcknowledgementNum,
                flags = TcpFlags.PSH or TcpFlags.ACK, window = 65535,
                payload = chunk
            )
            writeToDevice(packet)
            tcb.mySequenceNum += chunkSize
            offset += chunkSize
        }
    }

    // ---------------------------------------------------------------------
    // UDP genérico (no-DNS): QUIC, STUN, etc.
    // ---------------------------------------------------------------------

    private fun handleUdpFromDevice(packet: ByteArray, length: Int, ip: IpV4Header) {
        val udp = UdpHeader(packet, ip.headerLength)
        val payloadStart = udp.headerEnd
        val payloadLength = length - payloadStart
        if (payloadLength <= 0) return
        val payload = packet.copyOfRange(payloadStart, payloadStart + payloadLength)

        val sessionKey = "${ip.sourceAddress.joinToString(".") { (it.toInt() and 0xFF).toString() }}:${udp.sourcePort}-" +
            "${ip.destinationAddress.joinToString(".") { (it.toInt() and 0xFF).toString() }}:${udp.destinationPort}"

        val existing = udpSessions[sessionKey]
        if (existing != null) {
            existing.lastUsed = System.currentTimeMillis()
            pendingOps.add(Runnable {
                try { existing.channel.write(ByteBuffer.wrap(payload)) } catch (_: Exception) { }
            })
            selector.wakeup()
            return
        }

        val destAddress = InetSocketAddress(
            ip.destinationAddress.joinToString(".") { (it.toInt() and 0xFF).toString() },
            udp.destinationPort
        )

        val channel = try {
            DatagramChannel.open().apply {
                configureBlocking(false)
                vpnService.protect(this.socket())
                connect(destAddress)
            }
        } catch (_: Exception) {
            return
        }

        val session = UdpSession(channel, ip.sourceAddress, ip.destinationAddress, udp.sourcePort, udp.destinationPort, System.currentTimeMillis())
        udpSessions[sessionKey] = session

        pendingOps.add(Runnable {
            try {
                channel.write(ByteBuffer.wrap(payload))
                channel.register(selector, SelectionKey.OP_READ, sessionKey)
            } catch (_: Exception) {
                udpSessions.remove(sessionKey)
            }
        })
        selector.wakeup()
    }

    private fun readFromRemoteUdp(selKey: SelectionKey) {
        val sessionKey = selKey.attachment() as String
        val session = udpSessions[sessionKey] ?: return
        val buffer = ByteBuffer.allocate(16384)
        val bytesRead = try {
            session.channel.read(buffer)
        } catch (_: Exception) {
            udpSessions.remove(sessionKey)
            runCatching { session.channel.close() }
            return
        }
        if (bytesRead <= 0) return

        buffer.flip()
        val data = ByteArray(bytesRead)
        buffer.get(data)

        val packet = PacketBuilder.buildUdpPacket(
            sourceIp = session.remoteIp, destIp = session.clientIp,
            sourcePort = session.remotePort, destPort = session.clientPort,
            payload = data
        )
        writeToDevice(packet)
        session.lastUsed = System.currentTimeMillis()
    }

    private fun cleanupIdleUdpSessions() {
        val cutoff = System.currentTimeMillis() - UDP_SESSION_IDLE_MS
        val it = udpSessions.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (entry.value.lastUsed < cutoff) {
                runCatching { entry.value.channel.close() }
                it.remove()
            }
        }
    }

    // ---------------------------------------------------------------------
    // Loop principal del Selector
    // ---------------------------------------------------------------------

    private fun loop() {
        while (running) {
            var op = pendingOps.poll()
            while (op != null) {
                runCatching { op!!.run() }
                op = pendingOps.poll()
            }

            val ready = try {
                selector.select(1000)
            } catch (_: Exception) {
                0
            }

            if (ready > 0) {
                val it = selector.selectedKeys().iterator()
                while (it.hasNext()) {
                    val selKey = it.next()
                    it.remove()
                    if (!selKey.isValid) continue
                    runCatching {
                        when {
                            selKey.isConnectable -> finishTcpConnect(selKey)
                            selKey.isReadable && selKey.channel() is SocketChannel -> readFromRemoteTcp(selKey)
                            selKey.isReadable && selKey.channel() is DatagramChannel -> readFromRemoteUdp(selKey)
                        }
                    }
                }
            }

            cleanupIdleUdpSessions()
        }
    }

    companion object {
        private const val UDP_SESSION_IDLE_MS = 60_000L
    }
}
