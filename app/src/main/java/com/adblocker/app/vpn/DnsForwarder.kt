package com.adblocker.app.vpn

import android.net.VpnService
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Reenvía consultas DNS no bloqueadas a un servidor DNS real (1.1.1.1 por defecto)
 * usando un socket UDP "protegido" (protect()) para que ese tráfico no vuelva a
 * entrar al túnel VPN y cause un loop infinito. Luego reempaqueta la respuesta
 * como un paquete IP/UDP válido para escribirla de vuelta en la interfaz VPN.
 */
class DnsForwarder(private val vpnService: VpnService) {

    private val upstreamDns = InetAddress.getByName("1.1.1.1")

    fun forward(
        originalPacket: ByteArray,
        length: Int,
        query: DnsPacketParser.DnsQuery,
        onResponse: (ByteArray) -> Unit
    ) {
        val socket = DatagramSocket()
        try {
            vpnService.protect(socket) // evita que este tráfico vuelva a entrar al túnel

            val ihl = (originalPacket[0].toInt() and 0x0F) * 4
            val udpStart = ihl
            val dnsStart = udpStart + 8
            val dnsPayloadLength = length - dnsStart
            val dnsPayload = originalPacket.copyOfRange(dnsStart, dnsStart + dnsPayloadLength)

            val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, upstreamDns, 53)
            socket.soTimeout = 5000
            socket.send(outPacket)

            val responseBuffer = ByteArray(512)
            val responsePacket = DatagramPacket(responseBuffer, responseBuffer.size)
            socket.receive(responsePacket)

            val dnsResponse = responsePacket.data.copyOfRange(0, responsePacket.length)
            val fullPacket = wrapAsIpUdp(dnsResponse, query)
            onResponse(fullPacket)
        } catch (e: Exception) {
            // Timeout o error de red: simplemente no respondemos (la app hará retry o fallback)
        } finally {
            socket.close()
        }
    }

    /** Envuelve una respuesta DNS cruda en un paquete IPv4/UDP dirigido de vuelta al cliente original. */
    private fun wrapAsIpUdp(dnsPayload: ByteArray, query: DnsPacketParser.DnsQuery): ByteArray {
        val udpLength = 8 + dnsPayload.size
        val udpHeader = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(query.destPort.toShort())
            putShort(query.sourcePort.toShort())
            putShort(udpLength.toShort())
            putShort(0)
        }.array()

        val totalLength = 20 + udpLength
        val ipHeader = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).apply {
            put(0x45.toByte())
            put(0)
            putShort(totalLength.toShort())
            putShort(0)
            putShort(0x4000.toShort())
            put(64.toByte())
            put(17.toByte())
            putShort(0)
            put(query.destIp)
            put(query.sourceIp)
        }.array()

        val checksum = computeIpChecksum(ipHeader)
        ipHeader[10] = (checksum shr 8).toByte()
        ipHeader[11] = (checksum and 0xFF).toByte()

        return ipHeader + udpHeader + dnsPayload
    }

    private fun computeIpChecksum(header: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i < header.size) {
            val word = ((header[i].toInt() and 0xFF) shl 8) or
                (if (i + 1 < header.size) header[i + 1].toInt() and 0xFF else 0)
            sum += word
            i += 2
        }
        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
