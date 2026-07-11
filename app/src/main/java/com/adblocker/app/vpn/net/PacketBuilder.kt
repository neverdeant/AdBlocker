package com.adblocker.app.vpn.net

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Construye paquetes IPv4 + TCP/UDP completos y válidos (con checksum de pseudo-header)
 * para escribir de vuelta en la interfaz VPN. Centraliza esta lógica para que
 * `TrafficForwarder` y el bloqueo DNS compartan el mismo código de armado de paquetes.
 */
object PacketBuilder {

    fun buildTcpPacket(
        sourceIp: ByteArray, destIp: ByteArray,
        sourcePort: Int, destPort: Int,
        seqNum: Long, ackNum: Long,
        flags: Int, window: Int,
        payload: ByteArray = ByteArray(0)
    ): ByteArray {
        val tcpHeaderLen = 20
        val totalLength = 20 + tcpHeaderLen + payload.size

        val tcpHeader = ByteBuffer.allocate(tcpHeaderLen).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(sourcePort.toShort())
            putShort(destPort.toShort())
            putInt(seqNum.toInt())
            putInt(ackNum.toInt())
            put(((tcpHeaderLen / 4) shl 4).toByte()) // data offset, sin opciones
            put(flags.toByte())
            putShort(window.toShort())
            putShort(0) // checksum, se calcula después
            putShort(0) // urgent pointer
        }.array()

        val tcpChecksum = computeL4Checksum(sourceIp, destIp, 6, tcpHeader, payload)
        tcpHeader[16] = (tcpChecksum shr 8).toByte()
        tcpHeader[17] = (tcpChecksum and 0xFF).toByte()

        val ipHeader = buildIpHeader(sourceIp, destIp, totalLength, protocol = 6)
        return ipHeader + tcpHeader + payload
    }

    fun buildUdpPacket(
        sourceIp: ByteArray, destIp: ByteArray,
        sourcePort: Int, destPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val udpHeader = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(sourcePort.toShort())
            putShort(destPort.toShort())
            putShort(udpLength.toShort())
            putShort(0) // checksum opcional en IPv4, se puede dejar en 0
        }.array()

        val ipHeader = buildIpHeader(sourceIp, destIp, 20 + udpLength, protocol = 17)
        return ipHeader + udpHeader + payload
    }

    private fun buildIpHeader(sourceIp: ByteArray, destIp: ByteArray, totalLength: Int, protocol: Int): ByteArray {
        val ipHeader = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).apply {
            put(0x45.toByte())          // versión 4, IHL 5
            put(0)                      // DSCP/ECN
            putShort(totalLength.toShort())
            putShort(0)                 // identification
            putShort(0x4000.toShort())  // flags: don't fragment
            put(64.toByte())            // TTL
            put(protocol.toByte())
            putShort(0)                 // checksum (se calcula abajo)
            put(sourceIp)
            put(destIp)
        }.array()

        val checksum = computeChecksum(ipHeader, 0, ipHeader.size)
        ipHeader[10] = (checksum shr 8).toByte()
        ipHeader[11] = (checksum and 0xFF).toByte()
        return ipHeader
    }

    /** Checksum de TCP/UDP incluyendo el pseudo-header IP requerido por el RFC 793/768. */
    private fun computeL4Checksum(
        sourceIp: ByteArray, destIp: ByteArray, protocol: Int,
        l4Header: ByteArray, payload: ByteArray
    ): Int {
        val l4Length = l4Header.size + payload.size
        val pseudoHeader = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).apply {
            put(sourceIp)
            put(destIp)
            put(0)
            put(protocol.toByte())
            putShort(l4Length.toShort())
        }.array()

        val full = pseudoHeader + l4Header + payload
        return computeChecksum(full, 0, full.size)
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i < end) {
            val hi = data[i].toInt() and 0xFF
            val lo = if (i + 1 < end) data[i + 1].toInt() and 0xFF else 0
            sum += (hi shl 8) or lo
            i += 2
        }
        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
