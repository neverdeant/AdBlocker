package com.adblocker.app.vpn

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Parser mínimo de paquetes IPv4/UDP/DNS.
 * Solo necesitamos leer lo suficiente para:
 *  1) Detectar si un paquete es una consulta DNS (UDP puerto 53)
 *  2) Extraer el nombre de dominio consultado
 *  3) Si el dominio está bloqueado, construir una respuesta DNS "NXDOMAIN"
 *     (o 0.0.0.0) sin necesitar reenviar la consulta a un DNS real.
 */
object DnsPacketParser {

    private const val IP_HEADER_MIN_LEN = 20
    private const val UDP_HEADER_LEN = 8
    private const val DNS_PORT = 53

    data class DnsQuery(
        val domain: String,
        val transactionId: ByteArray,
        val questionSection: ByteArray,
        val sourceIp: ByteArray,
        val destIp: ByteArray,
        val sourcePort: Int,
        val destPort: Int
    )

    /** Devuelve la consulta DNS si el paquete es UDP/53, o null si no aplica. */
    fun parseDnsQuery(packet: ByteArray, length: Int): DnsQuery? {
        if (length < IP_HEADER_MIN_LEN) return null

        val buffer = ByteBuffer.wrap(packet, 0, length).order(ByteOrder.BIG_ENDIAN)

        val versionAndIhl = packet[0].toInt() and 0xFF
        val version = versionAndIhl shr 4
        if (version != 4) return null // MVP: solo IPv4

        val ihl = (versionAndIhl and 0x0F) * 4
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // 17 = UDP

        if (length < ihl + UDP_HEADER_LEN) return null

        val sourceIp = packet.copyOfRange(12, 16)
        val destIp = packet.copyOfRange(16, 20)

        val udpStart = ihl
        val sourcePort = ((packet[udpStart].toInt() and 0xFF) shl 8) or (packet[udpStart + 1].toInt() and 0xFF)
        val destPort = ((packet[udpStart + 2].toInt() and 0xFF) shl 8) or (packet[udpStart + 3].toInt() and 0xFF)

        if (destPort != DNS_PORT) return null

        val dnsStart = udpStart + UDP_HEADER_LEN
        if (length < dnsStart + 12) return null // header DNS mínimo = 12 bytes

        val transactionId = packet.copyOfRange(dnsStart, dnsStart + 2)
        val qdCount = ((packet[dnsStart + 4].toInt() and 0xFF) shl 8) or (packet[dnsStart + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        // Parseo del nombre de dominio (formato de labels: [len][chars]...[0])
        var pos = dnsStart + 12
        val domainBuilder = StringBuilder()
        while (pos < length) {
            val labelLen = packet[pos].toInt() and 0xFF
            if (labelLen == 0) {
                pos += 1
                break
            }
            if (domainBuilder.isNotEmpty()) domainBuilder.append('.')
            pos += 1
            if (pos + labelLen > length) return null
            domainBuilder.append(String(packet, pos, labelLen, Charsets.US_ASCII))
            pos += labelLen
        }

        val qEnd = pos + 4 // QTYPE(2) + QCLASS(2)
        if (qEnd > length) return null
        val questionSection = packet.copyOfRange(dnsStart + 12, qEnd)

        return DnsQuery(
            domain = domainBuilder.toString().lowercase(),
            transactionId = transactionId,
            questionSection = questionSection,
            sourceIp = sourceIp,
            destIp = destIp,
            sourcePort = sourcePort,
            destPort = destPort
        )
    }

    /**
     * Construye un paquete IPv4/UDP/DNS de respuesta que resuelve el dominio
     * bloqueado a 0.0.0.0, invirtiendo origen/destino del paquete original.
     */
    fun buildBlockedResponse(query: DnsQuery): ByteArray {
        // --- Sección DNS: header + pregunta + respuesta A -> 0.0.0.0 ---
        val dnsHeader = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).apply {
            put(query.transactionId)             // ID
            putShort(0x8180.toShort())            // flags: respuesta, recursión disponible, sin error
            putShort(1)                           // QDCOUNT
            putShort(1)                           // ANCOUNT
            putShort(0)                           // NSCOUNT
            putShort(0)                           // ARCOUNT
        }.array()

        val answer = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(0xC00C.toShort())            // puntero al nombre en la pregunta (offset 12)
            putShort(1)                           // TYPE A
            putShort(1)                           // CLASS IN
            putInt(60)                            // TTL
            putShort(4)                           // RDLENGTH
            put(byteArrayOf(0, 0, 0, 0))           // RDATA 0.0.0.0
        }.array()

        val dnsSection = dnsHeader + query.questionSection + answer

        // --- Sección UDP (invertimos puertos) ---
        val udpLength = 8 + dnsSection.size
        val udpHeader = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(query.destPort.toShort())    // ahora es el "origen" (era el destino, el DNS)
            putShort(query.sourcePort.toShort())
            putShort(udpLength.toShort())
            putShort(0)                           // checksum opcional en IPv4, lo dejamos en 0
        }.array()

        // --- Sección IP (invertimos origen/destino) ---
        val totalLength = IP_HEADER_MIN_LEN + udpLength
        val ipHeader = ByteBuffer.allocate(IP_HEADER_MIN_LEN).order(ByteOrder.BIG_ENDIAN).apply {
            put((0x45).toByte())                  // versión 4, IHL 5
            put(0)                                // DSCP/ECN
            putShort(totalLength.toShort())
            putShort(0)                           // identification
            putShort(0x4000.toShort())            // flags: don't fragment
            put(64.toByte())                      // TTL
            put(17.toByte())                       // protocolo UDP
            putShort(0)                           // checksum (se calcula abajo)
            put(query.destIp)                     // origen = destino original (el "servidor DNS" simulado)
            put(query.sourceIp)                    // destino = origen original (el cliente)
        }.array()

        val checksum = computeIpChecksum(ipHeader)
        ipHeader[10] = (checksum shr 8).toByte()
        ipHeader[11] = (checksum and 0xFF).toByte()

        return ipHeader + udpHeader + dnsSection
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
