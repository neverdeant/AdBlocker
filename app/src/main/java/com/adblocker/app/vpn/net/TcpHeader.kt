package com.adblocker.app.vpn.net

object TcpFlags {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
    const val URG = 0x20
}

/** Cabecera TCP parseada. `ipHeaderLength` es necesario para ubicar el offset correcto dentro del paquete. */
class TcpHeader(buffer: ByteArray, ipHeaderLength: Int) {
    private val base = ipHeaderLength

    val sourcePort: Int = ((buffer[base].toInt() and 0xFF) shl 8) or (buffer[base + 1].toInt() and 0xFF)
    val destinationPort: Int = ((buffer[base + 2].toInt() and 0xFF) shl 8) or (buffer[base + 3].toInt() and 0xFF)

    val sequenceNumber: Long = readUInt32(buffer, base + 4)
    val acknowledgementNumber: Long = readUInt32(buffer, base + 8)

    val dataOffset: Int = ((buffer[base + 12].toInt() and 0xFF) shr 4) * 4 // en bytes
    val flags: Int = buffer[base + 13].toInt() and 0x3F
    val window: Int = ((buffer[base + 14].toInt() and 0xFF) shl 8) or (buffer[base + 15].toInt() and 0xFF)

    val headerEnd: Int get() = base + dataOffset

    fun hasFlag(flag: Int) = (flags and flag) != 0

    private fun readUInt32(buffer: ByteArray, offset: Int): Long {
        return ((buffer[offset].toLong() and 0xFF) shl 24) or
            ((buffer[offset + 1].toLong() and 0xFF) shl 16) or
            ((buffer[offset + 2].toLong() and 0xFF) shl 8) or
            (buffer[offset + 3].toLong() and 0xFF)
    }
}
