package com.adblocker.app.vpn.net

/** Protocolos IP relevantes */
object IpProtocol {
    const val TCP = 6
    const val UDP = 17
}

/** Cabecera IPv4 parseada desde un paquete crudo. */
class IpV4Header(buffer: ByteArray, offset: Int = 0) {
    val version: Int = (buffer[offset].toInt() and 0xFF) shr 4
    val headerLength: Int = ((buffer[offset].toInt() and 0x0F) * 4)
    val totalLength: Int = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
    val protocol: Int = buffer[offset + 9].toInt() and 0xFF
    val sourceAddress: ByteArray = buffer.copyOfRange(offset + 12, offset + 16)
    val destinationAddress: ByteArray = buffer.copyOfRange(offset + 16, offset + 20)

    companion object {
        fun sourceAddressString(h: IpV4Header) = h.sourceAddress.joinToString(".") { (it.toInt() and 0xFF).toString() }
        fun destAddressString(h: IpV4Header) = h.destinationAddress.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }
}
