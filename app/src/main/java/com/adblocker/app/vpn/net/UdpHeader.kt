package com.adblocker.app.vpn.net

class UdpHeader(buffer: ByteArray, ipHeaderLength: Int) {
    private val base = ipHeaderLength

    val sourcePort: Int = ((buffer[base].toInt() and 0xFF) shl 8) or (buffer[base + 1].toInt() and 0xFF)
    val destinationPort: Int = ((buffer[base + 2].toInt() and 0xFF) shl 8) or (buffer[base + 3].toInt() and 0xFF)
    val length: Int = ((buffer[base + 4].toInt() and 0xFF) shl 8) or (buffer[base + 5].toInt() and 0xFF)

    val headerEnd: Int get() = base + 8
}
