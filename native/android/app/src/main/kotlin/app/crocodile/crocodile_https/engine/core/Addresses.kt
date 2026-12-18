package app.crocodile.crocodile_https.engine.core

/**
 * Addresses of the virtual tunnel. They come from the documentation ranges (RFC 5737 / RFC 3849), so they
 * can never collide with a real network. Only the two DNS addresses are routed into the tunnel.
 */
object TunnelAddresses {
    const val CLIENT_V4 = "192.0.2.2"
    const val DNS_V4 = "192.0.2.1"
    const val CLIENT_V6 = "2001:db8::2"
    const val DNS_V6 = "2001:db8::1"

    val dnsV4Bytes: ByteArray get() = byteArrayOf(192.toByte(), 0, 2, 1)

    val dnsV6Bytes: ByteArray
        get() = ByteArray(16).also {
            it[0] = 0x20
            it[1] = 0x01
            it[2] = 0x0d
            it[3] = 0xb8.toByte()
            it[15] = 1
        }

    fun virtualDns() = VirtualDns(dnsV4Bytes, dnsV6Bytes)
}
