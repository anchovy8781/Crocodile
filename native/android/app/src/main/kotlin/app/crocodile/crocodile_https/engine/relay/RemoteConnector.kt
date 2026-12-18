package app.crocodile.crocodile_https.engine.relay

import java.io.IOException
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel

/**
 * Opens the real connections that carry relayed traffic. On Android every channel must be excluded from the
 * VPN with `VpnService.protect()` BEFORE it connects, otherwise the relay would feed its own traffic back into
 * the tunnel. An implementation that cannot protect a channel must throw instead of connecting (fail-safe).
 *
 * Channels are returned non-blocking. [openTcp] starts the connection and may return before it is finished;
 * the relay completes it with `finishConnect()`.
 */
interface RemoteConnector {
    @Throws(IOException::class)
    fun openTcp(address: ByteArray, port: Int): SocketChannel

    /** Returns a non-blocking datagram channel already connected to [address]:[port]. */
    @Throws(IOException::class)
    fun openUdp(address: ByteArray, port: Int): DatagramChannel
}

/** What the relay forwards and what it refuses. Kept in one place so it can be tested and documented. */
internal object RelayPolicy {
    /** Plain DNS to any server except the tunnel's own would bypass encrypted DNS (a DNS leak), so it is refused. */
    const val PLAIN_DNS_PORT = 53

    /**
     * QUIC (UDP 443) carries the server name in a packet that filters can read as well. Refusing it makes
     * browsers fall back to TCP, where the name can be split, instead of silently using the unprotected path.
     */
    const val QUIC_PORT = 443

    /** Addresses that can never be relayed: unspecified, loopback, multicast, broadcast and IPv6 link-local. */
    fun relayable(address: ByteArray): Boolean {
        if (address.size == 4) {
            val a = address[0].toInt() and 0xFF
            if (a == 0 || a == 127 || a >= 224) return false // this-network, loopback, multicast, reserved, broadcast
            return true
        }
        if (address.size != 16) return false
        val a = address[0].toInt() and 0xFF
        val b = address[1].toInt() and 0xFF
        if (a == 0xFF) return false // multicast
        if (a == 0xFE && (b and 0xC0) == 0x80) return false // link-local, needs a scope the relay does not have
        if (address.all { it == 0.toByte() }) return false
        val loopback = address.take(15).all { it == 0.toByte() } && address[15] == 1.toByte()
        return !loopback
    }
}
