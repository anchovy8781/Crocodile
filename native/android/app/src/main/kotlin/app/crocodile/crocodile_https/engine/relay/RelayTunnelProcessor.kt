package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.DnsTunnelProcessor
import app.crocodile.crocodile_https.engine.core.PacketHandler
import app.crocodile.crocodile_https.engine.core.VirtualDns

/**
 * The packet handler used when the connection bypass is on: DNS to the tunnel's own addresses is answered by
 * the DNS processor exactly as before, every other packet goes to the [RelayEngine].
 */
class RelayTunnelProcessor(
    private val dns: VirtualDns,
    private val dnsProcessor: DnsTunnelProcessor,
    private val relay: RelayEngine,
) : PacketHandler {
    override fun onPacket(buf: ByteArray, len: Int) {
        if (dns.matchesRaw(buf, len)) {
            dnsProcessor.onPacket(buf, len)
        } else {
            relay.submit(buf.copyOf(len)) // the caller reuses [buf]
        }
    }

    override fun close() {
        relay.stop()
        dnsProcessor.close()
    }
}
