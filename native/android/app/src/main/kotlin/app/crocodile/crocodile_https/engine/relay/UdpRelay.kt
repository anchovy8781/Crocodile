package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.net.IpPacket
import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.net.PacketSink
import app.crocodile.crocodile_https.engine.net.UdpDatagram
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector

internal class UdpFlow(
    val key: FlowKey,
    val version: Int,
    val clientAddr: ByteArray,
    val serverAddr: ByteArray,
    val clientPort: Int,
    val serverPort: Int,
    val channel: DatagramChannel,
    var lastActive: Long,
) {
    var selectionKey: SelectionKey? = null
}

/**
 * Relays UDP datagrams (NTP, voice calls, games, ...) over protected datagram sockets, one per
 * (app address, app port, server address, server port). Same threading rules as [TcpRelay].
 */
internal class UdpRelay(
    private val selector: Selector,
    private val connector: RemoteConnector,
    private val sink: PacketSink,
    private val stats: EngineStats,
    private val mtu: Int,
    private val maxFlows: Int,
    private val idleMs: Long = IDLE_MS,
) {
    private val flows = HashMap<FlowKey, UdpFlow>()
    private val buffer = ByteBuffer.allocate(MAX_DATAGRAM)

    val flowCount: Int get() = flows.size

    fun onDatagram(ip: IpPacket, udp: UdpDatagram, now: Long) {
        val key = FlowKey(ip.version, ByteBuffer.wrap(ip.src), udp.srcPort, ByteBuffer.wrap(ip.dst), udp.dstPort)
        var flow = flows[key]
        if (flow == null) {
            if (flows.size >= maxFlows) {
                stats.onDropped()
                return
            }
            flow = open(key, ip, udp, now) ?: return
        }
        flow.lastActive = now
        try {
            flow.channel.write(ByteBuffer.wrap(udp.data)) // 0 means the socket buffer is full: UDP may drop
        } catch (e: IOException) {
            discard(flow)
        }
    }

    private fun open(key: FlowKey, ip: IpPacket, udp: UdpDatagram, now: Long): UdpFlow? {
        val channel = try {
            connector.openUdp(ip.dst, udp.dstPort)
        } catch (e: IOException) {
            stats.onDropped()
            return null
        } catch (e: RuntimeException) {
            EngineLog.error("relay could not open a datagram socket", e)
            stats.onDropped()
            return null
        }
        val flow = UdpFlow(key, ip.version, ip.src, ip.dst, udp.srcPort, udp.dstPort, channel, now)
        try {
            flow.selectionKey = channel.register(selector, SelectionKey.OP_READ, flow)
        } catch (e: IOException) {
            try {
                channel.close()
            } catch (_: IOException) {
            }
            stats.onDropped()
            return null
        }
        flows[key] = flow
        return flow
    }

    fun onReadable(f: UdpFlow, now: Long) {
        var rounds = 0
        try {
            while (rounds++ < MAX_READS_PER_EVENT) {
                buffer.clear()
                val n = f.channel.read(buffer)
                if (n <= 0) break
                f.lastActive = now
                val limit = mtu - (if (f.version == 4) 28 else 48)
                if (n > limit) {
                    stats.onDropped() // would need IP fragmentation, which the tunnel does not do
                    continue
                }
                sink.write(
                    IpPackets.buildUdp(f.serverAddr, f.clientAddr, f.serverPort, f.clientPort, buffer.array().copyOf(n)),
                )
            }
        } catch (e: IOException) {
            discard(f) // for example ICMP "port unreachable" on a connected socket
        }
    }

    fun sweep(now: Long) {
        for (f in ArrayList(flows.values)) if (now - f.lastActive > idleMs) discard(f)
    }

    private fun discard(f: UdpFlow) {
        f.selectionKey?.cancel()
        try {
            f.channel.close()
        } catch (_: IOException) {
        }
        flows.remove(f.key)
    }

    fun closeAll() {
        for (f in ArrayList(flows.values)) discard(f)
    }

    private companion object {
        const val IDLE_MS = 60_000L
        const val MAX_DATAGRAM = 65_535
        const val MAX_READS_PER_EVENT = 8
    }
}
