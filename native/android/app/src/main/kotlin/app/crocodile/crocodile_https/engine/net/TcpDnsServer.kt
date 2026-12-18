package app.crocodile.crocodile_https.engine.net

import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * A minimal TCP endpoint that speaks DNS-over-TCP (RFC 7766 framing) for the virtual DNS address.
 *
 * It exists so that clients can retry over TCP after a truncated UDP answer, and so that stub
 * resolvers that prefer TCP work. It is deliberately small:
 *  - segments must arrive in order (anything else is answered with a duplicate ACK),
 *  - responses are segmented by the peer's MSS and are not retransmitted (the TUN is a local
 *    point-to-point link; the DNS client retries the whole query if it times out),
 *  - the peer's receive window is not tracked (responses are at most 64 KiB).
 *
 * [handler] is called once per complete DNS message and must call `reply` exactly once with the raw
 * DNS response (without the length prefix), or not at all to drop the query.
 */
class TcpDnsServer(
    private val sink: PacketSink,
    private val handler: (message: ByteArray, reply: (ByteArray) -> Unit) -> Unit,
    private val random: SecureRandom = SecureRandom(),
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val maxFlows: Int = 64,
    private val idleTimeoutMs: Long = 15_000,
) {
    private data class Key(val version: Int, val addr: ByteBuffer, val port: Int)

    private enum class State { SYN_RECEIVED, ESTABLISHED, LAST_ACK }

    private class Flow(
        val clientAddr: ByteArray,
        val serverAddr: ByteArray,
        val clientPort: Int,
        val serverPort: Int,
        var sndNxt: Long,
        var rcvNxt: Long,
        val mss: Int,
    ) {
        var state = State.SYN_RECEIVED
        val buffer = java.io.ByteArrayOutputStream()
        var lastActive = 0L
    }

    private val flows = ConcurrentHashMap<Key, Flow>()

    val flowCount: Int get() = flows.size

    private fun key(p: IpPacket, t: TcpSegment) = Key(p.version, ByteBuffer.wrap(p.src.copyOf()), t.srcPort)

    fun onSegment(ip: IpPacket, tcp: TcpSegment) {
        val k = key(ip, tcp)
        val flow = flows[k]

        if (tcp.rst) {
            if (flow != null) flows.remove(k)
            return
        }

        if (flow == null) {
            if (tcp.syn && !tcp.hasAck) openFlow(k, ip, tcp) else rejectUnknown(ip, tcp)
            return
        }

        synchronized(flow) {
            flow.lastActive = now()

            if (tcp.syn) {
                // Retransmitted SYN: repeat the SYN-ACK. Anything else with SYN is a protocol error.
                if (flow.state == State.SYN_RECEIVED && tcp.seq + 1 == flow.rcvNxt) {
                    send(flow, flow.sndNxt - 1, IpPackets.TCP_SYN or IpPackets.TCP_ACK, SERVER_MSS, ByteArray(0))
                } else {
                    flows.remove(k)
                    sendReset(ip, tcp)
                }
                return
            }

            if (flow.state == State.SYN_RECEIVED) {
                if (tcp.hasAck && tcp.ack == flow.sndNxt) flow.state = State.ESTABLISHED
                else if (!tcp.hasAck) return
            }

            if (flow.state == State.LAST_ACK) {
                if (tcp.hasAck && tcp.ack == flow.sndNxt) flows.remove(k)
                return
            }

            var delivered = false
            if (tcp.data.isNotEmpty()) {
                if (tcp.seq == flow.rcvNxt) {
                    if (flow.buffer.size() + tcp.data.size > MAX_BUFFER) {
                        flows.remove(k)
                        sendReset(ip, tcp)
                        return
                    }
                    flow.buffer.write(tcp.data)
                    flow.rcvNxt = (flow.rcvNxt + tcp.data.size) and MASK
                    delivered = true
                }
                // In either case acknowledge what we have: a duplicate ACK tells the peer to resend.
                send(flow, flow.sndNxt, IpPackets.TCP_ACK, null, ByteArray(0))
            }

            if (tcp.fin && tcp.seq + tcp.data.size == flow.rcvNxt) {
                flow.rcvNxt = (flow.rcvNxt + 1) and MASK
                flow.state = State.LAST_ACK
                send(flow, flow.sndNxt, IpPackets.TCP_FIN or IpPackets.TCP_ACK, null, ByteArray(0))
                flow.sndNxt = (flow.sndNxt + 1) and MASK
                return
            }

            if (delivered) drainMessages(k, flow, ip, tcp)
        }
    }

    private fun openFlow(k: Key, ip: IpPacket, tcp: TcpSegment) {
        if (flows.size >= maxFlows) {
            sweep()
            if (flows.size >= maxFlows) {
                sendReset(ip, tcp)
                return
            }
        }
        val isn = random.nextInt().toLong() and MASK
        val mss = minOf(tcp.mss ?: DEFAULT_PEER_MSS, SERVER_MSS)
        val flow = Flow(
            clientAddr = ip.src.copyOf(),
            serverAddr = ip.dst.copyOf(),
            clientPort = tcp.srcPort,
            serverPort = tcp.dstPort,
            sndNxt = (isn + 1) and MASK,
            rcvNxt = (tcp.seq + 1) and MASK,
            mss = mss,
        )
        flow.lastActive = now()
        if (flows.putIfAbsent(k, flow) != null) return
        synchronized(flow) {
            send(flow, isn, IpPackets.TCP_SYN or IpPackets.TCP_ACK, SERVER_MSS, ByteArray(0))
        }
    }

    private fun drainMessages(k: Key, flow: Flow, ip: IpPacket, tcp: TcpSegment) {
        while (true) {
            val buffered = flow.buffer.toByteArray()
            if (buffered.size < 2) return
            val len = ((buffered[0].toInt() and 0xFF) shl 8) or (buffered[1].toInt() and 0xFF)
            if (len == 0) {
                flows.remove(k)
                sendReset(ip, tcp)
                return
            }
            if (buffered.size < 2 + len) return
            val message = buffered.copyOfRange(2, 2 + len)
            flow.buffer.reset()
            flow.buffer.write(buffered, 2 + len, buffered.size - 2 - len)
            handler(message) { response -> reply(k, flow, response) }
        }
    }

    private fun reply(k: Key, flow: Flow, response: ByteArray) {
        if (response.isEmpty() || response.size > 0xFFFF) return
        synchronized(flow) {
            if (flows[k] !== flow || flow.state != State.ESTABLISHED) return
            val framed = ByteArray(2 + response.size)
            framed[0] = (response.size shr 8).toByte()
            framed[1] = response.size.toByte()
            System.arraycopy(response, 0, framed, 2, response.size)
            var off = 0
            while (off < framed.size) {
                val n = minOf(flow.mss, framed.size - off)
                val last = off + n == framed.size
                val flags = IpPackets.TCP_ACK or if (last) IpPackets.TCP_PSH else 0
                send(flow, flow.sndNxt, flags, null, framed.copyOfRange(off, off + n))
                flow.sndNxt = (flow.sndNxt + n) and MASK
                off += n
            }
        }
    }

    private fun send(flow: Flow, seq: Long, flags: Int, mssOption: Int?, data: ByteArray) {
        sink.write(
            IpPackets.buildTcp(
                flow.serverAddr, flow.clientAddr, flow.serverPort, flow.clientPort,
                seq, flow.rcvNxt, flags, WINDOW, mssOption, data,
            ),
        )
    }

    /** Answers a segment that belongs to no flow with a reset (RFC 793 section 3.4). */
    private fun rejectUnknown(ip: IpPacket, tcp: TcpSegment) = sendReset(ip, tcp)

    /**
     * Refuses a connection to a port this server does not offer (for example DNS-over-TLS on 853), so the
     * client fails immediately instead of waiting for a timeout. A reset is never answered with a reset.
     */
    fun refuse(ip: IpPacket, tcp: TcpSegment) {
        if (!tcp.rst) sendReset(ip, tcp)
    }

    private fun sendReset(ip: IpPacket, tcp: TcpSegment) {
        val packet = if (tcp.hasAck) {
            IpPackets.buildTcp(ip.dst, ip.src, tcp.dstPort, tcp.srcPort, tcp.ack, 0, IpPackets.TCP_RST, 0, null, ByteArray(0))
        } else {
            val ackNum = (tcp.seq + tcp.data.size + (if (tcp.syn) 1 else 0) + (if (tcp.fin) 1 else 0)) and MASK
            IpPackets.buildTcp(ip.dst, ip.src, tcp.dstPort, tcp.srcPort, 0, ackNum, IpPackets.TCP_RST or IpPackets.TCP_ACK, 0, null, ByteArray(0))
        }
        sink.write(packet)
    }

    /** Removes idle flows. Call periodically. */
    fun sweep() {
        val limit = now() - idleTimeoutMs
        val it = flows.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (e.value.lastActive < limit) it.remove()
        }
    }

    fun clear() = flows.clear()

    private companion object {
        const val MASK = 0xFFFFFFFFL
        const val WINDOW = 65535
        const val SERVER_MSS = 1200
        const val DEFAULT_PEER_MSS = 536
        const val MAX_BUFFER = 70_000
    }
}
