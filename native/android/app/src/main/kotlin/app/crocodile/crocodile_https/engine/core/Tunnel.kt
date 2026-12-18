package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsFormatException
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.dns.DnsQuery
import app.crocodile.crocodile_https.engine.dns.DnsResponses
import app.crocodile.crocodile_https.engine.net.IpPacket
import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.net.PacketSink
import app.crocodile.crocodile_https.engine.net.TcpDnsServer
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

/** The two addresses clients send DNS queries to. */
class VirtualDns(val v4: ByteArray, val v6: ByteArray) {
    fun matches(ip: IpPacket): Boolean = ip.dst.contentEquals(if (ip.version == 4) v4 else v6)

    /** Same decision from the raw packet's destination field, without parsing (and copying) the whole packet. */
    fun matchesRaw(buf: ByteArray, len: Int): Boolean {
        if (len < 1) return false
        return when ((buf[0].toInt() shr 4) and 0xF) {
            4 -> len >= 20 && regionEquals(buf, 16, v4)
            6 -> len >= 40 && regionEquals(buf, 24, v6)
            else -> false
        }
    }

    private fun regionEquals(buf: ByteArray, offset: Int, expected: ByteArray): Boolean {
        for (i in expected.indices) if (buf[offset + i] != expected[i]) return false
        return true
    }
}

/** Receives every packet read from the TUN device. */
interface PacketHandler {
    /** [buf] is reused by the caller afterwards, so nothing here may keep a reference to it. */
    fun onPacket(buf: ByteArray, len: Int)

    fun close()
}

/**
 * Handles every packet read from the TUN device. Only DNS to the virtual addresses (UDP/TCP port 53)
 * is served; everything else is dropped and counted.
 */
class DnsTunnelProcessor(
    private val dns: VirtualDns,
    private val resolver: DnsResolver,
    private val sink: PacketSink,
    private val stats: EngineStats,
    private val executor: Executor,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
) : PacketHandler {
    private val tcp = TcpDnsServer(sink, { message, reply -> onTcpMessage(message, reply) })
    private var lastSweep = now()

    override fun onPacket(buf: ByteArray, len: Int) {
        val ip = IpPackets.parse(buf, len)
        if (ip == null || !dns.matches(ip)) {
            stats.onDropped()
            return
        }
        val t = now()
        if (t - lastSweep > 5_000) {
            lastSweep = t
            tcp.sweep()
        }
        when (ip.protocol) {
            IpPackets.PROTO_UDP -> onUdp(ip)
            IpPackets.PROTO_TCP -> {
                val seg = IpPackets.parseTcp(ip)
                when {
                    seg == null -> stats.onDropped()
                    seg.dstPort == 53 -> tcp.onSegment(ip, seg)
                    else -> {
                        stats.onDropped()
                        tcp.refuse(ip, seg)
                    }
                }
            }
            else -> stats.onDropped()
        }
    }

    private fun onUdp(ip: IpPacket) {
        val udp = IpPackets.parseUdp(ip)
        if (udp == null || udp.dstPort != 53) {
            stats.onDropped()
            return
        }
        val client = ip.src
        val server = ip.dst
        val clientPort = udp.srcPort
        val query = try {
            DnsMessages.parseQuery(udp.data)
        } catch (_: DnsFormatException) {
            stats.onMalformed()
            DnsResponses.formatError(udp.data)?.let { sendUdp(server, client, clientPort, it) }
            return
        }
        try {
            executor.execute { answerUdp(server, client, clientPort, query) }
        } catch (_: RejectedExecutionException) {
            stats.onOverloaded()
            sendUdp(server, client, clientPort, DnsResponses.servFail(query))
        }
    }

    private fun answerUdp(server: ByteArray, client: ByteArray, clientPort: Int, query: DnsQuery) {
        var response = safeResolve(query)
        val limit = minOf(maxOf(DnsConst.DEFAULT_UDP_SIZE, query.ednsUdpSize ?: DnsConst.DEFAULT_UDP_SIZE), MAX_UDP_PAYLOAD)
        if (response.size > limit) {
            stats.onTruncated()
            response = DnsResponses.truncated(query)
        }
        sendUdp(server, client, clientPort, response)
    }

    private fun onTcpMessage(message: ByteArray, reply: (ByteArray) -> Unit) {
        val query = try {
            DnsMessages.parseQuery(message)
        } catch (_: DnsFormatException) {
            stats.onMalformed()
            DnsResponses.formatError(message)?.let(reply)
            return
        }
        try {
            executor.execute { reply(safeResolve(query)) }
        } catch (_: RejectedExecutionException) {
            stats.onOverloaded()
            reply(DnsResponses.servFail(query))
        }
    }

    /** A DNS server must always answer; an unexpected bug becomes SERVFAIL (and is logged without the name). */
    private fun safeResolve(query: DnsQuery): ByteArray = try {
        resolver.resolve(query).response
    } catch (e: RuntimeException) {
        EngineLog.error("resolver crashed", e)
        stats.onFailed()
        DnsResponses.servFail(query)
    }

    private fun sendUdp(src: ByteArray, dst: ByteArray, dstPort: Int, payload: ByteArray) {
        sink.write(IpPackets.buildUdp(src, dst, 53, dstPort, payload))
    }

    override fun close() = tcp.clear()

    private companion object {
        /** Keeps answers inside one IPv6-safe packet (DNS flag day 2020 recommendation). */
        const val MAX_UDP_PAYLOAD = 1232
    }
}

/** The TUN file descriptor as the engine sees it. */
interface TunDevice : Closeable {
    /** Blocks until a packet is available. Returns its length, or -1 when the device is closed. */
    @Throws(IOException::class)
    fun read(buf: ByteArray): Int

    @Throws(IOException::class)
    fun write(packet: ByteArray)
}

/** Reads the TUN device on one thread and hands packets to a [DnsTunnelProcessor]. */
class TunnelEngine(
    private val device: TunDevice,
    private val processor: PacketHandler,
    private val onFatal: (Throwable) -> Unit,
) {
    @Volatile private var running = false
    private var thread: Thread? = null

    @Synchronized
    fun start() {
        check(thread == null) { "already started" }
        running = true
        thread = Thread(::loop, "crocodile-tun-reader").also {
            it.isDaemon = true
            it.start()
        }
    }

    private fun loop() {
        val buf = ByteArray(MAX_PACKET)
        try {
            while (running) {
                val n = device.read(buf)
                if (n < 0) break
                if (n == 0) continue
                try {
                    processor.onPacket(buf, n)
                } catch (e: RuntimeException) {
                    // One bad packet must not take the tunnel down, but it must not vanish silently either.
                    EngineLog.error("packet handler crashed", e)
                }
            }
        } catch (e: IOException) {
            if (running) onFatal(e)
            return
        } catch (e: RuntimeException) {
            if (running) onFatal(e)
            return
        }
        if (running) onFatal(IOException("TUN device closed unexpectedly"))
    }

    @Synchronized
    fun stop() {
        running = false
        try {
            device.close()
        } catch (e: IOException) {
            EngineLog.warn("closing TUN failed", e)
        }
        thread?.let {
            it.join(2000)
            if (it.isAlive) it.interrupt()
        }
        thread = null
        processor.close()
    }

    private companion object {
        const val MAX_PACKET = 32_767
    }
}
