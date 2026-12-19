package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.inspect.InspectionConfig
import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.net.PacketSink
import java.io.IOException
import java.nio.channels.CancelledKeyException
import java.nio.channels.ClosedSelectorException
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Settings of the relay. */
class RelayConfig(
    /** Refuse IPv6 so that apps fall back to IPv4 (the "IPv6 leak prevention" setting). */
    val blockIpv6: Boolean,
    /** Send the first TLS record in several TCP segments. This is the whole point of the relay; tests turn it off. */
    val splitHello: Boolean = true,
    val mtu: Int = 1500,
    val maxTcpFlows: Int = 512,
    val maxUdpFlows: Int = 256,
    /** HTTPS inspection (beta). Null = off, which is the default: the relay then never looks inside a connection. */
    val inspection: InspectionConfig? = null,
)

/**
 * The relay thread. Packets that the TUN reader thread hands over, the sockets of every relayed connection and
 * all timers are handled here, on ONE thread, so the connection state needs no locks.
 *
 * What it does with traffic: TCP is relayed byte for byte (see [TcpRelay]), UDP datagram for datagram, and a few
 * kinds are refused on purpose (plain DNS to other servers, QUIC, addresses that cannot be relayed); see
 * [RelayPolicy]. Unless the user turned on HTTPS inspection (beta, see [InspectionConfig]) it never decrypts or inspects anything beyond the first TLS record's server-name position.
 */
class RelayEngine(
    connector: RemoteConnector,
    private val sink: PacketSink,
    private val stats: EngineStats,
    private val config: RelayConfig,
    private val onFatal: (Throwable) -> Unit,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val selector: Selector = Selector.open()
    private val tcp = TcpRelay(selector, connector, sink, stats, config.splitHello, config.mtu, config.maxTcpFlows, config.inspection)
    private val udp = UdpRelay(selector, connector, sink, stats, config.mtu, config.maxUdpFlows)
    private val queue = ConcurrentLinkedQueue<ByteArray>()
    private val queued = AtomicInteger()
    private val wakePending = AtomicBoolean()

    @Volatile private var running = false
    private var thread: Thread? = null

    @Synchronized
    fun start() {
        check(thread == null) { "already started" }
        running = true
        thread = Thread(::loop, "crocodile-relay").also {
            it.isDaemon = true
            it.start()
        }
    }

    /** Called from the TUN reader thread. [packet] must be a private copy. Returns false when it was dropped. */
    fun submit(packet: ByteArray): Boolean {
        if (!running) return false
        if (queued.incrementAndGet() > MAX_QUEUED) {
            queued.decrementAndGet()
            stats.onDropped() // like a congested link: the app's TCP retransmits
            return false
        }
        queue.add(packet)
        if (wakePending.compareAndSet(false, true)) selector.wakeup()
        return true
    }

    @Synchronized
    fun stop() {
        running = false
        try {
            selector.wakeup()
        } catch (_: ClosedSelectorException) {
        }
        thread?.let {
            it.join(2000)
            if (it.isAlive) it.interrupt()
        }
        thread = null
    }

    val activeTcpFlows: Int get() = tcp.flowCount

    /** For diagnosing stalls in tests; not synchronized with the relay thread. */
    fun describeFlows(): String = try {
        tcp.describe()
    } catch (e: RuntimeException) {
        "(busy: ${e.javaClass.simpleName})"
    }

    private fun loop() {
        var lastSweep = clock()
        try {
            while (running) {
                val wait = if (tcp.hasPendingTicks) TICK_MS else SWEEP_MS
                if (queued.get() > 0) selector.selectNow() else selector.select(wait)
                wakePending.set(false)
                var now = clock()
                drainQueue(now)
                handleKeys(now)
                now = clock()
                tcp.tick(now)
                tcp.flushAcks()
                if (now - lastSweep >= SWEEP_MS) {
                    lastSweep = now
                    tcp.sweep(now)
                    udp.sweep(now)
                    stats.setRelayActive(tcp.flowCount + udp.flowCount)
                }
            }
        } catch (e: IOException) {
            if (running) onFatal(e)
        } catch (e: ClosedSelectorException) {
            if (running) onFatal(e)
        } catch (e: RuntimeException) {
            if (running) onFatal(e)
        } finally {
            tcp.closeAll()
            udp.closeAll()
            try {
                selector.close()
            } catch (_: IOException) {
            }
            queue.clear()
            stats.setRelayActive(0)
        }
    }

    private fun drainQueue(now: Long) {
        var n = 0
        while (n++ < MAX_PACKETS_PER_ROUND) {
            val packet = queue.poll() ?: return
            queued.decrementAndGet()
            try {
                dispatch(packet, now)
            } catch (e: RuntimeException) {
                EngineLog.error("relay packet handler crashed", e)
            }
        }
    }

    private fun dispatch(packet: ByteArray, now: Long) {
        val ip = IpPackets.parse(packet, packet.size)
        if (ip == null) {
            stats.onDropped()
            return
        }
        when (ip.protocol) {
            IpPackets.PROTO_TCP -> {
                val seg = IpPackets.parseTcp(ip)
                when {
                    seg == null -> stats.onDropped()
                    !RelayPolicy.relayable(ip.dst) || (ip.version == 6 && config.blockIpv6) ||
                        seg.dstPort == RelayPolicy.PLAIN_DNS_PORT -> {
                        stats.onDropped()
                        tcp.reset(ip, seg) // refused quickly, so the app falls back at once instead of timing out
                    }
                    else -> tcp.onSegment(ip, seg, now)
                }
            }
            IpPackets.PROTO_UDP -> {
                val datagram = IpPackets.parseUdp(ip)
                when {
                    datagram == null -> stats.onDropped()
                    !RelayPolicy.relayable(ip.dst) || (ip.version == 6 && config.blockIpv6) ||
                        datagram.dstPort == RelayPolicy.PLAIN_DNS_PORT ||
                        datagram.dstPort == RelayPolicy.QUIC_PORT -> stats.onDropped()
                    else -> udp.onDatagram(ip, datagram, now)
                }
            }
            else -> stats.onDropped()
        }
    }

    private fun handleKeys(now: Long) {
        val keys = selector.selectedKeys().iterator()
        while (keys.hasNext()) {
            val key = keys.next()
            keys.remove()
            try {
                if (!key.isValid) continue
                when (val owner = key.attachment()) {
                    is TcpFlow -> tcp.onKey(owner, key.readyOps(), now)
                    is UdpFlow -> udp.onReadable(owner, now)
                }
            } catch (_: CancelledKeyException) {
                // the flow was closed by an earlier event of this round
            } catch (e: RuntimeException) {
                EngineLog.error("relay event handler crashed", e)
                key.cancel()
            }
        }
    }

    private companion object {
        const val MAX_QUEUED = 4096
        const val MAX_PACKETS_PER_ROUND = 512
        const val SWEEP_MS = 100L
        const val TICK_MS = 3L
    }
}
