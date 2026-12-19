package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.inspect.HttpTap
import app.crocodile.crocodile_https.engine.inspect.InspectionConfig
import app.crocodile.crocodile_https.engine.inspect.InspectionEnd
import app.crocodile.crocodile_https.engine.inspect.InspectionTls
import app.crocodile.crocodile_https.engine.inspect.KeyChain
import app.crocodile.crocodile_https.engine.inspect.TlsInspector
import app.crocodile.crocodile_https.engine.net.IpPacket
import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.net.PacketSink
import app.crocodile.crocodile_https.engine.net.TcpSegment
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.security.SecureRandom

internal enum class FlowState { CONNECTING, SYN_RCVD, ESTABLISHED, CLOSED }

internal enum class HelloPhase { WAITING, COLLECTING, DONE }

/** Whether a connection is looked into (the HTTPS inspection beta): decided once, from the app's first bytes. */
internal enum class InspectState { OFF, UNDECIDED, NO, YES }

internal data class FlowKey(
    val version: Int,
    val client: ByteBuffer,
    val clientPort: Int,
    val server: ByteBuffer,
    val serverPort: Int,
)

/** Payload that arrived ahead of the expected sequence number. */
internal class Pending(val seq: Long, val data: ByteArray)

/** One relayed TCP connection: the app's side (a user-space TCP endpoint) and the real connection to the server. */
internal class TcpFlow(
    val key: FlowKey,
    val version: Int,
    val clientAddr: ByteArray,
    val serverAddr: ByteArray,
    val clientPort: Int,
    val serverPort: Int,
    var channel: SocketChannel,
    val createdAt: Long,
) {
    var selectionKey: SelectionKey? = null
    var state = FlowState.CONNECTING
    var lastActive = createdAt

    // app -> server
    var rcvNxt = 0L
    val toServer = ByteQueue(TcpRelay.UP_CAPACITY)
    var appFin = false
    var shutdownDone = false
    var written = 0L
    var acceptedFromApp = 0L
    var readFromServer = 0L
    var ackedByApp = 0L
    var helloPhase = HelloPhase.WAITING
    var helloStartedAt = 0L
    var cuts = IntArray(0)
    var cutIndex = 0
    var resumeAt = 0L

    // The way the first TLS record is sent, and what is needed to send it again another way (see HelloStrategy).
    var strategy = HelloStrategy.TCP_SPLIT
    var rescuable = false // a ClientHello with a server name was seen
    var splitCounted = false
    var helloLength = 0
    var helloOut: ByteArray? = null // the bytes to write instead of the first [helloLength] bytes of toServer
    var helloPos = 0
    var helloSentAt = 0L
    var retained: ByteArray? = null // the first bytes the app sent, kept until the server answers
    var retainedLen = 0
    var retainBroken = false
    var serverAnswered = false
    var reconnecting = false
    var reconnectStartedAt = 0L

    // HTTPS inspection (beta). With an [inspector], [toServer] holds what the app sent (TLS records for the inspector),
    // [upstreamQ] what goes to the real server and [downstreamQ] what came from it; [toApp] is always what goes to the app.
    var inspectState = InspectState.OFF
    var inspector: TlsInspector? = null
    var upstreamQ: ByteQueue? = null
    var downstreamQ: ByteQueue? = null
    var appEofGiven = false
    var serverEofGiven = false
    var serverGone = false // the real connection ended (for an inspected flow; [serverEof] then means "send the app its FIN")
    var skipRecorded = false

    /** The queue that is written to the server, and the queue that the server's bytes are read into. */
    val up: ByteQueue get() = upstreamQ ?: toServer
    val down: ByteQueue get() = downstreamQ ?: toApp
    val serverReadClosed: Boolean get() = if (inspector != null) serverGone else serverEof

    /** Segments that arrived ahead of a hole, kept (sorted by sequence number) until the hole is filled. */
    val ahead = ArrayList<Pending>()
    var aheadBytes = 0

    // server -> app
    var iss = 0L
    var una = 0L
    var nxt = 0L

    val toApp = ByteQueue(TcpRelay.DOWN_CAPACITY)
    var peerWindow = 0

    /** Window scaling (RFC 7323): the shift the app uses for its window field, and ours. Both 0 when not negotiated. */
    var peerShift = 0
    var ourShift = 0

    /** An acknowledgement is owed to the app and will go out at the end of the round (or with the next data). */
    var ackDue = false
    var ackQueued = false
    var mss = 536
    var serverEof = false
    var finAcked = false
    var advertised = 0

    // timers
    var rto = TcpRelay.INITIAL_RTO_MS
    var retries = 0
    var dupAcks = 0
    var inRecovery = false
    var recoverPoint = 0L
    var deadline = 0L
    var lastProbe = 0L
}

/**
 * Terminates the app's TCP connections in user space and carries their bytes over real, protected sockets.
 * This is how a non-root VPN app can relay traffic: the kernel gives the app a connection to the (virtual)
 * server, this class plays that server, and a second connection goes to the real one.
 *
 * Normally it never reads or changes what is carried: the only thing it does to the bytes is to send the first TLS
 * record of a connection in several TCP segments (see [ClientHelloSplitter]). The one exception is the HTTPS
 * inspection beta: when the user turned it on (and installed this device's own certificate), connections of the
 * apps they chose are terminated by a [TlsInspector] and their plain content is shown to the user, in memory only.
 * The real server is still verified in full, and any connection that cannot be inspected is relayed untouched.
 *
 * All methods must be called from ONE thread (the relay thread), which also owns the [selector]; there is no
 * locking inside. Negotiated: MSS and, when the app offers it, window scaling (no SACK or timestamps), so
 * recovery is simple go-back-N. Acknowledgements for data from the app are sent once per round of processed
 * packets ([flushAcks]) instead of once per segment.
 */
internal class TcpRelay(
    private val selector: Selector,
    private val connector: RemoteConnector,
    private val sink: PacketSink,
    private val stats: EngineStats,
    private val splitHello: Boolean,
    private val mtu: Int,
    private val maxFlows: Int,
    private val inspection: InspectionConfig? = null,
    private val random: SecureRandom = SecureRandom(),
) {
    private val flows = HashMap<FlowKey, TcpFlow>()
    private val readBuffer = ByteBuffer.allocate(READ_CHUNK)
    private val writeScratch = ByteArray(WRITE_CHUNK)
    private val helloScratch = ByteArray(MAX_HELLO)
    private val resuming = ArrayList<TcpFlow>()
    private val strategies = StrategySelector()
    private val ackQueue = ArrayList<TcpFlow>()
    private val sendScratch = ByteArray(maxOf(mtu, 1500))
    private val inspectScratch = ByteArray(READ_CHUNK)

    /** Names whose apps refused our certificate: those are passed through untouched from then on (bounded, memory only). */
    private val notInspected = LinkedHashSet<String>()

    val flowCount: Int get() = flows.size

    // ------------------------------------------------------------------ packets from the app

    fun onSegment(ip: IpPacket, seg: TcpSegment, now: Long) {
        val flow = flows[keyOf(ip, seg)]
        if (flow == null) {
            if (seg.syn && !seg.hasAck && !seg.rst) open(ip, seg, now) else reset(ip, seg)
            return
        }
        handle(flow, seg, now)
    }

    /** Answers a segment that belongs to no connection the way a closed port does. Never answers a RST. */
    fun reset(ip: IpPacket, seg: TcpSegment) {
        if (seg.rst) return
        val out = if (seg.hasAck) {
            IpPackets.buildTcp(ip.dst, ip.src, seg.dstPort, seg.srcPort, seg.ack, 0, IpPackets.TCP_RST, 0, null, EMPTY)
        } else {
            val consumed = seg.data.size + (if (seg.syn) 1 else 0) + (if (seg.fin) 1 else 0)
            IpPackets.buildTcp(
                ip.dst, ip.src, seg.dstPort, seg.srcPort, 0, Seq.add(seg.seq, consumed),
                IpPackets.TCP_RST or IpPackets.TCP_ACK, 0, null, EMPTY,
            )
        }
        sink.write(out)
    }

    private fun open(ip: IpPacket, seg: TcpSegment, now: Long) {
        if (flows.size >= maxFlows) {
            stats.onRelayFailed()
            reset(ip, seg)
            return
        }
        val channel = try {
            connector.openTcp(ip.dst, seg.dstPort)
        } catch (e: IOException) {
            // Includes "could not protect the socket": refused rather than risk a loop.
            stats.onRelayFailed()
            reset(ip, seg)
            return
        } catch (e: RuntimeException) {
            EngineLog.error("relay could not open a connection", e)
            stats.onRelayFailed()
            reset(ip, seg)
            return
        }
        val key = keyOf(ip, seg)
        val flow = TcpFlow(key, ip.version, ip.src, ip.dst, seg.srcPort, seg.dstPort, channel, now)
        flow.rcvNxt = Seq.add(seg.seq, 1)
        flow.strategy = strategies.start()
        if (inspection != null && seg.dstPort == 443 && splitHello) flow.inspectState = InspectState.UNDECIDED
        flow.peerWindow = seg.window // the window of a SYN is never scaled
        seg.windowScale?.let {
            flow.peerShift = it
            flow.ourShift = OUR_SHIFT
        }
        flow.iss = random.nextInt().toLong() and 0xFFFFFFFFL
        flow.mss = minOf(seg.mss ?: defaultMss(ip.version), ourMss(ip.version))
        flows[key] = flow
        try {
            flow.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, flow)
            if (channel.isConnected) onConnected(flow, now)
        } catch (e: IOException) {
            stats.onRelayFailed()
            abort(flow, true)
        } catch (e: RuntimeException) {
            EngineLog.error("relay could not register a connection", e)
            stats.onRelayFailed()
            abort(flow, true)
        }
    }

    private fun onConnected(f: TcpFlow, now: Long) {
        try {
            f.channel.socket().tcpNoDelay = true // so that consecutive writes leave as separate segments
        } catch (e: IOException) {
            EngineLog.warn("could not set TCP_NODELAY", e)
        }
        f.state = FlowState.SYN_RCVD
        f.una = Seq.add(f.iss, 1)
        f.nxt = f.una
        f.deadline = now + SYN_RTO_MS
        stats.onRelayOpened()
        sendSynAck(f)
        updateInterest(f)
    }

    private fun handle(f: TcpFlow, seg: TcpSegment, now: Long) {
        f.lastActive = now
        if (seg.rst) {
            discard(f)
            return
        }
        when (f.state) {
            FlowState.CONNECTING, FlowState.CLOSED -> return // a retransmitted SYN: answered once the server side is up
            FlowState.SYN_RCVD -> {
                if (seg.syn) {
                    if (Seq.add(seg.seq, 1) == f.rcvNxt) sendSynAck(f)
                    return
                }
                if (!seg.hasAck) return
                if (seg.ack != Seq.add(f.iss, 1)) {
                    sink.write(
                        IpPackets.buildTcp(
                            f.serverAddr, f.clientAddr, f.serverPort, f.clientPort, seg.ack, 0, IpPackets.TCP_RST, 0, null, EMPTY,
                        ),
                    )
                    discard(f)
                    return
                }
                f.state = FlowState.ESTABLISHED
                f.deadline = 0
                f.retries = 0
                f.peerWindow = peerWindowOf(f, seg)
            }
            FlowState.ESTABLISHED -> {
                if (seg.syn) {
                    sendAck(f)
                    return
                }
                if (!seg.hasAck) return
            }
        }
        processAck(f, seg, now)
        processData(f, seg)
        afterInput(f, now)
    }

    private fun processAck(f: TcpFlow, seg: TcpSegment, now: Long) {
        val acked = Seq.diff(seg.ack, f.una)
        val sendable = f.toApp.size + (if (f.serverEof) 1 else 0)
        if (acked in 1..sendable) {
            val dataAcked = minOf(acked, f.toApp.size)
            f.ackedByApp += dataAcked
            f.toApp.drop(dataAcked)
            if (acked > dataAcked) f.finAcked = true
            f.una = seg.ack
            f.peerWindow = peerWindowOf(f, seg)
            f.retries = 0
            f.dupAcks = 0
            f.rto = INITIAL_RTO_MS
            f.deadline = if (f.nxt != f.una) now + f.rto else 0
            if (f.inRecovery) {
                if (Seq.diff(f.una, f.recoverPoint) >= 0) f.inRecovery = false else retransmitFirst(f) // partial ACK: next hole
            }
        } else if (acked == 0) {
            // A duplicate ACK: no data, nothing acknowledged, window not larger (a larger window is just an update).
            val window = peerWindowOf(f, seg)
            val duplicate = seg.data.isEmpty() && !seg.fin && f.nxt != f.una && window <= f.peerWindow
            f.peerWindow = window
            if (duplicate && ++f.dupAcks == 3 && !f.inRecovery) {
                f.inRecovery = true
                f.recoverPoint = f.nxt
                retransmitFirst(f) // fast retransmit
            }
        }
        // acked < 0 (old) or beyond what was ever sent: ignore it, but never let it move the window.
    }

    /** Sends the oldest unacknowledged segment again (the app's TCP keeps whatever came after it). */
    private fun retransmitFirst(f: TcpFlow) {
        val queued = f.toApp.size
        if (queued > 0) {
            val n = minOf(f.mss, queued)
            f.toApp.peek(0, sendScratch, 0, n)
            emit(f, f.una, IpPackets.TCP_ACK or (if (n == queued && !f.serverEof) IpPackets.TCP_PSH else 0), sendScratch, 0, n)
        } else if (f.serverEof) {
            emit(f, f.una, IpPackets.TCP_ACK or IpPackets.TCP_FIN, EMPTY)
        }
    }

    private fun processData(f: TcpFlow, seg: TcpSegment) {
        if (seg.data.isEmpty() && !seg.fin) {
            // An empty segment BEFORE what we expect is a zero-window probe or keepalive (it carries the sequence
            // number of the last byte already acknowledged). It must be answered, or an app whose send window we
            // closed would wait forever after a lost window update. Ordinary pure ACKs carry the expected number.
            if (Seq.diff(seg.seq, f.rcvNxt) < 0) sendAck(f)
            return
        }
        val skip = Seq.diff(f.rcvNxt, seg.seq)
        val length = seg.data.size
        if (skip < 0) {
            // Ahead of a hole (an earlier segment was lost). Keep it, and send a duplicate ACK so that the app's TCP
            // retransmits the missing piece at once; when that arrives the ACK jumps over everything kept here.
            if (!seg.fin) stashAhead(f, seg)
            sendAck(f)
            return
        }
        if (skip > length + (if (seg.fin) 1 else 0) || f.appFin) {
            sendAck(f) // a stale duplicate
            return
        }
        val fresh = length - skip
        var accepted = 0
        if (fresh > 0) {
            accepted = minOf(fresh, f.toServer.free)
            if (accepted > 0 && f.toServer.put(seg.data, skip, accepted)) {
                retain(f, seg.data, skip, accepted)
                f.rcvNxt = Seq.add(f.rcvNxt, accepted)
                if (f.inspector == null) f.acceptedFromApp += accepted
            }
            if (accepted == fresh) takeAhead(f)
        }
        if (seg.fin && accepted == maxOf(fresh, 0)) {
            f.appFin = true
            f.rcvNxt = Seq.add(f.rcvNxt, 1)
            sendAck(f) // the end of the app's stream is acknowledged at once
        } else {
            owe(f)
        }
    }

    private fun stashAhead(f: TcpFlow, seg: TcpSegment) {
        val length = seg.data.size
        if (f.aheadBytes + length > TcpRelay.UP_CAPACITY || f.ahead.size >= MAX_AHEAD) return
        if (Seq.diff(seg.seq, f.rcvNxt) + length > (MAX_WINDOW shl f.ourShift)) return // outside any window we have offered
        var i = 0
        while (i < f.ahead.size && Seq.diff(f.ahead[i].seq, seg.seq) < 0) i++
        if (i < f.ahead.size && f.ahead[i].seq == seg.seq && f.ahead[i].data.size >= length) return // already kept
        f.ahead.add(i, Pending(seg.seq, seg.data))
        f.aheadBytes += length
    }

    /** After the expected data arrived: moves kept segments that are now in order into the queue to the server. */
    private fun takeAhead(f: TcpFlow) {
        while (f.ahead.isNotEmpty()) {
            val p = f.ahead[0]
            val gap = Seq.diff(p.seq, f.rcvNxt)
            if (gap > 0) return // still a hole in front of it
            f.ahead.removeAt(0)
            f.aheadBytes -= p.data.size
            val skipBytes = -gap
            val fresh = p.data.size - skipBytes
            if (fresh <= 0) continue // fully received already
            val take = minOf(fresh, f.toServer.free)
            if (take > 0 && f.toServer.put(p.data, skipBytes, take)) {
                retain(f, p.data, skipBytes, take)
                f.rcvNxt = Seq.add(f.rcvNxt, take)
                if (f.inspector == null) f.acceptedFromApp += take
            }
            if (take < fresh) { // no room for all of it: keep the rest for later
                val rest = p.data.copyOfRange(skipBytes + maxOf(take, 0), p.data.size)
                f.ahead.add(0, Pending(f.rcvNxt, rest))
                f.aheadBytes += rest.size
                return
            }
        }
    }

    // ------------------------------------------------------------------ events from the server side

    fun onKey(f: TcpFlow, ops: Int, now: Long) {
        if (f.state == FlowState.CLOSED) return
        try {
            if (ops and SelectionKey.OP_CONNECT != 0 && f.state == FlowState.CONNECTING) {
                if (f.channel.finishConnect()) onConnected(f, now)
            } else if (ops and SelectionKey.OP_CONNECT != 0 && f.reconnecting) {
                if (f.channel.finishConnect()) onReconnected(f, now)
            }
            if (f.reconnecting) return
            if (f.state != FlowState.CONNECTING && ops and SelectionKey.OP_READ != 0) readServer(f, now)
            if (f.reconnecting || f.state == FlowState.CLOSED) return
            if (f.state != FlowState.CONNECTING && ops and SelectionKey.OP_WRITE != 0) {
                drainToServer(f, now)
            }
        } catch (e: IOException) {
            // The server reset the connection, was unreachable, or timed out. Before the hello was answered, that may
            // be a filter that disliked how it was sent: then it is sent again another way. Otherwise the app sees a
            // reset, like a direct connection.
            if (f.state == FlowState.ESTABLISHED && !f.reconnecting && tryRescue(f, now)) return
            if (f.state == FlowState.CONNECTING) stats.onRelayFailed()
            abort(f, true)
            return
        } catch (e: RuntimeException) {
            EngineLog.error("relay connection crashed", e)
            abort(f, true)
            return
        }
        if (f.state != FlowState.CLOSED) afterInput(f, now)
    }

    private fun readServer(f: TcpFlow, now: Long) {
        var rounds = 0
        while (rounds++ < MAX_READS_PER_EVENT && !f.serverReadClosed) {
            val room = f.down.free
            if (room <= 0) break
            readBuffer.clear()
            readBuffer.limit(minOf(READ_CHUNK, room))
            val n = f.channel.read(readBuffer)
            if (n < 0) {
                if (f.readFromServer == 0L && tryRescue(f, now)) return
                if (f.inspector != null) f.serverGone = true else f.serverEof = true
                break
            }
            if (n == 0) break
            if (!f.serverAnswered) serverAnswered(f)
            f.down.put(readBuffer.array(), 0, n)
            f.readFromServer += n
            f.lastActive = now
        }
    }

    /** Writes queued app bytes to the server. Throws on I/O errors; the caller aborts the flow. */
    private fun drainToServer(f: TcpFlow, now: Long) {
        if (f.helloPhase != HelloPhase.DONE || f.resumeAt != 0L || f.reconnecting) return
        val hello = f.helloOut
        if (hello != null) {
            while (f.helloPos < hello.size) {
                var n = hello.size - f.helloPos
                if (f.cutIndex < f.cuts.size) n = minOf(n, f.cuts[f.cutIndex] - f.helloPos)
                val w = f.channel.write(ByteBuffer.wrap(hello, f.helloPos, n))
                if (w <= 0) return
                f.helloPos += w
                f.written += w
                if (f.cutIndex < f.cuts.size && f.helloPos >= f.cuts[f.cutIndex]) {
                    f.cutIndex++
                    if (f.helloPos < hello.size) {
                        // Let this piece leave the machine as a packet of its own before the next one is written.
                        // Written back to back, the kernel may merge them again (TCP autocorking) and the split
                        // would be lost.
                        f.resumeAt = now + SPLIT_GAP_MS
                        resuming.add(f)
                        return
                    }
                }
                if (w < n) return
            }
            f.helloOut = null
            f.helloSentAt = now
        }
        val queue = f.up
        while (queue.size > 0) {
            val n = minOf(queue.size, WRITE_CHUNK)
            queue.peek(0, writeScratch, 0, n)
            val w = f.channel.write(ByteBuffer.wrap(writeScratch, 0, n))
            if (w <= 0) break
            queue.drop(w)
            f.written += w
            if (w < n) break
        }
        if (f.helloLength > 0 && f.helloSentAt == 0L && f.written >= f.helloLength) f.helloSentAt = now
        val ins = f.inspector
        val upDone = if (ins != null) ins.upstreamClosed && ins.pendingToServer() == 0 else f.appFin
        if (upDone && queue.size == 0 && f.helloOut == null && !f.shutdownDone) {
            f.shutdownDone = true
            f.channel.shutdownOutput()
        }
    }

    /** Decides how the first bytes of the connection are written, once enough of them are known. */
    private fun evaluateHello(f: TcpFlow, now: Long) {
        if (f.helloPhase == HelloPhase.DONE) return
        if (!splitHello) {
            f.helloPhase = HelloPhase.DONE
            return
        }
        val queue = f.up
        val size = queue.size
        if (size == 0) {
            if (f.appFin && f.inspector == null) f.helloPhase = HelloPhase.DONE
            return
        }
        if (f.helloPhase == HelloPhase.WAITING) {
            f.helloPhase = HelloPhase.COLLECTING
            f.helloStartedAt = now
        }
        val head = minOf(size, MAX_HELLO)
        queue.peek(0, helloScratch, 0, head)
        val record = ClientHello.recordLength(helloScratch, head)
        when {
            record == 0 || record > MAX_HELLO -> f.helloPhase = HelloPhase.DONE // not TLS: pass it through untouched
            record in 1..head -> {
                val bytes = helloScratch.copyOf(record)
                val plan = HelloPlanner.plan(f.strategy, bytes)
                f.helloPhase = HelloPhase.DONE
                f.helloLength = record
                f.rescuable = ClientHello.findSni(bytes, record) != null
                f.cutIndex = 0
                f.helloPos = 0
                if (plan.splits) {
                    f.cuts = plan.cuts
                    f.helloOut = plan.bytes
                    queue.drop(record) // the planned bytes are written from [helloOut] instead
                    if (!f.splitCounted) {
                        f.splitCounted = true
                        stats.onRelaySplit()
                    }
                } else {
                    f.cuts = IntArray(0)
                    f.helloOut = null
                }
            }
            now - f.helloStartedAt > HELLO_WAIT_MS || f.appFin -> f.helloPhase = HelloPhase.DONE // never hold bytes back for long
        }
    }

    // ------------------------------------------------------------------ HTTPS inspection (beta)

    /**
     * Decides, from the app's first bytes, whether this connection is looked into. Returns false while the first TLS
     * record is not complete yet (nothing is sent to the server in the meantime). A connection is inspected only when
     * it starts with a complete ClientHello that names a valid host that has not refused our certificate before;
     * everything else is relayed untouched exactly as without the option.
     */
    private fun decideInspection(f: TcpFlow, now: Long): Boolean {
        val config = inspection
        if (config == null || !config.enabled) {
            f.inspectState = InspectState.NO
            return true
        }
        val size = f.toServer.size
        if (size == 0) {
            if (f.appFin) {
                f.inspectState = InspectState.NO
                return true
            }
            return false
        }
        if (f.helloPhase == HelloPhase.WAITING) {
            f.helloPhase = HelloPhase.COLLECTING
            f.helloStartedAt = now
        }
        val head = minOf(size, MAX_HELLO)
        f.toServer.peek(0, helloScratch, 0, head)
        val record = ClientHello.recordLength(helloScratch, head)
        if (record == 0 || record > MAX_HELLO) {
            f.inspectState = InspectState.NO // not TLS
            return true
        }
        if (record < 0 || record > head) {
            if (now - f.helloStartedAt > HELLO_WAIT_MS || f.appFin) {
                f.inspectState = InspectState.NO
                return true
            }
            return false
        }
        val sni = ClientHello.findSni(helloScratch, record)
        val host = sni?.let { String(helloScratch, it.hostOffset, it.hostLength, Charsets.ISO_8859_1).lowercase().trimEnd('.') }
        if (host == null || !config.authority.canIssueFor(host) || host in notInspected) {
            f.inspectState = InspectState.NO
            return true
        }
        try {
            val issued = config.authority.issue(host)
            val inspector = TlsInspector(
                host,
                InspectionTls.serverContext(KeyChain(issued.chain, issued.key)),
                config.upstream,
                HttpTap(host, config.store),
                f.serverPort,
            )
            f.inspector = inspector
            f.upstreamQ = ByteQueue(UP_CAPACITY)
            f.downstreamQ = ByteQueue(DOWN_CAPACITY)
        } catch (e: Exception) {
            EngineLog.error("inspection could not start; the connection is relayed untouched", e)
            f.inspectState = InspectState.NO
            return true
        }
        f.inspectState = InspectState.YES
        // The hello the server will see is the inspector's own, so everything about "the first bytes" starts over.
        f.helloPhase = HelloPhase.WAITING
        f.helloStartedAt = 0
        f.retained = null
        f.retainedLen = 0
        f.retainBroken = false
        f.acceptedFromApp = 0
        config.store.noteInspected()
        return true
    }

    /**
     * Moves bytes between the app's TLS records, the inspector and the server's TLS records, with limits so that a
     * slow side slows the other down instead of filling memory. Returns true when something moved.
     */
    private fun pumpInspector(f: TcpFlow): Boolean {
        val ins = f.inspector ?: return false
        val config = inspection ?: return false
        val downQ = f.downstreamQ ?: return false
        var moved = false
        if (ins.end == null) {
            while (f.toServer.size > 0 && ins.pendingToApp() + ins.pendingToServer() < INSPECT_PENDING_MAX) {
                val n = f.toServer.take(inspectScratch, 0, inspectScratch.size)
                ins.fromApp(inspectScratch, 0, n)
                moved = true
            }
            while (downQ.size > 0 && ins.pendingToApp() + ins.pendingToServer() < INSPECT_PENDING_MAX) {
                val n = downQ.take(inspectScratch, 0, inspectScratch.size)
                ins.fromServer(inspectScratch, 0, n)
                moved = true
            }
            if (f.appFin && !f.appEofGiven && f.toServer.size == 0) {
                f.appEofGiven = true
                ins.appEof()
                moved = true
            }
            if (f.serverGone && !f.serverEofGiven && downQ.size == 0) {
                f.serverEofGiven = true
                ins.serverEof()
                moved = true
            }
            if (moved) ins.pump()
        }
        val upQ = f.up
        val before = upQ.size
        ins.drainToServer(upQ)
        val added = upQ.size - before
        if (added > 0) {
            var done = 0
            while (done < added) {
                val n = upQ.peek(before + done, inspectScratch, 0, minOf(inspectScratch.size, added - done))
                if (n <= 0) break
                retainBytes(f, inspectScratch, 0, n)
                done += n
            }
            f.acceptedFromApp += added
            moved = true
        }
        val toAppBefore = f.toApp.size
        ins.drainToApp(f.toApp)
        if (f.toApp.size != toAppBefore) moved = true

        val end = ins.end
        if (end != null && !f.skipRecorded) {
            f.skipRecorded = true
            if (end != InspectionEnd.CLOSED) config.store.skip(ins.host, end)
            if (end == InspectionEnd.APP_REJECTED_CERTIFICATE) {
                // The app does not trust the certificate made on this device (most apps do not, on Android 7 and later).
                // It ends here, with a reset like a failed connection, and the next one to this name is not inspected.
                notInspected.remove(ins.host)
                notInspected.add(ins.host)
                while (notInspected.size > MAX_NOT_INSPECTED) notInspected.remove(notInspected.first())
                abort(f, true)
                return moved
            }
        }
        if (!f.serverEof && ins.appClosed && ins.pendingToApp() == 0) {
            f.serverEof = true // the FIN to the app follows the last of its TLS records
            moved = true
        }
        return moved
    }

    // ------------------------------------------------------------------ sending the hello another way

    /** Keeps the first bytes the app sends (at most [MAX_RETAIN]) so they can be sent again on a new connection. */
    private fun retain(f: TcpFlow, data: ByteArray, off: Int, len: Int) {
        if (!splitHello || f.retainBroken || f.serverAnswered || len <= 0 || f.inspector != null) return
        retainBytes(f, data, off, len)
    }

    private fun retainBytes(f: TcpFlow, data: ByteArray, off: Int, len: Int) {
        if (!splitHello || f.retainBroken || f.serverAnswered || len <= 0) return
        val used = f.retainedLen
        if (used + len > MAX_RETAIN) {
            f.retainBroken = true
            f.retained = null
            return
        }
        var buf = f.retained
        if (buf == null || used + len > buf.size) {
            buf = (buf ?: ByteArray(0)).copyOf(minOf(MAX_RETAIN, maxOf(used + len, maxOf(buf?.size ?: 0, 1024) * 2)))
            f.retained = buf
        }
        System.arraycopy(data, off, buf, used, len)
        f.retainedLen = used + len
    }

    /** The server sent its first byte: the way the hello was sent worked, and the saved bytes are no longer needed. */
    private fun serverAnswered(f: TcpFlow) {
        f.serverAnswered = true
        if (f.rescuable) strategies.recordSuccess(f.strategy)
        f.retained = null
        f.retainedLen = 0
        f.retainBroken = true
    }

    /**
     * Only a ClientHello that was the app's whole first flight is ever sent again: nothing else went out, so the
     * server cannot have acted on anything, and no request can be repeated. Everything else (an HTTP request, early
     * data, a hello followed by more bytes) is never replayed.
     */
    private fun canRescue(f: TcpFlow): Boolean {
        if (!splitHello || !f.rescuable || f.reconnecting || f.state != FlowState.ESTABLISHED) return false
        if (f.serverAnswered || f.readFromServer != 0L || f.retainBroken || f.appFin) return false
        if (f.retainedLen != f.helloLength || f.acceptedFromApp != f.helloLength.toLong()) return false
        return f.strategy.next != null
    }

    /** Opens a new connection to the same server and sends the saved hello again with the next method. */
    private fun tryRescue(f: TcpFlow, now: Long): Boolean {
        if (!canRescue(f)) return false
        val saved = f.retained ?: return false
        val next = f.strategy.next ?: return false
        val channel = try {
            connector.openTcp(f.serverAddr, f.serverPort)
        } catch (e: IOException) {
            return false
        } catch (e: RuntimeException) {
            EngineLog.error("relay could not open a connection again", e)
            return false
        }
        val key = try {
            channel.register(selector, SelectionKey.OP_CONNECT, f)
        } catch (e: IOException) {
            try { channel.close() } catch (_: IOException) { }
            return false
        } catch (e: RuntimeException) {
            try { channel.close() } catch (_: IOException) { }
            return false
        }
        strategies.recordFailure(f.strategy)
        f.selectionKey?.cancel()
        try {
            f.channel.close()
        } catch (_: IOException) {
        }
        resuming.remove(f)
        f.channel = channel
        f.selectionKey = key
        f.reconnecting = true
        f.reconnectStartedAt = now
        f.strategy = next
        f.helloPhase = HelloPhase.WAITING
        f.helloOut = null
        f.helloPos = 0
        f.helloSentAt = 0
        f.cuts = IntArray(0)
        f.cutIndex = 0
        f.resumeAt = 0
        f.written = 0
        f.serverEof = false
        f.shutdownDone = false
        f.up.clear()
        f.up.put(saved, 0, f.retainedLen)
        stats.onRelayFallback()
        EngineLog.warn("a connection was sent again with another hello method")
        try {
            if (channel.isConnected) onReconnected(f, now) else updateInterest(f)
        } catch (e: IOException) {
            abort(f, true)
        }
        return true
    }

    private fun onReconnected(f: TcpFlow, now: Long) {
        try {
            f.channel.socket().tcpNoDelay = true
        } catch (e: IOException) {
            EngineLog.warn("could not set TCP_NODELAY", e)
        }
        f.reconnecting = false
        f.lastActive = now
        evaluateHello(f, now) // the saved hello is planned again with the new method
        updateInterest(f)
        drainToServer(f, now)
    }

    // ------------------------------------------------------------------ sending to the app

    private fun afterInput(f: TcpFlow, now: Long) {
        if (f.state == FlowState.CLOSED) return
        try {
            if (f.state == FlowState.ESTABLISHED || f.state == FlowState.SYN_RCVD) {
                if (f.inspectState == InspectState.UNDECIDED && !decideInspection(f, now)) {
                    updateInterest(f)
                    return // the app's first bytes are not all here yet; nothing is sent before it is known how they go
                }
                if (f.inspector != null) {
                    // Each round moves what can move: app -> inspector -> server and server -> inspector -> app.
                    var rounds = 0
                    do {
                        val moved = pumpInspector(f)
                        if (f.state == FlowState.CLOSED) return
                        evaluateHello(f, now)
                        if (f.state != FlowState.CONNECTING) drainToServer(f, now)
                        rounds++
                    } while (moved && rounds < MAX_INSPECT_ROUNDS)
                } else {
                    evaluateHello(f, now)
                    if (f.state != FlowState.CONNECTING) drainToServer(f, now)
                }
            }
        } catch (e: IOException) {
            abort(f, true)
            return
        }
        if (f.state == FlowState.ESTABLISHED) {
            pump(f, now)
            val w = availableWindow(f)
            if (w - f.advertised >= maxOf(f.mss * 2, UP_CAPACITY / 4) || (f.advertised < f.mss && w >= f.mss)) sendAck(f)
        }
        if (f.appFin && f.finAcked && f.toServer.size == 0 && f.up.size == 0) {
            if (f.ackDue) sendAck(f)
            discard(f) // both directions are finished and acknowledged
            return
        }
        updateInterest(f)
    }

    /** Sends as much queued server data as the app's window allows. The FIN is the last "byte" of the stream. */
    private fun pump(f: TcpFlow, now: Long) {
        val queued = f.toApp.size
        while (true) {
            val offset = Seq.diff(f.nxt, f.una)
            val total = queued + (if (f.serverEof) 1 else 0)
            if (offset >= total) break
            if (offset < queued) {
                val room = f.peerWindow - offset
                if (room <= 0) break
                val n = minOf(f.mss, queued - offset, room)
                f.toApp.peek(offset, sendScratch, 0, n)
                val flags = IpPackets.TCP_ACK or (if (offset + n == queued) IpPackets.TCP_PSH else 0)
                emit(f, f.nxt, flags, sendScratch, 0, n)
                f.nxt = Seq.add(f.nxt, n)
            } else {
                emit(f, f.nxt, IpPackets.TCP_ACK or IpPackets.TCP_FIN, EMPTY)
                f.nxt = Seq.add(f.nxt, 1)
            }
        }
        if (f.nxt != f.una && f.deadline == 0L) f.deadline = now + f.rto
    }

    private fun emit(
        f: TcpFlow,
        seq: Long,
        flags: Int,
        data: ByteArray,
        dataOffset: Int = 0,
        dataLength: Int = data.size - dataOffset,
        mssOption: Int? = null,
        windowScaleOption: Int? = null,
    ) {
        // The window of a SYN is never scaled; every later segment uses the negotiated shift.
        val shift = if (flags and IpPackets.TCP_SYN != 0) 0 else f.ourShift
        val bytes = if (shift == 0) minOf(f.toServer.free, MAX_WINDOW) else availableWindow(f)
        f.advertised = bytes
        f.ackDue = false // every segment we send carries the latest acknowledgement number
        sink.write(
            IpPackets.buildTcp(
                f.serverAddr, f.clientAddr, f.serverPort, f.clientPort, seq, f.rcvNxt, flags, bytes shr shift,
                mssOption, data, dataOffset, dataLength, windowScaleOption,
            ),
        )
    }

    private fun sendAck(f: TcpFlow) = emit(f, f.nxt, IpPackets.TCP_ACK, EMPTY)

    private fun sendSynAck(f: TcpFlow) = emit(
        f, f.iss, IpPackets.TCP_SYN or IpPackets.TCP_ACK, EMPTY, 0, 0, ourMss(f.version),
        if (f.ourShift != 0) f.ourShift else null,
    )

    /** How many bytes of window we can announce now (a multiple of the scale, at most what the field can carry). */
    private fun availableWindow(f: TcpFlow): Int {
        val w = minOf(f.toServer.free, MAX_WINDOW shl f.ourShift)
        return (w shr f.ourShift) shl f.ourShift
    }

    private fun peerWindowOf(f: TcpFlow, seg: TcpSegment): Int = seg.window shl f.peerShift

    /** Remembers that an acknowledgement is due; [flushAcks] sends it unless a data segment carries it first. */
    private fun owe(f: TcpFlow) {
        f.ackDue = true
        if (!f.ackQueued) {
            f.ackQueued = true
            ackQueue.add(f)
        }
    }

    /** Sends the acknowledgements that are still owed. Called by the relay thread at the end of every round. */
    fun flushAcks() {
        if (ackQueue.isEmpty()) return
        for (f in ackQueue) {
            f.ackQueued = false
            if (f.ackDue && f.state != FlowState.CLOSED && f.state != FlowState.CONNECTING) sendAck(f)
        }
        ackQueue.clear()
    }

    private fun ourMss(version: Int) = mtu - (if (version == 4) 40 else 60)

    private fun defaultMss(version: Int) = if (version == 4) 536 else 1220

    // ------------------------------------------------------------------ timers

    /** True while a split connection is waiting for its next piece to be written; the caller then polls [tick] often. */
    val hasPendingTicks: Boolean get() = resuming.isNotEmpty()

    /** Writes the next piece of every split connection whose pause is over. Cheap when nothing is waiting. */
    fun tick(now: Long) {
        if (resuming.isEmpty()) return
        val due = resuming.filter { now >= it.resumeAt }
        for (f in due) {
            resuming.remove(f)
            f.resumeAt = 0
            if (f.state != FlowState.CLOSED) afterInput(f, now)
        }
    }

    fun sweep(now: Long) {
        for (f in ArrayList(flows.values)) {
            if (f.state == FlowState.CLOSED) continue
            when (f.state) {
                FlowState.CONNECTING -> if (now - f.createdAt > CONNECT_TIMEOUT_MS) {
                    stats.onRelayFailed()
                    abort(f, true)
                }
                FlowState.SYN_RCVD -> if (now >= f.deadline) {
                    if (f.retries >= MAX_SYN_RETRIES) {
                        abort(f, true)
                    } else {
                        f.retries++
                        f.deadline = now + (SYN_RTO_MS shl f.retries)
                        sendSynAck(f)
                    }
                }
                FlowState.ESTABLISHED -> sweepEstablished(f, now)
                FlowState.CLOSED -> Unit
            }
        }
    }

    private fun sweepEstablished(f: TcpFlow, now: Long) {
        if (f.reconnecting) {
            if (now - f.reconnectStartedAt > CONNECT_TIMEOUT_MS) abort(f, true)
            return
        }
        if (f.helloPhase == HelloPhase.COLLECTING) afterInput(f, now)
        if (f.state == FlowState.CLOSED) return
        if (f.helloSentAt != 0L && f.helloOut == null && f.readFromServer == 0L && now - f.helloSentAt > ANSWER_TIMEOUT_MS &&
            canRescue(f) && tryRescue(f, now)
        ) {
            return // nothing came back: a filter may be dropping this hello silently
        }
        if (f.deadline != 0L && now >= f.deadline) {
            if (++f.retries > MAX_RETRIES) {
                abort(f, true)
                return
            }
            f.rto = minOf(f.rto * 2, MAX_RTO_MS)
            f.deadline = now + f.rto
            if (!f.inRecovery) {
                f.inRecovery = true
                f.recoverPoint = f.nxt
            }
            retransmitFirst(f)
        }
        val inFlight = Seq.diff(f.nxt, f.una)
        if (inFlight == 0 && f.toApp.size > 0 && f.peerWindow == 0 && now - f.lastProbe >= PROBE_MS) {
            // The app's window is closed: probe with one byte so that a lost window update cannot stall the flow.
            f.lastProbe = now
            val data = ByteArray(1)
            f.toApp.peek(0, data, 0, 1)
            emit(f, f.nxt, IpPackets.TCP_ACK, data)
            f.nxt = Seq.add(f.nxt, 1)
            if (f.deadline == 0L) f.deadline = now + f.rto
        }
        val idleLimit = if (f.appFin || f.serverEof) HALF_CLOSED_IDLE_MS else IDLE_MS
        if (now - f.lastActive > idleLimit) abort(f, true)
    }

    // ------------------------------------------------------------------ closing

    private fun updateInterest(f: TcpFlow) {
        val key = f.selectionKey ?: return
        if (!key.isValid) return
        var ops = 0
        if (f.state == FlowState.CONNECTING || f.reconnecting) {
            ops = SelectionKey.OP_CONNECT
        } else {
            if (!f.serverReadClosed && f.down.free > 0) ops = ops or SelectionKey.OP_READ
            if ((f.up.size > 0 || f.helloOut != null) && f.helloPhase == HelloPhase.DONE && f.resumeAt == 0L) {
                ops = ops or SelectionKey.OP_WRITE
            }
        }
        if (key.interestOps() != ops) key.interestOps(ops)
    }

    /** Ends the flow and tells the app with a reset (when [rst] is set and the app has seen the connection). */
    private fun abort(f: TcpFlow, rst: Boolean) {
        if (f.state == FlowState.CLOSED) return
        if (rst) {
            val flags = IpPackets.TCP_RST or IpPackets.TCP_ACK
            val seq = if (f.state == FlowState.CONNECTING) 0L else f.nxt
            sink.write(
                IpPackets.buildTcp(f.serverAddr, f.clientAddr, f.serverPort, f.clientPort, seq, f.rcvNxt, flags, 0, null, EMPTY),
            )
        }
        discard(f)
    }

    private fun discard(f: TcpFlow) {
        f.state = FlowState.CLOSED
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

    /** One line per connection, for diagnosing a stall in tests. Reads relay-thread state without locking. */
    fun describe(): String = flows.values.toList().joinToString("\n") { f ->
        "state=${f.state} fromApp=${f.acceptedFromApp} toServerWritten=${f.written} fromServer=${f.readFromServer} ackedByApp=${f.ackedByApp} una=${f.una} nxt=${f.nxt} rcvNxt=${f.rcvNxt} toApp=${f.toApp.size} " +
            "toServer=${f.toServer.size} peerWin=${f.peerWindow} adv=${f.advertised} rto=${f.rto} retries=${f.retries} " +
            "deadline=${f.deadline} appFin=${f.appFin} serverEof=${f.serverEof} finAcked=${f.finAcked} " +
            "hello=${f.helloPhase} interest=${f.selectionKey?.let { if (it.isValid) it.interestOps() else -1 }}"
    }

    private fun keyOf(ip: IpPacket, seg: TcpSegment) =
        FlowKey(ip.version, ByteBuffer.wrap(ip.src), seg.srcPort, ByteBuffer.wrap(ip.dst), seg.dstPort)

    companion object {
        const val UP_CAPACITY = 131_072
        const val DOWN_CAPACITY = 262_144
        const val INITIAL_RTO_MS = 300L
        private const val MAX_RTO_MS = 4_000L
        private const val SYN_RTO_MS = 1_000L
        private const val MAX_SYN_RETRIES = 4
        private const val MAX_RETRIES = 10
        private const val CONNECT_TIMEOUT_MS = 30_000L
        private const val IDLE_MS = 30 * 60_000L
        private const val HALF_CLOSED_IDLE_MS = 5 * 60_000L
        private const val PROBE_MS = 1_000L
        private const val HELLO_WAIT_MS = 700L
        private const val ANSWER_TIMEOUT_MS = 3_000L
        private const val MAX_RETAIN = 16_384
        private const val SPLIT_GAP_MS = 10L
        private const val MAX_HELLO = 16_384
        private const val MAX_WINDOW = 65_535
        private const val INSPECT_PENDING_MAX = 65_536
        private const val MAX_INSPECT_ROUNDS = 6
        private const val MAX_NOT_INSPECTED = 200

        /** The shift that lets a 16-bit window field describe [UP_CAPACITY]. */
        private val OUR_SHIFT: Int = generateSequence(0) { it + 1 }.first { (UP_CAPACITY shr it) <= MAX_WINDOW }
        private const val MAX_AHEAD = 64
        private const val READ_CHUNK = 16_384
        private const val WRITE_CHUNK = 16_384
        private const val MAX_READS_PER_EVENT = 4
        private val EMPTY = ByteArray(0)
    }
}
