package app.crocodile.crocodile_https.engine.upstream.quic

import app.crocodile.crocodile_https.engine.upstream.ConnectionClosedException
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.TreeMap
import java.util.TreeSet

/**
 * A client-side QUIC v1 connection (RFC 9000, 9001) that carries DNS over QUIC (RFC 9250).
 *
 * The API is blocking and single-threaded: the caller owns the connection while it calls
 * [connect] or [query]. There is no background thread, so an idle connection does nothing
 * (and answers nothing) until it is used again - the pool therefore keeps idle time short.
 *
 * Deliberate limits: one connection ID, no migration, no key update, no 0-RTT, no resumption,
 * no congestion control (a DNS exchange is a handful of small packets). Loss recovery is
 * probe-timeout retransmission of every unacknowledged frame with exponential backoff.
 */
internal class QuicConnection(
    private val socket: DatagramSocket,
    private val serverName: String,
    validator: ChainValidator,
    private val random: SecureRandom = SecureRandom(),
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private enum class Level { INITIAL, HANDSHAKE, APPLICATION }

    private inner class Space(val level: Level) {
        var send: PacketKeys? = null
        var recv: PacketKeys? = null
        var nextPn = 0L
        var largestRecv = -1L
        val received = TreeSet<Long>()
        var ackPending = false
        var dropped = false
        val pending = ArrayDeque<Frame>()
        val inFlight = TreeMap<Long, List<Frame>>()
        var cryptoSendOffset = 0L
        val cryptoSegments = TreeMap<Long, ByteArray>()
        var cryptoReadOffset = 0L
        var cryptoBuf = java.io.ByteArrayOutputStream()

        val canSend get() = send != null && !dropped
        fun hasWork() = canSend && (pending.isNotEmpty() || ackPending)
    }

    private class StreamState(val id: Long) {
        val segments = TreeMap<Long, ByteArray>()
        val data = java.io.ByteArrayOutputStream()
        var finalSize = -1L
        var reset = false
        val complete get() = finalSize >= 0 && data.size().toLong() == finalSize
    }

    private val initial = Space(Level.INITIAL)
    private val handshake = Space(Level.HANDSHAKE)
    private val app = Space(Level.APPLICATION)
    private val spaces = listOf(initial, handshake, app)

    private val scid = ByteArray(CID_LEN).also { random.nextBytes(it) }
    private val originalDcid = ByteArray(CID_LEN).also { random.nextBytes(it) }
    private var peerCid = originalDcid
    private var peerCidSet = false
    private var retryScid: ByteArray? = null
    private var token = ByteArray(0)
    private var retried = false

    private val tls = Tls13Client(serverName, TransportParams.encodeClient(scid, MAX_DATA, STREAM_DATA), validator, random)

    private val streams = HashMap<Long, StreamState>()
    private var nextStream = 0L
    private var peerMaxStreams = 0L
    private var peerMaxData = 0L
    private var peerStreamData = 0L
    private var peerIdleMs = 0L
    private var bytesReceived = 0L
    private var queries = 0

    private var closedByPeer: String? = null
    private var closed = false
    private var handshakeDone = false
    private var peerParamsChecked = false
    private var lastActivity = nanoTime()

    private var srtt = INITIAL_RTT_NS
    private var rttvar = INITIAL_RTT_NS / 2
    private var ptoCount = 0
    private var ptoDeadline = 0L

    private val buf = ByteArray(4096)

    init {
        tls.onHandshakeSecrets = { client, server ->
            handshake.send = PacketKeys.fromSecret(client)
            handshake.recv = PacketKeys.fromSecret(server)
        }
        tls.onApplicationSecrets = { client, server ->
            app.send = PacketKeys.fromSecret(client)
            app.recv = PacketKeys.fromSecret(server)
        }
        installInitialKeys(originalDcid)
    }

    private fun installInitialKeys(dcid: ByteArray) {
        val s = QuicCrypto.initialSecrets(dcid)
        initial.send = PacketKeys.fromSecret(s.client)
        initial.recv = PacketKeys.fromSecret(s.server)
    }

    /** True while another query may use this connection. */
    val usable: Boolean
        get() = !closed && closedByPeer == null && tls.isConnected && nextStream < peerMaxStreams &&
            queries < MAX_QUERIES && bytesReceived < MAX_DATA * 3 / 4 &&
            (peerIdleMs == 0L || (nanoTime() - lastActivity) / 1_000_000L < peerIdleMs * 2 / 3)

    fun idleMillis(): Long = (nanoTime() - lastActivity) / 1_000_000L

    // ---- public operations -------------------------------------------------------------------

    @Throws(IOException::class)
    fun connect(budgetMs: Int) {
        val deadline = nanoTime() + budgetMs * 1_000_000L
        tls.start()
        pump(deadline) { tls.isConnected }
    }

    /** Sends [dns] on a fresh bidirectional stream (RFC 9250 §4.2) and returns the response message. */
    @Throws(IOException::class)
    fun query(dns: ByteArray, budgetMs: Int): ByteArray {
        if (!usable) throw ConnectionClosedException()
        val deadline = nanoTime() + budgetMs * 1_000_000L
        val framed = ByteArray(2 + dns.size)
        framed[0] = (dns.size shr 8).toByte()
        framed[1] = dns.size.toByte()
        System.arraycopy(dns, 0, framed, 2, dns.size)
        if (framed.size > peerStreamData || bytesSentData + framed.size > peerMaxData) {
            throw quicProtocol("server flow-control limit too small for a DNS query")
        }
        bytesSentData += framed.size
        val id = nextStream * 4
        nextStream++
        queries++
        val st = StreamState(id)
        streams[id] = st
        app.pending.addLast(Frame.Stream(id, 0, framed, true))
        try {
            pump(deadline) { st.complete || st.reset }
        } finally {
            streams.remove(id)
        }
        if (st.reset) throw quicProtocol("server reset the stream")
        val raw = st.data.toByteArray()
        if (raw.size < 2) throw quicProtocol("short DoQ response")
        val len = ((raw[0].toInt() and 0xFF) shl 8) or (raw[1].toInt() and 0xFF)
        if (len != raw.size - 2 || len < 12) throw quicProtocol("bad DoQ response length")
        flushQuietly()
        return raw.copyOfRange(2, raw.size)
    }

    private var bytesSentData = 0L

    /** Best-effort polite shutdown (RFC 9000 §10.2): one CONNECTION_CLOSE, no waiting. */
    fun close() {
        if (closed) return
        try {
            if (app.canSend && closedByPeer == null) {
                app.pending.clear()
                app.pending.addLast(Frame.ConnectionClose(0, ""))
                flush()
            }
        } catch (_: IOException) {
        } catch (_: RuntimeException) {
        } finally {
            closed = true
            try { socket.close() } catch (_: RuntimeException) {}
        }
    }

    // ---- event loop --------------------------------------------------------------------------

    private fun flushQuietly() {
        try { flush() } catch (_: IOException) {}
    }

    private inline fun pump(deadline: Long, done: () -> Boolean) {
        while (true) {
            flush()
            failIfClosed()
            if (done()) return
            val now = nanoTime()
            if (now >= deadline) throw UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "QUIC exchange timed out")
            val inFlight = spaces.any { it.inFlight.isNotEmpty() }
            val wake = if (inFlight) minOf(deadline, ptoDeadline) else deadline
            socket.soTimeout = maxOf(1L, (wake - now + 999_999L) / 1_000_000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            val packet = DatagramPacket(buf, buf.size)
            try {
                socket.receive(packet)
            } catch (_: SocketTimeoutException) {
                if (spaces.any { it.inFlight.isNotEmpty() } && nanoTime() >= ptoDeadline) onProbeTimeout()
                continue
            }
            lastActivity = nanoTime()
            handleDatagram(buf, packet.length)
        }
    }

    private fun failIfClosed() {
        if (closedByPeer != null) throw ConnectionClosedException()
    }

    private fun ptoInterval(): Long {
        val base = srtt + maxOf(4 * rttvar, 1_000_000L) + (if (handshakeDone) MAX_ACK_DELAY_NS else 0L)
        return base shl minOf(ptoCount, 10)
    }

    private fun onProbeTimeout() {
        ptoCount++
        if (ptoCount > MAX_PTO) throw UpstreamFailure(UpstreamFailure.Kind.TIMEOUT, "QUIC peer is not answering")
        var queued = false
        for (sp in spaces) {
            if (sp.dropped || sp.inFlight.isEmpty()) continue
            for (frames in sp.inFlight.values) for (f in frames) sp.pending.addLast(f)
            sp.inFlight.clear()
            queued = true
        }
        if (!queued) return
        ptoDeadline = nanoTime() + ptoInterval()
    }

    // ---- sending -----------------------------------------------------------------------------

    private fun flush() {
        if (closed) return
        while (true) {
            for (sp in spaces) {
                if (sp.level != Level.APPLICATION) drainTls(sp)
                if (sp.ackPending && sp.received.isNotEmpty() && sp.pending.none { it is Frame.Ack }) {
                    sp.pending.addFirst(Frame.buildAck(sp.received))
                }
                sp.ackPending = false
            }
            val ready = spaces.filter { it.canSend && it.pending.isNotEmpty() }
            if (ready.isEmpty()) return
            sentEliciting = false
            val dg = ByteWriter(MAX_DATAGRAM)
            val needsPadding = ready.any { it.level == Level.INITIAL && it.pending.any { f -> f.ackEliciting } }
            var packets = 0
            for ((i, sp) in ready.withIndex()) {
                val room = MAX_DATAGRAM - dg.size
                if (room < 64 && packets > 0) break
                val isLast = i == ready.lastIndex
                val bytes = buildPacket(sp, room, if (needsPadding && isLast) MAX_DATAGRAM - dg.size else 0) ?: continue
                dg.bytes(bytes)
                packets++
                if (sp.level == Level.HANDSHAKE && !initial.dropped) discard(initial)
            }
            if (packets == 0) return
            val out = dg.toByteArray()
            try {
                socket.send(DatagramPacket(out, out.size))
            } catch (e: IOException) {
                throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "UDP send failed", e)
            }
            if (sentEliciting) {
                lastSendForRtt = nanoTime()
                ptoDeadline = lastSendForRtt + ptoInterval()
            }
        }
    }

    private fun discard(sp: Space) {
        sp.dropped = true
        sp.pending.clear()
        sp.inFlight.clear()
        sp.ackPending = false
    }

    private fun drainTls(sp: Space) {
        val out = tls.outgoing.getValue(if (sp.level == Level.INITIAL) Tls13Client.Level.INITIAL else Tls13Client.Level.HANDSHAKE)
        if (out.size() == 0) return
        val data = out.toByteArray()
        out.reset()
        sp.pending.addLast(Frame.Crypto(sp.cryptoSendOffset, data))
        sp.cryptoSendOffset += data.size
    }

    /** Builds one protected packet holding as many pending frames as fit into [room] bytes. */
    private fun buildPacket(sp: Space, room: Int, padTo: Int): ByteArray? {
        val keys = sp.send ?: return null
        val long = sp.level != Level.APPLICATION
        val headerLen = if (long) {
            1 + 4 + 1 + peerCid.size + 1 + scid.size + (if (sp.level == Level.INITIAL) ByteWriter.varintSize(token.size.toLong()) + token.size else 0) + 2 + PN_LEN
        } else 1 + peerCid.size + PN_LEN
        val maxPayload = room - headerLen - TAG_LEN
        if (maxPayload < 24) return null

        val frames = ArrayList<Frame>()
        var used = 0
        while (sp.pending.isNotEmpty()) {
            val f = sp.pending.first()
            val left = maxPayload - used
            if (f.size <= left) {
                sp.pending.removeFirst(); frames.add(f); used += f.size
                continue
            }
            val split = when (f) {
                is Frame.Crypto -> f.take(left)
                is Frame.Stream -> f.take(left)
                else -> null
            }
            if (split == null) break
            sp.pending.removeFirst()
            frames.add(split.first); used += split.first.size
            split.second?.let { sp.pending.addFirst(it) }
            break
        }
        if (frames.isEmpty()) return null

        val payload = ByteWriter(maxPayload)
        for (f in frames) f.encode(payload)
        // Header protection needs 4 bytes of packet number plus a 16-byte sample.
        val minPayload = maxOf(4, if (padTo > 0) padTo - headerLen - TAG_LEN else 0)
        while (payload.size < minOf(minPayload, maxPayload)) payload.u8(0) // PADDING frames
        val plain = payload.toByteArray()

        val pn = sp.nextPn++
        val header = ByteWriter(headerLen)
        if (long) {
            val type = if (sp.level == Level.INITIAL) 0 else 2
            header.u8(0xC0 or (type shl 4) or (PN_LEN - 1)).u32(QuicCrypto.VERSION_1)
            header.u8(peerCid.size).bytes(peerCid).u8(scid.size).bytes(scid)
            if (sp.level == Level.INITIAL) header.varint(token.size.toLong()).bytes(token)
            header.varint2(PN_LEN + plain.size + TAG_LEN)
        } else {
            header.u8(0x40 or (PN_LEN - 1)).bytes(peerCid)
        }
        val pnOffset = header.size
        header.u32(pn and 0xFFFF_FFFFL)
        val aad = header.toByteArray()
        val sealed = keys.seal(pn, aad, plain)
        val packet = aad + sealed

        val mask = keys.headerMask(packet.copyOfRange(pnOffset + 4, pnOffset + 4 + 16))
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and (if (long) 0x0F else 0x1F))).toByte()
        for (i in 0 until PN_LEN) packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()

        val reliable = frames.filter { it.ackEliciting }
        if (reliable.isNotEmpty()) {
            sp.inFlight[pn] = reliable
            sentEliciting = true
        }
        return packet
    }

    // ---- receiving ---------------------------------------------------------------------------

    private fun handleDatagram(data: ByteArray, length: Int) {
        var pos = 0
        while (pos < length) {
            val consumed = handlePacket(data, pos, length)
            if (consumed <= 0) return
            pos += consumed
        }
    }

    /** Returns the number of bytes this packet used, or 0 to drop the rest of the datagram. */
    private fun handlePacket(d: ByteArray, start: Int, limit: Int): Int {
        val first = d[start].toInt() and 0xFF
        val r = ByteReader(d, start, limit)
        r.u8()
        if (first and 0x80 != 0) {
            if (r.remaining < 5) return 0
            val version = r.u32()
            val dcid = r.bytes(r.u8())
            val sc = r.bytes(r.u8())
            if (version == 0L) throw quicProtocol("server does not speak QUIC v1")
            if (version != QuicCrypto.VERSION_1) return 0
            val type = (first shr 4) and 3
            if (type == 3) {
                handleRetry(d, start, limit, dcid, sc)
                return 0
            }
            if (!dcid.contentEquals(scid)) return 0
            if (type == 1) { // 0-RTT is never valid towards a client
                return 0
            }
            val sp = if (type == 0) initial else handshake
            if (type == 0) r.skip(r.varint().toInt().also { if (it < 0 || it > r.remaining) throw quicProtocol("bad token length") })
            val len = r.varint()
            if (len > r.remaining) return 0
            val pnOffset = r.pos
            val end = pnOffset + len.toInt()
            val plain = unprotect(sp, d, start, pnOffset, end, true) ?: return end - start
            if (!peerCidSet && type == 0) {
                peerCid = sc
                peerCidSet = true
            } else if (!peerCidSet || !sc.contentEquals(peerCid)) {
                return end - start
            }
            processFrames(sp, plain.second)
            return end - start
        }
        // short header
        if (first and 0x40 == 0) return 0
        if (limit - start < 1 + CID_LEN + PN_LEN + 16) return 0
        val dcid = r.bytes(CID_LEN)
        if (!dcid.contentEquals(scid)) return 0
        val sp = app
        val pnOffset = r.pos
        val plain = unprotect(sp, d, start, pnOffset, limit, false) ?: return 0
        processFrames(sp, plain.second)
        return 0 // a short-header packet always runs to the end of the datagram
    }

    /** Removes header protection and decrypts; returns (packet number, frame bytes) or null to drop. */
    private fun unprotect(sp: Space, d: ByteArray, start: Int, pnOffset: Int, end: Int, long: Boolean): Pair<Long, ByteArray>? {
        val keys = sp.recv ?: return null
        if (sp.dropped) return null
        if (pnOffset + 4 + 16 > end) return null
        val mask = keys.headerMask(d.copyOfRange(pnOffset + 4, pnOffset + 4 + 16))
        val firstByte = (d[start].toInt() xor (mask[0].toInt() and (if (long) 0x0F else 0x1F))) and 0xFF
        if (long && firstByte and 0x0C != 0) return null // reserved bits must be zero
        if (!long && firstByte and 0x18 != 0) return null
        val pnLen = (firstByte and 3) + 1
        if (pnOffset + pnLen + 16 > end) return null
        var truncated = 0L
        for (i in 0 until pnLen) truncated = (truncated shl 8) or ((d[pnOffset + i].toInt() xor mask[1 + i].toInt()).toLong() and 0xFF)
        val pn = decodePn(sp.largestRecv, truncated, pnLen * 8)
        val aad = d.copyOfRange(start, pnOffset + pnLen)
        aad[0] = firstByte.toByte()
        for (i in 0 until pnLen) aad[pnOffset - start + i] = (truncated shr (8 * (pnLen - 1 - i))).toByte()
        val ciphertext = d.copyOfRange(pnOffset + pnLen, end)
        val plain = keys.open(pn, aad, ciphertext) ?: return null
        if (!sp.received.add(pn)) return null // duplicate
        if (pn > sp.largestRecv) sp.largestRecv = pn
        while (sp.received.size > 256) sp.received.pollFirst()
        return pn to plain
    }

    private fun handleRetry(d: ByteArray, start: Int, limit: Int, dcid: ByteArray, sc: ByteArray) {
        if (retried || peerCidSet) return // at most one Retry, and never after a server Initial
        if (!dcid.contentEquals(scid)) return
        val r = ByteReader(d, start, limit)
        r.u8(); r.u32(); r.skip(1 + dcid.size); r.skip(1 + sc.size)
        val tokenLen = r.remaining - 16
        if (tokenLen <= 0) return
        val withoutTag = d.copyOfRange(start, limit - 16)
        val tag = d.copyOfRange(limit - 16, limit)
        if (!java.security.MessageDigest.isEqual(QuicCrypto.retryTag(originalDcid, withoutTag), tag)) return
        token = d.copyOfRange(limit - 16 - tokenLen, limit - 16)
        retried = true
        retryScid = sc
        peerCid = sc
        installInitialKeys(sc)
        // The whole ClientHello flight goes out again, carrying the token.
        for (frames in initial.inFlight.values) for (f in frames) initial.pending.addLast(f)
        initial.inFlight.clear()
    }

    private fun processFrames(sp: Space, payload: ByteArray) {
        val r = ByteReader(payload)
        var eliciting = false
        var sawAny = false
        while (r.remaining > 0) {
            val type = r.varint()
            sawAny = true
            if (type != 0L && type != 2L && type != 3L && type != 0x1CL) {
                // Everything except PADDING, ACK and CONNECTION_CLOSE(0x1c) is ack-eliciting.
                eliciting = true
            }
            if (sp.level != Level.APPLICATION && type !in LOW_LEVEL_FRAMES) {
                throw quicProtocol("frame type not allowed at this encryption level")
            }
            when (type) {
                0L -> Unit
                1L -> Unit
                2L, 3L -> onAck(sp, r, type == 3L)
                4L -> { // RESET_STREAM
                    val id = r.varint(); r.varint(); r.varint()
                    streams[id]?.reset = true
                }
                5L -> { r.varint(); r.varint() } // STOP_SENDING: nothing to do, we never send on those streams afterwards
                6L -> onCrypto(sp, r)
                7L -> r.skip(r.varint().toInt().also { if (it < 0 || it > r.remaining) throw quicProtocol("bad token") })
                in 8L..15L -> onStream(type.toInt(), r)
                0x10L -> peerMaxData = maxOf(peerMaxData, r.varint())
                0x11L -> { val id = r.varint(); val max = r.varint(); if (id % 4 == 0L) peerStreamData = maxOf(peerStreamData, max) }
                0x12L -> peerMaxStreams = maxOf(peerMaxStreams, r.varint())
                0x13L -> r.varint()
                0x14L -> r.varint()
                0x15L -> { r.varint(); r.varint() }
                0x16L, 0x17L -> r.varint()
                0x18L -> {
                    r.varint(); r.varint()
                    val n = r.u8()
                    if (n < 1 || n > 20) throw quicProtocol("bad connection id length")
                    r.skip(n + 16)
                }
                0x19L -> r.varint()
                0x1AL -> if (sp.level == Level.APPLICATION) app.pending.addLast(Frame.PathResponse(r.bytes(8))) else r.skip(8)
                0x1BL -> r.skip(8)
                0x1CL, 0x1DL -> {
                    val code = r.varint()
                    if (type == 0x1CL) r.varint()
                    r.skip(r.varint().toInt().also { if (it < 0 || it > r.remaining) throw quicProtocol("bad close reason") })
                    closedByPeer = "code $code"
                    return
                }
                0x1EL -> {
                    handshakeDone = true
                    discard(handshake)
                }
                else -> throw quicProtocol("unknown frame type")
            }
        }
        if (!sawAny) throw quicProtocol("packet without frames")
        if (eliciting) sp.ackPending = true
    }

    private fun onAck(sp: Space, r: ByteReader, ecn: Boolean) {
        val largest = r.varint()
        r.varint() // ack delay
        val count = r.varint()
        if (count > 256) throw quicProtocol("too many ACK ranges")
        var hi = largest
        val firstRange = r.varint()
        var newlyAcked = false
        var largestSentTimeMatters = false
        fun ackRange(lo: Long, high: Long) {
            if (lo < 0 || lo > high) throw quicProtocol("bad ACK range")
            val sub = sp.inFlight.subMap(lo, true, high, true)
            if (sub.isNotEmpty()) {
                newlyAcked = true
                sub.clear()
            }
        }
        if (largest >= sp.nextPn) throw quicProtocol("ACK of a packet that was never sent")
        ackRange(hi - firstRange, hi)
        var lo = hi - firstRange
        for (i in 0 until count.toInt()) {
            val gap = r.varint()
            val len = r.varint()
            hi = lo - gap - 2
            lo = hi - len
            ackRange(lo, hi)
        }
        if (ecn) { r.varint(); r.varint(); r.varint() }
        if (newlyAcked) {
            ptoCount = 0
            ptoDeadline = nanoTime() + ptoInterval()
            largestSentTimeMatters = true
        }
        if (largestSentTimeMatters) updateRtt()
    }

    private var lastSendForRtt = 0L
    private var sentEliciting = false

    private fun updateRtt() {
        // A coarse sample: time since the last probe/flight. Good enough to size the PTO for tiny exchanges.
        val sample = nanoTime() - lastSendForRtt
        if (lastSendForRtt == 0L || sample <= 0 || sample > 10_000_000_000L) return
        rttvar = (3 * rttvar + kotlin.math.abs(srtt - sample)) / 4
        srtt = (7 * srtt + sample) / 8
    }

    private fun onCrypto(sp: Space, r: ByteReader) {
        val offset = r.varint()
        val len = r.varint()
        if (len > r.remaining) throw quicProtocol("truncated CRYPTO frame")
        val data = r.bytes(len.toInt())
        if (offset + len > MAX_CRYPTO_BYTES) throw quicProtocol("handshake data too large")
        if (offset + len <= sp.cryptoReadOffset) return
        sp.cryptoSegments.merge(offset, data) { a, b -> if (a.size >= b.size) a else b }
        // Move contiguous data into the reassembly buffer.
        while (true) {
            val e = sp.cryptoSegments.firstEntry() ?: break
            if (e.key > sp.cryptoReadOffset) break
            sp.cryptoSegments.remove(e.key)
            val skip = (sp.cryptoReadOffset - e.key).toInt()
            if (skip < e.value.size) {
                sp.cryptoBuf.write(e.value, skip, e.value.size - skip)
                sp.cryptoReadOffset += e.value.size - skip
            }
        }
        // Hand complete handshake messages to TLS.
        while (true) {
            val b = sp.cryptoBuf.toByteArray()
            if (b.size < 4) break
            val msgLen = ((b[1].toInt() and 0xFF) shl 16) or ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF)
            if (msgLen > MAX_CRYPTO_BYTES) throw quicProtocol("handshake message too large")
            if (b.size < 4 + msgLen) break
            val msg = b.copyOfRange(0, 4 + msgLen)
            sp.cryptoBuf.reset()
            sp.cryptoBuf.write(b, 4 + msgLen, b.size - 4 - msgLen)
            tls.receive(
                when (sp.level) {
                    Level.INITIAL -> Tls13Client.Level.INITIAL
                    Level.HANDSHAKE -> Tls13Client.Level.HANDSHAKE
                    Level.APPLICATION -> Tls13Client.Level.APPLICATION
                },
                msg,
            )
            afterTlsMessage()
        }
    }

    private fun afterTlsMessage() {
        if (peerParamsChecked) return
        val raw = tls.peerTransportParameters ?: return
        val p = TransportParams.parse(raw)
        val odcid = p[TransportParams.ORIGINAL_DCID] ?: throw quicProtocol("missing original_destination_connection_id")
        if (!odcid.contentEquals(originalDcid)) throw quicProtocol("original_destination_connection_id mismatch")
        val isc = p[TransportParams.INITIAL_SCID] ?: throw quicProtocol("missing initial_source_connection_id")
        if (!isc.contentEquals(peerCid)) throw quicProtocol("initial_source_connection_id mismatch")
        val rsc = p[TransportParams.RETRY_SCID]
        if (retried) {
            if (rsc == null || !rsc.contentEquals(retryScid)) throw quicProtocol("retry_source_connection_id mismatch")
        } else if (rsc != null) {
            throw quicProtocol("unexpected retry_source_connection_id")
        }
        p[TransportParams.MAX_UDP_PAYLOAD]?.let {
            if (TransportParams.intValue(it) < 1200) throw quicProtocol("max_udp_payload_size below 1200")
        }
        peerMaxStreams = p[TransportParams.MAX_STREAMS_BIDI]?.let(TransportParams::intValue) ?: 0
        peerMaxData = p[TransportParams.INITIAL_MAX_DATA]?.let(TransportParams::intValue) ?: 0
        peerStreamData = p[TransportParams.MAX_STREAM_DATA_BIDI_REMOTE]?.let(TransportParams::intValue) ?: 0
        peerIdleMs = p[TransportParams.MAX_IDLE_TIMEOUT]?.let(TransportParams::intValue) ?: 0
        peerParamsChecked = true
    }

    private fun onStream(type: Int, r: ByteReader) {
        val id = r.varint()
        val offset = if (type and 0x04 != 0) r.varint() else 0L
        val len = if (type and 0x02 != 0) r.varint() else r.remaining.toLong()
        if (len > r.remaining) throw quicProtocol("truncated STREAM frame")
        val data = r.bytes(len.toInt())
        val fin = type and 0x01 != 0
        if (id % 4 != 0L) throw quicProtocol("server opened a stream")
        val st = streams[id] ?: return // late data for a finished or abandoned query
        if (offset + len > MAX_RESPONSE) throw quicProtocol("DoQ response too large")
        if (fin) {
            val size = offset + len
            if (st.finalSize >= 0 && st.finalSize != size) throw quicProtocol("inconsistent stream size")
            st.finalSize = size
        }
        if (st.finalSize >= 0 && offset + len > st.finalSize) throw quicProtocol("data beyond stream end")
        bytesReceived += len
        if (len > 0) st.segments.merge(offset, data) { a, b -> if (a.size >= b.size) a else b }
        var next = st.data.size().toLong()
        while (true) {
            val e = st.segments.firstEntry() ?: break
            if (e.key > next) break
            st.segments.remove(e.key)
            val skip = (next - e.key).toInt()
            if (skip < e.value.size) {
                st.data.write(e.value, skip, e.value.size - skip)
                next += e.value.size - skip
            }
        }
    }

    companion object {
        const val CID_LEN = 8
        const val PN_LEN = 4
        const val TAG_LEN = 16
        const val MAX_DATAGRAM = 1200
        const val MAX_DATA = 4L * 1024 * 1024
        const val STREAM_DATA = 70_000L
        const val MAX_QUERIES = 512
        const val MAX_RESPONSE = 65_537L
        const val MAX_CRYPTO_BYTES = 64 * 1024L
        const val MAX_PTO = 7
        private const val INITIAL_RTT_NS = 150_000_000L
        private const val MAX_ACK_DELAY_NS = 25_000_000L
        private val LOW_LEVEL_FRAMES = setOf(0L, 1L, 2L, 3L, 6L, 0x1CL)

        /** RFC 9000 Appendix A.3. */
        fun decodePn(largest: Long, truncated: Long, bits: Int): Long {
            val expected = largest + 1
            val win = 1L shl bits
            val half = win / 2
            val mask = win - 1
            var candidate = (expected and mask.inv()) or truncated
            if (candidate <= expected - half && candidate < (1L shl 62) - win) candidate += win
            else if (candidate > expected + half && candidate >= win) candidate -= win
            return candidate
        }
    }
}
