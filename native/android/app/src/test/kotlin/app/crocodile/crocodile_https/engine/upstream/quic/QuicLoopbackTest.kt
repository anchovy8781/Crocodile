package app.crocodile.crocodile_https.engine.upstream.quic

import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.upstream.DatagramProvider
import app.crocodile.crocodile_https.engine.upstream.DoqClient
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.FileInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyAgreement

/**
 * A minimal QUIC/TLS 1.3 DoQ server written independently of the client's state machine (it shares only the
 * RFC-vector-checked primitives). It checks the client against RFC 9000/9001/9250 behaviour on loopback:
 * handshake, padding of the first datagram, retransmission after loss, framing of DoQ messages, reuse of one
 * connection. Interoperability with real servers is covered by [QuicLiveInteropTest].
 */
private class LoopbackServer(private val dropFirstClientDatagrams: Int = 0) : AutoCloseable {
    val socket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
    val port get() = socket.localPort
    val initialsSeen = AtomicInteger()
    val queriesAnswered = AtomicInteger()
    val smallInitialDatagrams = AtomicInteger()
    val clientFinishedOk = AtomicInteger()
    @Volatile var lastSni: String? = null

    private val ks: KeyStore = KeyStore.getInstance("PKCS12").also {
        FileInputStream(System.getProperty("crocodile.test.keystore")).use { f ->
            it.load(f, System.getProperty("crocodile.test.keystore.password").toCharArray())
        }
    }
    val cert = ks.getCertificate("doh") as X509Certificate
    private val signingKey = ks.getKey("doh", System.getProperty("crocodile.test.keystore.password").toCharArray()) as PrivateKey

    private val myScid = ByteArray(8) { (0x30 + it).toByte() }
    private var clientScid = ByteArray(0)
    private var originalDcid = ByteArray(0)
    private var initialKeysRecv: PacketKeys? = null
    private var initialKeysSend: PacketKeys? = null
    private var hsRecv: PacketKeys? = null
    private var hsSend: PacketKeys? = null
    private var apRecv: PacketKeys? = null
    private var apSend: PacketKeys? = null
    private var flight: List<ByteArray> = emptyList()
    private var expectedClientFinished = ByteArray(0)
    private var handshakeComplete = false
    private var nextPn = longArrayOf(0, 0, 0)
    private var dropped = 0
    private val streamData = HashMap<Long, java.io.ByteArrayOutputStream>()

    @Volatile private var running = true
    private val thread = Thread { run() }.also { it.isDaemon = true; it.start() }

    override fun close() {
        running = false
        socket.close()
        thread.join(2000)
    }

    private fun run() {
        val buf = ByteArray(4096)
        while (running) {
            val p = DatagramPacket(buf, buf.size)
            try { socket.receive(p) } catch (_: java.io.IOException) { return }
            if (dropped < dropFirstClientDatagrams) { dropped++; continue }
            val dg = buf.copyOf(p.length)
            try { handle(dg, InetSocketAddress(p.address, p.port)) } catch (e: Exception) { e.printStackTrace() }
        }
    }

    private fun send(dest: InetSocketAddress, data: ByteArray) {
        socket.send(DatagramPacket(data, data.size, dest))
    }

    private class Raw(val level: Int, val pn: Long, val payload: ByteArray)

    private fun handle(dg: ByteArray, from: InetSocketAddress) {
        var pos = 0
        val raws = ArrayList<Raw>()
        while (pos < dg.size) {
            val r = ByteReader(dg, pos)
            val first = r.u8()
            if (first and 0x80 != 0) {
                r.u32()
                val dcid = r.bytes(r.u8())
                val scid = r.bytes(r.u8())
                val type = (first shr 4) and 3
                if (type == 0) {
                    r.skip(r.varint().toInt())
                    if (originalDcid.isEmpty()) {
                        originalDcid = dcid; clientScid = scid
                        val s = QuicCrypto.initialSecrets(dcid)
                        initialKeysRecv = PacketKeys.fromSecret(s.client)
                        initialKeysSend = PacketKeys.fromSecret(s.server)
                    }
                }
                val len = r.varint().toInt()
                val pnOffset = r.pos
                val keys = (if (type == 0) initialKeysRecv else hsRecv) ?: return
                val res = unprotect(keys, dg, pos, pnOffset, pnOffset + len, true) ?: return
                raws.add(Raw(if (type == 0) 0 else 1, res.first, res.second))
                pos = pnOffset + len
            } else {
                val keys = apRecv ?: return
                val pnOffset = pos + 1 + 8
                val res = unprotect(keys, dg, pos, pnOffset, dg.size, false) ?: return
                raws.add(Raw(2, res.first, res.second))
                pos = dg.size
            }
        }
        for (raw in raws) onPacket(raw, from, dg.size)
    }

    private fun unprotect(keys: PacketKeys, d: ByteArray, start: Int, pnOffset: Int, end: Int, long: Boolean): Pair<Long, ByteArray>? {
        val mask = keys.headerMask(d.copyOfRange(pnOffset + 4, pnOffset + 20))
        val first = (d[start].toInt() xor (mask[0].toInt() and (if (long) 0x0F else 0x1F))) and 0xFF
        val pnLen = (first and 3) + 1
        var pn = 0L
        for (i in 0 until pnLen) pn = (pn shl 8) or ((d[pnOffset + i].toInt() xor mask[1 + i].toInt()).toLong() and 0xFF)
        val aad = d.copyOfRange(start, pnOffset + pnLen)
        aad[0] = first.toByte()
        for (i in 0 until pnLen) aad[pnOffset - start + i] = (pn shr (8 * (pnLen - 1 - i))).toByte()
        val plain = keys.open(pn, aad, d.copyOfRange(pnOffset + pnLen, end)) ?: return null
        return pn to plain
    }

    private fun onPacket(raw: Raw, from: InetSocketAddress, datagramSize: Int) {
        val r = ByteReader(raw.payload)
        var crypto: ByteArray? = null
        var eliciting = false
        while (r.remaining > 0) {
            when (val t = r.varint().toInt()) {
                0 -> Unit
                1 -> eliciting = true
                2, 3 -> { r.varint(); r.varint(); val c = r.varint(); r.varint(); repeat(c.toInt() * 2) { r.varint() } }
                6 -> {
                    eliciting = true
                    val off = r.varint(); val len = r.varint().toInt()
                    val data = r.bytes(len)
                    if (off == 0L) crypto = data
                }
                in 8..15 -> {
                    eliciting = true
                    val id = r.varint()
                    val off = if (t and 4 != 0) r.varint() else 0L
                    val len = if (t and 2 != 0) r.varint().toInt() else r.remaining
                    val data = r.bytes(len)
                    assertEquals(0L, off)
                    val bucket = streamData.getOrPut(id) { java.io.ByteArrayOutputStream() }
                    bucket.write(data)
                    if (t and 1 != 0) answer(id, bucket.toByteArray(), from, raw.pn)
                }
                0x1c, 0x1d -> return
                else -> throw IllegalStateException("server test: unexpected frame $t")
            }
        }
        when (raw.level) {
            0 -> {
                initialsSeen.incrementAndGet()
                if (crypto != null && datagramSize < 1200) smallInitialDatagrams.incrementAndGet()
                if (flight.isEmpty() && crypto != null) buildFlight(crypto, raw.pn)
                for (d in flight) send(from, d)
            }
            1 -> if (crypto != null && !handshakeComplete) {
                val msg = crypto
                if (msg[0].toInt() == 20 && MessageDigest.isEqual(msg.copyOfRange(4, msg.size), expectedClientFinished)) {
                    clientFinishedOk.incrementAndGet()
                    handshakeComplete = true
                    send(from, shortPacket(listOf(ack(raw.pn), byteArrayOf(0x1e))))
                }
            }
        }
        if (raw.level == 2 && eliciting && !handshakeComplete) handshakeComplete = true
    }

    private fun ack(pn: Long) = ByteWriter().u8(2).varint(pn).varint(0).varint(0).varint(0).toByteArray()

    private fun answer(streamId: Long, framed: ByteArray, to: InetSocketAddress, ackPn: Long) {
        val len = ((framed[0].toInt() and 0xFF) shl 8) or (framed[1].toInt() and 0xFF)
        assertEquals("length prefix must match the DNS message", framed.size - 2, len)
        val q = framed.copyOfRange(2, framed.size)
        assertEquals("RFC 9250: DNS ID must be 0 on the wire", 0, ((q[0].toInt() and 0xFF) shl 8) or (q[1].toInt() and 0xFF))
        val resp = q.copyOf()
        resp[2] = (resp[2].toInt() or 0x80).toByte()
        val body = ByteWriter().u16(resp.size).bytes(resp).toByteArray()
        val stream = ByteWriter().u8(0x0F).varint(streamId).varint(0).varint(body.size.toLong()).bytes(body).toByteArray()
        send(to, shortPacket(listOf(ack(ackPn), stream)))
        queriesAnswered.incrementAndGet()
    }

    private fun shortPacket(frames: List<ByteArray>): ByteArray {
        val plain = ByteWriter().also { w -> frames.forEach { w.bytes(it) } }.toByteArray().let { if (it.size < 4) it + ByteArray(4 - it.size) else it }
        val pn = nextPn[2]++
        val header = ByteWriter().u8(0x43).bytes(clientScid).u32(pn).toByteArray()
        return protect(apSend!!, header, 1 + clientScid.size, pn, plain, false)
    }

    private fun longPacket(type: Int, keys: PacketKeys, frames: ByteArray, level: Int): ByteArray {
        val pn = nextPn[level]++
        val h = ByteWriter().u8(0xC0 or (type shl 4) or 3).u32(1).u8(clientScid.size).bytes(clientScid).u8(myScid.size).bytes(myScid)
        if (type == 0) h.u8(0)
        h.varint2(4 + frames.size + 16)
        val pnOffset = h.size
        h.u32(pn)
        return protect(keys, h.toByteArray(), pnOffset, pn, frames, true)
    }

    private fun protect(keys: PacketKeys, header: ByteArray, pnOffset: Int, pn: Long, plain: ByteArray, long: Boolean): ByteArray {
        val packet = header + keys.seal(pn, header, plain)
        val mask = keys.headerMask(packet.copyOfRange(pnOffset + 4, pnOffset + 20))
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and (if (long) 0x0F else 0x1F))).toByte()
        for (i in 0 until 4) packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()
        return packet
    }

    private fun msg(type: Int, body: ByteArray) = ByteWriter().u8(type).u24(body.size).bytes(body).toByteArray()

    private fun buildFlight(clientHello: ByteArray, clientPn: Long) {
        // ---- parse ClientHello ----
        val r = ByteReader(clientHello, 4)
        r.u16(); r.skip(32); assertEquals("QUIC requires an empty legacy session id", 0, r.u8())
        r.skip(r.u16()); r.skip(r.u8())
        val exts = r.sub(r.u16())
        var share: ByteArray? = null
        var alpnOk = false
        var sni: String? = null
        while (exts.remaining > 0) {
            val t = exts.u16(); val e = exts.sub(exts.u16())
            when (t) {
                51 -> { e.skip(2); val g = e.u16(); assertEquals(0x17, g); share = e.bytes(e.u16()) }
                16 -> { val l = e.sub(e.u16()); alpnOk = String(l.bytes(l.u8())) == "doq" }
                0 -> { e.skip(2); e.skip(1); sni = String(e.bytes(e.u16())) }
            }
        }
        assertTrue("client must offer ALPN doq", alpnOk)
        lastSni = sni
        // ---- key exchange ----
        val kp = KeyPairGenerator.getInstance("EC").also { it.initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val ka = KeyAgreement.getInstance("ECDH").also { it.init(kp.private) }
        ka.doPhase(Tls13Client.decodePoint(share!!, (kp.public as ECPublicKey).params), true)
        val shared = ka.generateSecret()
        val point = Tls13Client.encodePoint(kp.public as ECPublicKey)
        val shBody = ByteWriter().u16(0x0303).bytes(ByteArray(32) { 9 }).u8(0).u16(0x1301).u8(0)
            .also { w ->
                val ext = ByteWriter().u16(43).u16(2).u16(0x0304).u16(51).u16(point.size + 4).u16(0x17).u16(point.size).bytes(point).toByteArray()
                w.u16(ext.size).bytes(ext)
            }.toByteArray()
        val sh = msg(2, shBody)
        val transcript = java.io.ByteArrayOutputStream().also { it.write(clientHello); it.write(sh) }
        fun h() = Hkdf.sha256(transcript.toByteArray())
        val empty = Hkdf.sha256(ByteArray(0))
        val early = Hkdf.extract(ByteArray(32), ByteArray(32))
        val hsSecret = Hkdf.extract(Hkdf.expandLabel(early, "derived", empty, 32), shared)
        val cHs = Hkdf.expandLabel(hsSecret, "c hs traffic", h(), 32)
        val sHs = Hkdf.expandLabel(hsSecret, "s hs traffic", h(), 32)
        hsRecv = PacketKeys.fromSecret(cHs); hsSend = PacketKeys.fromSecret(sHs)
        // ---- encrypted flight ----
        val tp = ByteWriter().also { w ->
            fun cidParam(id: Long, v: ByteArray) { w.varint(id).varint(v.size.toLong()).bytes(v) }
            fun intParam(id: Long, v: Long) { w.varint(id).varint(ByteWriter.varintSize(v).toLong()).varint(v) }
            cidParam(TransportParams.ORIGINAL_DCID, originalDcid)
            cidParam(TransportParams.INITIAL_SCID, myScid)
            intParam(TransportParams.INITIAL_MAX_DATA, 1_000_000)
            intParam(TransportParams.MAX_STREAM_DATA_BIDI_REMOTE, 65_536)
            intParam(TransportParams.MAX_STREAMS_BIDI, 100)
            intParam(TransportParams.MAX_IDLE_TIMEOUT, 30_000)
        }.toByteArray()
        val eeExt = ByteWriter().u16(16).u16(6).u16(4).u8(3).bytes("doq".toByteArray()).u16(0x39).u16(tp.size).bytes(tp).toByteArray()
        val ee = msg(8, ByteWriter().u16(eeExt.size).bytes(eeExt).toByteArray())
        transcript.write(ee)
        val der = cert.encoded
        val certList = ByteWriter().u24(der.size).bytes(der).u16(0).toByteArray()
        val certMsg = msg(11, ByteWriter().u8(0).u24(certList.size).bytes(certList).toByteArray())
        transcript.write(certMsg)
        val content = ByteWriter().bytes(ByteArray(64) { 0x20 }).bytes("TLS 1.3, server CertificateVerify".toByteArray()).u8(0).bytes(h()).toByteArray()
        val sig = Signature.getInstance("SHA256withECDSA").also { it.initSign(signingKey); it.update(content) }.sign()
        val cv = msg(15, ByteWriter().u16(0x0403).u16(sig.size).bytes(sig).toByteArray())
        transcript.write(cv)
        val finKey = Hkdf.expandLabel(sHs, "finished", ByteArray(0), 32)
        val fin = msg(20, Hkdf.hmacSha256(finKey, h()))
        transcript.write(fin)
        val master = Hkdf.extract(Hkdf.expandLabel(hsSecret, "derived", empty, 32), ByteArray(32))
        apRecv = PacketKeys.fromSecret(Hkdf.expandLabel(master, "c ap traffic", h(), 32))
        apSend = PacketKeys.fromSecret(Hkdf.expandLabel(master, "s ap traffic", h(), 32))
        expectedClientFinished = Hkdf.hmacSha256(Hkdf.expandLabel(cHs, "finished", ByteArray(0), 32), h())

        val initialFrames = ByteWriter().bytes(ack(clientPn)).u8(6).varint(0).varint(sh.size.toLong()).bytes(sh).toByteArray()
        val hsData = ee + certMsg + cv + fin
        val hsFrames = ByteWriter().u8(6).varint(0).varint(hsData.size.toLong()).bytes(hsData).toByteArray()
        val p1 = longPacket(0, initialKeysSend!!, initialFrames, 0)
        val p2 = longPacket(2, hsSend!!, hsFrames, 1)
        flight = listOf(p1 + p2)
    }
}

class QuicLoopbackTest {
    private val servers = ArrayList<LoopbackServer>()
    private val sockets = ArrayList<DatagramSocket>()

    @After
    fun cleanup() {
        servers.forEach { it.close() }
        sockets.forEach { it.close() }
    }

    private fun server(drop: Int = 0) = LoopbackServer(drop).also { servers.add(it) }

    private fun clientSocket(s: LoopbackServer): DatagramSocket =
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).also {
            it.connect(InetAddress.getByName("127.0.0.1"), s.port)
            sockets.add(it)
        }

    private fun trusting(s: LoopbackServer) = ChainValidator { chain, _ ->
        if (chain.size != 1 || chain[0] != s.cert) throw CertificateException("not the test certificate")
    }

    private fun query(name: String) = DnsMessages.withId(DnsMessages.buildQuery(name, DnsConst.TYPE_A), 0)

    @Test
    fun handshakeAndSeveralQueriesOnOneConnection() {
        val s = server()
        val c = QuicConnection(clientSocket(s), "doh.test", trusting(s))
        c.connect(3000)
        for (i in 0 until 5) {
            val q = query("host$i.example.com")
            val r = c.query(q, 3000)
            assertEquals("response echoes the query body, QR set", q.size, r.size)
            assertEquals(q[2].toInt() or 0x80, r[2].toInt() and 0xFF)
            assertArrayEquals(q.copyOfRange(12, q.size), r.copyOfRange(12, r.size))
        }
        c.close()
        assertEquals(1, s.clientFinishedOk.get())
        assertEquals("doh.test", s.lastSni)
        assertEquals(5, s.queriesAnswered.get())
        assertEquals("the first client datagram must be padded to 1200 bytes", 0, s.smallInitialDatagrams.get())
    }

    @Test
    fun lostClientDatagramsAreRetransmitted() {
        val s = server(drop = 2)
        val c = QuicConnection(clientSocket(s), "doh.test", trusting(s))
        c.connect(8000)
        assertTrue(c.query(query("lost.example.com"), 3000).isNotEmpty())
        assertTrue("client retransmitted its Initial", s.initialsSeen.get() >= 1)
        c.close()
    }

    @Test
    fun untrustedCertificateIsRejectedWithoutFallback() {
        val s = server()
        val c = QuicConnection(clientSocket(s), "doh.test", { _, _ -> throw CertificateException("untrusted") })
        try {
            c.connect(3000)
            fail("handshake must fail")
        } catch (e: UpstreamFailure) {
            assertEquals(UpstreamFailure.Kind.TLS, e.kind)
        }
        assertEquals(0, s.queriesAnswered.get())
    }

    @Test
    fun certificateForAnotherHostNameIsRejected() {
        val s = server()
        val c = QuicConnection(clientSocket(s), "other.test", trusting(s))
        try {
            c.connect(3000)
            fail("host name mismatch must fail")
        } catch (e: UpstreamFailure) {
            assertEquals(UpstreamFailure.Kind.TLS, e.kind)
        }
    }

    @Test
    fun silentServerTimesOut() {
        val dead = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        sockets.add(dead)
        val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1")).also { it.connect(InetAddress.getByName("127.0.0.1"), dead.localPort); sockets.add(it) }
        val c = QuicConnection(sock, "doh.test", ChainValidator { _, _ -> })
        val started = System.nanoTime()
        try {
            c.connect(1200)
            fail("must time out")
        } catch (e: UpstreamFailure) {
            assertEquals(UpstreamFailure.Kind.TIMEOUT, e.kind)
        }
        assertTrue((System.nanoTime() - started) / 1_000_000 < 3000)
    }

    @Test
    fun doqClientPoolsConnectionsAndUsesIdZero() {
        val s = server()
        val provider = DatagramProvider { addr, port ->
            DatagramSocket(0, InetAddress.getByName("127.0.0.1")).also { it.connect(addr, port); sockets.add(it) }
        }
        val client = DoqClient(provider, validator = { trusting(s) })
        val server = UpstreamServer("t-doq", "t", "t", Transport.DOQ, "doh.test", s.port, "", listOf("127.0.0.1"))
        repeat(3) {
            val q = query("pool$it.example.com")
            assertEquals(q.size, client.exchange(server, q, 4000).size)
        }
        assertEquals("one QUIC connection serves all three queries", 1, s.clientFinishedOk.get())
        assertEquals(3, s.queriesAnswered.get())
        client.close()
    }
}
