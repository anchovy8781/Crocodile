package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.TestDns
import app.crocodile.crocodile_https.engine.TestDnsLarge
import app.crocodile.crocodile_https.engine.TestDohServer
import app.crocodile.crocodile_https.engine.TestDotServer
import app.crocodile.crocodile_https.engine.TestTls
import app.crocodile.crocodile_https.engine.block.BlockRules
import app.crocodile.crocodile_https.engine.block.BlockSettings
import app.crocodile.crocodile_https.engine.block.Blocker
import app.crocodile.crocodile_https.engine.block.BlocklistParser
import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.upstream.DefaultTlsFactory
import app.crocodile.crocodile_https.engine.upstream.EncryptedDnsTransport
import app.crocodile.crocodile_https.engine.upstream.ServerPool
import app.crocodile.crocodile_https.engine.upstream.TlsConnector
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class TunnelE2ETest {
    private val closers = mutableListOf<AutoCloseable>()
    private fun <T : AutoCloseable> track(x: T): T = x.also { closers.add(it) }

    @After
    fun cleanup() = closers.reversed().forEach { try { it.close() } catch (_: Exception) {} }

    private val v4dns = byteArrayOf(192.toByte(), 0, 2, 1)
    private val v4client = byteArrayOf(192.toByte(), 0, 2, 2)
    private val v6dns = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 1 }
    private val v6client = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 2 }

    private val out = CopyOnWriteArrayList<ByteArray>()
    private val stats = EngineStats()

    private fun connector() = TlsConnector(
        { ip, port, t -> Socket().also { it.connect(InetSocketAddress(ip, port), t) } },
        DefaultTlsFactory(TestTls.trustingClientContext()),
        connectTimeoutMs = 2000,
    )

    private fun dohServer(port: Int) =
        UpstreamServer("doh", "t", "테스트 DoH", Transport.DOH, "doh.test", port, "/dns-query", listOf("127.0.0.1"))

    private fun processor(
        servers: List<UpstreamServer>,
        executor: Executor = track(AutoCloseable { }).let { directPool() },
        blockedName: String? = null,
    ): DnsTunnelProcessor {
        val blocker = Blocker(
            BlockRules(user = if (blockedName != null) BlocklistParser.parse(blockedName).block else app.crocodile.crocodile_https.engine.block.DomainSet.EMPTY),
            BlockSettings(user = true),
        )
        val transport = track(EncryptedDnsTransport(connector()))
        val resolver = DnsResolver(ServerPool(servers), transport, blocker, stats)
        return DnsTunnelProcessor(VirtualDns(v4dns, v6dns), resolver, { out.add(it) }, stats, executor)
    }

    private fun directPool(): Executor {
        val pool = BoundedExecutor.create(4, 64, "test-worker")
        closers.add(AutoCloseable { pool.shutdownNow() })
        return pool
    }

    private fun await(count: Int, timeoutMs: Long = 5000): Boolean {
        val end = System.nanoTime() + timeoutMs * 1_000_000
        while (out.size < count && System.nanoTime() < end) Thread.sleep(5)
        return out.size >= count
    }

    private fun feed(p: DnsTunnelProcessor, packet: ByteArray) = p.onPacket(packet.copyOf(packet.size + 10), packet.size)

    private fun q(name: String = "example.com", type: Int = DnsConst.TYPE_A, id: Int = 0x7777) =
        DnsMessages.withId(DnsMessages.buildQuery(name, type), id)

    private fun withEdns(query: ByteArray, size: Int): ByteArray {
        val c = query.copyOf(query.size + 11)
        c[11] = 1 // ARCOUNT
        // root name, type OPT(41), class = udp size, ttl 0, rdlen 0
        c[query.size + 1] = 0; c[query.size + 2] = 41
        c[query.size + 3] = (size shr 8).toByte(); c[query.size + 4] = size.toByte()
        return c
    }

    private fun checksumOk(packet: ByteArray): Boolean {
        val ip = IpPackets.parse(packet, packet.size) ?: return false
        val seg = packet.copyOfRange(ip.payloadOffset, ip.payloadOffset + ip.payloadLength)
        var sum = IpPackets.sum16(ip.src, 0, ip.src.size)
        sum = IpPackets.sum16(ip.dst, 0, ip.dst.size, sum)
        sum += ip.protocol.toLong() + seg.size
        val ok = IpPackets.finishChecksum(IpPackets.sum16(seg, 0, seg.size, sum)) == 0
        return ok && (ip.version == 6 || IpPackets.checksum(packet, 0, ip.payloadOffset) == 0)
    }

    private fun udpResponse(i: Int = 0): Triple<app.crocodile.crocodile_https.engine.net.IpPacket, app.crocodile.crocodile_https.engine.net.UdpDatagram, ByteArray> {
        val p = out[i]
        val ip = IpPackets.parse(p, p.size)!!
        val udp = IpPackets.parseUdp(ip)!!
        assertTrue("checksums must verify", checksumOk(p))
        return Triple(ip, udp, p)
    }

    // ------------------------------------------------------------------ UDP

    @Test
    fun udpQueryIsAnsweredThroughDoh() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        val query = q(id = 0x7777)
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40001, 53, query))
        assertTrue(await(1))
        val (ip, udp, _) = udpResponse()
        assertArrayEquals(v4dns, ip.src)
        assertArrayEquals(v4client, ip.dst)
        assertEquals(53, udp.srcPort)
        assertEquals(40001, udp.dstPort)
        assertEquals(0x7777, DnsMessages.u16(udp.data, 0))
        DnsMessages.validateResponse(DnsMessages.parseQuery(query), udp.data, 0x7777)
        assertArrayEquals(byteArrayOf(192.toByte(), 0, 2, 7), udp.data.copyOfRange(udp.data.size - 4, udp.data.size))
        assertEquals(1, srv.requests.get())
        assertEquals(1, stats.snapshot().forwardedQueries)
    }

    @Test
    fun udpQueryOverIpv6() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        feed(p, IpPackets.buildUdp(v6client, v6dns, 40002, 53, q(type = DnsConst.TYPE_AAAA)))
        assertTrue(await(1))
        val (ip, udp, _) = udpResponse()
        assertEquals(6, ip.version)
        assertArrayEquals(v6dns, ip.src)
        assertArrayEquals(v6client, ip.dst)
        assertEquals(40002, udp.dstPort)
    }

    @Test
    fun blockedNamesNeverLeaveTheDevice() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)), blockedName = "ads.example.net")
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40003, 53, q("tracker.ads.example.net")))
        assertTrue(await(1))
        val (_, udp, _) = udpResponse()
        assertArrayEquals(ByteArray(4), udp.data.copyOfRange(udp.data.size - 4, udp.data.size))
        assertEquals(0, srv.requests.get())
        assertEquals(1, stats.snapshot().blockedQueries)
    }

    @Test
    fun oversizedAnswersAreTruncatedOverUdpUnlessEdnsAllowsThem() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDnsLarge.answerWithPadding(TestDohServer.readBody(ex), 900)) })
        val p = processor(listOf(dohServer(srv.port)))
        // no EDNS: 512-byte limit -> TC
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40004, 53, q()))
        assertTrue(await(1))
        val tc = udpResponse(0).second.data
        assertTrue(DnsMessages.u16(tc, 2) and DnsConst.FLAG_TC != 0)
        assertEquals(0, DnsMessages.u16(tc, 6))
        assertEquals(1, stats.snapshot().truncatedResponses)
        // EDNS 1232: the ~970 byte answer fits
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40005, 53, withEdns(q(), 1232)))
        assertTrue(await(2))
        val full = udpResponse(1).second.data
        assertEquals(0, DnsMessages.u16(full, 2) and DnsConst.FLAG_TC)
        assertTrue(full.size > 900)
    }

    @Test
    fun ednsSizesAboveTheSafeLimitAreStillTruncatedAt1232() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDnsLarge.answerWithPadding(TestDohServer.readBody(ex), 1500)) })
        val p = processor(listOf(dohServer(srv.port)))
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40006, 53, withEdns(q(), 4096)))
        assertTrue(await(1))
        assertTrue(DnsMessages.u16(udpResponse().second.data, 2) and DnsConst.FLAG_TC != 0)
    }

    @Test
    fun malformedDnsGetsFormerrAndIsCounted() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        val junk = ByteArray(30) { 3 }.also { it[0] = 0x12; it[1] = 0x34; it[2] = 0; it[3] = 0 }
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40007, 53, junk))
        assertTrue(await(1))
        val data = udpResponse().second.data
        assertEquals(0x1234, DnsMessages.u16(data, 0))
        assertEquals(DnsConst.RCODE_FORMERR, DnsMessages.rcode(data))
        assertEquals(1, stats.snapshot().malformedPackets)
        assertEquals(0, srv.requests.get())
    }

    @Test
    fun everythingExceptDnsToTheVirtualAddressIsDropped() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        val other = byteArrayOf(8, 8, 8, 8)
        feed(p, IpPackets.buildUdp(v4client, other, 40008, 53, q()))                // another destination
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40008, 5353, q()))             // another port
        feed(p, IpPackets.buildUdp(v6client, ByteArray(16).also { it[15] = 9 }, 1, 53, q())) // other v6 destination
        feed(p, ByteArray(40) { 0 })                                                // garbage
        feed(p, IpPackets.buildTcp(v4client, v4dns, 40009, 80, 1, 0, IpPackets.TCP_SYN, 1000, null, ByteArray(0))) // other TCP port
        Thread.sleep(200)
        assertEquals(0, srv.requests.get())
        assertEquals(5, stats.snapshot().droppedPackets)
        // The only thing sent back is a reset for the TCP connection to the port we do not serve.
        assertEquals(1, out.size)
        val rst = IpPackets.parseTcp(IpPackets.parse(out[0], out[0].size)!!)!!
        assertTrue(rst.rst)
        assertEquals(40009, rst.dstPort)
        assertEquals(80, rst.srcPort)
    }

    @Test
    fun dnsOverTlsPortOnTheVirtualAddressIsRefusedImmediately() {
        val p = processor(emptyList())
        feed(p, IpPackets.buildTcp(v4client, v4dns, 40020, 853, 777, 0, IpPackets.TCP_SYN, 1000, null, ByteArray(0)))
        assertEquals(1, out.size)
        val rst = IpPackets.parseTcp(IpPackets.parse(out[0], out[0].size)!!)!!
        assertTrue(rst.rst && rst.hasAck)
        assertEquals(778L, rst.ack)
        assertTrue("checksums must verify", checksumOk(out[0]))
        // A reset from the peer is never answered.
        feed(p, IpPackets.buildTcp(v4client, v4dns, 40020, 853, 778, 0, IpPackets.TCP_RST, 0, null, ByteArray(0)))
        assertEquals(1, out.size)
    }

    @Test
    fun anUnreachableUpstreamGivesServfailAndNothingElseIsContacted() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }
        val port = srv.port
        srv.close() // nothing listens any more
        val p = processor(listOf(dohServer(port)))
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40010, 53, q()))
        assertTrue(await(1))
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(udpResponse().second.data))
        assertEquals(1, stats.snapshot().failedQueries)
    }

    @Test
    fun anOverloadedProcessorAnswersServfailInsteadOfDroppingSilently() {
        val rejecting = Executor { throw RejectedExecutionException() }
        val p = processor(emptyList(), executor = rejecting)
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40011, 53, q()))
        assertTrue(await(1))
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(udpResponse().second.data))
        assertEquals(1, stats.snapshot().overloaded)
    }

    @Test
    fun manyParallelQueriesAreAllAnswered() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        val n = 60
        for (i in 0 until n) feed(p, IpPackets.buildUdp(v4client, v4dns, 41000 + i, 53, q("h$i.example.com", id = i)))
        assertTrue("got ${out.size}", await(n, 10_000))
        val ports = out.map { IpPackets.parseUdp(IpPackets.parse(it, it.size)!!)!!.dstPort }.toSet()
        assertEquals(n, ports.size)
        // every response carries the ID of the query sent from that port
        for (pkt in out) {
            val u = IpPackets.parseUdp(IpPackets.parse(pkt, pkt.size)!!)!!
            assertEquals(u.dstPort - 41000, DnsMessages.u16(u.data, 0))
        }
    }

    // ------------------------------------------------------------------ TCP

    private fun tcpSegments(): List<app.crocodile.crocodile_https.engine.net.TcpSegment> =
        out.map { IpPackets.parseTcp(IpPackets.parse(it, it.size)!!)!! }

    @Test
    fun truncatedAnswersCanBeFetchedInFullOverTcp() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDnsLarge.answerWithPadding(TestDohServer.readBody(ex), 3000)) })
        val p = processor(listOf(dohServer(srv.port)))

        // 1. UDP says "truncated"
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40020, 53, q(id = 0x2020)))
        assertTrue(await(1))
        assertTrue(DnsMessages.u16(udpResponse().second.data, 2) and DnsConst.FLAG_TC != 0)
        out.clear()

        // 2. retry over TCP: handshake
        feed(p, IpPackets.buildTcp(v4client, v4dns, 50000, 53, 1000, 0, IpPackets.TCP_SYN, 65535, 1460, ByteArray(0)))
        assertTrue(await(1))
        val synAck = tcpSegments()[0]
        assertTrue(synAck.syn && synAck.hasAck)
        assertTrue(checksumOk(out[0]))
        var serverSeq = synAck.seq + 1
        feed(p, IpPackets.buildTcp(v4client, v4dns, 50000, 53, 1001, serverSeq, IpPackets.TCP_ACK, 65535, null, ByteArray(0)))

        // 3. the same query, length-prefixed
        val query = q(id = 0x2021)
        val framed = byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query
        out.clear()
        feed(p, IpPackets.buildTcp(v4client, v4dns, 50000, 53, 1001, serverSeq, IpPackets.TCP_ACK or IpPackets.TCP_PSH, 65535, null, framed))

        // 4. collect data segments until the whole framed message arrived
        val received = java.io.ByteArrayOutputStream()
        val deadline = System.nanoTime() + 5_000_000_000L
        var expectedSeq = serverSeq
        var total = -1
        var seen = 0
        while (System.nanoTime() < deadline) {
            val segs = tcpSegments()
            for (i in seen until segs.size) {
                val s = segs[i]
                if (s.data.isEmpty()) continue
                assertEquals("segments are contiguous", expectedSeq, s.seq)
                assertTrue(s.data.size <= 1200)
                expectedSeq += s.data.size
                received.write(s.data)
            }
            seen = segs.size
            val bytes = received.toByteArray()
            if (bytes.size >= 2) total = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            if (total > 0 && bytes.size >= total + 2) break
            Thread.sleep(10)
        }
        val bytes = received.toByteArray()
        assertTrue("received ${bytes.size}", total > 3000 && bytes.size == total + 2)
        val response = bytes.copyOfRange(2, bytes.size)
        DnsMessages.validateResponse(DnsMessages.parseQuery(query), response, 0x2021)
        assertEquals(0, DnsMessages.u16(response, 2) and DnsConst.FLAG_TC)
        out.forEach { assertTrue(checksumOk(it)) }

        // 5. close politely
        out.clear()
        feed(p, IpPackets.buildTcp(v4client, v4dns, 50000, 53, 1001 + framed.size.toLong(), expectedSeq, IpPackets.TCP_FIN or IpPackets.TCP_ACK, 65535, null, ByteArray(0)))
        assertTrue(await(1))
        assertTrue(tcpSegments().any { it.fin })
    }

    @Test
    fun tcpQueriesOverIpv6AreAnswered() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val p = processor(listOf(dohServer(srv.port)))
        feed(p, IpPackets.buildTcp(v6client, v6dns, 50001, 53, 5, 0, IpPackets.TCP_SYN, 65535, 1400, ByteArray(0)))
        assertTrue(await(1))
        val serverSeq = tcpSegments()[0].seq + 1
        feed(p, IpPackets.buildTcp(v6client, v6dns, 50001, 53, 6, serverSeq, IpPackets.TCP_ACK, 65535, null, ByteArray(0)))
        val query = q()
        out.clear()
        feed(p, IpPackets.buildTcp(v6client, v6dns, 50001, 53, 6, serverSeq, IpPackets.TCP_ACK, 65535, null, byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query))
        val end = System.nanoTime() + 5_000_000_000L
        while (System.nanoTime() < end && tcpSegments().none { it.data.isNotEmpty() }) Thread.sleep(10)
        val data = tcpSegments().first { it.data.isNotEmpty() }.data
        assertEquals(data.size - 2, ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF))
        out.forEach { assertTrue(checksumOk(it)) }
    }

    // ------------------------------------------------------------------ device loop

    private class FakeTun : TunDevice {
        val toRead = LinkedBlockingQueue<ByteArray>()
        val written = LinkedBlockingQueue<ByteArray>()
        @Volatile var closed = false
        val failWith = AtomicReference<IOException?>(null)
        override fun read(buf: ByteArray): Int {
            while (true) {
                failWith.get()?.let { throw it }
                if (closed) return -1
                val p = toRead.poll(20, TimeUnit.MILLISECONDS) ?: continue
                System.arraycopy(p, 0, buf, 0, p.size)
                return p.size
            }
        }
        override fun write(packet: ByteArray) { written.add(packet) }
        override fun close() { closed = true }
    }

    @Test
    fun theEngineLoopReadsPacketsAnswersThemAndStopsCleanly() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val tun = FakeTun()
        val transport = track(EncryptedDnsTransport(connector()))
        val resolver = DnsResolver(ServerPool(listOf(dohServer(srv.port))), transport, Blocker(), stats)
        val processor = DnsTunnelProcessor(VirtualDns(v4dns, v6dns), resolver, { tun.write(it) }, stats, directPool())
        val fatal = AtomicReference<Throwable?>(null)
        val engine = TunnelEngine(tun, processor) { fatal.set(it) }
        engine.start()
        tun.toRead.add(IpPackets.buildUdp(v4client, v4dns, 40030, 53, q()))
        val reply = tun.written.poll(5, TimeUnit.SECONDS)
        assertNotNull(reply)
        assertEquals(40030, IpPackets.parseUdp(IpPackets.parse(reply!!, reply.size)!!)!!.dstPort)
        engine.stop()
        assertTrue(tun.closed)
        assertNull("a normal stop is not a failure", fatal.get())
    }

    @Test
    fun aDeviceErrorWhileRunningIsReportedExactlyOnce() {
        val tun = FakeTun()
        val transport = track(EncryptedDnsTransport(connector()))
        val resolver = DnsResolver(ServerPool(emptyList()), transport, Blocker(), stats)
        val processor = DnsTunnelProcessor(VirtualDns(v4dns, v6dns), resolver, { tun.write(it) }, stats, directPool())
        val fatal = CopyOnWriteArrayList<Throwable>()
        val engine = TunnelEngine(tun, processor) { fatal.add(it) }
        engine.start()
        tun.failWith.set(IOException("tun gone"))
        val end = System.nanoTime() + 3_000_000_000L
        while (fatal.isEmpty() && System.nanoTime() < end) Thread.sleep(10)
        Thread.sleep(100)
        assertEquals(1, fatal.size)
        engine.stop()
        assertEquals(1, fatal.size)
    }

    @Test
    fun aDeviceThatClosesItselfWhileRunningIsReported() {
        val tun = FakeTun()
        val transport = track(EncryptedDnsTransport(connector()))
        val resolver = DnsResolver(ServerPool(emptyList()), transport, Blocker(), stats)
        val processor = DnsTunnelProcessor(VirtualDns(v4dns, v6dns), resolver, { tun.write(it) }, stats, directPool())
        val fatal = CopyOnWriteArrayList<Throwable>()
        val engine = TunnelEngine(tun, processor) { fatal.add(it) }
        engine.start()
        tun.closed = true // EOF without stop()
        val end = System.nanoTime() + 3_000_000_000L
        while (fatal.isEmpty() && System.nanoTime() < end) Thread.sleep(10)
        assertEquals(1, fatal.size)
        engine.stop()
    }

    // ------------------------------------------------------------------ benchmark

    @Test
    fun benchmarkMeasuresColdAndWarmLatency() {
        val srv = track(TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) })
        val r = ServerBenchmark(connector(), rounds = 4).measure(dohServer(srv.port))
        assertEquals(4, r.successes)
        assertNotNull(r.coldMs)
        assertNotNull(r.warmMs)
        assertEquals(0.0, r.failureRate, 0.0)
        assertNull(r.failureKind)
        assertEquals("one connection for the whole run", 1, srv.clientPorts.toSet().size)
    }

    @Test
    fun benchmarkReportsFailuresHonestly() {
        val srv = TestDohServer { ex -> TestDohServer.respond(ex, TestDns.answerA(TestDohServer.readBody(ex))) }
        val port = srv.port
        srv.close()
        val r = ServerBenchmark(connector(), rounds = 3, timeoutMs = 1500).measure(dohServer(port))
        assertEquals(0, r.successes)
        assertNull(r.coldMs)
        assertNull(r.warmMs)
        assertEquals(1.0, r.failureRate, 0.0)
        assertEquals(UpstreamFailure.Kind.NETWORK, r.failureKind)
    }

    @Test
    fun dotUpstreamsWorkThroughTheWholePipelineToo() {
        val srv = track(TestDotServer { TestDns.answerA(it) })
        val dot = UpstreamServer("dot", "t", "테스트 DoT", Transport.DOT, "doh.test", srv.port, "", listOf("127.0.0.1"))
        val p = processor(listOf(dot))
        feed(p, IpPackets.buildUdp(v4client, v4dns, 40040, 53, q(id = 0x0A0A)))
        assertTrue(await(1))
        assertEquals(0x0A0A, DnsMessages.u16(udpResponse().second.data, 0))
        assertFalse(stats.snapshot().forwardedQueries == 0L)
    }
}
