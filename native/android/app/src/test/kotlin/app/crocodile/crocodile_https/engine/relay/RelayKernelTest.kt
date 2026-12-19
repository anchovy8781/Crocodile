package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.net.PacketSink
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Drives the relay with the REAL Linux TCP/IP stack: a client process runs in a network namespace whose only
 * interface is a TUN device, and the relay stands where an Android VPN service stands. These tests are skipped
 * when the environment cannot create a TUN device (they need root or passwordless sudo, /dev/net/tun, python3
 * and the helper tool/tests/tun_bridge.c compiled by tool/test_core.sh).
 */
class RelayKernelTest {
    @Before
    fun requireKernel() {
        KernelEnv.need("needs a TUN device inside a network namespace (root or sudo -n)", KernelEnv.available)
    }

    private class Outcome(val exit: Int, val output: String, val stats: EngineStats, val toApp: Int, val lost: Int, val synAckScales: List<Int?> = emptyList())

    private fun run(
        vararg client: String,
        split: Boolean = true,
        blockIpv6: Boolean = false,
        dropFromApp: Double = 0.0,
        dropToApp: Double = 0.0,
        seconds: Long = 90,
        seed: Long = 42,
        mtu: Int = 1500,
        noWindowScaling: Boolean = false,
        setup: (LoopbackConnector) -> Unit,
    ): Outcome {
        val connector = LoopbackConnector()
        setup(connector)
        val stats = EngineStats()
        val sinkRef = AtomicReference<PacketSink>()
        val fatal = AtomicReference<Throwable>()
        val engine = RelayEngine(
            connector,
            PacketSink { packet ->
                var guard = 0
                while (sinkRef.get() == null && guard++ < 2000) Thread.sleep(1)
                sinkRef.get()?.write(packet)
            },
            stats,
            RelayConfig(blockIpv6 = blockIpv6, splitHello = split, mtu = mtu),
            onFatal = { fatal.set(it) },
        )
        engine.start()
        val session = KernelSession(
            KernelEnv.python(*client), { engine.submit(it) }, dropFromApp = dropFromApp, dropToApp = dropToApp, seed = seed,
            mtu = mtu, noWindowScaling = noWindowScaling,
        )
        sinkRef.set(session.sink)
        val exit = session.await(seconds)
        val flowsLeft = engine.describeFlows().let { if (it.isEmpty()) "none" else "\n$it" }
        engine.stop()
        assertEquals("relay thread failed: ${fatal.get()}", null, fatal.get())
        val out = session.clientOutput.toString()
        return Outcome(exit, out + "(flows at exit: $flowsLeft)" + (if (exit != 0) "\nlast packets:\n" + session.tail() else ""), stats, session.packetsToApp, session.droppedToApp + session.droppedFromApp, session.synAckScales.toList())
    }

    private fun ok(o: Outcome, expectedLine: String) {
        assertEquals("client output:\n${o.output}", 0, o.exit)
        assertTrue("missing '$expectedLine' in:\n${o.output}", o.output.contains(expectedLine))
    }

    private fun addr(port: Int) = "198.51.100.10:$port"

    @Test
    fun smallEchoWorksAndTheFlowIsCleanedUp() {
        TestServer.echo().use { server ->
            val o = run("echo", "198.51.100.10", "7000", "100") { it.tcpRoutes[addr(7000)] = server.port }
            ok(o, "OK echo 100")
            assertEquals(1L, o.stats.snapshot().relayConnections)
            assertEquals(0L, o.stats.snapshot().relayFailures)
        }
    }

    @Test
    fun echoOfOneMegabyteArrivesIntact() {
        TestServer.echo().use { server ->
            ok(run("echo", "198.51.100.10", "7001", "1048576") { it.tcpRoutes[addr(7001)] = server.port }, "OK echo 1048576")
        }
    }

    @Test
    fun serverFinishesFirstAndEightMegabytesArrive() {
        val n = 8 * 1024 * 1024
        TestServer.download(n).use { server ->
            ok(run("download", "198.51.100.10", "7002", "$n") { it.tcpRoutes[addr(7002)] = server.port }, "OK download $n")
        }
    }

    /** Prints what the relay sustains on this machine (loopback + TUN bridge, not a phone) and guards against a collapse. */
    @Test
    fun throughputIsMeasuredAndStaysAboveAFloor() {
        val n = 64 * 1024 * 1024
        TestServer.download(n).use { server ->
            val o = run("bench_down", "198.51.100.10", "7020", "$n", seconds = 120) { it.tcpRoutes[addr(7020)] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            val rate = rateOf(o.output, "down")
            println("MEASURED relay download: $rate MB/s")
            assertTrue("download rate collapsed: $rate MB/s", rate > 5.0)
        }
        TestServer.uploadDigest().use { server ->
            val o = run("bench_up", "198.51.100.10", "7021", "$n", seconds = 120) { it.tcpRoutes[addr(7021)] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            val rate = rateOf(o.output, "up")
            println("MEASURED relay upload: $rate MB/s")
            assertTrue("upload rate collapsed: $rate MB/s", rate > 5.0)
        }
    }

    /** The same measurement with the large MTU that the app uses while the bypass is on. */
    @Test
    fun throughputWithALargeMtuIsMeasuredToo() {
        val n = 64 * 1024 * 1024
        TestServer.download(n).use { server ->
            val o = run("bench_down", "198.51.100.10", "7022", "$n", seconds = 120, mtu = 9000) { it.tcpRoutes[addr(7022)] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            val rate = rateOf(o.output, "down")
            println("MEASURED relay download at MTU 9000: $rate MB/s")
            assertTrue("download rate collapsed: $rate MB/s", rate > 5.0)
        }
        TestServer.uploadDigest().use { server ->
            val o = run("bench_up", "198.51.100.10", "7023", "$n", seconds = 120, mtu = 9000) { it.tcpRoutes[addr(7023)] = server.port }
            assertEquals("client output:\n${o.output}", 0, o.exit)
            val rate = rateOf(o.output, "up")
            println("MEASURED relay upload at MTU 9000: $rate MB/s")
            assertTrue("upload rate collapsed: $rate MB/s", rate > 5.0)
        }
    }

    private fun rateOf(output: String, direction: String): Double =
        Regex("RATE $direction ([0-9.]+) MB/s").find(output)?.groupValues?.get(1)?.toDouble()
            ?: throw AssertionError("no rate line in:\n$output")

    @Test
    fun windowScalingIsOfferedBackWhenTheAppOffersIt() {
        TestServer.echo().use { server ->
            val o = run("echo", "198.51.100.10", "7030", "300000") { it.tcpRoutes[addr(7030)] = server.port }
            ok(o, "OK echo 300000")
            val scale = o.synAckScales.single()
            assertTrue("no window scale in the SYN-ACK", scale != null && scale > 0)
        }
    }

    @Test
    fun anAppWithoutWindowScalingStillGetsEveryByteInBothDirections() {
        TestServer.echo().use { server ->
            val o = run("echo", "198.51.100.10", "7031", "1048576", noWindowScaling = true) { it.tcpRoutes[addr(7031)] = server.port }
            ok(o, "OK echo 1048576")
            assertEquals("the SYN-ACK must not carry the option when the SYN did not", listOf<Int?>(null), o.synAckScales)
        }
        val n = 8 * 1024 * 1024
        TestServer.download(n).use { server ->
            ok(run("download", "198.51.100.10", "7032", "$n", noWindowScaling = true) { it.tcpRoutes[addr(7032)] = server.port }, "OK download $n")
        }
        TestServer.uploadDigest().use { server ->
            ok(run("upload", "198.51.100.10", "7033", "4194304", noWindowScaling = true) { it.tcpRoutes[addr(7033)] = server.port }, "OK upload 4194304")
        }
    }

    @Test
    fun aLargeMtuCarriesEveryByteInBothDirections() {
        TestServer.echo().use { server ->
            ok(run("echo", "198.51.100.10", "7034", "2097152", mtu = 9000) { it.tcpRoutes[addr(7034)] = server.port }, "OK echo 2097152")
        }
        val n = 16 * 1024 * 1024
        TestServer.download(n).use { server ->
            ok(run("download", "198.51.100.10", "7035", "$n", mtu = 9000) { it.tcpRoutes[addr(7035)] = server.port }, "OK download $n")
        }
        TestServer.uploadDigest().use { server ->
            ok(run("upload", "198.51.100.10", "7036", "8388608", mtu = 9000) { it.tcpRoutes[addr(7036)] = server.port }, "OK upload 8388608")
        }
    }

    @Test
    fun aLargeMtuRecoversFromPacketLoss() {
        TestServer.echo().use { server ->
            for (seed in 1L..2L) {
                val o = run(
                    "echo", "198.51.100.10", "7037", "524288", mtu = 9000, dropFromApp = 0.03, dropToApp = 0.03, seconds = 90, seed = seed,
                ) { it.tcpRoutes[addr(7037)] = server.port }
                ok(o, "OK echo 524288")
                assertTrue("the test dropped nothing (seed $seed)", o.lost > 0)
            }
        }
    }

    @Test
    fun withoutWindowScalingPacketLossIsStillRecovered() {
        TestServer.echo().use { server ->
            val o = run(
                "echo", "198.51.100.10", "7038", "262144", noWindowScaling = true, dropFromApp = 0.04, dropToApp = 0.04, seconds = 90,
            ) { it.tcpRoutes[addr(7038)] = server.port }
            ok(o, "OK echo 262144")
            assertTrue(o.lost > 0)
        }
    }

    @Test
    fun clientHalfClosesAfterUploadAndStillReceivesTheAnswer() {
        val n = 4 * 1024 * 1024
        TestServer.uploadDigest().use { server ->
            ok(run("upload", "198.51.100.10", "7003", "$n") { it.tcpRoutes[addr(7003)] = server.port }, "OK upload $n")
        }
    }

    @Test
    fun aClosedServerPortIsReportedAsRefused() {
        val o = run("refused", "198.51.100.10", "7004") { }
        ok(o, "OK refused")
        assertEquals(1L, o.stats.snapshot().relayFailures)
    }

    @Test
    fun aServerReset_reachesTheAppAsAReset() {
        TestServer.aborting().use { server ->
            ok(run("reset", "198.51.100.10", "7005") { it.tcpRoutes[addr(7005)] = server.port }, "OK reset")
        }
    }

    @Test
    fun fortyConnectionsAtOnce() {
        TestServer.echo().use { server ->
            ok(run("parallel", "198.51.100.10", "7006", "40", "65536") { it.tcpRoutes[addr(7006)] = server.port }, "OK parallel 40")
        }
    }

    @Test
    fun recoversFromPacketLossInBothDirections() {
        TestServer.echo().use { server ->
            for (seed in 1L..6L) {
                val o = run(
                    "echo", "198.51.100.10", "7007", "262144", dropFromApp = 0.04, dropToApp = 0.04, seconds = 60, seed = seed,
                ) { it.tcpRoutes[addr(7007)] = server.port }
                ok(o, "OK echo 262144")
                assertTrue("seed $seed: the test must really have lost packets", o.lost > 5)
            }
        }
    }

    @Test
    fun aClosedReceiveWindowOfTheAppIsRespectedAndReopened() {
        val n = 400 * 1024
        TestServer.download(n).use { server ->
            ok(
                run("download", "198.51.100.10", "7008", "$n", "slow", seconds = 120) { it.tcpRoutes[addr(7008)] = server.port },
                "OK download $n",
            )
        }
    }

    @Test
    fun udpIsRelayedBothWays() {
        UdpEchoServer().use { server ->
            ok(run("udp", "198.51.100.20", "7009") { it.udpRoutes["198.51.100.20:7009"] = server.port }, "OK udp")
        }
    }

    @Test
    fun plainDnsToForeignServersAndQuicAreNotRelayed() {
        UdpEchoServer().use { server ->
            // Would be relayed if it were not refused: the route exists.
            for (port in listOf(53, 443)) {
                val o = run("silent_udp", "198.51.100.20", "$port") { it.udpRoutes["198.51.100.20:$port"] = server.port }
                ok(o, "OK silent")
            }
        }
        TestServer.echo().use { server ->
            val o = run("refused53", "198.51.100.10", "53") { it.tcpRoutes[addr(53)] = server.port }
            ok(o, "OK refused53")
            assertEquals(0L, o.stats.snapshot().relayConnections)
        }
    }

    // ---- the actual point of the relay: the first TLS record leaves in several TCP segments

    private fun sniffed(hello: ByteArray, split: Boolean): Pair<List<Int>, ByteArray?> {
        val received = AtomicReference<ByteArray>()
        TestServer.hello(received).use { server ->
            val sniffer = ProcessBuilder("python3", "-I", KernelEnv.sniffer!!, "${server.port}", "0.8").start()
            val reader = sniffer.inputStream.bufferedReader()
            assertEquals("READY", reader.readLine())
            val o = run("hello", "198.51.100.10", "443", hello.joinToString("") { "%02x".format(it) }, split = split) {
                it.tcpRoutes[addr(443)] = server.port
            }
            ok(o, "OK hello")
            assertTrue("sniffer did not finish", sniffer.waitFor(30, TimeUnit.SECONDS))
            val list = reader.readLine().trim().removePrefix("[").removeSuffix("]").split(",").filter { it.isNotBlank() }.map { it.trim().toInt() }
            return list to received.get()
        }
    }

    @Test
    fun theServerNameIsSplitAcrossSegmentsOnTheWire() {
        KernelEnv.need("needs root and AF_PACKET to watch the wire", KernelEnv.canSniff)
        val hello = TlsHello.build("blocked-site.example.com")
        val (segments, received) = sniffed(hello, split = true)
        assertTrue("the bytes must arrive unchanged", hello.contentEquals(received))
        assertEquals("all bytes accounted for", hello.size, segments.sum())
        assertTrue("expected at least three segments, got $segments", segments.size >= 3)
        assertEquals("the first segment is too short to hold a TLS record header", 2, segments[0])
        val sni = ClientHello.findSni(hello, hello.size)!!
        // No single segment may contain the whole host name.
        var start = 0
        for (size in segments) {
            val end = start + size
            val whole = sni.hostOffset >= start && sni.hostOffset + sni.hostLength <= end
            assertTrue("segment [$start,$end) holds the whole server name: $segments", !whole)
            start = end
        }
    }

    @Test
    fun withoutTheSplitTheWholeRecordTravelsInOneSegment_controlForTheTestAbove() {
        KernelEnv.need("needs root and AF_PACKET to watch the wire", KernelEnv.canSniff)
        val hello = TlsHello.build("blocked-site.example.com")
        val (segments, received) = sniffed(hello, split = false)
        assertTrue(hello.contentEquals(received))
        assertEquals(listOf(hello.size), segments)
    }

    @Test
    fun aLargeHelloThatTheAppSendsInTwoSegmentsIsStillSplitAndArrivesIntact() {
        KernelEnv.need("needs root and AF_PACKET to watch the wire", KernelEnv.canSniff)
        val hello = TlsHello.build("another-blocked.example.org", padTo = 2400)
        assertEquals(2400, hello.size)
        val (segments, received) = sniffed(hello, split = true)
        assertTrue("the bytes must arrive unchanged", hello.contentEquals(received))
        assertEquals(hello.size, segments.sum())
        assertTrue("expected a split, got $segments", segments.size >= 3 && segments[0] == 2)
    }

    // ---- sending the hello another way when a filter does not let the first way through

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun aFilterThatReassemblesTcpResetsTheFirstTryAndTheRecordSplitGetsThrough() {
        val hello = TlsHello.build("blocked-site.example.com")
        DpiServer(Middlebox.RESET_AFTER_REASSEMBLY, "blocked-site.example.com", hello).use { server ->
            val o = run("hello", "198.51.100.10", "443", hex(hello)) { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK hello")
            val st = o.stats.snapshot()
            assertEquals("one connection was reset, the second one answered", 2, server.connections.get())
            assertEquals(1, server.rejected.get())
            assertEquals("the server got the handshake whole and unchanged from the records", 1, server.delivered.get())
            assertEquals(1L, st.relayFallbacks)
            assertEquals("the app has one connection, however many the relay opened", 1L, st.relayConnections)
        }
    }

    @Test
    fun aFilterThatDropsSilentlyIsGivenUpOnAfterTheAnswerTimeout() {
        val hello = TlsHello.build("blocked-site.example.com")
        DpiServer(Middlebox.DROP_AFTER_REASSEMBLY, "blocked-site.example.com", hello).use { server ->
            val o = run("hello", "198.51.100.10", "443", hex(hello)) { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK hello")
            assertEquals(2, server.connections.get())
            assertEquals(1, server.delivered.get())
            assertEquals(1L, o.stats.snapshot().relayFallbacks)
        }
    }

    @Test
    fun afterTwoWaysFailTheHelloIsSentAsItCame() {
        val hello = TlsHello.build("blocked-site.example.com")
        DpiServer(Middlebox.RESET_ON_SHORT_FIRST_SEGMENT, "unused.example", hello).use { server ->
            val o = run("hello", "198.51.100.10", "443", hex(hello)) { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK hello")
            assertEquals("tcp split, record split, then plain", 3, server.connections.get())
            assertEquals(2, server.rejected.get())
            assertEquals(1, server.delivered.get())
            assertEquals(2L, o.stats.snapshot().relayFallbacks)
        }
    }

    @Test
    fun theRelayLearnsWhichWayWorksAndStartsWithItNextTime() {
        val hello = TlsHello.build("blocked-site.example.com")
        DpiServer(Middlebox.RESET_AFTER_REASSEMBLY, "blocked-site.example.com", hello).use { server ->
            val o = run("hello_many", "198.51.100.10", "443", hex(hello), "6") { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK hello_many")
            assertEquals("only the very first connection needed a second try", 1L, o.stats.snapshot().relayFallbacks)
            assertEquals(7, server.connections.get())
            assertEquals(6, server.delivered.get())
        }
    }

    @Test
    fun aHelloThatIsNotBlockedNeedsNoSecondTry() {
        val hello = TlsHello.build("fine-site.example.com")
        DpiServer(Middlebox.RESET_AFTER_REASSEMBLY, "blocked-site.example.com", hello).use { server ->
            // A name the filter does not care about gets through on the first try, whatever the framing.
            val o = run("hello_many", "198.51.100.10", "443", hex(hello), "3") { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK hello_many")
            assertEquals(0L, o.stats.snapshot().relayFallbacks)
            assertEquals(3, server.connections.get())
        }
    }

    @Test
    fun aHelloFollowedByMoreBytesIsNeverReplayed() {
        val hello = TlsHello.build("blocked-site.example.com")
        // The filter acts only after the app has sent more: by then the server side has seen a request the relay
        // must not repeat. (Had it acted at once, repeating the bare hello would have been right.)
        DpiServer(Middlebox.RESET_AFTER_REASSEMBLY, "blocked-site.example.com", hello, actDelayMs = 300).use { server ->
            val o = run("hello_then_more", "198.51.100.10", "443", hex(hello)) { it.tcpRoutes[addr(443)] = server.port }
            ok(o, "OK reset")
            assertEquals("the connection is not opened a second time", 1, server.connections.get())
            assertEquals(0L, o.stats.snapshot().relayFallbacks)
        }
    }

    @Test
    fun trafficThatIsNotAHelloIsNeverReplayed() {
        TestServer.aborting().use { server ->
            val o = run("reset", "198.51.100.10", "7020") { it.tcpRoutes[addr(7020)] = server.port }
            ok(o, "OK reset")
            assertEquals(0L, o.stats.snapshot().relayFallbacks)
            assertEquals(1, o.stats.snapshot().relayConnections.toInt())
        }
    }
}
