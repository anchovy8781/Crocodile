package app.crocodile.crocodile_https.engine.core

import app.crocodile.crocodile_https.engine.TestDns
import app.crocodile.crocodile_https.engine.block.BlockRules
import app.crocodile.crocodile_https.engine.block.BlockSettings
import app.crocodile.crocodile_https.engine.block.Blocker
import app.crocodile.crocodile_https.engine.block.BlocklistParser
import app.crocodile.crocodile_https.engine.block.Verdict
import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.dns.DnsConst
import app.crocodile.crocodile_https.engine.dns.DnsMessages
import app.crocodile.crocodile_https.engine.dns.DnsResponses
import app.crocodile.crocodile_https.engine.upstream.DnsTransport
import app.crocodile.crocodile_https.engine.upstream.ServerPool
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList

class ResolverStateTest {
    private val doh1 = UpstreamServer("one", "p", "하나", Transport.DOH, "one.example.net", 443, "/dns-query", listOf("203.0.113.1"))
    private val doh2 = UpstreamServer("two", "p", "둘", Transport.DOH, "two.example.net", 443, "/dns-query", listOf("203.0.113.2"))
    private val dot1 = UpstreamServer("dot", "p", "셋", Transport.DOT, "three.example.net", 853, "", listOf("203.0.113.3"))

    /** Scriptable transport. Each handler receives the query as sent upstream. */
    private class FakeTransport : DnsTransport {
        val calls = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        val handlers = HashMap<String, (ByteArray) -> ByteArray>()
        override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray {
            calls.add(server.id to query)
            val h = handlers[server.id] ?: throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "down")
            return h(query)
        }
        override fun close() {}
    }

    private val transport = FakeTransport()
    private val stats = EngineStats()
    private val blocker = Blocker(
        BlockRules(user = BlocklistParser.parse("blocked.example.com").block),
        BlockSettings(user = true),
    )

    private fun resolver(vararg servers: UpstreamServer) =
        DnsResolver(ServerPool(servers.toList()), transport, blocker, stats)

    private fun query(name: String, type: Int = DnsConst.TYPE_A, id: Int? = null): Pair<ByteArray, app.crocodile.crocodile_https.engine.dns.DnsQuery> {
        var raw = DnsMessages.buildQuery(name, type)
        if (id != null) raw = DnsMessages.withId(raw, id)
        return raw to DnsMessages.parseQuery(raw)
    }

    @Test
    fun forwardsAndRestoresTheClientsId() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val (_, q) = query("example.com", id = 0xBEEF)
        val r = resolver(doh1).resolve(q)
        assertEquals(ResolutionKind.FORWARDED, r.kind)
        assertEquals(0xBEEF, DnsMessages.u16(r.response, 0))
        DnsMessages.validateResponse(q, r.response, 0xBEEF)
        // DoH is sent with ID 0 (RFC 8484), and the original query bytes are otherwise untouched.
        val sent = transport.calls.single().second
        assertEquals(0, DnsMessages.u16(sent, 0))
        assertArrayEquals(q.raw.copyOfRange(2, q.raw.size), sent.copyOfRange(2, sent.size))
        assertEquals(1, stats.snapshot().forwardedQueries)
    }

    @Test
    fun dotUsesARandomUpstreamIdAndStillRestoresTheClientsId() {
        var seenId = -1
        transport.handlers["dot"] = { seenId = DnsMessages.u16(it, 0); TestDns.answerA(it) }
        val (_, q) = query("example.com", id = 0x1111)
        val r = resolver(dot1).resolve(q)
        assertEquals(ResolutionKind.FORWARDED, r.kind)
        assertEquals(0x1111, DnsMessages.u16(r.response, 0))
        assertTrue(seenId in 0..0xFFFF)
    }

    @Test
    fun blockedNamesAreAnsweredLocallyAndNeverReachAnUpstream() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val (_, q) = query("sub.blocked.example.com")
        val res = resolver(doh1)
        res.blockMode = BlockMode.NULL_IP
        val r = res.resolve(q)
        assertEquals(ResolutionKind.BLOCKED, r.kind)
        assertTrue(transport.calls.isEmpty())
        assertArrayEquals(ByteArray(4), r.response.copyOfRange(r.response.size - 4, r.response.size))
        res.blockMode = BlockMode.NXDOMAIN
        assertEquals(DnsConst.RCODE_NXDOMAIN, DnsMessages.rcode(res.resolve(q).response))
        assertEquals(2, stats.snapshot().blockedQueries)
    }

    @Test
    fun failsOverToTheNextServerAndRemembersTheFailure() {
        transport.handlers["two"] = { TestDns.answerA(it) }
        val pool = ServerPool(listOf(doh1, doh2))
        val res = DnsResolver(pool, transport, blocker, stats)
        val (_, q) = query("example.com")
        val r = res.resolve(q)
        assertEquals(ResolutionKind.FORWARDED, r.kind)
        assertEquals("two", r.server!!.id)
        assertEquals(listOf("one", "two"), transport.calls.map { it.first })
        assertEquals(listOf("two", "one"), pool.candidates().map { it.id }) // failed server now last
        // second query goes straight to the healthy one
        transport.calls.clear()
        res.resolve(query("example.org").second)
        assertEquals(listOf("two"), transport.calls.map { it.first })
    }

    @Test
    fun anInvalidUpstreamAnswerCountsAsAFailure() {
        transport.handlers["one"] = { TestDns.answerA(it, idOverride = 0x4242) } // wrong ID
        transport.handlers["two"] = { TestDns.answerA(it) }
        val r = resolver(doh1, doh2).resolve(query("example.com").second)
        assertEquals("two", r.server!!.id)
    }

    @Test
    fun answersForAnotherQuestionAreRejected() {
        transport.handlers["one"] = { TestDns.answerA(DnsMessages.buildQuery("evil.example", DnsConst.TYPE_A), idOverride = DnsMessages.u16(it, 0)) }
        val r = resolver(doh1).resolve(query("example.com").second)
        assertEquals(ResolutionKind.FAILED, r.kind)
    }

    @Test
    fun servfailWhenEveryEncryptedUpstreamFails() {
        val (_, q) = query("example.com")
        val r = resolver(doh1, doh2, dot1).resolve(q)
        assertEquals(ResolutionKind.FAILED, r.kind)
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(r.response))
        assertEquals(q.id, DnsMessages.u16(r.response, 0))
        // each configured server was tried once and nothing else was contacted
        assertEquals(listOf("one", "two", "dot"), transport.calls.map { it.first })
        assertEquals(1, stats.snapshot().failedQueries)
    }

    @Test
    fun noServersConfiguredMeansServfailNotAFallback() {
        val r = resolver().resolve(query("example.com").second)
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(r.response))
        assertTrue(transport.calls.isEmpty())
    }

    @Test
    fun anUpstreamServfailIsPassedThroughWithoutSwitchingProvider() {
        transport.handlers["one"] = { DnsResponses.servFail(DnsMessages.parseQuery(it)) }
        transport.handlers["two"] = { TestDns.answerA(it) }
        val r = resolver(doh1, doh2).resolve(query("example.com").second)
        assertEquals(ResolutionKind.FORWARDED, r.kind)
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(r.response))
        assertEquals(listOf("one"), transport.calls.map { it.first })
    }

    @Test
    fun nonQueryOpcodesAreNotImplemented() {
        val raw = DnsMessages.buildQuery("example.com", 1)
        raw[2] = (raw[2].toInt() or (4 shl 3)).toByte() // opcode NOTIFY
        val q = DnsMessages.parseQuery(raw)
        val r = resolver(doh1).resolve(q)
        assertEquals(ResolutionKind.UNSUPPORTED, r.kind)
        assertEquals(DnsConst.RCODE_NOTIMP, DnsMessages.rcode(r.response))
        assertTrue(transport.calls.isEmpty())
    }

    @Test
    fun statsHoldOnlyNumbers() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val res = resolver(doh1)
        res.resolve(query("secret-site.example.org").second)
        res.resolve(query("blocked.example.com").second)
        val text = stats.snapshot().toString()
        assertFalse(text.contains("secret-site"))
        assertFalse(text.contains("blocked.example"))
        assertEquals(2, stats.snapshot().totalQueries)
        assertNotNull(stats.snapshot().averageLatencyMs)
    }

    @Test
    fun recentBlockedListIsOptInAndClearedWhenSwitchedOff() {
        val res = resolver(doh1)
        res.resolve(query("blocked.example.com").second)
        assertTrue(stats.recent.list().isEmpty()) // off by default: nothing recorded
        stats.recent.setEnabled(true)
        res.resolve(query("blocked.example.com").second)
        val list = stats.recent.list()
        assertEquals(1, list.size)
        assertEquals("blocked.example.com", list[0].domain)
        assertEquals(Verdict.BLOCKED_USER, list[0].verdict)
        stats.recent.setEnabled(false)
        assertTrue(stats.recent.list().isEmpty())
    }

    @Test
    fun recentBlockedListIsBounded() {
        val r = RecentBlocked(capacity = 3)
        r.setEnabled(true)
        for (i in 1..5) r.add("d$i.example.com", Verdict.BLOCKED_ADS)
        assertEquals(listOf("d5.example.com", "d4.example.com", "d3.example.com"), r.list().map { it.domain })
    }

    // ------------------------------------------------------------ probe + self check

    @Test
    fun probeReportsTheServerThatAnswered() {
        transport.handlers["two"] = { TestDns.answerA(it) }
        val p = resolver(doh1, doh2).probe()
        assertEquals("two", p.server.id)
        assertEquals(0, stats.snapshot().totalQueries) // probes do not pollute user statistics
    }

    @Test
    fun probeFailsWhenNothingAnswers() {
        try {
            resolver(doh1).probe()
            fail()
        } catch (_: IOException) {
        }
    }

    @Test
    fun selfCheckStopsAtTheTunnelCheckBeforeTouchingTheNetwork() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val check = SelfCheck(resolver(doh1)) { "DNS가 터널로 전달되지 않습니다." }
        val r = check.run()
        assertTrue(r is SelfCheckResult.Failed)
        assertEquals("DNS가 터널로 전달되지 않습니다.", (r as SelfCheckResult.Failed).reason)
        assertTrue(transport.calls.isEmpty())
    }

    @Test
    fun selfCheckFailsWhenTheUpstreamIsUnreachable() {
        val r = SelfCheck(resolver(doh1)) { null }.run()
        assertTrue(r is SelfCheckResult.Failed)
    }

    @Test
    fun selfCheckPassesOnlyWithTunnelAndUpstreamBothWorking() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val r = SelfCheck(resolver(doh1)) { null }.run()
        assertTrue(r is SelfCheckResult.Passed)
        assertEquals("하나", (r as SelfCheckResult.Passed).proof.serverName)
    }

    @Test
    fun selfCheckTreatsACrashingVerifierAsAFailure() {
        val r = SelfCheck(resolver(doh1)) { throw IllegalStateException("boom") }.run()
        assertTrue(r is SelfCheckResult.Failed)
    }

    @Test
    fun aFailingRelayProbeFailsTheSelfCheckEvenWhenDnsWorks() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val check = SelfCheck(resolver(doh1)) { null }
        check.relayProbe = RelayProbe { "접속 우회 실패" }
        val r = check.run()
        assertTrue(r is SelfCheckResult.Failed)
        assertEquals("접속 우회 실패", (r as SelfCheckResult.Failed).reason)
    }

    @Test
    fun aPassingRelayProbeKeepsTheSelfCheckPassing() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val check = SelfCheck(resolver(doh1)) { null }
        check.relayProbe = RelayProbe { null }
        assertTrue(check.run() is SelfCheckResult.Passed)
    }

    @Test
    fun aCrashingRelayProbeIsAFailureNotAnActivation() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val check = SelfCheck(resolver(doh1)) { null }
        check.relayProbe = RelayProbe { throw IllegalStateException("boom") }
        assertTrue(check.run() is SelfCheckResult.Failed)
    }

    @Test
    fun theRelayProbeIsNotRunWhenDnsAlreadyFailed() {
        var called = false
        val check = SelfCheck(resolver(doh1)) { null }
        check.relayProbe = RelayProbe { called = true; null }
        assertTrue(check.run() is SelfCheckResult.Failed) // no handler: the upstream is unreachable
        assertFalse(called)
    }

    // ------------------------------------------------------------ state machine

    @Test
    fun activeIsReachableOnlyThroughConnectingWithProof() {
        transport.handlers["one"] = { TestDns.answerA(it) }
        val proof = (SelfCheck(resolver(doh1)) { null }.run() as SelfCheckResult.Passed).proof

        val sm = EngineStateMachine()
        assertEquals(EngineState.DISCONNECTED, sm.current().state)
        assertFalse("cannot activate from DISCONNECTED", sm.activate(proof))
        assertTrue(sm.moveTo(EngineState.PREPARING))
        assertFalse("cannot activate from PREPARING", sm.activate(proof))
        assertTrue(sm.moveTo(EngineState.CONNECTING))
        assertTrue(sm.activate(proof))
        assertEquals(EngineState.ACTIVE, sm.current().state)
        assertEquals("하나", sm.current().serverName)
        assertFalse(sm.moveTo(EngineState.CONNECTING))
        assertTrue(sm.moveTo(EngineState.DISCONNECTED))
        assertNull(sm.current().serverName)
    }

    @Test
    fun theStateMachineRefusesToBeMovedToActiveOrErrorWithoutTheDedicatedCalls() {
        val sm = EngineStateMachine()
        try { sm.moveTo(EngineState.ACTIVE); fail() } catch (_: IllegalArgumentException) {}
        try { sm.moveTo(EngineState.ERROR); fail() } catch (_: IllegalArgumentException) {}
    }

    @Test
    fun failureTransitionsAndRecovery() {
        val sm = EngineStateMachine()
        assertFalse("DISCONNECTED -> ERROR is not allowed", sm.fail("x"))
        sm.moveTo(EngineState.CONNECTING)
        assertTrue(sm.fail("연결 실패"))
        assertEquals("연결 실패", sm.current().message)
        assertFalse("ERROR -> ERROR needs a retry first", sm.fail("again"))
        assertTrue(sm.moveTo(EngineState.CONNECTING))
        assertNull(sm.current().message)
        assertTrue(sm.moveTo(EngineState.DISCONNECTED))
    }

    @Test
    fun listenersSeeEveryChangeInOrderAndABrokenListenerDoesNotBlockOthers() {
        val sm = EngineStateMachine()
        val seen = mutableListOf<EngineState>()
        sm.addListener { throw IllegalStateException("bad listener") }
        sm.addListener { seen.add(it.state) }
        sm.moveTo(EngineState.PREPARING)
        sm.moveTo(EngineState.CONNECTING)
        sm.fail("x")
        sm.moveTo(EngineState.DISCONNECTED)
        assertEquals(
            listOf(EngineState.PREPARING, EngineState.CONNECTING, EngineState.ERROR, EngineState.DISCONNECTED),
            seen,
        )
    }
}
