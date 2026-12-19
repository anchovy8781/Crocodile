package app.crocodile.crocodile_https.engine.dns

import app.crocodile.crocodile_https.engine.TestDns
import app.crocodile.crocodile_https.engine.block.Blocker
import app.crocodile.crocodile_https.engine.core.DnsResolver
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.core.ResolutionKind
import app.crocodile.crocodile_https.engine.upstream.DnsTransport
import app.crocodile.crocodile_https.engine.upstream.ServerPool
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsCacheTest {
    private var nowSeconds = 0L
    private fun cache(max: Int = 1024) = DnsCache(max) { nowSeconds * 1_000_000_000L }

    private fun name(out: ByteArrayOutputStream, n: String) {
        for (label in n.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray())
        }
        out.write(0)
    }

    private fun query(
        n: String,
        type: Int = DnsConst.TYPE_A,
        id: Int = 0x1234,
        flags: Int = DnsConst.FLAG_RD,
        edns: Boolean = false,
        dnssecOk: Boolean = false,
    ): DnsQuery {
        val out = ByteArrayOutputStream()
        out.write(id shr 8); out.write(id)
        out.write(flags shr 8); out.write(flags)
        out.write(0); out.write(1)
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        out.write(0); out.write(if (edns) 1 else 0)
        name(out, n)
        out.write(type shr 8); out.write(type)
        out.write(0); out.write(1)
        if (edns) {
            out.write(0) // root name
            out.write(0); out.write(DnsConst.TYPE_OPT)
            out.write(0x10); out.write(0x00) // UDP size 4096
            out.write(0); out.write(0)
            out.write(if (dnssecOk) 0x80 else 0); out.write(0)
            out.write(0); out.write(0) // no RDATA
        }
        return DnsMessages.parseQuery(out.toByteArray())
    }

    private class Rec(val type: Int, val ttl: Long, val data: ByteArray = byteArrayOf(192.toByte(), 0, 2, 1))

    private fun response(
        q: DnsQuery,
        rcode: Int = DnsConst.RCODE_NOERROR,
        flags: Int = 0,
        answers: List<Rec> = emptyList(),
        authority: List<Rec> = emptyList(),
        opt: Boolean = false,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(q.id shr 8); out.write(q.id)
        val f = DnsConst.FLAG_QR or DnsConst.FLAG_RD or DnsConst.FLAG_RA or flags or rcode
        out.write(f shr 8); out.write(f)
        out.write(0); out.write(1)
        out.write(0); out.write(answers.size)
        out.write(0); out.write(authority.size)
        out.write(0); out.write(if (opt) 1 else 0)
        out.write(q.raw, 12, q.questionEnd - 12)
        for (r in answers + authority) {
            out.write(0xC0); out.write(0x0C)
            out.write(r.type shr 8); out.write(r.type)
            out.write(0); out.write(1)
            out.write((r.ttl shr 24).toInt()); out.write((r.ttl shr 16).toInt())
            out.write((r.ttl shr 8).toInt()); out.write(r.ttl.toInt())
            out.write(r.data.size shr 8); out.write(r.data.size)
            out.write(r.data)
        }
        if (opt) {
            out.write(0)
            out.write(0); out.write(DnsConst.TYPE_OPT)
            out.write(0x10); out.write(0x00)
            out.write(0); out.write(0); out.write(0x80); out.write(0) // DO flag lives where a TTL would be
            out.write(0); out.write(0)
        }
        return out.toByteArray()
    }

    private fun answerTtl(msg: ByteArray): Long {
        val scan = DnsMessages.scanTtls(msg)
        return scan.ttls[0]
    }

    @Test
    fun servesAnAnswerWithTheCallersIdAndAShorterTtl() {
        val c = cache()
        val q1 = query("example.com", id = 0x1111)
        c.put(q1, response(q1, answers = listOf(Rec(DnsConst.TYPE_A, 60))))
        nowSeconds = 10
        val q2 = query("example.com", id = 0x2222)
        val hit = c.get(q2)!!
        assertEquals(0x2222, DnsMessages.u16(hit, 0))
        assertEquals(50L, answerTtl(hit))
        DnsMessages.validateResponse(q2, hit, 0x2222)
    }

    @Test
    fun lastsExactlyUntilTheTtlIsUsedUp() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 30))))
        nowSeconds = 29
        assertEquals(1L, answerTtl(c.get(q)!!))
        nowSeconds = 30
        assertNull(c.get(q))
        assertEquals(0, c.size())
    }

    @Test
    fun theSmallestTtlOfAllRecordsDecides() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 300), Rec(DnsConst.TYPE_A, 20))))
        nowSeconds = 19
        val hit = c.get(q)!!
        assertEquals(listOf(281L, 1L), DnsMessages.scanTtls(hit).ttls.toList())
        nowSeconds = 20
        assertNull(c.get(q))
    }

    @Test
    fun longTtlsAreCapped() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 86400))))
        nowSeconds = DnsCache.MAX_POSITIVE_SECONDS - 1
        assertNotNull(c.get(q))
        nowSeconds = DnsCache.MAX_POSITIVE_SECONDS
        assertNull(c.get(q))
    }

    @Test
    fun zeroAndNegativeTtlsAreNotKept() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 0))))
        assertEquals(0, c.size())
        // top bit set means "treat as zero" (RFC 2181)
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 0x80000000L))))
        assertEquals(0, c.size())
    }

    @Test
    fun nxdomainIsKeptForTheNegativeTtlOnly() {
        val c = cache()
        val q = query("nothere.example.com")
        val soa = Rec(6, 3600, ByteArray(22))
        c.put(q, response(q, rcode = DnsConst.RCODE_NXDOMAIN, authority = listOf(soa)))
        assertEquals(1, c.size())
        nowSeconds = DnsCache.MAX_NEGATIVE_SECONDS - 1
        assertNotNull(c.get(q))
        nowSeconds = DnsCache.MAX_NEGATIVE_SECONDS
        assertNull(c.get(q))
    }

    @Test
    fun anAnswerWithoutAnyRecordHasNoKnownLifetimeAndIsNotKept() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q))
        assertEquals(0, c.size())
    }

    @Test
    fun errorsAndTruncatedAnswersAreNeverKept() {
        val c = cache()
        val q = query("example.com")
        val rec = listOf(Rec(DnsConst.TYPE_A, 60))
        c.put(q, response(q, rcode = DnsConst.RCODE_SERVFAIL, answers = rec))
        c.put(q, response(q, rcode = DnsConst.RCODE_REFUSED, answers = rec))
        c.put(q, response(q, flags = DnsConst.FLAG_TC, answers = rec))
        assertEquals(0, c.size())
    }

    @Test
    fun queriesThatMayGetDifferentAnswersDoNotShareAnEntry() {
        val c = cache()
        val base = query("example.com")
        c.put(base, response(base, answers = listOf(Rec(DnsConst.TYPE_A, 60))))
        assertNotNull(c.get(query("example.com", id = 9)))
        assertNull(c.get(query("example.org")))
        assertNull(c.get(query("example.com", type = DnsConst.TYPE_AAAA)))
        assertNull(c.get(query("example.com", flags = 0)))
        assertNull(c.get(query("example.com", flags = DnsConst.FLAG_RD or 0x0010))) // CD
        assertNull(c.get(query("example.com", edns = true)))
        // DNSSEC-OK answers (with signatures) never go to a client that did not ask for them, and vice versa
        val withDo = query("example.com", edns = true, dnssecOk = true)
        c.put(withDo, response(withDo, answers = listOf(Rec(DnsConst.TYPE_A, 60)), opt = true))
        assertNull(c.get(query("example.com", edns = true, dnssecOk = false)))
        assertNotNull(c.get(withDo))
    }

    @Test
    fun theOptRecordIsLeftAloneWhenTtlsAreRewritten() {
        val c = cache()
        val q = query("example.com", edns = true, dnssecOk = true)
        val original = response(q, answers = listOf(Rec(DnsConst.TYPE_A, 60)), opt = true)
        c.put(q, original)
        nowSeconds = 5
        val hit = c.get(q)!!
        assertEquals(original.size, hit.size)
        // the last 11 bytes are the OPT record: its flag bytes must be unchanged
        assertArrayEquals(
            original.copyOfRange(original.size - 11, original.size),
            hit.copyOfRange(hit.size - 11, hit.size),
        )
        assertEquals(55L, answerTtl(hit))
    }

    @Test
    fun theLeastRecentlyUsedEntryIsDroppedFirst() {
        val c = cache(max = 2)
        val a = query("a.example.com")
        val b = query("b.example.com")
        val d = query("d.example.com")
        for (q in listOf(a, b)) c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 60))))
        assertNotNull(c.get(a)) // a is now newer than b
        c.put(d, response(d, answers = listOf(Rec(DnsConst.TYPE_A, 60))))
        assertEquals(2, c.size())
        assertNotNull(c.get(a))
        assertNull(c.get(b))
        assertNotNull(c.get(d))
    }

    @Test
    fun theCallersCopyCannotChangeTheStoredAnswer() {
        val c = cache()
        val q = query("example.com")
        c.put(q, response(q, answers = listOf(Rec(DnsConst.TYPE_A, 60))))
        val first = c.get(q)!!
        first.fill(0)
        val second = c.get(q)!!
        assertEquals(60L, answerTtl(second))
    }

    // ---- through the resolver

    private class CountingTransport(val answer: (ByteArray) -> ByteArray) : DnsTransport {
        var calls = 0
        var fail = false
        override fun exchange(server: UpstreamServer, query: ByteArray, timeoutMs: Int): ByteArray {
            calls++
            if (fail) throw UpstreamFailure(UpstreamFailure.Kind.NETWORK, "down")
            return answer(query)
        }
        override fun close() {}
    }

    private val server = UpstreamServer("one", "p", "하나", Transport.DOH, "one.example.net", 443, "/dns-query", listOf("203.0.113.1"))

    @Test
    fun theResolverAnswersRepeatsFromTheCacheAndCountsThemApart() {
        val transport = CountingTransport { TestDns.answerA(it) }
        val stats = EngineStats()
        val resolver = DnsResolver(ServerPool(listOf(server)), transport, Blocker(), stats, cache = cache())

        val first = resolver.resolve(query("example.com", id = 1))
        val second = resolver.resolve(query("example.com", id = 2))

        assertEquals(ResolutionKind.FORWARDED, first.kind)
        assertEquals(ResolutionKind.CACHED, second.kind)
        assertEquals(1, transport.calls)
        assertEquals(2, DnsMessages.u16(second.response, 0))
        val s = stats.snapshot()
        assertEquals(2, s.totalQueries)
        assertEquals(1, s.forwardedQueries)
        assertEquals(1, s.cacheHits)
        // the average latency is the latency of real upstream exchanges only
        assertNotNull(s.averageLatencyMs)
    }

    @Test
    fun withoutACacheEveryQueryGoesUpstream() {
        val transport = CountingTransport { TestDns.answerA(it) }
        val resolver = DnsResolver(ServerPool(listOf(server)), transport, Blocker(), EngineStats())
        resolver.resolve(query("example.com"))
        resolver.resolve(query("example.com"))
        assertEquals(2, transport.calls)
    }

    @Test
    fun aFailureIsNotRememberedAndTheNextQueryTriesAgain() {
        val transport = CountingTransport { TestDns.answerA(it) }
        val resolver = DnsResolver(ServerPool(listOf(server)), transport, Blocker(), EngineStats(), cache = cache())
        transport.fail = true
        assertEquals(ResolutionKind.FAILED, resolver.resolve(query("example.com")).kind)
        transport.fail = false
        assertEquals(ResolutionKind.FORWARDED, resolver.resolve(query("example.com")).kind)
        assertEquals(ResolutionKind.CACHED, resolver.resolve(query("example.com")).kind)
    }

    @Test
    fun clearingTheCacheSendsTheNextQueryUpstream() {
        val transport = CountingTransport { TestDns.answerA(it) }
        val resolver = DnsResolver(ServerPool(listOf(server)), transport, Blocker(), EngineStats(), cache = cache())
        resolver.resolve(query("example.com"))
        resolver.clearCache()
        assertEquals(ResolutionKind.FORWARDED, resolver.resolve(query("example.com")).kind)
        assertEquals(2, transport.calls)
    }

    @Test
    fun ttlScanKnowsTheRecordOffsets() {
        val q = query("example.com")
        val msg = response(q, answers = listOf(Rec(DnsConst.TYPE_A, 0x01020304)), authority = listOf(Rec(2, 7)), opt = true)
        val scan = DnsMessages.scanTtls(msg)
        assertEquals(2, scan.ttls.size) // the OPT record is not listed
        assertEquals(0x01020304L, scan.ttls[0])
        assertEquals(1, scan.answerCount)
        assertTrue(scan.offsets[0] < scan.offsets[1])
    }
}
