package app.crocodile.crocodile_https.engine.relay

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HelloStrategyTest {
    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    /** What a TLS server does: join the payloads of consecutive records of one type. */
    private fun payloadOf(wire: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var p = 0
        while (p < wire.size) {
            assertEquals("record type", 0x16, wire[p].toInt() and 0xFF)
            assertEquals("legacy version", 0x03, wire[p + 1].toInt() and 0xFF)
            val len = u16(wire, p + 3)
            assertTrue("record length stays inside the data", p + 5 + len <= wire.size)
            assertTrue("no empty record", len > 0)
            out.write(wire, p + 5, len)
            p += 5 + len
        }
        assertEquals("the records end exactly at the end of the data", wire.size, p)
        return out.toByteArray()
    }

    @Test
    fun theOrderIsTcpSplitThenRecordSplitThenPlainThenNothing() {
        assertEquals(HelloStrategy.RECORD_SPLIT, HelloStrategy.TCP_SPLIT.next)
        assertEquals(HelloStrategy.PLAIN, HelloStrategy.RECORD_SPLIT.next)
        assertNull(HelloStrategy.PLAIN.next)
    }

    @Test
    fun aPlainPlanIsTheRecordUntouched() {
        val hello = TlsHello.build("example.com")
        val plan = HelloPlanner.plan(HelloStrategy.PLAIN, hello)
        assertArrayEquals(hello, plan.bytes)
        assertFalse(plan.splits)
    }

    @Test
    fun aTcpSplitKeepsEveryByteAndOnlyAddsCuts() {
        val hello = TlsHello.build("blocked-site.example.com")
        val plan = HelloPlanner.plan(HelloStrategy.TCP_SPLIT, hello)
        assertArrayEquals(hello, plan.bytes)
        assertEquals(2, plan.cuts.size)
        assertEquals(2, plan.cuts[0])
    }

    @Test
    fun aRecordSplitMakesTwoValidRecordsWithTheSameHandshakeInside() {
        for (host in listOf("a.io", "blocked-site.example.com", "very.long.sub.domain.name.example.org")) {
            for (pad in listOf(0, 700, 3000)) {
                val hello = TlsHello.build(host, padTo = pad)
                val plan = HelloPlanner.plan(HelloStrategy.RECORD_SPLIT, hello)
                assertEquals("two records add one header", hello.size + 5, plan.bytes.size)
                assertArrayEquals("the handshake message is unchanged", hello.copyOfRange(5, hello.size), payloadOf(plan.bytes))
                assertEquals("type and version are kept in both records", hello.copyOfRange(0, 3).toList(), plan.bytes.copyOfRange(0, 3).toList())
                val firstLen = u16(plan.bytes, 3)
                assertEquals(hello.copyOfRange(0, 3).toList(), plan.bytes.copyOfRange(5 + firstLen, 8 + firstLen).toList())
                // The first record alone no longer holds the whole name.
                val first = plan.bytes.copyOf(5 + firstLen)
                val sni = ClientHello.findSni(hello, hello.size)!!
                assertTrue("the cut is inside the name", 5 + firstLen > sni.hostOffset && 5 + firstLen < sni.hostOffset + sni.hostLength + 5)
                assertNull("a parser that reads only the first record finds no name", ClientHello.findSni(first, first.size))
                assertEquals(listOf(2, 5 + firstLen), plan.cuts.toList())
            }
        }
    }

    @Test
    fun aHelloWithoutAServerNameIsNeverChanged() {
        val hello = TlsHello.build("x.com", withSni = false)
        for (s in HelloStrategy.values()) {
            val plan = HelloPlanner.plan(s, hello)
            assertArrayEquals(hello, plan.bytes)
            assertFalse(plan.splits)
        }
    }

    @Test
    fun theSelectorStartsWithTheFirstWayAndPrefersWhatWorks() {
        val sel = StrategySelector()
        assertEquals(HelloStrategy.TCP_SPLIT, sel.start())
        sel.recordFailure(HelloStrategy.TCP_SPLIT)
        assertEquals("the failed way loses to a way not tried yet", HelloStrategy.RECORD_SPLIT, sel.start())
        repeat(3) { sel.recordSuccess(HelloStrategy.RECORD_SPLIT) }
        assertEquals(HelloStrategy.RECORD_SPLIT, sel.start())
    }

    @Test
    fun oldResultsFadeSoAWayThatWorksAgainIsUsedAgain() {
        val sel = StrategySelector()
        repeat(60) { sel.recordFailure(HelloStrategy.TCP_SPLIT) }
        repeat(60) { sel.recordSuccess(HelloStrategy.RECORD_SPLIT) }
        assertEquals(HelloStrategy.RECORD_SPLIT, sel.start())
        repeat(200) { sel.recordSuccess(HelloStrategy.TCP_SPLIT) }
        repeat(200) { sel.recordFailure(HelloStrategy.RECORD_SPLIT) }
        assertNotNull(sel.start())
        assertEquals(HelloStrategy.TCP_SPLIT, sel.start())
    }
}
