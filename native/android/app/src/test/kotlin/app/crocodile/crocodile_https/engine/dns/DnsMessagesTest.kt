package app.crocodile.crocodile_https.engine.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsMessagesTest {
    private fun query(name: String, type: Int, id: Int = 0x1234, edns: Int? = null): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(id shr 8); o.write(id)
        o.write(0x01); o.write(0x00)
        o.write(0); o.write(1)
        o.write(0); o.write(0)  // ANCOUNT
        o.write(0); o.write(0)  // NSCOUNT
        o.write(0); o.write(if (edns != null) 1 else 0) // ARCOUNT
        for (l in name.split('.')) { o.write(l.length); o.write(l.toByteArray()) }
        o.write(0)
        o.write(type shr 8); o.write(type); o.write(0); o.write(1)
        if (edns != null) {
            o.write(0)               // root name
            o.write(0); o.write(41)  // OPT
            o.write(edns shr 8); o.write(edns) // class = UDP size
            o.write(0); o.write(0); o.write(0); o.write(0) // ttl
            o.write(0); o.write(0)   // rdlen
        }
        return o.toByteArray()
    }

    @Test
    fun parsesSimpleQueryAndLowercasesName() {
        val q = DnsMessages.parseQuery(query("WWW.Example.COM", 1))
        assertEquals("www.example.com", q.name)
        assertEquals(1, q.type)
        assertEquals(1, q.qclass)
        assertEquals(0x1234, q.id)
        assertNull(q.ednsUdpSize)
    }

    @Test
    fun parsesEdnsUdpSize() {
        val q = DnsMessages.parseQuery(query("example.com", 28, edns = 1232))
        assertEquals(1232, q.ednsUdpSize)
    }

    @Test
    fun rejectsMalformedQueries() {
        val good = query("example.com", 1)
        val cases = listOf(
            ByteArray(5),
            good.copyOf(good.size - 3),
            good.copyOf().also { it[2] = (it[2].toInt() or 0x80).toByte() },  // QR set
            good.copyOf().also { it[5] = 2 },                                   // two questions
            good.copyOf().also { it[5] = 0 },                                   // zero questions
        )
        for (c in cases) {
            try {
                DnsMessages.parseQuery(c)
                fail("should have been rejected")
            } catch (_: DnsFormatException) {
            }
        }
    }

    @Test
    fun rejectsCompressionLoopsAndForwardPointers() {
        // header + question whose name is a pointer to itself
        val self = ByteArray(12 + 2 + 4)
        self[5] = 1
        self[12] = 0xC0.toByte(); self[13] = 12
        try { DnsMessages.parseQuery(self); fail() } catch (_: DnsFormatException) {}
        // pointer to a later offset
        val fwd = ByteArray(12 + 2 + 4 + 10)
        fwd[5] = 1
        fwd[12] = 0xC0.toByte(); fwd[13] = 20
        try { DnsMessages.parseQuery(fwd); fail() } catch (_: DnsFormatException) {}
    }

    @Test
    fun rejectsOverlongLabelsAndNames() {
        val b = ByteArrayOutputStream()
        b.write(ByteArray(12).also { it[5] = 1 })
        repeat(5) { b.write(60); b.write(ByteArray(60) { 'a'.code.toByte() }) } // 305 bytes
        b.write(0); b.write(ByteArray(4))
        try { DnsMessages.parseQuery(b.toByteArray()); fail() } catch (_: DnsFormatException) {}
    }

    private fun answerFor(q: ByteArray, id: Int, extra: ByteArray = ByteArray(0), anCount: Int = 0): ByteArray {
        val parsed = DnsMessages.parseQuery(q)
        val question = q.copyOfRange(12, parsed.questionEnd)
        val out = ByteArrayOutputStream()
        out.write(id shr 8); out.write(id)
        out.write(0x81); out.write(0x80)
        out.write(0); out.write(1)
        out.write(anCount shr 8); out.write(anCount)
        out.write(0); out.write(0); out.write(0); out.write(0)
        out.write(question)
        out.write(extra)
        return out.toByteArray()
    }

    private val aRecord = byteArrayOf(
        0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184.toByte(), 216.toByte(), 34,
    )

    @Test
    fun validatesMatchingResponse() {
        val q = DnsMessages.parseQuery(query("example.com", 1))
        val r = answerFor(query("example.com", 1), 0x1234, aRecord, 1)
        DnsMessages.validateResponse(q, r, 0x1234)
    }

    @Test
    fun rejectsResponseWithWrongIdQuestionOrTrailingBytes() {
        val raw = query("example.com", 1)
        val q = DnsMessages.parseQuery(raw)
        val good = answerFor(raw, 0x1234, aRecord, 1)

        fun expectReject(r: ByteArray, id: Int = 0x1234) {
            try { DnsMessages.validateResponse(q, r, id); fail("accepted bad response") } catch (_: DnsFormatException) {}
        }
        expectReject(good, id = 0x4321)
        expectReject(answerFor(query("other.com", 1), 0x1234))
        expectReject(answerFor(query("example.com", 28), 0x1234))
        expectReject(good + byteArrayOf(0))                       // trailing byte
        expectReject(good.copyOf(good.size - 2))                  // record overruns
        expectReject(good.copyOf().also { it[2] = 0x01 })         // QR cleared
    }

    @Test
    fun compressionPointerInAnswerIsAccepted() {
        val raw = query("a.example.com", 1)
        val q = DnsMessages.parseQuery(raw)
        DnsMessages.validateResponse(q, answerFor(raw, 7, aRecord, 1), 7)
    }

    @Test
    fun withIdOnlyChangesIdBytes() {
        val r = answerFor(query("example.com", 1), 1)
        val c = DnsMessages.withId(r, 0xABCD)
        assertEquals(0xABCD, DnsMessages.u16(c, 0))
        assertArrayEquals(r.copyOfRange(2, r.size), c.copyOfRange(2, c.size))
        assertEquals(1, DnsMessages.u16(r, 0)) // original untouched
    }

    @Test
    fun buildQueryIsParseable() {
        val q = DnsMessages.parseQuery(DnsMessages.buildQuery("probe.example.org", DnsConst.TYPE_AAAA))
        assertEquals("probe.example.org", q.name)
        assertEquals(28, q.type)
    }

    @Test
    fun blockedAResponseIsZeroAddress() {
        val q = DnsMessages.parseQuery(query("ads.example.com", 1))
        val r = DnsResponses.blocked(q, BlockMode.NULL_IP)
        DnsMessages.validateResponse(q, r, q.id)
        assertEquals(DnsConst.RCODE_NOERROR, DnsMessages.rcode(r))
        assertEquals(1, DnsMessages.u16(r, 6))
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))
    }

    @Test
    fun blockedAaaaResponseIsZeroAddressAndOtherTypesAreEmpty() {
        val q6 = DnsMessages.parseQuery(query("ads.example.com", 28))
        val r6 = DnsResponses.blocked(q6, BlockMode.NULL_IP)
        DnsMessages.validateResponse(q6, r6, q6.id)
        assertArrayEquals(ByteArray(16), r6.copyOfRange(r6.size - 16, r6.size))

        val qTxt = DnsMessages.parseQuery(query("ads.example.com", 16))
        val rTxt = DnsResponses.blocked(qTxt, BlockMode.NULL_IP)
        DnsMessages.validateResponse(qTxt, rTxt, qTxt.id)
        assertEquals(0, DnsMessages.u16(rTxt, 6))
        assertEquals(DnsConst.RCODE_NOERROR, DnsMessages.rcode(rTxt))
    }

    @Test
    fun nxdomainModeAndErrorResponses() {
        val q = DnsMessages.parseQuery(query("ads.example.com", 1))
        assertEquals(DnsConst.RCODE_NXDOMAIN, DnsMessages.rcode(DnsResponses.blocked(q, BlockMode.NXDOMAIN)))
        assertEquals(DnsConst.RCODE_SERVFAIL, DnsMessages.rcode(DnsResponses.servFail(q)))
        val tc = DnsResponses.truncated(q)
        assertTrue(DnsMessages.u16(tc, 2) and DnsConst.FLAG_TC != 0)
        DnsMessages.validateResponse(q, tc, q.id)
    }

    @Test
    fun formatErrorEchoesIdAndNeverAnswersResponses() {
        val garbage = ByteArray(20) { 7 }.also { it[0] = 0x12; it[1] = 0x34; it[2] = 0; it[3] = 0 }
        val f = DnsResponses.formatError(garbage)
        assertNotNull(f)
        assertEquals(0x1234, DnsMessages.u16(f!!, 0))
        assertEquals(DnsConst.RCODE_FORMERR, DnsMessages.rcode(f))
        assertNull(DnsResponses.formatError(ByteArray(3)))
        assertNull(DnsResponses.formatError(answerFor(query("example.com", 1), 1)))
    }
}
