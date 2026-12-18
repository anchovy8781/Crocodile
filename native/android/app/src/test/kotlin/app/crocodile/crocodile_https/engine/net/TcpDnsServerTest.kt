package app.crocodile.crocodile_https.engine.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.CopyOnWriteArrayList

class TcpDnsServerTest {
    private val client = byteArrayOf(192.toByte(), 0, 2, 2)
    private val server = byteArrayOf(192.toByte(), 0, 2, 1)
    private val sent = CopyOnWriteArrayList<ByteArray>()
    private var clock = 0L

    private val received = CopyOnWriteArrayList<ByteArray>()
    private var autoReply: ((ByteArray) -> ByteArray?)? = { it.copyOf().also { r -> r[2] = 0x81.toByte() } }
    private val pendingReplies = CopyOnWriteArrayList<() -> Unit>()
    private var deferReplies = false

    private val tcp = TcpDnsServer(
        sink = { sent.add(it) },
        handler = { msg, reply ->
            received.add(msg)
            val r = autoReply?.invoke(msg)
            if (r != null) {
                if (deferReplies) pendingReplies.add { reply(r) } else reply(r)
            }
        },
        now = { clock },
        maxFlows = 3,
        idleTimeoutMs = 1000,
    )

    private fun segment(
        sport: Int, seq: Long, ack: Long, flags: Int, data: ByteArray = ByteArray(0), mss: Int? = null,
        src: ByteArray = client, dst: ByteArray = server,
    ) {
        val p = IpPackets.buildTcp(src, dst, sport, 53, seq, ack, flags, 65535, mss, data)
        val ip = IpPackets.parse(p, p.size)!!
        tcp.onSegment(ip, IpPackets.parseTcp(ip)!!)
    }

    private fun lastSent(): TcpSegment {
        val p = sent.last()
        return IpPackets.parseTcp(IpPackets.parse(p, p.size)!!)!!
    }

    private fun parsedSent(): List<TcpSegment> =
        sent.map { IpPackets.parseTcp(IpPackets.parse(it, it.size)!!)!! }

    private fun framed(msg: ByteArray) = byteArrayOf((msg.size shr 8).toByte(), msg.size.toByte()) + msg

    private fun dnsMsg(id: Int, size: Int = 30) = ByteArray(size) { (it + id).toByte() }.also {
        it[0] = (id shr 8).toByte(); it[1] = id.toByte(); it[2] = 0x01
    }

    /** Performs the handshake and returns the server's initial sequence number + 1. */
    private fun handshake(sport: Int, isn: Long = 1000, mss: Int? = 1460): Long {
        segment(sport, isn, 0, IpPackets.TCP_SYN, mss = mss)
        val synAck = lastSent()
        assertTrue(synAck.syn && synAck.hasAck)
        assertEquals(isn + 1, synAck.ack)
        val next = (synAck.seq + 1) and 0xFFFFFFFFL
        segment(sport, isn + 1, next, IpPackets.TCP_ACK)
        return next
    }

    @Test
    fun handshakeQueryAndResponse() {
        val srvSeq = handshake(40000)
        val msg = dnsMsg(0x1111)
        sent.clear()
        segment(40000, 1001, srvSeq, IpPackets.TCP_ACK or IpPackets.TCP_PSH, framed(msg))

        assertEquals(1, received.size)
        assertArrayEquals(msg, received[0])
        val segs = parsedSent()
        // First the pure ACK for our data, then the response data.
        assertTrue(segs[0].hasAck && segs[0].data.isEmpty())
        assertEquals(1001L + 2 + msg.size, segs[0].ack)
        val data = segs.drop(1).flatMap { it.data.toList() }.toByteArray()
        assertEquals(2 + msg.size, data.size)
        assertEquals(msg.size, ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF))
        assertEquals(0x81, data[2 + 2].toInt() and 0xFF)
        assertEquals(srvSeq, segs[1].seq)
        assertTrue(segs.last().flags and IpPackets.TCP_PSH != 0)
    }

    @Test
    fun largeResponseIsSegmentedByMss() {
        val srvSeq = handshake(40001, mss = 536)
        autoReply = { ByteArray(2000) { 5 }.also { r -> r[0] = it[0]; r[1] = it[1] } }
        sent.clear()
        segment(40001, 1001, srvSeq, IpPackets.TCP_ACK, framed(dnsMsg(7)))
        val dataSegs = parsedSent().filter { it.data.isNotEmpty() }
        assertTrue(dataSegs.all { it.data.size <= 536 })
        assertEquals(2002, dataSegs.sumOf { it.data.size })
        // sequence numbers are contiguous
        var expect = srvSeq
        for (s in dataSegs) {
            assertEquals(expect, s.seq)
            expect += s.data.size
        }
    }

    @Test
    fun messageSplitAcrossSegmentsIsReassembled() {
        val srvSeq = handshake(40002)
        val f = framed(dnsMsg(9, size = 40))
        segment(40002, 1001, srvSeq, IpPackets.TCP_ACK, f.copyOfRange(0, 1))
        assertEquals(0, received.size)
        segment(40002, 1002, srvSeq, IpPackets.TCP_ACK, f.copyOfRange(1, 20))
        assertEquals(0, received.size)
        segment(40002, 1021, srvSeq, IpPackets.TCP_ACK, f.copyOfRange(20, f.size))
        assertEquals(1, received.size)
        assertArrayEquals(dnsMsg(9, size = 40), received[0])
    }

    @Test
    fun twoPipelinedMessagesAreBothDelivered() {
        val srvSeq = handshake(40003)
        val a = dnsMsg(1)
        val b = dnsMsg(2)
        segment(40003, 1001, srvSeq, IpPackets.TCP_ACK, framed(a) + framed(b))
        assertEquals(2, received.size)
        assertArrayEquals(a, received[0])
        assertArrayEquals(b, received[1])
    }

    @Test
    fun outOfOrderSegmentIsNotDeliveredAndIsDupAcked() {
        val srvSeq = handshake(40004)
        sent.clear()
        segment(40004, 5000, srvSeq, IpPackets.TCP_ACK, framed(dnsMsg(3)))
        assertEquals(0, received.size)
        assertEquals(1001L, lastSent().ack) // still expecting 1001
    }

    @Test
    fun retransmittedSegmentIsNotDeliveredTwice() {
        val srvSeq = handshake(40005)
        val f = framed(dnsMsg(4))
        segment(40005, 1001, srvSeq, IpPackets.TCP_ACK, f)
        segment(40005, 1001, srvSeq, IpPackets.TCP_ACK, f)
        assertEquals(1, received.size)
    }

    @Test
    fun finIsAcknowledgedAndFlowRemovedAfterLastAck() {
        val srvSeq = handshake(40006)
        sent.clear()
        segment(40006, 1001, srvSeq, IpPackets.TCP_FIN or IpPackets.TCP_ACK)
        val fin = lastSent()
        assertTrue(fin.fin)
        assertEquals(1002L, fin.ack)
        assertEquals(1, tcp.flowCount)
        segment(40006, 1002, fin.seq + 1, IpPackets.TCP_ACK)
        assertEquals(0, tcp.flowCount)
    }

    @Test
    fun rstRemovesFlowSilently() {
        handshake(40007)
        sent.clear()
        segment(40007, 1001, 0, IpPackets.TCP_RST)
        assertEquals(0, tcp.flowCount)
        assertTrue(sent.isEmpty())
    }

    @Test
    fun dataWithoutFlowGetsReset() {
        sent.clear()
        segment(40008, 77, 99, IpPackets.TCP_ACK, framed(dnsMsg(5)))
        val rst = lastSent()
        assertTrue(rst.rst)
        assertEquals(99L, rst.seq)
        assertEquals(0, received.size)
    }

    @Test
    fun synWithoutAckToUnknownFlowThenDataToFreshFlowWorks() {
        segment(40009, 10, 0, IpPackets.TCP_RST) // stray RST is ignored
        assertTrue(sent.isEmpty())
        handshake(40009)
        assertEquals(1, tcp.flowCount)
    }

    @Test
    fun retransmittedSynRepeatsSynAck() {
        segment(40010, 1000, 0, IpPackets.TCP_SYN, mss = 1460)
        val first = lastSent()
        segment(40010, 1000, 0, IpPackets.TCP_SYN, mss = 1460)
        val second = lastSent()
        assertEquals(first.seq, second.seq)
        assertEquals(2, sent.size)
        assertEquals(1, tcp.flowCount)
    }

    @Test
    fun zeroLengthDnsMessageResetsConnection() {
        val srvSeq = handshake(40011)
        sent.clear()
        segment(40011, 1001, srvSeq, IpPackets.TCP_ACK, byteArrayOf(0, 0))
        assertTrue(parsedSent().any { it.rst })
        assertEquals(0, tcp.flowCount)
        assertEquals(0, received.size)
    }

    @Test
    fun flowLimitAndIdleSweep() {
        handshake(41001); handshake(41002); handshake(41003)
        assertEquals(3, tcp.flowCount)
        sent.clear()
        segment(41004, 1, 0, IpPackets.TCP_SYN)
        assertTrue(lastSent().rst) // table full -> reset
        clock = 5000
        tcp.sweep()
        assertEquals(0, tcp.flowCount)
        segment(41004, 1, 0, IpPackets.TCP_SYN)
        assertTrue(lastSent().syn)
    }

    @Test
    fun lateReplyAfterFlowClosedIsDropped() {
        deferReplies = true
        val srvSeq = handshake(40012)
        segment(40012, 1001, srvSeq, IpPackets.TCP_ACK, framed(dnsMsg(6)))
        segment(40012, 1001 + 2 + 30, 0, IpPackets.TCP_RST)
        sent.clear()
        pendingReplies.forEach { it() }
        assertTrue(sent.isEmpty())
    }

    @Test
    fun worksOverIpv6() {
        val c6 = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 2 }
        val s6 = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 1 }
        segment(42000, 500, 0, IpPackets.TCP_SYN, mss = 1400, src = c6, dst = s6)
        val synAck = lastSent()
        assertTrue(synAck.syn)
        val p = sent.last()
        assertEquals(6, IpPackets.parse(p, p.size)!!.version)
        val srvSeq = synAck.seq + 1
        segment(42000, 501, srvSeq, IpPackets.TCP_ACK, framed(dnsMsg(8)), src = c6, dst = s6)
        assertEquals(1, received.size)
        assertNotNull(parsedSent().firstOrNull { it.data.isNotEmpty() })
        assertFalse(parsedSent().any { it.rst })
    }

    @Test
    fun sequenceNumberWraparound() {
        val isn = 0xFFFFFFF0L
        segment(43000, isn, 0, IpPackets.TCP_SYN)
        val synAck = lastSent()
        assertEquals((isn + 1) and 0xFFFFFFFFL, synAck.ack)
        val srvSeq = (synAck.seq + 1) and 0xFFFFFFFFL
        segment(43000, (isn + 1) and 0xFFFFFFFFL, srvSeq, IpPackets.TCP_ACK)
        val body = ByteArrayOutputStream().also { it.write(framed(dnsMsg(10, size = 40))) }.toByteArray()
        segment(43000, (isn + 1) and 0xFFFFFFFFL, srvSeq, IpPackets.TCP_ACK, body)
        assertEquals(1, received.size)
        // next segment continues after wrap
        val next = (isn + 1 + body.size) and 0xFFFFFFFFL
        segment(43000, next, srvSeq, IpPackets.TCP_ACK, framed(dnsMsg(11)))
        assertEquals(2, received.size)
    }
}
