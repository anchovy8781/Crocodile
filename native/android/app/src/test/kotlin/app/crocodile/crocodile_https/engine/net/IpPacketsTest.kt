package app.crocodile.crocodile_https.engine.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpPacketsTest {
    private val v4src = byteArrayOf(192.toByte(), 0, 2, 2)
    private val v4dst = byteArrayOf(192.toByte(), 0, 2, 1)
    private val v6src = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 2 }
    private val v6dst = ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[2] = 0x0d; it[3] = 0xb8.toByte(); it[15] = 1 }

    @Test
    fun checksumMatchesRfc1071Vector() {
        val data = byteArrayOf(0x00, 0x01, 0xf2.toByte(), 0x03, 0xf4.toByte(), 0xf5.toByte(), 0xf6.toByte(), 0xf7.toByte())
        assertEquals(0x220d, IpPackets.checksum(data))
    }

    @Test
    fun checksumHandlesOddLength() {
        // 0x0102 + 0x0300 = 0x0402 -> ~ = 0xFBFD
        assertEquals(0xFBFD, IpPackets.checksum(byteArrayOf(1, 2, 3)))
    }

    private fun pseudoV4(src: ByteArray, dst: ByteArray, proto: Int, seg: ByteArray): Int {
        var s = IpPackets.sum16(src, 0, 4)
        s = IpPackets.sum16(dst, 0, 4, s)
        s += proto
        s += seg.size
        return IpPackets.finishChecksum(IpPackets.sum16(seg, 0, seg.size, s))
    }

    private fun pseudoV6(src: ByteArray, dst: ByteArray, proto: Int, seg: ByteArray): Int {
        var s = IpPackets.sum16(src, 0, 16)
        s = IpPackets.sum16(dst, 0, 16, s)
        s += seg.size
        s += proto
        return IpPackets.finishChecksum(IpPackets.sum16(seg, 0, seg.size, s))
    }

    @Test
    fun udpV4RoundTripAndChecksums() {
        val payload = "hello".toByteArray()
        val pkt = IpPackets.buildUdp(v4src, v4dst, 40000, 53, payload)
        assertEquals(20 + 8 + payload.size, pkt.size)
        // IPv4 header checksum verifies to zero.
        assertEquals(0, IpPackets.checksum(pkt, 0, 20))
        val ip = IpPackets.parse(pkt, pkt.size)
        assertNotNull(ip)
        assertEquals(4, ip!!.version)
        assertArrayEquals(v4src, ip.src)
        assertArrayEquals(v4dst, ip.dst)
        val udp = IpPackets.parseUdp(ip)
        assertNotNull(udp)
        assertEquals(40000, udp!!.srcPort)
        assertEquals(53, udp.dstPort)
        assertArrayEquals(payload, udp.data)
        // UDP checksum including pseudo header verifies to zero.
        val seg = pkt.copyOfRange(20, pkt.size)
        assertEquals(0, pseudoV4(v4src, v4dst, 17, seg))
    }

    @Test
    fun udpV6RoundTripAndChecksums() {
        val payload = ByteArray(33) { it.toByte() }
        val pkt = IpPackets.buildUdp(v6src, v6dst, 51000, 53, payload)
        val ip = IpPackets.parse(pkt, pkt.size)!!
        assertEquals(6, ip.version)
        val udp = IpPackets.parseUdp(ip)!!
        assertArrayEquals(payload, udp.data)
        assertEquals(51000, udp.srcPort)
        val seg = pkt.copyOfRange(40, pkt.size)
        assertEquals(0, pseudoV6(v6src, v6dst, 17, seg))
    }

    @Test
    fun tcpV4RoundTripWithMssOption() {
        val data = "abc".toByteArray()
        val pkt = IpPackets.buildTcp(v4src, v4dst, 1234, 53, 0xFFFFFFF0L, 7, IpPackets.TCP_SYN or IpPackets.TCP_ACK, 65535, 1200, data)
        val ip = IpPackets.parse(pkt, pkt.size)!!
        val tcp = IpPackets.parseTcp(ip)!!
        assertEquals(1234, tcp.srcPort)
        assertEquals(53, tcp.dstPort)
        assertEquals(0xFFFFFFF0L, tcp.seq)
        assertEquals(7L, tcp.ack)
        assertTrue(tcp.syn)
        assertTrue(tcp.hasAck)
        assertEquals(1200, tcp.mss)
        assertArrayEquals(data, tcp.data)
        assertEquals(0, pseudoV4(v4src, v4dst, 6, pkt.copyOfRange(20, pkt.size)))
    }

    @Test
    fun tcpV6Checksum() {
        val pkt = IpPackets.buildTcp(v6src, v6dst, 1, 2, 100, 200, IpPackets.TCP_ACK, 1000, null, ByteArray(5) { 9 })
        assertEquals(0, pseudoV6(v6src, v6dst, 6, pkt.copyOfRange(40, pkt.size)))
        val tcp = IpPackets.parseTcp(IpPackets.parse(pkt, pkt.size)!!)!!
        assertNull(tcp.mss)
        assertEquals(5, tcp.data.size)
    }

    @Test
    fun rejectsGarbageAndUnsupportedPackets() {
        assertNull(IpPackets.parse(ByteArray(0), 0))
        assertNull(IpPackets.parse(byteArrayOf(0x45), 1))
        assertNull(IpPackets.parse(ByteArray(40), 40)) // version 0

        val good = IpPackets.buildUdp(v4src, v4dst, 1, 53, ByteArray(4))
        // total length larger than the buffer
        val shortened = good.copyOf(good.size - 1)
        assertNull(IpPackets.parse(shortened, shortened.size))
        // fragment (MF set)
        val frag = good.copyOf()
        frag[6] = (0x20).toByte()
        assertNull(IpPackets.parse(frag, frag.size))
        // ICMP
        val icmp = good.copyOf()
        icmp[9] = 1
        assertNull(IpPackets.parse(icmp, icmp.size))
        // IPv6 with an extension header (hop-by-hop = 0)
        val v6 = IpPackets.buildUdp(v6src, v6dst, 1, 53, ByteArray(4))
        v6[6] = 0
        assertNull(IpPackets.parse(v6, v6.size))
    }

    @Test
    fun udpLengthFieldIsValidated() {
        val pkt = IpPackets.buildUdp(v4src, v4dst, 1, 53, ByteArray(4))
        pkt[24] = 0x00 // udp length high byte
        pkt[25] = 0x50 // 80 > payload
        val ip = IpPackets.parse(pkt, pkt.size)!!
        assertNull(IpPackets.parseUdp(ip))
    }

    @Test
    fun tcpMalformedOptionsDoNotCrash() {
        val pkt = IpPackets.buildTcp(v4src, v4dst, 1, 2, 1, 1, IpPackets.TCP_SYN, 100, 1200, ByteArray(0))
        pkt[20 + 21] = 0xFF.toByte() // option length beyond the options area
        val tcp = IpPackets.parseTcp(IpPackets.parse(pkt, pkt.size)!!)
        assertNotNull(tcp)
        assertNull(tcp!!.mss)
    }
}
