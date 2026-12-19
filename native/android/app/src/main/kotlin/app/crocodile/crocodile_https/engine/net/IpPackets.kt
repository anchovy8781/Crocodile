package app.crocodile.crocodile_https.engine.net

/** Sink for packets that must be written back to the TUN device. Implementations must be thread-safe. */
fun interface PacketSink {
    fun write(packet: ByteArray)
}

/** A parsed IPv4/IPv6 packet carrying TCP or UDP. Extension headers and fragments are not supported. */
class IpPacket(
    val version: Int,
    val protocol: Int,
    val src: ByteArray,
    val dst: ByteArray,
    val buf: ByteArray,
    val payloadOffset: Int,
    val payloadLength: Int,
)

class UdpDatagram(val srcPort: Int, val dstPort: Int, val data: ByteArray)

class TcpSegment(
    val srcPort: Int,
    val dstPort: Int,
    val seq: Long,
    val ack: Long,
    val flags: Int,
    val window: Int,
    val mss: Int?,
    val data: ByteArray,
    /** The window-scale shift offered in a SYN (RFC 7323), or null when the option is absent. */
    val windowScale: Int? = null,
) {
    val syn: Boolean get() = flags and IpPackets.TCP_SYN != 0
    val fin: Boolean get() = flags and IpPackets.TCP_FIN != 0
    val rst: Boolean get() = flags and IpPackets.TCP_RST != 0
    val hasAck: Boolean get() = flags and IpPackets.TCP_ACK != 0
}

object IpPackets {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    private const val IPV4_HEADER = 20
    private const val IPV6_HEADER = 40
    private const val UDP_HEADER = 8
    private const val TCP_HEADER = 20

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, o: Int): Long =
        (u16(b, o).toLong() shl 16) or u16(b, o + 2).toLong()

    private fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v shr 8).toByte()
        b[o + 1] = v.toByte()
    }

    private fun put32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v shr 24).toByte()
        b[o + 1] = (v shr 16).toByte()
        b[o + 2] = (v shr 8).toByte()
        b[o + 3] = v.toByte()
    }

    /** Sums 16-bit big-endian words (an odd trailing byte is padded with zero). */
    fun sum16(data: ByteArray, off: Int, len: Int, initial: Long = 0): Long {
        var sum = initial
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += u16(data, i)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        return sum
    }

    /** Folds carries and returns the one's complement checksum. */
    fun finishChecksum(sum: Long): Int {
        var s = sum
        while (s ushr 16 != 0L) s = (s and 0xFFFF) + (s ushr 16)
        return (s.toInt().inv()) and 0xFFFF
    }

    fun checksum(data: ByteArray, off: Int = 0, len: Int = data.size): Int =
        finishChecksum(sum16(data, off, len))

    /** Parses an IP packet. Returns null for anything that is invalid or unsupported. */
    fun parse(buf: ByteArray, length: Int): IpPacket? {
        if (length < 1 || length > buf.size) return null
        return when ((buf[0].toInt() and 0xF0) shr 4) {
            4 -> parseV4(buf, length)
            6 -> parseV6(buf, length)
            else -> null
        }
    }

    private fun parseV4(buf: ByteArray, length: Int): IpPacket? {
        if (length < IPV4_HEADER) return null
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < IPV4_HEADER || ihl > length) return null
        val total = u16(buf, 2)
        if (total < ihl || total > length) return null
        val fragField = u16(buf, 6)
        if ((fragField and 0x2000) != 0 || (fragField and 0x1FFF) != 0) return null // fragments
        val proto = buf[9].toInt() and 0xFF
        if (proto != PROTO_TCP && proto != PROTO_UDP) return null
        return IpPacket(
            4, proto, buf.copyOfRange(12, 16), buf.copyOfRange(16, 20), buf, ihl, total - ihl,
        )
    }

    private fun parseV6(buf: ByteArray, length: Int): IpPacket? {
        if (length < IPV6_HEADER) return null
        val payload = u16(buf, 4)
        if (IPV6_HEADER + payload > length) return null
        val next = buf[6].toInt() and 0xFF
        if (next != PROTO_TCP && next != PROTO_UDP) return null
        return IpPacket(
            6, next, buf.copyOfRange(8, 24), buf.copyOfRange(24, 40), buf, IPV6_HEADER, payload,
        )
    }

    fun parseUdp(p: IpPacket): UdpDatagram? {
        if (p.protocol != PROTO_UDP || p.payloadLength < UDP_HEADER) return null
        val o = p.payloadOffset
        val udpLen = u16(p.buf, o + 4)
        if (udpLen < UDP_HEADER || udpLen > p.payloadLength) return null
        return UdpDatagram(
            u16(p.buf, o), u16(p.buf, o + 2), p.buf.copyOfRange(o + UDP_HEADER, o + udpLen),
        )
    }

    fun parseTcp(p: IpPacket): TcpSegment? {
        if (p.protocol != PROTO_TCP || p.payloadLength < TCP_HEADER) return null
        val o = p.payloadOffset
        val dataOffset = ((p.buf[o + 12].toInt() and 0xF0) shr 4) * 4
        if (dataOffset < TCP_HEADER || dataOffset > p.payloadLength) return null
        var mss: Int? = null
        var windowScale: Int? = null
        var i = o + TCP_HEADER
        val optEnd = o + dataOffset
        while (i < optEnd) {
            val kind = p.buf[i].toInt() and 0xFF
            if (kind == 0) break
            if (kind == 1) { i++; continue }
            if (i + 1 >= optEnd) break
            val len = p.buf[i + 1].toInt() and 0xFF
            if (len < 2 || i + len > optEnd) break
            if (kind == 2 && len == 4) mss = u16(p.buf, i + 2)
            if (kind == 3 && len == 3) windowScale = minOf(p.buf[i + 2].toInt() and 0xFF, 14) // RFC 7323 caps it at 14
            i += len
        }
        return TcpSegment(
            srcPort = u16(p.buf, o),
            dstPort = u16(p.buf, o + 2),
            seq = u32(p.buf, o + 4),
            ack = u32(p.buf, o + 8),
            flags = p.buf[o + 13].toInt() and 0xFF,
            window = u16(p.buf, o + 14),
            mss = mss,
            data = p.buf.copyOfRange(o + dataOffset, o + p.payloadLength),
            windowScale = windowScale,
        )
    }

    fun buildUdp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, data: ByteArray): ByteArray {
        val seg = ByteArray(UDP_HEADER + data.size)
        put16(seg, 0, srcPort)
        put16(seg, 2, dstPort)
        put16(seg, 4, seg.size)
        System.arraycopy(data, 0, seg, UDP_HEADER, data.size)
        var c = transportChecksum(src, dst, PROTO_UDP, seg)
        if (c == 0) c = 0xFFFF // zero means "no checksum" for UDP
        put16(seg, 6, c)
        return wrapIp(src, dst, PROTO_UDP, seg)
    }

    fun buildTcp(
        src: ByteArray,
        dst: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        mssOption: Int?,
        data: ByteArray,
        dataOffset: Int = 0,
        dataLength: Int = data.size - dataOffset,
        windowScaleOption: Int? = null,
    ): ByteArray {
        require(dataOffset >= 0 && dataLength >= 0 && dataOffset + dataLength <= data.size) { "bad data range" }
        val hdr = TCP_HEADER + (if (mssOption != null) 4 else 0) + (if (windowScaleOption != null) 4 else 0)
        val tcpLen = hdr + dataLength
        // The packet is built in one array: IP header, TCP header, payload. No intermediate copies.
        val ipLen = if (src.size == 4) IPV4_HEADER else IPV6_HEADER
        val out = ByteArray(ipLen + tcpLen)
        val o = ipLen
        put16(out, o, srcPort)
        put16(out, o + 2, dstPort)
        put32(out, o + 4, seq and 0xFFFFFFFFL)
        put32(out, o + 8, ack and 0xFFFFFFFFL)
        out[o + 12] = ((hdr / 4) shl 4).toByte()
        out[o + 13] = flags.toByte()
        put16(out, o + 14, window)
        var opt = o + TCP_HEADER
        if (mssOption != null) {
            out[opt] = 2
            out[opt + 1] = 4
            put16(out, opt + 2, mssOption)
            opt += 4
        }
        if (windowScaleOption != null) {
            out[opt] = 1 // NOP, so that the option ends on a 4-byte boundary
            out[opt + 1] = 3
            out[opt + 2] = 3
            out[opt + 3] = windowScaleOption.toByte()
        }
        System.arraycopy(data, dataOffset, out, o + hdr, dataLength)
        put16(out, o + 16, transportChecksum(src, dst, PROTO_TCP, out, o, tcpLen))
        writeIpHeader(out, src, dst, PROTO_TCP, tcpLen)
        return out
    }

    private fun transportChecksum(src: ByteArray, dst: ByteArray, proto: Int, buf: ByteArray, off: Int, len: Int): Int {
        var sum = sum16(src, 0, src.size)
        sum = sum16(dst, 0, dst.size, sum)
        if (src.size == 4) {
            sum += proto.toLong()
            sum += len.toLong()
        } else {
            sum += (len ushr 16).toLong()
            sum += (len and 0xFFFF).toLong()
            sum += proto.toLong()
        }
        return finishChecksum(sum16(buf, off, len, sum))
    }

    private fun transportChecksum(src: ByteArray, dst: ByteArray, proto: Int, seg: ByteArray): Int =
        transportChecksum(src, dst, proto, seg, 0, seg.size)

    /** Fills in the IP header at the start of [out], whose payload (already in place) is [payloadLen] bytes long. */
    private fun writeIpHeader(out: ByteArray, src: ByteArray, dst: ByteArray, proto: Int, payloadLen: Int) {
        require(src.size == dst.size && (src.size == 4 || src.size == 16)) { "address families differ" }
        if (src.size == 4) {
            out[0] = 0x45
            put16(out, 2, out.size)
            put16(out, 6, 0x4000) // DF
            out[8] = 64
            out[9] = proto.toByte()
            System.arraycopy(src, 0, out, 12, 4)
            System.arraycopy(dst, 0, out, 16, 4)
            put16(out, 10, checksum(out, 0, IPV4_HEADER))
        } else {
            out[0] = 0x60
            put16(out, 4, payloadLen)
            out[6] = proto.toByte()
            out[7] = 64
            System.arraycopy(src, 0, out, 8, 16)
            System.arraycopy(dst, 0, out, 24, 16)
        }
    }

    private fun wrapIp(src: ByteArray, dst: ByteArray, proto: Int, seg: ByteArray): ByteArray {
        require(src.size == dst.size && (src.size == 4 || src.size == 16)) { "address families differ" }
        return if (src.size == 4) {
            val out = ByteArray(IPV4_HEADER + seg.size)
            out[0] = 0x45
            put16(out, 2, out.size)
            put16(out, 6, 0x4000) // DF
            out[8] = 64
            out[9] = proto.toByte()
            System.arraycopy(src, 0, out, 12, 4)
            System.arraycopy(dst, 0, out, 16, 4)
            put16(out, 10, checksum(out, 0, IPV4_HEADER))
            System.arraycopy(seg, 0, out, IPV4_HEADER, seg.size)
            out
        } else {
            val out = ByteArray(IPV6_HEADER + seg.size)
            out[0] = 0x60
            put16(out, 4, seg.size)
            out[6] = proto.toByte()
            out[7] = 64
            System.arraycopy(src, 0, out, 8, 16)
            System.arraycopy(dst, 0, out, 24, 16)
            System.arraycopy(seg, 0, out, IPV6_HEADER, seg.size)
            out
        }
    }
}
