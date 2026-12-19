package app.crocodile.crocodile_https.engine.dns

import java.security.SecureRandom

/** Thrown for any malformed or unexpected DNS message. The message never contains query names. */
class DnsFormatException(message: String) : Exception(message)

object DnsConst {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_OPT = 41
    const val CLASS_IN = 1

    const val RCODE_NOERROR = 0
    const val RCODE_FORMERR = 1
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3
    const val RCODE_NOTIMP = 4
    const val RCODE_REFUSED = 5

    const val FLAG_QR = 0x8000
    const val FLAG_TC = 0x0200
    const val FLAG_RD = 0x0100
    const val FLAG_RA = 0x0080

    const val MAX_MESSAGE = 65535
    const val DEFAULT_UDP_SIZE = 512
}

/** A parsed client query (exactly one question). [name] is lower-case without trailing dot. */
class DnsQuery(
    val raw: ByteArray,
    val id: Int,
    val flags: Int,
    val name: String,
    val type: Int,
    val qclass: Int,
    /** Offset just after the question section in [raw]. */
    val questionEnd: Int,
    /** UDP payload size advertised through EDNS(0), or null if the query has no OPT record. */
    val ednsUdpSize: Int?,
    /** The DNSSEC-OK bit of the query's OPT record (false without one). */
    val ednsDo: Boolean = false,
) {
    val opcode: Int get() = (flags shr 11) and 0xF
}

object DnsMessages {
    private val random = SecureRandom()

    fun u16(b: ByteArray, o: Int): Int = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    class Name(val text: String, val next: Int)
    private class RecordHeader(val type: Int, val klass: Int, val ttl: Long, val ttlOffset: Int, val end: Int)

    /** TTL fields of the non-OPT records of a message: where each one is, and its value. */
    class TtlScan(val offsets: IntArray, val ttls: LongArray, val answerCount: Int)

    /**
     * Reads a (possibly compressed) domain name. Labels are lower-cased (ASCII only).
     * Compression pointers must point backwards, and the number of jumps is bounded.
     */
    fun readName(buf: ByteArray, start: Int): Name {
        var pos = start
        var next = -1
        var jumps = 0
        var total = 0
        val sb = StringBuilder()
        loop@ while (true) {
            if (pos >= buf.size) throw DnsFormatException("name overruns message")
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (next < 0) next = pos + 1
                break@loop
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= buf.size) throw DnsFormatException("truncated pointer")
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (next < 0) next = pos + 2
                jumps++
                if (jumps > 32) throw DnsFormatException("too many compression jumps")
                if (ptr >= pos) throw DnsFormatException("forward compression pointer")
                pos = ptr
                continue@loop
            }
            if ((len and 0xC0) != 0) throw DnsFormatException("unsupported label type")
            if (pos + 1 + len > buf.size) throw DnsFormatException("label overruns message")
            total += len + 1
            if (total > 255) throw DnsFormatException("name too long")
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                var c = buf[pos + 1 + i].toInt() and 0xFF
                if (c in 0x41..0x5A) c += 32
                sb.append(c.toChar())
            }
            pos += 1 + len
        }
        return Name(sb.toString(), next)
    }

    private fun readRecordHeader(buf: ByteArray, pos: Int): RecordHeader {
        val n = readName(buf, pos)
        val p = n.next
        if (p + 10 > buf.size) throw DnsFormatException("truncated record")
        val type = u16(buf, p)
        val klass = u16(buf, p + 2)
        val ttl = (u16(buf, p + 4).toLong() shl 16) or u16(buf, p + 6).toLong()
        val rdLen = u16(buf, p + 8)
        val end = p + 10 + rdLen
        if (end > buf.size) throw DnsFormatException("record data overruns message")
        return RecordHeader(type, klass, ttl, p + 4, end)
    }

    /**
     * Lists the TTL fields of every record except OPT (whose "TTL" holds flags). A TTL with the top bit set
     * is read as 0, as RFC 2181 says.
     */
    fun scanTtls(msg: ByteArray): TtlScan {
        if (msg.size < 12) throw DnsFormatException("short message")
        val qd = u16(msg, 4)
        val an = u16(msg, 6)
        val records = an + u16(msg, 8) + u16(msg, 10)
        var pos = 12
        for (i in 0 until qd) {
            pos = readName(msg, pos).next + 4
            if (pos > msg.size) throw DnsFormatException("truncated question")
        }
        val offsets = ArrayList<Int>()
        val ttls = ArrayList<Long>()
        for (i in 0 until records) {
            val h = readRecordHeader(msg, pos)
            if (h.type != DnsConst.TYPE_OPT) {
                offsets.add(h.ttlOffset)
                ttls.add(if (h.ttl > 0x7FFFFFFFL) 0L else h.ttl)
            }
            pos = h.end
        }
        return TtlScan(offsets.toIntArray(), ttls.toLongArray(), an)
    }

    /** Parses a standard single-question query. Throws [DnsFormatException] when it is not one. */
    fun parseQuery(raw: ByteArray): DnsQuery {
        if (raw.size < 12) throw DnsFormatException("short header")
        if (raw.size > DnsConst.MAX_MESSAGE) throw DnsFormatException("oversized message")
        val flags = u16(raw, 2)
        if ((flags and DnsConst.FLAG_QR) != 0) throw DnsFormatException("not a query")
        val qd = u16(raw, 4)
        val an = u16(raw, 6)
        val ns = u16(raw, 8)
        val ar = u16(raw, 10)
        if (qd != 1) throw DnsFormatException("expected exactly one question")
        val qn = readName(raw, 12)
        val p = qn.next
        if (p + 4 > raw.size) throw DnsFormatException("truncated question")
        val type = u16(raw, p)
        val klass = u16(raw, p + 2)
        val questionEnd = p + 4

        var pos = questionEnd
        var edns: Int? = null
        var ednsDo = false
        val records = an + ns + ar
        for (i in 0 until records) {
            val h = readRecordHeader(raw, pos)
            if (h.type == DnsConst.TYPE_OPT && i >= an + ns) {
                edns = h.klass
                ednsDo = (h.ttl and 0x8000L) != 0L
            }
            pos = h.end
        }
        return DnsQuery(raw, u16(raw, 0), flags, qn.text, type, klass, questionEnd, edns, ednsDo)
    }

    /**
     * Checks that [response] is a well-formed answer to [query] sent upstream with ID [expectedId].
     * Rejects: wrong ID, not a response, different opcode, different question, malformed records,
     * trailing bytes.
     */
    fun validateResponse(query: DnsQuery, response: ByteArray, expectedId: Int) {
        if (response.size < 12) throw DnsFormatException("short response")
        if (response.size > DnsConst.MAX_MESSAGE) throw DnsFormatException("oversized response")
        if (u16(response, 0) != expectedId) throw DnsFormatException("response ID mismatch")
        val flags = u16(response, 2)
        if ((flags and DnsConst.FLAG_QR) == 0) throw DnsFormatException("not a response")
        if (((flags shr 11) and 0xF) != query.opcode) throw DnsFormatException("opcode mismatch")
        if (u16(response, 4) != 1) throw DnsFormatException("response question count")
        val qn = readName(response, 12)
        if (qn.next + 4 > response.size) throw DnsFormatException("truncated question")
        if (qn.text != query.name) throw DnsFormatException("question name mismatch")
        if (u16(response, qn.next) != query.type) throw DnsFormatException("question type mismatch")
        if (u16(response, qn.next + 2) != query.qclass) throw DnsFormatException("question class mismatch")

        var pos = qn.next + 4
        val records = u16(response, 6) + u16(response, 8) + u16(response, 10)
        for (i in 0 until records) {
            pos = readRecordHeader(response, pos).end
        }
        if (pos != response.size) throw DnsFormatException("trailing bytes after last record")
    }

    fun rcode(message: ByteArray): Int {
        if (message.size < 12) throw DnsFormatException("short message")
        return u16(message, 2) and 0xF
    }

    /** Returns a copy of [message] with the 16-bit ID replaced. */
    fun withId(message: ByteArray, id: Int): ByteArray {
        if (message.size < 2) throw DnsFormatException("short message")
        val copy = message.copyOf()
        copy[0] = (id shr 8).toByte()
        copy[1] = id.toByte()
        return copy
    }

    /** Builds a plain recursive query (used for health checks and measurements). */
    fun buildQuery(name: String, type: Int): ByteArray {
        val labels = name.trim('.').split('.').filter { it.isNotEmpty() }
        require(labels.isNotEmpty() && labels.all { it.length <= 63 }) { "invalid name" }
        val out = java.io.ByteArrayOutputStream(32 + name.length)
        val id = random.nextInt(0x10000)
        out.write(id shr 8); out.write(id)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1)       // QDCOUNT
        repeat(6) { out.write(0) }       // AN, NS, AR
        for (label in labels) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.ISO_8859_1))
        }
        out.write(0)
        out.write(type shr 8); out.write(type)
        out.write(0); out.write(DnsConst.CLASS_IN)
        return out.toByteArray()
    }
}
