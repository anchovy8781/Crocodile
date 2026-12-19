package app.crocodile.crocodile_https.engine.upstream.quic

import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure

/** The peer sent something that is not valid QUIC/TLS. Messages never contain query names. */
internal fun quicProtocol(msg: String): UpstreamFailure = UpstreamFailure(UpstreamFailure.Kind.PROTOCOL, msg)

internal class ByteWriter(initial: Int = 256) {
    private var buf = ByteArray(initial)
    var size = 0
        private set

    private fun ensure(extra: Int) {
        if (size + extra > buf.size) buf = buf.copyOf(maxOf(buf.size * 2, size + extra))
    }

    fun u8(v: Int): ByteWriter {
        ensure(1); buf[size++] = v.toByte(); return this
    }

    fun u16(v: Int): ByteWriter = u8(v shr 8).u8(v)

    fun u24(v: Int): ByteWriter = u8(v shr 16).u8(v shr 8).u8(v)

    fun u32(v: Long): ByteWriter = u8((v shr 24).toInt()).u8((v shr 16).toInt()).u8((v shr 8).toInt()).u8(v.toInt())

    fun bytes(b: ByteArray, off: Int = 0, len: Int = b.size - off): ByteWriter {
        ensure(len); System.arraycopy(b, off, buf, size, len); size += len; return this
    }

    /** QUIC variable-length integer (RFC 9000 §16), shortest encoding. */
    fun varint(v: Long): ByteWriter {
        require(v in 0..MAX_VARINT) { "varint out of range" }
        return when {
            v < 0x40 -> u8(v.toInt())
            v < 0x4000 -> u16(0x4000 or v.toInt())
            v < 0x4000_0000L -> u32(0x8000_0000L or v)
            else -> u32(0xC000_0000L or (v shr 32)).u32(v and 0xFFFF_FFFFL)
        }
    }

    /** Always two bytes (value < 16384). Used for long-header lengths so header sizes are predictable. */
    fun varint2(v: Int): ByteWriter {
        require(v in 0 until 0x4000) { "length does not fit two bytes" }
        return u16(0x4000 or v)
    }

    fun toByteArray(): ByteArray = buf.copyOf(size)

    companion object {
        const val MAX_VARINT = 0x3FFF_FFFF_FFFF_FFFFL

        fun varintSize(v: Long): Int = when {
            v < 0x40 -> 1
            v < 0x4000 -> 2
            v < 0x4000_0000L -> 4
            else -> 8
        }
    }
}

internal class ByteReader(val buf: ByteArray, var pos: Int = 0, val end: Int = buf.size) {
    val remaining: Int get() = end - pos

    private fun need(n: Int) {
        if (n < 0 || pos + n > end) throw quicProtocol("truncated message")
    }

    fun u8(): Int {
        need(1); return buf[pos++].toInt() and 0xFF
    }

    fun u16(): Int = (u8() shl 8) or u8()

    fun u24(): Int = (u8() shl 16) or (u8() shl 8) or u8()

    fun u32(): Long = (u16().toLong() shl 16) or u16().toLong()

    fun varint(): Long {
        need(1)
        val first = buf[pos].toInt() and 0xFF
        val len = 1 shl (first shr 6)
        need(len)
        var v = (first and 0x3F).toLong()
        for (i in 1 until len) v = (v shl 8) or (buf[pos + i].toLong() and 0xFF)
        pos += len
        return v
    }

    fun bytes(n: Int): ByteArray {
        need(n)
        val out = buf.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    fun skip(n: Int) {
        need(n); pos += n
    }

    /** A reader limited to the next [n] bytes; this reader moves past them. */
    fun sub(n: Int): ByteReader {
        need(n)
        val r = ByteReader(buf, pos, pos + n)
        pos += n
        return r
    }
}
