package app.crocodile.crocodile_https.engine.upstream.quic

/** The subset of QUIC v1 frames (RFC 9000 §19) this client ever sends. */
internal sealed class Frame {
    /** Needs an acknowledgement and is retransmitted when lost. */
    abstract val ackEliciting: Boolean
    abstract val size: Int
    abstract fun encode(w: ByteWriter)

    class Crypto(val offset: Long, val data: ByteArray) : Frame() {
        override val ackEliciting get() = true
        override val size get() = 1 + ByteWriter.varintSize(offset) + ByteWriter.varintSize(data.size.toLong()) + data.size
        override fun encode(w: ByteWriter) {
            w.u8(0x06).varint(offset).varint(data.size.toLong()).bytes(data)
        }

        /** Splits off the leading part that fits into [room] bytes, or null when not even one byte fits. */
        fun take(room: Int): Pair<Crypto, Crypto?>? {
            val overhead = 1 + ByteWriter.varintSize(offset) + 4
            val n = minOf(data.size, room - overhead)
            if (n <= 0) return null
            if (n == data.size) return this to null
            return Crypto(offset, data.copyOfRange(0, n)) to Crypto(offset + n, data.copyOfRange(n, data.size))
        }
    }

    class Stream(val id: Long, val offset: Long, val data: ByteArray, val fin: Boolean) : Frame() {
        override val ackEliciting get() = true
        override val size
            get() = 1 + ByteWriter.varintSize(id) + ByteWriter.varintSize(offset) +
                ByteWriter.varintSize(data.size.toLong()) + data.size

        override fun encode(w: ByteWriter) {
            w.u8(0x0E or (if (fin) 1 else 0)).varint(id).varint(offset).varint(data.size.toLong()).bytes(data)
        }

        fun take(room: Int): Pair<Stream, Stream?>? {
            val overhead = 1 + ByteWriter.varintSize(id) + ByteWriter.varintSize(offset) + 4
            val n = minOf(data.size, room - overhead)
            if (n < 0 || (n == 0 && data.isNotEmpty())) return null
            if (n == data.size) return this to null
            return Stream(id, offset, data.copyOfRange(0, n), false) to
                Stream(id, offset + n, data.copyOfRange(n, data.size), fin)
        }
    }

    class Ack(val encoded: ByteArray) : Frame() {
        override val ackEliciting get() = false
        override val size get() = encoded.size
        override fun encode(w: ByteWriter) {
            w.bytes(encoded)
        }
    }

    object Ping : Frame() {
        override val ackEliciting get() = true
        override val size get() = 1
        override fun encode(w: ByteWriter) {
            w.u8(0x01)
        }
    }

    class PathResponse(val data: ByteArray) : Frame() {
        override val ackEliciting get() = true
        override val size get() = 9
        override fun encode(w: ByteWriter) {
            w.u8(0x1B).bytes(data)
        }
    }

    class ConnectionClose(val code: Long, val reason: String) : Frame() {
        private val text = reason.toByteArray(Charsets.UTF_8)
        override val ackEliciting get() = false
        override val size get() = 1 + ByteWriter.varintSize(code) + 1 + ByteWriter.varintSize(text.size.toLong()) + text.size
        override fun encode(w: ByteWriter) {
            w.u8(0x1C).varint(code).varint(0).varint(text.size.toLong()).bytes(text)
        }
    }

    companion object {
        /** ACK frame (RFC 9000 §19.3) for the given received packet numbers; [received] is sorted ascending. */
        fun buildAck(received: java.util.TreeSet<Long>): Ack {
            val ranges = ArrayList<LongArray>() // [hi, lo], descending
            for (pn in received.descendingSet()) {
                val last = ranges.lastOrNull()
                if (last != null && last[1] - 1 == pn) last[1] = pn else {
                    if (ranges.size >= 32) break
                    ranges.add(longArrayOf(pn, pn))
                }
            }
            val w = ByteWriter().u8(0x02).varint(ranges[0][0]).varint(0).varint((ranges.size - 1).toLong()).varint(ranges[0][0] - ranges[0][1])
            for (i in 1 until ranges.size) {
                w.varint(ranges[i - 1][1] - ranges[i][0] - 2).varint(ranges[i][0] - ranges[i][1])
            }
            return Ack(w.toByteArray())
        }
    }
}

/** QUIC transport parameter ids (RFC 9000 §18.2). */
internal object TransportParams {
    const val ORIGINAL_DCID = 0x00L
    const val MAX_IDLE_TIMEOUT = 0x01L
    const val MAX_UDP_PAYLOAD = 0x03L
    const val INITIAL_MAX_DATA = 0x04L
    const val MAX_STREAM_DATA_BIDI_LOCAL = 0x05L
    const val MAX_STREAM_DATA_BIDI_REMOTE = 0x06L
    const val MAX_STREAM_DATA_UNI = 0x07L
    const val MAX_STREAMS_BIDI = 0x08L
    const val MAX_STREAMS_UNI = 0x09L
    const val DISABLE_ACTIVE_MIGRATION = 0x0CL
    const val INITIAL_SCID = 0x0FL
    const val RETRY_SCID = 0x10L

    fun encodeClient(scid: ByteArray, maxData: Long, streamData: Long): ByteArray {
        val w = ByteWriter()
        fun int(id: Long, v: Long) {
            w.varint(id).varint(ByteWriter.varintSize(v).toLong()).varint(v)
        }
        int(MAX_IDLE_TIMEOUT, 30_000)
        int(MAX_UDP_PAYLOAD, 1452)
        int(INITIAL_MAX_DATA, maxData)
        int(MAX_STREAM_DATA_BIDI_LOCAL, streamData) // streams this client opens
        int(MAX_STREAM_DATA_BIDI_REMOTE, 0)
        int(MAX_STREAM_DATA_UNI, 0)
        int(MAX_STREAMS_BIDI, 0) // DoQ servers never open streams
        int(MAX_STREAMS_UNI, 0)
        w.varint(DISABLE_ACTIVE_MIGRATION).varint(0)
        w.varint(INITIAL_SCID).varint(scid.size.toLong()).bytes(scid)
        return w.toByteArray()
    }

    fun parse(data: ByteArray): Map<Long, ByteArray> {
        val r = ByteReader(data)
        val out = HashMap<Long, ByteArray>()
        while (r.remaining > 0) {
            val id = r.varint()
            val len = r.varint()
            if (len > r.remaining) throw quicProtocol("bad transport parameter")
            if (out.put(id, r.bytes(len.toInt())) != null) throw quicProtocol("duplicate transport parameter")
        }
        return out
    }

    fun intValue(v: ByteArray): Long {
        val r = ByteReader(v)
        val x = r.varint()
        if (r.remaining != 0) throw quicProtocol("bad transport parameter value")
        return x
    }
}
