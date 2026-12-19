package app.crocodile.crocodile_https.engine.relay

/**
 * The ways the relay can send a TLS ClientHello. They are tried in this order when a connection is cut off
 * before the server has answered with a single byte.
 *
 *  - [TCP_SPLIT]: the unchanged record in several TCP segments (cut inside the record header and inside the
 *    server name). A filter that looks at single packets sees no whole name.
 *  - [RECORD_SPLIT]: the ClientHello is cut inside the server name into two TLS records (handshake messages
 *    may span records, RFC 8446 section 5.1), each in its own TCP segment. A filter that reassembles the TCP
 *    stream but reads only the first TLS record sees half of the name.
 *  - [PLAIN]: sent as it came. For servers or networks that reject the other two.
 *
 * Nothing is decrypted. [RECORD_SPLIT] changes how the same bytes are framed, not what they say.
 */
internal enum class HelloStrategy { TCP_SPLIT, RECORD_SPLIT, PLAIN;

    val next: HelloStrategy? get() = values().getOrNull(ordinal + 1)
}

/** What to write for one ClientHello: the bytes, and the offsets in those bytes where a new TCP segment must start. */
internal class HelloPlan(val bytes: ByteArray, val cuts: IntArray) {
    val splits: Boolean get() = cuts.isNotEmpty()
}

internal object HelloPlanner {
    /** [record] is one complete TLS record holding a ClientHello. */
    fun plan(strategy: HelloStrategy, record: ByteArray): HelloPlan {
        val none = HelloPlan(record, IntArray(0))
        return when (strategy) {
            HelloStrategy.PLAIN -> none
            HelloStrategy.TCP_SPLIT -> HelloPlan(record, ClientHelloSplitter.cuts(record, record.size))
            HelloStrategy.RECORD_SPLIT -> {
                val sni = ClientHello.findSni(record, record.size) ?: return none
                if (sni.hostLength < 2) return none
                val middle = sni.hostOffset + sni.hostLength / 2
                val head = ClientHello.RECORD_HEADER
                if (middle <= head || middle >= record.size) return none
                val first = middle - head
                val second = record.size - middle
                if (first > 0xFFFF || second > 0xFFFF) return none
                val out = ByteArray(record.size + head)
                // record 1: the first part of the handshake message
                System.arraycopy(record, 0, out, 0, head)
                out[3] = (first shr 8).toByte()
                out[4] = first.toByte()
                System.arraycopy(record, head, out, head, first)
                // record 2: the rest, with the same type and version
                val at = head + first
                System.arraycopy(record, 0, out, at, 3)
                out[at + 3] = (second shr 8).toByte()
                out[at + 4] = second.toByte()
                System.arraycopy(record, middle, out, at + head, second)
                HelloPlan(out, intArrayOf(ClientHelloSplitter.FIRST_CUT, at))
            }
        }
    }
}

/**
 * Remembers, for the whole life of the relay, which way of sending the hello got answers. It sees only counts
 * per way, never a name or an address, and starts empty every time the protection starts.
 */
internal class StrategySelector {
    private val succeeded = IntArray(HelloStrategy.values().size)
    private val failed = IntArray(HelloStrategy.values().size)

    private fun score(s: HelloStrategy): Double {
        val i = s.ordinal
        return (succeeded[i] + 1.0) / (succeeded[i] + failed[i] + 2.0)
    }

    /** The way a new connection starts with: the best so far, the earliest one on a tie. */
    fun start(): HelloStrategy = HelloStrategy.values().reduce { best, s -> if (score(s) > score(best) + 1e-9) s else best }

    fun recordSuccess(s: HelloStrategy) {
        succeeded[s.ordinal]++
        decay(s)
    }

    fun recordFailure(s: HelloStrategy) {
        failed[s.ordinal]++
        decay(s)
    }

    /** Old results fade, so one bad day does not decide forever. */
    private fun decay(s: HelloStrategy) {
        val i = s.ordinal
        if (succeeded[i] + failed[i] > WINDOW) {
            succeeded[i] /= 2
            failed[i] /= 2
        }
    }

    private companion object {
        const val WINDOW = 40
    }
}
