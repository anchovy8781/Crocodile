package app.crocodile.crocodile_https.engine.dns

/**
 * Remembers recent answers so a name that was just looked up is not sent upstream again.
 *
 * Rules, all of them about not serving anything a resolver would not serve:
 *  - only NOERROR and NXDOMAIN answers that are not truncated are kept, never SERVFAIL or other errors;
 *  - the lifetime is the smallest record TTL (for an answer without records the authority section's), capped at
 *    [MAX_POSITIVE_SECONDS] for answers and [MAX_NEGATIVE_SECONDS] for "no such name / no data";
 *  - an entry is served only while at least one second of its TTL is left, and the TTLs in the served copy are
 *    reduced by the time spent in the cache;
 *  - the key includes everything that changes what the upstream answers: name, type, class, the RD and CD flags
 *    and whether the query carried EDNS and its DNSSEC-OK bit.
 *
 * It lives in memory only, is bounded (least recently used entries go first), is emptied when the protection
 * stops, and nothing in it is ever logged. Blocking is decided before the cache is asked, so a changed blocklist
 * takes effect at once.
 */
class DnsCache(
    private val maxEntries: Int = DEFAULT_ENTRIES,
    private val clock: () -> Long = System::nanoTime,
) {
    private data class Key(val name: String, val type: Int, val qclass: Int, val flags: Int, val edns: Int)

    private class Entry(
        val response: ByteArray,
        val storedAtNanos: Long,
        val offsets: IntArray,
        val ttls: LongArray,
        val lifetimeSeconds: Long,
    )

    private val entries = object : LinkedHashMap<Key, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Key, Entry>?): Boolean = size > maxEntries
    }

    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private fun keyOf(q: DnsQuery): Key {
        val edns = if (q.ednsUdpSize == null) 0 else if (q.ednsDo) 2 else 1
        return Key(q.name, q.type, q.qclass, q.flags and (DnsConst.FLAG_RD or FLAG_CD), edns)
    }

    /** A copy of the cached answer for [q] with its ID and TTLs adjusted, or null. */
    fun get(q: DnsQuery): ByteArray? {
        val key = keyOf(q)
        val entry = synchronized(entries) { entries[key] } ?: return null
        val elapsed = (clock() - entry.storedAtNanos) / 1_000_000_000L
        if (elapsed < 0 || elapsed >= entry.lifetimeSeconds) {
            synchronized(entries) { if (entries[key] === entry) entries.remove(key) }
            return null
        }
        val out = entry.response.copyOf()
        out[0] = (q.id shr 8).toByte()
        out[1] = q.id.toByte()
        for (i in entry.offsets.indices) {
            val left = (entry.ttls[i] - elapsed).coerceAtLeast(1L)
            val o = entry.offsets[i]
            out[o] = (left shr 24).toByte()
            out[o + 1] = (left shr 16).toByte()
            out[o + 2] = (left shr 8).toByte()
            out[o + 3] = left.toByte()
        }
        return out
    }

    /** Keeps [response] (already validated as the answer to [q]) if it may be kept. */
    fun put(q: DnsQuery, response: ByteArray) {
        if (response.size < 12 || response.size > MAX_RESPONSE_BYTES) return
        val flags = DnsMessages.u16(response, 2)
        if ((flags and DnsConst.FLAG_TC) != 0) return
        val rcode = flags and 0xF
        if (rcode != DnsConst.RCODE_NOERROR && rcode != DnsConst.RCODE_NXDOMAIN) return
        val scan = try {
            DnsMessages.scanTtls(response)
        } catch (_: DnsFormatException) {
            return
        }
        if (scan.ttls.isEmpty()) return
        val positive = rcode == DnsConst.RCODE_NOERROR && scan.answerCount > 0
        val cap = if (positive) MAX_POSITIVE_SECONDS else MAX_NEGATIVE_SECONDS
        val lifetime = minOf(scan.ttls.min(), cap)
        if (lifetime <= 0L) return
        val entry = Entry(response.copyOf(), clock(), scan.offsets, scan.ttls, lifetime)
        synchronized(entries) { entries[keyOf(q)] = entry }
    }

    fun clear() = synchronized(entries) { entries.clear() }

    fun size(): Int = synchronized(entries) { entries.size }

    companion object {
        const val DEFAULT_ENTRIES = 1024
        const val MAX_POSITIVE_SECONDS = 30L * 60L
        const val MAX_NEGATIVE_SECONDS = 5L * 60L
        const val MAX_RESPONSE_BYTES = 4096
        private const val FLAG_CD = 0x0010
    }
}
