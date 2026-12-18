package app.crocodile.crocodile_https.engine.relay

/**
 * A bounded FIFO of bytes that can also be read without removing them (retransmission needs the bytes
 * that were sent but not yet acknowledged). Not thread-safe: the owner guards it with its own lock.
 */
internal class ByteQueue(val capacity: Int) {
    private var buf = ByteArray(minOf(capacity, 4096))
    private var head = 0

    var size = 0
        private set

    val free: Int get() = capacity - size

    /** All or nothing: returns false (and stores nothing) when [len] bytes do not fit. */
    fun put(src: ByteArray, off: Int, len: Int): Boolean {
        require(len >= 0 && off >= 0 && off + len <= src.size) { "bad range" }
        if (len > free) return false
        if (len == 0) return true
        ensure(size + len)
        var tail = (head + size) % buf.size
        var remaining = len
        var s = off
        while (remaining > 0) {
            val n = minOf(remaining, buf.size - tail)
            System.arraycopy(src, s, buf, tail, n)
            tail = (tail + n) % buf.size
            s += n
            remaining -= n
        }
        size += len
        return true
    }

    /** Copies up to [len] bytes that start [offset] bytes behind the head into [dst] without removing them. */
    fun peek(offset: Int, dst: ByteArray, dstOff: Int, len: Int): Int {
        if (offset < 0 || offset >= size || len <= 0) return 0
        val n = minOf(len, size - offset)
        var pos = (head + offset) % buf.size
        var remaining = n
        var d = dstOff
        while (remaining > 0) {
            val c = minOf(remaining, buf.size - pos)
            System.arraycopy(buf, pos, dst, d, c)
            pos = (pos + c) % buf.size
            d += c
            remaining -= c
        }
        return n
    }

    fun drop(n: Int) {
        val k = minOf(maxOf(n, 0), size)
        head = (head + k) % buf.size
        size -= k
        if (size == 0) head = 0
    }

    fun take(dst: ByteArray, dstOff: Int, len: Int): Int {
        val n = peek(0, dst, dstOff, len)
        drop(n)
        return n
    }

    fun clear() {
        head = 0
        size = 0
    }

    private fun ensure(needed: Int) {
        if (needed <= buf.size) return
        val grown = ByteArray(minOf(capacity, maxOf(needed, buf.size * 2)))
        peek(0, grown, 0, size)
        buf = grown
        head = 0
    }
}
