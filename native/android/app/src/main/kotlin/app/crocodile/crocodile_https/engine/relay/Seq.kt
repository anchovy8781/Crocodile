package app.crocodile.crocodile_https.engine.relay

/** TCP sequence numbers are unsigned 32-bit values that wrap around; these helpers keep that in one place. */
internal object Seq {
    private const val MASK = 0xFFFFFFFFL

    fun add(a: Long, n: Int): Long = (a + n) and MASK

    /** Signed distance from [b] to [a] (positive when [a] is ahead of [b]) in the 32-bit sequence space. */
    fun diff(a: Long, b: Long): Int = (a - b).toInt()
}
