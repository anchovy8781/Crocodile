package app.crocodile.crocodile_https.engine.relay

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ByteQueueTest {
    @Test
    fun keepsOrderAcrossWrapAroundAndGrowth() {
        val q = ByteQueue(100_000)
        val rnd = java.util.Random(1)
        val model = java.io.ByteArrayOutputStream()
        var removed = 0
        repeat(2000) {
            val n = rnd.nextInt(700)
            val data = ByteArray(n).also { rnd.nextBytes(it) }
            if (q.put(data, 0, n)) model.write(data)
            val take = rnd.nextInt(600)
            val out = ByteArray(take)
            val got = q.take(out, 0, take)
            val expected = model.toByteArray().copyOfRange(removed, removed + got)
            assertArrayEquals(expected, out.copyOf(got))
            removed += got
        }
        assertEquals(model.size() - removed, q.size)
    }

    @Test
    fun putIsAllOrNothing() {
        val q = ByteQueue(10)
        assertTrue(q.put(ByteArray(8), 0, 8))
        assertFalse(q.put(ByteArray(3), 0, 3))
        assertEquals(8, q.size)
        assertEquals(2, q.free)
    }

    @Test
    fun peekDoesNotRemoveAndHonoursTheOffset() {
        val q = ByteQueue(64)
        q.put(byteArrayOf(1, 2, 3, 4, 5), 0, 5)
        val out = ByteArray(3)
        assertEquals(3, q.peek(2, out, 0, 3))
        assertArrayEquals(byteArrayOf(3, 4, 5), out)
        assertEquals(5, q.size)
        assertEquals(0, q.peek(5, out, 0, 3))
        q.drop(2)
        assertEquals(3, q.size)
    }
}
