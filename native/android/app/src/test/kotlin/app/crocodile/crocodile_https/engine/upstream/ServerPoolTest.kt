package app.crocodile.crocodile_https.engine.upstream

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerPoolTest {
    private var clock = 1_000L
    private fun s(id: String) = UpstreamServer(id, "p", id, Transport.DOH, "$id.example.net", 443, "/dns-query", listOf("203.0.113.1"))
    private val a = s("a")
    private val b = s("b")
    private val c = s("c")
    private fun pool() = ServerPool(listOf(a, b, c), now = { clock })

    @Test
    fun keepsConfiguredOrderWhileEverythingIsHealthy() {
        assertEquals(listOf("a", "b", "c"), pool().candidates().map { it.id })
    }

    @Test
    fun failedServerMovesBehindHealthyOnesUntilItsCooldownExpires() {
        val p = pool()
        p.recordFailure(a, UpstreamFailure.Kind.TIMEOUT)
        assertEquals(listOf("b", "c", "a"), p.candidates().map { it.id })
        clock += 2_001 // first back-off is 2 s
        assertEquals(listOf("a", "b", "c"), p.candidates().map { it.id })
    }

    @Test
    fun backoffGrowsAndIsCapped() {
        val p = pool()
        repeat(10) { p.recordFailure(a, UpstreamFailure.Kind.NETWORK) }
        clock += 59_000
        assertEquals("a", p.candidates().last().id) // still cooling after 59 s
        clock += 2_000
        assertEquals("a", p.candidates().first().id) // 60 s cap reached
    }

    @Test
    fun successClearsCooldownAndTracksLatency() {
        val p = pool()
        p.recordFailure(a, UpstreamFailure.Kind.TLS)
        p.recordSuccess(a, 100)
        assertEquals(listOf("a", "b", "c"), p.candidates().map { it.id })
        p.recordSuccess(a, 200)
        val snap = p.snapshot().first { it.server.id == "a" }
        assertEquals(2, snap.successes)
        assertEquals(1, snap.failures)
        assertEquals(0, snap.consecutiveFailures)
        assertEquals(100 * 0.8 + 200 * 0.2, snap.averageLatencyMs!!, 0.001)
        assertEquals(1.0 / 3.0, snap.failureRate!!, 0.001)
        assertEquals(UpstreamFailure.Kind.TLS, snap.lastFailureKind)
    }

    @Test
    fun serversInCooldownAreStillReturnedSoAnOutageCannotLockUsOut() {
        val p = pool()
        listOf(a, b, c).forEach { p.recordFailure(it, UpstreamFailure.Kind.NETWORK) }
        assertEquals(3, p.candidates().size)
        assertTrue(p.snapshot().all { it.coolingDown })
    }

    @Test
    fun untouchedServersHaveNoRateAndNoLatency() {
        val snap = pool().snapshot().first()
        assertNull(snap.failureRate)
        assertNull(snap.averageLatencyMs)
        assertFalse(snap.coolingDown)
    }

    @Test
    fun updateReplacesServersAndDropsStaleHealth() {
        val p = pool()
        p.recordFailure(a, UpstreamFailure.Kind.TIMEOUT)
        p.update(listOf(b, c))
        assertEquals(listOf("b", "c"), p.candidates().map { it.id })
        p.update(listOf(a, b))
        val snap = p.snapshot().first { it.server.id == "a" }
        assertEquals(0, snap.failures) // health of a removed server does not come back
        assertNotNull(p.snapshot().firstOrNull { it.server.id == "b" })
    }

    @Test
    fun countersDecayInsteadOfGrowingForever() {
        val p = pool()
        repeat(3000) { p.recordSuccess(a, 10) }
        val snap = p.snapshot().first { it.server.id == "a" }
        assertTrue(snap.successes < 3000)
    }
}
