package app.crocodile.crocodile_https.engine.relay

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class RelayPolicyTest {
    private fun ok(host: String) = RelayPolicy.relayable(InetAddress.getByName(host).address)

    @Test
    fun ordinaryAddressesAreRelayed() {
        assertTrue(ok("1.1.1.1"))
        assertTrue(ok("192.168.0.10"))
        assertTrue(ok("10.0.0.1"))
        assertTrue(ok("2606:4700:4700::1111"))
    }

    @Test
    fun addressesThatCannotBeRelayedAreRefused() {
        assertFalse(ok("0.0.0.0"))
        assertFalse(ok("127.0.0.1"))
        assertFalse(ok("224.0.0.251"))
        assertFalse(ok("239.255.255.250"))
        assertFalse(ok("255.255.255.255"))
        assertFalse(ok("::"))
        assertFalse(ok("::1"))
        assertFalse(ok("ff02::fb"))
        assertFalse(ok("fe80::1"))
        assertFalse(RelayPolicy.relayable(ByteArray(5)))
    }

    @Test
    fun sequenceArithmeticWrapsAround() {
        assertEquals(1L, Seq.add(0xFFFFFFFFL, 2))
        assertEquals(2, Seq.diff(1L, 0xFFFFFFFFL))
        assertEquals(-3, Seq.diff(0xFFFFFFFEL, 1L))
        assertEquals(0, Seq.diff(5L, 5L))
    }
}
