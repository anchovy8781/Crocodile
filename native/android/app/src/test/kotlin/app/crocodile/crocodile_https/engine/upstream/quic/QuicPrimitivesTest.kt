package app.crocodile.crocodile_https.engine.upstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class QuicPrimitivesTest {
    private fun hex(s: String) = QuicCrypto.hex(s)

    // RFC 9001 Appendix A.1: keys derived from the client's first Destination Connection ID.
    @Test
    fun initialKeysMatchRfc9001AppendixA() {
        val s = QuicCrypto.initialSecrets(hex("8394c8f03e515708"))
        assertArrayEquals(hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"), s.client)
        val c = PacketKeys.fromSecret(s.client)
        assertArrayEquals(hex("1f369613dd76d5467730efcbe3b1a22d"), c.key)
        assertArrayEquals(hex("fa044b2f42a3fd3b46fb255c"), c.iv)
        assertArrayEquals(hex("9f50449e04a0e810283a1e9933adedd2"), c.hp)
        assertArrayEquals(hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"), s.server)
        val sv = PacketKeys.fromSecret(s.server)
        assertArrayEquals(hex("cf3a5331653c364c88f0f379b6067e37"), sv.key)
        assertArrayEquals(hex("0ac1493ca1905853b0bba03e"), sv.iv)
        assertArrayEquals(hex("c206b8d9b9f0f37644430b490eeaa314"), sv.hp)
    }

    // RFC 9001 Appendix A.4: Retry integrity tag.
    @Test
    fun retryIntegrityTagMatchesRfc9001() {
        val tag = QuicCrypto.retryTag(hex("8394c8f03e515708"), hex("ff000000010008f067a5502a4262b5746f6b656e"))
        assertArrayEquals(hex("04a265ba2eff4d829058fb3f0f2496ba"), tag)
    }

    @Test
    fun aeadRoundTripAndTamperDetection() {
        val keys = PacketKeys.fromSecret(ByteArray(32) { it.toByte() })
        val aad = byteArrayOf(1, 2, 3)
        val sealed = keys.seal(7, aad, "hello".toByteArray())
        assertEquals("hello", String(keys.open(7, aad, sealed)!!))
        assertEquals(null, keys.open(8, aad, sealed)) // wrong packet number
        assertEquals(null, keys.open(7, byteArrayOf(9), sealed)) // wrong header
        sealed[0] = (sealed[0].toInt() xor 1).toByte()
        assertEquals(null, keys.open(7, aad, sealed)) // flipped ciphertext bit
    }

    // RFC 9000 Appendix A.1 examples.
    @Test
    fun variableLengthIntegers() {
        fun dec(h: String) = ByteReader(hex(h)).varint()
        assertEquals(151_288_809_941_952_652L, dec("c2197c5eff14e88c"))
        assertEquals(494_878_333L, dec("9d7f3e7d"))
        assertEquals(15_293L, dec("7bbd"))
        assertEquals(37L, dec("25"))
        assertEquals(37L, dec("4025")) // non-minimal encodings are legal to read
        for (v in listOf(0L, 63, 64, 16383, 16384, 1_073_741_823L, 1_073_741_824L, ByteWriter.MAX_VARINT)) {
            assertEquals(v, ByteReader(ByteWriter().varint(v).toByteArray()).varint())
            assertEquals(ByteWriter().varint(v).size, ByteWriter.varintSize(v))
        }
        try {
            ByteReader(hex("c219")).varint()
            fail("truncated varint must fail")
        } catch (_: app.crocodile.crocodile_https.engine.upstream.UpstreamFailure) {
        }
    }

    // RFC 9000 Appendix A.3.
    @Test
    fun packetNumberDecoding() {
        assertEquals(0xa82f9b32L, QuicConnection.decodePn(0xa82f30eaL, 0x9b32, 16))
        assertEquals(0L, QuicConnection.decodePn(-1, 0, 32))
        assertEquals(0x1_0000_0001L, QuicConnection.decodePn(0xFFFF_FFF0L, 1, 32))
    }

    @Test
    fun ackFrameEncodesGapsAndRanges() {
        val got = java.util.TreeSet(listOf(1L, 2L, 3L, 7L, 8L))
        assertArrayEquals(hex("02080001" + "01" + "0202"), Frame.buildAck(got).encoded)
        assertArrayEquals(hex("02000000" + "00"), Frame.buildAck(java.util.TreeSet(listOf(0L))).encoded)
    }

    @Test
    fun framesSplitToFitAndKeepOffsets() {
        val big = Frame.Stream(0, 0, ByteArray(500) { it.toByte() }, true)
        val (head, tail) = big.take(200)!!
        assertTrue(head.size <= 200)
        assertFalse(head.fin)
        assertEquals(head.data.size.toLong(), tail!!.offset)
        assertTrue(tail.fin)
        assertEquals(500, head.data.size + tail.data.size)
        val crypto = Frame.Crypto(10, ByteArray(300))
        val (a, b) = crypto.take(100)!!
        assertEquals(10L + a.data.size, b!!.offset)
    }

    @Test
    fun hostnameMatchingFollowsRfc9525() {
        val m = HostnameMatcher
        assertTrue(m.dnsMatches("dns.adguard-dns.com", "DNS.AdGuard-DNS.com"))
        assertTrue(m.dnsMatches("*.example.com", "a.example.com"))
        assertFalse(m.dnsMatches("*.example.com", "example.com"))
        assertFalse(m.dnsMatches("*.example.com", "a.b.example.com"))
        assertFalse(m.dnsMatches("*.com", "example.com"))
        assertFalse(m.dnsMatches("a*.example.com", "ab.example.com"))
        assertFalse(m.dnsMatches("dns.example.com", "dns.example.com.evil.net"))
    }

    @Test
    fun transportParametersRoundTrip() {
        val scid = ByteArray(8) { 5 }
        val p = TransportParams.parse(TransportParams.encodeClient(scid, 1000, 2000))
        assertEquals(1000L, TransportParams.intValue(p.getValue(TransportParams.INITIAL_MAX_DATA)))
        assertEquals(2000L, TransportParams.intValue(p.getValue(TransportParams.MAX_STREAM_DATA_BIDI_LOCAL)))
        assertEquals(0L, TransportParams.intValue(p.getValue(TransportParams.MAX_STREAMS_BIDI)))
        assertArrayEquals(scid, p.getValue(TransportParams.INITIAL_SCID))
    }
}
