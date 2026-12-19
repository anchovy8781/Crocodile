package app.crocodile.crocodile_https.engine.upstream

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpstreamServerTest {
    @Test
    fun ipLiteralParsesOnlyRealAddresses() {
        assertNotNull(IpLiteral.parse("1.1.1.1"))
        assertNotNull(IpLiteral.parse("149.112.112.112"))
        assertNotNull(IpLiteral.parse("2606:4700:4700::1111"))
        assertNotNull(IpLiteral.parse("::1"))
        assertNotNull(IpLiteral.parse("2a10:50c0::ad1:ff"))
        assertNull(IpLiteral.parse("999.1.1.1"))
        assertNull(IpLiteral.parse("1.1.1"))
        assertNull(IpLiteral.parse("cloudflare-dns.com"))
        assertNull(IpLiteral.parse("deadbeef")) // all hex digits, but a hostname: must not reach a DNS lookup
        assertNull(IpLiteral.parse("1:2"))
        assertNull(IpLiteral.parse(""))
        assertNull(IpLiteral.parse("1.1.1.1.1"))
        assertNull(IpLiteral.parse("[::1]"))
    }

    @Test
    fun everyBuiltInServerIsValid() {
        val ids = ServerCatalog.builtIn.map { it.id }
        assertEquals(ids.size, ids.toSet().size)
        for (s in ServerCatalog.builtIn) {
            assertNull("${s.id}: ${ServerValidator.validate(s)}", ServerValidator.validate(s))
            assertTrue(s.addresses.isNotEmpty())
            when (s.transport) {
                Transport.DOH -> { assertEquals(443, s.port); assertEquals("/dns-query", s.path) }
                Transport.DOT, Transport.DOQ -> assertEquals(853, s.port)
            }
            assertTrue(ServerCatalog.providers.any { it.id == s.providerId })
        }
        // every provider offers DoH and DoT; only AdGuard (which publishes a DoQ endpoint) also lists DoQ
        for (p in ServerCatalog.providers) {
            val t = ServerCatalog.builtIn.filter { it.providerId == p.id }.map { it.transport }.toSet()
            val expected = if (p.id == "adguard") setOf(Transport.DOH, Transport.DOT, Transport.DOQ) else setOf(Transport.DOH, Transport.DOT)
            assertEquals(expected, t)
        }
        assertNotNull(ServerCatalog.find("${ServerCatalog.DEFAULT_PROVIDER_ID}-doh"))
    }

    private fun custom(
        host: String = "dns.example.net", ips: List<String> = listOf("203.0.113.5"), path: String = "/dns-query",
        port: Int = 443, name: String = "내 서버", t: Transport = Transport.DOH,
    ) = UpstreamServer("custom-1", "custom", name, t, host, port, path, ips)

    @Test
    fun validatorAcceptsReasonableCustomServers() {
        assertNull(ServerValidator.validate(custom()))
        assertNull(ServerValidator.validate(custom(host = "203.0.113.9", ips = emptyList()))) // IP literal needs no bootstrap
        assertNull(ServerValidator.validate(custom(t = Transport.DOT, port = 853, path = "")))
        assertNull(ServerValidator.validate(custom(host = "dns.example.net", ips = listOf("2001:db8::53"))))
    }

    @Test
    fun validatorRejectsUnsafeOrIncompleteServers() {
        assertNotNull(ServerValidator.validate(custom(ips = emptyList()))) // hostname without bootstrap -> would need plaintext lookup
        assertNotNull(ServerValidator.validate(custom(host = "not a host")))
        assertNotNull(ServerValidator.validate(custom(host = "localhost")))
        assertNotNull(ServerValidator.validate(custom(host = "-bad.example.com")))
        assertNotNull(ServerValidator.validate(custom(port = 0)))
        assertNotNull(ServerValidator.validate(custom(port = 70000)))
        assertNotNull(ServerValidator.validate(custom(path = "dns-query")))
        assertNotNull(ServerValidator.validate(custom(path = "/dns query")))
        assertNotNull(ServerValidator.validate(custom(path = "/dns\r\nHost: evil")))
        assertNotNull(ServerValidator.validate(custom(ips = listOf("127.0.0.1"))))
        assertNotNull(ServerValidator.validate(custom(ips = listOf("0.0.0.0"))))
        assertNotNull(ServerValidator.validate(custom(ips = listOf("224.0.0.1"))))
        assertNotNull(ServerValidator.validate(custom(ips = listOf("not-an-ip"))))
        assertNotNull(ServerValidator.validate(custom(ips = List(9) { "203.0.113.$it" })))
        assertNotNull(ServerValidator.validate(custom(name = "  ")))
    }

    @Test
    fun poolKeyChangesWhenConnectionRelevantFieldsChange() {
        val a = custom()
        assertNotEquals(a.key, a.copy(port = 8443).key)
        assertNotEquals(a.key, a.copy(path = "/other").key)
        assertNotEquals(a.key, a.copy(bootstrapIps = listOf("203.0.113.6")).key)
        assertEquals(a.key, a.copy(name = "다른 이름").key)
    }

    @Test
    fun endpointLabelsAreReadable() {
        assertEquals("https://dns.google/dns-query", ServerCatalog.find("google-doh")!!.endpointLabel)
        assertEquals("tls://dns.google", ServerCatalog.find("google-dot")!!.endpointLabel)
    }
}
