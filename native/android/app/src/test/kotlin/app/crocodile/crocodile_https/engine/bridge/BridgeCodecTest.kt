package app.crocodile.crocodile_https.engine.bridge

import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class BridgeCodecTest {
    private fun rejected(block: () -> Unit): String {
        try {
            block()
        } catch (e: IllegalArgumentException) {
            return e.message ?: ""
        }
        fail("expected IllegalArgumentException")
        return ""
    }

    @Test
    fun patchChangesOnlyTheFieldsThatArePresent() {
        val base = AppSettings(blockAds = true, blockTrackers = true)
        val next = BridgeCodec.applyPatch(base, mapOf("blockAds" to false, "providerId" to "quad9", "unknownKey" to 1))
        assertEquals(base.copy(blockAds = false, providerId = "quad9"), next)
    }

    @Test
    fun patchParsesEveryField() {
        val custom = UpstreamServer("custom-aa", "custom", "내 서버", Transport.DOH, "dns.example.net", 443, "/dns-query", listOf("203.0.113.5"))
        val base = AppSettings(customServers = listOf(custom))
        val next = BridgeCodec.applyPatch(
            base,
            mapOf(
                "preferDot" to true, "providerFailover" to true, "blockTrackers" to false, "blockIpv6" to true,
                "recentBlockedEnabled" to true, "blockMode" to "nxdomain", "selectedCustomId" to "custom-aa",
                "userBlock" to listOf(" Ads.Example.com ", "", "ads.example.com."), "userAllow" to listOf("ok.example.org"),
            ),
        )
        assertTrue(next.preferDot && next.providerFailover && next.blockIpv6 && next.recentBlockedEnabled)
        assertFalse(next.blockTrackers)
        assertEquals(BlockMode.NXDOMAIN, next.blockMode)
        assertEquals("custom-aa", next.selectedCustomId)
        assertEquals(listOf("ads.example.com"), next.userBlock)
        assertEquals(listOf("ok.example.org"), next.userAllow)
    }

    @Test
    fun anExplicitNullClearsTheCustomSelection() {
        val custom = UpstreamServer("custom-aa", "custom", "내 서버", Transport.DOH, "dns.example.net", 443, "/dns-query", listOf("203.0.113.5"))
        val base = AppSettings(customServers = listOf(custom), selectedCustomId = "custom-aa")
        assertNull(BridgeCodec.applyPatch(base, mapOf("selectedCustomId" to null)).selectedCustomId)
    }

    @Test
    fun invalidValuesAreRejectedWithAMessageAndChangeNothing() {
        val base = AppSettings()
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("providerId" to "evil")) }.contains("제공자"))
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("providerId" to null)) }.isNotEmpty())
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("selectedCustomId" to "custom-nope")) }.contains("사용자 지정"))
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("blockAds" to "yes")) }.isNotEmpty())
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("blockMode" to "refused")) }.contains("차단 응답"))
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("userBlock" to "a.com")) }.isNotEmpty())
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("userBlock" to listOf("fine.example.com", "not a domain"))) }.contains("not a domain"))
        assertTrue(rejected { BridgeCodec.applyPatch(base, mapOf("userAllow" to listOf(5))) }.isNotEmpty())
    }

    @Test
    fun customServerGetsDefaultsAndAPrivateId() {
        val doh = BridgeCodec.newCustomServer(mapOf("protocol" to "doh", "name" to " 집 ", "host" to "DNS.Example.Net", "bootstrapIps" to "203.0.113.5, 2001:db8::53"))
        assertTrue(doh.id.startsWith("custom-") && doh.id.length == "custom-".length + 8)
        assertEquals("집", doh.name)
        assertEquals("dns.example.net", doh.host)
        assertEquals(443, doh.port)
        assertEquals("/dns-query", doh.path)
        assertEquals(listOf("203.0.113.5", "2001:db8::53"), doh.bootstrapIps)
        assertEquals("custom", doh.providerId)

        val dot = BridgeCodec.newCustomServer(mapOf("protocol" to "dot", "name" to "DoT", "host" to "192.0.2.53"))
        assertEquals(Transport.DOT, dot.transport)
        assertEquals(853, dot.port)
        assertTrue(doh.id != BridgeCodec.newCustomServer(mapOf("protocol" to "doh", "name" to "x", "host" to "1.2.3.4")).id)
    }

    @Test
    fun customServerIsValidatedLikeStoredOnes() {
        fun make(vararg kv: Pair<String, Any?>) = BridgeCodec.newCustomServer(mapOf(*kv))
        // a host name without bootstrap addresses would need a plaintext lookup
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "dns.example.net") }.isNotEmpty())
        assertTrue(rejected { make("protocol" to "http", "name" to "x", "host" to "1.2.3.4") }.contains("DoH"))
        assertTrue(rejected { make("protocol" to "doh", "name" to "", "host" to "1.2.3.4") }.isNotEmpty())
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "1.2.3.4", "port" to "443") }.contains("포트"))
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "1.2.3.4", "port" to 70000) }.isNotEmpty())
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "dns.example.net", "bootstrapIps" to listOf("127.0.0.1")) }.isNotEmpty())
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "1.2.3.4", "path" to "no-slash") }.isNotEmpty())
        assertTrue(rejected { make("protocol" to "doh", "name" to "x", "host" to "1.2.3.4", "bootstrapIps" to 5) }.isNotEmpty())
    }

    @Test
    fun settingsMapHasEveryKeyTheFlutterSideReads() {
        val m = BridgeCodec.settingsMap(AppSettings())
        for (k in listOf("providerId", "preferDot", "providerFailover", "selectedCustomId", "customServers", "blockAds", "blockTrackers", "blockMode", "blockIpv6", "connectionBypass", "recentBlockedEnabled", "userBlock", "userAllow")) {
            assertTrue("missing $k", m.containsKey(k))
        }
        assertEquals("nullIp", m["blockMode"])
    }

    @Test
    fun catalogListsEveryBuiltInServerUnderItsProvider() {
        @Suppress("UNCHECKED_CAST")
        val providers = BridgeCodec.catalogMap()["providers"] as List<Map<String, Any?>>
        assertEquals(setOf("cloudflare", "google", "quad9", "adguard"), providers.map { it["id"] }.toSet())
        for (p in providers) {
            @Suppress("UNCHECKED_CAST")
            val servers = p["servers"] as List<Map<String, Any?>>
            val expected = if (p["id"] == "adguard") setOf("doh", "dot", "doq") else setOf("doh", "dot")
            assertEquals(expected, servers.map { it["protocol"] }.toSet())
        }
    }
}
