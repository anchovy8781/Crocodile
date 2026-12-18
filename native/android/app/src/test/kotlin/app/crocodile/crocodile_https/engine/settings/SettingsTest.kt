package app.crocodile.crocodile_https.engine.settings

import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsTest {
    private val custom = UpstreamServer(
        "custom-1", "custom", "집 서버 | 테스트", Transport.DOH, "dns.example.net", 8443, "/q?x=1&y=한글",
        listOf("203.0.113.5", "2001:db8::53"),
    )

    @Test
    fun defaultsAreSafe() {
        val d = AppSettings()
        assertEquals("cloudflare", d.providerId)
        assertFalse(d.preferDot)
        assertFalse("cross-provider failover is opt-in", d.providerFailover)
        assertFalse(d.blockIpv6)
        assertFalse("recent list is opt-in", d.recentBlockedEnabled)
        assertEquals(BlockMode.NULL_IP, d.blockMode)
    }

    @Test
    fun roundTripKeepsEverything() {
        val s = AppSettings(
            providerId = "quad9", preferDot = true, providerFailover = true,
            customServers = listOf(custom.copy(path = "/dns-query")), selectedCustomId = null,
            blockAds = false, blockTrackers = true, blockMode = BlockMode.NXDOMAIN, blockIpv6 = true, connectionBypass = true,
            recentBlockedEnabled = true, userBlock = listOf("a.example.com", "b.example.org"), userAllow = listOf("ok.example.com"),
        )
        assertEquals(s, SettingsCodec.decode(SettingsCodec.encode(s)))
    }

    @Test
    fun specialCharactersInServerFieldsSurviveTheCodec() {
        val line = SettingsCodec.encodeServer(custom)
        // "/q?x=1&y=한글" is not a valid DoH path for the validator (non-ASCII) -> dropped on decode
        assertNull(SettingsCodec.decodeServer(line))
        val ok = custom.copy(name = "집 서버 | 테스트", path = "/q?x=1&y=2")
        assertEquals(ok, SettingsCodec.decodeServer(SettingsCodec.encodeServer(ok)))
    }

    @Test
    fun decodeIsToleranctOfGarbage() {
        val m = mapOf(
            "providerId" to "does-not-exist", "preferDot" to "maybe", "blockMode" to "WHATEVER",
            "customServers" to "garbage\n%%%\ncustom-9%7CDOH|x", "selectedCustomId" to "custom-404",
            "userBlock" to "good.example.com\nnot a domain\n\nGOOD.example.com\n1.2.3.4",
        )
        val s = SettingsCodec.decode(m)
        assertEquals("cloudflare", s.providerId)
        assertFalse(s.preferDot)
        assertEquals(BlockMode.NULL_IP, s.blockMode)
        assertTrue(s.customServers.isEmpty())
        assertNull(s.selectedCustomId)
        assertEquals(listOf("good.example.com"), s.userBlock)
        assertEquals(AppSettings(userBlock = listOf("good.example.com")), s)
    }

    @Test
    fun decodeRejectsInvalidOrForeignCustomServers() {
        val bad = SettingsCodec.encodeServer(custom.copy(path = "/dns-query", bootstrapIps = emptyList())) // hostname without bootstrap
        val wrongPrefix = SettingsCodec.encodeServer(custom.copy(id = "evil-1", path = "/dns-query"))
        val loop = SettingsCodec.encodeServer(custom.copy(path = "/dns-query", bootstrapIps = listOf("127.0.0.1")))
        val s = SettingsCodec.decode(mapOf("customServers" to listOf(bad, wrongPrefix, loop).joinToString("\n")))
        assertTrue(s.customServers.isEmpty())
    }

    @Test
    fun customServerCountIsBounded() {
        val lines = (1..30).joinToString("\n") {
            SettingsCodec.encodeServer(custom.copy(id = "custom-$it", path = "/dns-query"))
        }
        assertEquals(SettingsLimits.MAX_CUSTOM_SERVERS, SettingsCodec.decode(mapOf("customServers" to lines)).customServers.size)
    }

    @Test
    fun planPutsTheSelectedProtocolFirstAndNeverLeavesTheProvider() {
        val doh = ServerPlan.build(AppSettings(providerId = "google"))
        assertEquals(listOf("google-doh", "google-dot"), doh.map { it.id })
        val dot = ServerPlan.build(AppSettings(providerId = "google", preferDot = true))
        assertEquals(listOf("google-dot", "google-doh"), dot.map { it.id })
    }

    @Test
    fun crossProviderFailoverIsAppendedOnlyWhenEnabled() {
        val off = ServerPlan.build(AppSettings(providerId = "quad9"))
        assertTrue(off.all { it.providerId == "quad9" })
        val on = ServerPlan.build(AppSettings(providerId = "quad9", providerFailover = true))
        assertEquals("quad9", on.first().providerId)
        assertEquals(8, on.size)
        assertEquals(on.size, on.map { it.id }.toSet().size)
    }

    @Test
    fun aSelectedCustomServerIsUsedAloneAndNeverMixedWithOthers() {
        val c = custom.copy(path = "/dns-query")
        val plan = ServerPlan.build(AppSettings(customServers = listOf(c), selectedCustomId = c.id, providerFailover = true))
        assertEquals(listOf(c), plan)
    }

    @Test
    fun anUnknownProviderFallsBackToTheDefault() {
        assertEquals("cloudflare", ServerPlan.build(AppSettings(providerId = "nope")).first().providerId)
    }

    @Test
    fun onlyTheIpv6AndBypassSwitchesRequireRebuildingTheTunnel() {
        val a = AppSettings()
        assertFalse(a.needsTunnelRebuild(a.copy(providerId = "google", blockAds = false, blockMode = BlockMode.NXDOMAIN)))
        assertTrue(a.needsTunnelRebuild(a.copy(blockIpv6 = true)))
        assertTrue(a.needsTunnelRebuild(a.copy(connectionBypass = true)))
    }

    @Test
    fun theConnectionBypassIsOffByDefaultAndOnlyAnExactTrueTurnsItOn() {
        assertFalse(AppSettings().connectionBypass)
        assertFalse(SettingsCodec.decode(emptyMap()).connectionBypass)
        assertFalse(SettingsCodec.decode(mapOf("connectionBypass" to "yes")).connectionBypass)
        assertTrue(SettingsCodec.decode(mapOf("connectionBypass" to "true")).connectionBypass)
    }

    @Test
    fun domainListsAreNormalisedDedupedAndBounded() {
        assertEquals(listOf("a.example.com"), SettingsCodec.domains("A.Example.com\na.example.com.\n\n  \nlocalhost"))
        val big = (1..6000).joinToString("\n") { "d$it.example.com" }
        assertEquals(SettingsLimits.MAX_USER_DOMAINS, SettingsCodec.domains(big).size)
    }
}
