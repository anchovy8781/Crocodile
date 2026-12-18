package app.crocodile.crocodile_https.engine.block

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BlockingTest {
    @Test
    fun parsesHostsDomainAndAdblockFormats() {
        val text = """
            # comment
            ! adblock comment
            [Adblock Plus 2.0]
            127.0.0.1 localhost
            0.0.0.0 Ads.Example.com tracker.example.net   # trailing comment
            :: v6.example.org
            plain-domain.example.com
            ||blocked.example.io^
            @@||allowed.example.io^
            ||path.example.io/ads^
            ||wild*.example.io^
            ||opt.example.io^${'$'}third-party
            /regex/
            example##.banner
            just-a-label
            1.2.3.4
            TRAILING.example.com.
        """.trimIndent()
        val r = BlocklistParser.parse(text)
        // hosts entries are exact
        assertTrue(r.block.matches("ads.example.com"))
        assertTrue(r.block.matches("tracker.example.net"))
        assertTrue(r.block.matches("v6.example.org"))
        assertFalse(r.block.matches("sub.ads.example.com"))
        // domain and ||x^ entries cover subdomains
        assertTrue(r.block.matches("plain-domain.example.com"))
        assertTrue(r.block.matches("cdn.plain-domain.example.com"))
        assertTrue(r.block.matches("blocked.example.io"))
        assertTrue(r.block.matches("a.b.blocked.example.io"))
        assertTrue(r.block.matches("trailing.example.com"))
        // exceptions land in the allow set
        assertTrue(r.allow.matches("allowed.example.io"))
        assertFalse(r.block.matches("allowed.example.io"))
        // unsupported syntax is skipped, never approximated
        assertFalse(r.block.matches("path.example.io"))
        assertFalse(r.block.matches("opt.example.io"))
        assertFalse(r.block.matches("localhost"))
        assertFalse(r.block.matches("just-a-label"))
        assertTrue(r.skipped >= 6)
    }

    @Test
    fun readsTheLayoutOfCommonlyUsedHostsAndAdGuardLists() {
        // Layout of a unified hosts file: loopback block first, then a long run of 0.0.0.0 entries.
        val hosts = """
            # Title: Example unified hosts
            # Last updated: 2026-12-01
            127.0.0.1 localhost
            127.0.0.1 localhost.localdomain
            127.0.0.1 local
            255.255.255.255 broadcasthost
            ::1 localhost
            ::1 ip6-localhost
            0.0.0.0 0.0.0.0

            # Start of entries
            0.0.0.0 ads.tracker-one.example
            0.0.0.0 metrics.tracker-two.example
            # [Example Group]
            0.0.0.0 banner.adnet-three.example
        """.trimIndent()
        val h = BlocklistParser.parse(hosts)
        assertEquals(3, h.block.exact.size)
        assertTrue(h.block.matches("ads.tracker-one.example"))
        assertTrue(h.block.matches("banner.adnet-three.example"))
        assertFalse(h.block.matches("localhost"))
        assertFalse(h.block.matches("tracker-one.example"))

        // Layout of an AdGuard DNS filter: header comments, plain ||domain^ rules, exceptions, and rules
        // that carry options or patterns and therefore cannot be applied by a DNS-level blocker.
        val adguard = """
            ! Title: Example DNS filter
            ! Version: 2026.12.01
            ||ads.network-one.example^
            ||network-two.example^
            @@||safe.network-two.example^
            ||network-three.example^${'$'}important
            ||network-four.example^${'$'}dnsrewrite=0.0.0.0
            /^ad[0-9]+\.example\.com${'$'}/
            ||*.wild.example^
        """.trimIndent()
        val a = BlocklistParser.parse(adguard)
        assertTrue(a.block.matches("ads.network-one.example"))
        assertTrue(a.block.matches("x.network-two.example"))
        assertTrue(a.allow.matches("safe.network-two.example"))
        // Rules that need more than a domain are skipped, not approximated.
        assertFalse(a.block.matches("network-three.example"))
        assertFalse(a.block.matches("network-four.example"))
        assertEquals(4, a.skipped)
    }

    @Test
    fun parsesAListOfOneHundredFiftyThousandDomainsQuicklyAndMatchesThem() {
        val text = buildString {
            for (i in 0 until 150_000) append("0.0.0.0 host").append(i).append(".ads.example\n")
        }
        val start = System.nanoTime()
        val r = BlocklistParser.parse(text)
        val ms = (System.nanoTime() - start) / 1_000_000
        assertEquals(150_000, r.block.size)
        assertFalse(r.truncated)
        assertTrue(r.block.matches("host149999.ads.example"))
        assertFalse(r.block.matches("host150000.ads.example"))
        assertTrue("parsing took $ms ms", ms < 10_000)
    }

    @Test
    fun suffixMatchingRespectsLabelBoundaries() {
        val set = BlocklistParser.parse("example.com").block
        assertTrue(set.matches("example.com"))
        assertTrue(set.matches("www.example.com"))
        assertFalse(set.matches("notexample.com"))
        assertFalse(set.matches("example.com.evil.org"))
        assertFalse(set.matches("com"))
        assertFalse(set.matches(""))
    }

    @Test
    fun singleLabelEntriesAreRejectedSoATldCannotBeBlockedByAccident() {
        val r = BlocklistParser.parse("com\norg\n")
        assertEquals(0, r.accepted)
        assertEquals(2, r.skipped)
        assertFalse(r.block.matches("example.com"))
    }

    @Test
    fun normalizeDomainRules() {
        assertEquals("example.com", BlocklistParser.normalizeDomain(" Example.COM. "))
        assertNull(BlocklistParser.normalizeDomain("exa mple.com"))
        assertNull(BlocklistParser.normalizeDomain("-bad.example.com"))
        assertNull(BlocklistParser.normalizeDomain("a".repeat(64) + ".com"))
        assertNull(BlocklistParser.normalizeDomain("1.2.3.4"))
        assertNull(BlocklistParser.normalizeDomain("localhost"))
        assertEquals("xn--p8j9a0d9c9a.example", BlocklistParser.normalizeDomain("xn--p8j9a0d9c9a.example"))
    }

    @Test
    fun parserStopsAtTheEntryLimit() {
        val text = (1..100).joinToString("\n") { "d$it.example.com" }
        val r = BlocklistParser.parse(text, maxEntries = 10)
        assertTrue(r.truncated)
        assertEquals(10, r.accepted)
    }

    private fun rules() = BlockRules(
        ads = BlocklistParser.parse("ads.example.com").block,
        trackers = BlocklistParser.parse("track.example.com").block,
        user = BlocklistParser.parse("mine.example.com").block,
        allow = BlocklistParser.parse("@@||ok.ads.example.com^").allow,
    )

    @Test
    fun blockerHonoursCategorySwitchesAndOrder() {
        val b = Blocker(rules(), BlockSettings(ads = true, trackers = false, user = true))
        assertEquals(Verdict.BLOCKED_ADS, b.check("ads.example.com"))
        assertEquals(Verdict.BLOCKED_ADS, b.check("x.ads.example.com"))
        assertEquals(Verdict.PASS, b.check("track.example.com"))
        assertEquals(Verdict.BLOCKED_USER, b.check("mine.example.com"))
        assertEquals(Verdict.ALLOWED, b.check("ok.ads.example.com")) // allow beats the ad list
        assertEquals(Verdict.PASS, b.check("example.org"))

        b.updateSettings(BlockSettings(ads = false, trackers = true, user = false))
        assertEquals(Verdict.PASS, b.check("ads.example.com"))
        assertEquals(Verdict.BLOCKED_TRACKERS, b.check("track.example.com"))
        assertEquals(Verdict.PASS, b.check("mine.example.com"))

        b.updateSettings(BlockSettings(ads = false, trackers = false, user = false))
        assertEquals(Verdict.PASS, b.check("track.example.com"))
    }

    @Test
    fun builtInStarterListsBlockAdNetworksButNotEssentialSites() {
        val b = Blocker(BuiltinLists.rules(), BlockSettings(ads = true, trackers = true, user = true))
        assertEquals(Verdict.BLOCKED_ADS, b.check("doubleclick.net"))
        assertEquals(Verdict.BLOCKED_ADS, b.check("securepubads.g.doubleclick.net"))
        assertEquals(Verdict.BLOCKED_TRACKERS, b.check("www.google-analytics.com"))
        val essential = listOf(
            "google.com", "www.google.com", "gstatic.com", "youtube.com", "googlevideo.com", "apple.com",
            "icloud.com", "microsoft.com", "windowsupdate.com", "naver.com", "kakao.com", "daum.net",
            "amazon.com", "facebook.com", "instagram.com", "whatsapp.com", "github.com", "wikipedia.org",
            "cloudflare.com", "cloudflare-dns.com", "dns.google",
        )
        for (d in essential) assertEquals("must not block $d", Verdict.PASS, b.check(d))
        assertTrue(BuiltinLists.rules().ads.size >= 30)
        assertTrue(BuiltinLists.rules().trackers.size >= 15)
    }
}
