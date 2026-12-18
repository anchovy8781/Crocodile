package app.crocodile.crocodile_https.engine.block

/** A set of domains with exact entries (hosts-file semantics) and suffix entries (domain + subdomains). */
class DomainSet(val exact: Set<String>, val suffix: Set<String>) {
    val size: Int get() = exact.size + suffix.size

    operator fun plus(other: DomainSet): DomainSet = when {
        other.isEmpty() -> this
        isEmpty() -> other
        else -> DomainSet(exact + other.exact, suffix + other.suffix)
    }

    fun isEmpty(): Boolean = exact.isEmpty() && suffix.isEmpty()

    /** [name] must be lower-case without a trailing dot. */
    fun matches(name: String): Boolean {
        if (name.isEmpty()) return false
        if (exact.contains(name)) return true
        if (suffix.isEmpty()) return false
        if (suffix.contains(name)) return true
        var i = name.indexOf('.')
        while (i >= 0 && i + 1 < name.length) {
            if (suffix.contains(name.substring(i + 1))) return true
            i = name.indexOf('.', i + 1)
        }
        return false
    }

    companion object {
        val EMPTY = DomainSet(emptySet(), emptySet())
    }
}

/** Result of parsing one list file. */
class ParsedList(
    val block: DomainSet,
    /** Entries from `@@||domain^` exception rules. */
    val allow: DomainSet,
    val accepted: Int,
    val skipped: Int,
    val truncated: Boolean,
)

/**
 * Parses hosts files (`0.0.0.0 example.com`), plain domain lists (`example.com`) and the domain-only
 * subset of AdGuard/uBlock syntax (`||example.com^`, `@@||example.com^`). Anything that needs more than
 * a domain (paths, wildcards, regexes, cosmetic rules, options) is skipped, never approximated.
 */
object BlocklistParser {
    private val LABEL = Regex("^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
    private val HOSTS_ADDRESSES = setOf("0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255")
    private val IGNORED_NAMES = setOf(
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
        "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    )

    fun normalizeDomain(raw: String): String? {
        var d = raw.trim().lowercase()
        if (d.endsWith(".")) d = d.dropLast(1)
        if (d.isEmpty() || d.length > 253 || d in IGNORED_NAMES) return null
        val labels = d.split('.')
        if (labels.size < 2 || labels.any { !LABEL.matches(it) }) return null
        if (labels.last().all { it.isDigit() }) return null // an IP address, not a name
        return d
    }

    fun parse(text: String, maxEntries: Int = 300_000): ParsedList {
        val exact = HashSet<String>()
        val suffix = HashSet<String>()
        val allowSuffix = HashSet<String>()
        var skipped = 0
        var truncated = false

        for (rawLine in text.lineSequence()) {
            var line = rawLine.trim()
            if (line.isEmpty() || line[0] == '#' || line[0] == '!' || line[0] == '[') continue
            val hash = line.indexOf(" #")
            if (hash >= 0) line = line.substring(0, hash).trim()
            if (line.isEmpty()) continue

            if (exact.size + suffix.size + allowSuffix.size >= maxEntries) {
                truncated = true
                break
            }

            if (line.startsWith("@@||")) {
                val d = adblockDomain(line.substring(4))
                if (d != null) allowSuffix.add(d) else skipped++
                continue
            }
            if (line.startsWith("||")) {
                val d = adblockDomain(line.substring(2))
                if (d != null) suffix.add(d) else skipped++
                continue
            }

            val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
            if (parts.size >= 2 && (parts[0] in HOSTS_ADDRESSES)) {
                var any = false
                for (name in parts.drop(1)) {
                    val d = normalizeDomain(name)
                    if (d != null) { exact.add(d); any = true }
                }
                if (!any) skipped++
                continue
            }
            if (parts.size == 1) {
                val d = normalizeDomain(parts[0])
                if (d != null) suffix.add(d) else skipped++
                continue
            }
            skipped++
        }
        return ParsedList(
            block = DomainSet(exact, suffix),
            allow = DomainSet(emptySet(), allowSuffix),
            accepted = exact.size + suffix.size + allowSuffix.size,
            skipped = skipped,
            truncated = truncated,
        )
    }

    /** `example.com^` -> `example.com`; anything with options, paths or wildcards -> null. */
    private fun adblockDomain(rest: String): String? {
        if (!rest.endsWith("^")) return null
        val body = rest.dropLast(1)
        if (body.any { it == '/' || it == '*' || it == '$' || it == '^' || it == '|' || it == '?' || it == ':' }) return null
        return normalizeDomain(body)
    }
}

enum class BlockCategory { ADS, TRACKERS, USER }

enum class Verdict { PASS, ALLOWED, BLOCKED_ADS, BLOCKED_TRACKERS, BLOCKED_USER }

/** Which categories are switched on. */
data class BlockSettings(val ads: Boolean = false, val trackers: Boolean = false, val user: Boolean = true) {
    val anyEnabled: Boolean get() = ads || trackers || user
}

/** Immutable rule data. Swapped atomically by [Blocker]. */
class BlockRules(
    val ads: DomainSet = DomainSet.EMPTY,
    val trackers: DomainSet = DomainSet.EMPTY,
    val user: DomainSet = DomainSet.EMPTY,
    val allow: DomainSet = DomainSet.EMPTY,
)

/**
 * Decides whether a name is answered locally. Order: allow list, user block list, ad list, tracker list.
 * An explicit allow always wins, so users can fix a false positive without disabling a whole category.
 */
class Blocker(rules: BlockRules = BlockRules(), settings: BlockSettings = BlockSettings()) {
    @Volatile private var rules: BlockRules = rules
    @Volatile private var settings: BlockSettings = settings

    fun update(rules: BlockRules, settings: BlockSettings) {
        this.rules = rules
        this.settings = settings
    }

    fun updateSettings(settings: BlockSettings) {
        this.settings = settings
    }

    fun currentSettings(): BlockSettings = settings

    fun check(name: String): Verdict {
        val s = settings
        if (!s.anyEnabled) return Verdict.PASS
        val r = rules
        if (r.allow.matches(name)) return Verdict.ALLOWED
        if (s.user && r.user.matches(name)) return Verdict.BLOCKED_USER
        if (s.ads && r.ads.matches(name)) return Verdict.BLOCKED_ADS
        if (s.trackers && r.trackers.matches(name)) return Verdict.BLOCKED_TRACKERS
        return Verdict.PASS
    }
}

/**
 * A deliberately small starter set of well-known advertising and tracking hosts, so the feature works
 * out of the box. It is NOT a complete list: users are expected to import a maintained list.
 */
object BuiltinLists {
    val ADS: String = """
        doubleclick.net
        googleadservices.com
        googlesyndication.com
        googletagservices.com
        adservice.google.com
        2mdn.net
        adnxs.com
        adsrvr.org
        advertising.com
        criteo.com
        criteo.net
        taboola.com
        outbrain.com
        rubiconproject.com
        pubmatic.com
        openx.net
        casalemedia.com
        adform.net
        amazon-adsystem.com
        moatads.com
        serving-sys.com
        teads.tv
        smaato.net
        applovin.com
        unityads.unity3d.com
        mopub.com
        inmobi.com
        chartboost.com
        vungle.com
        adcolony.com
        tapjoy.com
        startappservice.com
        ads.yahoo.com
    """.trimIndent()

    val TRACKERS: String = """
        google-analytics.com
        scorecardresearch.com
        quantserve.com
        hotjar.com
        mixpanel.com
        segment.io
        amplitude.com
        app-measurement.com
        flurry.com
        appsflyer.com
        adjust.com
        kochava.com
        singular.net
        fullstory.com
        mouseflow.com
        crazyegg.com
        clarity.ms
        ads-twitter.com
        analytics.tiktok.com
    """.trimIndent()

    fun rules(): BlockRules = BlockRules(
        ads = BlocklistParser.parse(ADS).block,
        trackers = BlocklistParser.parse(TRACKERS).block,
    )
}
