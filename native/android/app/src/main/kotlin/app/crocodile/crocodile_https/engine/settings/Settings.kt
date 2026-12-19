package app.crocodile.crocodile_https.engine.settings

import app.crocodile.crocodile_https.engine.block.BlockSettings
import app.crocodile.crocodile_https.engine.block.BlocklistParser
import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.upstream.ServerCatalog
import app.crocodile.crocodile_https.engine.upstream.ServerValidator
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import java.net.URLDecoder
import java.net.URLEncoder

/** Everything the user can configure. Contains no query data and no personal identifiers. */
data class AppSettings(
    /** Built-in provider id (see [ServerCatalog.providers]). Ignored while [selectedCustomId] is set. */
    val providerId: String = ServerCatalog.DEFAULT_PROVIDER_ID,
    /** Prefer DoT over DoH within the selected provider. DoH is the default. */
    val preferDot: Boolean = false,
    /** Try DoQ (QUIC, UDP) servers first. Off by default: some networks drop UDP 853. */
    val preferDoq: Boolean = false,
    /** Also fail over to other built-in providers (changes who sees the queries, so it is opt-in). */
    val providerFailover: Boolean = false,
    val customServers: List<UpstreamServer> = emptyList(),
    val selectedCustomId: String? = null,
    val blockAds: Boolean = true,
    val blockTrackers: Boolean = true,
    val blockMode: BlockMode = BlockMode.NULL_IP,
    /** Route all IPv6 into the tunnel and drop it. Strongest leak protection, but disables IPv6 for every app. */
    val blockIpv6: Boolean = false,
    /**
     * Connection bypass (experimental): all connections of all apps are relayed by this app and the first TLS record
     * of each is sent in several TCP segments, which gets past filters that read the server name from a single packet.
     * Off by default because every byte then travels through the relay.
     */
    val connectionBypass: Boolean = false,
    /** Which apps the tunnel applies to. [AppFilterMode.ALL] ignores [appFilterPackages]. */
    val appFilterMode: AppFilterMode = AppFilterMode.ALL,
    /** Package names for [AppFilterMode.EXCLUDE] / [AppFilterMode.ONLY]. Validated, bounded, no duplicates. */
    val appFilterPackages: List<String> = emptyList(),
    /** Start the protection by itself after a reboot or an app update (only possible once the VPN permission was granted). */
    val autoConnect: Boolean = false,
    /** Re-download the imported block lists about once a day while the protection is on. Off until the user agrees. */
    val listAutoUpdate: Boolean = false,
    /** Keep a local, name-free log of connection events that the user can read, export and delete. Off by default. */
    val connectionLogEnabled: Boolean = false,
    /** Keep a memory-only list of recently blocked names for the UI. Off by default. */
    val recentBlockedEnabled: Boolean = false,
    /**
     * HTTPS inspection (beta): for the apps the user selected, the relay shows the user what those apps send and receive
     * over HTTPS, using a certificate authority made on this device that the user installs by hand. Off by default, and
     * only possible together with the connection bypass and "only the selected apps" (see [inspectionPrerequisitesProblem]).
     */
    val httpsInspection: Boolean = false,
    val userBlock: List<String> = emptyList(),
    val userAllow: List<String> = emptyList(),
) {
    val blockSettings: BlockSettings
        get() = BlockSettings(ads = blockAds, trackers = blockTrackers, user = true)

    /** Settings whose change needs the tunnel to be rebuilt (the others apply live). */
    fun needsTunnelRebuild(other: AppSettings): Boolean =
        blockIpv6 != other.blockIpv6 || connectionBypass != other.connectionBypass ||
            appFilterMode != other.appFilterMode || effectiveApps != other.effectiveApps ||
            inspectionActive != other.inspectionActive

    /** Why HTTPS inspection cannot be used with these settings, or null. It never covers apps the user did not choose. */
    val inspectionPrerequisitesProblem: String?
        get() = when {
            !connectionBypass -> "먼저 '접속 우회'를 켜 주세요. (검사는 우회 중계 위에서만 동작합니다)"
            appFilterMode != AppFilterMode.ONLY || appFilterPackages.isEmpty() ->
                "'선택한 앱만 보호'로 바꾸고 검사할 앱을 하나 이상 선택해 주세요. (모든 앱을 검사하지 않습니다)"
            else -> null
        }

    /** Whether inspection is switched on AND allowed by the other settings. */
    val inspectionActive: Boolean get() = httpsInspection && inspectionPrerequisitesProblem == null

    /** The packages that matter for the tunnel (none while every app is covered). */
    val effectiveApps: List<String> get() = if (appFilterMode == AppFilterMode.ALL) emptyList() else appFilterPackages

    /** Why the tunnel cannot be built with these settings, or null. */
    fun appFilterProblem(): String? =
        if (appFilterMode == AppFilterMode.ONLY && appFilterPackages.isEmpty()) {
            "보호할 앱을 하나 이상 선택해 주세요. (설정 → 앱별 설정)"
        } else {
            null
        }
}

/** Which apps use the tunnel. */
enum class AppFilterMode(val wire: String) {
    ALL("all"),
    EXCLUDE("exclude"),
    ONLY("only");

    companion object {
        fun parse(text: String?): AppFilterMode? = values().firstOrNull { it.wire == text }
    }
}

object PackageNames {
    private val PATTERN = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    fun isValid(name: String): Boolean = name.length <= 255 && PATTERN.matches(name)

    /** Newline separated list -> valid, distinct, bounded package names. */
    fun parseList(text: String?): List<String> =
        (text ?: "").lineSequence().map { it.trim() }.filter { isValid(it) }.distinct()
            .take(SettingsLimits.MAX_APP_PACKAGES).toList()

    fun clean(items: List<String>): List<String> = parseList(items.joinToString("\n"))
}

object SettingsLimits {
    const val MAX_CUSTOM_SERVERS = 10
    const val MAX_USER_DOMAINS = 5000
    const val MAX_APP_PACKAGES = 500
}

/** Builds the ordered, encrypted-only server list that the resolver tries. */
object ServerPlan {
    fun build(s: AppSettings): List<UpstreamServer> {
        val custom = s.selectedCustomId?.let { id -> s.customServers.firstOrNull { it.id == id } }
        if (custom != null) return listOf(custom)

        fun ofProvider(id: String): List<UpstreamServer> {
            val servers = ServerCatalog.builtIn.filter { it.providerId == id }
            val tcp = servers.filter { it.transport != Transport.DOQ }
            val (preferred, other) = tcp.partition { (it.transport == Transport.DOT) == s.preferDot }
            val quic = servers.filter { it.transport == Transport.DOQ }
            return if (s.preferDoq) quic + preferred + other else preferred + other + quic
        }

        val primary = ServerCatalog.providers.firstOrNull { it.id == s.providerId }?.id ?: ServerCatalog.DEFAULT_PROVIDER_ID
        val list = ofProvider(primary).toMutableList()
        if (s.providerFailover) {
            for (p in ServerCatalog.providers) if (p.id != primary) list += ofProvider(p.id)
        }
        return list
    }
}

/** Converts [AppSettings] to and from a flat string map (what SharedPreferences and the Flutter bridge carry). */
object SettingsCodec {
    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")
    private fun dec(s: String) = URLDecoder.decode(s, "UTF-8")

    fun encodeServer(s: UpstreamServer): String =
        listOf(s.id, s.transport.name, s.name, s.host, s.port.toString(), s.path, s.bootstrapIps.joinToString(","))
            .joinToString("|") { enc(it) }

    fun decodeServer(line: String): UpstreamServer? = try {
        val f = line.split('|').map { dec(it) }
        if (f.size != 7) null else UpstreamServer(
            id = f[0],
            providerId = "custom",
            name = f[2],
            transport = Transport.valueOf(f[1]),
            host = f[3],
            port = f[4].toInt(),
            path = f[5],
            bootstrapIps = f[6].split(',').filter { it.isNotBlank() },
        ).takeIf { it.id.startsWith("custom-") && ServerValidator.validate(it) == null }
    } catch (_: IllegalArgumentException) {
        null
    }

    fun encode(s: AppSettings): Map<String, String> = mapOf(
        "providerId" to s.providerId,
        "preferDot" to s.preferDot.toString(),
        "preferDoq" to s.preferDoq.toString(),
        "providerFailover" to s.providerFailover.toString(),
        "customServers" to s.customServers.joinToString("\n") { encodeServer(it) },
        "selectedCustomId" to (s.selectedCustomId ?: ""),
        "blockAds" to s.blockAds.toString(),
        "blockTrackers" to s.blockTrackers.toString(),
        "blockMode" to s.blockMode.name,
        "blockIpv6" to s.blockIpv6.toString(),
        "connectionBypass" to s.connectionBypass.toString(),
        "appFilterMode" to s.appFilterMode.wire,
        "appFilterPackages" to s.appFilterPackages.joinToString("\n"),
        "autoConnect" to s.autoConnect.toString(),
        "listAutoUpdate" to s.listAutoUpdate.toString(),
        "connectionLogEnabled" to s.connectionLogEnabled.toString(),
        "recentBlockedEnabled" to s.recentBlockedEnabled.toString(),
        "httpsInspection" to s.httpsInspection.toString(),
        "userBlock" to s.userBlock.joinToString("\n"),
        "userAllow" to s.userAllow.joinToString("\n"),
    )

    /** Tolerant: unknown or damaged values fall back to defaults, and every custom server is re-validated. */
    fun decode(m: Map<String, String?>): AppSettings {
        val d = AppSettings()
        fun bool(k: String, def: Boolean) = m[k]?.let { if (it == "true") true else if (it == "false") false else def } ?: def

        val custom = (m["customServers"] ?: "").lineSequence().filter { it.isNotBlank() }
            .mapNotNull { decodeServer(it) }.distinctBy { it.id }.take(SettingsLimits.MAX_CUSTOM_SERVERS).toList()
        val selected = m["selectedCustomId"]?.takeIf { id -> custom.any { it.id == id } }
        val provider = m["providerId"]?.takeIf { id -> ServerCatalog.providers.any { it.id == id } } ?: d.providerId

        return AppSettings(
            providerId = provider,
            preferDot = bool("preferDot", d.preferDot),
            preferDoq = bool("preferDoq", d.preferDoq),
            providerFailover = bool("providerFailover", d.providerFailover),
            customServers = custom,
            selectedCustomId = selected,
            blockAds = bool("blockAds", d.blockAds),
            blockTrackers = bool("blockTrackers", d.blockTrackers),
            blockMode = runCatching { BlockMode.valueOf(m["blockMode"] ?: "") }.getOrDefault(d.blockMode),
            blockIpv6 = bool("blockIpv6", d.blockIpv6),
            connectionBypass = bool("connectionBypass", d.connectionBypass),
            appFilterMode = AppFilterMode.parse(m["appFilterMode"]) ?: d.appFilterMode,
            appFilterPackages = PackageNames.parseList(m["appFilterPackages"]),
            autoConnect = bool("autoConnect", d.autoConnect),
            listAutoUpdate = bool("listAutoUpdate", d.listAutoUpdate),
            connectionLogEnabled = bool("connectionLogEnabled", d.connectionLogEnabled),
            recentBlockedEnabled = bool("recentBlockedEnabled", d.recentBlockedEnabled),
            httpsInspection = bool("httpsInspection", d.httpsInspection),
            userBlock = domains(m["userBlock"]),
            userAllow = domains(m["userAllow"]),
        )
    }

    /** Normalises a newline separated domain list: lower case, valid names only, no duplicates, bounded. */
    fun domains(text: String?): List<String> =
        (text ?: "").lineSequence().mapNotNull { BlocklistParser.normalizeDomain(it) }.distinct()
            .take(SettingsLimits.MAX_USER_DOMAINS).toList()
}
