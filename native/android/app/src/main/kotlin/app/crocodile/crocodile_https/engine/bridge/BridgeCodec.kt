package app.crocodile.crocodile_https.engine.bridge

import app.crocodile.crocodile_https.engine.block.BlocklistParser
import app.crocodile.crocodile_https.engine.block.Verdict
import app.crocodile.crocodile_https.engine.core.BenchmarkResult
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.RecentBlock
import app.crocodile.crocodile_https.engine.core.StatsSnapshot
import app.crocodile.crocodile_https.engine.dns.BlockMode
import app.crocodile.crocodile_https.engine.inspect.CapturedExchange
import app.crocodile.crocodile_https.engine.inspect.InspectionEnd
import app.crocodile.crocodile_https.engine.inspect.SkippedHost
import app.crocodile.crocodile_https.engine.settings.AppFilterMode
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.settings.PackageNames
import app.crocodile.crocodile_https.engine.settings.SettingsLimits
import app.crocodile.crocodile_https.engine.settings.SettingsCodec
import app.crocodile.crocodile_https.engine.upstream.ServerCatalog
import app.crocodile.crocodile_https.engine.upstream.ServerHealthSnapshot
import app.crocodile.crocodile_https.engine.upstream.ServerValidator
import app.crocodile.crocodile_https.engine.upstream.Transport
import app.crocodile.crocodile_https.engine.upstream.UpstreamFailure
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import java.security.SecureRandom

/** Converts between engine types and the plain maps/lists that cross the Flutter platform channel. */
object BridgeCodec {

    fun protocol(t: Transport): String = when (t) {
        Transport.DOH -> "doh"
        Transport.DOT -> "dot"
        Transport.DOQ -> "doq"
    }

    private fun blockModeName(m: BlockMode): String = if (m == BlockMode.NULL_IP) "nullIp" else "nxdomain"

    private fun failureName(k: UpstreamFailure.Kind?): String? = k?.name?.lowercase()

    fun statusName(s: EngineState): String = when (s) {
        EngineState.DISCONNECTED -> "disconnected"
        EngineState.PREPARING -> "preparing"
        EngineState.CONNECTING -> "connecting"
        EngineState.ACTIVE -> "active"
        EngineState.ERROR -> "error"
    }

    fun serverMap(s: UpstreamServer): Map<String, Any?> = mapOf(
        "id" to s.id,
        "name" to s.name,
        "protocol" to protocol(s.transport),
        "host" to s.host,
        "port" to s.port,
        "path" to s.path,
        "bootstrapIps" to s.bootstrapIps,
        "filtering" to s.filtering,
    )

    fun settingsMap(s: AppSettings): Map<String, Any?> = mapOf(
        "providerId" to s.providerId,
        "preferDot" to s.preferDot,
        "preferDoq" to s.preferDoq,
        "providerFailover" to s.providerFailover,
        "selectedCustomId" to s.selectedCustomId,
        "customServers" to s.customServers.map(::serverMap),
        "blockAds" to s.blockAds,
        "blockTrackers" to s.blockTrackers,
        "blockMode" to blockModeName(s.blockMode),
        "blockIpv6" to s.blockIpv6,
        "connectionBypass" to s.connectionBypass,
        "appFilterMode" to s.appFilterMode.wire,
        "appFilterPackages" to s.appFilterPackages,
        "autoConnect" to s.autoConnect,
        "listAutoUpdate" to s.listAutoUpdate,
        "connectionLogEnabled" to s.connectionLogEnabled,
        "recentBlockedEnabled" to s.recentBlockedEnabled,
        "httpsInspection" to s.httpsInspection,
        "inspectionProblem" to s.inspectionPrerequisitesProblem,
        "userBlock" to s.userBlock,
        "userAllow" to s.userAllow,
    )

    fun catalogMap(): Map<String, Any?> = mapOf(
        "providers" to ServerCatalog.providers.map { p ->
            mapOf(
                "id" to p.id,
                "name" to p.name,
                "description" to p.description,
                "filtering" to p.filtering,
                "servers" to ServerCatalog.builtIn.filter { it.providerId == p.id }.map(::serverMap),
            )
        },
    )

    fun statsMap(s: StatsSnapshot?): Map<String, Any?> = mapOf(
        "total" to (s?.totalQueries ?: 0L),
        "blocked" to (s?.blockedQueries ?: 0L),
        "forwarded" to (s?.forwardedQueries ?: 0L),
        "failed" to (s?.failedQueries ?: 0L),
        "malformed" to (s?.malformedPackets ?: 0L),
        "dropped" to (s?.droppedPackets ?: 0L),
        "truncated" to (s?.truncatedResponses ?: 0L),
        "overloaded" to (s?.overloaded ?: 0L),
        "averageLatencyMs" to s?.averageLatencyMs,
        "relayConnections" to (s?.relayConnections ?: 0L),
        "relayFailures" to (s?.relayFailures ?: 0L),
        "relaySplits" to (s?.relaySplits ?: 0L),
        "relayFallbacks" to (s?.relayFallbacks ?: 0L),
        "relayActive" to (s?.relayActive ?: 0L),
        "cacheHits" to (s?.cacheHits ?: 0L),
    )

    fun healthMap(h: ServerHealthSnapshot): Map<String, Any?> = mapOf(
        "server" to serverMap(h.server),
        "successes" to h.successes,
        "failures" to h.failures,
        "failureRate" to h.failureRate,
        "averageLatencyMs" to h.averageLatencyMs,
        "coolingDown" to h.coolingDown,
        "lastFailure" to failureName(h.lastFailureKind),
    )

    fun idleHealthMap(s: UpstreamServer): Map<String, Any?> = mapOf(
        "server" to serverMap(s),
        "successes" to 0L,
        "failures" to 0L,
        "failureRate" to null,
        "averageLatencyMs" to null,
        "coolingDown" to false,
        "lastFailure" to null,
    )

    fun recentMap(r: RecentBlock): Map<String, Any?> = mapOf(
        "domain" to r.domain,
        "category" to when (r.verdict) {
            Verdict.BLOCKED_ADS -> "ads"
            Verdict.BLOCKED_TRACKERS -> "trackers"
            else -> "user"
        },
        "atMillis" to r.atMillis,
    )

    fun benchmarkMap(r: BenchmarkResult): Map<String, Any?> = mapOf(
        "server" to serverMap(r.server),
        "coldMs" to r.coldMs,
        "warmMs" to r.warmMs,
        "successes" to r.successes,
        "attempts" to r.attempts,
        "failureRate" to r.failureRate,
        "failure" to failureName(r.failureKind),
    )

    // ------------------------------------------------------------------ input

    /**
     * Applies the fields present in [patch] to [base]. Unknown keys are ignored. Throws
     * [IllegalArgumentException] with a Korean message for a value that is not acceptable.
     */
    fun applyPatch(base: AppSettings, patch: Map<*, *>): AppSettings {
        var s = base

        if (patch.containsKey("providerId")) {
            val id = patch["providerId"] as? String
            require(id != null && ServerCatalog.providers.any { it.id == id }) { "알 수 없는 DNS 제공자입니다." }
            s = s.copy(providerId = id)
        }
        if (patch.containsKey("selectedCustomId")) {
            val id = patch["selectedCustomId"]
            if (id == null) {
                s = s.copy(selectedCustomId = null)
            } else {
                require(id is String && s.customServers.any { it.id == id }) { "선택한 사용자 지정 서버를 찾을 수 없습니다." }
                s = s.copy(selectedCustomId = id)
            }
        }
        if (patch.containsKey("preferDot")) s = s.copy(preferDot = bool(patch, "preferDot"))
        if (patch.containsKey("preferDoq")) s = s.copy(preferDoq = bool(patch, "preferDoq"))
        if (patch.containsKey("providerFailover")) s = s.copy(providerFailover = bool(patch, "providerFailover"))
        if (patch.containsKey("blockAds")) s = s.copy(blockAds = bool(patch, "blockAds"))
        if (patch.containsKey("blockTrackers")) s = s.copy(blockTrackers = bool(patch, "blockTrackers"))
        if (patch.containsKey("blockIpv6")) s = s.copy(blockIpv6 = bool(patch, "blockIpv6"))
        if (patch.containsKey("connectionBypass")) s = s.copy(connectionBypass = bool(patch, "connectionBypass"))
        if (patch.containsKey("autoConnect")) s = s.copy(autoConnect = bool(patch, "autoConnect"))
        if (patch.containsKey("listAutoUpdate")) s = s.copy(listAutoUpdate = bool(patch, "listAutoUpdate"))
        if (patch.containsKey("connectionLogEnabled")) s = s.copy(connectionLogEnabled = bool(patch, "connectionLogEnabled"))
        if (patch.containsKey("appFilterMode")) {
            val mode = AppFilterMode.parse(patch["appFilterMode"] as? String)
                ?: throw IllegalArgumentException("알 수 없는 앱 선택 방식입니다.")
            s = s.copy(appFilterMode = mode)
        }
        if (patch.containsKey("appFilterPackages")) {
            val items = (patch["appFilterPackages"] as? List<*>)
                ?: throw IllegalArgumentException("앱 목록 형식이 올바르지 않습니다.")
            val names = items.map { (it as? String ?: throw IllegalArgumentException("앱 목록 형식이 올바르지 않습니다.")).trim() }
                .filter { it.isNotEmpty() }
            for (n in names) require(PackageNames.isValid(n)) { "올바르지 않은 앱 이름입니다." }
            require(names.distinct().size <= SettingsLimits.MAX_APP_PACKAGES) {
                "앱은 최대 ${SettingsLimits.MAX_APP_PACKAGES}개까지 선택할 수 있습니다."
            }
            s = s.copy(appFilterPackages = PackageNames.clean(names))
        }
        if (patch.containsKey("recentBlockedEnabled")) s = s.copy(recentBlockedEnabled = bool(patch, "recentBlockedEnabled"))
        if (patch.containsKey("blockMode")) {
            s = s.copy(
                blockMode = when (patch["blockMode"]) {
                    "nullIp" -> BlockMode.NULL_IP
                    "nxdomain" -> BlockMode.NXDOMAIN
                    else -> throw IllegalArgumentException("알 수 없는 차단 응답 방식입니다.")
                },
            )
        }
        if (patch.containsKey("userBlock")) s = s.copy(userBlock = domains(patch["userBlock"]))
        if (patch.containsKey("userAllow")) s = s.copy(userAllow = domains(patch["userAllow"]))
        if (patch.containsKey("httpsInspection")) {
            val on = bool(patch, "httpsInspection")
            if (on) s.copy(httpsInspection = true).inspectionPrerequisitesProblem?.let { throw IllegalArgumentException(it) }
            s = s.copy(httpsInspection = on)
        } else if (s.httpsInspection && s.inspectionPrerequisitesProblem != null) {
            // The settings it depends on were changed: it switches itself off instead of reaching apps the user did not choose.
            s = s.copy(httpsInspection = false)
        }
        return s
    }

    fun capturedMap(e: CapturedExchange): Map<String, Any?> = mapOf(
        "id" to e.id,
        "atMillis" to e.startedAtMillis,
        "host" to e.host,
        "method" to e.method,
        "path" to e.path,
        "status" to e.status,
        "reason" to e.reason,
        "requestHeaders" to e.requestHeaders.map { listOf(it.first, it.second) },
        "responseHeaders" to e.responseHeaders.map { listOf(it.first, it.second) },
        "requestBody" to e.requestBodyPreview,
        "responseBody" to e.responseBodyPreview,
        "requestBytes" to e.requestBytes,
        "responseBytes" to e.responseBytes,
        "completed" to e.completed,
        "note" to e.note,
    )

    fun skippedMap(s: SkippedHost): Map<String, Any?> = mapOf(
        "host" to s.host,
        "reason" to when (s.reason) {
            InspectionEnd.APP_REJECTED_CERTIFICATE -> "appRejected"
            InspectionEnd.SERVER_CERTIFICATE_REJECTED -> "serverRejected"
            InspectionEnd.ERROR -> "error"
            InspectionEnd.CLOSED -> "closed"
        },
        "count" to s.count,
    )

    private fun bool(m: Map<*, *>, key: String): Boolean =
        m[key] as? Boolean ?: throw IllegalArgumentException("설정 값이 올바르지 않습니다.")

    private fun domains(value: Any?): List<String> {
        val items = (value as? List<*>) ?: throw IllegalArgumentException("도메인 목록 형식이 올바르지 않습니다.")
        val lines = items.map { (it as? String ?: throw IllegalArgumentException("도메인 목록 형식이 올바르지 않습니다.")).trim() }
            .filter { it.isNotEmpty() }
        for (line in lines) {
            require(BlocklistParser.normalizeDomain(line) != null) { "올바르지 않은 도메인입니다: $line" }
        }
        return SettingsCodec.domains(lines.joinToString("\n"))
    }

    /** Builds a user-defined server from the add-server form and validates it exactly like stored ones. */
    fun newCustomServer(args: Map<*, *>): UpstreamServer {
        val transport = when (args["protocol"]) {
            "doh" -> Transport.DOH
            "dot" -> Transport.DOT
            "doq" -> Transport.DOQ
            else -> throw IllegalArgumentException("프로토콜은 DoH, DoT 또는 DoQ여야 합니다.")
        }
        val name = (args["name"] as? String)?.trim().orEmpty()
        val host = (args["host"] as? String)?.trim()?.lowercase().orEmpty()
        val port = when (val p = args["port"]) {
            null -> if (transport == Transport.DOH) 443 else 853
            is Number -> p.toInt()
            else -> throw IllegalArgumentException("포트는 숫자여야 합니다.")
        }
        val path = (args["path"] as? String)?.trim()?.ifEmpty { null } ?: "/dns-query"
        val bootstrap = when (val b = args["bootstrapIps"]) {
            null -> emptyList()
            is List<*> -> b.map { (it as? String)?.trim().orEmpty() }.filter { it.isNotEmpty() }
            is String -> b.split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }
            else -> throw IllegalArgumentException("부트스트랩 IP 형식이 올바르지 않습니다.")
        }
        val server = UpstreamServer(
            id = "custom-" + randomId(),
            providerId = "custom",
            name = name,
            transport = transport,
            host = host,
            port = port,
            path = path,
            bootstrapIps = bootstrap,
        )
        ServerValidator.validate(server)?.let { throw IllegalArgumentException(it) }
        return server
    }

    private fun randomId(): String {
        val bytes = ByteArray(4).also { SecureRandom().nextBytes(it) }
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
