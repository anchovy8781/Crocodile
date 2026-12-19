package app.crocodile.crocodile_https.platform

import app.crocodile.crocodile_https.engine.bridge.BridgeCodec
import app.crocodile.crocodile_https.engine.core.EngineState

/** What the home screen shows. Everything comes from the state machine and the running session. */
internal object Snapshots {
    fun current(): Map<String, Any?> {
        val status = ProtectionHub.machine.current()
        val session = ProtectionHub.session
        val stats = session?.stats?.snapshot()
        val server = if (status.state == EngineState.ACTIVE) session?.resolver?.lastServer else null
        return mapOf(
            "status" to BridgeCodec.statusName(status.state),
            "errorMessage" to (if (status.state == EngineState.ERROR) status.message else null),
            "dnsName" to server?.name,
            "dnsProtocol" to server?.let { BridgeCodec.protocol(it.transport) },
            "dnsEndpoint" to server?.host,
            "averageLatencyMs" to stats?.averageLatencyMs,
            "requests" to (stats?.totalQueries ?: 0L),
            "blocked" to (stats?.blockedQueries ?: 0L),
        )
    }

    fun listInfo(info: ListInfo?): Map<String, Any?>? =
        info?.let { mapOf("entries" to it.entries, "importedAtMillis" to it.importedAtMillis, "hasSource" to it.hasSource) }
}
