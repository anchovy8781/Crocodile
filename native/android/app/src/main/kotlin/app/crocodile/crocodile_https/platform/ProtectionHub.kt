package app.crocodile.crocodile_https.platform

import android.content.Context
import android.content.Intent
import app.crocodile.crocodile_https.engine.block.BlockRules
import app.crocodile.crocodile_https.engine.block.Blocker
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.EngineStateMachine
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.core.DnsResolver
import app.crocodile.crocodile_https.engine.core.BoundedExecutor
import app.crocodile.crocodile_https.engine.core.TunnelEngine
import app.crocodile.crocodile_https.engine.dns.DnsCache
import app.crocodile.crocodile_https.engine.inspect.InspectionConfig
import app.crocodile.crocodile_https.engine.inspect.InspectionStore
import app.crocodile.crocodile_https.engine.relay.RelayEngine
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.settings.ServerPlan
import app.crocodile.crocodile_https.engine.upstream.DefaultTlsFactory
import app.crocodile.crocodile_https.engine.upstream.DnsTransport
import app.crocodile.crocodile_https.engine.upstream.EncryptedDnsTransport
import app.crocodile.crocodile_https.engine.upstream.ServerPool
import app.crocodile.crocodile_https.engine.upstream.TlsConnector
import java.util.concurrent.ThreadPoolExecutor

/** Everything that exists only while protection is running. */
internal class ProtectionSession private constructor(
    @Volatile var settings: AppSettings,
    val stats: EngineStats,
    val pool: ServerPool,
    val transport: DnsTransport,
    val blocker: Blocker,
    val resolver: DnsResolver,
    val executor: ThreadPoolExecutor,
    /** Whether the tunnel was built with the "all IPv6 goes into the tunnel" route. Only a reconnect can change that. */
    private val tunnelBlocksIpv6: Boolean,
    /** Whether the tunnel was built with default routes for the connection bypass. Only a reconnect can change that. */
    private val tunnelBypass: Boolean,
) {
    /** What the user sees about HTTPS inspection: where it stands in this session, and the readable result (memory only). */
    val inspectionStore = InspectionStore()
    @Volatile var inspectionConfig: InspectionConfig? = null
    @Volatile var inspectionState: String = "off" // off | active | notReady
    @Volatile var inspectionReason: String? = null

    @Volatile var relay: RelayEngine? = null
    @Volatile var device: AndroidTunDevice? = null
    @Volatile var engine: TunnelEngine? = null
    @Volatile var monitor: DnsPathMonitor? = null

    /** Applies settings that can change while the tunnel is up. Returns true if the tunnel must be rebuilt to apply all of them. */
    fun applyLive(next: AppSettings, rules: BlockRules): Boolean {
        pool.update(ServerPlan.build(next))
        blocker.update(rules, next.blockSettings)
        resolver.blockMode = next.blockMode
        stats.recent.setEnabled(next.recentBlockedEnabled)
        settings = next
        // Inspection can be stopped at once (and what it kept is deleted); starting it needs a new connection,
        // because the relay and the certificate check are set up when the protection starts.
        val inspection = inspectionConfig
        if (inspection != null) {
            val want = next.inspectionActive
            inspection.enabled = want
            inspectionStore.recording = want
            if (!want) inspectionStore.clear()
        }
        return next.blockIpv6 != tunnelBlocksIpv6 || next.connectionBypass != tunnelBypass ||
            (next.inspectionActive && inspection == null)
    }

    /** Idempotent. Every step is attempted even if an earlier one fails. */
    fun close() {
        step("stop network monitor") { monitor?.stop() }
        step("stop engine") { engine?.stop() }
        step("stop relay") { relay?.stop() }
        step("forget what inspection kept") {
            inspectionConfig?.enabled = false
            inspectionStore.recording = false
            inspectionStore.clear()
        }
        step("close TUN") { device?.close() }
        step("stop workers") { executor.shutdownNow() }
        step("close transport") { transport.close() }
        stats.recent.clear()
    }

    private inline fun step(what: String, block: () -> Unit) {
        try {
            block()
        } catch (e: RuntimeException) {
            EngineLog.error("teardown step failed: $what", e)
        }
    }

    companion object {
        fun create(settings: AppSettings, rules: BlockRules): ProtectionSession {
            val stats = EngineStats()
            stats.recent.setEnabled(settings.recentBlockedEnabled)
            val pool = ServerPool(ServerPlan.build(settings))
            val transport = EncryptedDnsTransport(TlsConnector(ProtectingSockets, DefaultTlsFactory()), ProtectingDatagrams)
            val blocker = Blocker(rules, settings.blockSettings)
            val resolver = DnsResolver(pool, transport, blocker, stats, cache = DnsCache())
            resolver.blockMode = settings.blockMode
            val executor = BoundedExecutor.create(threads = 8, queue = 256, namePrefix = "crocodile-dns")
            return ProtectionSession(settings, stats, pool, transport, blocker, resolver, executor, settings.blockIpv6, settings.connectionBypass)
        }
    }
}

/**
 * Process-wide handle shared by the VPN service and the Flutter bridge. The state machine is the only source of
 * truth for the connection status; nothing else may claim a state.
 */
internal object ProtectionHub {
    const val ACTION_START = "app.crocodile.crocodile_https.action.START"
    const val ACTION_STOP = "app.crocodile.crocodile_https.action.STOP"

    val machine = EngineStateMachine()

    @Volatile var session: ProtectionSession? = null

    @Volatile private var service: CrocodileVpnService? = null

    fun attach(s: CrocodileVpnService) {
        service = s
    }

    fun detach(s: CrocodileVpnService) {
        if (service === s) service = null
    }

    fun vpnService(): CrocodileVpnService? = service

    /** Must be called while the app is in the foreground (the VPN permission dialog has just been accepted). */
    fun requestStart(context: Context) {
        val intent = Intent(context, CrocodileVpnService::class.java).setAction(ACTION_START)
        context.startForegroundService(intent)
    }

    fun requestStop() {
        val svc = service
        if (svc != null) {
            svc.requestStop()
        } else {
            // Nothing is running (for example a leftover error). Clear it so the UI shows the real state.
            machine.moveTo(EngineState.DISCONNECTED)
        }
    }
}
