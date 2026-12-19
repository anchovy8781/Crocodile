package app.crocodile.crocodile_https.platform

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import app.crocodile.crocodile_https.MainActivity
import app.crocodile.crocodile_https.engine.block.RulesBuilder
import app.crocodile.crocodile_https.engine.core.DnsTunnelProcessor
import app.crocodile.crocodile_https.engine.core.PacketHandler
import app.crocodile.crocodile_https.engine.relay.RelayConfig
import app.crocodile.crocodile_https.engine.relay.RelayEngine
import app.crocodile.crocodile_https.engine.relay.RelayTunnelProcessor
import app.crocodile.crocodile_https.engine.settings.ServerPlan
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.EngineStatus
import app.crocodile.crocodile_https.engine.core.SelfCheck
import app.crocodile.crocodile_https.engine.core.SelfCheckResult
import app.crocodile.crocodile_https.engine.core.TunnelAddresses
import app.crocodile.crocodile_https.engine.core.TunnelEngine
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.settings.AppFilterMode
import app.crocodile.crocodile_https.engine.settings.AppSettings
import java.io.IOException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Hosts the DNS-only tunnel.
 *
 * Only the two virtual DNS addresses are routed into the TUN (plus all IPv6 when "block IPv6" is on), so other
 * traffic never passes through this app. All lifecycle work runs on one thread, in order. The state shown to the
 * user comes exclusively from [ProtectionHub.machine]; "active" is only reached after the self-check passed.
 */
class CrocodileVpnService : VpnService() {
    private val machine = ProtectionHub.machine
    private val main = Handler(Looper.getMainLooper())
    private val lifecycle: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "crocodile-lifecycle").also {
            it.isDaemon = true
            it.setUncaughtExceptionHandler { _, e -> EngineLog.error("lifecycle task crashed", e) }
        }
    }

    /** Bumped by every stop/revoke; a connect attempt that started under an older number gives up. */
    private val generation = AtomicInteger()
    private val sessionLock = Any()

    @Volatile private var appFilterFailure: String? = null
    @Volatile private var lastStartId = 0
    @Volatile private var closing = false

    private val statusListener: (EngineStatus) -> Unit = { onStatus(it) }
    private val linkCheck = Runnable { post { recheckLink() } }

    /** Every minute while protecting: one line of counters for the (opt-in) connection log. Contains no names. */
    private val summaryLog = object : Runnable {
        override fun run() {
            if (machine.current().state != EngineState.ACTIVE) return
            if (ConnectionLog.isEnabled()) {
                ProtectionHub.session?.stats?.snapshot()?.let { s ->
                    ConnectionLog.record(
                        LogLevel.INFO, "요약",
                        "DNS 질의 ${s.totalQueries} · 차단 ${s.blockedQueries} · 전달 ${s.forwardedQueries} · 실패 ${s.failedQueries}" +
                            (if (s.relayConnections > 0 || s.relayFailures > 0) {
                                " | 접속 중계 ${s.relayConnections} · 분할 ${s.relaySplits} · 재시도 ${s.relayFallbacks} · 연결 실패 ${s.relayFailures} · 열린 연결 ${s.relayActive}"
                            } else {
                                ""
                            }),
                    )
                }
            }
            main.postDelayed(this, SUMMARY_MS)
        }
    }

    override fun onCreate() {
        super.onCreate()
        LogcatSink.install()
        ConnectionLog.attach(this)
        Notifications.ensureChannels(this)
        ProtectionHub.attach(this)
        machine.addListener(statusListener)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        when (intent?.action) {
            ProtectionHub.ACTION_STOP -> requestStop()
            // The second action is what the system uses when the user enables "Always-on VPN" for this app.
            ProtectionHub.ACTION_START, SERVICE_INTERFACE -> beginStart()
            else -> if (machine.current().state.isIdle()) stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    /** Called by the system when another VPN app takes over or the user removes the VPN permission. */
    override fun onRevoke() {
        generation.incrementAndGet()
        post { failAndTeardown("다른 VPN 앱이 연결되었거나 VPN 권한이 해제되어 보호가 중단되었습니다.") }
    }

    override fun onDestroy() {
        generation.incrementAndGet()
        closing = true
        main.removeCallbacks(linkCheck)
        main.removeCallbacks(summaryLog)
        ListAutoUpdater.stop()
        teardownSession()
        val state = machine.current().state
        if (state == EngineState.PREPARING || state == EngineState.CONNECTING || state == EngineState.ACTIVE) {
            machine.fail("보호 서비스가 예기치 않게 종료되었습니다.")
        }
        machine.removeListener(statusListener)
        ProtectionHub.detach(this)
        lifecycle.shutdownNow()
        super.onDestroy()
    }

    // ---------------------------------------------------------------- start

    private fun beginStart() {
        if (!enterForeground()) return
        val gen = generation.get()
        post { connectBlocking { generation.get() != gen } }
    }

    private fun enterForeground(): Boolean = try {
        // A repeated start request while protection is already running must not overwrite the
        // notification with "preparing": it shows the text of the state the machine is really in.
        val notification = Notifications.status(this, notificationText(machine.current()))
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(Notifications.ID_STATUS, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(Notifications.ID_STATUS, notification)
        }
        true
    } catch (e: RuntimeException) {
        EngineLog.error("startForeground failed", e)
        val state = machine.current().state
        if (state == EngineState.DISCONNECTED || state == EngineState.ERROR) machine.moveTo(EngineState.PREPARING)
        machine.fail("포그라운드 서비스를 시작하지 못했습니다. 앱의 알림·백그라운드 실행 제한 설정을 확인해 주세요.")
        stopSelf(lastStartId)
        false
    }

    private fun connectBlocking(isCancelled: () -> Boolean) {
        if (!machine.moveTo(EngineState.PREPARING)) {
            EngineLog.warn("start ignored, state is ${machine.current().state}")
            return
        }
        closing = false
        Notifications.clearAlert(this)
        try {
            val store = SettingsStore(this)
            val settings = store.load()
            settings.appFilterProblem()?.let {
                failAndTeardown(it)
                return
            }
            val rules = RulesBuilder.build(settings, store.readList(ListKind.ADS), store.readList(ListKind.TRACKERS))
            val session = ProtectionSession.create(settings, rules)
            synchronized(sessionLock) { ProtectionHub.session = session }
            if (isCancelled()) return
            if (!machine.moveTo(EngineState.CONNECTING)) return

            val pfd = establishTunnel(settings)
            if (pfd == null) {
                failAndTeardown(appFilterFailure.also { appFilterFailure = null } ?: "VPN 권한이 없거나 취소되었습니다. 앱에서 다시 연결해 주세요.")
                return
            }
            val device = AndroidTunDevice(pfd)
            session.device = device
            val sink = TunPacketSink(device)
            val dnsProcessor = DnsTunnelProcessor(
                TunnelAddresses.virtualDns(), session.resolver, sink, session.stats, session.executor,
            )
            val handler: PacketHandler = if (settings.connectionBypass) {
                val inspection = InspectionSetup.prepare(this, settings, session)
                val relay = RelayEngine(
                    ProtectingConnector, sink, session.stats,
                    RelayConfig(blockIpv6 = settings.blockIpv6, mtu = RELAY_MTU, inspection = inspection),
                    onFatal = { error -> onEngineFatal(error) },
                )
                session.relay = relay
                relay.start()
                RelayTunnelProcessor(TunnelAddresses.virtualDns(), dnsProcessor, relay)
            } else {
                dnsProcessor
            }
            val engine = TunnelEngine(device, handler) { error -> onEngineFatal(error) }
            session.engine = engine
            engine.start()
            val monitor = DnsPathMonitor(this) { scheduleLinkCheck() }
            session.monitor = monitor
            monitor.start()

            val verifier = AndroidTunnelVerifier(session.stats, monitor, isCancelled)
            val selfCheck = SelfCheck(session.resolver, verifier)
            if (settings.connectionBypass) {
                ServerPlan.build(settings).firstOrNull()?.let { selfCheck.relayProbe = RelayPathProbe(it, isCancelled) }
            }
            when (val result = selfCheck.run()) {
                is SelfCheckResult.Failed -> if (!isCancelled()) failAndTeardown(result.reason)
                is SelfCheckResult.Passed -> {
                    if (isCancelled()) return
                    // The self-check's own lookups are not user traffic; start the counters from zero.
                    session.stats.reset()
                    if (!machine.activate(result.proof)) {
                        failAndTeardown("내부 상태 오류로 보호를 활성화하지 못했습니다.")
                    } else {
                        main.removeCallbacks(summaryLog)
                        main.postDelayed(summaryLog, SUMMARY_MS)
                        ListAutoUpdater.start(this)
                    }
                }
            }
        } catch (e: IOException) {
            EngineLog.error("connect failed", e)
            failAndTeardown("연결을 준비하지 못했습니다. 저장된 설정 또는 네트워크를 확인해 주세요.")
        } catch (e: RuntimeException) {
            EngineLog.error("connect crashed", e)
            failAndTeardown("예기치 않은 오류로 연결하지 못했습니다.")
        }
    }

    private fun establishTunnel(settings: AppSettings): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Crocodile HTTPS")
            .setMtu(if (settings.connectionBypass) RELAY_MTU else MTU)
            .setBlocking(true)
            .addAddress(TunnelAddresses.CLIENT_V4, 32)
            .addAddress(TunnelAddresses.CLIENT_V6, 128)
            .addDnsServer(TunnelAddresses.DNS_V4)
            .addDnsServer(TunnelAddresses.DNS_V6)
            .addRoute(TunnelAddresses.DNS_V4, 32)
            .addRoute(TunnelAddresses.DNS_V6, 128)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this, 0, Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        if (settings.connectionBypass) {
            // Connection bypass: every connection of every app goes into the tunnel, where the relay carries it over
            // protected sockets (IPv6 included; with "block IPv6" the relay refuses it so apps fall back to IPv4).
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
        } else if (settings.blockIpv6) {
            // Every IPv6 packet goes into the tunnel, where it is dropped: apps fall back to IPv4 and cannot leak over IPv6.
            builder.addRoute("::", 0)
        }
        val covered = AppFilter.apply(builder, settings, packageName)
        if (settings.appFilterMode == AppFilterMode.ONLY && covered == 0) {
            // Establishing without any allowed app would send EVERY app into the tunnel, the opposite of what was chosen.
            appFilterFailure = "선택한 앱이 설치되어 있지 않아 보호할 앱이 없습니다. 앱별 설정을 확인해 주세요."
            return null
        }
        // Otherwise the VPN would be treated as a metered network by every app.
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        return builder.establish()
    }

    // ---------------------------------------------------------------- stop and failure

    /** User-requested disconnect (or a cancelled attempt). Safe to call from any thread. */
    fun requestStop() {
        generation.incrementAndGet()
        val startId = lastStartId
        post {
            closing = true
            teardownSession()
            machine.moveTo(EngineState.DISCONNECTED)
            leaveForeground(startId)
        }
    }

    private fun failAndTeardown(message: String) {
        closing = true
        teardownSession()
        if (machine.fail(message)) Notifications.alert(this, message)
        leaveForeground(lastStartId)
    }

    private fun onEngineFatal(error: Throwable) {
        post {
            if (closing) return@post
            EngineLog.error("tunnel engine stopped", error)
            failAndTeardown("터널 입출력 오류로 보호가 중단되었습니다.")
        }
    }

    private fun scheduleLinkCheck() {
        if (machine.current().state != EngineState.ACTIVE) return
        main.removeCallbacks(linkCheck)
        main.postDelayed(linkCheck, LINK_DEBOUNCE_MS)
    }

    /** While active, the system must keep routing DNS to us; if it stops, say so instead of pretending. */
    private fun recheckLink() {
        if (machine.current().state != EngineState.ACTIVE) return
        when (ProtectionHub.session?.monitor?.current()) {
            LinkVerdict.OURS_OK -> Unit
            LinkVerdict.PRIVATE_DNS_STRICT -> failAndTeardown(AndroidTunnelVerifier.PRIVATE_DNS_PINNED)
            else -> failAndTeardown("VPN 네트워크가 시스템에서 사라져 보호가 중단되었습니다.")
        }
    }

    private fun teardownSession() {
        main.removeCallbacks(summaryLog)
        ListAutoUpdater.stop()
        val session = synchronized(sessionLock) {
            ProtectionHub.session.also { ProtectionHub.session = null }
        }
        session?.close()
    }

    private fun leaveForeground(startId: Int) {
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (e: RuntimeException) {
            EngineLog.warn("stopForeground failed", e)
        }
        stopSelf(startId)
    }

    private fun notificationText(status: EngineStatus): String = when (status.state) {
        EngineState.CONNECTING -> "연결 중…"
        EngineState.ACTIVE -> "보호 활성화" + (status.serverName?.let { " · $it" } ?: "")
        else -> "연결 준비 중…"
    }

    private fun onStatus(status: EngineStatus) {
        if (status.state != EngineState.PREPARING && status.state != EngineState.CONNECTING &&
            status.state != EngineState.ACTIVE
        ) {
            return
        }
        try {
            Notifications.updateStatus(this, notificationText(status))
        } catch (e: RuntimeException) {
            EngineLog.warn("updating the notification failed", e)
        }
    }

    /** Posts the status notification again with the state the machine is in now. Call on the main thread. */
    fun refreshNotification() {
        onStatus(machine.current())
    }

    private fun post(task: () -> Unit) {
        try {
            lifecycle.execute(task)
        } catch (_: RejectedExecutionException) {
            // The service is being destroyed; its teardown already ran.
        }
    }

    private fun EngineState.isIdle() = this == EngineState.DISCONNECTED || this == EngineState.ERROR

    private companion object {
        const val MTU = 1500

        /**
         * With the connection bypass every packet of every app crosses the TUN, and the cost is mostly per packet.
         * The relay ends the app's TCP itself, so nothing here travels over a real link with a smaller MTU; a big
         * MTU just means far fewer packets for the same bytes. (Not yet checked on a real device.)
         */
        const val RELAY_MTU = 9000
        const val LINK_DEBOUNCE_MS = 2_000L
        const val SUMMARY_MS = 60_000L
    }
}
