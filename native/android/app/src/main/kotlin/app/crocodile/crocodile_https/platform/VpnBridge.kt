package app.crocodile.crocodile_https.platform

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import app.crocodile.crocodile_https.engine.block.RulesBuilder
import app.crocodile.crocodile_https.engine.bridge.BridgeCodec
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.LogLevel
import app.crocodile.crocodile_https.engine.core.EngineState
import app.crocodile.crocodile_https.engine.core.EngineStatus
import app.crocodile.crocodile_https.engine.core.ServerBenchmark
import app.crocodile.crocodile_https.engine.settings.AppSettings
import app.crocodile.crocodile_https.engine.settings.ServerPlan
import app.crocodile.crocodile_https.engine.settings.SettingsLimits
import app.crocodile.crocodile_https.engine.upstream.DefaultTlsFactory
import app.crocodile.crocodile_https.engine.upstream.ServerCatalog
import app.crocodile.crocodile_https.engine.upstream.TlsConnector
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The only door between the Flutter UI and the native engine.
 *
 *  - MethodChannel `app.crocodile.crocodile_https/vpn`: requests (connect, settings, stats, ...).
 *  - EventChannel `app.crocodile.crocodile_https/vpn/events`: pushes the connection snapshot whenever the state
 *    machine changes, and once a second while active so the counters stay current.
 *
 * Every state the UI shows is read from [ProtectionHub.machine]; this class never decides one.
 */
internal class VpnBridge(private val activity: Activity, messenger: BinaryMessenger) :
    MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    private val main = Handler(Looper.getMainLooper())
    private val work: Executor = Executors.newSingleThreadExecutor { r -> daemon(r, "crocodile-bridge") }
    private val slow: Executor = Executors.newCachedThreadPool { r -> daemon(r, "crocodile-bridge-slow") }
    private val methodChannel = MethodChannel(messenger, METHOD_CHANNEL)
    private val eventChannel = EventChannel(messenger, EVENT_CHANNEL)

    private var pendingConnect: MethodChannel.Result? = null
    private var pendingExport: PendingExport? = null
    private var askedForNotifications = false
    private var sink: EventChannel.EventSink? = null
    private var lastPushed: Map<String, Any?>? = null
    private val benchmarking = AtomicBoolean(false)

    private val stateListener: (EngineStatus) -> Unit = { main.post { push(force = true) } }
    private val ticker = object : Runnable {
        override fun run() {
            if (sink == null) return
            if (ProtectionHub.machine.current().state == EngineState.ACTIVE) push(force = false)
            main.postDelayed(this, TICK_MS)
        }
    }

    init {
        LogcatSink.install()
        ConnectionLog.attach(activity)
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(this)
    }

    fun dispose() {
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        detachListener()
        pendingConnect?.error("cancelled", "화면이 닫혀 요청이 취소되었습니다.", null)
        pendingConnect = null
        pendingExport?.result?.error("cancelled", "화면이 닫혀 요청이 취소되었습니다.", null)
        pendingExport = null
    }

    // ------------------------------------------------------------------ events

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        sink = events
        ProtectionHub.machine.addListener(stateListener)
        push(force = true)
        main.removeCallbacks(ticker)
        main.postDelayed(ticker, TICK_MS)
    }

    override fun onCancel(arguments: Any?) {
        detachListener()
    }

    private fun detachListener() {
        sink = null
        lastPushed = null
        ProtectionHub.machine.removeListener(stateListener)
        main.removeCallbacks(ticker)
    }

    private fun push(force: Boolean) {
        val s = sink ?: return
        val snapshot = Snapshots.current()
        if (!force && snapshot == lastPushed) return
        lastPushed = snapshot
        s.success(snapshot)
    }

    // ------------------------------------------------------------------ calls

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getSnapshot" -> result.success(Snapshots.current())
            "connect" -> connect(result)
            "disconnect" -> {
                ProtectionHub.requestStop()
                result.success(null)
            }
            "getSettings" -> async(result, work) { settingsPayload() }
            "saveSettings" -> async(result, work) { saveSettings(call.arguments) }
            "addCustomServer" -> async(result, work) { addCustomServer(call.arguments) }
            "removeCustomServer" -> async(result, work) { removeCustomServer(call.argument<String>("id")) }
            "getStats" -> async(result, work) { statsPayload() }
            "resetStats" -> {
                ProtectionHub.session?.stats?.reset()
                result.success(null)
            }
            "benchmark" -> async(result, slow) { benchmark(call.argument<String>("serverId")) }
            "importList" -> async(result, slow) { importList(call.argument<String>("kind"), call.argument<String>("url")) }
            "clearList" -> async(result, work) { clearList(call.argument<String>("kind")) }
            "listApps" -> async(result, slow) { mapOf("apps" to InstalledApps.list(activity)) }
            "getLog" -> async(result, work) { logPayload() }
            "clearLog" -> async(result, work) { clearLog() }
            "exportLog" -> exportLog(result)
            "getInspection" -> async(result, work) { inspectionPayload() }
            "createInspectionCa" -> async(result, work) { createInspectionCa() }
            "deleteInspectionCa" -> async(result, work) { deleteInspectionCa() }
            "clearInspection" -> async(result, work) { clearInspection() }
            "exportInspectionCa" -> exportInspectionCa(result)
            "openCertificateSettings" -> openCertificateSettings(result)
            else -> result.notImplemented()
        }
    }

    // ------------------------------------------------------------------ connect

    private fun connect(result: MethodChannel.Result) {
        if (pendingConnect != null) {
            result.error("busy", "VPN 연결 권한을 이미 요청 중입니다.", null)
            return
        }
        val consent: Intent? = try {
            VpnService.prepare(activity)
        } catch (e: RuntimeException) {
            EngineLog.error("VpnService.prepare failed", e)
            result.error("failed", "VPN 권한 상태를 확인하지 못했습니다.", null)
            return
        }
        if (consent == null) {
            startService(result)
            return
        }
        pendingConnect = result
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(consent, REQUEST_VPN)
        } catch (e: RuntimeException) {
            EngineLog.error("VPN consent screen failed", e)
            pendingConnect = null
            result.error("failed", "VPN 권한 요청 화면을 열지 못했습니다.", null)
        }
    }

    /** Returns true if the result belonged to this bridge. */
    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent? = null): Boolean {
        if (requestCode == REQUEST_EXPORT) {
            finishExport(resultCode, data?.data)
            return true
        }
        if (requestCode != REQUEST_VPN) return false
        val result = pendingConnect ?: return true
        pendingConnect = null
        if (resultCode == Activity.RESULT_OK) {
            startService(result)
        } else {
            result.error("denied", "VPN 연결 권한이 허용되지 않았습니다.", null)
        }
        return true
    }

    private fun startService(result: MethodChannel.Result) {
        askForNotificationsOnce()
        try {
            ProtectionHub.requestStart(activity)
            result.success(null)
        } catch (e: RuntimeException) {
            EngineLog.error("starting the protection service failed", e)
            result.error("failed", "보호 서비스를 시작하지 못했습니다.", null)
        }
    }

    /**
     * The status notification is posted while the permission dialog may still be open. Android drops
     * updates made until the permission is granted, so the text would stay at its first value
     * ("연결 준비 중…") although protection is already active. Post it again with the current state.
     */
    fun onRequestPermissionsResult(requestCode: Int) {
        if (requestCode != REQUEST_NOTIFICATIONS) return
        ProtectionHub.vpnService()?.refreshNotification()
    }

    /** Without it the foreground notification is hidden (the service still runs). Asked once, never blocks connecting. */
    private fun askForNotificationsOnce() {
        if (Build.VERSION.SDK_INT < 33 || askedForNotifications) return
        if (activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        askedForNotifications = true
        activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
    }

    // ------------------------------------------------------------------ settings

    private fun settingsPayload(): Map<String, Any?> {
        val store = SettingsStore(activity)
        return mapOf(
            "settings" to BridgeCodec.settingsMap(store.load()),
            "catalog" to BridgeCodec.catalogMap(),
            "lists" to listsPayload(store),
            "protectionActive" to (ProtectionHub.machine.current().state == EngineState.ACTIVE),
        )
    }

    private fun listsPayload(store: SettingsStore): Map<String, Any?> = mapOf(
        ListKind.ADS.key to Snapshots.listInfo(store.listInfo(ListKind.ADS)),
        ListKind.TRACKERS.key to Snapshots.listInfo(store.listInfo(ListKind.TRACKERS)),
    )

    private fun saveSettings(arguments: Any?): Map<String, Any?> {
        val patch = arguments as? Map<*, *> ?: throw IllegalArgumentException("설정 형식이 올바르지 않습니다.")
        val store = SettingsStore(activity)
        val next = BridgeCodec.applyPatch(store.load(), patch)
        store.save(next)
        ConnectionLog.setEnabled(next.connectionLogEnabled)
        val restart = applyLive(store, next)
        return mapOf("settings" to BridgeCodec.settingsMap(next), "restartRequired" to restart)
    }

    private fun addCustomServer(arguments: Any?): Map<String, Any?> {
        val form = arguments as? Map<*, *> ?: throw IllegalArgumentException("서버 정보 형식이 올바르지 않습니다.")
        val store = SettingsStore(activity)
        val before = store.load()
        require(before.customServers.size < SettingsLimits.MAX_CUSTOM_SERVERS) {
            "사용자 지정 서버는 최대 ${SettingsLimits.MAX_CUSTOM_SERVERS}개까지 추가할 수 있습니다."
        }
        val server = BridgeCodec.newCustomServer(form)
        val next = before.copy(customServers = before.customServers + server)
        store.save(next)
        return mapOf("settings" to BridgeCodec.settingsMap(next), "restartRequired" to applyLive(store, next), "id" to server.id)
    }

    private fun removeCustomServer(id: String?): Map<String, Any?> {
        val store = SettingsStore(activity)
        val before = store.load()
        require(id != null && before.customServers.any { it.id == id }) { "삭제할 서버를 찾을 수 없습니다." }
        val next = before.copy(
            customServers = before.customServers.filter { it.id != id },
            selectedCustomId = before.selectedCustomId.takeIf { it != id },
        )
        store.save(next)
        return mapOf("settings" to BridgeCodec.settingsMap(next), "restartRequired" to applyLive(store, next))
    }

    /** Applies [settings] to the running tunnel, if any. Returns true when a reconnect is needed for the rest. */
    private fun applyLive(store: SettingsStore, settings: AppSettings): Boolean {
        val session = ProtectionHub.session ?: return false
        val rules = RulesBuilder.build(settings, store.readList(ListKind.ADS), store.readList(ListKind.TRACKERS))
        return session.applyLive(settings, rules)
    }

    // ------------------------------------------------------------------ stats and tools

    private fun statsPayload(): Map<String, Any?> {
        val session = ProtectionHub.session
        val settings = session?.settings ?: SettingsStore(activity).load()
        val servers = session?.pool?.snapshot()?.map(BridgeCodec::healthMap)
            ?: ServerPlan.build(settings).map(BridgeCodec::idleHealthMap)
        return mapOf(
            "running" to (session != null),
            "stats" to BridgeCodec.statsMap(session?.stats?.snapshot()),
            "servers" to servers,
            "recentEnabled" to settings.recentBlockedEnabled,
            "recent" to (session?.stats?.recent?.list()?.map(BridgeCodec::recentMap) ?: emptyList<Map<String, Any?>>()),
        )
    }

    private fun benchmark(serverId: String?): Map<String, Any?> {
        val store = SettingsStore(activity)
        val server = (ServerCatalog.builtIn + store.load().customServers).firstOrNull { it.id == serverId }
            ?: throw IllegalArgumentException("측정할 서버를 찾을 수 없습니다.")
        if (!benchmarking.compareAndSet(false, true)) throw IllegalArgumentException("다른 측정이 진행 중입니다.")
        try {
            val connector = TlsConnector(ProtectingSockets, DefaultTlsFactory())
            return BridgeCodec.benchmarkMap(ServerBenchmark(connector, ProtectingDatagrams).measure(server))
        } finally {
            benchmarking.set(false)
        }
    }

    private fun importList(kindName: String?, url: String?): Map<String, Any?> {
        val kind = ListKind.parse(kindName) ?: throw IllegalArgumentException("목록 종류가 올바르지 않습니다.")
        require(!url.isNullOrBlank()) { "목록 주소를 입력해 주세요." }
        require(ProtectionHub.machine.current().state == EngineState.ACTIVE) {
            "목록 서버의 주소 조회도 암호화 DNS로 처리되도록, 보호가 켜진 상태에서만 목록을 가져올 수 있습니다."
        }
        val store = SettingsStore(activity)
        val imported = ListImport.run(store, kind, url)
        ConnectionLog.record(LogLevel.INFO, "목록", (if (kind == ListKind.ADS) "광고 목록" else "추적 목록") + " 가져옴: 도메인 ${imported.entries}개")
        return mapOf("entries" to imported.entries, "truncated" to imported.truncated, "lists" to listsPayload(store))
    }

    private fun clearList(kindName: String?): Map<String, Any?> {
        val kind = ListKind.parse(kindName) ?: throw IllegalArgumentException("목록 종류가 올바르지 않습니다.")
        val store = SettingsStore(activity)
        store.deleteList(kind)
        applyLive(store, store.load())
        return mapOf("lists" to listsPayload(store))
    }

    // ------------------------------------------------------------------ connection log

    private fun logPayload(): Map<String, Any?> = mapOf(
        "enabled" to ConnectionLog.isEnabled(),
        "sizeBytes" to ConnectionLog.sizeBytes(),
        "entries" to ConnectionLog.entries(LOG_VIEW_LIMIT).map { e ->
            mapOf("atMillis" to e.atMillis, "level" to e.level.name.lowercase(), "category" to e.category, "message" to e.message)
        },
    )

    private fun clearLog(): Map<String, Any?> {
        ConnectionLog.clear()
        return logPayload()
    }

    private class PendingExport(val result: MethodChannel.Result, val text: String, val label: String)

    /** Builds the text and lets the user choose where to save it (the system file picker; no storage permission needed). */
    private fun exportLog(result: MethodChannel.Result) {
        if (pendingExport != null) {
            result.error("busy", "이미 저장 화면이 열려 있습니다.", null)
            return
        }
        work.execute {
            val settings = SettingsStore(activity).load()
            val header = listOf(
                "Crocodile HTTPS 네트워크 로그",
                "내보낸 시각: " + SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date()),
                "접속 우회: " + (if (settings.connectionBypass) "켜짐" else "꺼짐") +
                    " · DNS 제공자: ${settings.providerId} · 앱 선택: ${settings.appFilterMode.wire}(${settings.effectiveApps.size}개)",
                "방문한 사이트 주소와 DNS 질의 내용은 기록하지 않습니다.",
            )
            val text = ConnectionLog.exportText(header)
            val name = "crocodile-network-log-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + ".txt"
            main.post { startExport(result, text, name, "text/plain", "로그") }
        }
    }

    private fun startExport(result: MethodChannel.Result, text: String, name: String, mime: String, label: String) {
        if (pendingExport != null) {
            result.error("busy", "이미 저장 화면이 열려 있습니다.", null)
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(mime)
            .putExtra(Intent.EXTRA_TITLE, name)
        pendingExport = PendingExport(result, text, label)
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, REQUEST_EXPORT)
        } catch (e: RuntimeException) {
            EngineLog.error("file picker failed", e)
            pendingExport = null
            result.error("failed", "파일 저장 화면을 열지 못했습니다.", null)
        }
    }

    private fun finishExport(resultCode: Int, uri: Uri?) {
        val export = pendingExport ?: return
        pendingExport = null
        val result = export.result
        if (resultCode != Activity.RESULT_OK || uri == null) {
            result.success(mapOf("saved" to false)) // the user closed the picker: not an error
            return
        }
        work.execute {
            try {
                val bytes = export.text.toByteArray(Charsets.UTF_8)
                val out = activity.contentResolver.openOutputStream(uri, "wt") ?: throw IOException("파일을 열지 못했습니다.")
                out.use { it.write(bytes) }
                ConnectionLog.record(LogLevel.INFO, export.label, "파일로 저장했습니다")
                main.post { result.success(mapOf("saved" to true, "bytes" to bytes.size)) }
            } catch (e: IOException) {
                EngineLog.warn("saving the file failed")
                main.post { result.error("failed", "파일에 저장하지 못했습니다.", null) }
            } catch (e: RuntimeException) {
                EngineLog.error("saving the file crashed", e)
                main.post { result.error("failed", "파일에 저장하지 못했습니다.", null) }
            }
        }
    }

    // ------------------------------------------------------------------ HTTPS inspection (beta)

    private fun inspectionPayload(): Map<String, Any?> {
        val settings = SettingsStore(activity).load()
        val ca = InspectionCaStore(activity).status()
        val session = ProtectionHub.session
        val store = session?.inspectionStore
        return mapOf(
            "enabled" to settings.httpsInspection,
            "problem" to settings.inspectionPrerequisitesProblem,
            "ca" to mapOf(
                "exists" to ca.exists,
                "installed" to ca.installed,
                "expired" to ca.expired,
                "fingerprint" to ca.fingerprint,
                "notAfterMillis" to ca.notAfterMillis,
            ),
            "running" to (session != null),
            "state" to (session?.inspectionState ?: "off"),
            "reason" to session?.inspectionReason,
            "inspectedConnections" to (store?.inspectedConnections() ?: 0L),
            "entries" to (store?.snapshot()?.asReversed()?.map(BridgeCodec::capturedMap) ?: emptyList<Map<String, Any?>>()),
            "skipped" to (store?.skippedHosts()?.map(BridgeCodec::skippedMap) ?: emptyList<Map<String, Any?>>()),
        )
    }

    private fun createInspectionCa(): Map<String, Any?> {
        InspectionCaStore(activity).create()
        ConnectionLog.record(LogLevel.INFO, "검사", "이 기기용 검사 인증서를 새로 만들었습니다")
        return inspectionPayload()
    }

    /** Deletes the authority and switches inspection off. The copy installed in Android's settings is the user's to remove. */
    private fun deleteInspectionCa(): Map<String, Any?> {
        InspectionCaStore(activity).delete()
        val store = SettingsStore(activity)
        val before = store.load()
        if (before.httpsInspection) {
            val next = before.copy(httpsInspection = false)
            store.save(next)
            applyLive(store, next)
        }
        ProtectionHub.session?.inspectionStore?.clear()
        ConnectionLog.record(LogLevel.INFO, "검사", "검사 인증서를 삭제했습니다")
        return inspectionPayload()
    }

    private fun clearInspection(): Map<String, Any?> {
        ProtectionHub.session?.inspectionStore?.clear()
        return inspectionPayload()
    }

    private fun exportInspectionCa(result: MethodChannel.Result) {
        work.execute {
            val pem = try {
                InspectionCaStore(activity).pem()
            } catch (e: RuntimeException) {
                EngineLog.error("reading the certificate failed", e)
                null
            }
            main.post {
                if (pem == null) {
                    result.error("invalid", "먼저 검사용 인증서를 만들어 주세요.", null)
                } else {
                    startExport(result, pem, "crocodile-inspection-ca.crt", "application/x-x509-ca-cert", "검사")
                }
            }
        }
    }

    /** Opens Android's security settings, where the user installs the certificate ("인증서 설치"). */
    private fun openCertificateSettings(result: MethodChannel.Result) {
        for (action in listOf("android.settings.SECURITY_SETTINGS", "android.settings.SETTINGS")) {
            try {
                activity.startActivity(Intent(action))
                result.success(null)
                return
            } catch (e: RuntimeException) {
                EngineLog.warn("could not open $action")
            }
        }
        result.error("failed", "설정 화면을 열지 못했습니다. 설정 앱을 직접 열어 주세요.", null)
    }

    // ------------------------------------------------------------------ helpers

    /** Runs [block] on [executor] and answers on the main thread. Failures become short Korean messages. */
    private fun async(result: MethodChannel.Result, executor: Executor, block: () -> Any?) {
        executor.execute {
            try {
                val value = block()
                main.post { result.success(value) }
            } catch (e: IllegalArgumentException) {
                main.post { result.error("invalid", e.message ?: "입력값이 올바르지 않습니다.", null) }
            } catch (e: IOException) {
                main.post { result.error("failed", koreanOr(e, "작업을 완료하지 못했습니다."), null) }
            } catch (e: RuntimeException) {
                EngineLog.error("bridge call crashed", e)
                main.post { result.error("internal", "내부 오류가 발생했습니다.", null) }
            }
        }
    }

    /** Messages written by this app are Korean; anything else (from the JDK) is replaced by [fallback]. */
    private fun koreanOr(e: Throwable, fallback: String): String {
        val m = e.message
        return if (m != null && m.any { it in '가'..'힣' }) m else fallback
    }

    private fun daemon(r: Runnable, name: String): Thread = Thread(r, name).also { it.isDaemon = true }

    companion object {
        const val METHOD_CHANNEL = "app.crocodile.crocodile_https/vpn"
        const val EVENT_CHANNEL = "app.crocodile.crocodile_https/vpn/events"
        const val REQUEST_VPN = 7001
        const val REQUEST_NOTIFICATIONS = 7002
        const val REQUEST_EXPORT = 7003
        private const val LOG_VIEW_LIMIT = 300
        private const val TICK_MS = 1_000L
    }
}
