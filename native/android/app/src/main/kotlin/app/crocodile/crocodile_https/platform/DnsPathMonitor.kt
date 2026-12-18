package app.crocodile.crocodile_https.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.EngineStats
import app.crocodile.crocodile_https.engine.core.TunnelAddresses
import app.crocodile.crocodile_https.engine.core.TunnelVerifier
import java.net.InetAddress
import java.net.UnknownHostException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/** What the operating system reports about a VPN network, as far as DNS is concerned. */
internal enum class LinkVerdict {
    /** The VPN network uses our virtual DNS addresses. */
    OURS_OK,

    /** Another VPN. */
    NOT_OURS,

    /** Our VPN, but the user pinned a Private DNS host name, so the system bypasses our resolver. */
    PRIVATE_DNS_STRICT,
}

internal fun judgeLink(lp: LinkProperties): LinkVerdict {
    val ours = lp.dnsServers.any {
        val raw = it.address
        raw.contentEquals(TunnelAddresses.dnsV4Bytes) || raw.contentEquals(TunnelAddresses.dnsV6Bytes)
    }
    if (!ours) return LinkVerdict.NOT_OURS
    if (Build.VERSION.SDK_INT >= 28 && lp.privateDnsServerName != null) return LinkVerdict.PRIVATE_DNS_STRICT
    return LinkVerdict.OURS_OK
}

/**
 * Watches the VPN networks known to the system so the app can tell whether DNS really goes through our tunnel,
 * both when connecting and later (for example if the user turns on strict Private DNS while connected).
 */
internal class DnsPathMonitor(context: Context, private val onChange: () -> Unit) {
    private val cm: ConnectivityManager = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val verdicts = ConcurrentHashMap<Network, LinkVerdict>()

    @Volatile
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            verdicts[network] = judgeLink(linkProperties)
            onChange()
        }

        override fun onLost(network: Network) {
            verdicts.remove(network)
            onChange()
        }
    }

    fun start() {
        if (registered) return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        cm.registerNetworkCallback(request, callback)
        registered = true
    }

    fun stop() {
        if (!registered) return
        registered = false
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (e: IllegalArgumentException) {
            EngineLog.warn("network callback was not registered", e)
        }
    }

    /** The verdict for our tunnel, or null if the system has not reported a VPN network using our DNS addresses. */
    fun current(): LinkVerdict? {
        val all = verdicts.values
        if (all.any { it == LinkVerdict.OURS_OK }) return LinkVerdict.OURS_OK
        if (all.any { it == LinkVerdict.PRIVATE_DNS_STRICT }) return LinkVerdict.PRIVATE_DNS_STRICT
        return null
    }
}

/**
 * The check that must pass before the UI may say "보호 활성화":
 *  1. the system reports a VPN network that uses our virtual DNS addresses (and no pinned Private DNS host), and
 *  2. a real lookup through the system resolver reaches our tunnel and is answered by an encrypted upstream.
 */
internal class AndroidTunnelVerifier(
    private val stats: EngineStats,
    private val monitor: DnsPathMonitor,
    private val isCancelled: () -> Boolean,
    private val registerWaitMs: Long = 4_000,
    private val lookupWaitMs: Long = 9_000,
) : TunnelVerifier {

    override fun verify(): String? {
        val verdict = waitForVerdict() ?: return if (isCancelled()) CANCELLED else NOT_REGISTERED
        if (verdict == LinkVerdict.PRIVATE_DNS_STRICT) return PRIVATE_DNS_PINNED
        return endToEnd()
    }

    private fun waitForVerdict(): LinkVerdict? {
        val deadline = System.nanoTime() + registerWaitMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            if (isCancelled()) return null
            monitor.current()?.let { return it }
            if (!sleep(100)) return null
        }
        return monitor.current()
    }

    /**
     * Asks the system resolver for a random name that cannot exist. The name is never one the user typed. The check
     * passes only if the engine's own counters show that a query arrived through the TUN and was forwarded over an
     * encrypted connection and answered (an NXDOMAIN answer counts: it proves the whole path works).
     */
    private fun endToEnd(): String? {
        val before = stats.snapshot().forwardedQueries
        val name = randomLabel() + ".invalid"
        val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "crocodile-selfcheck").also { it.isDaemon = true } }
        try {
            worker.execute {
                try {
                    InetAddress.getAllByName(name)
                } catch (_: UnknownHostException) {
                    // expected: the name does not exist
                }
            }
            val deadline = System.nanoTime() + lookupWaitMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                if (isCancelled()) return CANCELLED
                if (stats.snapshot().forwardedQueries > before) return null
                if (!sleep(50)) return CANCELLED
            }
            return if (stats.snapshot().forwardedQueries > before) null else NO_QUERY_ARRIVED
        } finally {
            worker.shutdownNow()
        }
    }

    private fun sleep(ms: Long): Boolean = try {
        Thread.sleep(ms)
        true
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }

    private fun randomLabel(): String {
        val bytes = ByteArray(8).also { SecureRandom().nextBytes(it) }
        return "crocodile-check-" + bytes.joinToString("") { "%02x".format(it) }
    }

    companion object {
        const val CANCELLED = "연결이 취소되었습니다."
        const val NOT_REGISTERED = "시스템에 VPN 네트워크가 등록되지 않았습니다. 다른 VPN 앱이 켜져 있는지 확인해 주세요."
        const val PRIVATE_DNS_PINNED =
            "시스템의 '비공개 DNS'가 호스트 이름으로 고정되어 있어 이 앱의 DNS 보호가 적용되지 않습니다. " +
                "설정 > 네트워크 > 비공개 DNS를 '자동' 또는 '끔'으로 바꾼 뒤 다시 연결해 주세요."
        const val NO_QUERY_ARRIVED =
            "시스템의 DNS 질의가 보호 터널로 도착하지 않았거나 암호화 서버가 응답하지 않았습니다. " +
                "네트워크 상태와 다른 VPN·방화벽 앱을 확인해 주세요."
    }
}
