package app.crocodile.crocodile_https.engine.upstream

import java.net.InetAddress
import java.net.UnknownHostException

enum class Transport(val label: String) {
    DOH("DoH"),
    DOT("DoT"),
    DOQ("DoQ"),
}

/**
 * One encrypted DNS endpoint.
 *
 * [host] is the name that the TLS certificate is verified against (and sent as SNI). [bootstrapIps]
 * are the addresses that are actually dialled, so resolving [host] never needs a plaintext DNS lookup.
 */
data class UpstreamServer(
    val id: String,
    val providerId: String,
    val name: String,
    val transport: Transport,
    val host: String,
    val port: Int,
    /** DoH request path, e.g. `/dns-query`. Ignored for DoT. */
    val path: String = "/dns-query",
    val bootstrapIps: List<String> = emptyList(),
    /** True when the resolver itself filters answers (ads, malware, adult content ...). */
    val filtering: Boolean = false,
) {
    /** Addresses to dial, in order. Falls back to [host] when it is itself an IP literal. */
    val addresses: List<String>
        get() = when {
            bootstrapIps.isNotEmpty() -> bootstrapIps
            IpLiteral.parse(host) != null -> listOf(host)
            else -> emptyList()
        }

    /** Identity used for connection pooling. Changes whenever any connection-relevant field changes. */
    val key: String
        get() = "$transport|$host|$port|${if (transport == Transport.DOH) path else ""}|${addresses.joinToString(",")}"

    val endpointLabel: String
        get() = when (transport) {
            Transport.DOH -> "https://$host${if (port == 443) "" else ":$port"}$path"
            Transport.DOT -> "tls://$host${if (port == 853) "" else ":$port"}"
            Transport.DOQ -> "quic://$host${if (port == 853) "" else ":$port"}"
        }
}

object IpLiteral {
    private val V4 = Regex("""^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$""")

    /**
     * Parses an IPv4/IPv6 literal. Never performs a DNS lookup: anything that is not strictly an
     * address literal returns null before [InetAddress.getByName] is reached.
     */
    fun parse(text: String): InetAddress? {
        val t = text.trim()
        if (t.isEmpty() || t.length > 45) return null
        if (V4.matches(t)) return try { InetAddress.getByName(t) } catch (_: UnknownHostException) { null }
        if (t.contains(':') && t.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
            return try { InetAddress.getByName(t) } catch (_: UnknownHostException) { null }
        }
        return null
    }
}

/** Validation for user supplied (custom) servers. Returns a Korean, user-presentable message or null. */
object ServerValidator {
    private val LABEL = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

    fun isValidHostname(host: String): Boolean {
        if (host.isEmpty() || host.length > 253) return false
        val labels = host.split('.')
        return labels.size >= 2 && labels.all { LABEL.matches(it) } && !labels.last().all { it.isDigit() }
    }

    fun validate(s: UpstreamServer): String? {
        if (s.name.isBlank() || s.name.length > 40) return "이름은 1~40자여야 합니다."
        if (s.port !in 1..65535) return "포트는 1~65535 사이여야 합니다."
        val hostIsIp = IpLiteral.parse(s.host) != null
        if (!hostIsIp && !isValidHostname(s.host)) return "호스트 이름 형식이 올바르지 않습니다."
        if (s.transport == Transport.DOH) {
            if (!s.path.startsWith("/") || s.path.length > 200 || s.path.any { it.isWhitespace() || it.code < 0x20 || it.code > 0x7E }) {
                return "DoH 경로는 /로 시작하는 공백 없는 ASCII 문자열이어야 합니다."
            }
        }
        if (s.bootstrapIps.size > 8) return "부트스트랩 IP는 최대 8개입니다."
        for (ip in s.bootstrapIps) {
            val a = IpLiteral.parse(ip) ?: return "부트스트랩 IP 형식이 올바르지 않습니다."
            if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isMulticastAddress) {
                return "부트스트랩 IP로 사용할 수 없는 주소입니다."
            }
        }
        if (s.addresses.isEmpty()) {
            return "호스트 이름을 쓰려면 부트스트랩 IP가 필요합니다. 평문 DNS 조회를 하지 않기 위한 규칙입니다."
        }
        return null
    }
}

/** A DNS provider, which may offer DoH, DoT and DoQ endpoints. */
data class Provider(val id: String, val name: String, val description: String, val filtering: Boolean)

/**
 * Built-in public resolvers. Hostnames, ports and addresses follow each operator's published
 * documentation. They have not been exercised against the live services from the build sandbox:
 * that happens in the on-device test step.
 */
object ServerCatalog {
    const val DEFAULT_PROVIDER_ID = "cloudflare"

    val providers: List<Provider> = listOf(
        Provider("cloudflare", "Cloudflare", "빠르고 필터링 없는 공용 리졸버 (1.1.1.1)", false),
        Provider("google", "Google Public DNS", "필터링 없는 공용 리졸버 (8.8.8.8)", false),
        Provider("quad9", "Quad9", "악성 도메인 차단 + DNSSEC (9.9.9.9)", true),
        Provider("adguard", "AdGuard DNS", "광고·추적·피싱 도메인을 서버에서 차단", true),
    )

    private fun doh(p: String, name: String, host: String, ips: List<String>, filtering: Boolean) =
        UpstreamServer("$p-doh", p, "$name (DoH)", Transport.DOH, host, 443, "/dns-query", ips, filtering)

    private fun dot(p: String, name: String, host: String, ips: List<String>, filtering: Boolean) =
        UpstreamServer("$p-dot", p, "$name (DoT)", Transport.DOT, host, 853, "", ips, filtering)

    private fun doq(p: String, name: String, host: String, ips: List<String>, filtering: Boolean) =
        UpstreamServer("$p-doq", p, "$name (DoQ)", Transport.DOQ, host, 853, "", ips, filtering)

    private val cloudflareIps = listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001")
    private val googleIps = listOf("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844")
    private val quad9Ips = listOf("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9")
    private val adguardIps = listOf("94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff")

    val builtIn: List<UpstreamServer> = listOf(
        doh("cloudflare", "Cloudflare", "cloudflare-dns.com", cloudflareIps, false),
        dot("cloudflare", "Cloudflare", "one.one.one.one", cloudflareIps, false),
        doh("google", "Google", "dns.google", googleIps, false),
        dot("google", "Google", "dns.google", googleIps, false),
        doh("quad9", "Quad9", "dns.quad9.net", quad9Ips, true),
        dot("quad9", "Quad9", "dns.quad9.net", quad9Ips, true),
        doh("adguard", "AdGuard", "dns.adguard-dns.com", adguardIps, true),
        dot("adguard", "AdGuard", "dns.adguard-dns.com", adguardIps, true),
        // DoQ is only listed for providers that publish a DoQ endpoint (RFC 9250, UDP 853).
        doq("adguard", "AdGuard", "dns.adguard-dns.com", adguardIps, true),
    )

    fun find(id: String): UpstreamServer? = builtIn.firstOrNull { it.id == id }
}
