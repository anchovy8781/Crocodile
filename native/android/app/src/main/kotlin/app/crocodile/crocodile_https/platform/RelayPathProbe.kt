package app.crocodile.crocodile_https.platform

import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.RelayProbe
import app.crocodile.crocodile_https.engine.upstream.DefaultTlsFactory
import app.crocodile.crocodile_https.engine.upstream.UpstreamServer
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * End-to-end check of the connection bypass. It makes a normal, UNPROTECTED connection from this app, which Android
 * routes into the tunnel, so the bytes travel TUN -> relay -> protected socket -> the DNS server's own TLS port. A
 * completed handshake with a certificate that matches the server name proves that the relay really carries
 * connections (and that the split first record is accepted by a real TLS server). Nothing else is sent.
 */
internal class RelayPathProbe(
    private val server: UpstreamServer,
    private val isCancelled: () -> Boolean,
    private val timeoutMs: Int = 8_000,
) : RelayProbe {
    override fun probe(): String? {
        val targets = try {
            server.addresses.map { InetAddress.getByName(it) } // IP literals only: no lookup happens here
        } catch (e: IOException) {
            emptyList()
        }
        if (targets.isEmpty()) return NO_TARGET
        var attempts = 0
        for (address in targets) {
            if (isCancelled()) return CANCELLED
            if (attempts++ >= MAX_ATTEMPTS) break
            val plain = Socket()
            try {
                plain.connect(InetSocketAddress(address, server.port), timeoutMs)
                DefaultTlsFactory().wrap(plain, server.host, server.port, timeoutMs).close()
                return null
            } catch (e: IOException) {
                EngineLog.warn("relay probe attempt failed: ${e.javaClass.simpleName}")
            } catch (e: RuntimeException) {
                EngineLog.warn("relay probe attempt failed: ${e.javaClass.simpleName}")
            } finally {
                try {
                    plain.close()
                } catch (_: IOException) {
                }
            }
        }
        return FAILED
    }

    companion object {
        const val FAILED = "접속 우회 경로로 연결이 되지 않습니다. 네트워크를 확인하거나 설정에서 접속 우회를 끄고 다시 시도해 주세요."
        const val NO_TARGET = "접속 우회를 점검할 서버 주소가 없습니다. 설정에서 접속 우회를 끄고 다시 시도해 주세요."
        const val CANCELLED = "연결이 취소되었습니다."
        private const val MAX_ATTEMPTS = 3
    }
}
