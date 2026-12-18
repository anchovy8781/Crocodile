package app.crocodile.crocodile_https.platform

import android.os.ParcelFileDescriptor
import app.crocodile.crocodile_https.engine.core.EngineLog
import app.crocodile.crocodile_https.engine.core.TunDevice
import app.crocodile.crocodile_https.engine.net.PacketSink
import app.crocodile.crocodile_https.engine.upstream.SocketProvider
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** The TUN file descriptor returned by `VpnService.Builder.establish()`. */
internal class AndroidTunDevice(private val pfd: ParcelFileDescriptor) : TunDevice {
    private val input = FileInputStream(pfd.fileDescriptor)
    private val output = FileOutputStream(pfd.fileDescriptor)
    private val writeLock = Any()

    @Volatile
    private var closed = false

    val isClosed: Boolean get() = closed

    @Throws(IOException::class)
    override fun read(buf: ByteArray): Int {
        if (closed) return -1
        return try {
            input.read(buf)
        } catch (e: IOException) {
            // Closing the descriptor from another thread surfaces here; that is a normal shutdown.
            if (closed) -1 else throw e
        }
    }

    @Throws(IOException::class)
    override fun write(packet: ByteArray) {
        synchronized(writeLock) {
            if (closed) throw IOException("TUN device is closed")
            output.write(packet)
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        try {
            pfd.close()
        } catch (e: IOException) {
            EngineLog.warn("closing TUN descriptor failed", e)
        }
    }
}

/**
 * Writes packets to the TUN. A failed write while the tunnel is shutting down is expected; any other
 * failure is logged once per call with a fixed message. It never throws, because it is called from worker
 * threads where an uncaught exception would otherwise end the whole app process.
 */
internal class TunPacketSink(private val device: AndroidTunDevice) : PacketSink {
    override fun write(packet: ByteArray) {
        try {
            device.write(packet)
        } catch (e: IOException) {
            if (!device.isClosed) EngineLog.warn("writing to the TUN device failed", e)
        }
    }
}

/**
 * Creates the sockets used to reach the encrypted DNS servers. While the VPN service is running every
 * socket is excluded from the tunnel with `VpnService.protect()` before it connects, so upstream traffic can
 * never loop back into the tunnel. If protecting fails the connection is refused (fail-safe), never made
 * unprotected.
 */
internal object ProtectingSockets : SocketProvider {
    @Throws(IOException::class)
    override fun connect(address: InetAddress, port: Int, timeoutMs: Int): Socket {
        val socket = Socket()
        try {
            // Creates the underlying descriptor, which must exist before it can be protected.
            socket.bind(null)
            val service = ProtectionHub.vpnService()
            if (service != null && !service.protect(socket)) {
                throw IOException("소켓을 VPN 터널에서 제외하지 못했습니다.")
            }
            socket.connect(InetSocketAddress(address, port), timeoutMs)
            return socket
        } catch (e: IOException) {
            closeQuietly(socket)
            throw e
        } catch (e: RuntimeException) {
            closeQuietly(socket)
            throw IOException("소켓을 준비하지 못했습니다.", e)
        }
    }

    private fun closeQuietly(s: Socket) {
        try {
            s.close()
        } catch (_: IOException) {
        }
    }
}
