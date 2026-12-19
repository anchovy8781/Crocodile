package app.crocodile.crocodile_https.engine.relay

import app.crocodile.crocodile_https.engine.net.IpPackets
import app.crocodile.crocodile_https.engine.net.PacketSink
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Same generator as `pattern()` in tool/tests/kernel_client.py. */
internal object Pattern {
    fun bytes(n: Int, seed: Long): ByteArray {
        val out = ByteArray(n + 4)
        var x = seed and 0xFFFFFFFFL
        var i = 0
        while (i < n) {
            x = (x * 1664525L + 1013904223L) and 0xFFFFFFFFL
            out[i] = (x shr 24).toByte()
            out[i + 1] = (x shr 16).toByte()
            out[i + 2] = (x shr 8).toByte()
            out[i + 3] = x.toByte()
            i += 4
        }
        return out.copyOf(n)
    }
}

/** Builds a syntactically valid TLS 1.2/1.3-style ClientHello record with a server_name extension. */
internal object TlsHello {
    fun build(host: String, padTo: Int = 0, withSni: Boolean = true): ByteArray {
        val ext = ByteArrayOutputStream()
        val e = DataOutputStream(ext)
        if (withSni) {
            val name = host.toByteArray(Charsets.US_ASCII)
            e.writeShort(0x0000) // server_name
            e.writeShort(name.size + 5)
            e.writeShort(name.size + 3)
            e.writeByte(0)
            e.writeShort(name.size)
            e.write(name)
        }
        e.writeShort(0x000A) // supported_groups
        e.writeShort(4)
        e.writeShort(2)
        e.writeShort(0x001D)
        val body = ByteArrayOutputStream()
        val b = DataOutputStream(body)
        b.writeShort(0x0303)
        b.write(Pattern.bytes(32, 7))
        b.writeByte(32)
        b.write(Pattern.bytes(32, 8))
        b.writeShort(4)
        b.writeShort(0x1301)
        b.writeShort(0x1302)
        b.writeByte(1)
        b.writeByte(0)
        var extensions = ext.toByteArray()
        val fixed = 4 + body.size() + 2 + extensions.size
        if (padTo > 0 && 5 + fixed + 4 < padTo) {
            val pad = padTo - (5 + fixed) - 4
            val padded = ByteArrayOutputStream()
            padded.write(extensions)
            DataOutputStream(padded).apply {
                writeShort(0x0015)
                writeShort(pad)
                write(ByteArray(pad))
            }
            extensions = padded.toByteArray()
        }
        b.writeShort(extensions.size)
        b.write(extensions)
        val handshake = ByteArrayOutputStream()
        val h = DataOutputStream(handshake)
        h.writeByte(0x01)
        h.writeByte(0)
        h.writeShort(body.size())
        h.write(body.toByteArray())
        val record = ByteArrayOutputStream()
        val r = DataOutputStream(record)
        r.writeByte(0x16)
        r.writeShort(0x0301)
        r.writeShort(handshake.size())
        r.write(handshake.toByteArray())
        return record.toByteArray()
    }
}

/** Opens the "real" server side on loopback: the destination the app thinks it talks to maps to a local port. */
internal class LoopbackConnector : RemoteConnector {
    val tcpRoutes = ConcurrentHashMap<String, Int>()
    val udpRoutes = ConcurrentHashMap<String, Int>()
    val opened = java.util.concurrent.atomic.AtomicInteger()

    private fun key(address: ByteArray, port: Int) = InetAddress.getByAddress(address).hostAddress + ":" + port

    override fun openTcp(address: ByteArray, port: Int): SocketChannel {
        val target = tcpRoutes[key(address, port)] ?: 1 // port 1 on loopback: nothing listens, so it is refused
        val channel = SocketChannel.open()
        channel.configureBlocking(false)
        channel.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), target))
        opened.incrementAndGet()
        return channel
    }

    override fun openUdp(address: ByteArray, port: Int): DatagramChannel {
        val target = udpRoutes[key(address, port)] ?: throw IOException("no route")
        val channel = DatagramChannel.open()
        channel.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), target))
        channel.configureBlocking(false)
        return channel
    }
}

/** Small servers for the scenarios. Each accepts connections on its own thread until closed. */
internal class TestServer(handler: (Socket) -> Unit) : AutoCloseable {
    private val server = ServerSocket(0, 64, InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    private val worker = thread(isDaemon = true, name = "test-server-$port") {
        while (!server.isClosed) {
            val s = try {
                server.accept()
            } catch (_: IOException) {
                break
            }
            thread(isDaemon = true) {
                try {
                    handler(s)
                } catch (_: IOException) {
                } finally {
                    try {
                        s.close()
                    } catch (_: IOException) {
                    }
                }
            }
        }
    }

    override fun close() {
        server.close()
        worker.join(1000)
    }

    companion object {
        fun echo() = TestServer { s ->
            val input = s.getInputStream()
            val output = s.getOutputStream()
            val buf = ByteArray(65536)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
            }
        }

        fun download(n: Int) = TestServer { s ->
            s.getOutputStream().write(Pattern.bytes(n, 2))
            s.shutdownOutput()
            s.getInputStream().readBytes() // wait for the client to close
        }

        fun uploadDigest() = TestServer { s ->
            val digest = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(65536)
            val input = s.getInputStream()
            while (true) {
                val k = input.read(buf)
                if (k < 0) break
                digest.update(buf, 0, k)
            }
            val hex = digest.digest().joinToString("") { "%02x".format(it) }
            s.getOutputStream().write(hex.toByteArray(Charsets.US_ASCII))
        }

        fun aborting() = TestServer { s ->
            s.getInputStream().read()
            s.setSoLinger(true, 0) // close sends RST
            s.close()
        }

        /** Reads exactly one TLS record, remembers it, and answers "HELLO". */
        fun hello(received: java.util.concurrent.atomic.AtomicReference<ByteArray>) = TestServer { s ->
            val input = s.getInputStream()
            val header = input.readNBytes(5)
            val len = ((header[3].toInt() and 0xFF) shl 8) or (header[4].toInt() and 0xFF)
            received.set(header + input.readNBytes(len))
            s.getOutputStream().write("HELLO".toByteArray())
        }
    }
}

/** What the simulated network does to a connection whose first TLS record names the blocked site. */
internal enum class Middlebox {
    /** Reassembles the first TLS record; on a blocked name it resets the connection. A split in TCP does not help. */
    RESET_AFTER_REASSEMBLY,

    /** The same, but it silently drops the connection instead of resetting it. */
    DROP_AFTER_REASSEMBLY,

    /** Resets any connection whose first segment is too short to hold a TLS record header, however it is framed. */
    RESET_ON_SHORT_FIRST_SEGMENT,
}

/**
 * A server that sits behind a simulated filter and, once a hello gets through, behaves like a TLS server that
 * follows RFC 8446: a handshake message may be spread over several records, and it must arrive whole and unchanged.
 * The filter sees the byte stream the way the real server socket does, so what it can read is decided only by how
 * the relay frames and splits the hello. Nothing here decrypts anything.
 */
internal class DpiServer(
    private val box: Middlebox,
    private val blocked: String,
    private val hello: ByteArray,
    /** How long the filter waits before it acts, so that the app can send more first. */
    private val actDelayMs: Long = 0,
) : AutoCloseable {
    val connections = java.util.concurrent.atomic.AtomicInteger()
    val rejected = java.util.concurrent.atomic.AtomicInteger()
    val delivered = java.util.concurrent.atomic.AtomicInteger()
    private val inner = TestServer { s -> serve(s) }
    val port: Int get() = inner.port

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun serve(s: Socket) {
        connections.incrementAndGet()
        s.soTimeout = 15_000
        val input = s.getInputStream()
        var buf = ByteArray(0)
        val chunk = ByteArray(65536)
        fun more(): Boolean {
            val n = input.read(chunk)
            if (n < 0) return false
            buf += chunk.copyOf(n)
            return true
        }
        if (!more()) return
        val firstSegment = buf.size
        var verdict = "pass"
        if (box == Middlebox.RESET_ON_SHORT_FIRST_SEGMENT) {
            if (firstSegment < 5) verdict = "reset"
        } else {
            // Reassemble the first TLS record, then read the name out of it.
            while (true) {
                val total = ClientHello.recordLength(buf, buf.size)
                if (total == 0 || (total > 0 && buf.size >= total)) break
                if (!more()) return
            }
            val total = ClientHello.recordLength(buf, buf.size)
            if (total > 0) {
                val sni = ClientHello.findSni(buf, total)
                if (sni != null && String(buf, sni.hostOffset, sni.hostLength, Charsets.US_ASCII) == blocked) {
                    verdict = if (box == Middlebox.RESET_AFTER_REASSEMBLY) "reset" else "drop"
                }
            }
        }
        if (verdict != "pass" && actDelayMs > 0) Thread.sleep(actDelayMs)
        when (verdict) {
            "reset" -> {
                rejected.incrementAndGet()
                s.setSoLinger(true, 0)
                s.close()
                return
            }
            "drop" -> {
                rejected.incrementAndGet()
                while (more()) { /* swallow everything, answer nothing */ }
                return
            }
        }
        // A real server: put the handshake message back together from however many records it came in.
        var pos = 0
        val payload = ByteArrayOutputStream()
        var want = -1
        while (true) {
            while (buf.size - pos < 5) if (!more()) return
            val len = u16(buf, pos + 3)
            while (buf.size - pos < 5 + len) if (!more()) return
            payload.write(buf, pos + 5, len)
            pos += 5 + len
            val p = payload.toByteArray()
            if (p.size >= 4) {
                want = 4 + (((p[1].toInt() and 0xFF) shl 16) or ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF))
                if (p.size >= want) break
            }
        }
        val same = payload.toByteArray().copyOf(want).contentEquals(hello.copyOfRange(5, hello.size))
        if (same) delivered.incrementAndGet()
        s.getOutputStream().write((if (same) "HELLO" else "WRONG").toByteArray())
        while (more()) { /* wait for the client to close */ }
    }

    override fun close() = inner.close()
}

internal class UdpEchoServer : AutoCloseable {
    private val socket = DatagramSocket(0, InetAddress.getLoopbackAddress())
    val port: Int get() = socket.localPort
    private val worker = thread(isDaemon = true, name = "udp-echo") {
        val buf = ByteArray(2000)
        while (!socket.isClosed) {
            val p = DatagramPacket(buf, buf.size)
            try {
                socket.receive(p)
            } catch (_: IOException) {
                break
            }
            val upper = ByteArray(p.length) { i ->
                val b = p.data[i].toInt() and 0xFF
                (if (b in 'a'.code..'z'.code) b - 32 else b).toByte()
            }
            socket.send(DatagramPacket(upper, upper.size, p.socketAddress))
        }
    }

    override fun close() {
        socket.close()
        worker.join(1000)
    }
}

/**
 * Runs a command inside a fresh network namespace whose only interface is a TUN device ("tun0",
 * 10.77.0.2/24, default route). The kernel's TCP/IP stack therefore talks to our relay exactly like an Android
 * app talks to a VPN service. Packets are exchanged with the JVM as 2-byte-length-prefixed frames.
 */
internal class KernelSession(
    private val command: List<String>,
    private val deliver: (ByteArray) -> Unit,
    private val dropFromApp: Double = 0.0,
    private val dropToApp: Double = 0.0,
    seed: Long = 42,
    /** MTU of the TUN device the client sees (the relay must be configured with the same value). */
    private val mtu: Int = 1500,
    /** Turns TCP window scaling off for the client, like an old or unusual TCP stack. */
    private val noWindowScaling: Boolean = false,
) {
    private val random = Random(seed)
    private val process: Process
    private val out: java.io.OutputStream
    val clientOutput = StringBuffer()
    private val history = java.util.ArrayDeque<String>()

    private fun note(direction: String, packet: ByteArray, kept: Boolean) {
        val ip = IpPackets.parse(packet, packet.size) ?: return
        val seg = IpPackets.parseTcp(ip) ?: return
        val text = "${System.nanoTime() / 1_000_000 % 1_000_000}ms $direction ${if (kept) "" else "LOST "}seq=${seg.seq} ack=${seg.ack} len=${seg.data.size} " +
            "flags=0x${seg.flags.toString(16)} win=${seg.window}"
        synchronized(history) {
            history.addLast(text)
            if (history.size > 40) history.removeFirst()
        }
    }

    /** The last packets exchanged, for diagnosing a stall. */
    fun tail(): String = synchronized(history) { history.joinToString("\n") }

    /** The window-scale option of every SYN-ACK the relay sent (null entries: the option was absent). */
    val synAckScales = java.util.concurrent.CopyOnWriteArrayList<Int?>()

    @Volatile var packetsToApp = 0
    @Volatile var droppedToApp = 0
    @Volatile var droppedFromApp = 0

    val sink = PacketSink { packet ->
        IpPackets.parse(packet, packet.size)?.let { ip ->
            IpPackets.parseTcp(ip)?.let { seg -> if (seg.syn && seg.hasAck) synAckScales.add(seg.windowScale) }
        }
        if (dropToApp > 0 && synchronized(random) { random.nextDouble() } < dropToApp) {
            note("relay->app", packet, false)
            droppedToApp++
        } else {
            note("relay->app", packet, true)
            synchronized(out) {
                try {
                    out.write(byteArrayOf((packet.size shr 8).toByte(), packet.size.toByte()))
                    out.write(packet)
                    out.flush()
                    packetsToApp++
                } catch (_: IOException) {
                }
            }
        }
    }

    init {
        val inner = if (noWindowScaling) {
            listOf("sh", "-c", "sysctl -qw net.ipv4.tcp_window_scaling=0 && exec \"\$@\"", "sh") + command
        } else {
            command
        }
        val full = KernelEnv.prefix!! + listOf("env", "TUN_MTU=$mtu") +
            listOf("unshare", "-n", KernelEnv.bridge!!, "10.77.0.2", "--") + inner
        process = ProcessBuilder(full).redirectErrorStream(false).start()
        out = process.outputStream.buffered(65536)
        thread(isDaemon = true, name = "kernel-stderr") {
            process.errorStream.bufferedReader().forEachLine { clientOutput.append(it).append('\n') }
        }
        thread(isDaemon = true, name = "kernel-frames") {
            val input = process.inputStream.buffered(65536)
            val header = ByteArray(2)
            try {
                while (true) {
                    if (input.readNBytes(header, 0, 2) < 2) break
                    val len = ((header[0].toInt() and 0xFF) shl 8) or (header[1].toInt() and 0xFF)
                    val packet = input.readNBytes(len)
                    if (packet.size < len) break
                    if (dropFromApp > 0 && synchronized(random) { random.nextDouble() } < dropFromApp) {
                        droppedFromApp++
                        note("app->relay", packet, false)
                        continue
                    }
                    note("app->relay", packet, true)
                    deliver(packet)
                }
            } catch (_: IOException) {
            }
        }
    }

    /** Waits for the client to finish; returns its exit status or -1 on timeout (the process is then killed). */
    fun await(seconds: Long): Int {
        if (!process.waitFor(seconds, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(5, TimeUnit.SECONDS)
            return -1
        }
        Thread.sleep(100) // let the stderr reader finish
        return process.exitValue()
    }

    fun kill() {
        process.destroyForcibly()
    }
}

internal object KernelEnv {
    val bridge: String? = System.getProperty("crocodile.test.tunbridge")?.takeIf { File(it).canExecute() }
    val client: String? = System.getProperty("crocodile.test.kernelclient")?.takeIf { File(it).isFile }
    val sniffer: String? = System.getProperty("crocodile.test.sniffer")?.takeIf { File(it).isFile }

    /** Command prefix that gives us the needed privileges ([] for root, sudo otherwise), or null when impossible. */
    val prefix: List<String>? by lazy { detect() }

    val available: Boolean get() = bridge != null && client != null && prefix != null

    val canSniff: Boolean by lazy {
        available && sniffer != null && prefix!!.isEmpty() && run("python3", "-I", "-c", "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)") == 0
    }

    private fun run(vararg cmd: String): Int = try {
        val p = ProcessBuilder(*cmd).redirectErrorStream(true).start()
        p.inputStream.readBytes()
        if (p.waitFor(20, TimeUnit.SECONDS)) p.exitValue() else { p.destroyForcibly(); -1 }
    } catch (_: IOException) {
        -1
    }

    private fun detect(): List<String>? {
        val b = bridge ?: return null
        client ?: return null
        for (candidate in listOf(emptyList(), listOf("sudo", "-n"))) {
            val cmd = candidate + listOf("unshare", "-n", b, "10.77.0.2", "--", "true")
            if (run(*cmd.toTypedArray()) == 0) return candidate
        }
        return null
    }

    fun python(vararg args: String): List<String> = listOf("python3", "-I", client!!) + args

    /**
     * Skips the test when the machine cannot run it. With CROCODILE_REQUIRE_KERNEL_TESTS=1 (set in CI)
     * a missing capability fails the test instead, so these tests can never silently stop running.
     */
    fun need(reason: String, ok: Boolean) {
        if (System.getenv("CROCODILE_REQUIRE_KERNEL_TESTS") == "1") {
            org.junit.Assert.assertTrue("kernel tests are required here, but: $reason", ok)
        } else {
            org.junit.Assume.assumeTrue(reason, ok)
        }
    }
}
