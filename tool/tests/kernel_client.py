#!/usr/bin/env python3
"""
Test client, never shipped. Runs INSIDE the network namespace that tun_bridge creates, so every
connection it makes is handled by the real Linux TCP/IP stack and leaves through the TUN device,
where the relay under test picks it up.

usage: kernel_client.py <scenario> <ip> <port> [args...]   (exit status 0 = the scenario held)
"""
import hashlib
import socket
import struct
import sys
import threading
import time


def pattern(n, seed):
    """Deterministic pseudo-random bytes; the Kotlin side has the same generator."""
    out = bytearray()
    x = seed & 0xFFFFFFFF
    while len(out) < n:
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out += struct.pack(">I", x)
    return bytes(out[:n])


def fail(message):
    print("FAIL:", message, file=sys.stderr, flush=True)
    sys.exit(1)


def connect(ip, port, rcvbuf=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(30)
    s.connect((ip, port))
    return s


def recv_all(s, limit=None, pause=0.0, chunk=65536):
    got = bytearray()
    while True:
        data = s.recv(chunk)
        if not data:
            return bytes(got)
        got.extend(data)
        if limit is not None and len(got) >= limit:
            return bytes(got)
        if pause:
            time.sleep(pause)


def echo(ip, port, n, seed=1):
    s = connect(ip, port)
    data = pattern(n, seed)
    got = bytearray()

    def reader():
        try:
            while len(got) < n:
                chunk = s.recv(65536)
                if not chunk:
                    return
                got.extend(chunk)
        except OSError:
            pass

    t = threading.Thread(target=reader)
    t.start()
    s.sendall(data)
    t.join(60)
    s.close()
    if bytes(got) != data:
        fail("echo mismatch: sent %d bytes, got %d" % (n, len(got)))
    print("OK echo", n, flush=True)


def download(ip, port, n, slow=False):
    # a tiny receive buffer and a late first read make the app's TCP window close completely
    s = connect(ip, port, rcvbuf=4096 if slow else None)
    if slow:
        time.sleep(1.5)
    data = recv_all(s, pause=0.01 if slow else 0.0, chunk=2048 if slow else 65536)
    s.close()
    if data != pattern(n, 2):
        fail("download mismatch: expected %d bytes, got %d" % (n, len(data)))
    print("OK download", n, flush=True)


def upload(ip, port, n):
    s = connect(ip, port)
    s.sendall(pattern(n, 3))
    s.shutdown(socket.SHUT_WR)  # half-close: the server must still be able to answer
    digest = recv_all(s)
    s.close()
    if digest.decode("ascii") != hashlib.sha256(pattern(n, 3)).hexdigest():
        fail("upload digest mismatch: %r" % digest[:80])
    print("OK upload", n, flush=True)


def bench_down(ip, port, n):
    """Timed download (content is not compared, only its size): prints the rate the relay sustains."""
    s = connect(ip, port)
    s.settimeout(120)
    got = 0
    start = time.monotonic()
    while True:
        chunk = s.recv(1 << 20)
        if not chunk:
            break
        got += len(chunk)
    took = time.monotonic() - start
    s.close()
    if got != n:
        fail("bench_down: expected %d bytes, got %d" % (n, got))
    print("RATE down %.1f MB/s" % (n / took / 1e6), flush=True)


def bench_up(ip, port, n):
    """Timed upload with a digest check: prints the rate the relay sustains toward the server."""
    s = connect(ip, port)
    s.settimeout(120)
    block = pattern(1 << 20, 7)
    digest = hashlib.sha256()
    sent = 0
    start = time.monotonic()
    while sent < n:
        part = block[: min(len(block), n - sent)]
        s.sendall(part)
        digest.update(part)
        sent += len(part)
    s.shutdown(socket.SHUT_WR)
    answer = recv_all(s)
    took = time.monotonic() - start
    s.close()
    if answer.decode("ascii") != digest.hexdigest():
        fail("bench_up digest mismatch: %r" % answer[:80])
    print("RATE up %.1f MB/s" % (n / took / 1e6), flush=True)


def refused(ip, port):
    try:
        s = connect(ip, port)
    except ConnectionRefusedError:
        print("OK refused", flush=True)
        return
    except OSError as e:
        fail("expected ECONNREFUSED, got %r" % e)
    s.close()
    fail("connection to a closed port succeeded")


def reset(ip, port):
    """The server aborts the connection (RST): the client must see a reset, not a hang."""
    s = connect(ip, port)
    try:
        s.sendall(b"hello")
        data = s.recv(100)
        if data:
            data = s.recv(100)
        fail("expected a reset, read %r" % data)
    except (ConnectionResetError, BrokenPipeError):
        print("OK reset", flush=True)
    finally:
        s.close()


def parallel(ip, port, count, n):
    errors = []

    def one(i):
        try:
            s = connect(ip, port)
            data = pattern(n, 100 + i)
            s.sendall(data)
            got = recv_all(s, limit=n)
            s.close()
            if got != data:
                errors.append("connection %d mismatch (%d of %d bytes)" % (i, len(got), n))
        except OSError as e:
            errors.append("connection %d: %r" % (i, e))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    if errors:
        fail("; ".join(errors[:3]))
    print("OK parallel", count, flush=True)


def hello(ip, port, hex_bytes):
    """Sends the given bytes (a TLS ClientHello) in ONE write and expects the server's 5-byte answer."""
    s = connect(ip, port)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(bytes.fromhex(hex_bytes))
    answer = recv_all(s, limit=5)
    s.close()
    if answer != b"HELLO":
        fail("hello answer %r" % answer)
    print("OK hello", flush=True)


def hello_many(ip, port, hex_bytes, count):
    """The same hello on `count` connections, one after the other; every one must be answered."""
    for i in range(int(count)):
        s = connect(ip, port)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(bytes.fromhex(hex_bytes))
        answer = recv_all(s, limit=5)
        s.close()
        if answer != b"HELLO":
            fail("hello %d answer %r" % (i, answer))
    print("OK hello_many", count, flush=True)


def hello_then_more(ip, port, hex_bytes):
    """A hello followed by more bytes from the app: whatever happens, the relay must not replay it. Expects a reset."""
    s = connect(ip, port)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        s.sendall(bytes.fromhex(hex_bytes))
        time.sleep(0.05)
        s.sendall(b"more-bytes-after-the-hello")
        data = s.recv(100)
        if data:
            data = s.recv(100)
        fail("expected a reset, read %r" % data)
    except (ConnectionResetError, BrokenPipeError):
        print("OK reset", flush=True)
    finally:
        s.close()


def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(10)
    s.sendto(b"ping-1", (ip, port))
    data, _ = s.recvfrom(2000)
    if data != b"PING-1":
        fail("udp answer %r" % data)
    big = pattern(1200, 9)
    s.sendto(big, (ip, port))
    data, _ = s.recvfrom(2000)
    if data != big.upper():
        fail("udp big answer differs")
    print("OK udp", flush=True)


def silent_udp(ip, port):
    """Datagrams that the relay must refuse (plain DNS, QUIC): nothing may come back."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b"must-not-pass", (ip, port))
    try:
        data, _ = s.recvfrom(2000)
        fail("received %r from a port that must be refused" % data)
    except socket.timeout:
        print("OK silent", flush=True)


def refused_tcp_port53(ip, port):
    """TCP to a foreign port 53 is refused at once (not relayed, not left hanging)."""
    try:
        s = connect(ip, port)
    except ConnectionRefusedError:
        print("OK refused53", flush=True)
        return
    s.close()
    fail("plain DNS over TCP to a foreign server was relayed")


def https_get(ip, port, cafile, name, expect_len, expect_header=None):
    """TLS 1.2/1.3 client that trusts ONLY cafile and checks the name. Proves which certificate chain the app is shown."""
    import ssl
    ctx = ssl.create_default_context(cafile=cafile)
    s = connect(ip, port)
    t = ctx.wrap_socket(s, server_hostname=name)
    issuer = dict(x[0] for x in t.getpeercert()["issuer"])
    request = (
        "GET /hello?token=SECRETQ HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer SECRETX\r\n"
        "Cookie: sid=SECRETC\r\nConnection: close\r\n\r\n" % name
    )
    t.sendall(request.encode())
    got = bytearray()
    try:
        while True:
            chunk = t.recv(65536)
            if not chunk:
                break
            got.extend(chunk)
    except ssl.SSLError as e:
        if "EOF" not in str(e):
            fail("tls error while reading: %s" % e)
    head, _, body = bytes(got).partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        fail("unexpected answer: %r" % head[:60])
    if len(body) != int(expect_len):
        fail("body length %d, wanted %s" % (len(body), expect_len))
    if body != b"a" * len(body):
        fail("body content differs")
    print("OK https_get", len(body), t.version(), issuer.get("commonName", "?"), flush=True)
    t.close()


def https_refuse_then_pass(ip, port, wrong_ca, real_cert, name):
    """First connection: the app does not trust what it is shown and must fail. Second: the relay must have stepped aside."""
    import ssl
    ctx = ssl.create_default_context(cafile=wrong_ca)
    s = connect(ip, port)
    try:
        ctx.wrap_socket(s, server_hostname=name)
        fail("the app accepted a certificate it does not trust")
    except ssl.SSLCertVerificationError:
        pass
    except (ssl.SSLError, OSError):
        pass
    finally:
        s.close()
    time.sleep(0.3)
    ctx2 = ssl.create_default_context(cafile=real_cert)
    s2 = connect(ip, port)
    t = ctx2.wrap_socket(s2, server_hostname=name)
    cn = dict(x[0] for x in t.getpeercert()["subject"]).get("commonName", "?")
    t.sendall(("GET /hello HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % name).encode())
    data = bytearray()
    try:
        while True:
            chunk = t.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
    except ssl.SSLError:
        pass
    if not data.startswith(b"HTTP/1.1 200"):
        fail("second connection did not reach the real server: %r" % bytes(data[:40]))
    print("OK https_refuse_then_pass", cn, flush=True)
    t.close()


def main():
    scenario, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    args = sys.argv[4:]
    if scenario == "echo":
        echo(ip, port, int(args[0]))
    elif scenario == "download":
        download(ip, port, int(args[0]), slow=len(args) > 1 and args[1] == "slow")
    elif scenario == "upload":
        upload(ip, port, int(args[0]))
    elif scenario == "bench_down":
        bench_down(ip, port, int(args[0]))
    elif scenario == "bench_up":
        bench_up(ip, port, int(args[0]))
    elif scenario == "refused":
        refused(ip, port)
    elif scenario == "reset":
        reset(ip, port)
    elif scenario == "parallel":
        parallel(ip, port, int(args[0]), int(args[1]))
    elif scenario == "hello":
        hello(ip, port, args[0])
    elif scenario == "hello_many":
        hello_many(ip, port, args[0], args[1])
    elif scenario == "hello_then_more":
        hello_then_more(ip, port, args[0])
    elif scenario == "https_get":
        https_get(ip, port, args[0], args[1], args[2])
    elif scenario == "https_refuse_then_pass":
        https_refuse_then_pass(ip, port, args[0], args[1], args[2])
    elif scenario == "udp":
        udp(ip, port)
    elif scenario == "silent_udp":
        silent_udp(ip, port)
    elif scenario == "refused53":
        refused_tcp_port53(ip, port)
    else:
        fail("unknown scenario " + scenario)


main()
