#!/usr/bin/env python3
"""
Test helper, never shipped. Needs root. Watches the loopback interface and reports the payload size of every
TCP segment sent TO the given port, in order, e.g. "[2, 30, 410]". It prints READY when it is listening and
the list once no new segment has arrived for a while after the first one.

usage: sniff_segments.py <port> [idle-seconds]
"""
import select
import socket
import struct
import sys
import time

port = int(sys.argv[1])
idle = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind(("lo", 0))
print("READY", flush=True)
sizes = []
last = None
deadline = time.time() + 60
while time.time() < deadline:
    ready, _, _ = select.select([s], [], [], 0.2)
    if ready:
        frame, meta = s.recvfrom(65535)
        if meta[2] != socket.PACKET_OUTGOING:  # on loopback every packet is seen twice
            continue
        if len(frame) < 14 + 20 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 15) * 4
        if ip[9] != 6:
            continue
        tcp = ip[ihl:]
        dport = struct.unpack(">H", tcp[2:4])[0]
        total = struct.unpack(">H", ip[2:4])[0]
        payload = total - ihl - ((tcp[12] >> 4) * 4)
        if dport == port and payload > 0:
            sizes.append(payload)
            last = time.time()
    elif last is not None and time.time() - last > idle:
        break
print(sizes, flush=True)
