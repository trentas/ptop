"""Answers every question on <ip>:53, for bench/dnsload/run.sh: NXDOMAIN, or
with ANSWERS=n in the environment that many A records (#217)."""
import os, socket, sys
n = int(os.environ.get("ANSWERS", 0))
tail = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\0\2\1" * n
flags = b"\x81\x80" if n else b"\x81\x83"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + flags + q[4:6] + n.to_bytes(2, "big") + q[8:] + tail, a)
