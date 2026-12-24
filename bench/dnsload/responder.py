"""Answers every question on <ip>:53 with NXDOMAIN, for bench/dnsload/run.sh."""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + b"\x81\x83" + q[4:], a)
