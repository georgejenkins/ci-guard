#!/usr/bin/env bash
# Sets the VM up like some of GitHub's hosted runners: another DNS server on the
# VM says that api.github.com is a proxy on the VM. Here nothing runs at that
# address, so the job works only if ci-guard doesn't follow it.
set -euo pipefail
if pgrep -f /opt/hca/dns-resolver > /dev/null; then echo "This runner has GitHub's own."; exit; fi
sudo python3 - > "$RUNNER_TEMP/local-dns.log" 2>&1 <<'P' &
import socket, threading
listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
listen.bind(("127.0.0.100", 53))
def answer(query, client):
    end = 12
    while query[end]: end += query[end] + 1
    name, kind = query[12:end + 1], query[end + 1:end + 3]
    if name.lower() == b"\3api\6github\3com\0":
        reply = query[:2] + b"\x81\x80\0\1" + (b"\0\1" if kind == b"\0\1" else b"\0\0") + b"\0\0\0\0" + query[12:end + 5]
        if kind == b"\0\1": reply += b"\xc0\x0c\0\1\0\1\0\0\0\x1e\0\4" + bytes([127, 0, 0, 2])
    else:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(5)
        up.sendto(query, ("127.0.0.53", 53))
        reply = up.recv(65535)
    listen.sendto(reply, client)
while True: threading.Thread(target=answer, args=listen.recvfrom(4096), daemon=True).start()
P
list="nameserver 127.0.0.100
nameserver 127.0.0.53
$(grep -v '^#' /run/systemd/resolve/resolv.conf)"
sudo rm /etc/resolv.conf # a link
sudo tee /etc/resolv.conf <<< "$list" > /dev/null
sudo chmod 644 /etc/resolv.conf
sleep 1
cat "$RUNNER_TEMP/local-dns.log" /etc/resolv.conf
getent ahostsv4 api.github.com | tee "$RUNNER_TEMP/api"
grep -q "^127.0.0.2 " "$RUNNER_TEMP/api"
getent hosts github.com
