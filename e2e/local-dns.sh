#!/usr/bin/env bash
# Usage: local-dns.sh [proxy]
# Sets the VM up like some of GitHub's hosted runners: another DNS server on the
# VM says that api.github.com is a proxy on the VM. Without the argument nothing
# runs at that address, so the job works only if ci-guard doesn't follow it.
set -euo pipefail
if pgrep -f /opt/hca/dns-resolver > /dev/null; then echo "This runner has GitHub's own."; exit; fi
cat > "$RUNNER_TEMP/local-dns.py" <<'P'
import socket, sys, threading
def start(f, *args): threading.Thread(target=f, args=args, daemon=True).start()
def copy(a, b):
    try:
        while data := a.recv(65536): b.sendall(data)
        b.shutdown(socket.SHUT_WR)
    except OSError: pass
def connect(client):
    server = socket.create_connection((real, 443))
    start(copy, client, server)
    copy(server, client)
def proxy():
    while True: start(connect, web.accept()[0])
if sys.argv[1:] == ["proxy"]:
    real = socket.gethostbyname("api.github.com")
    web = socket.create_server(("127.0.0.2", 443))
    start(proxy)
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
while True: start(answer, *listen.recvfrom(4096))
P
# GitHub's are services too, so nothing takes what they do for a step's.
sudo systemd-run --quiet --unit=local-dns python3 "$RUNNER_TEMP/local-dns.py" "$@"
sleep 2
list="nameserver 127.0.0.100
nameserver 127.0.0.53
$(grep -v '^#' /run/systemd/resolve/resolv.conf)"
sudo rm /etc/resolv.conf # a link
sudo tee /etc/resolv.conf <<< "$list" > /dev/null
sudo chmod 644 /etc/resolv.conf
journalctl --no-pager -o cat -u local-dns
cat /etc/resolv.conf
getent ahostsv4 api.github.com | tee "$RUNNER_TEMP/api"
grep -q "^127.0.0.2 " "$RUNNER_TEMP/api"
getent hosts github.com
if [ $# -gt 0 ]; then curl -fsS -o /dev/null -H "Authorization: Bearer $TOKEN" https://api.github.com/meta; fi
