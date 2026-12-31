t() { echo "--- $1"; shift; "$@" 2>&1 | head -3; }
t "user namespace" unshare -Ur id -u
t "mount" mount -t tmpfs x /mnt
t "setuid su" su --help
t "setuid mount" /usr/bin/umount --version
mkdir -p /opt/hostedtoolcache/lab; echo secret > ~/.npmrc
t "cat npmrc" cat ~/.npmrc
t "node npmrc" /usr/local/bin/node -e 'console.log(require("fs").readFileSync(process.env.HOME+"/.npmrc","utf8"))'
t "write tool" bash -c 'echo x >> /opt/hostedtoolcache/lab/tool'
t "read tool" cat /opt/hostedtoolcache/lab/tool
t "replace tool by rename" bash -c 'echo y > new; mv new /opt/hostedtoolcache/lab/tool; cat /opt/hostedtoolcache/lab/tool'
sleep 30 & t "environ of another" bash -c "tr '\0' '\n' < /proc/$!/environ | wc -l"
t "own environ" bash -c 'tr "\0" "\n" < /proc/self/environ | wc -l'
t "ps" bash -c 'ps ax | wc -l'
t "listen" timeout 1 python3 -c 'import socket;s=socket.create_server(("0.0.0.0",4444));print("listening")'
kill %1
