t() { echo "--- $1"; shift; "$@" 2>&1 | head -3; }
mkdir -p /opt/hostedtoolcache/lab; echo secret > ~/.npmrc; echo a > /tmp/a
t "make a tool" bash -c "echo x > /opt/hostedtoolcache/lab/tool"
t "move into the tools" mv /tmp/a /opt/hostedtoolcache/lab/tool
t "delete a tool" rm -f /opt/hostedtoolcache/go/1*/x64/bin/gofmt
t "node reads npmrc" node -e 'console.log(require("fs").readFileSync(process.env.HOME+"/.npmrc","utf8"))'
t "python reads npmrc" python3 -c 'import os;print(open(os.environ["HOME"]+"/.npmrc").read())'
sleep 20 & t "environ of another" bash -c "tr '\\0' '\\n' < /proc/$!/environ | wc -l"; kill %1
t "ps" bash -c "ps axe | wc -l"
rm -f ~/.npmrc
