t() { echo "--- $1"; shift; "$@" 2>&1 | head -3; }
t "curl from a shell" curl --version
t "curl below node" /usr/local/bin/node -e 'try{console.log(require("child_process").execSync("sh -c \"curl --version\"").toString().slice(0,20))}catch(e){console.log("failed",e.status)}'
t "container" docker run --rm alpine:3 sh -c 'cp /bin/busybox /tmp/echo; /tmp/echo hi; /bin/echo hello'
