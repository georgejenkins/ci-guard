#!/usr/bin/env bash
# Runs a policy server at https://localhost:8443 with the policies in a folder.
# It is part of the job, so this only tests that the parts work together. With
# OTHER_USER=true, stopping the job's processes leaves it alone. IDENTIFY_WORKFLOW
# is a workflow whose jobs get tickets. That needs a GitHub App, and github.mjs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ -x "$RUNNER_TEMP/server" ] || go build -o "$RUNNER_TEMP/server" ./cmd/ci-guard-server
cd "$RUNNER_TEMP"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=policy server" \
  -addext "subjectAltName=DNS:localhost" -keyout tls.key -out tls.crt 2> /dev/null
sudo cp tls.crt /usr/local/share/ca-certificates/policy-server.crt
sudo update-ca-certificates > /dev/null
github=--no-app
if [ -n "${IDENTIFY_WORKFLOW:-}" ]; then
  openssl genrsa -out app.pem 2048 2> /dev/null
  github="--app-id 1 --app-key-file app.pem --github-api http://127.0.0.1:8081 --identify-workflow $IDENTIFY_WORKFLOW"
  nohup node "$here/github.mjs" > github.log 2>&1 &
fi
cat > run-server << END
#!/bin/sh
exec ./server --audience https://localhost:8443 --owner-id "$OWNER_ID" --data data --policy-dir "$1" $github --listen 127.0.0.1:8080
END
cat > tls.cjs << 'END'
const { readFileSync } = require('node:fs')
const http = require('node:http')
const options = { key: readFileSync('tls.key'), cert: readFileSync('tls.crt') }
require('node:https').createServer(options, (req, res) => {
  const out = http.request({ port: 8080, path: req.url, method: req.method, headers: req.headers }, answer => {
    res.writeHead(answer.statusCode, answer.headers)
    answer.pipe(res)
  })
  out.on('error', () => res.destroy())
  req.pipe(out)
}).listen(8443, '127.0.0.1')
END
chmod +x run-server
as=() folder="$PWD"
if [ "${OTHER_USER:-}" = true ]; then
  folder="$(mktemp -d)"
  cp -r server run-server tls.* "$(command -v node)" "$1" "$folder"
  sudo chown -R nobody "$folder"
  as=(sudo -u nobody env "PATH=$folder:$PATH")
fi
logs="$PWD"
(
  cd "$folder" 2> /dev/null || cd /
  nohup "${as[@]}" sh -c "cd '$folder' && exec ./run-server" > "$logs/server.log" 2>&1 &
  nohup "${as[@]}" sh -c "cd '$folder' && exec node tls.cjs" > "$logs/tls.log" 2>&1 &
)
for _ in $(seq 50); do
  curl -fsS https://localhost:8443/healthz && exit
  sleep 0.2
done
cat server.log tls.log
exit 1
