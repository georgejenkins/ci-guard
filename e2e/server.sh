#!/usr/bin/env bash
# Runs a policy server at https://localhost:8443 with the policies in a folder.
# It is part of the job, so this only tests that the parts work together. With
# AS_ROOT=true, stopping the job's processes leaves it alone.
set -euo pipefail
[ -x "$RUNNER_TEMP/server" ] || go build -o "$RUNNER_TEMP/server" ./cmd/ci-guard-server
cd "$RUNNER_TEMP"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=policy server" \
  -addext "subjectAltName=DNS:localhost" -keyout tls.key -out tls.crt 2> /dev/null
sudo cp tls.crt /usr/local/share/ca-certificates/policy-server.crt
sudo update-ca-certificates > /dev/null
as=()
if [ "${AS_ROOT:-}" = true ]; then as=(sudo); fi
cat > run-server << END
#!/bin/sh
exec ./server --audience https://localhost:8443 --owner-id "$OWNER_ID" --data data --policy-dir "$1" --no-app --listen 127.0.0.1:8080 >> server.log 2>&1
END
chmod +x run-server
touch server.log
nohup "${as[@]}" ./run-server > /dev/null 2>&1 &
nohup "${as[@]}" "$(command -v node)" -e '
  const { readFileSync } = require("node:fs")
  const http = require("node:http")
  const options = { key: readFileSync("tls.key"), cert: readFileSync("tls.crt") }
  require("node:https").createServer(options, (req, res) => {
    const out = http.request({ port: 8080, path: req.url, method: req.method, headers: req.headers }, answer => {
      res.writeHead(answer.statusCode, answer.headers)
      answer.pipe(res)
    })
    out.on("error", () => res.destroy())
    req.pipe(out)
  }).listen(8443, "127.0.0.1")' > tls.log 2>&1 &
for _ in $(seq 50); do
  curl -fsS https://localhost:8443/healthz && exit
  sleep 0.2
done
cat server.log tls.log
exit 1
