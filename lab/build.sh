export PATH=$(ls -d /opt/hostedtoolcache/go/*/x64/bin | tail -1):$PATH
(cd action && npm ci --no-audit --no-fund && npm test) > /dev/null 2>&1
go build ./... && go vet ./... && git status --short | head -3
pip download --no-deps requests -d /tmp/pip > /dev/null 2>&1
docker build -q - <<'D' > /dev/null
FROM alpine:3
RUN echo hi > /x
D
echo built
