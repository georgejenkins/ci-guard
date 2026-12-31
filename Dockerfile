# The policy server, with the ci-guard command to look at what it keeps. See
# docs/guides/policy-server.md for how to run it.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o / ./cmd/ci-guard-server ./cmd/ci-guard \
 && mkdir /data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /ci-guard-server /ci-guard /
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/ci-guard-server", "--data", "/data"]
