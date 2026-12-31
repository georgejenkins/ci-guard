module github.com/georgejenkins/ci-guard

go 1.27.0

toolchain go1.27.5

require (
	github.com/cilium/ebpf v0.22.0
	github.com/cilium/tetragon/api v1.8.0
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/go-jose/go-jose/v4 v4.1.8
	github.com/google/nftables v0.3.0
	github.com/mdlayher/netlink v1.11.2
	github.com/moby/moby/api v1.57.1
	go.yaml.in/yaml/v3 v3.0.5
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	google.golang.org/grpc v1.85.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/docker/go-units v0.5.0 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/mdlayher/socket v0.6.0 // indirect
	github.com/moby/docker-image-spec v1.3.1 // indirect
	github.com/opencontainers/go-digest v1.0.0 // indirect
	github.com/opencontainers/image-spec v1.1.1 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
)

// The API module points at these with local paths, which don't apply here.
replace github.com/cilium/tetragon => github.com/cilium/tetragon v1.8.0

replace github.com/cilium/tetragon/pkg/k8s => github.com/cilium/tetragon/pkg/k8s v1.8.0
