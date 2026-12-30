module github.com/georgejenkins/musical-spork

go 1.27.0

toolchain go1.27.5

require (
	github.com/cilium/tetragon/api v1.8.0
	go.yaml.in/yaml/v3 v3.0.5
	google.golang.org/grpc v1.85.0
)

require (
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

// The API module points at these with local paths, which don't apply here.
replace github.com/cilium/tetragon => github.com/cilium/tetragon v1.8.0

replace github.com/cilium/tetragon/pkg/k8s => github.com/cilium/tetragon/pkg/k8s v1.8.0
