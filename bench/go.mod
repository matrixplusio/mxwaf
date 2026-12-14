module github.com/matrixplusio/mxwaf/bench

go 1.26.0

// The same versions as controlplane/go.mod, so that the benchmark adds no
// dependency the project has not already vetted.
require (
	golang.org/x/net v0.61.0
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260928230214-8a89bd6388cc // indirect
	google.golang.org/grpc v1.84.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)
