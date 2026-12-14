// Package version holds the release this build is of.
package version

// Version is set at build time with
// -ldflags "-X github.com/matrixplusio/mxwaf/controlplane/version.Version=...",
// from the VERSION file at the repository root. A build without it is "dev",
// so that an unversioned binary never passes for a release.
var Version = "dev"
