// Package version holds build metadata injected at release time.
package version

import "runtime/debug"

// Version is set at build time with:
//
//	go build -ldflags "-X github.com/Aycan214/padlockgo/internal/version.Version=v0.1.0"
//
// It must stay a var: the linker's -X flag silently ignores constants.
var Version = "dev"

// String returns the injected version, falling back to the module version that
// `go install github.com/Aycan214/padlockgo@vX.Y.Z` records in the binary.
func String() string {
	if Version != "dev" {
		return Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return Version
}
