// Package version reports which build of still-certs is running.
package version

import "runtime/debug"

// Version is set at release build time:
//
//	go build -ldflags "-X github.com/hendrikstill/still-certs/internal/version.Version=v1.2.3" ./cmd/still-certs
var Version = ""

// String returns Version if it was set. Otherwise it returns the git commit Go recorded at build time,
// suffixed with "-dirty" for uncommitted changes, or "dev" when there is no VCS information (go run, tests).
func String() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "dev"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		rev += "-dirty"
	}
	return rev
}
