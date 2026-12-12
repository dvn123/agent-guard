// Package version holds release metadata injected at link time.
package version

var (
	// Version is the release tag.
	Version = "dev"
	// Commit is the source revision of the build.
	Commit = "unknown"
	// Date is the build time.
	Date = "unknown"
)
