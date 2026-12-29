// Package buildinfo holds build-time metadata.
package buildinfo

// Version is the public Orbitscale version. Override with -ldflags.
var Version = "0.1.0"

// Commit is set at build time.
var Commit = "dev"

// Date is set at build time.
var Date = "unknown"
