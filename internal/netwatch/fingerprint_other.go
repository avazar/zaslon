//go:build !windows

package netwatch

// Fingerprint describes active interfaces with their IPv4 and IPv6 addresses.
func Fingerprint() string { return portableFingerprint() }
