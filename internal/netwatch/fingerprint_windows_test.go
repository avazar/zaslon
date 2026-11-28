package netwatch

import "testing"

func TestWindowsAdapterFingerprintMatchesPortable(t *testing.T) {
	before := portableFingerprint()
	got, err := adapterFingerprint()
	after := portableFingerprint()
	if before != after || after == "error" {
		t.Skip("no stable reference network snapshot")
	}
	if err != nil || got != after {
		t.Fatalf("adapter snapshot differs from stable interface enumeration (error: %v)", err)
	}
}

func BenchmarkWindowsFingerprint(b *testing.B) {
	for _, tc := range []struct {
		name string
		read func() string
	}{{"per-interface", portableFingerprint}, {"single-snapshot", Fingerprint}} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				tc.read()
			}
		})
	}
}
