package acregexp

import "testing"

func TestVersionMetadata(t *testing.T) {
	if Version != "0.1.0" {
		t.Fatalf("unexpected package version %q", Version)
	}
}
