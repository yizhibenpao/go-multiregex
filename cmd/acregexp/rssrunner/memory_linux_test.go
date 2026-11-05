//go:build linux

package main

import (
	"os"
	"testing"
)

func TestProcessMemoryReadsSelf(t *testing.T) {
	rss, _, supported, _ := processMemory(os.Getpid())
	if !supported || rss == 0 {
		t.Fatalf("process memory probe unavailable: rss=%d supported=%v", rss, supported)
	}
}
