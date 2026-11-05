//go:build !linux

package main

import "os"

func processMemory(pid int) (rssBytes, privateBytes uint64, rssSupported, privateSupported bool) {
	return 0, 0, false, false
}

func peakProcessRSS(state *os.ProcessState) uint64 {
	return 0
}
