//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func processMemory(pid int) (rssBytes, privateBytes uint64, rssSupported, privateSupported bool) {
	prefix := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(prefix + "/status")
	if err != nil {
		return 0, 0, false, false
	}
	var rssKiB uint64
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "VmRSS:" {
			rssKiB, _ = strconv.ParseUint(fields[1], 10, 64)
			break
		}
	}
	if rssKiB == 0 {
		return 0, 0, false, false
	}
	var privateKiB uint64
	privateSupported = false
	if rollup, err := os.ReadFile(prefix + "/smaps_rollup"); err == nil {
		privateSupported = true
		for _, line := range strings.Split(string(rollup), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && (fields[0] == "Private_Clean:" || fields[0] == "Private_Dirty:") {
				value, _ := strconv.ParseUint(fields[1], 10, 64)
				privateKiB += value
			}
		}
	}
	return rssKiB * 1024, privateKiB * 1024, true, privateSupported
}

func peakProcessRSS(state *os.ProcessState) uint64 {
	if state == nil {
		return 0
	}
	usage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok || usage == nil || usage.Maxrss <= 0 {
		return 0
	}
	return uint64(usage.Maxrss) * 1024
}
