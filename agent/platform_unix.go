//go:build !windows

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultState  = "/var/lib/libero"
	defaultPolicy = "/etc/libero/policy.json"
)

// checkPolicyFile makes sure that only root can change the policy.
func checkPolicyFile(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if path == defaultPolicy && (!ok || st.Uid != 0) {
		return fmt.Errorf("%s must belong to root", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by other users; run: chmod 644 %s", path, path)
	}
	return nil
}

func checkPrivate(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s can be read by other users; run: chmod 600 %s", path, path)
	}
	return nil
}

func (s *status) platform() {
	s.UptimeS = firstNumber("/proc/uptime")
	s.Load1 = firstNumber("/proc/loadavg")

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		mem := map[string]uint64{}
		for line := range strings.Lines(string(data)) {
			if f := strings.Fields(line); len(f) >= 2 {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				mem[f[0]] = kb * 1024
			}
		}
		if total, avail := mem["MemTotal:"], mem["MemAvailable:"]; total > 0 && avail <= total {
			used := total - avail
			s.MemUsed, s.MemTotal = &used, &total
		}
	}

	if used, total, ok := diskUse("/"); ok {
		s.DiskUsed, s.DiskTotal = &used, &total
	}
}

func firstNumber(path string) *float64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return nil
	}
	n, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return nil
	}
	return &n
}

func ownMemory() *uint64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return nil
	}
	f := strings.Fields(string(data))
	if len(f) < 2 {
		return nil
	}
	pages, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil {
		return nil
	}
	n := pages * uint64(os.Getpagesize())
	return &n
}

func ownCPU() *float64 {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return nil
	}
	s := time.Duration(u.Utime.Nano() + u.Stime.Nano()).Seconds()
	return &s
}
