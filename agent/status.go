package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// status is the heartbeat. Fields that this system can't provide are left out.
type status struct {
	V             int      `json:"v"`
	Type          string   `json:"type"`
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	Version       string   `json:"version"`
	CPUs          int      `json:"cpus"`
	Job           string   `json:"job"`
	ConfigVersion int      `json:"config_version"`
	UptimeS       *float64 `json:"uptime_s,omitempty"`
	Load1         *float64 `json:"load1,omitempty"`
	MemUsed       *uint64  `json:"mem_used,omitempty"`
	MemTotal      *uint64  `json:"mem_total,omitempty"`
	DiskUsed      *uint64  `json:"disk_used,omitempty"`
	DiskTotal     *uint64  `json:"disk_total,omitempty"`
}

func collect() status {
	host, _ := os.Hostname()
	s := status{V: 1, Type: "status", Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version, CPUs: runtime.NumCPU()}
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

	var fs syscall.Statfs_t
	if err := syscall.Statfs("/", &fs); err == nil {
		size := uint64(fs.Bsize)
		// Same sum as df: space reserved for root counts as neither used nor free.
		used := (uint64(fs.Blocks) - uint64(fs.Bfree)) * size
		total := used + uint64(fs.Bavail)*size
		s.DiskUsed, s.DiskTotal = &used, &total
	}
	return s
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
