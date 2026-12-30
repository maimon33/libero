package main

import (
	"os"
	"runtime"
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
	Allows        []string `json:"allows"` // jobs in the policy
	Platform      string   `json:"platform,omitempty"`
	Checks        []string `json:"checks"` // what the policy lets the hub ask for
	ConfigVersion int      `json:"config_version"`
	UptimeS       *float64 `json:"uptime_s,omitempty"`
	Load1         *float64 `json:"load1,omitempty"`
	MemUsed       *uint64  `json:"mem_used,omitempty"`
	MemTotal      *uint64  `json:"mem_total,omitempty"`
	DiskUsed      *uint64  `json:"disk_used,omitempty"`
	DiskTotal     *uint64  `json:"disk_total,omitempty"`
	Place         any      `json:"place,omitempty"` // where it runs, only when that changed
	footprint
}

func collect() status {
	host, _ := os.Hostname()
	s := status{V: 1, Type: "status", Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version, CPUs: runtime.NumCPU()}
	if os.Getenv("LIBERO_K8S_SECRET") != "" {
		s.Platform = "k8s"
	}
	s.platform()
	return s
}
