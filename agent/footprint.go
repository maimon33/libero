package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

var (
	started             = time.Now()
	bytesSent, bytesGot atomic.Uint64 // contents of the messages to and from the hub
)

// footprint is what the agent itself uses on this machine.
type footprint struct {
	Memory   *uint64  `json:"self_mem,omitempty"`
	CPU      *float64 `json:"self_cpu_s,omitempty"` // seconds since it started
	Disk     uint64   `json:"self_disk"`            // the program and its state folder
	Sent     uint64   `json:"self_sent"`
	Received uint64   `json:"self_received"`
	UpS      float64  `json:"self_up_s"`
}

func measure(dir string) footprint {
	f := footprint{Sent: bytesSent.Load(), Received: bytesGot.Load(), UpS: time.Since(started).Seconds()}
	f.Memory, f.CPU = ownMemory(), ownCPU()
	if exe, err := os.Executable(); err == nil {
		if info, err := os.Stat(exe); err == nil {
			f.Disk += uint64(info.Size())
		}
	}
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				f.Disk += uint64(info.Size())
			}
		}
		return nil
	})
	return f
}
