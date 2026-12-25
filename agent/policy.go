package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

const defaultPolicy = "/etc/libero/policy.json"

// policy is this machine's own limit on what the hub may ask for. It belongs to root and the
// hub can't change it, so a hub that is broken into can't read more than is listed here.
type policy struct {
	Jobs     []string `json:"jobs"`      // system, logs, docker, kubernetes
	LogFiles []string `json:"log_files"` // patterns such as /var/log/nginx/*.log
	LogUnits []string `json:"log_units"` // systemd services, such as nginx
	Docker   string   `json:"docker"`    // unix:///var/run/docker.sock or http://127.0.0.1:2375
	Model    bool     `json:"model"`     // may send issue text to the AI model
}

func loadPolicy(path string) (policy, error) {
	var p policy
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return policy{Jobs: []string{"system"}, Model: true}, nil
	}
	if err != nil {
		return p, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if path == defaultPolicy && (!ok || st.Uid != 0) {
		return p, fmt.Errorf("%s must belong to root", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return p, fmt.Errorf("%s can be changed by other users; run: chmod 644 %s", path, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields() // a typo should not pass silently
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func (p policy) allowsJob(job string) bool   { return slices.Contains(p.Jobs, job) }
func (p policy) allowsUnit(unit string) bool { return slices.Contains(p.LogUnits, unit) }

// allowsFile expects a path with symlinks already resolved.
func (p policy) allowsFile(path string) bool {
	return slices.ContainsFunc(p.LogFiles, func(pattern string) bool {
		ok, err := filepath.Match(pattern, path)
		return err == nil && ok
	})
}
