package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

type jobFunc func(ctx context.Context, issues *issueStore)

// newJob checks the hub's request against this machine's policy. It returns nil for no job.
func newJob(name string, options json.RawMessage, p policy) (jobFunc, error) {
	if name == "" || name == "none" {
		return nil, nil
	}
	if !p.allowsJob(name) {
		return nil, fmt.Errorf("this machine's policy does not allow the %s job", name)
	}
	if runtime.GOOS == "windows" && name != "system" && name != "websites" {
		return nil, fmt.Errorf("the %s job is not available on Windows yet", name)
	}
	switch name {
	case "system":
		return systemJob(options, p)
	case "logs":
		return logsJob(options, p)
	case "docker":
		return dockerJob(options, p)
	case "kubernetes":
		return kubernetesJob(options)
	case "websites":
		return websitesJob(options, p)
	}
	return nil, fmt.Errorf("this agent has no %s job; update liberod", name)
}

// jobOf tells which job an issue belongs to. The hub has the same list.
func jobOf(key string) string {
	switch prefix, _, _ := strings.Cut(key, ":"); prefix {
	case "log", "logfile", "unit":
		return "logs"
	case "k8s":
		return "kubernetes"
	case "site":
		return "websites"
	default: // system and docker
		return prefix
	}
}

// ---- system: load, memory and disk ----

const systemEvery = 15 * time.Second

func systemJob(options json.RawMessage, p policy) (jobFunc, error) {
	var o struct {
		Disk float64 `json:"disk_pct"`
		Mem  float64 `json:"mem_pct"`
		Load float64 `json:"load_per_cpu"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.Disk <= 0 || o.Mem <= 0 || o.Load <= 0 {
		return nil, errors.New("bad limits")
	}
	return func(ctx context.Context, issues *issueStore) {
		streak := map[string]int{}
		// Two readings in a row decide, so a short spike opens nothing.
		check := func(key, title, unit string, value, limit float64) {
			over := value >= limit
			if n := streak[key]; over {
				streak[key] = max(n, 0) + 1
			} else {
				streak[key] = min(n, 0) - 1
			}
			if streak[key] >= 2 {
				if issues.isOpen("system:" + key) {
					return
				}
				e := facts("Now", fmt.Sprintf("%.1f%s", value, unit), "Limit", fmt.Sprintf("%g%s", limit, unit), "CPUs", fmt.Sprint(runtime.NumCPU()))
				// What uses it, if this machine's policy allows that check.
				look := map[string]string{"disk": "disk"}[key]
				if look == "" {
					look = "processes"
				}
				if text, err := p.runCheck(ctx, look); err == nil {
					e.Lines = firstLines(text, 16)
				}
				issues.set("system:"+key, title, fmt.Sprintf("%.1f%s, limit %g%s", value, unit, limit, unit), e)
			} else if streak[key] <= -2 {
				issues.resolve("system:" + key)
			}
		}
		for {
			s := collect()
			if s.DiskTotal != nil && *s.DiskTotal > 0 {
				check("disk", "Disk is nearly full", "%", 100*float64(*s.DiskUsed)/float64(*s.DiskTotal), o.Disk)
			}
			if s.MemTotal != nil {
				check("mem", "Memory is nearly full", "%", 100*float64(*s.MemUsed)/float64(*s.MemTotal), o.Mem)
			}
			if s.Load1 != nil {
				check("load", "CPU load is high", " per CPU", *s.Load1/float64(s.CPUs), o.Load)
			}
			if !wait(ctx, systemEvery) {
				return
			}
		}
	}, nil
}

func firstLines(text string, n int) []string {
	lines := strings.Split(text, "\n")
	return lines[:min(n, len(lines))]
}

// ---- docker: containers that crash, restart or fail their health check ----

const dockerEvery = 15 * time.Second

func dockerJob(options json.RawMessage, p policy) (jobFunc, error) {
	var o struct {
		Containers []string `json:"containers"` // empty: all
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, errors.New("bad options")
	}
	client, base, err := dockerClient(p.Docker)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, issues *issueStore) {
		for {
			checkDocker(ctx, client, base, o.Containers, issues)
			if !wait(ctx, dockerEvery) {
				return
			}
		}
	}, nil
}

func dockerClient(address string) (*http.Client, string, error) {
	u, err := url.Parse(address)
	if err != nil || address == "" {
		return nil, "", errors.New("this machine's policy gives no docker address")
	}
	client := httpClient()
	client.Timeout = 10 * time.Second
	switch {
	case u.Scheme == "unix" && u.Path != "":
		client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", u.Path)
		}}
		return client, "http://docker", nil
	case u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"):
		client.Transport = &http.Transport{}
		return client, "http://" + u.Host, nil
	}
	return nil, "", errors.New("the policy's docker address must be unix:///... or http://127.0.0.1:...")
}
