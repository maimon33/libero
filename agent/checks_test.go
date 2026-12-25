//go:build !windows

package main

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestChecksNeedThePolicy(t *testing.T) {
	if got := (policy{LogUnits: []string{"nginx"}}).checks(); len(got) != 0 {
		t.Error("offered without being in the policy: ", got)
	}
	p := policy{Checks: []string{"disk", "service", "logs", "rm -rf /"}, LogUnits: []string{"nginx", "--file=/etc/shadow"}}
	if got := p.checks(); !slices.Equal(got, []string{"disk", "service:nginx", "logs:nginx"}) {
		t.Error(got)
	}
	// Stand-ins that record how they were started.
	dir := t.TempDir()
	for _, name := range []string{"systemctl", "journalctl"} {
		os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho \"$0 $*\" >> "+dir+"/ran\necho \"password=hunter2222 ok\"\n"), 0o755)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, bad := range []string{"", "ports", "processes", "rm -rf /", "service", "service:sshd", "service:nginx; id", "logs:--file=/etc/shadow", "logs:nginx ", "disk:x"} {
		if out, err := p.runCheck(t.Context(), bad); err == nil || out != "" {
			t.Errorf("ran %q: %q", bad, out)
		}
	}
	if _, err := os.Stat(dir + "/ran"); err == nil {
		t.Error("a refused check started a program")
	}
	for _, good := range []string{"service:nginx", "logs:nginx"} {
		if out, err := p.runCheck(t.Context(), good); err != nil || !strings.Contains(out, "ok") || strings.Contains(out, "hunter2222") {
			t.Error(good, out, err)
		}
	}
}

func TestChecks(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs /proc")
	}
	p := policy{Checks: []string{"disk", "processes", "ports"}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	for name, want := range map[string]string{"disk": "/ ", "processes": "Most memory", "ports": port} {
		out, err := p.runCheck(t.Context(), name)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		t.Log(out)
	}
	if got, ok := parseStat("42 (a) (b) c) S 1 1 1 0 -1 0 0 0 0 0 7 5 0 0 20 0 1 0 100 1000 3 0"); !ok || got.name != "a) (b) c" || got.ticks != 12 || got.memory != 3*uint64(os.Getpagesize()) {
		t.Errorf("%+v", got)
	}
	if ip, n, ok := parseHexAddress("0000000000000000FFFF00000100007F:1F90"); !ok || ip.String() != "127.0.0.1" || n != 8080 {
		t.Error(ip, n, ok)
	}
	if got := cleanOutput("a\x1b[31mb\npassword=" + strings.Repeat("x", 3*checkOutput)); strings.Contains(got, "xx") || strings.Contains(got, "\x1b") {
		t.Error("output was not cleaned")
	}
}
