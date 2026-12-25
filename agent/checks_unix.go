//go:build !windows

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

var checkNames = []string{"disk", "processes", "ports", "service", "logs"}

// doCheck only reads. The two programs it may start have fixed arguments and run without a shell.
func doCheck(ctx context.Context, kind, unit string) (string, error) {
	switch kind {
	case "disk":
		return diskCheck()
	case "processes":
		return processCheck(ctx)
	case "ports":
		return portCheck()
	case "service":
		return output(ctx, "systemctl", "show", "--no-pager",
			"--property=Id,Description,ActiveState,SubState,Result,ActiveEnterTimestamp,NRestarts,MainPID,MemoryCurrent", "--", unit)
	case "logs":
		return output(ctx, "journalctl", "--no-pager", "--quiet", "--lines=100", "--output=short-iso", "--unit="+unit)
	}
	return "", errors.New("unknown check")
}

func output(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err == nil && out.Len() == 0 {
		return "Nothing to show. For logs, the agent may need the systemd-journal group.", nil
	}
	return out.String(), err
}

func table(rows [][]string) string {
	var out strings.Builder
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
	return out.String()
}

func gigabytes(n uint64) string { return fmt.Sprintf("%.1f GB", float64(n)/(1<<30)) }

func diskCheck() (string, error) {
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return "", err
	}
	rows := [][]string{{"MOUNT", "USED", "SIZE", "FULL", "TYPE"}}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 3 || seen[f[0]] {
			continue
		}
		real := strings.HasPrefix(f[0], "/dev/") || f[1] == "/" || slices.Contains([]string{"nfs", "nfs4", "cifs", "zfs"}, f[2])
		if !real || f[2] == "squashfs" || f[2] == "devtmpfs" {
			continue
		}
		mount := strings.NewReplacer(`\040`, " ", `\011`, " ", `\012`, " ", `\134`, `\`).Replace(f[1])
		used, total, ok := diskUse(mount)
		if !ok || total == 0 {
			continue
		}
		seen[f[0]] = true
		rows = append(rows, []string{mount, gigabytes(used), gigabytes(total), fmt.Sprintf("%.0f%%", 100*float64(used)/float64(total)), f[2]})
	}
	return table(rows), nil
}

// diskUse gives the same sum as df: space reserved for root counts as neither used nor free.
func diskUse(path string) (used, total uint64, ok bool) {
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil {
		return 0, 0, false
	}
	size := uint64(fs.Bsize)
	used = (uint64(fs.Blocks) - uint64(fs.Bfree)) * size
	return used, used + uint64(fs.Bavail)*size, true
}

type process struct {
	pid    int
	name   string
	ticks  uint64
	memory uint64
	cpu    float64
}

// processCheck shows names only. Arguments often hold passwords.
func processCheck(ctx context.Context) (string, error) {
	before, start := processes(), time.Now()
	if len(before) == 0 {
		return "", errors.New("can't read the process list")
	}
	if !wait(ctx, time.Second) {
		return "", ctx.Err()
	}
	seconds := time.Since(start).Seconds()
	var list []process
	for pid, p := range processes() {
		if old, ok := before[pid]; ok && p.ticks >= old.ticks {
			p.cpu = float64(p.ticks-old.ticks) / seconds // 100 ticks a second, so this is a percentage of one CPU
		}
		list = append(list, p)
	}
	top := func(title string, by func(a, b process) int) string {
		slices.SortFunc(list, func(a, b process) int { return cmp.Or(by(b, a), cmp.Compare(a.pid, b.pid)) })
		rows := [][]string{{"PID", "CPU", "MEMORY", "NAME"}}
		for _, p := range list[:min(10, len(list))] {
			rows = append(rows, []string{strconv.Itoa(p.pid), fmt.Sprintf("%.0f%%", p.cpu), fmt.Sprintf("%d MB", p.memory>>20), p.name})
		}
		return title + "\n" + table(rows)
	}
	return fmt.Sprintf("%d processes\n\n", len(list)) +
		top("Most CPU (100% is one CPU)", func(a, b process) int { return cmp.Compare(a.cpu, b.cpu) }) + "\n" +
		top("Most memory", func(a, b process) int { return cmp.Compare(a.memory, b.memory) }), nil
}

func processes() map[int]process {
	files, _ := filepath.Glob("/proc/[0-9]*/stat")
	out := map[int]process{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue // it ended
		}
		if p, ok := parseStat(string(data)); ok {
			out[p.pid] = p
		}
	}
	return out
}

// parseStat reads /proc/PID/stat. The name is in brackets and may itself hold brackets and spaces.
func parseStat(text string) (process, bool) {
	open, end := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if open < 1 || end < open {
		return process{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(text[:open]))
	f := strings.Fields(text[end+1:])
	if err != nil || len(f) < 22 {
		return process{}, false
	}
	user, _ := strconv.ParseUint(f[11], 10, 64)
	system, _ := strconv.ParseUint(f[12], 10, 64)
	pages, _ := strconv.ParseUint(f[21], 10, 64)
	return process{pid: pid, name: text[open+1 : end], ticks: user + system, memory: pages * uint64(os.Getpagesize())}, true
}

func portCheck() (string, error) {
	rows := [][]string{{"PORT", "PROTOCOL", "LISTENS ON"}}
	type port struct {
		number         uint16
		proto, address string
	}
	var list []port
	for _, t := range []struct{ file, proto, state string }{{"tcp", "tcp", "0A"}, {"tcp6", "tcp", "0A"}, {"udp", "udp", "07"}, {"udp6", "udp", "07"}} {
		data, err := os.ReadFile("/proc/net/" + t.file)
		if err != nil {
			continue // no IPv6 here, for example
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != t.state {
				continue
			}
			if ip, number, ok := parseHexAddress(f[1]); ok {
				where := ip.String()
				if ip.IsUnspecified() {
					where = "every address"
				} else if ip.IsLoopback() {
					where = "this machine only"
				}
				list = append(list, port{number, t.proto, where})
			}
		}
	}
	slices.SortFunc(list, func(a, b port) int {
		return cmp.Or(cmp.Compare(a.number, b.number), strings.Compare(a.proto, b.proto), strings.Compare(a.address, b.address))
	})
	for _, p := range slices.Compact(list) {
		rows = append(rows, []string{strconv.Itoa(int(p.number)), p.proto, p.address})
	}
	return table(rows), nil
}

// parseHexAddress reads "0100007F:1F90". Each group of four bytes is in reverse order.
func parseHexAddress(text string) (netip.Addr, uint16, bool) {
	host, portText, _ := strings.Cut(text, ":")
	number, err := strconv.ParseUint(portText, 16, 16)
	raw, err2 := hex.DecodeString(host)
	if err != nil || err2 != nil || len(raw)%4 != 0 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	ip, ok := netip.AddrFromSlice(raw)
	return ip.Unmap(), uint16(number), ok
}
