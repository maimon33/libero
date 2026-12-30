package main

import (
	"cmp"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// addresses reads what Go's net package would ask over netlink, because the service's sandbox doesn't allow netlink.
func addresses() []address {
	out := []address{}
	links, _ := filepath.Glob("/sys/class/net/*")
	v6 := v6Addresses()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err == nil {
		defer syscall.Close(fd)
	}
	for _, link := range links {
		name := filepath.Base(link)
		if inner.MatchString(name) {
			continue
		}
		a := address{On: name, IPs: []string{}}
		if data, err := os.ReadFile(link + "/address"); err == nil {
			if mac := strings.TrimSpace(string(data)); macShape.MatchString(mac) && mac != "00:00:00:00:00:00" {
				a.MAC = mac
			}
		}
		if ip, ok := v4Address(fd, name); ok {
			a.IPs = append(a.IPs, ip)
		}
		a.IPs = append(a.IPs, v6[name]...)
		if len(a.IPs) > 0 {
			out = append(out, a)
		}
	}
	return out[:min(len(out), 20)]
}

// v4Address asks the kernel for an interface's main address.
func v4Address(fd int, name string) (string, bool) {
	get := func(what uintptr) (netip.Addr, bool) {
		var req struct {
			name [syscall.IFNAMSIZ]byte
			data [24]byte // starts with a sockaddr_in: family, port, address
		}
		copy(req.name[:syscall.IFNAMSIZ-1], name)
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), what, uintptr(unsafe.Pointer(&req))); e != 0 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(req.data[4:8])), true
	}
	ip, ok := get(syscall.SIOCGIFADDR)
	mask, ok2 := get(syscall.SIOCGIFNETMASK)
	if !ok || !ok2 {
		return "", false
	}
	bits := 0
	for _, b := range mask.As4() {
		for ; b&0x80 != 0; b <<= 1 {
			bits++
		}
	}
	return netip.PrefixFrom(ip, bits).String(), true
}

func v6Addresses() map[string][]string {
	out := map[string][]string{}
	data, _ := os.ReadFile("/proc/net/if_inet6")
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		bits, err2 := strconv.ParseUint(f[2], 16, 8)
		ip, ok := netip.AddrFromSlice(raw)
		if err != nil || err2 != nil || !ok || ip.IsLinkLocalUnicast() || ip.IsLoopback() || len(out[f[5]]) >= 4 {
			continue
		}
		out[f[5]] = append(out[f[5]], netip.PrefixFrom(ip, int(bits)).String())
	}
	return out
}

func gateway() string {
	data, _ := os.ReadFile("/proc/net/route")
	return parseRoute(string(data))
}

// parseRoute finds the default route: destination and mask are zero, and there is a gateway.
func parseRoute(text string) string {
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if ip, _, ok := parseHexAddress(f[2] + ":0"); ok && !ip.IsUnspecified() {
			return ip.String()
		}
	}
	return ""
}

func resolvers() []string {
	out := []string{}
	data, _ := os.ReadFile("/etc/resolv.conf")
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && len(out) < 5 {
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, ip.WithZone("").String())
			}
		}
	}
	return out
}

func neighbors() []neighbor {
	data, _ := os.ReadFile("/proc/net/arp")
	return parseARP(string(data))
}

// parseARP reads the kernel's list of machines it exchanged packets with. Flag 2 means that the entry is complete.
func parseARP(text string) []neighbor {
	var out []neighbor
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) != 6 {
			continue
		}
		flags, err := strconv.ParseUint(f[2], 0, 32)
		ip, err2 := netip.ParseAddr(f[0])
		if err != nil || err2 != nil || flags&2 == 0 || inner.MatchString(f[5]) || !macShape.MatchString(f[3]) || f[3] == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, neighbor{IP: ip.String(), MAC: f[3], On: f[5]})
	}
	slices.SortFunc(out, func(a, b neighbor) int { return compareIP(a.IP, b.IP) })
	return out[:min(len(out), maxNeighbors)]
}

func peers() []peer {
	v4, _ := os.ReadFile("/proc/net/tcp")
	v6, _ := os.ReadFile("/proc/net/tcp6")
	return parsePeers(string(v4) + string(v6))
}

// parsePeers reads /proc/net/tcp. A connection to a port that this machine listens on came from the other side.
func parsePeers(text string) []peer {
	type conn struct {
		port   uint16
		remote netip.Addr
		rport  uint16
	}
	var open []conn
	listens := map[uint16]bool{}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		_, port, ok := parseHexAddress(f[1])
		remote, rport, ok2 := parseHexAddress(f[2])
		switch {
		case !ok || !ok2:
		case f[3] == "0A":
			listens[port] = true
		case f[3] == "01" && isInside(remote):
			open = append(open, conn{port, remote, rport})
		}
	}
	seen := map[peer]bool{}
	var out []peer
	for _, c := range open {
		p := peer{c.remote.String(), c.rport, "to"}
		if listens[c.port] {
			p.Port, p.Way = c.port, "from"
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b peer) int {
		return cmp.Or(compareIP(a.IP, b.IP), strings.Compare(a.Way, b.Way), cmp.Compare(a.Port, b.Port))
	})
	return out[:min(len(out), maxPeers)]
}

func compareIP(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return x.Compare(y)
}
