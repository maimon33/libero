//go:build !linux

package main

import "net"

// addresses is all that is known on other systems for now: no gateway, neighbors or connections.
func addresses() []address {
	out := []address{}
	links, _ := net.Interfaces()
	for _, l := range links {
		if l.Flags&net.FlagUp == 0 || l.Flags&net.FlagLoopback != 0 {
			continue
		}
		a := address{On: clip(l.Name, 20), MAC: l.HardwareAddr.String(), IPs: []string{}}
		ips, _ := l.Addrs()
		for _, ip := range ips {
			if n, ok := ip.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				a.IPs = append(a.IPs, n.String())
			}
		}
		if len(a.IPs) > 0 {
			out = append(out, a)
		}
	}
	return out[:min(len(out), 20)]
}

func gateway() string       { return "" }
func resolvers() []string   { return []string{} }
func neighbors() []neighbor { return nil }
func peers() []peer         { return nil }
