package main

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	placeEvery   = 10 * time.Minute
	maxNeighbors = 100
	maxPeers     = 60
)

// place is where this agent runs and what is around it. All of it is read on this machine, or from the cloud's own
// metadata service. Nothing in the network is scanned or contacted. The neighbors and connections are only filled in
// if the policy allows the network check.
type place struct {
	Kind      string     `json:"kind"`     // such as "Amazon EC2" or "Docker container"
	Product   string     `json:"product"`  // the type of instance or the model
	Region    string     `json:"region"`   //
	Zone      string     `json:"zone"`     //
	Instance  string     `json:"instance"` // the cloud's ID for this machine
	Network   string     `json:"network"`  // the cloud's ID for the network
	Node      string     `json:"node"`     // in Kubernetes
	Addresses []address  `json:"addresses"`
	Gateway   string     `json:"gateway"`
	DNS       []string   `json:"dns"`
	Open      bool       `json:"open"` // the policy lets it say more
	Neighbors []neighbor `json:"neighbors,omitempty"`
	Peers     []peer     `json:"peers,omitempty"`
}

type address struct {
	On  string   `json:"on"`
	MAC string   `json:"mac"`
	IPs []string `json:"ips"`
}

// neighbor is a machine in the same network that this one exchanged packets with lately, or a node of the cluster.
type neighbor struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	On   string `json:"on"`
	Name string `json:"name,omitempty"`
}

// peer is an open connection with a private address. With "to", the port is the other side's, with "from" it is ours.
type peer struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
	Way  string `json:"way"`
}

func findPlace(ctx context.Context, p policy) place {
	w := place{Addresses: addresses(), DNS: []string{}, Open: slices.Contains(p.Checks, "network")}
	w.machine(ctx)
	w.Gateway, w.DNS = gateway(), resolvers()
	if !w.Open {
		return w
	}
	if w.Kind == "Kubernetes" {
		w.Neighbors = nodes(ctx)
	} else {
		w.Neighbors = neighbors()
	}
	w.Peers = peers()
	return w
}

// inner names networks that only exist inside this machine, such as Docker's.
var inner = regexp.MustCompile(`^(lo|docker|br-|veth|virbr|cni|flannel|cali|cilium|lxc|dummy|ifb|podman)`)

// shared are the addresses that providers and VPNs such as Tailscale use inside.
var shared = netip.MustParsePrefix("100.64.0.0/10")

func isInside(ip netip.Addr) bool { return ip.IsPrivate() || shared.Contains(ip) }

// machine fills in what kind of machine this is, and asks the cloud's metadata service for the rest.
func (w *place) machine(ctx context.Context) {
	vendor, product := firmware("sys_vendor"), firmware("product_name")
	cloud := ""
	switch {
	case vendor == "Amazon EC2" || strings.Contains(strings.ToLower(firmware("product_version")), "amazon"):
		w.Kind, w.Product, cloud = "Amazon EC2", product, "aws"
	case vendor == "Google" && strings.HasPrefix(product, "Google"):
		w.Kind, cloud = "Google Cloud", "gcp"
	case firmware("chassis_asset_tag") == "7783-7084-3265-9085-8269-3286-77":
		w.Kind, cloud = "Microsoft Azure", "azure"
	case vendor == "QEMU" || vendor == "VMware, Inc." || vendor == "Xen" || vendor == "innotek GmbH" || strings.HasPrefix(product, "Virtual Machine"):
		w.Kind, w.Product = "Virtual machine", strings.TrimSpace(vendor+" "+product)
	case vendor != "":
		w.Kind, w.Product = vendor, product
	}
	switch {
	case os.Getenv("KUBERNETES_SERVICE_HOST") != "":
		w.Kind, w.Node = "Kubernetes", os.Getenv("NODE_NAME")
	case exists("/.dockerenv"):
		w.Product, w.Kind = "on "+cmp.Or(w.Kind, "an unknown machine"), "Docker container"
	case exists("/run/.containerenv"):
		w.Product, w.Kind = "on "+cmp.Or(w.Kind, "an unknown machine"), "Podman container"
	case w.Kind == "" && exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
		w.Kind = "Windows Subsystem for Linux"
	}
	w.cloud(ctx, cloud)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func firmware(name string) string {
	data, _ := os.ReadFile("/sys/class/dmi/id/" + name)
	return clip(strings.TrimSpace(string(data)), 80)
}

// metadata is the same address in every cloud. It only exists inside the machine.
var metadata = "http://169.254.169.254"

// cloud asks for fixed, harmless values only. The same service also hands out credentials, and those are never read.
func (w *place) cloud(ctx context.Context, name string) {
	switch name {
	case "aws":
		token := ask(ctx, "PUT", "/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", "60")
		if token == "" {
			return
		}
		get := func(path string) string { return ask(ctx, "GET", path, "X-aws-ec2-metadata-token", token) }
		var doc struct{ Region, AvailabilityZone, InstanceID, InstanceType string }
		if json.Unmarshal([]byte(get("/latest/dynamic/instance-identity/document")), &doc) == nil {
			w.Region, w.Zone, w.Instance = doc.Region, doc.AvailabilityZone, doc.InstanceID
			if !strings.HasPrefix(w.Product, "on ") {
				w.Product = doc.InstanceType
			}
		}
		if mac := get("/latest/meta-data/mac"); macShape.MatchString(mac) {
			w.Network = get("/latest/meta-data/network/interfaces/macs/" + mac + "/vpc-id")
		}
	case "gcp":
		get := func(name string) string {
			return ask(ctx, "GET", "/computeMetadata/v1/instance/"+name, "Metadata-Flavor", "Google")
		}
		last := func(v string) string { return v[strings.LastIndexByte(v, '/')+1:] }
		// The network keeps its project, because many have one called "default".
		w.Zone, w.Instance, w.Network = last(get("zone")), get("name"), get("network-interfaces/0/network")
		if i := strings.LastIndexByte(w.Zone, '-'); i > 0 {
			w.Region = w.Zone[:i]
		}
		if !strings.HasPrefix(w.Product, "on ") {
			w.Product = last(get("machine-type"))
		}
	case "azure":
		get := func(name string) string {
			return ask(ctx, "GET", "/metadata/instance/compute/"+name+"?api-version=2021-02-01&format=text", "Metadata", "true")
		}
		w.Region, w.Zone, w.Instance = get("location"), get("zone"), get("name")
		if !strings.HasPrefix(w.Product, "on ") {
			w.Product = get("vmSize")
		}
	}
}

var macShape = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

// ask returns "" if there is no answer. It uses no proxy, because the service is on this machine's own link.
func ask(ctx context.Context, method, path, header, value string) string {
	ctx, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	req, err := http.NewRequestWithContext(ctx, method, metadata+path, nil)
	if err != nil {
		return ""
	}
	req.Header.Set(header, value)
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 8<<10))
	if err != nil || res.StatusCode != http.StatusOK {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// nodes are what a pod has for neighbors. The agent's role may list them.
func nodes(ctx context.Context) []neighbor {
	k, err := inCluster()
	if err != nil {
		return nil
	}
	ctx, done := context.WithTimeout(ctx, 10*time.Second)
	defer done()
	return k.nodeNames(ctx)
}

func (k *kube) nodeNames(ctx context.Context) []neighbor {
	var list struct {
		Items []struct {
			Metadata struct{ Name string }
			Status   struct {
				Addresses []struct{ Type, Address string }
			}
		}
	}
	if k.do(ctx, "GET", "/api/v1/nodes?"+url.Values{"limit": {"100"}}.Encode(), nil, &list) != nil {
		return nil
	}
	var out []neighbor
	for _, n := range list.Items {
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" {
				out = append(out, neighbor{IP: a.Address, On: "cluster", Name: n.Metadata.Name})
				break
			}
		}
	}
	return out
}

// String is the answer to the network check.
func (w place) String() string {
	var b strings.Builder
	line := func(name, value string) {
		if value != "" {
			b.WriteString(name + ": " + value + "\n")
		}
	}
	line("Runs on", strings.TrimSpace(w.Kind+" "+w.Product))
	line("Zone", cmp.Or(w.Zone, w.Region))
	line("Instance", w.Instance)
	line("Network", w.Network)
	line("Node", w.Node)
	line("Gateway", w.Gateway)
	line("DNS", strings.Join(w.DNS, ", "))
	rows := [][]string{{"INTERFACE", "ADDRESS", "MAC"}}
	for _, a := range w.Addresses {
		rows = append(rows, []string{a.On, strings.Join(a.IPs, ", "), a.MAC})
	}
	b.WriteString("\n" + table(rows))
	rows = [][]string{{"NEIGHBOR", "ON", "MAC OR NAME"}}
	for _, n := range w.Neighbors {
		rows = append(rows, []string{n.IP, n.On, cmp.Or(n.Name, n.MAC)})
	}
	b.WriteString("\n" + table(rows))
	rows = [][]string{{"CONNECTED WITH", "PORT", "WHO STARTED IT"}}
	for _, p := range w.Peers {
		who := "this machine"
		if p.Way == "from" {
			who = "the other side"
		}
		rows = append(rows, []string{p.IP, strconv.Itoa(int(p.Port)), who})
	}
	b.WriteString("\n" + table(rows) + "\nOnly private addresses are listed.")
	return b.String()
}
