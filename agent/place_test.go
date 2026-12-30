//go:build linux

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestNeighborsAndPeers(t *testing.T) {
	got := parseARP(`IP address       HW type     Flags       HW address            Mask     Device
10.0.0.20        0x1         0x2         02:aa:bb:cc:dd:20     *        eth0
10.0.0.3         0x1         0x2         02:aa:bb:cc:dd:03     *        eth0
10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth0
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0
`)
	want := []neighbor{{IP: "10.0.0.3", MAC: "02:aa:bb:cc:dd:03", On: "eth0"}, {IP: "10.0.0.20", MAC: "02:aa:bb:cc:dd:20", On: "eth0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("neighbors: %v", got)
	}
	// Listens on 80. A database at 10.0.0.9:5432 twice, a visitor from 10.0.0.7, one from the internet, and itself.
	peers := parsePeers(`  sl  local_address rem_address   st
   0: 00000000:0050 00000000:0000 0A
   1: 0500000A:D431 0900000A:1538 01
   2: 0500000A:D432 0900000A:1538 01
   3: 0500000A:0050 0700000A:C001 01
   4: 0500000A:0050 08080808:C001 01
   5: 0100007F:1F90 0100007F:C002 01
`)
	if !reflect.DeepEqual(peers, []peer{{"10.0.0.7", 80, "from"}, {"10.0.0.9", 5432, "to"}}) {
		t.Fatalf("peers: %v", peers)
	}
	if g := parseRoute("Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 0000000A 00000000 0001 0 0 0 00FFFFFF\neth0 00000000 0100000A 0003 0 0 100 00000000\n"); g != "10.0.0.1" {
		t.Fatalf("gateway: %q", g)
	}
}

func TestOnlyTheNetworkCheckOpensTheNeighborhood(t *testing.T) {
	if p := findPlace(context.Background(), policy{Checks: []string{"disk"}}); p.Open || p.Neighbors != nil || p.Peers != nil {
		t.Fatalf("said too much: %+v", p)
	}
	if !findPlace(context.Background(), policy{Checks: []string{"network"}}).Open {
		t.Fatal("the policy allows it")
	}
}

func TestCloudMetadata(t *testing.T) {
	var paths []string
	answers := map[string]string{
		"/latest/api/token": "tok", "/latest/dynamic/instance-identity/document": `{"region":"eu-west-1","availabilityZone":"eu-west-1b","instanceId":"i-0123","instanceType":"t3.small","accountId":"1"}`,
		"/latest/meta-data/mac": "02:aa:bb:cc:dd:01", "/latest/meta-data/network/interfaces/macs/02:aa:bb:cc:dd:01/vpc-id": "vpc-1",
		"/computeMetadata/v1/instance/zone": "projects/1/zones/europe-west1-b", "/computeMetadata/v1/instance/name": "web", "/computeMetadata/v1/instance/machine-type": "projects/1/machineTypes/e2-small",
		"/computeMetadata/v1/instance/network-interfaces/0/network": "projects/1/networks/default",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		ok := r.Method == "PUT" || r.Header.Get("X-aws-ec2-metadata-token") == "tok" || r.Header.Get("Metadata-Flavor") == "Google"
		if a := answers[r.URL.Path]; ok && a != "" {
			w.Write([]byte(a))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer func(old string) { metadata = old }(metadata)
	metadata = srv.URL

	var aws, gcp, none place
	aws.cloud(context.Background(), "aws")
	if aws.Zone != "eu-west-1b" || aws.Instance != "i-0123" || aws.Product != "t3.small" || aws.Network != "vpc-1" {
		t.Fatalf("aws: %+v", aws)
	}
	gcp.cloud(context.Background(), "gcp")
	if gcp.Zone != "europe-west1-b" || gcp.Region != "europe-west1" || gcp.Product != "e2-small" || gcp.Network != "projects/1/networks/default" {
		t.Fatalf("gcp: %+v", gcp)
	}
	n := len(paths)
	none.cloud(context.Background(), "")
	if len(paths) != n {
		t.Fatal("asked without a cloud")
	}
	for _, p := range paths {
		if strings.Contains(p, "iam") || strings.Contains(p, "service-accounts") {
			t.Fatalf("read credentials: %s", p)
		}
	}
}
