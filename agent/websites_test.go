package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestWebsitesStayPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.216.34": true, "2606:4700::1111": true, "127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.100.100.200": false, "0.0.0.0": false, "::1": false, "::": false, "fd00::1": false, "fe80::1": false,
		"::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "224.0.0.1": false, "255.255.255.255": false,
	} {
		if isPublic(netip.MustParseAddr(ip)) != want {
			t.Errorf("%s: want public %t", ip, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached a private address") }))
	defer srv.Close()
	local := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	for _, address := range []string{srv.URL, local} {
		if _, err := openSite(t.Context(), siteClient(policy{}, nil), address); !errors.Is(err, errPrivate) {
			t.Error(address, err)
		}
	}
	// An allowed site can't send the agent on to one that isn't.
	hop := httptest.NewServer(http.RedirectHandler(local, http.StatusFound))
	defer hop.Close()
	if _, err := openSite(t.Context(), siteClient(policy{PrivateSites: []string{"127.0.0.1"}}, nil), hop.URL); !errors.Is(err, errPrivate) {
		t.Error("followed a redirect to a private address: ", err)
	}
}

func TestWebsites(t *testing.T) {
	code := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	p := policy{Jobs: []string{"websites"}, PrivateSites: []string{"127.0.0.1"}}
	client, issues, failed := siteClient(p, roots), newIssueStore(t.TempDir()), map[string]int{}
	keys := func(client *http.Client, days float64) string {
		checkSites(t.Context(), client, []string{srv.URL + "/?token=hunter2222"}, days, failed, issues)
		list, _ := issues.list()
		var out []string
		for _, i := range list {
			out = append(out, strings.Join(strings.Split(i.Key, ":")[:2], ":"))
			if strings.Contains(i.Title+i.Detail, "hunter2222") {
				t.Error("shows what follows the ?: ", i)
			}
		}
		return strings.Join(out, ",")
	}
	want := func(step, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %q, want %q", step, got, want)
		}
	}
	want("fine", keys(client, 14), "")
	want("ends soon", keys(client, 1e6), "site:cert")
	want("renewed", keys(client, 14), "")
	code = 503
	want("first failure", keys(client, 14), "")
	want("second failure", keys(client, 14), "site:down")
	code = 200
	want("back", keys(client, 14), "")
	keys(siteClient(p, nil), 14)
	want("certificate nobody trusts", keys(siteClient(p, nil), 14), "site:down")

	for _, bad := range []string{`{}`, `{"urls":[],"cert_days":14}`, `{"urls":["ftp://example.com"],"cert_days":14}`, `{"urls":["https://a:b@example.com"],"cert_days":14}`, `{"urls":["https://example.com"]}`} {
		if _, err := newJob("websites", json.RawMessage(bad), p); err == nil {
			t.Error("accepted ", bad)
		}
	}
}

// Several jobs run together, and changing one leaves the issues of the others alone.
func TestSeveralJobs(t *testing.T) {
	dir := t.TempDir()
	m := newManager(identity{}, policy{Jobs: []string{"system", "websites"}}, dir)
	defer func() { m.stop() }()
	system := `{"job":"system","options":{"disk_pct":100,"mem_pct":100,"load_per_cpu":100}}`
	site := func(days string) string {
		return `{"job":"websites","options":{"urls":["http://127.0.0.1:1/"],"cert_days":` + days + `}}`
	}
	apply := func(version, jobs string) string {
		m.apply(t.Context(), []byte(`{"version":`+version+`,"job":"none","jobs":[`+jobs+`]}`))
		return m.status().Job
	}
	if got := apply("1", system+","+site("14")); got != "system, websites" {
		t.Error(got)
	}
	m.issues.set("system:x", "x", "")
	m.issues.set("site:down:x", "x", "")
	if got := apply("2", system+","+site("20")+`,{"job":"docker","options":{}}`); got != "system, websites; refused: this machine's policy does not allow the docker job" {
		t.Error(got)
	}
	if list, _ := m.issues.list(); len(list) != 1 || list[0].Key != "system:x" {
		t.Error("only the changed job starts over: ", list)
	}
	if got := apply("3", ""); got != "none" {
		t.Error(got)
	}
	if list, _ := m.issues.list(); len(list) != 0 {
		t.Error("left over: ", list)
	}
	m.apply(t.Context(), []byte(`{"version":4,"job":"system","options":{"disk_pct":100,"mem_pct":100,"load_per_cpu":100}}`))
	if got := m.status().Job; got != "system" {
		t.Error("a hub that knows only one job: ", got)
	}
}
