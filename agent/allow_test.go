//go:build !windows

package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAllow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(path, []byte(`{"jobs":["system"],"log_units":["ssh"],"model":false}`), 0o644)
	run := func(line string) error { return allow(strings.Fields(line), path, io.Discard) }
	before, _ := os.ReadFile(path)
	for _, bad := range []string{"", "shell", "system logs", "docker", "docker --docker tcp://10.0.0.1:2375", "logs --file etc/x", "logs --file /var/../etc/shadow", "logs --unit --file=/etc/shadow",
		"logs --unit a;id", "checks", "checks rm", "system --unit nginx", "websites --site http://x/", "logs --unit", "logs --root yes"} {
		if run(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused line changed the policy: ", string(after))
	}
	for _, good := range []string{"logs --unit nginx --file /var/log/nginx/*.log", "logs --unit nginx", "websites --site intranet.example.com", "checks disk service", "docker --docker unix:///run/libero-docker/docker.sock"} {
		if err := run(good); err != nil {
			t.Error(good, err)
		}
	}
	p, err := loadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Jobs, []string{"system", "logs", "websites", "docker"}) || !slices.Equal(p.LogUnits, []string{"ssh", "nginx"}) || p.Model ||
		!slices.Equal(p.checks(), []string{"disk", "service:ssh", "service:nginx"}) || p.Docker == "" {
		t.Errorf("%+v", p)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
		t.Error("the agent could not read it: ", info.Mode())
	}
}

func TestDockerProxy(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	docker := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.String())
		if r.URL.Path != "/containers/json" {
			io.WriteString(w, `{"Config":{"Env":["PASSWORD=hunter2"]},"Args":["hunter2"],"State":{"OOMKilled":true,"FinishedAt":"2026-12-12T02:24:55Z"}}`)
			return
		}
		io.WriteString(w, `[]`)
	})}
	go docker.Serve(l)
	defer docker.Close()
	srv := httptest.NewServer(dockerListOnly(sock))
	defer srv.Close()
	ask := func(method, path string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for _, bad := range [][2]string{{"POST", "/containers/create"}, {"POST", "/containers/json"}, {"GET", "/images/json"}, {"GET", "/containers/x/logs"}, {"GET", "/containers/x/json"}, {"GET", "/containers/" + strings.Repeat("a", 64) + "/logs"}, {"POST", "/containers/" + strings.Repeat("a", 64) + "/json"}, {"GET", "/containers/json/../create"}, {"DELETE", "/containers/x"}} {
		if code := ask(bad[0], bad[1]); code != 403 {
			t.Error(bad, code)
		}
	}
	if len(got) != 0 {
		t.Error("reached Docker: ", got)
	}
	// Docker's answer about one container holds its environment. Only the harmless fields may come through.
	res, err := http.Get(srv.URL + "/containers/" + strings.Repeat("a", 64) + "/json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), `"OOMKilled":true`) || strings.Contains(string(body), "hunter2") || strings.Contains(string(body), "Env") {
		t.Error("passed on: ", string(body))
	}
	got = nil
	if code := ask("GET", "/containers/json?all=1&filters=x"); code != 200 || !slices.Equal(got, []string{"GET /containers/json?all=1"}) {
		t.Error(code, got)
	}
}
