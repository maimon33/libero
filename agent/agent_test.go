package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	for _, line := range []string{
		`login failed password=hunter2222 user=bob`,
		`{"api_key": "hunter2222"}`,
		`DB_PASSWORD: hunter2222`,
		`Authorization: Bearer hunter2222abc`,
		`postgres://app:hunter2222@db/prod`,
		`using sk-hunter2222abcdef`,
		`token eyJhunter2222.hunter2222.hunter2222`,
	} {
		if got := redact(line); strings.Contains(got, "hunter2222") {
			t.Errorf("%q became %q", line, got)
		}
	}
	if got := redact("disk error on /dev/sda1"); got != "disk error on /dev/sda1" {
		t.Errorf("changed a plain line: %q", got)
	}
}

func TestPolicyLimitsTheHub(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.Mkdir(dir+"/ok", 0o755)
	os.WriteFile(dir+"/ok/app.log", nil, 0o644)
	os.WriteFile(dir+"/private", nil, 0o644)
	os.Symlink(dir+"/private", dir+"/ok/link.log")
	p := policy{Jobs: []string{"logs"}, LogFiles: []string{dir + "/ok/*.log"}, LogUnits: []string{"nginx"}}
	try := func(job, options string) bool { _, err := newJob(job, []byte(options), p); return err == nil }
	if !try("logs", `{"files":["`+dir+`/ok/app.log"],"units":["nginx"]}`) {
		t.Error("refused an allowed log")
	}
	for name, options := range map[string]string{
		"other file": `{"files":["/etc/passwd"]}`, "dot dot": `{"files":["` + dir + `/ok/../private"]}`,
		"symlink": `{"files":["` + dir + `/ok/link.log"]}`, "service": `{"units":["sshd"]}`, "pattern": `{"units":["nginx"],"patterns":["("]}`,
	} {
		if try("logs", options) {
			t.Error("allowed: ", name)
		}
	}
	if try("system", `{"disk_pct":90,"mem_pct":90,"load_per_cpu":2}`) || try("docker", `{}`) {
		t.Error("allowed a job that is not in the policy")
	}
}

func TestFollowFile(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	path := dir + "/app.log"
	write := func(text string) {
		f, _ := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		f.WriteString(text)
		f.Close()
	}
	write("error: old line\n")
	p := policy{Jobs: []string{"logs"}, LogFiles: []string{path}}
	job, err := newJob("logs", []byte(`{"files":["`+path+`"]}`), p)
	if err != nil {
		t.Fatal(err)
	}
	issues := newIssueStore(dir)
	go job(t.Context(), issues)
	count := func(want int, detail string) {
		t.Helper()
		for range 60 {
			list, _ := issues.list()
			if len(list) == 1 && list[0].Count == want && strings.Contains(list[0].Detail, detail) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		list, _ := issues.list()
		t.Fatalf("want %d %q, got %+v", want, detail, list)
	}
	time.Sleep(300 * time.Millisecond)
	write("fine\nerror: one\nERR")
	count(1, "one")
	write("OR: two\n")
	count(2, "two")
	os.Rename(path, path+".1")
	write("error: three\n")
	count(3, "three")

	if err := issues.save(); err != nil {
		t.Fatal(err)
	}
	if list, _ := newIssueStore(dir).list(); len(list) != 1 || list[0].Count != 3 {
		t.Error("issues were lost on restart")
	}
}

func TestDocker(t *testing.T) {
	reply := `[{"Names":["/web"],"Image":"nginx","State":"exited","Status":"Exited (1) 2 minutes ago"},
		{"Names":["/db"],"Image":"pg","State":"running","Status":"Up 3 hours (unhealthy)"},
		{"Names":["/stopped"],"Image":"x","State":"exited","Status":"Exited (0) 1 hour ago"},
		{"Names":["/ok"],"Image":"x","State":"running","Status":"Up 3 hours (healthy)"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/containers/json" {
			t.Errorf("unexpected Docker call: %s %s", r.Method, r.URL)
		}
		w.Write([]byte(reply))
	}))
	client, base, err := dockerClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	issues := newIssueStore(t.TempDir())
	keys := func(only ...string) string {
		checkDocker(t.Context(), client, base, only, issues)
		list, _ := issues.list()
		var out []string
		for _, i := range list {
			out = append(out, i.Key)
		}
		return strings.Join(out, ",")
	}
	if got := keys(); got != "docker:db:is failing its health check,docker:web:stopped with an error" {
		t.Error(got)
	}
	if got := keys("web"); got != "docker:web:stopped with an error" {
		t.Error(got)
	}
	reply = `[]`
	if got := keys(); got != "" {
		t.Error("not resolved: ", got)
	}
	srv.Close()
	if got := keys(); got != "docker" {
		t.Error(got)
	}
	for _, bad := range []string{"", "tcp://10.0.0.5:2375", "http://10.0.0.5:2375"} {
		if _, _, err := dockerClient(bad); err == nil {
			t.Error("accepted ", bad)
		}
	}
}

func TestEnrollAtTheWrongAddress(t *testing.T) {
	for _, code := range []int{200, 302, 403} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Location", "https://team.cloudflareaccess.com/")
			w.WriteHeader(code)
		}))
		err := enroll(t.Context(), srv.URL, "code", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "is not the address for agents") {
			t.Error(code, err)
		}
		srv.Close()
	}
}
