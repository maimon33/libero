package main

import (
	"fmt"
	"io"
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

// A real false alarm: a container that was replaced two weeks ago, long before the agent came.
func TestDockerOldAndDeliberateStops(t *testing.T) {
	type c struct {
		status, facts string // facts "" is an older Docker service, which refuses the question
		state         string
	}
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339Nano) }
	facts := func(oom bool, policy string, d time.Duration, restarts int) string {
		return fmt.Sprintf(`{"RestartCount":%d,"State":{"OOMKilled":%v,"FinishedAt":%q},"HostConfig":{"RestartPolicy":{"Name":%q}}}`, restarts, oom, ago(d), policy)
	}
	day := 24 * time.Hour
	for name, x := range map[string]struct {
		c
		only bool
		want string
	}{
		"replaced long ago":        {c{"Exited (137) 2 weeks ago", facts(false, "no", 14*day, 0), "exited"}, false, ""},
		"old, no facts":            {c{"Exited (137) 2 weeks ago", "", "exited"}, false, ""},
		"old crash":                {c{"Exited (1) 3 days ago", facts(false, "no", 3*day, 0), "exited"}, false, ""},
		"old, but asked for":       {c{"Exited (1) 3 days ago", facts(false, "no", 3*day, 0), "exited"}, true, "stopped with an error"},
		"stopped by hand":          {c{"Exited (137) 2 minutes ago", facts(false, "unless-stopped", time.Minute, 0), "exited"}, false, ""},
		"killed now":               {c{"Exited (137) 2 minutes ago", facts(false, "no", time.Minute, 0), "exited"}, false, "was killed"},
		"out of memory":            {c{"Exited (137) 2 minutes ago", facts(true, "no", time.Minute, 0), "exited"}, false, "ran out of memory"},
		"crashed now":              {c{"Exited (1) 2 minutes ago", facts(false, "always", time.Minute, 0), "exited"}, false, "stopped with an error"},
		"crashed now, no facts":    {c{"Exited (1) About an hour ago", "", "exited"}, false, "stopped with an error"},
		"seen during one restart":  {c{"Restarting (1) 1 second ago", facts(false, "always", 0, 1), "restarting"}, false, ""},
		"restarts again and again": {c{"Restarting (1) 1 second ago", facts(false, "always", 0, 9), "restarting"}, false, "keeps restarting"},
	} {
		id := strings.Repeat("a", 64)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/containers/json":
				fmt.Fprintf(w, `[{"Id":%q,"Names":["/web"],"Image":"x","State":%q,"Status":%q}]`, id, x.state, x.status)
			case r.URL.Path == "/containers/"+id+"/json" && x.facts != "":
				io.WriteString(w, x.facts)
			default:
				http.Error(w, "not allowed", 403)
			}
		}))
		issues := newIssueStore(t.TempDir())
		// v0.3.0 has reported it already, a moment ago.
		issues.set("docker:web:stopped with an error", "Container web stopped with an error", "x")
		var only []string
		if x.only {
			only = []string{"web"}
		}
		checkDocker(t.Context(), srv.Client(), srv.URL, only, issues)
		got := ""
		if list, _ := issues.list(); len(list) > 0 {
			got = strings.TrimPrefix(list[0].Key, "docker:web:")
		}
		if got != x.want {
			t.Errorf("%s: %q, not %q", name, got, x.want)
		}
		srv.Close()
	}
}

// A crash that the agent saw stays open, however long it takes someone to look at it.
func TestDockerCrashStaysOpen(t *testing.T) {
	issues := newIssueStore(t.TempDir())
	issues.set("docker:web:stopped with an error", "t", "d")
	seen := time.Now().Add(-9 * 24 * time.Hour)
	issues.open["docker:web:stopped with an error"].Last = seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			fmt.Fprintf(w, `[{"Id":%q,"Names":["/web"],"State":"exited","Status":"Exited (1) 9 days ago"}]`, strings.Repeat("a", 64))
			return
		}
		fmt.Fprintf(w, `{"State":{"FinishedAt":%q}}`, seen.Add(-time.Minute).UTC().Format(time.RFC3339Nano))
	}))
	defer srv.Close()
	checkDocker(t.Context(), srv.Client(), srv.URL, nil, issues)
	if list, _ := issues.list(); len(list) != 1 {
		t.Error("it was closed")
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
