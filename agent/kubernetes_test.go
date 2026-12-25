package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func fakeKube(t *testing.T, h http.HandlerFunc) *kube {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Error("no token")
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	file := t.TempDir() + "/token"
	os.WriteFile(file, []byte("tok\n"), 0o600)
	return &kube{srv.URL, "libero", file, srv.Client()}
}

func TestKubernetesJob(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	owned := func(name, extra string) string {
		return `{"metadata":{"name":"` + name + `","namespace":"shop","creationTimestamp":"2026-12-25T10:00:00Z","labels":{"pod-template-hash":"7d9f"},
			"ownerReferences":[{"kind":"ReplicaSet","name":"api-7d9f"}]},"status":` + extra + `}`
	}
	crash := `{"phase":"Running","containerStatuses":[{"name":"app","restartCount":7,"state":{"waiting":{"reason":"CrashLoopBackOff"}},
		"lastState":{"terminated":{"reason":"Error","exitCode":1,"finishedAt":"2026-12-25T11:59:00Z"}}}]}`
	fine := `{"phase":"Running","containerStatuses":[{"name":"app","state":{"running":{}}}]}`
	pods, node, status := []string{owned("api-7d9f-a", crash), owned("api-7d9f-b", crash)}, "False", 200
	k := fakeKube(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("the job must only read: ", r.Method)
		}
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/nodes":
			io.WriteString(w, `{"items":[{"metadata":{"name":"n1"},"status":{"conditions":[{"type":"Ready","status":"`+node+`","message":"kubelet stopped"},{"type":"DiskPressure","status":"False"}]}}]}`)
		case r.URL.Query().Get("continue") == "" && len(pods) > 1: // two pages
			io.WriteString(w, `{"metadata":{"continue":"p2"},"items":[`+pods[0]+`]}`)
		default:
			io.WriteString(w, `{"metadata":{},"items":[`+pods[len(pods)-1]+`]}`)
		}
	})
	issues, seen := newIssueStore(t.TempDir()), map[string]time.Time{}
	keys := func(at time.Time, ns ...string) string {
		k.check(t.Context(), ns, seen, issues, at)
		list, _ := issues.list()
		var out []string
		for _, i := range list {
			out = append(out, i.Key)
		}
		return strings.Join(out, ", ")
	}
	want := func(got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
	both := "k8s:node/n1:Ready, k8s:shop/api:keeps crashing"
	want(keys(now), both) // two broken copies, one issue
	list, _ := issues.list()
	if d := list[1].Detail; !strings.Contains(d, "Restarts: 7. Last exit: Error, code 1") {
		t.Error(d)
	}
	pods, node = []string{owned("api-7d9f-a", fine)}, "True"
	want(keys(now.Add(time.Minute)), both) // may be between crashes
	status = 403
	want(keys(now.Add(20*time.Minute)), "k8s, "+both) // can't see, so nothing is resolved
	status = 200
	want(keys(now.Add(21*time.Minute)), "")

	pods = []string{owned("x", `{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","message":"0/3 nodes are available"}]}`)}
	node = "False"
	want(keys(now.Add(22*time.Minute), "shop"), "k8s:shop/api:can't be scheduled") // one namespace: no nodes
	for _, c := range []struct{ status, title string }{
		{`{"phase":"Pending","containerStatuses":[{"name":"a","state":{"waiting":{"reason":"ImagePullBackOff"}}}]}`, "can't pull its image"},
		{`{"phase":"Running","containerStatuses":[{"name":"a","state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-25T11:55:00Z"}}}]}`, "runs out of memory"},
		{`{"phase":"Running","containerStatuses":[{"name":"a","state":{"running":{}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-25T01:00:00Z"}}}]}`, ""},
		{`{"phase":"Failed","reason":"Evicted"}`, "failed"},
		{`{"phase":"Succeeded"}`, ""},
	} {
		var p kubePod
		if err := json.Unmarshal([]byte(owned("p", c.status)), &p); err != nil {
			t.Fatal(err)
		}
		if title, _ := p.problem(now); title != c.title {
			t.Errorf("%s: got %q, want %q", c.status, title, c.title)
		}
	}
}

func TestKubernetesIdentity(t *testing.T) {
	enrolled := 0
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enrolled++
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"agent_id":"id-1","name":"prod"}`)
	}))
	defer hub.Close()
	secret, canWrite := map[string]string{"code": base64.StdEncoding.EncodeToString([]byte("the-code"))}, false
	k := fakeKube(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/libero/secrets/liberod-identity" {
			t.Error(r.URL.Path)
		}
		if r.Method == "PATCH" {
			if !canWrite {
				w.WriteHeader(403)
				return
			}
			var body struct{ Data map[string]*string }
			json.NewDecoder(r.Body).Decode(&body)
			if r.URL.Query().Get("dryRun") == "" {
				for key, v := range body.Data {
					if v == nil {
						delete(secret, key)
					} else {
						secret[key] = *v
					}
				}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": secret})
	})
	start := func(dir string) error { return k.kubeIdentity(t.Context(), hub.URL, "liberod-identity", dir) }
	if err := start(t.TempDir()); err == nil || enrolled != 0 {
		t.Fatal("used the code although the result can't be saved")
	}
	canWrite = true
	one, two := t.TempDir(), t.TempDir()
	if err := start(one); err != nil {
		t.Fatal(err)
	}
	if secret["code"] != "" || secret["agent.json"] == "" {
		t.Error("the Secret was not updated")
	}
	if err := start(two); err != nil || enrolled != 1 { // the pod was replaced
		t.Fatal(err, enrolled)
	}
	a, errA := loadIdentity(one)
	b, errB := loadIdentity(two)
	if errA != nil || errB != nil || a.fingerprint() != b.fingerprint() {
		t.Error("the new pod has another identity", errA, errB)
	}
}
