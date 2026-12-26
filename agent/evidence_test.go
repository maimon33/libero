package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestEvidenceHoldsNoSecrets(t *testing.T) {
	issues := newIssueStore(t.TempDir())
	m := matcher{patterns: nil}
	var last recent
	m.line("app", "password=hunter2", &last, issues)
	m.line("app", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", &last, issues)
	for range 20 {
		m.line("app", "all is well", &last, issues)
	}
	if len(last) != before+1 {
		t.Error("kept ", len(last))
	}
	e := facts("Image", "x", "Empty", "", "Token", "token=abcdefgh")
	e.Lines = []string{"password=hunter2", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", "plain error"}
	got := e.clean().String()
	for _, secret := range []string{"hunter2", "MIIEvQ", "abcdefgh", "Empty"} {
		if strings.Contains(got, secret) {
			t.Errorf("%s in %s", secret, got)
		}
	}
	if !strings.Contains(got, "plain error") || !strings.Contains(got, "Image: x") {
		t.Error(got)
	}
}

func TestMatchComesWithTheLinesBefore(t *testing.T) {
	issues := newIssueStore(t.TempDir())
	job, err := logsJob([]byte(`{"units":["x"]}`), policy{Jobs: []string{"logs"}, LogUnits: []string{"x"}})
	if job == nil || err != nil {
		t.Fatal(err)
	}
	m := matcher{patterns: exampleErrors(t)}
	var last recent
	for _, l := range []string{"starting", "opening db", "error: refused"} {
		m.line("app", l, &last, issues)
	}
	list, _ := issues.list()
	if len(list) != 1 || strings.Join(list[0].Evidence.Lines, "|") != "starting|opening db|error: refused" {
		t.Errorf("%+v", list)
	}
}

// The hub closes a connection that sends too much, so evidence gives way.
func TestIssuesFitInOneMessage(t *testing.T) {
	issues := newIssueStore(t.TempDir())
	for i := range maxIssues {
		e := facts("n", strings.Repeat("e", 300))
		for range 20 {
			e.Lines = append(e.Lines, strings.Repeat("u ", 140))
		}
		issues.set("k"+string(rune('a'+i))+strings.Repeat("k", 200), strings.Repeat("o", 200), strings.Repeat("a", 500), e)
		issues.explain("k"+string(rune('a'+i))+strings.Repeat("k", 200), strings.Repeat("a", 1500))
	}
	list, _ := issues.list()
	data, _ := json.Marshal(fit(list))
	if len(list) != maxIssues || len(data) > issuesSize {
		t.Error(len(list), len(data))
	}
	kept := 0
	for _, i := range list {
		if i.Evidence != nil {
			kept++
		}
	}
	if kept == 0 || kept == maxIssues {
		t.Error("evidence kept for ", kept)
	}
	if again, _ := issues.list(); again[0].Evidence == nil {
		t.Error("the agent forgot its own evidence")
	}
}

func TestContainerEvidence(t *testing.T) {
	stop := time.Date(2026, 12, 12, 2, 24, 55, 0, time.UTC)
	c := container{Id: strings.Repeat("a", 64), Names: []string{"/platform-kubeman"}, Image: "kubeman", Status: "Exited (137) 2 weeks ago", Created: stop.Add(-time.Hour * 900).Unix(),
		Labels: map[string]string{"com.docker.compose.project.working_dir": "/opt/platform", "secret": "hunter2"}}
	var f containerFacts
	f.State.FinishedAt = stop
	got := containerEvidence(c, &f, stop, []container{c, {Id: "b", Names: []string{"/kubeman-gateway"}, Created: stop.Add(time.Second).Unix()}, {Id: "c", Names: []string{"/other"}, Created: stop.Add(time.Hour).Unix()}}).String()
	for _, want := range []string{"Out of memory: no", "Restart policy: no", "Compose folder: /opt/platform", "of the stop: kubeman-gateway", "Stopped: 2026-12-12 02:24:55 UTC"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "other") {
		t.Error(got)
	}
}

func exampleErrors(t *testing.T) []*regexp.Regexp {
	t.Helper()
	return []*regexp.Regexp{regexp.MustCompile(fallback)}
}
