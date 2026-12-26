package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const maxIssues = 20 // the hub's limit

type issue struct {
	Key         string    `json:"key"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail"`
	Explanation string    `json:"explanation,omitempty"`
	Count       int       `json:"count"`
	Last        time.Time `json:"last"`
	Evidence    *evidence `json:"evidence,omitempty"`

	tries int
	retry time.Time
}

// issueStore holds the issues that are open now. It survives restarts and time without the hub.
type issueStore struct {
	mu    sync.Mutex
	path  string
	open  map[string]*issue
	rev   int // goes up with each change
	saved int
}

func newIssueStore(dir string) *issueStore {
	s := &issueStore{path: filepath.Join(dir, "issues.json"), open: map[string]*issue{}}
	var list []*issue
	if data, err := os.ReadFile(s.path); err == nil && json.Unmarshal(data, &list) == nil {
		for _, i := range list {
			s.open[i.Key] = i
		}
	}
	return s
}

// set opens an issue for a condition that is true now. Nothing happens if it is already open.
func (s *issueStore) set(key, title, detail string, facts ...*evidence) {
	s.add(key, title, detail, false, facts)
}

func (s *issueStore) isOpen(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open[key] != nil
}

// hit records something that happened, and counts repeats.
func (s *issueStore) hit(key, title, detail string, facts ...*evidence) {
	s.add(key, title, detail, true, facts)
}

func (s *issueStore) add(key, title, detail string, count bool, facts []*evidence) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.open[key]
	if i == nil {
		if len(s.open) >= maxIssues {
			return
		}
		i = &issue{Key: key, Title: clip(redact(title), 200)}
		s.open[key] = i
	} else if !count {
		return
	}
	i.Count++
	i.Detail = clip(redact(detail), 500)
	i.Last = time.Now()
	if len(facts) > 0 && facts[0] != nil {
		i.Evidence = facts[0].clean()
	}
	s.rev++
}

// since says when an issue was opened, or now if it isn't open. Only for issues that are opened with set.
func (s *issueStore) since(key string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.open[key]; i != nil {
		return i.Last
	}
	return time.Now()
}

func (s *issueStore) resolve(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[key] != nil {
		delete(s.open, key)
		s.rev++
	}
}

// resolveIf closes the issues that match.
func (s *issueStore) resolveIf(match func(*issue) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, i := range s.open {
		if match(i) {
			delete(s.open, key)
			s.rev++
		}
	}
}

func (s *issueStore) list() ([]issue, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]issue, 0, len(s.open))
	for _, i := range s.open {
		out = append(out, *i)
	}
	slices.SortFunc(out, func(a, b issue) int { return strings.Compare(a.Key, b.Key) })
	return out, s.rev
}

func (s *issueStore) save() error {
	list, rev := s.list()
	if rev == s.saved {
		return nil
	}
	data, err := json.Marshal(list)
	if err == nil {
		err = writePrivate(s.path, data)
	}
	if err == nil {
		s.saved = rev
	}
	return err
}

// nextToExplain returns an issue that the model hasn't explained, and notes the attempt.
func (s *issueStore) nextToExplain() (issue, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.open {
		if i.Explanation == "" && i.tries < 3 && time.Now().After(i.retry) {
			i.tries++
			i.retry = time.Now().Add(15 * time.Minute)
			return *i, true
		}
	}
	return issue{}, false
}

func (s *issueStore) explain(key, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.open[key]; i != nil {
		i.Explanation = clip(strings.TrimSpace(text), 1500)
		s.rev++
	}
}

// clip shortens text without cutting a character in half.
func clip(text string, max int) string {
	r := []rune(strings.ToValidUTF8(text, "?"))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max-1]) + "…"
}
