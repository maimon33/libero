package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// config is what this agent pulls from the hub.
type config struct {
	Version int             `json:"version"`
	Jobs    []jobSpec       `json:"jobs"`
	Job     string          `json:"job"` // from a hub that knows only one job, or a file saved by an older agent
	Options json.RawMessage `json:"options"`
	Model   string          `json:"model"` // empty: no AI. The hub enforces the model and the credit.
	Secrets []struct {
		Name   string `json:"name"`
		Sealed string `json:"sealed"`
	} `json:"secrets"`
}

type jobSpec struct {
	Job     string          `json:"job"`
	Options json.RawMessage `json:"options"`
}

func (c config) all() []jobSpec {
	if c.Jobs == nil && c.Job != "" && c.Job != "none" {
		return []jobSpec{{c.Job, c.Options}}
	}
	return c.Jobs
}

func (c config) has(j jobSpec) bool {
	return slices.ContainsFunc(c.all(), func(o jobSpec) bool { return o.Job == j.Job && string(o.Options) == string(j.Options) })
}

// manager runs the assigned jobs. They keep running while the hub is away.
type manager struct {
	id     identity
	policy policy
	issues *issueStore
	path   string

	mu      sync.Mutex
	cfg     config
	loaded  bool
	job     string // what the page shows
	secrets map[string]string
	stop    func()
	where   *place
}

func newManager(id identity, p policy, dir string) *manager {
	return &manager{id: id, policy: p, issues: newIssueStore(dir), path: filepath.Join(dir, "config.json"), job: "none", stop: func() {}}
}

// restore starts the last known job, for when the machine starts while the hub is away.
// The saved file holds secrets only in sealed form.
func (m *manager) restore(ctx context.Context) {
	if data, err := os.ReadFile(m.path); err == nil {
		m.apply(ctx, data)
	}
}

func (m *manager) apply(ctx context.Context, data []byte) {
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Print("ignored a bad config from the hub")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loaded && cfg.Version == m.cfg.Version {
		return
	}
	m.stop()
	if m.loaded {
		// Only jobs that changed start over. The others keep their open issues.
		same := map[string]bool{}
		for _, j := range cfg.all() {
			same[j.Job] = m.cfg.has(j)
		}
		m.issues.resolveIf(func(i *issue) bool { return !same[jobOf(i.Key)] })
	}
	m.cfg, m.loaded = cfg, true
	if err := writePrivate(m.path, data); err != nil {
		log.Print("can't save the config: ", err)
	}

	// Kept in memory only. Jobs that need a secret will read it here.
	m.secrets = map[string]string{}
	problem := ""
	for _, s := range cfg.Secrets {
		text, err := m.id.openSecret(s.Name, s.Sealed)
		if err != nil {
			problem = "; " + err.Error()
			continue
		}
		m.secrets[s.Name] = text
	}

	jobCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	m.stop = func() { cancel(); wg.Wait() }
	var running, refused []string
	for _, j := range cfg.all() {
		work, err := newJob(j.Job, j.Options, m.policy)
		if err != nil {
			refused = append(refused, "refused: "+err.Error())
		} else if work != nil {
			running = append(running, j.Job)
			wg.Go(func() { work(jobCtx, m.issues) })
		}
	}
	if len(running) > 0 {
		refused = append([]string{strings.Join(running, ", ")}, refused...)
	}
	m.job = cmp.Or(strings.Join(refused, "; "), "none")
	if cfg.Model != "" && m.policy.Model {
		wg.Go(func() { m.explainer(jobCtx) })
	}
	m.job += problem
	log.Printf("config %d: job %s, model %q, %d secrets", cfg.Version, m.job, cfg.Model, len(m.secrets))
}

func (m *manager) status() status {
	s := collect()
	s.footprint = measure(filepath.Dir(m.path))
	m.mu.Lock()
	defer m.mu.Unlock()
	s.Job, s.ConfigVersion, s.Checks = m.job, m.cfg.Version, m.policy.checks()
	s.Allows = m.policy.Jobs
	return s
}

// placer finds out where this machine is and what is around it, now and then.
func (m *manager) placer(ctx context.Context) {
	for {
		p := findPlace(ctx, m.policy)
		m.mu.Lock()
		m.where = &p
		m.mu.Unlock()
		if !wait(ctx, placeEvery) {
			return
		}
	}
}

// placeIfNew returns the place as JSON, or nil if the hub was told the same already.
func (m *manager) placeIfNew(told []byte) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.where == nil {
		return nil
	}
	data, err := json.Marshal(m.where)
	if err != nil || bytes.Equal(data, told) {
		return nil
	}
	return data
}

func (m *manager) saver(ctx context.Context) {
	for wait(ctx, 5*time.Second) {
		if err := m.issues.save(); err != nil {
			log.Print("can't save issues: ", err)
		}
	}
}

// explainer asks the model about each new issue once. The model gets no tools, so the worst
// that hostile log text can cause is a wrong explanation.
func (m *manager) explainer(ctx context.Context) {
	for wait(ctx, 5*time.Second) {
		i, ok := m.issues.nextToExplain()
		if !ok {
			continue
		}
		text, err := m.id.askModel(ctx, explainPrompt, fmt.Sprintf("<issue>\n%s\n%s\n%s\n</issue>", i.Title, i.Detail, i.Evidence), i.Key)
		if err != nil {
			if ctx.Err() == nil {
				log.Print(err)
			}
			continue
		}
		m.issues.explain(i.Key, text)
	}
}

// wait returns false when ctx ends.
func wait(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func writePrivate(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
