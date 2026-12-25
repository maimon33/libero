package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// config is what this agent pulls from the hub.
type config struct {
	Version int             `json:"version"`
	Job     string          `json:"job"`
	Options json.RawMessage `json:"options"`
	Model   string          `json:"model"` // empty: no AI. The hub enforces the model and the credit.
	Secrets []struct {
		Name   string `json:"name"`
		Sealed string `json:"sealed"`
	} `json:"secrets"`
}

// manager runs the assigned job. The job keeps running while the hub is away.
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
	jobChanged := m.loaded && (cfg.Job != m.cfg.Job || string(cfg.Options) != string(m.cfg.Options))
	m.stop()
	if jobChanged {
		m.issues.resolveIf(func(*issue) bool { return true })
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
	work, err := newJob(cfg.Job, cfg.Options, m.policy)
	switch {
	case err != nil:
		m.job = "refused: " + err.Error()
	case work == nil:
		m.job = "none"
	default:
		m.job = cfg.Job
		wg.Go(func() { work(jobCtx, m.issues) })
	}
	if cfg.Model != "" && m.policy.Model {
		wg.Go(func() { m.explainer(jobCtx) })
	}
	m.job += problem
	log.Printf("config %d: job %s, model %q, %d secrets", cfg.Version, m.job, cfg.Model, len(m.secrets))
}

func (m *manager) status() status {
	s := collect()
	m.mu.Lock()
	defer m.mu.Unlock()
	s.Job, s.ConfigVersion = m.job, m.cfg.Version
	return s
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
		text, err := m.id.askModel(ctx, explainPrompt, fmt.Sprintf("<issue>\n%s\n%s\n</issue>", i.Title, i.Detail))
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
