package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// identity is stored in agent.json, readable only by the agent's own user.
type identity struct {
	Hub     string `json:"hub"` // origin only, such as https://libero-hub.example.workers.dev
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	Seed    []byte `json:"private_key"` // Ed25519: proves who this agent is
	BoxKey  []byte `json:"box_key"`     // X25519: opens secrets sealed for this agent
}

func (id identity) sign(message string) string {
	return b64(ed25519.Sign(ed25519.NewKeyFromSeed(id.Seed), []byte(message)))
}

func (id identity) fingerprint() string {
	private, err := ecdh.X25519().NewPrivateKey(id.BoxKey)
	if err != nil {
		return ""
	}
	public := ed25519.NewKeyFromSeed(id.Seed).Public().(ed25519.PublicKey)
	return fingerprint(b64(public), b64(private.PublicKey().Bytes()))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// hubOrigin accepts HTTPS only, except on this machine for development.
func hubOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", fmt.Errorf("--hub must look like https://libero-hub.example.workers.dev; the page shows yours")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("the hub address must use https")
	}
	return u.Scheme + "://" + u.Host, nil
}

// httpClient refuses redirects, so a code or handshake never goes to another host.
func httpClient() *http.Client {
	return &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func enroll(ctx context.Context, rawHub, code, dir string) error {
	hub, err := hubOrigin(rawHub)
	if err != nil {
		return err
	}
	if code == "" {
		return errors.New("no enrollment code given")
	}
	// Prepare the file first, so a used code is never lost to a bad path.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agent-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	box, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	id := identity{Hub: hub, Seed: private.Seed(), BoxKey: box.Bytes()}
	publicText, boxText := b64(public), b64(box.PublicKey().Bytes())
	body, _ := json.Marshal(map[string]string{
		"code":       code,
		"public_key": publicText,
		"box_key":    boxText,
		"signature":  id.sign("libero-enroll-v2\n" + hub + "\n" + code + "\n" + publicText + "\n" + boxText),
	})
	req, err := http.NewRequestWithContext(ctx, "POST", hub+"/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	// A login page or a bot check answered, not the hub.
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		return fmt.Errorf("%s is not the address for agents (HTTP %d); use the one that the page shows next to the code", hub, res.StatusCode)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the hub refused enrollment (HTTP %d); the code may be used or expired", res.StatusCode)
	}
	var reply struct {
		AgentID string `json:"agent_id"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&reply); err != nil || reply.AgentID == "" {
		return errors.New("unexpected reply from the hub")
	}
	id.AgentID, id.Name = reply.AgentID, reply.Name

	if err := json.NewEncoder(tmp).Encode(id); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil { // Windows can't rename an open file
		return err
	}
	if err := os.Rename(tmp.Name(), identityPath(dir)); err != nil {
		return err
	}
	// Left over from an earlier enrollment, and sealed to the old key.
	os.Remove(filepath.Join(dir, "config.json"))
	os.Remove(filepath.Join(dir, "issues.json"))
	fmt.Printf("Enrolled as %s. Waiting for approval.\nCompare this fingerprint with the one on the page:\n\n  %s\n\n", id.Name, id.fingerprint())
	return nil
}

func identityPath(dir string) string { return filepath.Join(dir, "agent.json") }

func loadIdentity(dir string) (identity, error) {
	var id identity
	path := identityPath(dir)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return id, errors.New("not enrolled yet; run: liberod enroll")
	}
	if err != nil {
		return id, err
	}
	if err := checkPrivate(path, info); err != nil {
		return id, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return id, err
	}
	if err := json.Unmarshal(data, &id); err != nil || len(id.Seed) != ed25519.SeedSize || len(id.BoxKey) != 32 || id.AgentID == "" {
		return id, fmt.Errorf("%s is damaged or from an old version; enroll again", path)
	}
	id.Hub, err = hubOrigin(id.Hub)
	return id, err
}
