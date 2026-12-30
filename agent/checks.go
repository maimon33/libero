package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

const (
	checkWait   = 10 * time.Second
	checkOutput = 16_000 // characters
)

// checkRequest is the hub asking for one of the read-only checks that this machine allows.
type checkRequest struct {
	ID    int64  `json:"id"`
	Check string `json:"check"`
}

// checks lists what the policy allows, by exact name, such as "disk" or "service:nginx". The hub
// gets this list, and a request must match an entry. There is no way to send a command.
func (p policy) checks() []string {
	out := []string{}
	for _, name := range checkNames {
		if !slices.Contains(p.Checks, name) {
			continue
		}
		if name != "service" && name != "logs" {
			out = append(out, name)
			continue
		}
		for _, unit := range p.LogUnits {
			if unit != "" && !strings.HasPrefix(unit, "-") {
				out = append(out, name+":"+unit)
			}
		}
	}
	return out
}

func (p policy) runCheck(ctx context.Context, name string) (string, error) {
	if !slices.Contains(p.checks(), name) {
		return "", errors.New("this machine's policy does not allow this check")
	}
	ctx, done := context.WithTimeout(ctx, checkWait)
	defer done()
	kind, unit, _ := strings.Cut(name, ":")
	text, err := doCheck(ctx, kind, unit)
	return cleanOutput(text), err
}

// cleanOutput removes secrets before it shortens, so that half a secret can't slip through.
func cleanOutput(text string) string {
	text = strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	return clip(redact(strings.TrimSpace(text)), checkOutput)
}

func table(rows [][]string) string {
	var out strings.Builder
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	w.Flush()
	return out.String()
}

// answerChecks runs one check at a time until the connection ends.
func (m *manager) answerChecks(ctx context.Context, requests <-chan []byte, reply func(any) error) {
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-requests:
			var r checkRequest
			if json.Unmarshal(data, &r) != nil {
				continue
			}
			text, err := m.policy.runCheck(ctx, r.Check)
			if err != nil {
				text = strings.TrimSpace(text + "\n" + clip(redact(err.Error()), 300))
			}
			log.Printf("the hub asked for the %q check, ok: %t", clip(r.Check, 120), err == nil)
			if reply(map[string]any{"v": 1, "type": "check_result", "id": r.ID, "ok": err == nil, "output": text}) != nil {
				return
			}
		}
	}
}
