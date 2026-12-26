package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	evidenceSize = 2500   // characters for one issue
	issuesSize   = 60_000 // bytes for one message. The hub takes 65,536 characters
)

// evidence is what a report rests on: facts, and lines from a log or a check.
type evidence struct {
	Facts [][2]string `json:"facts,omitempty"`
	Lines []string    `json:"lines,omitempty"`
}

// facts takes names and values in turn. An empty value is left out.
func facts(pairs ...string) *evidence {
	e := &evidence{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			e.Facts = append(e.Facts, [2]string{pairs[i], pairs[i+1]})
		}
	}
	return e
}

// A line inside a private key looks like this, and holds no word that gives it away.
var keyLine = regexp.MustCompile(`^\s*[A-Za-z0-9+/_-]{40,}={0,2}\s*$`)

// clean removes secrets, and then keeps what fits. Of the lines, the last ones matter most.
func (e *evidence) clean() *evidence {
	out, left := &evidence{}, evidenceSize
	for _, f := range e.Facts {
		value := clip(cleanOutput(f[1]), 300)
		if left -= len(f[0]) + len(value); left < 0 {
			break
		}
		out.Facts = append(out.Facts, [2]string{f[0], value})
	}
	for i := len(e.Lines) - 1; i >= 0; i-- {
		line := e.Lines[i]
		if keyLine.MatchString(line) {
			line = "[redacted]"
		}
		line = clip(cleanOutput(line), 300)
		if left -= len(line); left < 0 {
			break
		}
		if line != "" {
			out.Lines = append([]string{line}, out.Lines...)
		}
	}
	if len(out.Facts)+len(out.Lines) == 0 {
		return nil
	}
	return out
}

func (e *evidence) String() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	for _, f := range e.Facts {
		b.WriteString(f[0] + ": " + f[1] + "\n")
	}
	b.WriteString(strings.Join(e.Lines, "\n"))
	return strings.TrimSpace(b.String())
}

// fit leaves out the evidence that would make the message too long. The hub keeps what it already got.
func fit(list []issue) []issue {
	left := issuesSize
	size := func(v any) int { data, _ := json.Marshal(v); return len(data) + 1 }
	for i := range list {
		e := list[i].Evidence
		list[i].Evidence = nil
		left -= size(list[i])
		list[i].Evidence = e
	}
	for i := len(list) - 1; i >= 0; i-- {
		if n := size(list[i].Evidence) + len(`"evidence":,`); list[i].Evidence != nil {
			if n > left {
				list[i].Evidence = nil
				continue
			}
			left -= n
		}
	}
	return list
}
