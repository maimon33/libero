package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	logEvery  = 2 * time.Second
	logBurst  = 1 << 20  // most bytes read from a file at a time
	maxLine   = 64 << 10 // longer lines are cut
	quietTime = time.Hour
	fallback  = `(?i)\b(error|fatal|panic|critical)\b`
)

type matcher struct{ patterns []*regexp.Regexp }

// recent holds the last lines of one log, to show what came before a match.
type recent []string

const before = 10

func (m matcher) line(source, line string, last *recent, issues *issueStore) {
	*last = append((*last)[max(0, len(*last)-before):], line)
	for _, p := range m.patterns {
		if p.MatchString(line) {
			e := facts("Log", source, "Pattern", p.String(), "Seen", when(time.Now()))
			e.Lines = slices.Clone(*last)
			issues.hit("log:"+source+":"+p.String(), "Log match in "+source, line, e)
			return
		}
	}
}

func logsJob(options json.RawMessage, p policy) (jobFunc, error) {
	var o struct {
		Files    []string `json:"files"`
		Units    []string `json:"units"`
		Patterns []string `json:"patterns"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, errors.New("bad options")
	}
	if len(o.Patterns) == 0 {
		o.Patterns = []string{fallback}
	}
	var m matcher
	for _, text := range o.Patterns {
		re, err := regexp.Compile(text) // Go's patterns always run in linear time
		if err != nil {
			return nil, fmt.Errorf("bad pattern %q", text)
		}
		m.patterns = append(m.patterns, re)
	}
	for _, f := range o.Files {
		if real, err := filepath.EvalSymlinks(f); err == nil && !p.allowsFile(real) || err != nil && !p.allowsFile(filepath.Clean(f)) {
			return nil, fmt.Errorf("this machine's policy does not allow %s", f)
		}
	}
	for _, u := range o.Units {
		if !p.allowsUnit(u) || strings.HasPrefix(u, "-") {
			return nil, fmt.Errorf("this machine's policy does not allow the %s service", u)
		}
	}
	return func(ctx context.Context, issues *issueStore) {
		var wg sync.WaitGroup
		for _, f := range o.Files {
			wg.Go(func() { followFile(ctx, f, p, m, issues) })
		}
		for _, u := range o.Units {
			wg.Go(func() { followUnit(ctx, u, m, issues) })
		}
		for wait(ctx, time.Minute) {
			issues.resolveIf(func(i *issue) bool {
				return strings.HasPrefix(i.Key, "log:") && time.Since(i.Last) > quietTime
			})
		}
		wg.Wait()
	}, nil
}

// followFile reads lines added after it starts. It handles rotation and truncation.
func followFile(ctx context.Context, path string, p policy, m matcher, issues *issueStore) {
	var file *os.File
	var offset int64
	var rest []byte // a line whose end isn't written yet
	fromEnd := true
	problem := "logfile:" + path
	var last recent
	defer func() {
		if file != nil {
			file.Close()
		}
	}()
	read := func() error {
		// Checked each time, because a symlink may change later.
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		if !p.allowsFile(real) {
			return errors.New("not allowed by this machine's policy")
		}
		info, err := os.Lstat(real)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("not a regular file")
		}
		if file != nil {
			if old, err := file.Stat(); err != nil || !os.SameFile(old, info) || info.Size() < offset {
				file.Close()
				file = nil
			}
		}
		if file == nil {
			if file, err = os.Open(real); err != nil {
				file = nil
				return err
			}
			offset, rest = 0, nil
			if fromEnd {
				offset = info.Size()
			}
		}
		if info.Size()-offset > logBurst {
			offset, rest = info.Size()-logBurst, nil // too far behind: skip ahead
		}
		buf := make([]byte, info.Size()-offset)
		n, err := file.ReadAt(buf, offset)
		if err != nil && err != io.EOF {
			return err
		}
		offset += int64(n)
		rest = append(rest, buf[:n]...)
		for {
			line, after, found := bytes.Cut(rest, []byte("\n"))
			if !found {
				break
			}
			m.line(path, string(line[:min(len(line), maxLine)]), &last, issues)
			rest = after
		}
		rest = bytes.Clone(rest[:min(len(rest), maxLine)])
		return nil
	}
	for {
		if err := read(); err != nil {
			issues.set(problem, "Can't read log "+path, err.Error())
		} else {
			issues.resolve(problem)
		}
		fromEnd = false // a file that appears later is new, so read it from its start
		if !wait(ctx, logEvery) {
			return
		}
	}
}

// followUnit reads a service's journal. The command is fixed and runs without a shell.
func followUnit(ctx context.Context, unit string, m matcher, issues *issueStore) {
	problem := "unit:" + unit
	var last recent
	for {
		cmd := exec.CommandContext(ctx, "journalctl", "--follow", "--lines=0", "--output=cat", "--unit="+unit)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			healthy := time.AfterFunc(10*time.Second, func() { issues.resolve(problem) })
			r := bufio.NewReaderSize(out, maxLine)
			for {
				line, more, readErr := r.ReadLine()
				if readErr != nil {
					break
				}
				m.line(unit, string(line), &last, issues)
				for more && readErr == nil {
					_, more, readErr = r.ReadLine()
				}
			}
			healthy.Stop()
			if err = cmd.Wait(); err == nil {
				err = errors.New("journalctl stopped")
			}
		}
		if ctx.Err() != nil {
			return
		}
		issues.set(problem, "Can't read the log of "+unit, err.Error())
		if !wait(ctx, 10*time.Second) {
			return
		}
	}
}
