package main

import "regexp"

// These catch common secrets in log lines before a line leaves the machine. They can't catch
// everything, so the policy file should list only logs that are safe to share.
var redactions = []struct {
	find *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----.*`), "[redacted key]"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 [redacted]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), "[redacted token]"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`), "[redacted key]"},
	{regexp.MustCompile(`\b(sk-|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abprs]-)[A-Za-z0-9_-]{8,}`), "[redacted key]"},
	{regexp.MustCompile(`([a-z][a-z0-9+.-]*://[^\s:/@]*):[^\s@]+@`), "$1:[redacted]@"},
	{regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|credential)[a-z0-9_.-]*["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`), "${1}[redacted]"},
}

func redact(text string) string {
	for _, r := range redactions {
		text = r.find.ReplaceAllString(text, r.with)
	}
	return text
}
