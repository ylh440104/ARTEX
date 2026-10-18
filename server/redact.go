package server

import "regexp"

var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|bearer)\b"?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;"'&]+)`), "${1}***"},
	{regexp.MustCompile(`(?i)(authorization\s*:\s*)(bearer\s+)?[A-Za-z0-9._~+/=-]{8,}`), "${1}${2}***"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`), "***"},
	{regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{8,}\b`), "***"},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`), "***"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "***"},
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^:/\s]+:)[^@\s]+(@[^\s]*)`), "${1}***${2}"},
}

func redactErr(s string) string {
	if s == "" {
		return s
	}
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}