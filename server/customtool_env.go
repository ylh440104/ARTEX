package server

import (
	"os"
	"strings"
)

// customToolEnv builds the child environment: a short allowlist from the server
// process plus the session's proxy settings and the caller's TOOL_* params.
// Secrets never reach a custom tool.
func customToolEnv(sessionEnv []string) []string {
	keep := map[string]bool{
		"PATH": true, "LANG": true, "LANGUAGE": true, "LC_ALL": true, "LC_CTYPE": true,
		"TZ": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	}
	out := make([]string, 0, len(sessionEnv)+8)
	seen := make(map[string]bool, len(sessionEnv)+8)
	add := func(k, v string) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, k+"="+v)
	}
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 || !keep[kv[:i]] {
			continue
		}
		add(kv[:i], kv[i+1:])
	}
	if !seen["PATH"] {
		add("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin")
	}
	add("HOME", "/tmp")
	add("TMPDIR", "/tmp")
	for _, kv := range sessionEnv {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		k := kv[:i]
		// Session env is the recording proxy (proxy vars + CA path); keep just
		// those, never an arbitrary injector such as LD_PRELOAD or PYTHONPATH.
		switch k {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "no_proxy", "all_proxy",
			"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE":
			add(k, kv[i+1:])
		}
	}
	return out
}
