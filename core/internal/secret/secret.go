// Package secret keeps process-local secrets (API token, proxy password) out of
// logs and UI output. Values are only ever registered in memory, never persisted.
package secret

import (
	"strings"
	"sync"
)

var (
	mu     sync.RWMutex
	known  []string
	needle = "[redacted]"
)

// Register records a value that must never reach logs, errors, or the UI.
// Short values are ignored: they would eat legitimate text.
func Register(s string) {
	if len(s) < 6 {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	for _, k := range known {
		if k == s {
			return
		}
	}
	known = append(known, s)
}

// Redact replaces every registered secret in s.
func Redact(s string) string {
	mu.RLock()
	list := append([]string(nil), known...)
	mu.RUnlock()
	for _, s2 := range list {
		s = strings.ReplaceAll(s, s2, needle)
	}
	return s
}
