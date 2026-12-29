package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"

	"new-vpn/core/internal/secret"
)

// Env vars injected by the Android host app. Left unset on desktop, which keeps the
// classic fixed-port (10808), password-less local proxy behaviour.
const (
	EnvAndroid   = "NEWVPN_ANDROID"
	EnvAPIToken  = "NEWVPN_API_TOKEN"
	EnvProxyUser = "NEWVPN_PROXY_USER"
	EnvProxyPass = "NEWVPN_PROXY_PASS"
)

// InboundAuth carries optional credentials applied to every local inbound we generate.
// On Android any app on the device can dial 127.0.0.1, so the local SOCKS/HTTP proxy
// and the control API must refuse strangers.
type InboundAuth struct {
	Username string
	Password string
}

// Enabled reports whether credentials are set and will therefore be enforced.
func (a *InboundAuth) Enabled() bool {
	return a != nil && a.Username != "" && a.Password != ""
}

// Apply adds a "users" entry to a sing-box inbound map when credentials are present.
func (a *InboundAuth) Apply(inbound map[string]any) {
	if !a.Enabled() {
		return
	}
	inbound["users"] = []map[string]any{
		{"username": a.Username, "password": a.Password},
	}
}

// IsAndroid reports whether we are running inside the Android host app.
func IsAndroid() bool {
	return os.Getenv(EnvAndroid) == "1"
}

// AuthFromEnv returns the inbound credentials from the environment (nil on desktop).
// The host app injects them once per process; empty or partial values disable auth.
func AuthFromEnv() *InboundAuth {
	user := strings.TrimSpace(os.Getenv(EnvProxyUser))
	pass := strings.TrimSpace(os.Getenv(EnvProxyPass))
	if user == "" || pass == "" {
		return nil
	}
	secret.Register(pass)
	return &InboundAuth{Username: user, Password: pass}
}

// ApplyEnvAuth protects a single inbound with the process-wide credentials, if any.
func ApplyEnvAuth(inbound map[string]any) {
	AuthFromEnv().Apply(inbound)
}

// APITokenFromEnv returns the per-launch control-API token, or "" when unprotected.
func APITokenFromEnv() string {
	tok := strings.TrimSpace(os.Getenv(EnvAPIToken))
	if tok != "" {
		secret.Register(tok)
	}
	return tok
}

// RegisterSecret records a value that must never reach logs or UI output.
func RegisterSecret(s string) { secret.Register(s) }

// Redact replaces every registered secret in s. Used for subprocess logs and errors.
func Redact(s string) string { return secret.Redact(s) }

// RandomSecret returns url-safe base64 material for tokens and passwords.
// Callers must never write the result to logs, state.json, or stderr.
func RandomSecret(bytes int) string {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}
