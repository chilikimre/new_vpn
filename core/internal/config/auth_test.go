package config

import (
	"encoding/json"
	"strings"
	"testing"

	"new-vpn/core/internal/model"
)

func hasUsers(t *testing.T, raw []byte) bool {
	t.Helper()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, in := range cfg.Inbounds {
		if _, ok := in["users"]; !ok {
			return false
		}
	}
	return len(cfg.Inbounds) > 0
}

// With NEWVPN_PROXY_USER/NEWVPN_PROXY_PASS set (Android), every local inbound must
// require the credentials; without them (desktop) the config must stay password-less.
func TestInboundAuthApplied(t *testing.T) {
	node := model.Node{
		ID:       "n1",
		Name:     "Test 🇳🇱 Node",
		Protocol: model.ProtocolVLESS,
		Server:   "example.com",
		Port:     443,
		UUID:     "uuid-1",
	}
	t.Setenv(EnvProxyUser, "nvuser")
	t.Setenv(EnvProxyPass, "nvpassword123")

	raw, err := BuildSingBoxConfig([]model.Node{node}, DefaultOptions())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !hasUsers(t, raw) {
		t.Errorf("live config: expected users auth on every inbound")
	}
	if !strings.Contains(string(raw), "nvpassword123") {
		t.Errorf("live config: password not embedded")
	}

	// A non-Android run with the same env must behave identically (env drives auth).
	t.Setenv(EnvProxyUser, "")
	t.Setenv(EnvProxyPass, "")
	raw2, err := BuildSingBoxConfig([]model.Node{node}, DefaultOptions())
	if err != nil {
		t.Fatalf("build no-auth: %v", err)
	}
	if strings.Contains(string(raw2), "users") {
		t.Errorf("no-auth config must not contain users block")
	}
}

func TestRedactHidesSecrets(t *testing.T) {
	t.Setenv(EnvProxyUser, "nvuser")
	t.Setenv(EnvProxyPass, "topsecret-proxy-pass")
	if !AuthFromEnv().Enabled() {
		t.Fatal("auth should be enabled")
	}
	out := Redact("bind failed: password topsecret-proxy-pass rejected")
	if strings.Contains(out, "topsecret-proxy-pass") {
		t.Errorf("secret leaked into redacted text: %s", out)
	}
	if !strings.Contains(out, "[redacted]") {
		t.Errorf("expected [redacted] placeholder, got: %s", out)
	}
}
