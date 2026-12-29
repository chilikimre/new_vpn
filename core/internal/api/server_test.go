package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"new-vpn/core/internal/service"
	"new-vpn/core/internal/state"
)

func newTestHandler(t *testing.T) http.Handler {
	t.Helper()
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	mgr, err := service.NewManager(store)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	return NewHandler(mgr)
}

// The Android host app injects NEWVPN_API_TOKEN; every /api/* call must then carry
// X-NewVpn-Token, while static assets stay reachable for the WebView shell.
func TestTokenGuard(t *testing.T) {
	t.Setenv("NEWVPN_API_TOKEN", "s3cr3t-token-value")
	h := newTestHandler(t)

	do := func(path, token string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "127.0.0.1:8799"
		if token != "" {
			req.Header.Set("X-NewVpn-Token", token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("/api/state", ""); code != http.StatusForbidden {
		t.Errorf("api without token: want 403, got %d", code)
	}
	if code := do("/api/state", "wrong"); code != http.StatusForbidden {
		t.Errorf("api wrong token: want 403, got %d", code)
	}
	if code := do("/api/state", "s3cr3t-token-value"); code != http.StatusOK {
		t.Errorf("api with token: want 200, got %d", code)
	}
	if code := do("/", ""); code != http.StatusOK {
		t.Errorf("static without token: want 200, got %d", code)
	}
}

// Desktop keeps no token, so the API must stay open on loopback.
func TestTokenGuardDisabled(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Host = "127.0.0.1:8799"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-token mode: want 200, got %d", rec.Code)
	}
}
