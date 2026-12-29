package api

import (
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"

	"new-vpn/core/internal/config"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/service"
	"new-vpn/core/internal/state"
	"new-vpn/core/internal/ui"
)

// NewHandler wires the local JSON API and embedded web UI.
func NewHandler(mgr *service.Manager) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.Snapshot())
	})

	mux.HandleFunc("POST /api/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input string `json:"input"`
			Name  string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Некорректный запрос")
			return
		}
		snap, err := mgr.AddSubscription(r.Context(), req.Input, req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("DELETE /api/subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		snap, err := mgr.RemoveSubscription(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/subscriptions/refresh", func(w http.ResponseWriter, r *http.Request) {
		snap, err := mgr.RefreshSubscriptions(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Probe *bool `json:"probe"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		runProbe := true
		if req.Probe != nil {
			runProbe = *req.Probe
		}
		snap, err := mgr.Connect(r.Context(), runProbe)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/connect/cancel", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.CancelConnect())
	})

	mux.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.Disconnect())
	})

	mux.HandleFunc("POST /api/switch-backup", func(w http.ResponseWriter, r *http.Request) {
		snap, err := mgr.SwitchToBackup(r.Context())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/probe", func(w http.ResponseWriter, r *http.Request) {
		snap, err := mgr.ProbeNodes(r.Context())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/diagnose", func(w http.ResponseWriter, r *http.Request) {
		snap, err := mgr.Diagnose(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var req state.Settings
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "Некорректные настройки")
			return
		}
		snap, err := mgr.UpdateSettings(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"logs": mgr.Logs()})
	})

	staticFS, _ := fs.Sub(ui.Assets, "assets")
	fileServer := http.FileServer(http.FS(staticFS))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "Not found")
			return
		}
		fileServer.ServeHTTP(w, r)
	}))

	return localOnly(tokenGuard(mux))
}

// localOnly не даёт чужим сайтам обращаться к API (CSRF, DNS rebinding).
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		origin := r.Header.Get("Origin")
		if err != nil || (host != "127.0.0.1" && host != "localhost") || (origin != "" && origin != "http://"+r.Host) {
			writeError(w, http.StatusForbidden, "Forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tokenGuard требует X-NewVpn-Token на всех /api/* запросах, когда ядро запущено с
// NEWVPN_API_TOKEN (Android: любое приложение телефона умеет стучаться на 127.0.0.1,
// а заголовки Host/Origin он подделать может). Статика остаётся открытой — её отдаёт
// только наш WebView, а токен UI получает из fragment URL, который на сервер не уходит.
func tokenGuard(next http.Handler) http.Handler {
	token := config.APITokenFromEnv()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("X-NewVpn-Token") != token {
			writeError(w, http.StatusForbidden, "Не авторизовано")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func redact(n *model.Node) { n.Auth, n.RawURI, n.Params = "", "", nil }

func writeJSON(w http.ResponseWriter, status int, payload any) {
	if snap, ok := payload.(service.StatusSnapshot); ok { // секреты в UI не нужны
		for i := range snap.Subscriptions {
			snap.Subscriptions[i].Input = ""
		}
		for i := range snap.Nodes {
			redact(&snap.Nodes[i])
		}
		for i := range snap.ProbeResults {
			redact(&snap.ProbeResults[i].Node)
		}
		payload = snap
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
