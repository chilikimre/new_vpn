package config

import (
	"encoding/json"
	"os"
	"sync"
)

// EnvRuntimeFile is set by the Android host app to a path where vpn-doctor publishes
// the ports it actually bound. The file carries no credentials on purpose: the API
// token and the proxy password are injected via env and never written to disk.
const EnvRuntimeFile = "NEWVPN_RUNTIME_FILE"

type runtimeState struct {
	APIPort    int  `json:"api_port"`
	ProxyPort  int  `json:"proxy_port"`
	AuthActive bool `json:"auth_active"`
}

var (
	rtMu     sync.Mutex
	rtCur    runtimeState
	rtLoaded bool
)

// RuntimeFilePath returns the publish target, or "" when not configured (desktop).
func RuntimeFilePath() string {
	return os.Getenv(EnvRuntimeFile)
}

// SetAPIPort records the port the control API bound and republishes the runtime file.
func SetAPIPort(port int) {
	updateRuntime(func(s *runtimeState) { s.APIPort = port })
}

// SetProxyPort records the port the local mixed proxy bound (0 = tunnel down).
func SetProxyPort(port int) {
	updateRuntime(func(s *runtimeState) { s.ProxyPort = port })
}

func updateRuntime(mut func(*runtimeState)) {
	path := RuntimeFilePath()
	if path == "" {
		return
	}
	rtMu.Lock()
	defer rtMu.Unlock()
	if !rtLoaded {
		if data, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(data, &rtCur)
		}
		rtLoaded = true
	}
	mut(&rtCur)
	rtCur.AuthActive = AuthFromEnv().Enabled()
	// A stale file from a previous crash must never be trusted by the host app.
	_ = os.Remove(path)
	data, err := json.Marshal(rtCur)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// RemoveRuntimeFile clears the endpoint file (called on clean shutdown).
func RemoveRuntimeFile() {
	path := RuntimeFilePath()
	if path == "" {
		return
	}
	rtMu.Lock()
	defer rtMu.Unlock()
	_ = os.Remove(path)
	_ = os.Remove(path + ".tmp")
	rtCur = runtimeState{}
	rtLoaded = false
}
