package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"new-vpn/core/internal/model"
)

// SubscriptionSource is a saved subscription link or raw URI bundle.
type SubscriptionSource struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Input     string    `json:"input"`
	NodeCount int       `json:"node_count"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Settings holds user preferences.
type Settings struct {
	MixedPort         int      `json:"mixed_port"`
	SystemProxy       bool     `json:"system_proxy"`
	SplitRussia       bool     `json:"split_russia"`
	ExcludeRUFromAuto bool     `json:"exclude_ru_auto"`
	SelectedNodeID    string   `json:"selected_node_id"` // empty = auto-best
	Preset            string   `json:"preset"`           // balanced | streaming | gaming | stealth
	DirectDomains     []string `json:"direct_domains"`
}

// DefaultSettings returns simple, safe defaults.
func DefaultSettings() Settings {
	return Settings{
		MixedPort:         10808,
		SystemProxy:       true,
		SplitRussia:       true,
		ExcludeRUFromAuto: true,
		SelectedNodeID:    "",
		Preset:            "balanced",
		DirectDomains:     []string{},
	}
}

// AppData is persisted on disk between sessions.
type AppData struct {
	LastNodeID string `json:"last_node_id,omitempty"`
	Subscriptions []SubscriptionSource    `json:"subscriptions"`
	Nodes         []model.Node            `json:"nodes"`
	ProbeResults  []model.ProbeResult     `json:"probe_results"`
	LastDiagnosis *model.DiagnosticReport `json:"last_diagnosis,omitempty"`
	Settings      Settings                `json:"settings"`
}

// Store reads and writes AppData to a local JSON file.
type Store struct {
	path string
}

// NewStore creates a Store at path (or ~/.config/new-vpn/state.json if empty).
func NewStore(path string) (*Store, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".config", "new-vpn", "state.json")
	}
	return &Store{path: path}, nil
}

// Load reads persisted state or returns defaults if the file does not exist.
func (s *Store) Load() (AppData, error) {
	data := AppData{
		Subscriptions: []SubscriptionSource{},
		Nodes:         []model.Node{},
		ProbeResults:  []model.ProbeResult{},
		Settings:      DefaultSettings(),
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return data, nil
		}
		return data, err
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return data, err
	}
	if data.Settings.MixedPort == 0 {
		data.Settings.MixedPort = 10808
	}
	if data.Settings.Preset == "" {
		data.Settings.Preset = "balanced"
	}
	if data.Subscriptions == nil {
		data.Subscriptions = []SubscriptionSource{}
	}
	if data.Nodes == nil {
		data.Nodes = []model.Node{}
	}
	if data.ProbeResults == nil {
		data.ProbeResults = []model.ProbeResult{}
	}
	if data.Settings.DirectDomains == nil {
		data.Settings.DirectDomains = []string{}
	}
	return data, nil
}

// Save persists AppData atomically.
func (s *Store) Save(data AppData) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
