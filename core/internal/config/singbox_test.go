package config

import (
	"context"
	"encoding/json"
	"testing"

	"new-vpn/core/internal/model"
	"new-vpn/core/internal/runner"
)

func TestBuildSingBoxConfigAndValidate(t *testing.T) {
	nodes := []model.Node{
		{
			ID:       "a1b2c3",
			Name:     "DE-Reality",
			Protocol: model.ProtocolVLESS,
			Host:     "1.2.3.4",
			Port:     443,
			Auth:     "11111111-1111-1111-1111-111111111111",
			Security: "reality",
			SNI:      "www.google.com",
			Params:   map[string]string{"pbk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sid": "01", "fp": "chrome"},
		},
		{
			ID:       "d4e5f6",
			Name:     "NL-Hy2",
			Protocol: model.ProtocolHysteria2,
			Host:     "5.6.7.8",
			Port:     8443,
			Auth:     "secret",
			Security: "tls",
			SNI:      "hy.example.com",
		},
	}

	raw, err := BuildSingBoxConfig(nodes, DefaultOptions())
	if err != nil {
		t.Fatalf("BuildSingBoxConfig error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if _, ok := parsed["outbounds"]; !ok {
		t.Fatalf("missing outbounds in generated config")
	}
	if _, ok := parsed["route"]; !ok {
		t.Fatalf("missing route in generated config")
	}

	if _, err := runner.FindSingBox(); err == nil {
		if err := runner.CheckConfig(context.Background(), raw); err != nil {
			t.Fatalf("sing-box check failed for full config: %v", err)
		}

		probeCfg, err := BuildSingleNodeProbeConfig(nodes[0], 18080)
		if err != nil {
			t.Fatalf("BuildSingleNodeProbeConfig error: %v", err)
		}
		if err := runner.CheckConfig(context.Background(), probeCfg); err != nil {
			t.Fatalf("sing-box check failed for probe config: %v", err)
		}

		multiCfg, err := BuildMultiNodeProbeConfig([]MultiProbeEntry{
			{Node: nodes[0], Port: 18081},
			{Node: nodes[1], Port: 18082},
		})
		if err != nil {
			t.Fatalf("BuildMultiNodeProbeConfig error: %v", err)
		}
		if err := runner.CheckConfig(context.Background(), multiCfg); err != nil {
			t.Fatalf("sing-box check failed for multi-node probe config: %v", err)
		}
	}
}

func TestBuildLiveConfigSplitRussiaRules(t *testing.T) {
	nodes := []model.Node{
		{
			ID:       "a1b2c3",
			Name:     "DE-Reality",
			Protocol: model.ProtocolVLESS,
			Host:     "1.2.3.4",
			Port:     443,
			Auth:     "11111111-1111-1111-1111-111111111111",
			Security: "reality",
			SNI:      "www.google.com",
			Params:   map[string]string{"pbk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sid": "01", "fp": "chrome"},
		},
	}

	opts := DefaultOptions()
	opts.DirectDomains = []string{"mybank.local"}
	raw, _, err := BuildLiveConfig(nodes, opts, []int{19001}, "127.0.0.1:19090", "secret")
	if err != nil {
		t.Fatalf("BuildLiveConfig error: %v", err)
	}

	var parsed struct {
		Route struct {
			Final string           `json:"final"`
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if parsed.Route.Final != "proxy" {
		t.Fatalf("expected route.final=proxy, got %q", parsed.Route.Final)
	}

	foundRU := false
	foundCustom := false
	for _, r := range parsed.Route.Rules {
		if r["outbound"] != "direct" {
			continue
		}
		suffixes, ok := r["domain_suffix"].([]any)
		if !ok {
			continue
		}
		set := map[string]bool{}
		for _, s := range suffixes {
			if str, ok := s.(string); ok {
				set[str] = true
			}
		}
		if set[".ru"] && set[".xn--p1ai"] && set["gosuslugi.ru"] && set["sberbank.ru"] {
			foundRU = true
		}
		if set["mybank.local"] {
			foundCustom = true
		}
	}
	if !foundRU {
		t.Fatalf("expected RU direct rule with .ru, .xn--p1ai, gosuslugi.ru, sberbank.ru")
	}
	if !foundCustom {
		t.Fatalf("expected custom DirectDomains direct rule")
	}
}

func TestAndroidConfigDNSAndNoAutoDetectInterface(t *testing.T) {
	t.Setenv("NEWVPN_ANDROID", "1")
	node := model.Node{
		ID:       "a1b2c3",
		Name:     "DE-Reality",
		Protocol: model.ProtocolVLESS,
		Host:     "example.com",
		Port:     443,
		Auth:     "11111111-1111-1111-1111-111111111111",
		Security: "reality",
		SNI:      "www.google.com",
		Params:   map[string]string{"pbk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sid": "01", "fp": "chrome"},
	}

	configs := map[string][]byte{}
	var err error
	if configs["live"], _, err = BuildLiveConfig([]model.Node{node}, DefaultOptions(), []int{19001}, "127.0.0.1:19090", "secret"); err != nil {
		t.Fatalf("BuildLiveConfig: %v", err)
	}
	if configs["multi"], err = BuildMultiNodeProbeConfig([]MultiProbeEntry{{Node: node, Port: 19002}}); err != nil {
		t.Fatalf("BuildMultiNodeProbeConfig: %v", err)
	}
	if configs["single"], err = BuildSingleNodeProbeConfig(node, 19003); err != nil {
		t.Fatalf("BuildSingleNodeProbeConfig: %v", err)
	}

	for name, raw := range configs {
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("%s unmarshal: %v", name, err)
		}
		if _, ok := parsed["dns"]; !ok {
			t.Fatalf("%s: expected dns block on Android", name)
		}
		route, ok := parsed["route"].(map[string]any)
		if !ok {
			t.Fatalf("%s: missing route", name)
		}
		if route["default_domain_resolver"] != "dns-direct" {
			t.Fatalf("%s: expected default_domain_resolver=dns-direct, got %v", name, route["default_domain_resolver"])
		}
		if _, hasAuto := route["auto_detect_interface"]; hasAuto {
			t.Fatalf("%s: auto_detect_interface must be omitted on Android", name)
		}
	}
}
