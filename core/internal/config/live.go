package config

import (
	"encoding/json"
	"fmt"

	"new-vpn/core/internal/model"
)

// BuildLiveConfig — один sing-box: основной порт через selector "proxy",
// плюс служебный порт на каждый узел для замеров и clash_api для переключения.
func BuildLiveConfig(nodes []model.Node, opts Options, ports []int, api, secret string) ([]byte, map[string]string, error) {
	opts.SelectedNodeID = ""
	raw, err := BuildSingBoxConfig(nodes, opts)
	if err != nil {
		return nil, nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, err
	}
	tags := map[string]string{} // node ID -> outbound tag
	var all []string
	in := cfg["inbounds"].([]any)
	var rules []any
	for i, n := range nodes {
		tag := fmt.Sprintf("node-%d-%s", i+1, n.ID)
		if _, ok := NodeToOutbound(tag, n); !ok {
			continue
		}
		tags[n.ID] = tag
		all = append(all, tag)
		inTag := "probe-" + tag
		in = append(in, map[string]any{"type": "mixed", "tag": inTag, "listen": "127.0.0.1", "listen_port": ports[i]})
		rules = append(rules, map[string]any{"inbound": []string{inTag}, "outbound": tag})
	}
	var out []any
	for _, o := range cfg["outbounds"].([]any) {
		m := o.(map[string]any)
		switch m["tag"] {
		case "auto-best": // выбираем сами, urltest не нужен
			continue
		case "proxy":
			m["outbounds"], m["default"] = all, all[0]
			m["interrupt_exist_connections"] = false
		}
		out = append(out, m)
	}
	route := cfg["route"].(map[string]any)
	route["rules"] = append(rules, route["rules"].([]any)...)
	cfg["inbounds"], cfg["outbounds"] = in, out
	cfg["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": api, "secret": secret}}
	data, err := json.Marshal(cfg)
	return data, tags, err
}
