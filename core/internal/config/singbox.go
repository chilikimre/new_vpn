package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"new-vpn/core/internal/model"
)

// Options configures sing-box config generation.
type Options struct {
	MixedPort         int
	SplitRussia       bool
	ExcludeRUFromAuto bool
	SelectedNodeID    string
	DirectDomains     []string
	LogLevel          string
}

// DefaultOptions returns desktop-friendly local proxy defaults with RU split tunneling enabled.
func DefaultOptions() Options {
	return Options{
		MixedPort:         10808,
		SplitRussia:       true,
		ExcludeRUFromAuto: true,
		LogLevel:          "warn",
	}
}

// IsRussianNode heuristically detects Russian exit nodes by flag or name.
func IsRussianNode(n model.Node) bool {
	name := strings.ToLower(n.Name)
	return strings.Contains(n.Name, "🇷🇺") ||
		strings.Contains(name, "russia") ||
		strings.Contains(name, "россия") ||
		strings.Contains(name, "moscow") ||
		strings.Contains(name, "москва")
}

// BuildSingBoxConfig generates a sing-box 1.11+ JSON config with auto-fallback across providers
// and out-of-the-box split tunneling for Russian services.
func BuildSingBoxConfig(nodes []model.Node, opts Options) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no proxy nodes provided")
	}
	if opts.MixedPort == 0 {
		opts.MixedPort = 10808
	}
	if opts.LogLevel == "" {
		opts.LogLevel = "warn"
	}

	var proxyTags []string
	var autoTags []string
	var outbounds []map[string]any
	selectedTag := "auto-best"

	for i, n := range nodes {
		tag := fmt.Sprintf("node-%d-%s", i+1, n.ID)
		ob, ok := NodeToOutbound(tag, n)
		if !ok {
			continue
		}
		proxyTags = append(proxyTags, tag)
		outbounds = append(outbounds, ob)
		if !opts.ExcludeRUFromAuto || !IsRussianNode(n) {
			autoTags = append(autoTags, tag)
		}
		if opts.SelectedNodeID != "" && n.ID == opts.SelectedNodeID {
			selectedTag = tag
		}
	}

	if len(proxyTags) == 0 {
		return nil, fmt.Errorf("no supported outbound nodes could be converted")
	}
	if len(autoTags) == 0 {
		autoTags = proxyTags
	}

	autoGroup := map[string]any{
		"type":      "urltest",
		"tag":       "auto-best",
		"outbounds": autoTags,
		"url":       "https://www.gstatic.com/generate_204",
		"interval":  "2m",
		"tolerance": 80,
	}
	selectorGroup := map[string]any{
		"type":      "selector",
		"tag":       "proxy",
		"outbounds": append([]string{"auto-best"}, proxyTags...),
		"default":   selectedTag,
	}

	allOutbounds := []map[string]any{
		selectorGroup,
		autoGroup,
	}
	allOutbounds = append(allOutbounds, outbounds...)
	allOutbounds = append(allOutbounds,
		map[string]any{"type": "direct", "tag": "direct"},
	)

	routeRules := []map[string]any{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"ip_is_private": true, "outbound": "direct"},
	}
	if opts.SplitRussia {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": []string{
				".ru", ".рф", ".xn--p1ai", ".su",
				"gosuslugi.ru", "sberbank.ru", "tbank.ru", "tinkoff.ru",
				"vtb.ru", "alfabank.ru", "yandex.ru", "ya.ru",
				"ozon.ru", "wildberries.ru", "vk.com", "kinopoisk.ru",
			},
			"outbound": "direct",
		})
	}
	if len(opts.DirectDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": opts.DirectDomains,
			"outbound":      "direct",
		})
	}

	route := map[string]any{
		"rules": routeRules,
		"final": "proxy",
	}
	if !isAndroidEnv() {
		route["auto_detect_interface"] = true
	}
	cfg := map[string]any{
		"log": map[string]any{
			"level": opts.LogLevel,
		},
		"inbounds":  []map[string]any{mixedInbound(opts.MixedPort)},
		"outbounds": allOutbounds,
		"route":     route,
	}
	if isAndroidEnv() {
		cfg["dns"] = androidLiveDNSConfig()
		route["default_domain_resolver"] = "dns-direct"
	}

	return json.MarshalIndent(cfg, "", "  ")
}

func isAndroidEnv() bool {
	return IsAndroid()
}

// mixedInbound builds a local mixed (HTTP+SOCKS5) inbound, protected by credentials
// whenever NEWVPN_PROXY_USER/NEWVPN_PROXY_PASS are set (Android hardening).
func mixedInbound(port int) map[string]any {
	in := map[string]any{
		"type":        "mixed",
		"tag":         "mixed-in",
		"listen":      "127.0.0.1",
		"listen_port": port,
	}
	ApplyEnvAuth(in)
	return in
}

// probeInbound builds a per-node local mixed inbound used for probing, with the same auth rules.
func probeInbound(tag string, port int) map[string]any {
	in := map[string]any{
		"type":        "mixed",
		"tag":         tag,
		"listen":      "127.0.0.1",
		"listen_port": port,
	}
	ApplyEnvAuth(in)
	return in
}

func androidLiveDNSConfig() map[string]any {
	return map[string]any{
		"servers": []map[string]any{
			{"type": "udp", "tag": "dns-direct", "server": "77.88.8.8"},
			{"type": "udp", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy"},
		},
		"rules": []map[string]any{
			{"domain_suffix": []string{".ru", ".xn--p1ai", ".su"}, "server": "dns-direct"},
		},
		"final": "dns-remote",
	}
}

func androidDirectDNSConfig() map[string]any {
	return map[string]any{
		"servers": []map[string]any{
			{"type": "udp", "tag": "dns-direct", "server": "77.88.8.8"},
		},
		"final": "dns-direct",
	}
}

// MultiProbeEntry maps a single node to its dedicated local mixed port inside a shared sing-box instance.
type MultiProbeEntry struct {
	Node model.Node
	Port int
}

// BuildMultiNodeProbeConfig builds one sing-box JSON config that exposes a separate local mixed
// inbound per node and routes each inbound directly to its corresponding outbound.
// This lets us probe dozens of nodes concurrently using a single sing-box process.
func BuildMultiNodeProbeConfig(entries []MultiProbeEntry) ([]byte, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("no probe entries provided")
	}

	inbounds := make([]map[string]any, 0, len(entries))
	outbounds := make([]map[string]any, 0, len(entries)+1)
	rules := make([]map[string]any, 0, len(entries))

	for i, e := range entries {
		inTag := fmt.Sprintf("probe-in-%d", i)
		outTag := fmt.Sprintf("probe-out-%d", i)
		ob, ok := NodeToOutbound(outTag, e.Node)
		if !ok {
			continue
		}
		inbounds = append(inbounds, probeInbound(inTag, e.Port))
		outbounds = append(outbounds, ob)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}

	if len(inbounds) == 0 {
		return nil, fmt.Errorf("no supported outbound nodes for multi-node probe")
	}

	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	route := map[string]any{
		"rules": rules,
		"final": "direct",
	}
	if !isAndroidEnv() {
		route["auto_detect_interface"] = true
	}
	cfg := map[string]any{
		"log": map[string]any{
			"level": "error",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     route,
	}
	if isAndroidEnv() {
		cfg["dns"] = androidDirectDNSConfig()
		route["default_domain_resolver"] = "dns-direct"
	}

	return json.Marshal(cfg)
}

// BuildSingleNodeProbeConfig creates a minimal sing-box config for end-to-end tunnel probing of one node.
func BuildSingleNodeProbeConfig(node model.Node, listenPort int) ([]byte, error) {
	ob, ok := NodeToOutbound("probe-out", node)
	if !ok {
		return nil, fmt.Errorf("unsupported protocol for probe: %s", node.Protocol)
	}

	route := map[string]any{
		"final": "probe-out",
	}
	if !isAndroidEnv() {
		route["auto_detect_interface"] = true
	}
	cfg := map[string]any{
		"log": map[string]any{
			"level": "error",
		},
		"inbounds": []map[string]any{
			probeInbound("probe-in", listenPort),
		},
		"outbounds": []map[string]any{
			ob,
			{"type": "direct", "tag": "direct"},
		},
		"route": route,
	}
	if isAndroidEnv() {
		cfg["dns"] = androidDirectDNSConfig()
		route["default_domain_resolver"] = "dns-direct"
	}

	return json.Marshal(cfg)
}

// NodeToOutbound converts a parsed model.Node into a sing-box outbound JSON object.
func NodeToOutbound(tag string, n model.Node) (map[string]any, bool) {
	switch n.Protocol {
	case model.ProtocolVLESS:
		ob := map[string]any{
			"type":        "vless",
			"tag":         tag,
			"server":      n.Host,
			"server_port": n.Port,
			"uuid":        n.Auth,
		}
		if flow := n.Params["flow"]; flow != "" {
			ob["flow"] = flow
		}
		if n.Security == "tls" || n.Security == "reality" {
			ob["tls"] = buildTLSConfig(n, n.Security == "reality")
		}
		if tr := buildTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob, true

	case model.ProtocolHysteria2:
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"server":      n.Host,
			"server_port": n.Port,
			"password":    n.Auth,
			"tls":         buildTLSConfig(n, false),
		}
		if obfs := n.Params["obfs"]; obfs != "" && obfs != "none" {
			ob["obfs"] = map[string]any{
				"type":     obfs,
				"password": n.Params["obfs-password"],
			}
		}
		return ob, true

	case model.ProtocolTrojan:
		ob := map[string]any{
			"type":        "trojan",
			"tag":         tag,
			"server":      n.Host,
			"server_port": n.Port,
			"password":    n.Auth,
			"tls":         buildTLSConfig(n, false),
		}
		if tr := buildTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob, true

	case model.ProtocolTUIC:
		parts := strings.SplitN(n.Auth, ":", 2)
		uuid := parts[0]
		pass := ""
		if len(parts) == 2 {
			pass = parts[1]
		}
		ob := map[string]any{
			"type":        "tuic",
			"tag":         tag,
			"server":      n.Host,
			"server_port": n.Port,
			"uuid":        uuid,
			"password":    pass,
			"tls":         buildTLSConfig(n, false),
		}
		if cc := n.Params["congestion_control"]; cc != "" {
			ob["congestion_control"] = cc
		}
		return ob, true

	case model.ProtocolShadowsocks:
		parts := strings.SplitN(n.Auth, ":", 2)
		if len(parts) != 2 {
			return nil, false
		}
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      n.Host,
			"server_port": n.Port,
			"method":      parts[0],
			"password":    parts[1],
		}, true

	default:
		return nil, false
	}
}

func buildTLSConfig(n model.Node, isReality bool) map[string]any {
	sni := n.SNI
	if sni == "" {
		sni = n.Host
	}
	tlsCfg := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if n.Params["insecure"] == "1" || n.Params["allowInsecure"] == "1" || strings.EqualFold(n.Params["insecure"], "true") {
		tlsCfg["insecure"] = true
	}
	if alpn := n.Params["alpn"]; alpn != "" {
		var list []string
		for _, item := range strings.Split(alpn, ",") {
			item = strings.TrimSpace(item)
			if item != "" {
				list = append(list, item)
			}
		}
		if len(list) > 0 {
			tlsCfg["alpn"] = list
		}
	}
	if fp := n.Params["fp"]; fp != "" {
		tlsCfg["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	} else if isReality {
		tlsCfg["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": "chrome",
		}
	}
	if isReality {
		reality := map[string]any{
			"enabled":    true,
			"public_key": n.Params["pbk"],
		}
		if sid := n.Params["sid"]; sid != "" {
			reality["short_id"] = sid
		}
		tlsCfg["reality"] = reality
	}
	return tlsCfg
}

func buildTransport(n model.Node) map[string]any {
	switch strings.ToLower(n.Network) {
	case "ws":
		tr := map[string]any{
			"type": "ws",
		}
		if p := n.Params["path"]; p != "" {
			tr["path"] = p
		}
		if h := n.Params["host"]; h != "" {
			tr["headers"] = map[string]string{"Host": h}
		}
		return tr
	case "grpc":
		tr := map[string]any{
			"type": "grpc",
		}
		if sn := n.Params["serviceName"]; sn != "" {
			tr["service_name"] = sn
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{
			"type": "httpupgrade",
		}
		if p := n.Params["path"]; p != "" {
			tr["path"] = p
		}
		if h := n.Params["host"]; h != "" {
			tr["host"] = h
		}
		return tr
	default:
		return nil
	}
}
