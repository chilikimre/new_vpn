package subscription

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"new-vpn/core/internal/model"
)

// NormalizeSubscriptionURL strips common client deep-link wrappers (e.g. happ://add/, v2raytun://import/).
func NormalizeSubscriptionURL(raw string) string {
	s := strings.TrimSpace(raw)
	for _, prefix := range []string{
		"happ://add/",
		"v2raytun://import/",
		"hiddify://import/",
		"hiddify://install-config?url=",
		"streisand://import/",
	} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = s[len(prefix):]
			if unescaped, err := url.QueryUnescape(s); err == nil && (strings.HasPrefix(unescaped, "http://") || strings.HasPrefix(unescaped, "https://")) {
				return unescaped
			}
			return s
		}
	}
	return s
}

// FetchAndParse downloads a subscription URL and parses all supported proxy links.
func FetchAndParse(ctx context.Context, subURL, provider string) ([]model.Node, error) {
	subURL = NormalizeSubscriptionURL(subURL)
	// Try a direct request first so a stale HTTP_PROXY/HTTPS_PROXY (e.g. a closed
	// proxy client on 127.0.0.1:10809) does not break subscription downloads.
	body, err := fetchURL(ctx, subURL, false)
	if err != nil {
		// Fall back to environment proxy if direct access failed and a proxy is configured.
		if envBody, envErr := fetchURL(ctx, subURL, true); envErr == nil {
			body, err = envBody, nil
		} else {
			return nil, err
		}
	}
	return ParsePayload(string(body), provider)
}

func fetchURL(ctx context.Context, subURL string, useEnvProxy bool) ([]byte, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if useEnvProxy {
		tr.Proxy = http.ProxyFromEnvironment
	} else {
		tr.Proxy = nil
	}
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "NewVPN-Core/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read subscription body: %w", err)
	}
	return body, nil
}

// ParsePayload parses either plain newline-separated proxy URIs or a base64-encoded subscription.
func ParsePayload(raw, provider string) ([]model.Node, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, nil
	}

	if !looksLikeURIList(text) {
		if decoded, ok := tryDecodeBase64(text); ok {
			text = decoded
		}
	}

	lines := strings.Split(text, "\n")
	seen := make(map[string]struct{})
	var nodes []model.Node

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node, err := ParseURI(line, provider)
		if err != nil {
			continue
		}
		if _, dup := seen[node.ID]; dup {
			continue
		}
		seen[node.ID] = struct{}{}
		nodes = append(nodes, node)
	}

	return nodes, nil
}

// ParseURI parses a single vless://, hysteria2://, hy2://, trojan://, tuic://, or ss:// URI.
func ParseURI(rawURI, provider string) (model.Node, error) {
	rawURI = strings.TrimSpace(rawURI)
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("invalid URI: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	var proto model.Protocol
	switch scheme {
	case "vless":
		proto = model.ProtocolVLESS
	case "hysteria2", "hy2":
		proto = model.ProtocolHysteria2
	case "trojan":
		proto = model.ProtocolTrojan
	case "tuic":
		proto = model.ProtocolTUIC
	case "ss":
		return parseShadowsocks(rawURI, provider)
	default:
		return model.Node{}, fmt.Errorf("unsupported protocol: %s", scheme)
	}

	host, port, err := splitHostPort(u.Host, defaultPort(proto))
	if err != nil {
		return model.Node{}, err
	}

	query := u.Query()
	params := make(map[string]string, len(query))
	for k, vals := range query {
		if len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if pass, ok := u.User.Password(); ok && pass != "" {
			auth = auth + ":" + pass
		}
	}

	name := strings.TrimSpace(u.Fragment)
	if unescaped, err := url.QueryUnescape(name); err == nil && unescaped != "" {
		name = unescaped
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", proto, host, port)
	}

	security := params["security"]
	if security == "" && (proto == model.ProtocolTrojan || proto == model.ProtocolHysteria2 || proto == model.ProtocolTUIC) {
		security = "tls"
	}

	sni := params["sni"]
	if sni == "" {
		sni = params["peer"]
	}

	network := params["type"]
	if network == "" {
		switch proto {
		case model.ProtocolHysteria2, model.ProtocolTUIC:
			network = "udp"
		default:
			network = "tcp"
		}
	}

	return model.Node{
		ID:       makeNodeID(proto, host, port, auth, sni),
		Name:     name,
		Provider: provider,
		Protocol: proto,
		Host:     host,
		Port:     port,
		Auth:     auth,
		Network:  network,
		Security: security,
		SNI:      sni,
		Params:   params,
		RawURI:   rawURI,
	}, nil
}

func parseShadowsocks(rawURI, provider string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, err
	}

	var auth, hostPort string
	if u.Host != "" && u.User != nil {
		userInfo := u.User.String()
		if decoded, ok := tryDecodeBase64(userInfo); ok && strings.Contains(decoded, ":") {
			auth = decoded
		} else {
			auth = userInfo
		}
		hostPort = u.Host
	} else {
		trimmed := strings.TrimPrefix(rawURI, "ss://")
		if idx := strings.Index(trimmed, "#"); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		decoded, ok := tryDecodeBase64(trimmed)
		if !ok {
			return model.Node{}, fmt.Errorf("invalid shadowsocks URI")
		}
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return model.Node{}, fmt.Errorf("invalid shadowsocks payload")
		}
		auth = decoded[:at]
		hostPort = decoded[at+1:]
	}

	host, port, err := splitHostPort(hostPort, 8388)
	if err != nil {
		return model.Node{}, err
	}

	name := strings.TrimSpace(u.Fragment)
	if unescaped, err := url.QueryUnescape(name); err == nil && unescaped != "" {
		name = unescaped
	}
	if name == "" {
		name = fmt.Sprintf("ss-%s:%d", host, port)
	}

	return model.Node{
		ID:       makeNodeID(model.ProtocolShadowsocks, host, port, auth, ""),
		Name:     name,
		Provider: provider,
		Protocol: model.ProtocolShadowsocks,
		Host:     host,
		Port:     port,
		Auth:     auth,
		Network:  "tcp",
		Security: "none",
		Params:   map[string]string{},
		RawURI:   rawURI,
	}, nil
}

func splitHostPort(hostPort string, fallbackPort int) (string, int, error) {
	if host, portStr, err := net.SplitHostPort(hostPort); err == nil {
		p, convErr := strconv.Atoi(portStr)
		if convErr != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port: %s", portStr)
		}
		return host, p, nil
	}
	if hostPort == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	return hostPort, fallbackPort, nil
}

func defaultPort(p model.Protocol) int {
	switch p {
	case model.ProtocolShadowsocks:
		return 8388
	default:
		return 443
	}
}

func looksLikeURIList(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{"vless://", "hysteria2://", "hy2://", "trojan://", "ss://", "tuic://"} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

func tryDecodeBase64(s string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func makeNodeID(proto model.Protocol, host string, port int, auth, sni string) string {
	h := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%d|%s|%s", proto, host, port, auth, sni)))
	return hex.EncodeToString(h[:6])
}
