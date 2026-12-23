package model

import "time"

// Protocol represents a supported proxy transport protocol.
type Protocol string

const (
	ProtocolVLESS       Protocol = "vless"
	ProtocolHysteria2   Protocol = "hysteria2"
	ProtocolTrojan      Protocol = "trojan"
	ProtocolShadowsocks Protocol = "shadowsocks"
	ProtocolTUIC        Protocol = "tuic"
)

// Node is a normalized proxy server entry parsed from a subscription or raw URI.
type Node struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Provider string            `json:"provider,omitempty"`
	Protocol Protocol          `json:"protocol"`
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	Auth     string            `json:"auth,omitempty"`
	Network  string            `json:"network,omitempty"`
	Security string            `json:"security,omitempty"`
	SNI      string            `json:"sni,omitempty"`
	Params   map[string]string `json:"params,omitempty"`
	RawURI   string            `json:"raw_uri,omitempty"`
}

// CheckStatus represents the outcome of a single diagnostic check.
type CheckStatus string

const (
	StatusOK   CheckStatus = "ok"
	StatusWarn CheckStatus = "warn"
	StatusFail CheckStatus = "fail"
)

// CheckResult describes one step of the network doctor run.
type CheckResult struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Status    CheckStatus   `json:"status"`
	LatencyMS int64         `json:"latency_ms"`
	Detail    string        `json:"detail"`
	Duration  time.Duration `json:"-"`
}

// NetworkInfo captures detected ISP / ASN metadata.
type NetworkInfo struct {
	PublicIP string `json:"public_ip,omitempty"`
	ISP      string `json:"isp,omitempty"`
	ASN      string `json:"asn,omitempty"`
	Country  string `json:"country,omitempty"`
	City     string `json:"city,omitempty"`
}

// DiagnosticReport is the full output of the Network Doctor.
type DiagnosticReport struct {
	Timestamp            time.Time     `json:"timestamp"`
	Network              NetworkInfo   `json:"network"`
	Checks               []CheckResult `json:"checks"`
	RecommendedProtocols []Protocol    `json:"recommended_protocols"`
	Verdict              string        `json:"verdict"`
	Actions              []string      `json:"actions"`
}

// ProbeResult represents a health check result for a proxy node.
type ProbeResult struct {
	Node            Node    `json:"node"`
	Method          string  `json:"method"` // "tunnel" or "tcp"
	Reachable       bool    `json:"reachable"`
	Throttled       bool    `json:"throttled,omitempty"`
	TCPConnectMS    int64   `json:"tcp_connect_ms,omitempty"`
	TLSMS           int64   `json:"tls_ms,omitempty"`
	DownloadMS      int64   `json:"download_ms,omitempty"`
	BytesDownloaded int64   `json:"bytes_downloaded,omitempty"`
	ThroughputKBps  float64 `json:"throughput_kbps,omitempty"`
	Score           int     `json:"score"`
	Error           string  `json:"error,omitempty"`
}
