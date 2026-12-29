package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"new-vpn/core/internal/config"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/runner"
)

const (
	// DefaultPayloadBytes is 64KB — large enough to trigger TSPU ~16KB mid-stream throttling.
	DefaultPayloadBytes = 65536
	DefaultPayloadURL   = "https://speed.cloudflare.com/__down?bytes=65536"
)

// Progress reports live probe status to the UI.
type Progress struct {
	Stage    string // "ping" | "tunnel" | "background"
	Done     int
	Total    int
	Healthy  int
	BestMS   int64
	BestName string
}

// TunnelOptions configures real end-to-end tunnel probing via sing-box.
type TunnelOptions struct {
	Timeout           time.Duration // per-node tunnel request timeout
	OverallTimeout    time.Duration // hard ceiling for the whole probe run
	StartupTimeout    time.Duration // sing-box startup ceiling
	Concurrency       int
	PayloadURL        string
	TargetBytes       int64
	ExcludeRUFromBest bool
	OnProgress        func(Progress)
}

// DefaultTunnelOptions returns fast, safe defaults for single-process tunnel probing.
func DefaultTunnelOptions() TunnelOptions {
	return TunnelOptions{
		Timeout:        4 * time.Second,
		OverallTimeout: 15 * time.Second,
		StartupTimeout: 5 * time.Second,
		Concurrency:    12,
		PayloadURL:     DefaultPayloadURL,
		TargetBytes:    DefaultPayloadBytes,
	}
}

func normalizeTunnelOptions(opts TunnelOptions) TunnelOptions {
	if opts.Timeout <= 0 {
		opts.Timeout = 4 * time.Second
	}
	if opts.OverallTimeout <= 0 {
		opts.OverallTimeout = 15 * time.Second
	}
	if opts.StartupTimeout <= 0 {
		opts.StartupTimeout = 5 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 12
	}
	if opts.PayloadURL == "" {
		opts.PayloadURL = DefaultPayloadURL
	}
	if opts.TargetBytes <= 0 {
		opts.TargetBytes = DefaultPayloadBytes
	}
	return opts
}

// ProbeFastStart performs a two-phase fast probe designed for 2-4s connection startup:
// 1) Quick parallel TCP/TLS ping across all nodes (max ~2s) to drop dead hosts.
// 2) Single-process sing-box 64KB tunnel check on the top candidates.
// Returns the tunnel-probed results and the remaining nodes for optional background probing.
func ProbeFastStart(ctx context.Context, nodes []model.Node, maxCandidates int, opts TunnelOptions) (probed []model.ProbeResult, remaining []model.Node) {
	opts = normalizeTunnelOptions(opts)
	if len(nodes) == 0 {
		return nil, nil
	}
	if maxCandidates <= 0 {
		maxCandidates = 6
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.OverallTimeout)
	defer cancel()

	// If pool is already small, go straight to single-process tunnel probe.
	if len(nodes) <= maxCandidates {
		return ProbeAllTunnel(runCtx, nodes, opts), nil
	}

	// Phase 1: fast TCP/TLS pre-filter (max 1.8s per node, overall capped at 2.5s).
	pingCtx, pingCancel := context.WithTimeout(runCtx, 2500*time.Millisecond)
	defer pingCancel()

	if opts.OnProgress != nil {
		opts.OnProgress(Progress{Stage: "ping", Done: 0, Total: len(nodes)})
	}
	pingResults := probeAllWithProgress(pingCtx, nodes, 1800*time.Millisecond, 24, func(done int) {
		if opts.OnProgress != nil {
			opts.OnProgress(Progress{Stage: "ping", Done: done, Total: len(nodes)})
		}
	})

	if runCtx.Err() != nil {
		return nil, nodes
	}

	// Select top candidates: prioritize reachable non-RU (if configured), then reachable RU, then fallback.
	var candidates []model.Node
	chosen := make(map[string]struct{}, maxCandidates)

	addCandidate := func(n model.Node) {
		if len(candidates) >= maxCandidates {
			return
		}
		if _, ok := chosen[n.ID]; ok {
			return
		}
		chosen[n.ID] = struct{}{}
		candidates = append(candidates, n)
	}

	for _, r := range pingResults {
		if !r.Reachable {
			continue
		}
		if opts.ExcludeRUFromBest && config.IsRussianNode(r.Node) {
			continue
		}
		addCandidate(r.Node)
	}
	// Fill remaining slots with any other reachable nodes.
	for _, r := range pingResults {
		if r.Reachable {
			addCandidate(r.Node)
		}
	}
	// If TCP/TLS ping couldn't reach anything (e.g. strict firewall), still try first few nodes via tunnel.
	if len(candidates) == 0 {
		for _, n := range nodes {
			addCandidate(n)
		}
	}

	for _, n := range nodes {
		if _, ok := chosen[n.ID]; !ok {
			remaining = append(remaining, n)
		}
	}

	// Phase 2: single-process 64KB tunnel probe on the top candidates.
	probed = ProbeAllTunnel(runCtx, candidates, opts)
	return probed, remaining
}

// ProbeAllTunnel concurrently probes all nodes through a SINGLE shared temporary sing-box process,
// downloading 64KB through each proxy to catch dead/throttled servers without spawning dozens of processes.
func ProbeAllTunnel(ctx context.Context, nodes []model.Node, opts TunnelOptions) []model.ProbeResult {
	opts = normalizeTunnelOptions(opts)
	if len(nodes) == 0 {
		return nil
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.OverallTimeout)
	defer cancel()

	results := make([]model.ProbeResult, len(nodes))
	for i, n := range nodes {
		results[i] = model.ProbeResult{
			Node:   n,
			Method: "tunnel",
		}
	}

	// Filter nodes that can be converted to sing-box outbounds.
	type probeItem struct {
		idx  int
		node model.Node
		port int
	}
	var supported []probeItem
	for i, n := range nodes {
		if _, ok := config.NodeToOutbound("check", n); !ok {
			results[i].Error = fmt.Sprintf("unsupported protocol: %s", n.Protocol)
			continue
		}
		supported = append(supported, probeItem{idx: i, node: n})
	}
	if len(supported) == 0 {
		sortResults(results)
		return results
	}

	// Reserve distinct local ports for all supported nodes in one shot.
	ports, err := runner.FreePorts(len(supported))
	if err != nil {
		for _, item := range supported {
			results[item.idx].Error = fmt.Sprintf("free ports: %v", err)
		}
		sortResults(results)
		return results
	}

	entries := make([]config.MultiProbeEntry, len(supported))
	for i := range supported {
		supported[i].port = ports[i]
		entries[i] = config.MultiProbeEntry{
			Node: supported[i].node,
			Port: supported[i].port,
		}
	}

	cfgBytes, err := config.BuildMultiNodeProbeConfig(entries)
	if err != nil {
		for _, item := range supported {
			results[item.idx].Error = err.Error()
		}
		sortResults(results)
		return results
	}

	// Start ONE sing-box process for all nodes. Wait for the last inbound port too so all listeners are bound.
	inst, err := runner.Start(runCtx, cfgBytes, entries[len(entries)-1].Port, opts.StartupTimeout)
	if err != nil {
		// If one malformed node broke the combined config, fall back to smaller batches/single-node probes.
		if runCtx.Err() == nil && len(supported) > 1 {
			return probeFallbackSplit(runCtx, nodes, opts)
		}
		for _, item := range supported {
			results[item.idx].Error = err.Error()
		}
		sortResults(results)
		return results
	}
	defer inst.Stop()

	var (
		wg       sync.WaitGroup
		progMu   sync.Mutex
		doneCnt  = len(nodes) - len(supported)
		healthy  = 0
		bestMS   int64
		bestName string
	)
	if opts.OnProgress != nil {
		opts.OnProgress(Progress{
			Stage: "tunnel",
			Done:  doneCnt,
			Total: len(nodes),
		})
	}

	sem := make(chan struct{}, opts.Concurrency)
	for _, item := range supported {
		wg.Add(1)
		go func(it probeItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-runCtx.Done():
				results[it.idx].Error = "проверка прервана по таймауту"
				return
			}

			r := probeThroughPort(runCtx, it.node, it.port, opts)
			results[it.idx] = r

			progMu.Lock()
			doneCnt++
			if r.Reachable && !r.Throttled {
				healthy++
				if (!opts.ExcludeRUFromBest || !config.IsRussianNode(r.Node)) && (bestMS == 0 || r.DownloadMS < bestMS) {
					bestMS = r.DownloadMS
					bestName = r.Node.Name
				}
			}
			cb := opts.OnProgress
			p := Progress{
				Stage:    "tunnel",
				Done:     doneCnt,
				Total:    len(nodes),
				Healthy:  healthy,
				BestMS:   bestMS,
				BestName: bestName,
			}
			progMu.Unlock()

			if cb != nil {
				cb(p)
			}
		}(item)
	}
	wg.Wait()

	sortResults(results)
	return results
}

// probeFallbackSplit handles the rare case where one bad node makes the combined sing-box config fail startup.
// It splits the node slice in half so healthy batches still run inside a single sing-box process.
func probeFallbackSplit(ctx context.Context, nodes []model.Node, opts TunnelOptions) []model.ProbeResult {
	mid := len(nodes) / 2
	if mid == 0 {
		return []model.ProbeResult{ProbeNodeTunnel(ctx, nodes[0], opts)}
	}
	left := ProbeAllTunnel(ctx, nodes[:mid], opts)
	right := ProbeAllTunnel(ctx, nodes[mid:], opts)
	all := append(left, right...)
	sortResults(all)
	return all
}

// probeThroughPort downloads TargetBytes via an already-running local mixed proxy port.
func probeThroughPort(ctx context.Context, node model.Node, port int, opts TunnelOptions) model.ProbeResult {
	res := model.ProbeResult{
		Node:   node,
		Method: "tunnel",
	}

	pctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if auth := config.AuthFromEnv(); auth.Enabled() {
		proxyURL.User = url.UserPassword(auth.Username, auth.Password)
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: opts.Timeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: tr,
	}

	req, err := http.NewRequestWithContext(pctx, http.MethodGet, opts.PayloadURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "NewVPN-Probe/0.3")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.DownloadMS = time.Since(start).Milliseconds()
		res.Error = fmt.Sprintf("tunnel request failed: %v", err)
		return res
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.DownloadMS = time.Since(start).Milliseconds()
		res.Error = fmt.Sprintf("unexpected HTTP %d through tunnel", resp.StatusCode)
		return res
	}

	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, opts.TargetBytes))
	elapsed := time.Since(start)
	res.DownloadMS = elapsed.Milliseconds()
	res.BytesDownloaded = n
	if elapsed > 0 && n > 0 {
		res.ThroughputKBps = (float64(n) / 1024.0) / elapsed.Seconds()
	}

	// Catch TSPU / DPI 16KB mid-stream reset or severe stall.
	if readErr != nil || n < opts.TargetBytes/2 {
		if n > 0 && n < opts.TargetBytes/2 {
			res.Throttled = true
			res.Error = fmt.Sprintf("stream cut off at %d bytes (possible DPI/TSPU throttling)", n)
		} else if readErr != nil {
			res.Error = fmt.Sprintf("read error after %d bytes: %v", n, readErr)
		} else {
			res.Error = fmt.Sprintf("short read: %d/%d bytes", n, opts.TargetBytes)
		}
		return res
	}

	res.Reachable = true
	res.Score = scoreTunnel(res.DownloadMS, res.ThroughputKBps, node.Protocol)
	return res
}

// ProbeNodeTunnel starts a temporary sing-box instance for a single node and downloads
// a 64KB payload through the tunnel to verify real usability.
func ProbeNodeTunnel(ctx context.Context, node model.Node, opts TunnelOptions) model.ProbeResult {
	opts = normalizeTunnelOptions(opts)
	res := model.ProbeResult{
		Node:   node,
		Method: "tunnel",
	}

	port, err := runner.FreePort()
	if err != nil {
		res.Error = fmt.Sprintf("free port: %v", err)
		return res
	}

	cfgBytes, err := config.BuildSingleNodeProbeConfig(node, port)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	pctx, cancel := context.WithTimeout(ctx, opts.Timeout+opts.StartupTimeout)
	defer cancel()

	inst, err := runner.Start(pctx, cfgBytes, port, opts.StartupTimeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer inst.Stop()

	return probeThroughPort(pctx, node, port, opts)
}

// ProbeAll concurrently checks all nodes via lightweight TCP/TLS probes and ranks them.
func ProbeAll(ctx context.Context, nodes []model.Node, timeout time.Duration) []model.ProbeResult {
	return probeAllWithProgress(ctx, nodes, timeout, 16, nil)
}

func probeAllWithProgress(ctx context.Context, nodes []model.Node, timeout time.Duration, concurrency int, onDone func(done int)) []model.ProbeResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 16
	}
	results := make([]model.ProbeResult, len(nodes))
	var (
		wg      sync.WaitGroup
		doneMu  sync.Mutex
		doneCnt int
	)
	sem := make(chan struct{}, concurrency)

	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, node model.Node) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = model.ProbeResult{Node: node, Method: "tcp", Error: "cancelled"}
				return
			}
			results[idx] = ProbeNode(ctx, node, timeout)
			if onDone != nil {
				doneMu.Lock()
				doneCnt++
				c := doneCnt
				doneMu.Unlock()
				onDone(c)
			}
		}(i, n)
	}
	wg.Wait()

	sortResults(results)
	return results
}

// ProbeNode measures TCP connect and optional TLS handshake latency to a proxy endpoint.
func ProbeNode(ctx context.Context, node model.Node, timeout time.Duration) model.ProbeResult {
	addr := net.JoinHostPort(node.Host, fmt.Sprintf("%d", node.Port))
	dialer := &net.Dialer{Timeout: timeout}

	if node.Network == "udp" || node.Protocol == model.ProtocolHysteria2 || node.Protocol == model.ProtocolTUIC {
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "udp", addr)
		lat := time.Since(start).Milliseconds()
		if err != nil {
			return model.ProbeResult{Node: node, Method: "tcp", Reachable: false, Error: err.Error()}
		}
		_ = conn.Close()
		return model.ProbeResult{
			Node:         node,
			Method:       "tcp",
			Reachable:    true,
			TCPConnectMS: lat,
			Score:        scoreLatency(lat, 0, node.Protocol),
		}
	}

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return model.ProbeResult{Node: node, Method: "tcp", Reachable: false, Error: err.Error()}
	}
	tcpMS := time.Since(start).Milliseconds()
	defer conn.Close()

	var tlsMS int64
	if node.Security == "tls" {
		sni := node.SNI
		if sni == "" {
			sni = node.Host
		}
		tlsStart := time.Now()
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return model.ProbeResult{
				Node:         node,
				Method:       "tcp",
				Reachable:    false,
				TCPConnectMS: tcpMS,
				Error:        fmt.Sprintf("tls handshake: %v", err),
			}
		}
		tlsMS = time.Since(tlsStart).Milliseconds()
	}

	return model.ProbeResult{
		Node:         node,
		Method:       "tcp",
		Reachable:    true,
		TCPConnectMS: tcpMS,
		TLSMS:        tlsMS,
		Score:        scoreLatency(tcpMS, tlsMS, node.Protocol),
	}
}

// SortResults orders probe results with reachable, non-throttled highest-score nodes first.
func SortResults(results []model.ProbeResult) {
	sortResults(results)
}

func sortResults(results []model.ProbeResult) {
	sort.SliceStable(results, func(i, j int) bool {
		iOK := results[i].Reachable && !results[i].Throttled
		jOK := results[j].Reachable && !results[j].Throttled
		if iOK != jOK {
			return iOK
		}
		if results[i].Reachable != results[j].Reachable {
			return results[i].Reachable
		}
		return results[i].Score > results[j].Score
	})
}

func scoreLatency(tcpMS, tlsMS int64, proto model.Protocol) int {
	score := 1000 - int(tcpMS+tlsMS)
	if proto == model.ProtocolVLESS {
		score += 40
	}
	if score < 1 {
		return 1
	}
	return score
}

func scoreTunnel(downloadMS int64, throughputKBps float64, proto model.Protocol) int {
	score := 2000 - int(downloadMS)
	score += int(throughputKBps / 2)
	if proto == model.ProtocolVLESS {
		score += 40
	}
	if score < 1 {
		return 1
	}
	return score
}
