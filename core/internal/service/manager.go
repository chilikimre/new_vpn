package service

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"new-vpn/core/internal/config"
	"new-vpn/core/internal/diagnostics"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/probe"
	"new-vpn/core/internal/runner"
	"new-vpn/core/internal/state"
	"new-vpn/core/internal/subscription"
	"new-vpn/core/internal/sysproxy"
)

// StatusSnapshot is the complete state returned to the UI.
type StatusSnapshot struct {
	Connected            bool                       `json:"connected"`
	Connecting           bool                       `json:"connecting"`
	ConnectProgress      *ConnectProgress           `json:"connect_progress,omitempty"`
	Probing              bool                       `json:"probing"`
	Diagnosing           bool                       `json:"diagnosing"`
	ConnectedSince       *time.Time                 `json:"connected_since,omitempty"`
	ProxyAddress         string                     `json:"proxy_address"`
	SystemProxySupported bool                       `json:"system_proxy_supported"`
	SystemProxyActive    bool                       `json:"system_proxy_active"`
	ActiveNodeName       string                     `json:"active_node_name"`
	ActivePoolCount      int                        `json:"active_pool_count"`
	ActiveSummary        string                     `json:"active_summary"`
	LastError            string                     `json:"last_error,omitempty"`
	Subscriptions        []state.SubscriptionSource `json:"subscriptions"`
	Nodes                []model.Node               `json:"nodes"`
	ProbeResults         []model.ProbeResult        `json:"probe_results"`
	LastDiagnosis        *model.DiagnosticReport    `json:"last_diagnosis,omitempty"`
	Settings             state.Settings             `json:"settings"`
}

// Manager coordinates subscriptions, probing, diagnostics, and the sing-box tunnel.
type Manager struct {
	mu               sync.Mutex
	store            *state.Store
	data             state.AppData
	inst             *runner.Instance
	auto             *auto
	connectedSince   *time.Time
	connecting       bool
	connectCancel    context.CancelFunc
	connectProgress  *ConnectProgress
	probing          bool
	diagnosing       bool
	sysProxyActive   bool
	activeNodeName   string
	activePool       int
	runtimeProxyPort int // actual bound mixed port (randomized per connect on Android)
	lastError        string
}

// NewManager initializes the Manager and loads saved state.
func NewManager(store *state.Store) (*Manager, error) {
	data, err := store.Load()
	if err != nil {
		return nil, err
	}
	return &Manager{
		store: store,
		data:  data,
	}, nil
}

// Snapshot returns a thread-safe copy of the current UI state.
func (m *Manager) Snapshot() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

// AddSubscription parses and saves a new subscription URL, deep-link, or raw proxy URI list.
func (m *Manager) AddSubscription(ctx context.Context, rawInput, name string) (StatusSnapshot, error) {
	rawInput = strings.TrimSpace(rawInput)
	if rawInput == "" {
		return m.Snapshot(), fmt.Errorf("вставьте ссылку-подписку или ключ")
	}

	normalized := subscription.NormalizeSubscriptionURL(rawInput)
	if name == "" {
		name = guessSubscriptionName(normalized)
	}

	var nodes []model.Node
	var err error
	if strings.HasPrefix(normalized, "http://") || strings.HasPrefix(normalized, "https://") {
		nodes, err = subscription.FetchAndParse(ctx, normalized, name)
	} else {
		nodes, err = subscription.ParsePayload(rawInput, name)
	}
	if err != nil {
		return m.Snapshot(), fmt.Errorf("не удалось загрузить подписку: %w", err)
	}
	if len(nodes) == 0 {
		return m.Snapshot(), fmt.Errorf("в ссылке не найдено поддерживаемых серверов")
	}

	id := shortHash(normalized)

	m.mu.Lock()
	defer m.mu.Unlock()

	updated := false
	for i := range m.data.Subscriptions {
		if m.data.Subscriptions[i].ID == id {
			m.data.Subscriptions[i].Name = name
			m.data.Subscriptions[i].Input = rawInput
			m.data.Subscriptions[i].NodeCount = len(nodes)
			m.data.Subscriptions[i].UpdatedAt = time.Now().UTC()
			updated = true
			break
		}
	}
	if !updated {
		m.data.Subscriptions = append(m.data.Subscriptions, state.SubscriptionSource{
			ID:        id,
			Name:      name,
			Input:     rawInput,
			NodeCount: len(nodes),
			UpdatedAt: time.Now().UTC(),
		})
	}

	m.mergeNodesLocked(nodes)
	m.lastError = ""
	_ = m.store.Save(m.data)

	return m.snapshotLocked(), nil
}

// RemoveSubscription deletes a subscription and rebuilds the node list from remaining sources.
func (m *Manager) RemoveSubscription(ctx context.Context, id string) (StatusSnapshot, error) {
	m.mu.Lock()
	var kept []state.SubscriptionSource
	for _, s := range m.data.Subscriptions {
		if s.ID != id {
			kept = append(kept, s)
		}
	}
	m.data.Subscriptions = kept
	if len(kept) == 0 {
		m.data.Nodes = []model.Node{}
		m.data.ProbeResults = []model.ProbeResult{}
		m.data.Settings.SelectedNodeID = ""
		_ = m.store.Save(m.data)
		snap := m.snapshotLocked()
		m.mu.Unlock()
		return snap, nil
	}
	m.mu.Unlock()

	return m.RefreshSubscriptions(ctx)
}

// RefreshSubscriptions re-fetches all saved subscriptions.
func (m *Manager) RefreshSubscriptions(ctx context.Context) (StatusSnapshot, error) {
	m.mu.Lock()
	subs := append([]state.SubscriptionSource(nil), m.data.Subscriptions...)
	m.mu.Unlock()

	seen := make(map[string]struct{})
	var all []model.Node
	for i := range subs {
		normalized := subscription.NormalizeSubscriptionURL(subs[i].Input)
		var nodes []model.Node
		var err error
		if strings.HasPrefix(normalized, "http://") || strings.HasPrefix(normalized, "https://") {
			nodes, err = subscription.FetchAndParse(ctx, normalized, subs[i].Name)
		} else {
			nodes, err = subscription.ParsePayload(subs[i].Input, subs[i].Name)
		}
		if err != nil {
			continue
		}
		subs[i].NodeCount = len(nodes)
		subs[i].UpdatedAt = time.Now().UTC()
		for _, n := range nodes {
			if _, dup := seen[n.ID]; dup {
				continue
			}
			seen[n.ID] = struct{}{}
			all = append(all, n)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.Subscriptions = subs
	m.data.Nodes = all
	_ = m.store.Save(m.data)
	return m.snapshotLocked(), nil
}

// ProbeNodes runs real 64KB tunnel probing across all saved nodes.
func (m *Manager) ProbeNodes(ctx context.Context) (StatusSnapshot, error) {
	m.mu.Lock()
	if m.probing {
		snap := m.snapshotLocked()
		m.mu.Unlock()
		return snap, nil
	}
	nodes := append([]model.Node(nil), m.data.Nodes...)
	if len(nodes) == 0 {
		m.mu.Unlock()
		return m.Snapshot(), fmt.Errorf("сначала добавьте подписку")
	}
	m.probing = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.probing = false
		m.mu.Unlock()
	}()

	opts := probe.DefaultTunnelOptions()
	opts.Timeout = 10 * time.Second
	results := probe.ProbeAllTunnel(ctx, nodes, opts)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.ProbeResults = results
	_ = m.store.Save(m.data)
	return m.snapshotLocked(), nil
}

// Diagnose runs the Network Doctor checklist.
func (m *Manager) Diagnose(ctx context.Context) (StatusSnapshot, error) {
	m.mu.Lock()
	if m.diagnosing {
		snap := m.snapshotLocked()
		m.mu.Unlock()
		return snap, nil
	}
	m.diagnosing = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.diagnosing = false
		m.mu.Unlock()
	}()

	doc := diagnostics.NewDoctor()
	report := doc.Run(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.LastDiagnosis = &report
	_ = m.store.Save(m.data)
	return m.snapshotLocked(), nil
}

var startAutoFn = startAuto

// Connect starts the sing-box tunnel using healthy nodes (or all nodes if not probed yet).
func (m *Manager) Connect(ctx context.Context, runProbe bool) (StatusSnapshot, error) {
	m.mu.Lock()
	if m.connecting {
		snap := m.snapshotLocked()
		m.mu.Unlock()
		return snap, nil
	}
	if len(m.data.Nodes) == 0 {
		m.mu.Unlock()
		return m.Snapshot(), fmt.Errorf("сначала добавьте подписку")
	}
	connectCtx, cancel := context.WithCancel(ctx)
	m.connecting = true
	m.connectCancel = cancel
	m.connectProgress = &ConnectProgress{
		Stage:   "validate",
		Message: "Подготовка к подключению...",
		Total:   len(m.data.Nodes),
	}
	m.lastError = ""
	nodes := append([]model.Node(nil), m.data.Nodes...)
	last := m.data.LastNodeID
	settings := m.data.Settings
	m.stopAutoLocked()
	m.mu.Unlock()

	clearConnectLocked := func() {
		m.connecting = false
		m.connectCancel = nil
		m.connectProgress = nil
	}

	defer func() {
		cancel()
		m.mu.Lock()
		clearConnectLocked()
		m.mu.Unlock()
	}()

	onProgress := func(p ConnectProgress) {
		m.mu.Lock()
		cp := p
		m.connectProgress = &cp
		m.mu.Unlock()
	}

	cfgOpts := config.Options{
		MixedPort:         settings.MixedPort,
		SplitRussia:       settings.SplitRussia,
		ExcludeRUFromAuto: settings.ExcludeRUFromAuto,
		SelectedNodeID:    settings.SelectedNodeID,
		DirectDomains:     settings.DirectDomains,
		LogLevel:          "info",
	}
	au, inst, err := startAutoFn(connectCtx, nodes, cfgOpts, settings.SelectedNodeID, last, settings.Preset, onProgress, m.publish)
	if err != nil {
		m.mu.Lock()
		clearConnectLocked()
		if connectCtx.Err() != nil {
			m.lastError = ""
			snap := m.snapshotLocked()
			m.mu.Unlock()
			return snap, fmt.Errorf("подключение отменено")
		}
		m.lastError = err.Error()
		snap := m.snapshotLocked()
		m.mu.Unlock()
		return snap, err
	}

	// startAuto may re-allocate the mixed port (Android randomizes it); the instance
	// knows the port it actually waited for, so trust it over our own copy of Options.
	actualProxyPort := cfgOpts.MixedPort
	if inst != nil && inst.Port() > 0 {
		actualProxyPort = inst.Port()
	}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", actualProxyPort)
	config.SetProxyPort(actualProxyPort)
	sysProxyActive := false
	var sysProxyWarn string
	if sysproxy.Supported() {
		if settings.SystemProxy {
			if err := sysproxy.Enable(proxyAddr, settings.SplitRussia); err != nil {
				sysProxyWarn = fmt.Sprintf("Туннель поднят, но не удалось включить системный прокси: %v", err)
			} else {
				sysProxyActive = true
			}
		} else {
			_ = sysproxy.Disable()
		}
	}

	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	clearConnectLocked()
	m.inst, m.auto = inst, au
	m.runtimeProxyPort = actualProxyPort
	m.connectedSince = &now
	m.sysProxyActive = sysProxyActive
	m.publishLocked(au)
	m.lastError = sysProxyWarn
	if inst != nil {
		go m.watchInstance(inst, au)
	}
	return m.snapshotLocked(), nil
}

// CancelConnect aborts an in-progress connection attempt.
func (m *Manager) CancelConnect() StatusSnapshot {
	m.mu.Lock()
	cancel := m.connectCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return m.Snapshot()
}

// Disconnect stops the running sing-box tunnel (or cancels an active connection attempt)
// and disables the OS system proxy.
func (m *Manager) Disconnect() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connectCancel != nil {
		m.connectCancel()
	}
	if m.sysProxyActive || sysproxy.Supported() {
		_ = sysproxy.Disable()
		m.sysProxyActive = false
	}
	m.stopAutoLocked()
	m.connectedSince = nil
	m.activePool = 0
	m.activeNodeName = ""
	return m.snapshotLocked()
}

// SwitchToBackup switches the active node to the next best healthy server (1-click "Тормозит? Переключить").
func (m *Manager) SwitchToBackup(ctx context.Context) (StatusSnapshot, error) {
	m.mu.Lock()
	au := m.auto
	m.data.Settings.SelectedNodeID = "" // возвращаем автовыбор
	m.mu.Unlock()
	if au != nil {
		au.mu.Lock()
		cur := au.active
		au.mu.Unlock()
		for _, n := range au.ranked() {
			if n.ID != cur && au.probe(ctx, n, false, 4*time.Second).Reachable {
				au.mu.Lock()
				au.pinned = ""
				delete(au.heavy, cur)
				delete(au.light, cur)
				au.mu.Unlock()
				if err := au.use(n.ID); err != nil {
					return m.Snapshot(), err
				}
				m.publish(au, context.Background())
				return m.Snapshot(), nil
			}
		}
	}
	return m.Snapshot(), fmt.Errorf("нет доступных резервных серверов")
}

func (m *Manager) stopAutoLocked() {
	if m.auto != nil {
		m.auto.cancel()
		m.auto = nil
	}
	if m.inst != nil {
		_ = m.inst.Stop()
		m.inst = nil
	}
	m.runtimeProxyPort = 0
	config.SetProxyPort(0)
}

// watchInstance tracks unexpected sing-box process termination and cleans up state and system proxy.
func (m *Manager) watchInstance(inst *runner.Instance, au *auto) {
	<-inst.Done()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inst != inst {
		return
	}
	if m.auto == au && au != nil {
		au.cancel()
		m.auto = nil
	}
	m.inst = nil
	m.connectedSince = nil
	m.activePool = 0
	m.activeNodeName = ""
	m.runtimeProxyPort = 0
	config.SetProxyPort(0)
	if m.sysProxyActive || sysproxy.Supported() {
		_ = sysproxy.Disable()
		m.sysProxyActive = false
	}
	msg := "Ядро sing-box неожиданно остановилось"
	if logs := strings.TrimSpace(config.Redact(inst.Logs())); logs != "" {
		lines := strings.Split(logs, "\n")
		lastLine := strings.TrimSpace(lines[len(lines)-1])
		if lastLine != "" {
			if len(lastLine) > 160 {
				lastLine = lastLine[:160] + "..."
			}
			msg += ": " + lastLine
		}
	}
	m.lastError = msg
}

func (m *Manager) publish(a *auto, ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() == nil && m.auto == a {
		m.publishLocked(a)
	}
}

func (m *Manager) publishLocked(a *auto) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var res []model.ProbeResult
	for _, r := range a.light {
		res = append(res, r)
	}
	probe.SortResults(res)
	m.data.ProbeResults = res
	m.data.LastNodeID = a.active
	m.activePool = len(a.ports)
	m.activeNodeName = a.byID(a.active).Name
	_ = m.store.Save(m.data)
}

// UpdateSettings persists new settings and applies them live when possible (or reconnects).
func (m *Manager) UpdateSettings(ctx context.Context, next state.Settings) (StatusSnapshot, error) {
	m.mu.Lock()
	prev := m.data.Settings
	if next.MixedPort <= 0 || next.MixedPort > 65535 {
		next.MixedPort = prev.MixedPort
	}
	if next.Preset == "" {
		next.Preset = "balanced"
	}
	if next.DirectDomains == nil {
		next.DirectDomains = []string{}
	}
	m.data.Settings = next
	_ = m.store.Save(m.data)
	wasConnected := m.inst != nil
	au := m.auto
	onlyPresetChanged := wasConnected && au != nil &&
		prev.MixedPort == next.MixedPort &&
		prev.SystemProxy == next.SystemProxy &&
		prev.SplitRussia == next.SplitRussia &&
		prev.ExcludeRUFromAuto == next.ExcludeRUFromAuto &&
		prev.SelectedNodeID == next.SelectedNodeID &&
		strings.Join(prev.DirectDomains, "\x00") == strings.Join(next.DirectDomains, "\x00")
	if onlyPresetChanged {
		au.setPolicy(policyForPreset(next.Preset))
		// Если в новом режиме есть лучший уже проверенный узел — сразу пробуем перейти на него.
		if next.SelectedNodeID == "" {
			ranked := au.ranked()
			au.mu.Lock()
			cur := au.active
			au.mu.Unlock()
			if len(ranked) > 0 && ranked[0].ID != cur {
				_ = au.use(ranked[0].ID)
				m.publishLocked(au)
			}
		}
	}
	if !onlyPresetChanged && wasConnected && au != nil &&
		prev.MixedPort == next.MixedPort &&
		prev.SystemProxy == next.SystemProxy &&
		prev.SplitRussia == next.SplitRussia &&
		prev.ExcludeRUFromAuto == next.ExcludeRUFromAuto &&
		prev.Preset == next.Preset &&
		prev.SelectedNodeID != next.SelectedNodeID &&
		strings.Join(prev.DirectDomains, "\x00") == strings.Join(next.DirectDomains, "\x00") {
		if next.SelectedNodeID == "" {
			au.mu.Lock()
			au.pinned = ""
			au.mu.Unlock()
			m.publishLocked(au)
			snap := m.snapshotLocked()
			m.mu.Unlock()
			return snap, nil
		}
		if au.ports[next.SelectedNodeID] != 0 {
			au.mu.Lock()
			au.pinned = next.SelectedNodeID
			au.mu.Unlock()
			if err := au.use(next.SelectedNodeID); err == nil {
				m.publishLocked(au)
				snap := m.snapshotLocked()
				m.mu.Unlock()
				return snap, nil
			}
		}
	}
	snap := m.snapshotLocked()
	m.mu.Unlock()

	if wasConnected && !onlyPresetChanged {
		return m.Connect(ctx, false)
	}
	return snap, nil
}

// Logs returns recent sing-box runtime logs.
func (m *Manager) Logs() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inst == nil {
		return "Туннель остановлен."
	}
	logs := config.Redact(m.inst.Logs())
	if logs == "" {
		return "Туннель работает без ошибок."
	}
	return logs
}

func (m *Manager) setError(msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastError = msg
}

func (m *Manager) snapshotLocked() StatusSnapshot {
	connected := m.inst != nil
	port := m.runtimeProxyPort
	if port == 0 {
		port = m.data.Settings.MixedPort
	}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	activeName := m.activeNodeName
	if activeName == "" {
		activeName = m.resolveDisplayNameLocked()
	}
	return StatusSnapshot{
		Connected:            connected,
		Connecting:           m.connecting,
		ConnectProgress:      copyConnectProgress(m.connectProgress),
		Probing:              m.probing,
		Diagnosing:           m.diagnosing,
		ConnectedSince:       m.connectedSince,
		ProxyAddress:         proxyAddr,
		SystemProxySupported: sysproxy.Supported(),
		SystemProxyActive:    m.sysProxyActive,
		ActiveNodeName:       activeName,
		ActivePoolCount:      m.activePool,
		ActiveSummary:        m.buildActiveSummaryLocked(),
		LastError:            m.lastError,
		Subscriptions:        append([]state.SubscriptionSource(nil), m.data.Subscriptions...),
		Nodes:                append([]model.Node(nil), m.data.Nodes...),
		ProbeResults:         append([]model.ProbeResult(nil), m.data.ProbeResults...),
		LastDiagnosis:        m.data.LastDiagnosis,
		Settings:             m.data.Settings,
	}
}

func copyConnectProgress(p *ConnectProgress) *ConnectProgress {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (m *Manager) mergeNodesLocked(incoming []model.Node) {
	seen := make(map[string]int, len(m.data.Nodes))
	for i, n := range m.data.Nodes {
		seen[n.ID] = i
	}
	for _, n := range incoming {
		if idx, ok := seen[n.ID]; ok {
			m.data.Nodes[idx] = n
		} else {
			seen[n.ID] = len(m.data.Nodes)
			m.data.Nodes = append(m.data.Nodes, n)
		}
	}
}

func (m *Manager) hasUnprobedNodesLocked() bool {
	if len(m.data.Nodes) == 0 {
		return false
	}
	probed := make(map[string]struct{}, len(m.data.ProbeResults))
	for _, r := range m.data.ProbeResults {
		probed[r.Node.ID] = struct{}{}
	}
	for _, n := range m.data.Nodes {
		if _, ok := probed[n.ID]; !ok {
			return true
		}
	}
	return false
}

func pluralSubs(n int) string {
	mod10 := n % 10
	mod100 := n % 100
	if mod10 == 1 && mod100 != 11 {
		return "подписка"
	}
	if mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14) {
		return "подписки"
	}
	return "подписок"
}

func (m *Manager) buildActiveSummaryLocked() string {
	total := len(m.data.Nodes)
	subs := len(m.data.Subscriptions)
	if total == 0 {
		return "Добавьте ключ, чтобы начать"
	}
	poolPrefix := fmt.Sprintf("Пул: %d %s · %d серв.", subs, pluralSubs(subs), total)
	if subs == 0 {
		poolPrefix = fmt.Sprintf("Пул: %d серв.", total)
	}
	if len(m.data.ProbeResults) == 0 {
		return poolPrefix + " · проверим при включении"
	}
	okCount := 0
	badCount := 0
	var best *model.ProbeResult
	for i := range m.data.ProbeResults {
		r := &m.data.ProbeResults[i]
		if r.Reachable && !r.Throttled {
			okCount++
			if best == nil && (!m.data.Settings.ExcludeRUFromAuto || !config.IsRussianNode(r.Node)) {
				best = r
			}
		} else {
			badCount++
		}
	}
	if m.hasUnprobedNodesLocked() {
		return fmt.Sprintf("%s · есть новые узлы, проверим при включении", poolPrefix)
	}
	if best != nil {
		if badCount > 0 {
			return fmt.Sprintf("%s · живых %d · отсеяно %d · лучший %d мс", poolPrefix, okCount, badCount, best.DownloadMS)
		}
		return fmt.Sprintf("%s · все %d живы · лучший %d мс", poolPrefix, okCount, best.DownloadMS)
	}
	return fmt.Sprintf("%s · проверено %d", poolPrefix, total)
}

func (m *Manager) pickActiveNodesLocked() []model.Node {
	if len(m.data.ProbeResults) == 0 {
		return append([]model.Node(nil), m.data.Nodes...)
	}
	var healthy []model.Node
	selectedID := m.data.Settings.SelectedNodeID
	hasSelected := false
	for _, r := range m.data.ProbeResults {
		if r.Reachable && !r.Throttled {
			healthy = append(healthy, r.Node)
			if r.Node.ID == selectedID {
				hasSelected = true
			}
		}
	}
	// Always include explicitly selected node even if probe hasn't marked it healthy.
	if selectedID != "" && !hasSelected {
		for _, n := range m.data.Nodes {
			if n.ID == selectedID {
				healthy = append([]model.Node{n}, healthy...)
				break
			}
		}
	}
	if len(healthy) == 0 {
		return append([]model.Node(nil), m.data.Nodes...)
	}
	return healthy
}

func (m *Manager) resolveDisplayNameLocked() string {
	if m.data.Settings.SelectedNodeID != "" {
		for _, n := range m.data.Nodes {
			if n.ID == m.data.Settings.SelectedNodeID {
				return n.Name
			}
		}
	}
	// Show best non-RU node if probed.
	for _, r := range m.data.ProbeResults {
		if !r.Reachable || r.Throttled {
			continue
		}
		if m.data.Settings.ExcludeRUFromAuto && config.IsRussianNode(r.Node) {
			continue
		}
		return "Автовыбор · " + r.Node.Name
	}
	return "Автовыбор (лучший сервер)"
}

func guessSubscriptionName(normalized string) string {
	if u, err := url.Parse(normalized); err == nil && u.Host != "" {
		return u.Host
	}
	return "Моя подписка"
}

func shortHash(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:6])
}
