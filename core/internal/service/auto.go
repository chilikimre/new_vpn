package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"new-vpn/core/internal/config"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/probe"
	"new-vpn/core/internal/runner"
)

var (
	lightURL = probe.DefaultPayloadURL
	heavyURL = "https://speed.cloudflare.com/__down?bytes=262144"
)

// ConnectProgress описывает текущий этап подключения для UI.
type ConnectProgress struct {
	Stage   string `json:"stage"`           // "validate" | "start" | "last" | "race"
	Message string `json:"message"`         // человекопонятный статус
	Done    int    `json:"done,omitempty"`  // сколько узлов уже проверено
	Total   int    `json:"total,omitempty"` // всего узлов на этапе
}

// auto держит состояние живого туннеля и историю замеров.
type auto struct {
	mu          sync.Mutex
	nodes       []model.Node
	ports       map[string]int
	tags        map[string]string
	api, secret string
	excludeRU   bool
	pinned      string
	policy      presetPolicy
	active      string
	light       map[string]model.ProbeResult
	heavy       map[string][]float64 // KB/s, 0 = провал
	fails       int
	better      int
	switched    time.Time
	cancel      context.CancelFunc
}

func (a *auto) getPolicy() presetPolicy {
	a.mu.Lock()
	p := a.policy
	a.mu.Unlock()
	if p.TickInterval <= 0 {
		return policyForPreset("balanced")
	}
	return p
}

func (a *auto) setPolicy(p presetPolicy) {
	a.mu.Lock()
	a.policy = p
	a.better = 0
	a.mu.Unlock()
}

func (a *auto) probe(ctx context.Context, n model.Node, heavy bool, timeout time.Duration) model.ProbeResult {
	p := a.getPolicy()
	o := probe.TunnelOptions{Timeout: timeout, PayloadURL: lightURL, TargetBytes: probe.DefaultPayloadBytes}
	if heavy {
		o.PayloadURL, o.TargetBytes = p.HeavyURL, p.HeavyBytes
	}
	r := probe.ProbePort(ctx, n, a.ports[n.ID], o)
	if ctx.Err() != nil {
		return r
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if heavy {
		h := append(a.heavy[n.ID], 0)
		if r.Reachable {
			h[len(h)-1] = r.ThroughputKBps
		}
		a.heavy[n.ID] = h[max(0, len(h)-4):]
	} else {
		a.light[n.ID] = r
	}
	return r
}

// speed — среднее по последним тяжёлым замерам, провалы тянут вниз.
func (a *auto) speed(id string) float64 {
	var sum float64
	for _, v := range a.heavy[id] {
		sum += v
	}
	return sum / float64(max(1, len(a.heavy[id])))
}

func (a *auto) allowed(n model.Node) bool {
	return a.ports[n.ID] != 0 && !(a.excludeRU && config.IsRussianNode(n))
}

// ranked возвращает живые узлы с учётом активного пресета (balanced / streaming / gaming / stealth).
func (a *auto) ranked() []model.Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.policy
	if p.TickInterval <= 0 {
		p = policyForPreset("balanced")
	}
	var out []model.Node
	for _, n := range a.nodes {
		if a.allowed(n) && a.light[n.ID].Reachable {
			out = append(out, n)
		}
	}
	slices.SortStableFunc(out, func(x, y model.Node) int {
		if p.PreferStealth {
			if td := stealthTier(y) - stealthTier(x); td != 0 {
				return td
			}
		}
		if p.PreferLatency {
			if ld := a.light[x.ID].DownloadMS - a.light[y.ID].DownloadMS; ld != 0 {
				return int(ld)
			}
		}
		if d := a.speed(y.ID) - a.speed(x.ID); d != 0 {
			if d > 0 {
				return 1
			}
			return -1
		}
		return int(a.light[x.ID].DownloadMS - a.light[y.ID].DownloadMS)
	})
	return out
}

func (a *auto) call(method, path, body string, out any) error {
	req, err := http.NewRequest(method, "http://"+a.api+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.secret)
	c := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clash api: HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (a *auto) use(id string) error {
	body, _ := json.Marshal(map[string]string{"name": a.tags[id]})
	if err := a.call(http.MethodPut, "/proxies/proxy", string(body), nil); err != nil {
		return err
	}
	a.mu.Lock()
	a.active, a.fails, a.better, a.switched = id, 0, 0, time.Now()
	a.mu.Unlock()
	return nil
}

// busy — пользователь сейчас что-то качает (>500 КБ/с).
func (a *auto) busy() bool {
	var x, y struct {
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if a.call(http.MethodGet, "/connections", "", &x) != nil {
		return false
	}
	time.Sleep(2 * time.Second)
	if a.call(http.MethodGet, "/connections", "", &y) != nil {
		return false
	}
	return y.DownloadTotal-x.DownloadTotal > 1<<20
}

// race проверяет все узлы и отдаёт первый рабочий; остальные допроверяются в фоне.
// waitCtx ограничивает только ожидание первого рабочего узла (например, отмена пользователем),
// а bgCtx управляет жизненным циклом фоновых проверок.
func (a *auto) race(waitCtx, bgCtx context.Context, onProgress func(done, total int)) (string, bool) {
	var testable []model.Node
	for _, n := range a.nodes {
		if a.ports[n.ID] != 0 {
			testable = append(testable, n)
		}
	}
	testable = orderCandidatesForRace(testable, a.getPolicy())
	total := len(testable)
	if total == 0 {
		return "", false
	}

	found := make(chan string, total)
	done := make(chan struct{})
	var (
		wg      sync.WaitGroup
		progMu  sync.Mutex
		doneCnt int
	)
	sem := make(chan struct{}, 8)
	for _, n := range testable {
		wg.Add(1)
		go func(node model.Node) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-bgCtx.Done():
				return
			}
			ok := bgCtx.Err() == nil && a.probe(bgCtx, node, false, 4*time.Second).Reachable && a.allowed(node)
			if onProgress != nil {
				progMu.Lock()
				doneCnt++
				d := doneCnt
				progMu.Unlock()
				onProgress(d, total)
			}
			if ok {
				found <- node.ID
			}
		}(n)
	}
	go func() { wg.Wait(); close(done) }()

	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	select {
	case id := <-found:
		return id, true
	case <-done:
		select {
		case id := <-found:
			return id, true
		default:
			return "", false
		}
	case <-waitCtx.Done():
		return "", false
	case <-bgCtx.Done():
		return "", false
	case <-timer.C:
		return "", false
	}
}

func (a *auto) byID(id string) model.Node {
	for _, n := range a.nodes {
		if n.ID == id {
			return n
		}
	}
	return model.Node{}
}

// isBetterCandidate оценивает, стоит ли переходить с cur на cand при текущем пресете.
func (a *auto) isBetterCandidateLocked(cand model.Node, cur string, p presetPolicy) bool {
	if cand.ID == cur {
		return false
	}
	if p.PreferStealth {
		curNode := a.byID(cur)
		if stealthTier(cand) > stealthTier(curNode) {
			return true
		}
		if stealthTier(cand) < stealthTier(curNode) {
			return false
		}
	}
	if p.PreferLatency {
		curMS := a.light[cur].DownloadMS
		candMS := a.light[cand.ID].DownloadMS
		if candMS > 0 && curMS > 0 && float64(curMS) > p.BetterMultiplier*float64(candMS) {
			return true
		}
	}
	return a.speed(cand.ID) > p.BetterMultiplier*a.speed(cur)
}

// monitor: проверяет активный сервер, топ-5 и весь пул по правилам выбранного пресета.
func (a *auto) monitor(ctx context.Context, publish func()) {
	p := a.getPolicy()
	t := time.NewTicker(p.TickInterval)
	defer t.Stop()
	for tick := 1; ; tick++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		curPolicy := a.getPolicy()
		if curPolicy.TickInterval != p.TickInterval {
			p = curPolicy
			t.Reset(p.TickInterval)
		} else {
			p = curPolicy
		}

		a.mu.Lock()
		cur := a.active
		a.mu.Unlock()
		alive := a.probe(ctx, a.byID(cur), false, 5*time.Second).Reachable
		a.mu.Lock()
		if alive {
			a.fails = 0
		} else {
			a.fails++
		}
		dead := a.fails >= p.FailLimit
		a.mu.Unlock()
		if tick%p.FullEveryTicks == 0 && !a.busy() {
			a.race(ctx, ctx, nil)
		}
		if a.pinned == "" && dead {
			for _, n := range a.ranked() {
				if n.ID != cur && a.probe(ctx, n, false, 4*time.Second).Reachable {
					_ = a.use(n.ID)
					break
				}
			}
		} else if tick%p.HeavyEveryTicks == 0 && !a.busy() {
			top := a.ranked()
			top = top[:min(5, len(top))]
			if !slices.ContainsFunc(top, func(n model.Node) bool { return n.ID == cur }) {
				top = append(top, a.byID(cur))
			}
			for _, n := range top { // по очереди, чтобы не делить канал
				a.probe(ctx, n, true, 6*time.Second)
			}
			if best := a.ranked(); a.pinned == "" && len(best) > 0 {
				a.mu.Lock()
				if a.isBetterCandidateLocked(best[0], cur, p) {
					a.better++
				} else {
					a.better = 0
				}
				ok := a.better >= p.BetterStreak && time.Since(a.switched) > p.SwitchCooldown
				a.mu.Unlock()
				if ok {
					_ = a.use(best[0].ID)
				}
			}
		}
		if ctx.Err() == nil {
			publish()
		}
	}
}

// filterValidNodes быстро отсеивает узлы с битыми параметрами.
// В 99% случаев общий конфиг валиден с первого раза — тогда вызывается ровно 1 `sing-box check`.
// Только если общий конфиг не прошёл проверку, рекурсивно делим список пополам (O(k log N)),
// вместо того чтобы запускать N отдельных процессов sing-box.exe.
func filterValidNodes(ctx context.Context, nodes []model.Node) ([]model.Node, error) {
	good, _, err := filterValidNodesDetail(ctx, nodes)
	return good, err
}

func filterValidNodesDetail(ctx context.Context, nodes []model.Node) ([]model.Node, error, error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	var supported []model.Node
	for _, n := range nodes {
		if _, ok := config.NodeToOutbound("check", n); ok {
			supported = append(supported, n)
		}
	}
	if len(supported) == 0 {
		return nil, nil, nil
	}

	entries := make([]config.MultiProbeEntry, len(supported))
	for i, n := range supported {
		entries[i] = config.MultiProbeEntry{Node: n, Port: 20000 + i}
	}
	var checkErr error
	cfg, err := config.BuildMultiNodeProbeConfig(entries)
	if err == nil {
		checkErr = runner.CheckConfig(ctx, cfg)
		if checkErr == nil {
			return supported, nil, nil
		}
	} else {
		checkErr = err
	}
	if ctx.Err() != nil {
		return nil, checkErr, ctx.Err()
	}
	if len(supported) == 1 {
		return nil, checkErr, nil
	}
	mid := len(supported) / 2
	left, leftCheckErr, err := filterValidNodesDetail(ctx, supported[:mid])
	if err != nil {
		return nil, checkErr, err
	}
	right, rightCheckErr, err := filterValidNodesDetail(ctx, supported[mid:])
	if err != nil {
		return nil, checkErr, err
	}
	if leftCheckErr != nil {
		checkErr = leftCheckErr
	} else if rightCheckErr != nil {
		checkErr = rightCheckErr
	}
	return append(left, right...), checkErr, nil
}

// startAuto поднимает живой туннель и выбирает первый рабочий узел.
func startAuto(
	ctx context.Context,
	nodes []model.Node,
	opts config.Options,
	pinned, last, preset string,
	onProgress func(ConnectProgress),
	publish func(*auto, context.Context),
) (*auto, *runner.Instance, error) {
	report := func(p ConnectProgress) {
		if onProgress != nil {
			onProgress(p)
		}
	}

	key := make([]byte, 16)
	_, _ = rand.Read(key)

	report(ConnectProgress{
		Stage:   "validate",
		Message: "Проверяем конфигурацию серверов...",
		Total:   len(nodes),
	})
	good, checkErr, err := filterValidNodesDetail(ctx, nodes)
	if err != nil {
		return nil, nil, err
	}
	if len(good) == 0 {
		if checkErr != nil {
			return nil, nil, fmt.Errorf("нет ни одного корректного сервера в подписке (%v)", checkErr)
		}
		return nil, nil, fmt.Errorf("нет ни одного корректного сервера в подписке")
	}

	// Android: allocate one more port for the local proxy in the same pool as the probe
	// inbounds, so the ephemeral ports can never collide with each other.
	ports, err := runner.FreePorts(len(good) + 2)
	if err != nil {
		return nil, nil, err
	}
	if config.IsAndroid() {
		opts.MixedPort = ports[len(good)+1]
	}
	a := &auto{
		nodes:     good,
		ports:     map[string]int{},
		secret:    hex.EncodeToString(key),
		api:       fmt.Sprintf("127.0.0.1:%d", ports[len(good)]),
		excludeRU: opts.ExcludeRUFromAuto,
		pinned:    pinned,
		policy:    policyForPreset(preset),
		light:     map[string]model.ProbeResult{},
		heavy:     map[string][]float64{},
	}
	if !slices.ContainsFunc(good, func(n model.Node) bool { return !config.IsRussianNode(n) }) {
		a.excludeRU = false
	}
	cfg, tags, err := config.BuildLiveConfig(good, opts, ports, a.api, a.secret)
	if err != nil {
		return nil, nil, err
	}
	a.tags = tags
	for i, n := range good {
		if tags[n.ID] != "" {
			a.ports[n.ID] = ports[i]
		}
	}

	report(ConnectProgress{
		Stage:   "start",
		Message: "Запускаем ядро sing-box...",
		Total:   len(good),
	})
	inst, err := runner.Start(ctx, cfg, opts.MixedPort, 6*time.Second)
	if err != nil {
		return nil, nil, err
	}

	id := pinned
	if id == "" && a.ports[last] != 0 {
		lastNode := a.byID(last)
		report(ConnectProgress{
			Stage:   "last",
			Message: fmt.Sprintf("Пробуем прошлый сервер (%s)...", lastNode.Name),
			Total:   len(good),
		})
		if a.probe(ctx, lastNode, false, 2*time.Second).Reachable {
			id = last
		}
	}
	if ctx.Err() != nil {
		_ = inst.Stop()
		return nil, nil, ctx.Err()
	}

	bg, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	if a.ports[id] == 0 {
		report(ConnectProgress{
			Stage:   "race",
			Message: fmt.Sprintf("Ищем первый рабочий сервер (0/%d)...", len(good)),
			Done:    0,
			Total:   len(good),
		})
		var ok bool
		id, ok = a.race(ctx, bg, func(done, total int) {
			report(ConnectProgress{
				Stage:   "race",
				Message: fmt.Sprintf("Ищем первый рабочий сервер (%d/%d)...", done, total),
				Done:    done,
				Total:   total,
			})
		})
		if !ok {
			cancel()
			_ = inst.Stop()
			if ctx.Err() != nil {
				return nil, nil, fmt.Errorf("подключение отменено")
			}
			return nil, nil, fmt.Errorf("ни один сервер не прошёл тест 64 КБ")
		}
	}
	if err := a.use(id); err != nil {
		cancel()
		_ = inst.Stop()
		return nil, nil, err
	}
	go a.monitor(bg, func() { publish(a, bg) })
	return a, inst, nil
}
