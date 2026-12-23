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

// auto держит состояние живого туннеля и историю замеров.
type auto struct {
	mu          sync.Mutex
	nodes       []model.Node
	ports       map[string]int
	tags        map[string]string
	api, secret string
	excludeRU   bool
	pinned      string
	active      string
	light       map[string]model.ProbeResult
	heavy       map[string][]float64 // KB/s, 0 = провал
	fails       int
	better      int
	switched    time.Time
	cancel      context.CancelFunc
}

func (a *auto) probe(ctx context.Context, n model.Node, heavy bool, timeout time.Duration) model.ProbeResult {
	o := probe.TunnelOptions{Timeout: timeout, PayloadURL: lightURL, TargetBytes: probe.DefaultPayloadBytes}
	if heavy {
		o.PayloadURL, o.TargetBytes = heavyURL, 4*probe.DefaultPayloadBytes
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

// ranked возвращает живые узлы: сначала по скорости, затем по времени лёгкого теста.
func (a *auto) ranked() []model.Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []model.Node
	for _, n := range a.nodes {
		if a.allowed(n) && a.light[n.ID].Reachable {
			out = append(out, n)
		}
	}
	slices.SortStableFunc(out, func(x, y model.Node) int {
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

// race проверяет все узлы и отдаёт первый рабочий; остальные допроверяются дальше.
func (a *auto) race(ctx context.Context) (string, bool) {
	found := make(chan string, len(a.nodes))
	done := make(chan struct{})
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, n := range a.nodes {
		if a.ports[n.ID] == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() == nil && a.probe(ctx, n, false, 4*time.Second).Reachable && a.allowed(n) {
				found <- n.ID
			}
		}()
	}
	go func() { wg.Wait(); close(done) }()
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
	case <-time.After(10 * time.Second):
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

// monitor: активный раз в 20 с, топ-5 раз в минуту, все раз в 5 минут.
func (a *auto) monitor(ctx context.Context, publish func()) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for tick := 1; ; tick++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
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
		dead := a.fails >= 2
		a.mu.Unlock()
		if tick%15 == 0 && !a.busy() {
			a.race(ctx)
		}
		if a.pinned == "" && dead {
			for _, n := range a.ranked() {
				if n.ID != cur && a.probe(ctx, n, false, 4*time.Second).Reachable {
					_ = a.use(n.ID)
					break
				}
			}
		} else if tick%3 == 0 && !a.busy() {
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
				if best[0].ID != cur && a.speed(best[0].ID) > 1.3*a.speed(cur) {
					a.better++
				} else {
					a.better = 0
				}
				ok := a.better >= 2 && time.Since(a.switched) > time.Minute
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

// startAuto поднимает живой туннель и выбирает первый рабочий узел.
func startAuto(ctx context.Context, nodes []model.Node, opts config.Options, pinned, last string, publish func(*auto, context.Context)) (*auto, *runner.Instance, error) {
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	// Узел с битыми параметрами уронил бы весь конфиг, отсеиваем.
	var good []model.Node
	for _, n := range nodes {
		c, err := config.BuildSingleNodeProbeConfig(n, 1080)
		if err == nil && runner.CheckConfig(ctx, c) == nil {
			good = append(good, n)
		}
	}
	ports, err := runner.FreePorts(len(good) + 1)
	if err != nil {
		return nil, nil, err
	}
	a := &auto{nodes: good, ports: map[string]int{}, secret: hex.EncodeToString(key),
		api: fmt.Sprintf("127.0.0.1:%d", ports[len(good)]), excludeRU: opts.ExcludeRUFromAuto,
		pinned: pinned, light: map[string]model.ProbeResult{}, heavy: map[string][]float64{}}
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
	inst, err := runner.Start(ctx, cfg, opts.MixedPort, 6*time.Second)
	if err != nil {
		return nil, nil, err
	}
	id := pinned
	if id == "" && a.ports[last] != 0 && a.probe(ctx, a.byID(last), false, 2*time.Second).Reachable {
		id = last
	}
	bg, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	if a.ports[id] == 0 {
		var ok bool
		if id, ok = a.race(bg); !ok {
			cancel()
			_ = inst.Stop()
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
