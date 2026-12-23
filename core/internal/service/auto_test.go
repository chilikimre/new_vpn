package service

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"new-vpn/core/internal/config"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/runner"
	"new-vpn/core/internal/state"
)

func TestRaceRespectsWaitCancel(t *testing.T) {
	// Поднимаем локальный сервер, который специально висит дольше таймаута отмены.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	// Слушатель, который принимает TCP, но ничего не отвечает (имитирует зависший прокси).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	node := model.Node{ID: "n1", Name: "SlowNode"}
	a := &auto{
		nodes: []model.Node{node},
		ports: map[string]int{"n1": port},
		light: map[string]model.ProbeResult{},
		heavy: map[string][]float64{},
	}

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelWait()
	bgCtx, cancelBg := context.WithCancel(context.Background())
	defer cancelBg()

	start := time.Now()
	id, ok := a.race(waitCtx, bgCtx, nil)
	elapsed := time.Since(start)

	if ok || id != "" {
		t.Fatalf("expected race to return false on waitCtx cancel, got id=%q ok=%v", id, ok)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("race did not abort promptly on cancel: took %v", elapsed)
	}
}

func TestFilterValidNodesCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := filterValidNodes(ctx, []model.Node{{ID: "1", Protocol: model.ProtocolVLESS}})
	if err == nil {
		t.Fatalf("expected context.Canceled error, got nil")
	}
}

func TestCancelConnectNoopWhenIdle(t *testing.T) {
	m := &Manager{}
	snap := m.CancelConnect()
	if snap.Connecting {
		t.Fatalf("expected Connecting=false")
	}
}

func TestRankedRespectsPresets(t *testing.T) {
	hy2Fast := model.Node{ID: "hy2", Name: "HY2 Fast", Protocol: model.ProtocolHysteria2, Security: "tls"}
	realityMid := model.Node{ID: "rel", Name: "VLESS Reality", Protocol: model.ProtocolVLESS, Security: "reality"}
	vlessLowPing := model.Node{ID: "low", Name: "VLESS LowPing", Protocol: model.ProtocolVLESS, Security: "tls"}

	a := &auto{
		nodes: []model.Node{hy2Fast, realityMid, vlessLowPing},
		ports: map[string]int{"hy2": 10001, "rel": 10002, "low": 10003},
		light: map[string]model.ProbeResult{
			"hy2": {Node: hy2Fast, Reachable: true, DownloadMS: 200},
			"rel": {Node: realityMid, Reachable: true, DownloadMS: 180},
			"low": {Node: vlessLowPing, Reachable: true, DownloadMS: 60},
		},
		heavy: map[string][]float64{
			"hy2": {2000},
			"rel": {1000},
			"low": {800},
		},
	}

	// balanced / streaming: максимальная пропускная способность -> hy2
	a.setPolicy(policyForPreset("streaming"))
	if got := a.ranked()[0].ID; got != "hy2" {
		t.Fatalf("streaming: expected hy2 first, got %s", got)
	}

	// gaming: минимальная задержка -> low
	a.setPolicy(policyForPreset("gaming"))
	if got := a.ranked()[0].ID; got != "low" {
		t.Fatalf("gaming: expected low first, got %s", got)
	}

	// stealth: приоритет VLESS REALITY -> rel
	a.setPolicy(policyForPreset("stealth"))
	if got := a.ranked()[0].ID; got != "rel" {
		t.Fatalf("stealth: expected rel first, got %s", got)
	}
}

func TestConnectClearsConnectingInFinalSnapshot(t *testing.T) {
	orig := startAutoFn
	t.Cleanup(func() { startAutoFn = orig })

	st, err := state.NewStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	node := model.Node{ID: "n1", Name: "TestNode", Protocol: model.ProtocolVLESS}
	m := &Manager{
		store: st,
		data: state.AppData{
			Nodes:    []model.Node{node},
			Settings: state.DefaultSettings(),
		},
	}

	t.Run("success", func(t *testing.T) {
		startAutoFn = func(
			ctx context.Context,
			nodes []model.Node,
			opts config.Options,
			pinned, last, preset string,
			onProgress func(ConnectProgress),
			publish func(*auto, context.Context),
		) (*auto, *runner.Instance, error) {
			if onProgress != nil {
				onProgress(ConnectProgress{Stage: "race", Message: "Поиск..."})
			}
			return &auto{
				nodes:  nodes,
				ports:  map[string]int{"n1": 10001},
				active: "n1",
				light:  map[string]model.ProbeResult{"n1": {Node: node, Reachable: true}},
				cancel: func() {},
			}, nil, nil
		}

		snap, err := m.Connect(context.Background(), false)
		if err != nil {
			t.Fatalf("Connect failed: %v", err)
		}
		if snap.Connecting {
			t.Fatalf("expected final snapshot Connecting=false, got true")
		}
		if snap.ConnectProgress != nil {
			t.Fatalf("expected final snapshot ConnectProgress=nil, got %+v", snap.ConnectProgress)
		}
		if m.connectCancel != nil {
			t.Fatalf("expected connectCancel=nil after Connect")
		}
		if snap.ActiveNodeName != "TestNode" {
			t.Fatalf("expected ActiveNodeName=TestNode, got %q", snap.ActiveNodeName)
		}
	})

	t.Run("error", func(t *testing.T) {
		startAutoFn = func(
			ctx context.Context,
			nodes []model.Node,
			opts config.Options,
			pinned, last, preset string,
			onProgress func(ConnectProgress),
			publish func(*auto, context.Context),
		) (*auto, *runner.Instance, error) {
			return nil, nil, errors.New("boom")
		}

		snap, err := m.Connect(context.Background(), false)
		if err == nil {
			t.Fatalf("expected error, got nil")
		}
		if snap.Connecting {
			t.Fatalf("expected error snapshot Connecting=false, got true")
		}
		if snap.ConnectProgress != nil {
			t.Fatalf("expected error snapshot ConnectProgress=nil, got %+v", snap.ConnectProgress)
		}
	})
}
