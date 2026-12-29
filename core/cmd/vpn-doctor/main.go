package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"new-vpn/core/internal/api"
	"new-vpn/core/internal/config"
	"new-vpn/core/internal/diagnostics"
	"new-vpn/core/internal/model"
	"new-vpn/core/internal/probe"
	"new-vpn/core/internal/runner"
	"new-vpn/core/internal/service"
	"new-vpn/core/internal/state"
	"new-vpn/core/internal/subscription"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		runUI([]string{"--open"})
		return
	}

	switch os.Args[1] {
	case "ui":
		runUI(os.Args[2:])
	case "diagnose":
		runDiagnose(os.Args[2:])
	case "parse":
		runParse(os.Args[2:])
	case "probe":
		runProbe(os.Args[2:])
	case "build-config":
		runBuildConfig(os.Args[2:])
	case "connect":
		runConnect(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`vpn-doctor — ядро агрегатора VPN и «Сетевой доктор» (на базе sing-box)

Команды:
  ui [--addr 127.0.0.1:8787] [--state file.json]      Запустить простой веб-интерфейс и локальный API
  diagnose [--json]                                   Прогнать «Сетевого доктора» (оператор, DNS, UDP, тест 64 КБ)
  parse --input <uri|file|url> [--input ...] [--json] Распарсить одну или несколько подписок
  probe --input <uri|file|url> [--mode tunnel|tcp]    Проверить серверы (по умолчанию — реальная скачка 64 КБ через sing-box)
  build-config --input <...> [--out file.json]        Сгенерировать и провалидировать конфиг sing-box
  connect --input <...> [--port 10808] [--no-probe]   Выбрать рабочие узлы и поднять локальный прокси (HTTP+SOCKS5)`)
}

func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8799", "Адрес веб-интерфейса")
	statePath := fs.String("state", "", "Путь к файлу состояния JSON (по умолчанию ~/.config/new-vpn/state.json)")
	openBrowser := fs.Bool("open", false, "Автоматически открыть окно интерфейса")
	_ = fs.Parse(args)

	store, err := state.NewStore(*statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка хранилища: %v\n", err)
		os.Exit(1)
	}
	mgr, err := service.NewManager(store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка инициализации: %v\n", err)
		os.Exit(1)
	}

	// Android: any app on the device can dial 127.0.0.1, so bind the API to an
	// ephemeral port the host app discovers through the runtime file. Desktop keeps 8799.
	listenAddr := *addr
	if config.IsAndroid() {
		listenAddr = "127.0.0.1:0"
	}
	config.RemoveRuntimeFile()
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		// If the requested port is busy, fall back to any free local port.
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Не удалось открыть локальный порт: %v\n", err)
			os.Exit(1)
		}
	}
	actualAddr := ln.Addr().String()
	uiURL := "http://" + actualAddr
	if host, portStr, splitErr := net.SplitHostPort(actualAddr); splitErr == nil {
		_ = host
		if port, convErr := strconv.Atoi(portStr); convErr == nil {
			config.SetAPIPort(port)
		}
	}

	srv := &http.Server{
		Handler:           api.NewHandler(mgr),
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancelApp := context.WithCancel(sigCtx)
	defer cancelApp()

	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			mgr.Disconnect()
		})
	}
	defer cleanup()

	installShutdownHook(func() {
		cleanup()
		cancelApp()
	})

	stopTrayRaw := startSystemTray(
		"Умный VPN — Автопилот связи",
		func() { openUIWindow(uiURL) },
		func() { mgr.Disconnect() },
		func() {
			cleanup()
			cancelApp()
		},
	)
	var trayOnce sync.Once
	stopTray := func() { trayOnce.Do(stopTrayRaw) }
	defer stopTray()

	go func() {
		<-ctx.Done()
		cleanup()
		stopTray()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if *openBrowser {
		go func() {
			time.Sleep(350 * time.Millisecond)
			openUIWindow(uiURL)
		}()
	}

	fmt.Printf("Умный VPN запущен: %s\n", uiURL)
	fmt.Println("Не закрывайте это окно, пока пользуетесь VPN. Для выхода нажмите Ctrl+C.")
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "Ошибка сервера: %v\n", err)
		os.Exit(1)
	}
}

func runDiagnose(args []string) {
	fs := flag.NewFlagSet("diagnose", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Вывести отчёт в JSON")
	_ = fs.Parse(args)

	doc := diagnostics.NewDoctor()
	report := doc.Run(context.Background())

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}

	fmt.Println("=== Сетевой доктор ===")
	if report.Network.ISP != "" {
		fmt.Printf("Сеть: %s (%s) — %s, %s\n\n", report.Network.ISP, report.Network.ASN, report.Network.City, report.Network.Country)
	}
	for _, c := range report.Checks {
		icon := "[OK]"
		if c.Status == model.StatusWarn {
			icon = "[WARN]"
		} else if c.Status == model.StatusFail {
			icon = "[FAIL]"
		}
		fmt.Printf("%-6s %-32s %s\n", icon, c.Name, c.Detail)
	}
	fmt.Printf("\nВердикт: %s\n", report.Verdict)
	if len(report.Actions) > 0 {
		fmt.Println("Рекомендации:")
		for _, a := range report.Actions {
			fmt.Printf("  - %s\n", a)
		}
	}
}

func runParse(args []string) {
	fs := flag.NewFlagSet("parse", flag.ExitOnError)
	var inputs multiFlag
	fs.Var(&inputs, "input", "URI, путь к файлу или HTTP(S) URL подписки (можно указать несколько раз)")
	asJSON := fs.Bool("json", false, "Вывести в JSON")
	_ = fs.Parse(args)

	nodes, err := loadAllNodes(inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(nodes)
		return
	}

	fmt.Printf("Найдено серверов: %d\n", len(nodes))
	for i, n := range nodes {
		fmt.Printf("%2d. [%s/%s] %s (%s:%d)\n", i+1, n.Protocol, n.Security, n.Name, n.Host, n.Port)
	}
}

func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	var inputs multiFlag
	fs.Var(&inputs, "input", "URI, путь к файлу или HTTP(S) URL подписки (можно указать несколько раз)")
	mode := fs.String("mode", "tunnel", "Режим проверки: tunnel (64 КБ через sing-box) или tcp")
	limit := fs.Int("limit", 0, "Ограничить количество проверяемых узлов (0 = все)")
	timeoutSec := fs.Int("timeout", 8, "Таймаут проверки одного узла в секундах")
	asJSON := fs.Bool("json", false, "Вывести в JSON")
	_ = fs.Parse(args)

	nodes, err := loadAllNodes(inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		os.Exit(1)
	}
	if *limit > 0 && len(nodes) > *limit {
		nodes = nodes[:*limit]
	}

	var results []model.ProbeResult
	if *mode == "tunnel" {
		if _, err := runner.FindSingBox(); err != nil {
			fmt.Fprintf(os.Stderr, "Предупреждение: %v, переключаюсь на режим tcp\n", err)
			results = probe.ProbeAll(context.Background(), nodes, time.Duration(*timeoutSec)*time.Second)
		} else {
			opts := probe.DefaultTunnelOptions()
			opts.Timeout = time.Duration(*timeoutSec) * time.Second
			results = probe.ProbeAllTunnel(context.Background(), nodes, opts)
		}
	} else {
		results = probe.ProbeAll(context.Background(), nodes, time.Duration(*timeoutSec)*time.Second)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return
	}

	printProbeResults(results)
}

func runBuildConfig(args []string) {
	fs := flag.NewFlagSet("build-config", flag.ExitOnError)
	var inputs multiFlag
	fs.Var(&inputs, "input", "URI, путь к файлу или HTTP(S) URL подписки (можно указать несколько раз)")
	port := fs.Int("port", 10808, "Локальный mixed-порт (HTTP + SOCKS5)")
	outPath := fs.String("out", "", "Куда сохранить JSON (если пусто — stdout)")
	_ = fs.Parse(args)

	nodes, err := loadAllNodes(inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		os.Exit(1)
	}

	opts := config.DefaultOptions()
	opts.MixedPort = *port
	data, err := config.BuildSingBoxConfig(nodes, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка генерации конфига: %v\n", err)
		os.Exit(1)
	}

	if _, err := runner.FindSingBox(); err == nil {
		if err := runner.CheckConfig(context.Background(), data); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка валидации sing-box: %v\n", err)
			os.Exit(1)
		}
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, data, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка записи файла: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Конфиг sing-box проверен и сохранён в %s\n", *outPath)
		return
	}
	fmt.Println(string(data))
}

func runConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	var inputs multiFlag
	fs.Var(&inputs, "input", "URI, путь к файлу или HTTP(S) URL подписки (можно указать несколько раз)")
	port := fs.Int("port", 10808, "Локальный mixed-порт (HTTP + SOCKS5)")
	noProbe := fs.Bool("no-probe", false, "Не прогонять 64 КБ тест перед подключением")
	_ = fs.Parse(args)

	nodes, err := loadAllNodes(inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		os.Exit(1)
	}

	activeNodes := nodes
	if !*noProbe {
		fmt.Printf("Проверяю %d узлов реальной скачкой 64 КБ через sing-box...\n", len(nodes))
		results := probe.ProbeAllTunnel(context.Background(), nodes, probe.DefaultTunnelOptions())
		printProbeResults(results)

		var healthy []model.Node
		for _, r := range results {
			if r.Reachable && !r.Throttled {
				healthy = append(healthy, r.Node)
			}
		}
		if len(healthy) == 0 {
			fmt.Fprintln(os.Stderr, "Не найдено ни одного рабочего узла без обрывов.")
			os.Exit(1)
		}
		activeNodes = healthy
		fmt.Printf("\nОтобрано рабочих узлов: %d из %d. Поднимаю туннель...\n", len(healthy), len(nodes))
	}

	opts := config.DefaultOptions()
	opts.MixedPort = *port
	cfgBytes, err := config.BuildSingBoxConfig(activeNodes, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка генерации конфига: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	inst, err := runner.Start(ctx, cfgBytes, *port, 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Не удалось запустить sing-box: %v\n", err)
		os.Exit(1)
	}
	defer inst.Stop()

	fmt.Printf("Туннель запущен! Локальный прокси (HTTP + SOCKS5): 127.0.0.1:%d\n", *port)
	fmt.Printf("Активных узлов в авто-балансировке: %d (RU-сервисы идут напрямую)\n", len(activeNodes))
	fmt.Println("Нажмите Ctrl+C для остановки.")

	<-ctx.Done()
	fmt.Println("\nОстанавливаю туннель...")
}

func printProbeResults(results []model.ProbeResult) {
	for i, r := range results {
		if r.Method == "tunnel" {
			if r.Reachable {
				fmt.Printf("%2d. [OK]        %-28s (%s) %dKB за %dms (%.0f KB/s) score=%d\n",
					i+1, r.Node.Name, r.Node.Protocol, r.BytesDownloaded/1024, r.DownloadMS, r.ThroughputKBps, r.Score)
			} else if r.Throttled {
				fmt.Printf("%2d. [THROTTLED] %-28s (%s) %s\n", i+1, r.Node.Name, r.Node.Protocol, r.Error)
			} else {
				fmt.Printf("%2d. [FAIL]      %-28s (%s) %s\n", i+1, r.Node.Name, r.Node.Protocol, r.Error)
			}
			continue
		}
		if r.Reachable {
			fmt.Printf("%2d. [OK]   %-28s (%s) TCP=%dms TLS=%dms score=%d\n", i+1, r.Node.Name, r.Node.Protocol, r.TCPConnectMS, r.TLSMS, r.Score)
		} else {
			fmt.Printf("%2d. [FAIL] %-28s (%s) err=%s\n", i+1, r.Node.Name, r.Node.Protocol, r.Error)
		}
	}
}

func loadAllNodes(inputs []string) ([]model.Node, error) {
	if len(inputs) == 0 {
		return nil, fmt.Errorf("укажите хотя бы один --input")
	}
	seen := make(map[string]struct{})
	var all []model.Node
	for idx, in := range inputs {
		provider := fmt.Sprintf("sub-%d", idx+1)
		nodes, err := loadNodes(in, provider)
		if err != nil {
			return nil, fmt.Errorf("input #%d: %w", idx+1, err)
		}
		for _, n := range nodes {
			if _, dup := seen[n.ID]; dup {
				continue
			}
			seen[n.ID] = struct{}{}
			all = append(all, n)
		}
	}
	return all, nil
}

func loadNodes(input, provider string) ([]model.Node, error) {
	if strings.TrimSpace(input) == "" {
		return nil, fmt.Errorf("пустой --input")
	}
	normalized := subscription.NormalizeSubscriptionURL(input)
	if strings.HasPrefix(normalized, "http://") || strings.HasPrefix(normalized, "https://") {
		return subscription.FetchAndParse(context.Background(), normalized, provider)
	}
	if data, err := os.ReadFile(input); err == nil {
		return subscription.ParsePayload(string(data), provider)
	}
	return subscription.ParsePayload(input, provider)
}
