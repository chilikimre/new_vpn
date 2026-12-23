package diagnostics

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"new-vpn/core/internal/model"
)

// Doctor runs automated network checks to identify ISP / DPI / UDP / DNS issues.
type Doctor struct {
	Timeout time.Duration
}

// NewDoctor returns a Doctor with sensible defaults.
func NewDoctor() *Doctor {
	return &Doctor{Timeout: 6 * time.Second}
}

// Run executes the diagnostic checklist and produces a human-readable Russian verdict.
func (d *Doctor) Run(ctx context.Context) model.DiagnosticReport {
	report := model.DiagnosticReport{
		Timestamp: time.Now().UTC(),
	}

	netInfo, ispCheck := d.checkISP(ctx)
	report.Network = netInfo
	report.Checks = append(report.Checks, ispCheck)

	dnsCheck := d.checkDNS(ctx)
	report.Checks = append(report.Checks, dnsCheck)

	udpCheck := d.checkUDP(ctx)
	report.Checks = append(report.Checks, udpCheck)

	payloadCheck := d.checkPayloadTransfer(ctx)
	report.Checks = append(report.Checks, payloadCheck)

	verdict, recs, actions := buildVerdict(netInfo, dnsCheck, udpCheck, payloadCheck)
	report.Verdict = verdict
	report.RecommendedProtocols = recs
	report.Actions = actions

	return report
}

func (d *Doctor) checkISP(ctx context.Context) (model.NetworkInfo, model.CheckResult) {
	start := time.Now()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Timeout: d.Timeout, Transport: tr}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/", nil)
	if err != nil {
		return model.NetworkInfo{}, model.CheckResult{
			ID: "isp", Name: "Интернет и оператор (ASN)", Status: model.StatusFail, Detail: err.Error(),
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return model.NetworkInfo{}, model.CheckResult{
			ID:        "isp",
			Name:      "Интернет и оператор (ASN)",
			Status:    model.StatusFail,
			LatencyMS: time.Since(start).Milliseconds(),
			Detail:    fmt.Sprintf("Не удалось определить внешний IP/оператора: %v", err),
		}
	}
	defer resp.Body.Close()

	var parsed struct {
		Success    bool   `json:"success"`
		IP         string `json:"ip"`
		Country    string `json:"country"`
		City       string `json:"city"`
		Connection struct {
			ASN int    `json:"asn"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&parsed); err != nil || !parsed.Success {
		return model.NetworkInfo{}, model.CheckResult{
			ID:        "isp",
			Name:      "Интернет и оператор (ASN)",
			Status:    model.StatusWarn,
			LatencyMS: time.Since(start).Milliseconds(),
			Detail:    "Интернет есть, но метаданные оператора не получены",
		}
	}

	info := model.NetworkInfo{
		PublicIP: parsed.IP,
		ISP:      parsed.Connection.ISP,
		ASN:      fmt.Sprintf("AS%d", parsed.Connection.ASN),
		Country:  parsed.Country,
		City:     parsed.City,
	}
	detail := fmt.Sprintf("%s (%s), %s, %s", info.ISP, info.ASN, info.City, info.Country)
	return info, model.CheckResult{
		ID:        "isp",
		Name:      "Интернет и оператор (ASN)",
		Status:    model.StatusOK,
		LatencyMS: time.Since(start).Milliseconds(),
		Detail:    detail,
	}
}

func (d *Doctor) checkDNS(ctx context.Context) model.CheckResult {
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()

	resolver := &net.Resolver{}
	ips, err := resolver.LookupHost(cctx, "cloudflare.com")
	lat := time.Since(start).Milliseconds()
	if err != nil || len(ips) == 0 {
		return model.CheckResult{
			ID:        "dns",
			Name:      "Системный DNS",
			Status:    model.StatusFail,
			LatencyMS: lat,
			Detail:    fmt.Sprintf("Сбой резолвинга DNS: %v", err),
		}
	}

	for _, ip := range ips {
		if strings.HasPrefix(ip, "127.") || ip == "0.0.0.0" {
			return model.CheckResult{
				ID:        "dns",
				Name:      "Системный DNS",
				Status:    model.StatusWarn,
				LatencyMS: lat,
				Detail:    fmt.Sprintf("Подозрительный ответ DNS (%s) — возможна подмена", ip),
			}
		}
	}

	return model.CheckResult{
		ID:        "dns",
		Name:      "Системный DNS",
		Status:    model.StatusOK,
		LatencyMS: lat,
		Detail:    fmt.Sprintf("Резолвинг работает (%d ms, %s)", lat, ips[0]),
	}
}

func (d *Doctor) checkUDP(ctx context.Context) model.CheckResult {
	start := time.Now()
	dialer := net.Dialer{Timeout: 3 * time.Second}

	conn, err := dialer.DialContext(ctx, "udp", "1.1.1.1:53")
	if err != nil {
		return model.CheckResult{
			ID:        "udp",
			Name:      "Проходимость UDP / QUIC",
			Status:    model.StatusFail,
			LatencyMS: time.Since(start).Milliseconds(),
			Detail:    fmt.Sprintf("Не удалось открыть UDP-сокет: %v", err),
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := conn.Write(query); err != nil {
		return model.CheckResult{
			ID:        "udp",
			Name:      "Проходимость UDP / QUIC",
			Status:    model.StatusFail,
			LatencyMS: time.Since(start).Milliseconds(),
			Detail:    fmt.Sprintf("Ошибка отправки UDP: %v", err),
		}
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	lat := time.Since(start).Milliseconds()
	if err != nil || n < 12 {
		return model.CheckResult{
			ID:        "udp",
			Name:      "Проходимость UDP / QUIC",
			Status:    model.StatusFail,
			LatencyMS: lat,
			Detail:    "UDP-ответ не пришёл (возможна фильтрация UDP/QUIC оператором)",
		}
	}

	return model.CheckResult{
		ID:        "udp",
		Name:      "Проходимость UDP / QUIC",
		Status:    model.StatusOK,
		LatencyMS: lat,
		Detail:    fmt.Sprintf("Внешний UDP проходит (%d ms)", lat),
	}
}

func (d *Doctor) checkPayloadTransfer(ctx context.Context) model.CheckResult {
	start := time.Now()
	client := &http.Client{
		Timeout: d.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	const targetBytes = 65536
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=65536", nil)
	if err != nil {
		return model.CheckResult{ID: "payload_64k", Name: "Тест обрыва потока (64 КБ TLS)", Status: model.StatusFail, Detail: err.Error()}
	}

	resp, err := client.Do(req)
	if err != nil {
		return model.CheckResult{
			ID:        "payload_64k",
			Name:      "Тест обрыва потока (64 КБ TLS)",
			Status:    model.StatusFail,
			LatencyMS: time.Since(start).Milliseconds(),
			Detail:    fmt.Sprintf("Соединение не установилось или сброшено: %v", err),
		}
	}
	defer resp.Body.Close()

	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, targetBytes))
	lat := time.Since(start).Milliseconds()
	if readErr != nil || n < 32768 {
		return model.CheckResult{
			ID:        "payload_64k",
			Name:      "Тест обрыва потока (64 КБ TLS)",
			Status:    model.StatusFail,
			LatencyMS: lat,
			Detail:    fmt.Sprintf("Поток оборвался на %d байтах (признак DPI/ТСПУ-троттлинга на ~16 КБ)", n),
		}
	}

	status := model.StatusOK
	detail := fmt.Sprintf("Скачано %d КБ без обрыва за %d ms", n/1024, lat)
	if lat > 2500 {
		status = model.StatusWarn
		detail = fmt.Sprintf("Скачано %d КБ, но медленно (%d ms) — возможен шейпинг", n/1024, lat)
	}

	return model.CheckResult{
		ID:        "payload_64k",
		Name:      "Тест обрыва потока (64 КБ TLS)",
		Status:    status,
		LatencyMS: lat,
		Detail:    detail,
	}
}

func buildVerdict(netInfo model.NetworkInfo, dns, udp, payload model.CheckResult) (string, []model.Protocol, []string) {
	ispName := netInfo.ISP
	if ispName == "" {
		ispName = "вашей сети"
	}

	if dns.Status == model.StatusFail && payload.Status == model.StatusFail {
		return fmt.Sprintf("На %s сейчас нет стабильного выхода в интернет или заблокирован системный DNS.", ispName),
			[]model.Protocol{model.ProtocolVLESS},
			[]string{"Проверьте подключение к сети", "Включите шифрованный DNS (DoH/DoT) в настройках клиента"}
	}

	if udp.Status == model.StatusFail {
		return fmt.Sprintf("На %s режется или нестабилен UDP — Hysteria2 и TUIC могут не завестись. Лучше использовать VLESS Reality (TCP/XHTTP).", ispName),
			[]model.Protocol{model.ProtocolVLESS, model.ProtocolTrojan},
			[]string{"Приоритезировать TCP-транспорты (VLESS Reality / XHTTP)", "Исключить Hysteria2 из авто-выбора для этой сети"}
	}

	if payload.Status == model.StatusFail {
		return fmt.Sprintf("На %s обнаружен обрыв TLS-потока (похоже на ТСПУ-троттлинг ~16 КБ). Обычный пинг будет врать — нужен Reality или XHTTP со сменой SNI.", ispName),
			[]model.Protocol{model.ProtocolVLESS, model.ProtocolHysteria2},
			[]string{"Использовать VLESS Reality с чистым SNI", "Включить авто-проверку реальной скачкой вместо пинга"}
	}

	return fmt.Sprintf("Сеть (%s) выглядит здоровой: DNS, UDP и передача 64 КБ проходят без обрывов. Подойдут и VLESS Reality, и быстрый Hysteria2.", ispName),
		[]model.Protocol{model.ProtocolVLESS, model.ProtocolHysteria2, model.ProtocolTrojan},
		[]string{"Оставить авто-балансировку между VLESS Reality и Hysteria2"}
}
