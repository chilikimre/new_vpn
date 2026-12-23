package service

import (
	"slices"
	"strings"
	"time"

	"new-vpn/core/internal/model"
)

// presetPolicy задаёт поведение автопилота для выбранного режима работы.
type presetPolicy struct {
	Name             string
	TickInterval     time.Duration // частота проверки активного сервера
	HeavyEveryTicks  int           // каждые N тиков прогоняем тяжёлый тест топ-5
	FullEveryTicks   int           // каждые N тиков допроверяем весь пул
	FailLimit        int           // сколько провалов подряд до переключения
	BetterMultiplier float64       // во сколько раз кандидат должен быть лучше текущего
	BetterStreak     int           // сколько замеров подряд кандидат должен выигрывать
	SwitchCooldown   time.Duration // минимальная пауза между авто-переключениями
	PreferLatency    bool          // в gaming важнее задержка (DownloadMS), а не полоса
	PreferStealth    bool          // в stealth приоритет у REALITY / TLS / WS / gRPC и не-QUIC
	HeavyURL         string
	HeavyBytes       int64
}

func policyForPreset(preset string) presetPolicy {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "streaming":
		return presetPolicy{
			Name:             "streaming",
			TickInterval:     20 * time.Second,
			HeavyEveryTicks:  3,  // раз в 1 мин
			FullEveryTicks:   15, // раз в 5 мин
			FailLimit:        2,
			BetterMultiplier: 1.25, // быстрее переходит на более скоростной канал для 4K
			BetterStreak:     2,
			SwitchCooldown:   time.Minute,
			HeavyURL:         "https://speed.cloudflare.com/__down?bytes=524288",
			HeavyBytes:       524288, // 512 КБ для честного замера пропускной способности
		}
	case "gaming":
		return presetPolicy{
			Name:             "gaming",
			TickInterval:     15 * time.Second,
			HeavyEveryTicks:  4,  // раз в 1 мин (лёгкий замер задержки чаще)
			FullEveryTicks:   20, // раз в 5 мин
			FailLimit:        1,  // мгновенный уход при первом обрыве
			BetterMultiplier: 1.35,
			BetterStreak:     2,
			SwitchCooldown:   90 * time.Second, // не дёргать сервер во время матча без веской причины
			PreferLatency:    true,
			HeavyURL:         heavyURL,
			HeavyBytes:       262144,
		}
	case "stealth":
		return presetPolicy{
			Name:             "stealth",
			TickInterval:     15 * time.Second,
			HeavyEveryTicks:  3,  // раз в 45 с
			FullEveryTicks:   16, // раз в 4 мин
			FailLimit:        1,  // сразу уходим с узла, который начал рваться под ТСПУ
			BetterMultiplier: 1.25,
			BetterStreak:     2,
			SwitchCooldown:   45 * time.Second,
			PreferStealth:    true,
			HeavyURL:         heavyURL,
			HeavyBytes:       262144,
		}
	default: // balanced
		return presetPolicy{
			Name:             "balanced",
			TickInterval:     20 * time.Second,
			HeavyEveryTicks:  3,  // раз в 1 мин
			FullEveryTicks:   15, // раз в 5 мин
			FailLimit:        2,
			BetterMultiplier: 1.30,
			BetterStreak:     2,
			SwitchCooldown:   time.Minute,
			HeavyURL:         heavyURL,
			HeavyBytes:       262144,
		}
	}
}

// stealthBonus возвращает приоритет маскировки узла для режима Анти-ТСПУ.
// Выше = устойчивее против блокировок (VLESS+REALITY > TCP/WS/gRPC+TLS > Hysteria2/TUIC/UDP).
func stealthTier(n model.Node) int {
	sec := strings.ToLower(n.Security)
	net := strings.ToLower(n.Network)
	if n.Protocol == model.ProtocolVLESS && sec == "reality" {
		return 3
	}
	if n.Protocol == model.ProtocolVLESS || n.Protocol == model.ProtocolTrojan {
		if sec == "tls" || net == "ws" || net == "grpc" || net == "httpupgrade" || net == "xhttp" {
			return 2
		}
		return 1
	}
	// Hysteria2 / TUIC часто режутся по UDP/QUIC на жёстких ТСПУ.
	if n.Protocol == model.ProtocolHysteria2 || n.Protocol == model.ProtocolTUIC {
		return 0
	}
	return 1
}

// orderCandidatesForRace упорядочивает узлы перед гонкой под выбранный пресет.
// В stealth первыми идут REALITY/TLS-узлы, чтобы первый найденный был максимально устойчивым.
func orderCandidatesForRace(nodes []model.Node, p presetPolicy) []model.Node {
	out := append([]model.Node(nil), nodes...)
	if p.PreferStealth {
		slices.SortStableFunc(out, func(x, y model.Node) int {
			return stealthTier(y) - stealthTier(x)
		})
	}
	return out
}
