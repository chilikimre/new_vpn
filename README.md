# new-vpn

Кроссплатформенный агрегатор прокси-подписок и «Сетевой доктор» (единое Go-ядро + будущий UI на Flutter).

## Структура проекта

- `core/` — Go-модуль ядра:
  - `internal/subscription` — парсер подписок и ссылок (`vless://`, `hysteria2://`, `trojan://`, `ss://`, base64 и HTTP URL)
  - `internal/diagnostics` — «Сетевой доктор» (оператор/ASN, DNS, проходимость UDP/QUIC, тест обрыва потока 64 КБ)
  - `internal/probe` — конкурентная проверка и ранжирование узлов
  - `internal/config` — генератор конфигов `sing-box` с `urltest` авто-переключением и RU split-tunneling
  - `cmd/vpn-doctor` — CLI-прототип для тестирования ядра

## Быстрый старт

```bash
cd /mnt/d/new-vpn/core
go test ./...
go run ./cmd/vpn-doctor diagnose
```
