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

## Android (тестовая версия)

[Скачать APK](https://github.com/chilikimre/new_vpn/releases) (Android 10+, arm64).

1. Откройте файл и разрешите установку из этого источника.
2. Вставьте свой ключ или ссылку подписки и нажмите «Подключить».
3. Разрешите VPN.

Серверы в приложение не входят. Версия тестовая.

Внутри используются [sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0) и [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT).
