# Архитектура режима «Пёсик» (Go + sing-box)

> **Цель документа:** собрать единую спецификацию fail-closed split-routing режима «Пёсик» для клиента на Go + `sing-box` под Windows, macOS, iOS и Android.
>
> **Ключевой инвариант:** защищённые домены (по умолчанию экосистема Google) идут **только** через выбранный VPN-сервер. Туннель не выключается; состояние «VPN выкл» лишь направляет остальной трафик напрямую (`direct_out`). Если сервер недоступен или страна выхода не совпадает с ожидаемой, трафик защищённых доменов **блокируется** (`dog_block`). Без MITM и собственных сертификатов.
>
> **Принцип верификации:** проверенные факты явно отделены от предположений и ограничений API, требующих проверки на целевых версиях ОС, SDK и `sing-box`.

---

## 1. Архитектура по 4 платформам

Общая схема для всех ОС:
- **Управляющий слой на Go (Supervisor):** хранит состояние («Пёсик» / «VPN выкл»), выполняет health-check и проверку страны выхода, атомарно переключает целевой outbound для `dog_protected_out` (`vpn_node_verified` ↔ `dog_block`), обрабатывает события sleep/wake и смены сети.
- **Ядро `sing-box`:** постоянно удерживает `tun` inbound активным.
- **Гарантия страны выхода без MITM:** сам `sing-box` не доказывает криптографически страну выхода exit-ноды. Поэтому Go-супервизор обязан делать pre-connect и периодическую проверку через прокси к доверенному IP/ASN/geo-эндпоинту (или control-plane attestation) **и/или** держать жёсткий whitelist endpoint IP/SNI сервера. При любом сбое или несовпадении страны Go переводит `dog_protected_out` в `dog_block` (никакого fallback на `direct_out`).

| Платформа | Модель TUN и привилегий | Управляющий слой (Go) и kill-switch | Проверенное vs Предположение |
| :--- | :--- | :--- | :--- |
| **Windows** | Служба Windows (`SYSTEM`) + Wintun через `sing-box` `tun` inbound. | Go-служба управляет конфигом; **WFP (Windows Filtering Platform)** как страховка от обхода TUN и «чёрной дыры» при падении ядра. | **Предположение/требует проверки:** точные правила WFP для исключения собственных сокетов транспорта `sing-box` из петли без временного окна утечки при рестарте. |
| **macOS** | `NetworkExtension` (`NEPacketTunnelProvider`), системный `utun`. | Go-демон/XPC управляет профилем; **pf (Packet Filter)** как опциональный аварийный барьер на уровне хоста (если нет MDM-ограничений). | **Проверено:** на Apple-платформах `local` DNS привязан к системному резолверу `NetworkExtension`. **Предположение:** поведение `pf` при динамической пересборке `utun` требует стендовой проверки. |
| **iOS** | `NEPacketTunnelProvider` (sandbox). | Go компилируется через `gomobile`/c-shared внутрь extension. Отдельного `pf`/firewall-демона из App Store нет — изоляция держится внутри `NEPacketTunnelProvider` и `includeAllNetworks` (если доступно по entitlement/OS). | **Предположение/ограничение:** точные entitlement-ограничения и поведение `NEVPN` при сбое провайдера нужно сверять с актуальным Xcode/iOS SDK. |
| **Android** | `VpnService` (`Builder`), системный `tun` fd передаётся в `sing-box`. | Go/Kotlin-слой вызывает `protect()` на сокетах транспорта; маршруты и lockdown-режим ОС как внешний контур. | **Предположение/ограничение:** без root `VpnService` не даёт полноценного системного `nftables`, поэтому часть утечек (обходящий DoH, отдельные системные приложения) закрывается только политикой маршрутов и DNS. |

---

## 2. Матрица путей утечки

| Вектор | Статус | Механизм закрытия / почему закрыть нельзя |
| :--- | :--- | :--- |
| **DNS (UDP/TCP 53)** | **Закрывается** | `action: "hijack-dns"` в `route.rules` + раздельные `dns.servers`: защищённые домены уходят только через remote DNS с `detour` на `dog_protected_out`, остальное — в `dns_direct`. |
| **DoH / DoT / DoQ** | **Частично закрывается** | Без MITM нельзя отличить чужой DoH на `443` от обычного HTTPS. Для защищённых доменов спасает то, что сам домен идёт в `dog_protected_out` (при сбое — `dog_block`). Для *прочих* доменов обходной DoH в браузере/ОС **нельзя гарантированно закрыть** без блокировки IP/ASN известных резолверов или политик MDM/браузера. |
| **IPv6** | **Закрывается (с оговорками)** | Включать IPv6 в TUN с явными правилами маршрутизации/блокировки либо явно подавлять утечки v6 на уровне TUN/ОС; при `auto_route` контролировать привязку и маршруты IPv6. |
| **QUIC (UDP 443)** | **Закрывается для защищённых доменов** | `sniff` извлекает SNI из QUIC; защищённые домены уходят в `dog_protected_out` (или `dog_block`). Для незащищённых доменов при «VPN выкл» QUIC идёт `direct_out` (штатное поведение). |
| **WebRTC** | **Частично закрывается** | STUN/TURN-трафик проходит через TUN; однако раскрытие локальных/сетевых кандидатов через API браузера **нельзя полностью закрыть на уровне TUN** без политик браузера. |
| **ECH (Encrypted Client Hello)** | **Критичный риск** | При ECH внешний SNI может быть скрыт за outer-доменом. Если домен не попал в DNS-правило до TLS/QUIC, `sniff` по inner SNI не сработает. Закрывается связкой DNS-правил + `reverse_mapping` + жёстким `block` при неясном домене (и проверкой поведения конкретной версии `sing-box` с ECH). |
| **Фоновые процессы** | **Закрывается** | Постоянный TUN (`auto_route` / системный VPN). Исключение — процессы с обходом TUN (`exclude_uid` / `protect()`), куда нельзя направлять защищённые домены. |
| **Сон / пробуждение** | **Риск (нужны хуки)** | После wake возможны старые сокеты и гонки DNS. Go-супервизор обязан принудительно сделать re-probe страны выхода до открытия защищённых потоков (на время probe — `dog_block`). |
| **Смена сети (Wi-Fi ↔ LTE)** | **Риск (нужны хуки)** | При смене интерфейса требуется перебинд/перепроверка выхода; на время probe защищённые домены остаются в `dog_block`. |
| **Падение приложения** | **Частично закрывается** | На desktop (Windows/macOS) — авторестарт службы + `WFP`/`pf`. На iOS/Android — системный lockdown/перезапуск VPN; при краше самого `NEPacketTunnelProvider` на iOS **абсолютную нулевую утечку** гарантировать сложнее, чем с `WFP`. |

---

## 3. Конфиг `sing-box` (базовый шаблон)

> **Примечание по версиям:** в `sing-box` 1.11+ используется `action: "route"` / `action: "sniff"`, в 1.12+ — типизированные DNS-серверы (`type: "https"`, `type: "local"`). Перед продакшном обязательно валидировать конфиг командой `sing-box check -c config.json`.

```json
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "reverse_mapping": true,
    "servers": [
      {
        "tag": "dns_proxy",
        "type": "https",
        "server": "dns.google",
        "detour": "dog_protected_out"
      },
      {
        "tag": "dns_direct",
        "type": "local",
        "prefer_go": false
      }
    ],
    "rules": [
      {
        "domain_suffix": [
          "google.com",
          "gstatic.com",
          "googleapis.com",
          "googleusercontent.com",
          "googlevideo.com"
        ],
        "action": "route",
        "server": "dns_proxy"
      }
    ],
    "final": "dns_direct"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun_in",
      "auto_route": true,
      "strict_route": true,
      "stack": "mixed"
    }
  ],
  "outbounds": [
    {
      "type": "block",
      "tag": "dog_block"
    },
    {
      "type": "direct",
      "tag": "direct_out"
    },
    {
      "type": "vless",
      "tag": "vpn_node_verified",
      "server": "REPLACE_WITH_SERVER_IP_OR_HOST",
      "server_port": 443,
      "uuid": "REPLACE_WITH_UUID"
    },
    {
      "type": "selector",
      "tag": "dog_protected_out",
      "outbounds": [
        "dog_block",
        "vpn_node_verified"
      ],
      "default": "dog_block"
    }
  ],
  "route": {
    "final": "direct_out",
    "auto_detect_interface": true,
    "rules": [
      {
        "protocol": "dns",
        "action": "hijack-dns"
      },
      {
        "action": "sniff"
      },
      {
        "domain_suffix": [
          "google.com",
          "gstatic.com",
          "googleapis.com",
          "googleusercontent.com",
          "googlevideo.com"
        ],
        "action": "route",
        "outbound": "dog_protected_out"
      }
    ]
  }
}
```

**Как работает режим по умолчанию (fail-closed):**
- `dog_protected_out` стартует с `default: "dog_block"`.
- Пока Go-супервизор не подтвердил доступность сервера **и** страну выхода, все защищённые домены и их DNS-запросы (`detour: "dog_protected_out"`) падают в `dog_block`.
- При переключении «VPN выкл» правило для защищённых доменов **не снимается**; напрямую (`direct_out`) идёт только остальной трафик.

---

## 4. Структура Go-супервизора (концепция)

```text
supervisor/
├── state.go          // Конечный автомат: Booting -> Probing -> Verified -> Blocked
├── probe.go          // Проверка IP/ASN/страны выхода строго через vpn_node_verified
├── singbox_ctrl.go   // Управление selector (dog_protected_out) через Clash API / IPC
├── netwatch.go       // Подписка на события sleep/wake и смены сетевого интерфейса
├── firewall_win.go   // Управление WFP-фильтрами (Windows)
├── firewall_mac.go   // Управление pf-правилами (macOS)
└── recovery.go       // Ручной аварийный откат (только по явному действию пользователя)
```

**Переходы конечного автомата:**
1. `Booting` → `Probing` (`dog_protected_out = dog_block`).
2. `Probing` → `Verified` **только если** одновременно: TCP/TLS handshake к серверу успешен, probe-ответ получен, страна выхода совпадает с политикой (`dog_protected_out = vpn_node_verified`).
3. Любой таймаут, неверная страна, `wake`, смена сети → мгновенно `Blocked` (`dog_protected_out = dog_block`) и повторный `Probing` с backoff.

---

## 5. План тестов с захватом трафика и откат

### 5.1. Захват трафика
- Захват ведётся **на физическом интерфейсе (NIC)**, а не на `tun`: `tcpdump` / `tshark` / Wireshark.
- Параллельно пишутся логи `sing-box` с тегами `inbound`, `outbound` и DNS-серверов.

### 5.2. Обязательные сценарии
1. **Штатный «Пёсик»:** запросы к `google.com` и `example.com` при «VPN выкл».
   - *Ожидание:* в pcap на физическом NIC для `google.com` виден только зашифрованный трафик до IP VPN-сервера; `example.com` идёт напрямую.
2. **Сервер недоступен (blackhole/drop IP сервера):**
   - *Ожидание:* `google.com` получает таймаут/отказ (`dog_block`), **0 пакетов** к реальным IP Google в обход туннеля.
3. **Неверная страна выхода:** эмуляция неверного geo-ответа на probe.
   - *Ожидание:* `dog_protected_out` переключается в `dog_block`.
4. **DNS / IPv6 / QUIC:**
   - `dig @1.1.1.1 google.com` и `dig @1.1.1.1 google.com AAAA` — не должны уходить в обход `hijack-dns`.
   - HTTP/3 (QUIC UDP 443) к `google.com` при недоступном сервере — должен блокироваться.
5. **Смена сети (Wi-Fi ↔ LTE) и sleep/wake:**
   - Проверка, что до завершения нового probe защищённые домены не утекают в `direct_out`.
6. **Падение процесса (`SIGKILL`):**
   - Проверка поведения `WFP`/`pf` на desktop и lockdown-режима на mobile.

### 5.3. План отката, если пропала сеть
1. **Никогда** не делать автоматический fallback защищённых доменов в `direct_out` при ошибке probe.
2. Предусмотреть в Go/UI явную ручную команду **«Аварийный сброс»**:
   - переключение `dog_protected_out` в `direct_out` (только после подтверждения пользователя), **или**
   - полная остановка службы и снятие временных `WFP`/`pf`-правил.
3. На iOS/Android аварийный откат выполняется отключением VPN-профиля в системных настройках ОС.

---

## 6. Новые протоколы и подходы: плюсы и минусы

| Подход / протокол | Плюсы | Минусы / риски |
| :--- | :--- | :--- |
| **MASQUE / CONNECT-IP** | Нативный UDP/QUIC-туннель, устойчивее переносит смену сетей и NAT-rebinding. | Не решает задачу «страны выхода» сам по себе; требует поддержки на сервере и проверки в целевой версии `sing-box`. |
| **Remote DNS через туннель + `reverse_mapping`** | Снижает риск DNS-утечек и помогает связывать IP с доменом после резолва. | Дополнительная задержка и полная зависимость DNS защищённых доменов от живости ноды. |
| **Attestation / control-plane проверка exit-страны** | Даёт реальную гарантию политики «страна та же», а не косвенное предположение. | Усложняет инфраструктуру и добавляет точку отказа (при сбое — fail-closed `dog_block`). |
| **Selector `dog_protected_out` + Go-супервизор** | Мгновенный fail-closed без пересоздания TUN и без поломки режима «VPN выкл». | Требует строгой атомарности переключения и старта строго с `default: "dog_block"`. |