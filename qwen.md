# «Пёсик»: план (без кода). Финальный JSON/Go — после вашего «да»

Легенда достоверности: **✔** — устойчивый факт/проверенная механика; **⚠** — требует проверки на стенде или сверки с версией API (я не буду выдавать это за проверенное).

---

## 0. Инварианты и границы возможного

**Инварианты (то, что тестируем как аксиомы):**
1. Защищённый трафик существует только в двух состояниях: «через выбранный exit с подтверждённой страной» или «заблокирован». Третьего (direct) нет никогда.
2. Туннель как интерфейс не поднимается/опускается по тумблеру. «VPN выкл» = смена маршрута для *незащищённого* трафика внутри того же туннеля.
3. Неизвестность = блок. Не смогли определить страну, не смогли классифицировать соединение, не ответили пробы — защищённое блокируется.
4. Никакого автоматического failover на другой сервер для защищённого множества (иначе страна выхода сменится молча).

**Что без MITM невозможно в принципе (и это надо честно написать в доке продукта):**
- Классификация только по DNS-ответам, SNI/ClientHello и IP-префиксам. URL, Host внутри TLS, содержимое — недоступны.
- **Domain fronting** (внешний SNI разрешённого домена, внутри — Google) не детектируется. ✔
- **ECH**: внешний SNI = public_name CDN. Против Google это лечится IP-префиксами, против «Google за чужим CDN» — нет. ✔
- Приложение, которое намеренно хочет утечь (свой DoH на нестандартный IP + ECH + fronting), выиграет. Мы гарантируем поведение для стандартных браузеров/ОС, не для злонамеренного софта.

---

## 1. Общая архитектура

**Разделение плоскостей (ключ к пункту «падение приложения»):**

| Компонент | Роль | Что при падении |
|---|---|---|
| Control plane (Go, UI/демон) | генерация конфига, верификация страны, state-machine, OS-firewall, watchdog | data plane продолжает работать на last-known-good, default = block |
| Data plane (sing-box) | TUN, DNS, маршрутизация, sniff, outbound'ы | OS-level фильтры остаются → fail-closed |
| OS-щит (WFP / pf / includeAllNetworks / lockdown) | блокировка защищённых префиксов мимо туннеля | независим от процесса, переживает краш и reboot |

**sing-box: библиотека или процесс?**
- Desktop: рекомендую **подпроцесс** (изоляция паник, простой супервизор, отдельный рестарт без потери UI) ✔ по опыту эксплуатации; встраивание `box.New()` тоже возможно ⚠ (стабильность публичного API я не гарантирую).
- Mobile: **только встраивание** (`experimental/libbox`, gomobile AAR / XCFramework) — так устроены официальные клиенты sing-box ✔. Точные сигнатуры `PlatformInterface` сверю по версии ⚠.

**Граф outbound'ов (сердце режима):**
- `dog-exit` — **selector**, члены: `[server-1, server-2, block]`. Control plane выставляет `block` при любой проблеме.
- `rest-exit` — selector: `[direct, server-1, ...]`. «VPN выкл» → `direct`.
- `direct` с привязкой к физической интерфейсу (`bind_interface` / `route.auto_detect_interface`) — иначе петля ✔.
- `block` — штатный outbound sing-box ✔.

Переключение — через Clash-API (`PUT /proxies/{selector}`) без рестарта ⚠ (поддержку селекторов в sing-box считаю наличия, но проверю на пиннутой версии). Это даёт мгновенный fail-closed за миллисекунды, а не «перезапуск туннеля за 3 секунды», во время которого пакеты утекают.

**Верификация страны (нельзя доверять серверу):**
1. Подняли туннель → состояние `VERIFYING`, защищённое = block.
2. Проба **через туннель** на наш control-endpoint (не Google, чтобы не было бутстрап-дедлока) → узнаём exit IP (v4 и v6 отдельно).
3. GeoIP: локальная БД (MaxMind GeoLite2) + минимум один внешний источник; расхождение = block.
4. Sanity: exit IP ≠ наш публичный IP (защита от петли/«туннель не работает»), exit IP не в списке ASN провайдера пользователя.
5. DNS для защищённого резолвится **резолвером внутри туннеля** — иначе Google отдаст вам GGC-ноду внутри вашего же ISP, и «Google» уедет локально ✔ (важнейший нюанс, см. §3).
6. Репроверка каждые 30–60 с + триггер на смену сети/выход из сна. Гистерезис против флаппинга.

**Матрица состояний:**

| Состояние | Защищённое | Остальное |
|---|---|---|
| VPN ON, verified | выбранный сервер | сервер |
| VPN OFF (тумблер), verified | выбранный сервер | direct |
| VERIFYING / DOWN / country mismatch | **block** | direct |
| «Защита выключена» (отдельное явное действие + подтверждение) | direct | direct |

---

## 2. Архитектура по платформам

### Windows 10/11
- Data plane: служба (LocalSystem) + `wintun.dll`, TUN, `auto_route`, `strict_route`, stack `system`/`mixed`.
- **WFP** (usermode, `fwpuclnt.dll`, без драйвера) — свой provider/sublayer, фильтры на ALE_AUTH_CONNECT/RECV_ACCEPT: блок Google-префиксов v4/v6 на физических интерфейсах, блок UDP/443 к ним, блок 53/853 наружу кроме нашего резолвера. Фильтры **persistent** (переживают reboot) ✔.
- **NRPT** + `Set-DnsClientServerAddress`: Windows умеет multi-homed DNS (рассылает запросы на все интерфейсы) — главная штатная утечка ✔; лечится `strict_route` + WFP + NRPT.
- DoH Windows 11 (`EnableAutoDoh`) — выключить/зафиксировать ⚠ (точное имя ключа сверю).
- Go-обвязка WFP: готовых зрелых биндингов не назову уверенно ⚠ → планирую тонкий C-shim или прямые syscall'ы.
- Служба: recovery-политика SCM, watchdog на `NotifyAddrChange`/NetworkListManager, сон/пробуждение.

### macOS
- Два варианта дистрибуции:
  - **A (рекомендую для вне-App Store):** LaunchDaemon (root) + `utun` через sing-box + **pf anchor** + DNS через SystemConfiguration dynamic store. Ставится `SMAppService`, нотариализация ✔.
  - **B:** NetworkExtension packet tunnel provider (System Extension). Требует entitlement `com.apple.developer.networking.networkextension` и одобрения Apple ⚠ — organisational risk, не технический.
- pf: `block drop out quick on en0 inet to <google-v4>`, аналогично inet6 + UDP/443. pf не умеет домены — только префиксы ✔.
- DNS: сервис туннеля получает `ServerAddresses`, scoped-resolver'ы mDNSResponder — отдельный тест-кейс ⚠.
- `strict_route` в sing-box документирован как anti-leak для macOS ✔ (объём защиты проверю).
- Сон/пробуждение: `NWPathMonitor` + IOKit power notifications, ре-верификация страны.

### iOS
- `NEPacketTunnelProvider` + libbox, `NETunnelProviderProtocol`.
- **`includeAllNetworks = true`** + `excludeLocalNetworks` — это даёт OS-level fail-closed: если расширение убито системой, iOS не пускает трафик мимо ✔. Важно: наш `direct` outbound — это сокет самого провайдера, он идёт мимо туннеля легально ⚠ (проверю поведение), поэтому семантика «VPN выкл» сохраняется.
- Цена: `includeAllNetworks` ломает часть системных сервисов (captive portal, AirDrop, Wi-Fi Calling) — известны жалобы ✔/⚠. Нужен тест-матрица и, возможно, `excludeAPNs`/`excludeCellularServices` ⚠ (имена свойств сверю по заголовкам SDK).
- On-demand `NEOnDemandRuleConnect` всегда + `reassertTimeout` ⚠.
- Жёсткий лимит памяти расширения (порядка десятков МБ) → следи за размером rule-set'ов и GeoIP-БД ✔/⚠.
- IPv6-only/NAT64 сети (сотовые) — обязательный тест ✔.
- iCloud Private Relay при активном VPN — поведение не берусь утверждать ⚠, отдельный тест.

### Android
- `VpnService` + libbox, `Builder.addRoute(0.0.0.0/0)` **и** `::/0`, `addDnsServer`, `setUnderlyingNetworks` при смене сети ✔.
- Сокеты аутбаундов: `protect()` через `PlatformInterface` ✔.
- **Always-on VPN + «Block connections without VPN» (lockdown)** — единственный настоящий OS-level kill-switch ✔. Без device owner — только через экран настроек (`setAlwaysOnVpnPackage` требует DO ⚠). В UX: обязательный онбординг-шаг, баннер «защита неполная» пока не включено.
- `allowBypass()` **не** включать; `addDisallowedApplication` — опасная ручка: исключённые приложения обходят режим целиком ✔ → по умолчанию пусто, для браузеров запретить.
- Private DNS (DoT): по моим данным не применяется к VPN-сети ⚠ — проверю на 13/14/15/16; независимо блокирую исходящий 853.
- Foreground service type под Android 14+ ⚠ (обычно `specialUse` с декларацией).
- **GMS-последствие:** Play Services постоянно ходит в Google. Fail-closed по всему Google = умирают push, Play Store, часть системных проверок. Нужно решить продуктовый вопрос (§7).

---

## 3. Все пути утечки

| Вектор | Чем закрыт | Остаточный риск / почему нельзя закрыть полностью |
|---|---|---|
| **DNS системный** | Все :53 hijack в sing-box (`hijack-dns`), DNS слушатель на TUN-адресе, OS-фильтр 53/853 наружу | Приложения с хардкодом IP резолвера на нестандартном порту — вне модели |
| **DoH браузера** | Chrome→`dns.google` (в защищённом множестве), Firefox TRR→Cloudflare: правило reject по IP/домену резолверов; браузер откатывается на системный DNS ✔ | DoH на неизвестный IP + ECH — не детектируется без MITM |
| **DoT/DoQ** | Блок TCP/UDP 853, UDP/853 на OS-щите | DoQ на 443 к неизвестному IP — то же |
| **DDR/DNR (авто-апгрейд до DoH)** | Наш резолвер не анонсирует DoH; блок известных endpoint'ов | — |
| **IPv6** | AAAA-фильтр для защищённого + `::/0` в TUN + OS-блок Google-v6 на физике | Если у exit нет v6 — часть сайтов станет недоступна (это корректный fail-closed, но UX-боль) |
| **QUIC/HTTP-3** | UDP маршрутизируется теми же правилами; sniff QUIC ClientHello ⚠; при DOWN — блок UDP/443 к Google → браузер падает на TCP ✔ | ECH поверх QUIC — SNI не виден, спасают IP-префиксы |
| **ECH** | DNS-правило `query_type=HTTPS` → reject для защищённого (без HTTPS RR нет ECH-конфига) + IP-префиксный «хребет» | Ломает alt-svc/h3-подсказки (некритично); ECH-конфиг из другого канала — не покрываем |
| **Фрагментированный ClientHello / большой PQ-hello** | Sniff может не собрать SNI ⚠ → fallback на IP-правило | Класс «сломали sniff специально» — вне модели |
| **WebRTC** | STUN к Google — в защищённом множестве; рекомендую весь не-DNS UDP гнать в туннель | **mDNS-кандидаты и host-IP утекают в LAN** — без политик браузера (`WebRtcIPHandling`, `ice.no_host`) не закрывается ✔. Это утечка *реального IP сайту*, а не «Google мимо туннеля» — разные вещи, надо разделять в доке |
| **GGC / CDN-ноды Google внутри ISP** | Резолв защищённого **только через туннельный резолвер** + SNI + IP-списки | Префиксы GGC живут в ASN провайдера и в `goog.json` не входят ✔ → чистый IP-матч их пропустит; спасает DNS-маппинг + `dns.reverse_mapping` |
| **Фоновые процессы / телеметрия** | Full-device TUN + `strict_route` → всё внутри sing-box | Android: приложения в disallow-list обходят; iOS: системные сервисы при `excludeAPNs` и т.п. |
| **Captive portal / connectivity check** | `connectivitycheck.gstatic.com` — Google. При DOWN блокируется → ОС рисует «нет интернета» и может избегать Wi-Fi ✔ | Развилка: либо резолв/проверка через туннель, либо явное согласие пользователя пустить её напрямую. Молча «дырявить» не будем |
| **Сон/пробуждение** | Watchdog, ре-верификация, `block` до подтверждения; OS-щит статичен | Окно между wake и первым пакетом закрыто именно OS-щитом, а не логикой приложения |
| **Смена сети (Wi-Fi↔LTE)** | Path monitor → `VERIFYING` (мгновенный block) → переподключение → probe → OK | Гонки маршрутов при `auto_route` — отдельный тест |
| **Падение UI/control plane** | Data plane живёт на last-known-good с default-block; OS-щит персистентен | — |
| **Падение data plane** | Windows: SCM recovery + WFP persistent; macOS: launchd KeepAlive + pf; iOS: includeAllNetworks + on-demand; Android: lockdown | Без включённого lockdown на Android окно утечки есть — честно предупреждаем |
| **Падение/недоступность сервера** | `dog-exit → block`, остальное direct | — |
| **Подмена страны / DNS-отравление** | GeoIP-кросс-чек, резолв через туннель, проверка exit≠real IP | GeoIP-БД ошибается на новых префиксах ⚠ → «не уверены = блок» |
| **Domain fronting** | — | **Не закрывается без MITM** ✔ |

---

## 4. Конфиг sing-box: схема и матрица правил

Версионная оговорка: схема ниже — под линейку **1.11/1.12** (правила с `action`, DNS-серверы нового формата с `type`, `route.default_domain_resolver`) ⚠. Что изменилось в более свежих релизах — не берусь утверждать; **пиннуем версию и сверяем поля перед выдачей финального JSON**.

**Inbound:** `tun` (`address` v4+v6, `auto_route`, `strict_route`, `stack: mixed`, `mtu` подбираем тестом), плюс локальный DNS-listener. Sniff — правилом `action: sniff` (в 1.11+), не устаревшим полем inbound ⚠.

**DNS:**
- `servers`: `dog-resolver` (DoH/DoT, `detour: dog-exit`), `direct-resolver` (для всего прочего).
- `rules`:
  1. `rule_set: protected` → `dog-resolver`
  2. `query_type: [HTTPS]` + protected → `reject` (убиваем ECH-конфиг)
  3. `query_type: [AAAA]` + protected → `reject`, если у exit нет v6
  4. известные DoH/DoT-домены → `reject`
- `reverse_mapping: true`, `independent_cache: true`, `strategy` по возможностям exit.

**Route rules (порядок критичен):**

| # | Матч | Action / outbound |
|---|---|---|
| 1 | DNS-трафик (порт 53 / sniff dns) | `hijack-dns` |
| 2 | протокол `stun` / UDP-мусор LAN | по политике (см. WebRTC) |
| 3 | `rule_set: doh-endpoints` (IP+домен) | `reject` |
| 4 | `rule_set: protected-domains` (по sniffed SNI) | `dog-exit` |
| 5 | `rule_set: protected-ip` (v4+v6, из `goog.json`) | `dog-exit` |
| 6 | `ip_cidr` из DNS-маппинга защищённых доменов | `dog-exit` |
| 7 | `ip_version: 6` + protected | `reject` (если exit без v6) |
| 8 | всё прочее | `rest-exit` |
| — | `final` | `rest-exit` |

**Источники списков:** `geosite-google` / `geoip-google` в формате `.srs` ✔ доступны, но состав geosite надо аудировать ⚠ (YouTube внутри? нужные поддомены?) → свой курируемый список + подписанные обновления, `download_detour` фиксирован. Google IP: `www.gstatic.com/ipranges/goog.json` ✔ (и `cloud.json` — это клиентские GCP-адреса, их в защищённое множество тащить не надо).

**Опция, которую обсудим:** FakeIP для защищённого — упрощает маршрутизацию по IP, но кэш фейковых адресов в приложениях переживает смену конфига ⚠. По умолчанию склоняюсь **не** использовать.

**Чего в конфиге не будет намеренно:** `urltest`/`fallback` в графе `dog-exit`; любого `final: direct` для защищённого; sniff override без явного понимания последствий ⚠.

---

## 5. План тестов

**Стенды:** Windows 10/11 (VM + физическая машина), macOS 13–актуальная, iOS (устройство + `rvictl -s <udid>` для захвата включая cellular ✔), Android 11–актуальная (root-устройство для tcpdump + обычное), сервер в «правильной» и «неправильной» стране, тестовый резолвер-отравитель, IPv6-only/NAT64 сеть, captive portal.

**Точки захвата (одновременно):**
1. Физический интерфейс клиента: Wireshark/npcap (Win), `tcpdump -i pktap,all` (macOS), `rvi0` (iOS), tcpdump на роутере/AP (Android без root).
2. Внутри TUN + логи sing-box (route/DNS decisions).
3. **Egress на сервере**: `tcpdump` всего, кроме порта туннеля — это единственное доказательство реальной страны выхода.
4. `chrome://net-export`, `chrome://webrtc-internals`, `adb shell dumpsys connectivity/vpn`, `netsh wfp show state`.

**Автоматические ассерты по pcap (должны быть пустыми):**
- `dst ∈ GOOGLE_V4/V6 && !(dst == SERVER && port == VPN_PORT)`
- `udp.port == 53 && dst != TUN_DNS`
- `tcp.port == 853 || udp.port == 853` на физике
- `tls.handshake.extensions_server_name ~ google|gstatic|googleapis` на физике
- `quic && dst ∈ GOOGLE` на физике
- любой `ipv6` к Google на физике

**Fault injection (каждый кейс — с pcap и ожиданием «block, не direct»):**
kill сервера (RST) · blackhole (тишина) · битый TLS-handshake · exit в другой стране · подмена DNS на локальные IP · принудительный ECH (`--enable-features=EncryptedClientHello`) · принудительный QUIC · fragmentation ClientHello · сон 10 мин · Wi-Fi→LTE на активном стриме · SIGKILL UI · SIGKILL data plane · OOM расширения iOS · битый конфиг · skew часов ±сутки · MTU 1280/1400 · loss 30% / RTT 800 мс · reboot с persistent-фильтрами · uninstall без cleanup.

**Откат, если сеть пропала (лестница, порядок обязателен):**
1. Сначала **поставить OS-блок защищённых префиксов**, только потом что-то менять в маршрутах. Никогда наоборот.
2. TUN неисправен → снести TUN, восстановить маршруты/DNS → остальное работает напрямую, защищённое остаётся заблокированным на OS-щите.
3. Если умер и control plane — data plane держит block; watchdog службы поднимает control plane.
4. **Rescue-путь:** офлайн-CLI `rescue --all-off` + скрипт очистки в комплекте установки + инструкция на бумаге (WFP-фильтры по provider GUID, `pfctl -a dog -F all`, откат NRPT/DNS).
5. **Осознанный trade-off:** persistent-фильтры = защита после краша, но и риск «кирпича» при кривом удалении. Авто-истечение фильтров по таймеру = гарантированная утечка. Предлагаю: фильтры персистентны, снятие — только явным действием пользователя; при загрузке без службы — rescue-подсказка. Это продуктовое решение, нужно ваше «ок».

**CI:** ядро логики и правил — в Linux netns с `tc netem` (быстро, дёшево); платформенные смоуки — на VM-раннерах + ручной девайс-чеклист перед релизом.

---

## 6. Новые протоколы и подходы: что брать

| Технология | Плюсы | Минусы | Вердикт |
|---|---|---|---|
| **VLESS + Reality (+Vision)** | Свои сертификаты не нужны ✔, маскировка под реальный сайт, устойчивость к активному зондированию | Хрупкость uTLS-отпечатка, сложность сервера, зависимость от чужого «сайта-донора» | **Основной транспорт** для сценария «враждебная сеть» |
| **Hysteria2 / TUIC v5** | Отлично на потерях и высоком RTT | UDP часто режут, агрессивная CC, заметный fingerprint | Второй транспорт, авто-выбор **только для незащищённого**; для «Пёсика» — ручной/верифицированный выбор |
| **WireGuard (+ AmneziaWG-обфускация)** | Простота, аудируемость, скорость | Голый WG тривиально детектируется DPI ✔; совместимость обфускации с sing-box ⚠ | Для «сервер ради страны выхода», не ради обхода |
| **MASQUE: CONNECT-IP (RFC 9484) / CONNECT-UDP (9298) поверх H3** | Стандарт IETF, порт 443/UDP, потенциально CDN-friendly | Молодая экосистема; поддержка в sing-box мне неизвестна ⚠; quic-go тяжёлый для iOS-расширения | R&D-ветка, не в v1 |
| **X25519MLKEM768 (Go 1.24+ по умолчанию)** ✔ | PQ-защита от harvest-now-decrypt-later | ClientHello ~1.5 КБ → фрагментация,.middlebox-проблемы, ломает mimicry/uTLS-отпечаток ⚠ | Сделать переключаемым; для Reality — вероятно выключать |
| **DoQ / DoH3 внутри туннеля, ODoH (RFC 9230)** | Резолвер не видит клиентский IP (ODoH) | Латентность, мало провайдеров | DoH/DoQ — да; ODoH — опция |
| **ECH** | — | Ломает нашу классификацию | Противник: гасим HTTPS RR + опираемся на IP |
| **Signed `.srs` rule-sets** ✔ | Быстрый матч, атомарные обновления | Целостность канала загрузки — на нас | Да, с подписью и пиннингом |
| **`includeAllNetworks` / Android lockdown / WFP+NRPT / pf** | Единственный настоящий OS-level fail-closed | Ломает часть системных сервисов, требует онбординга | **Обязательное ядро**, а не опция |
| **NETransparentProxy (macOS)** | Per-flow контроль без полного TUN | Entitlement, только macOS, свои ограничения ⚠ | Альтернатива варианту B, не сейчас |
| **MPTCP / MPQUIC** | Бесшовный handover | Дополнительные пути = риск утечки реального IP | Только внутри туннеля; наружу — выключить |

---

## 7. Что мне нужно от вас до кода

1. **Дистрибуция:** App Store / нотаризованный dmg / enterprise? От этого зависит macOS-вариант A или B и iOS-entitlement-риски.
2. **Серверы свои или пользовательские конфиги?** Верификация страны и control-endpoint предполагают хотя бы один наш сервер.
3. **Модель угроз:** обход блокировок, корпоративный DLP или «приватность от провайдера»? Приоритеты транспорта разные.
4. **Состав защищённого Google по умолчанию:** только веб-поиск/сайты или всё включая GMS/push? На Android это ломает уведомления — нужен ваш продуктовый выбор.
5. **Android device-owner доступен** (корпоративные устройства) или только ручной lockdown через настройки?
6. **Captive-check и «нет интернета» при DOWN:** блокируем честно или просим согласие на исключение?
7. **Поведение rescue:** согласны на персистентные фильтры без авто-истечения?

---

### Что я НЕ проверял и не буду выдавать за факт
Точные поля sing-box свежих версий и наличие нужных мне rule-actions; сигнатуры libbox; поддержку селектор-переключения через Clash-API в нашей версии; имена iOS-свойств `excludeAPNs`/`excludeCellularServices` и лимит памяти расширения; поведение Private DNS на Android 14–16 и Private Relay при активном VPN; состав `geosite-google`; поддержку MASQUE в sing-box; зрелость Go-WFP-биндингов. Всё это — первые задачи после «да», на пиннутых версиях, со ссылками на исходники/заголовки.

**По вашему «да» выдам:** финальный sing-box JSON под пиннутую версию + матрицу правил с тест-векторами, Go-скелет control plane (state-machine, верификатор страны, watchdog, супервизор), платформенные обвязки (WFP/pf/NRPT, NE, VpnService), набор pcap-ассертов и rescue-скрипты. Скажете, с какой платформы начинаем — начну с неё.