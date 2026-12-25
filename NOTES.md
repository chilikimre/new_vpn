# Блокнот разработки `new-vpn` (Умный VPN / Автопилот связи)

Обновлено: 25.12.2026

---

## 1. Что сделано (итоги на 25.12.2026)

### Фикс UI и RU split-tunneling (25.12.2026)
- **Единый опрос состояния в UI (`core/internal/ui/assets/app.js`)**:
  - Заменили два разрозненных `setInterval` на последовательный `setTimeout`-цикл (`scheduleStatePoll` / `pollStateOnce`): опрос `/api/state` раз в **1 с** при `connecting`/`probing` и раз в **5 с** в остальных состояниях.
  - Добавлены защита от гонок `stateSeq`, `cache: 'no-store'`, обработка обрыва `POST /api/connect` при уже поднятом туннеле и защита поля `directDomainsInput` от перезаписи во время ввода.
- **Фикс `.рф` в RU split-tunneling (`core/internal/config/singbox.go`, `core/internal/sysproxy/sysproxy_windows.go`)**:
  - Добавлен punycode `.xn--p1ai` в `domain_suffix` для `direct` и `*.xn--p1ai` в `ProxyOverride` Windows (исправлена битая запись кириллицы `*.рф` через `reg add`).
  - Добавлен тест `TestBuildLiveConfigSplitRussiaRules` (`core/internal/config/singbox_test.go`).
- **Проверка и пересборка**:
  - `node --check`, `go vet ./...`, `go test -count=1 ./...` проходят; пересобран `dist-win/vpn-doctor.exe` (7.7 МБ).
  - На Windows проверены `ProxyOverride` (`*.ru;*.xn--p1ai;*.su`), работа VPN-прокси на `127.0.0.1:10808` и доступность `gosuslugi.ru`/`online.sberbank.ru`.

### Архитектура автопилота и P0 (быстрый старт и стабильность)
- **Единый постоянный процесс `sing-box` (`internal/config/live.go`, `internal/service/auto.go`)**:
  - Перешли на архитектуру из `docs/AUTOPILOT.md`: один живой процесс `sing-box`, переключение серверов на лету через `clash_api` (без `urltest` и без проверки всего пула до подключения).
- **Быстрая валидация узлов (`filterValidNodes` в `internal/service/auto.go`)**:
  - Вместо запуска `sing-box.exe` на каждый узел конфиг проверяется одним вызовом `sing-box check`, а при ошибке битые узлы отсеиваются бинарным делением $O(k \log N)$.
- **Живые этапы подключения и отмена (`internal/service/auto.go`, `manager.go`, `api/server.go`, `ui/assets/app.js`)**:
  - Добавлен `ConnectProgress` (`validate` → `start` → `last` → `race`) и эндпоинт `POST /api/connect/cancel` (`Manager.CancelConnect`), кнопка «Отмена» в UI.
- **Защита от падения `sing-box` (`internal/runner/singbox.go`, `internal/service/manager.go`)**:
  - Добавлен `Instance.Done()` и `watchInstance()`: при неожиданном падении `sing-box` останавливается монитор, сбрасывается состояние, выключается системный прокси, а последняя строка лога попадает в `last_error`.
- **Безопасность локального API (`internal/api/server.go`)**:
  - Сохранена защита `localOnly` (проверка Host/Origin) и `redact`.

### P1 — Оживлены 4 пресета автопилота (`internal/service/preset.go`, `auto.go`, `manager.go`)
- **`balanced`**: проверка активного раз в 20 с, 2 провала → переключение, переход на более быстрый при +30%.
- **`streaming`**: тяжёлый тест 512 КБ и порог перехода +25% для стабильного 4K.
- **`gaming`**: проверка раз в 15 с, мгновенный уход после 1-го обрыва, ранжирование по минимальной задержке (`DownloadMS`), cooldown 90 с.
- **`stealth` (Анти-ТСПУ)**: приоритет `VLESS+REALITY` → `VLESS/Trojan+TLS/WS/gRPC`, UDP-протоколы (`Hysteria2`/`TUIC`) в резерв, уход после 1-го обрыва.
- **Живое переключение**: смена пресета или ручной выбор сервера при активном VPN применяются на лету через `clash_api` без перезапуска `sing-box`.
- Добавлены юнит-тесты (`internal/service/auto_test.go`): `TestRaceRespectsWaitCancel`, `TestFilterValidNodesCanceledContext`, `TestCancelConnectNoopWhenIdle`, `TestRankedRespectsPresets`.

### P2 — Windows UX (`cmd/vpn-doctor/tray_windows.go`, `tray_other.go`, `main.go`)
- **Иконка в системном трее Windows** (чистый Go + WinAPI, без внешних зависимостей): ЛКМ — открыть UI, ПКМ — меню (*Открыть Умный VPN / Отключить VPN / Выход*).
- **Запуск без чёрной консоли**: пересобран `dist-win/vpn-doctor.exe` (7.7 МБ) с `-ldflags="-s -w -H=windowsgui"`.
- **Гарантированное снятие системного прокси**: добавлены `SetConsoleCtrlHandler`, обработка `WM_QUERYENDSESSION`/`WM_ENDSESSION` и `defer cleanup()`.
- **Тест на Windows**: `vpn-doctor.exe` работает и подключается нормально! (Попутно починили Codex Desktop — удалили старые `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` на мёртвый порт `10809`).

### Базовые компоненты (сделано ранее)
- Парсер подписок (`internal/subscription/parser.go`) с deep-link обёртками (`happ://`, `v2raytun://`, `hiddify://`, `streisand://`) и поддержкой VLESS/Hysteria2/Trojan/TUIC/SS.
- Российский split-tunneling и `ExcludeRUFromAuto` по умолчанию.
- Сетевой доктор (`internal/diagnostics/doctor.go`) и веб-интерфейс (`internal/ui/assets/`).

---

## 2. Ближайшие задачи

1. **[P1 / роутинг по сервисам] Реализовать группы трафика (`direct` / `youtube` / `ai` / `proxy`)** по `TZ_service_routing.md` в отдельной ветке `feature/service-routing`.

2. **[P1 / мобильные клиенты] Сделать сборки для тестов на Android (APK) и iPhone (iOS)**:
   - **Android (APK):** определить и собрать рабочий APK для тестирования (ядро `sing-box` / `libbox` + наш автопилот/UI или минимальный клиент под Android).
   - **iPhone (iOS):** подготовить вариант сборки/тестирования на iOS (учесть ограничения сборки iOS без macOS / вариант через GitHub Actions + AltStore/Sideloadly/TestFlight или конфиг-мост).

3. **[P2 / Windows] Опциональный TUN-режим на Windows**:
   - Добавить переключатель TUN (для игр, Discord и приложений, игнорирующих системный прокси) с опциональным повышением прав.
