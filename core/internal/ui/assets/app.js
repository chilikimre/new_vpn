let appState = null;
let proOpen = false;
let verdictDismissed = false;
let timerInterval = null;
let statePollTimer = null;
let stateSeq = 0;
let lastBridgeConnected = null;
let lastBridgeNode = '';
let lastBridgePort = 0;

function currentProxyPort() {
  const match = /:(\d+)$/.exec((appState && appState.proxy_address) || '');
  return match ? parseInt(match[1], 10) : 0;
}

function notifyAndroidBridge() {
  const bridge = window.AndroidBridge;
  if (!bridge || !appState) return;
  const connected = !!appState.connected;
  const nodeName = (appState.active_node_name || '').replace(/^Автовыбор · /, '');
  const port = currentProxyPort();
  if (connected !== lastBridgeConnected || (connected && (nodeName !== lastBridgeNode || port !== lastBridgePort))) {
    lastBridgeConnected = connected;
    lastBridgeNode = nodeName;
    lastBridgePort = port;
    try {
      bridge.onConnectionChanged(connected, nodeName, port);
    } catch (e) { /* ignore */ }
  }
}

function setAppState(next) {
  stateSeq++;
  appState = next;
  render();
  notifyAndroidBridge();
  scheduleStatePoll();
}

function scheduleStatePoll(delayMs) {
  if (statePollTimer) {
    clearTimeout(statePollTimer);
    statePollTimer = null;
  }
  if (!appState) return;
  const delay = typeof delayMs === 'number'
    ? delayMs
    : (appState.connecting || appState.probing) ? 1000 : 5000;
  statePollTimer = setTimeout(pollStateOnce, delay);
}

async function pollStateOnce() {
  statePollTimer = null;
  if (!appState) return;
  const seq = stateSeq;
  try {
    const fresh = await api('/api/state');
    if (seq === stateSeq) {
      appState = fresh;
      render();
      notifyAndroidBridge();
    }
  } catch (e) { /* временная ошибка опроса */ }
  scheduleStatePoll();
}

const $ = (id) => document.getElementById(id);

const PRESET_HINTS = {
  balanced: 'Автопилот: баланс скорости и стабильности',
  streaming: 'Режим 4K: упор на стабильный поток для видео',
  gaming: 'Режим Игры: минимальный отклик и звонки без обрывов',
  stealth: 'Анти-ТСПУ: обход жёстких блокировок и отсев обрывов',
};

function showToast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 2600);
}

// Android hardening: the host app passes the per-launch API token via the URL fragment
// (#token=...), which browsers never send to the server. Desktop UI has no fragment.
const API_TOKEN = (function () {
  try {
    const hash = new URLSearchParams((window.location.hash || '').replace(/^#/, ''));
    return hash.get('token') || '';
  } catch (e) {
    return '';
  }
})();

async function api(path, method = 'GET', body = null) {
  const opts = { method, headers: {}, cache: 'no-store' };
  if (API_TOKEN) opts.headers['X-NewVpn-Token'] = API_TOKEN;
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'Не удалось выполнить действие');
  }
  return data;
}

function probeMap(results) {
  const map = new Map();
  (results || []).forEach((r) => map.set(r.node.id, r));
  return map;
}

function friendlySpeedBadge(probe) {
  if (!probe) return { text: 'Не проверен', cls: 'badge-muted' };
  if (!probe.reachable || probe.throttled) return { text: 'Отсеян', cls: 'badge-fail' };
  if (probe.download_ms <= 350) return { text: 'Молния', cls: 'badge-ok' };
  if (probe.download_ms <= 750) return { text: 'Хороший', cls: 'badge-ok' };
  return { text: 'Медленный', cls: 'badge-warn' };
}

function updateTimer() {
  if (!appState || !appState.connected || !appState.connected_since) {
    $('timerBadge').classList.add('hidden');
    return;
  }
  const started = new Date(appState.connected_since).getTime();
  const sec = Math.max(0, Math.floor((Date.now() - started) / 1000));
  const h = String(Math.floor(sec / 3600)).padStart(2, '0');
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0');
  const s = String(sec % 60).padStart(2, '0');
  $('timerText').textContent = `${h}:${m}:${s}`;
  $('timerBadge').classList.remove('hidden');
}

function render() {
  if (!appState) return;
  const hasNodes = (appState.nodes || []).length > 0;
  const isBusy = !!(appState.connecting || appState.probing);
  const isOn = !!appState.connected;

  document.body.dataset.state = isBusy ? 'busy' : isOn ? 'on' : 'off';

  $('onboardingBox').classList.toggle('hidden', hasNodes);
  $('simplePanel').classList.toggle('hidden', !hasNodes);

  const dot = $('brandDot');
  dot.className = 'brand-pulse' + (isBusy ? ' busy' : isOn ? ' on' : '');

  const preset = appState.settings?.preset || 'balanced';
  $('brandSub').textContent = PRESET_HINTS[preset] || 'Автопилот обхода';

  const powerBtn = $('powerBtn');
  const powerLabel = $('powerLabel');
  const statusTitle = $('statusTitle');
  const statusSub = $('statusSub');
  const pillText = $('statusPillText');

  if (isBusy) {
    powerBtn.className = 'power-btn busy';
    if (appState.connecting) {
      const prog = appState.connect_progress;
      powerLabel.textContent = 'Отмена';
      pillText.textContent = 'Подключение';
      statusTitle.textContent = 'Поднимаем туннель...';
      statusSub.textContent = (prog && prog.message) ? prog.message : 'Подбираем первый рабочий сервер...';
    } else {
      powerLabel.textContent = 'Ищем...';
      pillText.textContent = 'Проверка маршрута';
      statusTitle.textContent = 'Отсеиваем тормозные...';
      statusSub.textContent = 'Качаем тестовые 64 КБ, чтобы выбрать реально быстрый сервер';
    }
  } else if (isOn) {
    powerBtn.className = 'power-btn connected';
    powerLabel.textContent = 'Выключить';
    pillText.textContent = appState.system_proxy_active ? 'Весь трафик защищён' : 'Защита активна';
    statusTitle.textContent = 'Связь под защитой';
    statusSub.textContent = appState.system_proxy_active
      ? `Системный прокси включён · в пуле серверов: ${appState.active_pool_count || 1}`
      : `В пуле автопилота серверов: ${appState.active_pool_count || 1}`;
  } else {
    powerBtn.className = 'power-btn';
    powerLabel.textContent = 'Включить';
    pillText.textContent = 'Выключено';
    statusTitle.textContent = 'Интернет напрямую';
    statusSub.textContent = 'Нажмите на круг, чтобы включить автопилот';
  }

  $('locationValue').textContent = (appState.active_node_name || 'Автовыбор').replace(/^Автовыбор · /, '');
  $('ruSplitBadge').classList.toggle('hidden', !appState.settings?.split_russia);  $('autopilotText').textContent = appState.active_summary || 'Готово к работе';
  renderPoolStrip();
  $('switchBackupBtn').classList.toggle('hidden', !isOn || isBusy);

  document.querySelectorAll('.preset-card').forEach((card) => {
    card.classList.toggle('active', card.dataset.preset === preset);
  });

  const errBox = $('mainError');
  if (appState.last_error) {
    errBox.textContent = appState.last_error;
    errBox.classList.remove('hidden');
  } else {
    errBox.classList.add('hidden');
  }

  $('doctorBtnText').textContent = appState.diagnosing
    ? 'Сканируем сеть...'
    : 'Не грузит? Проверить связь за 5 сек';

  updateTimer();
  renderDiagnosis();
  renderProPanel();
}

function renderDiagnosis() {
  const diag = appState.last_diagnosis;
  const card = $('verdictCard');
  if (!diag || verdictDismissed) {
    card.classList.add('hidden');
    return;
  }
  card.classList.remove('hidden');
  const ispEl = $('verdictIsp');
  if (diag.network && diag.network.isp) {
    ispEl.textContent = `Провайдер: ${diag.network.isp} (${diag.network.city || ''}, ${diag.network.country || ''})`;
    ispEl.classList.remove('hidden');
  } else {
    ispEl.classList.add('hidden');
  }
  $('verdictText').textContent = diag.verdict || '';
  const list = $('verdictChecks');
  list.innerHTML = '';
  (diag.checks || []).forEach((c) => {
    const icon = c.status === 'ok' ? '✅' : c.status === 'warn' ? '⚠️' : '❌';
    const li = document.createElement('li');
    li.textContent = `${icon} ${c.name}: ${c.detail}`;
    list.appendChild(li);
  });
}

function renderPoolStrip() {
  const subs = appState.subscriptions || [];
  const strip = $('poolStrip');
  const chips = $('poolChips');
  if (!subs.length) {
    strip.classList.add('hidden');
    return;
  }
  strip.classList.remove('hidden');
  chips.innerHTML = '';
  subs.forEach((sub) => {
    const span = document.createElement('span');
    span.className = 'pool-chip';
    span.title = `${sub.name}: ${sub.node_count} серверов`;
    span.innerHTML = `${escapeHtml(sub.name)} <span class="cnt">${sub.node_count}</span>`;
    chips.appendChild(span);
  });
}

function renderSimpleModalList() {
  const container = $('simpleServerList');
  container.innerHTML = '';
  const selectedId = appState.settings?.selected_node_id || '';
  const pMap = probeMap(appState.probe_results);

  const autoBtn = document.createElement('button');
  autoBtn.type = 'button';
  autoBtn.className = 'server-choice' + (selectedId === '' ? ' active' : '');
  autoBtn.innerHTML = `<span>⚡ Автопилот (из всего пула: ${(appState.nodes || []).length} серв.)</span><span class="badge badge-ok">Лучше всего</span>`;
  autoBtn.onclick = () => selectNode('');
  container.appendChild(autoBtn);

  (appState.nodes || []).forEach((n) => {
    const p = pMap.get(n.id);
    const b = friendlySpeedBadge(p);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'server-choice' + (selectedId === n.id ? ' active' : '');
    const prov = n.provider ? `<span class="node-provider">${escapeHtml(n.provider)}</span>` : '';
    btn.innerHTML = `<span>${escapeHtml(n.name)}${prov}</span><span class="badge ${b.cls}">${b.text}</span>`;
    btn.onclick = () => selectNode(n.id);
    container.appendChild(btn);
  });
}

function renderProPanel() {
  $('proPanel').classList.toggle('hidden', !proOpen);
  $('proToggleBtn').classList.toggle('active', proOpen);
  $('proToggleLabel').textContent = proOpen ? 'Скрыть панель' : 'Для профи';

  const s = appState.settings || {};
  $('sysProxyRow').classList.toggle('hidden', !appState.system_proxy_supported);
  $('toggleSystemProxy').checked = !!s.system_proxy;
  $('toggleSplitRu').checked = !!s.split_russia;
  $('toggleExcludeRu').checked = !!s.exclude_ru_auto;
  const domainsEl = $('directDomainsInput');
  if (document.activeElement !== domainsEl) {
    domainsEl.value = (s.direct_domains || []).join(', ');
  }
  $('proxyAddrCode').textContent = appState.proxy_address || '127.0.0.1:10808';

  const tbody = $('proServerRows');
  tbody.innerHTML = '';
  const pMap = probeMap(appState.probe_results);
  const selectedId = s.selected_node_id || '';

  (appState.nodes || []).forEach((n) => {
    const p = pMap.get(n.id);
    const tr = document.createElement('tr');
    tr.className = 'clickable' + (selectedId === n.id ? ' selected' : '');
    tr.onclick = () => selectNode(n.id);

    let metric = '—';
    let statusHtml = '<span class="badge badge-muted">Не проверен</span>';
    if (p) {
      if (p.reachable && !p.throttled) {
        metric = `${p.download_ms} ms · ${Math.round(p.throughput_kbps || 0)} KB/s`;
        statusHtml = '<span class="badge badge-ok">OK</span>';
      } else if (p.throttled) {
        metric = `${Math.round((p.bytes_downloaded || 0) / 1024)} KB`;
        statusHtml = '<span class="badge badge-warn">ТСПУ обрыв</span>';
      } else {
        metric = 'ошибка';
        statusHtml = '<span class="badge badge-fail">FAIL</span>';
      }
    }
    const prov = n.provider ? `<span class="node-provider">${escapeHtml(n.provider)}</span>` : '';
    tr.innerHTML = `
      <td>${escapeHtml(n.name)}${prov}</td>
      <td>${escapeHtml(n.protocol)}/${escapeHtml(n.security || 'none')}</td>
      <td>${metric}</td>
      <td>${statusHtml}</td>
    `;
    tbody.appendChild(tr);
  });

  const subsEl = $('subsList');
  subsEl.innerHTML = '';
  (appState.subscriptions || []).forEach((sub) => {
    const div = document.createElement('div');
    div.className = 'sub-item';
    div.innerHTML = `
      <div>
        <div class="sub-name">${escapeHtml(sub.name)}</div>
        <div class="muted small">Серверов: ${sub.node_count}</div>
      </div>
      <button class="danger-btn" type="button">Удалить</button>
    `;
    div.querySelector('button').onclick = async () => {
      try {
        setAppState(await api(`/api/subscriptions/${sub.id}`, 'DELETE'));
        showToast('Подписка удалена');
      } catch (e) {
        showToast(e.message);
      }
    };
    subsEl.appendChild(div);
  });
}

async function selectNode(nodeId) {
  $('locationModal').classList.add('hidden');
  try {
    const next = { ...appState.settings, selected_node_id: nodeId };
    setAppState(await api('/api/settings', 'POST', next));
    showToast(nodeId ? 'Переключили сервер' : 'Включён автопилот');
  } catch (e) {
    showToast(e.message);
  }
}

async function selectPreset(preset) {
  if (!appState) return;
  try {
    const next = { ...appState.settings, preset };
    setAppState(await api('/api/settings', 'POST', next));
    showToast(PRESET_HINTS[preset] || 'Режим обновлён');
  } catch (e) {
    showToast(e.message);
  }
}

async function addSubscriptionFrom(inputEl, errorEl) {
  const val = inputEl.value.trim();
  if (!val) return;
  if (errorEl) errorEl.classList.add('hidden');
  try {
    showToast('Загружаем серверы...');
    setAppState(await api('/api/subscriptions', 'POST', { input: val }));
    inputEl.value = '';
    showToast(`Готово! Найдено серверов: ${appState.nodes.length}`);
  } catch (e) {
    if (errorEl) {
      errorEl.textContent = e.message;
      errorEl.classList.remove('hidden');
    } else {
      showToast(e.message);
    }
  }
}

async function loadLogs() {
  try {
    const data = await api('/api/logs');
    $('logsBox').textContent = data.logs || 'Пусто';
  } catch (e) {
    $('logsBox').textContent = e.message;
  }
}

function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

async function refreshState() {
  setAppState(await api('/api/state'));
}

// События
$('firstSubBtn').onclick = () => addSubscriptionFrom($('firstSubInput'), $('onboardingError'));
$('proSubBtn').onclick = () => addSubscriptionFrom($('proSubInput'), null);

function openAddSubModal() {
  $('quickSubError').classList.add('hidden');
  $('quickSubInput').value = '';
  $('addSubModal').classList.remove('hidden');
  setTimeout(() => $('quickSubInput').focus(), 50);
}

$('quickAddBtn').onclick = openAddSubModal;
$('poolAddBtn').onclick = openAddSubModal;
$('closeAddSubBtn').onclick = () => $('addSubModal').classList.add('hidden');
$('addSubModal').onclick = (e) => {
  if (e.target === $('addSubModal')) $('addSubModal').classList.add('hidden');
};
$('quickSubSubmitBtn').onclick = async () => {
  const before = (appState?.nodes || []).length;
  await addSubscriptionFrom($('quickSubInput'), $('quickSubError'));
  if ($('quickSubError').classList.contains('hidden') && (appState?.nodes || []).length >= before) {
    $('addSubModal').classList.add('hidden');
  }
};

$('powerBtn').onclick = async () => {
  if (!appState || appState.probing) return;
  if (appState.connecting) {
    try {
      showToast('Отменяем подключение...');
      setAppState(await api('/api/connect/cancel', 'POST'));
    } catch (e) {
      showToast(e.message);
    }
    return;
  }
  try {
    if (appState.connected) {
      setAppState(await api('/api/disconnect', 'POST'));
      showToast('Защита выключена');
    } else {
      if (window.AndroidBridge && typeof window.AndroidBridge.ensureVpnPermission === 'function') {
        try { window.AndroidBridge.ensureVpnPermission(); } catch (e) { /* ignore */ }
      }
      setAppState({
        ...appState,
        connecting: true,
        connect_progress: { stage: 'validate', message: 'Подготовка к подключению...' },
      });
      const next = await api('/api/connect', 'POST', { probe: true });
      setAppState(next);
      showToast('Защита включена');
    }
  } catch (e) {
    const fallback = await api('/api/state').catch(() => ({ ...appState, connecting: false }));
    if (fallback.connected && !fallback.connecting) {
      setAppState(fallback);
      showToast('Защита включена');
      return;
    }
    if (e.message !== 'подключение отменено') {
      fallback.last_error = e.message;
    }
    setAppState(fallback);
    showToast(e.message);
  }
};

$('switchBackupBtn').onclick = async () => {
  if (!appState || appState.connecting) return;
  try {
    showToast('Переключаем на резервный сервер...');
    setAppState(await api('/api/switch-backup', 'POST'));
    showToast(`Переключено: ${appState.active_node_name}`);
  } catch (e) {
    showToast(e.message);
  }
};

document.querySelectorAll('.preset-card').forEach((card) => {
  card.onclick = () => selectPreset(card.dataset.preset);
});

$('locationBtn').onclick = () => {
  renderSimpleModalList();
  $('locationModal').classList.remove('hidden');
};
$('closeModalBtn').onclick = () => $('locationModal').classList.add('hidden');
$('locationModal').onclick = (e) => {
  if (e.target === $('locationModal')) $('locationModal').classList.add('hidden');
};

$('doctorBtn').onclick = async () => {
  if (!appState || appState.diagnosing) return;
  verdictDismissed = false;
  setAppState({ ...appState, diagnosing: true });
  try {
    setAppState(await api('/api/diagnose', 'POST'));
  } catch (e) {
    setAppState({ ...appState, diagnosing: false });
    showToast(e.message);
  }
};

$('closeVerdictBtn').onclick = () => {
  verdictDismissed = true;
  $('verdictCard').classList.add('hidden');
};

$('proToggleBtn').onclick = () => {
  proOpen = !proOpen;
  renderProPanel();
  if (proOpen) loadLogs();
};

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const target = btn.dataset.tab;
    document.querySelectorAll('.tab-content').forEach((c) => c.classList.add('hidden'));
    $(`tab-${target}`).classList.remove('hidden');
    if (target === 'logs') loadLogs();
  };
});

$('probeAllBtn').onclick = async () => {
  setAppState({ ...appState, probing: true });
  try {
    setAppState(await api('/api/probe', 'POST'));
    showToast('64 КБ проверка завершена');
  } catch (e) {
    setAppState({ ...appState, probing: false });
    showToast(e.message);
  }
};

$('selectAutoBtn').onclick = () => selectNode('');

$('refreshSubsBtn').onclick = async () => {
  try {
    setAppState(await api('/api/subscriptions/refresh', 'POST'));
    showToast('Подписки обновлены');
  } catch (e) {
    showToast(e.message);
  }
};

async function saveRoutingSettings() {
  const domains = $('directDomainsInput').value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const next = {
    ...appState.settings,
    system_proxy: $('toggleSystemProxy').checked,
    split_russia: $('toggleSplitRu').checked,
    exclude_ru_auto: $('toggleExcludeRu').checked,
    direct_domains: domains,
  };
  try {
    setAppState(await api('/api/settings', 'POST', next));
    showToast('Настройки сохранены');
  } catch (e) {
    showToast(e.message);
  }
}

$('toggleSystemProxy').onchange = saveRoutingSettings;
$('toggleSplitRu').onchange = saveRoutingSettings;
$('toggleExcludeRu').onchange = saveRoutingSettings;
$('saveSettingsBtn').onclick = saveRoutingSettings;

$('copyProxyBtn').onclick = async () => {
  try {
    await navigator.clipboard.writeText($('proxyAddrCode').textContent);
    showToast('Адрес прокси скопирован');
  } catch {
    showToast('Скопируйте адрес вручную');
  }
};

$('refreshLogsBtn').onclick = loadLogs;

timerInterval = setInterval(updateTimer, 1000);
refreshState().catch((e) => showToast(e.message));
