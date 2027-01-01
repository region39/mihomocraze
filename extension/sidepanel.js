// MihomoCraze Route Lens — Side Panel UI

let curFilter = "all";
let curSettings = { gatewayIp: "", panelPort: 9091, apiPort: 9090, srcIp: "", panelUrl: "" };
let activeTabId = null;
let activeTabUrl = "";
let panelUrlDirty = false;

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sendMsg(payload) {
  return new Promise((resolve) => chrome.runtime.sendMessage(payload, resolve));
}

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] || null;
}

async function fetchJson(url, timeoutMs = 3500) {
  const ctl = new AbortController();
  const tm = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { cache: "no-store", signal: ctl.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.json();
  } finally {
    clearTimeout(tm);
  }
}

function splitExit(exitStr, groupStr) {
  const s = String(exitStr || groupStr || "—");
  const parts = s.split("→").map((x) => x.trim()).filter(Boolean);
  return {
    group: groupStr || parts[0] || "—",
    tunnel: parts.length ? parts[parts.length - 1] : "—"
  };
}

function tunnelDelayText(proxiesMap, tunnelName) {
  const node = proxiesMap?.[tunnelName];
  if (!node) return "";
  const hist = node.history || [];
  const last = hist.length ? hist[hist.length - 1]?.delay : null;
  if (last != null && last > 0) return `${last} ms`;
  if (node.alive === false) return "TIMEOUT";
  return "";
}

function renderPipeline(hops) {
  const box = document.getElementById("pipeline");
  box.innerHTML = hops.map((h, i) => `
    <div class="hop ${esc(h.cls || "")}">
      <div class="hop-num">${i + 1}</div>
      <div class="hop-body">
        <div class="hop-label">${esc(h.label)}</div>
        <div class="hop-val">${esc(h.val)}</div>
        ${h.meta ? `<div class="hop-meta">${esc(h.meta)}</div>` : ""}
      </div>
    </div>
  `).join("");
}

function defaultPanelUrl(settings) {
  const custom = String(settings?.panelUrl || "").trim();
  if (custom) return custom.replace(/\/+$/, "");
  if (!settings?.gatewayIp) return "";
  return `http://${settings.gatewayIp}:${settings.panelPort}`;
}

function setSessionPill(id, active) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = "pill " + (active ? "pill-ok" : "pill-idle");
  el.textContent = active ? "активен" : "нет";
}

function setSyncStatus(kind, text) {
  const el = document.getElementById("ofSyncStatus");
  if (!el) return;
  if (!text) {
    el.className = "of-status hidden";
    el.textContent = "";
    return;
  }
  el.className = `of-status ${kind}`;
  el.textContent = text;
}

async function refreshSessions() {
  const ping = await sendMsg({ type: "MC_PANEL_BRIDGE", action: "ping" });
  if (!ping?.ok) return;
  const verEl = document.getElementById("ofExtVer");
  if (verEl && ping.version) verEl.textContent = `v${ping.version}`;
  setSessionPill("sessYandex", Boolean(ping.services?.yandex));
  setSessionPill("sessMailru", Boolean(ping.services?.mailru));
  setSessionPill("sessAvito", Boolean(ping.services?.avito));
}

async function refresh() {
  const sRes = await sendMsg({ type: "GET_SETTINGS" });
  if (sRes?.ok) curSettings = sRes.settings;
  document.getElementById("gwSub").textContent = curSettings.gatewayIp
    ? `${curSettings.gatewayIp}:${curSettings.panelPort}`
    : "не задан (нажмите ⚙)";
  const inPanelUrl = document.getElementById("inPanelUrl");
  if (inPanelUrl && !panelUrlDirty && document.activeElement !== inPanelUrl) {
    inPanelUrl.value = defaultPanelUrl(curSettings);
  }
  refreshSessions();

  const tab = await getActiveTab();
  if (!tab) return;
  activeTabId = tab.id;
  activeTabUrl = tab.url || "";

  const stRes = await sendMsg({ type: "GET_TAB_STATE", tabId: tab.id, tabUrl: activeTabUrl });
  const tabState = stRes?.state || { mainHost: "", url: activeTabUrl, hosts: {} };
  const mainHost = tabState.mainHost;

  document.getElementById("mainHost").textContent = mainHost || "Системная вкладка";
  document.getElementById("mainUrl").textContent = tabState.url || activeTabUrl || "—";

  const pill = document.getElementById("mainStatusPill");
  if (tabState.mainError) {
    pill.className = "pill pill-bad";
    pill.textContent = tabState.mainError.replace("net::", "");
  } else if (tabState.mainStatus) {
    pill.className = tabState.mainStatus >= 400 ? "pill pill-warn" : "pill pill-ok";
    const msTxt = tabState.mainDurationMs != null ? ` · ${tabState.mainDurationMs} ms` : "";
    pill.textContent = `HTTP ${tabState.mainStatus}${msTxt}`;
  } else {
    pill.className = "pill pill-idle";
    pill.textContent = mainHost ? "кэш / ожидание" : "—";
  }

  const hasGateway = Boolean(curSettings.gatewayIp);
  const base9091 = hasGateway ? `http://${curSettings.gatewayIp}:${curSettings.panelPort}` : "";
  const base9090 = hasGateway ? `http://${curSettings.gatewayIp}:${curSettings.apiPort}` : "";

  const [wanRes, pxRes, connRes] = hasGateway
    ? await Promise.allSettled([
        fetchJson(`${base9091}/api/wan`),
        fetchJson(`${base9090}/proxies`),
        fetchJson(`${base9090}/connections`)
      ])
    : [{ status: "rejected" }, { status: "rejected" }, { status: "rejected" }];

  const gwDot = document.getElementById("gwDot");
  const gwOk = wanRes.status === "fulfilled" || pxRes.status === "fulfilled";
  gwDot.className = "dot " + (gwOk ? "ok" : "bad");

  const wan = wanRes.status === "fulfilled" ? wanRes.value : null;
  const proxiesMap = pxRes.status === "fulfilled" ? (pxRes.value.proxies || {}) : {};
  const conns = connRes.status === "fulfilled" ? (connRes.value.connections || []) : [];

  // Infer client srcIp automatically if not explicitly set
  let detectedSrcIp = curSettings.srcIp;
  if (!detectedSrcIp && mainHost) {
    const matchConn = conns.find((c) => {
      const m = c.metadata || {};
      const h = (m.host || m.sniffHost || "").toLowerCase();
      return h === mainHost || h.endsWith("." + mainHost);
    });
    if (matchConn?.metadata?.sourceIP) detectedSrcIp = matchConn.metadata.sourceIP;
  }

  // Build host list sorted by mainHost first, then request count / recency
  const hostEntries = Object.values(tabState.hosts || {});
  if (mainHost && !tabState.hosts?.[mainHost]) {
    hostEntries.unshift({
      host: mainHost,
      count: 0,
      okCount: 0,
      errCount: 0,
      lastStatus: tabState.mainStatus,
      lastError: tabState.mainError,
      lastIp: tabState.mainIp,
      ips: tabState.mainIp ? [tabState.mainIp] : [],
      types: ["main_frame"],
      avgMs: tabState.mainDurationMs,
      maxMs: tabState.mainDurationMs,
      fromCacheCount: 0
    });
  }
  hostEntries.sort((a, b) => {
    if (a.host === mainHost) return -1;
    if (b.host === mainHost) return 1;
    if (b.errCount !== a.errCount) return b.errCount - a.errCount;
    return b.count - a.count;
  });

  // Fetch /api/trace for top 40 hosts in parallel + match live /connections
  const liveByHost = new Map();
  for (const c of conns) {
    const m = c.metadata || {};
    if (detectedSrcIp && m.sourceIP !== detectedSrcIp) continue;
    const h = (m.host || m.sniffHost || "").toLowerCase();
    if (!h) continue;
    liveByHost.set(h, c);
  }

  const traceTargets = hostEntries.slice(0, 40);
  const traceMap = new Map();
  if (gwOk && traceTargets.length) {
    await Promise.all(traceTargets.map(async (item) => {
      try {
        const qs = new URLSearchParams({ domain: item.host });
        if (detectedSrcIp) qs.set("src_ip", detectedSrcIp);
        const tr = await fetchJson(`${base9091}/api/trace?${qs}`, 2500);
        traceMap.set(item.host, tr);
      } catch {}
    }));
  }

  const mainTrace = mainHost ? traceMap.get(mainHost) : null;
  const mainLive = mainHost ? liveByHost.get(mainHost) : null;
  const mainExitStr = mainLive?.chains ? [...mainLive.chains].reverse().join(" → ") : (mainTrace?.exit || mainTrace?.group || "—");
  const mainGroup = mainTrace?.group || (mainLive?.chains?.length ? mainLive.chains[mainLive.chains.length - 1] : "—");
  const { tunnel: mainTunnel } = splitExit(mainExitStr, mainGroup);
  const mainDelay = tunnelDelayText(proxiesMap, mainTunnel);

  // WAN uplink summary
  let wanLabel = hasGateway ? "Шлюз недоступен" : "IP шлюза не задан";
  let wanMeta = hasGateway ? `Проверьте доступ к ${base9091}` : "Укажите IP шлюза в настройках (⚙)";
  let wanCls = "bad";
  if (wan?.ok) {
    const alt = wan.wan_alt || {};
    const p = wan.ppp || {};
    if (alt.active_uplink === "wan_alt") {
      const dev = (alt.ifaces || [])[0];
      wanLabel = `Резерв: ${dev?.label || "wan_alt"} (metric ${alt.alt_metric ?? 20})`;
      wanMeta = dev ? `${dev.ip || ""} via ${dev.gateway || ""}` : "Активен через wan_alt";
      wanCls = "warn";
    } else if (p.up) {
      wanLabel = `Домашний ppp0 (${p.ip || "UP"})`;
      const altDev = (alt.ifaces || []).find((x) => x.ip);
      wanMeta = `MTU ${p.mtu || "?"} · ${p.phys_speed_mbps ? p.phys_speed_mbps + " Мбит/с" : p.phys_iface}`
        + (altDev ? ` · резерв ${altDev.label} готов (${alt.route_mode})` : "");
      wanCls = "";
    } else {
      wanLabel = "ppp0 DOWN";
      wanMeta = "Нет активного аплинка";
      wanCls = "bad";
    }
  }

  const mainIp = tabState.mainIp || hostEntries[0]?.lastIp || mainLive?.metadata?.destinationIP || "";
  const errHosts = hostEntries.filter((h) => h.errCount > 0 || (h.lastStatus != null && h.lastStatus >= 500));
  const blockedHosts = hostEntries.filter((h) => (h.blockedCount || 0) > 0);
  const splitHosts = [];
  for (const h of hostEntries) {
    const tr = traceMap.get(h.host);
    const lv = liveByHost.get(h.host);
    const g = tr?.group || (lv?.chains?.length ? lv.chains[lv.chains.length - 1] : "");
    if (mainGroup && mainGroup !== "—" && g && g !== mainGroup && g !== "DIRECT") {
      splitHosts.push({ host: h.host, group: g });
    }
  }

  // Render 5-step visual pipeline
  renderPipeline([
    {
      label: "1. Браузер (Windows)",
      val: detectedSrcIp ? `${detectedSrcIp} → ${mainHost || "—"}` : (mainHost || "Нет http/https вкладки"),
      meta: tabState.mainError
        ? `Ошибка: ${tabState.mainError}`
        : (tabState.mainStatus ? `HTTP ${tabState.mainStatus}${tabState.mainDurationMs != null ? " за " + tabState.mainDurationMs + " ms" : ""}` : "Откройте или обновите (F5) страницу"),
      cls: tabState.mainError ? "bad" : ""
    },
    {
      label: `2. DNS и TPROXY (${curSettings.gatewayIp || "шлюз"})`,
      val: mainIp ? `IP цели: ${mainIp}` : "IP из кэша / не зафиксирован",
      meta: "dnsmasq :53 + dnscrypt-proxy → TPROXY :7893"
    },
    {
      label: "3. Правило Mihomo",
      val: mainTrace ? `${mainTrace.ruleset} (${mainTrace.rule})` : (mainLive ? `${mainLive.rule} (${mainLive.rulePayload || "—"})` : "Нет данных трассировки"),
      meta: mainTrace?.strict ? "Режим группы: без отката (REJECT при падении)" : (mainTrace?.mode ? `Режим группы: ${mainTrace.mode}` : "")
    },
    {
      label: "4. Группа → Выходной туннель",
      val: mainTunnel === "DIRECT" ? "DIRECT (напрямую без VPN)" : `${mainGroup} → ${mainTunnel}`,
      meta: [
        mainDelay ? `Пинг узла: ${mainDelay}` : "",
        mainLive ? "подтверждено живым /connections" : ""
      ].filter(Boolean).join(" · "),
      cls: mainTunnel === "REJECT" || mainDelay === "TIMEOUT" ? "bad" : ""
    },
    {
      label: `5. Внешний канал шлюза${curSettings.gatewayIp ? " (" + curSettings.gatewayIp + ")" : ""}`,
      val: wanLabel,
      meta: wanMeta,
      cls: wanCls
    }
  ]);

  // Alert banner
  const alertBox = document.getElementById("alertBox");
  if (errHosts.length) {
    alertBox.className = "alert err";
    const sample = errHosts.slice(0, 3).map((x) => `${x.host} (${x.lastError || "HTTP " + x.lastStatus})`).join(", ");
    alertBox.textContent = `Сетевые ошибки на вкладке (${errHosts.length}): ${sample}`;
  } else if (splitHosts.length) {
    alertBox.className = "alert warn";
    const sample = splitHosts.slice(0, 3).map((x) => `${x.host} → ${x.group}`).join(", ");
    alertBox.textContent = `Внимание: ${splitHosts.length} поддомен(а) уходят через другую группу (не ${mainGroup}): ${sample}`;
  } else if (blockedHosts.length) {
    alertBox.className = "alert info";
    const sample = blockedHosts.slice(0, 4).map((x) => `${x.host} (${x.blockedCount})`).join(", ");
    alertBox.textContent = `Работа AdBlock в браузере (не ошибка сети): ${sample}`;
  } else {
    alertBox.className = "alert hidden";
  }

  // Filter & render hosts list
  const filtered = hostEntries.filter((h) => {
    const tr = traceMap.get(h.host);
    const lv = liveByHost.get(h.host);
    const g = tr?.group || (lv?.chains?.length ? lv.chains[lv.chains.length - 1] : "");
    const isErr = h.errCount > 0 || (h.lastStatus != null && h.lastStatus >= 500);
    const isSplit = mainGroup && mainGroup !== "—" && g && g !== mainGroup && g !== "DIRECT";
    if (curFilter === "err") return isErr;
    if (curFilter === "split") return isSplit;
    return true;
  });

  document.getElementById("hostCount").textContent = String(hostEntries.length);
  const listEl = document.getElementById("hostList");
  if (!filtered.length) {
    listEl.innerHTML = `<div class="empty">${hostEntries.length ? "Нет доменов под выбранный фильтр." : "Обновите страницу (F5), чтобы зафиксировать все запросы вкладки."}</div>`;
    return;
  }

  listEl.innerHTML = filtered.map((h) => {
    const tr = traceMap.get(h.host);
    const lv = liveByHost.get(h.host);
    const g = tr?.group || (lv?.chains?.length ? lv.chains[lv.chains.length - 1] : "—");
    const ex = lv?.chains ? lv.chains[0] : splitExit(tr?.exit, g).tunnel;
    const isErr = h.errCount > 0 || (h.lastStatus != null && h.lastStatus >= 500);
    const isSplit = mainGroup && mainGroup !== "—" && g && g !== mainGroup && g !== "DIRECT";
    const pillCls = isErr ? "pill-bad" : (ex === "DIRECT" ? "pill-idle" : (isSplit ? "pill-warn" : "pill-ok"));
    const itemCls = isErr ? "bad" : (isSplit ? "warn" : "");
    const stTxt = h.lastError
      ? h.lastError.replace("net::", "")
      : (h.lastStatus ? `HTTP ${h.lastStatus}` : ((h.blockedCount || 0) > 0 ? "" : "кэш"));
    const adTxt = (h.blockedCount || 0) > 0 ? `AdBlock: ${h.blockedCount}` : "";
    const msTxt = h.avgMs != null ? `${h.avgMs} ms${h.maxMs && h.maxMs > h.avgMs * 1.5 ? " (max " + h.maxMs + ")" : ""}` : "";
    const statusParts = [stTxt, adTxt, msTxt].filter(Boolean).join(" · ");
    return `
      <div class="host-item ${itemCls}">
        <div class="host-top">
          <span class="host-name">${esc(h.host)}</span>
          <span class="pill ${pillCls}">${esc(ex)}</span>
        </div>
        <div class="host-sub">
          <span>группа: ${esc(g)}${tr?.ruleset ? " (" + esc(tr.ruleset) + ")" : ""}</span>
          ${h.lastIp ? `<span>IP: ${esc(h.lastIp)}</span>` : ""}
          <span>запр: ${h.count}${statusParts ? " · " + esc(statusParts) : ""}</span>
        </div>
      </div>
    `;
  }).join("");
}

// Event wiring
document.getElementById("btnRefresh").addEventListener("click", refresh);
document.getElementById("btnClear").addEventListener("click", async () => {
  if (activeTabId == null) return;
  await sendMsg({ type: "CLEAR_TAB_STATE", tabId: activeTabId, tabUrl: activeTabUrl });
  refresh();
});
document.getElementById("btnOpenPanel").addEventListener("click", () => {
  const url = defaultPanelUrl(curSettings);
  if (!url) {
    document.getElementById("settingsBox").classList.remove("hidden");
    return;
  }
  chrome.tabs.create({ url: `${url}/` });
});
document.getElementById("btnSettings").addEventListener("click", async () => {
  const box = document.getElementById("settingsBox");
  const sRes = await sendMsg({ type: "GET_SETTINGS" });
  const s = sRes?.settings || curSettings;
  document.getElementById("inGwIp").value = s.gatewayIp;
  document.getElementById("inSrcIp").value = s.srcIp || "";
  box.classList.toggle("hidden");
});
document.getElementById("btnCancelSet").addEventListener("click", () => {
  document.getElementById("settingsBox").classList.add("hidden");
});
document.getElementById("btnSaveSet").addEventListener("click", async () => {
  await sendMsg({
    type: "SAVE_SETTINGS",
    settings: {
      gatewayIp: document.getElementById("inGwIp").value,
      srcIp: document.getElementById("inSrcIp").value
    }
  });
  panelUrlDirty = false;
  document.getElementById("settingsBox").classList.add("hidden");
  refresh();
});

const inPanelUrlEl = document.getElementById("inPanelUrl");
inPanelUrlEl.addEventListener("input", () => {
  panelUrlDirty = true;
});

document.getElementById("btnSyncSessions").addEventListener("click", async () => {
  const btn = document.getElementById("btnSyncSessions");
  const rawBase = inPanelUrlEl.value.trim() || defaultPanelUrl(curSettings);
  const baseUrl = rawBase.replace(/\/+$/, "");
  if (!/^https?:\/\/[^/\s]+/i.test(baseUrl)) {
    setSyncStatus("err", "Укажи корректный адрес панели, например http://192.168.1.1:9091");
    return;
  }

  btn.disabled = true;
  setSyncStatus("info", "Читаем сессии браузера и отправляем на панель…");
  try {
    await sendMsg({ type: "SAVE_SETTINGS", settings: { panelUrl: baseUrl } });
    curSettings.panelUrl = baseUrl;
    panelUrlDirty = false;

    const cRes = await sendMsg({ type: "MC_PANEL_BRIDGE", action: "get_cookies" });
    if (!cRes?.ok || !cRes.cookies) {
      throw new Error(cRes?.error || "Не удалось прочитать cookies браузера");
    }

    const ctl = new AbortController();
    const tm = setTimeout(() => ctl.abort(), 7000);
    let resp;
    try {
      resp = await fetch(`${baseUrl}/api/openflux/cookies/save`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cookies: cRes.cookies }),
        signal: ctl.signal
      });
    } finally {
      clearTimeout(tm);
    }

    let payload = null;
    try {
      payload = await resp.json();
    } catch {}
    if (!resp.ok || payload?.ok === false) {
      throw new Error(payload?.error || `HTTP ${resp.status}`);
    }

    const labels = [
      ["yandex", "Яндекс"],
      ["mailru", "Mail.ru"],
      ["avito", "Avito"]
    ].filter(([k]) => Boolean(cRes.cookies[k])).map(([, lbl]) => lbl);

    setSyncStatus(
      "ok",
      labels.length
        ? `Синхронизировано (${baseUrl}): ${labels.join(", ")}`
        : `Отправлено (${baseUrl}), но активных cookies не найдено`
    );
    refreshSessions();
  } catch (e) {
    const msg = e?.name === "AbortError"
      ? `Таймаут подключения к ${baseUrl}`
      : (e?.message || "Ошибка синхронизации");
    setSyncStatus("err", msg);
  } finally {
    btn.disabled = false;
  }
});

document.querySelectorAll(".chip[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    curFilter = btn.dataset.filter;
    document.querySelectorAll(".chip[data-filter]").forEach((b) => b.classList.toggle("active", b === btn));
    refresh();
  });
});

chrome.tabs.onActivated.addListener(() => refresh());
chrome.tabs.onUpdated.addListener((_id, info) => {
  if (info.status === "complete" || info.url) refresh();
});

refresh();
setInterval(() => {
  if (!document.hidden) refresh();
}, 3000);
