// MihomoCraze Route Lens — MV3 background service worker
const DEFAULT_SETTINGS = {
  gatewayIp: "",
  panelPort: 9091,
  apiPort: 9090,
  srcIp: "",
  panelUrl: ""
};

function isPrivateLanHost(host) {
  const h = String(host || "").trim().toLowerCase();
  if (!h) return false;
  if (h === "localhost" || h === "127.0.0.1" || h.endsWith(".lan") || h.endsWith(".local")) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  const m = h.match(/^172\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (m) {
    const second = Number(m[1]);
    return second >= 16 && second <= 31;
  }
  return false;
}

async function detectPanelFromTabs(preferredPort = 9091) {
  try {
    const tabs = await chrome.tabs.query({});
    const targetPort = String(preferredPort || 9091);
    for (const t of tabs) {
      if (!t?.url) continue;
      try {
        const u = new URL(t.url);
        if ((u.protocol === "http:" || u.protocol === "https:") && u.port === targetPort && isPrivateLanHost(u.hostname)) {
          return { gatewayIp: u.hostname, panelUrl: `${u.protocol}//${u.host}` };
        }
      } catch {}
    }
  } catch {}
  return null;
}

const SERVICE_DOMAINS = {
  yandex: [
    "yandex.ru",
    "passport.yandex.ru",
    "disk.yandex.ru",
    "docs.yandex.ru",
    "telemost.yandex.ru",
    "boards.yandex.ru",
    "cloud-api.yandex.ru"
  ],
  mailru: [
    "mail.ru",
    "cloud.mail.ru"
  ],
  avito: [
    "avito.ru",
    "code.avito.ru"
  ]
};

const AUTH_REQUIRED_YANDEX = "Войди в Яндекс в этом браузере и повтори";
const AUTH_REQUIRED_MAILRU = "Войди в Облако Mail.ru в этом браузере и повтори";

const COUNTRY_CODES = [
  [/Germany|Berlin|Frankfurt|DE\b/i, "DE", "#0b7a5d"],
  [/Netherlands|Amsterdam|Kerkrade|NL\b/i, "NL", "#1d4ed8"],
  [/Austria|Vienna|Graz|AT\b/i, "AT", "#0369a1"],
  [/Hungary|Budapest|HU\b/i, "HU", "#0f766e"],
  [/USA|NewYork|LosAngeles|SaltLake|US\b/i, "US", "#4338ca"],
  [/Israel|TelAviv|IL\b/i, "IL", "#0284c7"],
  [/Norway|Sandefjord|NO\b/i, "NO", "#0e7490"],
  [/Poland|Warsaw|PL\b/i, "PL", "#b45309"],
  [/Finland|Helsinki|FI\b/i, "FI", "#0d9488"],
  [/Kazakhstan|Almaty|KZ\b/i, "KZ", "#047857"],
  [/Serbia|Belgrade|RS\b/i, "RS", "#7c3aed"],
  [/^DIRECT$/i, "DIR", "#475569"],
  [/^REJECT$/i, "REJ", "#b42318"]
];

const inflightReqs = new Map();
const tabCache = new Map();

async function getSettings() {
  const res = await chrome.storage.local.get(["mcSettings"]);
  const merged = { ...DEFAULT_SETTINGS, ...(res.mcSettings || {}) };
  if (!merged.gatewayIp) {
    const detected = await detectPanelFromTabs(merged.panelPort);
    if (detected?.gatewayIp) {
      merged.gatewayIp = detected.gatewayIp;
      if (!merged.panelUrl && detected.panelUrl) merged.panelUrl = detected.panelUrl;
      await chrome.storage.local.set({ mcSettings: merged }).catch(() => {});
    }
  }
  return merged;
}

function hostFromUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.hostname.toLowerCase();
  } catch {
    return "";
  }
}

function makeEmptyTab(tabId, url = "") {
  return {
    tabId,
    url,
    mainHost: hostFromUrl(url),
    updatedAt: Date.now(),
    mainStatus: null,
    mainDurationMs: null,
    mainIp: "",
    mainError: "",
    hosts: {}
  };
}

function ensureHostEntry(tabState, host) {
  if (!tabState.hosts[host]) {
    tabState.hosts[host] = {
      host,
      count: 0,
      okCount: 0,
      errCount: 0,
      blockedCount: 0,
      lastStatus: null,
      lastError: "",
      lastIp: "",
      ips: [],
      types: [],
      avgMs: null,
      maxMs: null,
      _sumMs: 0,
      _timed: 0,
      fromCacheCount: 0,
      firstSeen: Date.now(),
      lastSeen: Date.now()
    };
  }
  return tabState.hosts[host];
}

async function loadTabState(tabId) {
  if (tabCache.has(tabId)) return tabCache.get(tabId);
  const key = `tab_${tabId}`;
  try {
    const stored = await chrome.storage.session.get([key]);
    if (stored[key]) {
      tabCache.set(tabId, stored[key]);
      return stored[key];
    }
  } catch {}
  const fresh = makeEmptyTab(tabId);
  tabCache.set(tabId, fresh);
  return fresh;
}

let saveTimers = new Map();
function schedulePersist(tabId) {
  if (saveTimers.has(tabId)) return;
  saveTimers.set(tabId, setTimeout(async () => {
    saveTimers.delete(tabId);
    const st = tabCache.get(tabId);
    if (!st) return;
    // Trim host map if very noisy page (> 120 hosts)
    const keys = Object.keys(st.hosts);
    if (keys.length > 120) {
      keys.sort((a, b) => st.hosts[b].lastSeen - st.hosts[a].lastSeen);
      const next = {};
      for (const k of keys.slice(0, 100)) next[k] = st.hosts[k];
      st.hosts = next;
    }
    try {
      await chrome.storage.session.set({ [`tab_${tabId}`]: st });
    } catch {}
  }, 250));
}

function exitBadge(exitStr, hasErrors) {
  if (hasErrors) return { text: "!", color: "#b42318" };
  const s = String(exitStr || "");
  const last = s.split("→").pop().trim();
  for (const [re, code, color] of COUNTRY_CODES) {
    if (re.test(last) || re.test(s)) return { text: code, color };
  }
  if (last) return { text: last.slice(0, 3).toUpperCase(), color: "#0b7a5d" };
  return { text: "•", color: "#64748b" };
}

async function updateTabBadge(tabId, mainHost, hasErrors) {
  if (tabId < 0 || !mainHost) {
    chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    return;
  }
  try {
    const cfg = await getSettings();
    const qs = new URLSearchParams({ domain: mainHost });
    if (cfg.srcIp) qs.set("src_ip", cfg.srcIp);
    const r = await fetch(`http://${cfg.gatewayIp}:${cfg.panelPort}/api/trace?${qs}`, { cache: "no-store" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    const b = exitBadge(d.exit || d.group, hasErrors);
    await chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
    await chrome.action.setBadgeText({ tabId, text: b.text });
  } catch {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: hasErrors ? "#b42318" : "#64748b" }).catch(() => {});
    await chrome.action.setBadgeText({ tabId, text: hasErrors ? "!" : "?" }).catch(() => {});
  }
}

// Open Side Panel on toolbar icon click
chrome.runtime.onInstalled.addListener(() => {
  if (chrome.sidePanel?.setPanelBehavior) {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
});
chrome.runtime.onStartup.addListener(() => {
  if (chrome.sidePanel?.setPanelBehavior) {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  const fresh = makeEmptyTab(details.tabId, details.url);
  tabCache.set(details.tabId, fresh);
  schedulePersist(details.tabId);
  updateTabBadge(details.tabId, fresh.mainHost, false);
});

chrome.webRequest.onBeforeRequest.addListener((details) => {
  if (details.tabId < 0) return;
  const host = hostFromUrl(details.url);
  if (!host) return;
  inflightReqs.set(details.requestId, {
    tabId: details.tabId,
    host,
    type: details.type,
    startMs: details.timeStamp
  });
}, { urls: ["http://*/*", "https://*/*"] });

chrome.webRequest.onCompleted.addListener(async (details) => {
  if (details.tabId < 0) return;
  const reqInfo = inflightReqs.get(details.requestId);
  inflightReqs.delete(details.requestId);
  const host = reqInfo?.host || hostFromUrl(details.url);
  if (!host) return;

  const st = await loadTabState(details.tabId);
  if (details.type === "main_frame") {
    st.url = details.url;
    st.mainHost = host;
    st.mainStatus = details.statusCode;
    st.mainIp = details.ip || st.mainIp;
    st.mainError = "";
    if (reqInfo) st.mainDurationMs = Math.max(0, Math.round(details.timeStamp - reqInfo.startMs));
  }
  const h = ensureHostEntry(st, host);
  h.count += 1;
  h.lastSeen = Date.now();
  h.lastStatus = details.statusCode;
  if (details.statusCode >= 500) h.errCount += 1;
  else h.okCount += 1;
  if (details.fromCache) h.fromCacheCount += 1;
  if (details.ip) {
    h.lastIp = details.ip;
    if (!h.ips.includes(details.ip)) h.ips.push(details.ip);
  }
  const rtype = details.type || "other";
  if (!h.types.includes(rtype)) h.types.push(rtype);
  if (reqInfo) {
    const dur = Math.max(0, Math.round(details.timeStamp - reqInfo.startMs));
    h._sumMs += dur;
    h._timed += 1;
    h.avgMs = Math.round(h._sumMs / h._timed);
    h.maxMs = h.maxMs == null ? dur : Math.max(h.maxMs, dur);
  }
  st.updatedAt = Date.now();
  schedulePersist(details.tabId);

  if (details.type === "main_frame") {
    const hasErr = Object.values(st.hosts).some((x) => x.errCount > 0);
    updateTabBadge(details.tabId, st.mainHost, hasErr);
  }
}, { urls: ["http://*/*", "https://*/*"] });

chrome.webRequest.onErrorOccurred.addListener(async (details) => {
  if (details.tabId < 0) return;
  const reqInfo = inflightReqs.get(details.requestId);
  inflightReqs.delete(details.requestId);
  // Ignore harmless client aborts during fast navigation
  if (details.error === "net::ERR_ABORTED") return;
  const host = reqInfo?.host || hostFromUrl(details.url);
  if (!host) return;

  const isAdblock = details.error === "net::ERR_BLOCKED_BY_CLIENT";
  const st = await loadTabState(details.tabId);
  if (details.type === "main_frame") {
    st.url = details.url;
    st.mainHost = host;
    st.mainStatus = 0;
    st.mainError = isAdblock ? "AdBlock (в браузере)" : details.error;
    if (reqInfo) st.mainDurationMs = Math.max(0, Math.round(details.timeStamp - reqInfo.startMs));
  }
  const h = ensureHostEntry(st, host);
  h.count += 1;
  if (isAdblock) {
    h.blockedCount = (h.blockedCount || 0) + 1;
  } else {
    h.errCount += 1;
    h.lastStatus = 0;
    h.lastError = details.error;
  }
  h.lastSeen = Date.now();
  if (details.ip) {
    h.lastIp = details.ip;
    if (!h.ips.includes(details.ip)) h.ips.push(details.ip);
  }
  if (reqInfo) {
    const dur = Math.max(0, Math.round(details.timeStamp - reqInfo.startMs));
    h._sumMs += dur;
    h._timed += 1;
    h.avgMs = Math.round(h._sumMs / h._timed);
    h.maxMs = h.maxMs == null ? dur : Math.max(h.maxMs, dur);
  }
  st.updatedAt = Date.now();
  schedulePersist(details.tabId);
  const hasRealErr = Object.values(st.hosts).some((x) => x.errCount > 0);
  updateTabBadge(details.tabId, st.mainHost, hasRealErr);
}, { urls: ["http://*/*", "https://*/*"] });

chrome.tabs.onRemoved.addListener((tabId) => {
  tabCache.delete(tabId);
  chrome.storage.session.remove([`tab_${tabId}`]).catch(() => {});
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const st = await loadTabState(tabId);
  if (st.mainHost) {
    const hasErr = Object.values(st.hosts).some((x) => x.errCount > 0);
    updateTabBadge(tabId, st.mainHost, hasErr);
  }
});

function normalizeCookieDomain(d) {
  return String(d || "").toLowerCase().replace(/^\.+/, "");
}

function cookieMatchesDomain(cookieDomain, targetDomain) {
  const cd = normalizeCookieDomain(cookieDomain);
  const td = normalizeCookieDomain(targetDomain);
  return cd === td || td.endsWith("." + cd);
}

async function getRawServiceCookies(domains) {
  const lists = await Promise.all(
    domains.map((domain) => chrome.cookies.getAll({ domain }).catch(() => []))
  );
  const nowSec = Date.now() / 1000;
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    for (const c of list || []) {
      if (!c?.name) continue;
      if (c.expirationDate && c.expirationDate <= nowSec) continue;
      if (!domains.some((d) => cookieMatchesDomain(c.domain, d))) continue;
      const key = `${c.storeId || ""}|${c.domain}|${c.path || "/"}|${c.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(c);
    }
  }
  return out;
}

function serializeCookies(rawCookies) {
  // Keep most specific matching cookie per name, preferring root path "/" for multi-endpoint headers.
  const sorted = [...rawCookies].sort((a, b) => {
    const aRoot = (a.path || "/") === "/" ? 1 : 0;
    const bRoot = (b.path || "/") === "/" ? 1 : 0;
    if (aRoot !== bRoot) return aRoot - bRoot;
    const aLen = normalizeCookieDomain(a.domain).length;
    const bLen = normalizeCookieDomain(b.domain).length;
    if (aLen !== bLen) return aLen - bLen;
    return (a.hostOnly ? 1 : 0) - (b.hostOnly ? 1 : 0);
  });
  const byName = new Map();
  for (const c of sorted) {
    byName.set(c.name, c.value ?? "");
  }
  return Array.from(byName.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
}

function hasCookieNamed(rawCookies, names) {
  const wanted = new Set(names.map((n) => n.toLowerCase()));
  return rawCookies.some((c) => wanted.has(String(c.name).toLowerCase()) && Boolean(c.value));
}

async function getServiceSnapshot() {
  const [yandexRaw, mailruRaw, avitoRaw] = await Promise.all([
    getRawServiceCookies(SERVICE_DOMAINS.yandex),
    getRawServiceCookies(SERVICE_DOMAINS.mailru),
    getRawServiceCookies(SERVICE_DOMAINS.avito)
  ]);
  return {
    services: {
      yandex: hasCookieNamed(yandexRaw, ["Session_id"]),
      mailru: hasCookieNamed(mailruRaw, ["Mpop", "sdcs", "sdc"]),
      avito: hasCookieNamed(avitoRaw, ["sessid"])
    },
    cookies: {
      yandex: serializeCookies(yandexRaw),
      mailru: serializeCookies(mailruRaw),
      avito: serializeCookies(avitoRaw)
    },
    raw: { yandex: yandexRaw, mailru: mailruRaw, avito: avitoRaw }
  };
}

async function isAllowedBridgeSender(sender) {
  if (!sender?.tab) return true;
  const rawUrl = sender.url || sender.tab.url || "";
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    const settings = await getSettings();
    if (settings.panelUrl) {
      try {
        const pu = new URL(settings.panelUrl);
        if (u.origin === pu.origin) return true;
      } catch {}
    }
    const panelPort = String(settings.panelPort || 9091);
    if (host.endsWith(".lan") || host.endsWith(".local")) {
      return !u.port || u.port === "80" || u.port === "443" || u.port === panelPort;
    }
    if (settings.gatewayIp && host === settings.gatewayIp.toLowerCase() && (u.port === panelPort || u.port === "9091")) {
      return true;
    }
    return isPrivateLanHost(host) && (u.port === panelPort || u.port === "9091");
  } catch {
    return false;
  }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctl.signal });
  } finally {
    clearTimeout(timer);
  }
}

function cleanShareUrl(raw) {
  const u = new URL(String(raw || "").trim());
  return `${u.origin}${u.pathname}`;
}

function safeDocName(channelName) {
  const clean = String(channelName || "").toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "openflux";
  return `${clean}-${Date.now().toString(36)}`;
}

async function createTelemostCarrier(yandexCookie, hasYandexSession) {
  if (!hasYandexSession) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie || "", reason: "no_local_yandex_session" };
  }
  try {
    let uid = "";
    try {
      const meResp = await fetchWithTimeout(
        "https://cloud-api.yandex.ru/telemost_front/v2/telemost/users/me",
        {
          credentials: "include",
          headers: { "X-Telemost-Client-Version": "211.2.0" }
        },
        8000
      );
      if (meResp.status === 401) {
        return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "telemost me HTTP 401" };
      }
      if (meResp.ok) {
        const me = await meResp.json().catch(() => null);
        if (me?.uid || me?.id) uid = String(me.uid || me.id);
      }
    } catch {}

    const headers = {
      "Content-Type": "application/json",
      "Client-Instance-Id": crypto.randomUUID(),
      "Idempotency-Key": crypto.randomUUID(),
      "X-Telemost-Client-Version": "211.2.0"
    };
    if (uid) headers["X-Uid"] = uid;

    const r = await fetchWithTimeout(
      "https://cloud-api.yandex.ru/telemost_front/v2/telemost/conferences?next_gen_media_platform_allowed=true",
      {
        method: "POST",
        credentials: "include",
        headers,
        body: "{}"
      }
    );
    if (r.status === 401) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "telemost HTTP 401" };
    }
    if (!r.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `telemost HTTP ${r.status}` };
    }
    const data = await r.json().catch(() => null);
    const rawUri = data?.uri || data?.conference_uri || data?.join_url || data?.link || "";
    if (!rawUri || !String(rawUri).startsWith("http")) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "telemost missing uri" };
    }
    return { ok: true, url: cleanShareUrl(rawUri), cookie: yandexCookie };
  } catch (e) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: e?.message || "telemost fetch error" };
  }
}

async function createBoardsCarrier(channelName, yandexCookie, hasYandexSession) {
  if (!hasYandexSession) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie || "", reason: "no_local_yandex_session" };
  }
  try {
    const cab = await fetchWithTimeout("https://boards.yandex.ru/cabinet/", { credentials: "include" });
    if (cab.status === 401 || /passport\.yandex/i.test(cab.url || "")) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "boards auth redirect" };
    }
    if (!cab.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `boards cabinet HTTP ${cab.status}` };
    }
    const html = await cab.text();
    const tokenMatch =
      html.match(/<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)["']/i) ||
      html.match(/"csrfToken"\s*:\s*"([^"]+)"/) ||
      html.match(/"csrf_token"\s*:\s*"([^"]+)"/) ||
      html.match(/"sk"\s*:\s*"([^"]+)"/) ||
      html.match(/"token"\s*:\s*"([^"]+)"/);
    const token = tokenMatch ? tokenMatch[1] : "";
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-CSRF-Token"] = token;

    const createResp = await fetchWithTimeout("https://boards.yandex.ru/api", {
      method: "POST",
      credentials: "include",
      headers,
      body: JSON.stringify({
        method: "make-whiteboard",
        params: { title: safeDocName(channelName) }
      })
    });
    if (createResp.status === 401) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "boards api HTTP 401" };
    }
    if (!createResp.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `boards api HTTP ${createResp.status}` };
    }
    const created = await createResp.json().catch(() => null);
    const board = created?.result || created?.data || created?.board || created;
    const boardId = board?.id || board?.uuid || board?.dashboard_id || "";
    const boardUrl = board?.url || board?.link || (boardId ? `https://boards.yandex.ru/whiteboard/?hash=${encodeURIComponent(boardId)}` : "");
    if (!boardId || !boardUrl) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "boards unexpected response" };
    }

    const shareResp = await fetchWithTimeout("https://boards.yandex.ru/api", {
      method: "POST",
      credentials: "include",
      headers,
      body: JSON.stringify({
        method: "update-dashboard-presentation",
        params: {
          id: boardId,
          guest_mode: true,
          guest_role: 1
        }
      })
    });
    if (!shareResp.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `boards share HTTP ${shareResp.status}` };
    }
    return { ok: true, url: boardUrl, cookie: yandexCookie };
  } catch (e) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: e?.message || "boards fetch error" };
  }
}

function parsePreloadedData(html) {
  const m = html.match(/<script[^>]*id=["']preloaded-data["'][^>]*>([\s\S]*?)<\/script>/i);
  if (!m) return null;
  try {
    return JSON.parse(m[1].trim());
  } catch {
    return null;
  }
}

async function createVyandexCarrier(channelName, yandexCookie, hasYandexSession) {
  if (!hasYandexSession) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie || "", reason: "no_local_yandex_session" };
  }
  try {
    const page = await fetchWithTimeout("https://disk.yandex.ru/client/disk", { credentials: "include" });
    if (page.status === 401 || /passport\.yandex/i.test(page.url || "")) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "disk auth redirect" };
    }
    if (!page.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `disk HTTP ${page.status}` };
    }
    const html = await page.text();
    const preloaded = parsePreloadedData(html);
    const cfg = preloaded?.config || preloaded || {};
    const sk = cfg.sk || cfg.skExternal || "";
    const idClient = cfg.idClient || "";
    if (!sk) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "disk sk missing" };
    }

    const diskModel = async (method, params) => {
      const r = await fetchWithTimeout(`https://disk.yandex.ru/models-v2?m=${encodeURIComponent(method)}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          apiMethod: "nucleus",
          idClient,
          sk,
          models: [{ name: method, params }]
        })
      });
      if (!r.ok) throw new Error(`${method} HTTP ${r.status}`);
      return await r.json();
    };

    const folderPath = "/disk/openflux";
    const infoRes = await diskModel("mpfs/bulk-resource-info", { paths: [folderPath] }).catch(() => null);
    const infoRaw = JSON.stringify(infoRes || {});
    const folderExists = infoRaw.includes(`"${folderPath}"`) && !/ResourceNotFound|DoesntExists|not_found|"code"\s*:\s*404/i.test(infoRaw);
    if (!folderExists) {
      await diskModel("mpfs/mkdir", { path: folderPath }).catch(() => null);
    }

    const fileBase = safeDocName(channelName);
    const editUrl = `https://disk.yandex.ru/editnew/docx/disk/openflux?sk=${encodeURIComponent(sk)}&filename=${encodeURIComponent(fileBase)}`;
    const editResp = await fetchWithTimeout(editUrl, { credentials: "include" });
    if (editResp.status === 401) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "editnew HTTP 401" };
    }
    if (!editResp.ok) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: `editnew HTTP ${editResp.status}` };
    }

    const docPath = `${folderPath}/${fileBase}.docx`;
    let docInfo = null;
    for (let i = 0; i < 4; i += 1) {
      await new Promise((res) => setTimeout(res, 700));
      const poll = await diskModel("mpfs/bulk-resource-info", { paths: [docPath] }).catch(() => null);
      const data = poll?.models?.[0]?.data;
      const item = Array.isArray(data) ? data[0] : (data?.[docPath] || data);
      if (item && (item.id || item.path || item.meta)) {
        docInfo = item;
        break;
      }
    }
    if (!docInfo) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "disk docx poll timeout" };
    }

    const pub = await diskModel("mpfs/set-public", { id: docInfo.id || docPath });
    await diskModel("mpfs/office-set-access-state", { id: docInfo.id || docPath, accessState: "all" });
    const pubData = pub?.models?.[0]?.data || {};
    const sharingUrl = pubData.short_url || pubData.public_url || pubData.meta?.short_url || docInfo.meta?.short_url || "";
    if (!sharingUrl || !String(sharingUrl).startsWith("http")) {
      return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: "disk sharing url missing" };
    }
    return { ok: true, url: sharingUrl, cookie: yandexCookie };
  } catch (e) {
    return { ok: true, delegateToServer: true, cookie: yandexCookie, reason: e?.message || "vyandex fetch error" };
  }
}

async function createMailruCarrier(channelName, mailruCookie) {
  if (!mailruCookie) {
    return { ok: true, delegateToServer: true, cookie: "", reason: "no_local_mailru_session" };
  }
  try {
    const csrfResp = await fetchWithTimeout("https://cloud.mail.ru/api/v2/tokens/csrf", {
      method: "POST",
      credentials: "include"
    });
    if (csrfResp.status === 401) {
      return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: "mailru csrf HTTP 401" };
    }
    if (!csrfResp.ok) {
      return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: `mailru csrf HTTP ${csrfResp.status}` };
    }
    const csrfJson = await csrfResp.json().catch(() => null);
    const token = csrfJson?.body?.token || csrfJson?.token || "";
    if (!token) {
      return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: "mailru csrf missing" };
    }

    const formPost = async (url, params) => {
      const r = await fetchWithTimeout(url, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ ...params, token, api: "2" }).toString()
      });
      if (!r.ok) throw new Error(`${url} HTTP ${r.status}`);
      const json = await r.json();
      if (json?.status && json.status !== 200) throw new Error(`${url} status ${json.status}`);
      return json;
    };

    await formPost("https://cloud.mail.ru/api/v2/folder/add", { home: "/openflux", conflict: "strict" }).catch(() => null);

    const docName = `${safeDocName(channelName)}.docx`;
    const docResp = await fetchWithTimeout("https://cloud.mail.ru/api/v4/document/create", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
      body: JSON.stringify({ home: "/openflux", name: docName, token })
    });
    if (!docResp.ok) {
      return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: `mailru create HTTP ${docResp.status}` };
    }
    const docJson = await docResp.json().catch(() => null);
    const docHome = docJson?.body?.home || docJson?.home || docJson?.body?.path || `/openflux/${docName}`;

    const pubJson = await formPost("https://cloud.mail.ru/api/v2/file/publish", { home: docHome });
    const weblink = typeof pubJson?.body === "string"
      ? pubJson.body
      : (pubJson?.body?.weblink || pubJson?.weblink || "");
    if (!weblink) {
      return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: "mailru weblink missing" };
    }

    await formPost("https://cloud.mail.ru/api/v2/weblinks/writable", { weblink });
    await formPost("https://cloud.mail.ru/api/v2/r7/edit", { home: docHome });

    return { ok: true, url: `https://cloud.mail.ru/public/${weblink.replace(/^\/+/, "")}`, cookie: mailruCookie };
  } catch (e) {
    return { ok: true, delegateToServer: true, cookie: mailruCookie, reason: e?.message || "mailru fetch error" };
  }
}

async function handlePanelBridge(msg) {
  const action = String(msg?.action || "").trim();
  const snap = await getServiceSnapshot();

  if (action === "ping") {
    return {
      ok: true,
      version: chrome.runtime.getManifest().version,
      services: snap.services
    };
  }
  if (action === "get_cookies") {
    return {
      ok: true,
      cookies: snap.cookies,
      services: snap.services
    };
  }
  if (action === "create_carrier") {
    const carrier = String(msg?.carrier || "").trim().toLowerCase();
    const channelName = String(msg?.channelName || "").trim();
    if (carrier === "telemost") {
      return await createTelemostCarrier(snap.cookies.yandex, snap.services.yandex);
    }
    if (carrier === "boards") {
      return await createBoardsCarrier(channelName, snap.cookies.yandex, snap.services.yandex);
    }
    if (carrier === "vyandex" || carrier === "yandex") {
      return await createVyandexCarrier(channelName, snap.cookies.yandex, snap.services.yandex);
    }
    if (carrier === "mailru") {
      return await createMailruCarrier(channelName, snap.cookies.mailru);
    }
    if (carrier === "cupsonline" || carrier === "avito") {
      return {
        ok: true,
        useServer: true,
        cookie: carrier === "avito" ? snap.cookies.avito : ""
      };
    }
    return { ok: false, error: `Неизвестный транспорт: ${carrier || "—"}` };
  }
  return { ok: false, error: `Неизвестное действие: ${action || "—"}` };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg?.type === "MC_PANEL_BRIDGE") {
        if (!(await isAllowedBridgeSender(sender))) {
          sendResponse({ ok: false, error: "Источник не разрешён" });
          return;
        }
        sendResponse(await handlePanelBridge(msg));
        return;
      }
    if (msg?.type === "GET_SETTINGS") {
      sendResponse({ ok: true, settings: await getSettings() });
      return;
    }
    if (msg?.type === "SAVE_SETTINGS") {
      const cur = await getSettings();
      let nextGw = String(msg.settings?.gatewayIp ?? cur.gatewayIp).trim();
      const nextPort = Number(msg.settings?.panelPort || cur.panelPort) || 9091;
      const prevDefaultUrl = cur.gatewayIp ? `http://${cur.gatewayIp}:${cur.panelPort}` : "";
      let nextPanelUrl = cur.panelUrl || "";
      if (msg.settings?.panelUrl !== undefined) {
        nextPanelUrl = String(msg.settings.panelUrl || "").trim().replace(/\/+$/, "");
        if (!nextGw && nextPanelUrl) {
          try { nextGw = new URL(nextPanelUrl).hostname; } catch {}
        }
      } else if (nextPanelUrl === prevDefaultUrl && (nextGw !== cur.gatewayIp || nextPort !== cur.panelPort)) {
        nextPanelUrl = "";
      }
      const next = {
        gatewayIp: nextGw,
        panelPort: nextPort,
        apiPort: Number(msg.settings?.apiPort || cur.apiPort) || 9090,
        srcIp: String(msg.settings?.srcIp ?? cur.srcIp).trim(),
        panelUrl: nextPanelUrl
      };
      await chrome.storage.local.set({ mcSettings: next });
      sendResponse({ ok: true, settings: next });
      return;
    }
    if (msg?.type === "GET_TAB_STATE") {
      const tabId = msg.tabId;
      let st = await loadTabState(tabId);
      if (!st.mainHost && msg.tabUrl) {
        st.url = msg.tabUrl;
        st.mainHost = hostFromUrl(msg.tabUrl);
      }
      sendResponse({ ok: true, state: st });
      return;
    }
    if (msg?.type === "CLEAR_TAB_STATE") {
      const tabId = msg.tabId;
      const fresh = makeEmptyTab(tabId, msg.tabUrl || "");
      tabCache.set(tabId, fresh);
      await chrome.storage.session.set({ [`tab_${tabId}`]: fresh }).catch(() => {});
      updateTabBadge(tabId, fresh.mainHost, false);
      sendResponse({ ok: true, state: fresh });
      return;
    }
      sendResponse({ ok: false, error: "unknown message" });
    } catch (e) {
      sendResponse({ ok: false, error: e?.message || "internal error" });
    }
  })();
  return true;
});
