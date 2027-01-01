// MihomoCraze OpenFlux bridge — content script for local panel origins
(() => {
  const h = (window.location.hostname || "").toLowerCase();
  const isLocalHost = (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h.endsWith(".lan") ||
    h.endsWith(".local") ||
    /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)
  );
  if (!isLocalHost && window.location.port !== "9091") return;
  if (window.__mcPanelBridgeLoaded) return;
  window.__mcPanelBridgeLoaded = true;

  const ALLOWED_ACTIONS = new Set(["ping", "get_cookies", "create_carrier"]);

  window.addEventListener("message", (ev) => {
    if (ev.source !== window) return;
    const data = ev.data;
    if (!data || typeof data !== "object" || data.source !== "mc-panel") return;

    const id = data.id;
    const action = typeof data.action === "string" ? data.action : "";
    const targetOrigin = window.location.origin;

    const reply = (payload) => {
      const safe = payload && typeof payload === "object"
        ? payload
        : { ok: false, error: "Пустой ответ от расширения" };
      window.postMessage({ ...safe, source: "mc-ext", id }, targetOrigin);
    };

    if (!ALLOWED_ACTIONS.has(action)) {
      reply({ ok: false, error: `Неизвестное действие: ${action}` });
      return;
    }

    try {
      chrome.runtime.sendMessage(
        {
          type: "MC_PANEL_BRIDGE",
          action,
          carrier: data.carrier,
          channelName: data.channelName
        },
        (resp) => {
          const err = chrome.runtime.lastError;
          if (err) {
            reply({ ok: false, error: err.message || "Ошибка связи с расширением" });
            return;
          }
          reply(resp);
        }
      );
    } catch (e) {
      reply({
        ok: false,
        error: e?.message || "Расширение было обновлено — перезагрузите страницу панели"
      });
    }
  });
})();
