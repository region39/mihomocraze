# MihomoCraze

[![GitHub](https://img.shields.io/badge/GitHub-region39%2Fmihomocraze-181717?logo=github)](https://github.com/region39/mihomocraze)
[![Release](https://img.shields.io/badge/Release-v1.2.0-2563eb)](https://github.com/region39/mihomocraze/releases/tag/v1.2.0)
[![Core](https://img.shields.io/badge/Core-MetaCubeX%2Fmihomo-0e6f86)](https://github.com/MetaCubeX/mihomo)
[![License: MIT](https://img.shields.io/badge/License-MIT-0ca678.svg)](LICENSE)

![MihomoCraze — умная маршрутизация, WG/AWG и фиксация MAC → IP](assets/mihomocraze-features.jpg)

**MihomoCraze** — лёгкая self-hosted веб-панель управления домашним Linux-шлюзом на базе **Mihomo (Clash Meta)** + интерфейс управления устройствами и **DHCP (MAC → IP)** в стиле NetCraze/Keenetic, без `sudo` внутри веб-процесса и с безопасным перезапуском ядра.

Один компактный сервис на чистом Python (только stdlib) + один `index.html`: никаких Node.js, бандлеров, баз данных и тяжёлых контейнеров.

---

## Зачем это нужно

| Проблема обычных панелей | Как решает **MihomoCraze** |
|---|---|
| Hot-reload Mihomo (`PUT /configs`) со временем течёт UDP-сокетами `wireguard-go` | Чистый перезапуск через `SIGTERM` + `Restart=always`, проверка `mihomo -t` и автооткат к `config.yaml.prev` |
| Сменился endpoint или ключ туннеля — приходится удалять и заново тыкать его во все группы | **Замена / переименование на месте**, `upsert` при добавлении и **пакетное обновление `.conf`** с предпросмотром `Было → Стало` за один рестарт |
| Политики клиентов работают по IP (`SRC-IP-CIDR`), но адреса «уплывают» по DHCP | Встроенная вкладка **«Устройства и DHCP»**: онлайн-статус, имена, синяя булавка закрепления 📌 и фиксация `MAC → IP` в `dnsmasq` |
| Нельзя давать веб-процессу `root`/`sudo` ради правки `/etc/dnsmasq.d/` | Паттерн наименьших привилегий: веб-панель пишет JSON под `User=mihomo` (`NoNewPrivileges=true`), а `systemd.path` запускает изолированный валидатор |
| Сложно понять, почему сайт открылся (или не открылся) именно так | Вкладка **«Проверка маршрута»** (trace по домену + `src_ip`) и сортируемая таблица живых соединений с фильтром |

---

## Ключевые возможности

### 1. Туннели WireGuard и AmneziaWG
- Загрузка `.conf`, включение / вывод **в резерв** (выключенные строки визуально затемнены).
- **Замена на месте** (`server`, `port`, `ip`, `mtu`, `note`, новый `.conf`) и переименование с автоматическим обновлением ссылок в группах и карточках клиентов.
- **Upsert** при добавлении (`Обновить, если имя совпадает`).
- **Пакетное обновление** нескольких `.conf` с `dry_run`-предпросмотром `Было → Стало` и одним перезапуском ядра.
- Кэш пингов, который не теряется при переводе туннеля в резерв.

### 2. Группы, приоритеты и финальное правило `MATCH`
- Закреплённое боковое меню с мобильной адаптацией (выдвижная шторка) и настраиваемый URL health-check для `url-test` / `fallback`.
- Drag-and-drop порядок групп и списков правил (`#1 → #N`).
- Режимы: балансировка (`load-balance`), авто-резерв (`fallback`), минимальный пинг (`url-test`), строгий режим **«Без отката»** (`REJECT`).
- Переключатель **«РФ напрямую»** (`.ru / .su / .рф + GEOIP,RU → DIRECT`) и выбор финальной цели `MATCH / *` (`DIRECT`, `REJECT` или любая группа) в один клик.
- Встроенный редактор списков правил (раздельные поля для доменов и IP/подсетей) и закреплённая панель сохранения (`is-dirty` индикатор + защита `beforeunload`).

### 3. Клиенты, живой трафик и политики
- Показывает все устройства, идущие через HTTP/SOCKS-прокси (`:7890`) и прозрачный `TPROXY` (`:7893`).
- Сортировка по колонкам (клиент, политика, протокол, домены, трафик) с сохранением при автообновлении каждые 2 с.
- **Личная политика `SRC-IP-CIDR`** по IP или подсети (`/24`, `/32`) поверх общих правил (локальные сети RFC1918 всегда идут напрямую).
- Под каждым клиентом сразу видны его **MAC-адрес** и индикатор закрепления 📌.

### 4. Устройства, детектор вендоров и фиксация `MAC → IP` (NetCraze-стиль)
- Объединяет `dnsmasq.leases`, таблицу соседей `ip neigh` (с автоматическим отсеиванием старых `STALE` ARP-теней), `dhcp-reservations.json`, дружественные имена `device-names.json` и выдвижную карточку настройки прямо внутри таблицы.
- **Автоопределение устройств (`dnsmasq-fingerprint.py` + OUI + Mihomo):** распознаёт вендора по IEEE OUI и DHCP Option 55 (`Apple/iOS`, `Windows`, `Android`, `Linux`), помечает рандомизированные/частные MAC, а также определяет тип подключения (`LAN` / `Wi-Fi` / `WG`) через опциональный SNMP-опрос коммутатора (`MC_SWITCH_SNMP_HOST`).
- **Индивидуальный DNS и политика на устройство:** в карточке каждого клиента задаются имя, фиксация `MAC → IP`, личная политика маршрута (`SRC-IP-CIDR`) и персональный DNS-сервер (прописывается в `dnsmasq` через `dhcp-option=tag:...`).
- Защита адреса шлюза (`MC_GATEWAY_IP` / `MC_PROTECTED_MAC`) от случайного открепления или переназначения.

### 5. `WAN / PPPoE`, резервный `wan_alt` и `DNS`
- **Верхний баннер статуса (виден на всех вкладках):** состояние `ppp0` (`MTU`, IP, трафик, скорость линка), активные сегменты `TPROXY :7893`, L3/L4-сводка щита (`shield`: `syncookies`, `nf_conntrack`, лимиты `nftables`) и живой статус **резервного канала `wan_alt`** с быстрым переключателем (`Авторезерв` / `Пустить через резерв` / `Отключить резерв`).
- **Изолированный резервный / полевой WAN (`wan_alt`):** отдельный Linux `netns` с транзитом `veth-wan-host` (`10.254.254.0/30`) и собственным `nftables` `drop + NAT`. Поддерживает автоматическое подключение USB-модемов (`iPhone ipheth`, `Android RNDIS`, USB-Ethernet через `udev` + `wan-alt-usb@.service`) и перевод основного порта в полевой DHCP (`POST /api/wan/alt/mode`, `/api/wan/alt/route`) без конфликта с домашней подсетью `192.168.1.0/24` или `wg0` (`192.168.8.0/24`).
- **Редактор PPPoE** (вкладка «Подключение WAN»): логин/пароль, `MTU/MRU`, сервис/концентратор, `defaultroute`/`persist`/`noccp`/LCP echo/`holdoff`/`maxfail`, импорт и экспорт JSON; правит `/etc/ppp/peers/rt` и `/etc/ppp/chap-secrets`, перезапускает `pppoe-rt`, ждёт поднятия `ppp0` и откатывается из бэкапа при ошибке. API: `/api/wan/config`, `/api/wan/export` (JSON содержит пароль PPPoE), `POST /api/wan/save`.
- **DNS** (вкладка «DNS»): список IPv4 DNS в стиле Keenetic (добавление/удаление IP); известные адреса автоматически становятся DoH-провайдерами `dnscrypt-proxy` (`1.1.1.1`/`1.0.0.1` → Cloudflare, `9.9.9.9`/`149.112.112.112` → Quad9, `8.8.8.8`/`8.8.4.4` → Google), остальные IPv4 уходят как обычный DNS через `dnsmasq`. Настраиваются кэш и правила доменов `dnsmasq` (`/etc/dnsmasq.d/hub19.conf`), технические параметры `dnscrypt-proxy` (`/etc/dnscrypt-proxy/dnscrypt-proxy.toml`), импорт/экспорт JSON. Сохранение проверяет `dnsmasq --test`, `dnscrypt-proxy -check`, резолв `example.com` и откатывается при ошибке. API: `/api/dns/config`, `/api/dns/export`, `POST /api/dns/save`.

### 6. Вкладка «OpenFlux»: управление VPS по SSH, `openflux://` + QR и `SOCKS5`-ноды
- **Поддержка `type: "socks5"` в Mihomo:** локальные клиенты (`openflux-client@<имя>` на `127.0.0.1:1080+`) подключаются в `tunnels.json`, отображаются в таблице туннелей с живым пингом, выводятся в **«Политика доступа (Mihomo)»** и переводятся в резерв с остановкой клиентского юнита (чтобы не занимать слот единственного активного клиента на канале VPS).
- **Оркестрация VPS по SSH из веб-панели** (`/opt/mihomo-panel/openflux_helper.py` через `wan_helper.py`): добавление VPS (по SSH-ключу шлюза или через разовый bootstrap-пароль без сохранения), сканирование уже поднятых каналов (`node-install.sh list` / `show`), создание новых каналов на VPS (`apply`), редактирование и подбор всех поддерживаемых носителей (`Яндекс.Доска`, `Яндекс.Документ Volga / WS`, `Mail.ru Документ`, `Телемост` для SOCKS5, `cups.online` со встроенным анонимным генератором комнат, `Avito Code`) через `set-transports` с автосинхронизацией локального клиента.
- **Генератор ссылок `openflux://` и оффлайн QR:** встроенный вызов `openflux --make-link` + генерация SVG QR-кода локально через `qrencode` (секреты не покидают LAN), а также ручной импорт сторонних ссылок `openflux://v1/...`.
- **Динамические сеты `nftables`:** `openflux_ssh` и `openflux_direct` обновляются через `nft add/flush element` без `systemctl reload nftables` и без перезапуска Docker.

### 7. Нативные приложения: браузерный плагин MihomoCraze
![Браузерный плагин MihomoCraze — инспектор маршрута и мост OpenFlux](assets/mihomocraze-extension.png)

В боковом меню панели появился раздел **«Плагин для Chrome»** с прямой загрузкой архива (`GET /api/extension/download` → `mihomocraze-extension.zip`, работает в Chrome, Edge и Яндекс.Браузере). Расширение выполняет две задачи без установки дополнительных программ и без встроенного Chromium:

1. **Инспектор маршрута текущей вкладки** — открываешь любой сайт и в боковой панели браузера сразу видишь, через какой DNS, правило Mihomo, туннель WG/AWG или `DIRECT` открываются запросы страницы, время ответа и ошибки.
2. **Мост для OpenFlux в 1 клик** — связывает локальную веб-панель с твоим обычным браузером (где ты уже вошёл в Яндекс, Mail.ru и Avito):
   - кнопка **«Создать»** рядом с каждым носителем (`boards`, `vyandex`, `mailru`, `telemost`, `cupsonline`, `avito`) создаёт конференцию, доску, документ или набор комнат прямо через живую сессию браузера (с прозрачным fallback на шлюз);
   - кнопка **«Передать вход на VPS»** на карточках каналов с документами Яндекса/Mail.ru отправляет актуальные cookies на VPS через `node-install.sh set-cookies`;
   - кнопка **«Синхронизировать сессии со шлюзом»** в расширении (или **«Подхватить из браузера»** на вкладке OpenFlux) передаёт активные cookies Яндекса, Mail.ru и Avito на шлюз (`/etc/openflux/cookies`, `0700`/`0600`, владелец `root`), чтобы в 1 клик создавать носители и передавать вход даже с телефона или другого ПК в LAN; API и `of_overview` отдают только булев статус (`активна` / `не настроена`) и **никогда не возвращают значения cookie**.

**Установка и автоопределение адреса (4 шага):**
1. Открой вкладку **«Плагин для Chrome»** в панели → **«Скачать плагин (.zip)»** и распакуй архив в папку.
2. Перейди в расширения: `chrome://extensions` (Edge: `edge://extensions`, Яндекс.Браузер: `browser://extensions`).
3. Включи **«Режим разработчика»**.
4. Нажми **«Загрузить распакованное расширение»**, выбери папку с `manifest.json` и обнови вкладку панели — плагин автоматически подхватит IP открытой панели (или задаётся через ⚙), а статус сменится на **«Плагин подключён в браузере»**.

---

## Архитектура безопасности

```text
Браузер (LAN) ──▶ mihomo-panel (User=mihomo, NoNewPrivileges=true, ProtectSystem=strict)
                     │
                     ├──▶ /etc/mihomo/panel/*.json   (состояние туннелей, групп, клиентов, DHCP)
                     ├──▶ mihomo -t ─▶ SIGTERM ─▶ Restart=always (автооткат при ошибке)
                     ├──▶ /var/lib/mihomo/wan-helper.sock (root:mihomo 0660)
                     │        ▼
                     │  wan_helper.py (root, mihomo-wan-helper.service)
                     │   ├─▶ /etc/ppp/peers/rt + chap-secrets (бэкап, pppoe-rt, откат)
                     │   └─▶ /etc/dnsmasq.d/hub19.conf + dnscrypt-proxy.toml (--test/-check, restart, откат)
                     │
                     └──▶ dhcp-reservations.json
                              │  (systemd.path)
                              ▼
                     /usr/local/sbin/sync-lan-dhcp.py (root, oneshot)
                              │  валидация MAC/IP ─▶ dnsmasq --test ─▶ reload/restart
                              ▼
                     /etc/dnsmasq.d/lan-dhcp.conf
```

- **Нет `sudo`, нет `CAP_NET_ADMIN` у веб-панели.**
- Правка PPPoE/DNS и управление `wan_alt` вынесены в отдельный root-хелпер `wan_helper.py` с жёстким `ReadWritePaths` (`/etc/ppp`, `/etc/dnsmasq.d`, `/etc/dnscrypt-proxy`, `/var/lib/mihomo`, `/run`); панель общается с ним только через локальный Unix-сокет.
- Секреты (`private_key`, `pre_shared_key`, `api.secret`) **не отдаются** через API.
- Пароль PPPoE не возвращается в `/api/wan/config` (только признак `password_set`) и попадает только в JSON по явному экспорту.
- Перед записью PPPoE/DNS-конфигов создаются бэкапы в `/var/lib/mihomo/*-backups/`; при ошибке валидации или неподнятии `ppp0` конфиги автоматически откатываются.
- Доступ без пароля разрешён **только из локальной подсети** (`LAN_NO_AUTH_NETS`), для остальных клиентов действует токен/cookie; включена CSRF-проверка заголовка `Origin` на `POST`.

---

## Структура репозитория

```text
mihomocraze/
├── app.py                              # Бэкенд и HTTP API (Python stdlib, без зависимостей)
├── index.html                          # Весь интерфейс (single-file HTML/CSS/JS)
├── wan_helper.py                       # Root-хелпер правки PPPoE/DNS/OpenFlux через Unix-сокет (валидация, бэкапы, откат)
├── openflux_helper.py                  # Оркестрация VPS и локальных клиентов OpenFlux по SSH / SOCKS5 + QR + носители
├── extension/                          # Браузерный плагин (инспектор маршрута + мост OpenFlux для Chrome/Edge/Я.Браузера)
│   ├── manifest.json                   # MV3-манифест расширения
│   ├── background.js                   # Сбор маршрутов вкладок и мост создания носителей/cookies
│   ├── panel_bridge.js                 # Content-script мост postMessage между панелью и расширением
│   ├── sidepanel.html / .css / .js     # Боковая панель инспектора маршрута страницы
│   └── icons/                          # Иконки расширения (16–128 px)
├── scripts/
│   ├── sync-lan-dhcp.py                # Безопасный генератор lan-dhcp.conf для systemd.path
│   ├── dnsmasq-fingerprint.py          # Запись DHCP Option 55 / hostname для детектора устройств
│   ├── wan-alt-ctl.sh                  # Управление изолированным netns wan_alt (резерв/полевой WAN)
│   └── wan-alt-hook.sh                 # Hook dhcpcd внутри wan_alt для синхронизации маршрута
├── systemd/
│   ├── mihomo-panel.service            # Юнит панели (User=mihomo, strict sandbox)
│   ├── mihomo-wan-helper.service       # Root-хелпер WAN/DNS/wan_alt/OpenFlux (mihomo-wan-helper.service)
│   ├── openflux-client@.service        # Шаблон локальных SOCKS5-клиентов OpenFlux (127.0.0.1:1080+)
│   ├── wan-alt.service                 # Создание и изоляция netns wan_alt при старте
│   ├── wan-alt-usb@.service            # Авто-подключение USB-модемов в wan_alt
│   ├── dhcp-reservations-sync.path     # Следит за dhcp-reservations.json
│   ├── dhcp-reservations-sync.service  # Запускает sync-lan-dhcp.py
│   ├── mihomo-tproxy-route.service     # ip rule fwmark 0x200 / table 200
│   └── mihomo.service.d/
│       ├── restart.conf                # Restart=always, RestartSec=1
│       └── tproxy.conf                 # CAP_NET_ADMIN/RAW/BIND_SERVICE для TPROXY
├── examples/
│   ├── .env.example                    # Переменные окружения (без реальных MAC/IP)
│   ├── nftables-tproxy.example.conf    # Шаблон таблицы inet mihomo_tproxy + hairpin
│   ├── 90-wan-alt-usb.rules            # Пример udev-правила для автоподключения USB-модемов
│   ├── dhcpcd-wan-alt.conf             # Конфиг dhcpcd для изолированного netns wan_alt
│   ├── device-names.example.json       # Пример карты MAC → имя
│   └── dhcp-reservations.example.json  # Пример файла закреплений
└── assets/
    ├── mihomocraze-features.jpg        # Обложка преимуществ
    └── mihomocraze-extension.png       # Промо-иллюстрация браузерного плагина
```

---

## Быстрый старт (Debian / Ubuntu)

1. Скопируйте файлы на шлюз:
   ```bash
   sudo mkdir -p /opt/mihomo-panel /etc/mihomo/panel
   sudo cp app.py index.html wan_helper.py openflux_helper.py /opt/mihomo-panel/
   sudo cp -r extension assets /opt/mihomo-panel/
   sudo cp scripts/sync-lan-dhcp.py scripts/dnsmasq-fingerprint.py /usr/local/sbin/
   sudo cp scripts/wan-alt-ctl.sh scripts/wan-alt-hook.sh /usr/local/sbin/
   sudo chmod 700 /usr/local/sbin/sync-lan-dhcp.py /usr/local/sbin/dnsmasq-fingerprint.py \
                  /usr/local/sbin/wan-alt-ctl.sh /usr/local/sbin/wan-alt-hook.sh
   sudo cp examples/dhcpcd-wan-alt.conf /etc/dhcpcd-wan-alt.conf
   sudo chown -R mihomo:mihomo /etc/mihomo/panel
   ```
2. Установите systemd-юниты (при необходимости задайте `MC_GATEWAY_IP`, `MC_PROTECTED_MAC`, `MC_WAN_PHYS_IFACE` и пути WAN/DNS из `examples/.env.example` через `EnvironmentFile=`):
   ```bash
   sudo cp systemd/mihomo-panel.service systemd/mihomo-tproxy-route.service \
           systemd/mihomo-wan-helper.service systemd/openflux-client@.service \
           systemd/wan-alt.service systemd/wan-alt-usb@.service \
           systemd/dhcp-reservations-sync.path systemd/dhcp-reservations-sync.service \
           /etc/systemd/system/
   sudo mkdir -p /var/lib/mihomo
   sudo chown mihomo:mihomo /var/lib/mihomo
   sudo mkdir -p /etc/systemd/system/mihomo.service.d
   sudo cp systemd/mihomo.service.d/*.conf /etc/systemd/system/mihomo.service.d/
   sudo systemctl daemon-reload
   sudo systemctl enable --now mihomo-tproxy-route.service wan-alt.service mihomo.service \
                              mihomo-panel.service dhcp-reservations-sync.path \
                              mihomo-wan-helper.service
   ```
3. Откройте панель в локальной сети: `http://<GATEWAY_IP>:9091/`.

> **Важно:** при использовании `nftables` на том же хосте с Docker после каждого `systemctl reload nftables` выполняйте `systemctl restart docker`, чтобы восстановить цепочки `DOCKER` / `DOCKER-USER`.

---

## Основа и благодарности (Upstream)

**MihomoCraze** не форкает и не включает в себя исходный код сторонних ядер — это самостоятельная лёгкая панель управления поверх следующих открытых проектов:

- **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** — ядро маршрутизации и прокси (Clash Meta), поддержка `WireGuard` / `AmneziaWG` и `TPROXY`.
- **[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)** — база `geoip.metadb` для правила `GEOIP,RU,DIRECT`.
- **[Zephyruso/zashboard](https://github.com/Zephyruso/zashboard)** — опциональный веб-дашборд мониторинга соединений (`:9090/ui/`).
- **[AmneziaWG](https://github.com/amnezia-vpn/amneziawg-tools)** и **[WireGuard](https://www.wireguard.com/)** — протоколы защищённых туннелей.
- **[dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html)** — локальный DNS и DHCP-сервер с фиксацией `MAC → IP`.
- **[nftables](https://netfilter.org/projects/nftables/)** — firewall, NAT, hairpin и прозрачный перехват `TPROXY`.
- **[bol-van/zapret2](https://github.com/bol-van/zapret2)** — опциональный локальный DPI-обход для `DIRECT`-выходов.
- **[OpenFluxTeam/OpenFlux](https://github.com/OpenFluxTeam/OpenFlux)** — опциональные туннели поверх российских веб-сервисов для резерва под «белые списки».

---

## Contributors

- **[@region39](https://github.com/region39)** — автор проекта: идея, архитектура сети, требования, тестирование и эксплуатация на реальном шлюзе.
- **Antigravity (Google DeepMind · Gemini)** — AI-ассистент разработки: безопасная `systemd.path`-синхронизация DHCP без `sudo`, замена/пакетное обновление туннелей, чистый перезапуск против утечки UDP-сокетов, вкладка «Устройства и DHCP» и модальные окна, дедупликация `STALE` ARP, санитизация репозитория, документация и обложка.

---

## Лицензия

[MIT](LICENSE)
