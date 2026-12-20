# MihomoCraze

[![GitHub](https://img.shields.io/badge/GitHub-region39%2Fmihomocraze-181717?logo=github)](https://github.com/region39/mihomocraze)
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
- Drag-and-drop порядок групп и списков правил (`#1 → #N`).
- Режимы: балансировка (`load-balance`), авто-резерв (`fallback`), минимальный пинг (`url-test`), строгий режим **«Без отката»** (`REJECT`).
- Переключатель **«РФ напрямую»** (`.ru / .su / .рф + GEOIP,RU → DIRECT`) и выбор финальной цели `MATCH / *` (`DIRECT`, `REJECT` или любая группа) в один клик.
- Встроенный редактор списков правил и закреплённая панель сохранения (`is-dirty` индикатор + защита `beforeunload`).

### 3. Клиенты, живой трафик и политики
- Показывает все устройства, идущие через HTTP/SOCKS-прокси (`:7890`) и прозрачный `TPROXY` (`:7893`).
- Сортировка по колонкам (клиент, политика, протокол, домены, трафик) с сохранением при автообновлении каждые 2 с.
- **Личная политика `SRC-IP-CIDR`** по IP или подсети (`/24`, `/32`) поверх общих правил (локальные сети RFC1918 всегда идут напрямую).
- Под каждым клиентом сразу видны его **MAC-адрес** и индикатор закрепления 📌.

### 4. Устройства и фиксация `MAC → IP` (NetCraze-стиль)
- Объединяет `dnsmasq.leases`, таблицу соседей `ip neigh` (с автоматическим отсеиванием старых `STALE` ARP-теней), `dhcp-reservations.json` и дружественные имена `device-names.json`.
- **Попап «Политика»** прямо поверх таблицы — можно настроить маршрут устройства и не потерять фокус списка.
- Защита адреса шлюза (`MC_GATEWAY_IP` / `MC_PROTECTED_MAC`) от случайного открепления или переназначения.

### 5. Живая карточка `WAN / PPPoE` и `TPROXY`
- Read-only телеметрия `/api/wan` (обновляется каждые 10 с, 0 секретов): состояние `ppp0`, внешний IP, `MTU`, счётчики трафика, скорость физического линка, активные сегменты `inet mihomo_tproxy`, проверка `fwmark 0x200 lookup 200` и ключевые маршруты.

---

## Архитектура безопасности

```text
Браузер (LAN) ──▶ mihomo-panel (User=mihomo, NoNewPrivileges=true, ProtectSystem=strict)
                     │
                     ├──▶ /etc/mihomo/panel/*.json   (состояние туннелей, групп, клиентов, DHCP)
                     ├──▶ mihomo -t ─▶ SIGTERM ─▶ Restart=always (автооткат при ошибке)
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
- Секреты (`private_key`, `pre_shared_key`, `api.secret`) **не отдаются** через API.
- Доступ без пароля разрешён **только из локальной подсети** (`LAN_NO_AUTH_NETS`), для остальных клиентов действует токен/cookie; включена CSRF-проверка заголовка `Origin` на `POST`.

---

## Структура репозитория

```text
mihomocraze/
├── app.py                              # Бэкенд и HTTP API (Python stdlib, без зависимостей)
├── index.html                          # Весь интерфейс (single-file HTML/CSS/JS)
├── scripts/
│   └── sync-lan-dhcp.py                # Безопасный генератор lan-dhcp.conf для systemd.path
├── systemd/
│   ├── mihomo-panel.service            # Юнит панели (User=mihomo, strict sandbox)
│   ├── dhcp-reservations-sync.path     # Следит за dhcp-reservations.json
│   ├── dhcp-reservations-sync.service  # Запускает sync-lan-dhcp.py
│   ├── mihomo-tproxy-route.service     # ip rule fwmark 0x200 / table 200
│   └── mihomo.service.d/
│       ├── restart.conf                # Restart=always, RestartSec=1
│       └── tproxy.conf                 # CAP_NET_ADMIN/RAW/BIND_SERVICE для TPROXY
├── examples/
│   ├── .env.example                    # Переменные окружения (без реальных MAC/IP)
│   ├── nftables-tproxy.example.conf    # Шаблон таблицы inet mihomo_tproxy + hairpin
│   ├── device-names.example.json       # Пример карты MAC → имя
│   └── dhcp-reservations.example.json  # Пример файла закреплений
└── assets/
    └── mihomocraze-features.jpg        # Обложка преимуществ
```

---

## Быстрый старт (Debian / Ubuntu)

1. Скопируйте файлы на шлюз:
   ```bash
   sudo mkdir -p /opt/mihomo-panel /etc/mihomo/panel
   sudo cp app.py index.html /opt/mihomo-panel/
   sudo cp scripts/sync-lan-dhcp.py /usr/local/sbin/sync-lan-dhcp.py
   sudo chmod 700 /usr/local/sbin/sync-lan-dhcp.py
   sudo chown -R mihomo:mihomo /etc/mihomo/panel
   ```
2. Установите systemd-юниты (при необходимости задайте `MC_GATEWAY_IP`, `MC_PROTECTED_MAC`, `MC_WAN_PHYS_IFACE` через `EnvironmentFile=`):
   ```bash
   sudo cp systemd/mihomo-panel.service systemd/mihomo-tproxy-route.service \
           systemd/dhcp-reservations-sync.path systemd/dhcp-reservations-sync.service \
           /etc/systemd/system/
   sudo mkdir -p /etc/systemd/system/mihomo.service.d
   sudo cp systemd/mihomo.service.d/*.conf /etc/systemd/system/mihomo.service.d/
   sudo systemctl daemon-reload
   sudo systemctl enable --now mihomo-tproxy-route.service mihomo.service \
                              mihomo-panel.service dhcp-reservations-sync.path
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

---

## Contributors

- **[@region39](https://github.com/region39)** — автор проекта: идея, архитектура сети, требования, тестирование и эксплуатация на реальном шлюзе.
- **Antigravity (Google DeepMind · Gemini)** — AI-ассистент разработки: безопасная `systemd.path`-синхронизация DHCP без `sudo`, замена/пакетное обновление туннелей, чистый перезапуск против утечки UDP-сокетов, вкладка «Устройства и DHCP» и модальные окна, дедупликация `STALE` ARP, санитизация репозитория, документация и обложка.

---

## Лицензия

[MIT](LICENSE)
