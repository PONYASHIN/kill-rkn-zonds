# kill-rkn-zonds

Автоматизированный инструмент для защиты сервера от сканеров, ботов и государственных сетей-фильтров (ТСПУ/РКН). Скрипт скачивает актуальные списки подсетей из нескольких источников, агрегирует их, вычитает белый список и применяет через **ipset** или чистый **iptables**.

## ✨ Особенности

- **Агрегация CIDR**: соседние подсети автоматически склеиваются (например, четыре `/24` → одна `/22`), одиночные IP объединяются в `/31`/`30`.
- **Безопасный whitelist**: ваши IP (SSH, мониторинг) никогда не попадут в блок. Поддерживается вычитание как отдельных хостов, так и целых подсетей (с разбивкой родительской сети при необходимости).
- **Полное обновление**: используется `ipset swap` — старые правила заменяются на новые мгновенно, без окна уязвимости.
- **Автоудаление устаревшего**: если подсеть исчезла из всех источников, она **автоматически убирается** из блока при следующей синхронизации. Никаких ручных чисток.
- **Отказоустойчивость**: каждый источник кэшируется локально. Если GitHub недоступен, используется последняя успешная копия. Блок не очищается при сетевых сбоях.
- **Два режима работы**:
  - `ipset` (по умолчанию) — O(1) матчинг, рекомендуется для больших списков.
  - `iptables` — fallback для систем без ipset (медленнее при >10k правил).
- **IPv6 поддержка**: автоматическая обработка IPv6-подсетей (если установлен `ip6tables`).
- **systemd-native**: еженедельный таймер + восстановление блока при загрузке сервера.

## 🚀 Быстрый старт

### 1. Установка зависимостей

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y curl python3 ipset iptables
```

### 2. Развёртывание скрипта

```bash
sudo install -m 700 ip-blocklist.sh /usr/local/sbin/ip-blocklist.sh
sudo mkdir -p /var/lib/ip-blocklist/cache
```

### 3. Настройка whitelist

Отредактируйте массив `WHITELIST` в начале скрипта:

```bash
WHITELIST=(
  "203.0.113.7"       # Ваш IP для SSH
  "198.51.100.0/24"   # Сеть мониторинга
  "10.0.0.0/8"        # Внутренняя сеть
)
```

### 4. Установка systemd-таймера

Создайте юниты:

```bash
sudo tee /etc/systemd/system/ip-blocklist.service <<'EOF'
[Unit]
Description=RKN-zond-kill
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ip-blocklist.sh
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/ip-blocklist.timer <<'EOF'
[Unit]
Description=Weekly RKN-zond-kill sync

[Timer]
OnCalendar=weekly
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ip-blocklist.service ip-blocklist.timer
```

> `enable ip-blocklist.service` обеспечивает запуск **при каждой загрузке** (правила iptables/ipset не сохраняются между ребутами). Таймер отвечает за еженедельную актуализацию. `Persistent=true` догонит пропущенный запуск после простоя.

## ⚙️ Конфигурация

Все настройки находятся в секции `НАСТРОЙКИ` в начале скрипта:

| Переменная | По умолчанию | Описание |
|------------|-------------|----------|
| `MODE` | `ipset` | `ipset` или `iptables` |
| `SET4` / `SET6` | `guard4` / `guard6` | Имена ipset-наборов |
| `CHAIN4` / `CHAIN6` | `GUARD4` / `GUARD6` | Имена цепочек (режим iptables) |
| `WHITELIST` | `()` | Массив CIDR/IP, исключённых из блока |
| `MIN_TOTAL` | `100` | Минимальное число сетей; меньше → аварийный выход |
| `MAXELEM` | `1048576` | Макс. размер ipset-набора |
| `STATE_DIR` | `/var/lib/ip-blocklist` | Кэш, активные списки, логи |

## 🔍 Проверка и диагностика

```bash
# Статистика набора
sudo ipset list guard4 -t
sudo ipset list guard6 -t

# Что было добавлено / снято с блока за последнюю синхронизацию
cat /var/lib/ip-blocklist/last-added.txt
cat /var/lib/ip-blocklist/last-removed.txt

# Журнал systemd
journalctl -u ip-blocklist.service -n 50 --no-pager

# Ручной запуск вне расписания
sudo systemctl start ip-blocklist.service
```

## 🗂 Структура (`/var/lib/ip-blocklist/`)

```
cache/              # Закэшированные копии каждого источника
active4.cidr        # Последний применённый список IPv4
active6.cidr        # Последний применённый список IPv6
last-added.txt      # Подсети, добавленные в последней синхронизации
last-removed.txt    # Подсети, удалённые из блока в последней синхронизации
```
