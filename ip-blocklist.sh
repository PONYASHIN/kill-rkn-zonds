#!/usr/bin/env bash
# Синхронизация блок-листа подсетей: скачивание -> агрегация -> ipset/iptables.
# Запуск: вручную, по systemd-таймеру (еженедельно) и при загрузке.
set -euo pipefail
export LC_ALL=C

### ================== НАСТРОЙКИ ==================
SOURCES=(
  "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/government_networks.list"
  "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list"
  "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/skipa.list"
  "https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists/blacklist.txt"
  "https://raw.githubusercontent.com/tread-lightly/CyberOK_Skipa_ips/main/lists/skipa_cidr.txt"
  "https://raw.githubusercontent.com/Loorrr293/blocklist/main/blocklist.txt"
)
MODE="ipset"                      # ipset (рекомендуется) | iptables (без ipset, медленно при больших списках)
STATE_DIR="/var/lib/ip-blocklist"
SET4="guard4";  SET6="guard6"     # имена ipset-наборов
CHAIN4="GUARD4"; CHAIN6="GUARD6"  # имена цепочек для режима iptables
WHITELIST=(                       # НИКОГДА не блокировать: ваш IP для SSH, мониторинг и т.п.
  # "203.0.113.7" "198.51.100.0/24"
)
MIN_TOTAL=100                     # защита от «пустого» ответа: меньше стольких сетей — не применяем
MAXELEM=1048576
### ===============================================

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
die() { log "ОШИБКА: $*"; exit 1; }

[[ $EUID -eq 0 ]] || die "нужен root"
for c in curl python3 iptables; do command -v "$c" >/dev/null || die "нет $c"; done
[[ $MODE == ipset ]] && { command -v ipset >/dev/null || die "нет ipset (apt install ipset)"; }

mkdir -p "$STATE_DIR/cache"
exec 9>/run/lock/ip-blocklist.lock; flock -n 9 || { log "уже запущен, выход"; exit 0; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

### 1. Скачивание (с фолбэком на кэш)
FILES=()
for url in "${SOURCES[@]}"; do
  name="$(basename "$url").$(printf '%s' "$url" | sha256sum | cut -c1-12)"
  cache="$STATE_DIR/cache/$name"
  if curl --fail --location -sS --connect-timeout 15 --max-time 180 \
          --retry 3 --retry-delay 5 -o "$WORK/dl" "$url" && [[ -s "$WORK/dl" ]]; then
    mv -f "$WORK/dl" "$cache"
    FILES+=("$cache")
  elif [[ -s "$cache" ]]; then
    log "WARN: $url недоступен, использую кэш от $(date -r "$cache" '+%F')"
    FILES+=("$cache")
  else
    log "WARN: $url недоступен, кэша нет — источник пропущен"
  fi
done
((${#FILES[@]})) || die "ни один источник не получен, текущий блок не трогаю"

### 2. Парсинг + агрегация + вычитание whitelist (python3, без внешних зависимостей)
WHITELIST="${WHITELIST[*]:-}" python3 - "$WORK/v4.cidr" "$WORK/v6.cidr" "${FILES[@]}" <<'PY'
import ipaddress, os, sys
out4, out6 = sys.argv[1], sys.argv[2]
wl = []
for t in os.environ.get("WHITELIST", "").split():
    try: wl.append(ipaddress.ip_network(t, strict=False))
    except ValueError: pass
v4, v6, bad = set(), set(), 0
for path in sys.argv[3:]:
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line: continue
        tok = line.split()[0].strip(",")
        try: net = ipaddress.ip_network(tok, strict=False)   # голый IP станет /32 или /128
        except ValueError: bad += 1; continue
        (v4 if net.version == 4 else v6).add(net)

def apply_wl(nets):                       # вычесть whitelist из блокируемых сетей
    res = []
    for n in nets:
        parts = [n]
        for w in wl:
            if w.version != n.version: continue
            nxt = []
            for p in parts:
                if p.subnet_of(w): continue                  # целиком в whitelist — выкинуть
                if w.subnet_of(p): nxt.extend(p.address_exclude(w))  # разбить вокруг whitelist
                else: nxt.append(p)
            parts = nxt
            if not parts: break
        res.extend(parts)
    return res

n4 = sorted(ipaddress.collapse_addresses(apply_wl(v4)))
n6 = sorted(ipaddress.collapse_addresses(apply_wl(v6)))
open(out4, "w").write("".join(f"{n}\n" for n in n4))
open(out6, "w").write("".join(f"{n}\n" for n in n6))
print(f"распознано: v4={len(v4)} v6={len(v6)}, мусорных строк={bad}; после агрегации: v4={len(n4)} v6={len(n6)}")
PY
# comm требует лексикографической сортировки (python сортирует сети численно)
sort -u -o "$WORK/v4.cidr" "$WORK/v4.cidr"
sort -u -o "$WORK/v6.cidr" "$WORK/v6.cidr"

TOTAL=$(( $(wc -l < "$WORK/v4.cidr") + $(wc -l < "$WORK/v6.cidr") ))
(( TOTAL >= MIN_TOTAL )) || die "подозрительно мало сетей ($TOTAL < $MIN_TOTAL), блок не меняю"

### 3. Дифф с прошлым применённым списком (что добавлено / что снято с блока)
touch "$STATE_DIR/active4.cidr" "$STATE_DIR/active6.cidr"
: > "$STATE_DIR/last-added.txt"; : > "$STATE_DIR/last-removed.txt"
report() { # old new label
  local a r; a=$(comm -13 "$1" "$2" | wc -l); r=$(comm -23 "$1" "$2" | wc -l)
  log "$3: всего $(wc -l < "$2"), добавлено $a, снято с блока $r"
  comm -13 "$1" "$2" >> "$STATE_DIR/last-added.txt"
  comm -23 "$1" "$2" >> "$STATE_DIR/last-removed.txt"
}
report "$STATE_DIR/active4.cidr" "$WORK/v4.cidr" "IPv4"
report "$STATE_DIR/active6.cidr" "$WORK/v6.cidr" "IPv6"

### 4. Применение
ensure_rule() { # cmd chain pos rule...
  local cmd=$1 chain=$2 pos=$3; shift 3
  "$cmd" -w 5 -C "$chain" "$@" 2>/dev/null || "$cmd" -w 5 -I "$chain" "$pos" "$@"
}

if [[ $MODE == ipset ]]; then
  ipset_apply() { # name family file — атомарная подмена содержимого набора
    ipset create "$1"     hash:net family "$2" maxelem "$MAXELEM" -exist
    ipset create "$1_tmp" hash:net family "$2" maxelem "$MAXELEM" -exist
    ipset flush "$1_tmp"
    awk -v s="$1_tmp" '{print "add " s " " $1}' "$3" | ipset -exist restore
    ipset swap "$1_tmp" "$1"      # старое содержимое (которого нет в новых списках) уходит
    ipset destroy "$1_tmp"
  }
  ipset_apply "$SET4" inet  "$WORK/v4.cidr"
  ensure_rule iptables INPUT   1 -m set --match-set "$SET4" src -j DROP
  ensure_rule iptables OUTPUT  1 -m set --match-set "$SET4" dst -j DROP
  ensure_rule iptables FORWARD 1 -m set --match-set "$SET4" src -j DROP
  ensure_rule iptables FORWARD 1 -m set --match-set "$SET4" dst -j DROP
  if command -v ip6tables >/dev/null; then
    ipset_apply "$SET6" inet6 "$WORK/v6.cidr"
    ensure_rule ip6tables INPUT   1 -m set --match-set "$SET6" src -j DROP
    ensure_rule ip6tables OUTPUT  1 -m set --match-set "$SET6" dst -j DROP
    ensure_rule ip6tables FORWARD 1 -m set --match-set "$SET6" src -j DROP
    ensure_rule ip6tables FORWARD 1 -m set --match-set "$SET6" dst -j DROP
  else
    log "WARN: ip6tables нет — IPv6-часть пропущена"
  fi
else
  chain_apply() { # cmd chain file — пересборка цепочки: старые правила удаляются
    "$1" -w 5 -N "$2" 2>/dev/null || true
    "$1" -w 5 -F "$2"
    { echo "*filter"; echo ":$2 - [0:0]"
      awk -v c="$2" '{print "-A " c " -s " $1 " -j DROP"}' "$3"
      echo "COMMIT"
    } | "$1-restore" -w 5 --noflush
  }
  chain_apply iptables "$CHAIN4" "$WORK/v4.cidr"
  ensure_rule iptables INPUT 1 -j "$CHAIN4"; ensure_rule iptables OUTPUT 1 -j "$CHAIN4"
  ensure_rule iptables FORWARD 1 -j "$CHAIN4"
  if command -v ip6tables >/dev/null; then
    chain_apply ip6tables "$CHAIN6" "$WORK/v6.cidr"
    ensure_rule ip6tables INPUT 1 -j "$CHAIN6"; ensure_rule ip6tables OUTPUT 1 -j "$CHAIN6"
    ensure_rule ip6tables FORWARD 1 -j "$CHAIN6"
  fi
fi

cp -f "$WORK/v4.cidr" "$STATE_DIR/active4.cidr"
cp -f "$WORK/v6.cidr" "$STATE_DIR/active6.cidr"
log "Готово: применено $TOTAL сетей (режим $MODE)"