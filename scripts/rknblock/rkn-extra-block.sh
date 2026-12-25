#!/usr/bin/env bash
# rkn-extra-block — дополнительная блокировка по спискам C24Be/AS_Network_List.
# Два независимых от amnezia-blocker контура:
#   IN  (RKN_EXTRA_IN):  подсети РКН/гос-структур — ВХОДЯЩИЕ соединения (INPUT, DROP NEW)
#   OUT (RKN_EXTRA_OUT): сети VK/Max/OK — ИСХОДЯЩИЕ (OUTPUT/FORWARD, REJECT tcp-reset)
#
# ТЗ №5 (пакет A): ядро firewall.
#   * backend Docker определяется по `docker info`; nftables => unsupported (host-only),
#     iptables => выбор iptables/iptables-legacy по фактической DOCKER-USER;
#   * docker-трафик идёт FORWARD -> DOCKER-USER -> RKN_EXTRA_DOCKER -> IN -> OUT;
#     при отсутствии DOCKER-USER — fallback FORWARD -> RKN_EXTRA_DOCKER;
#   * кэш наборов /var/lib/rkn-extra-block/cache (sets.dump, nets.map, manifest.json)
#     с проверкой SHA/счётчиков и восстановлением при загрузке;
#   * reconcile-юниты rkn-extra-block-ensure.{service,timer} (без сети и списков).
#
# Команды: on | off | status | verify | update | boot | ensure-jumps | repair |
#           set флаг=on|off... | log on|off|status | scan [файлы...] |
#           clearscans | uninstall | restore --archive <файл>
#
# Кэш/состояние:
#   /etc/rkn-extra-block/{state,config,block_*,log_*,last_update,last_error,baseline}
#   /var/lib/rkn-extra-block/cache/{sets.dump,nets.map,manifest.json}

set -u

CONF_DIR="${CONF_DIR:-/etc/rkn-extra-block}"
STATE_FILE="${STATE_FILE:-$CONF_DIR/state}"
LOG_STATE_FILE="${LOG_STATE_FILE:-$CONF_DIR/log_state}"
LOG_FILE="${LOG_FILE:-/var/log/rkn-extra-block.log}"
LOCK_FILE="${LOCK_FILE:-/run/rkn-extra-block.lock}"
CONFIG_FILE="${CONFIG_FILE:-$CONF_DIR/config}"
LAST_ERROR_FILE="${LAST_ERROR_FILE:-$CONF_DIR/last_error}"
BASELINE_FILE="${BASELINE_FILE:-$CONF_DIR/baseline}"
UPDATE_STATUS_FILE="${UPDATE_STATUS_FILE:-$CONF_DIR/update_status}"
ENSURE_STATUS_FILE="${ENSURE_STATUS_FILE:-/run/rkn-extra-block-ensure.status}"
LOGROTATE_FILE="${LOGROTATE_FILE:-/etc/logrotate.d/rkn-extra-block}"
DOCKER_CACHE_FILE="${DOCKER_CACHE_FILE:-/run/rkn-extra-block-docker-layer}"
DOCKER_CACHE_MAX_AGE="${DOCKER_CACHE_MAX_AGE:-3600}"

CACHE_DIR="${CACHE_DIR:-/var/lib/rkn-extra-block/cache}"
DATA_DIR="${DATA_DIR:-/var/lib/rkn-extra-block}"
SETS_DUMP="${SETS_DUMP:-$CACHE_DIR/sets.dump}"
CACHE_MAP="${CACHE_MAP:-$CACHE_DIR/nets.map}"
MANIFEST="${MANIFEST:-$CACHE_DIR/manifest.json}"
MANIFEST_FORMAT=5
CACHE_MAX_AGE_DAYS=30

UNIT_SERVICE="${UNIT_SERVICE:-/etc/systemd/system/rkn-extra-block.service}"
UNIT_TIMER="${UNIT_TIMER:-/etc/systemd/system/rkn-extra-block.timer}"
UNIT_DIR="${UNIT_DIR:-$(dirname "$UNIT_SERVICE")}"
# Юниты сборщика логов RKN: uninstall обязан снимать их файлы, иначе панельный
# RKN_UNINSTALL_PROBE видит остаток (LEFTOVER_PATH) и возвращает
# `uninstall residue`. По умолчанию лежат рядом с юнитами контура.
UNIT_AGENT_SERVICE="${UNIT_AGENT_SERVICE:-$UNIT_DIR/rkn-agent.service}"
UNIT_AGENT_TIMER="${UNIT_AGENT_TIMER:-$UNIT_DIR/rkn-agent.timer}"
SBIN_DIR="${SBIN_DIR:-/usr/local/sbin}"
BACKUP_ROOT="${BACKUP_ROOT:-/root/backups}"
SCAN_LOG="${SCAN_LOG:-/var/log/rkn-scans.json}"

IN_CHAIN="RKN_EXTRA_IN"
OUT_CHAIN="RKN_EXTRA_OUT"
DOCKER_CHAIN="RKN_EXTRA_DOCKER"
IN_SET4="rkn_extra_in4"
IN_SET6="rkn_extra_in6"
OUT_SET4="rkn_extra_out4"
OUT_SET6="rkn_extra_out6"
SET_NAMES="$IN_SET4 $IN_SET6 $OUT_SET4 $OUT_SET6"

# Максимальные размеры с запасом (сейчас: in4 ~1151, out4 ~204 сетей)
MAXELEM=65536

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG_FILE" 2>/dev/null; }
die() { echo "ERROR: $*" >&2; log "ERROR: $*"; exit 1; }

lock() {
    local wait="${1:-30}"
    exec 9>"$LOCK_FILE" || die "не удалось открыть $LOCK_FILE"
    flock -w "$wait" 9 || die "другой экземпляр rkn-extra-block уже работает"
}

get_state() { [ -f "$STATE_FILE" ] && cat "$STATE_FILE" 2>/dev/null || echo "off"; }
set_state() { mkdir -p "$(dirname "$STATE_FILE")"; echo "$1" > "$STATE_FILE"; }
set_last_error() {
    mkdir -p "$(dirname "$LAST_ERROR_FILE")" 2>/dev/null || true
    if [ -n "${1:-}" ]; then
        echo "$1" > "$LAST_ERROR_FILE" 2>/dev/null
    else
        # Нет текущей причины — файл именно пуст (а не один перевод строки),
        # иначе status печатает `last_error: ` с пустым значением.
        : > "$LAST_ERROR_FILE" 2>/dev/null
    fi
}

# --- флаги направлений (block_in/block_out/log_in/log_out) -------------------
# Файл-флаг: $CONF_DIR/<flag>, содержимое on|off. Отсутствие файла = on.
# log-флаги наследуют старый лог-мастер LOG_STATE_FILE, пока свои файлы не созданы.
block_flag() { [ ! -f "$CONF_DIR/$1" ] || [ "$(cat "$CONF_DIR/$1" 2>/dev/null)" = "on" ]; }
log_flag() {
    if [ -f "$CONF_DIR/$1" ]; then
        [ "$(cat "$CONF_DIR/$1" 2>/dev/null)" = "on" ]; return
    fi
    [ ! -f "$LOG_STATE_FILE" ] && return 0
    [ "$(cat "$LOG_STATE_FILE" 2>/dev/null)" = "on" ]
}
flag_val() {
    if [ -f "$CONF_DIR/$1" ]; then cat "$CONF_DIR/$1" 2>/dev/null; return; fi
    case "$1" in
        log_in|log_out) [ -f "$LOG_STATE_FILE" ] && { cat "$LOG_STATE_FILE" 2>/dev/null; return; } ;;
    esac
    echo "on"
}
flags_line() { echo "flags: block_in=$(flag_val block_in) block_out=$(flag_val block_out) log_in=$(flag_val log_in) log_out=$(flag_val log_out)"; }

load_config() {
    # Значения по умолчанию; переопределяются /etc/rkn-extra-block/config
    URL_IN4="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-v4.ipset"
    URL_IN6="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-v6.ipset"
    URL_OUT4="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-vk-v4.ipset"
    URL_OUT6="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists_iptables/blacklist-vk-v6.ipset"
    URL_MAP="https://raw.githubusercontent.com/C24Be/AS_Network_List/main/blacklists/blacklist_with_comments.txt"
    RKN_DOCKER_ENFORCEMENT="auto"
    [ -f "$CONFIG_FILE" ] && . "$CONFIG_FILE"
    case "${RKN_DOCKER_ENFORCEMENT:-auto}" in
        disabled) RKN_DOCKER_ENFORCEMENT=disabled ;;
        *) RKN_DOCKER_ENFORCEMENT=auto ;;
    esac
}

have6() {
    # RKN_HAVE6=1/0 — явный операторский override (и детерминизм тестов).
    case "${RKN_HAVE6:-}" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    command -v ip6tables &>/dev/null && [ -e /proc/net/if_inet6 ]
}

ensure_deps() {
    for d in ipset iptables curl flock; do
        command -v "$d" &>/dev/null || die "нет зависимости: $d (apt install ipset iptables curl)"
    done
}

ensure_deps_restore() {
    for d in ipset iptables flock; do
        command -v "$d" &>/dev/null || die "нет зависимости: $d (apt install ipset iptables)"
    done
}

# --- backend Docker ----------------------------------------------------------
# Docker backend определяется ТОЛЬКО через docker info. nftables => unsupported:
# в этом режиме контур работает host-only (INPUT/OUTPUT), DOCKER-USER не трогаем.
_run_timeout() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$@"
    else
        shift
        "$@"
    fi
}

DOCKER_DRIVER_RAW=""
DOCKER_LAYER="unknown"

# Кэш Docker-зонда на время одного процесса/команды. Семейство iptables
# (IPT4/IPT6/MODE*) НЕ кэшируется: его заново выбирает detect_backend.
_DOCKER_PROBE_DONE=0
_DOCKER_PROBE_LAYER=""
_DOCKER_PROBE_RAW=""

reset_backend_cache() {
    _DOCKER_PROBE_DONE=0
    _DOCKER_PROBE_LAYER=""
    _DOCKER_PROBE_RAW=""
}

# Межпроцессный краткоживущий кэш слоя Docker для быстрого пути ensure-jumps:
# только подтверждённый iptables не старше DOCKER_CACHE_MAX_AGE. После смены
# слоя Docker/рестарта хоста запись устаревает/исчезает и зонд выполняется снова.
_persist_docker_layer() {
    local tmp
    case "$DOCKER_LAYER" in iptables|unsupported|absent) ;; *) return 0 ;; esac
    [ -n "${DOCKER_CACHE_FILE:-}" ] || return 0
    tmp="${DOCKER_CACHE_FILE}.tmp.$$"
    mkdir -p "$(dirname "$DOCKER_CACHE_FILE")" 2>/dev/null || return 0
    if printf '%s %s\n' "$DOCKER_LAYER" "$(date +%s)" > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$DOCKER_CACHE_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null || true
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
    return 0
}

_docker_cache_fresh_iptables() {
    local f="${DOCKER_CACHE_FILE:-}" layer ts now age
    [ -n "$f" ] && [ -f "$f" ] || return 1
    read -r layer ts _ < "$f" 2>/dev/null || return 1
    [ "$layer" = "iptables" ] || return 1
    case "$ts" in ''|*[!0-9]*) return 1 ;; esac
    case "$DOCKER_CACHE_MAX_AGE" in ''|*[!0-9]*) return 1 ;; esac
    now=$(date +%s 2>/dev/null) || return 1
    case "$now" in ''|*[!0-9]*) return 1 ;; esac
    age=$((now - ts))
    [ "$age" -ge 0 ] && [ "$age" -lt "$DOCKER_CACHE_MAX_AGE" ]
}

# Docker API /info через unix-сокет (только GET). rc: 0 — JSON в stdout,
# 2 — API недоступен/не поддержан (нужен fallback на CLI), 3 — определённый
# отказ демона/сокета (unknown без повторного тяжёлого CLI).
_docker_info_json_api() {
    command -v curl >/dev/null 2>&1 || return 2
    local sock="/var/run/docker.sock" out rc
    if [ -n "${DOCKER_CONTEXT:-}" ]; then
        return 2
    fi
    if [ -n "${DOCKER_HOST:-}" ]; then
        case "$DOCKER_HOST" in
            unix:///*) sock="${DOCKER_HOST#unix://}" ;;
            unix://) sock="/var/run/docker.sock" ;;
            *) return 2 ;;
        esac
    fi
    out=$(curl -fsS --noproxy '*' --max-time 2 --unix-socket "$sock" http://localhost/info 2>/dev/null)
    rc=$?
    if [ "$rc" -eq 0 ]; then
        printf '%s' "$out"
        return 0
    fi
    # Коды 1/2 обычно означают старый curl без --unix-socket или ошибку
    # аргументов — это повод попробовать CLI. Сетевые/HTTP-ошибки (7,22,28…)
    # уже доказывают, что API не отвечает: сразу unknown.
    if [ "$rc" -eq 1 ] || [ "$rc" -eq 2 ]; then
        return 2
    fi
    return 3
}

# Разбор /info: печатает "layer|raw_driver". Пустой/отсутствующий
# FirewallBackend допустим только для заведомо старого Docker (<28);
# на 28+ это fail-closed unknown.
_parse_docker_info_json() {
    local json="$1" parsed
    command -v python3 >/dev/null 2>&1 || return 2
    parsed=$(printf '%s' "$json" | python3 -c '
import json, re, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
fb = d.get("FirewallBackend")
drv = ""
if isinstance(fb, dict):
    v = fb.get("Driver")
    if isinstance(v, str):
        drv = v
sv = str(d.get("ServerVersion") or "")
api = str(d.get("ApiVersion") or "")
old = False
m = re.match(r"(\d+)", sv)
if m:
    old = int(m.group(1)) < 28
else:
    try:
        p = api.split(".")
        old = (int(p[0]), int(p[1])) < (1, 48)
    except Exception:
        old = False
norm = "".join(drv.lower().split())
if not norm:
    layer = "iptables" if old else "unknown"
elif norm.startswith("nftables"):
    layer = "unsupported"
elif norm.startswith("iptables"):
    layer = "iptables"
elif "firewalld" in norm:
    layer = "unsupported"
else:
    layer = "unknown"
print(layer + "|" + norm)
') || return 1
    printf '%s' "$parsed"
}

# CLI fallback (старый curl/python3, нестандартный DOCKER_HOST/context).
_detect_docker_layer_cli() {
    local out rc ver major
    out=$(_run_timeout 5 docker info --format '{{.FirewallBackend.Driver}}' 2>/dev/null); rc=$?
    if [ "$rc" -ne 0 ]; then
        # Старый Docker (<28) не отдаёт FirewallBackend; шаблон падает.
        # Отличить его от мёртвого демона/нового Docker можно только по
        # версии: при ошибке/пустой версии — fail-closed unknown.
        ver=$(_run_timeout 5 docker info --format '{{.ServerVersion}}' 2>/dev/null) || ver=""
        major=${ver%%.*}
        case "$major" in
            ''|*[!0-9]*) DOCKER_LAYER=unknown ;;
            *) if [ "$major" -lt 28 ]; then DOCKER_LAYER=iptables; else DOCKER_LAYER=unknown; fi ;;
        esac
        return
    fi
    DOCKER_DRIVER_RAW=$(printf '%s' "$out" | tr -d '\r' | tr '[:upper:]' '[:lower:]' | tr -d ' ')
    if [ -z "$DOCKER_DRIVER_RAW" ]; then
        ver=$(_run_timeout 5 docker info --format '{{.ServerVersion}}' 2>/dev/null) || ver=""
        major=${ver%%.*}
        case "$major" in
            ''|*[!0-9]*) DOCKER_LAYER=unknown ;;
            *) if [ "$major" -lt 28 ]; then DOCKER_LAYER=iptables; else DOCKER_LAYER=unknown; fi ;;
        esac
        return
    fi
    case "$DOCKER_DRIVER_RAW" in
        nftables*) DOCKER_LAYER=unsupported ;;       # nftables, nftables+firewalld
        iptables*) DOCKER_LAYER=iptables ;;          # iptables, iptables-legacy, iptables+firewalld
        *firewalld*) DOCKER_LAYER=unsupported ;;
        *) DOCKER_LAYER=unknown ;;
    esac
}

_detect_docker_layer() {
    if [ "$_DOCKER_PROBE_DONE" = "1" ]; then
        DOCKER_LAYER="$_DOCKER_PROBE_LAYER"
        DOCKER_DRIVER_RAW="$_DOCKER_PROBE_RAW"
        return 0
    fi
    DOCKER_DRIVER_RAW=""
    if ! command -v docker >/dev/null 2>&1; then
        DOCKER_LAYER=absent
        _DOCKER_PROBE_DONE=1; _DOCKER_PROBE_LAYER=absent; _DOCKER_PROBE_RAW=""
        return
    fi
    local api_out api_rc parsed
    api_out=$(_docker_info_json_api); api_rc=$?
    if [ "$api_rc" -eq 0 ]; then
        parsed=$(_parse_docker_info_json "$api_out"); api_rc=$?
        if [ "$api_rc" -eq 0 ]; then
            DOCKER_LAYER=${parsed%%|*}
            DOCKER_DRIVER_RAW=${parsed#*|}
        elif [ "$api_rc" -eq 2 ]; then
            _detect_docker_layer_cli
        else
            DOCKER_LAYER=unknown
            DOCKER_DRIVER_RAW=""
            return
        fi
    elif [ "$api_rc" -eq 2 ]; then
        _detect_docker_layer_cli
    else
        DOCKER_LAYER=unknown
        DOCKER_DRIVER_RAW=""
        return
    fi
    # unknown не кэшируем: транзиентный сбой Docker не должен залипать на весь запуск.
    if [ "$DOCKER_LAYER" != "unknown" ]; then
        _DOCKER_PROBE_DONE=1
        _DOCKER_PROBE_LAYER="$DOCKER_LAYER"
        _DOCKER_PROBE_RAW="$DOCKER_DRIVER_RAW"
        _persist_docker_layer
    fi
}

docker_layer() {
    _detect_docker_layer
    echo "$DOCKER_LAYER"
}

BACKEND_LAYER="unknown"
BACKEND_ERROR=""
DOCKER_DRIVER=""
IPT4="iptables"
IPT6="ip6tables"
MODE4="forward"
MODE6="forward"
DOCKER_USER4=0
DOCKER_USER6=0

_family_bins() { # 4|6 -> предпочтительный backend, затем второй
    if [ "$1" = "6" ]; then
        if [ "$DOCKER_DRIVER" = "iptables-legacy" ]; then
            echo "ip6tables-legacy ip6tables"
        else
            echo "ip6tables ip6tables-legacy"
        fi
    else
        if [ "$DOCKER_DRIVER" = "iptables-legacy" ]; then
            echo "iptables-legacy iptables"
        else
            echo "iptables iptables-legacy"
        fi
    fi
}

_set_family_bin() { # fam bin
    if [ "$1" = "6" ]; then IPT6="$2"; else IPT4="$2"; fi
}

# --- чтение цепочек: четыре состояния, а не два --------------------------------
# Коды:
#   0 — прочитано (stdout: строки `-N/-A ...`);
#   1 — цепочки НЕТ (`No chain/target/match by that name`) — это не ошибка;
#   2 — цепочка принадлежит ДРУГОМУ backend (`is incompatible, use 'nft' tool`);
#   3 — ошибка чтения (xtables lock, права, таймаут) — нельзя считать «пусто».
_xt_classify() { # $1=stderr -> 1 нет цепочки | 2 чужой backend | 3 ошибка
    case "$1" in
        *"No chain/target/match"*|*"does not exist"*|*"No chain"*|*"not found"*)
            return 1 ;;
        *"is incompatible"*|*"use 'nft' tool"*|*"use iptables-legacy"*)
            return 2 ;;
    esac
    return 3
}

_xt_family() { # $1=bin -> 4|6
    case "$1" in
        *6*) echo 6 ;;
        *) echo 4 ;;
    esac
}

# Один backend: есть ли у него эта цепочка.
# rc: 0 — есть; 1 — цепочки нет (`No chain/target/match`); 3 — прочитать нельзя.
_xt_chain_probe() { # $1=bin $2=chain
    local bin="$1" chain="$2" out
    if out=$(xt "$bin" -S "$chain" 2>&1); then return 0; fi
    case "$out" in
        *"No chain/target/match"*|*"No chain"*|*"does not exist"*|*"not found"*)
            return 1 ;;
    esac
    return 3
}

# Проверка владельца цепочки: legacy-бинарь и/или nft.
# ВАЖНО (регрессия 2026-12-01, хост с xtables-nft): xtables-nft 1.8.9 отвечает
# "chain 'X' in table 'filter' is incompatible, use 'nft' tool" и на НЕ
# существующую цепочку, если таблица filter помечена как созданная не им.
# Поэтому такой ответ сам по себе НЕ доказывает существование цепочки —
# смотрим, видит ли её реальный владелец.
# rc: 0 — цепочка существует (владелец её видит);
#     1 — цепочки нет (проверено, ни один владелец её не видит);
#     3 — проверить нельзя (нет утилит или отказ чтения).
_chain_owner_state() { # $1=fam $2=chain
    local fam="$1" chain="$2" lbin nftfam out probed=0 unknown=0 st
    if [ "$fam" = "6" ]; then lbin="ip6tables-legacy"; nftfam="ip6"
    else lbin="iptables-legacy"; nftfam="ip"; fi

    if command -v "$lbin" >/dev/null 2>&1; then
        st=0
        _xt_chain_probe "$lbin" "$chain" || st=$?
        [ "$st" -eq 0 ] && return 0
        if [ "$st" -eq 1 ]; then probed=$((probed + 1)); else unknown=1; fi
    fi

    if command -v nft >/dev/null 2>&1; then
        if out=$(nft list chain "$nftfam" filter "$chain" 2>&1); then
            return 0
        fi
        case "$out" in
            *"No such file or directory"*|*"does not exist"*|*"No such"*)
                probed=$((probed + 1)) ;;
            *) unknown=1 ;;
        esac
    fi

    # Хоть один владелец проверен и ни один не сказал «не прочитать» — цепочки нет.
    [ "$unknown" -eq 0 ] && [ "$probed" -gt 0 ] && return 1
    return 3
}

# Классификация отказа чтения с проверкой владельца для «is incompatible».
_chain_fail_state() { # $1=bin $2=stderr $3=chain -> 1 нет | 2 чужой backend | 3 ошибка
    local bin="$1" err="$2" chain="${3:-}" st=0 ost=0
    _xt_classify "$err" || st=$?
    if [ "$st" -eq 2 ]; then
        # «is incompatible» = цепочка живёт в другом backend, НО только если
        # владелец это подтверждает. Иначе это «цепочки нет» (код 1).
        # 0 от _chain_owner_state значит «цепочка есть у владельца» => для этого
        # backend'а это код 2 (не видна здесь), а не 0 (видна и пуста).
        _chain_owner_state "$(_xt_family "$bin")" "$chain" || ost=$?
        case "$ost" in
            0) return 2 ;;
            1) return 1 ;;
        esac
        return 3
    fi
    return "$st"
}

xt_chain_read() { # $1=bin $2=chain
    local bin="$1" chain="$2" out err st=0
    if out=$(xt "$bin" -S "$chain" 2>/dev/null); then
        printf '%s\n' "$out"
        return 0
    fi
    # Повтор нужен только чтобы прочитать stderr и классифицировать отказ.
    err=$(xt "$bin" -S "$chain" 2>&1 >/dev/null)
    _chain_fail_state "$bin" "$err" "$chain"; st=$?
    return "$st"
}
# Состояние цепочки: 0 есть в этом backend, 1 нет, 2 принадлежит другому
# backend (подтверждено владельцем), 3 не читается (lock/права).
# Один вызов xtables: содержимое не нужно, только классификация отказа.
_chain_state() { # $1=bin $2=chain
    local bin="$1" chain="$2" out
    if out=$(xt "$bin" -S "$chain" 2>&1); then return 0; fi
    _chain_fail_state "$bin" "$out" "$chain"
    return $?
}

# --- xtables lock ------------------------------------------------------------
# Каждый вызов xtables (включая -S и *-restore) берёт глобальный xtables lock.
# Без -w команда падает сразу ("Another app is currently holding the xtables
# lock"), а ensure-таймер, update и ручной verify работают одновременно: это и
# разрывало пересборку посередине (-F прошёл, правила нет), после чего verify
# минуту видел пустую цепочку. -w ждёт освобождения блокировки вместо отказа.
XT_WAIT="${RKN_XTABLES_WAIT:-5}"
case "$XT_WAIT" in ''|*[!0-9]*) XT_WAIT=5 ;; esac
xt() { # $1=bin rest=аргументы xtables
    local b="$1"; shift
    "$b" -w "$XT_WAIT" "$@"
}

# Реальный файл backend: одно и то же xtables multi может быть доступно
# и как iptables, и как iptables-legacy (alternatives/symlink).
_real_bin() { # bin -> resolved path (fallback: PATH lookup or name)
    local bin="$1" p r
    p=$(command -v "$bin" 2>/dev/null) || { printf '%s' "$bin"; return; }
    if command -v readlink >/dev/null 2>&1; then
        r=$(readlink -f "$p" 2>/dev/null || true)
        [ -n "$r" ] && { printf '%s' "$r"; return; }
    fi
    printf '%s' "$p"
}

# Чей backend реально держит правила: 3 — docker-jump в FORWARD, 2 — наш
# диспетчер в FORWARD, 1 — наши цепочки созданы, 0 — следов нет.
# Нужен, чтобы выбор не зависел от порядка перебора имён: читать и писать
# правила надо тем backend'ом, где они уже лежат.
_bin_owns_score() { # $1=bin
    local b="$1" fw
    fw=$(xt "$b" -S FORWARD 2>/dev/null) || { echo 0; return; }
    if printf '%s\n' "$fw" | grep -qE -- '-j DOCKER(-[A-Za-z0-9]+)?$'; then
        echo 3; return
    fi
    if printf '%s\n' "$fw" | grep -qE -- "-j $DOCKER_CHAIN\$"; then
        echo 2; return
    fi
    if xt "$b" -S "$DOCKER_CHAIN" >/dev/null 2>&1; then
        echo 1; return
    fi
    echo 0
}

# Выбор backend по фактической видимости DOCKER-USER. Aliases одного real file
# (iptables -> xtables-legacy-multi) не считаются разными backend'ами.
# Разные real backend'ы, видящие DOCKER-USER => ambiguous.
# v6 без DOCKER-USER — штатное состояние (docker не создаёт его в ip6tables),
# поэтому отсутствие docker-jump там не ошибка: backend выбирается по нашим
# правилам, а при полной неопределённости — предпочтительный по имени.
_select_family() { # 4|6
    local fam="$1" bins b real i seen vis_idx=-1 own_idx=-1 best_score=0 score
    local -a rep_bins=() rep_reals=()
    # Причина выбранного режима для status (S4): docker | no DOCKER-USER |
    # select_failed. Сбрасываем на каждом входе, чтобы не тащить чужое значение.
    SEL_CAUSE="select_failed"
    bins=$(_family_bins "$fam")
    for b in $bins; do
        command -v "$b" >/dev/null 2>&1 || continue
        real=$(_real_bin "$b")
        seen=0
        for i in "${!rep_reals[@]}"; do
            [ "${rep_reals[$i]}" = "$real" ] && { seen=1; break; }
        done
        [ "$seen" -eq 1 ] && continue
        rep_bins+=("$b")
        rep_reals+=("$real")
    done

    if [ "${#rep_bins[@]}" -eq 0 ]; then BACKEND_ERROR="iptables_missing"; return 1; fi

    # docker-режим: цепочка DOCKER-USER РЕАЛЬНО существует в этом backend'е
    # (код 0). Код 2 значит «цепочка подтверждена владельцем, но не видна
    # отсюда» — писать в неё этим backend'ом нельзя, поэтому docker-режим по
    # нему НЕ включается (регрессия 2026-12-01: nft-бинарь отвечал
    # «is incompatible» на отсутствующую цепочку, и v6 уходил в docker-режим).
    # Jump FORWARD -> DOCKER-USER может быть потерян (рестарт Docker) — это
    # тоже docker-режим, apply_topology восстановит ровно один jump.
    local owner_idx=-1 owners=0 chains_seen=0 cst=1
    for i in "${!rep_bins[@]}"; do
        b="${rep_bins[$i]}"
        cst=0
        _chain_state "$b" DOCKER-USER || cst=$?
        if [ "$cst" -eq 0 ] || [ "$cst" -eq 2 ]; then
            chains_seen=$((chains_seen + 1))
        fi
        if [ "$cst" -eq 0 ]; then
            owners=$((owners + 1))
            [ "$owner_idx" -eq -1 ] && owner_idx="$i"
            if xt "$b" -C FORWARD -j DOCKER-USER >/dev/null 2>&1; then
                if [ "$vis_idx" -eq -1 ]; then vis_idx="$i"; else BACKEND_ERROR="ambiguous"; return 1; fi
            fi
        fi
    done
    if [ "$vis_idx" -ge 0 ]; then
        _set_family_bin "$fam" "${rep_bins[$vis_idx]}"
        if [ "$fam" = "6" ]; then DOCKER_USER6=1; else DOCKER_USER4=1; fi
        SEL_CAUSE="docker"
        return 0
    fi
    if [ "$owners" -eq 1 ] && [ "$chains_seen" -ge 1 ]; then
        _set_family_bin "$fam" "${rep_bins[$owner_idx]}"
        if [ "$fam" = "6" ]; then DOCKER_USER6=1; else DOCKER_USER4=1; fi
        SEL_CAUSE="docker"
        return 0
    fi

    if [ "${#rep_bins[@]}" -eq 1 ]; then
        _set_family_bin "$fam" "${rep_bins[0]}"
        if [ "$fam" = "6" ]; then DOCKER_USER6=0; else DOCKER_USER4=0; fi
        SEL_CAUSE="no DOCKER-USER"
        return 0
    fi

    # DOCKER-USER отсутствует (fallback). Backend — тот, где живут правила.
    for i in "${!rep_bins[@]}"; do
        score=$(_bin_owns_score "${rep_bins[$i]}")
        if [ "$score" -gt "$best_score" ]; then
            best_score="$score"; own_idx="$i"
        fi
    done
    if [ "$own_idx" -ge 0 ]; then
        _set_family_bin "$fam" "${rep_bins[$own_idx]}"
        if [ "$fam" = "6" ]; then DOCKER_USER6=0; else DOCKER_USER4=0; fi
        SEL_CAUSE="no DOCKER-USER"
        return 0
    fi

    if [ "$fam" = "6" ]; then
        # Ни у кого нет следов: v6-топология без DOCKER-USER штатная, берём
        # предпочтительный backend и дальше работаем только им (запись+чтение).
        _set_family_bin 6 "${rep_bins[0]}"
        DOCKER_USER6=0
        SEL_CAUSE="no DOCKER-USER"
        return 0
    fi
    BACKEND_ERROR="mismatch"; return 1
}

detect_backend() {
    _detect_docker_layer
    BACKEND_LAYER="$DOCKER_LAYER"
    BACKEND_ERROR=""
    DOCKER_DRIVER=""
    MODE4="forward"; MODE6="forward"
    DOCKER_USER4=0; DOCKER_USER6=0
    IPT4="iptables"; IPT6="ip6tables"
    # Причина режима по семействам (status: mode_reason). По умолчанию v6 не
    # участвует — тогда его «forward» не должен выглядеть необъяснимым mixed.
    MODE_CAUSE4="forward"; MODE_CAUSE6="no IPv6"
    SEL_CAUSE="select_failed"
    case "$BACKEND_LAYER" in
        absent|unsupported|unknown)
            if ! command -v iptables >/dev/null 2>&1; then
                BACKEND_ERROR="iptables_missing"; return 1
            fi
            if [ "$BACKEND_LAYER" = "unsupported" ]; then
                # host-only: режим не используется, но читать/писать надо тем же
                # бинарём, что и rest; иначе verify смотрит в чужой backend.
                if _select_family 4; then MODE_CAUSE4="$SEL_CAUSE"
                else IPT4="iptables"; BACKEND_ERROR=""; MODE_CAUSE4="select_failed"; fi
                if have6 && command -v ip6tables >/dev/null 2>&1; then
                    if _select_family 6; then MODE_CAUSE6="$SEL_CAUSE"
                    else IPT6="ip6tables"; BACKEND_ERROR=""; MODE_CAUSE6="select_failed"; fi
                fi
                return 0
            fi
            # Бинарь выбираем по фактическим правилам, а не по голому имени:
            # иначе запись (apply_topology) и чтение (verify) могут смотреть в
            # разные backend'ы, и verify ловит ложное расхождение.
            if _select_family 4; then
                MODE4=$([ "$DOCKER_USER4" = "1" ] && echo docker || echo forward)
                MODE_CAUSE4="$SEL_CAUSE"
            else
                IPT4="iptables"; MODE4="forward"; BACKEND_ERROR=""
                MODE_CAUSE4="select_failed"
            fi
            if [ "$BACKEND_LAYER" = "unknown" ] && [ "$MODE4" != "docker" ] \
                    && xt "$IPT4" -S DOCKER-USER >/dev/null 2>&1; then
                MODE4="docker"
                MODE_CAUSE4="docker"
            fi
            if have6 && command -v ip6tables >/dev/null 2>&1; then
                if _select_family 6; then
                    MODE6=$([ "$DOCKER_USER6" = "1" ] && echo docker || echo forward)
                    MODE_CAUSE6="$SEL_CAUSE"
                else
                    IPT6="ip6tables"; MODE6="forward"; BACKEND_ERROR=""
                    MODE_CAUSE6="select_failed"
                fi
            fi
            return 0
            ;;
        iptables)
            DOCKER_DRIVER="$DOCKER_DRIVER_RAW"
            _select_family 4 || return 1
            MODE4=$([ "$DOCKER_USER4" = "1" ] && echo docker || echo forward)
            MODE_CAUSE4="$SEL_CAUSE"
            if have6 && command -v ip6tables >/dev/null 2>&1; then
                if ! _select_family 6; then
                    log "BACKEND-WARN v6: $BACKEND_ERROR (продолжаю на v4)"
                    BACKEND_ERROR=""
                    MODE6="forward"
                    MODE_CAUSE6="select_failed"
                    IPT6="ip6tables"
                else
                    MODE6=$([ "$DOCKER_USER6" = "1" ] && echo docker || echo forward)
                    MODE_CAUSE6="$SEL_CAUSE"
                fi
            fi
            return 0
            ;;
    esac
    BACKEND_ERROR="unknown"
    MODE_CAUSE4="select_failed"; MODE_CAUSE6="select_failed"
    return 1
}

mode_combined() {
    if [ "$MODE4" = "$MODE6" ]; then echo "$MODE4"; else echo mixed; fi
}

# Короткая причина режима (S4). Панель парсит `^mode:` как раньше, поэтому
# строка добавляется отдельно и не меняет формат `mode:`.
mode_reason() {
    local m six=0 r4="${MODE_CAUSE4:-unknown}" r6="${MODE_CAUSE6:-unknown}"
    m=$(mode_combined)
    have6 && command -v "${IPT6:-ip6tables}" >/dev/null 2>&1 && six=1
    case "$m" in
        mixed)
            # Объясняем семейство, из-за которого режимы разошлись (forward).
            if [ "${MODE4:-forward}" = "forward" ]; then
                printf 'v4: %s' "$r4"
            else
                printf 'v6: %s' "$r6"
            fi
            ;;
        docker)
            if [ "$six" -eq 1 ]; then printf 'v4: docker, v6: docker'; else printf 'v4: docker'; fi
            ;;
        *)
            if [ "$six" -eq 1 ]; then printf 'v4: %s, v6: %s' "$r4" "$r6"; else printf 'v4: %s' "$r4"; fi
            ;;
    esac
}
# --- ipset helpers -----------------------------------------------------------

create_set() { # $1=name $2=family(inet|inet6) [$3=hashsize]
    # ВАЖНО: family и inet — ДВА отдельных аргумента; "family inet" одним словом
    # ipset 7.x отвергает с "Unknown argument".
    local hs="${3:-1024}"
    ipset create "$1" hash:net family "$2" hashsize "$hs" maxelem "$MAXELEM" 2>/dev/null || true
}

set_exists() { ipset list -n 2>/dev/null | grep -qx "$1"; }
set_count() { ipset list "$1" 2>/dev/null | awk '/^Number of entries:/ {print $4; f=1} END {if (!f) print 0}' | head -n1; }

# Число элементов по фактическому `ipset list`. Пусто — набор не читается или
# ipset недоступен: это НЕ ноль. Отказ утилиты, приравненный к нулю, давал
# ложное «v6 sets empty» при непустых наборах и залипал в last_error.
set_members() { # $1=set -> число | пусто
    local out n
    command -v ipset >/dev/null 2>&1 || return 0
    out=$(ipset list "$1" 2>/dev/null) || return 0
    n=$(printf '%s\n' "$out" | sed -n 's/^Number of entries:[[:space:]]*//p' | head -n1)
    case "$n" in ''|*[!0-9]*) return 0 ;; esac
    printf '%s' "$n"
}

# Состояние набора по фактическому содержимому:
# 0 — подтверждённо пуст, 1 — есть элементы, 2 — прочитать нельзя.
set_emptiness() { # $1=set
    local n
    n=$(set_members "$1")
    case "$n" in
        '') return 2 ;;
        0)  return 0 ;;
        *)  return 1 ;;
    esac
}

# last_error обязан отражать ТЕКУЩУЮ причину, а не историю: при успешной
# проверке текст, который больше не подтверждается, сбрасывается.
# $1 = состояние v6: 0 — наборы непусты, 1 — пусты, 2 — не читаются.
refresh_last_error() { # $1=v6state
    local v6="${1:-0}" cur
    [ -f "$LAST_ERROR_FILE" ] || return 0
    cur=$(head -n1 "$LAST_ERROR_FILE" 2>/dev/null || true)
    [ -n "$cur" ] || return 0
    case "$v6" in
        1) return 0 ;;  # причина подтверждена — текст оставляем
        0) set_last_error "" ;;
        2)
            # Пустоту подтвердить нельзя: снимаем только ложное «v6 empty»,
            # остальные причины не трогаем.
            case "$cur" in
                v6\ sets\ empty*) set_last_error "" ;;
            esac
            ;;
    esac
}

# Свежее состояние v6 по фактическим наборам: 0 — непусты/нет IPv6,
# 1 — подтверждённо пусты, 2 — прочитать нельзя.
v6_state() {
    local a b
    have6 || { printf '0'; return 0; }
    set_emptiness "$IN_SET6"; a=$?
    set_emptiness "$OUT_SET6"; b=$?
    if [ "$a" -eq 0 ] || [ "$b" -eq 0 ]; then printf '1'
    elif [ "$a" -eq 2 ] || [ "$b" -eq 2 ]; then printf '2'
    else printf '0'; fi
}
set_header_field() { # set field(family|hashsize|maxelem)
    ipset list -t "$1" 2>/dev/null | awk -v want="$2" '
        /^Header:/ { for (i = 1; i <= NF; i++) if ($i == want) { print $(i + 1); exit } }'
}

valid_cidr() { # cidr family(inet|inet6); bare IPv4 => /32, bare IPv6 => /128
    local c="$1" fam="$2" ip pre
    case "$c" in
        */*) ip="${c%/*}"; pre="${c#*/}" ;;
        *) ip="$c"
           if [ "$fam" = "inet" ]; then pre=32; else pre=128; fi ;;
    esac
    [ -n "$ip" ] || return 1
    case "$pre" in ''|*[!0-9]*) return 1 ;; esac
    [ "$pre" -ge 1 ] || return 1                 # /0 запрещён (0.0.0.0/0, ::/0)
    if [ "$fam" = "inet" ]; then
        [ "$pre" -le 32 ] || return 1
        printf '%s\n' "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
        printf '%s\n' "$ip" | awk -F. '{for (i = 1; i <= 4; i++) if ($i + 0 < 0 || $i + 0 > 255) exit 1}'
        [ "$?" -eq 0 ] || return 1
    else
        [ "$pre" -le 128 ] || return 1
        printf '%s\n' "$ip" | grep -q ':' || return 1
        printf '%s\n' "$ip" | grep -Eq '^[0-9a-fA-F:]+$' || return 1
    fi
    return 0
}

# Строгая проверка скачанного списка: только `add <name> <cidr|bare host>`,
# валидный адрес (bare v4 => /32, bare v6 => /128), без /0, не больше MAXELEM.
validate_list_file() { # $1=file $2=family $3=label
    local file="$1" fam="$2" label="$3" n bad
    n=$(grep -c '^add ' "$file" 2>/dev/null || true)
    [ "$n" -ge 1 ] || { log "SWAP-FAIL $label: 0 записей"; return 1; }
    if [ "$n" -gt "$MAXELEM" ]; then
        log "SWAP-FAIL $label: $n записей > MAXELEM=$MAXELEM"
        return 1
    fi
    bad=$(awk -v fam="$fam" '
        /^add / {
            if (NF != 3) { print NR ":fields"; exit }
        }' "$file")
    [ -z "$bad" ] || { log "SWAP-FAIL $label: строка $bad (нужно add <name> <cidr>)"; return 1; }
    while read -r cidr; do
        [ -n "$cidr" ] || continue
        if ! valid_cidr "$cidr" "$fam"; then
            log "SWAP-FAIL $label: невалидный CIDR '$cidr'"
            return 1
        fi
    done < <(awk '$1 == "add" { print $3 }' "$file")
    if [ $((n * 5)) -ge $((MAXELEM * 4)) ]; then
        log "SWAP-WARN $label: $n записей >= 80% MAXELEM"
    fi
    return 0
}

# Атомарная перезаливка: скачать, проверить, залить в _tmp, count-check, swap.
# При любом провале старый набор остаётся нетронутым, причина — в лог.
swap_list() { # $1=url $2=set_name $3=family
    local url="$1" set="$2" family="$3"
    local tmp hs restore cerr adds
    tmp=$(mktemp) || { log "SWAP-FAIL $set: mktemp"; return 1; }
    if ! curl -fsS --max-time 90 "$url" -o "$tmp"; then
        log "SWAP-FAIL $set: не скачался $url — старый набор сохранён"
        rm -f "$tmp"; return 1
    fi
    tr -d '\r' < "$tmp" > "$tmp.lf" && mv -f "$tmp.lf" "$tmp"
    if ! validate_list_file "$tmp" "$family" "$set"; then
        rm -f "$tmp"; return 1
    fi
    adds=$(grep -c '^add ' "$tmp")
    hs=$(set_header_field "$set" hashsize 2>/dev/null); [ -n "$hs" ] || hs=1024

    restore=$(mktemp) || { rm -f "$tmp"; log "SWAP-FAIL $set: mktemp"; return 1; }
    {
        echo "create ${set}_tmp hash:net family $family hashsize $hs maxelem $MAXELEM"
        awk -v s="${set}_tmp" '$1 == "add" { print "add " s " " $3 }' "$tmp"
    } > "$restore"

    ipset destroy "${set}_tmp" 2>/dev/null || true
    if ! ipset restore -exist < "$restore" 2>>"$LOG_FILE"; then
        log "SWAP-FAIL $set: ipset restore вернул ошибку — старый набор сохранён"
        ipset destroy "${set}_tmp" 2>/dev/null || true
        rm -f "$tmp" "$restore"; return 1
    fi
    if [ "$(set_count "${set}_tmp")" -lt 1 ]; then
        log "SWAP-FAIL $set: временный набор пуст — старый набор сохранён"
        ipset destroy "${set}_tmp" 2>/dev/null || true
        rm -f "$tmp" "$restore"; return 1
    fi
    if ! set_exists "$set"; then
        cerr=$(ipset create "$set" hash:net family "$family" hashsize "$hs" maxelem "$MAXELEM" 2>&1) \
            || log "CREATE-WARN $set: $cerr"
    fi
    if ! cerr=$(ipset swap "${set}_tmp" "$set" 2>&1); then
        log "SWAP-FAIL $set: $cerr — набор $set не обновлён"
        ipset destroy "${set}_tmp" 2>/dev/null || true
        rm -f "$tmp" "$restore"; return 1
    fi
    ipset destroy "${set}_tmp" 2>/dev/null || true
    rm -f "$tmp" "$restore"
    log "SWAP-OK $set: $adds сетей"
    return 0
}

# --- firewall ----------------------------------------------------------------
# Строит /etc/rkn-extra-block/nets.map: "firstPadded\tlastPadded\tlabel" на каждую
# IPv4-сеть из blacklist_with_comments.txt. Label — из секций AS-Name (читаемое имя)
# или MNT-токенов NET-Name (напр. VKCOMPANY). Нужен агенту статистики (rkn-agent).
build_map() {
    local url="$1" out="$2"
    local tmp; tmp=$(mktemp) || die "mktemp"
    if ! curl -fsS --max-time 90 "$url" -o "$tmp"; then
        log "MAP-FAIL: не скачался $url — старый nets.map сохранён"
        rm -f "$tmp"; return 1
    fi
    tr -d '\r' < "$tmp" | awk -F'\t' -v OFS='\t' '
    function pad(o) { return sprintf("%03d.%03d.%03d.%03d", o[1], o[2], o[3], o[4]) }
    function emit(net, lbl,   a, p, full, bits, step, i, lo, hi) {
        gsub(/\//, ".", net); split(net, a, ".")
        p = a[5] + 0; full = int(p / 8); bits = p % 8
        step = 1; for (i = 0; i < 8 - bits; i++) step *= 2
        for (i = 1; i <= 4; i++) { lo[i] = 0; hi[i] = 255 }
        for (i = 1; i <= full; i++) { lo[i] = a[i]; hi[i] = a[i] }
        if (bits > 0) {
            lo[full + 1] = int(a[full + 1] / step) * step
            hi[full + 1] = lo[full + 1] + step - 1
        }
        print pad(lo), pad(hi), lbl
    }
    /^# AS-Name \(ORG\): / { label = substr($0, index($0, ": ") + 2); next }
    /^# AS-Name: /         { label = substr($0, index($0, ": ") + 2); next }
    /^# NET-Name: / {
        rest = substr($0, index($0, ": ") + 2)
        sub(/^[^ ]+ /, "", rest)
        gsub(/\([^)]*\)/, "", rest); gsub(/[\[\]]/, "", rest)
        n = split(rest, t, /[ \t]+/); lbl = ""
        for (i = 1; i <= n; i++) if (t[i] ~ /MNT/) { x = t[i]; sub(/-MNT$/, "", x); lbl = lbl (lbl ? " " : "") x }
        label = (lbl ? lbl : "C24Be " substr(rest, 1, 40))
        next
    }
    /^#/ { next }
    /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+/ { emit($1, label) }
    ' > "$out.tmp"
    mv "$out.tmp" "$out"
    rm -f "$tmp"
    log "MAP-OK: $(wc -l < "$out") сетей с метками"
    return 0
}
# --- cache: sets.dump + nets.map + manifest.json -----------------------------

sha256_file() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }

manifest_field() { # top-level string field
    [ -f "$MANIFEST" ] || return 1
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$MANIFEST" | head -n1
}

manifest_number_field() { # top-level numeric field
    [ -f "$MANIFEST" ] || return 1
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" "$MANIFEST" | head -n1
}

manifest_set_line() { # set -> its one-line JSON object
    [ -f "$MANIFEST" ] || return 1
    local line
    line=$(grep -F "\"$1\":" "$MANIFEST" 2>/dev/null | head -n1)
    [ -n "$line" ] || return 1
    printf '%s\n' "$line"
}

manifest_set_field() { # set field (string or number)
    local line; line=$(manifest_set_line "$1") || return 1
    [ -n "$line" ] || return 1
    printf '%s\n' "$line" | \
        sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" | head -n1
}

manifest_has_v6() {
    [ -f "$MANIFEST" ] || return 1
    manifest_set_line "$IN_SET6" >/dev/null 2>&1 && return 0
    manifest_set_line "$OUT_SET6" >/dev/null 2>&1 && return 0
    return 1
}

nets_map_sha() {
    [ -f "$MANIFEST" ] || return 1
    sed -n 's/.*"nets_map"[^}]*"sha256"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$MANIFEST" | head -n1
}

cache_age_ok() {
    local created ts now
    created=$(manifest_field created_at) || return 1
    [ -n "$created" ] || return 1
    ts=$(date -u -d "$created" +%s 2>/dev/null) || return 1
    now=$(date -u +%s 2>/dev/null) || return 1
    [ $((now - ts)) -le $((CACHE_MAX_AGE_DAYS * 86400)) ]
}

# Manifest пишется последним: temp -> fsync -> rename. Вызывать только после
# полностью успешного update (все обязательные и настроенные списки + nets.map).
cache_write() {
    mkdir -p "$CACHE_DIR" 2>/dev/null || return 1
    local dump_tmp="$SETS_DUMP.tmp" map_tmp="$CACHE_MAP.tmp" man_tmp="$MANIFEST.tmp"
    local map_sha="" created last first=1 s fam hs me cnt sha save_names=""
    for s in $SET_NAMES; do
        set_exists "$s" && save_names="$save_names $s"
    done
    [ -n "$save_names" ] || return 1
    : > "$dump_tmp" || { rm -f "$dump_tmp"; return 1; }
    for s in $save_names; do
        if ! ipset save "$s" >> "$dump_tmp" 2>/dev/null; then
            rm -f "$dump_tmp"
            return 1
        fi
    done
    grep -q "^create $IN_SET4 " "$dump_tmp" || { rm -f "$dump_tmp"; return 1; }
    grep -q "^create $OUT_SET4 " "$dump_tmp" || { rm -f "$dump_tmp"; return 1; }

    if [ -f "$CONF_DIR/nets.map" ]; then
        cp "$CONF_DIR/nets.map" "$map_tmp" || return 1
        map_sha=$(sha256_file "$map_tmp")
    fi
    created=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    last="${RKN_UPDATE_TS:-$(cat "$CONF_DIR/last_update" 2>/dev/null || echo "$created")}"

    {
        printf '{\n'
        printf '  "format_version": %s,\n' "$MANIFEST_FORMAT"
        printf '  "created_at": "%s",\n' "$created"
        printf '  "last_update": "%s",\n' "$last"
        printf '  "nets_map": {"sha256": "%s"},\n' "$map_sha"
        printf '  "sets": {\n'
        for s in $SET_NAMES; do
            grep -q "^create $s " "$dump_tmp" || continue
            fam=$(awk -v s="$s" '$1=="create" && $2==s {for(i=1;i<=NF;i++) if($i=="family") print $(i+1)}' "$dump_tmp" | head -n1)
            hs=$(awk -v s="$s" '$1=="create" && $2==s {for(i=1;i<=NF;i++) if($i=="hashsize") print $(i+1)}' "$dump_tmp" | head -n1)
            me=$(awk -v s="$s" '$1=="create" && $2==s {for(i=1;i<=NF;i++) if($i=="maxelem") print $(i+1)}' "$dump_tmp" | head -n1)
            [ -n "$fam" ] || fam=inet
            [ -n "$hs" ] || hs=1024
            [ -n "$me" ] || me=$MAXELEM
            cnt=$(awk -v s="$s" '$1=="add" && $2==s' "$dump_tmp" | wc -l)
            sha=$(awk -v s="$s" '$1=="add" && $2==s' "$dump_tmp" | sha256sum | awk '{print $1}')
            [ "$first" = "1" ] || printf ',\n'
            first=0
            printf '    "%s": {"family": "%s", "type": "hash:net", "hashsize": %s, "maxelem": %s, "count": %s, "sha256": "%s"}' \
                "$s" "$fam" "$hs" "$me" "$cnt" "$sha"
        done
        printf '\n  }\n}\n'
    } > "$man_tmp" || return 1

    grep -q "\"$IN_SET4\"" "$man_tmp" || { rm -f "$dump_tmp" "$man_tmp"; return 1; }
    sync 2>/dev/null || true
    mv -f "$dump_tmp" "$SETS_DUMP" || return 1
    if [ -f "$map_tmp" ]; then mv -f "$map_tmp" "$CACHE_MAP" || return 1; fi
    mv -f "$man_tmp" "$MANIFEST" || return 1
    sync 2>/dev/null || true
    return 0
}

# Восстановление одного набора из копии dump. Только `add set CIDR`: строки с
# timeout/counters/comment/nomatch, невалидные CIDR и /0 отвергаются целиком.
restore_set_from_dump() { # $1=set $2=dump
    local set="$1" dump="$2" fam type hs me cnt sha tmpadd n cidr rc=0
    manifest_set_line "$set" >/dev/null 2>&1 || return 1
    fam=$(manifest_set_field "$set" family) || return 1
    type=$(manifest_set_field "$set" type) || return 1
    hs=$(manifest_set_field "$set" hashsize) || return 1
    me=$(manifest_set_field "$set" maxelem) || return 1
    cnt=$(manifest_set_field "$set" count) || return 1
    sha=$(manifest_set_field "$set" sha256) || return 1
    [ "$type" = "hash:net" ] || { log "RESTORE-FAIL $set: type=$type"; return 1; }
    case "$fam" in inet|inet6) ;; *) log "RESTORE-FAIL $set: family=$fam"; return 1 ;; esac
    case "$hs$me$cnt" in ''|*[!0-9]*) log "RESTORE-FAIL $set: плохие числа"; return 1 ;; esac
    [ "$hs" -ge 1 ] && [ "$me" -ge 1 ] && [ "$cnt" -ge 1 ] || return 1

    if ! awk -v s="$set" '$1=="add" && $2==s && NF!=3 {bad=1} END{exit bad?1:0}' "$dump"; then
        log "RESTORE-FAIL $set: запрещённые опции в dump"
        return 1
    fi
    tmpadd=$(mktemp) || return 1
    awk -v s="$set" '$1=="add" && $2==s {print}' "$dump" > "$tmpadd"
    n=$(wc -l < "$tmpadd")
    if [ "$n" -ne "$cnt" ]; then
        log "RESTORE-FAIL $set: count $n != manifest $cnt"
        rm -f "$tmpadd"; return 1
    fi
    if [ "$(sha256_file "$tmpadd")" != "$sha" ]; then
        log "RESTORE-FAIL $set: sha256 не совпал"
        rm -f "$tmpadd"; return 1
    fi
    while read -r cidr; do
        [ -n "$cidr" ] || continue
        if ! valid_cidr "$cidr" "$fam"; then
            log "RESTORE-FAIL $set: невалидный CIDR '$cidr'"
            rm -f "$tmpadd"; return 1
        fi
    done < <(awk '{print $3}' "$tmpadd")

    if set_exists "$set"; then
        ipset destroy "${set}_tmp" 2>/dev/null || true
        if ! ipset create "${set}_tmp" hash:net family "$fam" hashsize "$hs" maxelem "$me" 2>>"$LOG_FILE"; then
            rm -f "$tmpadd"; return 1
        fi
        if ! awk -v d="${set}_tmp" '{print "add " d " " $3}' "$tmpadd" | ipset restore -exist 2>>"$LOG_FILE"; then
            rc=1
        elif [ "$(set_count "${set}_tmp")" -ne "$cnt" ]; then
            log "RESTORE-FAIL $set: temp count != $cnt"
            rc=1
        elif ! ipset swap "${set}_tmp" "$set" 2>>"$LOG_FILE"; then
            log "RESTORE-FAIL $set: swap"
            rc=1
        fi
        ipset destroy "${set}_tmp" 2>/dev/null || true
    else
        if ! ipset create "$set" hash:net family "$fam" hashsize "$hs" maxelem "$me" 2>>"$LOG_FILE"; then
            rm -f "$tmpadd"; return 1
        fi
        if ! awk -v d="$set" '{print "add " d " " $3}' "$tmpadd" | ipset restore -exist 2>>"$LOG_FILE"; then
            rc=1
        elif [ "$(set_count "$set")" -ne "$cnt" ]; then
            log "RESTORE-FAIL $set: count != $cnt"
            rc=1
        fi
        if [ "$rc" -ne 0 ]; then ipset destroy "$set" 2>/dev/null || true; fi
    fi
    rm -f "$tmpadd"
    [ "$rc" -eq 0 ] && log "RESTORE-OK $set: $cnt сетей"
    return "$rc"
}

RESTORE_V4_OK=0
RESTORE_V6_OK=0

# Восстановление под уже взятым flock. v4 и v6 независимы: провал v6 не валит v4.
restore_cache() {
    RESTORE_V4_OK=0; RESTORE_V6_OK=0
    [ -f "$MANIFEST" ] || { log "RESTORE-FAIL: нет manifest.json"; return 1; }
    [ "$(manifest_number_field format_version)" = "$MANIFEST_FORMAT" ] || {
        log "RESTORE-FAIL: format_version != $MANIFEST_FORMAT"; return 1; }
    if ! cache_age_ok; then log "RESTORE-FAIL: кэш старше $CACHE_MAX_AGE_DAYS дней"; return 1; fi
    [ -f "$SETS_DUMP" ] || { log "RESTORE-FAIL: нет sets.dump"; return 1; }

    local dump; dump=$(mktemp) || return 1
    if ! cp "$SETS_DUMP" "$dump"; then rm -f "$dump"; return 1; fi

    local v4=1 v6=1 v6_manifest=0 s msha csha
    restore_set_from_dump "$IN_SET4" "$dump" || v4=0
    restore_set_from_dump "$OUT_SET4" "$dump" || v4=0
    for s in "$IN_SET6" "$OUT_SET6"; do
        if manifest_set_line "$s" >/dev/null 2>&1; then
            v6_manifest=1
            restore_set_from_dump "$s" "$dump" || v6=0
        fi
    done
    rm -f "$dump"

    # nets.map из кэша — только при совпадении SHA.
    if [ -f "$CACHE_MAP" ]; then
        msha=$(nets_map_sha) || msha=""
        csha=$(sha256_file "$CACHE_MAP")
        if [ -n "$msha" ] && [ "$msha" = "$csha" ]; then
            mkdir -p "$CONF_DIR" 2>/dev/null || true
            cp "$CACHE_MAP" "$CONF_DIR/nets.map.tmp" 2>/dev/null && \
                mv -f "$CONF_DIR/nets.map.tmp" "$CONF_DIR/nets.map" 2>/dev/null || true
        else
            log "RESTORE-WARN: nets.map sha256 не совпал — оставлен прежний"
        fi
    fi

    [ "$v4" -eq 1 ] && RESTORE_V4_OK=1
    [ "$v6" -eq 1 ] && RESTORE_V6_OK=1
    if [ "$v4" -eq 1 ] && [ ! -f "$CONF_DIR/last_update" ]; then
        local lu; lu=$(manifest_field last_update 2>/dev/null || true)
        [ -n "$lu" ] && echo "$lu" > "$CONF_DIR/last_update" 2>/dev/null || true
    fi
    # Fail-closed: манифест обещает v6, а восстановить его не удалось.
    # Старый/ipv4-only манифест без v6 по-прежнему допустим.
    if [ "$v6_manifest" -eq 1 ] && [ "$v6" -ne 1 ]; then
        log "RESTORE-FAIL: manifest содержит v6, восстановление v6 неполное"
        return 1
    fi
    [ "$v4" -eq 1 ] || return 1
    return 0
}
# --- chain / jump helpers ----------------------------------------------------
# iptables-nft refuses to touch a chain that belongs to the legacy backend and
# says so with "incompatible". Recreate only OUR chains via nft; DOCKER-USER is
# never flushed, deleted or recreated.
_chain_recreate() { # $1=iptables|ip6tables $2=ip|ip6 $3=chain
    local bin="$1" fam="$2" ch="$3"
    case "$ch" in
        "$IN_CHAIN"|"$OUT_CHAIN"|"$DOCKER_CHAIN") ;;
        *) log "CHAIN-RECREATE-REFUSED $fam/$ch: не наша цепочка"; return 1 ;;
    esac
    log "CHAIN-RECREATE $fam/$ch: incompatible backend, recreating via nft"
    nft delete chain "$fam" filter "$ch" 2>>"$LOG_FILE" || true
    xt "$bin" -N "$ch" 2>>"$LOG_FILE" || true
}

# restore-бинарь того же backend, что и бинарь правил:
# iptables -> iptables-restore, iptables-legacy -> iptables-legacy-restore,
# ip6tables -> ip6tables-restore, ip6tables-legacy -> ip6tables-legacy-restore.
# Смешивать backend нельзя: nft-restore не увидит legacy-цепочки и наоборот.
restore_bin() { # $1=bin
    case "$1" in
        iptables) echo "iptables-restore" ;;
        ip6tables) echo "ip6tables-restore" ;;
        iptables-legacy) echo "iptables-legacy-restore" ;;
        ip6tables-legacy) echo "ip6tables-legacy-restore" ;;
        "") echo "" ;;
        *) echo "$1-restore" ;;
    esac
}

# Чужие цепочки (DOCKER-USER, FORWARD, INPUT, DOCKER-*) не трогаем никогда.
_our_chain() { # $1=chain
    case "$1" in
        "$IN_CHAIN"|"$OUT_CHAIN"|"$DOCKER_CHAIN") return 0 ;;
    esac
    return 1
}

# Единственный источник правил: build_chains применяет ровно эти строки, а
# cmd_verify сравнивает с ними фактический `iptables -S` (без дрейфа).
chain_rules() { # $1=fam(4|6) $2=chain
    local fam="$1" chain="$2" set prefix
    case "$chain" in
        "$IN_CHAIN")
            if [ "$fam" = "6" ]; then set="$IN_SET6"; prefix="RKN_EXTRA_IN6"; else set="$IN_SET4"; prefix="RKN_EXTRA_IN"; fi
            if log_flag log_in; then
                echo "-A $chain -m set --match-set $set src -m conntrack --ctstate NEW -j LOG --log-prefix \"$prefix \""
            fi
            if block_flag block_in; then
                echo "-A $chain -m set --match-set $set src -m conntrack --ctstate NEW -j DROP"
            fi
            ;;
        "$OUT_CHAIN")
            if [ "$fam" = "6" ]; then set="$OUT_SET6"; prefix="RKN_EXTRA_OUT6"; else set="$OUT_SET4"; prefix="RKN_EXTRA_OUT"; fi
            if log_flag log_out; then
                echo "-A $chain -m set --match-set $set dst -j LOG --log-prefix \"$prefix \""
            fi
            if block_flag block_out; then
                echo "-A $chain -p tcp -m set --match-set $set dst -j REJECT --reject-with tcp-reset"
                if [ "$fam" = "6" ]; then
                    echo "-A $chain -m set --match-set $set dst -j REJECT --reject-with icmp6-port-unreachable"
                else
                    echo "-A $chain -m set --match-set $set dst -j REJECT --reject-with icmp-port-unreachable"
                fi
            fi
            ;;
        "$DOCKER_CHAIN")
            echo "-A $chain -j $IN_CHAIN"
            echo "-A $chain -j $OUT_CHAIN"
            ;;
    esac
}

# Ожидаемое содержимое цепочки. Если набор отсутствует, правило ссылалось бы на
# несуществующий set: цепочка должна остаться пустой (как и в прежнем поведении).
chain_expected() { # $1=fam $2=chain
    local fam="$1" chain="$2" set
    case "$chain" in
        "$IN_CHAIN")
            if [ "$fam" = "6" ]; then set="$IN_SET6"; else set="$IN_SET4"; fi ;;
        "$OUT_CHAIN")
            if [ "$fam" = "6" ]; then set="$OUT_SET6"; else set="$OUT_SET4"; fi ;;
        *)
            chain_rules "$fam" "$chain"; return 0 ;;
    esac
    set_exists "$set" && chain_rules "$fam" "$chain"
    return 0
}

# Фактическое содержимое цепочки в том же формате, что и chain_rules.
# rc: 0 — прочитано; 1 — цепочки нет; 2 — цепочка чужого backend;
#     3 — цепочка не читается (lock/ошибка).
chain_actual() { # $1=bin $2=chain
    local bin="$1" chain="$2" out rc
    out=$(xt_chain_read "$bin" "$chain"); rc=$?
    [ "$rc" -eq 0 ] || return "$rc"
    printf '%s\n' "$out" | sed '1{/^-N /d;}'
}

# Быстрый путь: содержимое уже совпадает — не трогаем цепочку вообще.
chain_matches() { # $1=bin $2=fam $3=chain
    local expected actual arc
    expected=$(chain_expected "$2" "$3")
    actual=$(chain_actual "$1" "$3"); arc=$?
    if [ "$arc" -eq 2 ]; then
        # Чтение отказало (lock): не пересобираем «на всякий случай» —
        # следующий цикл/verify увидит фактическое состояние.
        log "CHAIN-READ-FAIL $3 ($1): пересборка отложена"
        return 0
    fi
    [ "$arc" -eq 0 ] || return 1
    [ "$actual" = "$expected" ]
}

# Jump'ы, которые нужно применить в ТОЙ ЖЕ транзакции restore, что и цепочки.
# Заполняется plan_family_jumps, читается apply_chains_atomic и сразу сбрасывается.
JUMP_TXN=()
COLD_START_PARTIAL=0

_jump_txn_del() { JUMP_TXN+=("-D $1 -j $2"); }
_jump_txn_ins() { JUMP_TXN+=("-I $1 1 -j $2"); }
PLAN_FAM=""

# Часть jump'ов нельзя применить в транзакции (цепочки нет/чужая/не читается):
# это обязано быть видно в логе и в status, а не молча.
_mark_partial() { # $1=fam
    [ -n "${1:-}" ] || return 0
    mkdir -p "$CONF_DIR" 2>/dev/null || true
    grep -qx "$1" "$CONF_DIR/cold_start_partial" 2>/dev/null && return 0
    echo "$1" >> "$CONF_DIR/cold_start_partial" 2>/dev/null || true
}

# Планирует один jump без мутаций: считает фактические вхождения и решает, что
# писать в транзакцию. mode=place — ровно один на позиции 1; mode=present —
# достаточно одного, позицию задаёт владелец цепочки (Docker).
plan_jump_atomic() { # $1=bin $2=chain $3=target [$4=place|present]
    local bin="$1" chain="$2" target="$3" mode="${4:-place}" p n i
    local cst=0
    _chain_state "$bin" "$chain" || cst=$?
    if [ "$cst" -ne 0 ]; then
        log "JUMP-TXN-SKIP $chain -> $target ($bin): цепочки нет/чужая/не читается (rc=$cst)"
        COLD_START_PARTIAL=1
        _mark_partial "$PLAN_FAM"
        return 0
    fi
    p=$(jump_positions "$bin" "$chain" "$target") || {
        log "JUMP-TXN-SKIP $chain -> $target ($bin): состояние не прочитано"
        COLD_START_PARTIAL=1
        _mark_partial "$PLAN_FAM"
        return 0; }
    p=$(printf '%s' "$p" | tr '\n' ' '); p="${p% }"
    n=$(printf '%s' "$p" | wc -w)
    if [ "$mode" = "present" ] && [ "$n" -eq 1 ]; then return 0; fi
    if [ "$mode" = "place" ] && [ "$n" -eq 1 ] && [ "$p" = "1" ]; then return 0; fi
    i=0
    while [ "$i" -lt "$n" ]; do
        _jump_txn_del "$chain" "$target"
        i=$((i + 1))
    done
    if [ "$mode" = "place" ] || [ "$n" -eq 0 ]; then
        _jump_txn_ins "$chain" "$target"
    fi
    return 0
}

# Все наши jump'ы семейства — в одну транзакцию с цепочками (N1/N3):
# между «цепочки применены» и «jump'ы вставлены» не должно быть окна.
plan_family_jumps() { # $1=fam $2=bin
    local fam="$1" bin="$2" mode cst=0
    JUMP_TXN=()
    COLD_START_PARTIAL=0
    PLAN_FAM="$fam"
    if [ "$BACKEND_LAYER" = "unsupported" ]; then return 0; fi
    if [ "$fam" = "6" ]; then mode="$MODE6"; else mode="$MODE4"; fi
    # Страховка: docker-режим без реально существующей DOCKER-USER даёт jump в
    # несуществующую цепочку (`Chain 'DOCKER-USER' does not exist`), и v6
    # остаётся вообще без пути. Если цепочки нет/она не видна этому backend'у —
    # принудительно штатный fallback FORWARD -> RKN_EXTRA_DOCKER.
    if [ "$mode" = "docker" ]; then
        _chain_state "$bin" DOCKER-USER || cst=$?
        if [ "$cst" -ne 0 ]; then
            log "JUMP-MODE-FALLBACK $fam: DOCKER-USER не видна ($bin, rc=$cst), прямой jump FORWARD -> $DOCKER_CHAIN"
            if [ "$fam" = "6" ]; then MODE6="forward"; else MODE4="forward"; fi
            mode="forward"
        fi
    fi
    plan_jump_atomic "$bin" INPUT "$IN_CHAIN" place
    plan_jump_atomic "$bin" OUTPUT "$OUT_CHAIN" place
    if [ "$mode" = "docker" ]; then
        plan_jump_atomic "$bin" DOCKER-USER "$DOCKER_CHAIN" place
        plan_jump_atomic "$bin" FORWARD DOCKER-USER present
    else
        plan_jump_atomic "$bin" FORWARD "$DOCKER_CHAIN" place
    fi
    return 0
}

# Применяет НАШИ цепочки одной транзакцией `iptables-restore --noflush`:
# restore коммитит таблицу целиком, поэтому цепочка не бывает частично собранной
# (прежний путь -N -> -F -> правила по одному давал окно без правил и краткий
# fail-open). В файл попадают только наши цепочки, флаг --noflush обязателен:
# без него restore снёс бы всю таблицу вместе с чужими цепочками.
# rc: 0 — применено; 1 — restore отказал (ошибка/lock); 2 — restore-бинаря нет
#     (цепочки не трогаем); 3 — «incompatible»: наши цепочки принадлежат
#     другому backend.
RESTORE_JT=()

# Собирает restore-файл: наши цепочки + (опционально) наши jump'ы.
# Чужие цепочки не флашим, политики не меняем: в файле только -F/-N наших
# цепочек, их правила и строки -D/-I с нашим target.
_restore_compose() { # $1=bin $2=fam $3=with_jumps $4=file rest=chains
    local bin="$1" fam="$2" with_jumps="$3" file="$4" ch line
    shift 4
    {
        echo "*filter"
        for ch in "$@"; do
            if xt "$bin" -S "$ch" >/dev/null 2>&1; then
                echo "-F $ch"
            else
                echo "-N $ch"
            fi
            chain_expected "$fam" "$ch"
        done
        if [ "$with_jumps" -eq 1 ]; then
            for line in "${RESTORE_JT[@]}"; do
                echo "$line"
            done
        fi
        echo "COMMIT"
    } > "$file" 2>>"$LOG_FILE"
}

apply_chains_atomic() { # $1=fam $2=bin rest=наши цепочки
    local fam="$1" bin="$2" rbin tmp ch err
    local -a jt=()
    shift 2
    # Jump'ы, спланированные вызывающим, применяются в этой же транзакции.
    if [ "${#JUMP_TXN[@]}" -gt 0 ]; then
        jt=("${JUMP_TXN[@]}")
    fi
    JUMP_TXN=()
    RESTORE_JT=()
    [ "${#jt[@]}" -gt 0 ] && RESTORE_JT=("${jt[@]}")
    for ch in "$@"; do
        if ! _our_chain "$ch"; then
            log "RESTORE-REFUSED $fam/$ch: не наша цепочка"
            return 1
        fi
    done
    [ "$#" -gt 0 ] || return 1
    rbin=$(restore_bin "$bin")
    if [ -z "$rbin" ] || ! command -v "$rbin" >/dev/null 2>&1; then
        log "RESTORE-UNAVAILABLE $fam: $rbin не найден, цепочки не меняю"
        if [ "${#jt[@]}" -gt 0 ]; then
            COLD_START_PARTIAL=1
            _mark_partial "$fam"
        fi
        return 2
    fi
    tmp=$(mktemp) || return 2
    _restore_compose "$bin" "$fam" 1 "$tmp" "$@"
    if [ ! -s "$tmp" ]; then
        rm -f "$tmp"
        log "RESTORE-FAIL $fam: пустой restore-файл"
        return 1
    fi
    # -w обязателен: без него restore отказывает строкой "line N failed", если
    # в этот момент другой экземпляр (verify/update) держит xtables lock.
    if err=$("$rbin" -w "$XT_WAIT" --noflush < "$tmp" 2>&1); then
        rm -f "$tmp"
        log "RESTORE-OK $fam: $* одной транзакцией через $rbin"
        return 0
    fi
    case "$err" in
        *incompatible*)
            rm -f "$tmp"
            log "RESTORE-INCOMPATIBLE $fam: $err"
            return 3 ;;
        # restore не умеет -I/-D (старая сборка xtables или упрощённая
        # реализация): jump'ы применим отдельным шагом и честно отметим это.
        *"unsupported command"*|*"unknown option"*|*"Bad argument"*|*"unrecognized option"*)
            if [ "${#jt[@]}" -gt 0 ]; then
                log "RESTORE-JUMP-UNSUPPORTED $fam: $err — jump'ы отдельным шагом"
                COLD_START_PARTIAL=1
                _mark_partial "$fam"
                _restore_compose "$bin" "$fam" 0 "$tmp" "$@"
                if err=$("$rbin" -w "$XT_WAIT" --noflush < "$tmp" 2>&1); then
                    rm -f "$tmp"
                    log "RESTORE-OK $fam: цепочки применены без jump'ов (jump'ы отдельно)"
                    return 0
                fi
            fi
            ;;
    esac
    rm -f "$tmp"
    log "RESTORE-FAIL $fam ($rbin): $err"
    return 1
}

build_family_chains() { # $1=fam $2=bin
    local fam="$1" bin="$2" nftfam set ch rc=0 need=0 arc=0
    local -a targets=()
    if [ "$fam" = "6" ]; then nftfam=ip6; set="$IN_SET6"; else nftfam=ip; set="$IN_SET4"; fi
    if ! set_exists "$set"; then
        log "CHAIN-WARN $IN_CHAIN: набор $set отсутствует, цепочка пуста"
    fi
    if [ "$fam" = "6" ]; then set="$OUT_SET6"; else set="$OUT_SET4"; fi
    if ! set_exists "$set"; then
        log "CHAIN-WARN $OUT_CHAIN: набор $set отсутствует, цепочка пуста"
    fi

    targets=("$IN_CHAIN" "$OUT_CHAIN")
    # Dispatcher нужен только когда docker-forward реально проходит через нас.
    if [ "$BACKEND_LAYER" != "unsupported" ]; then
        targets+=("$DOCKER_CHAIN")
    fi

    # Идемпотентный ensure: если всё уже на месте, -F/restore не нужны вовсе.
    for ch in "${targets[@]}"; do
        if ! chain_matches "$bin" "$fam" "$ch"; then need=1; break; fi
    done
    if [ "$need" -eq 0 ]; then
        return 0
    fi

    # Холодный старт/пересборка: jump'ы едут в той же транзакции, что и правила,
    # иначе между «цепочки есть» и «jump'ы вставлены» контур не фильтрует.
    plan_family_jumps "$fam" "$bin"
    apply_chains_atomic "$fam" "$bin" "${targets[@]}"; arc=$?
    if [ "$arc" -eq 0 ]; then
        if [ "$COLD_START_PARTIAL" -eq 1 ]; then
            _mark_partial "$fam"
            log "COLD-START-PARTIAL $fam: часть jump'ов применится отдельным шагом"
        fi
        return 0
    fi

    if [ "$arc" -eq 3 ]; then
        # Наши цепочки созданы другим backend'ом («is incompatible»). Пересоздаём
        # ТОЛЬКО наши цепочки через nft и повторяем ту же транзакцию: без -F и
        # без поштучных -A, окна «пустая цепочка» не возникает.
        log "CHAIN-RECREATE-ALL $fam: наши цепочки в другом backend, пересоздаю"
        for ch in "${targets[@]}"; do
            _chain_recreate "$bin" "$nftfam" "$ch" || true
        done
        plan_family_jumps "$fam" "$bin"
        apply_chains_atomic "$fam" "$bin" "${targets[@]}"; arc=$?
        if [ "$arc" -eq 0 ]; then
            log "CHAIN-RECREATE-OK $fam: цепочки пересозданы и применены одной транзакцией"
            return 0
        fi
    fi

    # Fail-closed: пошагового пути (-F + -A по одному) больше нет — он давал окно
    # без правил. Не тронутые цепочки остаются как были, вызывающий увидит ошибку.
    log "CHAIN-APPLY-FAIL $fam (rc=$arc): цепочки не меняю (fail-closed, без flush)"
    return 1
}

build_chains() {
    local rc=0
    rm -f "$CONF_DIR/cold_start_partial" 2>/dev/null || true
    build_family_chains 4 "$IPT4" || rc=1
    if have6 && command -v "$IPT6" >/dev/null 2>&1; then
        build_family_chains 6 "$IPT6" || rc=1
    fi
    return "$rc"
}

# Номера правил, где есть `-j <target>`. Отказ чтения (-S не смог) — это НЕ
# «правил нет»: раньше пустой вывод на ошибке xtables lock принимался за
# отсутствие jump, и ensure вставлял второй `FORWARD -> DOCKER-USER`.
# Номера правил, где есть `-j <target>`.
# rc: 0 — прочитано (цепочки нет = пусто), 2 — цепочка чужого backend,
#     3 — отказ чтения (lock/permission). Пустой вывод на ошибке lock раньше
#     принимался за «jump отсутствует» и приводил к вставке второго jump.
jump_positions() { # $1=bin $2=chain $3=target
    local bin="$1" chain="$2" target="$3" out rc
    out=$(xt_chain_read "$bin" "$chain"); rc=$?
    [ "$rc" -eq 1 ] && return 0
    [ "$rc" -ne 0 ] && return "$rc"
    printf '%s\n' "$out" | awk -v t="$target" '
        NR == 1 && /^-N / { next }
        /^-P / { next }
        { n++; if ($0 ~ ("-j " t "$")) print n }'
}

# Идемпотентная топология: ровно один jump на позиции 1.
#   * уже есть (в т.ч. добавленный Docker) — второй не вставляем (перед вставкой
#     дополнительная точная проверка -C: закрывает гонку «вставили между чтением
#     и записью»);
#   * дубликаты схлопываем в один;
#   * потерян — восстанавливаем ровно один.
# Каждая итерация перечитывает фактическое состояние, поэтому результат не
# зависит от того, кто ещё правил цепочку; отказ чтения — ошибка, а не «пусто».
# Позиции jump'а для топологии: пусто = jump'ов нет. Отказ чтения и «чужая
# цепочка в другом backend» — не повод менять topology: возвращаем ошибку.
_jump_positions_or_log() { # $1=bin $2=chain $3=target
    local bin="$1" chain="$2" target="$3" pos rc
    pos=$(jump_positions "$bin" "$chain" "$target"); rc=$?
    case "$rc" in
        0) printf '%s' "$pos"; return 0 ;;
        2) log "JUMP-FOREIGN-BACKEND $chain -> $target ($bin): цепочка принадлежит другому backend"
           return 1 ;;
    esac
    log "JUMP-READ-FAIL $chain -> $target ($bin): цепочка не прочитана, topology не меняю"
    return 1
}

ensure_jump() { # $1=bin $2=chain $3=target
    local bin="$1" chain="$2" target="$3" pos last n tries=0
    while :; do
        tries=$((tries + 1))
        if [ "$tries" -gt 6 ]; then
            log "JUMP-UNSTABLE $chain -> $target: не удалось свести к одному jump"
            return 1
        fi
        if ! pos=$(_jump_positions_or_log "$bin" "$chain" "$target"); then
            return 1
        fi
        pos=$(printf '%s' "$pos" | tr '\n' ' ')
        pos="${pos% }"
        n=$(printf '%s' "$pos" | wc -w)
        if [ "$n" -eq 0 ]; then
            if xt "$bin" -C "$chain" -j "$target" >/dev/null 2>&1; then
                log "JUMP-ADOPT $chain -> $target: jump уже есть, второй не добавляю"
                return 0
            fi
            xt "$bin" -I "$chain" 1 -j "$target" 2>>"$LOG_FILE" || {
                log "JUMP-FAIL $chain -> $target"; return 1; }
            continue
        fi
        if [ "$n" -gt 1 ]; then
            last=$(printf '%s' "$pos" | awk '{print $NF}')
            xt "$bin" -D "$chain" "$last" 2>>"$LOG_FILE" || {
                log "JUMP-DEDUP-FAIL $chain -> $target #$last"; return 1; }
            continue
        fi
        if [ "$pos" != "1" ]; then
            xt "$bin" -I "$chain" 1 -j "$target" 2>>"$LOG_FILE" || {
                log "JUMP-FAIL $chain -> $target"; return 1; }
            xt "$bin" -D "$chain" "$((pos + 1))" 2>>"$LOG_FILE" || {
                log "JUMP-MOVE-FAIL $chain -> $target"; return 1; }
            continue
        fi
        return 0
    done
}

# Jump во внешнюю, docker-owned цепочку (FORWARD -> DOCKER-USER): нужен ровно
# один, позицию задаёт Docker — мы её не переставляем и второй не добавляем.
ensure_jump_present() { # $1=bin $2=chain $3=target
    local bin="$1" chain="$2" target="$3" pos last n tries=0
    while :; do
        tries=$((tries + 1))
        if [ "$tries" -gt 6 ]; then
            log "JUMP-UNSTABLE $chain -> $target: не удалось свести к одному jump"
            return 1
        fi
        if ! pos=$(_jump_positions_or_log "$bin" "$chain" "$target"); then
            return 1
        fi
        pos=$(printf '%s' "$pos" | tr '\n' ' ')
        pos="${pos% }"
        n=$(printf '%s' "$pos" | wc -w)
        if [ "$n" -eq 0 ]; then
            if xt "$bin" -C "$chain" -j "$target" >/dev/null 2>&1; then
                log "JUMP-ADOPT $chain -> $target: jump уже есть, второй не добавляю"
                return 0
            fi
            xt "$bin" -I "$chain" 1 -j "$target" 2>>"$LOG_FILE" || {
                log "JUMP-FAIL $chain -> $target"; return 1; }
            continue
        fi
        if [ "$n" -gt 1 ]; then
            last=$(printf '%s' "$pos" | awk '{print $NF}')
            xt "$bin" -D "$chain" "$last" 2>>"$LOG_FILE" || {
                log "JUMP-DEDUP-FAIL $chain -> $target #$last"; return 1; }
            continue
        fi
        return 0
    done
}

remove_targets() { # $1=bin $2=chain rest=targets
    local bin="$1" chain="$2" t pos last rc=0 arc=0
    shift 2
    for t in "$@"; do
        while :; do
            pos=$(jump_positions "$bin" "$chain" "$t"); arc=$?
            if [ "$arc" -eq 2 ]; then
                # цепочка живёт в другом backend: снимает владелец цепочки,
                # для off/uninstall это не ошибка
                log "JUMP-FOREIGN-BACKEND $chain -> $t ($bin): снимает владелец backend"
                break
            fi
            if [ "$arc" -ne 0 ]; then
                log "JUMP-READ-FAIL $chain -> $t ($bin): цепочка не прочитана"
                rc=1; break
            fi
            pos=$(printf '%s' "$pos" | tr '\n' ' ')
            pos="${pos% }"
            [ -n "$pos" ] || break
            last=$(printf '%s' "$pos" | awk '{print $NF}')
            xt "$bin" -D "$chain" "$last" 2>>"$LOG_FILE" || {
                log "JUMP-DEL-FAIL $chain -> $t"; rc=1; break; }
        done
    done
    return "$rc"
}

# Прямые прыжки в FORWARD не нужны: в docker-режиме единственный путь —
# FORWARD -> DOCKER-USER -> RKN_EXTRA_DOCKER, в fallback — FORWARD -> RKN_EXTRA_DOCKER.
# В docker-режиме убираем и наш диспетчер из FORWARD: иначе пакет проходит наш
# контур дважды (лишние LOG/REJECT-срабатывания и «второй» jump).
remove_direct_forward_jumps() { # $1=bin [$2=docker]
    remove_targets "$1" FORWARD "$IN_CHAIN" "$OUT_CHAIN" || return 1
    if [ "${2:-}" = "docker" ]; then
        remove_targets "$1" FORWARD "$DOCKER_CHAIN" || return 1
    fi
    return 0
}

# Все доступные фронтенды семейства: выбранный первым, затем второй.
# Простой перебор, без создания параллельной DOCKER-USER.
_ipt_bins_family() { # 4|6
    local fam="$1" sel other b
    if [ "$fam" = "6" ]; then
        sel="$IPT6"
        [ "$sel" = "ip6tables-legacy" ] && other=ip6tables || other=ip6tables-legacy
    else
        sel="$IPT4"
        [ "$sel" = "iptables-legacy" ] && other=iptables || other=iptables-legacy
    fi
    for b in "$sel" "$other"; do
        [ -n "$b" ] || continue
        command -v "$b" >/dev/null 2>&1 && echo "$b"
    done
}

all_ipt_bins() { _ipt_bins_family 4; _ipt_bins_family 6; }

# Снимаем свои jump из ВСЕХ доступных фронтендов: старые правила в другом
# backend иначе остаются живыми, хотя off/uninstall сообщает об успехе.
remove_all_jumps() {
    local rc=0 b
    for b in $(_ipt_bins_family 4); do
        remove_targets "$b" INPUT "$IN_CHAIN" || rc=1
        remove_targets "$b" OUTPUT "$OUT_CHAIN" || rc=1
        remove_targets "$b" FORWARD "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN" || rc=1
        remove_targets "$b" DOCKER-USER "$DOCKER_CHAIN" || rc=1
    done
    for b in $(_ipt_bins_family 6); do
        remove_targets "$b" INPUT "$IN_CHAIN" || rc=1
        remove_targets "$b" OUTPUT "$OUT_CHAIN" || rc=1
        remove_targets "$b" FORWARD "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN" || rc=1
        remove_targets "$b" DOCKER-USER "$DOCKER_CHAIN" || rc=1
    done
    return "$rc"
}

verify_clean() {
    local rc=0 b c t p arc=0
    for b in $(all_ipt_bins); do
        for c in INPUT OUTPUT FORWARD DOCKER-USER; do
            for t in "$IN_CHAIN" "$OUT_CHAIN" "$DOCKER_CHAIN"; do
                p=$(jump_positions "$b" "$c" "$t"); arc=$?
                if [ "$arc" -eq 2 ]; then
                    # цепочка чужого backend: снимает владелец, не наш FAIL
                    log "CLEAN-SKIP $b $c ($t): цепочка принадлежит другому backend"
                    continue
                fi
                if [ "$arc" -ne 0 ]; then
                    echo "FAIL: cannot read $b $c ($t)" >&2
                    rc=1
                    continue
                fi
                if [ -n "$p" ]; then
                    echo "FAIL: stale jump $b $c -> $t" >&2
                    rc=1
                fi
            done
        done
    done
    return "$rc"
}

# Stale jump из прежнего iptables-контура при нативном nft: ищем во всех
# фронтендах, но ничего не удаляем (DOCKER-USER при unsupported не трогаем).
stale_docker_jumps() {
    local b c t p
    for b in $(all_ipt_bins); do
        for c in FORWARD DOCKER-USER; do
            for t in "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN"; do
                p=$(jump_positions "$b" "$c" "$t") || continue
                if [ -n "$p" ]; then
                    echo "$b $c $t"; return 0
                fi
            done
        done
    done
    return 1
}

apply_topology() { # [$1=--no-build] вызывающий уже собрал цепочки
    local rc=0 skip_build=0
    [ "${1:-}" = "--no-build" ] && skip_build=1
    if ! detect_backend; then
        log "TOPOLOGY-FAIL: backend $BACKEND_ERROR"
        return 1
    fi
    if [ "$skip_build" -eq 0 ]; then
        build_chains || rc=1
    fi

    if [ "$BACKEND_LAYER" = "unsupported" ]; then
        # Host-only: DOCKER-USER/FORWARD не ведём, но прежние наши jump'ы
        # (fallback → unsupported) обязаны исчезнуть, иначе stale_jump навсегда.
        remove_all_jumps || rc=1
        ensure_jump "$IPT4" INPUT "$IN_CHAIN" || rc=1
        ensure_jump "$IPT4" OUTPUT "$OUT_CHAIN" || rc=1
        if have6 && command -v "$IPT6" >/dev/null 2>&1; then
            ensure_jump "$IPT6" INPUT "$IN_CHAIN" || rc=1
            ensure_jump "$IPT6" OUTPUT "$OUT_CHAIN" || rc=1
        fi
        return "$rc"
    fi

    ensure_jump "$IPT4" INPUT "$IN_CHAIN" || rc=1
    ensure_jump "$IPT4" OUTPUT "$OUT_CHAIN" || rc=1
    if [ "$MODE4" = "docker" ]; then
        ensure_jump_present "$IPT4" FORWARD DOCKER-USER || rc=1
        ensure_jump "$IPT4" DOCKER-USER "$DOCKER_CHAIN" || rc=1
    else
        ensure_jump "$IPT4" FORWARD "$DOCKER_CHAIN" || rc=1
    fi
    remove_direct_forward_jumps "$IPT4" "$MODE4" || rc=1

    if have6 && command -v "$IPT6" >/dev/null 2>&1; then
        ensure_jump "$IPT6" INPUT "$IN_CHAIN" || rc=1
        ensure_jump "$IPT6" OUTPUT "$OUT_CHAIN" || rc=1
        if [ "$MODE6" = "docker" ]; then
            ensure_jump_present "$IPT6" FORWARD DOCKER-USER || rc=1
            ensure_jump "$IPT6" DOCKER-USER "$DOCKER_CHAIN" || rc=1
        else
            ensure_jump "$IPT6" FORWARD "$DOCKER_CHAIN" || rc=1
        fi
        remove_direct_forward_jumps "$IPT6" "$MODE6" || rc=1
    fi
    return "$rc"
}

# --- strict verify -----------------------------------------------------------
# health: ok | health: failed | health: idle. FAIL: missing iptables/ip6tables jump, empty set.
verify_chain_exact() { # bin fam chain
    local bin="$1" fam="$2" chain="$3" expected actual arc
    expected=$(chain_expected "$fam" "$chain")
    actual=$(chain_actual "$bin" "$chain"); arc=$?
    if [ "$arc" -eq 2 ]; then
        echo "FAIL: chain $chain cannot be read ($bin): xtables -S failed" >&2
        return 1
    fi
    if [ "$arc" -ne 0 ]; then
        echo "FAIL: chain $chain missing ($bin)" >&2
        return 1
    fi
    if [ "$actual" != "$expected" ]; then
        echo "FAIL: chain $chain rules differ from expected ($bin)" >&2
        diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 2>/dev/null || true
        return 1
    fi
    return 0
}

verify_family_rules() { # fam bin
    local fam="$1" bin="$2" rc=0
    verify_chain_exact "$bin" "$fam" "$IN_CHAIN" || rc=1
    verify_chain_exact "$bin" "$fam" "$OUT_CHAIN" || rc=1
    if [ "$BACKEND_LAYER" != "unsupported" ]; then
        verify_chain_exact "$bin" "$fam" "$DOCKER_CHAIN" || rc=1
    fi
    return "$rc"
}

# Чтение позиций jump'а. Отказ `-S` — это FAIL проверки, а не «правил нет»:
# иначе lock-ошибка превращалась в «jump отсутствует» и (в ensure) во второй jump.
# Позиции jump'а для verify. rc: 0 — прочитано (цепочки нет = пусто),
# 2 — цепочка чужого backend, 3 — отказ чтения.
_jump_read() { # bin chain target label -> позиции через пробел
    local p rc=0
    p=$(jump_positions "$1" "$2" "$3"); rc=$?
    case "$rc" in
        0) ;;
        2) return 2 ;;
        *) echo "FAIL: $4 jump cannot be read (xtables -S failed)" >&2
           return 3 ;;
    esac
    p=$(printf '%s' "$p" | tr '\n' ' ')
    printf '%s' "${p% }"
    return 0
}

# Наш jump: ровно одно вхождение и оно первое.
_jump_is_one() { # bin chain target label
    local p rc
    p=$(_jump_read "$1" "$2" "$3" "$4"); rc=$?
    [ "$rc" -eq 3 ] && return 1
    if [ "$rc" -eq 2 ]; then
        echo "FAIL: $4 chain belongs to another backend ($1), jump не виден" >&2
        return 1
    fi
    case "$p" in
        "")  echo "FAIL: $4 jump missing (expected exactly 1)" >&2; return 1 ;;
        1)   return 0 ;;
        *" "*) echo "FAIL: duplicate $4 jumps at $p (expected exactly 1)" >&2; return 1 ;;
        *)   echo "FAIL: $4 jump positions: $p (expected 1)" >&2; return 1 ;;
    esac
}

# Jump во внешнюю цепочку (FORWARD -> DOCKER-USER принадлежит Docker): он должен
# присутствовать и быть один; позицию задаёт Docker, наша её не переставляет.
_jump_present_once() { # bin chain target label
    local p rc
    p=$(_jump_read "$1" "$2" "$3" "$4"); rc=$?
    [ "$rc" -eq 3 ] && return 1
    if [ "$rc" -eq 2 ]; then
        echo "FAIL: $4 chain belongs to another backend ($1), jump не виден" >&2
        return 1
    fi
    case "$p" in
        "")  echo "FAIL: $4 jump missing (docker-owned jump must be present)" >&2; return 1 ;;
        *" "*) echo "FAIL: duplicate $4 jumps at $p (expected exactly 1)" >&2; return 1 ;;
        *)   return 0 ;;
    esac
}

_jump_is_none() { # bin chain target label
    local p rc
    p=$(_jump_read "$1" "$2" "$3" "$4"); rc=$?
    [ "$rc" -eq 3 ] && return 1
    # Цепочка другого backend: в этом backend'е jump'а нет — требование выполнено.
    [ "$rc" -eq 2 ] && return 0
    if [ -n "$p" ]; then
        echo "FAIL: $4 jump must be absent (found at $p)" >&2
        return 1
    fi
    return 0
}

# Второй реальный backend семейства (не тот же файл) или пусто.
_other_family_bin() { # $1=fam $2=selected
    local fam="$1" sel="$2" first second cand
    if [ "$fam" = "6" ]; then first=ip6tables; second=ip6tables-legacy
    else first=iptables; second=iptables-legacy; fi
    if [ "$sel" = "$first" ]; then cand="$second"; else cand="$first"; fi
    command -v "$cand" >/dev/null 2>&1 || return 0
    [ "$(_real_bin "$cand")" = "$(_real_bin "$sel")" ] && return 0
    printf '%s' "$cand"
}

# Jump в выбранном backend'е есть; если он же виден во втором реальном
# backend'е — это dual_backend_jump: сигнал для оператора, не FAIL (пакеты идут
# через выбранный backend).
_note_dual_backend() { # $1=bin $2=fam $3=chain $4=target
    local bin="$1" fam="$2" chain="$3" target="$4" other p
    other=$(_other_family_bin "$fam" "$bin")
    [ -n "$other" ] || return 0
    p=$(jump_positions "$other" "$chain" "$target") || return 0
    [ -n "$p" ] || return 0
    log "WARN dual_backend_jump $other $chain -> $target (позиции: $(printf '%s' "$p" | tr '\n' ','))"
    echo "WARN: dual_backend_jump $other $chain -> $target" >&2
    return 0
}

verify_topology() { # bin fam
    local bin="$1" fam="$2" rc=0 mode t
    _jump_is_one "$bin" INPUT "$IN_CHAIN" "$bin INPUT -> $IN_CHAIN" || rc=1
    _jump_is_one "$bin" OUTPUT "$OUT_CHAIN" "$bin OUTPUT -> $OUT_CHAIN" || rc=1

    if [ "$BACKEND_LAYER" = "unsupported" ]; then
        return "$rc"
    fi

    if [ "$fam" = "6" ]; then mode="$MODE6"; else mode="$MODE4"; fi
    if [ "$mode" = "docker" ]; then
        _jump_present_once "$bin" FORWARD DOCKER-USER "$bin FORWARD -> DOCKER-USER" || rc=1
        _jump_is_one "$bin" DOCKER-USER "$DOCKER_CHAIN" "$bin DOCKER-USER -> $DOCKER_CHAIN" || rc=1
        _jump_is_none "$bin" FORWARD "$DOCKER_CHAIN" "$bin FORWARD -> $DOCKER_CHAIN" || rc=1
        _note_dual_backend "$bin" "$fam" DOCKER-USER "$DOCKER_CHAIN"
    else
        _jump_is_one "$bin" FORWARD "$DOCKER_CHAIN" "$bin FORWARD -> $DOCKER_CHAIN" || rc=1
        _jump_is_none "$bin" FORWARD DOCKER-USER "$bin FORWARD -> DOCKER-USER" || rc=1
        _note_dual_backend "$bin" "$fam" FORWARD "$DOCKER_CHAIN"
    fi
    for t in "$IN_CHAIN" "$OUT_CHAIN"; do
        _jump_is_none "$bin" FORWARD "$t" "$bin FORWARD -> $t" || rc=1
    done
    return "$rc"
}

# Живые проверки правил и топологии (только чтение). Всё содержимое — в stdout/stderr,
# чтобы cmd_verify мог показать его только после последней попытки.
_verify_live_rules() { # $1=in6 $2=out6
    local in6="$1" out6="$2" rc=0
    verify_family_rules 4 "$IPT4" || rc=1
    if have6 && command -v "$IPT6" >/dev/null 2>&1 && [ "$in6" -gt 0 ] && [ "$out6" -gt 0 ]; then
        verify_family_rules 6 "$IPT6" || rc=1
    fi
    verify_topology "$IPT4" 4 || rc=1
    if have6 && command -v "$IPT6" >/dev/null 2>&1 && [ "$in6" -gt 0 ] && [ "$out6" -gt 0 ]; then
        verify_topology "$IPT6" 6 || rc=1
    fi
    return "$rc"
}

cmd_verify() {
    local fail=0 st bi bo idle in4 in6 out4 out6 vout attempt delay v6state=0 v6in v6out
    st=$(get_state)
    bi=$(flag_val block_in); bo=$(flag_val block_out)
    idle=0
    [ "$bi" = "off" ] && [ "$bo" = "off" ] && idle=1

    if ! detect_backend; then
        echo "FAIL: backend_$BACKEND_ERROR" >&2
        return 1
    fi

    if [ "$st" = "off" ]; then
        if [ "$BACKEND_LAYER" = "unsupported" ] && stale_docker_jumps >/dev/null 2>&1; then
            echo "FAIL: docker_nft_backend_stale_jump" >&2
            return 1
        fi
        verify_clean || return 1
        # Контур выключен и jump'ы чисты: текущей причины для last_error нет.
        refresh_last_error 0
        echo "OK: state=off, RKN jumps are clean"
        return 0
    fi
    if [ "$st" != "on" ]; then
        echo "FAIL: state=$st (expected on|off)" >&2
        fail=1
    fi

    in4=$(set_count "$IN_SET4"); in6=$(set_members "$IN_SET6")
    out4=$(set_count "$OUT_SET4"); out6=$(set_members "$OUT_SET6")
    # Числа для проверки топологии: нечитаемый набор не должен ломать арифметику.
    [ -n "$in6" ] || in6=0
    [ -n "$out6" ] || out6=0
    if [ "$in4" -le 0 ]; then echo "FAIL: $IN_SET4 is empty" >&2; fail=1; fi
    if [ "$out4" -le 0 ]; then echo "FAIL: $OUT_SET4 is empty" >&2; fail=1; fi
    # IPv6: пустота решается ТОЛЬКО по фактическому содержимому наборов
    # (ipset list). Нечитаемый набор — это «неизвестно», а не «пусто»: иначе
    # отказ ipset даёт ложный WARN и залипающий last_error при v6=5/13.
    # Пустые наборы не блокируют v4 и не валят on, но health при этом failed.
    if have6; then
        set_emptiness "$IN_SET6"; v6in=$?
        set_emptiness "$OUT_SET6"; v6out=$?
        if [ "$v6in" -eq 0 ] || [ "$v6out" -eq 0 ]; then
            v6state=1
            echo "WARN: v6 sets are empty while IPv6 is present (have6): v6 traffic is not filtered" >&2
            set_last_error "v6 sets empty, lists update required (IPv6 present, v6 traffic is not filtered)"
        elif [ "$v6in" -eq 2 ] || [ "$v6out" -eq 2 ]; then
            v6state=2
            echo "WARN: v6 sets cannot be read (ipset list failed): v6 filtering state is unknown" >&2
        fi
    fi

    # Допуск на пересборку: контур применяет цепочки атомарно, но чужой reconcile
    # (другой экземпляр, ensure-таймер) может идти прямо сейчас. Расхождение
    # перепроверяем до 3 раз с паузой 1 с (RKN_VERIFY_DELAY=0 отключает паузу),
    # и только потом отдаём FAIL с конкретной цепочкой и расхождением строк.
    delay="${RKN_VERIFY_DELAY:-1}"
    attempt=1
    while :; do
        if vout=$(_verify_live_rules "$in6" "$out6" 2>&1); then
            # WARN (например, dual_backend_jump) не скрываем и при успехе.
            if [ -n "$vout" ]; then
                printf '%s\n' "$vout" | grep '^WARN' >&2 || true
            fi
            break
        fi
        if [ "$attempt" -ge 3 ]; then
            printf '%s\n' "$vout" >&2
            fail=1
            break
        fi
        log "VERIFY-RETRY $attempt/3: цепочки пересобираются, повтор сравнения через ${delay}s"
        case "$delay" in
            ''|*[!0-9]*) sleep 1 ;;
            *) [ "$delay" -eq 0 ] || sleep "$delay" ;;
        esac
        attempt=$((attempt+1))
    done

    if ipset list -n 2>/dev/null | grep -q '^rkn_allow'; then
        echo "FAIL: stale rkn_allow* ipset sets" >&2; fail=1
    fi
    for b in $(all_ipt_bins); do
        if xt "$b" -S 2>/dev/null | grep -q 'rkn_allow'; then
            echo "FAIL: stale rkn_allow* rules in $b" >&2
            fail=1
        fi
    done

    if [ "$BACKEND_LAYER" = "unsupported" ]; then
        if stale_docker_jumps >/dev/null 2>&1; then
            echo "FAIL: docker_nft_backend_stale_jump" >&2
            fail=1
        fi
        if [ "${RKN_DOCKER_ENFORCEMENT:-auto}" != "disabled" ]; then
            echo "FAIL: docker_nft_backend_unsupported (set RKN_DOCKER_ENFORCEMENT=disabled for host-only)" >&2
            fail=1
        else
            echo "WARN: docker_nft_backend_unsupported, host-only mode allowed by config" >&2
        fi
    fi

    if [ "$fail" -eq 0 ]; then
        # Проверка прошла: снимаем last_error, если текущей причины больше нет
        # (при пустых v6-наборах причина остаётся и текст сохраняется).
        refresh_last_error "$v6state"
        if [ "$idle" -eq 1 ]; then
            echo "OK: RKN block idle (block_in/block_out off, topology intact)"
        else
            echo "OK: RKN block active (in4=$in4 out4=$out4)"
        fi
        return 0
    fi
    return 1
}
# --- status ------------------------------------------------------------------
cmd_status() {
    local st bi bo in4 in6 out4 out6 fw lists tele denf mode ustatus health v6unknown=0 s6i s6o
    load_config 2>/dev/null || true
    st=$(get_state)
    bi=$(flag_val block_in); bo=$(flag_val block_out)
    in4=$(set_count "$IN_SET4"); in6=$(set_members "$IN_SET6")
    out4=$(set_count "$OUT_SET4"); out6=$(set_members "$OUT_SET6")
    [ -n "$in6" ] || in6=0
    [ -n "$out6" ] || out6=0

    detect_backend >/dev/null 2>&1 || true

    if [ "$st" = "off" ]; then
        fw=idle
    elif [ "$bi" = "off" ] && [ "$bo" = "off" ]; then
        if cmd_verify >/dev/null 2>&1; then fw=idle; else fw=failed; fi
    else
        if cmd_verify >/dev/null 2>&1; then fw=ok; else fw=failed; fi
    fi

    if [ "$in4" -le 0 ] || [ "$out4" -le 0 ]; then
        lists=missing
    elif have6; then
        # degraded — только если набор ФАКТИЧЕСКИ пуст. Нечитаемый набор
        # (ipset list failed) — неизвестность, а не «пусто».
        set_emptiness "$IN_SET6"; s6i=$?
        set_emptiness "$OUT_SET6"; s6o=$?
        if [ "$s6i" -eq 0 ] || [ "$s6o" -eq 0 ]; then
            lists=degraded
        elif [ "$s6i" -eq 2 ] || [ "$s6o" -eq 2 ]; then
            lists=ok
            v6unknown=1
        else
            lists=ok
        fi
    else
        lists=ok
    fi

    if ! log_flag log_in && ! log_flag log_out; then
        tele=unknown
    elif [ ! -f "$CONF_DIR/nets.map" ] || [ ! -f "$CONF_DIR/last_update" ]; then
        tele=degraded
    else
        local ts now
        ts=$(date -u -d "$(cat "$CONF_DIR/last_update" 2>/dev/null)" +%s 2>/dev/null || echo 0)
        now=$(date -u +%s 2>/dev/null || echo 0)
        if [ "$ts" -gt 0 ] && [ $((now - ts)) -le $((7 * 86400)) ]; then tele=ok; else tele=degraded; fi
    fi

    if [ "${RKN_DOCKER_ENFORCEMENT:-auto}" = "disabled" ]; then
        denf=disabled
    elif [ "$BACKEND_LAYER" = "unsupported" ]; then
        denf=unsupported
    elif [ "$BACKEND_LAYER" = "iptables" ]; then
        if [ "$MODE4" = "docker" ]; then
            [ -n "$(jump_positions "$IPT4" DOCKER-USER "$DOCKER_CHAIN" 2>/dev/null)" ] && denf=ok || denf=unknown
        else
            [ -n "$(jump_positions "$IPT4" FORWARD "$DOCKER_CHAIN" 2>/dev/null)" ] && denf=ok || denf=unknown
        fi
    elif [ "$BACKEND_LAYER" = "absent" ]; then
        denf=ok
    else
        denf=unknown
    fi
    mode=$(mode_combined)

    ustatus=$(cat "$UPDATE_STATUS_FILE" 2>/dev/null || echo ok)
    case "$ustatus" in ok|partial|failed) ;; *) ustatus=ok ;; esac

    if [ "$st" = "off" ]; then
        # После неудачного on/set state может остаться off, но health обязан
        # показывать провал, а не «idle» (будто контур выключили вручную).
        if [ -n "$(cat "$LAST_ERROR_FILE" 2>/dev/null || true)" ]; then
            health=failed
        else
            health=idle
        fi
    elif [ "$bi" = "off" ] && [ "$bo" = "off" ]; then
        if [ "$fw" = "idle" ]; then health=idle; else health=failed; fi
    elif [ "$fw" = "ok" ] && [ "$lists" = "ok" ] \
            && [ "$denf" != "unsupported" ] && [ "$denf" != "unknown" ]; then
        health=ok
    else
        health=failed
    fi

    # Панель парсит anchored `^health:`; порядок строк нужен только для
    # читаемости вывода (компонентные `*_health` не перехватывают общий health).
    echo "rkn_extra_block: $st"
    echo "  state: $st"
    echo "  health: $health"
    echo "  firewall_health: $fw"
    echo "  lists_health: $lists"
    [ "$lists" = "degraded" ] && \
        echo "  lists_reason: v6 sets empty (IPv6 present, v6 traffic is not filtered)"
    [ "$v6unknown" = "1" ] && \
        echo "  lists_reason: v6 sets cannot be read (ipset list failed); state unknown"
    if [ -s "$CONF_DIR/cold_start_partial" ]; then
        echo "  cold_start: partial (families: $(tr '\n' ',' < "$CONF_DIR/cold_start_partial" | sed 's/,$//'))"
    else
        echo "  cold_start: ok"
    fi
    echo "  telemetry_health: $tele"
    echo "  docker_layer: $BACKEND_LAYER"
    echo "  docker_enforcement: $denf"
    echo "  mode: $mode"
    echo "  mode_reason: $(mode_reason)"
    echo "  update_status: $ustatus"
    echo "  telemetry_epoch: v5"
    echo "  входящие (РКН, DROP NEW):  v4=$in4 сетей  v6=$in6 сетей"
    echo "  исходящие (VK/Max, REJECT): v4=$out4 сетей  v6=$out6 сетей"
    flags_line | sed 's/^/  /'
    echo "  last_update: $(cat "$CONF_DIR/last_update" 2>/dev/null || echo '—')"
    if xt "$IPT4" -C INPUT -j "$IN_CHAIN" 2>/dev/null; then
        echo "  правила: iptables INPUT/OUTPUT/FORWARD — вешаются"
    else
        echo "  правила: СНЯТЫ (блокировка неактивна)"
    fi
    have6 && xt "$IPT6" -C INPUT -j "$IN_CHAIN" 2>/dev/null && echo "  правила v6: вешаются"
    echo "  boot_restore: $(boot_restore_state)"
    if unit_has_install; then echo "  unit: ok"; else echo "  unit: legacy"; fi

    if [ "$BACKEND_LAYER" = "unsupported" ]; then
        if stale_docker_jumps >/dev/null 2>&1; then
            echo "  warning: docker_nft_backend_stale_jump"
        fi
        if [ "${RKN_DOCKER_ENFORCEMENT:-auto}" = "disabled" ]; then
            echo "  warning: docker_enforcement_disabled (host-only, docker traffic is not blocked)"
        else
            echo "  warning: docker_nft_backend_unsupported (docker traffic is not enforced)"
        fi
    fi
    if [ -s "$LAST_ERROR_FILE" ]; then
        echo "  last_error: $(head -n1 "$LAST_ERROR_FILE" 2>/dev/null)"
    fi
    if [ -f "$ENSURE_STATUS_FILE" ]; then
        echo "  ensure: $(head -n1 "$ENSURE_STATUS_FILE" 2>/dev/null)"
    fi
    return 0
}

# enabled = systemd will run `boot` after a reboot. Older installs shipped a
# unit without [Install] (systemctl is-enabled -> static), so their rules were
# silently not restored after reboot even though the lists stayed intact.
boot_restore_state() {
    local en
    en=$(systemctl is-enabled rkn-extra-block.service 2>/dev/null || true)
    case "$en" in
        enabled|enabled-runtime) echo enabled ;;
        disabled|masked|masked-runtime) echo disabled ;;
        *) echo unknown ;;
    esac
}

unit_has_install() {
    [ -f "$UNIT_SERVICE" ] && grep -qs '^\[Install\]' "$UNIT_SERVICE"
}

cmd_status_short() {
    echo "  in4=$(set_count "$IN_SET4") in6=$(set_count "$IN_SET6") out4=$(set_count "$OUT_SET4") out6=$(set_count "$OUT_SET6")"
}
# --- update (download + atomic swap + cache manifest) ------------------------
# Разделено с cmd_update, чтобы on/boot не вызывали update рекурсивно.
download_and_swap_lists() {
    load_config
    ensure_deps
    mkdir -p "$CONF_DIR" 2>/dev/null || true
    local failed=0 partial=0
    UPDATE_PARTIAL=0
    RKN_UPDATE_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    export RKN_UPDATE_TS

    swap_list "$URL_IN4" "$IN_SET4" inet || failed=1
    swap_list "$URL_OUT4" "$OUT_SET4" inet || failed=1
    if have6; then
        [ -n "${URL_IN6:-}" ] && { swap_list "$URL_IN6" "$IN_SET6" inet6 || partial=1; }
        [ -n "${URL_OUT6:-}" ] && { swap_list "$URL_OUT6" "$OUT_SET6" inet6 || partial=1; }
    else
        log "SKIP $IN_SET6/$OUT_SET6: на хосте нет IPv6"
    fi
    if ! build_map "$URL_MAP" "$CONF_DIR/nets.map"; then
        partial=1
    fi

    if [ "$failed" -ne 0 ]; then
        echo failed > "$UPDATE_STATUS_FILE" 2>/dev/null || true
        log "UPDATE-FAIL: обязательный список не обновлён, last_update не меняется"
        echo "ERROR: C24Be lists were not updated (old sets kept). Check the server's access to raw.githubusercontent.com." >&2
        return 1
    fi
    if [ "$partial" -ne 0 ]; then
        UPDATE_PARTIAL=1
        echo partial > "$UPDATE_STATUS_FILE" 2>/dev/null || true
        log "UPDATE-WARN: часть списков/карта не обновлены, last_update не меняется"
        # v4 мог обновиться: on/boot могут продолжить, update вернёт nonzero.
        return 0
    fi
    if ! cache_write; then
        echo failed > "$UPDATE_STATUS_FILE" 2>/dev/null || true
        log "UPDATE-FAIL: не удалось записать manifest/кэш"
        return 1
    fi
    echo "$RKN_UPDATE_TS" > "$CONF_DIR/last_update"
    echo ok > "$UPDATE_STATUS_FILE" 2>/dev/null || true
    log "UPDATE-OK"
    return 0
}

cmd_update() {
    local rc=0
    download_and_swap_lists || rc=$?
    if [ "${UPDATE_PARTIAL:-0}" = "1" ]; then rc=1; fi
    if [ "$(get_state)" = "on" ] && [ "$rc" -eq 0 ]; then
        if ! apply_topology; then
            echo failed > "$UPDATE_STATUS_FILE" 2>/dev/null || true
            set_last_error "update: topology"
            log "UPDATE-FAIL: topology after update"
            return 1
        fi
        if ! cmd_verify; then
            echo failed > "$UPDATE_STATUS_FILE" 2>/dev/null || true
            set_last_error "update: verify"
            log "UPDATE-FAIL: verify after update"
            return 1
        fi
    fi
    return "$rc"
}

# --- boot --------------------------------------------------------------------
cmd_boot() {
    load_config
    ensure_deps_restore
    local st rrc=0
    st=$(get_state)
    restore_cache || rrc=$?

    if [ "$st" = "off" ]; then
        if ! remove_all_jumps; then
            log "BOOT-FAIL: jumps could not be removed (state off)"
            return 1
        fi
        if ! verify_clean; then
            log "BOOT-FAIL: jumps remain (state off)"
            return 1
        fi
        # state=off достигнут; сеть — только после этого, ошибка update не валит boot
        download_and_swap_lists >/dev/null 2>&1 || log "BOOT: update failed, state off kept"
        [ "${UPDATE_PARTIAL:-0}" = "1" ] && log "BOOT: update partial, state off kept"
        log "BOOT: OFF (rules off)"
        return 0
    fi

    if [ "$rrc" -ne 0 ] || [ "$(set_count "$IN_SET4")" -le 0 ] || [ "$(set_count "$OUT_SET4")" -le 0 ]; then
        log "BOOT: кэш отсутствует/неполный — пробую скачать списки"
        if ! download_and_swap_lists; then
            set_last_error "boot: lists unavailable"
            log "BOOT-FAIL: firewall cannot be raised"
            return 1
        fi
        [ "${UPDATE_PARTIAL:-0}" = "1" ] && log "BOOT-WARN: update partial (v6/map), продолжаю на v4"
    fi

    if ! apply_topology; then
        set_last_error "boot: topology"
        log "BOOT-FAIL: topology"
        return 1
    fi
    if ! cmd_verify; then
        set_last_error "boot: verify"
        log "BOOT-FAIL: verification failed"
        return 1
    fi

    # Firewall уже поднят из кэша; только теперь сеть.
    download_and_swap_lists || log "BOOT-WARN: update failed, firewall is up"
    [ "${UPDATE_PARTIAL:-0}" = "1" ] && log "BOOT-WARN: update partial (v6/map), firewall is up"
    if ! cmd_verify; then
        set_last_error "boot: verify after update"
        log "BOOT-FAIL: verification after update"
        return 1
    fi
    log "BOOT: ON restored"
    return 0
}

# --- baseline / lifecycle ----------------------------------------------------
save_baseline() {
    mkdir -p "$CONF_DIR" 2>/dev/null || true
    local tmp="$BASELINE_FILE.tmp" spec chain target p bin
    {
        echo "BASELINE_BIN4=$IPT4"
        echo "BASELINE_BIN6=$IPT6"
        echo "BASELINE_LAYER=$BACKEND_LAYER"
        echo "BASELINE_MODE4=$MODE4"
        echo "BASELINE_MODE6=$MODE6"
        echo "BASELINE_STATE=$(get_state)"
        echo "BASELINE_BLOCK_IN=$(flag_val block_in)"
        echo "BASELINE_BLOCK_OUT=$(flag_val block_out)"
        echo "BASELINE_LOG_IN=$(flag_val log_in)"
        echo "BASELINE_LOG_OUT=$(flag_val log_out)"
        for spec in "INPUT:$IN_CHAIN" "OUTPUT:$OUT_CHAIN" "FORWARD:$DOCKER_CHAIN" \
                    "FORWARD:$IN_CHAIN" "FORWARD:$OUT_CHAIN" "DOCKER-USER:$DOCKER_CHAIN"; do
            chain="${spec%%:*}"; target="${spec#*:}"
            for bin in "$IPT4" "$IPT6"; do
                command -v "$bin" >/dev/null 2>&1 || continue
                p=$(jump_positions "$bin" "$chain" "$target") || continue
                p=$(printf '%s\n' "$p" | head -n1)
                [ -n "$p" ] && echo "BASELINE_JUMP=$bin:$chain:$target:$p"
            done
        done
    } > "$tmp" 2>/dev/null
    mv -f "$tmp" "$BASELINE_FILE" 2>/dev/null
}

# Сходимся к записанному baseline. Если он несовместим с текущим backend —
# возвращаем 1, вызывающий делает безопасный off (только без живых jumps).
restore_baseline() {
    [ -f "$BASELINE_FILE" ] || return 1
    # shellcheck disable=SC1090
    . "$BASELINE_FILE"
    [ "${BASELINE_LAYER:-}" = "$BACKEND_LAYER" ] || return 1
    command -v "${BASELINE_BIN4:-iptables}" >/dev/null 2>&1 || return 1
    if [ "${BASELINE_MODE4:-forward}" = "docker" ] &&             ! xt "${BASELINE_BIN4:-iptables}" -S DOCKER-USER >/dev/null 2>&1; then
        return 1
    fi

    remove_all_jumps || return 1
    # Снять возможные прыжки и в том бинаре, которым снимали baseline.
    local bb4="${BASELINE_BIN4:-$IPT4}" bb6="${BASELINE_BIN6:-$IPT6}"
    remove_targets "$bb4" INPUT "$IN_CHAIN" 2>/dev/null || true
    remove_targets "$bb4" OUTPUT "$OUT_CHAIN" 2>/dev/null || true
    remove_targets "$bb4" FORWARD "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN" 2>/dev/null || true
    remove_targets "$bb4" DOCKER-USER "$DOCKER_CHAIN" 2>/dev/null || true
    if command -v "$bb6" >/dev/null 2>&1; then
        remove_targets "$bb6" INPUT "$IN_CHAIN" 2>/dev/null || true
        remove_targets "$bb6" OUTPUT "$OUT_CHAIN" 2>/dev/null || true
        remove_targets "$bb6" FORWARD "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN" 2>/dev/null || true
        remove_targets "$bb6" DOCKER-USER "$DOCKER_CHAIN" 2>/dev/null || true
    fi

    if ! grep '^BASELINE_JUMP=' "$BASELINE_FILE" | while IFS='=' read -r _ spec; do
            IFS=':' read -r b c tg p <<< "$spec"
            command -v "$b" >/dev/null 2>&1 || continue
            xt "$b" -C "$c" -j "$tg" 2>/dev/null && continue
            xt "$b" -I "$c" "$p" -j "$tg" 2>>"$LOG_FILE" || exit 1
        done; then
        return 1
    fi

    mkdir -p "$CONF_DIR" 2>/dev/null || true
    echo "${BASELINE_BLOCK_IN:-on}" > "$CONF_DIR/block_in"
    echo "${BASELINE_BLOCK_OUT:-on}" > "$CONF_DIR/block_out"
    echo "${BASELINE_LOG_IN:-on}" > "$CONF_DIR/log_in"
    echo "${BASELINE_LOG_OUT:-on}" > "$CONF_DIR/log_out"
    set_state "${BASELINE_STATE:-off}"
    return 0
}

fail_lifecycle() { # $1=message [$2=semantic|transient]
    local msg="$1" kind="${2:-transient}" st was_on=0
    st=$(get_state)
    [ "$st" = "on" ] && was_on=1
    log "FAIL: $msg ($kind)"
    echo "ERROR: $msg" >&2
    set_last_error "$msg"
    # Перечитать фактическую топологию: docker мог перезапуститься между шагами.
    detect_backend >/dev/null 2>&1 || true

    if [ "$kind" = "transient" ] && [ "$was_on" -eq 1 ]; then
        # Транзиентный сбой (lock, окно пересборки, rc restore) на уже включённом
        # контуре: состояние и jump'ы не трогаем — снимать блокировку из-за
        # гонки нельзя (это fail-open). health станет failed через verify.
        log "STATE-KEPT: transient failure, state=on и jump'ы сохранены"
        echo "rkn-extra-block: состояние on сохранено, ошибка записана (health: failed)" >&2
        return 1
    fi

    # Дошли сюда: либо семантическая невозможность, либо включение с нуля.
    if restore_baseline; then
        log "BASELINE-RESTORED"
        echo "rkn-extra-block: откат к baseline выполнен" >&2
    elif remove_all_jumps && verify_clean >/dev/null 2>&1; then
        set_state off
        log "SAFE-OFF: baseline несовместим, jumps сняты, state=off"
    else
        log "SAFE-OFF-FAIL: jumps остались, state не меняю"
    fi
    return 1
}

cmd_on() {
    load_config
    ensure_deps
    if ! detect_backend; then
        set_last_error "backend_$BACKEND_ERROR"
        echo "ERROR: firewall backend: $BACKEND_ERROR" >&2
        return 1
    fi
    save_baseline

    create_set "$IN_SET4" inet
    create_set "$OUT_SET4" inet
    if have6; then create_set "$IN_SET6" inet6; create_set "$OUT_SET6" inet6; fi

    if [ "$(set_count "$IN_SET4")" -lt 1 ] || [ "$(set_count "$OUT_SET4")" -lt 1 ]; then
        if ! download_and_swap_lists; then
            fail_lifecycle "cannot enable: C24Be lists are empty; check server access to raw.githubusercontent.com" semantic
            return 1
        fi
    fi

    if ! apply_topology; then
        fail_lifecycle "cannot enable: failed to rebuild firewall topology (see $LOG_FILE)"
        return 1
    fi
    set_state on
    if ! cmd_verify; then
        fail_lifecycle "cannot enable: verification failed (lists or firewall rules are not active)"
        return 1
    fi
    # verify мог записать текущую причину (v6-наборы пусты) — её не затираем.
    refresh_last_error "$(v6_state)"
    log "ON"
    echo "rkn-extra-block: ON"
    cmd_status_short
    return 0
}

cmd_off() {
    load_config
    if ! detect_backend; then
        echo "ERROR: firewall backend: $BACKEND_ERROR" >&2
        set_last_error "off: backend_$BACKEND_ERROR"
        return 1
    fi
    if ! remove_all_jumps; then
        set_last_error "off: jumps could not be removed"
        log "OFF-FAIL: some jumps could not be removed"
        echo "ERROR: could not remove all RKN jumps" >&2
        return 1
    fi
    if ! verify_clean; then
        set_last_error "off: jumps remain"
        log "OFF-FAIL: jumps are still present"
        echo "ERROR: could not remove all RKN jumps" >&2
        return 1
    fi
    set_state off
    set_last_error ""
    log "OFF"
    echo "rkn-extra-block: OFF (наборы ipset сохранены, повторное включение мгновенное)"
    return 0
}
# --- log / set flags ---------------------------------------------------------
cmd_log() {
    local mode="${1:-status}"
    load_config
    case "$mode" in
        on|off)
            ensure_deps
            if ! detect_backend; then
                echo "ERROR: firewall backend: $BACKEND_ERROR" >&2
                set_last_error "log: backend_$BACKEND_ERROR"
                return 1
            fi
            save_baseline
            mkdir -p "$CONF_DIR" 2>/dev/null || true
            if [ "$mode" = "on" ]; then
                echo on > "$LOG_STATE_FILE"
                echo on > "$CONF_DIR/log_in"
                echo on > "$CONF_DIR/log_out"
            else
                echo off > "$LOG_STATE_FILE"
                echo off > "$CONF_DIR/log_in"
                echo off > "$CONF_DIR/log_out"
            fi
            if ! build_chains; then
                fail_lifecycle "log: chains could not be rebuilt"
                return 1
            fi
            if [ "$(get_state)" = "on" ]; then
                if ! apply_topology || ! cmd_verify >/dev/null 2>&1; then
                    fail_lifecycle "log: logging change was not applied"
                    return 1
                fi
            fi
            # v6-пустота, которую записал verify, — текущая причина: не затираем.
            refresh_last_error "$(v6_state)"
            if [ "$mode" = "on" ]; then
                log "LOGGING ON"
                echo "Журналирование ВКЛ — срабатывания: journalctl -k -g RKN_EXTRA (лимит 10/мин)"
            else
                log "LOGGING OFF"
                echo "Журналирование ВЫКЛ"
            fi
            ;;
        status|*)
            echo "rkn_extra_block logging: log_in=$(flag_val log_in) log_out=$(flag_val log_out)"
            ;;
    esac
    return 0
}

# Раздельные флаги направлений: rkn-extra-block set block_in=on log_out=off ...
cmd_set() {
    [ "$#" -ge 1 ] || die "set: укажите пары вида block_in=on (флаги: block_in block_out log_in log_out)"
    load_config
    ensure_deps
    if ! detect_backend; then
        echo "ERROR: firewall backend: $BACKEND_ERROR" >&2
        set_last_error "set: backend_$BACKEND_ERROR"
        return 1
    fi
    save_baseline

    local pair name val
    for pair in "$@"; do
        case "$pair" in
            block_in=on|block_in=off|block_out=on|block_out=off|log_in=on|log_in=off|log_out=on|log_out=off)
                name="${pair%%=*}"; val="${pair#*=}"
                mkdir -p "$CONF_DIR" 2>/dev/null || true
                echo "$val" > "$CONF_DIR/$name"
                ;;
            *) die "set: неизвестная пара '$pair' (нужно block_in|block_out|log_in|log_out = on|off)" ;;
        esac
    done
    if ! build_chains; then
        fail_lifecycle "set: flags were saved but chains could not be rebuilt"
        return 1
    fi
    if [ "$(get_state)" = "on" ]; then
        if ! apply_topology || ! cmd_verify >/dev/null 2>&1; then
            fail_lifecycle "set: flags were saved but rules are not active"
            return 1
        fi
    fi
    refresh_last_error "$(v6_state)"
    log "SET: $*"
    flags_line
    return 0
}

# --- reconcile (rkn-extra-block-ensure.timer) --------------------------------
# Без сети и без списков. Всегда rc=0; ошибка — в лог и status-файл.
lock_try() {
    exec 9>"$LOCK_FILE" || return 1
    flock -n 9 || return 1
}

# Быстрый путь ensure-jumps: обычный docker-режим iptables, когда DOCKER-USER
# уже виден в iptables и наши jump'ы/цепочки на месте. Тогда backend
# определяется без обращения к Docker API/CLI; при любом сомнении возвращаем 1
# и идём обычным detect_backend (один Docker-зонд).
_fast_backend_from_rules() {
    _docker_cache_fresh_iptables || return 1
    BACKEND_LAYER="iptables"
    BACKEND_ERROR=""
    DOCKER_DRIVER=""
    MODE4="forward"; MODE6="forward"
    DOCKER_USER4=0; DOCKER_USER6=0
    IPT4="iptables"; IPT6="ip6tables"
    MODE_CAUSE4="forward"; MODE_CAUSE6="no IPv6"
    SEL_CAUSE="select_failed"
    _select_family 4 || return 1
    [ "$DOCKER_USER4" = "1" ] || return 1
    xt "$IPT4" -C FORWARD -j DOCKER-USER >/dev/null 2>&1 || return 1
    xt "$IPT4" -C INPUT -j "$IN_CHAIN" >/dev/null 2>&1 || return 1
    xt "$IPT4" -C OUTPUT -j "$OUT_CHAIN" >/dev/null 2>&1 || return 1
    xt "$IPT4" -C DOCKER-USER -j "$DOCKER_CHAIN" >/dev/null 2>&1 || return 1
    MODE4="docker"; MODE_CAUSE4="$SEL_CAUSE"
    if have6 && command -v ip6tables >/dev/null 2>&1; then
        _select_family 6 || return 1
        MODE6=$([ "$DOCKER_USER6" = "1" ] && echo docker || echo forward)
        MODE_CAUSE6="$SEL_CAUSE"
        xt "$IPT6" -C INPUT -j "$IN_CHAIN" >/dev/null 2>&1 || return 1
        xt "$IPT6" -C OUTPUT -j "$OUT_CHAIN" >/dev/null 2>&1 || return 1
        if [ "$MODE6" = "docker" ]; then
            xt "$IPT6" -C FORWARD -j DOCKER-USER >/dev/null 2>&1 || return 1
            xt "$IPT6" -C DOCKER-USER -j "$DOCKER_CHAIN" >/dev/null 2>&1 || return 1
        else
            xt "$IPT6" -C FORWARD -j "$DOCKER_CHAIN" >/dev/null 2>&1 || return 1
        fi
    fi
    _DOCKER_PROBE_DONE=1
    _DOCKER_PROBE_LAYER="iptables"
    _DOCKER_PROBE_RAW=""
    return 0
}

cmd_ensure_jumps() {
    load_config
    local msg=ok st ready=0
    st=$(get_state)
    if [ "$st" = "on" ]; then
        if _fast_backend_from_rules; then
            ready=1
        elif detect_backend; then
            ready=1
        else
            msg="backend_$BACKEND_ERROR"
        fi
        if [ "$ready" -eq 1 ]; then
            if [ "$(set_count "$IN_SET4")" -lt 1 ] || [ "$(set_count "$OUT_SET4")" -lt 1 ]; then
                msg=lists_missing
            elif ! build_chains; then
                msg=chains_failed
            elif ! apply_topology --no-build; then
                msg=topology_failed
            elif ! cmd_verify >/dev/null 2>&1; then
                msg=verify_failed
            fi
        fi
    else
        # state=off: чистим по всем доступным iptables-бинарям, Docker-зонд
        # не нужен (на отключённом хосте это убирает поминутный вызов Docker).
        IPT4="iptables"; IPT6="ip6tables"
        if ! remove_all_jumps; then
            msg=clean_failed
        elif ! verify_clean >/dev/null 2>&1; then
            msg=dirty
        fi
    fi
    printf '%s rc=0 %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" > "$ENSURE_STATUS_FILE" 2>/dev/null || true
    # Для выключенного и чистого контура текущей причины нет: снимаем залипший
    # last_error (при state=on это уже сделал cmd_verify по фактическим наборам).
    if [ "$msg" = "ok" ] && [ "$st" != "on" ]; then
        refresh_last_error 0
    fi
    [ "$msg" = "ok" ] || log "ENSURE: $msg"
    return 0
}

# --- retrospective scan ------------------------------------------------------
cmd_scan() {
    command -v python3 &>/dev/null || die "нужен python3"
    local files=("$@")
    [ "${#files[@]}" -eq 0 ] && files=(/var/log/nginx/access.log /var/log/auth.log)
    IN_SET4="$IN_SET4" OUT_SET4="$OUT_SET4" python3 - "${files[@]}" << 'PYEOF'
import collections, gzip, ipaddress, os, re, subprocess, sys

in_set = os.environ["IN_SET4"]; out_set = os.environ["OUT_SET4"]
out = subprocess.run(["ipset", "save"], capture_output=True, text=True).stdout
nets = []
for line in out.splitlines():
    parts = line.split()
    if len(parts) >= 3 and parts[0] == "add" and parts[1] in (in_set, out_set):
        try:
            nets.append(ipaddress.ip_network(parts[2]))
        except ValueError:
            pass
by_first = collections.defaultdict(list)
for n in nets:
    by_first[n.network_address.packed[0] if n.version == 4 else 0].append(n)

ip_re = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
hits = collections.Counter()
samples = {}
total = matched = 0
for path in sys.argv[1:]:
    paths = [path]
    if path.endswith("*"):
        import glob
        paths = sorted(glob.glob(path))
    for p in paths:
        if not os.path.exists(p):
            continue
        opener = gzip.open if p.endswith(".gz") else open
        try:
            with opener(p, "rt", errors="replace") as fh:
                for line in fh:
                    total += 1
                    m = ip_re.search(line)
                    if not m:
                        continue
                    try:
                        ip = ipaddress.ip_address(m.group(1))
                    except ValueError:
                        continue
                    for n in by_first.get(ip.packed[0], ()):
                        if ip in n:
                            matched += 1
                            hits[str(ip)] += 1
                            samples.setdefault(str(ip), line.rstrip())
                            break
        except OSError as e:
            print(f"пропуск {p}: {e}", file=sys.stderr)

print(f"просканировано строк: {total}, совпадений с сетями РКН/VK: {matched}")
if not hits:
    print("обращений из заблокированных сетей в указанных логах не найдено")
else:
    print("топ IP:")
    for ip, cnt in hits.most_common(20):
        print(f"  {ip:15s} {cnt:6d}   {samples[ip][:160]}")
PYEOF
}

cmd_clearscans() {
    : > "$SCAN_LOG"
    mkdir -p "$CONF_DIR" 2>/dev/null || true
    date -u +%Y-%m-%dT%H:%M:%SZ > "$CONF_DIR/scanlog.since"
    log "CLEAR: журнал сканирований обнулён, горизонт сбора перенесён на сейчас"
    echo "журнал сканирований обнулён (старое из kernel-журнала повторно подхвачено не будет)"
}
# --- units -------------------------------------------------------------------
# Единый источник юнитов: heredoc-копии совпадают с
# scripts/rknblock/rkn-extra-block.{service,timer} и
# rkn-extra-block-ensure.{service,timer}; менять их нужно вместе.
ensure_logrotate() {
    local target="${LOGROTATE_FILE:-/etc/logrotate.d/rkn-extra-block}" tmp
    mkdir -p "$(dirname "$target")" 2>/dev/null || return 1
    tmp="${target}.tmp.$$"
    cat > "$tmp" <<'EOF'
/var/log/rkn-extra-block.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
    if [ -f "$target" ] && cmp -s "$tmp" "$target"; then
        rm -f "$tmp" 2>/dev/null || true
        return 0
    fi
    if [ -f "$target" ]; then
        cp -a "$target" "$target.bak.$(date +%Y%m%d-%H%M%S)" 2>/dev/null || {
            rm -f "$tmp" 2>/dev/null || true
            return 1
        }
    fi
    mv -f "$tmp" "$target" || {
        rm -f "$tmp" 2>/dev/null || true
        return 1
    }
    chmod 0644 "$target" 2>/dev/null || true
    return 0
}

write_units() {
    local dir dropdir after
    dir=$(dirname "$UNIT_SERVICE")
    mkdir -p "$dir" 2>/dev/null || return 1

    cat > "$UNIT_SERVICE.tmp" <<'EOF'
[Unit]
Description=RKN extra block (C24Be lists): boot restore + daily list update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rkn-extra-block boot

[Install]
WantedBy=multi-user.target
EOF
    mv -f "$UNIT_SERVICE.tmp" "$UNIT_SERVICE" || return 1
    chmod 0644 "$UNIT_SERVICE" 2>/dev/null || true

    cat > "$UNIT_TIMER.tmp" <<'EOF'
[Unit]
Description=Daily RKN extra block list update (C24Be/AS_Network_List)

[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true
Unit=rkn-extra-block.service

[Install]
WantedBy=timers.target
EOF
    mv -f "$UNIT_TIMER.tmp" "$UNIT_TIMER" || return 1
    chmod 0644 "$UNIT_TIMER" 2>/dev/null || true

    cat > "$dir/rkn-extra-block-ensure.service.tmp" <<'EOF'
[Unit]
Description=RKN extra block jump reconcile (docker restarts)
After=network-online.target
After=rkn-extra-block.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rkn-extra-block ensure-jumps
EOF
    mv -f "$dir/rkn-extra-block-ensure.service.tmp" "$dir/rkn-extra-block-ensure.service" || return 1
    chmod 0644 "$dir/rkn-extra-block-ensure.service" 2>/dev/null || true

    cat > "$dir/rkn-extra-block-ensure.timer.tmp" <<'EOF'
[Unit]
Description=Periodic RKN extra block jump reconcile

[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5s
Unit=rkn-extra-block-ensure.service

[Install]
WantedBy=timers.target
EOF
    mv -f "$dir/rkn-extra-block-ensure.timer.tmp" "$dir/rkn-extra-block-ensure.timer" || return 1
    chmod 0644 "$dir/rkn-extra-block-ensure.timer" 2>/dev/null || true

    # Условный drop-in: After=docker.service / netfilter-persistent.service,
    # только если юнит реально есть. Wants не добавляем, docker.service не трогаем.
    dropdir="$dir/rkn-extra-block.service.d"
    after=""
    if systemctl cat docker.service >/dev/null 2>&1; then
        after="${after}After=docker.service"$'\n'
    fi
    if systemctl cat netfilter-persistent.service >/dev/null 2>&1; then
        after="${after}After=netfilter-persistent.service"$'\n'
    fi
    if [ -n "$after" ]; then
        mkdir -p "$dropdir" 2>/dev/null || true
        {
            echo "[Unit]"
            printf '%s' "$after"
        } > "$dropdir/10-rkn-after.conf.tmp" 2>/dev/null && \
            mv -f "$dropdir/10-rkn-after.conf.tmp" "$dropdir/10-rkn-after.conf" 2>/dev/null || true
    else
        rm -f "$dropdir/10-rkn-after.conf" 2>/dev/null || true
    fi
    ensure_logrotate || return 1
    return 0
}

# Идемпотентно: юниты -> daemon-reload -> enable timer/service -> живые правила.
cmd_repair() {
    [ "$(id -u)" -eq 0 ] || die "repair: нужен root (запустите через sudo)"
    command -v systemctl >/dev/null 2>&1 || die "repair: systemctl не найден"

    write_units || die "repair: не удалось записать юниты"
    systemctl daemon-reload || die "repair: systemctl daemon-reload failed"
    systemctl enable rkn-extra-block.timer || die "repair: could not enable rkn-extra-block.timer"
    systemctl enable --now rkn-extra-block.timer || die "repair: could not start rkn-extra-block.timer"
    systemctl enable rkn-extra-block.service || die "repair: could not enable rkn-extra-block.service"
    systemctl enable rkn-extra-block-ensure.timer || die "repair: could not enable rkn-extra-block-ensure.timer"
    systemctl enable --now rkn-extra-block-ensure.timer || die "repair: could not start rkn-extra-block-ensure.timer"
    # Сервис ensure запускается только таймером; прямой enable на старых хостах
    # давал гонку с rkn-extra-block.service (boot) за flock.
    systemctl disable rkn-extra-block-ensure.service >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/multi-user.target.wants/rkn-extra-block-ensure.service" 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true

    local en
    en=$(systemctl is-enabled rkn-extra-block.service 2>/dev/null || true)
    if [ "$en" != "enabled" ]; then
        die "repair: rkn-extra-block.service is '${en:-unknown}' after enable (expected enabled)"
    fi

    if [ "$(get_state)" = "on" ]; then
        # cmd_on переиспользует уже загруженные наборы (update только если пусты)
        # и заканчивается verify; при провале state сбрасывается в off/baseline.
        if ! cmd_on; then
            cmd_status
            return 1
        fi
        cmd_status
    else
        log "REPAIR: состояние off, только автозапуск и юниты"
        # Правила выключены: текст про пустые v6-наборы больше не актуален,
        # но прочие причины (например, off: jumps remain) не трогаем.
        refresh_last_error 2
        echo "rkn-extra-block: boot restore repaired (state off, rules stay off)"
        cmd_status
    fi
    return 0
}

# --- backup archive ----------------------------------------------------------
# Один архив на uninstall: tar с путями относительно корня (etc/..., var/...),
# диагностикой (nft ruleset, список rkn-юнитов, iptables/ipset save) и
# MANIFEST.tsv (member -> абсолютный целевой путь). MANIFEST позволяет restore
# разложить файлы в настроенные пути, а не в чужой корень.
_abs_member() { # абсолютный путь -> имя в архиве
    local p="${1//\\//}"
    case "$p" in
        /*)          printf '%s' "${p#/}" ;;
        [A-Za-z]:/*) printf 'drive-%s/%s' "${p%%:*}" "${p#?:/}" ;;
        *)           printf '%s' "$p" ;;
    esac
}

_member_abs() { # имя в архиве -> абсолютный путь (обратное к _abs_member)
    local m="${1//\\//}" rest
    case "$m" in
        drive-*/*)
            rest="${m#drive-}"
            printf '%s:/%s' "${rest%%/*}" "${rest#*/}" ;;
        /*) printf '%s' "$m" ;;
        *)  printf '/%s' "$m" ;;
    esac
}

_archive_stage_path() { # $1=stage $2=абсолютный путь
    local stage="$1" src="$2" member
    [ -e "$src" ] || return 0
    member=$(_abs_member "$src")
    mkdir -p "$(dirname "$stage/$member")" 2>/dev/null || return 1
    cp -a "$src" "$stage/$member" 2>/dev/null || return 1
    printf '%s\t%s\n' "$member" "$src" >> "$stage/MANIFEST.tsv"
    return 0
}

# Проверка архива: читаемость tar и, если есть .sha256, сверка контрольной
# суммы. Нужна и uninstall (B2: teardown только после неё), и restore.
archive_verify() { # $1=архив
    local a="$1" base
    [ -f "$a" ] || return 1
    base=$(basename "$a")
    # tar запускаем с basename в каталоге архива: путь с ':' (Windows C:) tar
    # принимает за удалённый хост. На POSIX это просто безопасный способ.
    ( cd "$(dirname "$a")" && tar tzf "$base" >/dev/null 2>&1 ) || return 1
    [ -f "$a.sha256" ] || return 1
    command -v sha256sum >/dev/null 2>&1 || return 1
    ( cd "$(dirname "$a")" && sha256sum -c "$base.sha256" >/dev/null 2>&1 )
}

# Собирает архив живого состояния в $1/source.tgz (+ .sha256). Возвращает 0
# только если архив записан, читается и sha256 сходится.
build_backup_archive() { # $1=каталог бэкапа
    local dir="$1" stage archive ok=0
    stage="$dir/payload"
    archive="$dir/source.tgz"
    [ -e "$stage" ] && return 1
    mkdir -p "$stage" 2>/dev/null || return 1
    : > "$stage/MANIFEST.tsv" || return 1

    _archive_stage_path "$stage" "$CONF_DIR" || ok=1
    _archive_stage_path "$stage" "$DATA_DIR" || ok=1
    _archive_stage_path "$stage" "$LOG_FILE" || ok=1
    _archive_stage_path "$stage" "$SCAN_LOG" || ok=1
    _archive_stage_path "$stage" "$SBIN_DIR/rkn-extra-block" || ok=1
    _archive_stage_path "$stage" "$SBIN_DIR/rkn-agent-collect" || ok=1
    _archive_stage_path "$stage" "$UNIT_SERVICE" || ok=1
    _archive_stage_path "$stage" "$UNIT_TIMER" || ok=1
    _archive_stage_path "$stage" "$UNIT_AGENT_SERVICE" || ok=1
    _archive_stage_path "$stage" "$UNIT_AGENT_TIMER" || ok=1
    _archive_stage_path "$stage" "$UNIT_DIR/rkn-extra-block-ensure.service" || ok=1
    _archive_stage_path "$stage" "$UNIT_DIR/rkn-extra-block-ensure.timer" || ok=1
    _archive_stage_path "$stage" "$UNIT_DIR/rkn-extra-block.service.d" || ok=1
    _archive_stage_path "$stage" "$LOGROTATE_FILE" || ok=1
    [ "$ok" -eq 0 ] || return 1

    mkdir -p "$stage/diagnostics" 2>/dev/null || return 1
    if command -v nft >/dev/null 2>&1; then
        nft list ruleset > "$stage/diagnostics/nft.ruleset" 2>/dev/null || \
            echo "# nft list ruleset failed" > "$stage/diagnostics/nft.ruleset"
    else
        echo "# nft binary not found" > "$stage/diagnostics/nft.ruleset"
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl list-unit-files 'rkn*' > "$stage/diagnostics/units.txt" 2>/dev/null || \
            : > "$stage/diagnostics/units.txt"
    else
        echo "# systemctl not found" > "$stage/diagnostics/units.txt"
    fi
    if command -v iptables-save >/dev/null 2>&1; then
        iptables-save > "$stage/diagnostics/iptables-save.txt" 2>/dev/null || true
    fi
    if command -v ip6tables-save >/dev/null 2>&1; then
        ip6tables-save > "$stage/diagnostics/ip6tables-save.txt" 2>/dev/null || true
    fi
    if command -v ipset >/dev/null 2>&1; then
        ipset save > "$stage/diagnostics/ipset-save.txt" 2>/dev/null || true
    fi

    if ! ( cd "$dir" && tar czf "$(basename "$archive")" -C "$stage" . 2>>"$LOG_FILE" ); then
        return 1
    fi
    ( cd "$dir" && sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256" ) || return 1
    archive_verify "$archive" || return 1
    return 0
}

# diagnostic.txt рядом с архивом — человеческая сводка; сами данные лежат в
# архиве (diagnostics/*), поэтому сводка не теряется при переносе архива.
write_diagnostic_summary() { # $1=каталог $2=архив
    {
        echo "RKN uninstall diagnostic ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
        echo "archive: $2"
        echo "archive_sha256: $(sha256_file "$2")"
        echo "state: $(get_state) backend: ${DOCKER_LAYER:-unknown}"
        echo
        echo "В архиве: diagnostics/nft.ruleset, diagnostics/units.txt,"
        echo "diagnostics/iptables-save.txt, diagnostics/ip6tables-save.txt,"
        echo "diagnostics/ipset-save.txt; карта путей — MANIFEST.tsv."
        echo
        echo "== iptables-save =="
        command -v iptables-save >/dev/null 2>&1 && iptables-save
        echo "== ip6tables-save =="
        command -v ip6tables-save >/dev/null 2>&1 && ip6tables-save
        echo "== ipset save =="
        command -v ipset >/dev/null 2>&1 && ipset save
    } > "$1/diagnostic.txt" 2>/dev/null || true
}

# --- uninstall ---------------------------------------------------------------
# Полное удаление контура. Сначала архив вне удаляемых деревьев (включая логи,
# юниты rkn-agent и диагностику) с проверкой tar+sha256, затем teardown;
# рабочие каталоги не rm -rf, а .old-*.
cmd_uninstall() {
    [ "$(id -u)" -eq 0 ] || die "uninstall: нужен root (запустите через sudo)"
    load_config
    detect_backend >/dev/null 2>&1 || true

    local stamp dir archive p ch s
    stamp=$(date +%Y%m%d-%H%M%S)
    dir="$BACKUP_ROOT/rkn-uninstall-$stamp-$$"
    archive="$dir/source.tgz"
    if ! mkdir -p "$dir" 2>/dev/null; then
        echo "ERROR: cannot create backup dir $dir" >&2
        return 1
    fi

    # B1: в архив попадают логи (rkn-extra-block.log, rkn-scans.json), скрипты,
    # конфиги/кэш, юниты (включая rkn-agent.*) и диагностика.
    # B2: teardown только после sha256sum -c, а не только tar tzf.
    if ! build_backup_archive "$dir"; then
        if [ -f "$archive" ] && ! archive_verify "$archive"; then
            echo "ERROR: backup archive verification failed (tar/sha256sum); nothing removed (backup: $archive)" >&2
        else
            echo "ERROR: cannot create a verified backup archive ($archive); nothing removed" >&2
        fi
        return 1
    fi
    if ! archive_verify "$archive"; then
        echo "ERROR: backup archive checksum mismatch; nothing removed (backup: $archive)" >&2
        return 1
    fi
    write_diagnostic_summary "$dir" "$archive"

    # jumps -> dispatcher -> IN/OUT
    if ! remove_all_jumps; then
        log "UNINSTALL-FAIL: jumps could not be removed"
        echo "ERROR: uninstall stopped: jumps remain (backup: $archive)" >&2
        return 1
    fi
    for ch in "$DOCKER_CHAIN" "$IN_CHAIN" "$OUT_CHAIN"; do
        for b in $(all_ipt_bins); do
            xt "$b" -F "$ch" 2>/dev/null || true
            xt "$b" -X "$ch" 2>/dev/null || true
        done
    done

    # units: сначала disable (снимает wants-ссылки и останавливает), затем файлы.
    # rkn-agent.* раньше только отключались — их файлы оставались, и панельный
    # RKN_UNINSTALL_PROBE возвращал `uninstall residue` (LEFTOVER_PATH).
    systemctl disable --now rkn-extra-block.timer rkn-agent.timer \
        rkn-extra-block.service rkn-agent.service \
        rkn-extra-block-ensure.timer rkn-extra-block-ensure.service 2>/dev/null || true
    rm -f "$UNIT_TIMER" "$UNIT_SERVICE" \
          "$UNIT_AGENT_TIMER" "$UNIT_AGENT_SERVICE" \
          "$UNIT_DIR/rkn-extra-block-ensure.timer" \
          "$UNIT_DIR/rkn-extra-block-ensure.service" \
          "$UNIT_DIR/multi-user.target.wants/rkn-extra-block-ensure.service" \
          "$UNIT_DIR/rkn-extra-block.service.d/10-rkn-after.conf" \
          "$LOGROTATE_FILE" 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    rm -f "$ENSURE_STATUS_FILE" 2>/dev/null || true
    rmdir "$UNIT_DIR/rkn-extra-block.service.d" 2>/dev/null || true

    # ipset
    for s in $SET_NAMES; do ipset destroy "$s" 2>/dev/null || true; done

    if ! verify_clean; then
        log "UNINSTALL-FAIL: RKN jumps are still present"
        echo "ERROR: uninstall stopped after teardown (backup: $archive)" >&2
        return 1
    fi

    # Успех: активные скрипты/конфиги — в .old-*, не rm -rf.
    for p in "$CONF_DIR" "$DATA_DIR"; do
        [ -e "$p" ] && mv "$p" "$p.old-$stamp" 2>/dev/null || true
    done
    for p in "$SBIN_DIR/rkn-extra-block" "$SBIN_DIR/rkn-agent-collect"; do
        [ -e "$p" ] && mv "$p" "$p.old-$stamp" 2>/dev/null || true
    done
    [ -f "$LOG_FILE" ] && mv "$LOG_FILE" "$LOG_FILE.old-$stamp" 2>/dev/null || true
    [ -f "$SCAN_LOG" ] && mv "$SCAN_LOG" "$SCAN_LOG.old-$stamp" 2>/dev/null || true
    rm -f "$LOCK_FILE" 2>/dev/null || true

    echo "rkn-extra-block удалён: правила, наборы, юниты (включая rkn-agent), скрипты и конфиги сняты"
    echo "бэкап: $archive"
    echo "проверка: tar tzf $archive && (cd $(dirname "$archive") && sha256sum -c $(basename "$archive").sha256)"
    echo "восстановление: rkn-extra-block restore --archive $archive"
    return 0
}

# --- restore -----------------------------------------------------------------
# Восстановление из архива uninstall: проверка tar+sha256 до распаковки,
# бэкап текущего состояния, раскладка по MANIFEST.tsv, юниты, repair, verify.
_restore_target() { # $1=источник $2=целевой путь
    local src="$1" dst="$2"
    if [ -d "$src" ] && [ -d "$dst" ]; then
        cp -a "$src/." "$dst/" 2>/dev/null
    else
        mkdir -p "$(dirname "$dst")" 2>/dev/null || return 1
        cp -a "$src" "$dst" 2>/dev/null
    fi
}

_cleanup_restore_tmp() { # удаляем только свой mktemp-каталог
    case "${1:-}" in
        */rkn-restore.*) rm -rf -- "$1" 2>/dev/null || true ;;
    esac
}

cmd_restore() {
    local archive="" tmp stamp bdir rc=0 member target src rel dst root
    while [ $# -gt 0 ]; do
        case "$1" in
            --archive) [ $# -ge 2 ] || die "restore: --archive требует путь к файлу"; archive="$2"; shift 2 ;;
            --archive=*) archive="${1#--archive=}"; shift ;;
            *) die "restore: неизвестный аргумент '$1' (использование: restore --archive <файл>)" ;;
        esac
    done
    [ -n "$archive" ] || die "restore: укажите --archive <файл>"
    [ "$(id -u)" -eq 0 ] || die "restore: нужен root (запустите через sudo)"
    command -v tar >/dev/null 2>&1 || die "restore: tar не найден"
    [ -f "$archive" ] || die "restore: архив не найден: $archive"
    load_config

    echo "restore: проверяю архив $archive"
    ( cd "$(dirname "$archive")" && tar tzf "$(basename "$archive")" >/dev/null 2>&1 ) || \
        die "restore: архив повреждён или это не tar (tar tzf failed); ничего не изменено"
    if [ -f "$archive.sha256" ]; then
        ( cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256" ) >/dev/null 2>&1 || \
            die "restore: sha256 не совпал ($archive.sha256); распаковка отменена"
        echo "restore: sha256 ok"
    else
        echo "restore: WARN $archive.sha256 не найден — проверен только tar (целостность не гарантирована)"
    fi

    # Бэкап текущего состояния до распаковки: restore тоже обратим.
    stamp=$(date +%Y%m%d-%H%M%S)
    bdir="$BACKUP_ROOT/rkn-restore-$stamp-$$"
    if ! mkdir -p "$bdir" 2>/dev/null; then
        die "restore: не удалось создать каталог бэкапа $bdir; распаковка отменена"
    fi
    if ! build_backup_archive "$bdir"; then
        die "restore: не удалось сохранить текущее состояние в $bdir; распаковка отменена"
    fi
    echo "restore: текущее состояние сохранено в $bdir/source.tgz"

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/rkn-restore.XXXXXX" 2>/dev/null) || \
        die "restore: mktemp не удался; ничего не изменено"
    if ! ( cd "$(dirname "$archive")" && tar xzf "$(basename "$archive")" -C "$tmp" 2>/dev/null ); then
        _cleanup_restore_tmp "$tmp"
        die "restore: распаковка не удалась; состояние не изменено (бэкап: $bdir/source.tgz)"
    fi

    if [ -f "$tmp/MANIFEST.tsv" ]; then
        while IFS="$(printf '\t')" read -r member target; do
            [ -n "${member:-}" ] || continue
            case "$member" in \#*) continue ;; esac
            case "$member" in *..*) echo "restore: WARN пропуск небезопасного пути '$member'" >&2; rc=1; continue ;; esac
            [ -n "${target:-}" ] || continue
            src="$tmp/$member"
            [ -e "$src" ] || continue
            if ! _restore_target "$src" "$target"; then
                echo "restore: ERROR не удалось восстановить $target" >&2
                rc=1
            fi
        done < "$tmp/MANIFEST.tsv"
    else
        # Архив без карты путей: раскладываем как root-relative (POSIX-корень).
        root="${RKN_RESTORE_ROOT:-}"
        for src in "$tmp"/*; do
            [ -e "$src" ] || continue
            rel=$(basename "$src")
            case "$rel" in MANIFEST.tsv|diagnostics) continue ;; esac
            dst="${root}$(_member_abs "$rel")"
            if ! _restore_target "$src" "$dst"; then
                echo "restore: ERROR не удалось восстановить $dst" >&2
                rc=1
            fi
        done
    fi
    _cleanup_restore_tmp "$tmp"

    if [ "$rc" -ne 0 ]; then
        echo "restore: ERROR файлы восстановлены не полностью; юниты не применены (бэкап: $bdir/source.tgz)" >&2
        return 1
    fi

    chmod 0755 "$SBIN_DIR/rkn-extra-block" 2>/dev/null || true
    write_units || { echo "restore: ERROR не удалось записать юниты (бэкап: $bdir/source.tgz)" >&2; return 1; }
    systemctl daemon-reload 2>/dev/null || true
    if ! cmd_repair; then
        echo "restore: ERROR repair после восстановления не удался (бэкап: $bdir/source.tgz)" >&2
        return 1
    fi
    if ! cmd_verify; then
        echo "restore: ERROR verify после восстановления не прошёл (бэкап: $bdir/source.tgz)" >&2
        return 1
    fi
    echo "restore: OK (архив: $archive; бэкап прежнего состояния: $bdir/source.tgz)"
    return 0
}

reset_backend_cache
case "${1:-}" in
    on)      lock; ensure_deps; cmd_on ;;
    off)     lock; ensure_deps; cmd_off ;;
    status)  cmd_status ;;
    verify)  ensure_deps; cmd_verify ;;
    update)  lock; ensure_deps; cmd_update || exit $?; cmd_status_short ;;
    boot)    lock; cmd_boot ;;
    ensure-jumps) lock_try || exit 0; cmd_ensure_jumps ;;
    write-units) lock; write_units ;;
    repair|ensure-boot) lock; cmd_repair ;;
    log)     lock; ensure_deps; shift; cmd_log "${1:-status}" ;;
    scan)    shift; cmd_scan "$@" ;;
    set)     lock; ensure_deps; shift; cmd_set "$@" ;;
    clearscans) lock; cmd_clearscans ;;
    uninstall) lock; ensure_deps; cmd_uninstall ;;
    restore) lock; shift; cmd_restore "$@" ;;
    *) echo "Использование: rkn-extra-block {on|off|status|verify|update|boot|ensure-jumps|repair|set флаг=on|off...|log on|off|status|scan [файлы...]|clearscans|uninstall|restore --archive <файл>}" >&2; exit 2 ;;
esac
