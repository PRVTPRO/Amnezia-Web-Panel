#!/usr/bin/env bash
# rkn-agent — почасовой сборщик статистики срабатываний rkn-extra-block.
# Читает journalctl -k за последний час, матчит SRC-IP против /etc/rkn-extra-block/nets.map
# (сеть → ведомство), пишет компактные JSON-строки в /var/log/rkn-scans.json
# и подрезает файл до последних 5000 строк. Без зависимостей кроме journalctl/awk.
# Работает только если включено журналирование: rkn-extra-block log on.

set -u

CONF_DIR="${CONF_DIR:-/etc/rkn-extra-block}"
MAP_FILE="${MAP_FILE:-$CONF_DIR/nets.map}"
OUT_FILE="${OUT_FILE:-/var/log/rkn-scans.json}"
SINCE_FILE="${SINCE_FILE:-$CONF_DIR/scanlog.since}"
MAX_LINES="${RKN_AGENT_MAX_LINES:-5000}"
LOCK_FILE="${RKN_AGENT_LOCK_FILE:-/run/rkn-agent.lock}"
mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
exec 9>"$LOCK_FILE" || exit 1
flock -n 9 || exit 0


ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
since="-65 minutes"
[ -f "$SINCE_FILE" ] && since="$(cat "$SINCE_FILE")"

# 3A: тишина и «журнал молчит» — разные вещи. Если канал сломаен или
# журналирование выключено насовсем, пишем причину в тот же JSONL: пустой
# файл не должен выглядеть как «всё чисто».
reason() {
    printf '{"t":"%s","dir":"sys","note":"%s"}\n' "$ts" "$1" >> "$OUT_FILE" 2>/dev/null || true
}

# journald 245/252 не разбирает ISO-метку с T/Z ("Failed to parse timestamp").
# Переводим её в локальное время вида "YYYY-MM-DD HH:MM:SS"; всё остальное
# (например "-65 minutes") возвращаем без изменений.
norm_since() {
    case "$1" in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z)
            local loc
            loc="$(date -d "$1" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" || loc=""
            if [ -n "$loc" ]; then printf '%s\n' "$loc"; else printf '%s\n' "$1"; fi
            ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# Проверки канала — ДО раннего выхода по отсутствию карты: «нечего писать»
# и «канал сломан» различаются причиной, а не молчанием.
# Флаги журналирования лежат в $CONF_DIR; по умолчанию on.
_flag() { [ -f "$CONF_DIR/$1" ] && cat "$CONF_DIR/$1" || echo on; }
if [ "$(_flag log_in)" = "off" ] && [ "$(_flag log_out)" = "off" ]; then
    reason "logging_disabled:both_flags_off"
    exit 0
fi

if ! command -v journalctl >/dev/null 2>&1; then
    reason "journalctl_unavailable"
    exit 0
fi

if ! journalctl -k --no-pager --since '-1 minute' >/dev/null 2>&1; then
    reason "journal_kernel_unreadable"
    exit 0
fi

[ -f "$MAP_FILE" ] || exit 0   # списки ещё не подгружались

since_loc="$(norm_since "$since")"
JOURNAL_TMP="$(mktemp "${TMPDIR:-/tmp}/rkn-agent.XXXXXX" 2>/dev/null)" || JOURNAL_TMP=""
[ -n "$JOURNAL_TMP" ] || JOURNAL_TMP="${OUT_FILE}.jc.$$"
if ! journalctl -k --no-pager --since "$since_loc" >"$JOURNAL_TMP" 2>/dev/null; then
    # Запрос не выполнен: окно не съедаем, маркер не двигаем, пишем причину.
    reason "journalctl_since_failed:$since_loc"
    rm -f "$JOURNAL_TMP"
    exit 0
fi

grep "RKN_EXTRA" "$JOURNAL_TMP" | \
MAP_FILE="$MAP_FILE" TS="$ts" awk '
function pad(o) { return sprintf("%03d.%03d.%03d.%03d", o[1], o[2], o[3], o[4]) }
BEGIN {
    FS = "\t"
    while ((getline line < ENVIRON["MAP_FILE"]) > 0) {
        n = split(line, f, "\t")
        if (n >= 3) { cnt++; first[cnt] = f[1]; last[cnt] = f[2]; label[cnt] = f[3] }
    }
    close(ENVIRON["MAP_FILE"])
}
function lookup(ip,   q, i) {
    split(ip, o, ".")
    q = pad(o)
    for (i = 1; i <= cnt; i++)
        if (q >= first[i] && q <= last[i]) return label[i]
    return ""
}
/RKN_EXTRA/ {
    dir = "in"
    if ($0 ~ /RKN_EXTRA_OUT/) dir = "out"
    if ($0 ~ /RKN_EXTRA_IN6/ || $0 ~ /RKN_EXTRA_OUT6/) dir = dir "6"
    src = ""; dpt = 0
    if (match($0, /SRC=[0-9a-fA-F:.]+/)) src = substr($0, RSTART + 4, RLENGTH - 4)
    if (match($0, /DPT=[0-9]+/))   dpt = substr($0, RSTART + 4, RLENGTH - 4) + 0
    if (src == "") next
    org = (src ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ ? lookup(src) : "")
    if (org == "") org = (dir ~ /6$/ ? "C24Be v6" : "C24Be")
    gsub(/["\\]/, "", org)
    printf "{\"t\":\"%s\",\"dir\":\"%s\",\"ip\":\"%s\",\"dpt\":%d,\"org\":\"%s\"}\n", ENVIRON["TS"], dir, src, dpt, org
}
' >> "$OUT_FILE"
rm -f "$JOURNAL_TMP"

# Подрезка, чтобы лог не рос бесконечно
lines=$(wc -l < "$OUT_FILE")
if [ "$lines" -gt $MAX_LINES ]; then
    tail -n $MAX_LINES "$OUT_FILE" > "$OUT_FILE.tmp"
    mv "$OUT_FILE.tmp" "$OUT_FILE"
fi

# Горизонт следующего сбора — от этого момента (старое из journalctl не тянем)
echo "$ts" > "$SINCE_FILE"
