"""ТЗ №5, пакет A: ядро firewall rkn-extra-block.

Проверки идут через настоящий bash и подменённые iptables/ipset/docker:
- backend: nftables/nftables+firewalld/iptables+firewalld/missing field/unknown/absent;
- выбор iptables vs iptables-legacy: ambiguous/mismatch/fallback;
- топология docker/forward, strict verify, native nft без мутаций;
- кэш: truncated/bad SHA/cold create/hot swap/partial v6;
- lifecycle: откат к baseline, off, uninstall при сбое tar;
- списки: /0, опции, maxelem; status-поля.
"""
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block.sh'
INSTALL = ROOT / 'scripts' / 'rknblock' / 'install-rkn-extra.sh'
UNIT_SERVICE = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block.service'
UNIT_TIMER = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block.timer'
ENSURE_SERVICE = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block-ensure.service'
ENSURE_TIMER = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block-ensure.timer'

# Скрипт вызывает xtables с ожиданием блокировки: `-w N ...`.
LOCK_WAIT_PREFIX = re.compile(r'^-w \d+ ')

PYTHON = sys.executable.replace('\\', '/')
BASH = shutil.which('bash') or next(
    (str(p) for p in (Path(r'C:\Program Files\Git\bin\bash.exe'),
                      Path(r'C:\Program Files\Git\usr\bin\bash.exe')) if p.exists()), None)

IPTABLES_IMPL = r'''
import json, os, sys
path = os.environ['IPT_STATE']
logpath = os.environ.get('IPT_LOG')
if logpath:
    with open(logpath, 'a') as _lh:
        _lh.write(' '.join(sys.argv[1:]) + '\n')
def load():
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return {'chains': {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}}
def save(s):
    with open(path, 'w') as fh:
        json.dump(s, fh)
def ser(args):
    out = []
    for a in args:
        if a == '' or ' ' in a or '"' in a:
            out.append('"' + a.replace('"', '\\"') + '"')
        else:
            out.append(a)
    return ' '.join(out)
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ('-t', '-w'):
        i += 2
        continue
    break
if i >= len(args):
    sys.exit(2)
cmd = args[i]
rest = args[i + 1:]
s = load()
chains = s.setdefault('chains', {'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
fail = os.environ.get('IPT_FAIL_INSERT', '')
fail_app = os.environ.get('IPT_FAIL_APPEND', '')
if cmd == '-S':
    if rest:
        ch = rest[0]
        fail_s = os.environ.get('IPT_FAIL_S', '')
        if fail_s and ch == fail_s:
            print('iptables: Another app is currently holding the xtables lock. '
                  'Perhaps you want to use the -w option?', file=sys.stderr)
            sys.exit(1)
        incompat_s = os.environ.get('IPT_INCOMPAT_S', '')
        incompat_state = os.environ.get('IPT_INCOMPAT_STATE', '')
        if (incompat_s and ch == incompat_s
                and (not incompat_state or path.endswith(incompat_state))):
            print("iptables v1.8.9 (nf_tables): chain `%s' in table `filter' "
                  "is incompatible, use 'nft' tool." % ch, file=sys.stderr)
            sys.exit(1)
        if ch not in chains:
            print('iptables: No chain/target/match by that name.', file=sys.stderr)
            sys.exit(1)
        print('-N ' + ch)
        for r in chains[ch]:
            print('-A ' + ch + ' ' + ser(r))
    else:
        for ch, rules in chains.items():
            print('-N ' + ch)
            for r in rules:
                print('-A ' + ch + ' ' + ser(r))
    sys.exit(0)
if cmd == '-N':
    ch = rest[0]
    if ch in chains:
        print('Chain already exists', file=sys.stderr)
        sys.exit(1)
    chains[ch] = []
    save(s)
    sys.exit(0)
if cmd == '-F':
    incompat = os.environ.get('IPT_F_INCOMPAT', '')
    marker = path + '.fincompat'
    if rest and incompat and rest[0] == incompat and not os.path.exists(marker):
        with open(marker, 'w'):
            pass
        print('iptables v1.8.9 (nf_tables): CHAIN_FLUSH failed: chain %s: '
              'incompatible, use iptables-legacy' % rest[0], file=sys.stderr)
        sys.exit(1)
    if rest:
        if rest[0] not in chains:
            sys.exit(1)
        chains[rest[0]] = []
    else:
        for ch in list(chains):
            chains[ch] = []
    save(s)
    sys.exit(0)
if cmd == '-X':
    ch = rest[0]
    if ch not in chains or ch in ('INPUT', 'OUTPUT', 'FORWARD'):
        sys.exit(1)
    if chains[ch]:
        sys.exit(1)
    del chains[ch]
    save(s)
    sys.exit(0)
if cmd in ('-A', '-I', '-D', '-C'):
    ch = rest[0]
    tail = rest[1:]
    if ch not in chains:
        print('no chain ' + ch, file=sys.stderr)
        sys.exit(1)
    if cmd == '-D' and tail and tail[0].isdigit():
        idx = int(tail[0]) - 1
        if idx < 0 or idx >= len(chains[ch]):
            sys.exit(1)
        chains[ch].pop(idx)
        save(s)
        sys.exit(0)
    if cmd == '-I':
        if fail and ch == fail:
            print('injected insert failure ' + ch, file=sys.stderr)
            sys.exit(1)
        pos = 1
        if tail and tail[0].isdigit():
            pos = int(tail[0])
            tail = tail[1:]
        chains[ch].insert(max(0, pos - 1), tail)
        save(s)
        sys.exit(0)
    if cmd == '-A':
        if fail_app and ch == fail_app:
            print('injected append failure ' + ch, file=sys.stderr)
            sys.exit(1)
        chains[ch].append(tail)
        save(s)
        sys.exit(0)
    if cmd == '-C':
        sys.exit(0 if tail in chains[ch] else 1)
    if cmd == '-D':
        if tail in chains[ch]:
            chains[ch].remove(tail)
            save(s)
            sys.exit(0)
        sys.exit(1)
sys.exit(2)
'''

IPSET_IMPL = r'''
import json, os, sys
path = os.environ['IPSET_STATE']
def load():
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return {'sets': {}}
def save(s):
    with open(path, 'w') as fh:
        json.dump(s, fh)
def header(name, st):
    return ('Name: %s\nType: hash:net\nRevision: 7\n'
            'Header: family %s hashsize %s maxelem %s\n'
            'Size in memory: 100\nReferences: 0\n'
            'Number of entries: %d\nMembers:\n'
            % (name, st['family'], st['hashsize'], st['maxelem'], len(st['entries'])))
def parse_create(opts):
    fam, hs, me = 'inet', 1024, 65536
    for i, a in enumerate(opts):
        if a == 'family':
            fam = opts[i + 1]
        elif a == 'hashsize':
            hs = int(opts[i + 1])
        elif a == 'maxelem':
            me = int(opts[i + 1])
    return fam, hs, me
args = sys.argv[1:]
if not args:
    sys.exit(2)
cmd = args[0]
rest = args[1:]
s = load()
sets = s.setdefault('sets', {})
if cmd == 'create':
    exist = False
    if rest and rest[0] == '-exist':
        exist = True
        rest = rest[1:]
    name, opts = rest[0], rest[1:]
    if name in sets and not exist:
        print('already exists', file=sys.stderr)
        sys.exit(1)
    fam, hs, me = parse_create(opts)
    sets[name] = {'family': fam, 'hashsize': hs, 'maxelem': me, 'entries': []}
    save(s)
    sys.exit(0)
if cmd == 'destroy':
    exist = False
    if rest and rest[0] == '-exist':
        exist = True
        rest = rest[1:]
    name = rest[0]
    if name not in sets:
        sys.exit(0 if exist else 1)
    del sets[name]
    save(s)
    sys.exit(0)
if cmd == 'flush':
    if rest[0] not in sets:
        sys.exit(1)
    sets[rest[0]]['entries'] = []
    save(s)
    sys.exit(0)
if cmd == 'swap':
    a, b = rest[0], rest[1]
    if a not in sets or b not in sets:
        sys.exit(1)
    sets[a]['entries'], sets[b]['entries'] = sets[b]['entries'], sets[a]['entries']
    save(s)
    sys.exit(0)
if cmd == 'restore':
    for line in sys.stdin:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == 'create':
            opts = parts[2:]
            if opts and opts[0] == '-exist':
                opts = opts[1:]
            if len(parts) > 2 and parts[2] == '-exist':
                opts = parts[3:]
            name = parts[1]
            if name in sets:
                continue
            fam, hs, me = parse_create(opts)
            sets[name] = {'family': fam, 'hashsize': hs, 'maxelem': me, 'entries': []}
        elif parts[0] == 'add':
            name = parts[1]
            if name not in sets:
                print('no set ' + name, file=sys.stderr)
                sys.exit(1)
            if parts[2] not in sets[name]['entries']:
                sets[name]['entries'].append(parts[2])
        elif parts[0] == 'flush':
            if parts[1] in sets:
                sets[parts[1]]['entries'] = []
        elif parts[0] == 'destroy':
            sets.pop(parts[1], None)
        elif parts[0] == 'swap':
            a, b = parts[1], parts[2]
            sets[a]['entries'], sets[b]['entries'] = sets[b]['entries'], sets[a]['entries']
    save(s)
    sys.exit(0)
if cmd == 'list':
    if '-n' in rest:
        for name in sets:
            print(name)
        sys.exit(0)
    if '-t' in rest:
        name = rest[-1]
        if name not in sets:
            sys.exit(1)
        print(header(name, sets[name]).split('Members:')[0], end='')
        sys.exit(0)
    name = rest[-1]
    if name not in sets:
        print('ipset v7: The set with the given name does not exist', file=sys.stderr)
        sys.exit(1)
    print(header(name, sets[name]), end='')
    for e in sets[name]['entries']:
        print(e)
    sys.exit(0)
if cmd == 'save':
    names = rest or list(sets)
    if len(names) > 1:
        print('ipset v7.22: Unknown argument ' + names[1], file=sys.stderr)
        sys.exit(2)
    for name in names:
        if name not in sets:
            print('no set ' + name, file=sys.stderr)
            sys.exit(1)
        st = sets[name]
        print('create %s hash:net family %s hashsize %d maxelem %d'
              % (name, st['family'], st['hashsize'], st['maxelem']))
        for e in st['entries']:
            print('add %s %s' % (name, e))
    sys.exit(0)
sys.exit(2)
'''

DOCKER_STUB = '''#!/usr/bin/env bash
if [ -n "${DOCKER_LOG:-}" ]; then echo "$*" >> "$DOCKER_LOG"; fi
case "$*" in
    *FirewallBackend.Driver*)
        if [ "${FAKE_DOCKER_RC:-0}" != "0" ]; then exit "${FAKE_DOCKER_RC}"; fi
        printf '%s\\n' "${FAKE_DOCKER_DRIVER-iptables}"
        exit 0
        ;;
    *ServerVersion*|*info*)
        if [ "${FAKE_DOCKER_INFO_RC:-0}" != "0" ]; then exit "${FAKE_DOCKER_INFO_RC}"; fi
        printf '%s\\n' "${FAKE_DOCKER_VERSION:-28.1.1}"
        exit 0
        ;;
    *) exit 0 ;;
esac
'''

TIMEOUT_STUB = '''#!/usr/bin/env bash
shift
exec "$@"
'''

# nft: скрипт использует только `nft list chain <fam> filter <chain>` (проверка
# владельца цепочки) и `nft delete chain`. NFT_CHAINS — список «fam:chain» через
# пробел; NFT_FAIL=1 — отказ, который нельзя классифицировать как «нет цепочки».
NFT_STUB = '''#!/usr/bin/env bash
if [ "$1" = "list" ] && [ "$2" = "chain" ]; then
    fam="$3"; ch="$5"
    if [ "${NFT_FAIL:-0}" = "1" ]; then
        echo "Error: netlink: Operation not permitted" >&2
        exit 1
    fi
    for item in ${NFT_CHAINS:-}; do
        if [ "$item" = "$fam:$ch" ]; then
            echo "table $fam filter {"
            echo "        chain $ch {"
            echo "        }"
            echo "}"
            exit 0
        fi
    done
    echo "Error: No such file or directory" >&2
    exit 1
fi
exit 0
'''

SYSTEMCTL_STUB = '''#!/usr/bin/env bash
echo "$*" >> "$SANDBOX/systemctl.log"
case "$1" in
    list-unit-files)
        # Реальные юниты песочницы: так uninstall-архив и проверка остатков
        # видят то же, что systemd на хосте.
        for f in "$SANDBOX/units"/*.service "$SANDBOX/units"/*.timer; do
            [ -e "$f" ] && basename "$f"
        done
        exit 0
        ;;
    is-enabled) echo "${SYSTEMCTL_ENABLED:-enabled}"; exit 0 ;;
    is-active)
        [ -e "$SANDBOX/units/${2:-none}" ] && exit 0
        exit 3
        ;;
esac
exit 0
'''

CURL_STUB = '''#!/usr/bin/env bash
if [ -n "${CURL_LOG:-}" ]; then echo "$*" >> "$CURL_LOG"; fi
case "$*" in
    *--unix-socket*http://localhost/info*)
        [ "${CURL_API_ENABLE:-0}" = "1" ] || exit 2
        if [ -n "${CURL_FAIL_AFTER_FILE:-}" ] && [ -e "$CURL_FAIL_AFTER_FILE" ] \\
           && [ ! -e "${CURL_FAIL_COUNTER_FILE:-/nonexistent}" ]; then
            : > "${CURL_FAIL_COUNTER_FILE:-/nonexistent}"
            exit "${CURL_FAIL_FIRST_RC:-7}"
        fi
        rc="${CURL_API_RC:-0}"
        [ "$rc" = "0" ] || exit "$rc"
        printf '%s' "${CURL_API_JSON:-}"
        exit 0
        ;;
esac
out=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[ "${CURL_FAIL:-0}" = "0" ] || exit 1
[ -n "$out" ] || exit 1
cp "${CURL_SRC:?}" "$out"
'''

ID_STUB = '''#!/usr/bin/env bash
if [ "$1" = "-u" ]; then echo 0; exit 0; fi
exit 0
'''

TAR_FAIL_STUB = '#!/usr/bin/env bash\nexit 1\n'

# sleep не спит: если задан SLEEP_FIX_SRC и существует SLEEP_FIX_MARK, подменяет
# состояние iptables «починеным» файлом — так моделируется конец пересборки
# цепочек ровно между двумя попытками cmd_verify.
SLEEP_STUB = '''#!/usr/bin/env bash
if [ -n "${SLEEP_FIX_SRC:-}" ] && [ -f "$SLEEP_FIX_SRC" ] \\
   && [ -n "${SLEEP_FIX_MARK:-}" ] && [ -f "$SLEEP_FIX_MARK" ] \\
   && [ ! -f "${SLEEP_FIX_DONE:-/nonexistent}" ]; then
    cp "$SLEEP_FIX_SRC" "${IPT_STATE:?}"
    : > "${SLEEP_FIX_DONE:-/dev/null}"
fi
exit 0
'''

# Заглушка iptables-restore/ip6tables-restore (+ legacy-варианты): парсит файл,
# проверяет его целиком и сохраняет состояние ОДНИМ write, как транзакция.
# При ошибке (IPT_RESTORE_FAIL) файл состояния не переписывается вовсе.
RESTORE_IMPL = r'''
import copy, json, os, shlex, sys
path = os.environ['IPT_STATE']
logpath = os.environ.get('IPT_LOG')
tag = os.environ.get('IPT_RESTORE_TAG', 'restore')
args = sys.argv[1:]
text = sys.stdin.read()
if logpath:
    with open(logpath, 'a') as _lh:
        _lh.write('[%s] %s lines=%d\n' % (tag, ' '.join(args), len(text.splitlines())))
dump = os.environ.get('IPT_RESTORE_DUMP')
if dump:
    with open(dump, 'a') as _dh:
        _dh.write('=== %s\n%s\n' % (tag, text))
def load():
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return {'chains': {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}}
def save(s):
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(s, fh)
    os.replace(tmp, path)
if '--noflush' not in args:
    print('%s: refusing to run without --noflush' % tag, file=sys.stderr)
    sys.exit(1)
fail = os.environ.get('IPT_RESTORE_FAIL', '')
if fail == 'incompatible':
    print('%s v1.8.9 (nf_tables): CHAIN_ADD failed (File exists): '
          'chain RKN_EXTRA_IN: incompatible, use iptables-legacy' % tag,
          file=sys.stderr)
    sys.exit(1)
if fail == 'incompatible_once':
    marker = path + '.rincompat'
    if not os.path.exists(marker):
        with open(marker, 'w'):
            pass
        print('%s v1.8.9 (nf_tables): CHAIN_ADD failed (File exists): '
              'chain RKN_EXTRA_IN: incompatible, use iptables-legacy' % tag,
              file=sys.stderr)
        sys.exit(1)
if fail == 'hard':
    print('%s v1.8.9 (nf_tables): line 4 failed' % tag, file=sys.stderr)
    sys.exit(1)
s = load()
chains = s.setdefault('chains', {'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
new = copy.deepcopy(chains)
plan = []
for raw in text.splitlines():
    line = raw.strip()
    if not line or line.startswith('#') or line.startswith('*'):
        continue
    if line.upper() == 'COMMIT':
        break
    try:
        toks = shlex.split(line)
    except ValueError as exc:
        print('%s: bad line %r: %s' % (tag, line, exc), file=sys.stderr)
        sys.exit(1)
    if not toks:
        continue
    plan.append(toks)
for toks in plan:
    cmd = toks[0]
    if cmd == '-N':
        if toks[1] in new:
            print('%s: Chain already exists (%s)' % (tag, toks[1]), file=sys.stderr)
            sys.exit(1)
        new[toks[1]] = []
    elif cmd == '-F':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name (%s)' % (tag, toks[1]),
                  file=sys.stderr)
            sys.exit(1)
        new[toks[1]] = []
    elif cmd == '-A':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name (%s)' % (tag, toks[1]),
                  file=sys.stderr)
            sys.exit(1)
        new[toks[1]].append(toks[2:])
    elif cmd == '-I':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name (%s)' % (tag, toks[1]),
                  file=sys.stderr)
            sys.exit(1)
        rest = toks[2:]
        pos = 1
        if rest and rest[0].isdigit():
            pos = int(rest[0])
            rest = rest[1:]
        new[toks[1]].insert(max(0, pos - 1), rest)
    elif cmd == '-D':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name (%s)' % (tag, toks[1]),
                  file=sys.stderr)
            sys.exit(1)
        rest = toks[2:]
        if rest and rest[0].isdigit():
            idx = int(rest[0]) - 1
            if idx < 0 or idx >= len(new[toks[1]]):
                print('%s: line %d failed: Index of deletion too big.'
                      % (tag, plan.index(toks) + 2), file=sys.stderr)
                sys.exit(1)
            new[toks[1]].pop(idx)
        elif rest in new[toks[1]]:
            new[toks[1]].remove(rest)
    else:
        print('%s: unsupported command %s' % (tag, cmd), file=sys.stderr)
        sys.exit(1)
s['chains'] = new
save(s)
sys.exit(0)
'''

RESTORE_NAMES = ('iptables-restore', 'ip6tables-restore',
                 'iptables-legacy-restore', 'ip6tables-legacy-restore')
RESTORE_STATE = {
    'iptables-restore': 'ipt4.json',
    'ip6tables-restore': 'ipt6.json',
    'iptables-legacy-restore': 'ipt4l.json',
    'ip6tables-legacy-restore': 'ipt6l.json',
}


class Sandbox:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rkn-core-'))
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.conf = self.tmp / 'conf'
        self.cache = self.tmp / 'cache'
        self.data = self.tmp / 'data'
        self.units = self.tmp / 'units'
        self.sbin = self.tmp / 'sbin'
        self.backups = self.tmp / 'backups'
        self.empty = self.tmp / 'empty'
        self.empty.mkdir()
        self.log = self.tmp / 'rkn.log'
        for d in (self.conf, self.cache, self.data, self.units, self.sbin, self.backups):
            d.mkdir(parents=True, exist_ok=True)
        self.env = dict(os.environ)
        self.env['PATH'] = str(self.bin) + os.pathsep + os.environ.get('PATH', '')
        self.env.update({
            'SANDBOX': str(self.tmp),
            # Git Bash эмулирует /proc/net/if_inet6, поэтому v6 в песочнице
            # включаем явно (RKN_HAVE6=1), иначе тесты зависят от хост-ОС.
            'RKN_HAVE6': '0',
            'CONF_DIR': str(self.conf),
            'STATE_FILE': str(self.conf / 'state'),
            'LOG_STATE_FILE': str(self.conf / 'log_state'),
            'LOG_FILE': str(self.log),
            'LOCK_FILE': str(self.tmp / 'rkn.lock'),
            'CONFIG_FILE': str(self.conf / 'config'),
            'LAST_ERROR_FILE': str(self.conf / 'last_error'),
            'BASELINE_FILE': str(self.conf / 'baseline'),
            'UPDATE_STATUS_FILE': str(self.conf / 'update_status'),
            'ENSURE_STATUS_FILE': str(self.tmp / 'ensure.status'),
            'LOGROTATE_FILE': str(self.tmp / 'logrotate-rkn-extra-block'),
            'DOCKER_CACHE_FILE': str(self.tmp / 'docker-layer.cache'),
            'CACHE_DIR': str(self.cache),
            'SETS_DUMP': str(self.cache / 'sets.dump'),
            'CACHE_MAP': str(self.cache / 'nets.map'),
            'MANIFEST': str(self.cache / 'manifest.json'),
            'UNIT_SERVICE': str(self.units / 'rkn-extra-block.service'),
            'UNIT_TIMER': str(self.units / 'rkn-extra-block.timer'),
            'SBIN_DIR': str(self.sbin),
            'BACKUP_ROOT': str(self.backups),
            'SCAN_LOG': str(self.tmp / 'rkn-scans.json'),
            'DATA_DIR': str(self.data),
            'IPT_STATE': str(self.tmp / 'ipt4.json'),
            'IPSET_STATE': str(self.tmp / 'ipset.json'),
        })
        self._write_python_impl('iptables_impl.py', IPTABLES_IMPL)
        self._write_python_impl('ipset_impl.py', IPSET_IMPL)
        self._write_stub('docker', DOCKER_STUB)
        self._write_stub('timeout', TIMEOUT_STUB)
        self._write_stub('systemctl', SYSTEMCTL_STUB)
        self._write_stub('curl', CURL_STUB)
        self._write_stub('flock', '#!/usr/bin/env bash\nexit 0\n')
        self._write_stub('nft', NFT_STUB)
        self._write_stub('sleep', SLEEP_STUB)
        self._write_stub('id', ID_STUB)
        self._write_iptables('iptables', 'ipt4.json')
        self._write_iptables('ip6tables', 'ipt6.json')
        self._write_ipset()
        self._write_restore(RESTORE_NAMES)
        # На Linux-раннере настоящие iptables/iptables-legacy лежат в /usr/sbin
        # и /sbin. Песочница подменяет их заглушками, но detect_backend видит и
        # системные бинари, если они остались в PATH. Поэтому системные sbin-
        # каталоги из PATH песочницы исключаем: нужные утилиты (tar, sha256sum,
        # flock) живут в /usr/bin, а таблицы — только наши заглушки.
        path_parts = [str(self.bin)]
        for part in os.environ.get('PATH', '').split(os.pathsep):
            if not part:
                continue
            if os.name == 'posix' and part.rstrip('/') in ('/usr/sbin', '/sbin', '/usr/local/sbin'):
                continue
            path_parts.append(part)
        self.env['PATH'] = os.pathsep.join(path_parts)

    def _write_bytes(self, path, text):
        path.write_bytes(text.replace('\r\n', '\n').encode('utf-8'))
        try:
            path.chmod(0o755)
        except OSError:
            pass

    def _write_stub(self, name, body):
        self._write_bytes(self.bin / name, body)

    def _write_python_impl(self, name, body):
        self._write_bytes(self.tmp / name, body)

    def _write_iptables(self, name, state):
        body = ('#!/usr/bin/env bash\nexport IPT_STATE="%s"\n'
                'exec "%s" "%s" "$@"\n' % (self.tmp / state, PYTHON, self.tmp / 'iptables_impl.py'))
        self._write_bytes(self.bin / name, body)

    def _write_ipset(self):
        body = ('#!/usr/bin/env bash\nexport IPSET_STATE="%s"\n'
                'exec "%s" "%s" "$@"\n' % (self.tmp / 'ipset.json', PYTHON, self.tmp / 'ipset_impl.py'))
        self._write_bytes(self.bin / 'ipset', body)

    def _write_restore(self, names):
        impl = self.tmp / 'iptables_restore_impl.py'
        if not impl.exists():
            self._write_python_impl('iptables_restore_impl.py', RESTORE_IMPL)
        for name in names:
            body = ('#!/usr/bin/env bash\nexport IPT_STATE="%s" IPT_RESTORE_TAG="%s"\n'
                    'exec "%s" "%s" "$@"\n'
                    % (self.tmp / RESTORE_STATE[name], name, PYTHON, impl))
            self._write_bytes(self.bin / name, body)

    def remove_restore_bins(self):
        for name in RESTORE_NAMES:
            path = self.bin / name
            if path.exists():
                path.unlink()

    def remove_nft(self):
        path = self.bin / 'nft'
        if path.exists():
            path.unlink()

    def add_legacy(self, name4='iptables-legacy', name6='ip6tables-legacy'):
        self._write_iptables(name4, 'ipt4l.json')
        self._write_iptables(name6, 'ipt6l.json')

    def add_readlink_alias(self):
        """Make iptables/iptables-legacy resolve to one fake multi-binary."""
        self._write_stub('readlink', '''#!/usr/bin/env bash
case "$2" in
    *ip6tables*) echo /stub/ip6tables-multi ;;
    *iptables*) echo /stub/iptables-multi ;;
    *) printf '%s\\n' "${2:-}" ;;
esac
''')

    def set_ipt(self, chains, state='ipt4.json'):
        (self.tmp / state).write_text(json.dumps({'chains': chains}), encoding='utf-8')

    def get_ipt(self, state='ipt4.json'):
        path = self.tmp / state
        if not path.exists():
            return {'chains': {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}}
        return json.loads(path.read_text(encoding='utf-8'))

    def set_sets(self, sets):
        data = sets if 'sets' in sets else {'sets': sets}
        (self.tmp / 'ipset.json').write_text(json.dumps(data), encoding='utf-8')

    def get_sets(self):
        path = self.tmp / 'ipset.json'
        if not path.exists():
            return {'sets': {}}
        return json.loads(path.read_text(encoding='utf-8'))

    def _preamble(self):
        return textwrap.dedent('''\
            set -u
            export PATH="%s:$PATH"
            export CONF_DIR="%s" STATE_FILE="%s" LOG_STATE_FILE="%s" LOG_FILE="%s"
            export LOCK_FILE="%s" CONFIG_FILE="%s" LAST_ERROR_FILE="%s" BASELINE_FILE="%s"
            export UPDATE_STATUS_FILE="%s" ENSURE_STATUS_FILE="%s"
            export LOGROTATE_FILE="%s" DOCKER_CACHE_FILE="%s"
            export CACHE_DIR="%s" SETS_DUMP="%s" CACHE_MAP="%s" MANIFEST="%s"
            export UNIT_SERVICE="%s" UNIT_TIMER="%s" SBIN_DIR="%s" BACKUP_ROOT="%s"
            export SCAN_LOG="%s" DATA_DIR="%s" IPT_STATE="%s" IPSET_STATE="%s"
            mkdir -p "$CONF_DIR" "$CACHE_DIR" "$SBIN_DIR" "$BACKUP_ROOT"
            source "%s" status >/dev/null 2>&1
            ''') % (
            self.bin, self.conf, self.conf / 'state', self.conf / 'log_state', self.log,
            self.tmp / 'rkn.lock', self.conf / 'config', self.conf / 'last_error',
            self.conf / 'baseline', self.conf / 'update_status', self.tmp / 'ensure.status',
            self.tmp / 'logrotate-rkn-extra-block', self.tmp / 'docker-layer.cache',
            self.cache, self.cache / 'sets.dump', self.cache / 'nets.map', self.cache / 'manifest.json',
            self.units / 'rkn-extra-block.service', self.units / 'rkn-extra-block.timer',
            self.sbin, self.backups, self.tmp / 'rkn-scans.json', self.data,
            self.tmp / 'ipt4.json', self.tmp / 'ipset.json', SCRIPT)

    def run_code(self, code, argv=(), env=None):
        path = self.tmp / 'driver.sh'
        self._write_bytes(path, self._preamble() + code + '\n')
        run_env = dict(self.env)
        if env:
            run_env.update(env)
        # timeout у subprocess.run убивает только bash: внук (tar/systemctl)
        # остаётся жив, держит пайп, и communicate висит бесконечно. Поэтому
        # запускаем в отдельной сессии и убиваем всё дерево процессов.
        proc = subprocess.Popen([BASH, str(path), *[str(a) for a in argv]],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=run_env,
                                start_new_session=(os.name == 'posix'))
        try:
            out, err = proc.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            if os.name == 'posix':
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
            else:
                subprocess.run(['taskkill', '/F', '/T', '/PID', str(proc.pid)],
                               capture_output=True)
            try:
                out, err = proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                out, err = '', 'driver hung and could not be killed'
            raise AssertionError('driver timed out (killed process tree): %s'
                                 % (err or '')[-400:])
        return subprocess.CompletedProcess(proc.args, proc.returncode, out, err)

    def driver(self, func, *args, env=None):
        return self.run_code('%s "$@"' % func, [str(a) for a in args], env=env)

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def strip_lock_wait(lines):
    """Снимает префикс ожидания xtables-lock (`-w N`) со строк журнала вызовов.

    Скрипт вызывает каждый xtables-бинарь как `-w N ...` (ожидание блокировки),
    поэтому журнал начинается с `-w N`; проверки по существу смотрят на остаток.
    """
    return [LOCK_WAIT_PREFIX.sub('', line, count=1) for line in lines]


def sets_payload(in4=('1.2.3.0/24',), out4=('5.6.7.0/24',),
                 in6=(), out6=()):
    def one(family, entries):
        return {'family': family, 'hashsize': 1024, 'maxelem': 65536,
                'entries': list(entries)}
    return {'sets': {
        'rkn_extra_in4': one('inet', in4),
        'rkn_extra_out4': one('inet', out4),
        'rkn_extra_in6': one('inet6', in6),
        'rkn_extra_out6': one('inet6', out6),
    }}


SEED_CACHE = r'''
{
    printf 'create rkn_extra_in4 hash:net family inet hashsize 1024 maxelem 65536\n'
    printf 'add rkn_extra_in4 1.2.3.0/24\n'
    printf 'add rkn_extra_in4 9.9.9.9\n'
    printf 'create rkn_extra_out4 hash:net family inet hashsize 1024 maxelem 65536\n'
    printf 'add rkn_extra_out4 5.6.7.0/24\n'
    printf 'create rkn_extra_in6 hash:net family inet6 hashsize 1024 maxelem 65536\n'
    printf 'add rkn_extra_in6 2001:db8::/32\n'
    printf 'create rkn_extra_out6 hash:net family inet6 hashsize 1024 maxelem 65536\n'
    printf 'add rkn_extra_out6 2001:db8:1::/48\n'
} | ipset restore
date -u +%Y-%m-%dT%H:%M:%SZ > "$CONF_DIR/last_update"
printf '001.002.003.000\t001.002.003.255\tTEST\n' > "$CONF_DIR/nets.map"
cache_write
echo "cache_rc=$?"
'''


class SandboxCase(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox()
        self.addCleanup(self.sb.cleanup)

    def assert_rc(self, proc, expected=0):
        if 'rc=' in proc.stdout:
            self.assertIn('rc=%d' % expected, proc.stdout, proc.stderr)
        else:
            self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)


class BackendClassificationTests(SandboxCase):
    def test_docker_driver_values(self):
        cases = [
            ('', '0', 'unknown', {}),                 # modern daemon: missing field is fail-closed
            ('', '0', 'iptables', {'FAKE_DOCKER_VERSION': '20.10.24'}),  # old daemon: missing field = iptables
            ('', '0', 'iptables', {'FAKE_DOCKER_VERSION': '26.1.5+dfsg1'}),  # pre-FirewallBackend Docker 26
            ('nftables', '0', 'unsupported', {}),
            ('nftables+firewalld', '0', 'unsupported', {}),
            ('iptables+firewalld', '0', 'iptables', {}),
            ('iptables-legacy', '0', 'iptables', {}),
            ('iptables', '0', 'iptables', {}),
            # old Docker (<28): template fails, daemon answers with old version => iptables
            ('', '1', 'iptables', {'FAKE_DOCKER_INFO_RC': '0', 'FAKE_DOCKER_VERSION': '20.10.24'}),
            ('', '1', 'iptables', {'FAKE_DOCKER_INFO_RC': '0', 'FAKE_DOCKER_VERSION': '26.1.5+dfsg1'}),
            # modern Docker (>=28): fail-closed unknown, not legacy iptables
            ('', '1', 'unknown', {'FAKE_DOCKER_INFO_RC': '0'}),
            ('', '1', 'unknown', {'FAKE_DOCKER_INFO_RC': '0', 'FAKE_DOCKER_VERSION': ''}),
            # daemon really down
            ('', '1', 'unknown', {'FAKE_DOCKER_INFO_RC': '1'}),
        ]
        for driver, rc, expected, extra in cases:
            with self.subTest(driver=driver, rc=rc, extra=extra):
                env = {'FAKE_DOCKER_DRIVER': driver, 'FAKE_DOCKER_RC': rc}
                env.update(extra)
                proc = self.sb.driver('docker_layer', env=env)
                self.assertEqual(proc.stdout.strip(), expected, proc.stderr)

    def _api_layer(self, payload, extra=None):
        env = {'CURL_API_ENABLE': '1', 'CURL_API_JSON': payload}
        if extra:
            env.update(extra)
        return self.sb.driver('docker_layer', env=env)

    def test_api_info_classification_matrix(self):
        def info(ver, driver=None, api='1.48', extra=None):
            d = {'ServerVersion': ver, 'ApiVersion': api, 'Driver': 'overlay2'}
            if driver is not None:
                d['FirewallBackend'] = {'Driver': driver}
            if extra:
                d.update(extra)
            return json.dumps(d)

        cases = [
            (info('20.10.24', api='1.41'), 'iptables'),
            (info('20.10.24', None, api='1.41'), 'iptables'),
            (info('20.10.24', '', api='1.41'), 'iptables'),
            (info('26.1.5+dfsg1', None, api='1.45'), 'iptables'),
            (info('28.1.1', None), 'unknown'),
            (info('28.1.1', ''), 'unknown'),
            (info('28.1.1', 'iptables'), 'iptables'),
            (info('28.1.1', 'iptables-legacy'), 'iptables'),
            (info('28.1.1', 'iptables+firewalld'), 'iptables'),
            (info('28.1.1', 'nftables'), 'unsupported'),
            (info('28.1.1', 'nftables+firewalld'), 'unsupported'),
            (info('28.1.1', 'weird'), 'unknown'),
            (json.dumps({'ServerVersion': '28.1.1', 'ApiVersion': '1.48', 'FirewallBackend': None}), 'unknown'),
            (json.dumps({'ServerVersion': '28.1.1', 'ApiVersion': '1.48', 'FirewallBackend': {'Driver': None}}), 'unknown'),
            ('{not json', 'unknown'),
            ('', 'unknown'),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                proc = self._api_layer(payload)
                self.assertEqual(proc.stdout.strip(), expected, proc.stderr)

    def test_api_failure_is_unknown_without_cli_fallback(self):
        dlog = self.sb.tmp / 'docker.log'
        clog = self.sb.tmp / 'curl.log'
        for rc in ('7', '22', '28'):
            if dlog.exists(): dlog.unlink()
            if clog.exists(): clog.unlink()
            proc = self._api_layer('{}', {'CURL_API_RC': rc,
                                          'DOCKER_LOG': str(dlog), 'CURL_LOG': str(clog)})
            self.assertEqual(proc.stdout.strip(), 'unknown', proc.stderr)
            self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip(),
                             'CLI fallback must not run after definitive API failure')
            self.assertIn('--noproxy *', clog.read_text(encoding='utf-8'))

    def test_old_curl_falls_back_to_cli(self):
        # CURL_API_ENABLE=0 имитирует старый curl без --unix-socket (rc=2) → CLI.
        dlog = self.sb.tmp / 'docker.log'
        env = {'CURL_API_ENABLE': '0', 'FAKE_DOCKER_DRIVER': 'nftables',
               'DOCKER_LOG': str(dlog)}
        proc = self.sb.driver('docker_layer', env=env)
        self.assertEqual(proc.stdout.strip(), 'unsupported', proc.stderr)
        self.assertTrue(dlog.read_text(encoding='utf-8').strip())

    def test_docker_host_and_context_handling(self):
        dlog = self.sb.tmp / 'docker.log'
        clog = self.sb.tmp / 'curl.log'
        env = {'CURL_API_ENABLE': '1',
               'CURL_API_JSON': json.dumps({'ServerVersion': '28.1.1', 'ApiVersion': '1.48',
                                            'FirewallBackend': {'Driver': 'iptables'}}),
               'DOCKER_HOST': 'unix:///custom/docker.sock',
               'CURL_LOG': str(clog), 'DOCKER_LOG': str(dlog)}
        proc = self.sb.driver('docker_layer', env=env)
        self.assertEqual(proc.stdout.strip(), 'iptables', proc.stderr)
        self.assertIn('--unix-socket /custom/docker.sock', clog.read_text(encoding='utf-8'))
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip())
        for extra in ({'DOCKER_HOST': 'tcp://192.0.2.1:2375'},
                      {'DOCKER_CONTEXT': 'remote'}):
            if dlog.exists(): dlog.unlink()
            if clog.exists(): clog.unlink()
            e = {'CURL_API_ENABLE': '1', 'FAKE_DOCKER_DRIVER': 'iptables',
                 'DOCKER_LOG': str(dlog), 'CURL_LOG': str(clog)}
            e.update(extra)
            proc = self.sb.driver('docker_layer', env=e)
            self.assertEqual(proc.stdout.strip(), 'iptables', proc.stderr)
            self.assertTrue(dlog.read_text(encoding='utf-8').strip(),
                            'non-unix DOCKER_HOST/DOCKER_CONTEXT must use CLI')
            self.assertFalse(clog.exists() and clog.read_text(encoding='utf-8').strip())

    def test_no_docker_is_absent(self):
        proc = self.sb.run_code('reset_backend_cache; PATH="$SANDBOX/empty"; docker_layer')
        self.assertEqual(proc.stdout.strip(), 'absent', proc.stderr)


class BackendSelectionTests(SandboxCase):
    def _detect(self):
        return self.sb.run_code(
            'detect_backend; rc=$?; '
            'echo "rc=$rc err=$BACKEND_ERROR bin=$IPT4 mode=$MODE4"')

    def test_ambiguous_when_both_backends_see_docker_user(self):
        self.sb.add_legacy()
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt4l.json')
        proc = self._detect()
        self.assertIn('rc=1', proc.stdout)
        self.assertIn('err=ambiguous', proc.stdout)

    def test_mismatch_when_neither_backend_owns_forward(self):
        self.sb.add_legacy()
        chains = {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt4l.json')
        proc = self._detect()
        self.assertIn('rc=1', proc.stdout)
        self.assertIn('err=mismatch', proc.stdout)

    def test_visible_legacy_chain_is_selected(self):
        self.sb.add_legacy()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']],
                         'DOCKER-USER': []}, 'ipt4l.json')
        proc = self._detect()
        self.assertIn('rc=0', proc.stdout)
        self.assertIn('bin=iptables-legacy', proc.stdout)
        self.assertIn('mode=docker', proc.stdout)

    def test_forward_fallback_without_docker_user(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': [['-j', 'DOCKER']]})
        proc = self._detect()
        self.assertIn('rc=0', proc.stdout)
        self.assertIn('bin=iptables', proc.stdout)
        self.assertIn('mode=forward', proc.stdout)

    def test_same_real_backend_alias_is_not_ambiguous(self):
        self.sb.add_legacy()
        self.sb.add_readlink_alias()
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt6.json')
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        proc = self.sb.run_code(
            'detect_backend; echo "rc=$? err=$BACKEND_ERROR bin=$IPT4 mode=$MODE4"',
            env=env)
        self.assertIn('rc=0', proc.stdout)
        self.assertIn('err=', proc.stdout)
        self.assertIn('bin=iptables', proc.stdout)
        self.assertIn('mode=docker', proc.stdout)
        self.assert_rc(self.sb.driver('cmd_on', env=env), 0)
        self.assert_rc(self.sb.driver('cmd_verify', env=env), 0)
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: ok', status.stdout)
        self.assertIn('docker_layer: iptables', status.stdout)
        self.assertIn('docker_enforcement: ok', status.stdout)
        self.assertIn('mode: docker', status.stdout)


class TopologyTests(SandboxCase):
    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def test_docker_mode_topology_and_strict_verify(self):
        self._docker_host()
        proc = self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assert_rc(proc, 0)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['INPUT'][0], ['-j', 'RKN_EXTRA_IN'])
        self.assertEqual(chains['OUTPUT'][0], ['-j', 'RKN_EXTRA_OUT'])
        self.assertEqual(chains['FORWARD'][0], ['-j', 'DOCKER-USER'])
        self.assertEqual(chains['DOCKER-USER'][0], ['-j', 'RKN_EXTRA_DOCKER'])
        self.assertEqual(chains['RKN_EXTRA_DOCKER'],
                         [['-j', 'RKN_EXTRA_IN'], ['-j', 'RKN_EXTRA_OUT']])
        # прямых FORWARD -> RKN_EXTRA_* нет
        for rule in chains['FORWARD']:
            self.assertNotIn('RKN_EXTRA_IN', rule)
            self.assertNotIn('RKN_EXTRA_OUT', rule)
        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assert_rc(verify, 0)

    def test_old_docker_without_firewallbackend_is_iptables(self):
        self._docker_host()
        env = {'FAKE_DOCKER_RC': '1', 'FAKE_DOCKER_INFO_RC': '0',
               'FAKE_DOCKER_VERSION': '20.10.24'}
        self.assert_rc(self.sb.driver('cmd_on', env=env), 0)
        self.assert_rc(self.sb.driver('cmd_verify', env=env), 0)
        status = self.sb.driver('cmd_status', env=env)
        self.assert_rc(status, 0)
        self.assertIn('docker_layer: iptables', status.stdout)
        self.assertIn('docker_enforcement: ok', status.stdout)
        self.assertIn('health: ok', status.stdout)
        self.assertIn('firewall_health: ok', status.stdout)
        self.assertRegex(status.stdout, r'mode: (docker|mixed)')

    def test_forward_fallback_uses_dispatcher(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': [['-j', 'DOCKER']]})
        self.sb.set_sets(sets_payload())
        proc = self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assert_rc(proc, 0)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['FORWARD'][0], ['-j', 'RKN_EXTRA_DOCKER'])
        self.assertNotIn('DOCKER-USER', chains)
        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assert_rc(verify, 0)

    def test_verify_rejects_missing_and_duplicate_jump(self):
        self._docker_host()
        self.assert_rc(self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'}), 0)
        proc = self.sb.run_code(
            'iptables -D INPUT 1; cmd_verify >/dev/null 2>&1; echo "rc=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=1', proc.stdout)
        proc = self.sb.run_code(
            'cmd_on >/dev/null 2>&1; iptables -I INPUT 1 -j RKN_EXTRA_IN; '
            'cmd_verify >/dev/null 2>&1; echo "rc=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=1', proc.stdout)

    def test_idle_when_both_flags_off(self):
        self._docker_host()
        self.assert_rc(self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'}), 0)
        proc = self.sb.run_code(
            'cmd_set block_in=off block_out=off >/dev/null; echo "rc=$?"; cmd_status',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=0', proc.stdout)
        self.assertIn('health: idle', proc.stdout)

    def test_native_nft_removes_our_jump_but_keeps_foreign_rules(self):
        foreign = ['-m', 'comment', '--comment', 'foreign-rule']
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']],
                  'DOCKER-USER': [['-j', 'RKN_EXTRA_DOCKER'], list(foreign)]}
        self.sb.set_ipt(chains)
        self.sb.set_sets(sets_payload())
        proc = self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        after = self.sb.get_ipt()['chains']
        # M4: наш jump снят (иначе вечный stale_jump), чужое правило не тронуто
        self.assertEqual(after['DOCKER-USER'], [foreign])
        self.assertEqual(after['FORWARD'], chains['FORWARD'])
        status = self.sb.driver('cmd_status', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assertIn('docker_layer: unsupported', status.stdout)
        self.assertIn('docker_nft_backend_unsupported', status.stdout)
        self.assertNotIn('docker_nft_backend_stale_jump', status.stdout)
        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assertIn('docker_nft_backend_unsupported', verify.stderr)
        self.assertNotIn('stale_jump', verify.stderr)

    def test_switch_to_unsupported_drops_fallback_jumps(self):
        # fallback (FORWARD -> RKN_EXTRA_DOCKER, v6 без DOCKER-USER), затем
        # docker объявляет nft-backend: наши jump'ы обязаны исчезнуть.
        (self.sb.conf / 'config').write_text('RKN_DOCKER_ENFORCEMENT="disabled"\n',
                                             encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER']]})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.assertEqual(self.sb.get_ipt()['chains']['FORWARD'][0],
                         ['-j', 'RKN_EXTRA_DOCKER'])
        self.assertEqual(self.sb.get_ipt('ipt6.json')['chains']['FORWARD'][0],
                         ['-j', 'RKN_EXTRA_DOCKER'])
        proc = self.sb.run_code(
            'cmd_on >/dev/null 2>&1; echo "rc=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"',
            env={'FAKE_DOCKER_DRIVER': 'nftables', 'RKN_HAVE6': '1'})
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('verify=0', proc.stdout)
        for state in ('ipt4.json', 'ipt6.json'):
            chains = self.sb.get_ipt(state)['chains']
            for chain in ('FORWARD', 'DOCKER-USER'):
                for rule in chains.get(chain, []):
                    self.assertNotIn('RKN_EXTRA_DOCKER', rule, (state, chain, rule))

    def test_native_nft_disabled_allows_host_only(self):
        (self.sb.conf / 'config').write_text('RKN_DOCKER_ENFORCEMENT="disabled"\n',
                                             encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets(sets_payload())
        proc = self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assert_rc(proc, 0)
        chains = self.sb.get_ipt()['chains']
        self.assertNotIn('DOCKER-USER', chains)
        self.assertEqual(chains['FORWARD'], [])
        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assert_rc(verify, 0)
        status = self.sb.driver('cmd_status', env={'FAKE_DOCKER_DRIVER': 'nftables'})
        self.assertIn('docker_enforcement: disabled', status.stdout)
        self.assertIn('docker_enforcement_disabled', status.stdout)
class CacheTests(SandboxCase):
    def seed(self):
        proc = self.sb.run_code(SEED_CACHE)
        self.assertIn('cache_rc=0', proc.stdout, proc.stderr)

    def _restore(self):
        return self.sb.run_code(
            'restore_cache; echo "rc=$?"; echo "v6=$RESTORE_V6_OK"')

    def test_cold_boot_creates_sets_from_manifest(self):
        self.seed()
        self.sb.set_sets({})
        proc = self._restore()
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('v6=1', proc.stdout)
        sets = self.sb.get_sets()['sets']
        self.assertEqual(sets['rkn_extra_in4']['entries'], ['1.2.3.0/24', '9.9.9.9'])
        self.assertEqual(sets['rkn_extra_out4']['entries'], ['5.6.7.0/24'])

    def test_truncated_dump_is_rejected(self):
        self.seed()
        dump = self.sb.cache / 'sets.dump'
        dump.write_bytes(dump.read_bytes()[:25])
        proc = self._restore()
        self.assertIn('rc=1', proc.stdout, proc.stderr)

    def test_bad_sha_is_rejected(self):
        self.seed()
        self._mutate_sha('rkn_extra_in4')
        proc = self._restore()
        self.assertIn('rc=1', proc.stdout, proc.stderr)

    def test_hot_swap_replaces_existing_set(self):
        self.seed()
        proc = self.sb.run_code(
            "printf 'add rkn_extra_in4 9.9.9.0/24\\n' | ipset restore; "
            'restore_cache; echo "rc=$?"')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        sets = self.sb.get_sets()['sets']
        self.assertEqual(sets['rkn_extra_in4']['entries'], ['1.2.3.0/24', '9.9.9.9'])

    def test_manifest_v6_failure_is_fail_closed(self):
        self.seed()
        self._mutate_sha('rkn_extra_in6')
        proc = self._restore()
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        self.assertIn('v6=0', proc.stdout)
        sets = self.sb.get_sets()['sets']
        self.assertEqual(sets['rkn_extra_in4']['entries'], ['1.2.3.0/24', '9.9.9.9'])

    def test_manifest_without_v6_is_still_allowed(self):
        self.seed()
        # Убираем v6-наборы из манифеста и dump: старый ipv4-only кэш.
        manifest = self.sb.cache / 'manifest.json'
        lines = [ln for ln in manifest.read_text(encoding='utf-8').splitlines()
                 if '"rkn_extra_in6":' not in ln and '"rkn_extra_out6":' not in ln]
        manifest.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        dump = self.sb.cache / 'sets.dump'
        dump.write_text('\n'.join(
            ln for ln in dump.read_text(encoding='utf-8').splitlines()
            if 'rkn_extra_in6' not in ln and 'rkn_extra_out6' not in ln) + '\n',
            encoding='utf-8')
        self.sb.set_sets({})
        proc = self._restore()
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('v6=1', proc.stdout)

    def _mutate_sha(self, setname):
        path = self.sb.cache / 'manifest.json'
        out = []
        for line in path.read_text(encoding='utf-8').splitlines():
            if '"%s":' % setname in line:
                head, sep, _ = line.partition('"sha256": "')
                line = head + sep + ('0' * 64) + '"' + '}'
            out.append(line)
        path.write_text('\n'.join(out) + '\n', encoding='utf-8')


class LifecycleTests(SandboxCase):
    def test_on_failure_converges_to_baseline_off(self):
        # Отказ применения (restore не смог) при выключенном контуре: state
        # остаётся off, jump'ы сняты, причина записана (B2: off — не «idle»).
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets(sets_payload())
        proc = self.sb.run_code(
            'cmd_on; echo "rc=$?"; echo "state=$(get_state)"; '
            'verify_clean >/dev/null 2>&1; echo "clean=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_RESTORE_FAIL': 'hard'})
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        self.assertIn('state=off', proc.stdout)
        self.assertIn('clean=0', proc.stdout)
        baseline = (self.sb.conf / 'baseline').read_text(encoding='utf-8')
        self.assertNotIn('|', baseline)
        self.assertIn('BASELINE_LAYER=', baseline)

    def test_off_removes_every_jump(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        self.assert_rc(self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'}), 0)
        proc = self.sb.run_code(
            'cmd_off; echo "rc=$?"; echo "state=$(get_state)"; '
            'verify_clean >/dev/null 2>&1; echo "clean=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('state=off', proc.stdout)
        self.assertIn('clean=0', proc.stdout)


class UninstallTests(SandboxCase):
    def test_tar_failure_keeps_active_files(self):
        (self.sb.conf / 'keep.me').write_text('x', encoding='utf-8')
        failbin = self.sb.tmp / 'failbin'
        failbin.mkdir()
        self.sb._write_bytes(failbin / 'tar', TAR_FAIL_STUB)
        env = {'PATH': str(failbin) + os.pathsep + self.sb.env['PATH'],
               'FAKE_DOCKER_DRIVER': 'iptables'}
        proc = self.sb.driver('cmd_uninstall', env=env)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertTrue((self.sb.conf / 'keep.me').exists())
        self.assertFalse(any(p.name.startswith('rkn-extra-block.old-')
                             for p in self.sb.units.iterdir()))


class ListsTests(SandboxCase):
    def setUp(self):
        super().setUp()
        self.sb.set_sets({'sets': {
            'rkn_extra_in4': {'family': 'inet', 'hashsize': 1024,
                              'maxelem': 65536, 'entries': ['1.2.3.0/24']}}})

    def _swap(self, text):
        src = self.sb.tmp / 'list.ipset'
        src.write_text(text, encoding='utf-8')
        return self.sb.run_code(
            'swap_list http://example/list rkn_extra_in4 inet; echo "rc=$?"',
            env={'CURL_SRC': str(src)})

    def test_rejects_slash_zero_and_keeps_old(self):
        proc = self._swap('add blacklist 0.0.0.0/0\n')
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        entries = self.sb.get_sets()['sets']['rkn_extra_in4']['entries']
        self.assertEqual(entries, ['1.2.3.0/24'])

    def test_rejects_options_and_keeps_old(self):
        proc = self._swap('add blacklist 1.2.3.0/24 timeout 100\n')
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        entries = self.sb.get_sets()['sets']['rkn_extra_in4']['entries']
        self.assertEqual(entries, ['1.2.3.0/24'])

    def test_accepts_valid_list(self):
        proc = self._swap('add blacklist 7.7.7.0/24\n')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        entries = self.sb.get_sets()['sets']['rkn_extra_in4']['entries']
        self.assertEqual(entries, ['7.7.7.0/24'])

    def test_accepts_bare_ipv4_as_slash32(self):
        proc = self._swap('add blacklist 7.7.7.7\n')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        entries = self.sb.get_sets()['sets']['rkn_extra_in4']['entries']
        self.assertEqual(entries, ['7.7.7.7'])


class CidrTests(SandboxCase):
    def _valid(self, cidr, fam):
        proc = self.sb.driver('valid_cidr', cidr, fam)
        return proc.returncode == 0

    def test_bare_ipv4_is_slash32(self):
        self.assertTrue(self._valid('127.0.0.2', 'inet'))
        self.assertTrue(self._valid('195.58.29.57', 'inet'))

    def test_bare_ipv6_is_slash128(self):
        self.assertTrue(self._valid('2001:db8::1', 'inet6'))
        self.assertTrue(self._valid('2a00:bdc0:e004::', 'inet6'))

    def test_explicit_cidrs_still_valid(self):
        self.assertTrue(self._valid('10.0.0.0/8', 'inet'))
        self.assertTrue(self._valid('2001:db8::/32', 'inet6'))

    def test_slash_zero_and_bad_values_rejected(self):
        self.assertFalse(self._valid('0.0.0.0/0', 'inet'))
        self.assertFalse(self._valid('::/0', 'inet6'))
        self.assertFalse(self._valid('1.2.3.999', 'inet'))
        self.assertFalse(self._valid('not-an-ip', 'inet'))


class RuleTextTests(SandboxCase):
    def test_log_rules_have_no_default_log_level(self):
        out = self.sb.driver('chain_rules', '4', 'RKN_EXTRA_IN').stdout
        self.assertIn('--log-prefix "RKN_EXTRA_IN "', out)
        self.assertNotIn('--log-level', out)

    def test_general_reject_is_explicit_per_family(self):
        v4 = self.sb.driver('chain_rules', '4', 'RKN_EXTRA_OUT').stdout
        v6 = self.sb.driver('chain_rules', '6', 'RKN_EXTRA_OUT').stdout
        self.assertIn('--reject-with tcp-reset', v4)
        self.assertIn('--reject-with icmp-port-unreachable', v4)
        self.assertNotIn('icmp6-port-unreachable', v4)
        self.assertIn('--reject-with icmp6-port-unreachable', v6)


class StatusTests(SandboxCase):
    def test_status_fields_and_rc0(self):
        proc = self.sb.run_code(
            'cmd_status; echo "rc=$?"',
            env={'FAKE_DOCKER_RC': '1', 'FAKE_DOCKER_INFO_RC': '1'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        for token in ('state:', 'firewall_health:', 'lists_health:',
                      'telemetry_health:', 'docker_layer:', 'docker_enforcement:',
                      'mode:', 'update_status:', 'health:', 'telemetry_epoch: v5'):
            self.assertIn(token, proc.stdout)
        self.assertIn('docker_layer: unknown', proc.stdout)
        self.assertIn('health: idle', proc.stdout)

    def test_status_rc0_even_with_ambiguous_backend(self):
        self.sb.add_legacy()
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt4l.json')
        proc = self.sb.run_code(
            'cmd_status >/dev/null; echo "rc=$?"', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=0', proc.stdout)


class UnitsTests(unittest.TestCase):
    def _heredoc(self, marker):
        text = SCRIPT.read_text(encoding='utf-8')
        start = text.index(marker)
        start = text.index("<<'EOF'", start)
        start = text.index('\n', start) + 1
        end = text.index('\nEOF\n', start)
        return text[start:end].strip()

    def test_ensure_units_match_embedded_copies(self):
        self.assertEqual(
            self._heredoc('cat > "$dir/rkn-extra-block-ensure.service.tmp"'),
            ENSURE_SERVICE.read_text(encoding='utf-8').strip())
        self.assertEqual(
            self._heredoc('cat > "$dir/rkn-extra-block-ensure.timer.tmp"'),
            ENSURE_TIMER.read_text(encoding='utf-8').strip())

    def test_ensure_timer_reconciles_without_network_or_lists(self):
        text = ENSURE_TIMER.read_text(encoding='utf-8')
        self.assertIn('OnBootSec=30', text)
        self.assertIn('OnUnitActiveSec=60', text)
        self.assertNotIn('network-online', text)
        service = ENSURE_SERVICE.read_text(encoding='utf-8')
        self.assertIn('ensure-jumps', service)
        self.assertNotIn('Restart=', service)
        self.assertIn('After=rkn-extra-block.service', service)
        self.assertNotIn('[Install]', service)
        self.assertNotIn('WantedBy=multi-user.target', service)

    def test_installer_and_repair_do_not_enable_ensure_service(self):
        installer = INSTALL.read_text(encoding='utf-8')
        self.assertNotIn('systemctl enable rkn-extra-block-ensure.service', installer)
        self.assertIn('systemctl disable rkn-extra-block-ensure.service', installer)
        script = SCRIPT.read_text(encoding='utf-8')
        self.assertNotIn('systemctl enable rkn-extra-block-ensure.service', script)
        self.assertIn('systemctl disable rkn-extra-block-ensure.service', script)
        self.assertIn('flock -w "$wait" 9', script)
        self.assertIn('lock_try || exit 0', script)

    def test_base_units_still_match_embedded_copies(self):
        self.assertEqual(
            self._heredoc('cat > "$UNIT_SERVICE.tmp"'),
            UNIT_SERVICE.read_text(encoding='utf-8').strip())
        self.assertEqual(
            self._heredoc('cat > "$UNIT_TIMER.tmp"'),
            UNIT_TIMER.read_text(encoding='utf-8').strip())

    def test_installer_verifies_with_verify_not_status(self):
        text = INSTALL.read_text(encoding='utf-8')
        self.assertIn('if /usr/local/sbin/rkn-extra-block verify; then', text)
        self.assertIn('rkn-extra-block-ensure.service', text)
        self.assertIn('RKN_DOCKER_ENFORCEMENT', text)


class BootTests(SandboxCase):
    def test_boot_state_off_returns_zero_even_if_update_fails(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        proc = self.sb.run_code(
            'cmd_boot >/dev/null 2>&1; echo "rc=$?"; echo "state=$(get_state)"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'CURL_FAIL': '1'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('state=off', proc.stdout)

    def test_boot_state_on_without_cache_and_no_network_is_nonzero(self):
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        proc = self.sb.run_code(
            'cmd_boot >/dev/null 2>&1; echo "rc=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'CURL_FAIL': '1'})
        self.assertIn('rc=1', proc.stdout, proc.stderr)

    def test_boot_state_on_restores_cache_without_network(self):
        self.assertIn('cache_rc=0', self.sb.run_code(SEED_CACHE).stdout)
        self.sb.set_sets({})
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        proc = self.sb.run_code(
            'cmd_boot >/dev/null 2>&1; echo "rc=$?"; echo "in4=$(set_count rkn_extra_in4)"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'CURL_FAIL': '1'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('in4=2', proc.stdout)

    def test_boot_probes_docker_once_despite_list_update(self):
        self.assertIn('cache_rc=0', self.sb.run_code(SEED_CACHE).stdout)
        self.sb.set_sets({})
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        clog = self.sb.tmp / 'curl.log'
        env = {'CURL_API_ENABLE': '1',
               'CURL_API_JSON': json.dumps({'ServerVersion': '28.1.1', 'ApiVersion': '1.48',
                                            'FirewallBackend': {'Driver': 'iptables'}}),
               'CURL_LOG': str(clog), 'CURL_FAIL': '1'}
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG"; reset_backend_cache; cmd_boot >/dev/null 2>&1; echo "rc=$?"',
            env=env)
        self.assertEqual(proc.stdout.strip(), 'rc=0', proc.stdout + proc.stderr)
        info = [l for l in clog.read_text(encoding='utf-8').splitlines()
                if l.strip() and '--unix-socket' in l and 'localhost/info' in l]
        self.assertEqual(len(info), 1, info)


class EnsureTests(SandboxCase):
    def test_ensure_returns_zero_and_records_missing_lists(self):
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        proc = self.sb.run_code(
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('lists_missing', proc.stdout)

    def test_ensure_returns_zero_on_backend_error(self):
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.add_legacy()
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt4l.json')
        proc = self.sb.run_code(
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('backend_ambiguous', proc.stdout)

    def _ready_docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def _api_env(self, clog, dlog):
        return {'CURL_API_ENABLE': '1',
                'CURL_API_JSON': json.dumps({'ServerVersion': '28.1.1', 'ApiVersion': '1.48',
                                             'FirewallBackend': {'Driver': 'iptables'}}),
                'CURL_LOG': str(clog), 'DOCKER_LOG': str(dlog)}

    def test_ensure_fast_path_does_not_probe_docker(self):
        self._ready_docker_host()
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        self.assert_rc(self.sb.driver('cmd_on', env=env), 0)
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG" "$DOCKER_LOG"; reset_backend_cache; '
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"', env=env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('rc=0 ok', proc.stdout)
        self.assertFalse(clog.exists() and clog.read_text(encoding='utf-8').strip(),
                         'fast path must not call curl')
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip(),
                         'fast path must not call docker CLI')

    def test_ensure_one_probe_and_restores_missing_jump(self):
        self._ready_docker_host()
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        self.assert_rc(self.sb.driver('cmd_on', env=env), 0)
        chains = self.sb.get_ipt()['chains']
        chains['DOCKER-USER'] = []
        self.sb.set_ipt(chains)
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG" "$DOCKER_LOG"; reset_backend_cache; '
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"', env=env)
        self.assertIn('rc=0 ok', proc.stdout, proc.stderr)
        self.assertIn(['-j', 'RKN_EXTRA_DOCKER'],
                      self.sb.get_ipt()['chains']['DOCKER-USER'])
        curl_lines = [l for l in clog.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(curl_lines), 1, curl_lines)
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip())

    def test_ensure_state_off_skips_docker_probe(self):
        (self.sb.conf / 'state').write_text('off', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG" "$DOCKER_LOG"; reset_backend_cache; '
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"', env=env)
        self.assertIn('rc=0 ok', proc.stdout, proc.stderr)
        self.assertFalse(clog.exists() and clog.read_text(encoding='utf-8').strip())
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip())

    def test_transient_unknown_is_not_cached(self):
        # In-process: first probe fails (rc 7) -> unknown (not cached),
        # second succeeds -> iptables (cached), third reuses cache (no curl).
        self._ready_docker_host()
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        env.update({'CURL_FAIL_AFTER_FILE': str(self.sb.tmp / 'curl_arm'),
                    'CURL_FAIL_COUNTER_FILE': str(self.sb.tmp / 'curl_once.done')})
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG" "$DOCKER_LOG" "$SANDBOX/curl_once.done" "$SANDBOX/curl_arm"; '
            'reset_backend_cache; touch "$SANDBOX/curl_arm"; '
            'docker_layer > "$SANDBOX/d1"; docker_layer > "$SANDBOX/d2"; docker_layer > "$SANDBOX/d3"; '
            'echo "d1=$(cat "$SANDBOX/d1") d2=$(cat "$SANDBOX/d2") d3=$(cat "$SANDBOX/d3")"',
            env=env)
        self.assertIn('d1=unknown d2=iptables d3=iptables', proc.stdout, proc.stderr)
        curl_lines = [l for l in clog.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(curl_lines), 2, curl_lines)
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip())

    def test_fast_path_rechecks_stale_cache_after_layer_switch(self):
        self._ready_docker_host()
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        self.assert_rc(self.sb.driver('cmd_on', env=env), 0)
        nft_env = dict(env, CURL_API_JSON=json.dumps({
            'ServerVersion': '28.1.1', 'ApiVersion': '1.48',
            'FirewallBackend': {'Driver': 'nftables'}}))
        proc = self.sb.run_code(
            'printf "iptables 1\\n" > "$DOCKER_CACHE_FILE"; '
            'rm -f "$CURL_LOG" "$DOCKER_LOG"; reset_backend_cache; '
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"', env=nft_env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertNotIn('rc=0 ok', proc.stdout)
        self.assertIn('verify_failed', proc.stdout)
        curl_lines = [l for l in clog.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertTrue(curl_lines, 'stale cache must force a new Docker probe')
        chains = self.sb.get_ipt()['chains']
        self.assertNotIn(['-j', 'RKN_EXTRA_DOCKER'], chains.get('DOCKER-USER', []))
        for rule in chains.get('FORWARD', []):
            self.assertNotIn('RKN_EXTRA_DOCKER', rule)
            self.assertNotIn('RKN_EXTRA_IN', rule)
            self.assertNotIn('RKN_EXTRA_OUT', rule)

    def test_repeated_detect_backend_reuses_docker_probe(self):
        self._ready_docker_host()
        clog = self.sb.tmp / 'curl.log'; dlog = self.sb.tmp / 'docker.log'
        env = self._api_env(clog, dlog)
        proc = self.sb.run_code(
            'rm -f "$CURL_LOG" "$DOCKER_LOG"; reset_backend_cache; '
            'detect_backend; detect_backend; detect_backend', env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # 3 вызова detect_backend — один Docker API-запрос, CLI не вызывается.
        curl_lines = [l for l in clog.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertEqual(len(curl_lines), 1, curl_lines)
        self.assertFalse(dlog.exists() and dlog.read_text(encoding='utf-8').strip())


class LogrotateTests(SandboxCase):
    def test_write_units_creates_and_backs_up_logrotate(self):
        path = self.sb.tmp / 'logrotate-rkn-extra-block'
        proc = self.sb.run_code('write_units; echo "rc=$?"; cat "$LOGROTATE_FILE"')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('/var/log/rkn-extra-block.log', proc.stdout)
        self.assertIn('copytruncate', proc.stdout)
        self.assertTrue(path.exists())
        self.assertFalse(list(self.sb.tmp.glob('logrotate-rkn-extra-block.bak.*')))
        # unchanged content is idempotent (no backups)
        proc = self.sb.run_code('write_units; echo "rc=$?"')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertFalse(list(self.sb.tmp.glob('logrotate-rkn-extra-block.bak.*')))
        # changed existing config is backed up before replacement
        path.write_text('# old config\n', encoding='utf-8')
        proc = self.sb.run_code('write_units; echo "rc=$?"')
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('/var/log/rkn-extra-block.log', path.read_text(encoding='utf-8'))
        self.assertEqual(len(list(self.sb.tmp.glob('logrotate-rkn-extra-block.bak.*'))), 1)


TAR_OK_STUB = '''#!/usr/bin/env bash
if [ "$1" = "czf" ]; then
    out="$2"
    mkdir -p "$(dirname "$out")"
    : > "$out"
    exit 0
fi
exit 0
'''

# sha256sum, который валит только проверку `-c`: имитация повреждённого архива
# (сам архив при этом пишется настоящей утилитой).
def sha_check_fail_stub():
    real = (shutil.which('sha256sum') or '/usr/bin/sha256sum').replace('\\', '/')
    return ('#!/usr/bin/env bash\n'
            'if [ "$1" = "-c" ] || [ "$1" = "--check" ]; then\n'
            '    echo "sha256sum: WARNING: computed checksum did NOT match" >&2\n'
            '    exit 1\n'
            'fi\n'
            'exec "%s" "$@"\n' % real)


def archive_member(path):
    """То же отображение, что _abs_member в скрипте (member в tar uninstall)."""
    p = str(path).replace('\\', '/')
    m = re.match(r'^([A-Za-z]):/(.*)$', p)
    if m:
        return 'drive-%s/%s' % (m.group(1), m.group(2))
    return p[1:] if p.startswith('/') else p


def tar_members(path):
    with tarfile.open(str(path), 'r:gz') as tf:
        names = tf.getnames()
    return {n[2:] if n.startswith('./') else n for n in names}


class UninstallArchiveTests(SandboxCase):
    """B1: архив uninstall полный; B2: teardown только после sha256sum -c."""

    def _seed_units(self):
        for name in ('rkn-extra-block.service', 'rkn-extra-block.timer',
                     'rkn-extra-block-ensure.service', 'rkn-extra-block-ensure.timer',
                     'rkn-agent.service', 'rkn-agent.timer'):
            (self.sb.units / name).write_text('[Unit]\n', encoding='utf-8')

    def _archive(self):
        found = sorted(self.sb.backups.glob('rkn-uninstall-*/source.tgz'))
        self.assertTrue(found, 'uninstall archive not created')
        return found[-1]

    @unittest.skipUnless(os.name == 'posix',
                         'архив uninstall проверяется tar/systemctl: на Windows '
                         'bsdtar трактует пути с диском как удалённый хост')
    def test_archive_contains_logs_units_and_live_diagnostics(self):
        self._seed_units()
        (self.sb.conf / 'keep.me').write_text('x', encoding='utf-8')
        (self.sb.data / 'marker').write_text('x', encoding='utf-8')
        (self.sb.sbin / 'rkn-extra-block').write_text('x', encoding='utf-8')
        (self.sb.sbin / 'rkn-agent-collect').write_text('x', encoding='utf-8')
        (self.sb.tmp / 'rkn-scans.json').write_text('[]', encoding='utf-8')
        self.sb.log.write_text('log line\n', encoding='utf-8')
        (self.sb.tmp / 'logrotate-rkn-extra-block').write_text('# logrotate\n', encoding='utf-8')

        proc = self.sb.driver('cmd_uninstall', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        archive = self._archive()
        self.assertTrue((archive.parent / 'source.tgz.sha256').exists())
        self.assertTrue((archive.parent / 'diagnostic.txt').exists())
        names = tar_members(archive)
        for expected in (archive_member(self.sb.conf),
                         archive_member(self.sb.data),
                         archive_member(self.sb.log),
                         archive_member(self.sb.tmp / 'rkn-scans.json'),
                         archive_member(self.sb.sbin / 'rkn-extra-block'),
                         archive_member(self.sb.sbin / 'rkn-agent-collect'),
                         archive_member(self.sb.units / 'rkn-extra-block.service'),
                         archive_member(self.sb.units / 'rkn-extra-block.timer'),
                         archive_member(self.sb.units / 'rkn-agent.service'),
                         archive_member(self.sb.units / 'rkn-agent.timer'),
                         archive_member(self.sb.tmp / 'logrotate-rkn-extra-block'),
                         'diagnostics/nft.ruleset',
                         'diagnostics/units.txt',
                         'MANIFEST.tsv'):
            self.assertIn(expected, names, sorted(names))
        # .sha256 ссылается на файл относительно своего каталога, а не абсолютным путём
        sidecar = (archive.parent / 'source.tgz.sha256').read_text(encoding='utf-8')
        self.assertIn('source.tgz', sidecar)
        self.assertNotIn(str(archive.parent), sidecar)

    def test_uninstall_removes_agent_units_and_repeats_cleanly(self):
        self._seed_units()
        (self.sb.conf / 'state').write_text('off', encoding='utf-8')
        env = {'FAKE_DOCKER_DRIVER': 'iptables'}
        first = self.sb.driver('cmd_uninstall', env=env)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        for name in ('rkn-agent.service', 'rkn-agent.timer'):
            self.assertFalse((self.sb.units / name).exists(), name)
        units = self.sb.driver('cmd_uninstall', env=env)  # повторный запуск
        self.assertEqual(units.returncode, 0, units.stdout + units.stderr)
        listed = self.sb.run_code('systemctl list-unit-files "rkn*"')
        self.assertNotIn('rkn-agent', listed.stdout, listed.stderr)

    def test_checksum_mismatch_aborts_before_teardown(self):
        (self.sb.conf / 'keep.me').write_text('x', encoding='utf-8')
        failbin = self.sb.tmp / 'shabin'
        failbin.mkdir()
        self.sb._write_bytes(failbin / 'sha256sum', sha_check_fail_stub())
        env = {'PATH': str(failbin) + os.pathsep + self.sb.env['PATH'],
               'FAKE_DOCKER_DRIVER': 'iptables'}
        proc = self.sb.driver('cmd_uninstall', env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue((self.sb.conf / 'keep.me').exists())
        self.assertIn('verification failed', (proc.stdout + proc.stderr).lower())
        # архив собран, но teardown не начался: никаких .old-* каталогов
        self.assertFalse(list(self.sb.tmp.glob('conf.old-*')))


class RestoreTests(SandboxCase):
    def _seed(self):
        (self.sb.conf / 'config').write_text('RKN_DOCKER_ENFORCEMENT=auto\n', encoding='utf-8')
        (self.sb.conf / 'state').write_text('off', encoding='utf-8')
        (self.sb.conf / 'keep.me').write_text('payload', encoding='utf-8')
        (self.sb.cache / 'nets.map').write_text('001.002.003.000\t001.002.003.255\tTEST\n',
                                                encoding='utf-8')
        (self.sb.data / 'marker').write_text('x', encoding='utf-8')
        (self.sb.sbin / 'rkn-extra-block').write_text('#!/usr/bin/env bash\nexit 0\n',
                                                      encoding='utf-8')
        (self.sb.sbin / 'rkn-agent-collect').write_text('x', encoding='utf-8')
        (self.sb.tmp / 'rkn-scans.json').write_text('[]', encoding='utf-8')
        (self.sb.tmp / 'logrotate-rkn-extra-block').write_text('# sentinel\n', encoding='utf-8')
        for name in ('rkn-extra-block.service', 'rkn-extra-block.timer',
                     'rkn-extra-block-ensure.service', 'rkn-extra-block-ensure.timer',
                     'rkn-agent.service', 'rkn-agent.timer'):
            (self.sb.units / name).write_text('[Unit]\n', encoding='utf-8')

    def _uninstall(self):
        proc = self.sb.driver('cmd_uninstall', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        found = sorted(self.sb.backups.glob('rkn-uninstall-*/source.tgz'))
        self.assertTrue(found)
        return str(found[-1]).replace('\\', '/')

    def _restore(self, archive):
        return self.sb.driver('cmd_restore', '--archive', archive,
                              env={'FAKE_DOCKER_DRIVER': 'iptables'})

    def test_restore_returns_working_state_and_verify_zero(self):
        self._seed()
        archive = self._uninstall()
        self.assertFalse(self.sb.conf.exists())
        self.assertFalse((self.sb.units / 'rkn-agent.service').exists())

        proc = self._restore(archive)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue((self.sb.conf / 'state').exists())
        self.assertEqual((self.sb.conf / 'keep.me').read_text(encoding='utf-8'), 'payload')
        self.assertTrue((self.sb.cache / 'nets.map').exists())
        self.assertTrue((self.sb.data / 'marker').exists())
        self.assertTrue((self.sb.tmp / 'rkn-scans.json').exists())
        self.assertTrue((self.sb.tmp / 'logrotate-rkn-extra-block').exists())
        self.assertIn('/var/log/rkn-extra-block.log',
                      (self.sb.tmp / 'logrotate-rkn-extra-block').read_text(encoding='utf-8'))
        self.assertTrue((self.sb.units / 'rkn-extra-block.service').exists())
        self.assertTrue((self.sb.units / 'rkn-agent.service').exists())

        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn('OK:', verify.stdout)

    def test_restore_is_idempotent(self):
        self._seed()
        archive = self._uninstall()
        self.assertEqual(self._restore(archive).returncode, 0)
        second = self._restore(archive)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        verify = self.sb.driver('cmd_verify', env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)

    def test_restore_rejects_missing_archive(self):
        proc = self.sb.driver('cmd_restore', '--archive', '/nonexistent/source.tgz',
                              env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('restore:', proc.stderr)
        self.assertIn('/nonexistent/source.tgz', proc.stderr)


class ModeReasonTests(SandboxCase):
    def test_mixed_v6_without_docker_user_is_explained(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []}, 'ipt6.json')
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        proc = self.sb.driver('cmd_status', env={'FAKE_DOCKER_DRIVER': 'iptables',
                                                'RKN_HAVE6': '1',
                                                'RKN_VERIFY_DELAY': '0'})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('mode: mixed', proc.stdout)
        # `mode:` остаётся прежним машинным полем для панели
        self.assertRegex(proc.stdout, r'(?m)^  mode: (docker|mixed|forward)$')
        reason = re.search(r'(?m)^  mode_reason: (.+)$', proc.stdout)
        self.assertIsNotNone(reason, proc.stdout)
        self.assertTrue(reason.group(1).startswith('v6: '), reason.group(1))
        self.assertIn('DOCKER-USER', reason.group(1))

    def test_docker_both_families_reason_names_docker(self):
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []}
        self.sb.set_ipt(chains)
        self.sb.set_ipt(chains, 'ipt6.json')
        (self.sb.conf / 'state').write_text('off', encoding='utf-8')
        proc = self.sb.driver('cmd_status', env={'FAKE_DOCKER_DRIVER': 'iptables',
                                                'RKN_HAVE6': '1'})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('mode: docker', proc.stdout)
        self.assertIn('mode_reason: v4: docker, v6: docker', proc.stdout)


class FrontendSweepTests(SandboxCase):
    def _mixed_states(self):
        self.sb.add_legacy()
        legacy = {'INPUT': [['-j', 'RKN_EXTRA_IN']],
                  'OUTPUT': [['-j', 'RKN_EXTRA_OUT']],
                  'FORWARD': [['-j', 'DOCKER-USER']],
                  'DOCKER-USER': [['-j', 'RKN_EXTRA_DOCKER']],
                  'RKN_EXTRA_IN': [], 'RKN_EXTRA_OUT': [], 'RKN_EXTRA_DOCKER': []}
        nft = {'INPUT': [['-j', 'RKN_EXTRA_IN']],
               'OUTPUT': [['-j', 'RKN_EXTRA_OUT']],
               'FORWARD': [['-j', 'RKN_EXTRA_OUT']],
               'RKN_EXTRA_IN': [], 'RKN_EXTRA_OUT': [], 'RKN_EXTRA_DOCKER': []}
        self.sb.set_ipt(legacy, 'ipt4l.json')
        self.sb.set_ipt(nft, 'ipt4.json')

    def _assert_no_rules(self, state):
        chains = self.sb.get_ipt(state)['chains']
        for name in ('INPUT', 'OUTPUT', 'FORWARD', 'DOCKER-USER'):
            for rule in chains.get(name, []):
                for target in ('RKN_EXTRA_IN', 'RKN_EXTRA_OUT', 'RKN_EXTRA_DOCKER'):
                    self.assertNotIn(target, rule, (state, name, rule))

    def test_off_sweeps_legacy_selected_and_nft_stale(self):
        self._mixed_states()
        self.sb.set_sets(sets_payload())
        proc = self.sb.run_code(
            'cmd_off; echo "rc=$?"; verify_clean >/dev/null 2>&1; echo "clean=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables-legacy'})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('clean=0', proc.stdout)
        self._assert_no_rules('ipt4l.json')
        self._assert_no_rules('ipt4.json')

    def test_uninstall_sweeps_all_frontends_and_cleans_runtime(self):
        self._mixed_states()
        self.sb.set_sets(sets_payload())
        (self.sb.conf / 'keep').write_text('x', encoding='utf-8')
        (self.sb.data / 'cache').write_text('x', encoding='utf-8')
        (self.sb.sbin / 'rkn-extra-block').write_text('x', encoding='utf-8')
        (self.sb.sbin / 'rkn-agent-collect').write_text('x', encoding='utf-8')
        for name in ('rkn-extra-block.service', 'rkn-extra-block.timer',
                     'rkn-extra-block-ensure.service', 'rkn-extra-block-ensure.timer'):
            (self.sb.units / name).write_text('[Unit]\n', encoding='utf-8')
        dropdir = self.sb.units / 'rkn-extra-block.service.d'
        dropdir.mkdir()
        (dropdir / '10-rkn-after.conf').write_text('[Unit]\n', encoding='utf-8')
        ensure_status = self.sb.tmp / 'ensure.status'
        ensure_status.write_text('old\n', encoding='utf-8')

        okbin = self.sb.tmp / 'okbin'
        okbin.mkdir()
        self.sb._write_bytes(okbin / 'tar', TAR_OK_STUB)
        env = {'PATH': str(okbin) + os.pathsep + self.sb.env['PATH'],
               'FAKE_DOCKER_DRIVER': 'iptables-legacy'}
        proc = self.sb.driver('cmd_uninstall', env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self._assert_no_rules('ipt4l.json')
        self._assert_no_rules('ipt4.json')
        for state in ('ipt4l.json', 'ipt4.json'):
            chains = self.sb.get_ipt(state)['chains']
            for name in ('RKN_EXTRA_IN', 'RKN_EXTRA_OUT', 'RKN_EXTRA_DOCKER'):
                self.assertNotIn(name, chains, (state, name))
        self.assertFalse(self.sb.conf.exists())
        self.assertFalse(self.sb.data.exists())
        self.assertTrue(list(self.sb.tmp.glob('conf.old-*')))
        self.assertFalse(ensure_status.exists())
        self.assertFalse(dropdir.exists())
        for name in ('rkn-extra-block.service', 'rkn-extra-block.timer',
                     'rkn-extra-block-ensure.service', 'rkn-extra-block-ensure.timer'):
            self.assertFalse((self.sb.units / name).exists())


class MigrationTests(SandboxCase):
    def test_dispatcher_added_before_direct_forward_jumps_removed(self):
        log = self.sb.tmp / 'iptables.log'
        self.sb.set_ipt({'INPUT': [['-j', 'RKN_EXTRA_IN']],
                         'OUTPUT': [['-j', 'RKN_EXTRA_OUT']],
                         'FORWARD': [['-j', 'RKN_EXTRA_OUT'], ['-j', 'RKN_EXTRA_IN']]})
        self.sb.set_sets(sets_payload())
        dump = self.sb.tmp / 'restore.dump'
        proc = self.sb.run_code(
            'cmd_on; echo "rc=$?"; cmd_verify >/dev/null 2>&1; echo "verify=$?"',
            env={'FAKE_DOCKER_DRIVER': '', 'IPT_LOG': str(log),
                 'IPT_RESTORE_DUMP': str(dump)})
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['FORWARD'], [['-j', 'RKN_EXTRA_DOCKER']])
        # диспетчер ставится ТОЙ ЖЕ транзакцией, что и цепочки...
        self.assertIn('-I FORWARD 1 -j RKN_EXTRA_DOCKER',
                      dump.read_text(encoding='utf-8'))
        # ...а прямые jump'ы FORWARD снимаются уже после неё
        ops = strip_lock_wait(log.read_text(encoding='utf-8').splitlines())
        restore_at = next(i for i, line in enumerate(ops)
                          if line.startswith('[iptables-restore]'))
        first_del = next((i for i, line in enumerate(ops)
                          if line.startswith('-D FORWARD ')), None)
        self.assertIsNotNone(first_del)
        self.assertLess(restore_at, first_del)


class DockerRestartTests(SandboxCase):
    def test_ensure_restores_docker_user_jump_after_restart(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        self.assert_rc(self.sb.driver('cmd_on', env={'FAKE_DOCKER_DRIVER': 'iptables'}), 0)
        proc = self.sb.run_code(
            'iptables -D DOCKER-USER 1; '
            'cmd_ensure_jumps; echo "ensure=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables'})
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['DOCKER-USER'][0], ['-j', 'RKN_EXTRA_DOCKER'])


class BootV6FailClosedTests(SandboxCase):
    def test_boot_fails_when_manifest_v6_is_lost(self):
        self.assertIn('cache_rc=0', self.sb.run_code(SEED_CACHE).stdout)
        path = self.sb.cache / 'manifest.json'
        out = []
        for line in path.read_text(encoding='utf-8').splitlines():
            if '"rkn_extra_in6":' in line:
                head, sep, _ = line.partition('"sha256": "')
                line = head + sep + ('0' * 64) + '"' + '}'
            out.append(line)
        path.write_text('\n'.join(out) + '\n', encoding='utf-8')
        self.sb.set_sets({})
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        proc = self.sb.run_code(
            'cmd_boot >/dev/null 2>&1; echo "rc=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'CURL_FAIL': '1'})
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        self.assertIn('verify=1', proc.stdout)


class AtomicChainApplyTests(SandboxCase):
    """ТЗ №5: цепочки применяются одной транзакцией restore, без окна без правил."""

    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def _env(self, **extra):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def _lines(self):
        if not self.sb.log.exists():
            return []
        return strip_lock_wait(self.sb.log.read_text(encoding='utf-8').splitlines())

    def _log_text(self):
        return self.sb.log.read_text(encoding='utf-8') if self.sb.log.exists() else ''

    def test_chains_are_applied_in_one_restore_transaction(self):
        self._docker_host()
        self.assert_rc(self.sb.driver('cmd_on', env=self._env()))
        lines = self._lines()
        restores = [l for l in lines if l.startswith('[iptables-restore]')]
        self.assertEqual(len(restores), 1, lines)
        self.assertIn('--noflush', restores[0])
        # ни одного пошагового -A/-F по нашим цепочкам: только restore
        self.assertFalse([l for l in lines if l.startswith('-A RKN_EXTRA')], lines)
        self.assertFalse([l for l in lines if l.startswith('-F RKN_EXTRA')], lines)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['RKN_EXTRA_DOCKER'],
                         [['-j', 'RKN_EXTRA_IN'], ['-j', 'RKN_EXTRA_OUT']])
        self.assertTrue(chains['RKN_EXTRA_IN'])
        self.assertTrue(chains['RKN_EXTRA_OUT'])
        self.assert_rc(self.sb.driver('cmd_verify', env=self._env()))

    def test_idempotent_ensure_does_not_rebuild(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        before = self.sb.get_ipt()['chains']
        self.sb.log.write_text('', encoding='utf-8')
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        lines = self._lines()
        self.assertFalse([l for l in lines if l.startswith('[iptables-restore]')], lines)
        self.assertFalse([l for l in lines if l.startswith('-F ')], lines)
        self.assertFalse([l for l in lines if l.startswith('-A RKN_EXTRA')], lines)
        # CHAIN-CURRENT подавлен: частый одинаковый лог не пишется на каждом ensure
        self.assertNotIn('CHAIN-CURRENT', self._log_text())
        self.assertEqual(self.sb.get_ipt()['chains'], before)

    def test_legacy_backend_uses_legacy_restore(self):
        self.sb.add_legacy()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']],
                         'DOCKER-USER': []}, 'ipt4l.json')
        self.sb.set_sets(sets_payload())
        env = self._env()
        proc = self.sb.driver('cmd_on', env=env)
        self.assert_rc(proc, 0)
        lines = self._lines()
        legacy = [l for l in lines if l.startswith('[iptables-legacy-restore]')]
        self.assertEqual(len(legacy), 1, lines)
        self.assertIn('--noflush', legacy[0])
        self.assertFalse([l for l in lines if l.startswith('[iptables-restore]')], lines)
        chains = self.sb.get_ipt('ipt4l.json')['chains']
        self.assertEqual(chains['RKN_EXTRA_DOCKER'],
                         [['-j', 'RKN_EXTRA_IN'], ['-j', 'RKN_EXTRA_OUT']])
        self.assertTrue(chains['RKN_EXTRA_IN'])
        self.assert_rc(self.sb.driver('cmd_verify', env=env))

    def test_missing_restore_bin_fails_without_touching_chains(self):
        # M1: пошагового пути (-F + -A по одному) больше нет — он давал окно
        # без правил. Без restore-бинаря цепочки не трогаем, возвращаем ошибку.
        self.sb.remove_restore_bins()
        self._docker_host()
        sentinel = [['-m', 'comment', '--comment', 'sentinel']]
        chains = self.sb.get_ipt()['chains']
        chains['RKN_EXTRA_IN'] = list(sentinel)
        self.sb.set_ipt(chains)
        env = self._env()
        proc = self.sb.driver('cmd_on', env=env)
        self.assert_rc(proc, 1)
        after = self.sb.get_ipt()['chains']
        self.assertEqual(after['RKN_EXTRA_IN'], sentinel)
        lines = self._lines()
        self.assertFalse([l for l in lines if l.startswith('-F RKN_EXTRA')], lines)
        self.assertFalse([l for l in lines if l.startswith('-A RKN_EXTRA')], lines)
        self.assertIn('RESTORE-UNAVAILABLE', self._log_text())
        self.assertIn('CHAIN-APPLY-FAIL', self._log_text())

    def test_restore_failure_does_not_flush_or_rebuild_stepwise(self):
        self._docker_host()
        sentinel = [['-m', 'comment', '--comment', 'sentinel']]
        chains = self.sb.get_ipt()['chains']
        chains['RKN_EXTRA_OUT'] = list(sentinel)
        self.sb.set_ipt(chains)
        env = self._env(IPT_RESTORE_FAIL='hard')
        self.assert_rc(self.sb.driver('cmd_on', env=env), 1)
        after = self.sb.get_ipt()['chains']
        self.assertEqual(after['RKN_EXTRA_OUT'], sentinel)
        lines = self._lines()
        self.assertFalse([l for l in lines if l.startswith('-F RKN_EXTRA')], lines)
        self.assertFalse([l for l in lines if l.startswith('-A RKN_EXTRA')], lines)

    def test_incompatible_restore_recreates_chains_and_retries_atomically(self):
        # «is incompatible» = наши цепочки созданы другим backend'ом: пересоздаём
        # их через nft и повторяем ту же транзакцию (без -F и поштучных -A).
        self._docker_host()
        env = self._env(IPT_RESTORE_FAIL='incompatible_once')
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        log = self._log_text()
        self.assertIn('RESTORE-INCOMPATIBLE', log)
        self.assertIn('CHAIN-RECREATE-ALL', log)
        self.assertIn('CHAIN-RECREATE-OK', log)
        lines = self._lines()
        self.assertFalse([l for l in lines if l.startswith('-F RKN_EXTRA')], lines)
        self.assertFalse([l for l in lines if l.startswith('-A RKN_EXTRA')], lines)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['RKN_EXTRA_DOCKER'],
                         [['-j', 'RKN_EXTRA_IN'], ['-j', 'RKN_EXTRA_OUT']])
        self.assert_rc(self.sb.driver('cmd_verify', env=env))

    def test_failed_restore_keeps_previous_state(self):
        sentinel = ['-m', 'comment', '--comment', 'sentinel']
        chains = {'INPUT': [], 'OUTPUT': [],
                  'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': [],
                  'RKN_EXTRA_IN': [sentinel]}
        self.sb.set_ipt(chains)
        self.sb.set_sets(sets_payload())
        proc = self.sb.run_code(
            'apply_chains_atomic 4 iptables "$IN_CHAIN" "$OUT_CHAIN" "$DOCKER_CHAIN"; '
            'echo "rc=$?"', env=self._env(IPT_RESTORE_FAIL='hard'))
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        after = self.sb.get_ipt()['chains']
        # цепочки не тронуты: ни сентинел не потерян, ни полусобранных правил нет
        self.assertEqual(after['RKN_EXTRA_IN'], [sentinel])
        self.assertNotIn('RKN_EXTRA_OUT', after)
        self.assertEqual(after['DOCKER-USER'], [])

    def test_atomic_path_refuses_foreign_chains(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']],
                         'DOCKER-USER': [['-m', 'comment', '--comment', 'foreign']]})
        proc = self.sb.run_code(
            'apply_chains_atomic 4 iptables DOCKER-USER; echo "rc=$?"',
            env=self._env())
        self.assertIn('rc=1', proc.stdout, proc.stderr)
        self.assertIn('RESTORE-REFUSED', self._log_text())
        self.assertEqual(self.sb.get_ipt()['chains']['DOCKER-USER'],
                         [['-m', 'comment', '--comment', 'foreign']])


class VerifyRebuildToleranceTests(SandboxCase):
    """ТЗ №5: verify не даёт ложный FAIL, пока цепочка ещё пересобирается."""

    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def _env(self, **extra):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def _log_text(self):
        return self.sb.log.read_text(encoding='utf-8') if self.sb.log.exists() else ''

    def test_verify_waits_for_rebuild_and_does_not_fail(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        good = self.sb.tmp / 'good4.json'
        shutil.copyfile(self.sb.tmp / 'ipt4.json', good)
        proc = self.sb.run_code(
            'iptables -F "$OUT_CHAIN"\n'
            'touch "$CONF_DIR/break_done"\n'
            'cmd_verify; echo "rc=$?"',
            env=self._env(SLEEP_FIX_SRC=str(good),
                          SLEEP_FIX_MARK=str(self.sb.conf / 'break_done'),
                          SLEEP_FIX_DONE=str(self.sb.tmp / 'fixed_once')))
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertNotIn('FAIL: chain', proc.stderr)
        self.assertIn('VERIFY-RETRY', self._log_text())

    def test_verify_fails_after_three_attempts_with_details(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -F "$IN_CHAIN"\n'
            'cmd_verify; echo "rc=$?"', env=env)
        self.assertIn('rc=1', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('FAIL: chain RKN_EXTRA_IN rules differ from expected',
                      proc.stderr)
        # ровно 3 сравнения: 2 повтора
        self.assertEqual(self._log_text().count('VERIFY-RETRY'), 2)


class XtablesLockWaitTests(SandboxCase):
    """Основание: хост с legacy-iptables, 2026-12-01 17:18:31. Без -w apply падал на xtables lock,
    пошаговый fallback тоже, и цепочка оставалась полупустой до следующего ensure."""

    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def _calls(self):
        if not self.sb.log.exists():
            return []
        return self.sb.log.read_text(encoding='utf-8').splitlines()

    def test_every_xtables_call_waits_for_the_lock(self):
        self._docker_host()
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.assert_rc(self.sb.driver('cmd_verify', env=env))
        calls = [ln for ln in self._calls() if ln.startswith(('-', '['))]
        self.assertTrue(calls)
        bad = [ln for ln in calls
               if ln.startswith('-') and not re.match(r'^-w \d+ ', ln)]
        bad += [ln for ln in calls
                if ln.startswith('[') and not re.search(r'\] -w \d+ ', ln)]
        self.assertEqual(bad, [], 'вызовы без ожидания xtables lock: %r' % bad[:10])

    def test_restore_waits_for_the_lock(self):
        self._docker_host()
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        restores = [ln for ln in self._calls() if ln.startswith('[')]
        self.assertTrue(restores)
        for line in restores:
            self.assertRegex(line, r'\] -w \d+ --noflush')


class V6WithoutDockerUserTests(SandboxCase):
    """v6 без DOCKER-USER (jump в FORWARD) — штатная топология, не ошибка."""

    def _split_backends(self):
        """v4: docker live в nft-backend; v6: DOCKER-USER нет нигде."""
        self.sb.add_legacy()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))

    def _env(self, **extra):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def test_v6_fallback_is_normal_not_mismatch(self):
        self._split_backends()
        proc = self.sb.run_code(
            'detect_backend; echo "rc=$? err=$BACKEND_ERROR bin6=$IPT6 mode6=$MODE6"',
            env=self._env())
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('err= ', proc.stdout)
        self.assertIn('bin6=ip6tables', proc.stdout)
        self.assertIn('mode6=forward', proc.stdout)
        # раньше здесь писался BACKEND-WARN v6: mismatch — «нет DOCKER-USER» != ошибка
        self.assertNotIn('BACKEND-WARN', self.sb.log.read_text(encoding='utf-8')
                         if self.sb.log.exists() else '')

    def test_v6_forward_jump_verifies_ok_and_ensure_is_ok(self):
        self._split_backends()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        chains6 = self.sb.get_ipt('ipt6.json')['chains']
        self.assertEqual(chains6['FORWARD'][0], ['-j', 'RKN_EXTRA_DOCKER'])
        self.assertNotIn('DOCKER-USER', chains6)
        self.assert_rc(self.sb.driver('cmd_verify', env=env))
        proc = self.sb.run_code(
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"',
            env=env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('ok', proc.stdout)
        self.assertNotIn('topology_failed', proc.stdout)

    def test_ensure_separates_chains_failed_from_topology_failed(self):
        self._split_backends()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        # пересборка цепочек недоступна (нет restore, шаг -A падает) => chains_failed
        self.sb.remove_restore_bins()
        proc = self.sb.run_code(
            'iptables -F "$IN_CHAIN"\n'
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"',
            env=self._env(IPT_FAIL_APPEND='RKN_EXTRA_DOCKER'))
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('chains_failed', proc.stdout)
        self.assertNotIn('topology_failed', proc.stdout)

    def test_ensure_reports_topology_failed_only_for_jump_failures(self):
        self._split_backends()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -D DOCKER-USER 1\n'
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"',
            env=self._env(IPT_FAIL_INSERT='DOCKER-USER'))
        self.assertIn('topology_failed', proc.stdout)


class V6BackendConsistencyTests(SandboxCase):
    """Чтение и запись идут тем же бинарём, что выбран для family.

    Раньше при «mismatch» v6 читался голым `ip6tables`, а правила могли лежать
    в legacy: verify сравнивал ожидаемое из одного backend'а с фактическим из
    другого и давал ложный FAIL.
    """

    def _split_backends(self):
        self.sb.add_legacy()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))

    def _env(self, **extra):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def _apply(self):
        self._split_backends()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        return env

    def test_rules_in_nft_are_read_by_nft_even_if_legacy_is_empty(self):
        env = self._apply()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []}, 'ipt6l.json')
        proc = self.sb.run_code(
            'detect_backend >/dev/null 2>&1; echo "bin6=$IPT6"; cmd_verify; echo "rc=$?"',
            env=env)
        self.assertIn('bin6=ip6tables', proc.stdout)
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertNotIn('FAIL: chain', proc.stderr)

    def test_rules_in_legacy_are_read_by_legacy_not_by_nft(self):
        env = self._apply()
        good = self.sb.get_ipt('ipt6.json')
        # правила «живут» в legacy, а в nft остался устаревший неполный набор
        self.sb.set_ipt(good['chains'], 'ipt6l.json')
        stale = json.loads(json.dumps(good['chains']))
        stale['FORWARD'] = []
        stale['RKN_EXTRA_DOCKER'] = [['-j', 'RKN_EXTRA_IN']]
        self.sb.set_ipt(stale, 'ipt6.json')
        before = (self.sb.tmp / 'ipt6.json').read_bytes()
        proc = self.sb.run_code(
            'detect_backend >/dev/null 2>&1; echo "bin6=$IPT6"; cmd_verify; echo "rc=$?"',
            env=env)
        self.assertIn('bin6=ip6tables-legacy', proc.stdout)
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertNotIn('FAIL: chain', proc.stderr)
        # чужой backend не переписан и не использован как источник истины
        self.assertEqual((self.sb.tmp / 'ipt6.json').read_bytes(), before)


class JumpIdempotencyTests(SandboxCase):
    """Топология не должна дублировать jump: Docker и ensure работают вместе.

    Основание: контрольный хост, 2026-12-01 17:22 (14:22 UTC), 17 из 120 проверок с
    `ip6tables FORWARD -> DOCKER-USER jump positions: 2`.
    """

    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def _env(self, **extra):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def _ops(self):
        if not self.sb.log.exists():
            return []
        return strip_lock_wait(self.sb.log.read_text(encoding='utf-8').splitlines())

    def _count(self, chain, target, state='ipt4.json'):
        rules = self.sb.get_ipt(state)['chains'].get(chain, [])
        return sum(1 for rule in rules if rule == ['-j', target])

    def test_existing_jump_is_not_duplicated(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.sb.log.write_text('', encoding='utf-8')
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        ops = self._ops()
        self.assertFalse([o for o in ops if o.startswith('-I FORWARD 1 -j DOCKER-USER')],
                         ops)
        self.assertFalse([o for o in ops if o.startswith('-A FORWARD')], ops)
        self.assertEqual(self._count('FORWARD', 'DOCKER-USER'), 1)
        self.assertEqual(self._count('DOCKER-USER', 'RKN_EXTRA_DOCKER'), 1)
        self.assert_rc(self.sb.driver('cmd_verify', env=env))

    def test_duplicate_jumps_collapse_to_one(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -A FORWARD -j DOCKER-USER\n'
            'iptables -A DOCKER-USER -j RKN_EXTRA_DOCKER\n'
            'cmd_ensure_jumps >/dev/null 2>&1; echo "ensure=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"', env=env)
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout)
        self.assertEqual(self._count('FORWARD', 'DOCKER-USER'), 1)
        self.assertEqual(self._count('DOCKER-USER', 'RKN_EXTRA_DOCKER'), 1)

    def test_lost_jump_is_restored_once(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -D FORWARD 1\n'
            'iptables -D DOCKER-USER 1\n'
            'cmd_ensure_jumps >/dev/null 2>&1; echo "ensure=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"', env=env)
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout)
        self.assertEqual(self._count('FORWARD', 'DOCKER-USER'), 1)
        self.assertEqual(self._count('DOCKER-USER', 'RKN_EXTRA_DOCKER'), 1)

    def test_docker_jump_is_adopted_without_second_insert(self):
        # Docker уже создал FORWARD -> DOCKER-USER, наш jump внутри DOCKER-USER нет
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        ops = self._ops()
        self.assertFalse([o for o in ops if o.startswith('-I FORWARD 1 -j DOCKER-USER')],
                         ops)
        self.assertEqual(self._count('FORWARD', 'DOCKER-USER'), 1)

    def test_docker_jump_position_is_not_forced(self):
        # Docker держит jump не первым: это его цепочка, позицию не переставляем
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -D FORWARD 1\n'
            'iptables -A FORWARD -j FOREIGN_CHAIN\n'
            'iptables -A FORWARD -j DOCKER-USER\n'
            'cmd_ensure_jumps >/dev/null 2>&1; echo "ensure=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"', env=env)
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout, proc.stderr)
        forward = self.sb.get_ipt()['chains']['FORWARD']
        self.assertEqual(sum(1 for r in forward if r == ['-j', 'DOCKER-USER']), 1)
        self.assertEqual(forward[1], ['-j', 'DOCKER-USER'])
        self.assertEqual(forward[0], ['-j', 'FOREIGN_CHAIN'])

    def test_read_failure_does_not_create_duplicate_jump(self):
        # Причина (контрольный хост): отказ `-S FORWARD` считался «правил нет» -> второй jump
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'cmd_ensure_jumps; echo "ensure=$?"; cat "$ENSURE_STATUS_FILE"',
            env=self._env(IPT_FAIL_S='FORWARD'))
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('topology_failed', proc.stdout)
        self.assertEqual(self._count('FORWARD', 'DOCKER-USER'), 1)
        self.assertIn('JUMP-READ-FAIL', self.sb.log.read_text(encoding='utf-8'))

    def test_verify_reports_unreadable_jump_instead_of_missing(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        verify = self.sb.driver('cmd_verify', env=self._env(IPT_FAIL_S='FORWARD'))
        self.assert_rc(verify, 1)
        self.assertIn('cannot be read', verify.stderr)
        self.assertNotIn('jump missing', verify.stderr)

    def test_docker_mode_removes_direct_dispatcher_jump(self):
        self._docker_host()
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'iptables -I FORWARD 1 -j RKN_EXTRA_DOCKER\n'
            'cmd_ensure_jumps >/dev/null 2>&1; echo "ensure=$?"; '
            'cmd_verify >/dev/null 2>&1; echo "verify=$?"', env=env)
        self.assertIn('ensure=0', proc.stdout, proc.stderr)
        self.assertIn('verify=0', proc.stdout, proc.stderr)
        self.assertEqual(self._count('FORWARD', 'RKN_EXTRA_DOCKER'), 0)
        self.assertEqual(self._count('DOCKER-USER', 'RKN_EXTRA_DOCKER'), 1)

    def test_fallback_mode_keeps_single_forward_dispatcher(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets(sets_payload())
        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.assertEqual(self._count('FORWARD', 'RKN_EXTRA_DOCKER'), 1)
        self.assert_rc(self.sb.driver('cmd_verify', env=env))


class ChainReadStateTests(SandboxCase):
    """B1: «цепочки нет», «чужая цепочка» и «не прочитали» — разные состояния."""

    def _fallback_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER']]})
        self.sb.set_sets(sets_payload())
        return {'FAKE_DOCKER_DRIVER': 'iptables'}

    def test_absent_chain_is_empty_not_error(self):
        # v6 без DOCKER-USER: -S отдаёт "No chain/target/match by that name"
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self._fallback_host()
        proc = self.sb.run_code(
            'jump_positions ip6tables DOCKER-USER RKN_EXTRA_DOCKER; echo "rc=$?"',
            env=env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertEqual(proc.stdout.strip().splitlines()[0], 'rc=0')

    def test_incompatible_without_owner_means_absent(self):
        # xtables-nft 1.8.9 отвечает «is incompatible, use 'nft' tool» и на
        # ОТСУТСТВУЮЩУЮ цепочку (регрессия 2026-12-01, хост с xtables-nft). Владелец
        # цепочку не видит (legacy — No chain, nft list chain пусто) => её нет.
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_INCOMPAT_S': 'DOCKER-USER'}
        self._fallback_host()
        proc = self.sb.run_code(
            'jump_positions ip6tables DOCKER-USER RKN_EXTRA_DOCKER; echo "rc=$?"; '
            'verify_clean; echo "clean=$?"', env=env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('clean=0', proc.stdout)

    def test_lock_is_a_read_error(self):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_FAIL_S': 'DOCKER-USER'}
        self._fallback_host()
        proc = self.sb.run_code(
            'jump_positions ip6tables DOCKER-USER RKN_EXTRA_DOCKER; echo "rc=$?"; '
            'verify_clean; echo "clean=$?"', env=env)
        self.assertIn('rc=3', proc.stdout, proc.stderr)
        self.assertIn('clean=1', proc.stdout)
        self.assertIn('cannot read', proc.stderr)

    def test_off_works_without_v6_docker_user(self):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER']]})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'cmd_off; echo "rc=$?"; echo "state=$(get_state)"; '
            'verify_clean >/dev/null 2>&1; echo "clean=$?"', env=env)
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('state=off', proc.stdout)
        self.assertIn('clean=0', proc.stdout)

    def test_off_works_with_incompatible_v6_chain(self):
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER']]})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        proc = self.sb.run_code(
            'cmd_off; echo "rc=$?"; echo "state=$(get_state)"; '
            'verify_clean >/dev/null 2>&1; echo "clean=$?"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
                 'IPT_INCOMPAT_S': 'DOCKER-USER'})
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('state=off', proc.stdout)
        self.assertIn('clean=0', proc.stdout)

    def test_boot_state_off_without_docker(self):
        proc = self.sb.run_code(
            'cmd_boot >/dev/null 2>&1; echo "rc=$?"; '
            'verify_clean >/dev/null 2>&1; echo "clean=$?"',
            env={'FAKE_DOCKER_DRIVER': '', 'FAKE_DOCKER_RC': '1',
                 'FAKE_DOCKER_INFO_RC': '1', 'CURL_FAIL': '1'})
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('clean=0', proc.stdout)

    def test_dual_backend_jump_is_reported_not_failed(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        # второй реальный backend видит тот же jump (как на хосте с двумя таблицами)
        self.sb.add_legacy()
        self.sb.set_ipt(self.sb.get_ipt('ipt6.json')['chains'], 'ipt6l.json')
        proc = self.sb.run_code('cmd_verify; echo "rc=$?"', env=env)
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('dual_backend_jump', proc.stderr)


class NftIncompatOwnerTests(SandboxCase):
    """«is incompatible» от xtables-nft — не доказательство существования цепочки.

    Регрессия 2026-12-01 (хост с xtables-nft): xtables-nft 1.8.9 отвечает так и на
    ОТСУТСТВУЮЩУЮ цепочку, если таблица filter в nft помечена как чужая. Скрипт
    считал это существованием DOCKER-USER, включал docker-режим для v6 и падал:
    `Chain 'DOCKER-USER' does not exist` -> topology_failed каждую минуту, а
    v6-forward оставался вообще без пути.
    """

    def _host(self):
        # v4: docker с живой DOCKER-USER; v6: цепочки нет ни у кого.
        self.sb.add_legacy()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))

    def _env(self, **extra):
        # «incompatible» только на v6 (как на боевых хостах: v4-таблица нормальная).
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_INCOMPAT_S': 'DOCKER-USER', 'IPT_INCOMPAT_STATE': 'ipt6.json',
               'IPT_LOG': str(self.sb.log)}
        env.update(extra)
        return env

    def test_incompatible_v6_without_owner_is_absent_and_forward_works(self):
        self._host()
        proc = self.sb.run_code(
            'detect_backend; echo "rc=$? bin6=$IPT6 mode6=$MODE6 mode4=$MODE4"',
            env=self._env())
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('mode6=forward', proc.stdout)
        self.assertIn('mode4=docker', proc.stdout)

        env = self._env()
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        chains6 = self.sb.get_ipt('ipt6.json')['chains']
        # ровно один путь v6-forward и никаких jump'ов в несуществующую цепочку
        self.assertEqual(chains6['FORWARD'], [['-j', 'RKN_EXTRA_DOCKER']])
        self.assertNotIn('DOCKER-USER', chains6)
        self.assert_rc(self.sb.driver('cmd_verify', env=env))
        ensure = self.sb.run_code(
            'cmd_ensure_jumps; echo "rc=$?"; cat "$ENSURE_STATUS_FILE"', env=env)
        self.assertIn('rc=0', ensure.stdout, ensure.stdout + ensure.stderr)
        self.assertIn('ok', ensure.stdout)
        self.assertNotIn('topology_failed', ensure.stdout)
        log = self.sb.log.read_text(encoding='utf-8') if self.sb.log.exists() else ''
        self.assertNotIn('JUMP-FAIL', log)
        self.assertNotIn('topology_failed', log)

    def test_incompatible_v6_owner_legacy_is_selected(self):
        # Цепочка реально живёт в legacy-backend: переключаемся на него.
        self._host()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': [],
                         'DOCKER-USER': []}, 'ipt6l.json')
        env = self._env()
        proc = self.sb.run_code(
            'detect_backend; echo "rc=$? bin6=$IPT6 mode6=$MODE6"', env=env)
        self.assertIn('rc=0', proc.stdout, proc.stderr)
        self.assertIn('bin6=ip6tables-legacy', proc.stdout)
        self.assertIn('mode6=docker', proc.stdout)
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        chains6 = self.sb.get_ipt('ipt6l.json')['chains']
        self.assertEqual(chains6['FORWARD'], [['-j', 'DOCKER-USER']])
        self.assertEqual(chains6['DOCKER-USER'], [['-j', 'RKN_EXTRA_DOCKER']])
        self.assert_rc(self.sb.driver('cmd_verify', env=env))

    def test_incompatible_v6_unverifiable_owner_is_read_failure(self):
        # Владельца проверить нельзя: nft нет, legacy нет => отказ чтения (3),
        # а не «цепочки нет» и не «цепочка есть».
        self._host()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []}, 'ipt6.json')
        self.sb.remove_nft()
        for name in ('ip6tables-legacy', 'iptables-legacy'):
            path = self.sb.bin / name
            if path.exists():
                path.unlink()
        proc = self.sb.run_code(
            'jump_positions ip6tables DOCKER-USER RKN_EXTRA_DOCKER; echo "rc=$?"; '
            'verify_clean; echo "clean=$?"', env=self._env())
        self.assertIn('rc=3', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('clean=1', proc.stdout)
        self.assertIn('cannot read', proc.stderr)

    def test_incompatible_v6_owner_probe_error_is_read_failure(self):
        # nft есть, но отвечает ошибкой, которую нельзя считать «нет цепочки».
        self._host()
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []}, 'ipt6.json')
        for name in ('ip6tables-legacy',):
            path = self.sb.bin / name
            if path.exists():
                path.unlink()
        proc = self.sb.run_code(
            'jump_positions ip6tables DOCKER-USER RKN_EXTRA_DOCKER; echo "rc=$?"; '
            'verify_clean; echo "clean=$?"', env=self._env(NFT_FAIL='1'))
        self.assertIn('rc=3', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('clean=1', proc.stdout)


class LifecycleStateTests(SandboxCase):
    """B2: транзиентный сбой не снимает блокировку, семантический — откатывает."""

    def _docker_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())

    def test_transient_failure_keeps_state_and_jumps(self):
        self._docker_host()
        env = {'FAKE_DOCKER_DRIVER': 'iptables'}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        before = self.sb.get_ipt('ipt4.json')['chains']
        proc = self.sb.run_code(
            'iptables -D DOCKER-USER 1\n'
            'cmd_set block_in=on >/dev/null 2>&1; echo "rc=$?"; '
            'echo "state=$(get_state)"; '
            'cat "$LAST_ERROR_FILE"; echo; '
            'cmd_status | grep -E "^  (health|state):"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_FAIL_INSERT': 'DOCKER-USER'})
        self.assertIn('rc=1', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('state=on', proc.stdout)
        self.assertIn('health: failed', proc.stdout)
        self.assertNotIn('STATE-KEPT-FAIL', proc.stdout)
        err = (self.sb.conf / 'last_error').read_text(encoding='utf-8')
        self.assertTrue(err.strip())
        after = self.sb.get_ipt('ipt4.json')['chains']
        # jump'ы не сняты: INPUT/OUTPUT на месте (это не «safe off»)
        self.assertEqual(after['INPUT'], before['INPUT'])
        self.assertEqual(after['OUTPUT'], before['OUTPUT'])

    def test_semantic_failure_rolls_back_with_reason(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets({})
        proc = self.sb.run_code(
            'cmd_on >/dev/null 2>&1; echo "rc=$?"; echo "state=$(get_state)"; '
            'cat "$LAST_ERROR_FILE"; echo; '
            'cmd_status | grep -E "^  (health|state):"',
            env={'FAKE_DOCKER_DRIVER': 'iptables', 'CURL_FAIL': '1'})
        self.assertIn('rc=1', proc.stdout, proc.stdout + proc.stderr)
        self.assertIn('state=off', proc.stdout)
        self.assertIn('lists are empty', proc.stdout)
        self.assertIn('health: failed', proc.stdout)


class V6RequirementTests(SandboxCase):
    """M5/N3: v6-наборы пусты, но IPv6 есть — v4 применяется, health не ok."""

    def test_empty_v6_sets_do_not_block_v4_apply(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())          # v6-наборы пусты
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        on = self.sb.driver('cmd_on', env=env)
        self.assert_rc(on, 0)
        chains = self.sb.get_ipt()['chains']
        self.assertEqual(chains['INPUT'][0], ['-j', 'RKN_EXTRA_IN'])
        self.assertEqual(chains['DOCKER-USER'][0], ['-j', 'RKN_EXTRA_DOCKER'])
        verify = self.sb.driver('cmd_verify', env=env)
        self.assert_rc(verify, 0)
        self.assertIn('v6 sets are empty', verify.stderr)
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: failed', status.stdout)
        self.assertIn('lists_health: degraded', status.stdout)
        self.assertIn('lists_reason: v6 sets empty', status.stdout)
        self.assertIn('state: on', status.stdout)
        err = (self.sb.conf / 'last_error').read_text(encoding='utf-8')
        self.assertIn('v6 sets empty, lists update required', err)

    def test_v6_sets_present_keeps_health_ok(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1'}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        verify = self.sb.driver('cmd_verify', env=env)
        self.assert_rc(verify, 0)
        self.assertNotIn('v6 sets are empty', verify.stderr)
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: ok', status.stdout)
        self.assertIn('lists_health: ok', status.stdout)

    def test_v4_only_host_without_ipv6_is_ok(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '0'}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        verify = self.sb.driver('cmd_verify', env=env)
        self.assert_rc(verify, 0)
        self.assertNotIn('v6 sets are empty', verify.stderr)
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: ok', status.stdout)


class LastErrorRefreshTests(SandboxCase):
    """last_error — текущая причина: ложное «v6 empty» не должно залипать."""

    STALE = ('v6 sets empty, lists update required '
             '(IPv6 present, v6 traffic is not filtered)')

    def _host(self, in6=(), out6=()):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload(in6=in6, out6=out6))
        return {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
                'RKN_VERIFY_DELAY': '0'}

    def _last_error(self):
        return (self.sb.conf / 'last_error').read_text(encoding='utf-8').strip()

    def _ipset_v6_unreadable(self):
        # Подменяем сам бинарь в sandbox/bin: preamble ставит его первым в PATH,
        # поэтому отдельный каталог в PATH был бы перекрыт.
        real = self.sb.bin / 'ipset'
        backup = self.sb.tmp / 'ipset.real'
        shutil.copy2(real, backup)
        self.addCleanup(shutil.copy2, backup, real)
        self.sb._write_bytes(real, (
            '#!/usr/bin/env bash\n'
            'case "$*" in\n'
            '  *list*rkn_extra_in6*|*list*rkn_extra_out6*)\n'
            '    echo "ipset: cannot read set" >&2; exit 1 ;;\n'
            'esac\n'
            'exec "%s" "$@"\n' % str(backup).replace('\\', '/')))

    def test_stale_v6_error_is_cleared_when_sets_are_not_empty(self):
        env = self._host(in6=('2001:db8::/32',), out6=('2001:db8:1::/48',))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        # Текст пишем внутри того же shell, что и verify: preamble каждого
        # вызова сам выполняет status (и мог бы очистить файл до проверки).
        proc = self.sb.run_code(
            'printf "%s\\n" "$STALE_TEXT" > "$LAST_ERROR_FILE"\n'
            'cmd_verify; echo "rc=$?"\n'
            'echo "last_error=[$(cat "$LAST_ERROR_FILE")]"\n',
            env=dict(env, STALE_TEXT=self.STALE))
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertNotIn('v6 sets are empty', proc.stderr)
        self.assertIn('last_error=[]', proc.stdout)

        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: ok', status.stdout)
        self.assertIn('lists_health: ok', status.stdout)
        self.assertNotIn('last_error:', status.stdout)
        self.assertNotIn('lists_reason:', status.stdout)

    def test_restored_v6_sets_clear_sticky_error(self):
        env = self._host()                      # v6-наборы пусты
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.assertIn('v6 sets empty', self._last_error())
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('lists_health: degraded', status.stdout)
        self.assertIn('health: failed', status.stdout)

        # наборы восстановлены (как после update): verify снимает залипший текст
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))
        verify = self.sb.driver('cmd_verify', env=env)
        self.assert_rc(verify, 0)
        self.assertEqual(self._last_error(), '')
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('health: ok', status.stdout)
        self.assertNotIn('lists_health: degraded', status.stdout)

    def test_unreadable_v6_sets_are_unknown_not_empty(self):
        env = self._host(in6=('2001:db8::/32',), out6=('2001:db8:1::/48',))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self._ipset_v6_unreadable()

        proc = self.sb.run_code(
            'printf "%s\\n" "$STALE_TEXT" > "$LAST_ERROR_FILE"\n'
            'cmd_verify; echo "rc=$?"\n'
            'echo "last_error=[$(cat "$LAST_ERROR_FILE")]"\n',
            env=dict(env, STALE_TEXT=self.STALE))
        self.assertIn('rc=0', proc.stdout, proc.stdout + proc.stderr)
        self.assertNotIn('v6 sets are empty', proc.stderr)
        self.assertIn('cannot be read', proc.stderr)
        self.assertIn('last_error=[]', proc.stdout)

        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('lists_health: ok', status.stdout)
        self.assertIn('lists_reason: v6 sets cannot be read', status.stdout)
        self.assertNotIn('lists_health: degraded', status.stdout)

    def test_failed_verify_does_not_clear_last_error(self):
        env = self._host(in6=('2001:db8::/32',), out6=('2001:db8:1::/48',))
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.sb.run_code('iptables -D INPUT 1', env=env)
        # текст пишем после поломки: preamble каждого вызова выполняет status,
        # который на здоровой топологии законно чистит last_error
        (self.sb.conf / 'last_error').write_text('manual: still broken\n', encoding='utf-8')

        verify = self.sb.driver('cmd_verify', env=env)
        self.assert_rc(verify, 1)
        self.assertIn('manual: still broken', self._last_error())


class ColdStartTransactionTests(SandboxCase):
    """FACT 1: jump'ы наших цепочек едут в той же транзакции, что и правила."""

    def _empty_host(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
        self.sb.set_sets(sets_payload(in6=('2001:db8::/32',),
                                      out6=('2001:db8:1::/48',)))

    def test_cold_start_puts_jumps_into_the_same_transaction(self):
        self._empty_host()
        dump = self.sb.tmp / 'restore.dump'
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'RKN_HAVE6': '1',
               'IPT_RESTORE_DUMP': str(dump)}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        text = dump.read_text(encoding='utf-8')
        blocks = [b for b in text.split('=== ') if b.strip()]
        self.assertTrue(blocks, text)
        v4 = next((b for b in blocks if 'rkn_extra_in4' in b), '')
        self.assertIn('-N RKN_EXTRA_IN', v4)
        self.assertIn('-I INPUT 1 -j RKN_EXTRA_IN', v4)
        self.assertIn('-I OUTPUT 1 -j RKN_EXTRA_OUT', v4)
        self.assertIn('-I FORWARD 1 -j RKN_EXTRA_DOCKER', v4)
        v6 = next((b for b in blocks if 'rkn_extra_in6' in b), '')
        self.assertIn('-I INPUT 1 -j RKN_EXTRA_IN', v6)
        # чужие цепочки не флашим: -F только по нашим
        for line in v4.splitlines() + v6.splitlines():
            if line.startswith('-F '):
                self.assertIn(line.split()[1],
                              ('RKN_EXTRA_IN', 'RKN_EXTRA_OUT', 'RKN_EXTRA_DOCKER'))
            self.assertFalse(line.startswith('-P '), line)

    def test_cold_start_docker_keeps_single_forward_jump_in_transaction(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        dump = self.sb.tmp / 'restore.dump'
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_RESTORE_DUMP': str(dump)}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        text = dump.read_text(encoding='utf-8')
        v4 = next(b for b in text.split('=== ') if 'rkn_extra_in4' in b)
        self.assertIn('-I DOCKER-USER 1 -j RKN_EXTRA_DOCKER', v4)
        # Docker-овский jump уже есть — второй в транзакцию не попадает
        self.assertNotIn('-I FORWARD 1 -j DOCKER-USER', v4)
        forward = self.sb.get_ipt()['chains']['FORWARD']
        self.assertEqual(sum(1 for r in forward if r == ['-j', 'DOCKER-USER']), 1)

    def test_partial_cold_start_is_reported(self):
        # jump нельзя включить в транзакцию: FORWARD не читается (lock) =>
        # это должно попасть в лог и в status, а не молча.
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_FAIL_S': 'FORWARD'}
        self.assert_rc(self.sb.driver('cmd_on', env=env), 1)
        self.assertTrue((self.sb.conf / 'cold_start_partial').exists())
        self.assertIn('COLD-START-PARTIAL',
                      self.sb.log.read_text(encoding='utf-8'))
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('cold_start: partial', status.stdout)

    def test_steady_state_has_no_cold_start_marker_and_no_restore(self):
        self.sb.set_ipt({'INPUT': [], 'OUTPUT': [],
                         'FORWARD': [['-j', 'DOCKER-USER']], 'DOCKER-USER': []})
        self.sb.set_sets(sets_payload())
        env = {'FAKE_DOCKER_DRIVER': 'iptables', 'IPT_LOG': str(self.sb.log)}
        self.assert_rc(self.sb.driver('cmd_on', env=env))
        self.sb.log.write_text('', encoding='utf-8')
        self.assert_rc(self.sb.driver('cmd_ensure_jumps', env=env))
        lines = strip_lock_wait(self.sb.log.read_text(encoding='utf-8').splitlines())
        self.assertFalse([ln for ln in lines if ln.startswith('[')], lines)
        mutations = [ln for ln in lines
                     if ln.startswith(('-A ', '-I ', '-D ', '-F ', '-N ', '-X '))]
        self.assertEqual(mutations, [])
        status = self.sb.driver('cmd_status', env=env)
        self.assertIn('cold_start: ok', status.stdout)


class LogUnlimitedTests(SandboxCase):
    """2A: LOG-правила без --limit, чтобы флуд сканов не резался молча."""

    def test_log_rules_have_no_rate_limit(self):
        proc = self.sb.run_code('chain_rules 4 "$IN_CHAIN"')
        out = proc.stdout
        self.assertNotIn('-m limit', out,
                         'LOG-правило всё ещё с rate-limit: флуд сканов теряется')
        self.assertIn('--log-prefix "RKN_EXTRA_IN "', out)

    def test_out_log_rule_has_no_rate_limit(self):
        proc = self.sb.run_code('chain_rules 4 "$OUT_CHAIN"')
        self.assertNotIn('-m limit', proc.stdout)
        self.assertIn('--log-prefix "RKN_EXTRA_OUT "', proc.stdout)


class ScanAgentReasonTests(unittest.TestCase):
    """3A: агент пишет причину, а не тишину."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='rkn-agent-'))
        self.conf = self.tmp / 'conf'
        self.conf.mkdir()
        (self.conf / 'log_in').write_text('off', encoding='utf-8')
        (self.conf / 'log_out').write_text('off', encoding='utf-8')
        self.out = self.tmp / 'scans.json'
        self.bin = self.tmp / 'bin'
        self.bin.mkdir(exist_ok=True)
        (self.bin / 'flock').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        (self.bin / 'flock').chmod(0o755)
        self.env = dict(os.environ, CONF_DIR=str(self.conf),
                        OUT_FILE=str(self.out),
                        RKN_AGENT_LOCK_FILE=str(self.tmp / 'agent.lock'),
                        PATH=str(self.bin) + os.pathsep + os.environ.get('PATH', ''))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _write_agent(self):
        body = (pathlib.Path(__file__).resolve().parents[1] / 'scripts'
                / 'rknblock' / 'rkn-agent.sh').read_bytes()
        body = body.replace(b'\r\n', b'\n').decode('utf-8')
        body = body.replace('LOCK_FILE="/run/rkn-agent.lock"',
                            'LOCK_FILE="${RKN_AGENT_LOCK_FILE:-/run/rkn-agent.lock}"')
        path = self.tmp / 'agent.sh'
        path.write_text(body, encoding='utf-8')
        path.chmod(0o755)
        return str(path)

    def test_reason_written_when_logging_disabled(self):
        proc = subprocess.run([BASH, self._write_agent()], capture_output=True,
                              text=True, timeout=60, env=self.env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.out.read_text(encoding='utf-8') if self.out.exists() else ''
        self.assertIn('logging_disabled:both_flags_off', text, "причина в файле: %s" % text)
        self.assertIn('"dir":"sys"', text)

    def test_no_false_reason_when_logging_on(self):
        (self.conf / 'log_in').write_text('on', encoding='utf-8')
        (self.conf / 'log_out').write_text('off', encoding='utf-8')
        # без journalctl в PATH причина «канал сломан» честная, но «logging_disabled» нет
        env = dict(self.env, PATH=str(self.bin) + os.pathsep + os.environ.get('PATH', ''))
        proc = subprocess.run([BASH, self._write_agent()], capture_output=True,
                              text=True, timeout=60, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.out.read_text(encoding='utf-8') if self.out.exists() else ''
        self.assertNotIn('logging_disabled', text)


class ScanLogSinceTests(unittest.TestCase):
    """Регрессия: journald 245/252 не разбирает ISO-метку с T/Z в --since.

    Раньше запрос падал (rc=1, stderr заглушён), в rkn-scans.json не писалось
    ничего, а маркер всё равно сдвигался — окно терялось навсегда.
    """

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='rkn-agent-since-'))
        self.conf = self.tmp / 'conf'
        self.conf.mkdir()
        (self.conf / 'log_in').write_text('on', encoding='utf-8')
        (self.conf / 'log_out').write_text('on', encoding='utf-8')
        (self.conf / 'nets.map').write_text(
            '203.000.113.000\t203.000.113.255\tTEST-NET\n', encoding='utf-8')
        self.out = self.tmp / 'scans.json'
        self.since = self.tmp / 'scanlog.since'
        self.jc_log = self.tmp / 'jc.log'
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        (self.bin / 'flock').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        (self.bin / 'flock').chmod(0o755)
        self._write_journalctl()
        self.env = dict(os.environ, CONF_DIR=str(self.conf),
                        OUT_FILE=str(self.out), SINCE_FILE=str(self.since),
                        FAKE_JC_LOG=str(self.jc_log),
                        RKN_AGENT_LOCK_FILE=str(self.tmp / 'agent.lock'),
                        PATH=str(self.bin) + os.pathsep + os.environ.get('PATH', ''))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _write_journalctl(self):
        """Фейковый journalctl старого systemd: T/Z в --since — ошибка."""
        body = (
            '#!/usr/bin/env bash\n'
            'since=""\n'
            'while [ $# -gt 0 ]; do\n'
            '    if [ "$1" = "--since" ]; then since="${2:-}"; shift 2; continue; fi\n'
            '    shift\n'
            'done\n'
            '[ -n "${FAKE_JC_LOG:-}" ] && printf \'%s\\n\' "$since" >> "$FAKE_JC_LOG"\n'
            'case "$since" in\n'
            '    *T*|*Z*) echo "Failed to parse timestamp: $since" >&2; exit 1 ;;\n'
            'esac\n'
            'if [ "${FAKE_JC_FAIL_MARKER:-}" = "1" ] && [ "${since#-}" = "$since" ]; then\n'
            '    echo "Failed to parse timestamp: $since" >&2; exit 1\n'
            'fi\n'
            '[ "${FAKE_JC_EMPTY:-}" = "1" ] && exit 0\n'
            'echo "Dec 04 12:00:01 host kernel: RKN_EXTRA_IN SRC=203.0.113.7 DPT=443"\n'
            'exit 0\n'
        )
        path = self.bin / 'journalctl'
        path.write_text(body, encoding='utf-8')
        path.chmod(0o755)

    def _write_agent(self):
        body = (pathlib.Path(__file__).resolve().parents[1] / 'scripts'
                / 'rknblock' / 'rkn-agent.sh').read_bytes()
        body = body.replace(b'\r\n', b'\n').decode('utf-8')
        path = self.tmp / 'agent.sh'
        path.write_text(body, encoding='utf-8')
        path.chmod(0o755)
        return str(path)

    def _run(self, **overrides):
        env = dict(self.env, **overrides)
        return subprocess.run([BASH, self._write_agent()], capture_output=True,
                              text=True, timeout=60, env=env)

    def _since_args(self):
        if not self.jc_log.exists():
            return []
        text = self.jc_log.read_text(encoding='utf-8')
        return [line for line in text.splitlines() if line]

    def test_marker_normalized_and_hits_written(self):
        old = '2026-12-04T12:00:00Z'
        self.since.write_text(old, encoding='utf-8')
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.out.read_text(encoding='utf-8')
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        hits = [r for r in rows if r.get('ip') == '203.0.113.7']
        self.assertTrue(hits, 'нет строки с попаданием: %s' % text)
        row = hits[-1]
        self.assertEqual(row['dir'], 'in')
        self.assertEqual(row['dpt'], 443)
        self.assertEqual(row['org'], 'TEST-NET')
        last = self._since_args()[-1]
        self.assertIn(' ', last)
        self.assertNotIn('T', last)
        self.assertNotIn('Z', last)
        self.assertNotEqual(self.since.read_text(encoding='utf-8').strip(), old)

    def test_marker_not_advanced_when_query_fails(self):
        old = '2026-12-04 12:00:00'
        self.since.write_text(old, encoding='utf-8')
        before = self.since.read_bytes()
        proc = self._run(FAKE_JC_FAIL_MARKER='1')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.since.read_bytes(), before,
                         'маркер сдвинулся при упавшем запросе — окно потеряно')
        text = self.out.read_text(encoding='utf-8')
        self.assertIn('journalctl_since_failed:' + old, text)

    def test_no_false_reason_on_quiet_window(self):
        old = '2026-12-04T12:00:00Z'
        self.since.write_text(old, encoding='utf-8')
        proc = self._run(FAKE_JC_EMPTY='1')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.out.read_text(encoding='utf-8') if self.out.exists() else ''
        self.assertNotIn('journalctl_since_failed', text)
        self.assertNotEqual(self.since.read_text(encoding='utf-8').strip(), old)


class LockBusyStderrTests(SandboxCase):
    """Регрессия: lock() глушил stderr, и сообщение о занятой блокировке
    не доходило до вызывающего (видно только в логе)."""

    def test_busy_lock_is_reported_on_stderr(self):
        # flock отказывает: имитируем занятую блокировку другим экземпляром.
        # Вызываем именно lock(), а не cmd_on: блокировку берёт диспетчер.
        self.sb._write_stub('flock', '#!/usr/bin/env bash\nexit 1\n')
        proc = self.sb.run_code('lock')
        self.assertNotEqual(proc.returncode, 0)
        # Проверяем, что stderr не заглушён: раньше 2>/dev/null на exec 9>
        # уносил это сообщение в никуда. Кириллицу в ассерт не берём, чтобы
        # тест не зависел от кодировки файла.
        self.assertIn('ERROR:', proc.stderr)
        self.assertTrue(proc.stderr.strip(), 'stderr пуст: сообщение заглушено')


if __name__ == '__main__':
    unittest.main()
