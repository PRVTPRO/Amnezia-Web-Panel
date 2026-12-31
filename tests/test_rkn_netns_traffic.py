"""Пакетные проверки плагина rkn-extra-block: правила реально режут трафик.

Аудит показал: прежние проверки сравнивали текст `iptables -S` с текстом же
сгенерированных правил. Такая проверка зелёная и при «правилах, которые ничего
не дропают». Здесь проверяется поведение, а не текст:

  1. Трафик (F1/F2). Правила, которые плагин РЕАЛЬНО установил, применяются к
     пакету и дают вердикт DROP / REJECT / ACCEPT. Два исполнения:
       * `InboundBehaviourTests` / `OutboundBehaviourTests` /
         `DockerUserBehaviourTests` (база `RuleBehaviourCase`) — интерпретатор
         семантики iptables по живому набору правил (работает на любой ОС,
         включая Windows);
       * `NetnsTrafficTests` — настоящие пакеты в изолированных network
         namespace через veth (Linux + root; иначе честный skip).
     В каждом сценарии есть контроль: при выключенном плагине тот же пакет
     проходит (`PluginOffControlTests`). Без этого тест ничего не доказывает.

  2. N1 (атомарность, наблюдаемая). Отдельный поток снимает состояние цепочек
     каждые <= 50 мс во время `repair`: состояние «цепочка есть, правил меньше
     ожидаемого» фиксируется как нарушение. Параллельно `verify` обязан
     возвращать 0. Есть мета-тест: сэмплер обязан поймать заведомо неатомарную
     последовательность, иначе он бесполезен.

  3. N4 (бюджет). На стабильном состоянии один цикл `ensure-jumps` считается по
     вызовам xtables (обёртка-счётчик в PATH): вызовов на цепочку и общее время.

Ограничения, зафиксированные намеренно:
  * ни один тест не читает текст `scripts/rknblock/rkn-extra-block.sh`;
  * внешняя сеть не нужна: списки ipset задаются локально, curl — заглушка;
  * порог N4 не подгоняется под факт: если вызовов больше нормы, тест падает с
    числами (это законная фиксация дефекта, а не повод ослабить проверку).

Мутационная проверка (доказательство, что тесты не пустые):
    RKN_TEST_NOOP_RESTORE=1 pytest tests/test_rkn_netns_traffic.py -q
переменная делает `iptables-restore` пустышкой: плагин считает, что применил
правила, а правила не появляются. Тесты трафика обязаны упасть. По умолчанию
переменная не задана и ни на что не влияет.
"""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'rknblock' / 'rkn-extra-block.sh'
PYTHON = sys.executable.replace('\\', '/')
BASH = shutil.which('bash') or next(
    (str(p) for p in (Path(r'C:\Program Files\Git\bin\bash.exe'),
                      Path(r'C:\Program Files\Git\usr\bin\bash.exe')) if p.exists()), None)

IN_CHAIN = 'RKN_EXTRA_IN'
OUT_CHAIN = 'RKN_EXTRA_OUT'
DOCKER_CHAIN = 'RKN_EXTRA_DOCKER'

# Минимум правил в цепочке при block_in=on/block_out=on/log=on:
#   IN     = LOG + DROP                     -> 2
#   OUT    = LOG + REJECT(tcp) + REJECT(*)   -> 3
#   DOCKER = jump IN + jump OUT              -> 2
# Нижние границы (а не точные числа) намеренно: цель N1 — «не бывает цепочки
# без правил», а не сверка текста.
EXPECTED_MIN = {IN_CHAIN: 2, OUT_CHAIN: 3, DOCKER_CHAIN: 2}


def _p(path):
    """Путь в виде, который понимает git-bash."""
    return str(path).replace('\\', '/')


def _write_exec(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace('\r\n', '\n').encode('utf-8'))
    try:
        path.chmod(0o755)
    except OSError:
        pass


# --- подменённые xtables -----------------------------------------------------
# Одна реализация на iptables/ip6tables: состояние в JSON, запись атомарная
# (os.replace), поэтому сэмплер N1 никогда не увидит «полуфайл» — только
# настоящие промежуточные состояния набора правил.
IPT_IMPL = r'''
import json, os, sys

STATE = os.environ['IPT_STATE']
LOG = os.environ.get('IPT_LOG')
TOOL = os.environ.get('IPT_TOOL', 'iptables')


def load():
    try:
        with open(STATE) as fh:
            return json.load(fh)
    except Exception:
        return {'chains': {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}}


def save(state):
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE)


def ser(args):
    out = []
    for a in args:
        if a == '' or ' ' in a or '"' in a:
            out.append('"' + a.replace('"', '\\"') + '"')
        else:
            out.append(a)
    return ' '.join(out)


args = sys.argv[1:]
if LOG:
    with open(LOG, 'a') as fh:
        fh.write(TOOL + ' ' + ' '.join(args) + '\n')

i = 0
while i < len(args) and args[i] in ('-t', '-w'):
    i += 2
if i >= len(args):
    sys.exit(2)
cmd = args[i]
rest = args[i + 1:]
state = load()
chains = state.setdefault('chains', {'INPUT': [], 'OUTPUT': [], 'FORWARD': []})

if cmd == '-S':
    names = [rest[0]] if rest else list(chains)
    for ch in names:
        if ch not in chains:
            print('iptables: No chain/target/match by that name.', file=sys.stderr)
            sys.exit(1)
        print('-N ' + ch)
        for rule in chains[ch]:
            print('-A ' + ch + ' ' + ser(rule))
    sys.exit(0)
if cmd == '-N':
    if rest[0] in chains:
        print('Chain already exists', file=sys.stderr)
        sys.exit(1)
    chains[rest[0]] = []
    save(state)
    sys.exit(0)
if cmd == '-F':
    if rest:
        if rest[0] not in chains:
            print('iptables: No chain/target/match by that name.', file=sys.stderr)
            sys.exit(1)
        chains[rest[0]] = []
    else:
        for ch in chains:
            chains[ch] = []
    save(state)
    sys.exit(0)
if cmd in ('-A', '-I'):
    ch = rest[0]
    tail = rest[1:]
    if ch not in chains:
        print('iptables: No chain/target/match by that name.', file=sys.stderr)
        sys.exit(1)
    pos = 1
    if cmd == '-I' and tail and tail[0].isdigit():
        pos = int(tail[0])
        tail = tail[1:]
    if cmd == '-A':
        chains[ch].append(tail)
    else:
        chains[ch].insert(max(0, pos - 1), tail)
    save(state)
    sys.exit(0)
if cmd == '-C':
    ch = rest[0]
    if ch not in chains:
        print('iptables: No chain/target/match by that name.', file=sys.stderr)
        sys.exit(1)
    sys.exit(0 if rest[1:] in chains[ch] else 1)
if cmd == '-D':
    ch = rest[0]
    if ch not in chains:
        sys.exit(1)
    if len(rest) == 2 and rest[1].isdigit():
        idx = int(rest[1]) - 1
        if not (0 <= idx < len(chains[ch])):
            sys.exit(1)
        del chains[ch][idx]
        save(state)
        sys.exit(0)
    if rest[1:] in chains[ch]:
        chains[ch].remove(rest[1:])
        save(state)
        sys.exit(0)
    sys.exit(1)
sys.exit(2)
'''

RESTORE_IMPL = r'''
import copy, json, os, shlex, sys

STATE = os.environ['IPT_STATE']
LOG = os.environ.get('IPT_LOG')
TOOL = os.environ.get('IPT_TOOL', 'iptables-restore')
args = sys.argv[1:]
text = sys.stdin.read()
if LOG:
    with open(LOG, 'a') as fh:
        fh.write(TOOL + ' ' + ' '.join(args) + ' lines=%d\n' % len(text.splitlines()))

# Мутация для доказательства, что тесты трафика не пустые: restore сообщает
# успех, но состояние не меняет (правила «не применились»).
if os.environ.get('RKN_TEST_NOOP_RESTORE') == '1':
    sys.exit(0)
if '--noflush' not in args:
    print('%s: refusing to run without --noflush' % TOOL, file=sys.stderr)
    sys.exit(1)


def load():
    try:
        with open(STATE) as fh:
            return json.load(fh)
    except Exception:
        return {'chains': {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}}


def save(state):
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE)


state = load()
chains = state.setdefault('chains', {'INPUT': [], 'OUTPUT': [], 'FORWARD': []})
new = copy.deepcopy(chains)
for raw in text.splitlines():
    line = raw.strip()
    if not line or line.startswith('#') or line.startswith('*'):
        continue
    if line.upper() == 'COMMIT':
        break
    toks = shlex.split(line)
    if not toks:
        continue
    if toks[0] == '-N':
        if toks[1] in new:
            print('%s: Chain already exists: %s' % (TOOL, toks[1]), file=sys.stderr)
            sys.exit(1)
        new[toks[1]] = []
    elif toks[0] == '-F':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name: %s' % (TOOL, toks[1]), file=sys.stderr)
            sys.exit(1)
        new[toks[1]] = []
    elif toks[0] == '-A':
        if toks[1] not in new:
            print('%s: No chain/target/match by that name: %s' % (TOOL, toks[1]), file=sys.stderr)
            sys.exit(1)
        new[toks[1]].append(toks[2:])
    else:
        print('%s: unsupported command %s' % (TOOL, toks[0]), file=sys.stderr)
        sys.exit(1)
state['chains'] = new
save(state)
sys.exit(0)
'''

IPSET_IMPL = r'''
import json, os, sys

STATE = os.environ['IPSET_STATE']


def load():
    try:
        with open(STATE) as fh:
            return json.load(fh)
    except Exception:
        return {'sets': {}}


def save(state):
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE)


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
state = load()
sets = state.setdefault('sets', {})
if cmd == 'create':
    exist = bool(rest and rest[0] == '-exist')
    if exist:
        rest = rest[1:]
    name, opts = rest[0], rest[1:]
    if name in sets and not exist:
        print('already exists', file=sys.stderr)
        sys.exit(1)
    fam, hs, me = parse_create(opts)
    sets[name] = {'family': fam, 'hashsize': hs, 'maxelem': me, 'entries': []}
    save(state)
    sys.exit(0)
if cmd == 'destroy':
    exist = bool(rest and rest[0] == '-exist')
    if exist:
        rest = rest[1:]
    name = rest[0]
    if name not in sets:
        sys.exit(0 if exist else 1)
    del sets[name]
    save(state)
    sys.exit(0)
if cmd == 'flush':
    if rest[0] not in sets:
        sys.exit(1)
    sets[rest[0]]['entries'] = []
    save(state)
    sys.exit(0)
if cmd == 'swap':
    a, b = rest[0], rest[1]
    if a not in sets or b not in sets:
        sys.exit(1)
    sets[a]['entries'], sets[b]['entries'] = sets[b]['entries'], sets[a]['entries']
    save(state)
    sys.exit(0)
if cmd == 'restore':
    for line in sys.stdin:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == 'create':
            opts = parts[3:] if len(parts) > 2 and parts[2] == '-exist' else parts[2:]
            if parts[1] not in sets:
                fam, hs, me = parse_create(opts)
                sets[parts[1]] = {'family': fam, 'hashsize': hs,
                                  'maxelem': me, 'entries': []}
        elif parts[0] == 'add':
            if parts[1] not in sets:
                print('no set ' + parts[1], file=sys.stderr)
                sys.exit(1)
            if parts[2] not in sets[parts[1]]['entries']:
                sets[parts[1]]['entries'].append(parts[2])
        elif parts[0] == 'flush' and parts[1] in sets:
            sets[parts[1]]['entries'] = []
        elif parts[0] == 'destroy':
            sets.pop(parts[1], None)
        elif parts[0] == 'swap':
            a, b = parts[1], parts[2]
            sets[a]['entries'], sets[b]['entries'] = sets[b]['entries'], sets[a]['entries']
    save(state)
    sys.exit(0)
if cmd == 'list':
    if '-n' in rest:
        for name in sets:
            print(name)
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
    for name in (rest or list(sets)):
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

SYSTEMCTL_STUB = '#!/usr/bin/env bash\necho "$*" >> "$SANDBOX/systemctl.log"\n' \
                 'if [ "$1" = "is-enabled" ]; then echo enabled; fi\nexit 0\n'
ID_STUB = '#!/usr/bin/env bash\n[ "$1" = "-u" ] && echo 0\nexit 0\n'
TIMEOUT_STUB = '#!/usr/bin/env bash\nshift\nexec "$@"\n'
FLOCK_STUB = '#!/usr/bin/env bash\nexit 0\n'
SLEEP_STUB = '#!/usr/bin/env bash\nexit 0\n'
# curl намеренно не работает: списки задаются локально, сети в тестах нет.
CURL_STUB = '#!/usr/bin/env bash\nexit 1\n'

#
# Наборы C24Be «по умолчанию»: 10.111.0.2 — заблокированный входящий источник,
# 10.222.0.1 — заблокированный исходящий адрес. Это те же адреса, что и в
# настоящем netns-сценарии, поэтому обе проверки говорят об одном и том же.
SEED_IN4 = ['10.111.0.2/32', '203.0.113.0/24']
SEED_OUT4 = ['10.222.0.1/32', '198.51.100.0/24']


def sets_payload(in4=SEED_IN4, out4=SEED_OUT4):
    def one(entries):
        return {'family': 'inet', 'hashsize': 1024, 'maxelem': 65536,
                'entries': list(entries)}
    return {'sets': {'rkn_extra_in4': one(in4), 'rkn_extra_out4': one(out4),
                     'rkn_extra_in6': {'family': 'inet6', 'hashsize': 1024,
                                       'maxelem': 65536, 'entries': []},
                     'rkn_extra_out6': {'family': 'inet6', 'hashsize': 1024,
                                        'maxelem': 65536, 'entries': []}}}


class Sandbox:
    """Изолированный «хост»: подменённые xtables/ipset/docker и свои каталоги.

    Плагин запускается как обычно — `bash <скрипт> on|off|repair|verify|
    ensure-jumps` — поэтому проверяется реальный CLI-путь, а не отдельная
    функция, выдернутая из контекста.
    """

    def __init__(self, docker_user=False):
        self.tmp = Path(tempfile.mkdtemp(prefix='rkn-netns-'))
        self.bin = self.tmp / 'bin'
        self.conf = self.tmp / 'conf'
        self.cache = self.tmp / 'cache'
        self.data = self.tmp / 'data'
        self.units = self.tmp / 'units'
        self.sbin = self.tmp / 'sbin'
        self.backups = self.tmp / 'backups'
        self.log = self.tmp / 'rkn.log'
        self.ipt_log = self.tmp / 'xtables.log'
        for d in (self.bin, self.conf, self.cache, self.data, self.units,
                  self.sbin, self.backups):
            d.mkdir(parents=True, exist_ok=True)

        _write_exec(self.tmp / 'iptables_impl.py', IPT_IMPL)
        _write_exec(self.tmp / 'iptables_restore_impl.py', RESTORE_IMPL)
        _write_exec(self.tmp / 'ipset_impl.py', IPSET_IMPL)
        self._tool('iptables', 'iptables_impl.py', 'ipt4.json')
        self._tool('ip6tables', 'iptables_impl.py', 'ipt6.json')
        self._restore('iptables-restore', 'ipt4.json')
        self._restore('ip6tables-restore', 'ipt6.json')
        self._ipset()
        # На реальном хосте `iptables` и `iptables-legacy` бывают алиасами одного
        # xtables multi. Песочница подменяет только `iptables`, поэтому настоящий
        # /usr/sbin/iptables-legacy хоста выглядел ВТОРЫМ backend'ом и
        # detect_backend отдавал backend_mismatch (тесты падали на машине с
        # docker). Алиас на тот же файл = один backend, как в проде.
        for alias, target in (('iptables-legacy', 'iptables'),
                              ('ip6tables-legacy', 'ip6tables')):
            link = self.bin / alias
            if link.exists():
                continue
            try:
                link.symlink_to(self.bin / target)
            except OSError:
                # Windows без привилегии symlink. Алиас нужен только там, где
                # из PATH виден настоящий iptables-legacy хоста (Linux);
                # в Windows PATH песочницы изолирован, второй бинарь не виден.
                pass
        for name, body in (('systemctl', SYSTEMCTL_STUB), ('id', ID_STUB),
                           ('timeout', TIMEOUT_STUB), ('flock', FLOCK_STUB),
                           ('sleep', SLEEP_STUB), ('curl', CURL_STUB)):
            _write_exec(self.bin / name, body)

        self.env = dict(os.environ)
        self.env['PATH'] = _p(self.bin) + os.pathsep + os.environ.get('PATH', '')
        self.env.update({
            'SANDBOX': _p(self.tmp),
            'RKN_HAVE6': '0',          # v6-контур в песочнице не нужен
            'RKN_VERIFY_DELAY': '0',   # без пауз: проверяем логику, не таймеры
            'CONF_DIR': _p(self.conf),
            'STATE_FILE': _p(self.conf / 'state'),
            'LOG_STATE_FILE': _p(self.conf / 'log_state'),
            'LOG_FILE': _p(self.log),
            'LOCK_FILE': _p(self.tmp / 'rkn.lock'),
            'CONFIG_FILE': _p(self.conf / 'config'),
            'LAST_ERROR_FILE': _p(self.conf / 'last_error'),
            'BASELINE_FILE': _p(self.conf / 'baseline'),
            'UPDATE_STATUS_FILE': _p(self.conf / 'update_status'),
            'ENSURE_STATUS_FILE': _p(self.tmp / 'ensure.status'),
            'LOGROTATE_FILE': _p(self.tmp / 'logrotate-rkn-extra-block'),
            'DOCKER_CACHE_FILE': _p(self.tmp / 'docker-layer.cache'),
            'CACHE_DIR': _p(self.cache),
            'SETS_DUMP': _p(self.cache / 'sets.dump'),
            'CACHE_MAP': _p(self.cache / 'nets.map'),
            'MANIFEST': _p(self.cache / 'manifest.json'),
            'UNIT_SERVICE': _p(self.units / 'rkn-extra-block.service'),
            'UNIT_TIMER': _p(self.units / 'rkn-extra-block.timer'),
            'SBIN_DIR': _p(self.sbin),
            'BACKUP_ROOT': _p(self.backups),
            'SCAN_LOG': _p(self.tmp / 'rkn-scans.json'),
            'DATA_DIR': _p(self.data),
            'IPT_STATE': _p(self.tmp / 'ipt4.json'),
            'IPSET_STATE': _p(self.tmp / 'ipset.json'),
            'IPT_LOG': _p(self.ipt_log),
            # Мутация: restore «успешен», но правил не появляется.
            'RKN_TEST_NOOP_RESTORE': os.environ.get('RKN_TEST_NOOP_RESTORE', ''),
        })

        self.set_sets(sets_payload())
        if docker_user:
            # Docker-сценарий без Docker: цепочка DOCKER-USER и jump из FORWARD
            # выглядят для плагина ровно как после `docker start`.
            self.set_chains({
                'INPUT': [], 'OUTPUT': [],
                'FORWARD': [['-j', 'DOCKER-USER']],
                'DOCKER-USER': [],
            })

    # --- файлы-заглушки ------------------------------------------------------
    def _tool(self, name, impl, state):
        _write_exec(self.bin / name, (
            '#!/usr/bin/env bash\n'
            'export IPT_STATE="%s" IPT_TOOL="%s"\n'
            'exec "%s" "%s" "$@"\n'
        ) % (_p(self.tmp / state), name, PYTHON, _p(self.tmp / impl)))

    def _restore(self, name, state):
        _write_exec(self.bin / name, (
            '#!/usr/bin/env bash\n'
            'export IPT_STATE="%s" IPT_TOOL="%s"\n'
            'exec "%s" "%s" "$@"\n'
        ) % (_p(self.tmp / state), name, PYTHON, _p(self.tmp / 'iptables_restore_impl.py')))

    def _ipset(self):
        _write_exec(self.bin / 'ipset', (
            '#!/usr/bin/env bash\nexport IPSET_STATE="%s"\n'
            'exec "%s" "%s" "$@"\n'
        ) % (_p(self.tmp / 'ipset.json'), PYTHON, _p(self.tmp / 'ipset_impl.py')))

    # --- состояние -----------------------------------------------------------
    @property
    def ipt_state_path(self):
        return self.tmp / 'ipt4.json'

    def set_chains(self, chains):
        self.ipt_state_path.write_text(json.dumps({'chains': chains}), encoding='utf-8')

    def get_chains(self):
        try:
            return json.loads(self.ipt_state_path.read_text(encoding='utf-8'))['chains']
        except Exception:
            return {'INPUT': [], 'OUTPUT': [], 'FORWARD': []}

    def set_sets(self, payload):
        (self.tmp / 'ipset.json').write_text(json.dumps(payload), encoding='utf-8')
        # Baseline-файлы, чтобы `on` не пытался качать списки из сети.
        (self.conf / 'last_update').write_text('2026-01-01T00:00:00Z', encoding='utf-8')
        (self.conf / 'nets.map').write_text('010.111.000.002\t010.111.000.002\tTEST\n',
                                            encoding='utf-8')

    def get_sets(self):
        return json.loads((self.tmp / 'ipset.json').read_text(encoding='utf-8'))

    # --- запуск --------------------------------------------------------------
    def run(self, *args, env=None, timeout=180):
        run_env = dict(self.env)
        if env:
            run_env.update({k: _p(v) if isinstance(v, Path) else v for k, v in env.items()})
        return subprocess.run([BASH, _p(SCRIPT), *[str(a) for a in args]],
                              capture_output=True, text=True, timeout=timeout,
                              env=run_env)

    def on(self):
        return self.run('on')

    def off(self):
        return self.run('off')

    def verify(self):
        return self.run('verify')

    def repair(self):
        return self.run('repair')

    def ensure(self):
        return self.run('ensure-jumps')

    def set_flags(self, **flags):
        return self.run('set', *['%s=%s' % (k, v) for k, v in flags.items()])

    def clear_counters(self):
        self.ipt_log.write_text('', encoding='utf-8')

    def calls(self):
        if not self.ipt_log.exists():
            return []
        return [ln.strip() for ln in self.ipt_log.read_text(encoding='utf-8').splitlines()
                if ln.strip()]

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

#
# --- интерпретатор семантики iptables ----------------------------------------
# Набор правил разбирается не как текст для сравнения, а как программа, через
# которую прогоняется пакет. Вердикт: ACCEPT | DROP | REJECT:<reason>.
# Неизвестные матчеры не игнорируются молча: они попадают в `unknown`, и тест
# требует пустой список — иначе появление нового матчера тихо сломает проверку.
class PacketMismatch(AssertionError):
    pass


class Firewall:
    def __init__(self, chains, sets):
        self.chains = {ch: [list(r) for r in rules] for ch, rules in (chains or {}).items()}
        self.sets = {}
        for name, st in ((sets or {}).get('sets') or {}).items():
            nets = []
            for entry in st.get('entries', []):
                try:
                    nets.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    pass
            self.sets[name] = nets
        self.unknown = []
        self.missing_sets = []
        self.path = []

    def _set_contains(self, name, ip):
        if name not in self.sets:
            self.missing_sets.append(name)
            return False
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.sets[name])

    def _matches(self, rule, src, dst, proto, ctstate):
        i = 0
        while i < len(rule):
            tok = rule[i]
            if tok == '-j':
                break
            if tok == '-m':
                i += 2
                continue
            if tok == '-p':
                if proto != rule[i + 1]:
                    return False
                i += 2
                continue
            if tok == '--match-set':
                name, direction = rule[i + 1], rule[i + 2]
                ip = src if direction == 'src' else dst
                if not self._set_contains(name, ip):
                    return False
                i += 3
                continue
            if tok == '--ctstate':
                if ctstate not in rule[i + 1].split(','):
                    return False
                i += 2
                continue
            if tok == '--limit':
                # Лимит LOG-правила: первый пакет окна совпадает всегда.
                i += 2
                continue
            if tok in ('--log-prefix', '--reject-with', '--comment'):
                i += 2
                continue
            self.unknown.append(tok)
            i += 1
        return True

    @staticmethod
    def _target(rule):
        if '-j' not in rule:
            return None, None
        idx = rule.index('-j')
        why = None
        if idx + 2 < len(rule) and rule[idx + 2] == '--reject-with':
            why = rule[idx + 3] if idx + 3 < len(rule) else None
        return rule[idx + 1], why

    def _walk(self, chain, src, dst, proto, ctstate, depth=0):
        if depth > 16:
            raise PacketMismatch('слишком глубокая вложенность цепочек: %s' % chain)
        rules = self.chains.get(chain)
        if rules is None:
            return 'RETURN', None
        for rule in rules:
            if not self._matches(rule, src, dst, proto, ctstate):
                continue
            target, why = self._target(rule)
            if target is None:
                continue
            if target == 'LOG':
                continue          # не терминирующее действие
            if target in ('ACCEPT', 'DROP'):
                return target, None
            if target == 'REJECT':
                return 'REJECT', why or 'icmp-port-unreachable'
            if target == 'RETURN':
                return 'RETURN', None
            self.path.append(target)
            verdict, reason = self._walk(target, src, dst, proto, ctstate, depth + 1)
            if verdict != 'RETURN':
                return verdict, reason
        return 'RETURN', None

    def verdict(self, chain, src, dst, proto='tcp', ctstate='NEW', policy='ACCEPT'):
        self.path = [chain]
        verdict, reason = self._walk(chain, src, dst, proto, ctstate)
        if verdict == 'RETURN':
            return policy
        if verdict == 'REJECT':
            return 'REJECT:%s' % reason
        return verdict

#
# --- 1. Поведение правил (F1/F2) на живом наборе, установленном плагином ----
class RuleBehaviourCase(unittest.TestCase):
    docker_user = False

    def setUp(self):
        self.sb = Sandbox(docker_user=self.docker_user)
        self.addCleanup(self.sb.cleanup)

    def host_firewall(self):
        return Firewall(self.sb.get_chains(), self.sb.get_sets())

    def verdict(self, fw, chain, src, dst, proto='tcp', ctstate='NEW'):
        result = fw.verdict(chain, src, dst, proto=proto, ctstate=ctstate)
        self.assertEqual(fw.unknown, [],
                         'в правилах появился незнакомый матчер — проверка '
                         'перестала быть достоверной: %s' % fw.unknown)
        self.assertEqual(fw.missing_sets, [],
                         'правило ссылается на несуществующий ipset: %s'
                         % fw.missing_sets)
        return result

    def assert_blocked(self, result):
        self.assertIn(result, ('DROP', 'REJECT:tcp-reset',
                              'REJECT:icmp-port-unreachable',
                              'REJECT:icmp6-port-unreachable'),
                      'пакет из списка не был заблокирован (вердикт: %s)' % result)

    def boot(self):
        # rc здесь намеренно не проверяется: проверка «on сообщает успех» живёт
        # в отдельном тесте. Здесь важно только поведение пакета — иначе при
        # сломанном применении правил тест падал бы на rc и не показывал, что
        # пакет прошёл.
        return self.sb.on()


class PluginOffControlTests(RuleBehaviourCase):
    """Контроль: без включённого плагина тот же пакет проходит.

    Если этот класс красный, все проверки ниже ничего не доказывают: «блокировка»
    могла бы быть свойством песочницы, а не плагина.
    """

    def test_plugin_off_lets_all_four_probes_through(self):
        fw = self.host_firewall()
        self.assertEqual(self.verdict(fw, 'INPUT', '10.111.0.2', '10.111.0.1',
                                      proto='icmp'), 'ACCEPT')
        self.assertEqual(self.verdict(fw, 'OUTPUT', '10.111.0.1', '10.222.0.1'), 'ACCEPT')
        self.assertEqual(self.verdict(fw, 'FORWARD', '10.111.0.2', '10.133.0.2'), 'ACCEPT')
        self.assertEqual(self.verdict(fw, 'OUTPUT', '10.111.0.1', '10.222.0.9'), 'ACCEPT')

    def test_off_command_reopens_traffic(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'INPUT', '10.111.0.2',
                                      '10.111.0.1', proto='icmp'), 'DROP')
        proc = self.sb.off()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.verdict(self.host_firewall(), 'INPUT', '10.111.0.2',
                                      '10.111.0.1', proto='icmp'), 'ACCEPT')
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT', '10.111.0.1',
                                      '10.222.0.1'), 'ACCEPT')


class InboundBehaviourTests(RuleBehaviourCase):
    def test_on_is_reported_and_verify_is_zero(self):
        proc = self.sb.on()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        verify = self.sb.verify()
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn('OK', verify.stdout)

    def test_f1_listed_source_is_dropped_on_input(self):
        self.boot()
        self.assert_blocked(self.verdict(self.host_firewall(), 'INPUT',
                                         '10.111.0.2', '10.111.0.1', proto='icmp'))

    def test_f1_listed_source_is_dropped_also_for_tcp(self):
        self.boot()
        self.assert_blocked(self.verdict(self.host_firewall(), 'INPUT',
                                         '10.111.0.2', '10.111.0.1', proto='tcp'))

    def test_f1_unlisted_source_passes(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'INPUT',
                                      '10.111.0.3', '10.111.0.1', proto='icmp'),
                         'ACCEPT')

    def test_f1_established_packets_are_not_dropped(self):
        # DROP стоит только для --ctstate NEW: ответы уже установленного
        # соединения не должны умирать, иначе ломается любой входящий трафик.
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'INPUT',
                                      '10.111.0.2', '10.111.0.1',
                                      proto='tcp', ctstate='ESTABLISHED'),
                         'ACCEPT')


class OutboundBehaviourTests(RuleBehaviourCase):
    def test_f2_listed_destination_rejected_with_tcp_reset(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT',
                                      '10.111.0.1', '10.222.0.1'),
                         'REJECT:tcp-reset')

    def test_f2_listed_destination_rejected_for_icmp(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT',
                                      '10.111.0.1', '10.222.0.1', proto='icmp'),
                         'REJECT:icmp-port-unreachable')

    def test_f2_unlisted_destination_passes(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT',
                                      '10.111.0.1', '10.222.0.9'), 'ACCEPT')

    def test_f2_block_out_off_lets_listed_destination_through(self):
        self.boot()
        proc = self.sb.set_flags(block_out='off')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT',
                                      '10.111.0.1', '10.222.0.1'), 'ACCEPT')
        # Флаг независим: входящая блокировка остаётся на месте.
        self.assert_blocked(self.verdict(self.host_firewall(), 'INPUT',
                                         '10.111.0.2', '10.111.0.1', proto='icmp'))

    def test_f1_block_in_off_lets_listed_inbound_through(self):
        self.boot()
        proc = self.sb.set_flags(block_in='off')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.verdict(self.host_firewall(), 'INPUT',
                                      '10.111.0.2', '10.111.0.1', proto='icmp'),
                         'ACCEPT')
        self.assertEqual(self.verdict(self.host_firewall(), 'OUTPUT',
                                      '10.111.0.1', '10.222.0.1'),
                         'REJECT:tcp-reset')


class DockerUserBehaviourTests(RuleBehaviourCase):
    """DOCKER-USER без Docker: цепочка и jump из FORWARD уже есть (как после
    `docker start`), плагин обязан врезаться в чужой контур, не ломая его."""

    docker_user = True

    def test_forwarded_listed_packet_is_dropped(self):
        self.boot()
        self.assert_blocked(self.verdict(self.host_firewall(), 'FORWARD',
                                         '10.111.0.2', '10.133.0.2', proto='icmp'))

    def test_forwarded_unlisted_packet_passes(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'FORWARD',
                                      '10.111.0.3', '10.133.0.2', proto='icmp'),
                         'ACCEPT')

    def test_docker_user_jump_is_in_place_and_foreign_chain_kept(self):
        self.boot()
        chains = self.sb.get_chains()
        self.assertIn('DOCKER-USER', chains)
        self.assertEqual(chains['DOCKER-USER'], [['-j', DOCKER_CHAIN]])
        self.assertEqual(self.sb.verify().returncode, 0)

    def test_forwarded_outbound_to_listed_destination_is_rejected(self):
        self.boot()
        self.assertEqual(self.verdict(self.host_firewall(), 'FORWARD',
                                      '10.111.0.1', '10.222.0.1'),
                         'REJECT:tcp-reset')

#
# --- 2. N1: атомарность, которую видно снаружи -------------------------------
class ChainSampler(threading.Thread):
    """Снимает состояние цепочек с шагом <= 50 мс.

    Нарушение — замер, в котором цепочка СУЩЕСТВУЕТ, но правил в ней меньше
    ожидаемого минимума. Отсутствие цепочки нарушением не считается: до первого
    применения её и не должно быть.
    """

    def __init__(self, state_path, expected, interval=0.02):
        super().__init__(daemon=True)
        self.state_path = Path(state_path)
        self.expected = dict(expected)
        self.interval = interval
        self.samples = 0
        self.violations = []
        self.errors = []
        self.stopped = threading.Event()

    def stop(self):
        self.stopped.set()

    def run(self):
        while not self.stopped.is_set():
            try:
                data = json.loads(self.state_path.read_text(encoding='utf-8'))
            except FileNotFoundError:
                self.samples += 1
                self.stopped.wait(self.interval)
                continue
            except Exception as exc:          # полуфайл/битый JSON — тоже сигнал
                self.errors.append('%s: %r' % (self.state_path.name, exc))
                self.stopped.wait(self.interval)
                continue
            chains = data.get('chains') or {}
            for chain, minimum in self.expected.items():
                rules = chains.get(chain)
                if rules is None:
                    continue
                if len(rules) < minimum:
                    self.violations.append(
                        {'chain': chain, 'rules': len(rules), 'expected_min': minimum})
            self.samples += 1
            self.stopped.wait(self.interval)


class VerifyLoop(threading.Thread):
    """Гоняет `verify` параллельно применению и запоминает окна вызовов."""

    def __init__(self, sandbox):
        super().__init__(daemon=True)
        self.sb = sandbox
        self.results = []      # (t_start, t_end, rc, stdout+stderr)
        self.stopped = threading.Event()

    def stop(self):
        self.stopped.set()

    def run(self):
        while not self.stopped.is_set():
            t0 = time.monotonic()
            try:
                proc = self.sb.verify()
                rc, out = proc.returncode, (proc.stdout + proc.stderr)
            except Exception as exc:
                rc, out = -999, repr(exc)
            self.results.append((t0, time.monotonic(), rc, out))


class AtomicityTests(unittest.TestCase):
    def setUp(self):
        self.sb = Sandbox(docker_user=True)
        self.addCleanup(self.sb.cleanup)

    def _seed_on_state(self):
        (self.sb.conf / 'state').write_text('on', encoding='utf-8')

    def test_n1_chains_appear_atomically_on_cold_repair(self):
        """Холодный repair: правил нет вовсе, затем цепочки появляются.

        Здесь проверяется только форма наблюдаемого состояния (цепочка либо
        отсутствует, либо уже с полным набором правил). verify сюда не входит:
        до первого применения он законно возвращает FAIL.
        """
        self._seed_on_state()
        self.assertFalse(self.sb.get_chains().get(IN_CHAIN),
                         'исходное состояние должно быть «правил нет»')

        sampler = ChainSampler(self.sb.ipt_state_path, EXPECTED_MIN, interval=0.02)
        sampler.start()
        try:
            proc = self.sb.repair()
        finally:
            sampler.stop()
            sampler.join(5)

        detail = 'repair rc=%s\nstdout=%s\nstderr=%s\nзамеров: %d, ошибок: %s' % (
            proc.returncode, proc.stdout[-2000:], proc.stderr[-2000:],
            sampler.samples, sampler.errors)

        self.assertEqual(proc.returncode, 0, detail)
        self.assertEqual(sampler.errors, [], detail)
        self.assertEqual(sampler.violations, [],
                         'N1: правила появлялись не атомарно (цепочка существует с '
                         'неполным набором): %s\n%s' % (sampler.violations[:5], detail))
        self.assertGreaterEqual(sampler.samples, 20,
                                'слишком мало замеров, проверка недостоверна: %s' % detail)
        # Контур действительно собран, а не «repair вернул 0».
        self.assertEqual(self.sb.verify().returncode, 0, detail)

    def test_n1_repair_of_live_contour_keeps_verify_green(self):
        """Рабочий контур + repair: verify всё время 0, промежуточных состояний нет.

        Это тот случай, ради которого N1 и написан: reconcile/repair не должен
        разрывать уже работающую блокировку.
        """
        boot = self.sb.on()
        self.assertEqual(boot.returncode, 0, boot.stdout + boot.stderr)
        self.assertEqual(self.sb.verify().returncode, 0)

        sampler = ChainSampler(self.sb.ipt_state_path, EXPECTED_MIN, interval=0.02)
        verify = VerifyLoop(self.sb)
        sampler.start()
        verify.start()
        try:
            time.sleep(0.1)
            t0 = time.monotonic()
            proc = self.sb.repair()
            t1 = time.monotonic()
        finally:
            sampler.stop()
            verify.stop()
            sampler.join(5)
            verify.join(30)

        detail = 'repair rc=%s\nstdout=%s\nstderr=%s\nзамеров: %d, ошибок: %s' % (
            proc.returncode, proc.stdout[-2000:], proc.stderr[-2000:],
            sampler.samples, sampler.errors)

        self.assertEqual(proc.returncode, 0, detail)
        self.assertEqual(sampler.violations, [],
                         'N1: repair разорвал цепочку: %s\n%s'
                         % (sampler.violations[:5], detail))
        self.assertGreaterEqual(sampler.samples, 20,
                                'слишком мало замеров, проверка недостоверна: %s' % detail)

        overlapping = [r for r in verify.results if r[0] < t1 and r[1] > t0]
        self.assertTrue(overlapping,
                        'ни один verify не попал в окно repair (%d вызовов)\n%s'
                        % (len(verify.results), detail))
        bad = [(rc, out[-500:]) for (_s, _e, rc, out) in overlapping if rc != 0]
        self.assertEqual(bad, [], 'N1: verify не 0 во время repair: %s' % (bad,))

    def test_n1_sampler_detects_known_nonatomic_apply(self):
        """Мета-тест: сэмплер обязан поймать старый пошаговый путь.

        Если этот тест зелёный, а предыдущий тоже, значит предыдущий не пустой:
        инструмент способен увидеть окно «пустая цепочка», и в атомарном пути
        его нет. Здесь воспроизводится прежняя последовательность -N/-F -> -A по
        одному правилу с задержкой.
        """
        chains = {'INPUT': [], 'OUTPUT': [], 'FORWARD': [],
                  'DOCKER-USER': []}
        self.sb.set_chains(chains)
        sampler = ChainSampler(self.sb.ipt_state_path, EXPECTED_MIN, interval=0.01)
        sampler.start()
        try:
            rule_sets = {
                IN_CHAIN: [
                    ['-m', 'set', '--match-set', 'rkn_extra_in4', 'src',
                     '-m', 'conntrack', '--ctstate', 'NEW', '-m', 'limit',
                     '--limit', '10/min', '-j', 'LOG', '--log-prefix', 'RKN_EXTRA_IN '],
                    ['-m', 'set', '--match-set', 'rkn_extra_in4', 'src',
                     '-m', 'conntrack', '--ctstate', 'NEW', '-j', 'DROP'],
                ],
                OUT_CHAIN: [
                    ['-p', 'tcp', '-m', 'set', '--match-set', 'rkn_extra_out4',
                     'dst', '-j', 'REJECT', '--reject-with', 'tcp-reset'],
                    ['-m', 'set', '--match-set', 'rkn_extra_out4', 'dst',
                     '-j', 'REJECT', '--reject-with', 'icmp-port-unreachable'],
                    ['-m', 'set', '--match-set', 'rkn_extra_out4', 'dst',
                     '-m', 'limit', '--limit', '10/min', '-j', 'LOG'],
                ],
                DOCKER_CHAIN: [['-j', IN_CHAIN], ['-j', OUT_CHAIN]],
            }
            state = {'chains': {k: list(v) for k, v in chains.items()}}
            for chain, rules in rule_sets.items():
                state['chains'][chain] = []            # -N: цепочка есть, правил нет
                self.sb.ipt_state_path.write_text(json.dumps(state), encoding='utf-8')
                time.sleep(0.05)
                for rule in rules:                     # -A по одному правилу
                    state['chains'][chain].append(rule)
                    self.sb.ipt_state_path.write_text(json.dumps(state),
                                                      encoding='utf-8')
                    time.sleep(0.02)
        finally:
            sampler.stop()
            sampler.join(5)

        self.assertGreaterEqual(sampler.samples, 5, 'сэмплер не работал')
        self.assertTrue(sampler.violations,
                        'сэмплер не увидел заведомо неатомарную сборку цепочек — '
                        'проверка N1 недостоверна')

#
# --- 3. N4: бюджет вызовов xtables на стабильном состоянии -------------------
READ_CMDS = {'-S', '-C', '-L'}
WRITE_CMDS = {'-A', '-I', '-D', '-N', '-F', '-X', '-P', '-R'}


def parse_xtables_calls(lines):
    """Разбор журнала: -> список dict(tool, chain, kind, cmd)."""
    parsed = []
    for line in lines:
        toks = line.split()
        if not toks:
            continue
        tool = toks[0]
        args = toks[1:]
        i = 0
        while i < len(args) and args[i] in ('-t', '-w'):
            i += 2
        if i >= len(args):
            parsed.append({'tool': tool, 'chain': '*', 'kind': 'other', 'cmd': '?'})
            continue
        cmd = args[i]
        rest = args[i + 1:]
        if tool.endswith('-restore'):
            parsed.append({'tool': tool, 'chain': '*', 'kind': 'write', 'cmd': 'restore'})
            continue
        if cmd in ('-S', '-L', '-C'):
            chain = rest[0] if rest else '*'
            parsed.append({'tool': tool, 'chain': chain, 'kind': 'read', 'cmd': cmd})
        elif cmd in WRITE_CMDS:
            chain = rest[0] if rest else '*'
            parsed.append({'tool': tool, 'chain': chain, 'kind': 'write', 'cmd': cmd})
        else:
            parsed.append({'tool': tool, 'chain': '*', 'kind': 'other', 'cmd': cmd})
    return parsed


class BudgetTests(unittest.TestCase):
    """N2/N4. Бюджет взят из спецификации: на стабильном состоянии цикл не
    мутирует правила, делает не более 30 чтений xtables и укладывается в 5 с.
    Эти числа получены замером на живом хосте (22 чтения, 0 мутаций, 3.7 с),
    а не подобраны под реализацию: тест печатает фактические значения при
    превышении."""

    def setUp(self):
        self.sb = Sandbox()
        self.addCleanup(self.sb.cleanup)
        proc = self.sb.on()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.sb.verify().returncode, 0)

    def _stable_cycle(self):
        self.sb.clear_counters()
        t0 = time.perf_counter()
        proc = self.sb.ensure()
        wall = time.perf_counter() - t0
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        calls = parse_xtables_calls(self.sb.calls())
        return wall, calls

    def report(self, wall, calls):
        read, write = {}, {}
        matrix = {}
        for call in calls:
            if call['kind'] in ('read', 'write'):
                bucket = read if call['kind'] == 'read' else write
                bucket[call['chain']] = bucket.get(call['chain'], 0) + 1
                key = (call['chain'], call['cmd'])
                matrix[key] = matrix.get(key, 0) + 1
        total = sum(read.values()) + sum(write.values())
        lines = []
        for chain in sorted({c for c, _ in matrix}):
            parts = ['%s×%d' % (cmd, n) for (c, cmd), n in sorted(matrix.items())
                     if c == chain]
            lines.append('  %s: %s' % (chain, ', '.join(parts)))
        return ('wall=%.2fs всего вызовов=%d\nчтение по цепочкам=%s\n'
                'запись по цепочкам=%s\nразбивка по командам:\n%s'
                % (wall, total, dict(sorted(read.items())),
                   dict(sorted(write.items())), '\n'.join(lines)))

    def test_n2_stable_cycle_does_not_mutate_rules(self):
        wall, calls = self._stable_cycle()
        writes = [c for c in calls if c['kind'] == 'write']
        self.assertEqual(writes, [],
                         'N2: при отсутствии изменений плагин менял правила — '
                         'это и есть пересборка цепочек\n%s' % self.report(wall, calls))

    def test_n4_cycle_within_cpu_budget(self):
        wall, calls = self._stable_cycle()
        # wall >= CPU: если уложились в 5 с по часам, то и по CPU уложились.
        self.assertLess(wall, 5.0,
                        'N4: один цикл ensure дольше 5 с\n%s' % self.report(wall, calls))

    def test_n4_cycle_fits_read_call_budget(self):
        wall, calls = self._stable_cycle()
        read = [c for c in calls if c['kind'] == 'read']
        mutating = [c for c in calls if c['kind'] == 'write']
        # Бюджет из спецификации N4: стабильный цикл ничего не мутирует и
        # делает не больше 30 чтений xtables (замер на живом хосте — 22).
        self.assertEqual(mutating, [],
                         'N4: цикл менял правила на стабильном состоянии\n%s'
                         % self.report(wall, calls))
        self.assertLessEqual(len(read), 30,
                             'N4: больше 30 чтений xtables за цикл ensure-jumps\n%s'
                             % self.report(wall, calls))

#
# --- 4. Настоящие пакеты в network namespace (Linux + root) ------------------
SERVE_PY = r'''
import select, socket, sys

socks = []
for spec in sys.argv[1:]:
    host, port = spec.rsplit(':', 1)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, int(port)))
    s.listen(16)
    socks.append(s)
for s in socks:
    print('listening %s' % (s.getsockname(),), flush=True)
while True:
    ready, _, _ = select.select(socks, [], [])
    for s in ready:
        try:
            conn, _ = s.accept()
            conn.close()
        except OSError:
            pass
'''

PROBE_PY = r'''
import socket, sys

host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket()
s.settimeout(2.0)
try:
    s.connect((host, port))
    print('ok')
except ConnectionRefusedError:
    print('refused')
except ConnectionResetError:
    print('refused')
except socket.timeout:
    print('timeout')
except OSError:
    print('refused')
finally:
    s.close()
'''

NETNS_SCENARIO = r'''#!/bin/bash
set -u
S="$RKN_SCRIPT"
W="$RKN_WORK"
CONF="$W/conf"
fail=0
chk() { # name expected actual
    if [ "$2" = "$3" ]; then
        printf 'CHECK %s=ok\n' "$1"
    else
        printf 'CHECK %s=fail expected=%s actual=%s\n' "$1" "$2" "$3"
        fail=1
    fi
}
cleanup() {
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
    pkill -f "$W/serve.py" 2>/dev/null
    for ns in rkncli rknsrv rknfar; do ip netns del "$ns" 2>/dev/null; done
    exit 0
}
trap cleanup EXIT INT TERM

ip netns add rkncli || exit 3
ip netns add rknsrv || exit 3
ip netns add rknfar || exit 3

ip link add vs0 type veth peer name vs1 || exit 3
ip link set vs0 netns rkncli || exit 3
ip link set vs1 netns rknsrv || exit 3
ip link add vf0 type veth peer name vf1 || exit 3
ip link set vf0 netns rknsrv || exit 3
ip link set vf1 netns rknfar || exit 3

# cli: 10.111.0.2 — в списке IN; 10.111.0.3 — вне списка; 10.222.0.1 — в списке OUT.
ip -n rkncli addr add 10.111.0.2/24 dev vs0 || exit 3
ip -n rkncli addr add 10.111.0.3/24 dev vs0 || exit 3
ip -n rkncli addr add 10.222.0.1/24 dev vs0 || exit 3
ip -n rkncli link set vs0 up || exit 3
ip -n rkncli link set lo up || exit 3
ip -n rkncli route add 10.133.0.0/24 via 10.111.0.1 || exit 3

# srv — маршрутизатор, здесь живут правила плагина.
ip -n rknsrv addr add 10.111.0.1/24 dev vs1 || exit 3
ip -n rknsrv addr add 10.133.0.1/24 dev vf0 || exit 3
ip -n rknsrv link set vs1 up || exit 3
ip -n rknsrv link set vf0 up || exit 3
ip -n rknsrv link set lo up || exit 3
# Без маршрута к 10.222.0.0/24 пакет из srv к серверу в cli умирает на
# «Network is unreachable» ещё до netfilter: baseline_out_pass и проверки
# F2/off_out тогда не проверяют правила, а падают одинаково.
ip -n rknsrv route add 10.222.0.0/24 via 10.111.0.2 || exit 3
ip netns exec rknsrv sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || true

# far — узел за маршрутизатором (только для FORWARD/DOCKER-USER пути).
ip -n rknfar addr add 10.133.0.2/24 dev vf1 || exit 3
ip -n rknfar link set vf1 up || exit 3
ip -n rknfar link set lo up || exit 3
ip -n rknfar route add 10.111.0.0/24 via 10.133.0.1 || exit 3

# Сервер слушает в cli: 10.222.0.1 (адрес из OUT-списка) и 10.111.0.2 (вне списка).
ip netns exec rkncli python3 "$W/serve.py" 10.222.0.1:19001 10.111.0.2:19002 \
    >"$W/serve.log" 2>&1 &
SRV_PID=$!
sleep 1

ping_probe() { # src dst -> ok|fail
    if ip netns exec rkncli ping -n -q -c 1 -W 1 -I "$1" "$2" >/dev/null 2>&1
    then echo ok; else echo fail; fi
}
tcp_probe() { # dst port -> ok|refused|timeout
    ip netns exec rknsrv python3 "$W/probe.py" "$1" "$2" 2>/dev/null || echo error
}

# Списки задаются локально (никакой сети): адреса совпадают с песочницей.
ip netns exec rknsrv ipset create rkn_extra_in4 hash:net family inet \
    hashsize 1024 maxelem 65536 || exit 3
ip netns exec rknsrv ipset add rkn_extra_in4 10.111.0.2/32 || exit 3
ip netns exec rknsrv ipset create rkn_extra_out4 hash:net family inet \
    hashsize 1024 maxelem 65536 || exit 3
ip netns exec rknsrv ipset add rkn_extra_out4 10.222.0.0/24 || exit 3

rkn() {
    ip netns exec rknsrv env \
        PATH="$W/bin:$PATH" \
        CONF_DIR="$CONF" STATE_FILE="$CONF/state" \
        LOG_STATE_FILE="$CONF/log_state" LOG_FILE="$W/rkn.log" \
        LOCK_FILE="$W/rkn.lock" CONFIG_FILE="$CONF/config" \
        LAST_ERROR_FILE="$CONF/last_error" BASELINE_FILE="$CONF/baseline" \
        UPDATE_STATUS_FILE="$CONF/update_status" \
        ENSURE_STATUS_FILE="$W/ensure.status" CACHE_DIR="$W/cache" \
        LOGROTATE_FILE="$W/logrotate-rkn-extra-block" DOCKER_CACHE_FILE="$W/docker-layer.cache" \
        SETS_DUMP="$W/cache/sets.dump" CACHE_MAP="$W/cache/nets.map" \
        MANIFEST="$W/cache/manifest.json" UNIT_SERVICE="$W/units/a.service" \
        UNIT_TIMER="$W/units/a.timer" SBIN_DIR="$W/sbin" BACKUP_ROOT="$W/backups" \
        SCAN_LOG="$W/scans.json" DATA_DIR="$W/data" \
        RKN_HAVE6=0 RKN_VERIFY_DELAY=0 \
        bash "$S" "$@"
}

# 0. Контроль: плагин ещё не включали — трафик обязан проходить.
chk baseline_in_pass ok "$(ping_probe 10.111.0.2 10.111.0.1)"
chk baseline_out_pass ok "$(tcp_probe 10.222.0.1 19001)"
chk baseline_forward_pass ok "$(ping_probe 10.111.0.2 10.133.0.2)"
chk baseline_no_rkn_rules 0 \
    "$(ip netns exec rknsrv iptables -S 2>/dev/null | grep -c RKN_EXTRA)"

# 1. Включение.
rkn on >"$W/on.out" 2>&1
chk on_rc 0 "$?"
chk on_verify 0 "$(rkn verify >"$W/verify.out" 2>&1; echo $?)"

# 2. F1: входящие из списка — в потере, вне списка — проходят.
chk f1_in_list_dropped fail "$(ping_probe 10.111.0.2 10.111.0.1)"
chk f1_out_of_list_passes ok "$(ping_probe 10.111.0.3 10.111.0.1)"

# 3. F2: исходящие к адресу из списка отвергаются, вне списка — проходят.
chk f2_out_list_rejected refused "$(tcp_probe 10.222.0.1 19001)"
chk f2_out_of_list_passes ok "$(tcp_probe 10.111.0.2 19002)"

# 4. block_out=off снимает только исходящую блокировку.
rkn set block_out=off >"$W/set.out" 2>&1
chk set_block_out_off_rc 0 "$?"
chk f2_block_out_off_passes ok "$(tcp_probe 10.222.0.1 19001)"
chk f1_still_blocked_with_block_out_off fail "$(ping_probe 10.111.0.2 10.111.0.1)"
rkn set block_out=on >"$W/set2.out" 2>&1
chk set_block_out_on_rc 0 "$?"

# 5. Выключение возвращает трафик (иначе тест не доказывает блокировку).
rkn off >"$W/off.out" 2>&1
chk off_rc 0 "$?"
chk off_in_pass ok "$(ping_probe 10.111.0.2 10.111.0.1)"
chk off_out_pass ok "$(tcp_probe 10.222.0.1 19001)"

# 6. DOCKER-USER: цепочка и jump из FORWARD как после `docker start`.
ip netns exec rknsrv iptables -N DOCKER-USER || true
ip netns exec rknsrv iptables -C FORWARD -j DOCKER-USER 2>/dev/null \
    || ip netns exec rknsrv iptables -I FORWARD 1 -j DOCKER-USER || exit 3
rkn on >"$W/on2.out" 2>&1
chk docker_on_rc 0 "$?"
chk docker_verify 0 "$(rkn verify >"$W/verify2.out" 2>&1; echo $?)"
chk docker_jump_present ok "$(ip netns exec rknsrv iptables -S DOCKER-USER 2>/dev/null \
    | grep -q -- '-j RKN_EXTRA_DOCKER' && echo ok || echo fail)"
chk f1_forward_listed_dropped fail "$(ping_probe 10.111.0.2 10.133.0.2)"
chk f1_forward_out_of_list_passes ok "$(ping_probe 10.111.0.3 10.133.0.2)"

printf 'TOTAL fail=%s\n' "$fail"
exit 0
'''

NETNS_TOOLS = ('ip', 'iptables', 'iptables-restore', 'ipset', 'ping', 'python3', 'flock')


def _netns_skip_reason():
    if os.name != 'posix':
        return ('os.name=%r: network namespace, veth и netfilter есть только в '
                'Linux; запустить на Linux с root' % os.name)
    if not sys.platform.startswith('linux'):
        return 'sys.platform=%r: нужен Linux (netns + iptables)' % sys.platform
    try:
        euid = os.geteuid()
    except AttributeError:
        return 'не удалось определить euid'
    if euid != 0:
        return ('нужен root (euid=%d): ip netns и iptables требуют CAP_NET_ADMIN'
                % euid)
    missing = [t for t in NETNS_TOOLS if shutil.which(t) is None]
    if missing:
        return 'в PATH нет утилит: %s' % ', '.join(missing)
    return None


NETNS_SKIP = _netns_skip_reason()
NETNS_CHECKS = {
    'baseline_in_pass', 'baseline_out_pass', 'baseline_forward_pass',
    'baseline_no_rkn_rules', 'on_rc', 'on_verify', 'f1_in_list_dropped',
    'f1_out_of_list_passes', 'f2_out_list_rejected', 'f2_out_of_list_passes',
    'set_block_out_off_rc', 'f2_block_out_off_passes',
    'f1_still_blocked_with_block_out_off', 'set_block_out_on_rc', 'off_rc',
    'off_in_pass', 'off_out_pass', 'docker_on_rc', 'docker_verify',
    'docker_jump_present', 'f1_forward_listed_dropped',
    'f1_forward_out_of_list_passes',
}


@unittest.skipUnless(NETNS_SKIP is None, NETNS_SKIP or '')
class NetnsTrafficTests(unittest.TestCase):
    """Настоящие пакеты: veth + три namespace, правила живут в ядре.

    Единственный допустимый skip — «это не Linux/нет прав netns»; причина
    печатается pytest-ом целиком.
    """

    def test_packets_are_really_filtered(self):
        work = Path(tempfile.mkdtemp(prefix='rkn-netns-live-'))
        self.addCleanup(shutil.rmtree, work, True)
        _write_exec(work / 'serve.py', SERVE_PY)
        _write_exec(work / 'probe.py', PROBE_PY)
        (work / 'bin').mkdir(exist_ok=True)
        # docker: детерминированно «есть, но не отвечает» -> host/forward режим.
        _write_exec(work / 'bin' / 'docker', '#!/bin/bash\nexit 1\n')
        _write_exec(work / 'bin' / 'curl', '#!/bin/bash\nexit 1\n')
        for d in ('conf', 'cache', 'units', 'sbin', 'backups', 'data'):
            (work / d).mkdir(exist_ok=True)
        scenario = work / 'scenario.sh'
        _write_exec(scenario, NETNS_SCENARIO)

        env = dict(os.environ)
        env['RKN_SCRIPT'] = _p(SCRIPT)
        env['RKN_WORK'] = _p(work)
        proc = subprocess.run([BASH, _p(scenario)], capture_output=True,
                              text=True, timeout=600, env=env)

        checks, notes = {}, []
        for line in proc.stdout.splitlines():
            if line.startswith('CHECK '):
                body = line[6:]
                name, _, rest = body.partition('=')
                checks[name] = rest.split(' ', 1)[0]
            elif line.strip():
                notes.append(line)

        diag = ('scenario rc=%s\nstdout:\n%s\nstderr:\n%s\nlog:\n%s'
                % (proc.returncode, proc.stdout[-4000:], proc.stderr[-4000:],
                   self._tail(work / 'rkn.log')))

        self.assertEqual(proc.returncode, 0, diag)
        missing = NETNS_CHECKS - set(checks)
        self.assertEqual(missing, set(),
                         'сценарий не дошёл до проверок: %s\n%s' % (sorted(missing), diag))
        failed = {k: v for k, v in checks.items() if v != 'ok'}
        self.assertEqual(failed, {},
                         'пакетные проверки провалились: %s\n%s' % (failed, diag))
        self.assertIn('TOTAL fail=0', proc.stdout, diag)

    @staticmethod
    def _tail(path, limit=3000):
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except Exception:
            return '(нет файла %s)' % path
        return text[-limit:]






