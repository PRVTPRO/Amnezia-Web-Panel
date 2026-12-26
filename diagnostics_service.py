"""Network diagnostics add-ons: Ookla Speedtest CLI and packet loss (ping/MTR).

Pure logic only: target validation, remote command builders, output parsers
and the state store. SSH wiring lives in app.py, so everything here is tested
without a panel, a server or a network.

Ookla licensing: the speedtest binary is proprietary and is never redistributed
by the panel. The add-on downloads Ookla's official static build directly from
https://install.speedtest.net into /usr/local/bin and every run passes
``--accept-license --accept-gdpr``, i.e. the operator accepts Ookla's terms for
their own server. No license accepted -> no install, no run. The
package-manager installer is not used: it rejects Debian 12+ hosts.

State layout (``<DATA_FILE>.diagnostics_state.json``)::

    {"version": 1,
     "servers": {"<server_uid>": {
         "apps": {"speedtest": {"installed": bool, "version": str, "at": int},
                  "loss": {"installed": bool, "mtr": str, "at": int}},
         "targets": ["1.1.1.1", ...],
         "speedtest": {download_mbps, upload_mbps, ping_ms, jitter_ms,
                       isp, server, url, at},
         "loss": {"<target>": {loss_pct, rtt_min, rtt_avg, rtt_max, at}}}},
     "updated_at": int}
"""
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import tempfile
import threading
import time

DEFAULT_TARGETS = ('1.1.1.1', '8.8.8.8', 'google.com', 'yandex.ru')
MAX_TARGETS = 8
PING_COUNT = 20
STATE_VERSION = 1

# Ookla's apt script only supports Debian <= 11, so the add-on uses the
# official static build instead: downloaded from Ookla at install time, never
# bundled with this repo. The binary is placed in PATH and verified by version.
_INSTALL_DIR_RE = re.compile(r'^/tmp/amnezia-diag-install-[0-9a-f]{16}$')


def _checked_install_dir(path):
    value = str(path or '')
    if not _INSTALL_DIR_RE.match(value):
        raise ValueError('invalid install temp dir')
    return shlex.quote(value)


def new_install_temp_dir():
    """A private, unpredictable per-operation directory under /tmp."""
    return '/tmp/amnezia-diag-install-' + secrets.token_hex(8)


def _speedtest_arch_case():
    return (
        'ARCH=$(uname -m); case "$ARCH" in '
        'x86_64|amd64) PKG=linux-x86_64;; '
        'aarch64|arm64) PKG=linux-aarch64;; '
        'armv7l|armv7) PKG=linux-armhf;; '
        '*) echo "unsupported arch: $ARCH" >&2; exit 1;; esac; '
    )


def speedtest_prepare_command(temp_dir):
    safe = _checked_install_dir(temp_dir)
    return (
        'set -e; export LC_ALL=C; export DEBIAN_FRONTEND=noninteractive; '
        'if [ -e /usr/local/bin/speedtest ] || [ -L /usr/local/bin/speedtest ]; then '
        'echo "existing speedtest binary is not recognized" >&2; exit 1; fi; '
        'NEED=""; '
        'command -v curl >/dev/null 2>&1 || NEED="$NEED curl ca-certificates"; '
        'command -v tar >/dev/null 2>&1 || NEED="$NEED tar"; '
        'if [ -n "$NEED" ]; then '
        'if ! apt-get install -s -y $NEED >/dev/null 2>&1; then apt-get update; fi; '
        'apt-get install -y $NEED; fi; '
        'umask 077; mkdir -m 700 -- ' + safe
    )


def speedtest_download_command(temp_dir):
    safe = _checked_install_dir(temp_dir)
    return (
        'set -e; export LC_ALL=C; ' + _speedtest_arch_case() +
        'curl -fsSL --connect-timeout 8 --max-time 35 '
        '"https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-$PKG.tgz" '
        '-o ' + safe + '/speedtest.tgz; test -s ' + safe + '/speedtest.tgz'
    )


def speedtest_extract_command(temp_dir):
    safe = _checked_install_dir(temp_dir)
    return (
        'set -e; export LC_ALL=C; '
        'rm -f -- ' + safe + '/speedtest; '
        'tar xzf ' + safe + '/speedtest.tgz -C ' + safe + '; '
        'test -f ' + safe + '/speedtest'
    )


def speedtest_install_command(temp_dir):
    safe = _checked_install_dir(temp_dir)
    return (
        'set -e; export LC_ALL=C; '
        'if [ -e /usr/local/bin/speedtest ] || [ -L /usr/local/bin/speedtest ]; then '
        'echo "existing speedtest binary is not recognized" >&2; exit 1; fi; '
        'install -m 0755 ' + safe + '/speedtest '
        '/usr/local/bin/speedtest'
    )


def speedtest_verify_command():
    return (
        'set -e; export LC_ALL=C; '
        '/usr/local/bin/speedtest --version | head -1; '
        '/usr/local/bin/speedtest --version | grep -q "Speedtest by Ookla"'
    )


def speedtest_cleanup_command(temp_dir):
    safe = _checked_install_dir(temp_dir)
    return (
        'if [ -d ' + safe + ' ] && [ ! -L ' + safe + ' ]; then '
        'find ' + safe + ' -mindepth 1 -type f -delete 2>/dev/null || true; '
        'find ' + safe + ' -mindepth 1 -type d -empty -delete 2>/dev/null || true; '
        'rmdir -- ' + safe + ' 2>/dev/null || true; fi'
    )


# Compatibility constant for callers that still import the one-shot command;
# the install routes use the staged builders above. No recursive deletion.
SPEEDTEST_INSTALL = (
    'set -e; export DEBIAN_FRONTEND=noninteractive; export LC_ALL=C; '
    'NEED=""; '
    'command -v curl >/dev/null 2>&1 || NEED="$NEED curl ca-certificates"; '
    'command -v tar >/dev/null 2>&1 || NEED="$NEED tar"; '
    'if [ -n "$NEED" ]; then '
    'if ! apt-get install -s -y $NEED >/dev/null 2>&1; then apt-get update; fi; '
    'apt-get install -y $NEED; fi; '
    + _speedtest_arch_case() +
    'TMP=$(mktemp -d /tmp/amnezia-diag-install.XXXXXXXX); '
    'cleanup() { find "$TMP" -mindepth 1 -type f -delete 2>/dev/null || true; '
    'find "$TMP" -mindepth 1 -type d -empty -delete 2>/dev/null || true; '
    'rmdir -- "$TMP" 2>/dev/null || true; }; trap cleanup EXIT; '
    'curl -fsSL '
    '"https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-$PKG.tgz" '
    '| tar xz -C "$TMP"; '
    'install -m 0755 "$TMP/speedtest" /usr/local/bin/speedtest; '
    '/usr/local/bin/speedtest --version | head -1; '
    '/usr/local/bin/speedtest --version | grep -q "Speedtest by Ookla"'
)

# ping ships with the base image; mtr-tiny adds per-hop loss. A full mtr
# package already present is kept, and --no-remove refuses any replacement.
LOSS_INSTALL = '''set -eu
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PKG_LIST=""
if ! command -v ping >/dev/null 2>&1; then
  PKG_LIST="$PKG_LIST iputils-ping"
fi
MTR_PRESENT=0
if [ "$(dpkg-query -W -f='${Status}' mtr 2>/dev/null || true)" = "install ok installed" ]; then
  MTR_PRESENT=1
fi
if [ "$(dpkg-query -W -f='${Status}' mtr-tiny 2>/dev/null || true)" = "install ok installed" ]; then
  MTR_PRESENT=1
fi
if command -v mtr >/dev/null 2>&1; then
  MTR_PRESENT=1
fi
if [ "$MTR_PRESENT" -eq 0 ]; then
  PKG_LIST="$PKG_LIST mtr-tiny"
fi
if [ -n "$PKG_LIST" ]; then
  if ! apt-get -s --no-remove -y install $PKG_LIST >/dev/null 2>&1; then
    apt-get update
  fi
  apt-get --no-remove -y install $PKG_LIST
fi
'''
LOSS_VERIFY_COMMAND = (
    'set -e; export LC_ALL=C; '
    'command -v ping; command -v mtr'
)
SPEEDTEST_EXISTING_MARKER = 'AWP_SPEEDTEST_EXISTS='
UNINSTALL_MISSING_MARKER = '__AWP_DIAG_UNINSTALL_MISSING__'
UNINSTALL_FOREIGN_MARKER = '__AWP_DIAG_UNINSTALL_FOREIGN__'
UNINSTALL_DEPENDENCY_MARKER = '__AWP_DIAG_UNINSTALL_DEPENDENCY__'
UNINSTALL_BACKUP_MARKER = '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__'
UNINSTALL_BACKUP_ROOT = '/var/lib/amnezia-panel-diag-backups'


def speedtest_existing_command():
    """Report an already working Ookla binary in PATH without changing it."""
    return '''set -eu
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
OLDIFS=$IFS
IFS=:
for d in $PATH; do
  [ -n "$d" ] || continue
  cand="$d/speedtest"
  if [ -f "$cand" ] && [ -x "$cand" ]; then
    V=$("$cand" --version 2>/dev/null | head -1 || true)
    case "$V" in
      *"Speedtest by Ookla"*)
        IFS=$OLDIFS
        printf 'AWP_SPEEDTEST_EXISTS=%s\\n' "$cand"
        exit 0
        ;;
    esac
  fi
done
IFS=$OLDIFS
exit 0
'''


_PKG_BACKUP_HELPERS = '''pkg_status() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true; }
check_pkg_plan() {
  SIM=$(apt-get -s remove -y -o APT::Get::AutomaticRemove=false "$@" 2>&1) || return 24
  if printf '%s\\n' "$SIM" | grep -Eq '^(Inst|Purg) '; then
    return 25
  fi
  REMOVED=$(printf '%s\\n' "$SIM" | awk '
    /^Remv / {print $2; next}
    /^The following packages will be REMOVED:/ {grab=1; next}
    grab && /^[[:space:]]+[^[:space:]]/ {for (i=1;i<=NF;i++) print $i; next}
    grab {grab=0}
  ' | sort -u | paste -sd, -)
  EXPECTED=$(printf '%s\\n' "$@" | sort -u | paste -sd, -)
  [ "$REMOVED" = "$EXPECTED" ] || return 25
  return 0
}
run_pkg_plan() {
  set +e
  check_pkg_plan "$@"
  RC=$?
  set -e
  if [ "$RC" -eq 25 ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_DEPENDENCY__' >&2
    exit 25
  fi
  if [ "$RC" -ne 0 ]; then
    printf 'apt simulation failed\\n' >&2
    exit 24
  fi
}
archive_package() {
  PKG_NAME="$1"
  PKG_DIR="$2"
  mkdir -m 700 -- "$PKG_DIR" || return 23
  STAGE="$PKG_DIR/stage"
  mkdir -m 700 -- "$STAGE" || return 23
  mkdir -p -- "$STAGE/metadata" "$STAGE/files" || return 23
  dpkg-query -W -f='${Package} ${Version} ${Architecture} ${Status}\\n' "$PKG_NAME" > "$STAGE/metadata/package-info.txt" || return 23
  dpkg-query -L "$PKG_NAME" > "$STAGE/metadata/files.list" || return 23
  FAIL=0
  while IFS= read -r f; do
    case "$f" in /*) ;; *) continue ;; esac
    if [ -f "$f" ] || [ -L "$f" ]; then
      rel=${f#/}
      dest="$STAGE/files/$rel"
      mkdir -p -- "$(dirname -- "$dest")" || FAIL=1
      cp -a -- "$f" "$dest" || FAIL=1
    fi
  done < "$STAGE/metadata/files.list"
  while IFS= read -r f; do
    case "$f" in /*) ;; *) continue ;; esac
    if [ -L "$f" ]; then
      rel=${f#/}
      dest="$STAGE/files/$rel"
      if [ ! -L "$dest" ] || [ "$(readlink -- "$f")" != "$(readlink -- "$dest")" ]; then
        FAIL=1
      fi
    elif [ -f "$f" ]; then
      rel=${f#/}
      dest="$STAGE/files/$rel"
      if [ ! -f "$dest" ] || ! cmp -s -- "$f" "$dest"; then
        FAIL=1
      fi
    fi
  done < "$STAGE/metadata/files.list"
  [ "$FAIL" -eq 0 ] || return 23
  ARCHIVE="$PKG_DIR/package.tar.gz"
  tar -czf "$ARCHIVE" -C "$STAGE" . || return 23
  tar -tzf "$ARCHIVE" >/dev/null || return 23
  tar -dzf "$ARCHIVE" -C "$STAGE" >/dev/null 2>&1 || return 23
  if [ -d "$STAGE" ]; then
    find "$STAGE" -mindepth 1 -delete 2>/dev/null || true
    rmdir -- "$STAGE" 2>/dev/null || true
  fi
  printf 'BACKUP_ARCHIVE=%s\\n' "$ARCHIVE"
  return 0
}
'''


def speedtest_uninstall_command():
    """Remove recognized Ookla installs, including a verified unmanaged copy."""
    return '''set -eu
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
''' + _PKG_BACKUP_HELPERS + '''
SRC=/usr/local/bin/speedtest
PKG=speedtest
HAS_LOCAL=0
HAS_PKG=0
if [ -L "$SRC" ] || { [ -e "$SRC" ] && [ ! -f "$SRC" ]; }; then
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
  exit 22
fi
if [ -e "$SRC" ]; then
  if [ ! -x "$SRC" ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  VER=$("$SRC" --version 2>/dev/null | head -1 || true)
  case "$VER" in
    *"Speedtest by Ookla"*) HAS_LOCAL=1 ;;
    *) printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2; exit 22 ;;
  esac
fi
PKG_BIN=""
if [ "$(pkg_status "$PKG")" = "install ok installed" ]; then
  while IFS= read -r f; do
    case "$f" in /*) ;; *) continue ;; esac
    if [ -f "$f" ] && [ -x "$f" ]; then
      V=$("$f" --version 2>/dev/null | head -1 || true)
      case "$V" in
        *"Speedtest by Ookla"*) PKG_BIN="$f"; break ;;
      esac
    fi
  done <<EOF
$(dpkg-query -L "$PKG" 2>/dev/null || true)
EOF
  if [ -z "$PKG_BIN" ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  HAS_PKG=1
fi
EXTRA=/usr/bin/speedtest
EXTRA_SUM=31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051
HAS_EXTRA=0
if [ "$HAS_PKG" -eq 0 ] && [ -f "$EXTRA" ] && [ ! -L "$EXTRA" ] && \\
   [ "$(stat -c %u "$EXTRA")" = 0 ] && \\
   [ "$(sha256sum -- "$EXTRA" | awk '{print $1}')" = "$EXTRA_SUM" ]; then
  OWNER_RC=0
  dpkg-query -S "$EXTRA" >/dev/null 2>&1 || OWNER_RC=$?
  if [ "$OWNER_RC" -eq 1 ]; then HAS_EXTRA=1; fi
fi
if [ "$HAS_LOCAL" -eq 0 ] && [ "$HAS_PKG" -eq 0 ] && [ "$HAS_EXTRA" -eq 0 ]; then
  if command -v speedtest >/dev/null 2>&1 || [ -e /usr/bin/speedtest ] || [ -L /usr/bin/speedtest ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_MISSING__' >&2
  exit 21
fi
if [ "$HAS_PKG" -eq 1 ]; then
  run_pkg_plan "$PKG"
fi
umask 077
if [ -L /var/lib/amnezia-panel-diag-backups ]; then
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2
  exit 23
fi
mkdir -p -- /var/lib/amnezia-panel-diag-backups
chmod 700 -- /var/lib/amnezia-panel-diag-backups
BACKUP_DIR=$(mktemp -d /var/lib/amnezia-panel-diag-backups/speedtest-XXXXXXXX) || {
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
chmod 700 -- "$BACKUP_DIR"
LOCAL_DIR="$BACKUP_DIR/local-speedtest"
LOCAL_BACKUP="$LOCAL_DIR/speedtest"
SRC_SUM=""
if [ "$HAS_EXTRA" -eq 1 ]; then
  cp -p -- "$EXTRA" "$BACKUP_DIR/speedtest.usr-bin" || exit 23
  [ "$(sha256sum -- "$BACKUP_DIR/speedtest.usr-bin" | awk '{print $1}')" = "$EXTRA_SUM" ] || exit 23
fi
if [ "$HAS_LOCAL" -eq 1 ]; then
  mkdir -m 700 -- "$LOCAL_DIR" || {
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
  SRC_SUM=$(sha256sum -- "$SRC" | awk '{print $1}')
  cp -p -- "$SRC" "$LOCAL_BACKUP" || {
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
  if [ ! -f "$LOCAL_BACKUP" ] || [ -L "$LOCAL_BACKUP" ] || \\
     [ "$(sha256sum -- "$LOCAL_BACKUP" | awk '{print $1}')" != "$SRC_SUM" ] || \\
     [ "$(stat -c %a -- "$LOCAL_BACKUP")" != "$(stat -c %a -- "$SRC")" ] || \\
     ! "$LOCAL_BACKUP" --version 2>/dev/null | head -1 | grep -q "Speedtest by Ookla"; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2
    exit 23
  fi
fi
if [ "$HAS_PKG" -eq 1 ]; then
  archive_package "$PKG" "$BACKUP_DIR/pkg-$PKG" || {
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
fi
if [ "$HAS_LOCAL" -eq 1 ]; then
  if [ ! -f "$SRC" ] || [ -L "$SRC" ] || [ ! -x "$SRC" ] || \\
     [ "$(sha256sum -- "$SRC" | awk '{print $1}')" != "$SRC_SUM" ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  VER2=$("$SRC" --version 2>/dev/null | head -1 || true)
  case "$VER2" in
    *"Speedtest by Ookla"*) ;;
    *) printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2; exit 22 ;;
  esac
fi
if [ "$HAS_PKG" -eq 1 ]; then
  if [ "$(pkg_status "$PKG")" != "install ok installed" ] || \\
     [ ! -f "$PKG_BIN" ] || [ ! -x "$PKG_BIN" ] || \\
     ! "$PKG_BIN" --version 2>/dev/null | head -1 | grep -q "Speedtest by Ookla"; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  run_pkg_plan "$PKG"
fi
if [ "$HAS_PKG" -eq 1 ]; then
  apt-get remove -y -o APT::Get::AutomaticRemove=false "$PKG"
fi
if [ "$HAS_EXTRA" -eq 1 ]; then
  [ ! -L "$EXTRA" ] && cmp -s -- "$EXTRA" "$BACKUP_DIR/speedtest.usr-bin" || exit 23
  mv -- "$EXTRA" "$BACKUP_DIR/speedtest.usr-bin.removed" || exit 23
  printf 'BACKUP=%s\\n' "$BACKUP_DIR/speedtest.usr-bin"
fi
if [ "$HAS_LOCAL" -eq 1 ]; then
  mv -f -- "$SRC" "$LOCAL_DIR/speedtest.removed" || {
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
  if [ ! -f "$LOCAL_BACKUP" ] || [ -L "$LOCAL_BACKUP" ] || \\
     [ "$(sha256sum -- "$LOCAL_BACKUP" | awk '{print $1}')" != "$SRC_SUM" ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2
    exit 23
  fi
  printf 'BACKUP=%s\\n' "$LOCAL_BACKUP"
fi
if [ "$HAS_PKG" -eq 1 ]; then
  printf 'BACKUP_PACKAGE=%s\\n' "$BACKUP_DIR/pkg-$PKG/package.tar.gz"
fi
printf 'UNINSTALLED=speedtest\\n'
'''


def loss_uninstall_command():
    """Remove only mtr/mtr-tiny after plan check and verified package archive."""
    return '''set -eu
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
''' + _PKG_BACKUP_HELPERS + '''
PKGS=""
if [ "$(pkg_status mtr)" = "install ok installed" ]; then
  PKGS="$PKGS mtr"
fi
if [ "$(pkg_status mtr-tiny)" = "install ok installed" ]; then
  PKGS="$PKGS mtr-tiny"
fi
if [ -z "$PKGS" ]; then
  if command -v mtr >/dev/null 2>&1 || [ -e /usr/bin/mtr ] || [ -L /usr/bin/mtr ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_FOREIGN__' >&2
    exit 22
  fi
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_MISSING__' >&2
  exit 21
fi
run_pkg_plan $PKGS
umask 077
if [ -L /var/lib/amnezia-panel-diag-backups ]; then
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2
  exit 23
fi
mkdir -p -- /var/lib/amnezia-panel-diag-backups
chmod 700 -- /var/lib/amnezia-panel-diag-backups
BACKUP_DIR=$(mktemp -d /var/lib/amnezia-panel-diag-backups/mtr-XXXXXXXX) || {
  printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
chmod 700 -- "$BACKUP_DIR"
for p in $PKGS; do
  archive_package "$p" "$BACKUP_DIR/pkg-$p" || {
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_BACKUP_FAILED__' >&2; exit 23; }
done
for p in $PKGS; do
  if [ "$(pkg_status "$p")" != "install ok installed" ]; then
    printf '%s\\n' '__AWP_DIAG_UNINSTALL_MISSING__' >&2
    exit 21
  fi
done
run_pkg_plan $PKGS
apt-get remove -y -o APT::Get::AutomaticRemove=false $PKGS
printf 'BACKUP=%s\\n' "$BACKUP_DIR"
printf 'UNINSTALLED=loss\\n'
'''
PROBE_COMMAND = (
    'ST=$(command -v /usr/local/bin/speedtest 2>/dev/null || command -v speedtest 2>/dev/null || echo none); '
    "printf 'SPEEDTEST=%s\\n' \"$ST\"; "
    'if [ "$ST" != none ]; then '
    "printf 'SPEEDTEST_VERSION=%s\\n' \"$(\"$ST\" --version 2>/dev/null | head -1)\"; "
    "else printf 'SPEEDTEST_VERSION=\\n'; fi; "
    "printf 'MTR=%s\\n' \"$(command -v mtr || echo none)\"; "
    "printf 'PING=%s\\n' \"$(command -v ping || echo none)\""
)
DEFAULT_SPEEDTEST_BIN = '/usr/local/bin/speedtest'
SPEEDTEST_JOB_DIR = '/tmp/amnezia-diag-speedtest'
_BIN_RE = re.compile(r'^/[A-Za-z0-9._/@+-]{1,200}$')

_HOSTNAME_RE = re.compile(
    r'^(?!-)(?:[A-Za-z0-9-]{1,63})(?<!-)'
    r'(?:\.(?!-)(?:[A-Za-z0-9-]{1,63})(?<!-))*$'
)
_VERSION_RE = re.compile(r'Speedtest by Ookla\s+([0-9][0-9.]*)')
_LOSS_RE = re.compile(r'([0-9]+(?:\.[0-9]+)?)% packet loss')
_PACKETS_RE = re.compile(r'([0-9]+) packets transmitted, ([0-9]+) (?:packets )?received')
_RTT_RE = re.compile(
    r'(?:rtt|round-trip)[^=]*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)')
MTR_CYCLES = 5
MTR_TIMEOUT_SECONDS = 25
MTR_MISSING_MARKER = '__AWP_MTR_MISSING__'
_SECRET_RE = re.compile(
    r'(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\b'
    r'(\s*[:=]\s*)([^\s,;]+)')
_URL_CRED_RE = re.compile(
    r'([a-z][a-z0-9+.-]*://)([^/\s:@]+)(?::([^/\s@]+))?@')


def error_text(value, fallback='', limit=300):
    """One safe, bounded log/error line: no credentials, no control chars."""
    text = '' if value is None else str(value)
    text = _URL_CRED_RE.sub(r'\1***@', text)
    text = _SECRET_RE.sub(r'\1\2***', text)
    text = ''.join(ch if (' ' <= ch < '\x7f') else ' ' for ch in text)
    text = ' '.join(text.split())
    if len(text) > limit:
        text = text[:limit]
    return text or fallback


def error_tail(value, fallback='', limit=1500):
    """Safe multi-line tail of a command log for error.message."""
    text = '' if value is None else str(value)
    text = _URL_CRED_RE.sub(r'\1***@', text)
    text = _SECRET_RE.sub(r'\1\2***', text)
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    cleaned = []
    for ch in text:
        if ch == '\n' or ch == '\t' or (' ' <= ch < '\x7f'):
            cleaned.append(ch)
        else:
            cleaned.append(' ')
    text = ''.join(cleaned)
    lines = [line.rstrip() for line in text.split('\n')]
    text = '\n'.join(lines).strip()
    if len(text) > limit:
        text = text[-limit:]
    return text or fallback


def _finite_number(value, minimum=None, maximum=None):
    """JSON number (not bool) that is finite and within bounds, else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number):
        return None
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


def _rate_mbps(value):
    number = _finite_number(value, minimum=0.0)
    return round(number * 8 / 1e6, 1) if number is not None else None


def mtr_command(target):
    """Bounded MTR JSON report for a saved, validated target only."""
    safe_target = normalize_target(target)
    if not safe_target:
        raise ValueError('invalid_target')
    quoted = shlex.quote(safe_target)
    return (
        'export LC_ALL=C; '
        'command -v mtr >/dev/null 2>&1 || '
        '{ printf %s\\\\n ' + shlex.quote(MTR_MISSING_MARKER) + ' >&2; exit 127; }; '
        'timeout %d mtr -j -n -c %d %s'
        % (MTR_TIMEOUT_SECONDS, MTR_CYCLES, quoted)
    )


def parse_mtr(output):
    """Parse ``mtr -j`` report.hubs into a flat, null-safe hop list."""
    raw = (output or '').strip()
    start, end = raw.find('{'), raw.rfind('}')
    if start < 0 or end <= start:
        raise ValueError('invalid_mtr_json')
    try:
        payload = json.loads(raw[start:end + 1])
    except (ValueError, TypeError) as exc:
        raise ValueError('invalid_mtr_json') from exc
    if not isinstance(payload, dict):
        raise ValueError('invalid_mtr_json')
    report = payload.get('report')
    if not isinstance(report, dict):
        raise ValueError('invalid_mtr_json')
    hubs = report.get('hubs')
    if not isinstance(hubs, list):
        raise ValueError('invalid_mtr_json')

    def opt_int(value):
        number = _finite_number(value)
        if number is None or number != int(number):
            return None
        return int(number)

    def opt_text(value):
        if not isinstance(value, str):
            return None
        text = value.strip()
        if not text or text in ('???', '-'):
            return None
        return text

    hops = []
    recognized = ('host', 'Loss%', 'Snt', 'Avg', 'Best', 'Wrst')
    for hub in hubs[:512]:
        if not isinstance(hub, dict) or not hub:
            raise ValueError('invalid_mtr_json')
        if not any(key in hub for key in recognized):
            raise ValueError('invalid_mtr_json')
        hop = opt_int(hub.get('hop'))
        if hop is None:
            hop = opt_int(hub.get('count'))
        sent = opt_int(hub.get('Snt'))
        if sent is not None and sent < 0:
            sent = None
        loss = _finite_number(hub.get('Loss%'), minimum=0.0, maximum=100.0)
        host = opt_text(hub.get('host'))
        if loss is not None and loss >= 100.0:
            rtt_avg = rtt_min = rtt_max = None
        else:
            rtt_avg = _finite_number(hub.get('Avg'), minimum=0.0)
            rtt_min = _finite_number(hub.get('Best'), minimum=0.0)
            rtt_max = _finite_number(hub.get('Wrst'), minimum=0.0)
        if (hop is None and host is None and loss is None and sent is None
                and rtt_avg is None and rtt_min is None and rtt_max is None):
            raise ValueError('invalid_mtr_json')
        hops.append({
            'hop': hop,
            'host': host,
            'loss_pct': loss,
            'sent': sent,
            'rtt_avg': rtt_avg,
            'rtt_min': rtt_min,
            'rtt_max': rtt_max,
        })
    if not hops:
        raise ValueError('invalid_mtr_json')
    return hops


def normalize_target(raw):
    """Return a safe hostname/IPv4/IPv6 literal, or None.

    Targets are pasted into a shell command, so anything that is not a plain
    address is rejected here instead of being quoted and hoped for.
    """
    value = str(raw or '').strip()
    if not value or len(value) > 253 or any(ch.isspace() for ch in value):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if ':' in value or '/' in value:
        return None
    value = value.rstrip('.').lower()
    return value if _HOSTNAME_RE.match(value) else None


def add_target(targets, raw):
    """Append a validated target. Returns ``(targets, error_code)``."""
    current = list(targets) if isinstance(targets, list) else list(DEFAULT_TARGETS)
    value = normalize_target(raw)
    if not value:
        return current, 'invalid_target'
    if value in current:
        return current, 'duplicate_target'
    if len(current) >= MAX_TARGETS:
        return current, 'too_many_targets'
    return current + [value], None


def remove_target(targets, raw):
    """Drop one target. Defaults are seeds, not protected rows."""
    current = list(targets) if isinstance(targets, list) else list(DEFAULT_TARGETS)
    value = normalize_target(raw)
    if not value:
        return current, 'invalid_target'
    if value not in current:
        return current, 'target_not_found'
    return [item for item in current if item != value], None


def ping_command(target, count=PING_COUNT):
    """One ping run; -i 0.2 (fast) is root-only, hence the runtime guard."""
    safe = shlex.quote(normalize_target(target) or '')
    return (
        'export LC_ALL=C; PING="ping -n -c %d -W 2"; '
        '[ "$(id -u)" = 0 ] && PING="$PING -i 0.2"; '
        '%s %s 2>&1' % (count, '$PING', safe)
    )


def speedtest_command(path=None):
    """Ookla run command for the inspected binary, never a look-alike."""
    binary = path if path and _BIN_RE.match(path) else DEFAULT_SPEEDTEST_BIN
    return '%s --accept-license --accept-gdpr -f json' % shlex.quote(binary)


def speedtest_job_start(path=None):
    """Start Ookla in the background and stream JSONL progress to a file.

    The panel cannot stream a 30-second SSH command, so the test runs detached
    on the host; the page polls the file and shows real numbers as they arrive.
    """
    binary = path if path and _BIN_RE.match(path) else DEFAULT_SPEEDTEST_BIN
    job = SPEEDTEST_JOB_DIR
    inner = ('%s --accept-license --accept-gdpr -f jsonl '
             '--progress-update-interval=200 > %s/out.jsonl 2> %s/err; '
             'echo $? > %s/rc') % (shlex.quote(binary), job, job, job)
    return ('mkdir -p %s; rm -f %s/out.jsonl %s/err %s/rc %s/pid; '
            'setsid sh -c %s </dev/null >/dev/null 2>&1 & echo $! > %s/pid'
            % (job, job, job, job, job, shlex.quote(inner), job))


def speedtest_stop_command():
    """Kill the detached test by its process group (start uses setsid)."""
    job = SPEEDTEST_JOB_DIR
    return (
        f'D={job}; if [ -f "$D/pid" ]; then '
        'PID=$(cat "$D/pid"); '
        'kill -TERM -"$PID" 2>/dev/null || kill -TERM "$PID" 2>/dev/null; '
        'sleep 1; '
        'kill -KILL -"$PID" 2>/dev/null || kill -KILL "$PID" 2>/dev/null; '
        'rm -f "$D/pid"; fi; echo stopped'
    )


def speedtest_progress_command():
    job = SPEEDTEST_JOB_DIR
    return (
        f'D={job}; tail -c 12000 "$D/out.jsonl" 2>/dev/null; '
        'printf \'\\n@@RC@@%s\\n\' "$(cat "$D/rc" 2>/dev/null)"; '
        'printf \'\\n@@ERR@@\'; tail -c 300 "$D/err" 2>/dev/null'
    )


def parse_speedtest_progress(text):
    """Turn the JSONL tail + rc marker into a live state for the gauge."""
    raw = text or ''
    rc = None
    err_text = ''
    if '@@RC@@' in raw:
        body, tail = raw.rsplit('@@RC@@', 1)
        if '@@ERR@@' in tail:
            rc_part, err_part = tail.split('@@ERR@@', 1)
            err_text = err_part.strip()
        else:
            rc_part = tail
        rc_line = rc_part.strip().splitlines()[0].strip() if rc_part.strip() else ''
        if re.fullmatch(r'-?\d+', rc_line):
            rc = int(rc_line)
    else:
        body = raw.split('@@ERR@@', 1)[0]
        if '@@ERR@@' in raw:
            err_text = raw.split('@@ERR@@', 1)[1].strip()

    state = {'state': 'running', 'phase': 'ping',
             'ping_ms': None, 'jitter_ms': None,
             'download_mbps': None, 'upload_mbps': None}
    result = None
    result_invalid = False
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get('type')
        if kind == 'ping':
            ping = event.get('ping')
            if isinstance(ping, dict):
                latency = _finite_number(ping.get('latency'), minimum=0.0)
                jitter = _finite_number(ping.get('jitter'), minimum=0.0)
                if latency is not None:
                    state['ping_ms'] = round(latency, 1)
                elif 'latency' in ping:
                    state['ping_ms'] = None
                if jitter is not None:
                    state['jitter_ms'] = round(jitter, 1)
                elif 'jitter' in ping:
                    state['jitter_ms'] = None
        elif kind == 'download':
            download = event.get('download')
            raw_bw = download.get('bandwidth') if isinstance(download, dict) else None
            state['download_mbps'] = _rate_mbps(raw_bw)
            state['phase'] = 'download'
        elif kind == 'upload':
            upload = event.get('upload')
            raw_bw = upload.get('bandwidth') if isinstance(upload, dict) else None
            state['upload_mbps'] = _rate_mbps(raw_bw)
            state['phase'] = 'upload'
        elif kind == 'result':
            try:
                result = parse_speedtest(json.dumps(event))
            except (ValueError, TypeError):
                result = None
                result_invalid = True

    if rc is not None:
        if rc == 0 and result is not None:
            state['state'] = 'done'
            state['phase'] = 'done'
            state['result'] = result
        else:
            state['state'] = 'failed'
            state['phase'] = 'failed'
            if err_text:
                state['error'] = error_text(err_text, 'speedtest failed', 300)
            elif rc != 0:
                state['error'] = 'speedtest exited with code %d' % rc
            elif result_invalid:
                state['error'] = 'invalid speedtest result'
            else:
                state['error'] = 'speedtest produced no result'
    return state


def parse_ping(output):
    """Parse iputils ping output into loss/rtt numbers (None when unknown)."""
    text = output or ''
    result = {'loss_pct': None, 'rtt_min': None, 'rtt_avg': None, 'rtt_max': None,
              'sent': None, 'received': None}
    packets = _PACKETS_RE.search(text)
    loss = _LOSS_RE.search(text)
    if not packets or not loss:
        return result
    try:
        sent = int(packets.group(1))
        received = int(packets.group(2))
        loss_pct = float(loss.group(1))
    except (TypeError, ValueError, OverflowError):
        return result
    if (sent <= 0 or received < 0 or received > sent
            or not math.isfinite(loss_pct) or not 0.0 <= loss_pct <= 100.0):
        return result
    expected = (sent - received) * 100.0 / sent
    if abs(expected - loss_pct) > 1.01:
        return result
    result['sent'] = sent
    result['received'] = received
    result['loss_pct'] = loss_pct
    rtt = _RTT_RE.search(text)
    if rtt:
        values = []
        for part in rtt.groups():
            try:
                number = float(part)
            except (TypeError, ValueError, OverflowError):
                values = None
                break
            if not math.isfinite(number) or number < 0:
                values = None
                break
            values.append(number)
        if values is not None:
            result['rtt_min'], result['rtt_avg'], result['rtt_max'] = (
                round(value, 1) for value in values)
    return result


def ping_result_valid(result):
    """A loss row is measured only when its summary is complete and coherent.

    100% loss is valid even though ping exits 1; garbage or partial output is
    not, and the HTTP layer turns that into a per-target error.
    """
    if not isinstance(result, dict):
        return False
    loss = result.get('loss_pct')
    sent = result.get('sent')
    received = result.get('received')
    if loss is None or sent is None or received is None:
        return False
    if isinstance(loss, bool) or isinstance(sent, bool) or isinstance(received, bool):
        return False
    if not all(isinstance(value, (int, float)) for value in (loss, sent, received)):
        return False
    if sent <= 0 or received < 0 or received > sent:
        return False
    if not math.isfinite(loss) or not 0.0 <= loss <= 100.0:
        return False
    expected = (sent - received) * 100.0 / sent
    if abs(expected - loss) > 1.01:
        return False
    if received > 0 and result.get('rtt_avg') is None:
        return False
    return True


def parse_probe(output):
    """Parse PROBE_COMMAND output into per-app install state.

    A ``speedtest`` executable is not enough: the popular Python speedtest-cli
    answers --version with "speedtest-cli 2.1.3" and silently returns rc 0 with
    empty stdout for Ookla flags. Only the Ookla banner counts as installed.
    """
    values = {}
    for line in (output or '').splitlines():
        key, sep, value = line.strip().partition('=')
        if sep:
            values[key] = value.strip()
    path = values.get('SPEEDTEST', 'none')
    mtr_path = values.get('MTR', 'none')
    ping_path = values.get('PING', 'none')
    version = _VERSION_RE.search(values.get('SPEEDTEST_VERSION', ''))
    ookla = path not in ('', 'none') and bool(version)
    return {
        'speedtest': {
            'installed': ookla,
            'version': version.group(1) if version else '',
            'path': path if ookla else '',
        },
        'loss': {
            'installed': mtr_path not in ('', 'none') and ping_path not in ('', 'none'),
            'mtr': '' if mtr_path in ('', 'none') else mtr_path,
        },
    }


def parse_speedtest(text):
    """Parse ``speedtest -f json``; raises ValueError on anything else."""
    raw = (text or '').strip()
    start, end = raw.find('{'), raw.rfind('}')
    if start < 0 or end <= start:
        raise ValueError('invalid_json')
    try:
        payload = json.loads(raw[start:end + 1])
    except (ValueError, TypeError) as exc:
        raise ValueError('invalid_json') from exc
    if not isinstance(payload, dict):
        raise ValueError('invalid_json')
    download = payload.get('download')
    upload = payload.get('upload')
    if not isinstance(download, dict) or not isinstance(upload, dict):
        raise ValueError('invalid_json')
    download_bw = _finite_number(download.get('bandwidth'), minimum=0.0)
    upload_bw = _finite_number(upload.get('bandwidth'), minimum=0.0)
    if download_bw is None or upload_bw is None:
        raise ValueError('invalid_json')
    ping = payload.get('ping')
    ping = ping if isinstance(ping, dict) else {}
    server = payload.get('server')
    server = server if isinstance(server, dict) else {}
    latency = _finite_number(ping.get('latency'), minimum=0.0)
    jitter = _finite_number(ping.get('jitter'), minimum=0.0)
    location = ', '.join(
        part.strip() for part in (server.get('location'), server.get('name'))
        if isinstance(part, str) and part.strip()) or None
    isp = payload.get('isp')
    isp = isp.strip() if isinstance(isp, str) and isp.strip() else None
    result = payload.get('result')
    result = result if isinstance(result, dict) else {}
    url = result.get('url')
    url = url.strip() if isinstance(url, str) and url.strip() else None
    return {
        'download_mbps': _rate_mbps(download_bw),
        'upload_mbps': _rate_mbps(upload_bw),
        'ping_ms': round(latency, 1) if latency is not None else None,
        'jitter_ms': round(jitter, 1) if jitter is not None else None,
        'isp': isp,
        'server': location,
        'url': url,
        'at': int(time.time()),
    }


def _server_record(state, server_uid):
    servers = state.setdefault('servers', {})
    record = servers.setdefault(str(server_uid), {})
    record.setdefault('apps', {})
    record.setdefault('targets', list(DEFAULT_TARGETS))
    record.setdefault('loss', {})
    return record


def state_view(record):
    """Public (JSON-safe) view of one server record."""
    record = record or {}
    targets = record.get('targets')
    if not isinstance(targets, list):
        targets = list(DEFAULT_TARGETS)
    return {
        'targets': targets,
        'apps': record.get('apps') or {},
        'speedtest': record.get('speedtest'),
        'loss': record.get('loss') or {},
    }


class DiagnosticsStore:
    """Atomic JSON store, same single-writer discipline as warp state."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.RLock()

    def load(self):
        with self._lock:
            try:
                with open(self.path, 'r', encoding='utf-8') as handle:
                    raw = json.load(handle)
            except (OSError, ValueError):
                return {'version': STATE_VERSION, 'servers': {}}
            if not isinstance(raw, dict) or raw.get('version') != STATE_VERSION:
                return {'version': STATE_VERSION, 'servers': {}}
            raw.setdefault('servers', {})
            return raw

    def save(self, state):
        directory = os.path.dirname(os.path.abspath(self.path))
        with self._lock:
            os.makedirs(directory, exist_ok=True)
            fd, tmp = tempfile.mkstemp(
                prefix=os.path.basename(self.path) + '.', suffix='.tmp',
                dir=directory)
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                    json.dump(state, handle, ensure_ascii=False, sort_keys=True)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, self.path)
            finally:
                if os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass

    def read(self, server_uid):
        with self._lock:
            return state_view((self.load().get('servers') or {}).get(str(server_uid)))

    def update(self, server_uid, mutate):
        """Load, mutate the server record in place, save atomically."""
        with self._lock:
            state = self.load()
            record = _server_record(state, server_uid)
            result = mutate(record)
            state['updated_at'] = int(time.time())
            self.save(state)
            return result
