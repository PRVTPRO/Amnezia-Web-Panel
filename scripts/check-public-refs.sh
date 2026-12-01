#!/usr/bin/env bash
# Fail if tracked files mention real infrastructure references.
#
# The guard is deliberately data-free: it ships only SHA-256 hashes of the
# forbidden host tokens, generic patterns and a short list of documentation
# placeholders. Real addresses are supplied at run time through environment
# variables, so this file can live in a public repository:
#
#   PUBLIC_REF_IPS_FILE      file with one real IPv4 per line        (optional)
#   PUBLIC_REF_DOMAINS_FILE  file with one real panel domain per line (optional)
#
# Both files are read-only inputs and are never committed. Empty lines and
# lines starting with '#' are ignored. Without PUBLIC_REF_IPS_FILE the IP
# check is skipped, so functional ranges (block lists, ASN prefixes, special
# purpose networks) cannot cause false positives by themselves.
#
# Exit codes: 0 clean, 1 findings, 2 usage/setup error.

set -uo pipefail

repo_root=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "check-public-refs: not inside a git work tree" >&2
  exit 2
}
cd "$repo_root" || exit 2

# Never scanned: vendored code, generated graph, virtualenvs, the instance
# copy document (rewritten by a separate change) and this guard itself.
EXCLUDES=(
  ':(exclude)static/vendor/**'
  ':(exclude)graphify-out/**'
  ':(exclude)venv/**'
  ':(exclude).venv/**'
  ':(exclude)docs/INSTANCE_COPY.md'
  ':(exclude)scripts/check-public-refs.sh'
)

findings=0

report() {  # report <file:line:text>
  printf '%s\n' "$1"
  findings=$((findings + 1))
}

# --- 1. Host names -------------------------------------------------------
# The denylist is stored as SHA-256 digests of the lowercased tokens, so the
# real values themselves are not published here. A token is compared as a
# whole word (surrounding punctuation is split off), which keeps substrings
# such as the French "Destinataire" from matching.
py=python3
command -v "$py" >/dev/null 2>&1 || py=python
name_hits=$("$py" - <<'PY'
import hashlib
import re
import subprocess

BAD = {
    'f03bf91b0b7142c3c0d745a948967cf9e9e8bfd5fdf7f383909da374f35822ec',
    'e0e2087b3efad83c23c899efb0059a16d9ee9d4ef51349c6066548b8d01f1ab8',
    '5183d093e6153294550841731a95acacadca6fe133bb36e0f7a3bbe6342e8dc7',
    '61bd98ea6f45cf3f19aa076e0f02d1b310c8ed4874671bc787498dab71422c3e',
    '1e0383a742a828da595fafaeb586663d2777c1005c291bc0d054661283c969f9',
    'f724e9468f7255f6c151d3b9a3591b1a3bc9f810f041d4e07f7fefc011925b5c',
    'ebb8206d0aa65406a4088d97236abe09ef6ac7951808e52dcb5983862cb3ca6b',
    'dd64196f27be2db805e02477e961bea58661f47c5d56a57335937f8f05b6473a',
    '414f0b52ea8b9aaa17ada84e067e1b3bfff59f1bb0c3c0a1dbe3fb3f31a99c1c',
    '9790b8f4a5994bc873370e0d26fe4364543e14d155bd4e18e29a25a2478b665f',
    'e0f815fb33ac48cfabd072f1364bcc09aa9af1156142a67aec0aa7cb1f577431',
}
SKIP_PREFIXES = ('static/vendor/', 'graphify-out/', 'venv/', '.venv/')
SKIP_FILES = {'docs/INSTANCE_COPY.md', 'scripts/check-public-refs.sh'}
TOKEN = re.compile(r'[A-Za-z0-9_]+')

files = subprocess.check_output(['git', 'ls-files', '-z']).split(b'\0')
hits = []
for raw in files:
    if not raw:
        continue
    path = raw.decode('utf-8', 'replace')
    if path in SKIP_FILES or path.startswith(SKIP_PREFIXES):
        continue
    try:
        with open(path, 'rb') as fh:
            data = fh.read()
    except OSError:
        continue
    if b'\0' in data:          # binary file
        continue
    for lineno, line in enumerate(data.decode('utf-8', 'replace').splitlines(), 1):
        for token in TOKEN.findall(line):
            if hashlib.sha256(token.lower().encode()).hexdigest() in BAD:
                hits.append('%s:%d: %s' % (path, lineno, token))
print('\n'.join(hits))
PY
)
if [ -n "$name_hits" ]; then
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    report "$hit"
  done <<< "$name_hits"
fi

# --- 2. Domains ----------------------------------------------------------
# A bare duckdns.org is the public service the panel integrates with; only
# subdomains can identify our hosts. The placeholders used by docs and tests
# are allowed, anything else is a finding.
DUCKDNS_ALLOW='example|myvpn|my-panel|www'
while IFS=: read -r file line match; do
  [ -n "$match" ] || continue
  sub=${match%%.duckdns.org}
  if printf '%s' "$sub" | grep -Eqi "^($DUCKDNS_ALLOW)$"; then
    continue
  fi
  report "$file:$line: $match"
done < <(git grep -InoiE '[A-Za-z0-9_-]+\.duckdns\.org' -- "${EXCLUDES[@]}" 2>/dev/null)

if [ -n "${PUBLIC_REF_DOMAINS_FILE:-}" ]; then
  if [ ! -r "$PUBLIC_REF_DOMAINS_FILE" ]; then
    echo "check-public-refs: cannot read PUBLIC_REF_DOMAINS_FILE=$PUBLIC_REF_DOMAINS_FILE" >&2
    exit 2
  fi
  while IFS= read -r domain; do
    domain=${domain%$'\r'}
    case "$domain" in ''|'#'*) continue ;; esac
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      report "$hit"
    done < <(git grep -InF -- "$domain" -- "${EXCLUDES[@]}" 2>/dev/null)
  done < "$PUBLIC_REF_DOMAINS_FILE"
fi

# --- 3. Real IP addresses (optional) -------------------------------------
if [ -n "${PUBLIC_REF_IPS_FILE:-}" ]; then
  if [ ! -r "$PUBLIC_REF_IPS_FILE" ]; then
    echo "check-public-refs: cannot read PUBLIC_REF_IPS_FILE=$PUBLIC_REF_IPS_FILE" >&2
    exit 2
  fi
  while IFS= read -r ip; do
    ip=${ip%$'\r'}
    case "$ip" in ''|'#'*) continue ;; esac
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      report "$hit"
    done < <(git grep -InF -- "$ip" -- "${EXCLUDES[@]}" 2>/dev/null)
  done < "$PUBLIC_REF_IPS_FILE"
else
  echo "check-public-refs: PUBLIC_REF_IPS_FILE not set, IP check skipped"
fi

# --- Summary -------------------------------------------------------------
if [ "$findings" -ne 0 ]; then
  echo "check-public-refs: $findings finding(s)" >&2
  exit 1
fi
echo "check-public-refs: clean (host names, domains, IPs)"
exit 0
