"""Internal panel CLI: migrate existing protocol backup permissions via panel SSH.

Run on the panel host. Inventory comes from app.load_data() and connections from
app.get_ssh()/CredentialStore; no SSH password is accepted as an argument.
Stages are strictly sequential (one self-contained remote script per host per
stage): dry-run all hosts, then apply the control host, then apply the rest.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from managers.backup_permissions import build_remote_script  # noqa: E402


def _panel():
    import app  # imported lazily: CLI is internal and runs on the panel host
    return app


def _select_servers(data, selectors):
    servers = data.get('servers') or []
    if not selectors:
        return list(enumerate(servers))
    selected = []
    seen = set()
    for selector in selectors:
        matches = []
        for index, server in enumerate(servers):
            if (selector == str(index)
                    or selector == str(server.get('uid') or '')
                    or selector == str(server.get('name') or '')):
                matches.append(index)
        if len(matches) != 1:
            raise ValueError('host selector %r matched %d servers' % (selector, len(matches)))
        index = matches[0]
        if index in seen:
            raise ValueError('host selector %r is duplicated' % selector)
        seen.add(index)
        selected.append((index, servers[index]))
    return selected


def _server_key(index):
    return 'server-%02d' % index


def _meta(index, server):
    return {
        'server_index': index,
        'server_uid': server.get('uid'),
        'server_name': server.get('name'),
    }


def _parse_remote_result(out, err, code):
    lines = [line for line in (out or '').strip().splitlines() if line.strip()]
    parsed = None
    if lines:
        try:
            parsed = json.loads(lines[-1])
        except ValueError:
            parsed = None
    if isinstance(parsed, dict):
        if code != 0 and parsed.get('status') not in ('error', 'blocked'):
            return {'status': 'error', 'all_protected': False,
                    'error': 'remote script exited %s: %s' % (code, (err or '').strip())}
        return parsed
    return {
        'status': 'error',
        'all_protected': False,
        'error': (err or out or 'empty remote reply (exit %s)' % code).strip(),
    }


def _run_remote(ssh, mode, expected_manifest, timeout):
    try:
        script = build_remote_script(mode, expected_manifest=expected_manifest)
        out, err, code = ssh.run_sudo_script(script, timeout=timeout)
    except Exception as exc:
        return {'status': 'error', 'all_protected': False, 'error': str(exc)}
    return _parse_remote_result(out, err, code)


def _close(panel, server):
    try:
        if hasattr(panel, 'drop_ssh'):
            panel.drop_ssh(server)
    except Exception:
        pass


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True),
                    encoding='utf-8')


def _dry_row(index, server, result):
    status = result.get('status') or 'error'
    return {
        **_meta(index, server),
        'status': status,
        'rollout_status': ('no_backups' if status == 'absent' else status),
        'manifest_sha256': result.get('manifest_sha256'),
        'archives': (result.get('counts') or {}).get('archives', 0),
        'unsafe_dirs': len(result.get('unsafe_dirs') or []),
        'unsafe_archives': len(result.get('unsafe_archives') or []),
        'blockers': len(result.get('blockers') or []),
        'error': result.get('error'),
    }


def cmd_dry_run(args):
    panel = _panel()
    data = panel.load_data()
    selected = _select_servers(data, args.host)
    outdir = Path(args.output)
    rows = []
    for index, server in selected:
        key = _server_key(index)
        try:
            ssh = panel.get_ssh(server)
            result = _run_remote(ssh, 'dry_run', None, args.timeout)
        except Exception as exc:
            result = {'status': 'error', 'all_protected': False, 'error': str(exc)}
        finally:
            _close(panel, server)
        result.update(_meta(index, server))
        _write_json(outdir / (key + '.dry-run.json'), result)
        rows.append(_dry_row(index, server, result))
    ok = all(row['status'] in ('clean', 'needs_migration', 'absent') for row in rows)
    summary = {'action': 'dry-run', 'total': len(rows), 'ok': ok, 'rows': rows}
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=True))
    return 0 if ok else 1


def _apply_row(index, server, result):
    status = result.get('status') or 'error'
    rollout = 'no_backups' if status == 'absent' else status
    return {
        **_meta(index, server),
        'status': status,
        'rollout_status': rollout,
        'all_protected': bool(result.get('all_protected')),
        'archives_before': result.get('archives_before'),
        'archives_after': result.get('archives_after'),
        'dry_run_manifest_sha256': result.get('dry_run_manifest_sha256'),
        'final_manifest_sha256': result.get('final_manifest_sha256'),
        'rollback_bundle': result.get('rollback_bundle'),
        'sha256_verified': bool(result.get('sha256_verified')),
        'sample_tar_ok': bool(result.get('sample_tar_ok')),
        'unsafe_left': len((result.get('final_scan') or {}).get('unsafe_dirs') or [])
        + len((result.get('final_scan') or {}).get('unsafe_archives') or []),
        'error': result.get('error'),
    }


def cmd_apply(args):
    panel = _panel()
    data = panel.load_data()
    selected = _select_servers(data, args.host)
    manifest_dir = Path(args.manifests)
    outdir = Path(args.output)
    rows = []
    for index, server in selected:
        key = _server_key(index)
        manifest_path = manifest_dir / (key + '.dry-run.json')
        if not manifest_path.exists():
            result = {'status': 'error', 'all_protected': False,
                      'error': 'dry-run manifest is missing for this host'}
        else:
            dry = json.loads(manifest_path.read_text(encoding='utf-8'))
            if (str(dry.get('server_uid') or '') != str(server.get('uid') or '')
                    or str(dry.get('server_name') or '') != str(server.get('name') or '')):
                result = {'status': 'error', 'all_protected': False,
                          'error': 'dry-run manifest belongs to a different host'}
            elif dry.get('status') not in ('clean', 'needs_migration', 'absent'):
                result = {'status': dry.get('status') or 'error',
                          'all_protected': False,
                          'error': dry.get('error') or 'dry-run was not clean'}
            elif dry.get('status') != 'absent' and not dry.get('manifest'):
                result = {'status': 'error', 'all_protected': False,
                          'error': 'dry-run manifest is empty'}
            else:
                expected = dry.get('manifest') if dry.get('status') != 'absent' else None
                try:
                    ssh = panel.get_ssh(server)
                    result = _run_remote(ssh, 'apply', expected, args.timeout)
                except Exception as exc:
                    result = {'status': 'error', 'all_protected': False,
                              'error': str(exc)}
                finally:
                    _close(panel, server)
        result.update(_meta(index, server))
        _write_json(outdir / (key + '.apply.json'), result)
        rows.append(_apply_row(index, server, result))
    ok = all(row['rollout_status'] in ('unchanged', 'migrated', 'no_backups')
             and row['error'] is None for row in rows)
    summary = {'action': 'apply', 'total': len(rows), 'ok': ok, 'rows': rows}
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=True))
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)

    dry = sub.add_parser('dry-run', help='collect machine manifests and SHA-256')
    dry.add_argument('--output', required=True, help='directory for dry-run manifests')
    dry.add_argument('--host', action='append', default=[],
                     help='0-based inventory index, uid or exact name; repeat to choose order')
    dry.add_argument('--timeout', type=int, default=300)
    dry.set_defaults(func=cmd_dry_run)

    apply = sub.add_parser('apply', help='apply one batch per selected host, sequentially')
    apply.add_argument('--manifests', required=True, help='dry-run output directory')
    apply.add_argument('--output', required=True, help='directory for apply results')
    apply.add_argument('--host', action='append', default=[],
                       help='0-based inventory index, uid or exact name; repeat for control host first')
    apply.add_argument('--timeout', type=int, default=300)
    apply.set_defaults(func=cmd_apply)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
