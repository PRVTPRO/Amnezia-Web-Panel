"""Checked, private staging for clientsTable; callers own the RMW lock."""
import json
import logging
import posixpath
import re
import secrets
import shlex


logger = logging.getLogger(__name__)


def _command_error(message, code):
    """Report the exit status without copying raw remote stderr into results."""
    if code == -1:
        return RuntimeError(f'{message}: SSH result unknown (exit -1)')
    return RuntimeError(f'{message} (exit {code})')


def _staging_setup_command():
    """Allocate a private staging directory and its empty 0600 file.

    mktemp -d creates an owner-only directory atomically (no symlink
    following); umask 077 plus the touch create the staging file private
    before any secret is uploaded, and the SFTP overwrite keeps the mode.
    The path is printed before the touch so a failure after mktemp can clean
    up only the directory created by this command.
    """
    return (
        'mktemp -d /tmp/amnezia-clients.XXXXXXXXXX | { '
        'set -eu; '
        'read -r d; '
        "printf '%s\\n' \"$d\"; "
        'umask 077; '
        ': > "$d/clientsTable"; '
        '}'
    )


def save_clients_table(ssh, container, path, table):
    q = shlex.quote
    out, _, code = ssh.run_command(_staging_setup_command())
    directory = (out or '').strip()
    valid_directory = bool(
        re.fullmatch(r'/tmp/amnezia-clients\.[A-Za-z0-9]+', directory))
    if code != 0:
        # Only a path printed by our mktemp can be removed here; garbage or
        # an existing collision is never touched.
        if valid_directory:
            try:
                _, _, cleanup_code = ssh.run_command('rm -rf -- ' + q(directory))
                if cleanup_code != 0:
                    logger.warning(
                        'Could not clean up private clientsTable staging (exit %s)',
                        cleanup_code)
            except Exception:
                logger.warning('Could not clean up private clientsTable staging')
        raise _command_error('Could not allocate private clientsTable staging', code)
    if not valid_directory:
        raise RuntimeError('Could not allocate private clientsTable staging')
    host_file = directory + '/clientsTable'
    nonce = secrets.token_hex(16)
    stage = posixpath.dirname(path) + '/.clientsTable.' + nonce + '.tmp'
    backup_stage = posixpath.dirname(path) + '/.clientsTable.' + nonce + '.backup'
    try:
        ssh.upload_file(json.dumps(table, indent=2), host_file)
        _, _, code = ssh.run_sudo_command(
            'docker cp -- ' + q(host_file) + ' ' + q(container + ':' + stage))
        if code != 0:
            raise _command_error('Could not stage clientsTable in container', code)
        # Rename within the destination directory: failed/partial docker cp
        # cannot truncate the live table. Keep one previous snapshot, with
        # private permissions; failure to back it up aborts the replacement.
        cleanup = 'rm -f -- ' + q(stage) + ' ' + q(backup_stage)
        script = '\n'.join([
            'set -eu',
            'trap ' + q(cleanup) + ' EXIT',
            'test -f ' + q(stage) + ' && test ! -L ' + q(stage),
            'chmod 600 -- ' + q(stage),
            'test ! -e ' + q(backup_stage),
            'test ! -d ' + q(path + '.panel-backup'),
            'if test -e ' + q(path) + '; then',
            '  cp -p -- ' + q(path) + ' ' + q(backup_stage),
            '  chmod 600 -- ' + q(backup_stage),
            '  mv -f -- ' + q(backup_stage) + ' ' + q(path + '.panel-backup'),
            'fi',
            'mv -f -- ' + q(stage) + ' ' + q(path),
        ])
        _, _, code = ssh.run_sudo_command(
            'docker exec -i ' + q(container) + ' sh -c ' + q(script))
        if code != 0:
            raise _command_error('Could not confirm clientsTable commit', code)
    except Exception:
        try:
            ssh.run_sudo_command('docker exec -i ' + q(container) + ' rm -f -- ' + q(stage))
        except Exception:
            logger.warning('Could not clean up container clientsTable staging')
        raise
    finally:
        try:
            _, _, cleanup_code = ssh.run_command('rm -rf -- ' + q(directory))
            if cleanup_code != 0:
                logger.warning(
                    'Could not clean up private clientsTable staging (exit %s)',
                    cleanup_code)
        except Exception:
            logger.warning('Could not clean up private clientsTable staging')
