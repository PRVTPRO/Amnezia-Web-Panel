"""T010: status() = ровно 3 SSH-группы; порядок fallback как раньше."""
import json
import re
import unittest

from managers.awg_plugin_updater import (
    AwgPluginUpdater, KERNEL_MODULE, USERSPACE,
)

OLD = '3.1.20260812'
NEW = '3.1.20260906'
GO = 'amneziavpn/amneziawg-go'


class BatchSSH:
    """Фейк хоста: понимает групповые compound-команды и legacy поштучные."""

    def __init__(self):
        self.commands = []
        self.ps_text = (
            'amnezia-awg2\t%s:0.0.20240101\n'
            'amnezia-awg3\t%s:latest\n'
            'amnezia-awg4\t%s:latest\n'
            'other-thing\t%s:latest' % (GO, GO, GO, GO))
        self.dockerfiles = {
            'amnezia-awg2': 'FROM %s:latest' % GO,
            'amnezia-awg3': 'FROM %s:latest' % GO,
            'amnezia-awg4': 'FROM %s:latest' % GO,
            'other-thing': 'FROM %s:latest' % GO,
        }
        self.bin_outputs = {'amnezia-awg2': '', 'amnezia-awg3': 'amneziawg-go 0.0.20250522',
                            'amnezia-awg4': ''}
        self.label_outputs = {'amnezia-awg2': '3.1.20250202', 'amnezia-awg3': '',
                              'amnezia-awg4': '3.1.20250303'}
        self.kernel_text = OLD
        self.applied_text = ''
        self.sysrc_text = ''
        self.drop = set()
        self.timeouts = []
        self.inspect_ran = []
        self.ps_rc = 0
        self.df_rc = {}
        self.section_rc = {}

    def _emit(self, marker, pairs):
        out = []
        for name, text in pairs:
            if name in self.drop:
                continue
            if text:
                out.append(text)
            out.append('%s!%s %s' % (marker, name,
                                     self.section_rc.get(name, 0)))
        return '\n'.join(out) + '\n'

    def _group_reply(self, cmd):
        match = re.search(r'p="(@@[^"]+@@)"', cmd)
        if not match:
            return None
        marker = match.group(1)
        if 'docker ps -a' in cmd and 'DF_' in cmd:
            self.section_rc['PS'] = self.ps_rc
            pairs = [('PS', self.ps_text if self.ps_rc == 0 else '')]
            for line in self.ps_text.splitlines():
                name = line.split('\t')[0].strip()
                if name.startswith('amnezia-awg'):
                    rc = self.df_rc.get(name, 0)
                    self.section_rc['DF_' + name] = rc
                    pairs.append(('DF_' + name,
                                  self.dockerfiles.get(name, '')
                                  if rc == 0 else ''))
            pairs.append(('END', ''))
            return self._emit(marker, pairs), '', 0
        if 'BIN_' in cmd:
            # Симуляция shell-условия: inspect выполняется, только пока
            # ни бинарь, ни уже спрошенный label не дали версию.
            pairs = []
            found = False
            for name in self.bin_outputs:
                bin_out = self.bin_outputs.get(name, '')
                pairs.append(('BIN_' + name, bin_out))
                if re.search(r'\d+\.\d+\.\d{8}', bin_out or ''):
                    found = True
                if not found and 'found' in cmd:
                    self.inspect_ran.append(name)
                    label = self.label_outputs.get(name, '')
                    pairs.append(('LBL_' + name, label))
                    if re.search(r'\d+\.\d+\.\d{8}', label or ''):
                        found = True
                else:
                    pairs.append(('LBL_' + name, ''))
            pairs.append(('END', ''))
            return self._emit(marker, pairs), '', 0
        if 'modinfo -F version' in cmd:
            pairs = [('KERNEL', self.kernel_text),
                     ('APPLIED', self.applied_text),
                     ('SYSRC', self.sysrc_text), ('END', '')]
            return self._emit(marker, pairs), '', 0
        return ('', '', 0)

    def _legacy_reply(self, cmd):
        if cmd.startswith('docker ps -a'):
            return self.ps_text, '', 0
        if cmd.startswith('head -1 /opt/amnezia/'):
            name = cmd.split('/opt/amnezia/')[1].split('/')[0]
            return self.dockerfiles.get(name, ''), '', 0
        if cmd.startswith('docker exec') and 'amneziawg-go --version' in cmd:
            for name, text in self.bin_outputs.items():
                if name in cmd:
                    return text, '', 0
            return '', '', 0
        if 'Config.Labels' in cmd:
            for name, text in self.label_outputs.items():
                if name in cmd:
                    return text, '', 0
            return '', '', 0
        if 'modinfo -F version amneziawg' in cmd:
            return self.kernel_text, '', 0
        if cmd.startswith('cat /var/lib/amnezia-plugin/applied.json'):
            return self.applied_text, '', 0
        if cmd.startswith('cat /sys/module/amneziawg/srcversion'):
            return self.sysrc_text, '', 0
        return '', '', 0

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        self.timeouts.append(timeout)
        reply = self._group_reply(cmd)
        return reply if reply is not None else self._legacy_reply(cmd)

    def run_sudo_command(self, cmd, timeout=60):
        return self.run_command(cmd, timeout)


class BatchStatusTests(unittest.TestCase):
    def test_status_uses_exactly_three_groups_for_three_containers(self):
        ssh = BatchSSH()
        updater = AwgPluginUpdater(ssh)
        status = updater.status(
            latest={KERNEL_MODULE: NEW, USERSPACE: None})
        self.assertEqual(len(ssh.commands), 3, ssh.commands)
        kernel = status['components'][KERNEL_MODULE]
        userspace = status['components'][USERSPACE]
        self.assertEqual(kernel['installed'], OLD)
        self.assertTrue(userspace['applicable'])
        # awg2: bin пуст -> label 3.1.20250202; awg3: bin 0.0.20250522;
        # awg4: набор непуст -> label игнорируется. Max = 3.1.20250202.
        self.assertEqual(userspace['installed'], '3.1.20250202')

    def test_go_containers_dockerfile_outcomes(self):
        ssh = BatchSSH()
        ssh.dockerfiles['amnezia-awg3'] = 'FROM amnezia-wg:legacy'
        ssh.dockerfiles['amnezia-awg4'] = ''
        containers = AwgPluginUpdater(ssh)._go_containers()
        self.assertEqual([name for name, _ in containers], ['amnezia-awg2'])
        self.assertEqual(len(ssh.commands), 1)

    def test_fallback_order_binary_label_tag_shared_set(self):
        # A: bin пуст, label есть -> набор {labelA}; B: bin есть, label НОВЕЕ,
        # но не консультируется (набор непуст). Итог — labelA, как раньше.
        ssh = BatchSSH()
        ssh.bin_outputs = {'amnezia-awg2': '', 'amnezia-awg3': 'amneziawg-go 0.0.20250522'}
        ssh.label_outputs = {'amnezia-awg2': '3.1.20260101',
                             'amnezia-awg3': '3.1.20261212'}
        containers = [('amnezia-awg2', 'img:latest'),
                      ('amnezia-awg3', 'img:latest')]
        result = AwgPluginUpdater(ssh)._userspace_version(containers)
        self.assertEqual(result, '3.1.20260101')
        self.assertEqual(len(ssh.commands), 1)

    def test_tag_used_only_until_first_version_found(self):
        ssh = BatchSSH()
        ssh.bin_outputs = {'amnezia-awg2': '', 'amnezia-awg3': ''}
        ssh.label_outputs = {'amnezia-awg2': '', 'amnezia-awg3': '3.1.20261212'}
        containers = [('amnezia-awg2', 'img:%s' % OLD),
                      ('amnezia-awg3', 'img:latest')]
        result = AwgPluginUpdater(ssh)._userspace_version(containers)
        self.assertEqual(result, OLD)

    def test_inspect_skipped_when_binary_already_answered(self):
        ssh = BatchSSH()
        ssh.bin_outputs = {'amnezia-awg2': 'amneziawg-go 0.0.20250522',
                           'amnezia-awg3': 'amneziawg-go 0.0.20250606'}
        ssh.label_outputs = {'amnezia-awg2': '3.1.20260101',
                             'amnezia-awg3': '3.1.20261212'}
        containers = [('amnezia-awg2', 'img:latest'),
                      ('amnezia-awg3', 'img:latest')]
        result = AwgPluginUpdater(ssh)._userspace_version(containers)
        self.assertEqual(result, '0.0.20250606')
        self.assertEqual(ssh.inspect_ran, [])
        # Guard в самой команде: inspect только при found=0.
        self.assertIn('found=0', ssh.commands[0])
        self.assertIn('if [ "$found" = 0 ]', ssh.commands[0])

    def test_group_timeout_narrowed_and_capped(self):
        ssh = BatchSSH()
        containers = [('amnezia-awg%d' % i, 'img:latest') for i in range(10)]
        ssh.bin_outputs = {name: '' for name, _ in containers}
        ssh.label_outputs = {name: '' for name, _ in containers}
        AwgPluginUpdater(ssh)._userspace_version(containers)
        self.assertEqual(ssh.timeouts, [300])

    def test_recorded_version_trusted_on_matching_srcversion(self):
        ssh = BatchSSH()
        ssh.applied_text = json.dumps({'version': NEW, 'srcversion': 'ABC'})
        ssh.sysrc_text = 'ABC'
        kernel = AwgPluginUpdater(ssh).installed_versions([])[KERNEL_MODULE]
        self.assertEqual(kernel, NEW)

    def test_recorded_version_rejected_on_stale_srcversion(self):
        ssh = BatchSSH()
        ssh.applied_text = json.dumps({'version': NEW, 'srcversion': 'ABC'})
        ssh.sysrc_text = 'OTHER'
        kernel = AwgPluginUpdater(ssh).installed_versions([])[KERNEL_MODULE]
        self.assertEqual(kernel, OLD)

    def test_ps_failure_falls_back_to_legacy_not_empty(self):
        ssh = BatchSSH()
        ssh.ps_rc = 1
        containers = AwgPluginUpdater(ssh)._go_containers()
        self.assertEqual([n for n, _ in containers],
                         ['amnezia-awg2', 'amnezia-awg3', 'amnezia-awg4'])
        self.assertGreater(len(ssh.commands), 1)

    def test_df_rc1_falls_back_to_legacy(self):
        ssh = BatchSSH()
        ssh.df_rc = {'amnezia-awg3': 1}
        containers = AwgPluginUpdater(ssh)._go_containers()
        self.assertIn('amnezia-awg3', [n for n, _ in containers])
        self.assertGreater(len(ssh.commands), 1)

    def test_df_rc127_missing_dockerfile_excludes_without_legacy(self):
        ssh = BatchSSH()
        ssh.df_rc = {'amnezia-awg3': 127}
        containers = AwgPluginUpdater(ssh)._go_containers()
        self.assertNotIn('amnezia-awg3', [n for n, _ in containers])
        self.assertEqual(len(ssh.commands), 1)

    def test_damaged_containers_group_falls_back_to_legacy(self):
        ssh = BatchSSH()
        ssh.drop = {'END'}
        containers = AwgPluginUpdater(ssh)._go_containers()
        self.assertEqual([n for n, _ in containers],
                         ['amnezia-awg2', 'amnezia-awg3', 'amnezia-awg4'])
        self.assertGreater(len(ssh.commands), 1)

    def test_damaged_userspace_group_falls_back_to_legacy(self):
        ssh = BatchSSH()
        ssh.drop = {'BIN_amnezia-awg3'}
        containers = [('amnezia-awg3', 'img:latest')]
        result = AwgPluginUpdater(ssh)._userspace_version(containers)
        self.assertEqual(result, '0.0.20250522')

    def test_damaged_kernel_group_falls_back_to_legacy(self):
        ssh = BatchSSH()
        ssh.drop = {'SYSRC'}
        ssh.applied_text = json.dumps({'version': NEW, 'srcversion': 'ABC'})
        ssh.sysrc_text = 'ABC'
        kernel = AwgPluginUpdater(ssh).installed_versions([])[KERNEL_MODULE]
        self.assertEqual(kernel, NEW)

    def test_group_commands_are_single_line(self):
        ssh = BatchSSH()
        AwgPluginUpdater(ssh).status(
            latest={KERNEL_MODULE: NEW, USERSPACE: None})
        for cmd in ssh.commands:
            self.assertNotIn('\n', cmd)


if __name__ == '__main__':
    unittest.main()
