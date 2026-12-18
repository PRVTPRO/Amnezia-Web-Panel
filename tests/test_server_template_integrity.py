"""Regression guards for the server-detail page's inline JavaScript and modal markup."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SERVER_TEMPLATE = ROOT / "templates" / "server.html"


class TestServerTemplateIntegrity(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_rendered_inline_scripts_have_valid_javascript(self):
        """A JS parse error prevents checkServer() from clearing the loading state."""
        import app
        from starlette.testclient import TestClient
        import json as _json

        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')):
            # Seed a synthetic admin explicitly; startup never creates defaults.
            Path(app.DATA_FILE).write_text(_json.dumps({'servers': [], 'users': [{'id': 'admin-id', 'username': 'admin', 'password_hash': app.hash_password('admin'), 'role': 'admin', 'enabled': True}]}), encoding='utf-8')
            with TestClient(app.app) as client:
                login = client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "admin", "captcha": None},
                )
                self.assertEqual(login.status_code, 200, login.text)
                page = client.get("/server/0")
                self.assertEqual(page.status_code, 200, page.text)

        scripts = re.findall(r"<script(?:[^>]*)>(.*?)</script>", page.text, re.S)
        inline_js = "\n".join(scripts)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as f:
            f.write(inline_js)
            script_path = Path(f.name)
        try:
            result = subprocess.run(
                ["node", "--check", str(script_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            script_path.unlink(missing_ok=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wgeasy_modal_is_closed_before_the_next_modal(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        import_button = source.index('id="wgeasyImportGoBtn"')
        rename_modal = source.index('id="renameProtoModal"')
        between = source[import_button:rename_modal]
        self.assertIn("</div>\n    </div>\n</div>", between)

    def test_smartroute_probe_never_gates_the_grid(self):
        """The host-level Smart Route probe must not delay the grid.

        It used to be awaited before updateStatusCounts() so the card would not
        pop in a round-trip later. That made the whole grid wait for five SSH
        round trips on every page load, so the probe is now queued and its
        answer repaints the dependent surfaces when it arrives.
        """
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        start = source.index("async function checkServer(")
        end = source.index("function updateStatusCounts", start)
        body = source[start:end]

        self.assertNotIn("await smartRouteProbe", body)
        self.assertNotIn("smartRouteStatus = await smartRouteProbe", body)
        self.assertNotIn("await loadSmartRouteStatus()", body)
        # Queued with an explicit priority, and applied through the shared
        # repaint path (see loadSmartRouteStatus: applyInstalledAppsVisibility,
        # refreshExitMarks, renderSmartRouteCard, renderMarketplace).
        self.assertIn("ProbeQueue.background('smartroute', 45,", source)
        # The grid reveal is not conditioned on the probe.
        reveal = body.index("updateStatusCounts(data.protocols")
        self.assertLess(body.index("await apiCall("), reveal)

    def test_wgeasy_preview_function_restores_button_state(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        start = source.index("async function wgeasyPreview()")
        end = source.index("function renderWgEasyPreview", start)
        function = source[start:end]
        self.assertIn("catch (err)", function)
        self.assertIn("finally", function)
        self.assertIn("btn.disabled = false", function)
        self.assertIn("btn.textContent = oldText", function)

    def test_awg_plugin_button_sits_next_to_the_server_actions(self):
        """The plugin entry point lives in the header tools; IP config moved to the meta row."""
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        start = source.index('class="page-header__actions srv-header__tools"')
        end = source.index('<div class="srv-header__meta">', start)
        tools = source[start:end]
        self.assertIn('id="awgPluginBtn"', tools)
        self.assertIn('onclick="openAwgPluginModal()"', tools)
        self.assertIn('class="awg-plugin-dot"', tools)
        meta = source[end:source.index('<div id="serverStatus"', end)]
        self.assertIn('id="ipSettingsBtn"', meta)

    def test_awg_plugin_modal_uses_the_shared_modal_shell(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        start = source.index('<div class="modal-backdrop" id="awgPluginModal">')
        end = source.index('<script>', start)
        block = source[start:end]
        self.assertIn('class="modal-backdrop"', block)
        self.assertIn('class="modal"', block)
        self.assertIn('class="modal-header"', block)
        self.assertIn('class="modal-title"', block)
        self.assertIn('class="modal-footer"', block)

    def test_awg_plugin_button_only_pulses_while_an_update_exists(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('.awg-plugin-btn.is-update .awg-plugin-dot', source)
        self.assertIn('@keyframes awgPluginPulse', source)
        self.assertIn('prefers-reduced-motion: reduce', source)
        self.assertIn("btn.classList.remove('is-update', 'is-ok')", source)
        self.assertIn("btn.classList.add('is-update')", source)
        self.assertIn("btn.classList.add('is-ok')", source)

    def test_awg_plugin_log_is_polled_with_offset(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        start = source.index('async function pollAwgPluginUpdate')
        body = source[start:start + 3000]
        self.assertIn('/awg-plugin/update/', body)
        self.assertIn('?offset=', body)
        self.assertIn('data.next_offset', body)
        self.assertIn('setTimeout', body)

    def test_awg_plugin_progress_shows_stage_numbers(self):
        """A slow DKMS build must show "step N of M" and a moving percentage."""
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('awg-progress-fill', source)
        self.assertIn('awgProgressShimmer', source)
        self.assertIn("labelsStep(op.step, op.total)", source)
        self.assertIn("replace('{step}', step || 0)", source)
        self.assertIn("replace('{total}', total || 10)", source)
        self.assertIn('prefers-reduced-motion', source)
        self.assertIn('setAwgProgress(component, data.step, data.total, data.percent', source)

    def test_awg_plugin_translations_exist_in_every_locale(self):
        import json as _json
        keys = [
            'awg_plugin_button', 'awg_plugin_button_update', 'awg_plugin_button_ok',
            'awg_plugin_title', 'awg_plugin_intro', 'awg_plugin_loading',
            'awg_plugin_kernel_module', 'awg_plugin_kernel_module_desc',
            'awg_plugin_userspace', 'awg_plugin_userspace_desc',
            'awg_plugin_installed', 'awg_plugin_available', 'awg_plugin_whats_new',
            'awg_plugin_update', 'awg_plugin_update_running', 'awg_plugin_update_success',
            'awg_plugin_update_failed', 'awg_plugin_kept_working',
            'awg_plugin_requires_confirmation', 'awg_plugin_manual_step',
            'awg_plugin_reboot_required',
            'awg_plugin_no_update', 'awg_plugin_check_failed', 'awg_plugin_log',
            'awg_plugin_rollback_failed', 'awg_plugin_unknown_version', 'awg_plugin_close',
            'awg_plugin_cancel', 'awg_plugin_cancelling', 'awg_plugin_cancelled',
            'awg_plugin_step',
        ]
        for lang in ('en', 'ru', 'fr', 'zh', 'fa'):
            data = _json.loads((ROOT / 'translations' / ('%s.json' % lang)).read_text(encoding='utf-8'))
            missing = [key for key in keys if key not in data]
            self.assertEqual(missing, [], '%s misses %s' % (lang, missing))

    def test_vpn_card_grid_names_the_instance_as_container(self):
        """VPN-карточка показывает ключ инстанса (awg3__2): без него не видно,
        какой контейнер на карточке. Сервисные карточки поле не получают."""
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        card_start = source.index("function updateProtocolCard(")
        block_start = source.index("let grid = '';", card_start)
        block_end = source.index("if (!isService && info.clients_count", block_start)
        block = source[block_start:block_end]
        self.assertIn("grid = buildServiceInfoGrid(proto, info);", block)
        # поле живёт в не-сервисной ветке и рядом с портом
        self.assertIn("} else {\n                    if (info.port) {", block)
        self.assertIn("${_('container')}", block)
        self.assertIn("${escapeHtml(proto)}", block)

        import json as _json
        for lang in ('en', 'ru', 'fr', 'zh', 'fa'):
            data = _json.loads((ROOT / 'translations' / ('%s.json' % lang)).read_text(encoding='utf-8'))
            self.assertTrue(str(data.get('container') or '').strip(), '%s misses container label' % lang)

    def test_awg_plugin_template_uses_only_known_translation_keys(self):
        source = SERVER_TEMPLATE.read_text(encoding="utf-8")
        used = set(re.findall(r"awg_plugin_[a-z_]+", source))
        import json as _json
        data = _json.loads((ROOT / 'translations' / 'en.json').read_text(encoding='utf-8'))
        unknown = sorted(key for key in used if key not in data)
        self.assertEqual(unknown, [], 'template uses unknown keys: %s' % unknown)


if __name__ == "__main__":
    unittest.main()
