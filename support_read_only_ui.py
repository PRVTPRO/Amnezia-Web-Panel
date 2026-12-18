"""Серверный гейтинг статических write-контролов для роли support (ТЗ §5).

Backend middleware остаётся главной границей безопасности. Здесь — UX-слой:
на support-страницах бессмысленные create/delete/install/save/restore/... не
должны выглядеть доступными. Шаблоны дают общий helper `_read_only.html`, а
этот модуль страхует все статические формы/модалки/кнопки, которые рендерятся
в HTML до запуска JS. Скрипты и стили не изменяются; новых inline-стилей нет.
"""
import html as html_module
import re

_TAG_RE = re.compile(
    r'<script\b[^>]*>.*?</script\s*>'
    r'|<style\b[^>]*>.*?</style\s*>'
    r'|<!--.*?-->'
    r'|<[^>]+>',
    re.I | re.S,
)
_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][\w:.-]*)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s>]+))?"""
)
_HANDLER_RE = re.compile(r'([A-Za-z_$][\w$]*)\s*\(')

READ_HANDLERS = {
    # Общие
    'closeModal', 'openModal', 'toggleTheme', 'closeIpSettings', 'closeAwgPluginModal', 'closeCopyInstance',
    'closeServerLoad', 'copyToClipboard', 'copyElementText', 'copyProxyKey',
    'copyNewToken', 'copyShareLink', 'copySubscriptionUrl', 'downloadFile',
    'switchConfigTab', 'setQrFormat', 'changePage', 'handleSearch',
    'switchAuthTab', 'switchEditAuthTab', 'togglePanelAccessFields',
    'toggleSubscriptionFields', 'toggleQuietFields', 'updateProtocolsForSync',
    'updateCreateConnProtocols', 'toggleNewUserPasswordReq', 'toggleUCMode',
    'checkForUpdates', 'checkCheburcheckToken',
    # Index / сервер / users: чтение состояния и локальная сортировка
    'openServerLoad', 'refreshServerLoad', 'openServerManagement',
    'openIpSettings', 'openCheburcheckModal', 'openAwgPluginModal',
    'openAwgSettings', 'openSmartRouteReadme', 'openSSHTrustModal',
    'inspectSSHTrust', 'loadConnections', 'loadCopyPreview',
    'showConnectionConfig', 'showUserConnectionConfig', 'showMyConfig',
    'showEntityList', 'showNginxSite', 'showExitPeers',
    'onConnectionSortChange', 'applyEntitySearch', 'toggleServerStats',
    'onAwgI1ProfileChange', 'onAwgI1DomainChange', 'onAwgSetI1Input',
    'previewAwgI1', 'updateAwgMtuSafeHint', 'updateAwgIpv6Dirty',
    'updateConfigNamePreview', 'updateNginxDnsHint', 'onWarpImportSourceChange',
    'onConnectionSortChange', 'switchTab', 'loadServerLoad', 'setQrFormat',
    'checkExitEgress', 'closeSmartRouteAck', 'clearDateTimeFields',
    'startUserConnsLive', 'openRknScansModal', 'openExitLinkModal',
}

# Имена/ID, которые прячем целиком (создание/удаление/установка/...).
_HIDE_HANDLER_RE = re.compile(
    r'^(?:add|create|delete|remove|install|uninstall|revoke|clear|unlink|import|'
    r'upload|reboot|regenerate|reset|generate|move|start|stop|accept|sync)'
    r'(?:[A-Z]|$)|^openEditServer$|^openCreateTokenModal$|^openAddConnectionModal$|'
    r'^openWarpImportModal$|^openMarketplaceModal$|^openInstallModal$',
)
_HIDE_IDS = {
    'createBackupBtn', 'uploadBackupBtn', 'restoreBtn', 'downloadFullBackup',
    'addUserBtn', 'bulkMailBtn', 'resetTrafficBtn', 'ucAddBtn', 'saveShareBtn',
    'mailSendBtn', 'createTokenBtn', 'subSaveBtn', 'subPushBtn', 'saveBtn',
    'cb_token_check_btn', 'checkUpdateBtn', 'editServerBtn', 'addServerBtn',
}
_HIDE_IDS -= {'restoreBtn', 'downloadFullBackup', 'saveBtn', 'subSaveBtn',
              'subPushBtn', 'createTokenBtn', 'cb_token_check_btn'}

_READ_INPUT_IDS = {
    'configText', 'userSearch', 'entityListSearch', 'connSortField',
    'connSortDirection', 'connProtoSelect', 'newTokenValue',
}


def _attrs(raw):
    attrs = {}
    body = raw[1:-1]
    body = body.rstrip('/')
    for match in _ATTR_RE.finditer(body):
        name = match.group(1).lower()
        value = match.group(2)
        if value is None:
            attrs[name] = ''
        else:
            if value[:1] in ('"', "'") and value[-1:] == value[:1]:
                value = value[1:-1]
            attrs[name] = html_module.unescape(value)
    return attrs


def _has_attr(raw, name):
    return name.lower() in _attrs(raw)


def _set_attr(raw, name, value):
    value_escaped = html_module.escape(str(value), quote=True)
    pattern = re.compile(
        r'(\s' + re.escape(name) + r'\s*=\s*)("[^"]*"|\'[^\']*\'|[^\s>]+)',
        re.I)
    if pattern.search(raw):
        return pattern.sub(lambda m: m.group(1) + '"' + value_escaped + '"', raw, count=1)
    return _append_attr(raw, name + '="' + value_escaped + '"')


def _append_attr(raw, attr_text):
    stripped = raw.rstrip()
    if stripped.endswith('/>'):
        return stripped[:-2].rstrip() + ' ' + attr_text + ' />'
    if stripped.endswith('>'):
        return stripped[:-1].rstrip() + ' ' + attr_text + '>'
    return raw + ' ' + attr_text


def _add_class(raw, cls):
    attrs = _attrs(raw)
    existing = (attrs.get('class') or '').split()
    if cls in existing:
        return raw
    if 'class' in attrs:
        return _set_attr(raw, 'class', ' '.join(existing + [cls]))
    return _append_attr(raw, 'class="' + cls + '"')


def _handler_names(onclick):
    ignored = {'event', 'stopPropagation', 'preventDefault', 'getElementById',
               'click', 'forEach', 'setAttribute', 'removeAttribute'}
    names = []
    for name in _HANDLER_RE.findall(onclick or ''):
        if name in ignored:
            continue
        names.append(name)
    return names


class _Gate:
    def __init__(self, reason_action, reason_self):
        self.reason_action = reason_action
        self.reason_self = reason_self
        self.in_form = False
        self.self_form = False

    def gate(self, raw, *, hide=False, self_service=False):
        reason = self.reason_self if self_service else self.reason_action
        described = 'supportReadOnlySelfServiceNote' if self_service else 'supportReadOnlyBanner'
        raw = _add_class(raw, 'is-read-only')
        raw = _set_attr(raw, 'aria-disabled', 'true')
        raw = _set_attr(raw, 'title', reason)
        raw = _set_attr(raw, 'aria-describedby', described)
        raw = _set_attr(raw, 'data-read-only-control', '1')
        if not _has_attr(raw, 'disabled'):
            raw = _append_attr(raw, 'disabled')
        if hide:
            raw = _append_attr(raw, 'hidden')
            raw = _add_class(raw, 'hidden')
        return raw

    def process_tag(self, raw):
        if raw.startswith('</'):
            if raw[2:].strip().lower().rstrip('>').strip() == 'form':
                self.in_form = False
                self.self_form = False
            return raw
        name_match = re.match(r'<\s*([a-zA-Z][\w:-]*)', raw)
        if not name_match:
            return raw
        tag = name_match.group(1).lower()
        attrs = _attrs(raw)
        if tag == 'form':
            self.in_form = True
            self.self_form = attrs.get('data-self-service-action') is not None
            reason = self.reason_self if self.self_form else self.reason_action
            described = ('supportReadOnlySelfServiceNote' if self.self_form
                         else 'supportReadOnlyBanner')
            attrs_out = _add_class(raw, 'is-read-only')
            attrs_out = _set_attr(attrs_out, 'aria-disabled', 'true')
            attrs_out = _set_attr(attrs_out, 'title', reason)
            attrs_out = _set_attr(attrs_out, 'aria-describedby', described)
            attrs_out = _set_attr(attrs_out, 'data-read-only-form', '1')
            return attrs_out
        if tag not in ('button', 'input', 'select', 'textarea'):
            return raw

        element_id = attrs.get('id', '')
        onclick = attrs.get('onclick', '')
        type_attr = (attrs.get('type') or '').lower()
        data_action = attrs.get('data-action', '')
        data_backup = attrs.get('data-backup-action', '')
        data_sm = attrs.get('data-server-management-action', '')
        if attrs.get('data-write-action') is not None:
            is_write = True
        elif tag == 'button':
            if attrs.get('data-self-service-action') is not None:
                return self.gate(raw, hide=True, self_service=True)
            if data_backup or data_sm:
                is_write = True
            elif data_action in ('add-connection', 'edit-user', 'delete-user',
                                 'toggle-user', 'share-user', 'mail-user'):
                is_write = True
            elif onclick:
                if 'TorrentPlugin.open' in onclick:
                    is_write = False
                else:
                    names = _handler_names(onclick)
                    if names and all(n in READ_HANDLERS for n in names):
                        is_write = False
                    elif any(n in READ_HANDLERS for n in names) and not any(
                            re.match(r'^(?:add|apply|clear|confirm|connect|create|delete|'
                                     r'disable|disconnect|edit|enable|generate|import|install|'
                                     r'link|move|open(?:Add|Config|Copy|Host|Install|Marketplace|'
                                     r'Proxy|Public|Rename|Selfsteal|Vless|Warp|WgEasy|Xray|'
                                     r'ExitLink)|push|reboot|regenerate|remove|rename|repair|'
                                     r'reset|resolve|restore|revoke|run|save|set|start|stop|'
                                     r'submit|sync|toggle|uninstall|unlink|update|upload|'
                                     r'accept)(?:[A-Z]|$)', n) for n in names):
                        is_write = False
                    else:
                        is_write = True
            elif element_id in _HIDE_IDS or type_attr == 'submit':
                is_write = True
            elif element_id in ('downloadFullBackup', 'restoreBtn'):
                is_write = True
            else:
                is_write = False
        else:
            if element_id in _READ_INPUT_IDS or 'readonly' in attrs:
                is_write = False
            elif element_id.startswith('supportReadOnly'):
                is_write = False
            else:
                is_write = True

        if not is_write:
            return raw
        if tag == 'button':
            if any(token in (onclick or '') for token in
                   ('openCreateConnectionModal', 'deleteConnection')):
                return self.gate(raw, hide=True, self_service=True)
            names = _handler_names(onclick)
            hide = (
                element_id in _HIDE_IDS
                or any(_HIDE_HANDLER_RE.search(n) for n in names)
                or data_action in ('add-connection', 'edit-user', 'delete-user')
                or bool(data_backup)
                or bool(data_sm)
                or attrs.get('data-write-hide') == '1'
            )
            return self.gate(raw, hide=hide, self_service=self.self_form)
        # inputs/select/textarea: скрывать не нужно, но ввод запрещён.
        return self.gate(raw, hide=False, self_service=self.self_form)


def gate_support_read_only_html(html, lang_getter):
    """Вернуть HTML support-страницы с закрытыми статическими write-контролами."""
    gate = _Gate(lang_getter('support_read_only_action'),
                 lang_getter('support_read_only_self_service'))

    def replace(match):
        token = match.group(0)
        lower = token.lower()
        if lower.startswith('<script') or lower.startswith('<style') \
                or lower.startswith('<!--'):
            return token
        return gate.process_tag(token)

    return _TAG_RE.sub(replace, html)
