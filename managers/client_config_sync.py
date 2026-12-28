"""Автообновление серверных полей в сохранённых конфигах клиентов.

Старые записи ``userData.customConfig`` хранят Endpoint, ключи сервера и
AWG-параметры на момент сохранения.  При выдаче ключа серверные поля должны
соответствовать текущему инстансу, а пользовательские (Address, DNS, MTU,
PrivateKey, AllowedIPs, PersistentKeepalive) и комментарии — оставаться как
есть.  Функция чистая: исходный текст в clientsTable не изменяется.
"""
import re


_LINE_RE = re.compile(
    r'^([ \t]*)([A-Za-z][A-Za-z0-9_]*)([ \t]*=[ \t]*)(.*?)([ \t]*)$')


def _split_eol(raw):
    if raw.endswith('\r\n'):
        return raw[:-2], '\r\n'
    if raw.endswith('\n'):
        return raw[:-1], '\n'
    if raw.endswith('\r'):
        return raw[:-1], '\r'
    return raw, ''


def _default_eol(text):
    if '\r\n' in text:
        return '\r\n'
    if '\n' in text:
        return '\n'
    if '\r' in text:
        return '\r'
    return '\n'


def sync_saved_client_config(config_text, *, endpoint=None,
                             server_pub_key=None, psk=None,
                             awg_fields=None, awg_managed_keys=None,
                             preserve_awg_keys=(), preserve_endpoint_port=False):
    """Вернуть копию ``config_text`` с актуальными серверными полями.

    ``awg_fields`` — упорядоченный список ``(ConfigKey, value)`` из живого
    конфига инстанса; ``None`` означает, что конфиг сервера прочитать не
    удалось и obfuscation-поля трогать нельзя.  Пустой список — у инстанса
    таких полей нет (например, legacy AWG), поэтому устаревшие строки
    удаляются.  ``psk is None`` — ключ сервера прочитать не удалось;
    ``psk == ''`` — у сервера PSK нет, старую строку надо убрать.
    ``preserve_awg_keys`` сохраняет заданные клиентом значения, заполняя
    отсутствующие из настроек инстанса. ``preserve_endpoint_port`` обновляет
    адрес, сохраняя валидный порт из исходного Endpoint.
    """
    text = config_text or ''
    if not text:
        return text
    eol = _default_eol(text)
    managed = {str(k).lower() for k in (awg_managed_keys or ())}
    preserved = {key.lower() for key in preserve_awg_keys}
    fields = None
    processed = []
    if awg_fields is not None:
        for key, value in awg_fields:
            if value in (None, ''):
                continue
            processed.append((str(key), str(value)))
        fields = {key.lower(): (key, value) for key, value in processed}
    out = []
    section = None
    seen_iface = False
    iface_added = set()
    iface_present = set()
    # Первый проход: заменяем/удаляем существующие строки, параллельно
    # запоминаем, какие серверные поля уже есть в [Interface].
    for raw in text.splitlines(keepends=True):
        body, ending = _split_eol(raw)
        stripped = body.strip()
        lower = stripped.lower()
        if lower.startswith('[') and lower.endswith(']'):
            section = 'interface' if lower == '[interface]' else (
                'peer' if lower == '[peer]' else 'other')
            if section == 'interface':
                seen_iface = True
            out.append(raw)
            continue
        match = _LINE_RE.match(body)
        if match and not stripped.startswith(('#', ';')):
            indent, key, op, value, tail = match.groups()
            key_l = key.lower()
            if section == 'interface' and key_l in managed:
                if fields is None or key_l in preserved:
                    iface_present.add(key_l)
                    out.append(raw)
                    continue
                if key_l in fields:
                    iface_present.add(key_l)
                    canon_key, canon_val = fields[key_l]
                    out.append(f'{indent}{canon_key}{op}{canon_val}{ending}')
                # Иначе поле устарело и у инстанса его нет — строку убираем.
                continue
            if section == 'peer':
                if key_l == 'endpoint' and endpoint:
                    updated_endpoint = endpoint
                    if preserve_endpoint_port:
                        saved = value.partition('#')[0].partition(';')[0].rstrip()
                        saved_host, _, saved_port = saved.rpartition(':')
                        if (saved_host and re.fullmatch(r'[0-9]{1,5}', saved_port)
                                and 0 < int(saved_port) <= 65535):
                            updated_endpoint = f"{endpoint.rsplit(':', 1)[0]}:{saved_port}"
                    out.append(f'{indent}{key}{op}{updated_endpoint}{ending}')
                    continue
                if key_l == 'publickey' and server_pub_key:
                    out.append(f'{indent}{key}{op}{server_pub_key}{ending}')
                    continue
                if key_l == 'presharedkey' and psk is not None:
                    if psk:
                        out.append(f'{indent}{key}{op}{psk}{ending}')
                    # psk == '' — старый PresharedKey удаляем.
                    continue
        out.append(raw)
    if fields is not None and seen_iface:
        missing = [(key, value) for key, value in processed
                   if key.lower() not in iface_present
                   and key.lower() not in iface_added]
        if missing:
            # Вставляем недостающие серверные поля в конец [Interface],
            # перед пустой строкой/следующей секцией.
            insert_at = None
            section = None
            for idx, raw in enumerate(out):
                body, _ = _split_eol(raw)
                stripped = body.strip()
                lower = stripped.lower()
                if lower.startswith('[') and lower.endswith(']'):
                    if section == 'interface' and insert_at is not None:
                        break
                    section = 'interface' if lower == '[interface]' else 'peer'
                    if section == 'interface':
                        insert_at = idx + 1
                    continue
                if section == 'interface' and stripped:
                    insert_at = idx + 1
            if insert_at is None:
                insert_at = len(out)
            add = []
            for key, value in missing:
                iface_added.add(key.lower())
                add.append(f'{key} = {value}{eol}')
            out[insert_at:insert_at] = add
    return ''.join(out)
