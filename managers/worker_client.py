"""Panel-to-Worker transport with an explicitly trusted node certificate."""

import ipaddress
import json
import re
import ssl
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm


SECTIONS = frozenset({'health', 'stacks', 'containers', 'images', 'networks', 'volumes', 'events', 'host'})
DEFAULT_PORT = 19443
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_CERTIFICATE = re.compile(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----')
_HOST = re.compile(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?')


def worker_url(host, port):
    if not 1 <= port <= 65535:
        raise ValueError('Invalid Worker port')
    host = host.removeprefix('[').removesuffix(']') if host.startswith('[') and host.endswith(']') else host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(_HOST.fullmatch(label) for label in host.rstrip('.').split('.')):
            raise ValueError('Invalid node host') from None
    else:
        if isinstance(address, ipaddress.IPv6Address):
            if address.scope_id is not None:
                raise ValueError('Scoped addresses are not supported')
            host = f'[{address}]'
    return f'https://{host}:{port}'


def allowed_origin(origin, host):
    if not origin or not host:
        return False
    try:
        url = urlsplit(origin)
        return (url.scheme in ('http', 'https') and url.netloc.lower() == host.lower()
                and url.username is None and not (url.path or url.query or url.fragment))
    except ValueError:
        return False


class WorkerClient:
    def __init__(self, host, settings):
        self.url = worker_url(host, settings['port'])
        cert = settings['certificate'].strip()
        if len(cert) > 8192 or not _CERTIFICATE.fullmatch(cert):
            raise ValueError('Provide a single PEM certificate')
        leaf = x509.load_pem_x509_certificate(cert.encode('ascii'))
        try:
            leaf.verify_directly_issued_by(leaf)
        except (InvalidSignature, UnsupportedAlgorithm) as exc:
            raise ValueError('Provide a valid self-signed Worker certificate') from exc
        try:
            if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError('Use a server certificate, not a CA certificate')
        except x509.ExtensionNotFound:
            pass
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.hostname_checks_common_name = False
        self.tls.load_verify_locations(cadata=cert)
        self.token = settings['token']
        if not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', self.token):
            raise ValueError('Invalid Worker token')

    def get(self, section):
        if section not in SECTIONS:
            raise ValueError('Unknown Worker section')
        with httpx.Client(verify=self.tls, trust_env=False, follow_redirects=False, timeout=8) as client:
            with client.stream('GET', f'{self.url}/v1/{section}', headers={
                'Authorization': f'Bearer {self.token}', 'Accept': 'application/json', 'Accept-Encoding': 'identity',
            }) as response:
                response.raise_for_status()
                raw = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    if len(raw) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise ValueError('Worker response is too large')
                    raw.extend(chunk)
                data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError('Unexpected Worker response')
        if section == 'health':
            if data.get('status') != 'ok':
                raise ValueError('Worker did not report readiness')
            return {'status': 'ok'}
        if not isinstance(data.get('items'), list):
            raise ValueError('Unexpected Worker inventory response')
        return {'items': data['items']}
