"""Read-only Unix-socket transport and allowlisted inventory projections."""

from contextlib import contextmanager
import http.client
import ipaddress
import json
import socket

from .server import BackendError

MAX_INVENTORY_BYTES = 32 * 1024 * 1024
MAX_EVENT_LINE = 1024 * 1024


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=5)
        self.path = path

    def connect(self):
        family = getattr(socket, 'AF_UNIX', None)
        if family is None:
            raise OSError('Unix sockets are unavailable')
        peer = socket.socket(family, socket.SOCK_STREAM)
        try:
            peer.settimeout(self.timeout)
            peer.connect(self.path)
        except BaseException:
            peer.close()
            raise
        self.sock = peer


class DockerClient:
    def __init__(self, socket_path='/var/run/docker.sock'):
        self.socket_path = socket_path

    @contextmanager
    def _read(self, path):
        connection = UnixConnection(self.socket_path)
        try:
            connection.request('GET', path)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise BackendError('Docker request failed')
                yield response
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
            raise BackendError('Docker response unavailable') from exc
        finally:
            connection.close()

    def _json(self, path, expected):
        with self._read(path) as response:
            raw = response.read(MAX_INVENTORY_BYTES + 1)
            if len(raw) > MAX_INVENTORY_BYTES:
                raise BackendError('Docker response too large')
            if response.length:
                raise BackendError('Truncated Docker response')
            value = json.loads(raw)
            if not isinstance(value, expected):
                raise BackendError('Invalid Docker response')
            return value

    def containers(self):
        return self._json('/containers/json?all=1', list)

    def images(self):
        return self._json('/images/json?all=1', list)

    def networks(self):
        return self._json('/networks', list)

    def volumes(self):
        return self._json('/volumes', dict).get('Volumes')

    def info(self):
        return self._json('/info', dict)

    def events(self, since, until):
        with self._read(f'/events?since={int(since)}&until={int(until)}') as response:
            while line := response.readline(MAX_EVENT_LINE + 1):
                if len(line) > MAX_EVENT_LINE:
                    raise BackendError('Docker event too large')
                if line.strip():
                    yield json.loads(line)
            if response.length:
                raise BackendError('Truncated Docker event stream')


def mapping(value):
    return value if isinstance(value, dict) else {}


def array(value):
    return value if isinstance(value, list) else []


def objects(value):
    return (row for row in array(value) if isinstance(row, dict))


def text(value):
    return value[:1024] if isinstance(value, str) else ''


def integer(value):
    return value if type(value) is int else 0


def stack_name(row):
    labels = mapping(row.get('Labels'))
    return text(labels.get('com.docker.compose.project')) or text(
        labels.get('com.docker.stack.namespace')
    )


def address(value, *, subnet=False):
    if not isinstance(value, str):
        return '', 0
    try:
        parsed = ipaddress.ip_network(value, strict=False) if subnet else ipaddress.ip_address(value)
    except ValueError:
        return '', 0
    return str(parsed), parsed.version


def container(row):
    networks = mapping(mapping(row.get('NetworkSettings')).get('Networks'))
    ips = dict.fromkeys(
        candidate for net in networks.values() for key in ('IPAddress', 'GlobalIPv6Address')
        if (candidate := address(mapping(net).get(key))[0])
    )
    ports = []
    for port in objects(row.get('Ports')):
        private = integer(port.get('PrivatePort'))
        public = integer(port.get('PublicPort'))
        protocol = port.get('Type')
        if 0 < private <= 65535 and protocol in ('tcp', 'udp', 'sctp'):
            target = f'{private}/{protocol}'
            ports.append(f'{public}:{target}' if 0 < public <= 65535 else target)
    names = array(row.get('Names'))
    return dict(name=text(names[0]).lstrip('/') if names else '', state=text(row.get('State')),
                stack=stack_name(row), image=text(row.get('Image')),
                created=integer(row.get('Created')), ip=list(ips), ports=list(dict.fromkeys(ports)))


def network(row):
    name = text(row.get('Name'))
    ipam = mapping(row.get('IPAM'))
    result = dict(name=name, stack=stack_name(row), driver=text(row.get('Driver')),
                  attachable=row.get('Attachable') is True, ipam=text(ipam.get('Driver')),
                  ipv4_subnet='', ipv4_gateway='', ipv6_subnet='', ipv6_gateway='',
                  system=name in ('bridge', 'host', 'none', 'ingress', 'docker_gwbridge'))
    for config in objects(ipam.get('Config')):
        for field in ('Subnet', 'Gateway'):
            value, version = address(config.get(field), subnet=field == 'Subnet')
            if value:
                key = f'ipv{version}_{field.lower()}'
                if not result[key]:
                    result[key] = value
    return result


def volume(row):
    return dict(name=text(row.get('Name')), driver=text(row.get('Driver')),
                scope=text(row.get('Scope')), stack=stack_name(row),
                created=text(row.get('CreatedAt')))


class Inventory:
    def __init__(self, docker, events=None):
        self.docker = docker
        self.routes = {'containers': self.containers, 'images': self.images,
                       'networks': self.networks, 'volumes': self.volumes,
                       'stacks': self.stacks, 'host': self.host, 'health': docker.info}
        if events is not None:
            self.routes['events'] = events.items

    def __call__(self, route):
        return self.routes[route]()

    def containers(self):
        return [container(row) for row in objects(self.docker.containers())]

    def images(self):
        used = {value for row in objects(self.docker.containers())
                if (value := text(row.get('ImageID')))}
        return [dict(id=text(row.get('Id')), used=text(row.get('Id')) in used,
                     tags=[text(tag) for tag in array(row.get('RepoTags')) if isinstance(tag, str)],
                     size=integer(row.get('Size')), created=integer(row.get('Created')))
                for row in objects(self.docker.images())]

    def networks(self):
        return [network(row) for row in objects(self.docker.networks())]

    def volumes(self):
        return [volume(row) for row in objects(self.docker.volumes())]

    def stacks(self):
        counts = {}
        for row in objects(self.docker.containers()):
            name = stack_name(row)
            if name:
                total = counts.setdefault(name, [0, 0])
                total[0] += 1
                total[1] += row.get('State') == 'running'
        return [dict(name=name, containers=counts[name][0], running=counts[name][1])
                for name in sorted(counts)]

    def host(self):
        info = self.docker.info()
        fields = {'Name': text, 'ServerVersion': text, 'OperatingSystem': text,
                  'OSType': text, 'Architecture': text, 'KernelVersion': text,
                  'NCPU': integer, 'MemTotal': integer, 'Containers': integer,
                  'ContainersRunning': integer, 'ContainersStopped': integer,
                  'ContainersPaused': integer, 'Images': integer}
        return [dict(name=name, value=convert(info[name]))
                for name, convert in fields.items() if name in info]
