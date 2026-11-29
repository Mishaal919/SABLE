"""EC-08: running services, listening ports and (best-effort) versions."""
import ipaddress
import re

MARKER = '##SABLE##'
_PROC = re.compile(r'"([^"]+)"')

# Used only when the process owning a socket cannot be seen (unprivileged ss, or no
# ss at all): a well-known port plus a matching running process names the service.
_PORT_PROCESSES = {
    21: ('vsftpd', 'proftpd'), 22: ('sshd',), 25: ('master', 'exim4'), 53: ('named', 'dnsmasq'),
    80: ('apache2', 'nginx'), 139: ('smbd',), 443: ('apache2', 'nginx'), 445: ('smbd',),
    3306: ('mysqld', 'mariadbd'), 5432: ('postgres',), 6379: ('redis-server',),
    8080: ('apache2', 'nginx', 'java'),
}
# Process name -> candidate dpkg packages, most specific first.
_PACKAGES = {
    'sshd': ('openssh-server',), 'mysqld': ('mysql-server', 'mariadb-server'),
    'mariadbd': ('mariadb-server',), 'postgres': ('postgresql',), 'nginx': ('nginx-core', 'nginx'),
    'master': ('postfix',), 'smbd': ('samba',), 'named': ('bind9',),
    'dnsmasq': ('dnsmasq-base', 'dnsmasq'),
}
_LISTEN_STATES = {'tcp': '0A', 'udp': '07'}


def _split_host_port(endpoint):
    """Split ``address:port`` handling IPv6 ``[::]:22`` and ``*:22``."""
    endpoint = endpoint.strip()
    if endpoint.startswith('['):
        host, _, port = endpoint[1:].partition(']:')
        return host or '::', port
    host, _, port = endpoint.rpartition(':')
    return (host or '0.0.0.0'), port


def _proc_address(text):
    """Decode a /proc/net hexadecimal address (little-endian 32-bit words)."""
    raw = b''.join(bytes.fromhex(text[i:i + 8])[::-1] for i in range(0, len(text), 8))
    return str(ipaddress.ip_address(raw))


def parse_proc_net(text):
    """Return sorted ``(protocol, address, port)`` listening sockets from /proc/net."""
    sockets, protocol = set(), None
    for line in text.splitlines():
        if line.startswith('#file '):
            protocol = 'udp' if '/udp' in line else 'tcp'
            continue
        fields = line.split()
        if protocol is None or len(fields) < 4 or fields[3] != _LISTEN_STATES[protocol]:
            continue
        try:
            address, port = fields[1].split(':')
            sockets.add((protocol, _proc_address(address), int(port, 16)))
        except ValueError:
            continue
    return sorted(sockets)


def parse_services(ss_output, systemd_output='', package_map=None, proc_net='', processes=(), packages=None):
    """Build service evidence from ``ss``/``systemctl`` output or /proc fallbacks.

    Listeners are grouped by process name. When no name is visible, a well-known port
    matching a running process is used (strength ``inferred``), else
    ``<protocol>-port-<n>``. ``packages`` maps dpkg package -> version; a version
    found that way is also ``inferred``. ``package_map`` (name -> (package, version))
    overrides it. Services running but not listening are emitted with no listeners.
    """
    package_map = package_map or {}
    packages = packages or {}
    processes = set(processes)
    sockets = []
    for line in ss_output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        protocol = 'udp' if fields[0].lower().startswith('udp') else 'tcp'
        host, port = _split_host_port(fields[4])
        if not port.isdigit():
            continue
        match = _PROC.search(line)
        sockets.append((protocol, host, int(port), match.group(1) if match else None))
    if not sockets:
        sockets = [(protocol, host, port, None) for protocol, host, port in parse_proc_net(proc_net)]

    services, guessed = {}, set()
    for protocol, host, port, name in sockets:
        if not 1 <= port <= 65535:
            continue
        if not name:
            name = next((p for p in _PORT_PROCESSES.get(port, ()) if p in processes), None)
            if name:
                guessed.add(name)
            else:
                name = f'{protocol}-port-{port}'
        service = services.setdefault(name, {'name': name, 'running': True, 'listeners': []})
        listener = {'address': host, 'port': port, 'protocol': protocol}
        if listener not in service['listeners']:
            service['listeners'].append(listener)

    for line in systemd_output.splitlines():
        fields = line.split()
        if not fields or not fields[0].endswith('.service'):
            continue
        name = fields[0][:-len('.service')]
        services.setdefault(name, {'name': name, 'running': True, 'listeners': []})

    evidence = []
    for name in sorted(services):
        service = services[name]
        service['listeners'].sort(key=lambda listener: (listener['protocol'], listener['address'], listener['port']))
        package, version = package_map.get(name, (None, None))
        if package is None:
            package = next((p for p in _PACKAGES.get(name, (name,)) if p in packages), None)
            version = packages.get(package)
        evidence.append({
            'type': 'service',
            'data': {
                'name': name,
                'package': package,
                'version': version,
                'running': service['running'],
                'listeners': service['listeners'],
            },
            'source_cmd': 'services',
            'strength': 'inferred' if name in guessed or version else 'observed',
        })
    return evidence
