"""EC-06 / EC-15: sudo rules for the scan user, and full sudoers in elevated mode."""
import re

_TAG = re.compile(r'^(NOPASSWD|PASSWD|SETENV|NOSETENV|NOEXEC|EXEC|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|FOLLOW|NOFOLLOW|MAIL|NOMAIL):\s*')
_RUNAS = re.compile(r'\s*\(([^)]*)\)\s*')
# Names cannot contain commas or '=', so no part of this pattern can backtrack badly.
_USER_SPEC = re.compile(r'^([^\s,=]+(?:\s*,\s*[^\s,=]+)*)\s+([^=\s][^=]*?)\s*=\s*(.+)$')
_ALIAS = re.compile(r'^(User|Cmnd|Runas|Host)_Alias\s+(.+)$')
_COMMA = re.compile(r'(?<!\\),')


def _runas(raw):
    """Normalise a runas spec: ``ALL : ALL`` -> ``ALL``, empty -> ``root``."""
    return raw.split(':', 1)[0].strip() or 'root'


def _split_commands(text, aliases=None):
    """Split a command list into ``(runas, nopasswd, commands)`` groups.

    A ``(runas)`` prefix or a NOPASSWD/PASSWD tag applies to the following commands
    until it is changed, exactly as sudo reads it.
    """
    aliases = aliases or {}
    groups, runas, nopasswd, position = [], 'root', False, 0
    while position < len(text):
        prefix = _RUNAS.match(text, position)
        if prefix:  # commas inside (a, b) belong to the runas list
            runas = _runas(prefix.group(1))
            position = prefix.end()
        comma = _COMMA.search(text, position)
        end = comma.start() if comma else len(text)
        value = text[position:end].strip()
        position = end + 1
        tag = _TAG.match(value)
        while tag:
            if tag.group(1) in ('NOPASSWD', 'PASSWD'):
                nopasswd = tag.group(1) == 'NOPASSWD'
            value = value[tag.end():]
            tag = _TAG.match(value)
        for command in aliases.get(value, [value]):
            if not command:
                continue
            if not groups or groups[-1][:2] != (runas, nopasswd):
                groups.append((runas, nopasswd, []))
            if command not in groups[-1][2]:
                groups[-1][2].append(command)
    return groups


def _rule(user, runas, nopasswd, commands, source):
    return {
        'type': 'sudo_rule',
        'data': {'user': user, 'runas': runas, 'nopasswd': nopasswd, 'commands': list(commands)},
        'source_cmd': source,
        'strength': 'observed',
    }


def parse_sudo_list(stdout, exit_status, scan_user):
    """Parse ``sudo -n -l`` output.

    Returns ``(evidence, password_required)``. ``password_required`` is True when the
    listing could not be obtained without a password.
    """
    lowered = stdout.lower()
    if exit_status != 0 or 'a password is required' in lowered or 'may run' not in lowered:
        return [], True

    evidence = []
    in_commands = False
    for line in stdout.splitlines():
        if 'may run the following commands' in line.lower():
            in_commands = True
            continue
        entry = line.strip()
        if not in_commands or not entry.startswith('('):
            continue
        evidence += [_rule(scan_user, runas, nopasswd, commands, 'sudo_rules')
                     for runas, nopasswd, commands in _split_commands(entry)]
    return evidence, False


def parse_sudoers_dropins(output):
    """Turn ``grep -r -H . /etc/sudoers.d`` output back into sudoers text.

    Like sudo, files whose name contains a dot or ends with ``~`` are ignored.
    """
    lines = []
    for line in output.splitlines():
        path, separator, content = line.partition(':')
        name = path.rsplit('/', 1)[-1]
        if separator and '.' not in name and not name.endswith('~'):
            lines.append(content)
    return '\n'.join(lines) + ('\n' if lines else '')


def _logical_lines(text):
    """Join continuation lines and drop comments, includes and Defaults."""
    pending = ''
    for raw in text.splitlines():
        line = pending + raw.strip()
        if line.endswith('\\'):
            pending = line[:-1].rstrip() + ' '
            continue
        pending = ''
        if line and not line.startswith(('#', '@', 'Defaults')):
            yield line.split(' #', 1)[0].strip()


def parse_sudoers(text, members=None, accounts=()):
    """Parse sudoers text into sudo_rule evidence.

    Handles user, ``%group`` (expanded with ``members``) and ``ALL`` (expanded with
    ``accounts``) specifications, aliases, runas lists, NOPASSWD/PASSWD tags and line
    continuations. Netgroups and numeric IDs are skipped.
    """
    members = members or {}
    aliases = {'User': {}, 'Cmnd': {}, 'Runas': {}, 'Host': {}}
    specs = []
    for line in _logical_lines(text):
        alias = _ALIAS.match(line)
        if alias:
            kind, definitions = alias.groups()
            for definition in definitions.split(' : '):
                name, _, values = definition.partition('=')
                aliases[kind][name.strip()] = [v.strip() for v in _COMMA.split(values) if v.strip()]
            continue
        spec = _USER_SPEC.match(line)
        if spec:
            specs.append(spec.groups())

    evidence = []
    for who, _host, rest in specs:
        users = []
        for token in (item.strip() for item in who.split(',')):
            for name in aliases['User'].get(token, [token]):
                if name == 'ALL':
                    users += sorted(accounts)
                elif name.startswith('%'):
                    users += sorted(members.get(name[1:], ()))
                elif not name.startswith(('#', '+', '!')):
                    users.append(name)
        for runas, nopasswd, commands in _split_commands(rest, aliases['Cmnd']):
            runas = ', '.join(aliases['Runas'].get(runas, [runas]))
            evidence += [_rule(user, runas, nopasswd, commands, 'sudoers_full') for user in dict.fromkeys(users)]
    return evidence
