"""EC-02: the read-only command allow-list and the only gateway to the SSH channel.

A caller can only ask for a command by **ID**. :meth:`CommandRunner.run` is the one
function in the whole codebase that calls ``exec_command`` (a CI test enforces this).
Every command is a fixed, read-only template; the only variable parts are named
``{placeholders}`` whose values are validated against a strict character set and
shell-quoted, so nothing a caller passes can change the shape of a command or add a
second command. Unknown IDs raise :class:`CommandNotAllowed`.

``CANONICAL_SOURCES`` lists the command IDs that may appear as an evidence
``source_cmd`` (the contract in docs/CONTRACTS.md). Other entries are read-only
helpers (per-file ``stat``, file reads, fingerprinting) that support a check but are
never written into evidence.
"""
import re
import shlex
import socket
import string
import time

from sable.collect.audit import AuditLog
from sable.collect.errors import CommandNotAllowed, CommandTimeout

# Values substituted into a template must match this. Combined with shlex.quote this
# makes command injection impossible: quotes, $, ;, |, &, <, >, (, ), backticks,
# newlines and other shell metacharacters are rejected. A plain space is allowed
# (real file paths contain them) and is neutralised by shlex.quote.
_SAFE_VALUE = re.compile(r'^[A-Za-z0-9 _@%+=:,./~^-]+$')

# The frozen registry. Keys are command IDs; values are fixed command strings with
# optional simple {named} placeholders. Never add a template that embeds raw caller
# input outside a placeholder, and never add a write/mutate command here.
ALLOWLIST = {
    # --- identity and inventory -------------------------------------------------
    'system_identity': "cat /etc/os-release; echo '##SABLE##'; uname -r; echo '##SABLE##'; uname -m; echo '##SABLE##'; id",
    # Braces are doubled so str.format passes ${Package} through literally.
    'installed_packages': "dpkg-query -W -f='${{Package}}\\t${{Version}}\\t${{Architecture}}\\n'",
    'user_accounts': 'getent passwd',
    'groups': 'getent group',
    # --- privilege-relevant filesystem state ------------------------------------
    # find keeps stderr so unreadable directories are reported as missing (EC-04).
    'suid_find': "LC_ALL=C find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f -printf '%m\\t%u\\t%g\\t%p\\n'",
    'sensitive_permissions': "stat --printf='%a\\t%U\\t%G\\t%n\\n' /etc/shadow /etc/gshadow /etc/passwd /etc/group /etc/sudoers /root 2>/dev/null",
    'world_writable': "LC_ALL=C find / -xdev -type f -perm -0002 -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -not -path '/tmp/*' -printf '%m\\t%u\\t%g\\t%p\\n'",
    # Group- or other-writable cron, sudoers and systemd configuration files.
    'config_permissions': "find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/sudoers /etc/sudoers.d /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system -maxdepth 2 -type f -perm /022 -printf '%m\\t%u\\t%g\\t%p\\n' 2>/dev/null",
    # SSH key files: names and permissions only; key contents are never read.
    'ssh_keys': "LC_ALL=C find /root/.ssh /home -maxdepth 3 -type f -path '*/.ssh/*' -printf '%m\\t%u\\t%g\\t%p\\n'",
    'file_capabilities': 'PATH="$PATH:/usr/sbin:/sbin" getcap -r / 2>/dev/null',
    'stat_paths': "stat --printf='%a\\t%U\\t%G\\t%n\\n' {paths} 2>/dev/null",
    # Regular files only (symlinks followed): resolves cron and timer scripts.
    'file_stat': "find -L {paths} -maxdepth 0 -type f -printf '%m\\t%u\\t%g\\t%p\\n' 2>/dev/null",
    # --- sudo -------------------------------------------------------------------
    # stderr is kept so a refused read is distinguishable from an empty result.
    'sudo_rules': 'sudo -n -l',
    'sudoers_full': 'sudo -n cat /etc/sudoers',
    'sudoers_dropins': 'sudo -n grep -r -H . /etc/sudoers.d',
    # --- scheduled jobs ---------------------------------------------------------
    'scheduled_jobs': "cat /etc/crontab 2>/dev/null; echo '##SABLE##'; for f in /etc/cron.d/*; do echo \"#file $f\"; cat \"$f\"; done 2>/dev/null; echo '##SABLE##'; crontab -l 2>/dev/null; echo '##SABLE##'; systemctl list-timers --all --no-legend 2>/dev/null",
    'timer_show': 'systemctl show -p User -p ExecStart {unit} 2>/dev/null',
    # --- services ---------------------------------------------------------------
    'services': "ss -tulpnH 2>/dev/null; echo '##SABLE##'; systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null",
    'services_elevated': 'sudo -n ss -tulpnH 2>/dev/null',
    # Fallbacks for hosts without iproute2: kernel socket tables and process names.
    'proc_net': 'for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do echo "#file $f"; cat "$f"; done 2>/dev/null',
    'process_list': 'ps -eo comm= 2>/dev/null',
    'package_of_file': 'dpkg-query -S {path} 2>/dev/null',
    # --- credentials ------------------------------------------------------------
    # Application directories, .env files and top-level /etc/*.conf, size-capped.
    'credential_find': "find /var/www /opt /srv /home -maxdepth 6 -type f \\( -name '*.php' -o -name '*.env' -o -name '.env' -o -name '*.conf' -o -name '*.cnf' -o -name '*.ini' -o -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o -name '*.properties' \\) -size -1048576c 2>/dev/null; find /etc -maxdepth 2 -type f \\( -name '*.env' -o -name '.env' \\) -size -1048576c 2>/dev/null; find /etc -maxdepth 1 -type f -name '*.conf' -size -1048576c 2>/dev/null",
    'read_file': 'head -c 1048576 {path} 2>/dev/null',
    # --- accounts and ssh -------------------------------------------------------
    'ssh_effective_config': 'sshd -T 2>/dev/null',
    'ssh_config_file': 'cat /etc/ssh/sshd_config 2>/dev/null',
    # --- no-writes fingerprint (NV-02) ------------------------------------------
    'fs_fingerprint': "find / -xdev -type f -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -printf '%p\\n' 2>/dev/null | sort | xargs -r -d '\\n' sha256sum 2>/dev/null",
    # Size, change times, mode and owner also cover files the account cannot read.
    'fs_metadata': "find / -xdev \\( -type f -o -type l \\) -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -printf '%p\\t%s\\t%T@\\t%C@\\t%m\\t%u\\t%g\\n' 2>/dev/null",
}

# Whole-filesystem fingerprints take far longer than an evidence command.
MINIMUM_TIMEOUTS = {'fs_fingerprint': 600, 'fs_metadata': 600}

# Command IDs allowed to appear as an evidence `source_cmd` (CONTRACTS.md).
CANONICAL_SOURCES = frozenset({
    'system_identity', 'suid_find', 'sensitive_permissions', 'sudo_rules', 'sudoers_full',
    'scheduled_jobs', 'services', 'file_capabilities', 'credential_scan', 'user_accounts',
    'ssh_settings', 'installed_packages',
})


def is_safe_argument(value):
    """True when a value can be passed into a command template."""
    return bool(_SAFE_VALUE.match(str(value)))


def _quote(value):
    if isinstance(value, (list, tuple)):
        return ' '.join(_quote(item) for item in value)
    text = str(value)
    if not _SAFE_VALUE.match(text):
        raise CommandNotAllowed(f'unsafe command argument: {text!r}')
    return shlex.quote(text)


def render(command_id, params=None):
    """Return the exact command string for an allow-listed ID (no execution)."""
    if command_id not in ALLOWLIST:
        raise CommandNotAllowed(f'command not in allow-list: {command_id!r}')
    template = ALLOWLIST[command_id]
    params = params or {}
    needed = {name for _, name, _, _ in string.Formatter().parse(template) if name}
    extra = set(params) - needed
    if extra:
        raise CommandNotAllowed(f'command {command_id!r} does not accept {sorted(extra)}')
    missing = needed - set(params)
    if missing:
        raise CommandNotAllowed(f'command {command_id!r} is missing {sorted(missing)}')
    quoted = {name: _quote(params[name]) for name in needed}
    return template.format(**quoted)


class CommandResult:
    """Result of one allow-listed command run."""

    __slots__ = ('command_id', 'command', 'stdout', 'stderr', 'exit_status', 'duration')

    def __init__(self, command_id, command, stdout, stderr, exit_status, duration):
        self.command_id = command_id
        self.command = command
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status
        self.duration = duration

    @property
    def ok(self):
        return self.exit_status == 0


class CommandRunner:
    """Runs allow-listed commands over an SSH channel and audits every one.

    ``client`` is any object exposing ``exec_command(command, timeout=...)`` and
    returning ``(stdin, stdout, stderr)`` file-like objects, i.e. a connected
    ``paramiko.SSHClient`` in production or a fake in tests. This class is the single
    place that calls ``exec_command``.
    """

    def __init__(self, client, audit, timeout=30):
        self.client = client
        self.audit = audit
        self.timeout = timeout

    def run(self, command_id, **params):
        command = render(command_id, params)
        timeout = max(self.timeout, MINIMUM_TIMEOUTS.get(command_id, 0))
        start = time.monotonic()
        try:
            _stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            out = stdout.read()
            err = stderr.read()
            exit_status = stdout.channel.recv_exit_status()
        except socket.timeout as exc:
            self.audit.record(command_id, command, 'timeout', time.monotonic() - start)
            raise CommandTimeout(f'command {command_id!r} timed out') from exc
        duration = time.monotonic() - start
        self.audit.record(command_id, command, exit_status, duration)
        return CommandResult(command_id, command, _text(out), _text(err), exit_status, duration)


def _text(value):
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return value


def open_audit_log(path, secrets=()):
    """Convenience: an :class:`AuditLog` writing to ``path``."""
    return AuditLog(path, secrets)
