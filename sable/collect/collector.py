"""EC-13: assemble evidence from the checks into a validated, redacted snapshot.

:func:`run_collection` takes a :class:`~sable.collect.allowlist.CommandRunner` (real
or fake) and returns ``(meta, evidence, missing)`` — it is pure with respect to the
runner, so the whole pipeline is unit-tested with canned command output and no SSH.
:func:`collect_certified` brackets it with filesystem fingerprints (NV-02), and
:func:`collect_snapshot` is the live entry point: authorise, connect, run, assemble.

A check that could not be completed is always recorded in ``missing``; absent
evidence on its own is never proof that a host is safe.

Determinism (NF-05): evidence is sorted by type then canonical data before IDs are
assigned, so the same host state always yields the same snapshot (ignoring the meta
timestamp).
"""
import json
import posixpath
import re
from datetime import datetime, timezone

from sable.collect.allowlist import CommandRunner, is_safe_argument
from sable.collect.audit import AuditLog
from sable.collect.authorize import confirm_authorisation
from sable.collect.certificate import certificate_from_hashes, fingerprint, not_run
from sable.collect.checks._util import accessors, group_members, parse_stat_lines, traversers
from sable.collect.checks.accounts import parse_accounts, parse_ssh_settings
from sable.collect.checks.capabilities import parse_capabilities
from sable.collect.checks.credentials import credential_evidence, scan_text
from sable.collect.checks.identity import parse_identity
from sable.collect.checks.packages import parse_packages
from sable.collect.checks.permissions import parse_permissions, parse_world_writable
from sable.collect.checks.scheduled import assemble_scheduled, parse_cron, parse_timer_units, parse_unit_exec
from sable.collect.checks.services import parse_services
from sable.collect.checks.sudo import parse_sudo_list, parse_sudoers, parse_sudoers_dropins
from sable.collect.checks.suid import parse_suid
from sable.collect.errors import CommandTimeout, NotAuthorised, SSHConnectionError
from sable.contracts.validation import ContractError, validate
from sable.redaction import redact

_MAX_CRED_FILES = 200
# Words the snapshot contract and the analysis rules depend on.
_VOCABULARY = ('root', 'password', 'token', 'private_key', 'connection_string', 'observed', 'inferred',
               'unknown', 'unprivileged', 'elevated')
_STAT_BATCH = 200
_DENIED_PATH = re.compile(r"(/[^'‘’\":\n]*)['’\"]?: Permission denied")


def _sable_version():
    try:
        from importlib.metadata import version
        return version('sable')
    except Exception:
        return '0.1.0'


def _timestamp():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _note(missing, check, reason, detail=None):
    item = {'check': check, 'reason': reason}
    if detail:
        item['detail'] = detail
    if item not in missing:
        missing.append(item)


def _listed(paths):
    shown = ', '.join(paths[:5])
    return shown + (f' (+{len(paths) - 5} more)' if len(paths) > 5 else '')


def _run(runner, missing, check, command_id, **params):
    """Run a command, recording a missing check on timeout. Returns the result or None."""
    try:
        return runner.run(command_id, **params)
    except CommandTimeout:
        _note(missing, check, 'timeout')
        return None


def _optional(runner, missing, check, command_id, **params):
    """Stdout of a command whose non-zero exit is normal (fallbacks, absent tools)."""
    result = _run(runner, missing, check, command_id, **params)
    return '' if result is None else result.stdout


def _only_absent(stderr):
    """True when the only complaint is that an optional path does not exist."""
    lines = [line for line in stderr.splitlines() if line.strip()]
    return bool(lines) and all('No such file or directory' in line for line in lines)


def _checked(runner, missing, check, command_id):
    """Stdout of an evidence command, recording why it was incomplete (EC-04/EC-16)."""
    result = _run(runner, missing, check, command_id)
    if result is None:
        return ''
    if result.exit_status == 127:
        _note(missing, check, 'not_available', f'{command_id}: command not found')
    elif 'Permission denied' in result.stderr:
        paths = sorted(set(_DENIED_PATH.findall(result.stderr)))
        _note(missing, check, 'permission_denied',
              f'{command_id}: {len(paths)} unreadable: {_listed(paths)}' if paths else command_id)
    elif result.exit_status != 0 and not result.stdout.strip() and not _only_absent(result.stderr):
        _note(missing, check, 'command_failed', f'{command_id}: exit {result.exit_status}')
    return result.stdout


def _stat(runner, missing, check, paths, command_id='stat_paths'):
    """``[(mode, owner, group, path)]`` for the paths the allow-list can accept."""
    paths = sorted(set(paths))
    safe = [path for path in paths if is_safe_argument(path)]
    unsafe = [path for path in paths if not is_safe_argument(path)]
    if unsafe:
        _note(missing, check, 'unsupported',
              f'{len(unsafe)} path(s) with unsupported characters: {_listed(unsafe)}')
    rows = []
    for start in range(0, len(safe), _STAT_BATCH):
        rows += parse_stat_lines(_optional(runner, missing, check, command_id,
                                           paths=safe[start:start + _STAT_BATCH]))
    return rows


def _ancestors(path):
    parent = posixpath.dirname(path)
    while parent not in ('', '/'):
        yield parent
        parent = posixpath.dirname(parent)


def _restrict_by_directories(runner, missing, evidence, account_names, members):
    """Drop accounts that cannot reach a file because a parent directory is closed."""
    keys = {'file_permission': 'path', 'credential_location': 'path', 'scheduled_job': 'script_path'}
    files = [(item['data'], item['data'][keys[item['type']]]) for item in evidence if item['type'] in keys]
    directories = {directory for _data, path in files for directory in _ancestors(path)}
    if not directories:
        return
    allowed = {path: traversers(mode, owner, group, account_names, members)
               for mode, owner, group, path in _stat(runner, missing, 'sensitive_permissions', directories)
               if path in directories}
    for data, path in files:
        for field in ('readable_by', 'writable_by'):
            if field in data:
                data[field] = [name for name in data[field] if name == 'root' or all(
                    name in allowed[d] for d in _ancestors(path) if d in allowed)]


def _collect_permissions(runner, missing, accounts, members):
    """EC-05/EC-11: sensitive, world-writable, configuration and SSH key files."""
    sensitive = _optional(runner, missing, 'sensitive_permissions', 'sensitive_permissions')
    evidence = parse_permissions(sensitive, accounts, members)
    outputs = [
        _checked(runner, missing, 'sensitive_permissions', 'world_writable'),
        # Lists optional directories, so a non-zero exit is normal.
        _optional(runner, missing, 'sensitive_permissions', 'config_permissions'),
        _checked(runner, missing, 'ssh_keys', 'ssh_keys'),
    ]
    for output in outputs:
        evidence += parse_world_writable(output, accounts, members)
    by_path = {}
    for item in evidence:
        by_path.setdefault(item['data']['path'], item)
    # Merged-/usr systems expose one unit file as both /lib and /usr/lib.
    return [item for path, item in by_path.items()
            if not (path.startswith('/lib/') and '/usr' + path in by_path)]


def _collect_scheduled(runner, missing, scan_user, accounts, members):
    output = _optional(runner, missing, 'scheduled_jobs', 'scheduled_jobs')
    jobs = parse_cron(output, scan_user)
    sections = output.split('##SABLE##')
    for unit in parse_timer_units(sections[3] if len(sections) > 3 else ''):
        if not is_safe_argument(unit):
            _note(missing, 'scheduled_jobs', 'unsupported', unit)
            continue
        resolved = parse_unit_exec(_optional(runner, missing, 'scheduled_jobs', 'timer_show', unit=unit))
        if resolved:
            jobs.append({'scheduler': 'timer', 'run_as': resolved[0], 'script_path': resolved[1]})
    rows = _stat(runner, missing, 'scheduled_jobs', [job['script_path'] for job in jobs], 'file_stat')
    return assemble_scheduled(jobs, rows, accounts, members)


def _collect_services(runner, missing, elevated, packages):
    """EC-08: ss/systemctl, falling back to kernel socket tables and process names."""
    sockets, _, units = _optional(runner, missing, 'services', 'services').partition('##SABLE##')
    if elevated:
        privileged = _optional(runner, missing, 'services', 'services_elevated')
        sockets = privileged if privileged.strip() else sockets
    proc_net = '' if sockets.strip() else _optional(runner, missing, 'services', 'proc_net')
    processes = _optional(runner, missing, 'services', 'process_list').split()
    versions = {item['data']['name']: item['data']['version'] for item in packages}
    evidence = parse_services(sockets, units, proc_net=proc_net, processes=processes, packages=versions)
    if not sockets.strip() and not proc_net.strip():
        _note(missing, 'services', 'not_available', 'no socket listing was available')
    return evidence


def _collect_credentials(runner, missing, accounts, members):
    found = _optional(runner, missing, 'credential_scan', 'credential_find')
    files = list(dict.fromkeys(line.strip() for line in found.splitlines() if line.strip().startswith('/')))
    if len(files) > _MAX_CRED_FILES:
        _note(missing, 'credential_scan', 'unsupported',
              f'{len(files) - _MAX_CRED_FILES} candidate files beyond the {_MAX_CRED_FILES} file limit')
        files = files[:_MAX_CRED_FILES]
    stat_map = {path: (mode, owner, group)
                for mode, owner, group, path in _stat(runner, missing, 'credential_scan', files)}
    account_names = [a['data']['name'] for a in accounts]
    evidence = []
    for path in files:
        if not is_safe_argument(path):
            continue
        text = _optional(runner, missing, 'credential_scan', 'read_file', path=path)
        if not text:
            continue
        matches = scan_text(text)
        del text  # drop file contents immediately; never stored
        if not matches:
            continue
        if path in stat_map:
            mode, owner, group = stat_map[path]
            readable_by, _ = accessors(mode, owner, group, account_names, members)
        else:
            readable_by = ['root']
        evidence += credential_evidence(path, matches, readable_by)
    return evidence


def _sudo_failure(result):
    if 'sudo:' in result.stderr or 'Sorry, user' in result.stderr:
        return 'permission_denied'
    return 'command_failed'


def _collect_sudo(runner, missing, scan_user, elevated, accounts, members):
    """EC-06/EC-15. A missing 'sudoers_full' check keeps unknown sudo rights visible."""
    listing = _run(runner, missing, 'sudo_rules', 'sudo_rules')
    if listing is None:
        _note(missing, 'sudoers_full', 'timeout')
        return []
    if listing.exit_status == 127:
        _note(missing, 'sudo_rules', 'not_available', 'sudo is not installed')
        return []
    rules, denied = parse_sudo_list(listing.stdout, listing.exit_status, scan_user)
    if denied:
        _note(missing, 'sudo_rules', 'permission_denied', 'a password is required or sudo was refused')
    if not elevated:
        # Other accounts' sudo rights need the elevated check (NV-01).
        _note(missing, 'sudoers_full', 'permission_denied')
        return rules

    text = ''
    main = _run(runner, missing, 'sudoers_full', 'sudoers_full')
    if main is not None:
        if main.exit_status == 0:
            text += main.stdout + '\n'
        else:
            _note(missing, 'sudoers_full', _sudo_failure(main), '/etc/sudoers could not be read')
    dropins = _run(runner, missing, 'sudoers_full', 'sudoers_dropins')
    if dropins is not None:
        reason = _sudo_failure(dropins)
        # grep exits 1 when the directory holds no lines; that is a complete read.
        empty = dropins.exit_status == 1 and reason == 'command_failed'
        if dropins.exit_status == 0:
            text += parse_sudoers_dropins(dropins.stdout)
        elif not empty and 'No such file' not in dropins.stderr:
            _note(missing, 'sudoers_full', reason, '/etc/sudoers.d could not be read')
    names = [a['data']['name'] for a in accounts]
    return rules + parse_sudoers(text, members, names)


def run_collection(runner, config=None):
    """Collect evidence and missing checks using ``runner``. Returns (meta, evidence, missing)."""
    config = config or {}
    elevated = bool(config.get('elevated'))
    missing = []
    evidence = []

    identity_out = runner.run('system_identity').stdout
    meta = parse_identity(identity_out)
    scan_user = meta['user']

    passwd = _checked(runner, missing, 'user_accounts', 'user_accounts')
    group_text = _checked(runner, missing, 'groups', 'groups')
    accounts = parse_accounts(passwd, group_text)
    members = group_members(accounts)
    account_names = [a['data']['name'] for a in accounts]
    evidence += accounts

    # sshd -T needs root; the readable configuration file is the normal fallback.
    effective = _optional(runner, missing, 'ssh_settings', 'ssh_effective_config')
    config_text = '' if effective.strip() else _optional(runner, missing, 'ssh_settings', 'ssh_config_file')
    evidence += parse_ssh_settings(effective, config_text)

    evidence += parse_suid(_checked(runner, missing, 'suid_find', 'suid_find'))
    files = _collect_permissions(runner, missing, accounts, members)
    evidence += parse_capabilities(_checked(runner, missing, 'file_capabilities', 'file_capabilities'))

    packages = parse_packages(_checked(runner, missing, 'installed_packages', 'installed_packages'))
    evidence += packages
    evidence += _collect_services(runner, missing, elevated, packages)

    files += _collect_scheduled(runner, missing, scan_user, accounts, members)
    files += _collect_credentials(runner, missing, accounts, members)
    _restrict_by_directories(runner, missing, files, account_names, members)
    evidence += files

    sudo_rules = _collect_sudo(runner, missing, scan_user, elevated, accounts, members)
    evidence += list({json.dumps(r['data'], sort_keys=True): r for r in sudo_rules}.values())

    return meta, evidence, missing


def _take_fingerprint(runner, missing):
    try:
        taken = fingerprint(runner)
    except CommandTimeout:
        _note(missing, 'no_writes', 'timeout', 'the filesystem fingerprint timed out')
        return None
    if taken is None:
        _note(missing, 'no_writes', 'not_available', 'the filesystem could not be fingerprinted')
    return taken


def collect_certified(runner, config=None):
    """NV-02: fingerprint, collect, fingerprint again. Returns (meta, evidence, missing, certificate).

    ``config['certificate']`` (default True) turns the fingerprints off; the
    certificate is then honestly ``not_run``.
    """
    config = config or {}
    gaps = []
    certify = config.get('certificate', True)
    before = _take_fingerprint(runner, gaps) if certify else None
    meta, evidence, missing = run_collection(runner, config)
    after = _take_fingerprint(runner, gaps) if before is not None else None
    certificate = certificate_from_hashes(before, after) if after is not None else not_run()
    return meta, evidence, missing + gaps, certificate


def _order_evidence(evidence):
    """Sort evidence deterministically and assign ev-NN IDs."""
    ordered = sorted(evidence, key=lambda item: (item['type'], item['source_cmd'],
                                                  json.dumps(item['data'], sort_keys=True)))
    width = max(2, len(str(len(ordered))))
    for index, item in enumerate(ordered, start=1):
        item['id'] = f'ev-{index:0{width}d}'
    return ordered


def _refuse_clashing_secrets(secrets, meta_fields, evidence):
    """Literal redaction must not rewrite the facts the assessment is built on.

    A password that is also (part of) an account name, the distribution or a contract
    word would be replaced there too and could silently hide an attack path.
    """
    names = [meta_fields['user'], meta_fields['distro'], *meta_fields.get('groups', ()), *_VOCABULARY]
    for item in evidence:
        if item['type'] == 'user_account':
            names += [item['data']['name'], *item['data']['groups']]
    if any(secret and secret in name for secret in secrets for name in names):
        raise ContractError('The SSH password or a redaction value also appears in names the scan relies on '
                            '(such as an account name), so redacting it would corrupt the results. '
                            'Use key authentication (--key) or a different password.')


def assemble_snapshot(host, meta_fields, evidence, missing, mode, no_writes=None,
                      secrets=(), timestamp=None, sable_version=None):
    """Build, redact and validate a snapshot from collected parts."""
    meta = {
        'host': host,
        'distro': meta_fields['distro'],
        'kernel': meta_fields['kernel'],
        'user': meta_fields['user'],
        'groups': sorted(dict.fromkeys(meta_fields.get('groups', []))) or [meta_fields['user']],
        'mode': mode,
        'timestamp': timestamp or _timestamp(),
        'sable_version': sable_version or _sable_version(),
    }
    if meta_fields.get('architecture'):
        meta['architecture'] = meta_fields['architecture']
    ordered_missing = sorted({(m['check'], m['reason'], m.get('detail') or '') for m in missing})
    missing_list = [{'check': c, 'reason': r, **({'detail': d} if d else {})} for c, r, d in ordered_missing]
    snapshot = {
        'schema_version': '1.0',
        'meta': meta,
        'evidence': _order_evidence(evidence),
        'missing': missing_list,
        'no_writes': no_writes or not_run(),
    }
    _refuse_clashing_secrets(secrets, meta_fields, snapshot['evidence'])
    snapshot = redact(snapshot, secrets)
    validate(snapshot, 'snapshot')
    return snapshot


def collect_snapshot(host, user, *, port=22, key_path=None, password=None,
                     accept_new_host_key=False, timeout=30, config=None,
                     audit_path=None, assume_yes=False, secrets=(), prompt=input):
    """Live collection: authorise, connect over SSH, run checks, return a snapshot."""
    from sable.collect import ssh
    config = config or {}
    if not confirm_authorisation(assume_yes, prompt):
        raise NotAuthorised('authorisation declined; no connection was opened')
    client = ssh.connect(host, user, port=port, key_path=key_path, password=password,
                         accept_new_host_key=accept_new_host_key, timeout=timeout)
    try:
        audit = AuditLog(audit_path or 'audit.log', secrets)
        runner = CommandRunner(client, audit, timeout=timeout)
        try:
            meta_fields, evidence, missing, certificate = collect_certified(runner, config)
        except ssh.session_errors() as error:
            raise SSHConnectionError('the SSH session failed during collection') from error
        mode = 'elevated' if config.get('elevated') else 'unprivileged'
        return assemble_snapshot(host, meta_fields, evidence, missing, mode,
                                 no_writes=certificate, secrets=secrets)
    finally:
        ssh.close(client)
