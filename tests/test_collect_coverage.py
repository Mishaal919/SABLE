"""Collector coverage: elevated sudoers, config/key permissions, missing checks,
services without ss, timers, traversal-aware access and the no-writes certificate."""
import pytest

from sable.collect.allowlist import ALLOWLIST, CommandResult, CommandRunner, render
from sable.collect.audit import MemoryAuditLog
from sable.collect.certificate import fingerprint
from sable.collect.checks.scheduled import parse_timer_units, parse_unit_exec
from sable.collect.checks.services import parse_proc_net
from sable.collect.checks.sudo import parse_sudo_list, parse_sudoers, parse_sudoers_dropins
from sable.collect.collector import assemble_snapshot, collect_certified, run_collection
from sable.collect.errors import CommandTimeout
from sable.graph.build import analyze

PASSWD = ('root:x:0:0:root:/root:/bin/bash\n'
          'www-data:x:33:33::/var/www:/usr/sbin/nologin\n'
          'auditor:x:1000:1000::/home/auditor:/bin/bash\n'
          'dbadmin:x:1001:1001::/home/dbadmin:/bin/bash\n'
          'bob:x:1002:1002::/home/bob:/bin/bash\n')
GROUP = 'root:x:0:\nwww-data:x:33:\nauditor:x:1000:\ndbadmin:x:1001:\nbob:x:1002:\nsudo:x:27:bob\n'


class Runner:
    """Canned outputs: value is stdout, or (stdout, exit, stderr), or a callable."""

    def __init__(self, outputs=None, timeouts=()):
        self.outputs = {
            'system_identity': ('ID=ubuntu\nVERSION_ID="22.04"\n##SABLE##\n5.15.0-generic\n##SABLE##\nx86_64\n##SABLE##\n'
                                'uid=1000(auditor) gid=1000(auditor) groups=1000(auditor)\n'),
            'user_accounts': PASSWD, 'groups': GROUP,
            'sudo_rules': ('', 1, 'sudo: a password is required\n'),
            **(outputs or {})}
        self.timeouts = set(timeouts)
        self.calls = []

    def run(self, command_id, **params):
        self.calls.append((command_id, params))
        assert command_id in ALLOWLIST, command_id
        if command_id in self.timeouts:
            raise CommandTimeout(command_id)
        value = self.outputs.get(command_id, '')
        if callable(value):
            value = value(**params)
        stdout, status, stderr = value if isinstance(value, tuple) else (value, 0, '')
        return CommandResult(command_id, command_id, stdout, stderr, status, 0.0)


def collect(outputs=None, elevated=False, timeouts=()):
    runner = Runner(outputs, timeouts)
    meta, evidence, missing = run_collection(runner, {'elevated': elevated})
    snapshot = assemble_snapshot('host.example.test', meta, evidence, missing,
                                 'elevated' if elevated else 'unprivileged', timestamp='2026-11-28T00:00:00Z')
    return snapshot, runner


def of_type(snapshot, kind):
    return [e['data'] for e in snapshot['evidence'] if e['type'] == kind]


def missing(snapshot):
    return {(m['check'], m['reason']) for m in snapshot['missing']}


def stats(rows):
    """A stat_paths stand-in returning only the requested paths."""
    def respond(paths):
        return ''.join(f'{rows[p][0]}\t{rows[p][1]}\t{rows[p][2]}\t{p}\n' for p in paths if p in rows)
    return respond


# --- elevated sudo ----------------------------------------------------------

def test_elevated_without_sudo_rights_keeps_the_unknown():
    denied = ('', 1, 'sudo: a password is required\n')
    snapshot, _ = collect({'sudoers_full': denied, 'sudoers_dropins': denied}, elevated=True)
    assert ('sudoers_full', 'permission_denied') in missing(snapshot)
    assert analyze(snapshot, {'extra_entry_points': ['dbadmin']})['unknowns']


def test_elevated_reads_sudoers_d_and_resolves_the_unknown():
    outputs = {'sudoers_full': 'root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n',
               'sudoers_dropins': '/etc/sudoers.d/dbadmin:dbadmin ALL=(root) NOPASSWD: /usr/bin/find\n',
               'credential_find': '/var/www/config.php\n',
               'stat_paths': stats({'/var/www/config.php': ('644', 'root', 'root')}),
               'read_file': 'db_password = "S3cr3t-LAB-ONLY"\n'}
    snapshot, _ = collect(outputs, elevated=True)
    assert 'dbadmin' in {r['user'] for r in of_type(snapshot, 'sudo_rule')}
    assert not any(check == 'sudoers_full' for check, _reason in missing(snapshot))
    results = analyze(snapshot)
    assert not any(u for u in results['unknowns'] if any(
        e.get('unknown_id') == u['id'] and e['src'] == 'user:dbadmin' for e in results['graph']['edges']))
    chain = [p for p in results['paths'] if p['goal'] == 'root']
    assert chain and chain[0]['confidence'] == pytest.approx(0.9 * 0.5 * 0.6 * 0.95)


def test_elevated_partial_read_still_records_the_gap():
    outputs = {'sudoers_full': 'root ALL=(ALL:ALL) ALL\n',
               'sudoers_dropins': ('', 1, 'sudo: a password is required\n')}
    snapshot, _ = collect(outputs, elevated=True)
    assert ('sudoers_full', 'permission_denied') in missing(snapshot)


def test_sudo_not_installed_is_not_an_unknown():
    absent = ('', 127, 'sh: 1: sudo: not found\n')
    snapshot, _ = collect({'sudo_rules': absent})
    assert ('sudo_rules', 'not_available') in missing(snapshot)
    assert not any(check == 'sudoers_full' for check, _reason in missing(snapshot))


def test_password_required_is_recorded_for_the_scan_user():
    snapshot, _ = collect()
    assert {('sudo_rules', 'permission_denied'), ('sudoers_full', 'permission_denied')} <= missing(snapshot)


def test_parse_sudoers_groups_aliases_tags_and_continuations():
    text = ('User_Alias OPS = dbadmin, auditor\n'
            'Cmnd_Alias TOOLS = /usr/bin/vim, \\\n    /usr/bin/less\n'
            '%sudo ALL=(ALL:ALL) ALL\n'
            'OPS ALL = NOPASSWD: TOOLS\n'
            'www-data ALL=(root) NOPASSWD: /usr/bin/find, PASSWD: /usr/bin/awk\n'
            '#includedir /etc/sudoers.d\n')
    rules = [e['data'] for e in parse_sudoers(text, members={'sudo': {'bob'}})]
    by_user = {}
    for rule in rules:
        by_user.setdefault(rule['user'], []).append(rule)
    assert by_user['bob'][0]['runas'] == 'ALL' and by_user['bob'][0]['commands'] == ['ALL']
    assert by_user['dbadmin'] == [{'user': 'dbadmin', 'runas': 'root', 'nopasswd': True,
                                   'commands': ['/usr/bin/vim', '/usr/bin/less']}]
    assert 'auditor' in by_user
    assert [(r['nopasswd'], r['commands']) for r in by_user['www-data']] == [
        (True, ['/usr/bin/find']), (False, ['/usr/bin/awk'])]


def test_dropins_that_sudo_ignores_are_skipped():
    output = ('/etc/sudoers.d/ok:bob ALL=(root) /usr/bin/find\n'
              '/etc/sudoers.d/old.bak:eve ALL=(ALL) ALL\n'
              '/etc/sudoers.d/ok~:mallory ALL=(ALL) ALL\n')
    assert 'bob ALL' in parse_sudoers_dropins(output)
    assert 'eve' not in parse_sudoers_dropins(output) and 'mallory' not in parse_sudoers_dropins(output)


def test_sudo_list_splits_mixed_password_tags():
    out = ('User auditor may run the following commands on host:\n'
           '    (root) NOPASSWD: /usr/bin/find, PASSWD: /usr/bin/vim\n')
    rules, _ = parse_sudo_list(out, 0, 'auditor')
    assert [(r['data']['nopasswd'], r['data']['commands']) for r in rules] == [
        (True, ['/usr/bin/find']), (False, ['/usr/bin/vim'])]


def test_identical_sudo_rules_are_reported_once():
    listing = ('User auditor may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/find\n')
    snapshot, _ = collect({'sudo_rules': listing, 'sudoers_full': 'auditor ALL=(root) NOPASSWD: /usr/bin/find\n'},
                          elevated=True)
    assert len(of_type(snapshot, 'sudo_rule')) == 1


# --- keys, cron configs and service files ------------------------------------

def test_readable_private_key_is_found():
    outputs = {'ssh_keys': '644\tbob\tbob\t/home/bob/.ssh/id_rsa\n',
               'stat_paths': stats({'/home': ('755', 'root', 'root'), '/home/bob': ('755', 'bob', 'bob'),
                                    '/home/bob/.ssh': ('755', 'bob', 'bob'), '/': ('755', 'root', 'root')})}
    snapshot, _ = collect(outputs)
    assert any(e['rule'] == 'readable_private_key' for e in analyze(snapshot)['graph']['edges'])


def test_key_behind_a_closed_directory_is_not_reported_as_readable():
    outputs = {'ssh_keys': '644\tbob\tbob\t/home/bob/.ssh/id_rsa\n',
               'stat_paths': stats({'/home': ('755', 'root', 'root'), '/home/bob': ('750', 'bob', 'bob'),
                                    '/home/bob/.ssh': ('700', 'bob', 'bob'), '/': ('755', 'root', 'root')})}
    snapshot, _ = collect(outputs)
    [key] = of_type(snapshot, 'file_permission')
    assert key['readable_by'] == ['bob', 'root']
    assert analyze(snapshot)['graph']['edges'] == []


@pytest.mark.parametrize('path,rule', [
    ('/etc/cron.d/demo', 'writable_cron_config'),
    ('/etc/cron.daily/demo', 'writable_cron_config'),
    ('/etc/systemd/system/demo.service', 'writable_service_file'),
    ('/etc/sudoers.d/demo', 'writable_sudoers'),
])
def test_group_writable_configuration_is_found(path, rule):
    snapshot, _ = collect({'config_permissions': f'664\troot\tauditor\t{path}\n'})
    assert any(e['rule'] == rule for e in analyze(snapshot)['graph']['edges'])


def test_each_file_is_reported_once():
    row = '666\troot\troot\t/etc/passwd\n'
    snapshot, _ = collect({'sensitive_permissions': row, 'world_writable': row})
    assert len(of_type(snapshot, 'file_permission')) == 1


def test_merged_usr_unit_files_are_reported_once():
    rows = ('664\troot\tauditor\t/lib/systemd/system/a.service\n'
            '664\troot\tauditor\t/usr/lib/systemd/system/a.service\n')
    snapshot, _ = collect({'config_permissions': rows})
    assert [f['path'] for f in of_type(snapshot, 'file_permission')] == ['/usr/lib/systemd/system/a.service']


# --- missing checks (EC-04, EC-16) -------------------------------------------

def test_unreadable_directories_are_listed_as_missing():
    snapshot, _ = collect({'suid_find': ('4755\troot\troot\t/usr/bin/find\n', 1,
                                         "find: '/root': Permission denied\n")})
    [item] = [m for m in snapshot['missing'] if m['check'] == 'suid_find']
    assert item['reason'] == 'permission_denied' and '/root' in item['detail']
    assert of_type(snapshot, 'suid_binary')


@pytest.mark.parametrize('result,reason', [
    (('', 127, 'sh: 1: getcap: not found\n'), 'not_available'),
    (('', 1, 'boom\n'), 'command_failed'),
])
def test_failed_commands_are_recorded(result, reason):
    snapshot, _ = collect({'file_capabilities': result})
    assert ('file_capabilities', reason) in missing(snapshot)


def test_paths_the_allowlist_cannot_pass_are_recorded_not_fatal():
    outputs = {'credential_find': '/var/www/a(1).php\n/var/www/config.php\n',
               'stat_paths': stats({'/var/www/config.php': ('644', 'root', 'root')}),
               'read_file': 'db_password = "x1!y"\n'}
    snapshot, runner = collect(outputs)
    assert ('credential_scan', 'unsupported') in missing(snapshot)
    assert [c['path'] for c in of_type(snapshot, 'credential_location')] == ['/var/www/config.php']
    for command_id, params in runner.calls:
        render(command_id, params)


# --- services (EC-08, AG-06) --------------------------------------------------

PROC_NET = ('#file /proc/net/tcp\n  sl  local_address rem_address   st\n'
            '   0: 00000000:0050 00000000:0000 0A 0\n   1: 0100007F:0CEA 00000000:0000 0A 0\n'
            '   2: 0100007F:9C40 0100007F:0050 01 0\n'
            '#file /proc/net/tcp6\n  sl  local_address remote_address st\n'
            '   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0\n')


def test_parse_proc_net_returns_listening_sockets_only():
    assert parse_proc_net(PROC_NET) == [('tcp', '0.0.0.0', 80), ('tcp', '127.0.0.1', 3306), ('tcp', '::', 22)]


def test_services_without_ss_use_proc_net_processes_and_package_versions():
    outputs = {'services': '##SABLE##\n', 'proc_net': PROC_NET, 'process_list': 'sshd\napache2\nps\n',
               'installed_packages': 'apache2\t2.4.52-1ubuntu4\tamd64\nopenssh-server\t1:8.9p1-3\tamd64\n'}
    snapshot, _ = collect(outputs)
    services = {s['name']: s for s in of_type(snapshot, 'service')}
    assert services['apache2']['version'] == '2.4.52-1ubuntu4' and services['apache2']['listeners'][0]['port'] == 80
    assert services['sshd']['package'] == 'openssh-server'
    assert 'tcp-port-3306' in services
    strengths = {e['data']['name']: e['strength'] for e in snapshot['evidence'] if e['type'] == 'service'}
    assert strengths['apache2'] == 'inferred'
    nodes = {n['id']: n for n in analyze(snapshot)['graph']['nodes']}
    assert nodes['service:apache2']['possible_entry'] and 'service:tcp-port-3306' not in nodes


# --- scheduled jobs (EC-07) ---------------------------------------------------

def test_directories_named_in_cron_lines_are_not_scripts():
    cron = '17 * * * * root cd / && run-parts --report /etc/cron.hourly\n##SABLE##\n##SABLE##\n##SABLE##\n'
    snapshot, _ = collect({'scheduled_jobs': cron, 'file_stat': ('', 0, '')})
    assert of_type(snapshot, 'scheduled_job') == []


def test_timers_resolve_to_their_script():
    listing = 'Sat 2026-11-28 00:00:00 UTC 1h left n/a n/a backup.timer backup.service\n'
    assert parse_timer_units(listing) == ['backup.service']
    show = 'User=\nExecStart={ path=/bin/sh ; argv[]=/bin/sh /opt/timer.sh ; ignore_errors=no }\n'
    assert parse_unit_exec(show) == ('root', '/opt/timer.sh')
    outputs = {'scheduled_jobs': f'##SABLE##\n##SABLE##\n##SABLE##\n{listing}', 'timer_show': show,
               'file_stat': '775\troot\tauditor\t/opt/timer.sh\n'}
    snapshot, _ = collect(outputs)
    [job] = of_type(snapshot, 'scheduled_job')
    assert job['scheduler'] == 'timer' and job['run_as'] == 'root' and 'auditor' in job['writable_by']


# --- NV-02 certificate -------------------------------------------------------

def hashes(*lines):
    return ''.join(f'{digest}  {path}\n' for path, digest in lines)


def certified(before, after, **kwargs):
    states = iter([before, after])
    current = {}

    def sha(**_):
        current.update(next(states))
        return current['sha']
    outputs = {'fs_fingerprint': sha, 'fs_metadata': lambda **_: current.get('meta', '')}
    return collect_certified(Runner(outputs, **kwargs), {})[3]


def test_unchanged_filesystem_passes_and_logins_are_expected():
    same = [('/etc/passwd', 'a'), ('/var/log/auth.log', 'b')]
    certificate = certified({'sha': hashes(*same)},
                            {'sha': hashes(same[0], ('/var/log/auth.log', 'c'))})
    assert certificate == {'status': 'passed', 'method': 'filesystem_hash',
                           'expected_changes': ['/var/log/auth.log'], 'unexpected_changes': []}


def test_a_write_during_the_scan_is_flagged():
    certificate = certified({'sha': hashes(('/etc/passwd', 'a'))},
                            {'sha': hashes(('/etc/passwd', 'a'), ('/tmp/written', 'z'))})
    assert certificate['status'] == 'failed' and certificate['unexpected_changes'] == ['/tmp/written']


def test_metadata_change_to_an_unreadable_file_is_flagged():
    sha = hashes(('/etc/passwd', 'a'))
    certificate = certified({'sha': sha, 'meta': '/root/x\t1\t1.0\t1.0\t600\troot\troot\n'},
                            {'sha': sha, 'meta': '/root/x\t2\t2.0\t2.0\t600\troot\troot\n'})
    assert certificate['unexpected_changes'] == ['/root/x']


def test_fingerprint_timeout_leaves_certificate_not_run():
    runner = Runner({}, timeouts=('fs_fingerprint',))
    meta, evidence, gaps, certificate = collect_certified(runner, {})
    assert certificate['status'] == 'not_run'
    assert any(m['check'] == 'no_writes' and m['reason'] == 'timeout' for m in gaps)


def test_empty_fingerprint_is_never_a_pass():
    assert fingerprint(Runner({})) is None


def test_fingerprint_commands_get_a_long_timeout():
    class Channel:
        def recv_exit_status(self):
            return 0

    class Stream:
        channel = Channel()

        def read(self):
            return b''

    seen = []

    class Client:
        def exec_command(self, command, timeout):
            seen.append(timeout)
            return None, Stream(), Stream()

    runner = CommandRunner(Client(), MemoryAuditLog(), timeout=30)
    runner.run('fs_fingerprint')
    runner.run('suid_find')
    assert seen[0] >= 600 and seen[1] == 30


def test_every_new_command_is_read_only():
    forbidden = (' rm ', ' tee ', ' mv ', ' cp ', 'chmod', 'chown', '>>', ' > /', 'sudo -n sh', 'sudo -n bash')
    for command_id, command in ALLOWLIST.items():
        stripped = command.replace('2>/dev/null', '').replace('-perm', '')
        assert not any(word in f' {stripped} ' for word in forbidden), command_id


# --- redaction must never silently rewrite evidence ---------------------------

@pytest.mark.parametrize('secret', ['root', 'auditor', 'ubuntu', 'password', 'dbadmin'])
def test_password_that_matches_scan_data_stops_with_an_explanation(secret):
    from sable.contracts.validation import ContractError
    meta, evidence, gaps = run_collection(Runner(), {})
    with pytest.raises(ContractError, match='key authentication'):
        assemble_snapshot('h', meta, evidence, gaps, 'unprivileged', secrets=(secret,))


def test_an_ordinary_password_is_redacted_normally():
    meta, evidence, gaps = run_collection(Runner(), {})
    snapshot = assemble_snapshot('h', meta, evidence, gaps, 'unprivileged', secrets=('auditorpass',))
    assert snapshot['meta']['user'] == 'auditor'


def test_an_absent_optional_directory_is_not_a_failed_check():
    absent = ('', 1, "find: '/root/.ssh': No such file or directory\n")
    snapshot, _ = collect({'ssh_keys': absent})
    assert not any(check == 'ssh_keys' for check, _reason in missing(snapshot))


def test_malformed_sudoers_line_is_skipped_quickly():
    import time
    started = time.monotonic()
    assert parse_sudoers('a' + ',a' * 40 + ' no-equals-sign\n') == []
    assert time.monotonic() - started < 2
