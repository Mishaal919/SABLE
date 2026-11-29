"""Every script-and-apply fix the catalogue can generate must be accepted by remediation."""
import pytest

from analysis_helpers import credential, cron, perm, snapshot, suid
from sable.fix.planner import finalize_results
from sable.graph.build import analyze
from sable.remediate import generate_scripts, is_applyable, parse_operations
from sable.remediate.errors import UnsafeFix

CASES = {
    'suid_gtfobin': suid('/usr/bin/find'),
    'writable_account_file': perm('/etc/passwd', mode='666', writable_by=['auditor']),
    'writable_sudoers': perm('/etc/sudoers.d/90-ops', mode='664', writable_by=['auditor']),
    'writable_cron_config': perm('/etc/cron.d/job', mode='664', writable_by=['auditor']),
    'writable_cron_daily': perm('/etc/cron.daily/job', mode='775', writable_by=['auditor']),
    'writable_service_file': perm('/etc/systemd/system/a.service', mode='664', writable_by=['auditor']),
    'readable_shadow': perm('/etc/shadow', readable_by=['auditor']),
    'readable_private_key': perm('/home/bob/.ssh/id_rsa', readable_by=['auditor']),
    'writable_root_cron': cron(),
    'readable_credential': credential(),
    'path_with_space': credential(path='/var/www/my app/config.php'),
}


@pytest.mark.parametrize('name', sorted(CASES))
def test_catalogue_fix_can_be_scripted(name):
    results = finalize_results(analyze(snapshot(CASES[name])))
    fixes = [f for f in results['fixes'] if f['execution'] == 'script_and_apply']
    assert fixes, 'expected an applyable fix'
    for fix in fixes:
        assert parse_operations(fix['command'])
    assert generate_scripts(results)['applied'] == len(fixes)


def test_unsupported_path_is_downgraded_to_a_recommendation():
    results = finalize_results(analyze(snapshot(credential(path='/var/www/app(1)/config.php'))))
    assert [f['execution'] for f in results['fixes']] == ['recommend_only']
    assert generate_scripts(results)['applied'] == 0


@pytest.mark.parametrize('command', ['chmod u-s /usr/bin/find', 'chmod go-w /etc/passwd'])
def test_permission_removals_are_allowed(command):
    assert parse_operations(command)[0].verb == 'chmod'


@pytest.mark.parametrize('command', [
    'chmod u+s /usr/bin/find', 'chmod a+rwx /etc/shadow', 'chmod go=w /etc/passwd',
    'chmod u-s,o+w /usr/bin/find', 'chmod -R /etc',
])
def test_permission_grants_stay_refused(command):
    with pytest.raises(UnsafeFix):
        parse_operations(command)
