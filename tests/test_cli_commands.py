"""CL-01: analyze, scan, remediate and rollback CLI subcommands."""
import json
import pathlib

import pytest

import sable.collect
from sable.cli import main

ROOT = pathlib.Path(__file__).resolve().parents[1]
SNAP = ROOT / 'tests' / 'fixtures' / 'snapshots'
RESULTS = ROOT / 'tests' / 'fixtures' / 'results'
TARGETS = ROOT / 'targets'


def test_analyze_writes_full_report(tmp_path):
    out = tmp_path / 'report'
    assert main(['analyze', str(SNAP / 'weak3.json'), '--output', str(out)]) == 0
    assert (out / 'report.html').is_file()
    result = json.loads((out / 'results.json').read_text(encoding='utf-8'))
    assert result['stage'] == 'complete'
    # weak3 has two High paths; the report is the full pipeline output.
    assert any(p['band'] == 'High' for p in result['paths'])


def test_analyze_populates_voi_for_weak1(tmp_path):
    out = tmp_path / 'report'
    assert main(['analyze', str(SNAP / 'weak1.json'), '--output', str(out)]) == 0
    result = json.loads((out / 'results.json').read_text(encoding='utf-8'))
    # weak1's synthetic fixture has no unknowns, so VOI is empty but present and valid.
    assert isinstance(result['voi'], list)


def test_scan_runs_pipeline_with_collected_snapshot(tmp_path, monkeypatch):
    snapshot = json.loads((TARGETS / 'weak1' / 'snapshot.json').read_text(encoding='utf-8'))

    def fake_collect(host, user, **kwargs):
        assert user == 'auditor' and host == 'host.example'
        assert kwargs['assume_yes'] is True
        return snapshot

    monkeypatch.setattr(sable.collect, 'collect_snapshot', fake_collect)
    monkeypatch.setenv('SABLE_TEST_PW', 'pw')
    out = tmp_path / 'report'
    code = main(['scan', 'auditor@host.example', '--password-env', 'SABLE_TEST_PW',
                 '--yes', '--output', str(out)])
    assert code == 0
    result = json.loads((out / 'results.json').read_text(encoding='utf-8'))
    assert result['stage'] == 'complete'
    assert any(p['goal'] == 'root' for p in result['paths'])


def test_remediate_writes_scripts(tmp_path):
    out = tmp_path / 'fixes'
    assert main(['remediate', str(RESULTS / 'weak3.json'), '--output', str(out)]) == 0
    assert (out / 'fix.sh').is_file() and (out / 'rollback.sh').is_file()
    fix_sh = (out / 'fix.sh').read_text(encoding='utf-8')
    assert 'chmod 640 /etc/shadow' in fix_sh


def _exit_code(argv):
    with pytest.raises(SystemExit) as info:
        main(argv)
    return info.value.code


def test_remediate_requires_complete_results(tmp_path):
    # An analysis-stage file is not remediable; exit code 2.
    assert _exit_code(['remediate', str(RESULTS / 'weak3.analysis.json'), '--output', str(tmp_path)]) == 2


def test_rollback_missing_state_is_clean_error(tmp_path):
    assert _exit_code(['rollback', str(tmp_path / 'nope.json')]) == 2


def test_scan_bad_target_is_clean_error():
    assert _exit_code(['scan', 'not-a-target', '--yes']) == 2


def test_remediate_rescan_writes_comparison_and_report(tmp_path, monkeypatch):
    import sable.remediate
    import sable.remediate.verification as verification
    from test_remediate import FakeRunner
    monkeypatch.setattr(sable.remediate, 'LocalRunner', lambda: FakeRunner({'/etc/shadow': ('644', 'root', 'shadow')}))
    monkeypatch.setattr(verification, 'preflight', lambda results: 1000)
    snapshot = json.loads((SNAP / 'weak3.json').read_text())
    monkeypatch.setattr(verification, 'collect_after_apply', lambda *args: snapshot)
    output = tmp_path / 'output'
    assert main(['remediate', str(RESULTS / 'weak3.json'), '--apply', '--yes', '--rescan',
                 '--state', str(tmp_path / 'state.json'), '--output', str(output)]) == 0
    comparison = json.loads((output / 'rescan' / 'comparison.json').read_text())
    # Unchanged snapshot deliberately contradicts the applied chmod prediction.
    assert comparison['applied_fix_ids'] and not comparison['paths_match']
    assert (output / 'rescan' / 'report.html').exists()
    assert (output / 'rescan' / 'snapshot.json').exists()


def test_rescan_requires_apply(tmp_path):
    assert _exit_code(['remediate', str(RESULTS / 'weak3.json'), '--rescan', '--output', str(tmp_path)]) == 2
    assert not (tmp_path / 'fix.sh').exists()


def test_scan_false_flags_override_automatic_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'sable.yaml').write_text('scan:\n  elevated: true\nssh:\n  accept_new_host_key: true\n  port: 2222\n')
    def collect(host, user, **kwargs):
        assert kwargs['config']['elevated'] is False
        assert kwargs['accept_new_host_key'] is False
        assert kwargs['port'] == 2223
        return json.loads((SNAP / 'weak3.json').read_text())
    monkeypatch.setattr(sable.collect, 'collect_snapshot', collect)
    monkeypatch.setenv('TEST_PASSWORD', 'test')
    assert main(['scan', 'auditor@host.example', '--password-env', 'TEST_PASSWORD',
                 '--no-elevated', '--no-accept-new-host-key', '--port', '2223',
                 '--output', str(tmp_path / 'report')]) == 0


# --- demo readiness ----------------------------------------------------------

def _scan_with(monkeypatch, tmp_path, collect, *extra):
    monkeypatch.setattr(sable.collect, 'collect_snapshot', collect)
    monkeypatch.setenv('TEST_PASSWORD', 'pw-test-1')
    return main(['scan', 'auditor@host.example', '--password-env', 'TEST_PASSWORD', '--yes',
                 '--output', str(tmp_path / 'report'), *extra])


def _weak1(*_args, **_kwargs):
    return json.loads((TARGETS / 'weak1' / 'snapshot.json').read_text(encoding='utf-8'))


def test_scan_saves_a_snapshot_that_reanalyses_byte_identically(tmp_path, monkeypatch):
    assert _scan_with(monkeypatch, tmp_path, _weak1) == 0
    snapshot = tmp_path / 'report' / 'snapshot.json'
    again = tmp_path / 'again'
    assert main(['analyze', '--snapshot', str(snapshot), '--output', str(again)]) == 0
    assert (again / 'results.json').read_bytes() == (tmp_path / 'report' / 'results.json').read_bytes()


@pytest.mark.parametrize('argv', [[], ['a.json', '--snapshot', 'b.json']])
def test_analyze_needs_exactly_one_snapshot(argv):
    assert _exit_code(['analyze', *argv]) == 2


@pytest.mark.parametrize('flags,expected', [([], True), (['--no-certificate'], False), (['--certificate'], True)])
def test_scan_certificate_flag(tmp_path, monkeypatch, flags, expected):
    def collect(host, user, **kwargs):
        assert kwargs['config']['certificate'] is expected
        return _weak1()
    assert _scan_with(monkeypatch, tmp_path, collect, *flags) == 0


@pytest.mark.parametrize('error', ['AuthenticationError', 'HostKeyError', 'NotAuthorised', 'SSHConnectionError'])
def test_scan_errors_say_what_went_wrong(tmp_path, monkeypatch, capsys, error):
    import sable.collect.errors as errors

    def collect(host, user, **kwargs):
        raise getattr(errors, error)(f'specific reason with {kwargs["password"]}')
    monkeypatch.setattr(sable.collect, 'collect_snapshot', collect)
    monkeypatch.setenv('TEST_PASSWORD', 'pw-test-1')
    code = _exit_code(['scan', 'auditor@host.example', '--password-env', 'TEST_PASSWORD', '--yes',
                       '--output', str(tmp_path)])
    message = capsys.readouterr().err
    assert code == 2 and 'specific reason' in message and 'pw-test-1' not in message


def test_report_and_terminal_name_the_next_best_check(tmp_path, capsys):
    assert main(['analyze', str(TARGETS / 'weak1' / 'snapshot.json'), '--output', str(tmp_path)]) == 0
    assert 'Next best check: sudoers_full' in capsys.readouterr().out
    page = (tmp_path / 'report.html').read_text(encoding='utf-8')
    section = page.split('<section id="next-check">', 1)[1].split('</section>', 1)[0]
    assert 'sudoers_full' in section.split('value', 1)[0]


def test_local_apply_is_refused_clearly_off_posix(monkeypatch):
    from sable.remediate import runner as runner_module
    from sable.remediate.errors import RemediationError
    monkeypatch.setattr(runner_module, 'POSIX', False)
    with pytest.raises(RemediationError, match='Linux'):
        runner_module.LocalRunner().stat('/etc/shadow')
