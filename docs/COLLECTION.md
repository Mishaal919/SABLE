# Collection, safety and test targets (Mishaal)

This document covers the read-only collector (`sable/collect/`), the four Docker lab
targets (`targets/`) and the offline integration harness (`tests/integration/`). It
is the owner's reference and the architecture/security paragraph the guide requires.

## Final implementation status

Normal scans now take before-and-after fingerprints and generate a certificate.
Failed or denied commands remain visible as missing checks. Collection includes
SSH-key permissions, systemd timers, privileged configuration permissions and a
service fallback for hosts without ss. Elevated reads include sudoers.d and retain
unknowns when access is partial. The recorded 28 November verification includes
live scans, certificate pass and fail cases and live-versus-snapshot comparison.
See DEMO.md for the reproducible lab procedures. The older matrix below records
the earlier implementation checks and is retained as history.

## Architecture

```
user@host ─ ssh.connect() ─▶ one SSH client (host-key verified, timeouts)
                               │
                 CommandRunner.run(id)  ── the ONLY exec_command caller (EC-02)
                               │  audits every command (CL-03)
        allow-listed read-only commands (allowlist.ALLOWLIST)
                               │
         checks/*.py  pure parsers ── command text ▶ typed evidence
                               │
         collector.run_collection() ─▶ evidence + missing + meta
                               │  redact at source (EC-10) + shared redact()
         collector.assemble_snapshot() ─▶ validate(snapshot) ─▶ snapshot.json
```

Design rules:

- **One gateway.** Only `CommandRunner.run` calls `exec_command`; a CI test
  (`test_exec_command_only_appears_in_allowlist_module`) fails if that leaks.
- **Fixed templates.** Commands are frozen strings; variable parts are named
  placeholders validated against a strict character set and shell-quoted, so no
  caller input can change a command or chain a second one.
- **Pure parsers.** `checks/*.py` turn command output into evidence with no SSH, so
  the whole pipeline is unit-tested with hand-made strings and an injectable runner.
- **Redaction at the source.** The credential scan records path, line and pattern
  type only - never the secret - and the assembled snapshot is passed through the
  shared `redact()` again before it is written or validated.
- **Determinism (NF-05).** Evidence is sorted by type then canonical data before IDs
  are assigned; the same host state yields the same snapshot (ignoring the meta
  timestamp).

## Public API

```python
from sable.collect import collect_snapshot, run_collection, assemble_snapshot, CommandRunner
from sable.collect.certificate import certificate_from_docker_diff, not_run
```

- `collect_snapshot(host, user, ...) -> snapshot` - live: authorise, connect, run.
- `run_collection(runner, config) -> (meta, evidence, missing)` - pure, runner-driven.
- `assemble_snapshot(host, meta, evidence, missing, mode, ...) -> validated snapshot`.
- `python -m sable.collect user@host --output snapshot.json` - standalone CLI.

The product `sable scan` / `sable analyze --snapshot` subcommands (which also analyse,
plan and report) are wired in `sable/cli.py` by Thomas; they call `collect_snapshot`
here, then `analyze` -> `finalize_results` -> `compute_voi` -> `write_report`.

## Completeness rules (28 November 2026)

- A command that is absent, refused, partly unreadable or timed out adds a `missing`
  entry (`not_available`, `permission_denied`, `command_failed`, `timeout`), with the
  unreadable paths in `detail`. Names the allow-list cannot pass are `unsupported`.
- `--elevated` reads `/etc/sudoers` and `/etc/sudoers.d` with `sudo -n`. Any refused
  read keeps `sudoers_full` missing so the analyzer keeps the unknown. Groups,
  aliases and `ALL` are expanded. A minimal sudo grant for the scan account:
  `/usr/bin/cat /etc/sudoers, /usr/bin/grep -r -H . /etc/sudoers.d`.
- `sudo` not installed is `sudo_rules: not_available` and creates no unknown.
- `readable_by` / `writable_by` also require search permission on parent directories.
- Without `ss`, listening sockets come from `/proc/net`; process names inferred from a
  well-known port plus a running process are strength `inferred`.
- A password or redaction value contained in an account name, group, distribution or
  contract word stops the scan instead of rewriting evidence.

## No-writes certificate

`collect_certified` fingerprints before and after collection: SHA-256 of readable
files and size/mtime/ctime/mode/owner of listable files on the root filesystem
(`/proc`, `/sys`, `/dev` excluded). Login records are expected changes. Unreadable
directories and other mounts are not covered, and unrelated activity on a busy host
is reported as a change. `--no-certificate` records `not_run`.

## Evidence contract produced

Evidence types and their canonical `source_cmd` tags, all matching
`schemas/snapshot.schema.json` and the rules in `sable/kb/data/rules.yaml`:

| Check | Evidence type | source_cmd | Feature |
|---|---|---|---|
| identity | (meta only) | system_identity | EC-03 |
| accounts | user_account | user_accounts | EC-11 |
| ssh settings | ssh_setting | ssh_settings | EC-11 |
| suid/sgid | suid_binary | suid_find | EC-04 |
| sensitive perms / world-writable | file_permission | sensitive_permissions | EC-05 |
| capabilities | capability | file_capabilities | EC-09 |
| packages | package | installed_packages | EC-12 |
| services | service | services | EC-08 |
| scheduled jobs | scheduled_job | scheduled_jobs | EC-07 |
| credentials | credential_location | credential_scan | EC-10 |
| sudo | sudo_rule | sudo_rules / sudoers_full | EC-06 / EC-15 |

`writable_by`/`readable_by` are expanded from owner/group/other bits into concrete
account names (service accounts included) so the analyzer can match an actor against
them. Unprivileged scans record a `sudoers_full` missing check so the analyzer can
model an unknown escalation for interactive accounts (the weak1 chain).

## Historical acceptance matrix

| Feature | How it is verified | Status |
|---|---|---|
| EC-01 SSH connection | `test_collect_ssh.py`: policy, auth error, unknown/bad host key, network failure (mocked paramiko) | offline verified; live scan pending Docker |
| EC-02 Allow-list | `test_collect_allowlist.py`: unknown ID rejected, unsafe arg rejected, exec_command single-site CI check | verified |
| EC-03 Identity | `test_collect_checks.py::test_parse_identity` | verified |
| EC-04 SUID/SGID | `test_parse_suid` | verified (count-vs-root pending Docker) |
| EC-05 Permissions | `test_parse_permissions_*`, `test_accessors_*` | verified |
| EC-06 Sudo rules | `test_parse_sudo_list*` | verified |
| EC-07 Scheduled jobs | `test_parse_cron_and_assemble` + weak2 target | verified |
| EC-08 Services | `test_parse_services` | verified (version string pending Docker) |
| EC-09 Capabilities | `test_parse_capabilities_both_formats` + weak3 | verified |
| EC-10 Credentials + redaction | `test_scan_text_never_returns_secret_values`, collector secret grep | verified |
| EC-11 Accounts + ssh | `test_parse_accounts_*`, `test_parse_ssh_settings_*` | verified (world-readable key pending Docker) |
| EC-12 Packages | `test_parse_packages` | verified |
| EC-13 JSON snapshot | `test_collect_collector.py`: valid snapshot, drives analyzer; live==snapshot pending Docker | offline verified |
| EC-14 Source/strength tags | schema-required; `test_source_cmds_are_canonical` | verified |
| EC-15 Unprivileged/elevated | `test_unprivileged_scan_records_sudoers_missing`; elevated reads sudoers | verified |
| EC-16 Timeouts/denied | `test_timeout_records_missing_and_continues` | verified |
| CL-03 Audit log | `test_run_executes_once_and_audits`, `test_every_audit_line_matches_an_allowlist_entry` | verified |
| CL-04 Authorisation | `test_collect_safety.py`: declined -> no connection | verified |
| CL-05 Never store credentials | source redaction + `test_secret_value_never_appears_in_snapshot` | verified |
| TE-01 Weak targets | `targets/weak{1,2,3}` + `tests/integration/test_targets.py` | offline verified; build pending Docker |
| TE-02 Hardened target | `targets/hardened` + harness (zero root/High) | offline verified; build pending Docker |
| TE-03 Integration harness | `test_targets.py` incl. break-a-rule meta-check | offline verified |
| TE-04 One-command up/reset | `docker-compose.yml`, `make targets-up/reset` | authored pending Docker |
| NV-02 No-writes certificate | `test_collect_certificate.py`, `test_collect_coverage.py`; live pass and flagged write | verified |
| NF-01 Non-destructive | guaranteed by EC-02, shown by NV-02 | verified (logic) |
| NF-03 Compatibility | Python 3.10+ code; run suite on 3.10/3.12 | pending CI |

**pending Docker / CI** items were **verified live on 18 November 2026** (Docker 29.8.2):
`make targets-up` ran all four targets; `sable scan` over SSH produced the expected
findings on each (weak1 config.php + dbadmin->root chain + VOI; weak2 www-data->root;
weak3 root + /etc/shadow; hardened zero paths); NV-02's `docker diff` of hardened
passed with no unexpected changes; the suite runs on Python 3.10 and 3.12. The live
run also fixed three collector bugs (dpkg brace escaping, `stat -c` vs `--printf`,
credential over-scoping), now guarded by tests. NF-03 base-image breadth is covered
by the `compat-ubuntu2404` and `compat-debian12` targets (ports 2225/2226): the
collector scans ubuntu 22.04, ubuntu 24.04 and debian 12 correctly.

## Running

```sh
python -m pytest -q tests/test_collect_*.py tests/integration   # offline
make targets-up                                                 # build the lab (Docker)
python -m sable.collect auditor@localhost --port 2221 --password-env SABLE_PW --yes
```

## Scope

The synthetic examples under tests/fixtures are separate from the collected lab
snapshots under targets. Scans are bounded by the account's access and the checks
implemented in the collector. A passing certificate covers monitored paths and
allowed changes, not every possible write on the host.
