# Remediation and end-to-end CLI (Thomas)

Covers `sable/remediate/` and the `analyze`/`scan`/`remediate`/`rollback` CLI
commands. Remediation is a **separate, explicitly gated boundary** from collection: it
never runs commands over the read-only scan channel, and it never executes a command
string from a results file.

## How a fix becomes an action

A completed result's `fixes` carry a display `command` (e.g. `chmod 640 /etc/shadow`)
and an `execution` tag the planner set: `script_and_apply` for chmod/chown, else
`recommend_only`. Remediation:

1. `operations.parse_operations(command)` re-derives the intended operation and
   **validates every argument** (numeric or removal-only symbolic mode, owner spec and absolute safe path).
   Anything that is not a well-formed chmod/chown - sudo, service, capability, manual,
   or an injection attempt - raises `UnsafeFix`. This is the real refusal mechanism.
2. `scripts.generate_scripts` writes `fix.sh` (records original owner/mode to a state
   file once per unique path before any changes, then applies chmod/chown) and `rollback.sh` (restores every
   recorded path). recommend-only fixes appear only as commented recommendations.
3. `apply.apply_fixes` records original state to `state.json` after confirmation and **before mutation**, then runs parsed operations through a runner (`LocalRunner` = argument-list
   subprocess, no shell). `rollback.rollback` restores from `state.json`.

Accepted modes are octal, or symbolic **removals** only (`u-s`, `go-w`); grants are
refused. Catalogue values are shell-quoted, so paths with spaces work. A fix whose
command cannot be validated (for example a path containing parentheses) is planned as
`recommend_only`. `--apply` and `rollback` need a POSIX host and say so elsewhere.

## Pipeline

`analyze <snapshot>` and `scan user@host` run: (collect ->) `analyze` ->
`finalize_results` -> `compute_voi` -> `write_report`. VOI is now populated by the CLI,
so reports made this way carry the next-best-check ranking.

## Historical acceptance matrix

| ID | Feature | How it is verified | Status |
|---|---|---|---|
| RP-05 | Reversible fixes + rollback | templates required (planner); apply records state, rollback restores | verified logic/tests · pending real stat-identical on a target (Docker) |
| RM-01 | fix.sh / rollback.sh | `test_remediate.py::test_generate_scripts_weak3` | verified |
| RM-02 | Gated apply (chmod/chown only) | `test_apply_*` (fake runner, state.json, confirm) | verified unit · pending real apply (Docker) |
| RM-03 | Rollback command | `test_rollback_restores_original_state`, CLI `rollback` | verified unit · pending real rollback (Docker) |
| RM-04 | Never automate sudo/service | `test_parse_refuses_non_chmod_chown`, recommend-only stays commented | verified |
| RM-05 | Re-scan after fixes | `remediate --apply --rescan`, structural comparison and CLI tests | verified implementation · pending new live rescan (Docker) |
| CL-01 | Stage commands | `test_cli_commands.py` (analyze/scan/remediate/rollback) + installed-CLI test | verified |
| CL-02 | Flags + config | existing + scan/analyze `--config`/flags | verified |
| NF-03 | Compatibility 3.10/3.12 | suite run on 3.10.22 and 3.12.16; CI matrix | verified · pending scan each base image (Docker) |

## Live verification (18 November 2026)

The full RM-01/RP-05 cycle was run against the weak2 Docker target: `sable remediate`
generated `fix.sh`/`rollback.sh`; running `fix.sh` in the container changed
`/opt/backup.sh` from `775 root:www-data` to `755 root:root`; a rescan showed **0
root paths**; running `rollback.sh` restored `775 root:www-data` (stat identical) and
a rescan showed the escalation path **back**. This exposed and fixed a CRLF-newline
bug in generated scripts (now LF-only, with a guard test).

## Safety notes

- Only chmod/chown are applyable; capability stays recommend-only (DECISIONS item 5).
- `apply`/`rollback` run `chmod`/`chown` locally - use only on a host you control.
  A remote apply runner would implement the same `stat/chmod/chown` interface with a
  write allow-list, kept entirely separate from the read-only collector.
- `state.json` and `audit.log` are git-ignored; never commit them.

## Recovery and post-apply verification (24 November 2026)

Use `sable remediate results.json --apply --rescan --state run-01.json --output output`
on the assessed Linux host. The original scan account must exist locally. Running
as root requires `runuser` when that account differs; verification must not silently
assess root instead of the original entry account. Pass `--config` with the original
analysis settings when custom entry points, goals or scoring were used.

Recovery journals use restrictive permissions, refuse overwrite and record each
started fix before execution. A failure leaves recovery data available for
`sable rollback run-01.json`. Declined fixes are not restored. JSON journals belong
to the Python CLI; generated shell scripts use a separate TSV journal selected by
`SABLE_STATE`, defaulting to `sable-remediation-state.tsv`. Use rollback.sh for TSV.
Never delete a recovery journal merely to make a repeated apply succeed.

Verification writes snapshot.json, results.json, report.html, summary.txt, audit.log
and comparison.json under output/rescan. Predictions use only successfully applied
fixes, excluding recommendations and refusals. `match` compares counts;
`paths_match` compares path structure; `confidence_changes` lists score changes.
An unchanged count does not establish matching paths or confidence.

The test suite now exercises real chmod/rollback on an owned temporary file and
checks mode, uid and gid equality. Shell syntax, failed recovery, hostile input and
CLI orchestration are tested separately. The automatic rescan was subsequently exercised in the recorded 28 November live
verification. See DEMO.md for the lab workflow. The November 18
results above describe the earlier manually orchestrated script/rescan cycle.
