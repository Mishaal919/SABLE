# SABLE

SABLE is a Python application for assessing Linux servers over SSH. It collects
system evidence, builds attack paths, ranks possible fixes and writes an HTML
report with a terminal summary. The project follows the developer guide's attack
graph design.

The current workflow includes SSH collection with a no-writes certificate,
attack-graph analysis, fix planning, HTML and terminal reporting, fix and rollback
scripts, and rescan comparison. Only validated chmod and chown operations are
applied automatically. Recorded lab verification covers automatic rescanning and certificate pass and fail cases.

The [user manual](docs/SABLE_User_Manual.pdf) has setup instructions and 20 feature
tests. The [demo guide](docs/DEMO.md) provides a rehearsed lab workflow and known
limits. Some older CVE version entries remain unverified, as recorded in the catalogue.

## Project documents

The final architecture document is [deliverable_docs/architecture.pdf](deliverable_docs/architecture.pdf).
The findings, performance measurements and lessons are in
[deliverable_docs/analysis.pdf](deliverable_docs/analysis.pdf). Measurement data is saved in
[deliverable_docs/evaluation.json](deliverable_docs/evaluation.json).

The source code is under `sable/`, with schemas, configuration, lab targets and
tests in their corresponding folders. The PDFs describe the integrated application.
The evaluation script and raw measurements are included so the offline results
can be reproduced.

## What is implemented

| Area | Working functionality |
|---|---|
| Knowledge base | YAML catalogues: 42 GTFOBins binaries, 18 local privilege-escalation CVEs with Debian/Ubuntu version ranges, 15 misconfiguration rules with fix/rollback templates and ATT&CK IDs. schema-validated loader that accepts drop-in rule files |
| Attack-graph analysis | `analyze(snapshot)` builds evidence-linked edges, configurable entry points and goals, possible-entry services, unknown steps for unreadable sudoers, scored paths and candidate fixes, deterministically |
| Scoring | Step likelihood = base x evidence-strength factor with stored breakdowns. CVSS-derived CVE bases. path products. shared-edge goal confidence. configurable bands |
| Next best check | Value of information per unknown, using the planner to detect top-fix changes |
| Shared contracts | Draft 2020-12 JSON Schemas for snapshots and analysis/completed results. typed evidence, missing checks, fix candidates and no-writes status |
| Validation | Structural checks plus unique IDs, evidence/edge references, connected simple paths, confidence arithmetic, fix selections and source-snapshot preservation |
| Candidate fixes | Instantiate KB fix templates, map fixes to edges, merge identical fixes, require rollback information |
| Greedy planner | Select the largest marginal reduction in High/Medium path confidence. deterministic fix-ID tie-breaking |
| Exact solver | Find a minimum-cardinality set covering High paths for up to 15 candidates. report a comparable High-only greedy/exact gap |
| Residual risk | Remove selected edges, enumerate remaining paths and recalculate path/goal confidence on the supplied graph |
| Robust planning | Preserve the expected fix set and add coverage for represented unknown edges in the worst case |
| Risk curve | Cumulative breakable High/Medium path risk removed, rendered as inline SVG |
| HTML report | Self-contained Jinja2 report with executive summary, scan details, ranked paths and score breakdowns, evidence, fixes, residual risk, certificate status and limitations |
| Contextual explanations | Evidence-based descriptions of each attack step, affected access, fix impact and predicted residuals. application disclaimers grouped at the end |
| Interactive report | Bundled Cytoscape.js graph and fix checkboxes that preview blocked paths without executing anything |
| Exports | Schema-validated results.json, summary.txt and a printed terminal summary showing top paths, top three fixes and scan mode |
| Optional reporting | CIS tags and KB date where supplied. structural scan comparison showing added/removed paths and confidence changes |
| Output protection | Shared redaction helper, HTML escaping, safe embedded JSON and a report policy blocking external network access |
| Collection (Mishaal) | Read-only SSH collector: frozen command allow-list and single `exec_command` gateway, audit log, authorisation prompt, host-key-verified paramiko connection, EC-03..EC-12 evidence parsers, source-side credential redaction, deterministic schema-valid snapshots, unprivileged/elevated modes, timeouts and a `python -m sable.collect` runner |
| Remediation (Thomas) | Fix/rollback script generation (chmod/chown only. sudo/service/capability/manual kept recommend-only), original-state recording to `state.json`, gated apply mode with per-change confirmation, rollback restoration and rescan-vs-prediction compare. operations are parsed and validated, never executed as raw command strings |
| End-to-end CLI (Thomas) | `validate / analyze / scan / plan / report / remediate / rollback / compare`. `analyze` and `scan` run the full pipeline (collect ->) analyze -> finalize -> VOI -> report, with VOI now wired into the CLI |
| No-writes certificate | Every `scan` fingerprints the target before and after (content hashes plus size, times, mode and owner), allows expected login records and flags anything else. `--no-certificate` turns it off |
| Lab targets (Mishaal) | weak1/weak2/weak3/hardened with Dockerfile, real collected lab snapshot and expected.yaml. docker-compose (ports 2221-2226 including compatibility targets) and `make targets-up/reset`. offline integration harness with a break-a-rule meta-check |
| Development setup | Installable Python package, CLI, configuration defaults, four synthetic target datasets, tests, CI configuration and interface documentation |

The analyzer generates attack edges only from catalogued rules and cites the
evidence for each. The planner and reporter consume that graph. Path enumeration
and goal scoring are shared by analysis, planning and residual risk. See
[docs/ANALYSIS.md](docs/ANALYSIS.md).
Greedy selection is a heuristic, not a guarantee of the smallest possible fix set.
Reported post-fix outcomes are predictions until a rescan confirms them. Only the
explicit `remediate --apply` command changes a host.

## Scope and limitations

Detection covers the rules in the packaged knowledge base. Writable parent
directories of privileged scripts, SGID-only binaries, capabilities other than
`cap_setuid` and non-root scheduled jobs are outside the current detection scope.
Some older kernel CVE entries still need version verification. Confidence scores
are model estimates, not measured attack success rates. Lab results do not establish
detection accuracy on arbitrary servers.

## Requirements and installation

Use Python 3.10 or newer. The scanner assesses Linux hosts. Offline analysis and
reporting can run on macOS, Linux or Windows. The optional local rescan requires
Linux. Docker with Compose is needed only for the lab targets.

Clone the repository and install the full application in a virtual environment.
The `app` extra includes Paramiko, which is required for SSH collection. The `dev`
extra includes pytest.

```bash
git clone https://github.com/Mishaal919/SABLE.git
cd SABLE
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[dev,app]'
sable --help
```

In Windows PowerShell, use `py -3 -m venv .venv` and activate it with
`.\.venv\Scripts\Activate.ps1`. Run the same pip command after activation. The
shell examples below use Bash.

## Run an offline example

This example needs no server or SSH credentials. It analyzes a saved snapshot,
plans fixes and creates the report.

```bash
sable analyze tests/fixtures/snapshots/weak3.json --output output/demo
```

Open `output/demo/report.html` in a browser. The folder also contains
`results.json` and `summary.txt`. The terminal prints the summary. The report is
self-contained and does not need an internet connection.

The weak3 example should show a path to root through a Python file capability and
a separate path to `/etc/shadow`. Capability removal is a manual recommendation.
The report's checkboxes only preview which known paths a selected fix would block.

Use different output folders to keep earlier runs. Reusing a folder overwrites
its report files.

## Scan a Linux server

Scan only a host you are authorized to assess. Give the scan account read access
to the information you want checked. SABLE asks for confirmation before connecting.

```bash
sable scan auditor@server.example --output output/host
```

This prompts for the SSH password. To use a private key and a different port:

```bash
sable scan auditor@server.example --port 2222 \
  --key ~/.ssh/id_ed25519 --output output/host
```

Host-key checking is enabled. For an existing server, verify its host-key
fingerprint through a trusted source and establish its entry in your SSH
`known_hosts` file before scanning. `--accept-new-host-key` allows a first
connection to an unknown host. It does not bypass a mismatched stored key.

For automation, `--password-env NAME` reads the password from that environment
variable and `--yes` skips the authorization prompt. Avoid placing real passwords
in commands saved to shell history. `--redact-env NAME` supplies an additional
known secret for output redaction and can be repeated.

Each scan saves `snapshot.json` beside the report. To replay it offline:

```bash
sable analyze --snapshot output/host/snapshot.json --output output/replay
```

Scans fingerprint the target before and after collection to produce a no-writes
certificate. Use `--no-certificate` to skip verification. The certificate covers
the monitored paths and allowed changes described in the report.

An elevated scan uses `--elevated` to request additional checks. The account must
already have the required access. The flag does not grant privileges.

## Run the Docker lab

Start Docker, then build and start the lab from the repository root.

```bash
make targets-up
```

The lab account is `auditor` and its password is `auditorpass`. These credentials
are for the disposable targets only.

| Target | SSH port | Purpose |
|---|---|---|
| weak1 | 2221 | Readable credentials and a possible route through dbadmin |
| weak2 | 2222 | Root cron script writable by www-data |
| weak3 | 2223 | Python capability and readable shadow file |
| hardened | 2224 | Negative control with no expected attack paths |
| compat-ubuntu2404 | 2225 | Ubuntu 24.04 collection check |
| compat-debian12 | 2226 | Debian 12 collection check |

For these local lab containers, allow the initial host key and enter the lab
password when prompted.

```bash
sable scan auditor@localhost --port 2221 --accept-new-host-key --output output/weak1
sable scan auditor@localhost --port 2223 --accept-new-host-key --output output/weak3
sable scan auditor@localhost --port 2224 --accept-new-host-key --output output/hardened
```

The weak2 path starts from `www-data`. The repository includes its configuration:

```bash
sable scan auditor@localhost --port 2222 --accept-new-host-key \
  --config targets/weak2/sable.yaml --output output/weak2
```

To define extra entry points in another configuration file, use:

```yaml
scan:
  extra_entry_points:
    - www-data
```

Without that entry point, the weak2 cron path will not appear. Adding the entry
means the assessment assumes the attacker already controls that account.

Weak1 also includes `assessor` with password `assessorpass`. This lab account can
read sudoers for the elevated check. See the demo guide for the expected changes
in confidence and the next-best-check output. Lab ports bind to `127.0.0.1`.

Stop the lab after use. Resetting removes and recreates its containers and volumes.

```bash
make targets-down
# To rebuild a fresh lab instead:
make targets-reset
```

If `make` is unavailable, use `docker compose -f targets/docker-compose.yml up -d --build`
and `docker compose -f targets/docker-compose.yml down -v`. A recreated container
may have a new host key. Confirm that it is your rebuilt lab before replacing the
old entry in `known_hosts`.

## Individual commands and configuration

`analyze` starts from a snapshot. `plan` starts from an existing analysis graph and
writes completed JSON. `report` renders completed results, or plans an analysis
file first. `compare` compares paths by structure rather than temporary path IDs.

```bash
sable validate snapshot tests/fixtures/snapshots/weak1.json
sable validate results tests/fixtures/results/weak1.json \
  --snapshot tests/fixtures/snapshots/weak1.json
sable plan tests/fixtures/results/weak3.analysis.json --output output/planned.json
sable report output/planned.json --output output/planned-report
sable compare output/earlier/results.json output/later/results.json
```

To save collection output separately for later analysis:

```bash
python -m sable.collect auditor@server.example --output output/snapshot.json
sable analyze output/snapshot.json --output output/from-snapshot
```

Commands that support `--config` load an optional `sable.yaml` from the working
directory, unless an explicit file is provided. Use `--output` for the output
location. The sample `output.directory` YAML field is not used by the main CLI.

```bash
sable analyze tests/fixtures/snapshots/weak3.json \
  --config config/scoring.yaml --path-cutoff 6 --output output/custom
```

CLI flags override configuration values. `--no-elevated` and
`--no-accept-new-host-key` override true values in YAML. Keep passwords and key
contents out of configuration files. The samples in `config/` contain public
settings only.

## Remediation and rollback

Generate scripts for review without applying changes:

```bash
sable remediate output/host/results.json --output output/fixes
```

This writes `fix.sh` and `rollback.sh`. The scripts use Bash and GNU stat and are
intended for the assessed Linux host. Sudo, service and capability fixes remain
comments for manual review.

The commands below modify the machine on which they run. Run them on the assessed
host with permission to change the affected files. Check the target paths first.
Do not apply a remote server's results on your laptop.

```bash
sable remediate output/host/results.json --apply --state state-run-01.json \
  --output output/fixes
sable rollback state-run-01.json
```

Apply mode asks for confirmation for each fix. The original permissions and
ownership are saved before any change. An existing state file is refused, so use
a fresh filename for each run and keep the previous recovery files.

To collect again after applying and compare the observed paths with the prediction:

```bash
sable remediate output/host/results.json --apply --rescan \
  --state state-run-02.json --output output/verified
```

Run this on Linux with the original scan account available. Root needs `runuser`
when collecting as another account. Pass the original `--config` again if it used
custom scoring or entry points. The new report, snapshot, audit log and comparison
are written under `output/verified/rescan/`. The latest remote verification includes a successful live automatic-rescan run.

Python apply mode uses a JSON recovery file. Generated shell scripts use a separate
TSV file named `sable-remediation-state.tsv`, or the path in `SABLE_STATE`. Use
`rollback.sh` for that TSV file and `sable rollback` for the JSON file. If apply
fails partway through, retain the journal and use it to recover.

## Tests and evaluation

```bash
python -m pytest -q
make validate
make integration
# Recreate the offline measurements and example reports:
python -m deliverable_docs.evaluate
```

The integration command uses saved snapshots in `targets/` without connecting to
Docker. These snapshots now come from real lab collection, with hostnames renamed
to `*.example.test`. The separate `tests/fixtures/` examples remain synthetic.

The latest remote verification on 28 November recorded 381 passed and 10 skipped
on Windows with Python 3.13, and 385 passed and 6 skipped in each Linux container
with Python 3.10 and 3.12. It also covered live scans on all six targets, elevated
sudo checks, planted key, cron and service findings, apply and rollback with
identical metadata, certificate pass and fail cases, and a clean-copy demo and
browser check. These are the team's recorded results, separate from the local test run below.

The final local test run had 385 tests pass and 6 skipped. Its output is saved in
[deliverable_docs/evaluation-tests.txt](deliverable_docs/evaluation-tests.txt).
The analysis PDF distinguishes this run from the recorded multi-platform lab tests.

The optional browser check needs Node.js, Playwright and a browser installed
separately. Generate the demo report first.

```bash
node tests/browser/check-report.cjs output/demo
```

The analysis PDF explains the timing method and its limits. The evaluation replays
the committed lab snapshots without SSH. Run `python -m deliverable_docs.evaluate`
from the repository root to update `deliverable_docs/evaluation.json` and sample
reports under `output/evaluation/`. Repeated runs replace those outputs. Archive
measurements first if you need to compare revisions.

Set `BROWSER_EXECUTABLE` to a local Chrome binary if needed. The browser check saves
screenshots beside the report. The same pipeline can be called from Python through
`analyze`, `finalize_results`, `compute_voi` and `write_report`.

## Development notes

`make setup` installs `.[dev,app]`. `make test`, `make validate` and `make fixtures`
use the configured `PYTHON`. Regenerate and review fixtures after changes to the
knowledge base or analysis. No formatter or linter is currently configured.

When dependencies and build tools are already installed, refresh the package with:

```bash
python -m pip install --no-build-isolation --no-deps --force-reinstall .
```

On Windows, install setuptools in the virtual environment before using this
no-build-isolation command. The installation test launches the installed CLI
outside the repository to catch packaging problems.

## Troubleshooting

If `sable` is not found, activate the virtual environment and repeat the install.
If it reports `ModuleNotFoundError: No module named 'sable'`, use a regular install
instead of an editable install. This mattered in the iCloud-backed development
folder.

```bash
python -m pip install --force-reinstall '.[dev,app]'
```

After changing application code, reinstall to refresh the installed CLI. During
development, `python -m sable.cli` runs the checkout from the repository root.

A snapshot and a results file use different schemas. Validate files under
`tests/fixtures/snapshots/` as `snapshot` and files under `tests/fixtures/results/`
as `results`. A wrong kind can produce an `additionalProperties` error.

The CLI returns 0 on success and 2 for handled input, configuration, collection
or remediation errors. Check the account's access, host key and audit log when a
scan fails. A no-writes status of `not_run` means filesystem verification did not
run. A report with no detected paths can still have missing checks or unsupported
weaknesses.

## Requirements, ownership and documentation

The project follows the developer guide's attack-graph, fix-planning and reporting design. The feature list v2 describes a conflicting
Gemini-based replacement. The feature list is used only for compatible fallback information.
Do not combine its replacement architecture with this project without an explicit
scope change.

- [Developer guide](SABLE_Developer_Guide.pdf): primary feature and acceptance requirements.
- [Feature list](SABLE_Feature_List.pdf): compatible fallback information only.
- [Team starting guide](docs/TEAM_START.md): Mishaal/Hamzah/Thomas responsibilities.
- [Data contracts](docs/CONTRACTS.md): shared formats and handoff rules.
- [User manual](docs/SABLE_User_Manual.pdf): setup commands and 20 feature tests with expected
  results. Edit `docs/manual/manual.html`, then rebuild with `docs/manual/build.py`.
- [Verification record](docs/VERIFICATION.md): recorded lab checks and current evaluation evidence.
- [Demo and test guide](docs/DEMO.md): lab setup, demo script, expected results and known limits.
- [Analysis](docs/ANALYSIS.md): KB, attack graph, scoring and VOI APIs and acceptance status.
- [Planning and reporting](docs/PLANNING_AND_REPORTING.md): APIs, configuration and acceptance status.
- [Collection](docs/COLLECTION.md): collector architecture, evidence contract and EC/CL/TE/NV-02 acceptance.
- [Remediation](docs/REMEDIATION.md): fix scripts, gated apply/rollback and the end-to-end CLI.
- [Decisions](docs/DECISIONS.md): scope and integration decisions.

Never commit real credentials, sensitive snapshots or unredacted logs. Generated
reports belong under ignored `output/`. The collector redacts before persistence,
and output redaction adds another check.
