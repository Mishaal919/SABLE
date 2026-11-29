# SABLE demo and manual test guide

Commands are for PowerShell on Windows, run from the repository root. On Linux or
macOS use `.venv/bin/`, forward slashes and `export NAME=value`.

The lab containers are **deliberately vulnerable**. They listen on `127.0.0.1` only.

## 0. One-time setup

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,app]"
.venv\Scripts\python -m pytest -q
Set-Alias sable "$PWD\.venv\Scripts\sable.exe"
$env:SABLE_PW = "auditorpass"
$env:SABLE_ASSESSOR = "assessorpass"
```

`Set-Alias` and `$env:` last for the current terminal only.

## 1. Start (or reset) the lab

Start Docker Desktop, then:

```powershell
docker compose -f targets/docker-compose.yml up -d --build --force-recreate
```

The first build needs internet. Run the same command again before every rehearsal:
it restores all targets to their planted state.

| Port | Target | Planted weakness |
|---|---|---|
| 2221 | weak1 | Readable database password; `dbadmin` has passwordless sudo for `find` |
| 2222 | weak2 | Root cron script writable by `www-data` |
| 2223 | weak3 | Python with `cap_setuid`; world-readable `/etc/shadow` |
| 2224 | hardened | None |
| 2225 / 2226 | Ubuntu 24.04 / Debian 12 | World-readable `/etc/shadow` |

## 2. Demo script

### 2.1 Authorisation prompt and a first scan (weak3)

```powershell
sable scan auditor@127.0.0.1 --port 2223 --password-env SABLE_PW --accept-new-host-key --output output\weak3
start output\weak3\report.html
```

Answer `y`. Expect root (0.900, High) and `/etc/shadow` (0.800, High), the
`setcap -r` and `chmod 640` fixes, and `No-writes certificate: passed`.

In the report show: executive summary, the path graph, a path's step-by-step score,
the evidence, fixes with rollbacks, residual risk, the certificate, and the what-if
boxes (**Select recommended**, then **Clear selection**).

Omit `--password-env` to be prompted for the password instead.

### 2.2 Unknowns and the next best check (weak1)

```powershell
sable scan auditor@127.0.0.1 --port 2221 --password-env SABLE_PW --accept-new-host-key --yes --output output\weak1
```

Expect the readable `config.php` (0.900, High) and a **Low** route to root (0.073)
through `dbadmin`, and `Next best check: sudoers_full`. `dbadmin`'s sudo rights are
unknown to an unprivileged account, and password reuse is only inferred.

Now run the recommended check with the account allowed to read sudoers:

```powershell
sable scan assessor@127.0.0.1 --port 2221 --password-env SABLE_ASSESSOR --accept-new-host-key --elevated --yes --output output\weak1-elevated
```

Expect the rule for `dbadmin` to be confirmed: the route to root rises to 0.257, the
unknown and the next-best-check line disappear. The path starts at `assessor`
because that is the account that scanned. The score stays Low because password reuse
is still an inference.

### 2.3 Service entry points (weak2)

```powershell
sable scan auditor@127.0.0.1 --port 2222 --password-env SABLE_PW --accept-new-host-key --yes --output output\weak2-default
sable scan auditor@127.0.0.1 --port 2222 --password-env SABLE_PW --accept-new-host-key --yes --config targets/weak2/sable.yaml --output output\weak2
```

The first scan shows no path. The second adds `www-data` as an entry point and shows
`www-data` to root (0.900, High).

### 2.4 Fix, verify, roll back (weak2)

```powershell
sable remediate output\weak2\results.json --output output\weak2\fix
docker cp output\weak2\fix\fix.sh sable-weak2:/root/fix.sh
docker cp output\weak2\fix\rollback.sh sable-weak2:/root/rollback.sh
docker exec sable-weak2 stat -c '%a %U:%G %n' /opt/backup.sh
docker exec -w /root sable-weak2 bash fix.sh
docker exec sable-weak2 stat -c '%a %U:%G %n' /opt/backup.sh
sable scan auditor@127.0.0.1 --port 2222 --password-env SABLE_PW --accept-new-host-key --yes --config targets/weak2/sable.yaml --output output\weak2-fixed
sable compare output\weak2\results.json output\weak2-fixed\results.json
docker exec -w /root sable-weak2 bash rollback.sh
docker exec sable-weak2 stat -c '%a %U:%G %n' /opt/backup.sh
```

Expect `775 root:www-data`, then `755 root:root`, then `compare` listing the path as
removed, then `775 root:www-data` again after rollback.

`fix.sh` refuses to overwrite an earlier recovery file. Reset the lab (step 1) before
repeating this section.

### 2.5 A clean host, and a certificate that fails

```powershell
sable scan auditor@127.0.0.1 --port 2224 --password-env SABLE_PW --accept-new-host-key --yes --output output\hardened
docker exec -d sable-hardened sh -c 'for i in $(seq 150); do echo $i > /opt/demo-write.txt; sleep 0.2; done'
sable scan auditor@127.0.0.1 --port 2224 --password-env SABLE_PW --accept-new-host-key --yes --output output\hardened-write
```

The first scan reports no paths and `passed`. During the second, another process is
writing a file, so the certificate reports `failed` and names `/opt/demo-write.txt`.

### 2.6 Safe failures

Each of these exits with code 2 and a one-line reason:

```powershell
$env:BAD = "wrong"
sable scan auditor@127.0.0.1 --port 2221 --password-env BAD --accept-new-host-key --yes
sable scan auditor@127.0.0.1 --port 2221 --password-env SABLE_PW --yes
sable scan auditor@127.0.0.1 --port 2221 --password-env SABLE_PW --accept-new-host-key
```

They show: wrong password, unknown host key, and (answer `n`) declined authorisation.
`$LASTEXITCODE` prints the exit code.

## 3. If Docker is unavailable

Every target has a snapshot collected from the lab, so the whole analysis and report
can be shown offline:

```powershell
sable analyze targets/weak3/snapshot.json --output output\offline-weak3
sable analyze targets/weak1/snapshot.json --output output\offline-weak1
sable analyze targets/weak2/snapshot.json --config targets/weak2/sable.yaml --output output\offline-weak2
sable analyze targets/hardened/snapshot.json --output output\offline-hardened
```

A scan also saves `snapshot.json` beside its report;
`sable analyze --snapshot FILE` reproduces the same `results.json` from it.

## 4. Optional: apply with the built-in gate

`sable remediate --apply` runs on the assessed Linux host itself (it refuses on
Windows). It asks before each change, writes a recovery journal and can rescan:

```powershell
tar -cf output\sable.tar --exclude=__pycache__ sable schemas pyproject.toml targets
docker cp output\sable.tar sable-weak2:/root/sable.tar
docker exec sable-weak2 sh -c 'apt-get update -qq && apt-get install -y -qq python3-venv >/dev/null && mkdir -p /root/sable && tar -xf /root/sable.tar -C /root/sable && python3 -m venv /root/venv && /root/venv/bin/pip install -q /root/sable[app] && echo setup-ok'
docker cp output\weak2\results.json sable-weak2:/root/results.json
docker exec -it -w /root sable-weak2 /root/venv/bin/sable remediate results.json --apply --rescan --config sable/targets/weak2/sable.yaml --state run1.json --output out
docker exec -w /root sable-weak2 /root/venv/bin/sable rollback run1.json
```

`tar` packages your current working copy. The setup needs internet inside the
container, so do it before the demo, not during it. Run section 2.3 first, and reset
the lab if section 2.4 has already changed the file.

## 5. Questions an evaluator may ask

- **Does SABLE exploit anything?** No. It runs only the fixed read-only commands in
  `sable/collect/allowlist.py`; every one is written to the audit log.
- **Why is a route "Low"?** Its score is the product of its step likelihoods;
  inferred (0.6) and unknown (0.3) evidence lower it.
- **What do "missing checks" mean?** Things the scan account was not allowed to see.
  They are listed so an empty result is not mistaken for a clean bill of health.
- **What does the certificate cover?** Content of files the account can read, and
  size, times, mode and owner of files it can list, on the root filesystem. Activity
  by other processes also appears, so a busy server can show `failed`. A large disk
  makes it slow; `--no-certificate` turns it off and the report says `not_run`.
- **What is not detected?** Writable parent directories of privileged scripts,
  SGID-only binaries, capabilities other than `cap_setuid`, jobs run by non-root
  accounts, and weaknesses with no catalogue rule.
- **How current is the CVE list?** 18 local privilege-escalation CVEs; several older
  kernel entries are not verified against vendor trackers (see
  `sable/kb/data/cves.yaml`). Version-only matches are marked inferred.
