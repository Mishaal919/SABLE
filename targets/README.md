# Lab targets (Mishaal)

Four targets from developer-guide section 4, each with a `Dockerfile`, a collected
`snapshot.json` and an `expected.yaml`.

| Target | SSH port | Planted weakness | SABLE must report |
|---|---|---|---|
| weak1 | 2221 | Readable `config.php` DB password reused by `dbadmin`, who has `NOPASSWD: /usr/bin/find` | `auditor -> cred -> dbadmin -> root` (Low, sudo unknown) + readable credential; fixes: `chmod 640`, sudo recommendation |
| weak2 | 2222 | Root cron runs `/opt/backup.sh`, group-writable by `www-data` | `www-data -> root` (High), only with `www-data` enabled as entry; fix: `chown root:root && chmod 755` |
| weak3 | 2223 | `cap_setuid+ep` on a python copy + world-readable `/etc/shadow` | `auditor -> root` and `auditor -> asset:/etc/shadow` (High); fixes: remove capability, `chmod 640` |
| hardened | 2224 | None | Zero paths to root, no High-confidence paths |
| compat-ubuntu2404 | 2225 | World-readable `/etc/shadow` (ubuntu 24.04) | NF-03: collector works on ubuntu 24.04 |
| compat-debian12 | 2226 | World-readable `/etc/shadow` (debian 12) | NF-03: collector works on debian 12 |

## Running the lab (TE-04)

```sh
make targets-up       # build + start all four (needs Docker)
make targets-reset    # recreate from scratch
make targets-down     # stop and remove
```

Scan account: `auditor` / `auditorpass` (lab only). The passwords planted in the
weak targets are synthetic lab-only values, never real secrets.

## Offline use

`snapshot.json` in each target is saved collector output from the lab, with hostnames
renamed to example.test. The offline integration harness compares its analysis with
expected.yaml without Docker or SSH. Recollect after changing the target setup and
review the resulting differences before updating the expected files.

## Accounts and fixtures

weak1 also has `assessor` with password `assessorpass`, which may read the sudo
configuration for the `--elevated` check. Use `targets/weak2/sable.yaml` to include
www-data as an entry point for weak2. Lab ports listen on 127.0.0.1 only.

The collected weak1 snapshot includes dbadmin for the inferred credential-reuse
and unknown-sudo chain. The separate synthetic example under tests/fixtures does
not include that account. Tests intentionally check the evidence in each input.
