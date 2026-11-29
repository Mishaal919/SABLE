# Integration harness (Mishaal, shared cases)

`test_targets.py` runs each lab target's collected `snapshot.json` through the real
analyzer and planner and checks it against `targets/<name>/expected.yaml` — **offline,
no Docker, no SSH**. It covers recall of the planted paths, precision on High paths,
the weak2 entry-point requirement (AG-02), weak1's unknown-sudo check, the hardened
zero-paths guarantee, and a break-a-rule meta-check proving the test is real (TE-03).

```sh
python -m pytest -q tests/integration      # or: make integration
```

This harness replays saved snapshots. The recorded live verification and commands
for repeating the lab scans are in docs/DEMO.md. Offline success alone does not
establish current live detection accuracy or no-writes behavior.
