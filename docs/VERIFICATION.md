# Verification record

## Recorded lab run on 28 November 2026

The integrated development record reports 381 passed and 10 skipped on Windows
with Python 3.13, and 385 passed with 6 skipped in each Linux container using
Python 3.10 and 3.12. These are the team's recorded results, not a new run during
submission preparation. No remote CI outcome is asserted.

The run covered all six SSH targets, password and key login, elevated sudo reads,
planted key, cron and service weaknesses, script apply and rollback with identical
file metadata, automatic apply and rescan, and no-writes certificate pass and fail
cases. It also covered live-versus-snapshot comparison, a clean-copy demo rehearsal
and offline report browser checks. Repeatable commands are in DEMO.md.

The user manual's individual commands were checked against a temporary lab copy.
Its final printed sequence was not replayed in a single pass. Interactive Docker
commands were exercised through a pseudo-terminal.

## Submission evaluation

The current local test output is saved in ../deliverable_docs/evaluation-tests.txt.
Offline timing samples and detected paths are in ../deliverable_docs/evaluation.json,
which records the source revision and environment. The analysis PDF explains the
method and limitations. These runs replay committed target snapshots and do not
perform a new live SSH scan.

A full live rerun was unavailable during submission preparation because Docker
was not installed in that environment. No production accuracy, exhaustive
filesystem verification or universal rollback guarantee is claimed.
