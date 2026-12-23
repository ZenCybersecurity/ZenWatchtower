# Contributing to ZenWatchtower

[Project overview](README.md) · [Git handoff](docs/REPOSITORY.md) · [Service map](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

## Set up a development copy

Use a disposable Linux checkout with Python 3.12, Git, Bash, GNU coreutils and PowerShell 7.5 or later. Allow a temporary Unix socket and loopback TCP port 18080 for the integration fixtures. Keep live appliance data and credentials off the development machine.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.lock
.venv/bin/python -m pip check
.venv/bin/python tools/manifest.py
bash bin/test-local
```

[bin/test-local](bin/test-local) checks PowerShell and the file manifest, runs the Python suite, then runs the demo in a temporary directory. A missing prerequisite or failed assertion stops the run. An explicit skip summary at the end returns code 2 and requires a repeat on a suitable host. Use `WT_TEST_PYTHON` to point to a different locked environment. The [validation notes](docs/05-VALIDATION.md) and [original test log](docs/test-results.txt) describe the source release.

## Find the right test

| Test module | Area |
| --- | --- |
| [test_box.py](tests/test_box.py) | Rules, baseline behaviour, deduplication, case lifecycle and review constraints |
| [test_direct.py](tests/test_direct.py) | Scoped Microsoft requests, plans, local transport, migration and Sentinel |
| [test_powershell.py](tests/test_powershell.py) | Authentication and HTTP transport against a synthetic handler |
| [test_handoff.py](tests/test_handoff.py) | Discovery through collection and model review using a loopback fixture |
| [test_management.py](tests/test_management.py) | Portal access, settings, archive readback, firewall and Jira |

For a focused run during an edit, before refreshing the manifest, use the test filename as a discovery pattern.

```bash
.venv/bin/python -B -m unittest discover -s tests -p 'test_direct.py' -v
```

## Change a component

- **New data source.** Start from the [adapter example](examples/custom_source.py) and [connector checklist](docs/04-OPERATIONS.md#adding-a-connector). Document the minimum permission, identity owner, endpoint, time units, stable event key and paging limits. Test empty, duplicate, delayed, denied and incomplete windows. Verify that a failed read cannot commit a partial cursor.
- **New rule.** Include a normal case, threshold boundary, positive case and repeated observation. Document the priority, assumptions, retention implications and known false positives in [the rule guide](docs/03-DESIGN.md).
- **Review role.** Check [the stage map](docs/AI-REVIEW.md), prompt, allowed lookups, evidence validation and revision changes. Test an oversized input, an unsupported evidence ID and an unavailable engine.
- **Web or integration change.** Test viewer and administrator permissions, origin and request-token checks, write-only secrets, destination changes and ambiguous responses.
- **Dependency change.** Explain the change to [direct dependencies](requirements.in), regenerate [the hashed lock](requirements.lock) using the team's approved tooling and verify binary availability on the target architecture. Record any new model or image provenance requirements.

## Prepare a commit

Stage only the files you intend to change. Review the staged diff and all untracked files. [The manifest helper](tools/manifest.py) reads paths from Git and hashes their working-tree contents. It excludes the manifest itself. It refuses to refresh while other tracked edits are unstaged.

```bash
git status --short
git diff --cached --stat
.venv/bin/python tools/manifest.py --write
git add SHA256SUMS
git diff --cached --check
.venv/bin/python tools/manifest.py
bash bin/test-local
```

Review the final staged diff, including the checksum changes. Describe the affected component, operator impact, test results, skips and recovery steps in the pull request. Never paste production logs or site profiles. Follow [private reporting guidance](SECURITY.md) for security issues.
