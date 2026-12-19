# Contributing to Agience Origin

## Build and test

No keys or services are needed. [CLAUDE.md](CLAUDE.md) is the brief for a contributor's agent, with
where the design lives.

```bash
pip install -e '.[test]'
python -m pytest -q -n 4 src/origin/tests --ignore=src/origin/tests/test_auth_concurrency.py
```

## Contributing

Fork, branch from `main`, sign off every commit (`git commit -s`) to certify the
[DCO](https://developercertificate.org/), open a PR. Commit format: `fix:` · `feat(scope):` ·
`docs:` · `test:` · `chore:`.

**Sign the CLA.** This project is AGPL-3.0-only **or** commercially licensed
([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)), so the project must hold the right to relicense
every line it ships. The bot checks on PR open and links [`CLA.md`](CLA.md).

Dual-licensed — see [`LICENSE`](LICENSE), [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md),
[`NOTICE`](NOTICE) and [`CLA.md`](CLA.md).
