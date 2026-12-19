# Agent brief: agience-origin

Read this before changing anything here. [CONTRIBUTING.md](CONTRIBUTING.md) is the same guide for
people.

## What this repository is

Origin is the identity and authority service, the OIDC issuer: it mints and verifies tokens,
publishes the keys peers check signatures against, and owns the passkey, one-time-code and
account-setup flows. [README.md](README.md) says how to run it; `.env.example` names its settings.

## Run the tests

No keys, accounts or services are needed: the tests make their own.

```bash
python -m venv .venv && . .venv/bin/activate    # Windows: py -m venv .venv; .venv\Scripts\activate
pip install -e '.[test]'
python -m pytest -q -n 4 src/origin/tests --ignore=src/origin/tests/test_auth_concurrency.py
```

The suite is long, so it runs on four workers. `test_auth_concurrency.py` is timing-bound and runs
alone: `python -m pytest -q src/origin/tests/test_auth_concurrency.py`. Some tests check Origin
against Mantle's and Crystal's code; they skip unless `agience-mantle` and `agience-crystal` are
installed beside it.

## Where the design lives

The specification is in [agience-pharos](https://github.com/Agience/agience-pharos):

- `design/authority-service.md`: what Origin decides, and how peers check it.
- `features/transport-bound-auth.md`: how a caller proves who it is.
- `design/ownership-from-containment.md`: who may read and write what.
- `design/architecture.md` and `design/components.md`: what each part of Agience is for.

A change that disagrees with the design changes the design document in the same pull request, or
says why the design is wrong.

## Rules for a change

- A fix comes with a test that fails before it and passes after. A change to how a token, a key
  or a grant is checked adds a test that a forged or expired one is refused.
- Prefer removing or generalizing the code that failed over adding a special case for one input.
- Docstrings and comments say what the code does now, not how it got there.
- Plain language and short sentences, in code, docs and commit messages.
- No secrets, keys, tokens, email addresses, host names or personal data in code, tests, fixtures
  or logs. Tests use generated keys and made-up names.
- Sign off each commit (`git commit -s`) for the [DCO](https://developercertificate.org/), and sign
  the CLA ([CLA.md](CLA.md)): the project is dual-licensed.
