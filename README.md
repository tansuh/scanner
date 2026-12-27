# scanner

[![Tests](https://github.com/tansuh/scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/tansuh/scanner/actions/workflows/tests.yml)

Stops API keys, tokens, passwords and private keys from getting into Git. It runs as a
pre-commit hook, and again as a GitHub Action for commits that skipped the hook.

From inside the repository you want to protect:

```sh
git clone https://github.com/tansuh/scanner ~/scanner
python3 ~/scanner/secret_scanner.py install
```

One Python file, no dependencies. Needs Python 3.9+ and Git 2.31+. Tested on Linux and macOS;
Windows is not supported.

When a commit contains a secret, it is stopped:

```
$ git commit -m "Add upload"
BLOCKED  config.py:12  aws-access-key  AKIA************

1 possible secret(s) found (31 added lines scanned).
Move each real one to an environment variable or a secret manager, then stage again.
For a false positive, end the line with `# scanner: ignore`, or add it to
.secretsignore and stage that file.
```

A scan of existing commits also prints an ID for each finding:

```
$ python3 ~/scanner/secret_scanner.py history
BLOCKED  config.py:12  aws-access-key  AKIA************
         finding: 1f0c…e2:config.py:aws-access-key:12

1 possible secret(s) found (5210 added lines scanned; 3 binary files skipped).
These are already in Git history. Revoke and replace each real one: deleting the
line does not help, because anyone with the repository can still read the commit.
For a false positive, add a `value:` pattern to .secretsignore. Use the `finding:` line
only for commits that are already on a permanent branch: squashing or rebasing gives
the commit a new ID, and the entry stops matching.
```

## Pre-commit hook

`install` copies the scanner into the repository's hooks folder, as `pre-commit` and, for merges,
`pre-merge-commit`. Run it again to update. It will not overwrite a hook that is already there;
it prints the line to add instead.

Or, with the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/tansuh/scanner
    rev: v1.0.0
    hooks:
      - id: secret-scanner
```

The hook checks staged changes only. `pre-commit run --all-files` is **not** a full scan: with
nothing staged it reports `0 added lines scanned`. Use `secret_scanner.py history` instead.

## GitHub Action

```yaml
name: Secret scan
on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch: # scans the whole history

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # required
          persist-credentials: false
      - uses: tansuh/scanner@v1.0.0
```

It checks every commit in the pull request, not just the final result, because a secret that
one commit adds and the next deletes can still be read in the history. The job page lists every
finding with its file, line and commit. To stop a pull request
from merging when the scan fails, make the check required in the branch protection settings.

**If the Action finds a real secret, it has already been pushed. Revoke and replace it.**
Deleting the line is not enough.

## What it finds

- **Known formats** (regex): AWS, GitHub, GitLab, Slack, Discord, Telegram, Stripe, Shopify,
  Google API, Anthropic, OpenAI, OpenRouter, Hugging Face, Databricks, npm, PyPI, SendGrid,
  DigitalOcean, Vault and Postman keys, age and PEM private keys, JWTs, passwords in URLs, and
  `Bearer`/`Basic` headers.
- **Everything else** (entropy): random-looking values. The variable name sets how strict the
  check is. `api_key = "…"` needs little evidence; a value with an ordinary name must be long
  and very random. Git hashes, UUIDs, checksums, placeholders and identifiers are filtered out.

Lockfiles, source maps, SVGs and minified files are checked for known formats only.

## False positives

End the line with a comment:

```python
TEST_KEY = "x9Kq2LmZ8vRt4WpY"  # scanner: ignore
```

Or add a `.secretsignore` file to the root of the repository, and stage it with your change:

```
# Files. `*` also matches `/`.
path: tests/fixtures/*

# Values. A regular expression that must match the whole secret.
value: test_[a-z0-9]+

# One finding in a commit that is already on `main`. Copy this line from the scan output.
finding: <commit>:config.py:aws-access-key:12
```

An inline comment does not clear a finding in an earlier commit. In a branch that is not merged
yet, use `value:` for that. A `finding:` entry contains the commit ID, which changes when the
branch is squashed or rebased, so the entry would stop working on `main`.

Moving or renaming a file counts as adding its lines, so an old secret in it is reported again.
Merging a branch that contains a secret is blocked too, unless a `finding:` entry allows it.

## Commands

| Command | Scans |
| --- | --- |
| `secret_scanner.py staged` | staged changes |
| `secret_scanner.py range BASE HEAD` | every commit in `BASE..HEAD` |
| `secret_scanner.py history [REV]` | every commit up to `REV` (default `HEAD`) |
| `secret_scanner.py ci` | the commits of the current GitHub event |

Add `--version` to print the version. Exit status: `0` clean, `1` secrets found, `2` the scan could not run.

## Limits

- It guards against accidents, not against someone hiding a secret on purpose. A pull request
  can add its own ignore rules, so review changes to `.secretsignore`.
- It does not read commit messages, or the contents of binary and compressed files.
- It misses these passwords and tokens, unless they have a known format:
  - shorter than 8 characters, made only of letters, or containing spaces
  - without quotes in source code, or without `=` on a command line (`--password hunter2`)
  - used as a fallback: `os.getenv("P") or "hunter2"`
  - where the name and the value are apart: Kubernetes `name:`/`value:` pairs,
    `<add key="ApiKey" value="…"/>`, or secrets split over several lines
- It does not check whether a key is still active.

## Development

```sh
python3 -m unittest discover -s tests
ruff check . && ruff format --check .
```
