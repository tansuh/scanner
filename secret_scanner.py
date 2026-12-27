#!/usr/bin/env python3
"""Find leaked credentials in Git changes, using known formats and entropy.

One file, standard library only (Python 3.9+), so the same code runs as a
pre-commit hook and as a GitHub Action.

    secret_scanner.py staged            scan what is about to be committed
    secret_scanner.py range BASE HEAD   scan every commit in BASE..HEAD
    secret_scanner.py history [REV]     scan every commit reachable from REV
    secret_scanner.py ci                pick the range from the GitHub event
    secret_scanner.py install           install the pre-commit hook

Exit status: 0 = clean, 1 = secrets found, 2 = the scan could not run.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from itertools import chain
from pathlib import Path
from typing import NamedTuple

__version__ = "1.0.0"

IGNORE_FILE = ".secretsignore"


class ScanError(Exception):
    """The scan could not be completed. Never treated as a clean result."""


# --------------------------------------------------------------------------
# Detector 1: known formats
# --------------------------------------------------------------------------


class Rule(NamedTuple):
    id: str
    pattern: re.Pattern
    # Characters that are safe to print because every such secret has them.
    visible: int = 4


def _token(body: str) -> re.Pattern:
    """A token that is not the tail of a longer word."""
    return re.compile(r"(?<![A-Za-z0-9])(?:" + body + ")")


# If a pattern has a group, group 1 is the secret; otherwise the whole match is.
RULES = [
    Rule("aws-access-key", _token(r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])")),
    Rule("github-token", _token(r"gh[pour]_[A-Za-z0-9]{36,}|ghs_[\w.\-]{36,}")),
    Rule("github-fine-grained-token", _token(r"github_pat_\w{60,}")),
    Rule("gitlab-token", _token(r"gl(?:pat|rt|dt|ptt)-[\w\-]{20,}")),
    Rule("slack-token", _token(r"xox[abeoprs]-[A-Za-z0-9\-]{16,}|xapp-\d-[A-Za-z0-9\-]{16,}")),
    Rule("slack-webhook", re.compile(r"hooks\.slack\.com/services/(T\w{6,}/B\w{6,}/\w{16,})"), 0),
    Rule("stripe-key", _token(r"[sr]k_live_[A-Za-z0-9]{16,}")),
    Rule("stripe-webhook-secret", _token(r"whsec_[A-Za-z0-9]{24,}")),
    Rule("google-api-key", _token(r"AIza[\w\-]{35}(?![\w\-])")),
    Rule("anthropic-key", _token(r"sk-ant-[\w\-]{20,}")),
    Rule("openai-key", _token(r"sk-(?:proj|svcacct|admin)-[\w\-]{20,}|sk-[A-Za-z0-9]{40,}"), 3),
    Rule("openrouter-key", _token(r"sk-or-v1-[a-f0-9]{64}")),
    Rule("huggingface-token", _token(r"hf_[A-Za-z0-9]{30,}"), 3),
    Rule("npm-token", _token(r"npm_[A-Za-z0-9]{36}")),
    Rule("pypi-token", _token(r"pypi-AgEIcHlwaS5vcmc[\w\-]{50,}")),
    Rule("sendgrid-key", _token(r"SG\.[\w\-]{22}\.[\w\-]{43}"), 3),
    Rule("digitalocean-token", _token(r"do[opr]_v1_[a-f0-9]{64}")),
    Rule("shopify-token", _token(r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}")),
    Rule("databricks-token", _token(r"dapi[a-f0-9]{32}(?![A-Za-z0-9])")),
    Rule("vault-token", _token(r"hvs\.[\w\-]{24,}")),
    Rule("postman-key", _token(r"PMAK-[A-Za-z0-9\-]{32,}")),
    Rule("telegram-bot-token", _token(r"\d{8,10}:AA[\w\-]{33}(?![\w\-])"), 0),
    Rule("discord-webhook", re.compile(r"discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/(\d{17,20}/[\w\-]{60,})"), 0),
    Rule("age-secret-key", _token(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{50,}")),
    Rule("jwt", re.compile(r"(?<![\w\-])eyJ[\w\-]{10,}\.eyJ[\w\-]{10,}\.[\w\-]{16,}"), 3),
    # The lookahead skips code that only mentions the header as a constant.
    Rule(
        "private-key",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]{2,12} ){0,2}PRIVATE KEY(?: BLOCK)?-----"
            r"(?=\s*$|\\[nr]|\s*[A-Za-z0-9+/])"
        ),
        10,
    ),
]

URL_PASSWORD = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9+.\-]{1,20}://"
    r"([^\s:/@\"'`<>]{0,100}):([^\s/@\"'`<>]{3,200})@[\w\[]"
)
AUTH_HEADER = re.compile(r"(?i)\b(?:bearer|basic)\s{1,4}([A-Za-z0-9+/_.=~\-]{20,512})")


# --------------------------------------------------------------------------
# Detector 2: entropy, weighted by the name the value is assigned to
# --------------------------------------------------------------------------


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


# `name =`, `"name":`, `name: Type =`, `["name"] =`, `name("`, `"name", "`.
# Only the left-hand side is matched, so nested assignments are found too.
ASSIGNMENT = re.compile(
    r"(?<![\w.\-])-{0,2}([A-Za-z_][\w.\-]{0,80})(?:\\?[\"'`])?\]?\s{0,8}"
    r"(:\s{0,4}[\w.\[\]|<>? ]{1,40}=(?!=)|:=|=>|={1,3}|!={1,2}|:|[,(])\s{0,8}"
)
QUOTED_VALUE = re.compile(r"[A-Za-z@]{0,2}\\?([\"'`])((?:(?!\1)[^\s\\]){8,256})\\?\1")
BARE_VALUE = re.compile(r"([^\s\"'`,;(){}\[\]<>\\|&]{16,256})(?=[\s\"'`,;)}\]<>\\|&]|$)")
# In config files, a bare word after `=` or `:` is a literal, not code.
CONFIG_VALUE = re.compile(r"([^\s\"'`]{8,256})(?=\s|$)")
# With an uninformative name, only token-like text is worth measuring.
TOKEN_VALUE = re.compile(r"([A-Za-z0-9+/_=\-]{24,100})(?=[\s\"'`,;)}\]<>\\|&]|$)")
LONE_STRING = re.compile(r"([\"'`])([A-Za-z0-9+/_=\-]{24,100})\1")

# Shapes without an assignment operator, or with the assignment inside a string.
XML_ELEMENT = re.compile(r"<([A-Za-z_][\w.:\-]{0,80})(?:\s[^<>]{0,200})?>([^\s<>{][^\s<>]{7,255})</")
QUOTED_TEXT = re.compile(r"([\"'`])[^\"'`]{12,1000}\1")
CONNECTION_PASSWORD = re.compile(
    r"(?i)(?<=[;\"'`])\s{0,2}(password|pwd)\s{0,2}=\s{0,2}([^\s;\"'`<>]{8,256})(?=[;\"'`])"
)
NETRC = re.compile(r"(?:^|\s)(password)\s{1,8}(\S{8,256})(?=\s|$)")
NETRC_FILE = re.compile(r"(?:^|/)[._]netrc$")

PASSWORD_NAME = re.compile(
    r"passw(?:or)?d|passphrase|pwd|"
    r"(?:^|[_.\-]|db|sql|smtp|mail|ftp|user|root|admin)pass$"  # but not `bypass`
)
SECRET_NAME = re.compile(
    r"secret|token(?!iz)|credential|"
    r"(?:api|auth|access|private|encryption|signing|account|master|service)[_.\-]?key"
)
WEAK_NAME = re.compile(r"key|auth")
# `token_url` or `secretName` describes a secret, it does not hold one.
BENIGN_NAME = re.compile(
    r"(?:name|id|ids|url|uri|path|file|type|count|limit|length|size|field|label|"
    r"hash|sha|sha1|sha256|digest|checksum|expiry|tokens)$|public|"
    r"(?:render|first|second|last|multi|single)[_.\-]?pass$"  # a step, not a password
)

CONFIG_FILE = re.compile(
    r"(?:^|/)(?:[^/]*\.env(?:rc|[.\-_][^/]*)?|\.(?:npmrc|pypirc|netrc)|Dockerfile[^/]*|"
    r"[^/]*\.(?:ini|cfg|conf|config|properties|ya?ml|toml|tfvars|sh|bash|zsh|bat|cmd)|[^/.]+)$",
    re.I,
)
# Generated files full of hashes. Known formats are still checked in them.
NO_ENTROPY_FILE = re.compile(
    r"(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|go\.sum|"
    r"packages\.lock\.json|gradle\.lockfile|[^/]*\.(?:lock|lockb|map|svg|min\.js|min\.css))$",
    re.I,
)


# --------------------------------------------------------------------------
# False-positive filters
# --------------------------------------------------------------------------

INLINE_IGNORE = re.compile(r"(?:#|//|/\*|<!--|--|;)\s*scanner:\s*ignore\s*(?:\*/\}?|-->)?\s*$", re.I)
PLACEHOLDER = re.compile(r"example|placeholder|redacted|change[_\-]?me|your[_\-]|x{4}|\*{4}|\.{3}|^<.*>$", re.I)
GENERIC_PLACEHOLDER = re.compile(
    r"dummy|fake|sample|replace[_\-]?(?:me|this|with)|insert[_\-]|todo|"
    r"\$\{|\$\(|\{\{|#\{|%\(|<%|\{\w*\}|^\$\w+$|^%\w+%$|^\w+://|"
    r"\[(?:A-Z|0-9|\^|\\w)",  # regular expressions
    re.I,
)
SEQUENCE = re.compile(r"abcdefgh|01234567|12345678", re.I)
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
HEX_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}", re.I)
# Hashes that are meant to be public, recognised by the label before them.
HASH_LABEL = re.compile(r"checksum|integrity|digest|fingerprint|hash|(?<![a-z])(?:etag|sha\d|md5)", re.I)
INTEGRITY = re.compile(r"sha(?:1|256|384|512)[-:]", re.I)
DEV_PASSWORDS = {"password", "passwd", "pass", "pwd", "secret", "postgres", "root", "admin", "test", "guest"}


def looks_like_words(s: str) -> bool:
    """True for identifiers such as `user_access_token_v2` or `getUserById`.

    Raw entropy does not separate these from random strings of the same length.
    Random strings switch between letters and digits often, and their runs of
    same-case letters are short.
    """
    switches = len(re.findall(r"(?=[A-Za-z][0-9]|[0-9][A-Za-z])", s))
    runs = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", s)
    if not runs:
        return False
    average_run = sum(map(len, runs)) / len(runs)
    return switches <= max(1, len(s) // 12) and average_run >= 2.5


def classify(name: str) -> str:
    """How strongly a variable name suggests that its value is a secret."""
    name = name.lower()
    if BENIGN_NAME.search(name):
        return "none"
    if PASSWORD_NAME.search(name):
        return "password"
    if SECRET_NAME.search(name):
        return "secret"
    return "weak" if WEAK_NAME.search(name) else "none"


def is_suspicious(value: str, strength: str) -> bool:
    """Decide whether a value with no known format is probably a secret."""
    if PLACEHOLDER.search(value) or GENERIC_PLACEHOLDER.search(value):
        return False
    has_letter = re.search(r"[A-Za-z]", value)
    has_digit = re.search(r"[0-9]", value)
    if not has_letter:
        return False
    if strength == "password" and "/" not in value:
        # People choose passwords, so they are allowed to look like words.
        return bool(has_digit or re.search(r"[!@#$%^&*+?]", value)) and entropy(value) >= 2.5
    if INTEGRITY.match(value) or SEQUENCE.search(value) or looks_like_words(value):
        return False
    if strength in ("password", "secret"):
        return len(value) >= 12 and entropy(value) >= 3.0
    if UUID.fullmatch(value) or HEX_HASH.fullmatch(value):
        return False
    if strength == "weak":
        return len(value) >= 20 and bool(has_digit) and entropy(value) >= 3.5
    return (
        24 <= len(value) <= 100
        and re.fullmatch(r"[A-Za-z0-9+/_=\-]+", value) is not None
        and bool(has_digit)
        and re.search(r"[a-z]", value) is not None
        and re.search(r"[A-Z]", value) is not None
        and entropy(value) >= 4.2
    )


# --------------------------------------------------------------------------
# Scanning a line
# --------------------------------------------------------------------------


class Match(NamedTuple):
    rule: str
    secret: str
    start: int
    end: int
    visible: int = 0

    @property
    def masked(self) -> str:
        # Fixed width: the length of a password is a hint too.
        return self.secret[: self.visible] + "*" * 12


def _known_formats(line: str) -> Iterator[Match]:
    for rule in RULES:
        for m in rule.pattern.finditer(line):
            group = 1 if rule.pattern.groups else 0
            secret = m.group(group)
            if rule.id != "private-key" and (PLACEHOLDER.search(secret) or entropy(secret) < 2.5):
                continue
            yield Match(rule.id, secret, m.start(group), m.end(group), rule.visible)
    for m in URL_PASSWORD.finditer(line):
        user, password = m.groups()
        if (
            password.lower() not in DEV_PASSWORDS
            and password != user
            and not password.startswith("$")
            and not PLACEHOLDER.search(password)
            and not GENERIC_PLACEHOLDER.search(password)
        ):
            yield Match("url-password", password, m.start(2), m.end(2))
    for m in AUTH_HEADER.finditer(line):
        if is_suspicious(m.group(1), "secret"):
            yield Match("auth-header", m.group(1), m.start(1), m.end(1))


def _high_entropy(line: str, path: str) -> Iterator[Match]:
    is_config = CONFIG_FILE.search(path) is not None
    for m in ASSIGNMENT.finditer(line):
        name, operator = m.groups()
        strength = classify(name)
        is_call = operator in ("(", ",")
        value = QUOTED_VALUE.match(line, m.end()) if strength != "none" else None
        if value:
            start, end = value.span(2)
        elif is_call:
            continue
        else:
            if strength == "none":  # quoted strings are covered by LONE_STRING
                pattern = TOKEN_VALUE
            else:
                pattern = CONFIG_VALUE if is_config else BARE_VALUE
                if strength == "password" and not is_config:
                    strength = "secret"  # in code, a bare word is usually a variable
            value = pattern.match(line, m.end())
            if not value:
                continue
            start, end = value.span(1)
        text = line[start:end].rstrip(",;")
        if strength == "password" and is_call:
            strength = "secret"
        if strength == "none" and HASH_LABEL.search(name):
            continue
        if is_suspicious(text, strength):
            rule = "high-entropy-string" if strength == "none" else "secret-assignment"
            yield Match(rule, text, start, start + len(text))
    named = [XML_ELEMENT.finditer(line)]
    named += [CONNECTION_PASSWORD.finditer(line, *text.span()) for text in QUOTED_TEXT.finditer(line) if ";" in text[0]]
    if NETRC_FILE.search(path):
        named.append(NETRC.finditer(line))
    for m in chain.from_iterable(named):
        strength = classify(m.group(1))
        if strength != "none" and is_suspicious(m.group(2), strength):
            yield Match("secret-assignment", m.group(2), m.start(2), m.end(2))
    for m in LONE_STRING.finditer(line):
        if HASH_LABEL.search(line, max(0, m.start() - 40), m.start()):
            continue
        if is_suspicious(m.group(2), "none"):
            yield Match("high-entropy-string", m.group(2), m.start(2), m.end(2))


def scan_line(line: str, path: str = "") -> list[Match]:
    """Return the secrets in one line. Overlapping matches are reported once."""
    if INLINE_IGNORE.search(line):
        return []
    kept: list[Match] = []  # sorted, and never overlapping
    starts: list[int] = []

    def add(matches: Iterable[Match]) -> None:
        for m in matches:
            i = bisect_left(starts, m.end)  # kept[:i] start before m ends
            if i == 0 or kept[i - 1].end <= m.start:
                kept.insert(i, m)
                starts.insert(i, m.start)

    add(_known_formats(line))
    if not NO_ENTROPY_FILE.search(path):
        add(_high_entropy(line, path))
    return kept


# --------------------------------------------------------------------------
# Reading changes from Git
# --------------------------------------------------------------------------


class AddedLine(NamedTuple):
    commit: str | None
    path: str
    number: int
    text: str


@dataclass
class Coverage:
    """What a scan looked at, so that "no secrets found" cannot mean "nothing scanned"."""

    lines: int = 0
    binary_files: int = 0
    ignored_files: set[tuple[str | None, str]] = field(default_factory=set)
    ignored_findings: int = 0

    def __str__(self) -> str:
        def count(n: int, noun: str) -> str:
            return f"{n} {noun}" + ("" if n == 1 else "s")

        parts = [count(self.lines, "added line") + " scanned"]
        if self.binary_files:
            parts.append(count(self.binary_files, "binary file") + " skipped")
        ignored = [(len(self.ignored_files), "file"), (self.ignored_findings, "finding")]
        if any(n for n, _ in ignored):
            parts.append(f"ignored by {IGNORE_FILE}: " + ", ".join(count(n, noun) for n, noun in ignored if n))
        return "; ".join(parts)


# `git replace` can make a commit look like another one, but only in one clone.
GIT = ["git", "--no-replace-objects"]


def git_bytes(*args: str) -> bytes:
    result = subprocess.run([*GIT, *args], capture_output=True)
    if result.returncode:
        raise ScanError(result.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return result.stdout


def git(*args: str) -> str:
    return os.fsdecode(git_bytes(*args)).rstrip("\n")


def resolve(rev: str) -> str:
    try:
        return git("rev-parse", "--verify", "--quiet", "--end-of-options", rev + "^{commit}")
    except ScanError:
        raise ScanError(f"commit {rev!r} is not in this clone") from None


# Every option that a user's Git config could use to change the diff format is
# set here. --text makes .gitattributes unable to hide a file from the scan.
# One line of context, not zero: with zero, Git writes corrupt hunk sizes
# (2**64 - 1) for merges that only delete lines.
DIFF_OPTIONS = [
    "--patch", "--unified=1", "--text", "--no-color", "--no-ext-diff", "--no-textconv",
    "--no-renames", "--no-relative", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/",
]  # fmt: skip


def staged_lines(coverage: Coverage) -> Iterator[AddedLine]:
    return _run_diff(coverage, ["diff", "--cached", *DIFF_OPTIONS])


def commit_lines(coverage: Coverage, *revisions: str) -> Iterator[AddedLine]:
    """Added lines of every commit, not of the net diff.

    A secret that one commit adds and the next removes is still in history.
    For merges, `-c` shows what the merge itself added, not what it brought in.
    """
    return _run_diff(
        coverage,
        ["-c", "log.showRoot=true", "log", "--reverse", "--format=commit %H",
         "--no-show-signature", "-c", *DIFF_OPTIONS, *revisions, "--"],
    )  # fmt: skip


def _run_diff(coverage: Coverage, args: list[str]) -> Iterator[AddedLine]:
    command = [*GIT, "-c", "core.quotePath=false", *args]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
        assert process.stdout
        yield from parse_diff(process.stdout, coverage)
    if process.returncode:
        raise ScanError(f"git exited with status {process.returncode}")


HUNK = re.compile(rb"^(@@+) ((?:-\d+(?:,\d+)? )+)\+(\d+)(?:,(\d+))? @@+")


def _is_utf16(content: bytes) -> bool:
    """Mostly ASCII text in UTF-16: NULs fill every other byte, on one side only.

    Needed when the byte-order mark in line 1 is not part of the diff.
    """
    even, odd = content[::2].count(0), content[1::2].count(0)
    return min(even, odd) == 0 and max(even, odd) * 3 >= len(content)


def _decode_line(content: bytes, utf16: bool) -> str | None:
    """Return the text of a line, or None if it can only come from a binary file."""
    if utf16 or _is_utf16(content):
        content = content.replace(b"\0", b"")
    elif b"\0" in content:
        return None
    return content.decode("utf-8", "replace")


def parse_diff(stream: Iterable[bytes], coverage: Coverage | None = None) -> Iterator[AddedLine]:
    """Yield added lines from a Git patch, including combined (merge) patches.

    Hunk sizes are tracked, so that file content which imitates a diff header
    (an added line `++ b/x` shows as `+++ b/x`) is not mistaken for one.
    If the sizes do not add up, the scan fails instead of skipping the rest.
    """
    coverage = coverage or Coverage()
    commit: str | None = None
    path = ""
    binary = utf16 = False
    old: list[int] = []  # lines left in the hunk, for each parent
    new = number = 0

    for raw in stream:
        raw = raw[:-1] if raw.endswith(b"\n") else raw

        if new or any(old):
            if raw.startswith(b"\\"):  # "\ No newline at end of file"
                continue
            if raw[:1] not in (b"+", b"-", b" ", b""):
                raise ScanError(f"could not parse the diff of {path!r} in commit {commit}")
            width = len(old)
            marks, content = raw[:width].ljust(width), raw[width:]
            if b"-" in marks:
                old = [n - (c == ord("-")) for n, c in zip(old, marks)]
                continue
            old = [n - (c == ord(" ")) for n, c in zip(old, marks)]
            new -= 1
            number += 1
            if number == 1 and content[:2] in (b"\xff\xfe", b"\xfe\xff"):
                utf16 = True  # e.g. a .env file written by PowerShell
            if marks != b"+" * width:  # already present in a parent
                continue
            if binary:
                continue
            text = _decode_line(content, utf16)
            if text is None:
                binary = True
                coverage.binary_files += 1
            else:
                yield AddedLine(commit, path, number, text)
            continue

        hunk = HUNK.match(raw)
        if hunk:
            sizes = re.findall(rb"-\d+(?:,(\d+))?", hunk[2])
            old = [int(size) if size else 1 for size in sizes]
            new = int(hunk[4]) if hunk[4] else 1
            number = int(hunk[3]) - 1
        elif raw.startswith(b"commit "):
            commit = raw[7:].decode()
        elif raw.startswith(b"diff --"):
            path, binary, utf16 = "", False, False
        elif raw.startswith(b"+++ "):
            path = _decode_path(raw[4:])

    if new or any(old):
        raise ScanError(f"the diff ended inside {path!r}")


def _decode_path(raw: bytes) -> str:
    raw = raw.rstrip(b"\t")  # Git adds a tab after names that contain spaces
    if raw.startswith(b'"'):
        escapes = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"a": b"\a", b"b": b"\b", b"f": b"\f", b"v": b"\v"}
        raw = re.sub(
            rb"\\([0-7]{3}|.)",
            lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else escapes.get(m[1], m[1]),
            raw[1:-1],
        )
    return raw[2:].decode("utf-8", "replace")


# --------------------------------------------------------------------------
# Allowlist
# --------------------------------------------------------------------------


@dataclass
class Allowlist:
    """Entries of the .secretsignore file, one `kind: value` per line."""

    paths: list[str] = field(default_factory=list)
    values: list[re.Pattern] = field(default_factory=list)
    findings: set[str] = field(default_factory=set)

    @classmethod
    def parse(cls, content: bytes) -> Allowlist:
        allow = cls()
        for number, line in enumerate(content.decode("utf-8-sig").splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, _, value = (part.strip() for part in line.partition(":"))
            where = f"{IGNORE_FILE}:{number}"
            if not value:
                raise ScanError(f"{where}: expected `path:`, `value:` or `finding:` and a value")
            if kind == "path":
                allow.paths.append(value)
            elif kind == "value":
                try:
                    allow.values.append(re.compile(value))
                except re.error as e:
                    raise ScanError(f"{where}: invalid regular expression: {e}") from None
            elif kind == "finding":
                allow.findings.add(value)
            else:
                raise ScanError(f"{where}: unknown entry {kind!r}")
        return allow

    @classmethod
    def load(cls, root: Path) -> Allowlist:
        file = root / IGNORE_FILE
        return cls.parse(file.read_bytes() if file.exists() else b"")

    @classmethod
    def load_staged(cls, root: Path) -> Allowlist:
        """Read the version being committed, because that is the one CI will use."""
        is_staged = git("ls-files", "--", f":/{IGNORE_FILE}")
        if not is_staged and (root / IGNORE_FILE).exists():
            print(f"secret-scanner: note: {IGNORE_FILE} is not staged, so it is not used")
        elif git("diff", "--name-only", "--", f":/{IGNORE_FILE}"):
            print(f"secret-scanner: note: {IGNORE_FILE} has unstaged changes, which are not used")
        return cls.parse(git_bytes("cat-file", "blob", f":{IGNORE_FILE}") if is_staged else b"")

    def allows_path(self, path: str) -> bool:
        return any(fnmatchcase(path, pattern) for pattern in self.paths)

    def allows_value(self, secret: str) -> bool:
        return any(pattern.fullmatch(secret) for pattern in self.values)


# --------------------------------------------------------------------------
# Scanning and reporting
# --------------------------------------------------------------------------


@dataclass
class Finding:
    line: AddedLine
    match: Match

    @property
    def id(self) -> str | None:
        """Names a finding in a commit. Contains nothing derived from the secret."""
        if self.line.commit is None:
            return None
        return f"{self.line.commit}:{self.line.path}:{self.match.rule}:{self.line.number}"


def scan(lines: Iterable[AddedLine], allow: Allowlist, coverage: Coverage) -> list[Finding]:
    findings = []
    seen = set()
    for line in lines:
        if allow.allows_path(line.path):
            coverage.ignored_files.add((line.commit, line.path))
            continue
        coverage.lines += 1
        for match in scan_line(line.text, line.path):
            if allow.allows_value(match.secret):
                coverage.ignored_findings += 1
                continue
            finding = Finding(line, match)
            # In history, report a secret where it first appeared in the file.
            # Private keys all share one header, so its text does not identify a key.
            once = line.commit and match.rule != "private-key"
            key = (line.path, match.rule, match.secret, None if once else (line.commit, line.number))
            if key in seen:
                continue
            seen.add(key)
            if finding.id in allow.findings:
                coverage.ignored_findings += 1
            else:
                findings.append(finding)
    return findings


def _heads_being_merged() -> list[str]:
    """Git names them in the environment of pre-merge-commit, and in MERGE_HEAD for pre-commit."""
    heads = [name[len("GITHEAD_") :] for name in os.environ if name.startswith("GITHEAD_")]
    merge_head = Path(git("rev-parse", "--git-path", "MERGE_HEAD"))
    if merge_head.exists():
        heads += merge_head.read_text().split()
    return [resolve(head) for head in heads]


def _identity(finding: Finding) -> tuple:
    # Private keys all share one header, so the line number has to tell them apart.
    number = finding.line.number if finding.match.rule == "private-key" else None
    return (finding.line.path, finding.match.rule, finding.match.secret, number)


def drop_allowed_in_merge(findings: list[Finding], allow: Allowlist, coverage: Coverage) -> list[Finding]:
    """Apply `finding:` entries to a merge, whose staged lines do not name the commit they came from."""
    if not findings or not allow.findings:
        return findings
    heads = _heads_being_merged()
    if not heads:
        return findings
    # Compare against every incoming finding, so leave the `finding:` entries out.
    others = Allowlist(paths=allow.paths, values=allow.values)
    incoming = scan(commit_lines(Coverage(), *heads, "^" + resolve("HEAD")), others, Coverage())
    allowed = {_identity(f) for f in incoming if f.id in allow.findings}
    # Two private keys can look the same here. If one of them is not allowed, block.
    allowed -= {_identity(f) for f in incoming if f.id not in allow.findings}
    kept = [f for f in findings if _identity(f) not in allowed]
    coverage.ignored_findings += len(findings) - len(kept)
    return kept


def printable(s: str) -> str:
    """File names may contain control characters; do not send them to a terminal."""
    return "".join(c if c.isprintable() else "?" for c in s)


def _annotation(finding: Finding) -> str:
    def escape(s: str) -> str:
        for char in "%\r\n:,":
            s = s.replace(char, f"%{ord(char):02X}")
        return s

    message = f"Possible secret ({finding.match.rule}) in commit {(finding.line.commit or '')[:12]}"
    return f"::error file={escape(finding.line.path)},line={finding.line.number},title=Secret found::{escape(message)}"


def blocked_label() -> str:
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
        return "\033[1;31mBLOCKED\033[0m"
    return "BLOCKED"


def write_summary(file: str, findings: list[Finding], coverage: Coverage) -> None:
    """Add a table to the GitHub job page. Annotations can point at lines that no longer exist."""

    def escape(s: str) -> str:
        return re.sub(r"([^\w\s/-]|_)", r"\\\1", printable(s))

    with open(file, "a", encoding="utf-8") as out:
        out.write(f"### Secret scan: {len(findings)} possible secret(s)\n\n{coverage}\n\n")
        if findings:
            out.write("| File | Line | Rule | Commit |\n| --- | --- | --- | --- |\n")
        for f in findings:
            commit = (f.line.commit or "")[:12]
            out.write(f"| {escape(f.line.path)} | {f.line.number} | {f.match.rule} | {commit} |\n")
        if findings:
            out.write("\nRevoke and replace each real secret. Deleting the line is not enough.\n")


def report(findings: list[Finding], coverage: Coverage, annotate: bool) -> int:
    if not findings:
        print(f"secret-scanner: no secrets found ({coverage})")
        return 0
    for f in findings:
        place = f"{printable(f.line.path)}:{f.line.number}"
        print(f"{blocked_label()}  {place}  {f.match.rule}  {printable(f.match.masked)}")
        if f.id:
            print(f"         finding: {printable(f.id)}")
        if annotate:
            print(_annotation(f))
    print(f"\n{len(findings)} possible secret(s) found ({coverage}).")
    if findings[0].line.commit:
        print(
            "These are already in Git history. Revoke and replace each real one: deleting the\n"
            "line does not help, because anyone with the repository can still read the commit.\n"
            f"For a false positive, add a `value:` pattern to {IGNORE_FILE}. Use the `finding:` line\n"
            "only for commits that are already on a permanent branch: squashing or rebasing gives\n"
            "the commit a new ID, and the entry stops matching."
        )
    else:
        print(
            "Move each real one to an environment variable or a secret manager, then stage again.\n"
            f"For a false positive, end the line with `# scanner: ignore`, or add it to\n"
            f"{IGNORE_FILE} and stage that file."
        )
    return 1


# --------------------------------------------------------------------------
# GitHub Actions
# --------------------------------------------------------------------------


def _has_commit(rev: str) -> bool:
    try:
        resolve(rev)
        return True
    except ScanError:
        return False


def ci_revisions(event_name: str, event: dict) -> list[str]:
    """Choose the `git log` revisions to scan for a GitHub event."""
    if git("rev-parse", "--is-shallow-repository") == "true":
        raise ScanError("this is a shallow clone; set `fetch-depth: 0` on actions/checkout")

    if event_name in ("pull_request", "pull_request_target"):
        pull = event["pull_request"]
        return [resolve(pull["head"]["sha"]), "^" + resolve(pull["base"]["sha"])]
    if event_name == "merge_group":
        group = event["merge_group"]
        return [resolve(group["head_sha"]), "^" + resolve(group["base_sha"])]
    if event_name == "push":
        if event.get("deleted"):
            return []
        head = resolve(event["after"])
        before = event["before"]
        if before.strip("0") and _has_commit(before):
            return [head, "^" + resolve(before)]
        # A new branch or tag, or a force push whose old commit is gone.
        default = event["repository"]["default_branch"]
        remote = f"refs/remotes/origin/{default}"
        if event["ref"] != f"refs/heads/{default}" and _has_commit(remote):
            return [head, "^" + resolve(remote)]
        return [head]
    return [resolve("HEAD")]  # manual and scheduled runs scan everything


def ci_lines(coverage: Coverage) -> Iterator[AddedLine]:
    try:
        event_name = os.environ["GITHUB_EVENT_NAME"]
        event_path = os.environ["GITHUB_EVENT_PATH"]
    except KeyError as e:
        raise ScanError(f"`ci` must run in GitHub Actions; {e} is not set") from None
    try:
        event = json.loads(Path(event_path).read_text("utf-8"))
    except ValueError as e:
        raise ScanError(f"the event payload is not valid JSON: {e}") from None
    try:
        revisions = ci_revisions(event_name, event)
    except KeyError as e:
        raise ScanError(f"the {event_name} event has no {e} field") from None
    except (AttributeError, TypeError):
        raise ScanError(f"the {event_name} event payload does not have the expected structure") from None
    return commit_lines(coverage, *revisions) if revisions else iter(())


# --------------------------------------------------------------------------
# Hook installation
# --------------------------------------------------------------------------

HOOK_MARKER = "# installed by secret-scanner"
HOOK = f"""#!/bin/sh
{HOOK_MARKER}
exec python3 -I "$(dirname "$0")/secret_scanner.py" staged
"""
# Git runs `pre-merge-commit`, not `pre-commit`, for a merge without conflicts.
HOOK_NAMES = ("pre-commit", "pre-merge-commit")


def install(root: Path) -> int:
    hooks = (Path.cwd() / git("rev-parse", "--git-path", "hooks")).resolve()
    git_dir = (Path.cwd() / git("rev-parse", "--git-common-dir")).resolve()
    if root.resolve() not in hooks.parents and git_dir not in hooks.parents:
        raise ScanError(f"core.hooksPath is shared with other repositories ({hooks}); not changing it")
    targets = [hooks / name for name in HOOK_NAMES]
    for hook in targets:
        if hook.is_symlink() or (hook.exists() and HOOK_MARKER not in hook.read_text(errors="replace")):
            raise ScanError(
                f"{hook} already exists, so nothing was installed.\n"
                f"Add this line to both {' and '.join(HOOK_NAMES)} yourself:\n"
                f'  python3 -I "{Path(__file__).resolve()}" staged || exit 1'
            )
    hooks.mkdir(parents=True, exist_ok=True)
    # A copy, so the hook keeps working if this checkout moves or is deleted.
    copy = hooks / "secret_scanner.py"
    if copy != Path(__file__).resolve():
        shutil.copyfile(__file__, copy)
    for hook in targets:
        hook.write_bytes(HOOK.encode())  # bytes: Windows must not turn \n into \r\n
        hook.chmod(0o755)
        print(f"Installed {hook}")
    return 0


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secret_scanner.py", description="Find secrets in Git changes.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("staged", help="scan staged changes")
    range_parser = commands.add_parser("range", help="scan every commit in BASE..HEAD")
    range_parser.add_argument("base")
    range_parser.add_argument("head")
    history = commands.add_parser("history", help="scan every commit reachable from REV")
    history.add_argument("rev", nargs="?", default="HEAD")
    commands.add_parser("ci", help="scan the commits of the current GitHub event")
    commands.add_parser("install", help="install the pre-commit hook in this repository")
    args = parser.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        root = Path(git("rev-parse", "--show-toplevel"))
        if args.command == "install":
            return install(root)
        allow = Allowlist.load_staged(root) if args.command == "staged" else Allowlist.load(root)
        coverage = Coverage()
        if args.command == "staged":
            lines = staged_lines(coverage)
        elif args.command == "range":
            lines = commit_lines(coverage, resolve(args.head), "^" + resolve(args.base))
        elif args.command == "history":
            lines = commit_lines(coverage, resolve(args.rev))
        else:
            lines = ci_lines(coverage)
        findings = scan(lines, allow, coverage)
        if args.command == "staged":
            findings = drop_allowed_in_merge(findings, allow, coverage)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if args.command == "ci" and summary:
            write_summary(summary, findings, coverage)
        return report(findings, coverage, annotate=args.command == "ci")
    except (ScanError, OSError, ValueError) as e:
        print(f"secret-scanner: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
