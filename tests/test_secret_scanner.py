"""Fake secrets are built from pieces so that no scanner flags this file."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "secret_scanner.py"
sys.path.insert(0, str(SCRIPT.parent))

import secret_scanner as s  # noqa: E402

R = "x9Kq2LmZ8vRt4WpYb7Nc3HdJ6sFg5TaQe1UoXi0P"  # scanner: ignore
HEX = "3f9a1c7e5b2d8046a1f3c9e7d5b20846"  # scanner: ignore
AWS = "AKIA" + "Q3EGRZ7XWM2LK9TB"
GITHUB = "ghp" + "_" + R[:36]


def rules(line, path="app.py"):
    return [m.rule for m in s.scan_line(line, path)]


class KnownFormats(unittest.TestCase):
    def test_each_format(self):
        cases = {
            "aws-access-key": AWS,
            "github-token": GITHUB,
            "github-fine-grained-token": "github" + "_pat_" + (R + R)[:70],
            "gitlab-token": "glpat" + "-" + R[:20],
            "stripe-webhook-secret": "whsec" + "_" + R[:32],
            "vault-token": "hvs" + "." + R[:24],
            "openrouter-key": "sk-" + "or-v1-" + HEX + HEX[::-1],
            "databricks-token": "dapi" + HEX,
            "telegram-bot-token": "110201543" + ":AA" + R[:33],
            "discord-webhook": "https://discord" + ".com/api/webhooks/123456789012345678/" + (R + R)[:68],
            "postman-key": "PMAK" + "-" + HEX[:24] + "-" + (HEX + HEX)[:34],
            "age-secret-key": "AGE-SECRET" + "-KEY-1" + (R + R).upper()[:58],
            "slack-token": "xoxb" + "-123456789012-" + R[:24],
            "slack-webhook": "https://hooks.slack" + ".com/services/T0A1B2C3D/B0A1B2C3D/" + R[:24],
            "stripe-key": "sk" + "_live_" + R[:24],
            "google-api-key": "AIza" + R[:35],
            "anthropic-key": "sk-" + "ant-api03-" + R,
            "openai-key": "sk-" + "proj-" + R,
            "huggingface-token": "hf" + "_" + R[:34],
            "npm-token": "npm" + "_" + R[:36],
            "pypi-token": "pypi-" + "AgEIcHlwaS5vcmc" + R + R,
            "sendgrid-key": "SG" + "." + R[:22] + "." + (R + R)[:43],
            "digitalocean-token": "dop" + "_v1_" + HEX + HEX[::-1],
            "shopify-token": "shpat" + "_" + HEX,
            "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiI0MiJ9." + R,
            "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
        }
        self.assertEqual(set(cases), {r.id for r in s.RULES})
        for rule, secret in cases.items():
            with self.subTest(rule):
                self.assertEqual(rules(secret), [rule])
                self.assertIn(rule, rules(f'token = "{secret}'))
                # Known formats are checked even in generated files.
                self.assertEqual(rules(secret, "dist/app.min.js"), [rule])

    def test_other_prefixes_of_the_same_service(self):
        for secret, rule in {
            "glrt" + "-" + R[:20]: "gitlab-token",
            "gldt" + "-" + R[:20]: "gitlab-token",
            "glptt" + "-" + R[:40]: "gitlab-token",
            "AGE-SECRET" + "-KEY-PQ-1" + (R + R).upper()[:58]: "age-secret-key",
        }.items():
            self.assertEqual(rules(secret), [rule])

    def test_url_password(self):
        url = "postgres://app:%s@db.internal/main"
        self.assertEqual(rules(url % "hT7vq2"), ["url-password"])
        for safe in ("${DB_PASS}", "$DB_PASS", "password", "app", "{password}", "your-password"):
            self.assertEqual(rules(url % safe), [], safe)

    def test_auth_header(self):
        self.assertEqual(rules(f'curl -H "Authorization: Bearer {R}"'), ["auth-header"])

    def test_documentation_values(self):
        for line in (
            "AKIA" + "IOSFODNN7EXAMPLE",
            "ghp_" + "x" * 36,
            "AKIA" + "A" * 16,
            'HEADER = "-----BEGIN PRIVATE KEY-----"',
        ):
            self.assertEqual(rules(line), [], line)


class Entropy(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(s.entropy("aaaa"), 0)
        self.assertEqual(s.entropy("abcd"), 2)

    def test_assignments(self):
        v = R[:20]
        for line in (
            f'api_key = "{v}"',
            f"const apiKey: string = '{v}';",
            f'"client_secret": "{v}",',
            f'config["auth_token"] = "{v}"',
            f'secret := "{v}"',
            f"define('API_KEY', '{v}');",
            f'if token == "{v}":',
            f'"{{\\"access_token\\": \\"{v}\\"}}"',
            f'api_key = "{HEX}"',
            'password = "Sup3rSecret!"',  # scanner: ignore
            'db_password = "hunter2024"',  # scanner: ignore
        ):
            with self.subTest(line):
                self.assertEqual(rules(line), ["secret-assignment"])

    def test_config_files(self):
        self.assertEqual(rules("DB_PASSWORD=hunter2024", ".env"), ["secret-assignment"])
        self.assertEqual(rules("password: hunter2024", "k8s/app.yaml"), ["secret-assignment"])
        self.assertEqual(rules("password = form2.password1", "app.py"), [])

    def test_config_file_names(self):
        for path in (".env", "prod.env", ".env.local", ".env-prod", ".env_prod", ".envrc", "APP.YAML", "Dockerfile",
                     "run.bat", "run.cmd", "a/b/settings.INI", "Makefile"):  # fmt: skip
            self.assertEqual(rules("DB_PASSWORD=hunter2024", path), ["secret-assignment"], path)
        for path in ("app.py", "environment.py", "src/env.js", "run.ps1"):
            self.assertEqual(rules("DB_PASSWORD=hunter2024", path), [], path)

    def test_command_line_option(self):
        self.assertEqual(rules("mysql --password=hunter2024", "run.sh"), ["secret-assignment"])

    def test_netrc(self):
        line = "machine h login u password hunter2024"
        for path in (".netrc", "_netrc", "home/.netrc"):
            self.assertEqual(rules(line, path), ["secret-assignment"], path)
        self.assertEqual(rules(line, "notes.txt"), [])

    def test_xml_element(self):
        for line in (
            "<password>hunter2024</password>",  # scanner: ignore
            '<ns:apiKey type="x">' + R[:20] + "</ns:apiKey>",
        ):
            self.assertEqual(rules(line, "settings.xml"), ["secret-assignment"], line)
        for line in (
            "<password>${env.PASSWORD_1}</password>",
            "<password>{props.password1}</password>",
            "<password>your-password-1</password>",
            "<title>hunter2024</title>",
        ):
            self.assertEqual(rules(line, "settings.xml"), [], line)

    def test_connection_string(self):
        for line in (
            '"db": "Password=hunter2024;Server=x"',  # scanner: ignore
            '"db": "Server=x;Uid=sa;Pwd=hunter2024"',  # scanner: ignore
            "conn = 'Server=x; Password = hunter2024; Database=y'",  # scanner: ignore
        ):
            self.assertEqual(rules(line, "appsettings.json"), ["secret-assignment"], line)
        for line in (
            '"password = form2.password1"',
            '"Password={0};Server=x"',
            'f"password={password1};"',
            '"Server=x;Password=;"',
            "x = 1; password = form2.password1; y = 2",  # scanner: ignore
        ):
            self.assertEqual(rules(line, "app.py"), [], line)

    def test_pass_names(self):
        for name in ("PASS", "DB_PASS", "SMTP_PASS", "smtp.pass", "db-pass", "dbPass", "MYSQLPASS", "adminpass"):
            self.assertEqual(rules(f"{name}=hunter2024", ".env"), ["secret-assignment"], name)
        for name in ("bypass", "compass", "TRESPASS", "pass_count", "passenger"):
            self.assertEqual(rules(f"{name}=hunter2024", ".env"), [], name)

    def test_pass_that_means_a_step(self):
        for name in ("render_pass", "first_pass", "second_pass", "last_pass", "multi_pass", "singlePass"):
            self.assertEqual(rules(f'{name} = "shadow_pass2"'), [], name)

    def test_no_telling_name(self):
        self.assertEqual(rules(f'x = "{R[:32]}"'), ["high-entropy-string"])
        self.assertEqual(rules(f'x = "{R[:32]}"', "yarn.lock"), [])

    def test_false_positives(self):
        for line in (
            'field = "password_field"',
            'token = "user_access_token_v2"',
            'api_key = os.environ["API_KEY"]',
            'api_key = os.getenv("SERVICE_API_KEY_2")',
            'api_key = "your-api-key-goes-here-123"',
            "password = var.db_password1",  # scanner: ignore
            "if password != confirm_password2:",
            'secret = "${VAULT_SECRET_42}"',
            "token = generate_token(user1, scope2)",
            'commit = "9fceb02d0ae598e95dc970b74767f19372d61af8"',
            'id = "3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b"',
            'cache_key = "9fceb02d0ae598e95dc970b74767f19372d61af8"',
            '"integrity": "sha512-' + R + '=="',
            f'"checksumSHA1": "{R[:27]}=",',
            f"expect('ETag', 'W/\"{R[:27]}\"')",
            'TOKEN = re.compile("gh[pour]_[A-Za-z0-9]{36,}")',
            "max_tokens = 4096000000000000",
            'token_url = "https://auth.corp.io/oauth2/v1/token"',
            'ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"',
            'password: "Enter your password"',
            "Subproject commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
            'import x from "../components/UserProfile/SettingsPage2"',
        ):
            with self.subTest(line):
                self.assertEqual(rules(line), [])

    def test_inline_ignore(self):
        for comment in ("# scanner: ignore", "// scanner:ignore", "<!-- scanner: ignore -->"):
            self.assertEqual(rules(f"{AWS} {comment}"), [])
        self.assertEqual(rules(f"{AWS} scanner: ignore"), ["aws-access-key"])

    def test_inline_ignore_must_end_the_line(self):
        self.assertEqual(rules(f"/* scanner: ignore */ {AWS}"), ["aws-access-key"])
        self.assertEqual(rules(f"a # scanner: ignore; key={AWS}"), ["aws-access-key"])
        for ending in ("/* scanner: ignore */", "{/* scanner: ignore */}", "# scanner: ignore  "):
            self.assertEqual(rules(f"{AWS} {ending}"), [], ending)

    def test_several_secrets_on_one_line(self):
        self.assertEqual(rules(f"{AWS} {GITHUB}"), ["aws-access-key", "github-token"])

    def test_mask(self):
        self.assertEqual(s.scan_line(AWS)[0].masked, "AKIA" + "*" * 12)
        self.assertEqual(s.scan_line('password = "hunter2024"')[0].masked, "*" * 12)  # scanner: ignore

    def test_long_lines_take_linear_time(self):
        n = 200_000
        units = [
            "a", "a.", "eyJ", "eyJaaaaaaaaaaaa.", '"', "a:", "key=",
            "a://", "bearer ", "-----BEGIN ", "x: a ", "' ", "<a", "<a>",
            "<password>", "<a b", "password ", ";pwd=", '"pwd=', "--password=",
        ]  # fmt: skip
        for unit in units:
            with self.subTest(unit):
                start = time.perf_counter()
                s.scan_line(unit * (n // len(unit)), ".netrc")
                self.assertLess(time.perf_counter() - start, 5)

    def test_many_matches_on_one_line(self):
        start = time.perf_counter()
        self.assertEqual(len(s.scan_line(f"{AWS} " * 16_000)), 16_000)
        self.assertLess(time.perf_counter() - start, 3)


class RepoTest(unittest.TestCase):
    """Runs the real script against real repositories."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "repo"
        self.root.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITHUB_"))}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@localhost")

    def git(self, *args, check=True):
        r = subprocess.run(["git", *args], cwd=self.root, env=self.env, capture_output=True, text=True)
        if check and r.returncode:
            self.fail(r.stderr)
        return r if not check else r.stdout.strip()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        self.git("add", "-A")

    def commit(self, name="f.txt", content="hello\n"):
        self.write(name, content)
        self.git("commit", "-qm", "change", "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def scan(self, *args, status, cwd=None, env=None):
        r = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *args],
            cwd=cwd or self.root, env={**self.env, **(env or {})}, capture_output=True, text=True,
        )  # fmt: skip
        self.assertEqual(r.returncode, status, r.stdout + r.stderr)
        self.assertNotIn(AWS, r.stdout + r.stderr)
        return r.stdout + r.stderr


class Staged(RepoTest):
    def test_first_commit(self):
        self.write("config.py", f"a = 1\nb = 2\nkey = '{AWS}'\n")
        self.assertIn("config.py:3  aws-access-key  AKIA****", self.scan("staged", status=1))

    def test_only_staged_added_lines(self):
        self.commit("a.py", f"k = '{AWS}'\n")
        self.write("a.py", f"k = '{AWS}'\nx = 1\n")
        (self.root / "b.py").write_text(AWS)  # not staged
        self.scan("staged", status=0)
        self.write("a.py", "")
        self.git("reset", "-q", "b.py")
        self.scan("staged", status=0)

    def test_from_subdirectory(self):
        self.write("a.py", AWS)
        (self.root / "sub").mkdir()
        self.assertIn("a.py:1", self.scan("staged", status=1, cwd=self.root / "sub"))

    def test_user_git_config_cannot_break_the_scan(self):
        for key, value in {
            "diff.noprefix": "true", "diff.mnemonicPrefix": "true", "color.ui": "always",
            "diff.external": "true", "diff.relative": "true", "diff.context": "5",
            "log.showSignature": "true", "log.showRoot": "false",
        }.items():  # fmt: skip
            self.git("config", key, value)
        self.write("a.py", f"\n{AWS}\n")
        self.assertIn(" a.py:2 ", self.scan("staged", status=1))
        self.git("commit", "-qm", "x")
        self.assertIn(" a.py:2 ", self.scan("history", status=1))

    def test_gitattributes_cannot_hide_a_file(self):
        self.write(".gitattributes", "* -diff\n")
        self.write("a.py", AWS)
        self.scan("staged", status=1)

    def test_renamed_file_is_scanned_again(self):
        self.commit("old.py", AWS)
        self.git("mv", "old.py", "new.py")
        self.assertIn("new.py:1", self.scan("staged", status=1))

    def test_textconv_cannot_hide_a_file(self):
        self.git("config", "diff.hide.textconv", "true")  # `true` prints nothing
        self.write(".gitattributes", "*.py diff=hide\n")
        self.write("a.py", AWS)
        self.scan("staged", status=1)

    def test_nuls_on_both_sides_are_not_utf16(self):
        self.assertTrue(s._is_utf16("key=1".encode("utf-16-le")))
        self.assertTrue(s._is_utf16("key=1".encode("utf-16-be")))
        self.assertFalse(s._is_utf16(b"\0\0a\0\0b\0\0"))

    def test_content_that_imitates_a_diff_header(self):
        self.write("real.txt", f"++ b/fake.txt\n@@ -0,0 +1 @@\n{AWS}\n")
        self.assertIn("real.txt:3", self.scan("staged", status=1))

    def test_unusual_file_names(self):
        for name in ("with space.py", "naïve.py", 'quo"te.py', "tab\there.py"):
            with self.subTest(name):
                self.write(name, AWS)
                self.assertIn(name.replace("\t", "?") + ":1", self.scan("staged", status=1))
                self.git("rm", "-qf", "--", name)

    def test_binary_file_is_skipped(self):
        self.write("a.bin", b"\x00\x01" + AWS.encode())
        self.scan("staged", status=0)

    def test_new_utf16_file(self):
        self.write("b.env", b"\xff\xfe" + f"A=1\r\nK={AWS}\r\n".encode("utf-16-le"))
        self.assertIn("b.env:2", self.scan("staged", status=1))

    def test_invalid_utf8_and_form_feed(self):
        self.write("c.txt", b"\xff\xfa\x0c" + AWS.encode() + b"\r\n")
        self.assertIn("c.txt:1", self.scan("staged", status=1))

    def test_edited_utf16_file(self):
        old = "A=1\r\nB=2\r\nC=3\r\nD=4\r\n"
        for name, codec, bom in (("le.env", "utf-16-le", b"\xff\xfe"), ("be.env", "utf-16-be", b"\xfe\xff")):
            for place, new, line in (
                ("append", f"{old}K={AWS}\r\n", 5),
                ("append after blank and non-ASCII lines", f"{old}\r\n# é — ü\r\nK={AWS}", 7),
                ("line 2", old.replace("B=2", f"B={AWS}"), 2),
            ):
                with self.subTest(f"{name}: {place}"):
                    self.commit(name, bom + old.encode(codec))
                    self.write(name, bom + new.encode(codec))
                    self.assertIn(f"{name}:{line}  aws", self.scan("staged", status=1))

    def test_report_says_what_was_covered(self):
        self.assertIn("no secrets found (0 added lines scanned)", self.scan("staged", status=0))
        self.write("a.py", "a\nb\n")
        self.write("logo.png", b"\x89PNG\0\0\0\0")
        out = self.scan("staged", status=0)
        self.assertIn("(2 added lines scanned; 1 binary file skipped)", out)

    def test_not_a_repository(self):
        self.scan("staged", status=2, cwd=self.root.parent)


class Ignoring(RepoTest):
    def scan_with(self, entries, status):
        self.write("tests/data/keys.txt", AWS)
        self.write(".secretsignore", entries)
        self.scan("staged", status=status)

    def test_empty_file(self):
        self.scan_with("", status=1)

    def test_path(self):
        self.scan_with("# test data\npath: tests/data/*\n", status=0)

    def test_value(self):
        self.scan_with("value: AKIAQ3E.*\n", status=0)

    def test_value_must_match_in_full(self):
        self.scan_with("value: AKIAQ3E\n", status=1)

    def test_report_counts_what_was_ignored(self):
        self.write("tests/a.txt", f"{AWS}\n{AWS}\n")
        self.write("b.py", f"{AWS}\n")
        self.write(".secretsignore", "path: tests/*\nvalue: AKIAQ3E.*\n")
        out = self.scan("staged", status=0)
        self.assertIn("(3 added lines scanned; ignored by .secretsignore: 1 file, 1 finding)", out)

    def test_staged_scan_uses_the_staged_allowlist(self):
        self.write("a.py", AWS)
        (self.root / ".secretsignore").write_text("path: a.py\n")
        self.assertIn("is not staged", self.scan("staged", status=1))
        self.git("add", ".secretsignore")
        self.assertNotIn("is not staged", self.scan("staged", status=0))
        (self.root / ".secretsignore").write_text("")
        self.scan("staged", status=0)

    def test_staged_allowlist_is_found_from_a_subdirectory(self):
        self.write("sub/a.py", AWS)
        self.write(".secretsignore", "path: sub/*\n")
        self.scan("staged", status=0, cwd=self.root / "sub")

    def test_unstaged_allowlist_edits_are_mentioned(self):
        self.commit(".secretsignore", "# nothing yet\n")
        self.write("a.py", AWS)
        self.assertNotIn("note:", self.scan("staged", status=1))
        (self.root / ".secretsignore").write_text("path: a.py\n")
        self.assertIn("note: .secretsignore has unstaged changes", self.scan("staged", status=1))

    def test_mistakes_are_errors(self):
        for text in ("tests/*", "paths: tests/*", "value: (", "path:"):
            self.write(".secretsignore", text)
            self.assertIn(".secretsignore:1", self.scan("staged", status=2))

    def test_allowlist_saved_with_a_byte_order_mark(self):
        self.write("a.py", AWS)
        self.write(".secretsignore", b"\xef\xbb\xbfpath: a.py\r\n")
        self.scan("staged", status=0)

    def test_finding_id(self):
        sha = self.commit("a.py", AWS)
        finding = f"{sha}:a.py:aws-access-key:1"
        self.assertIn(f"finding: {finding}\n", self.scan("history", status=1))
        self.write(".secretsignore", f"finding: {finding}\n")
        self.scan("history", status=0)


class History(RepoTest):
    def test_secret_deleted_by_a_later_commit(self):
        base = self.commit()
        added = self.commit("a.py", f"k = '{AWS}'\n")
        head = self.commit("a.py", "k = None\n")
        out = self.scan("range", base, head, status=1)
        self.assertIn(added, out)
        self.assertIn("1 possible secret", out)
        self.scan("range", added, head, status=0)

    def test_replaced_private_key(self):
        header = "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        first = self.commit("k.pem", header + R + "\n")
        self.commit("k.pem", "")
        self.commit(".secretsignore", f"finding: {first}:k.pem:private-key:1\n")
        second = self.commit("k.pem", header + R[::-1] + "\n")
        self.assertIn(f"{second}:k.pem:private-key:1", self.scan("history", status=1))

    def test_merges(self):
        base = self.commit("a.py", "one\n")
        self.git("checkout", "-qb", "side")
        self.commit("a.py", "two\n")
        self.git("checkout", "-q", "main")
        self.commit("a.py", "three\n")
        self.git("merge", "side", check=False)
        merge = self.commit("a.py", f"three\n{AWS}\ntwo\n")
        out = self.scan("range", base, merge, status=1)
        self.assertIn(f"{merge}:a.py:aws-access-key:2", out)

    def test_merge_that_only_deletes_lines(self):
        # Git's hunk sizes for this are corrupt with --unified=0. The scanner
        # once lost its place here and reported the later commits as clean.
        head = "".join(f"line {i}\n" for i in range(20))
        tail = "".join(f"tail {i}\n" for i in range(9))
        self.commit("a.txt", head + tail)
        self.git("checkout", "-qb", "side")
        self.commit("a.txt", "side\n" + head + tail + "more\n")
        self.git("checkout", "-q", "main")
        self.commit("a.txt", head)
        self.git("merge", "side", check=False)
        self.commit("a.txt", "side\n" + head)
        self.commit("later.py", AWS)
        self.assertIn("later.py:1", self.scan("history", status=1))

    def test_inconsistent_diff_is_an_error(self):
        for patch in (b"@@ -0,0 +1,3 @@\n+a\ncommit abc\n", b"@@ -0,0 +1,3 @@\n+a\n"):
            with self.assertRaises(s.ScanError):
                list(s.parse_diff(patch.splitlines(keepends=True)))

    def test_git_replace_cannot_hide_a_commit(self):
        clean = self.commit()
        bad = self.commit("a.py", AWS)
        self.git("replace", bad, clean)
        self.assertIn("a.py:1", self.scan("history", status=1))

    def test_git_is_waited_for_when_parsing_fails(self):
        started = []
        popen = subprocess.Popen

        def record(*args, **kwargs):
            started.append(popen(*args, **kwargs))
            return started[-1]

        popen_patch = mock.patch.object(s.subprocess, "Popen", record)
        parse_patch = mock.patch.object(s, "parse_diff", side_effect=s.ScanError)
        with popen_patch, parse_patch, self.assertRaises(s.ScanError):
            list(s._run_diff(s.Coverage(), ["--version"]))
        self.assertIsNotNone(started[0].returncode)

    def test_unknown_or_hostile_revision(self):
        self.commit()
        self.scan("range", "nope", "HEAD", status=2)
        self.scan("history", "--", "--output=pwned", status=2)
        self.assertFalse((self.root / "pwned").exists())


class MergeWithAllowedFindings(RepoTest):
    def start(self, content=AWS, rule="aws-access-key", allow=True):
        """Leave `feat` checked out, with a finding on `main` that is not in `feat`."""
        self.commit("shared.txt", "one\n")
        self.git("checkout", "-qb", "feat")
        self.commit("feat.txt")  # otherwise Git fast-forwards and runs no hook
        self.git("checkout", "-q", "main")
        sha = self.commit("old.pem", content)
        if allow:
            self.commit(".secretsignore", f"finding: {sha}:old.pem:{rule}:1\n")
        self.commit("shared.txt", "main\n")

    def merge(self):
        self.git("checkout", "-q", "feat")
        self.scan("install", status=0)
        r = self.git("merge", "--no-edit", "main", check=False)
        return r.returncode, r.stdout + r.stderr

    def finish_conflict(self, resolution):
        self.write("shared.txt", resolution)
        r = self.git("commit", "--no-edit", check=False)
        return r.returncode, r.stdout + r.stderr

    def conflict(self):
        self.git("checkout", "-q", "feat")
        self.commit("shared.txt", "feat\n")
        status, output = self.merge()
        self.assertIn("CONFLICT", output)

    def test_clean_merge(self):
        self.start()
        status, output = self.merge()
        self.assertEqual(status, 0, output)
        self.assertIn("ignored by .secretsignore: 1 finding", output)

    def test_merge_with_a_conflict(self):
        self.start()
        self.conflict()
        status, output = self.finish_conflict("both\n")
        self.assertEqual(status, 0, output)

    def test_secret_added_while_resolving_a_conflict(self):
        self.start()
        self.conflict()
        status, output = self.finish_conflict(f"{GITHUB}\n")
        self.assertNotEqual(status, 0)
        self.assertIn("BLOCKED  shared.txt:1", output)
        self.assertNotIn("BLOCKED  old.pem", output)

    def test_finding_that_is_not_allowed(self):
        self.start(allow=False)
        status, output = self.merge()
        self.assertNotEqual(status, 0)
        self.assertIn("BLOCKED  old.pem:1", output)

    def test_allowed_private_key_replaced_by_another(self):
        header = "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        self.start(header + R + "\n", "private-key")
        self.commit("old.pem", "")
        self.commit("old.pem", header + R[::-1] + "\n")
        status, output = self.merge()
        self.assertNotEqual(status, 0)
        self.assertIn("BLOCKED  old.pem:1", output)


class Ci(RepoTest):
    def ci(self, name, event, status, raw=False):
        path = self.root.parent / "event.json"
        path.write_text(event if raw else json.dumps(event))
        env = {"GITHUB_EVENT_NAME": name, "GITHUB_EVENT_PATH": str(path)}
        return self.scan("ci", status=status, env=env)

    def push(self, before, after, ref="refs/heads/topic", status=0):
        repository = {"default_branch": "main"}
        return self.ci("push", dict(before=before, after=after, ref=ref, repository=repository), status)

    def test_pull_request(self):
        old = self.commit("old.py", AWS)
        clean = self.commit()
        bad = self.commit("a,b.py", GITHUB)

        def pull(base, head):
            return {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}

        self.ci("pull_request", pull(old, clean), 0)
        out = self.ci("pull_request", pull(old, bad), 1)
        self.assertIn("::error file=a%2Cb.py,line=1,", out)
        self.assertNotIn(GITHUB, out)
        self.ci("pull_request", pull("f" * 40, bad), 2)

    def test_value_entry_survives_a_squash_merge(self):
        base = self.commit()
        self.git("checkout", "-qb", "topic")
        head = self.commit("a.py", AWS)
        event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
        self.assertIn("add a `value:` pattern", self.ci("pull_request", event, 1))
        self.commit(".secretsignore", "value: AKIAQ3E.*\n")
        event["pull_request"]["head"]["sha"] = self.git("rev-parse", "HEAD")
        self.ci("pull_request", event, 0)
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--squash", "topic")
        self.git("commit", "-qm", "squashed")
        self.push(base, self.git("rev-parse", "HEAD"), ref="refs/heads/main")

    def test_push(self):
        zero = "0" * 40
        bad = self.commit("a.py", AWS)
        self.git("update-ref", "refs/remotes/origin/main", bad)
        clean = self.commit()
        self.push(bad, clean)
        self.push(zero, clean)  # new branch: only what main does not have
        self.push("f" * 40, clean)  # force push
        self.push(zero, clean, ref="refs/heads/main", status=1)
        self.ci("push", {"deleted": True}, 0)

    def test_merge_group(self):
        base = self.commit()
        head = self.commit("a.py", AWS)

        def group(base, head):
            return {"merge_group": {"base_sha": base, "head_sha": head}}

        self.assertIn(head, self.ci("merge_group", group(base, head), 1))
        self.ci("merge_group", group(head, self.commit()), 0)

    def test_tag_push(self):
        zero = "0" * 40
        old = self.commit("old.py", AWS)
        self.git("update-ref", "refs/remotes/origin/main", old)
        self.push(zero, old, ref="refs/tags/v1")  # already on main
        self.push(zero, self.commit("a.py", GITHUB), ref="refs/tags/v2", status=1)

    def test_step_summary(self):
        self.commit("a|b_<i>.py", AWS)
        summary = self.root.parent / "summary.md"
        event = self.root.parent / "event.json"
        event.write_text("{}")
        env = dict(GITHUB_EVENT_NAME="schedule", GITHUB_EVENT_PATH=str(event), GITHUB_STEP_SUMMARY=str(summary))
        self.scan("ci", status=1, env=env)
        text = summary.read_text()
        self.assertIn("| a\\|b\\_\\<i\\>\\.py | 1 | aws-access-key | ", text)
        self.assertNotIn(AWS[4:], text)

    def test_other_events_scan_everything(self):
        self.commit("a.py", AWS)
        self.commit("a.py", "")
        self.ci("workflow_dispatch", {}, 1)

    def test_shallow_clone_is_an_error(self):
        self.commit()
        self.commit("a.py", AWS)
        origin = self.root.as_uri()
        self.git("clone", "-q", "--depth=1", origin, "../shallow")
        self.root = self.root.parent / "shallow"
        self.assertIn("fetch-depth: 0", self.ci("workflow_dispatch", {}, 2))

    def test_outside_actions(self):
        self.scan("ci", status=2)

    def test_event_with_an_unexpected_structure(self):
        self.commit()
        for name, event in (
            ("pull_request", {"pull_request": None}),
            ("pull_request", []),
            ("push", []),
            ("push", {"after": "HEAD", "before": None}),
        ):
            with self.subTest(f"{name}: {event}"):
                self.assertIn("expected structure", self.ci(name, event, 2))

    def test_bad_event_payload(self):
        self.commit()
        out = self.ci("push", {"ref": "refs/heads/main"}, 2)
        self.assertIn("the push event has no 'after' field", out)
        self.assertNotIn("must run in GitHub Actions", out)
        self.assertIn("not valid JSON", self.ci("push", "{", 2, raw=True))


class Output(RepoTest):
    def test_version(self):
        self.assertEqual(self.scan("--version", status=0).strip(), f"secret_scanner.py {s.__version__}")

    def test_colour_only_on_a_terminal(self):
        self.write("a.py", AWS)
        self.assertNotIn("\033", self.scan("staged", status=1))
        terminal = mock.Mock(isatty=lambda: True)
        with mock.patch.object(s.sys, "stdout", terminal), mock.patch.dict(os.environ, clear=True):
            self.assertIn("\033[", s.blocked_label())
            os.environ["NO_COLOR"] = "1"
            self.assertEqual(s.blocked_label(), "BLOCKED")


class Install(RepoTest):
    def test_hook_blocks_a_real_commit(self):
        self.scan("install", status=0)
        self.scan("install", status=0)  # again, to update
        self.write("json.py", "raise SystemExit('imported from the repository')")
        self.write("a.py", AWS)
        r = self.git("commit", "-m", "x", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED  a.py:1", r.stdout + r.stderr)
        self.write("a.py", "ok = True\n")
        self.git("commit", "-m", "x")

    def test_hook_ignores_python_environment_variables(self):
        self.scan("install", status=0)
        hostile = self.root.parent / "hostile"
        hostile.mkdir()
        (hostile / "json.py").write_text("raise SystemExit('hostile module imported')")
        self.env["PYTHONPATH"] = str(hostile)
        self.write("a.py", "ok = True\n")
        r = self.git("commit", "-m", "x", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_hook_blocks_a_clean_merge(self):
        self.commit("a.py", "ok = True\n")
        self.git("checkout", "-qb", "side")
        self.commit("b.py", AWS)
        self.git("checkout", "-q", "main")
        self.commit("c.py", "ok = True\n")
        self.scan("install", status=0)
        r = self.git("merge", "--no-edit", "side", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BLOCKED  b.py:1", r.stdout + r.stderr)

    def test_existing_merge_hook_is_kept(self):
        hook = self.root / ".git/hooks/pre-merge-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\necho mine\n")
        self.assertIn("already exists", self.scan("install", status=2))
        self.assertIn("mine", hook.read_text())
        self.assertFalse((hook.parent / "pre-commit").exists())

    def test_existing_hook_is_kept(self):
        hook = self.root / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\necho mine\n")
        self.assertIn("already exists", self.scan("install", status=2))
        self.assertIn("mine", hook.read_text())

    def test_install_from_a_worktree(self):
        self.commit()
        self.git("worktree", "add", "-q", "../tree")
        self.root = self.root.parent / "tree"
        self.scan("install", status=0)
        self.write("a.py", AWS)
        self.assertIn("BLOCKED  a.py:1", (r := self.git("commit", "-m", "x", check=False)).stdout + r.stderr)

    def test_shared_hooks_directory_is_refused(self):
        self.git("config", "core.hooksPath", str(self.root.parent / "shared"))
        self.scan("install", status=2)


if __name__ == "__main__":
    unittest.main()
