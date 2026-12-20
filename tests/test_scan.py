"""Tests for Forgotten Key Check.

Every key here is generated at run time from random characters, so no key-shaped
string lives in this repository (secret scanners and push protection stay quiet).
Run: python3 -m unittest discover -s tests
"""
import io
import json
import os
import random
import string
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import scan  # noqa: E402

RNG = random.Random()
ALNUM = string.ascii_letters + string.digits


def rnd(n, alphabet=ALNUM):
    return "".join(RNG.choice(alphabet) for _ in range(n))


def sk():  # the bare sk-... shape used by DeepSeek, Alibaba Model Studio and others
    return "sk-" + rnd(32, string.ascii_lowercase + string.digits)


def P(*parts):  # glue prefixes at run time so this file holds no key-shaped literals
    return "".join(parts)


def aws():
    return P("AK", "IA") + rnd(16, string.ascii_uppercase + string.digits)


def tg():
    return f"{RNG.randint(10**8, 10**9 - 1)}:{P('A', 'A')}{rnd(33)}"


def gh():
    return P("gh", "p_") + rnd(36)


def b64url(obj):
    import base64
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def run_git(cwd, *args, env_date=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
    if env_date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = env_date
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, env=env,
                   check=True, capture_output=True)


class Repo:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="fkc-test-")
        run_git(self.dir, "init", "-q", "-b", "main")

    def write(self, path, text):
        full = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)
        run_git(self.dir, "add", "-A", "-f")

    def rm(self, path):
        run_git(self.dir, "rm", "-q", path)

    def commit(self, msg, date="2026-01-23T10:00:00+00:00"):
        run_git(self.dir, "commit", "-q", "-m", msg, env_date=date)


def findings_for(repo):
    r = scan.scan_repo("me/test", repo.dir, "", local_path=repo.dir)
    assert r.ok, r.error
    return r


class MaskTest(unittest.TestCase):
    def test_mask_shapes(self):
        k = sk()
        m = scan.mask(k)
        self.assertEqual(m, k[:5] + "..." + k[-4:])
        self.assertNotIn(k, m)
        self.assertEqual(scan.mask("a" * 14), "aaa...aa")
        self.assertEqual(scan.mask("abc"), "*** (3 characters)")


class TextDetectionTest(unittest.TestCase):
    def svc(self, text, path="config.py"):
        return [(h.service, h.value) for h in scan.scan_text(text, path)]

    def test_sk_with_context(self):
        k = sk()
        self.assertEqual(self.svc(f"DASHSCOPE_API_KEY={k}\n"), [("alibaba-modelstudio", k)])
        k = sk()
        self.assertEqual(self.svc(f'client = OpenAI(api_key="{k}", base_url="https://api.deepseek.com")\n'),
                         [("deepseek", k)])
        k = sk()
        self.assertEqual(self.svc(f"# qwen\nKEY = '{k}'\n"), [("alibaba-modelstudio", k)])
        k = sk()
        self.assertEqual(self.svc(f"KEY = '{k}'\n"), [("unknown-sk", k)])

    def test_prefixed_keys(self):
        cases = {
            "aws": aws(),
            "telegram": tg(),
            "github": gh(),
            "groq": P("gs", "k_") + rnd(52),
            "huggingface": P("h", "f_") + rnd(34),
            "openrouter": P("sk-", "or-v1-") + rnd(64, "0123456789abcdef"),
            "google": P("AI", "za") + rnd(35),
            "stripe": P("sk_", "live_") + rnd(24),
        }
        for svc, k in cases.items():
            got = self.svc(f"value = '{k}'\n")
            self.assertEqual(got, [(svc, k)], svc)

    def test_placeholders_ignored(self):
        for v in ["sk-your-key-here-xxxxxxxxxxxxxxxxxxxxxx", "sk-" + "x" * 32, "${OPENAI_API_KEY}",
                  "<your token>", "changeme", "sk-example0000000000000000000000"]:
            self.assertEqual(self.svc(f"OPENAI_API_KEY={v}\n", ".env"), [], v)

    def test_env_copy_any_secret(self):
        v = rnd(28)
        got = self.svc(f"SOME_SERVICE_TOKEN={v}\nDEBUG=true\nPORT=8000\n", "app/.env copy")
        self.assertEqual(got, [("env", v)])
        got = self.svc(f"SOME_SERVICE_TOKEN={v}\n", "app/settings.py")
        self.assertEqual(got, [])

    def test_known_variable_any_shape(self):
        v = rnd(30)
        self.assertEqual(self.svc(f'MIMO_API_KEY = "{v}1"\n'), [("xiaomi-mimo", v + "1")])

    def test_supabase_service_role_jwt(self):
        tok = "eyJ" + b64url({"alg": "HS256"})[3:] + "." + b64url({"role": "service_role", "iss": "supabase"}) + "." + rnd(43)
        anon = "eyJ" + b64url({"alg": "HS256"})[3:] + "." + b64url({"role": "anon"}) + "." + rnd(43)
        got = self.svc(f"a={tok}\nb={anon}\n")
        self.assertEqual(got, [("supabase", tok)])

    def test_database_url(self):
        pw = rnd(20)
        got = self.svc(f"DATABASE_URL=postgresql://app:{pw}@db.example-host.net:5432/app\n", "settings.py")
        self.assertEqual(got, [("database:postgresql", pw)])
        self.assertEqual(self.svc("postgres://u:supersecretpw1@localhost/app\n"), [])

    def test_pem(self):
        body = "\n".join(rnd(64, ALNUM + "+/") for _ in range(5))
        pem = P("-----BEGIN ", "PRIVATE KEY-----\n") + body + P("\n-----END ", "PRIVATE KEY-----\n")
        got = self.svc(pem, "id_rsa")
        self.assertEqual([s for s, _ in got], ["private-key"])
        # documentation that only shows the header is not a finding
        self.assertEqual(self.svc(P("-----BEGIN ", "PRIVATE KEY-----\n...\n")), [])


class HistoryTest(unittest.TestCase):
    def test_deleted_key_found_in_history(self):
        repo = Repo()
        repo.write("README.md", "hello\n")
        repo.commit("init", "2026-01-20T10:00:00+00:00")
        k = sk()
        repo.write("ontology/.env copy", f"DASHSCOPE_API_KEY={k}\n")
        repo.commit("add env", "2026-01-23T10:00:00+00:00")
        repo.rm("ontology/.env copy")
        repo.commit("remove env", "2026-01-24T10:00:00+00:00")
        r = findings_for(repo)
        self.assertEqual(len(r.findings), 1)
        f = r.findings[0]
        self.assertEqual(f.service, "alibaba-modelstudio")
        self.assertEqual(f.path, "ontology/.env copy")
        self.assertEqual(f.date, "2026-01-23")
        self.assertFalse(f.still_present)
        self.assertEqual(f.masked, scan.mask(k))

    def test_still_present_and_other_branch(self):
        repo = Repo()
        k1 = aws()
        repo.write("deploy.sh", f"export AWS_ACCESS_KEY_ID={k1}\n")
        repo.commit("aws")
        run_git(repo.dir, "checkout", "-q", "-b", "old-experiment")
        k2 = tg()
        repo.write("bot.py", f"TOKEN = '{k2}'\n")
        repo.commit("bot")
        run_git(repo.dir, "checkout", "-q", "main")
        r = findings_for(repo)
        by = {f.service: f for f in r.findings}
        self.assertTrue(by["aws"].still_present)
        self.assertIn("telegram", by)  # found on a branch that is not checked out
        self.assertFalse(by["telegram"].still_present)

    def test_same_key_counted_once(self):
        repo = Repo()
        k = sk()
        repo.write("a.py", f"# deepseek\nKEY='{k}'\n")
        repo.commit("a", "2026-02-01T10:00:00+00:00")
        repo.write("b.py", f"# deepseek client\nKEY='{k}'\n")
        repo.commit("b", "2026-03-01T10:00:00+00:00")
        r = findings_for(repo)
        self.assertEqual(len(r.findings), 1)
        self.assertEqual(r.findings[0].other_places, 1)


class NoLeakTest(unittest.TestCase):
    def test_full_key_never_in_output(self):
        repo = Repo()
        keys = [sk(), aws(), tg(), gh()]
        repo.write(".env", "\n".join([f"DEEPSEEK_API_KEY={keys[0]}", f"AWS_ACCESS_KEY_ID={keys[1]}",
                                      f"BOT_TOKEN={keys[2]}", f"GITHUB_TOKEN={keys[3]}"]) + "\n")
        repo.commit("oops")
        repo.rm(".env")
        repo.commit("fix")
        out_dir = tempfile.mkdtemp()
        report = os.path.join(out_dir, "report.md")
        summary = os.path.join(out_dir, "summary.md")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"FKC_REPORT": report, "GITHUB_STEP_SUMMARY": summary}), redirect_stdout(buf):
            code = scan.main(["scan.py", "--local", repo.dir])
        self.assertEqual(code, 1)
        texts = [buf.getvalue(), open(report).read(), open(summary).read()]
        for k in keys:
            for t in texts:
                self.assertNotIn(k, t)
                self.assertNotIn(k[5:-4], t)
        self.assertIn(scan.mask(keys[0]), texts[1])
        self.assertIn("Turn the key off", texts[1])
        self.assertIn("platform.deepseek.com/api_keys", texts[1])

    def test_nothing_found_is_not_a_guarantee(self):
        repo = Repo()
        repo.write("README.md", "hi\n")
        repo.commit("init")
        report = os.path.join(tempfile.mkdtemp(), "r.md")
        with mock.patch.dict(os.environ, {"FKC_REPORT": report}), redirect_stdout(io.StringIO()):
            code = scan.main(["scan.py", "--local", repo.dir])
        self.assertEqual(code, 0)
        self.assertIn("not a guarantee", open(report).read())


class RefuseTest(unittest.TestCase):
    def run_main(self, env, platform):
        report = os.path.join(tempfile.mkdtemp(), "r.md")
        env = dict(env, FKC_REPORT=report)
        with mock.patch.dict(os.environ, env, clear=False), redirect_stdout(io.StringIO()) as buf:
            code = scan.main(["scan.py", platform])
        return code, buf.getvalue() + open(report).read()

    def test_gitlab_public_copy_refused(self):
        code, out = self.run_main({"CI_PROJECT_VISIBILITY": "public", "CI_PROJECT_ROOT_NAMESPACE": "me"}, "gitlab")
        self.assertEqual(code, 2)
        self.assertIn("Private", out)

    def test_gitlab_internal_copy_refused(self):
        code, _ = self.run_main({"CI_PROJECT_VISIBILITY": "internal", "CI_PROJECT_ROOT_NAMESPACE": "me"}, "gitlab")
        self.assertEqual(code, 2)

    def test_github_public_copy_refused(self):
        def fake_http(url, token=None, timeout=30):
            return {"private": False, "visibility": "public"}, {}
        with mock.patch.object(scan, "http_json", fake_http):
            code, out = self.run_main({"GITHUB_REPOSITORY": "me/fkc", "GITHUB_REPOSITORY_OWNER": "me"}, "github")
        self.assertEqual(code, 2)
        self.assertIn("Make private", out)

    def test_github_unknown_visibility_refused(self):
        def broken(url, token=None, timeout=30):
            raise OSError("no network")
        with mock.patch.object(scan, "http_json", broken):
            code, _ = self.run_main({"GITHUB_REPOSITORY": "me/fkc", "GITHUB_REPOSITORY_OWNER": "me",
                                     "GITHUB_EVENT_PATH": "/nonexistent"}, "github")
        self.assertEqual(code, 2)

    def test_github_lists_only_owner_public_repos(self):
        calls = []

        def fake_http(url, token=None, timeout=30):
            calls.append(url)
            if url.endswith("/repos/me/fkc"):
                return {"private": True, "visibility": "private"}, {}
            if "/users/me/repos" in url:
                return [
                    {"full_name": "me/a", "clone_url": "https://x/me/a.git", "private": False, "visibility": "public", "owner": {"login": "me"}, "has_wiki": False},
                    {"full_name": "me/secret", "clone_url": "https://x/me/s.git", "private": True, "visibility": "private", "owner": {"login": "me"}},
                    {"full_name": "other/b", "clone_url": "https://x/o/b.git", "private": False, "visibility": "public", "owner": {"login": "other"}},
                ], {}
            if "/gists" in url:
                return [], {}
            raise AssertionError(url)
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "me/fkc", "GITHUB_REPOSITORY_OWNER": "me"}), \
                mock.patch.object(scan, "http_json", fake_http):
            owner, targets, _ = scan.github_targets()
        self.assertEqual(owner, "me")
        self.assertEqual([t[0] for t in targets], ["me/a"])


if __name__ == "__main__":
    unittest.main()
