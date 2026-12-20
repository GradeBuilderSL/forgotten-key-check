#!/usr/bin/env python3
"""Forgotten Key Check: finds possible API keys in the whole git history
of the PUBLIC repositories that belong to the owner of this (private) copy.

Rules this file keeps on purpose:
  * a found key is never printed, saved or sent in full: only a mask such as sk-cf...8c13;
  * the copy must be private, otherwise the scan refuses to run;
  * only the owner of the copy is scanned: there is no input for another login;
  * keys are never tried against the services: every finding is a "possible key";
  * code from the scanned repositories is never executed: we only read git objects.

Standard library only. Python 3.9+.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from services import SERVICES, service_info

MAX_BLOB = 2 * 1024 * 1024  # bigger files are almost never config; skip them
CLONE_TIMEOUT = 20 * 60
UA = "forgotten-key-check"

# ───────────────────────────── masking ─────────────────────────────


def mask(value: str) -> str:
    """Short, non-reversible view of a secret. Never returns more than 9 characters of it."""
    v = value.strip()
    n = len(v)
    if n >= 20:
        return f"{v[:5]}...{v[-4:]}"
    if n >= 12:
        return f"{v[:3]}...{v[-2:]}"
    return f"*** ({n} characters)"


def fingerprint(value: str) -> str:
    # Kept only in memory, to merge repeats of the same key. Never written out.
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


# ───────────────────────────── detection ─────────────────────────────

PLACEHOLDER = re.compile(
    r"your|example|xxxx|changeme|change_me|placeholder|dummy|fake|sample|redacted|insert|replace|"
    r"todo|<|>|\$\{|\{\{|%\(|\*\*\*|\.\.\.|localhost|127\.0\.0\.1|0123456789|abcdef1234|"
    r"^test|_test_|test_key|testkey|secret_here|key_here|here$|change.?in.?prod|insecure|^dev-secret",
    re.I,
)


def looks_placeholder(value: str) -> bool:
    v = value.strip().strip("'\"")
    if len(v) < 8:
        return True
    if PLACEHOLDER.search(v):
        return True
    # a plain address (base URL, endpoint) is not a secret; webhooks and URLs with user:password are
    if re.match(r"^[a-z][a-z0-9+.\-]*://", v, re.I) and "@" not in v and not re.search(r"hook", v, re.I):
        return True
    core = re.sub(r"^[A-Za-z]{2,8}[-_]", "", v)  # drop a short prefix like sk- or ghp_
    if len(set(core)) < 6:  # aaaaaaaa, 11111111, xxxxxxxx...
        return True
    return False


@dataclass
class Rule:
    service: str
    pattern: re.Pattern
    group: int = 0  # which group is the secret
    by_context: bool = False  # service decided by nearby words (sk-... keys)


def R(service, rx, group=0, flags=0, by_context=False):
    return Rule(service, re.compile(rx, flags), group, by_context)


# Order matters: specific prefixes first. A value claimed by one rule is not reported again.
RULES = [
    R("anthropic", r"(?<![\w-])(sk-ant-(?:api|admin)\d\d-[A-Za-z0-9_\-]{80,120})"),
    R("openrouter", r"(?<![\w-])(sk-or-v1-[a-f0-9]{64})(?![\w-])"),
    R("openai", r"(?<![\w-])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,250})"),
    R("openai", r"(?<![\w-])(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})(?![\w-])"),
    # Plain sk-... is used by DeepSeek, Alibaba Model Studio, Xiaomi MiMo, Moonshot and others:
    # the service is decided by the variable name and the lines around it.
    R("sk-generic", r"(?<![\w-])(sk-[A-Za-z0-9]{24,100})(?![\w-])", by_context=True),
    R("groq", r"(?<![\w-])(gsk_[A-Za-z0-9]{52})(?![\w-])"),
    R("xai", r"(?<![\w-])(xai-[A-Za-z0-9]{70,90})(?![\w-])"),
    R("huggingface", r"(?<![\w-])(hf_[A-Za-z0-9]{34,40})(?![\w-])"),
    R("replicate", r"(?<![\w-])(r8_[A-Za-z0-9]{37})(?![\w-])"),
    R("google", r"(?<![\w-])(AIza[0-9A-Za-z_\-]{35})(?![\w-])"),
    R("aws", r"(?<![A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])"),
    R("alibaba-accesskey", r"(?<![A-Za-z0-9])(LTAI[A-Za-z0-9]{12,24})(?![A-Za-z0-9])"),
    R("supabase", r"(?<![\w-])(sb_secret_[A-Za-z0-9_\-]{20,})"),
    R("stripe", r"(?<![\w-])((?:sk|rk)_live_[A-Za-z0-9]{20,250})(?![\w-])"),
    R("stripe", r"(?<![\w-])(whsec_[A-Za-z0-9+/=]{24,})"),
    R("sendgrid", r"(?<![\w-])(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![\w-])"),
    R("telegram", r"(?<![\w:])(\d{5,16}:AA[A-Za-z0-9_\-]{33})(?![\w-])"),
    R("slack", r"(?<![\w-])(xox[abprs]-[A-Za-z0-9\-]{20,})"),
    R("slack", r"(?<![\w-])(xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{30,})"),
    R("slack", r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/\-]{20,})"),
    R("discord", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_\-]{50,80})"),
    R("github", r"(?<![\w-])(gh[pousr]_[A-Za-z0-9]{36,255})(?![\w-])"),
    R("github", r"(?<![\w-])(github_pat_[A-Za-z0-9_]{70,100})(?![\w-])"),
    R("gitlab", r"(?<![\w-])(gl(?:pat|dt|rt|ptt|cbt|oas|ft|imt|agent|soat|ffct|ccbt)-[A-Za-z0-9_\-]{20,})"),
    R("npm", r"(?<![\w-])(npm_[A-Za-z0-9]{36})(?![\w-])"),
    R("pypi", r"(?<![\w-])(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
    R("private-key", r"(-{5}BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-{5})"),
]

# Words near an sk- key (or in a variable name) that tell us whose key it is.
CONTEXT_WORDS = [
    ("alibaba-modelstudio", r"dashscope|qwen|tongyi|bailian|model ?studio|aliyun|alibaba|alicloud"),
    ("deepseek", r"deepseek"),
    ("xiaomi-mimo", r"\bmimo|xiaomi"),
    ("moonshot", r"moonshot|kimi"),
    ("openai", r"openai|chatgpt|gpt-[345o]"),
    ("openrouter", r"openrouter"),
    ("anthropic", r"anthropic|claude"),
]
CONTEXT_RX = [(s, re.compile(rx, re.I)) for s, rx in CONTEXT_WORDS]

# NAME = value for well-known variables, even when the key has no recognisable prefix.
SECRET_NAME = re.compile(
    r"""(?ix)
    (?P<name>[A-Z0-9_]*?
      (?:DEEPSEEK|DASHSCOPE|QWEN|BAILIAN|ALIBABA|ALIYUN|MIMO|XIAOMI|MOONSHOT|KIMI|OPENAI|ANTHROPIC|CLAUDE|
         GEMINI|GOOGLE|GROQ|OPENROUTER|HF|HUGGING_?FACE|XAI|GROK|REPLICATE|AWS|SUPABASE|STRIPE|SENDGRID|
         TWILIO|TELEGRAM|TG|BOT|SLACK|DISCORD|GITHUB|GH|GITLAB|NPM|PYPI)
      [A-Z0-9_]*?
      (?:API_?KEY|SECRET(?:_ACCESS)?_?KEY|SECRET|TOKEN|AUTH_?TOKEN|ACCESS_?KEY_?SECRET|SERVICE_?ROLE(?:_KEY)?|PASSWORD|KEY)
    )
    ["']?\s*[:=]\s*["']?
    (?P<value>[A-Za-z0-9_\-+/=.]{16,300})
    """
)
NAME_TO_SERVICE = [
    ("alibaba-modelstudio", r"DASHSCOPE|QWEN|BAILIAN"),
    ("alibaba-accesskey", r"ALIBABA|ALIYUN"),
    ("deepseek", r"DEEPSEEK"),
    ("xiaomi-mimo", r"MIMO|XIAOMI"),
    ("moonshot", r"MOONSHOT|KIMI"),
    ("openai", r"OPENAI"),
    ("anthropic", r"ANTHROPIC|CLAUDE"),
    ("google", r"GEMINI|GOOGLE"),
    ("groq", r"GROQ"),
    ("openrouter", r"OPENROUTER"),
    ("huggingface", r"(?:^|_)HF_|HUGGING"),
    ("xai", r"XAI|GROK"),
    ("replicate", r"REPLICATE"),
    ("aws", r"AWS"),
    ("supabase", r"SUPABASE"),
    ("stripe", r"STRIPE"),
    ("sendgrid", r"SENDGRID"),
    ("twilio", r"TWILIO"),
    ("telegram", r"TELEGRAM|(?:^|_)TG_|BOT_TOKEN"),
    ("slack", r"SLACK"),
    ("discord", r"DISCORD"),
    ("github", r"GITHUB|(?:^|_)GH_"),
    ("gitlab", r"GITLAB"),
    ("npm", r"NPM"),
    ("pypi", r"PYPI"),
]

DB_URL = re.compile(
    r"(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://"
    r"(?P<user>[^:@/\s'\"]{1,64}):(?P<pw>[^@/\s'\"]{4,200})@(?P<host>[A-Za-z0-9.\-_]+)"
)
LOCAL_HOSTS = re.compile(r"^(localhost|127\.|0\.0\.0\.0|db|postgres|mysql|redis|mongo|host\.docker\.internal|\w+_db)$", re.I)

JWT = re.compile(r"(?<![\w-])(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")

ENV_FILE = re.compile(r"(^|/)\.?env($|[.\s_\-(]|\s*copy)|(^|/)[^/]*\.env$", re.I)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>.*?)\s*$")
ENV_SECRETISH = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|PASS$|AUTH|CREDENTIAL|PRIVATE|DSN|DATABASE_URL|_URL$|WEBHOOK", re.I)
ENV_NOT_SECRET = re.compile(r"PUBLIC|PUBLISHABLE|_ID$|_HOST$|_PORT$|_USER(NAME)?$|_REGION$|_MODEL|_BASE_URL$|_ENDPOINT$|NEXT_PUBLIC|VITE_|_NAME$", re.I)


def b64url_json(part: str):
    try:
        pad = "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part + pad))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def context_service(text: str, start: int, end: int, path: str) -> str:
    # The line with the key, two lines above and one below, and the file path.
    a = text.rfind("\n", 0, start)
    for _ in range(2):
        if a > 0:
            a = text.rfind("\n", 0, a)
    b = text.find("\n", end)
    if b != -1:
        b2 = text.find("\n", b + 1)
        b = b2 if b2 != -1 else len(text)
    else:
        b = len(text)
    window = path + "\n" + text[max(a, 0):b]
    # The line itself wins over neighbours: check it first.
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    line = text[ls: le if le != -1 else len(text)]
    for chunk in (line, window):
        for svc, rx in CONTEXT_RX:
            if rx.search(chunk):
                return svc
    return "unknown-sk"


@dataclass
class Hit:
    service: str
    value: str
    line: int


def line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, path: str) -> list[Hit]:
    hits: list[Hit] = []
    seen: set[str] = set()

    def add(service, value, pos):
        v = value.strip()
        if v in seen:
            return
        if service != "private-key" and looks_placeholder(v):
            return
        seen.add(v)
        hits.append(Hit(service, v, line_no(text, pos)))

    for rule in RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(1)
            if any(value in s or s in value for s in seen):
                continue
            if rule.by_context:
                svc = context_service(text, m.start(1), m.end(1), path)
            else:
                svc = rule.service
            if rule.service == "private-key":
                # Skip public documentation that only shows the header with no body.
                tail = text[m.end(1): m.end(1) + 200]
                if not re.search(r"[A-Za-z0-9+/]{40,}", tail):
                    continue
            if rule.service == "telegram" and not re.search(r"[A-Za-z]", value.split(":", 1)[1][2:]):
                continue
            add(svc, value, m.start(1))

    # Google service account JSON: report the key id, never the key body.
    if '"service_account"' in text and '"private_key"' in text:
        m = re.search(r'"private_key_id"\s*:\s*"([a-f0-9]{20,})"', text)
        if m and re.search(r"-{5}BEGIN PRIVATE KEY-{5}\\n[A-Za-z0-9+/]{40,}", text):
            add("google-service-account", m.group(1), m.start(1))

    # Supabase service_role key in the old JWT form.
    for m in JWT.finditer(text):
        payload = b64url_json(m.group(1).split(".")[1])
        if isinstance(payload, dict) and payload.get("role") == "service_role":
            add("supabase", m.group(1), m.start(1))

    # Database connection strings with a password.
    for m in DB_URL.finditer(text):
        if LOCAL_HOSTS.match(m.group("host")):
            continue
        pw = m.group("pw")
        if looks_placeholder(pw) or pw.lower() in {"password", "postgres", "root", "admin", "secret", "pass"}:
            continue
        if pw.startswith("$") or pw.startswith("%"):
            continue
        add(f"database:{m.group('scheme').split('+')[0]}", pw, m.start("pw"))

    # Well-known variable names with values of any shape.
    for m in SECRET_NAME.finditer(text):
        name, value = m.group("name").upper(), m.group("value")
        if any(value in s or s in value for s in seen):
            continue
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            continue
        svc = next((s for s, rx in NAME_TO_SERVICE if re.search(rx, name)), "unknown")
        add(svc, value, m.start("value"))

    # Any non-empty secret-looking value in .env files and their copies.
    if ENV_FILE.search(path):
        for i, raw in enumerate(text.splitlines(), 1):
            m = ENV_LINE.match(raw)
            if not m:
                continue
            name, value = m.group("name"), m.group("value")
            value = re.sub(r"\s+#.*$", "", value).strip().strip("'\"")
            if not value or not ENV_SECRETISH.search(name) or ENV_NOT_SECRET.search(name):
                continue
            if any(value in s or s in value for s in seen):
                continue
            if value.lower() in {"true", "false", "none", "null"} or value.startswith(("http://localhost", "$")):
                continue
            if looks_placeholder(value):
                continue
            svc = next((s for s, rx in NAME_TO_SERVICE if re.search(rx, name.upper())), "env")
            seen.add(value)
            hits.append(Hit(svc, value, i))
    return hits


# ───────────────────────────── git ─────────────────────────────

GIT_SAFE = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
    "-c", "credential.helper=",
    "-c", "core.askPass=",
]


def git(args, cwd=None, timeout=600, input_bytes=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false", GCM_INTERACTIVE="never")
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "CI_JOB_TOKEN"):
        env.pop(k, None)  # git never needs our token: public repos are cloned anonymously
    return subprocess.run(["git", *GIT_SAFE, *args], cwd=cwd, env=env, timeout=timeout,
                          input=input_bytes, capture_output=True)


def clone_mirror(url: str, dest: str) -> str | None:
    """Anonymous mirror clone: every branch and tag. Returns an error text or None."""
    try:
        p = git(["clone", "--mirror", "--quiet", "--no-local", url, dest], timeout=CLONE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "clone took too long"
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        return (err[-1] if err else "clone failed")[:200]
    return None


@dataclass
class BlobInfo:
    path: str
    date: str  # first commit that added this content
    commit: str


def blob_origins(repo: str) -> dict[str, BlobInfo]:
    """For every blob: the path and the date of the OLDEST commit that introduced it."""
    p = git(["log", "--all", "--no-renames", "--raw", "--no-abbrev", "-c",
             "--format=%x01%H %at"], cwd=repo, timeout=3600)
    out: dict[str, BlobInfo] = {}
    commit, date = "", ""
    for raw in p.stdout.decode("utf-8", "replace").splitlines():
        if raw.startswith("\x01"):
            parts = raw[1:].split()
            commit = parts[0]
            date = datetime.fromtimestamp(int(parts[1]), timezone.utc).strftime("%Y-%m-%d") if len(parts) > 1 else ""
            continue
        if not raw.startswith(":") or "\t" not in raw:
            continue
        meta, path = raw.split("\t", 1)
        fields = meta.lstrip(":").split()
        # normal: modes(2) shas(2) status; combined (-c): modes(n+1) shas(n+1) status
        shas = [f for f in fields if re.fullmatch(r"[0-9a-f]{40,64}", f)]
        if not shas:
            continue
        new = shas[-1]
        if set(new) == {"0"}:
            continue
        out[new] = BlobInfo(path.split("\t")[-1], date, commit)  # log is newest first: oldest wins
    return out


def head_blobs(repo: str) -> set[str]:
    p = git(["ls-tree", "-r", "HEAD"], cwd=repo)
    blobs = set()
    for raw in p.stdout.decode("utf-8", "replace").splitlines():
        parts = raw.split(None, 3)
        if len(parts) >= 3 and parts[1] == "blob":
            blobs.add(parts[2])
    return blobs


def iter_blobs(repo: str, wanted: dict[str, BlobInfo]):
    """Yields (sha, text) for every text blob up to MAX_BLOB, reading git objects only."""
    shas = [s for s in wanted]
    if not shas:
        return
    check = git(["cat-file", "--batch-check"], cwd=repo, input_bytes=("\n".join(shas) + "\n").encode())
    small = []
    for raw in check.stdout.decode().splitlines():
        parts = raw.split()
        if len(parts) == 3 and parts[1] == "blob" and int(parts[2]) <= MAX_BLOB:
            small.append(parts[0])
    for i in range(0, len(small), 2000):
        chunk = small[i:i + 2000]
        p = git(["cat-file", "--batch"], cwd=repo, input_bytes=("\n".join(chunk) + "\n").encode(), timeout=3600)
        data = p.stdout
        pos = 0
        while pos < len(data):
            nl = data.index(b"\n", pos)
            header = data[pos:nl].split()
            if len(header) < 3:
                break
            size = int(header[2])
            body = data[nl + 1: nl + 1 + size]
            pos = nl + 1 + size + 1
            if b"\x00" in body[:8000]:
                continue
            yield header[0].decode(), body.decode("utf-8", "replace")


# ───────────────────────────── findings ─────────────────────────────


@dataclass
class Finding:
    service: str
    masked: str
    repo: str
    path: str
    line: int
    date: str
    still_present: bool
    other_places: int = 0


@dataclass
class RepoResult:
    name: str
    url: str
    ok: bool = True
    error: str = ""
    findings: list = field(default_factory=list)


def scan_repo(name: str, url: str, workdir: str, local_path: str | None = None) -> RepoResult:
    res = RepoResult(name, url)
    repo = local_path
    try:
        if repo is None:
            repo = os.path.join(workdir, re.sub(r"[^A-Za-z0-9._-]", "_", name) + ".git")
            err = clone_mirror(url, repo)
            if err:
                res.ok, res.error = False, err
                return res
        origins = blob_origins(repo)
        in_head = head_blobs(repo)
        merged: dict[str, dict] = {}
        for sha, text in iter_blobs(repo, origins):
            info = origins[sha]
            for h in scan_text(text, info.path):
                fp = fingerprint(h.value)
                cur = merged.get(fp)
                present = sha in in_head
                if cur is None:
                    merged[fp] = {"f": Finding(h.service, mask(h.value), name, info.path, h.line, info.date, present),
                                  "places": {(info.path,)}}
                else:
                    f = cur["f"]
                    f.still_present = f.still_present or present
                    cur["places"].add((info.path,))
                    if info.date and (not f.date or info.date < f.date):
                        f.path, f.line, f.date = info.path, h.line, info.date
                    if f.service in ("unknown-sk", "unknown", "env") and h.service not in ("unknown-sk", "unknown", "env"):
                        f.service = h.service
        for item in merged.values():
            item["f"].other_places = len(item["places"]) - 1
            res.findings.append(item["f"])
        res.findings.sort(key=lambda f: (f.date or "9999", f.path))
    except subprocess.TimeoutExpired:
        res.ok, res.error = False, "scan took too long"
    except Exception as e:  # never echo the content: only the error type
        res.ok, res.error = False, f"internal error ({type(e).__name__})"
    finally:
        if local_path is None and repo and os.path.isdir(repo):
            shutil.rmtree(repo, ignore_errors=True)
    return res


# ───────────────────────────── report ─────────────────────────────


def build_report(owner: str, platform: str, results: list[RepoResult], listing_note: str = "") -> str:
    found = [f for r in results for f in r.findings]
    failed = [r for r in results if not r.ok]
    checked = [r for r in results if r.ok]
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = [f"# Forgotten Key Check: {owner} on {platform}", "",
         f"Checked on {when}: {len(checked)} public repositories, all branches and tags, the whole history.", ""]
    if listing_note:
        L += [f"> {listing_note}", ""]

    if found:
        L += [f"## Found {len(found)} possible key(s)", "",
              "These are **possible keys**. We did not test them against the services, so some may be dead or not keys at all. "
              "The key itself is never shown here, only its first and last characters.", "",
              "| Service | Key (masked) | Repository | File | First committed | Still in current files? |",
              "|---|---|---|---|---|---|"]
        for f in sorted(found, key=lambda f: (SERVICES.get(f.service, {}).get("order", 50), f.date or "")):
            info = service_info(f.service)
            where = f"`{f.path}` line {f.line}" + (f" (+{f.other_places} more file(s))" if f.other_places else "")
            now = "**yes**, visible in the latest version" if f.still_present else "no, only in history"
            L.append(f"| {info['name']} | `{f.masked}` | {f.repo} | {where} | {f.date or '?'} | {now} |")
        L += ["", "## What to do, in this order", "",
              "1. **Turn the key off** at the service (links below). Deleting the file or the repository is not enough: copies of public repositories live on.",
              "2. **Check the spending** for the last weeks in the service's billing page. Look for usage you don't recognise.",
              "3. **Set a spending limit and remove the card** from services you no longer use. Where the service has budget alerts, turn them on.",
              "4. **Only then clean the history** (or make the repository private). Cleaning first and revoking later leaves the key working.",
              "", "### Where to turn off each key", ""]
        for svc in sorted({f.service for f in found}, key=lambda s: SERVICES.get(s, {}).get("order", 50)):
            info = service_info(svc)
            line = f"- **{info['name']}**: {info['revoke']}"
            if info.get("billing"):
                line += f" · spending: {info['billing']}"
            if info.get("note"):
                line += f" · {info['note']}"
            L.append(line)
        L.append("")
    else:
        L += ["## No possible keys found", "",
              "That is good news, but **not a guarantee**. The scanner knows a fixed list of key shapes and file types; "
              "a key with an unusual shape, inside an image, a notebook output or a binary file can slip through. "
              "See the README section *What this check does not see*.", ""]

    if failed:
        L += ["## Not checked", "", "These repositories could **not** be checked. Their history may still hold keys:", ""]
        for r in failed:
            L.append(f"- {r.name}: {r.error}")
        L.append("")
    L += ["## Checked repositories", ""]
    for r in checked:
        L.append(f"- {r.name}: {len(r.findings)} possible key(s)")
    if not checked:
        L.append("- none")
    L += ["", "---", "Forgotten Key Check never prints, saves or sends a full key. This report is visible only to people "
          "who can see this private copy."]
    return "\n".join(L) + "\n"


# ───────────────────────────── platforms ─────────────────────────────


def http_json(url: str, token: str | None = None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode()), r.headers
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 502, 503) and attempt < 3:
                time.sleep(5 * (attempt + 1))
                continue
            raise
        except urllib.error.URLError:
            if attempt < 3:
                time.sleep(5 * (attempt + 1))
                continue
            raise


class Refuse(Exception):
    pass


PUBLIC_COPY_GITHUB = (
    "This copy of Forgotten Key Check is PUBLIC, so the report would be visible to everyone. "
    "The check refuses to run. Make the copy private: open the repository, Settings, scroll to "
    "'Danger Zone', 'Change repository visibility', 'Make private'. Then run the workflow again. "
    "Or delete this copy and create a new one with 'Use this template' and 'Private' selected."
)
PUBLIC_COPY_GITLAB = (
    "This copy of Forgotten Key Check is not private (visibility: {vis}), so the report could be seen by others. "
    "The check refuses to run. Make the project private: Settings, General, 'Visibility, project features, "
    "permissions', Project visibility: Private, Save changes. Then run the pipeline again."
)


def github_targets() -> tuple[str, list[tuple[str, str]], str]:
    owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "")
    me = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN") or None
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    if not owner or not me:
        raise Refuse("Not running inside GitHub Actions (GITHUB_REPOSITORY is missing).")

    # 1. Is this copy private? Ask the API; fall back to the event payload; if unsure, refuse.
    private = None
    try:
        data, _ = http_json(f"{api}/repos/{me}", token)
        private = data.get("private") is True and data.get("visibility", "private") != "public"
    except Exception:
        try:
            with open(os.environ.get("GITHUB_EVENT_PATH", ""), encoding="utf-8") as fh:
                ev = json.load(fh)
            repo = ev.get("repository") or {}
            if "private" in repo:
                private = repo["private"] is True
        except Exception:
            pass
    if private is not True:
        raise Refuse(PUBLIC_COPY_GITHUB if private is False else
                     "Could not confirm that this copy is private, so the check refuses to run. " + PUBLIC_COPY_GITHUB)

    # 2. Public repositories and gists of the same owner, and nobody else's.
    targets: list[tuple[str, str]] = []
    note = ""
    page = 1
    base = f"{api}/users/{urllib.parse.quote(owner)}/repos?type=owner&per_page=100"
    while True:
        try:
            data, _ = http_json(f"{base}&page={page}", token)
        except urllib.error.HTTPError as e:
            if e.code == 404 and page == 1:
                base = f"{api}/orgs/{urllib.parse.quote(owner)}/repos?type=public&per_page=100"
                continue
            raise
        if not data:
            break
        for r in data:
            if r.get("private") or r.get("visibility", "public") != "public":
                continue
            if (r.get("owner") or {}).get("login", "").lower() != owner.lower():
                continue
            targets.append((r["full_name"], r["clone_url"]))
            if r.get("has_wiki"):
                targets.append((r["full_name"] + " (wiki)", f"{server}/{r['full_name']}.wiki.git"))
        if len(data) < 100:
            break
        page += 1
    try:
        page = 1
        while True:
            data, _ = http_json(f"{api}/users/{urllib.parse.quote(owner)}/gists?per_page=100&page={page}", token)
            if not data:
                break
            for g in data:
                if g.get("public") and (g.get("owner") or {}).get("login", "").lower() == owner.lower():
                    title = ", ".join(list((g.get("files") or {}).keys())[:2]) or g["id"]
                    targets.append((f"gist {title}", g["git_pull_url"]))
            if len(data) < 100:
                break
            page += 1
    except Exception:
        note = "Public gists could not be listed, so they were not checked."
    return owner, targets, note


def gitlab_targets() -> tuple[str, list[tuple[str, str]], str]:
    vis = os.environ.get("CI_PROJECT_VISIBILITY", "")
    if vis != "private":
        raise Refuse(PUBLIC_COPY_GITLAB.format(vis=vis or "unknown"))
    api = os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4").rstrip("/")
    owner = os.environ.get("CI_PROJECT_ROOT_NAMESPACE") or os.environ.get("CI_PROJECT_NAMESPACE", "").split("/")[0]
    me = os.environ.get("CI_PROJECT_ID", "")
    if not owner:
        raise Refuse("Not running inside GitLab CI (CI_PROJECT_NAMESPACE is missing).")
    q = urllib.parse.quote(owner, safe="")
    targets: list[tuple[str, str]] = []
    # Anonymous calls: they only ever return public projects.
    for base in (f"{api}/users/{q}/projects?visibility=public&owned=false&per_page=100",
                 f"{api}/groups/{q}/projects?visibility=public&include_subgroups=true&per_page=100"):
        page = 1
        got_any = False
        while True:
            try:
                data, _ = http_json(f"{base}&page={page}")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    break
                raise
            if not isinstance(data, list) or not data:
                break
            got_any = True
            for p in data:
                if str(p.get("id")) == me or p.get("visibility") != "public":
                    continue
                ns = (p.get("namespace") or {}).get("full_path", "")
                if ns.split("/")[0].lower() != owner.lower():
                    continue
                targets.append((p["path_with_namespace"], p["http_url_to_repo"]))
            if len(data) < 100:
                break
            page += 1
        if got_any:
            break
    return owner, targets, ""


def write_outputs(report: str):
    out = os.environ.get("FKC_REPORT", "report.md")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report)
    print(report)


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--local":
        # For tests and for checking a folder on your own computer. No network.
        results = [scan_repo(os.path.basename(os.path.abspath(p)), p, "", local_path=p) for p in argv[2:]]
        write_outputs(build_report("local", "this computer", results))
        return 1 if any(r.findings for r in results) else 0
    platform = argv[1] if len(argv) > 1 else ("gitlab" if os.environ.get("GITLAB_CI") else "github")
    try:
        owner, targets, note = gitlab_targets() if platform == "gitlab" else github_targets()
    except Refuse as e:
        print(f"::error::{e}" if platform == "github" else f"ERROR: {e}")
        write_outputs(f"# Forgotten Key Check refused to run\n\n{e}\n")
        return 2
    except Exception as e:
        msg = f"Could not list the repositories ({type(e).__name__}). Nothing was checked; try again later."
        print(msg)
        write_outputs(f"# Forgotten Key Check could not start\n\n{msg}\n")
        return 3
    work = tempfile.mkdtemp(prefix="fkc-")
    results = []
    try:
        for i, (name, url) in enumerate(targets, 1):
            print(f"[{i}/{len(targets)}] {name}", flush=True)
            r = scan_repo(name, url, work)
            if name.endswith("(wiki)") and not r.ok:
                continue  # most repositories have the wiki switched on but empty
            results.append(r)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    report = build_report(owner, "GitHub" if platform == "github" else "GitLab", results, note)
    write_outputs(report)
    # A red run makes GitHub and GitLab send the owner an email, which is the point.
    if any(r.findings for r in results) or any(not r.ok for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
