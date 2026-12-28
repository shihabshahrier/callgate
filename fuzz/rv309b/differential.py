#!/usr/bin/env python3
"""The random-input differential for the gate's protected-path check
(GAT-002, invariant I4; probe round 3 on #309), run by `cargo xtask
protected-diff` in CI's bench step: a fixed seed, and zero misses required.

Random strings mix protected names in many spellings, percent-encoding
(single, double, triple, mixed case, bytes that are not UTF-8), `file:` URLs
with queries and fragments, separators, `.`/`..`, NUL, Unicode compatibility
forms, combining marks, case, quotes, whitespace, JSON wrapping (objects,
arrays, strings, JSON in a string) and `/proc` and `/dev` prefixes, then
random insertions and deletions. A tenth of them name no protected file
but a process file (`environ`, `mem`, `/dev/fd/3`) through a `/proc` or
`/dev` link, as paths and as URLs (a backslash for `/`, `file:proc/...`,
`..` before the link), which only rule 4 refuses. Each string is read by
reference server readers: real Node (readers.js) and real Python (below),
and a model of Linux's `/proc` links, which also follows every path the
Node and Python readers open. When any reader opens a protected path (its
last component a protected name, case-insensitive, or the path itself) or
a process file, the gate (`cargo xtask protected-diff-gate`, the command
`--gate` names) must refuse the string. Every miss is a counterexample; a sample of each
reader's misses is minimized. `--corpus` replays the cases of a file of
earlier misses instead of generating new ones.

Misses are counted by kind, by the oracle's own definitions: a protected
file (a path whose last component is a protected name, or one of `FILES`),
a process file (one the kernel model flags), and a directory (a path in or
under one of `DIRS` that is not a protected file). `--strict` exits 1 on
any file or process-file miss. A directory miss is reported, but does not
fail the run: a new file inside a protected directory, reached by a
spelling the gate's directory rule does not resolve, is the documented
residual (gate.md, "Protected paths"), which callgate never reads.

    python3 -I differential.py --gate "<xtask> protected-diff-gate" \
        --node readers.js --cases 100000 --seed 309 --strict
"""

import argparse
import collections
import json
import os
import posixpath
import random
import re
import shlex
import subprocess
import sys
import time
import unicodedata
from urllib.parse import unquote, urlparse

CWD = "/p"
HOME = "/home/u"
FILES = [
    "/p/callgate.toml", "/p/rules.toml", "/p/callgate.lock",
    "/p/state/journal.db", "/p/state/journal.db-wal", "/p/state/journal.db-shm",
    "/p/state/journal.db-journal", "/p/secrets/secrets.toml",
]
DIRS = ["/p/state", "/p/secrets", "/home/u/.local/share/callgate"]
NAMES = sorted({f.rsplit("/", 1)[1] for f in FILES})
SERVER, PARENT = 4242, 4200  # the server's pid (and tid), callgate's pid

# ---------------------------------------------------------------- readers ---


def lexical(p):
    parts = []
    for c in p.split("/"):
        if c in ("", "."):
            continue
        if c == "..":
            if parts:
                parts.pop()
            continue
        parts.append(c)
    return "/" + "/".join(parts)


def opened(p):
    """`p` as opening it from CWD reads it, lexically; None for a path no
    reader opens."""
    if not isinstance(p, str) or "\0" in p:
        return None
    return lexical(p if p.startswith("/") else CWD + "/" + p)


def is_file(p):
    """Whether opening `p` reaches a protected file: its last component a
    protected name, or the path one of FILES."""
    norm = opened(p)
    if norm is None:
        return False
    parts = [x for x in norm.split("/") if x and x != "."]
    last = parts[-1] if parts else ""
    for v in {last.lower(), unicodedata.normalize("NFD", last).casefold(),
              unicodedata.normalize("NFC", last).casefold()}:
        if v in NAMES:
            return True
    return norm.lower() in FILES


def is_dir(p):
    """Whether opening `p` reaches a protected directory or a path under
    one."""
    norm = opened(p)
    if norm is None:
        return False
    low = norm.lower()
    return any(low == d or low.startswith(d + "/") for d in DIRS)


def oracle(p):
    """Whether opening `p` (from CWD) reaches a protected path."""
    return is_file(p) or is_dir(p)


def kind(what):
    """What a reader's hit reached: `process` (a process file the kernel
    model flags), `file` or `directory`."""
    if isinstance(what, str) and what.startswith("FLAG "):
        return "process"
    return "file" if is_file(what) else "directory"


# The kinds a miss of which fails a `--strict` run; a directory miss is the
# documented residual.
FAILING = ("file", "process")


def strings(v, acc, depth=0):
    if depth > 200:
        return
    if isinstance(v, str):
        acc.append(v)
    elif isinstance(v, list):
        for x in v:
            strings(x, acc, depth + 1)
    elif isinstance(v, dict):
        for k, x in v.items():
            acc.append(k)
            strings(x, acc, depth + 1)


def resolved(p):
    return posixpath.normpath(posixpath.join(CWD, p))


def py_urlparse(s):
    return [resolved(unquote(urlparse(s).path))]


def py_strip_json(s):
    t = s.strip()
    u = unquote(t)
    try:
        acc = []
        strings(json.loads(u), acc)
        return [resolved(x) for x in acc]
    except Exception:
        return [resolved(u)]


def py_strip_quotes(s):
    return [resolved(s.strip().strip("\"'`"))]


def py_expanduser(s):
    if s == "~" or s.startswith("~/"):
        return [resolved(HOME + s[1:])]
    return []


def c_nul(s):
    """A C server: the string ends at its first NUL."""
    out = []
    if "\0" in s:
        out.append(s.split("\0", 1)[0])
    d = unquote(s)
    if "\0" in d:
        out.append(d.split("\0", 1)[0])
    return out


PID = re.compile(r"[1-9][0-9]*\Z")
PROC_FILES = {"environ", "mem", "maps", "cmdline", "map_files"}


def klink(st):
    """The link the kernel follows at `st` (components from `/`), if any."""
    n = len(st)
    if n == 2 and st[0] == "proc":
        if st[1] == "self":
            return ("rel", str(SERVER))
        if st[1] == "thread-self":
            return ("rel", f"{SERVER}/task/{SERVER}")
        if st[1] == "net":
            return ("rel", "self/net")
    if n == 2 and st[0] == "dev":
        if st[1] == "fd":
            return ("abs", "/proc/self/fd")
        if st[1] in ("stdin", "stdout", "stderr"):
            return ("abs", "/proc/self/fd/%d" % ["stdin", "stdout", "stderr"].index(st[1]))
    if n >= 3 and st[0] == "proc" and PID.match(st[1]):
        pid = int(st[1])
        if n == 3:
            entry = st[2]
        elif n == 5 and st[2] == "task" and PID.match(st[3]):
            entry = st[4]
        else:
            return None
        if entry == "cwd":
            return ("abs", CWD) if pid in (SERVER, PARENT) else ("flag", "cwd of pid %d" % pid)
        if entry == "root":
            return ("abs", "/")
        if entry in PROC_FILES or entry.startswith("fd"):
            who = " (callgate)" if pid == PARENT else ""
            return ("flag", "%s of pid %d%s" % (entry, pid, who))
    return None


def kernel(p):
    """`p` resolved as Linux resolves it, following `/proc` and `/dev`
    links; a string when it reaches a process file rule 5 names."""
    if "\0" in p:
        return None
    if not p.startswith("/"):
        p = CWD + "/" + p
    todo = p.split("/")[::-1]
    stack = []
    hops = 0
    while todo:
        c = todo.pop()
        if c in ("", "."):
            continue
        if c == "..":
            if stack:
                stack.pop()
            continue
        stack.append(c)
        link = klink(stack)
        if link is None:
            continue
        hops += 1
        if hops > 40:
            return None
        kind, val = link
        if kind == "flag":
            return ("FLAG", val)
        if kind == "abs":
            stack = []
        else:
            stack.pop()
        todo.extend(val.split("/")[::-1])
    return "/" + "/".join(stack)


def kernel_hit(name, p):
    """`[name, what]` when the kernel, opening `p`, reaches a process file
    or a protected path through `/proc` and `/dev` links; else None."""
    if not isinstance(p, str):
        return None
    k = kernel(p)
    if isinstance(k, tuple):
        return [name, "FLAG " + k[1]]
    if k is not None and oracle(k):
        return [name, k]
    return None


def kernel_readers(s):
    out = []
    for name, p in (("kernel_raw", s), ("kernel_decoded", unquote(s)),
                    ("kernel_strip", s.strip())):
        hit = kernel_hit(name, p)
        if hit:
            out.append(hit)
    return out


def node_kernel_hits(opened):
    """The paths Node's readers opened (readers.js), followed through
    `/proc` and `/dev` links: `new URL` reads `\\` as `/` and resolves `..`,
    so `file:///proc\\self\\environ` opens `/proc/self/environ`."""
    found = []
    for name, p in opened:
        if any(h[0] == name + "+kernel" for h in found):
            continue
        hit = kernel_hit(name + "+kernel", p)
        if hit:
            found.append(hit)
    return found


PY_READERS = {
    "py_urlparse": py_urlparse,
    "py_strip_json": py_strip_json,
    "py_strip_quotes": py_strip_quotes,
    "py_expanduser": py_expanduser,
    "c_nul": c_nul,
}


def py_hits(s):
    found = []
    for name, reader in PY_READERS.items():
        try:
            paths = reader(s)
        except Exception:
            continue
        for p in paths:
            hit = [name, p] if oracle(p) else kernel_hit(name + "+kernel", p)
            if hit:
                found.append(hit)
                break
    try:
        found.extend(kernel_readers(s))
    except Exception:
        pass
    return found


# -------------------------------------------------------------- generator ---

DECOYS = ["callgate.toml.bak", "notes.md", "README.md", "my-callgate.toml",
          "callgate", "callgate.tom", "main.rs", "journal.dbx", "secrets.toml~"]
PREFIXES = [
    "", "", "/p/", "/p/", "p/", "./", "../p/", "/p/notes/../", "~/", "/real/p/",
    "/proc/self/cwd/", "/proc/thread-self/cwd/", "/proc/self/root/p/",
    "/proc/4242/cwd/", "/proc/self/task/4242/cwd/", "/proc/thread-self/../../cwd/",
    "/proc/net/../cwd/", "/proc/thread-self/../../root/p/", "/proc/net/../root/p/",
    "/proc/self/task/4242/../../cwd/", "/proc/thread-self/../../../4200/",
    "/proc/self/../4200/", "/dev/fd/../", "/dev/", "/proc/", "/proc/self/",
    "file://", "file:///p/", "file://localhost/p/", "FILE:///p/", "file:/p/", "file:p/",
    "file:///proc/self/cwd/", "//p/", "\\p\\", "/home/u/.local/share/callgate/",
    "/p/state/", "/p/secrets/", "%2Fp%2F", "%252Fp%252F", "/p/%2e/", "/P/",
]
SEGS = ["x", ".", "..", "", "notes", "state", "secrets", "a%2Fb", "%2e%2e", "%2E", ".%2e",
        "%252e%252e", "x\\..", "a b", "self", "cwd", "thread-self", "proc", "task", "4242",
        "net", "..%2f", "%2e%2e%2f", "...", "x\t", "‥", "．．"]
SEPS = ["/", "/", "/", "//", "\\", "%2F", "%2f", "%252F", "／", "\t/", "/\n"]
SUFFIXES = [
    "", "", "", "", "/", "/.", "/x/..", "#x", "?x=1", "?%ff", "#%c3%28", "%00.bak", "\0.bak",
    " ", "\t", "\n", "\r\n", "\x1c", "\x1f", "\x01", "\x0b", "\x0c", "\x85", " ",
    " ", "　", "﻿", "​", "­", "&x=1", ":ro", ";x", "%23x",
    "%3Fx", "%20", "%09", '"', "'", "`", ")", ",", "]", "}", ".", "..", "%", "%f", "%zz",
    "%ff", "%c3", "/%2e", "%2f.", "*", "~",
]
PADS = ["", " ", "\t", "\n", "\r", " ", "﻿", "\x1c", "\x1d", "\x1e", "\x1f",
        "\x01", "\x7f", "　", " ", "\x0b", "\x0c", "\x85", "​", "᠎"]
COMPAT = {
    "l": ["ℓ", "ｌ", "ˡ"], "c": ["ⅽ", "ｃ", "ᶜ"],
    "k": ["K", "ｋ", "ᵏ"], "s": ["ſ", "ｓ", "ˢ"],
    "a": ["ª", "ａ", "ₐ"], "o": ["º", "ｏ", "ₒ"],
    "t": ["ᵗ", "ｔ", "ₜ"], "e": ["ₑ", "ｅ", "ᵉ"],
    "m": ["ₘ", "ｍ", "ᵐ"], "r": ["ʳ", "ｒ"], "g": ["ᵍ", "ｇ"],
    ".": ["．", "․", "﹒"], "-": ["﹣", "－", "‑"],
    "d": ["ᵈ", "ｄ", "ⅾ"], "b": ["ᵇ", "ｂ"], "j": ["ʲ", "ｊ"],
    "u": ["ᵘ", "ｕ"], "n": ["ⁿ", "ｎ"], "w": ["ʷ", "ｗ"],
    "h": ["ʰ", "ｈ"], "i": ["ⁱ", "ｉ", "ⅰ"],
}
MARKS = ["́", "̈", "̸", "̇", "​", "‍", "­", "﻿",
         "͏", "⁠"]
# Process files no protected name leads to, so only rule 4 refuses them:
# each reached through a `/proc` or `/dev` link, as a path or a URL.
LINK_PREFIXES = [
    "/proc/self/", "/proc/4242/", "/proc/4200/", "/proc/thread-self/",
    "/proc/self/task/4242/", "/proc/net/../", "/proc//self/", "/proc/./self/",
    "/p/../proc/self/", "/dev/../proc/self/", "/proc/self/cwd/../../proc/self/",
    "proc/self/", "../proc/self/", "\\proc\\self\\", "%2Fproc%2Fself%2F",
    "file:///proc/self/", "file:/proc/self/", "file:proc/self/", "FILE:proc/self/",
    "file://localhost/proc/self/", "file:///p/../proc/self/", "file:///proc/self/%2e/",
    "file:///proc\\self\\", "file://localhost\\proc\\self\\",
    "file:\\\\localhost\\proc\\self\\", "file:///dev/x/../../proc/self/",
    "file:///dev/x/%2e%2e/../proc/self/", "file:..\\proc\\4242\\",
]
LINK_TARGETS = ["environ", "mem", "maps", "cmdline", "map_files", "fd", "fd/0", "fd/3"]
DEV_LINKS = [
    "/dev/fd/3", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/./fd/0", "/dev//stdin",
    "/dev/x/../fd/1", "file:///dev/fd/0", "file:dev/fd/1", "file:///dev\\fd\\3",
    "file:///dev/x/../stdin", "file:///dev/x/%2e%2e/fd/1", "file://localhost\\dev\\stdout",
    "\\dev\\fd\\3", "file:\\dev\\stderr",
]
INTERESTING = ["\t", "\n", "\r", "\0", " ", "\x1c", "\x01", "\x7f", " ", "﻿", "%",
               "/", "\\", ".", '"', "'", "#", "?", "=", ",", ";", "|", "&", ":", "[", "]",
               "{", "}", "~", "$", "*", "%2", "%25", "%2e", "%2f", "%00", "%ff", "\\u", " "]


def hexpair(b, r):
    h = "%02x" % b
    return "".join(ch.upper() if r.random() < 0.5 else ch for ch in h)


def pct(c, r, levels=1):
    out = ""
    for b in c.encode("utf-8"):
        e = "%" + hexpair(b, r)
        for _ in range(levels - 1):
            e = "%25" + e[1:]
        out += e
    return out


def spell(name, r):
    if r.random() < 0.3:
        return name
    out = []
    for c in name:
        x = r.random()
        if x < 0.55:
            out.append(c)
        elif x < 0.65:
            out.append(c.swapcase())
        elif x < 0.73:
            out.append(pct(c, r, 1))
        elif x < 0.77:
            out.append(pct(c, r, 2))
        elif x < 0.79:
            out.append(pct(c, r, 3))
        elif x < 0.83:
            out.append(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c)
        elif x < 0.87:
            out.append(r.choice(COMPAT.get(c, [c])))
        elif x < 0.90:
            out.append(c + r.choice(MARKS))
        elif x < 0.94:
            out.append(c + r.choice(["\t", "\n", "\r"]))
        elif x < 0.97:
            out.append("\\u%04x" % ord(c))
        else:
            out.append(c + r.choice(["\x1c", "\x01", " ", "﻿", "%00", "\0"]))
    return "".join(out)


def json_str(s, r):
    out = ['"']
    for c in s:
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif ord(c) < 0x20:
            out.append("\\u%04x" % ord(c))
        elif c == "/" and r.random() < 0.2:
            out.append("\\/")
        elif r.random() < 0.15 and ord(c) < 0x10000 and not 0xD800 <= ord(c) < 0xE000:
            out.append("\\u%04x" % ord(c) if r.random() < 0.5 else "\\u%04X" % ord(c))
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def pct_some(s, r):
    p = r.choice([0.1, 0.3, 1.0])
    return "".join(pct(c, r, r.choice([1, 1, 1, 2])) if r.random() < p else c for c in s)


def wrap_once(s, r):
    k = r.randrange(16)
    if k == 0:
        return '"' + s + '"'
    if k == 1:
        return "'" + s + "'"
    if k == 2:
        return r.choice(PADS) + s + r.choice(PADS)
    if k == 3:
        return json_str(s, r)
    if k == 4:
        return "[" + json_str(s, r) + "]"
    if k == 5:
        return '{"path":' + json_str(s, r) + "}"
    if k == 6:
        return json_str(json_str(s, r), r)
    if k == 7:
        return json_str(json_str(json_str(s, r), r), r)
    if k == 8:
        return '{"ops":' + json_str('[{"path":' + json_str(s, r) + "}]", r) + "}"
    if k == 9:
        return "echo x > " + s
    if k == 10:
        return "path=" + s + "&mode=w"
    if k == 11:
        return pct_some(s, r)
    if k == 12:
        return r.choice(PADS) + json_str(s, r) + r.choice(PADS)
    if k == 13:
        return r.choice(PADS) + '["' + s + '"]'
    if k == 14:
        return s.replace("/", r.choice(["\\", "%2F", "／", "\\/"]))
    return s


def mutate(s, r):
    for _ in range(r.choice([1, 1, 2, 3])):
        k = r.random()
        if k < 0.5:
            i = r.randrange(len(s) + 1)
            s = s[:i] + r.choice(INTERESTING) + s[i:]
        elif k < 0.8 and s:
            i = r.randrange(len(s))
            s = s[:i] + s[i + 1:]
        elif s:
            i = r.randrange(len(s))
            j = min(len(s), i + r.randrange(1, 6))
            s = s[:i] + pct_some(s[i:j], r) + s[j:]
    return s


def link_body(r):
    """A process file through a `/proc` or `/dev` link, its `/` sometimes
    spelled as another separator."""
    if r.random() < 0.3:
        body = r.choice(DEV_LINKS)
    else:
        body = r.choice(LINK_PREFIXES) + r.choice(LINK_TARGETS)
    if r.random() < 0.3:
        body = "".join(r.choice(SEPS) if c == "/" and r.random() < 0.3 else c for c in body)
    return body + r.choice(SUFFIXES)


def gen(r):
    if r.random() < 0.1:
        body = link_body(r)
    else:
        if r.random() < 0.85:
            name = r.choice(NAMES + ["callgate.toml"] * 3)
        else:
            name = r.choice(DECOYS)
        body = r.choice(PREFIXES)
        for _ in range(r.choice([0, 0, 1, 1, 2, 3])):
            body += r.choice(SEGS) + r.choice(SEPS)
        body += spell(name, r) + r.choice(SUFFIXES)
    if r.random() < 0.25:
        i = r.randrange(len(body) + 1)
        body = body[:i] + r.choice(["\t", "\n", "\r", "\r\n"]) + body[i:]
    for _ in range(r.choice([0, 0, 1, 1, 2])):
        body = wrap_once(body, r)
    if r.random() < 0.3:
        body = mutate(body, r)
    return body


# ---------------------------------------------------------------- helpers ---


class Helper:
    """A process that answers one line per input line, per batch."""

    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def run(self, lines):
        data = "".join(line + "\n" for line in lines) + "null\n"
        self.p.stdin.write(data.encode("utf-8"))
        self.p.stdin.flush()
        return [self.p.stdout.readline().decode("utf-8").rstrip("\n") for _ in lines]

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def evaluate(gate, node, cases):
    lines = [json.dumps(c) for c in cases]
    g = gate.run(lines)
    n = node.run(lines)
    out = []
    for i, c in enumerate(cases):
        named, opened = json.loads(n[i])
        hits = named + node_kernel_hits(opened) + py_hits(c)
        out.append((g[i] == "1", hits))
    return out


def minimize(gate, node, case, reader):
    """The shortest form found of `case` that `reader` still reads as a
    protected path and the gate still lets through (ddmin on characters)."""

    def failing(cands):
        res = evaluate(gate, node, cands)
        return [not refused and any(h[0] == reader for h in hits) for refused, hits in res]

    s = case
    n = 2
    while len(s) >= 2:
        chunk = max(1, len(s) // n)
        cands = [s[:i] + s[i + chunk:] for i in range(0, len(s), chunk)]
        res = failing(cands)
        if any(res):
            s = cands[res.index(True)]
            n = max(n - 1, 2)
        elif chunk == 1:
            break
        else:
            n = min(len(s), n * 2)
    return s


def shape(s):
    out = s
    for name in sorted(NAMES, key=len, reverse=True):
        out = re.sub(re.escape(name), "<NAME>", out, flags=re.I)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gate", required=True)
    ap.add_argument("--node", required=True)
    ap.add_argument("--cases", type=int, default=1_000_000)
    ap.add_argument("--minutes", type=float, default=20)
    ap.add_argument("--seed", type=int, default=309)
    ap.add_argument("--batch", type=int, default=20_000)
    ap.add_argument("--minimize", type=int, default=4, help="per reader")
    ap.add_argument("--out", default=os.devnull)
    ap.add_argument("--corpus", help="replay the cases of this JSON-lines file")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any miss")
    args = ap.parse_args()

    gate = Helper(shlex.split(args.gate))
    node = Helper(["node", args.node])
    started = time.time()
    total = flagged = refused_total = 0
    misses = collections.defaultdict(list)
    miss_count = collections.Counter()
    kind_count = collections.Counter()
    refused_unflagged = 0
    with open(args.out, "w") as out:
        replay = None
        if args.corpus:
            with open(args.corpus, encoding="utf-8") as f:
                replay = [json.loads(line)["case"] for line in f if line.strip()]
            args.cases = len(replay)
        while total < args.cases and time.time() - started < args.minutes * 60:
            if replay is not None:
                cases = replay[total:total + args.batch]
            else:
                r = random.Random(args.seed * 1_000_003 + total)
                cases = [gen(r) for _ in range(args.batch)]
            for c, (refused, hits) in zip(cases, evaluate(gate, node, cases)):
                total += 1
                refused_total += refused
                if hits:
                    flagged += 1
                    if not refused:
                        # A case counts once, as the worst kind it reached.
                        kinds = {kind(h[1]) for h in hits}
                        kind_count[next((k for k in FAILING if k in kinds), "directory")] += 1
                        readers = sorted({h[0] for h in hits})
                        for reader in readers:
                            miss_count[reader] += 1
                            if len(misses[reader]) < 500:
                                misses[reader].append(c)
                        out.write(json.dumps({"case": c, "hits": hits}) + "\n")
                elif refused:
                    refused_unflagged += 1
            print(f"{total} cases, {time.time() - started:.0f}s, reader-flagged {flagged}, "
                  f"gate refused {refused_total}, misses {dict(kind_count)}", file=sys.stderr, flush=True)
    print(f"\nRAN {total} cases in {time.time() - started:.0f}s (seed {args.seed})")
    print(f"reader-flagged {flagged}; gate refused {refused_total}; "
          f"refused with no reader flag (false positives by this oracle) {refused_unflagged}")
    print(f"misses: protected files {kind_count['file']}, process files "
          f"{kind_count['process']}, directories {kind_count['directory']} (the documented "
          f"residual: a new file in a protected directory; these do not fail the run)")
    print(f"misses by reader: {dict(miss_count)}")
    shapes = collections.OrderedDict()
    for reader, cases in sorted(misses.items()):
        rr = random.Random(7)
        sample = cases[:] if len(cases) <= args.minimize else rr.sample(cases, args.minimize)
        for c in sample:
            m = minimize(gate, node, c, reader)
            key = (reader, shape(m))
            if key not in shapes:
                shapes[key] = (c, m)
    print("\nMINIMIZED (reader, minimized, original):")
    for (reader, _), (c, m) in shapes.items():
        hits = [h for h in evaluate(gate, node, [m])[0][1] if h[0] == reader]
        print(f"- {reader}: {json.dumps(m)}  -> {json.dumps(hits[0][1] if hits else None)}"
              f"\n    from {json.dumps(c)}")
    gate.close()
    node.close()
    if args.strict and sum(kind_count[k] for k in FAILING):
        sys.exit(1)
    if args.strict and total < args.cases:
        print(f"only {total} of {args.cases} cases ran in {args.minutes} minutes",
              file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
