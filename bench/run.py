#!/usr/bin/env python3
"""Run the provenjwt attack corpus against third-party JWT libraries.

One Docker image per (adapter, version), built with network access. Each
container then runs with no network, a read-only root, no capabilities and the
corpus file (plus the optional large-token directory) mounted read-only, and
reports one outcome per case.

Python 3 stdlib only. See bench/README.md.
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import platform
import signal
import subprocess
import sys
import threading
import uuid
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parent
ADAPTERS = BENCH / "adapters"
DEFAULT_CORPUS = REPO / "attacks" / "tokens.jsonl"
FIXTURE = BENCH / "fixtures" / "sample.jsonl"
DEFAULT_RESULTS = BENCH / "results"

PREFIX = "pj-bench-"
TIMEOUT_S = 120
MAX_JOBS = 4
UNTRIAGED_NAME = "UNTRIAGED.md"
DEFAULT_WITHHOLD = BENCH / "private" / "withheld.json"  # git-ignored: it names libraries

# Every container gets exactly these flags. test_run.py asserts each one.
ISOLATION = [
    "--network", "none",
    "--read-only",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--user", "10001:10001",
    "--pids-limit", "128",
    "--memory", "512m",
    "--memory-swap", "512m",
    "--cpus", "1",
    "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
]

VERDICTS = ("PASS", "FAIL-ACCEPTED", "KNOWN-ADVISORY", "KNOWN", "FAIL-REJECTED", "STRICT-DIFF", "ERROR")


# ---------------------------------------------------------------- docker calls

def docker(args, **kw):
    """The only place that runs a process. Tests mock subprocess.run."""
    return subprocess.run(["docker", *args], capture_output=True, **kw)


_started = set()  # names of containers this run started (names are unique ids for docker rm)
_started_lock = threading.Lock()


def cleanup():
    """Remove containers this run started, plus any leftover pj-bench-* ones."""
    with _started_lock:
        ids = set(_started)
    try:
        ps = docker(["ps", "-a", "--filter", f"name={PREFIX}", "--format", "{{.ID}} {{.Names}}"], text=True, timeout=30)
        for line in (ps.stdout or "").splitlines():
            cid, _, name = line.strip().partition(" ")
            if name.startswith(PREFIX):
                ids.add(cid)
    except (OSError, subprocess.SubprocessError):
        pass
    if ids:
        try:
            docker(["rm", "-f", *sorted(ids)], timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
    with _started_lock:
        _started.difference_update(ids)


def _on_signal(signum, _frame):
    cleanup()
    os._exit(128 + signum)


# ---------------------------------------------------------------- plan

def load_targets(versions_path):
    data = json.loads(Path(versions_path).read_text())
    targets = []
    for lib in data["libraries"]:
        for v in lib["versions"]:
            targets.append({
                "library": lib["library"],
                "adapter": lib["adapter"],
                "version": v["version"],
                "role": v["role"],
                "advisory": v.get("advisory"),
                "image": f"{PREFIX}{lib['adapter']}:{v['version']}",
            })
    return targets


def load_cases(corpus):
    cases = []
    for n, line in enumerate(Path(corpus).read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            c = json.loads(line)
            if c.get("expected") not in ("accept", "reject"):
                raise ValueError(f"{corpus}:{n}: expected must be accept or reject")
            cases.append(c)
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{corpus}: duplicate case ids")
    return cases


def load_withheld(path):
    """An explicit --withhold must exist. The default is optional (it is not in git):
    without it nothing is withheld, so the gate fires on those rows instead."""
    if path is None:
        if not DEFAULT_WITHHOLD.is_file():
            return []
        path = DEFAULT_WITHHOLD
    entries = json.loads(Path(path).read_text())
    for e in entries:
        if not {"library", "version", "case_id"} <= set(e):
            raise SystemExit(f"{path}: each entry needs library, version and case_id")
    return entries


def check_large(cases, large_dir):
    """Every token_file must exist in large_dir and match its token_sha256."""
    for c in cases:
        if "token_file" in c:
            f = large_dir / c["token_file"]
            if not f.is_file():
                raise SystemExit(f"missing large token {f}")
            if c.get("token_sha256") and hashlib.sha256(f.read_bytes()).hexdigest() != c["token_sha256"]:
                raise SystemExit(f"sha256 mismatch for {f}; regenerate with attacks/generate.py --large")


def build_args(t):
    return ["build", "--tag", t["image"], "--build-arg", f"VERSION={t['version']}",
            "--file", str(ADAPTERS / t["adapter"] / "Dockerfile"), str(ADAPTERS)]


def run_args(t, corpus, name, large_dir=None):
    """docker run arguments: isolation flags and read-only corpus mounts, nothing else."""
    mounts = ["--mount", f"type=bind,source={Path(corpus).resolve()},target=/corpus/tokens.jsonl,readonly"]
    if large_dir:
        mounts += ["--mount", f"type=bind,source={Path(large_dir).resolve()},target=/large,readonly"]
    return ["run", "--interactive", "--rm", "--name", name, *ISOLATION, *mounts, t["image"]]


def container_name(t):
    return f"{PREFIX}{t['adapter']}-{t['version']}-{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------- run

def parse_output(stdout):
    out = {}
    for line in stdout.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict) and isinstance(r.get("id"), str):
            out.setdefault(r["id"], (r.get("outcome"), str(r.get("detail", ""))))
    return out


def run_target(t, corpus, cases, large_dir=None):
    """Run one container over all cases. Returns {case_id: (outcome, detail)}."""
    corpus = Path(corpus).resolve()
    name = container_name(t)
    with _started_lock:
        _started.add(name)
    note = ""
    stdout = ""
    try:
        p = docker(run_args(t, corpus, name, large_dir), input=corpus.read_bytes(), timeout=TIMEOUT_S)
        stdout = p.stdout.decode("utf-8", "replace")
        if p.returncode != 0:
            note = f"container exit {p.returncode}"
    except subprocess.TimeoutExpired as e:
        stdout = (e.stdout or b"").decode("utf-8", "replace")
        note = f"timeout after {TIMEOUT_S}s"
    finally:
        # --rm removes it on a normal exit; this covers timeouts and docker errors.
        docker(["rm", "-f", name], timeout=60)
        with _started_lock:
            _started.discard(name)
    got = parse_output(stdout)
    missing = f"no result ({note or 'case missing from output'})"
    return {c["id"]: got.get(c["id"], ("error", missing)) for c in cases}


def profile_of(case):
    """"rfc" or "strict"; a missing or unknown profile counts as "rfc" (gated, conservative)."""
    return "strict" if case.get("profile") == "strict" else "rfc"


def classify(expected, outcome, profile="rfc"):
    if outcome == "accepted":
        verdict = "PASS" if expected == "accept" else "FAIL-ACCEPTED"
    elif outcome == "rejected":
        verdict = "PASS" if expected == "reject" else "FAIL-REJECTED"
    else:
        return "ERROR"
    # A miss on a provenjwt strict-profile case is a difference, not a bypass.
    if profile == "strict" and verdict != "PASS":
        return "STRICT-DIFF"
    return verdict


def _key(e):
    return (e["library"], e["version"], e["case_id"])


def mark_known(rows, known, known_public=()):
    """Relabel FAIL-ACCEPTED rows that are already public.

    known_advisories.json -> KNOWN-ADVISORY (with "advisory"),
    known_public.json (issue, PR, changelog, docs) -> KNOWN (with "url").
    """
    adv = {_key(k): k for k in known}
    pub = {_key(k): k for k in known_public}
    for r in rows:
        if r["verdict"] != "FAIL-ACCEPTED":
            continue
        if _key(r) in adv:
            r["verdict"], r["advisory"] = "KNOWN-ADVISORY", adv[_key(r)]["advisory"]
        elif _key(r) in pub:
            r["verdict"], r["url"], r["kind"] = "KNOWN", pub[_key(r)]["url"], pub[_key(r)]["kind"]
    return rows


def untriaged(rows, known, known_public=(), withheld=()):
    """FAIL-ACCEPTED rows on rfc cases that neither known list nor the withhold list covers."""
    covered = {_key(k) for k in (*known, *known_public, *withheld)}
    return [r for r in rows if r["verdict"] == "FAIL-ACCEPTED" and _key(r) not in covered]


# ---------------------------------------------------------------- outputs

def machine_info():
    cpu = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    if not cpu and sys.platform == "darwin":
        try:
            cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    u = platform.uname()
    return {"uname": f"{u.system} {u.release} {u.version} {u.machine}",
            "cpu_model": cpu or platform.processor(), "cpu_count": os.cpu_count()}


def write_untriaged(results_dir, bad):
    lines = ["# Untriaged results (PRIVATE, do not publish)", "",
             "Each row is a FAIL-ACCEPTED that no entry in bench/known_advisories.json covers.",
             "Triage it, report it privately to the maintainers, and add it to",
             "known_advisories.json only once a public advisory exists.", "",
             "| library | version | case | detail |", "|---|---|---|---|"]
    for r in bad:
        lines.append(f"| {r['library']} | {r['version']} | {r['case_id']} | {_md(r['detail'])} |")
    (results_dir / UNTRIAGED_NAME).write_text("\n".join(lines) + "\n")


def _md(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def _cell(r):
    if r["verdict"] == "KNOWN-ADVISORY":
        ghsa = r["advisory"].split()[0]
        return f"[KNOWN-ADVISORY](https://github.com/advisories/{ghsa}) ({_md(r['advisory'])})"
    if r["verdict"] == "KNOWN":
        return f"[KNOWN]({r['url']}) ({r['kind']})"
    return r["verdict"]


def withheld_cases(rows, withheld):
    """Case ids to drop from public output: any run row matches a withhold entry."""
    w = {_key(k) for k in withheld}
    return sorted({r["case_id"] for r in rows if _key(r) in w})


def write_public(results_dir, meta, targets, cases, rows, hidden=()):
    # Withholding is per case, across every library, so no cell hints at which one.
    hidden = set(hidden)
    cases = [c for c in cases if c["id"] not in hidden]
    rows = [r for r in rows if r["case_id"] not in hidden]
    note = f"{len(hidden)} cases withheld pending maintainer contact: {', '.join(sorted(hidden))}" if hidden else ""
    meta = {**meta, "withheld_cases": sorted(hidden)}
    if note:
        meta["withheld_note"] = note
    (results_dir / "results.json").write_text(json.dumps({**meta, "results": rows}, indent=2) + "\n")
    cols = [f"{t['library']}@{t['version']}" for t in targets]
    cell = {(r["case_id"], f"{r['library']}@{r['version']}"): _cell(r) for r in rows}
    lines = ["# Bench results", "", *([note, ""] if note else []),
             f"- Date (UTC): {meta['date_utc']}",
             f"- Machine: {meta['machine']['uname']}; CPU: {meta['machine']['cpu_model']}",
             f"- Corpus: `{meta['corpus']['path']}` sha256 `{meta['corpus']['sha256']}`", "",
             "PASS = matches `expected`. FAIL-ACCEPTED = should reject, library accepted.",
             "FAIL-REJECTED = should accept, library rejected. ERROR = no verdict (see results.json).",
             "STRICT-DIFF = differs from provenjwt on a `strict` profile case (stricter than the RFCs), not a bypass.",
             "KNOWN-ADVISORY = FAIL-ACCEPTED covered by a published advisory (named in the cell).",
             "KNOWN = FAIL-ACCEPTED with no advisory but already public (linked issue, PR, changelog or docs).", "",
             "| library@version | role | advisory | image id |", "|---|---|---|---|"]
    for t in meta["libraries"]:
        lines.append(f"| {t['library']}@{t['version']} | {t['role']} | {t['advisory'] or ''} | `{t['image_id']}` |")
    lines += ["", "| case | profile | expected | " + " | ".join(cols) + " |", "|---|---|---|" + "---|" * len(cols)]
    for c in cases:
        lines.append(f"| {c['id']} | {profile_of(c)} | {c['expected']} | "
                     + " | ".join(cell.get((c["id"], col), "") for col in cols) + " |")
    for v in VERDICTS:
        counts = [sum(1 for r in rows if f"{r['library']}@{r['version']}" == col and r["verdict"] == v) for col in cols]
        lines.append(f"| **{v}** | | | " + " | ".join(str(n) for n in counts) + " |")
    (results_dir / "RESULTS.md").write_text("\n".join(lines) + "\n")


def finish(rows, known, results_dir, meta, targets, cases, known_public=(), withheld=()):
    """Disclosure gate, then outputs. Returns the exit code."""
    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    mark_known(rows, known, known_public)
    bad = untriaged(rows, known, known_public, withheld)
    if bad:
        for stale in ("RESULTS.md", "results.json"):  # never leave an older public table next to it
            (results_dir / stale).unlink(missing_ok=True)
        write_untriaged(results_dir, bad)
        print(f"{len(bad)} untriaged results, see {UNTRIAGED_NAME}")
        return 3
    write_public(results_dir, meta, targets, cases, rows, withheld_cases(rows, withheld))
    print(f"wrote {results_dir / 'RESULTS.md'} and {results_dir / 'results.json'}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default=str(DEFAULT_CORPUS), help="JSONL corpus (default attacks/tokens.jsonl)")
    ap.add_argument("--versions", default=str(BENCH / "versions.json"))
    ap.add_argument("--known", default=str(BENCH / "known_advisories.json"))
    ap.add_argument("--known-public", default=str(BENCH / "known_public.json"))
    ap.add_argument("--withhold", help=f"private JSON list of {{library, version, case_id}} rows whose cases stay out "
                                       f"of public output (default {DEFAULT_WITHHOLD.relative_to(REPO)}, if present)")
    ap.add_argument("--results-dir", default=str(DEFAULT_RESULTS))
    ap.add_argument("--large-dir", help="directory from 'attacks/generate.py --large DIR'; without it, token_file cases are ERROR")
    ap.add_argument("--jobs", type=int, default=2, help=f"containers at once, 1..{MAX_JOBS} (default 2)")
    ap.add_argument("--smoke", action="store_true", help="first adapter only, on bench/fixtures/sample.jsonl")
    ap.add_argument("--list", action="store_true", help="print the plan and exit; runs nothing")
    a = ap.parse_args(argv)
    if not 1 <= a.jobs <= MAX_JOBS:
        ap.error(f"--jobs must be between 1 and {MAX_JOBS}")

    corpus = Path(FIXTURE if a.smoke else a.corpus)
    if not corpus.is_file():
        ap.error(f"corpus not found: {corpus}")
    targets = load_targets(a.versions)
    if a.smoke:
        targets = targets[:1]
    cases = load_cases(corpus)
    known = json.loads(Path(a.known).read_text())
    known_public = json.loads(Path(a.known_public).read_text())
    withheld = load_withheld(a.withhold)
    if a.large_dir:
        check_large(cases, Path(a.large_dir))

    if a.list:
        print(f"corpus: {corpus} ({len(cases)} cases), jobs: {a.jobs}, timeout: {TIMEOUT_S}s per container")
        for t in targets:
            print(f"- {t['library']}@{t['version']} ({t['role']})")
            print("    docker " + " ".join(build_args(t)))
            print("    docker " + " ".join(run_args(t, corpus, f"{PREFIX}{t['adapter']}-{t['version']}-<random>", a.large_dir)))
        return 0

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    try:
        image_ids = {}
        for t in targets:
            print(f"building {t['image']}", file=sys.stderr, flush=True)
            b = docker(build_args(t))
            if b.returncode != 0:
                sys.stderr.write(b.stderr.decode("utf-8", "replace")[-4000:])
                print(f"build failed: {t['image']}", file=sys.stderr)
                return 2
            image_ids[t["image"]] = docker(["image", "inspect", "--format", "{{.Id}}", t["image"]],
                                           text=True).stdout.strip()
        # Progress goes to stderr and names only the target, never an outcome:
        # the gate decides what is shown.
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            futs = {ex.submit(run_target, t, corpus, cases, a.large_dir): t for t in targets}
            outcomes = {}
            for f in concurrent.futures.as_completed(futs):
                t = futs[f]
                outcomes[t["image"]] = f.result()
                print(f"ran {t['image']}", file=sys.stderr, flush=True)
    finally:
        cleanup()

    # An adapter that never ran says nothing about its library, and the gate can't see it.
    broken = [t["image"] for t in targets if all(o == "error" for o, _ in outcomes[t["image"]].values())]
    if broken:
        print(f"no case ran: {', '.join(broken)}", file=sys.stderr)
        return 2

    rows = []
    for t in targets:
        for c in cases:
            outcome, detail = outcomes[t["image"]][c["id"]]
            rows.append({"library": t["library"], "version": t["version"], "case_id": c["id"],
                         "profile": profile_of(c), "expected": c["expected"], "outcome": outcome,
                         "detail": detail, "verdict": classify(c["expected"], outcome, profile_of(c))})
    meta = {
        "date_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "machine": machine_info(),
        "corpus": {"path": str(corpus.resolve().relative_to(REPO)) if corpus.resolve().is_relative_to(REPO) else corpus.name,
                   "sha256": hashlib.sha256(corpus.read_bytes()).hexdigest(), "cases": len(cases)},
        "libraries": [{**t, "image_id": image_ids[t["image"]]} for t in targets],
    }
    return finish(rows, known, a.results_dir, meta, targets, cases, known_public, withheld)


if __name__ == "__main__":
    sys.exit(main())
