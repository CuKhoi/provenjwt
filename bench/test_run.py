"""Unit tests for bench/run.py. Stdlib only; Docker is never called (subprocess is mocked).

Run from the repo root:
    python3 -I -m unittest discover -s bench -p 'test_*.py'
"""
import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("bench_run", _HERE / "run.py")
run = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run)

TARGET = {"library": "somelib", "adapter": "pyjwt", "version": "1.2.3", "role": "latest",
          "advisory": None, "image": "pj-bench-pyjwt:1.2.3"}
CASES = [{"id": "001-a", "expected": "reject"}, {"id": "002-b", "expected": "accept"}]


def proc(rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


def row(case_id, verdict, library="somelib", version="1.2.3"):
    return {"library": library, "version": version, "case_id": case_id, "expected": "reject",
            "outcome": "accepted", "detail": "", "verdict": verdict}


META = {"date_utc": "2026-12-21T00:00:00Z", "machine": {"uname": "Linux x", "cpu_model": "cpu"},
        "corpus": {"path": "attacks/tokens.jsonl", "sha256": "0" * 64, "cases": 2},
        "libraries": [{**TARGET, "image_id": "sha256:abc"}]}


class Classify(unittest.TestCase):
    def test_matrix(self):
        self.assertEqual(run.classify("accept", "accepted"), "PASS")
        self.assertEqual(run.classify("reject", "rejected"), "PASS")
        self.assertEqual(run.classify("reject", "accepted"), "FAIL-ACCEPTED")
        self.assertEqual(run.classify("accept", "rejected"), "FAIL-REJECTED")
        for expected in ("accept", "reject"):
            for outcome in ("error", None, "ACCEPTED", "weird"):
                self.assertEqual(run.classify(expected, outcome), "ERROR")

    def test_strict_profile_misses_are_strict_diff(self):
        self.assertEqual(run.classify("reject", "accepted", "strict"), "STRICT-DIFF")
        self.assertEqual(run.classify("accept", "rejected", "strict"), "STRICT-DIFF")
        self.assertEqual(run.classify("reject", "rejected", "strict"), "PASS")
        self.assertEqual(run.classify("accept", "accepted", "strict"), "PASS")
        self.assertEqual(run.classify("reject", "error", "strict"), "ERROR")
        self.assertEqual(run.classify("reject", "accepted", "rfc"), "FAIL-ACCEPTED")

    def test_missing_or_unknown_profile_is_rfc(self):
        self.assertEqual(run.profile_of({}), "rfc")
        self.assertEqual(run.profile_of({"profile": "rfc"}), "rfc")
        self.assertEqual(run.profile_of({"profile": "Strict"}), "rfc")
        self.assertEqual(run.profile_of({"profile": "strict"}), "strict")
        self.assertEqual(run.classify("reject", "accepted", run.profile_of({})), "FAIL-ACCEPTED")


class Gate(unittest.TestCase):
    def finish(self, rows, known):
        tmp = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = run.finish(rows, known, tmp, META, [TARGET], CASES)
        return code, tmp, out.getvalue()

    def test_untriaged_blocks_public_output(self):
        rows = [row("001-a", "FAIL-ACCEPTED"), row("002-b", "PASS")]
        code, tmp, out = self.finish(rows, known=[])
        # A second gated run also removes public files left by an earlier passing run.
        (tmp / "RESULTS.md").write_text("old")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run.finish(rows, [], tmp, META, [TARGET], CASES), 3)
        self.assertEqual(code, 3)
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["UNTRIAGED.md"])
        self.assertEqual(out.strip(), "1 untriaged results, see UNTRIAGED.md")
        self.assertNotIn("somelib", out)
        self.assertIn("somelib", (tmp / "UNTRIAGED.md").read_text())

    def test_known_advisory_passes_gate(self):
        rows = [row("001-a", "FAIL-ACCEPTED"), row("002-b", "FAIL-REJECTED")]
        known = [{"library": "somelib", "version": "1.2.3", "case_id": "001-a", "advisory": "GHSA-x"}]
        code, tmp, _ = self.finish(rows, known)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["RESULTS.md", "results.json"])
        self.assertIn("| 001-a | rfc | reject | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-x)",
                      (tmp / "RESULTS.md").read_text())
        self.assertEqual(len(json.loads((tmp / "results.json").read_text())["results"]), 2)

    def test_known_pair_must_match_version(self):
        rows = [row("001-a", "FAIL-ACCEPTED", version="9.9.9")]
        known = [{"library": "somelib", "version": "1.2.3", "case_id": "001-a", "advisory": "GHSA-x"}]
        self.assertEqual(len(run.untriaged(rows, known)), 1)

    def test_strict_diff_is_public_not_gated(self):
        rows = [row("001-a", "STRICT-DIFF"), row("002-b", "PASS")]
        cases = [{"id": "001-a", "expected": "reject", "profile": "strict"}, {"id": "002-b", "expected": "accept"}]
        tmp = Path(tempfile.mkdtemp())
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = run.finish(rows, [], tmp, META, [TARGET], cases)
        self.assertEqual(code, 0)
        self.assertFalse((tmp / "UNTRIAGED.md").exists())
        md = (tmp / "RESULTS.md").read_text()
        self.assertIn("| 001-a | strict | reject | STRICT-DIFF |", md)
        self.assertIn("| 002-b | rfc | accept | PASS |", md)
        self.assertIn("STRICT-DIFF = ", md)

    def test_known_and_known_advisory_in_public_table(self):
        rows = [row("001-a", "FAIL-ACCEPTED"), row("002-b", "FAIL-ACCEPTED")]
        known = [{"library": "somelib", "version": "1.2.3", "case_id": "001-a", "advisory": "GHSA-aaaa-bbbb-cccc / CVE-1"}]
        public = [{"library": "somelib", "version": "1.2.3", "case_id": "002-b",
                   "url": "https://github.com/o/r/issues/7", "kind": "issue"}]
        tmp = Path(tempfile.mkdtemp())
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = run.finish(rows, known, tmp, META, [TARGET], CASES, public)
        self.assertEqual(code, 0)
        self.assertFalse((tmp / "UNTRIAGED.md").exists())
        md = (tmp / "RESULTS.md").read_text()
        self.assertIn("| 001-a | rfc | reject | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)", md)
        self.assertIn("| 002-b | rfc | accept | [KNOWN](https://github.com/o/r/issues/7) (issue) |", md)
        res = {r["case_id"]: r for r in json.loads((tmp / "results.json").read_text())["results"]}
        self.assertEqual(res["001-a"]["verdict"], "KNOWN-ADVISORY")
        self.assertEqual(res["002-b"]["verdict"], "KNOWN")
        self.assertEqual(res["002-b"]["url"], "https://github.com/o/r/issues/7")

    def test_gate_fires_for_row_in_neither_list(self):
        rows = [row("001-a", "FAIL-ACCEPTED"), row("002-b", "FAIL-ACCEPTED"), row("003-c", "FAIL-ACCEPTED")]
        known = [{"library": "somelib", "version": "1.2.3", "case_id": "001-a", "advisory": "GHSA-x"}]
        public = [{"library": "somelib", "version": "1.2.3", "case_id": "002-b", "url": "https://x", "kind": "pr"},
                  {"library": "somelib", "version": "9.9.9", "case_id": "003-c", "url": "https://x", "kind": "pr"}]
        tmp = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = run.finish(rows, known, tmp, META, [TARGET], CASES, public)
        self.assertEqual(code, 3)
        self.assertEqual(out.getvalue().strip(), "1 untriaged results, see UNTRIAGED.md")
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["UNTRIAGED.md"])
        self.assertIn("003-c", (tmp / "UNTRIAGED.md").read_text())

    def _withhold_run(self, rows, withheld, known=()):
        targets = [TARGET, {**TARGET, "library": "otherlib", "version": "4.5.6"}]
        meta = {**META, "libraries": META["libraries"] + [{**targets[1], "image_id": "sha256:def"}]}
        cases = [{"id": "001-a", "expected": "reject"}, {"id": "002-b", "expected": "reject"}]
        tmp = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = run.finish(rows, list(known), tmp, meta, targets, cases, (), withheld)
        return code, tmp, out.getvalue()

    def test_withheld_case_disappears_from_public_outputs(self):
        rows = [row("001-a", "FAIL-ACCEPTED", library="secretlib-x"), row("001-a", "PASS", library="otherlib", version="4.5.6"),
                row("002-b", "PASS"), row("002-b", "PASS", library="otherlib", version="4.5.6")]
        rows[0]["version"] = "1.2.3"
        withheld = [{"library": "secretlib-x", "version": "1.2.3", "case_id": "001-a"}]
        code, tmp, out = self._withhold_run(rows, withheld)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["RESULTS.md", "results.json"])
        md = (tmp / "RESULTS.md").read_text()
        data = json.loads((tmp / "results.json").read_text())
        self.assertIn("1 cases withheld pending maintainer contact: 001-a", md.splitlines()[2])
        self.assertNotIn("| 001-a |", md)
        self.assertIn("| 002-b |", md)
        self.assertEqual({r["case_id"] for r in data["results"]}, {"002-b"})
        self.assertEqual(data["withheld_cases"], ["001-a"])
        for f in tmp.iterdir():
            self.assertNotIn("secretlib-x", f.read_text(), f.name)
        self.assertNotIn("secretlib-x", out)

    def test_gate_still_fires_next_to_withheld_rows(self):
        rows = [row("001-a", "FAIL-ACCEPTED"), row("002-b", "FAIL-ACCEPTED", library="otherlib", version="4.5.6")]
        withheld = [{"library": "somelib", "version": "1.2.3", "case_id": "001-a"}]
        code, tmp, out = self._withhold_run(rows, withheld)
        self.assertEqual(code, 3)
        self.assertEqual(out.strip(), "1 untriaged results, see UNTRIAGED.md")
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["UNTRIAGED.md"])
        text = (tmp / "UNTRIAGED.md").read_text()
        self.assertIn("002-b", text)
        self.assertNotIn("001-a", text)

    def test_withhold_matches_version_too(self):
        rows = [row("001-a", "FAIL-ACCEPTED")]
        withheld = [{"library": "somelib", "version": "0.0.1", "case_id": "001-a"}]
        self.assertEqual(run.withheld_cases(rows, withheld), [])
        self.assertEqual(len(run.untriaged(rows, [], [], withheld)), 1)

    def test_withhold_file_loading(self):
        tmp = Path(tempfile.mkdtemp())
        with mock.patch.object(run, "DEFAULT_WITHHOLD", tmp / "missing.json"):
            self.assertEqual(run.load_withheld(None), [])
        with self.assertRaises(FileNotFoundError):
            run.load_withheld(tmp / "missing.json")
        bad = tmp / "bad.json"
        bad.write_text('[{"library": "x"}]')
        with self.assertRaises(SystemExit):
            run.load_withheld(bad)
        self.assertTrue(str(run.DEFAULT_WITHHOLD).endswith("bench/private/withheld.json"))

    def test_shipped_known_public_is_well_formed(self):
        public = json.loads((_HERE / "known_public.json").read_text())
        known = json.loads((_HERE / "known_advisories.json").read_text())
        targets = {(t["library"], t["version"]) for t in run.load_targets(_HERE / "versions.json")}
        keys = [run._key(k) for k in public]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertFalse(set(keys) & {run._key(k) for k in known})
        for k in public:
            self.assertEqual(set(k), {"library", "version", "case_id", "url", "kind"})
            self.assertIn((k["library"], k["version"]), targets)
            self.assertIn(k["kind"], ("issue", "pr", "docs", "changelog"))
            self.assertTrue(k["url"].startswith("https://"))

    def test_rfc_fail_accepted_next_to_strict_diff_still_gates(self):
        rows = [row("001-a", "STRICT-DIFF"), row("002-b", "FAIL-ACCEPTED")]
        self.assertEqual([r["case_id"] for r in run.untriaged(rows, [])], ["002-b"])

    def test_only_fail_accepted_is_gated(self):
        rows = [row("a", "FAIL-REJECTED"), row("b", "ERROR"), row("c", "PASS")]
        self.assertEqual(run.untriaged(rows, []), [])

    def test_shipped_known_advisories_are_well_formed(self):
        known = json.loads((_HERE / "known_advisories.json").read_text())
        targets = {(t["library"], t["version"]) for t in run.load_targets(_HERE / "versions.json")}
        for k in known:
            self.assertEqual(set(k) - {"note"}, {"library", "version", "case_id", "advisory"})
            self.assertIn((k["library"], k["version"]), targets)
            self.assertIn("GHSA-", k["advisory"])


class DockerArgs(unittest.TestCase):
    def setUp(self):
        self.args = run.run_args(TARGET, "/data/attacks/tokens.jsonl", "pj-bench-x", "/data/large")
        self.joined = " ".join(self.args)

    def assertFlag(self, flag, value=None):
        self.assertIn(flag, self.args)
        if value is not None:
            self.assertEqual(self.args[self.args.index(flag) + 1], value)

    def test_isolation_flags(self):
        self.assertFlag("--network", "none")
        self.assertFlag("--read-only")
        self.assertFlag("--cap-drop", "ALL")
        self.assertFlag("--security-opt", "no-new-privileges")
        self.assertFlag("--user", "10001:10001")
        self.assertFlag("--pids-limit", "128")
        self.assertFlag("--memory", "512m")
        self.assertFlag("--cpus", "1")
        self.assertFlag("--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m")

    def test_no_privilege_no_socket_only_readonly_corpus_mounts(self):
        self.assertNotIn("--privileged", self.args)
        self.assertNotIn("docker.sock", self.joined)
        for bad in ("--volume", "-v", "--volumes-from", "--device", "--cap-add", "--pid", "--ipc", "--net", "host"):
            self.assertNotIn(bad, self.args)
        mounts = [self.args[i + 1] for i, a in enumerate(self.args) if a == "--mount"]
        self.assertEqual(mounts, [
            "type=bind,source=/data/attacks/tokens.jsonl,target=/corpus/tokens.jsonl,readonly",
            "type=bind,source=/data/large,target=/large,readonly",
        ])
        without_large = run.run_args(TARGET, "/data/attacks/tokens.jsonl", "pj-bench-x")
        self.assertEqual(without_large.count("--mount"), 1)

    def test_run_is_interactive_and_removed(self):
        self.assertEqual(self.args[0], "run")
        self.assertIn("--interactive", self.args)
        self.assertIn("--rm", self.args)

    def test_name_and_image_prefix(self):
        self.assertFlag("--name", "pj-bench-x")
        self.assertTrue(run.container_name(TARGET).startswith("pj-bench-"))
        self.assertTrue(self.args[-1].startswith("pj-bench-"))

    def test_build_passes_version(self):
        b = run.build_args(TARGET)
        self.assertIn("VERSION=1.2.3", b)
        self.assertNotIn("--privileged", b)


class RunTarget(unittest.TestCase):
    def setUp(self):
        self.corpus = Path(tempfile.mkdtemp()) / "tokens.jsonl"
        self.corpus.write_text("{}\n")

    @staticmethod
    def name_of(cmd):
        return cmd[cmd.index("--name") + 1]

    def test_missing_case_is_error_and_container_removed(self):
        calls = []

        def fake(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "run":
                self.assertEqual(kw["timeout"], 120)
                self.assertEqual(kw["input"], b"{}\n")
                self.assertIn(self.name_of(cmd), run._started)
                return proc(stdout=b'{"id": "001-a", "outcome": "accepted", "detail": ""}\nnoise\n')
            return proc()

        with mock.patch.object(run.subprocess, "run", side_effect=fake):
            got = run.run_target(TARGET, self.corpus, CASES)
        self.assertEqual(got["001-a"], ("accepted", ""))
        self.assertEqual(got["002-b"][0], "error")
        name = self.name_of(calls[0])
        self.assertTrue(name.startswith("pj-bench-"))
        self.assertIn(["docker", "rm", "-f", name], calls)
        self.assertEqual(run._started, set())

    def test_timeout_removes_container(self):
        calls = []

        def fake(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "run":
                raise subprocess.TimeoutExpired(cmd, 120)
            return proc()

        with mock.patch.object(run.subprocess, "run", side_effect=fake):
            got = run.run_target(TARGET, self.corpus, CASES)
        self.assertEqual({o for o, _ in got.values()}, {"error"})
        self.assertIn("timeout", got["001-a"][1])
        self.assertIn(["docker", "rm", "-f", self.name_of(calls[0])], calls)

    def test_cleanup_only_touches_prefixed_containers(self):
        calls = []
        run._started.add("mine1")

        def fake(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "ps":
                return proc(stdout="aaa pj-bench-pyjwt-1-x\nbbb other-pj-bench-y\nccc web\n")
            return proc()

        with mock.patch.object(run.subprocess, "run", side_effect=fake):
            run.cleanup()
        rm = [c for c in calls if c[1] == "rm"]
        self.assertEqual(rm, [["docker", "rm", "-f", "aaa", "mine1"]])
        self.assertEqual(run._started, set())


class Cli(unittest.TestCase):
    def test_list_runs_nothing(self):
        out = io.StringIO()
        with mock.patch.object(run.subprocess, "run") as sp, contextlib.redirect_stdout(out):
            self.assertEqual(run.main(["--smoke", "--list"]), 0)
        sp.assert_not_called()
        self.assertIn("pj-bench-", out.getvalue())

    def test_jobs_capped(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            run.main(["--smoke", "--list", "--jobs", "5"])

    def test_fixture_loads(self):
        cases = run.load_cases(run.FIXTURE)
        self.assertEqual([c["expected"] for c in cases], ["accept", "reject", "reject"])


if __name__ == "__main__":
    unittest.main()
