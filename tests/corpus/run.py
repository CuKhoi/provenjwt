"""Runs the proved `verify` on every token of attacks/tokens.jsonl.

    bazel build //tests/corpus && python3 -I tests/corpus/run.py bazel-bin/tests/corpus/corpus

The binary reads lines from stdin: token, key, allowed algs (each followed by ','), expected iss,
expected aud ('=' before a value, empty for none), whether `exp` is required (0 or 1), leeway, now. Text is in base64url, because tokens
of the corpus may hold any byte. It exits with 0 for accepted and 1 for refused.
"""
import base64
import hashlib
import hmac
import json
import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


KEY = b"provenjwt corpus runner key 0001"

# Rules newer than the corpus: header, payload, whether `exp` is required, and what is expected at the time 1000.
MORE = [
    ('{"alg":"HS256"}', '{"sub":"a"}', False, "accept"),
    ('{"alg":"HS256"}', '{"sub":"a"}', True, "reject"),
    ('{"alg":"HS256"}', '{"exp":1001}', True, "accept"),
    ('{"alg":"HS256"}', '{"exp":1000}', True, "reject"),
    ('{"alg":"HS256","cty":"JWT"}', '{"sub":"a"}', False, "reject"),
    ('{"alg":"HS256","cty":"jWt"}', '{"sub":"a"}', False, "reject"),
    ('{"alg":"HS256","cty":"application/JWT"}', '{"sub":"a"}', False, "reject"),
    ('{"alg":"HS256","cty":["JWT"]}', '{"sub":"a"}', False, "reject"),
    ('{"alg":"HS256","cty":null}', '{"sub":"a"}', False, "reject"),
    ('{"alg":"HS256","cty":"json"}', '{"sub":"a"}', False, "accept"),
    ('{"alg":"HS256","cty":"JWT2"}', '{"sub":"a"}', False, "accept"),
]


def more():
    for header, payload, require_exp, expected in MORE:
        signed = b64(header.encode()) + b"." + b64(payload.encode())
        token = signed + b"." + b64(hmac.digest(KEY, signed, "sha256"))
        yield {
            "id": f"{header} {payload} require_exp={require_exp}", "token": token.decode(), "expected": expected,
            "config": {"key_hex": KEY.hex(), "allowed_algs": ["HS256"], "expected_iss": None, "expected_aud": None,
                       "require_exp": require_exp, "leeway": 0, "now": 1000},
        }


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    cases = [json.loads(line) for line in open(ROOT / "attacks/tokens.jsonl", encoding="utf-8")]
    cases += more()
    wrong = []
    slowest = (0.0, "")
    with tempfile.TemporaryDirectory() as large:
        subprocess.run([sys.executable, "-I", ROOT / "attacks/generate.py", "--large", large],
                       check=True, stdout=subprocess.DEVNULL)
        for case in cases:
            if "token_file" in case:
                token = pathlib.Path(large, case["token_file"]).read_bytes()
                assert hashlib.sha256(token).hexdigest() == case["token_sha256"], case["id"]
            else:
                token = case["token"].encode()
            c = case["config"]
            optional = [b"" if c[k] is None else b"=" + b64(c[k].encode()) for k in ("expected_iss", "expected_aud")]
            lines = [b64(token), b64(bytes.fromhex(c["key_hex"])),
                     b"".join(b64(a.encode()) + b"," for a in c["allowed_algs"]), *optional,
                     b"1" if c.get("require_exp") else b"0",
                     str(c["leeway"]).encode(), str(c["now"]).encode()]
            start = time.monotonic()
            status = subprocess.run([binary], input=b"\n".join(lines), timeout=60).returncode
            slowest = max(slowest, (time.monotonic() - start, case["id"]))
            got = {0: "accept", 1: "reject"}.get(status, f"exit {status}")
            if got != case["expected"]:
                wrong.append(f"{case['id']}: expected {case['expected']}, got {got}")
    accepts = sum(case["expected"] == "accept" for case in cases)
    print(*wrong, sep="\n", end="\n" if wrong else "")
    print(f"{len(cases) - len(wrong)} of {len(cases)} as expected "
          f"({accepts} to accept, {len(cases) - accepts} to refuse); slowest {slowest[0]:.3f} s, {slowest[1]}")
    sys.exit(bool(wrong))


main()
