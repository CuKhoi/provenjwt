"""Runs the proved `verify` on every case of attacks/tokens.jsonl and attacks/keysets.jsonl.

    bazel build //tests/corpus && python3 -I tests/corpus/run.py bazel-bin/tests/corpus/corpus

The binary reads lines from stdin: token, the server's keys as JWKs, allowed algs (each of both followed by ','),
expected iss, expected aud ('=' before a value, empty for none), whether `exp` is required (0 or 1), leeway, now.
Text is in base64url, because tokens of the corpus may hold any byte. It exits with 0 for accepted and 1 for refused.
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def jwk(secret):
    return json.dumps({"kty": "oct", "alg": "HS256", "k": b64(secret).decode()}).encode()


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    cases = [json.loads(line) for line in open(ROOT / "attacks/tokens.jsonl", encoding="utf-8")]
    for line in open(ROOT / "attacks/keysets.jsonl", encoding="utf-8"):
        case = json.loads(line)
        config = {"allowed_algs": case["allowed_algs"], "now": case["now"], "leeway": 0,
                  "expected_iss": None, "expected_aud": None}
        cases.append({**case, "config": config})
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
            jwks = [t.encode() for t in case["jwks"]] if "jwks" in case else [jwk(bytes.fromhex(c["key_hex"]))]
            lines = [b64(token), b"".join(b64(j) + b"," for j in jwks),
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
