"""Runs the example on a good token and on forged ones: python3 -I examples/check/test.py BINARY."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys

SECRET = "0123456789abcdef0123456789abcdef"  # for this test only


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk(**members):
    return json.dumps(members)


def token(header, claims, key=SECRET):
    text = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
    return text + "." + (b64(hmac.new(key.encode(), text.encode(), hashlib.sha256).digest()) if key else "")


KEY = jwk(kty="oct", alg="HS256", kid="2026-12", k=b64(SECRET.encode()))
PUBLIC = jwk(kty="RSA", alg="RS256", kid="2026-12", n="sXch", e="AQAB")

ISS = "https://issuer.example"
HS256 = {"alg": "HS256"}
GOOD = {"iss": ISS, "sub": "alice", "exp": 4102444800}
CASES = [
    ("a good token", token(HS256, GOOD), "accepted"),
    ("alg nOnE, no signature", token({"alg": "nOnE"}, GOOD, None), "refused: BadHeader"),
    ("alg none, right signature", token({"alg": "none"}, GOOD), "refused: BadHeader"),
    ("signed with another key", token(HS256, GOOD, "x" * 32), "refused: BadSignature"),
    ("another kid", token({**HS256, "kid": "2025-01"}, GOOD), "refused: UnknownKey"),
    ("exp is a string", token(HS256, {**GOOD, "exp": "4102444800"}), "refused: BadPayload"),
    ("no exp", token(HS256, {"iss": ISS, "sub": "alice"}), "refused: ClaimsRejected"),
    ("expired", token(HS256, {**GOOD, "exp": 1}), "refused: ClaimsRejected"),
    ("another issuer", token(HS256, {**GOOD, "iss": ISS + ".evil"}), "refused: ClaimsRejected"),
]

def check(key, text):
    return subprocess.run([sys.argv[1], text], env={**os.environ, "JWT_KEY": key}, capture_output=True, text=True, timeout=60)


failed = False
for name, text, expected in CASES:
    run = check(KEY, text)
    print(f"{name:26} {run.stdout.strip()} {run.stderr.strip()}")
    failed |= not run.stdout.startswith(expected) or run.returncode != (expected != "accepted")
# The classic confusion: the server has a public key, and the attacker signs with its text.
run = check(PUBLIC, token({**HS256, "kid": "2026-12"}, GOOD, PUBLIC))
print("a public key as the key    " + ("the server doesn't start" if "JWT_KEY is not a JWK of an HS256 key" in run.stderr else "WRONG"))
failed |= run.returncode == 0 or "not a JWK" not in run.stderr
sys.exit(failed)
