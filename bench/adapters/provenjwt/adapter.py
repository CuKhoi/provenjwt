"""provenjwt adapter: one run of the proved //tests/corpus binary for each case.

Its input is described in tests/corpus/run.py. provenjwt takes a key as the text of a
JWK, so the bytes of `key_hex` go into one. In the confusion cases the text is the public key itself.
"""
import base64
import json
import subprocess

from pycommon import AdapterError, run


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def check(token, jwks, cfg):
    optional = [b"" if cfg.get(k) is None else b"=" + b64(cfg[k].encode()) for k in ("expected_iss", "expected_aud")]
    lines = [b64(token.encode()), b"".join(b64(j.encode()) + b"," for j in jwks),
             b"".join(b64(a.encode()) + b"," for a in cfg["allowed_algs"]), *optional,
             b"1" if cfg.get("require_exp") else b"0", str(cfg["leeway"]).encode(), str(cfg["now"]).encode()]
    status = subprocess.run(["/app/verify-one"], input=b"\n".join(lines), timeout=60).returncode
    if status == 1:
        raise ValueError("refused")
    if status != 0:
        raise AdapterError(f"exit {status}")


def verify(token, key, cfg):
    if isinstance(key, bytes):
        key = json.dumps({"kty": "oct", "alg": "HS256", "k": b64(key).decode()})
    check(token, [key], cfg)


def paths(texts, cfg):
    return [("read_key", lambda token: check(token, texts, cfg))]


run(verify, True, paths)
