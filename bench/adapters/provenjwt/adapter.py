"""provenjwt adapter: one run of the proved //tests/corpus binary for each case.

Its input is described in tests/corpus/run.py. The key follows the rule for libraries that take any
string: in the confusion cases it is the public key's own text.
"""
import base64
import subprocess

from pycommon import AdapterError, run


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def verify(token, key, cfg):
    optional = [b"" if cfg[k] is None else b"=" + b64(cfg[k].encode()) for k in ("expected_iss", "expected_aud")]
    lines = [b64(token.encode()), b64(key.encode() if isinstance(key, str) else key),
             b"".join(b64(a.encode()) + b"," for a in cfg["allowed_algs"]), *optional,
             b"1" if cfg.get("require_exp") else b"0", str(cfg["leeway"]).encode(), str(cfg["now"]).encode()]
    status = subprocess.run(["/app/verify-one"], input=b"\n".join(lines), timeout=60).returncode
    if status == 1:
        raise ValueError("refused")
    if status != 0:
        raise AdapterError(f"exit {status}")


run(verify, clock_injected=True)
