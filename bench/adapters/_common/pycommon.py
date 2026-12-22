"""Case loop shared by the Python adapters.

Reads corpus cases (JSONL, attacks/SCHEMA.md) on stdin and prints one line per
case: {"id", "outcome": "accepted"|"rejected"|"error", "detail"}.

- "rejected": the library raised while verifying (any exception, fail closed).
- "accepted": the library returned without raising.
- "error": the adapter itself could not run the case (bad input, clock).
"""
import base64
import datetime as _dt
import json
import os
import sys
import time

# Large tokens (token_file) live here; run.py mounts --large-dir read-only.
LARGE_DIR = os.environ.get("LARGE_DIR", "/large")
DETAIL_MAX = 300

_NOW = [0.0]


class FrozenDatetime(_dt.datetime):
    """datetime whose now()/utcnow() return the case's config.now."""

    @classmethod
    def now(cls, tz=None):
        t = _dt.datetime.fromtimestamp(_NOW[0], tz or _dt.timezone.utc)
        return t if tz is not None else t.replace(tzinfo=None)

    @classmethod
    def utcnow(cls):
        return _dt.datetime.fromtimestamp(_NOW[0], _dt.timezone.utc).replace(tzinfo=None)


def install_clock(module):
    """Point module.datetime at FrozenDatetime.

    For libraries whose API takes no "now": the module reads the clock through
    a module-level `datetime` name. Returns False when that name is not there,
    so the caller falls back to "clock not injectable".
    """
    if getattr(module, "datetime", None) is not _dt.datetime:
        return False
    module.datetime = FrozenDatetime
    return True


def _b64url_json(segment):
    pad = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + pad))


def clock_sensitive(token, cfg):
    """True if a numeric exp/nbf gives a different verdict at config.now than now.

    Used only when the clock cannot be injected: such a case would be judged
    against the wrong time.
    """
    try:
        claims = _b64url_json(token.split(".")[1])
    except Exception:
        return False
    if not isinstance(claims, dict):
        return False
    leeway = cfg.get("leeway", 0)
    at_cfg, at_wall = cfg["now"], time.time()
    for name in ("exp", "nbf"):
        v = claims.get(name)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        if name == "exp":
            bad = lambda t: v <= t - leeway  # noqa: E731
        else:
            bad = lambda t: v > t + leeway  # noqa: E731
        if bad(at_cfg) != bad(at_wall):
            return True
    return False


def load_token(case):
    if "token" in case:
        return case["token"]
    root = os.path.realpath(LARGE_DIR)
    path = os.path.realpath(os.path.join(root, case["token_file"]))
    if not path.startswith(root + os.sep):
        raise ValueError("token_file outside the large-token directory")
    with open(path, "rb") as f:  # run.py has checked token_sha256 on the host
        return f.read().decode("utf-8")


def key_of(cfg):
    """Confusion cases hand over the public JWK text or PEM as "the key"; else key_hex bytes."""
    for field in ("public_key_jwk", "public_key_pem"):
        if cfg.get(field):
            return cfg[field]
    return bytes.fromhex(cfg["key_hex"])


class AdapterError(Exception):
    """The adapter, not the library, can't run this case."""


def emit(case_id, outcome, detail=""):
    print(json.dumps({"id": case_id, "outcome": outcome, "detail": detail[:DETAIL_MAX]}), flush=True)


def run(verify, clock_injected):
    """verify(token, key, cfg) must raise to reject."""
    for line in sys.stdin:
        if not line.strip():
            continue
        case_id = None
        try:
            case = json.loads(line)
            case_id = case["id"]
            cfg = case["config"]
            token = load_token(case)
            key = key_of(cfg)
            if not clock_injected and clock_sensitive(token, cfg):
                emit(case_id, "error", "clock not injectable")
                continue
            _NOW[0] = float(cfg["now"])
        except Exception as e:
            emit(case_id, "error", f"adapter: {type(e).__name__}: {e}")
            continue
        try:
            verify(token, key, cfg)
        except AdapterError as e:
            emit(case_id, "error", f"adapter: {e}")
        except Exception as e:
            emit(case_id, "rejected", f"{type(e).__name__}: {e}")
        else:
            emit(case_id, "accepted")
