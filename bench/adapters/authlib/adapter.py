"""Authlib adapter: authlib.jose.JsonWebToken(algorithms).decode, then claims.validate."""
# authlib.jose prints a deprecation warning (use joserfc) on stderr; run.py ignores stderr.
from authlib.jose import JsonWebToken

from pycommon import run


def verify(token, key, cfg):
    options = {}
    if cfg.get("expected_iss") is not None:
        options["iss"] = {"essential": True, "value": cfg["expected_iss"]}
    if cfg.get("expected_aud") is not None:
        options["aud"] = {"essential": True, "value": cfg["expected_aud"]}
    if cfg.get("require_exp"):
        options["exp"] = {"essential": True}
    claims = JsonWebToken(cfg["allowed_algs"]).decode(token, key, claims_options=options)
    # decode() checks only the signature; claims are checked here (Authlib docs).
    claims.validate(now=cfg["now"], leeway=cfg.get("leeway", 0))


run(verify, clock_injected=True)
