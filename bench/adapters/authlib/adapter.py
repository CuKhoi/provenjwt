"""Authlib adapter: authlib.jose.JsonWebToken(algorithms).decode, then claims.validate."""
# authlib.jose prints a deprecation warning (use joserfc) on stderr; run.py ignores stderr.
from authlib.jose import JsonWebKey, JsonWebToken

from pycommon import is_jwk, run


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


def paths(texts, cfg):
    jwks = [is_jwk(t) for t in texts]
    if len(texts) != 1:
        return [("KeySet", lambda token: verify(token, JsonWebKey.import_key_set({"keys": jwks}), cfg))]
    ways = [("JsonWebKey", lambda token: verify(token, JsonWebKey.import_key(jwks[0]), cfg))] if jwks[0] is not None else []
    if jwks[0] is None or jwks[0].get("kty") != "oct":
        ways.append(("text", lambda token: verify(token, texts[0], cfg)))
    return ways


run(verify, True, paths)
