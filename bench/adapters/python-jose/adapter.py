"""python-jose adapter: jose.jwt.decode with an explicit algorithms list."""
import jose.jwt
from jose import jwt

from pycommon import install_clock, is_jwk, run


def verify(token, key, cfg):
    aud = cfg.get("expected_aud")
    jwt.decode(
        token,
        key,
        algorithms=cfg["allowed_algs"],
        audience=aud,
        issuer=cfg.get("expected_iss"),
        # null expected_aud means "not checked" (SCHEMA.md).
        options={
            "leeway": cfg.get("leeway", 0),
            "verify_aud": aud is not None,
            "require_exp": cfg.get("require_exp", False),
        },
    )


def paths(texts, cfg):
    # decode() takes a JWK Set, a JWK or a text.
    if len(texts) != 1:
        return [("JWK Set", lambda token: verify(token, {"keys": [is_jwk(t) for t in texts]}, cfg))]
    jwk = is_jwk(texts[0])
    ways = [("JWK", lambda token: verify(token, jwk, cfg))] if jwk is not None else []
    if jwk is None or jwk.get("kty") != "oct":
        ways.append(("text", lambda token: verify(token, texts[0], cfg)))
    return ways


# python-jose has no "now" parameter; it reads datetime.utcnow()/now(UTC) in jose.jwt.
run(verify, install_clock(jose.jwt), paths)
