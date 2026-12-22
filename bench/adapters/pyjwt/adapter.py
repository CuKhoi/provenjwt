"""PyJWT adapter: jwt.decode with an explicit algorithms list (PyJWT docs)."""
import jwt
import jwt.api_jwt

from pycommon import install_clock, run


def verify(token, key, cfg):
    aud = cfg.get("expected_aud")
    jwt.decode(
        token,
        key,
        algorithms=cfg["allowed_algs"],
        leeway=cfg.get("leeway", 0),
        issuer=cfg.get("expected_iss"),
        audience=aud,
        # null expected_aud means "not checked" (SCHEMA.md).
        options={"verify_aud": aud is not None, "require": ["exp"] if cfg.get("require_exp") else []},
    )


# PyJWT has no "now" parameter; it reads datetime.now() in jwt.api_jwt.
run(verify, install_clock(jwt.api_jwt))
