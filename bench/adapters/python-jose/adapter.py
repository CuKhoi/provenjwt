"""python-jose adapter: jose.jwt.decode with an explicit algorithms list."""
import jose.jwt
from jose import jwt

from pycommon import install_clock, run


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


# python-jose has no "now" parameter; it reads datetime.utcnow()/now(UTC) in jose.jwt.
run(verify, install_clock(jose.jwt))
