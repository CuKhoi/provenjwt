"""PyJWT adapter: jwt.decode with an explicit algorithms list (PyJWT docs)."""
import jwt
import jwt.api_jwt

from pycommon import install_clock, is_jwk, run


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


def paths(texts, cfg):
    def decode(token, key):
        verify(token, key, cfg)

    jwks = [is_jwk(t) for t in texts]
    if len(texts) != 1:
        # The documented way to choose by kid, with the set at hand instead of fetched.
        client = jwt.PyJWKClient("https://keys.invalid/")
        client.fetch_data = lambda: {"keys": jwks}
        return [("PyJWKClient", lambda token: decode(token, client.get_signing_key_from_jwt(token)))]
    ways = []
    if jwks[0] is not None:
        ways.append(("PyJWK", lambda token: decode(token, jwt.PyJWK.from_json(texts[0]))))
    if jwks[0] is None or jwks[0].get("kty") != "oct":
        ways.append(("text", lambda token: decode(token, texts[0])))
    return ways


# PyJWT has no "now" parameter; it reads datetime.now() in jwt.api_jwt.
run(verify, install_clock(jwt.api_jwt), paths)
