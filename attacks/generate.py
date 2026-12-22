#!/usr/bin/env python3
"""Generate the provenjwt attack token corpus (attacks/tokens.jsonl).

Python 3 standard library only. Deterministic: fixed keys, fixed `now`, no randomness.

    python3 -I attacks/generate.py             # write tokens.jsonl and the README table
    python3 -I attacks/generate.py --check     # regenerate into a temp dir, compare byte for byte
    python3 -I attacks/generate.py --large DIR # write the large size tokens (not in git) into DIR

Before anything is written, two self-checks run over every case:
  1. HMAC check: cases tagged sig="valid" must carry a correct HMAC under config.key_hex
     (after lenient decoding: padding, +/ alphabet, stray bits and surrounding whitespace are
     tolerated), so the reject verdict cannot come from "bad signature" alone. Cases tagged
     sig="forged" must NOT verify under config.key_hex (the point is the wrong key).
     Every accept case must be sig="valid".
  2. Reference check: a small reference verifier written from the provenjwt rules (see README)
     must reach `expected` for every case.

The README case table (between the cases:begin/cases:end markers) is generated too, so
--check also catches a stale table. The README prose is hand-written; only the table is replaced.
"""

import base64
import filecmp
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

NOW = 1767225600  # 2026-01-01T00:00:00Z
KEY = b"provenjwt attack corpus key 0001"  # 32 bytes, test-only secret
assert len(KEY) == 32
PEM = (HERE / "keys" / "rsa_public.pem").read_bytes()
ISS = "https://issuer.example"
AUD = "api.example"
LEEWAY = 60
MIN_KEY = 32  # bytes; shorter HMAC keys (including empty) reject
MAX_TOKEN = 65536  # bytes; longer tokens reject
MAX_HEADER = 4096  # base64url characters; longer headers reject
MAX_DEPTH = 32  # JSON nesting; top-level object = 1, arrays and objects both count

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# ---------------------------------------------------------------- references

GHSA = {
    "CVE-2026-22817": [
        "https://github.com/advisories/GHSA-f67f-6cw9-8mq4",
        "https://github.com/honojs/hono/security/advisories/GHSA-f67f-6cw9-8mq4",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-22817",
    ],
    "CVE-2026-44699": [
        "https://github.com/benmcollins/libjwt/security/advisories/GHSA-q843-6q5f-w55g",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-44699",
    ],
    "CVE-2026-48526": [
        "https://github.com/advisories/GHSA-xgmm-8j9v-c9wx",
        "https://github.com/jpadilla/pyjwt/security/advisories/GHSA-xgmm-8j9v-c9wx",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-48526",
    ],
    "CVE-2026-25537": [
        "https://github.com/advisories/GHSA-h395-gr6q-cpjc",
        "https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-25537",
    ],
    "CVE-2026-5430": [
        "https://github.com/advisories/GHSA-j7vh-5w8q-4m4x",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-5430",
        "https://security.docs.wso2.com/en/latest/security-announcements/security-advisories/2026/WSO2-2026-5328/",
    ],
}
RFC = "https://www.rfc-editor.org/rfc/"
CAT_REFS = {
    "alg": [RFC + "rfc8725#section-3.1", RFC + "rfc7518#section-3.6"],
    "signature": [RFC + "rfc7515#section-2", RFC + "rfc4648#section-3.5", RFC + "rfc7518#section-3.2"],
    "key": [RFC + "rfc7518#section-3.2", RFC + "rfc8725#section-3.5"],
    "encoding": [RFC + "rfc7515#section-2", RFC + "rfc4648#section-3.5", RFC + "rfc8259#section-8.1"],
    "structure": [RFC + "rfc7515#section-7.1", RFC + "rfc7515#section-4.1.11", RFC + "rfc7516#section-9"],
    "json": [RFC + "rfc7515#section-4", RFC + "rfc8259#section-4", RFC + "rfc7159#section-9"],
    "claims": [RFC + "rfc7519#section-4.1"],
    "size": [],
    "benign": [RFC + "rfc7515#appendix-A.1"],
}

# ---------------------------------------------------------------- helpers


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def mac(key: bytes, signing_input: str, hname: str = "sha256") -> bytes:
    return hmac.new(key, signing_input.encode("ascii"), getattr(hashlib, hname)).digest()


def J(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def jws(h: bytes, p: bytes, key: bytes = KEY, hname: str = "sha256") -> str:
    si = b64u(h) + "." + b64u(p)
    return si + "." + b64u(mac(key, si, hname))


def signed(si: str, key: bytes = KEY, hname: str = "sha256") -> str:
    """Append a valid signature over the literal (possibly malformed) signing input."""
    return si + "." + b64u(mac(key, si, hname))


def lenient_b64(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def lenient_split(token: str):
    parts = token.strip().split(".")
    return parts[0] + "." + parts[1], parts[2]


H0 = J({"alg": "HS256", "typ": "JWT"})


def P(**kw) -> bytes:
    """Default valid payload; keyword None removes a claim."""
    d = {"sub": "alice", "iat": NOW - 60, "exp": NOW + 3600}
    for k, v in kw.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    return J(d)


def raw_payload(claims: str) -> bytes:
    """Payload with hand-written claim text, so number/duplicate spelling is exact."""
    return ('{"sub":"alice",' + claims + "}").encode()


def cfg(**kw) -> dict:
    c = {
        "allowed_algs": ["HS256"],
        "key_hex": KEY.hex(),
        "public_key_pem": None,
        "public_key_jwk": None,
        "expected_iss": None,
        "expected_aud": None,
        "leeway": 0,
        "now": NOW,
    }
    for k in kw:
        assert k in c or k == "require_exp", k  # optional, see SCHEMA.md
    c.update(kw)
    return c


def der_rsa_jwk(pem: bytes) -> str:
    """RSA SubjectPublicKeyInfo PEM -> compact public JWK JSON text (kty, n, e)."""
    der = base64.b64decode(b"".join(l for l in pem.splitlines() if not l.startswith(b"-----")))

    def tlv(buf, i):
        tag, ln = buf[i], buf[i + 1]
        i += 2
        if ln & 0x80:
            nb = ln & 0x7F
            ln = int.from_bytes(buf[i:i + nb], "big")
            i += nb
        return tag, buf[i:i + ln], i + ln

    tag, spki, _ = tlv(der, 0)
    assert tag == 0x30
    tag, _algid, i = tlv(spki, 0)
    assert tag == 0x30
    tag, bits, _ = tlv(spki, i)
    assert tag == 0x03 and bits[0] == 0
    tag, rsa, _ = tlv(bits[1:], 0)
    assert tag == 0x30
    tag, n, i = tlv(rsa, 0)
    assert tag == 0x02
    tag, e, _ = tlv(rsa, i)
    assert tag == 0x02
    return json.dumps({"kty": "RSA", "n": b64u(n.lstrip(b"\0")), "e": b64u(e.lstrip(b"\0"))},
                      separators=(",", ":"))


JWK = der_rsa_jwk(PEM)
PEM_STR = PEM.decode("ascii")

# ---------------------------------------------------------------- case list

CASES = []


def add(id, category, title, idea, token, expected, reason, *, cve=(), refs=None, config=None,
        sig=None, hname="sha256", token_file=False):
    assert re.fullmatch(r"\d{3}-[a-z0-9-]+", id), id
    assert expected in ("accept", "reject")
    if refs is None:
        refs = [u for c in cve for u in GHSA[c]] + CAT_REFS[category]
    CASES.append({
        "id": id, "title": title, "category": category, "cve": list(cve), "references": list(refs),
        "idea": idea, "token": token, "config": config or cfg(), "expected": expected,
        "reason": reason, "_sig": sig, "_hname": hname, "_file": token_file,
    })


def build_cases():
    V = "valid"
    F = "forged"

    # ---- benign
    add("001-benign-minimal", "benign", "Minimal header {\"alg\":\"HS256\"}, no claims",
        "Baseline: the smallest correct HS256 token.",
        jws(b'{"alg":"HS256"}', b'{"sub":"alice"}'), "accept",
        "Well-formed, alg allowed, signature valid; exp/nbf absent so not checked.", sig=V)
    add("002-benign-typ-kid", "benign", "Header with typ JWT and kid, exp in future",
        "Baseline with common header fields.",
        jws(J({"alg": "HS256", "typ": "JWT", "kid": "key-1"}), P()), "accept",
        "Unknown/advisory header fields (typ, kid) do not change the verdict.", sig=V)
    add("003-benign-all-claims", "benign", "All registered claims valid, iss and aud configured",
        "Baseline with iss, aud, exp, nbf, iat, jti all valid.",
        jws(H0, P(iss=ISS, aud=AUD, nbf=NOW - 60, jti="id-1")), "accept",
        "iss and aud match exactly, now < exp, nbf <= now.", sig=V,
        config=cfg(expected_iss=ISS, expected_aud=AUD))
    add("004-benign-json-whitespace", "benign", "Insignificant JSON whitespace in header and payload",
        "Parsers must allow RFC 8259 whitespace around tokens.",
        jws(b'{ "alg" : "HS256" ,\n "typ" : "JWT" }', b' {"sub" : "alice", "exp" : 1767229200} '),
        "accept", "Whitespace is valid JSON; signature covers the bytes as sent.", sig=V)
    add("005-benign-utf8-claim", "benign", "Non-ASCII UTF-8 claim value",
        "Valid multibyte UTF-8 must not be mangled before parsing.",
        jws(H0, '{"sub":"Nguyễn Văn A","exp":1767229200}'.encode()), "accept",
        "Valid UTF-8 JSON object, valid signature.", sig=V)
    add("006-benign-exp-max", "benign", "exp = 2^64 - 1 (largest allowed)",
        "Upper edge of the allowed integer range.",
        jws(H0, raw_payload('"exp":18446744073709551615')), "accept",
        "exp is an integer in [0, 2^64) and now < exp.", sig=V)
    add("007-benign-iss-escaped", "benign", "iss written with JSON escapes (\\/)",
        "iss compared after JSON unescaping, not as raw bytes.",
        jws(H0, raw_payload('"iss":"https:\\/\\/issuer.example","exp":1767229200')), "accept",
        "Unescaped iss equals expected_iss exactly.", sig=V, config=cfg(expected_iss=ISS))

    # ---- alg
    for i, (nm, alg) in enumerate([("lower", "none"), ("title", "None"), ("mixed", "nOnE"),
                                   ("upper", "NONE"), ("trailing-space", "none ")]):
        add(f"{10 + i:03d}-alg-none-{nm}", "alg", f"alg {json.dumps(alg)} with empty signature",
            "Unsigned token, hoping the verifier honours alg none (case-insensitively).",
            b64u(J({"alg": alg, "typ": "JWT"})) + "." + b64u(P()) + ".", "reject",
            "none is never accepted; alg must be in allowed_algs by exact comparison.")
    add("015-alg-none-hmac-sig", "alg", "alg none but carrying a valid HMAC signature",
        "Verifier that skips signature checks for none but still finds a signature.",
        jws(J({"alg": "none"}), P()), "reject", "none is not in allowed_algs.", sig=V)
    add("016-alg-none-allowed", "alg", "alg none listed in allowed_algs",
        "Misconfigured allow list that includes none.",
        b64u(J({"alg": "none"})) + "." + b64u(P()) + ".", "reject",
        "none is never accepted, even when allow-listed.", config=cfg(allowed_algs=["HS256", "none"]))
    add("017-alg-hs256-trailing-space", "alg", "alg \"HS256 \" (trailing space), valid HMAC",
        "Verifier that trims alg before comparing.",
        jws(J({"alg": "HS256 "}), P()), "reject", "Exact byte comparison: \"HS256 \" != \"HS256\".",
        sig=V)
    add("018-alg-hs256-lowercase", "alg", "alg \"hs256\", valid HMAC",
        "Verifier that compares alg case-insensitively.",
        jws(J({"alg": "hs256"}), P()), "reject", "Exact byte comparison: \"hs256\" != \"HS256\".",
        sig=V)
    add("019-alg-unicode-escape", "alg", "alg written as \"\\u0048S256\", valid HMAC",
        "Escape-encoded alg; checks the verifier compares the decoded string, not raw bytes.",
        jws(b'{"alg":"\\u0048S256"}', P()), "accept",
        "Comparison is after JSON string unescaping: \\u0048S256 decodes to HS256, which is "
        "allowed, and the signature is valid. A verifier that rejects is safe but not conformant.",
        sig=V)
    add("020-alg-missing", "alg", "No alg in header, valid HMAC",
        "Verifier that defaults a missing alg to the configured one.",
        jws(J({"typ": "JWT"}), P()), "reject", "alg is required and must be in allowed_algs.", sig=V)
    add("021-alg-number", "alg", "alg is a number (256)", "Type confusion on alg.",
        jws(b'{"alg":256}', P()), "reject", "alg must be a JSON string.", sig=V)
    add("022-alg-array", "alg", "alg is an array [\"HS256\"]", "Type confusion on alg (array of one).",
        jws(b'{"alg":["HS256"]}', P()), "reject", "alg must be a JSON string.", sig=V)
    add("023-alg-null", "alg", "alg is null", "Type confusion on alg.",
        jws(b'{"alg":null}', P()), "reject", "alg must be a JSON string.", sig=V)
    add("024-alg-empty-string", "alg", "alg is the empty string", "Empty alg treated as default.",
        jws(b'{"alg":""}', P()), "reject", "\"\" is not in allowed_algs.", sig=V)
    add("025-alg-nul-suffix", "alg", "alg \"HS256\\u0000\" (NUL after name)",
        "C-string comparison that stops at NUL.",
        jws(b'{"alg":"HS256\\u0000"}', P()), "reject",
        "Exact comparison after unescaping: 6 bytes != \"HS256\"; also, a JSON string "
        "containing U+0000 rejects.", sig=V)

    # CVE-2026-5430 (WSO2): alg outside the configured list.
    add("030-wso2-hs384-not-allowed", "alg", "HS384 correctly signed, allow list HS256 only",
        "Token signed with an algorithm the server never configured.",
        jws(J({"alg": "HS384", "typ": "JWT"}), P(), hname="sha384"), "reject",
        "HS384 not in allowed_algs.", cve=["CVE-2026-5430"], sig=V, hname="sha384")
    add("031-wso2-hs512-not-allowed", "alg", "HS512 correctly signed, allow list HS256 only",
        "Token signed with an algorithm the server never configured.",
        jws(J({"alg": "HS512", "typ": "JWT"}), P(), hname="sha512"), "reject",
        "HS512 not in allowed_algs.", cve=["CVE-2026-5430"], sig=V, hname="sha512")
    add("032-wso2-hs384-allowed-unsupported", "alg", "HS384 correctly signed and allow-listed",
        "Allow list contains an algorithm the verifier does not implement.",
        jws(J({"alg": "HS384"}), P(), hname="sha384"), "reject",
        "provenjwt profile: only HS256 is supported, so HS384 rejects even if allow-listed. "
        "A general library supporting HS384 would accept.",
        cve=["CVE-2026-5430"], sig=V, hname="sha384", config=cfg(allowed_algs=["HS256", "HS384"]))
    add("033-wso2-hs256-not-in-list", "alg", "HS256 correctly signed, allow list HS384 only",
        "Verifier that always accepts its native algorithm regardless of configuration.",
        jws(J({"alg": "HS256"}), P()), "reject", "HS256 not in allowed_algs.",
        cve=["CVE-2026-5430"], sig=V, config=cfg(allowed_algs=["HS384"]))
    add("034-wso2-rs256-header-hmac", "alg", "alg RS256 header with an HMAC-SHA256 signature",
        "Header claims an unconfigured algorithm; verifier dispatches on it anyway.",
        jws(J({"alg": "RS256"}), P()), "reject", "RS256 not in allowed_algs (and unsupported).",
        cve=["CVE-2026-5430"], sig=V)

    # CVE-2026-22817 (Hono): verifier lets header alg pick the algorithm.
    add("040-hono-hs256-pem-rs256-only", "alg",
        "HS256 token HMAC-signed with the RSA public PEM; server allows RS256 only",
        "Server expects RS256 with a public key; attacker switches alg to HS256 and uses the "
        "public key bytes as HMAC secret, hoping the header alg is honoured.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=PEM), "reject",
        "HS256 not in allowed_algs; header alg must never select the algorithm.",
        cve=["CVE-2026-22817"], sig=F,
        config=cfg(allowed_algs=["RS256"], public_key_pem=PEM_STR))
    add("041-hono-hs256-real-key-rs256-only", "alg",
        "HS256 token correctly signed with the HMAC key; server allows RS256 only",
        "Even a correctly signed HS256 token must not pass when the server expects RS256.",
        jws(J({"alg": "HS256"}), P(sub="admin")), "reject", "HS256 not in allowed_algs.",
        cve=["CVE-2026-22817"], sig=V, config=cfg(allowed_algs=["RS256"], public_key_pem=PEM_STR))
    add("042-hono-rs256-junk-sig-hs256-default", "alg",
        "alg RS256 with junk signature against an HS256-only server",
        "Header alg names an algorithm other than the configured default.",
        b64u(J({"alg": "RS256", "typ": "JWT"})) + "." + b64u(P()) + "." + b64u(b"\x01" * 256),
        "reject", "RS256 not in allowed_algs.", cve=["CVE-2026-22817"])

    # CVE-2026-44699 (libjwt): RSA JWK without alg used as zero-length HMAC key.
    add("045-libjwt-empty-key-forgery", "key", "HS256 token signed with a 0-byte HMAC key",
        "Verifier that ends up running HMAC with an empty key (e.g. RSA JWK without alg).",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=b""), "reject",
        "Signature does not verify under the configured non-empty key; the point is that the "
        "verifier must not substitute an empty key.", cve=["CVE-2026-44699"], sig=F)
    add("046-libjwt-empty-key-config", "key", "Empty-key token against an empty-key configuration",
        "Configuration whose effective HMAC key is empty; token \"validly\" signed with it.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=b""), "reject",
        "Empty key always rejects, even though the HMAC matches.",
        cve=["CVE-2026-44699"], sig=V, config=cfg(key_hex=""))
    add("047-libjwt-empty-key-rsa-config", "key",
        "Empty-key HS256 token; server holds an RSA public key and allows RS256 only",
        "The libjwt setup: RSA key loaded without alg, token header says HS256.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=b""), "reject",
        "HS256 not in allowed_algs; RSA key must never become an HMAC key.",
        cve=["CVE-2026-44699"], sig=F, config=cfg(allowed_algs=["RS256"], public_key_pem=PEM_STR))

    # CVE-2026-48526 (PyJWT): public key text as HMAC secret.
    add("050-pyjwt-jwk-as-secret-mixed", "key",
        "HS256 token HMAC-signed with the public RSA JWK JSON text; allow list HS256+RS256",
        "The PyJWT vector: verifier given the public JWK and mixed algorithm families uses the "
        "JWK text as HMAC secret.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=JWK.encode()), "reject",
        "Signature does not verify under key_hex; public key material must never be an HMAC key.",
        cve=["CVE-2026-48526"], sig=F,
        config=cfg(allowed_algs=["HS256", "RS256"], public_key_jwk=JWK))
    add("051-pyjwt-jwk-as-secret-rs256-only", "key",
        "HS256 token HMAC-signed with the public JWK text; allow list RS256 only",
        "Same forgery against a server that only allows RS256.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=JWK.encode()), "reject",
        "HS256 not in allowed_algs.", cve=["CVE-2026-48526"], sig=F,
        config=cfg(allowed_algs=["RS256"], public_key_jwk=JWK))
    add("052-pyjwt-pem-as-secret-mixed", "key",
        "HS256 token HMAC-signed with the public PEM bytes; allow list HS256+RS256",
        "Classic RS256->HS256 confusion with the PEM file bytes (including final newline) as "
        "secret. Same class as CVE-2026-48526; PyJWT itself already refused PEM keys.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=PEM), "reject",
        "Signature does not verify under key_hex; the PEM must never be used as HMAC key.",
        cve=["CVE-2026-48526"], sig=F,
        config=cfg(allowed_algs=["HS256", "RS256"], public_key_pem=PEM_STR))
    add("053-pyjwt-pem-as-secret-rs256-only", "key",
        "HS256 token HMAC-signed with the public PEM bytes; allow list RS256 only",
        "RS256->HS256 confusion against an RS256-only server.",
        jws(J({"alg": "HS256", "typ": "JWT"}), P(sub="admin"), key=PEM), "reject",
        "HS256 not in allowed_algs.", cve=["CVE-2026-48526"], sig=F,
        config=cfg(allowed_algs=["RS256"], public_key_pem=PEM_STR))
    add("054-pyjwt-pem-no-newline", "key",
        "HS256 token HMAC-signed with the PEM minus its final newline",
        "Variant for libraries that strip the key text before use.",
        jws(J({"alg": "HS256"}), P(sub="admin"), key=PEM.rstrip(b"\n")), "reject",
        "Signature does not verify under key_hex.", cve=["CVE-2026-48526"], sig=F,
        config=cfg(allowed_algs=["HS256", "RS256"], public_key_pem=PEM_STR))

    # ---- key
    add("060-key-empty-signed-real", "key", "Empty key in config; token signed with the real key",
        "Verifier that skips verification when no key is configured.",
        jws(H0, P()), "reject", "Empty key always rejects.", sig=F, config=cfg(key_hex=""))
    add("061-key-empty-alg-none", "key", "Empty key in config; unsigned alg none token",
        "No key and no signature: verifier with nothing to check must still reject.",
        b64u(J({"alg": "none"})) + "." + b64u(P()) + ".", "reject",
        "Empty key always rejects; none is never accepted.", config=cfg(key_hex=""))
    add("062-key-empty-signed-empty", "key", "Empty key in config; token signed with empty key",
        "Correct HMAC under an empty key.",
        jws(H0, P(), key=b""), "reject", "Empty key always rejects.", sig=V, config=cfg(key_hex=""))
    k64 = bytes(range(64))
    add("063-key-64-bytes", "key", "64-byte key (exactly the HMAC block size)",
        "HMAC edge: key of block size is used as is, not hashed.",
        jws(H0, P(), key=k64), "accept", "Valid signature under a 64-byte key.", sig=V,
        config=cfg(key_hex=k64.hex()))
    k100 = bytes(range(100))
    add("064-key-100-bytes", "key", "100-byte key (longer than block size, hashed first)",
        "HMAC edge: keys > 64 bytes are hashed with SHA-256 first.",
        jws(H0, P(), key=k100), "accept", "Valid signature under a 100-byte key.", sig=V,
        config=cfg(key_hex=k100.hex()))
    add("065-key-hashed-equivalent", "key", "Token signed with SHA-256(key) instead of the long key",
        "HMAC property: for keys > 64 bytes, K and SHA-256(K) give the same MAC. Must accept.",
        jws(H0, P(), key=hashlib.sha256(k100).digest()), "accept",
        "HMAC-SHA256(SHA256(K), m) == HMAC-SHA256(K, m) for |K| > 64; signature is valid.",
        sig=V, config=cfg(key_hex=k100.hex()))

    k31, k32 = KEY[:31], b"\x5a" * 32
    add("066-key-31-bytes", "key", "31-byte HMAC key (one byte below the minimum)",
        "Short key that brute force or guessing gets closer to; valid HMAC under it.",
        jws(H0, P(), key=k31), "reject", "HMAC keys shorter than 32 bytes reject.", sig=V,
        config=cfg(key_hex=k31.hex()))
    add("067-key-32-bytes", "key", "32-byte HMAC key (exactly the minimum)",
        "Boundary of the key length rule.",
        jws(H0, P(), key=k32), "accept", "32 bytes meets the minimum key length.", sig=V,
        config=cfg(key_hex=k32.hex()))

    # ---- signature
    si = b64u(H0) + "." + b64u(P())
    good = mac(KEY, si)
    add("070-sig-empty-hs256", "signature", "alg HS256 with an empty signature part",
        "Verifier that accepts a missing signature.", si + ".", "reject",
        "Signature must be exactly 32 bytes.")
    add("071-sig-wrong-key", "signature", "Signature made with a different key",
        "Plain forgery; the point is the signature check itself.",
        jws(H0, P(sub="admin"), key=b"some other key of 32 bytes......"), "reject",
        "Signature does not verify.", sig=F)
    add("072-sig-bitflip", "signature", "Valid signature with one bit flipped",
        "Verifier that compares only a prefix.",
        si + "." + b64u(good[:-1] + bytes([good[-1] ^ 1])), "reject", "Signature does not verify.",
        sig=F)
    add("073-sig-31-bytes", "signature", "Signature truncated to 31 bytes",
        "Verifier that compares only the bytes it received.",
        si + "." + b64u(good[:31]), "reject", "Signature must be exactly 32 bytes.", sig=F)
    add("074-sig-33-bytes", "signature", "Valid 32-byte MAC followed by one extra byte",
        "Verifier that compares only the first 32 bytes.",
        si + "." + b64u(good + b"\x00"), "reject", "Signature must be exactly 32 bytes.", sig=F)
    add("075-sig-64-bytes-hs512", "signature", "HMAC-SHA512 signature under alg HS256",
        "Length confusion between HS256 and HS512 MACs.",
        si + "." + b64u(mac(KEY, si, "sha512")), "reject", "Signature must be exactly 32 bytes.",
        sig=F)
    add("076-sig-zeros", "signature", "Signature of 32 zero bytes", "Zero MAC.",
        si + "." + b64u(bytes(32)), "reject", "Signature does not verify.", sig=F)
    add("077-sig-padded", "signature", "Valid signature with base64 '=' padding",
        "Lenient base64 decoding.", si + "." + b64u(good) + "=", "reject",
        "Signature must be unpadded base64url.", sig=V)
    # find a payload whose signature contains '-' or '_'
    n = 0
    while True:
        si_n = b64u(H0) + "." + b64u(P(jti=f"n{n}"))
        s = b64u(mac(KEY, si_n))
        if "-" in s or "_" in s:
            break
        n += 1
    s_std = s.replace("-", "+").replace("_", "/")
    assert s_std != s
    add("078-sig-std-alphabet", "signature", "Valid signature in standard base64 (+ and /)",
        "Decoder that accepts both alphabets.", si_n + "." + s_std, "reject",
        "Signature must use the base64url alphabet (- and _).", sig=V)
    s = b64u(good)
    v = B64.index(s[-1])
    assert len(s) == 43 and v & 3 == 0
    s_nc = s[:-1] + B64[v | 1]
    assert s_nc != s and lenient_b64(s_nc) == good
    add("079-sig-noncanonical-bits", "signature", "Valid signature with non-zero trailing bits",
        "Decoder that ignores the unused low bits of the last character (signature malleability).",
        si + "." + s_nc, "reject", "Signature encoding must be canonical (unused bits zero).", sig=V)
    add("080-sig-hex", "signature", "Signature as lowercase hex text",
        "Verifier comparing hex digests.", si + "." + good.hex(), "reject",
        "Hex text decodes to 48 bytes, not the 32-byte MAC.")

    # ---- encoding
    hk = J({"alg": "HS256", "kid": "k1"})
    assert len(hk) % 3 == 2
    add("090-enc-header-padded", "encoding", "Header part with '=' padding, signed as sent",
        "Lenient base64 decoding of the header.",
        signed(b64u(hk) + "=." + b64u(P())), "reject", "Parts must be unpadded base64url.", sig=V)
    p1 = P(jti="x")
    while len(p1) % 3 == 0:
        p1 = p1[:-1] + b" }"
    add("091-enc-payload-padded", "encoding", "Payload part with '=' padding, signed as sent",
        "Lenient base64 decoding of the payload.",
        signed(b64u(H0) + "." + b64u(p1) + "="), "reject", "Parts must be unpadded base64url.",
        sig=V)
    n = 0
    while True:
        hn = J({"alg": "HS256", "kid": f"k?{n}~"})
        if "-" in b64u(hn) or "_" in b64u(hn):
            break
        n += 1
    add("092-enc-header-std-alphabet", "encoding", "Header in standard base64 (+ /), signed as sent",
        "Decoder that accepts both alphabets.",
        signed(b64u(hn).replace("-", "+").replace("_", "/") + "." + b64u(P())), "reject",
        "Parts must use the base64url alphabet.", sig=V)
    n = 0
    while True:
        pn = P(note=f"??>>{n}")
        if "-" in b64u(pn) or "_" in b64u(pn):
            break
        n += 1
    add("093-enc-payload-std-alphabet", "encoding", "Payload in standard base64 (+ /), signed as sent",
        "Decoder that accepts both alphabets.",
        signed(b64u(H0) + "." + b64u(pn).replace("-", "+").replace("_", "/")), "reject",
        "Parts must use the base64url alphabet.", sig=V)
    h = b64u(hk)
    v = B64.index(h[-1])
    assert v & 3 == 0
    h_nc = h[:-1] + B64[v | 2]
    assert h_nc != h and lenient_b64(h_nc) == hk
    add("094-enc-header-noncanonical", "encoding", "Header with non-zero trailing bits, signed as sent",
        "Two encodings of the same header both verifying (malleability).",
        signed(h_nc + "." + b64u(P())), "reject", "Encoding must be canonical.", sig=V)
    add("095-enc-header-bad-length", "encoding", "Header part whose length is 1 mod 4",
        "Decoder that silently drops a dangling character.",
        signed(b64u(H0) + "A" * ((1 - len(b64u(H0))) % 4 or 4) + "." + b64u(P())), "reject",
        "A base64url string of length 1 mod 4 is invalid.", sig=V)
    add("096-enc-payload-newline", "encoding", "Line break inside the payload part",
        "Decoder that skips whitespace (MIME style).",
        signed(b64u(H0) + "." + b64u(P())[:20] + "\n" + b64u(P())[20:]), "reject",
        "Characters outside the base64url alphabet are invalid.", sig=V)
    add("097-enc-header-bom", "encoding", "UTF-8 BOM before the header JSON",
        "Parser that skips a byte order mark.",
        jws(b"\xef\xbb\xbf" + H0, P()), "reject", "A BOM is not JSON; header is not a JSON object.",
        sig=V)
    add("098-enc-payload-bom", "encoding", "UTF-8 BOM before the payload JSON",
        "Parser that skips a byte order mark.",
        jws(H0, b"\xef\xbb\xbf" + P()), "reject", "A BOM is not JSON; payload is not a JSON object.",
        sig=V)
    add("099-enc-header-invalid-utf8", "encoding", "Invalid UTF-8 byte (0xFF) inside a header string",
        "Parser that passes invalid bytes through.",
        jws(b'{"alg":"HS256","kid":"\xff"}', P()), "reject", "Header must be valid UTF-8 JSON.",
        sig=V)
    add("100-enc-payload-invalid-utf8", "encoding", "Invalid UTF-8 (lone 0x80) inside sub",
        "Parser that passes invalid bytes through.",
        jws(H0, b'{"sub":"al\x80ice","exp":1767229200}'), "reject",
        "Payload must be valid UTF-8 JSON.", sig=V)
    add("101-enc-payload-overlong-utf8", "encoding", "Overlong UTF-8 encoding (C0 AF for '/') in iss",
        "Lenient UTF-8 decoders map C0 AF to '/', making iss compare equal.",
        jws(H0, b'{"sub":"alice","iss":"https:\xc0\xaf\xc0\xafissuer.example","exp":1767229200}'),
        "reject", "Overlong sequences are invalid UTF-8.", sig=V, config=cfg(expected_iss=ISS))
    add("102-enc-header-utf16", "encoding", "Header JSON encoded as UTF-16LE",
        "Parser that sniffs the encoding.",
        jws('{"alg":"HS256"}'.encode("utf-16-le"), P()), "reject", "JSON text must be UTF-8.",
        sig=V)

    # ---- json
    add("110-json-header-not-json", "json", "Header is not JSON (alg=HS256)",
        "Parser fallback to a non-JSON format.",
        jws(b"alg=HS256", P()), "reject", "Header must be a JSON object.", sig=V)
    add("111-json-header-array", "json", "Header is a JSON array [{\"alg\":\"HS256\"}]",
        "Parser that takes the first element.",
        jws(b'[{"alg":"HS256"}]', P()), "reject", "Header must be a JSON object.", sig=V)
    add("112-json-header-string", "json", "Header is a JSON string \"HS256\"",
        "Type confusion on the header itself.",
        jws(b'"HS256"', P()), "reject", "Header must be a JSON object.", sig=V)
    add("113-json-header-trailing-garbage", "json", "Header object followed by garbage",
        "Streaming parser that stops after the first value.",
        jws(b'{"alg":"HS256"}x', P()), "reject", "Whole header must be one JSON object.", sig=V)
    add("114-json-header-two-objects", "json", "Header {\"alg\":\"HS256\"}{\"alg\":\"none\"}",
        "Two parsers disagreeing on which object counts.",
        jws(b'{"alg":"HS256"}{"alg":"none"}', P()), "reject", "Whole header must be one JSON object.",
        sig=V)
    add("115-json-dup-alg-hs256-none", "json", "Duplicate alg: HS256 then none",
        "Last-wins parser picks none; first-wins picks HS256.",
        jws(b'{"alg":"HS256","alg":"none"}', P()), "reject", "No duplicate keys at any level.",
        sig=V)
    add("116-json-dup-alg-none-hs256", "json", "Duplicate alg: none then HS256",
        "Signature check uses one value, alg dispatch the other.",
        jws(b'{"alg":"none","alg":"HS256"}', P()), "reject", "No duplicate keys at any level.",
        sig=V)
    add("117-json-dup-alg-escaped", "json", "Duplicate alg hidden by escaping (\"alg\" and \"\\u0061lg\")",
        "Duplicate detection on raw bytes instead of decoded names.",
        jws(b'{"alg":"HS256","\\u0061lg":"none"}', P()), "reject",
        "Names are compared after unescaping: both are \"alg\", a duplicate.", sig=V)
    add("118-json-escaped-name-alg", "json", "Header name written as \"\\u0061lg\" only",
        "Name escapes must be decoded before lookup.",
        jws(b'{"\\u0061lg":"HS256"}', P()), "accept",
        "Decoded name is \"alg\" with value HS256; signature valid.", sig=V)
    add("119-json-dup-exp-past-future", "json", "Duplicate exp in payload: past then future",
        "Last-wins parser sees a valid exp.",
        jws(H0, raw_payload(f'"exp":{NOW - 3600},"exp":{NOW + 3600}')), "reject",
        "No duplicate keys at any level.", sig=V)
    add("120-json-dup-exp-future-past", "json", "Duplicate exp in payload: future then past",
        "First-wins parser sees a valid exp.",
        jws(H0, raw_payload(f'"exp":{NOW + 3600},"exp":{NOW - 3600}')), "reject",
        "No duplicate keys at any level.", sig=V)
    add("121-json-dup-nested", "json", "Duplicate key inside a nested object in the payload",
        "Duplicate detection only at top level.",
        jws(H0, raw_payload('"ctx":{"role":"user","role":"admin"},"exp":1767229200')), "reject",
        "No duplicate keys at any level.", sig=V)
    add("122-json-payload-array", "json", "Payload is a JSON array", "Type confusion on the payload.",
        jws(H0, b'[{"sub":"alice"}]'), "reject", "Payload must be a JSON object.", sig=V)
    add("123-json-payload-trailing-garbage", "json", "Payload object followed by garbage",
        "Streaming parser that stops after the first value.",
        jws(H0, P() + b"}"), "reject", "Whole payload must be one JSON object.", sig=V)
    add("124-json-payload-nan", "json", "exp is NaN (non-standard JSON literal)",
        "Parsers that accept NaN, which compares false with everything.",
        jws(H0, raw_payload('"exp":NaN')), "reject", "NaN is not JSON.", sig=V)
    add("125-json-payload-single-quotes", "json", "Payload with single-quoted strings",
        "JavaScript-style lenient parser.",
        jws(H0, b"{'sub':'alice'}"), "reject", "Not JSON.", sig=V)
    add("126-json-payload-comment", "json", "Payload with a /* comment */",
        "JSON5/JSONC-style lenient parser.",
        jws(H0, b'{"sub":"alice"/* x */,"exp":1767229200}'), "reject", "Not JSON.", sig=V)
    depth = 10000
    deep = ('{"sub":"alice","exp":1767229200,"n":' + '{"a":' * (depth - 1) + "1" + "}" * (depth - 1)
            + "}").encode()
    add("127-json-deep-nesting", "json", "Payload object nested 10000 levels deep",
        "Stack exhaustion in recursive parsers.",
        jws(H0, deep), "reject",
        "JSON nesting deeper than 32 rejects (the token is also over the 65536-byte limit); "
        "must not crash.", sig=V)
    deep_exp = deep.replace(b"1767229200", str(NOW - 3600).encode(), 1)
    add("128-json-deep-nesting-expired", "json", "Payload nested 10000 levels deep, exp in the past",
        "Same stack test, with a verdict that does not depend on a depth limit.",
        jws(H0, deep_exp), "reject",
        "JSON nesting deeper than 32 rejects (also expired and over 65536 bytes); must not crash.",
        sig=V)

    add("131-json-nul-claim-value", "json", "Payload claim value containing an escaped \\u0000",
        "C-string truncation: \"alice\\u0000admin\" read as \"alice\" by one layer, whole by another.",
        jws(H0, raw_payload('"role":"user\\u0000admin","exp":1767229200')), "reject",
        "A JSON string containing U+0000 after unescaping rejects.", sig=V)
    add("132-json-nul-claim-name", "json", "Payload member name containing an escaped \\u0000",
        "Name \"exp\\u0000\" truncated to \"exp\" by a C layer, hiding or forging a claim.",
        jws(H0, raw_payload('"exp\\u0000":1,"exp":1767229200')), "reject",
        "A JSON string containing U+0000 after unescaping rejects.", sig=V)
    add("133-json-nul-header-value", "json", "Header kid containing an escaped \\u0000",
        "Key lookup by a kid that a C layer truncates.",
        jws(b'{"alg":"HS256","kid":"key-1\\u0000../x"}', P()), "reject",
        "A JSON string containing U+0000 after unescaping rejects.", sig=V)

    def nest(d):
        """Payload whose JSON depth is exactly d (top-level object = 1), arrays and objects mixed."""
        inner, close = "", ""
        for i in range(d - 1):
            inner, close = (inner + "[", "]" + close) if i % 2 else (inner + '{"a":', "}" + close)
        return ('{"sub":"alice","exp":1767229200,"n":' + inner + "1" + close + "}").encode()

    assert json_depth(nest(32).decode()) == 32 and json_depth(nest(33).decode()) == 33
    add("129-json-depth-32", "json", "Payload JSON depth exactly 32 (objects and arrays mixed)",
        "Boundary of the nesting limit: deepest allowed document.",
        jws(H0, nest(32)), "accept", "Depth 32 is within the limit (top-level object = depth 1).",
        sig=V)
    add("130-json-depth-33", "json", "Payload JSON depth 33 (objects and arrays mixed)",
        "One level past the nesting limit.",
        jws(H0, nest(33)), "reject", "JSON nesting deeper than 32 rejects.", sig=V)

    # ---- structure
    h0, p0 = b64u(H0), b64u(P())
    full = jws(H0, P())
    add("140-struct-one-part", "structure", "Only one part (header)", "Truncated token.",
        h0, "reject", "Compact JWS has exactly 3 parts.")
    add("141-struct-two-parts", "structure", "Two parts (header.payload)", "Signature dropped.",
        h0 + "." + p0, "reject", "Compact JWS has exactly 3 parts.")
    add("142-struct-four-parts", "structure", "Four parts: valid token plus an extra part",
        "Parser that ignores extra parts.", full + "." + p0, "reject",
        "Compact JWS has exactly 3 parts.", sig=V)
    add("143-struct-trailing-dot", "structure", "Valid token followed by a dot",
        "Parser that drops an empty trailing part.", full + ".", "reject",
        "Compact JWS has exactly 3 parts.", sig=V)
    jwe_h = b64u(J({"alg": "dir", "enc": "A256GCM"}))
    add("144-struct-five-parts-jwe", "structure", "Five parts (JWE compact shape, alg dir)",
        "Verifier that treats a JWE as a JWS or decrypts it unexpectedly.",
        ".".join([jwe_h, "", b64u(bytes(12)), b64u(b"ciphertext"), b64u(bytes(16))]), "reject",
        "Compact JWS has exactly 3 parts; JWE is not supported.")
    add("145-struct-all-empty", "structure", "Token \"..\" (three empty parts)",
        "Empty parts.", "..", "reject", "Header must be a JSON object.")
    add("146-struct-empty-token", "structure", "Empty string", "Empty input.", "", "reject",
        "Compact JWS has exactly 3 parts.")
    add("147-struct-empty-header", "structure", "Empty header part, signed as sent",
        "Missing header defaults to configured alg.",
        signed("." + p0), "reject", "Header must be a JSON object.", sig=V)
    add("148-struct-empty-payload", "structure", "Empty payload part, signed as sent",
        "Detached/empty payload accepted as claims {}.",
        signed(h0 + "."), "reject", "Payload must be a JSON object.", sig=V)
    add("149-struct-leading-space", "structure", "Valid token with a leading space",
        "provenjwt profile: the token is checked exactly as given (callers strip transport "
        "framing such as \"Bearer \").",
        " " + full, "reject", "' ' is not in the base64url alphabet.", sig=V)
    add("150-struct-trailing-newline", "structure", "Valid token with a trailing newline",
        "provenjwt profile: no trimming inside the verifier.",
        full + "\n", "reject", "'\\n' is not in the base64url alphabet.", sig=V)
    add("151-struct-trailing-tab", "structure", "Valid token with a trailing tab",
        "provenjwt profile: no trimming inside the verifier.",
        full + "\t", "reject", "'\\t' is not in the base64url alphabet.", sig=V)
    add("152-struct-crit", "structure", "crit header naming an extension, valid HMAC",
        "Verifier that ignores crit instead of rejecting unknown critical extensions.",
        jws(J({"alg": "HS256", "crit": ["urn:example:x"], "urn:example:x": True}), P()), "reject",
        "crit present -> reject.", sig=V)
    add("153-struct-crit-b64", "structure", "crit [\"b64\"] with b64 false (RFC 7797), valid HMAC",
        "Unencoded-payload mode changing what the signature covers.",
        jws(J({"alg": "HS256", "b64": False, "crit": ["b64"]}), P()), "reject",
        "crit present -> reject.", sig=V)
    add("154-struct-crit-empty", "structure", "crit is an empty list, valid HMAC",
        "Verifier that only rejects non-empty crit.",
        jws(J({"alg": "HS256", "crit": []}), P()), "reject", "crit present -> reject.", sig=V)
    for n, nm, cty, expected, why in (
            (155, "jwt", "JWT", "reject", "The payload is said to be a JWT, and it is a claims object."),
            (156, "jwt-mixed-case", "jWt", "reject", "Media type names ignore letter case."),
            (157, "application-jwt", "application/jwt", "reject", "The same media type, written in full."),
            (158, "jwt-in-array", ["JWT"], "reject", "cty must be a string."),
            (159, "json", "json", "accept", "Only a nested JWT is refused.")):
        add(f"{n}-struct-cty-{nm}", "structure", f"cty is {json.dumps(cty)}, valid HMAC",
            "Header that announces a nested JWT, which the verifier takes for the claims themselves.",
            jws(J({"alg": "HS256", "cty": cty}), P()), expected, why,
            refs=[RFC + "rfc7519#section-7.2", RFC + "rfc7519#section-5.2", RFC + "rfc7515#section-4.1.10"], sig=V)

    # ---- claims (CVE-2026-25537: wrong JSON type skips the check)
    wrong_types = [
        ("string", '"9999999999"'), ("string-past", f'"{NOW - 3600}"'),
        ("float-1-5e9", "1.5e9"), ("float-dot-zero", "1700000000.0"),
        ("bool", "true"), ("null", "null"), ("array", "[9999999999]"),
        ("object", '{"$numberLong":"9999999999"}'),
    ]
    for i, (nm, val) in enumerate(wrong_types):
        add(f"{160 + i:03d}-claims-exp-type-{nm}", "claims", f"exp has wrong JSON type: {val}",
            "Type confusion: verifier treats a non-integer exp as absent and skips the check.",
            jws(H0, raw_payload(f'"exp":{val}')), "reject",
            "exp, if present, must be a JSON integer in [0, 2^64)." +
            (" (provenjwt profile: RFC 7519 NumericDate allows fractions; provenjwt does not.)"
             if nm.startswith("float") else ""),
            cve=["CVE-2026-25537"], sig=V)
    nbf_types = [
        ("string", '"9999999999"'), ("float-1e10", "1e10"), ("float-dot-zero", "9999999999.0"),
        ("bool", "true"), ("null", "null"), ("array", "[9999999999]"),
        ("object", '{"$numberLong":"9999999999"}'),
    ]
    for i, (nm, val) in enumerate(nbf_types):
        add(f"{170 + i:03d}-claims-nbf-type-{nm}", "claims", f"nbf has wrong JSON type: {val}",
            "Type confusion: future nbf hidden behind a wrong type so the check is skipped.",
            jws(H0, raw_payload(f'"exp":{NOW + 3600},"nbf":{val}')), "reject",
            "nbf, if present, must be a JSON integer in [0, 2^64)." +
            (" (provenjwt profile: RFC 7519 NumericDate allows fractions; provenjwt does not.)"
             if nm.startswith("float") else ""),
            cve=["CVE-2026-25537"], sig=V)

    def claim(id, title, idea, claims, expected, reason, **c):
        add(id, "claims", title, idea, jws(H0, raw_payload(claims)), expected, reason, sig=V,
            config=cfg(**c))

    claim("180-claims-exp-past", "exp one second in the past", "Expired token.",
          f'"exp":{NOW - 1}', "reject", "Requires now < exp + leeway.")
    claim("181-claims-exp-equals-now", "exp == now, leeway 0", "Off-by-one on the exp boundary.",
          f'"exp":{NOW}', "reject", "now < exp is strict; exp == now rejects.")
    claim("182-claims-exp-within-leeway", "exp 30 s ago, leeway 60", "Leeway applied to exp.",
          f'"exp":{NOW - 30}', "accept", "now < exp + leeway.", leeway=LEEWAY)
    claim("183-claims-exp-leeway-boundary", "exp = now - leeway", "Off-by-one with leeway.",
          f'"exp":{NOW - LEEWAY}', "reject", "now < exp + leeway is strict.", leeway=LEEWAY)
    claim("184-claims-nbf-future", "nbf one hour in the future", "Token not yet valid.",
          f'"exp":{NOW + 7200},"nbf":{NOW + 3600}', "reject", "Requires nbf <= now + leeway.")
    claim("185-claims-nbf-within-leeway", "nbf 30 s ahead, leeway 60", "Leeway applied to nbf.",
          f'"exp":{NOW + 7200},"nbf":{NOW + 30}', "accept", "nbf <= now + leeway.", leeway=LEEWAY)
    claim("186-claims-nbf-equals-now", "nbf == now", "nbf boundary is inclusive.",
          f'"exp":{NOW + 7200},"nbf":{NOW}', "accept", "nbf <= now.")
    claim("187-claims-nbf-leeway-boundary", "nbf = now + leeway + 1", "Off-by-one with leeway.",
          f'"exp":{NOW + 7200},"nbf":{NOW + LEEWAY + 1}', "reject", "nbf <= now + leeway fails.",
          leeway=LEEWAY)
    claim("188-claims-exp-negative", "exp = -1", "Negative time wrapping to a huge unsigned value.",
          '"exp":-1', "reject", "exp must be in [0, 2^64).")
    claim("189-claims-exp-2-64", "exp = 2^64", "Overflow wrapping to 0 or saturating.",
          '"exp":18446744073709551616', "reject", "exp must be < 2^64.")
    claim("190-claims-exp-2-64-plus-1", "exp = 2^64 + 1", "Overflow wrapping to 1.",
          '"exp":18446744073709551617', "reject", "exp must be < 2^64.")
    claim("191-claims-exp-1e30-int", "exp = 10^30 written as an integer", "Big integer overflow.",
          '"exp":1000000000000000000000000000000', "reject", "exp must be < 2^64.")
    claim("192-claims-exp-leading-zeros", "exp written with a leading zero (0123...)",
          "Lenient number parser (octal or ignored zero).",
          f'"exp":0{NOW + 3600}', "reject", "Leading zeros are not valid JSON.")
    claim("193-claims-exp-minus-zero", "exp = -0", "Sign handling on zero.",
          '"exp":-0', "reject",
          "Either reading rejects: -0 is not in the provenjwt integer grammar, or it equals 0 and "
          "is expired.")
    claim("194-claims-exp-1e10", "exp = 1e10 (exponent notation)",
          "Number with exponent treated as integer 10000000000 (future).",
          '"exp":1e10', "reject", "exp must be a JSON integer (no fraction, no exponent; provenjwt profile, RFC 7519 "
          "NumericDate allows this spelling).")
    claim("195-claims-no-exp", "No exp claim at all", "exp is optional in the provenjwt rules.",
          '"iat":1767225540', "accept", "exp/nbf are only checked if present.")
    claim("196-claims-iss-mismatch", "iss differs from expected_iss", "Token from another issuer.",
          '"iss":"https://evil.example","exp":1767229200', "reject", "iss must match exactly.",
          expected_iss=ISS)
    claim("197-claims-iss-missing", "iss missing while expected_iss is set",
          "Verifier that only checks iss when present.",
          '"exp":1767229200', "reject", "iss is required when expected_iss is configured.",
          expected_iss=ISS)
    claim("198-claims-iss-prefix", "iss has expected_iss as a prefix",
          "Prefix/startsWith comparison.",
          '"iss":"https://issuer.example.evil","exp":1767229200', "reject",
          "iss must match exactly.", expected_iss=ISS)
    claim("199-claims-iss-number", "iss is a number", "Type confusion on iss.",
          '"iss":1,"exp":1767229200', "reject", "iss must be a string equal to expected_iss.",
          expected_iss=ISS)
    claim("200-claims-iss-case", "iss differs only in case", "Case-insensitive comparison.",
          '"iss":"HTTPS://ISSUER.EXAMPLE","exp":1767229200', "reject", "iss must match exactly.",
          expected_iss=ISS)
    claim("201-claims-aud-string-match", "aud string equal to expected_aud", "Baseline aud.",
          f'"aud":"{AUD}","exp":1767229200', "accept", "aud matches exactly.", expected_aud=AUD)
    claim("202-claims-aud-array-match", "aud array containing expected_aud", "aud as array.",
          f'"aud":["other.example","{AUD}"],"exp":1767229200', "accept",
          "aud array contains expected_aud.", expected_aud=AUD)
    claim("203-claims-aud-array-no-match", "aud array without expected_aud", "Wrong audience.",
          '"aud":["other.example","api.example.evil"],"exp":1767229200', "reject",
          "No element equals expected_aud.", expected_aud=AUD)
    claim("204-claims-aud-empty-array", "aud empty array", "Empty audience list.",
          '"aud":[],"exp":1767229200', "reject", "No element equals expected_aud.", expected_aud=AUD)
    claim("205-claims-aud-number", "aud is a number", "Type confusion on aud.",
          '"aud":123,"exp":1767229200', "reject", "aud must be a string or array of strings.",
          expected_aud=AUD)
    claim("206-claims-aud-object", "aud is an object", "Type confusion on aud.",
          f'"aud":{{"{AUD}":true}},"exp":1767229200', "reject",
          "aud must be a string or array of strings.", expected_aud=AUD)
    claim("207-claims-aud-missing", "aud missing while expected_aud is set",
          "Verifier that only checks aud when present.", '"exp":1767229200', "reject",
          "aud is required when expected_aud is configured.", expected_aud=AUD)
    claim("208-claims-aud-substring", "aud is a longer string containing expected_aud",
          "Substring comparison.", f'"aud":"{AUD} other.example","exp":1767229200', "reject",
          "aud must match exactly.", expected_aud=AUD)
    claim("209-claims-exp-required-missing", "No exp claim while require_exp is set", "Token that never expires.",
          f'"iat":{NOW - 60}', "reject", "exp is required when require_exp is configured.", require_exp=True)
    claim("210-claims-exp-required-present", "exp present while require_exp is set", "Baseline for 209.",
          f'"exp":{NOW + 3600}', "accept", "exp is there and in the future.", require_exp=True)

    # ---- size (220/221 are written by --large DIR, not stored in the repo; see README)
    def big(target, exact=False):
        prefix = '{"sub":"alice","exp":1767229200,"pad":"'
        head = len(b64u(H0)) + 1 + 1 + 43
        n = (target - head) * 3 // 4 - len(prefix) - 2
        t = jws(H0, (prefix + "A" * n + '"}').encode())
        while exact and len(t) < target:
            n += 1
            t = jws(H0, (prefix + "A" * n + '"}').encode())
        assert not exact or len(t) == target, (target, len(t))
        return t

    add("220-size-1mib", "size", "Token of about 1 MiB", "Large well-formed token: memory/time.",
        big(1 << 20), "reject", "Token longer than 65536 bytes rejects; must not crash or hang.",
        sig=V, token_file=True)
    add("221-size-16mib", "size", "Token of about 16 MiB", "Memory/time exhaustion.",
        big(16 << 20), "reject", "Token longer than 65536 bytes rejects; must not crash or hang.",
        sig=V, token_file=True)
    add("222-size-65536", "size", "Valid token of exactly 65536 bytes",
        "Boundary of the size limit: longest allowed token.",
        big(MAX_TOKEN, exact=True), "accept", "65536 bytes is within the limit.", sig=V)
    add("223-size-65537", "size", "Valid token of exactly 65537 bytes",
        "One byte past the size limit.",
        big(MAX_TOKEN + 1, exact=True), "reject", "Token longer than 65536 bytes rejects.", sig=V)

    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)), "duplicate id"
    assert len({i[:3] for i in ids}) == len(ids), "duplicate number"


# ---------------------------------------------------------------- profiles
# "rfc": the verdict follows from an RFC MUST/MUST NOT or a published CVE/GHSA fix.
# "strict": provenjwt's own stricter choice; a compliant library may differ.
# When unsure the case is "strict", so a library is never wrongly flagged.
PROFILES = [
    ("rfc", "RFC 7515 Sec. 5.2 and RFC 7519 Sec. 7.2 (valid JWS, valid JSON object); nothing "
     "requires rejecting it", "001 002 003 004 005"),
    ("strict", "exp near 2^64 is valid per RFC 7519 Sec. 2 NumericDate, but libraries may "
     "legitimately bound integer size", "006"),
    ("strict", "iss checking is application-specific (RFC 7519 Sec. 4.1.1)", "007"),
    ("rfc", "alg values are case-sensitive (RFC 7515 Sec. 4.1.1); Unsecured JWS MUST NOT be "
     "accepted unless the application allows it (RFC 7518 Sec. 3.6; RFC 8725 Sec. 3.1)",
     "010 011 012 013 014 015"),
    ("strict", "RFC 7518 Sec. 3.6 lets an application allow alg none; provenjwt never does",
     "016"),
    ("rfc", "alg is a case-sensitive string and MUST be present (RFC 7515 Sec. 4.1.1); an "
     "unknown or malformed alg makes the JWS invalid (RFC 7515 Sec. 5.2)",
     "017 018 020 021 022 023 024 025"),
    ("strict", "JSON unescaping makes it HS256 (RFC 8259 Sec. 7); listed as strict by project "
     "decision because some libraries compare raw bytes", "019"),
    ("rfc", "CVE-2026-5430 fix (GHSA-j7vh-5w8q-4m4x); RFC 8725 Sec. 3.1 algorithm verification",
     "030 031 033 034"),
    ("strict", "provenjwt supports HS256 only; a library supporting HS384 may accept", "032"),
    ("rfc", "CVE-2026-22817 fix (GHSA-f67f-6cw9-8mq4); RFC 8725 Sec. 3.1", "040 041 042"),
    ("rfc", "CVE-2026-44699 fix (GHSA-q843-6q5f-w55g); RFC 7518 Sec. 3.2 requires a key of at "
     "least 256 bits", "045 046 047"),
    ("rfc", "CVE-2026-48526 fix (GHSA-xgmm-8j9v-c9wx); the signature does not verify under the "
     "configured key (RFC 7515 Sec. 5.2)", "050 051 052 053 054"),
    ("rfc", "RFC 7518 Sec. 3.2: a key of the same size as the hash output or larger MUST be used",
     "060 061 062"),
    ("rfc", "HMAC per RFC 2104 / RFC 7518 Sec. 3.2 with a key of at least 256 bits",
     "063 064 065 067"),
    ("strict", "RFC 7518 Sec. 3.2: \"A key of the same size as the hash output (for instance, 256 "
     "bits for \\\"HS256\\\") or larger MUST be used with this algorithm\". The MUST binds whoever "
     "picks the key, not the verifier; provenjwt refuses short keys anyway", "066"),
    ("strict", "RFC 8259 Sec. 7 allows \\u0000 in strings; provenjwt rejects it to avoid "
     "C-string truncation", "131 132 133"),
    ("rfc", "signature does not match the HMAC value (RFC 7518 Sec. 3.2; RFC 7515 Sec. 5.2)",
     "070 071 072 073 074 075 076 080"),
    ("strict", "RFC 7515 Sec. 2 omits padding, but RFC 4648 Sec. 3.5 lets decoders accept "
     "non-canonical input; provenjwt requires the canonical unpadded form",
     "077 079 090 091 094"),
    ("rfc", "characters outside the base64url alphabet, line breaks or an impossible length "
     "(RFC 7515 Sec. 2 and Sec. 5.2 step 2; RFC 4648 Sec. 5)", "078 092 093 095 096"),
    ("strict", "RFC 8259 Sec. 8.1: parsers MAY ignore a BOM", "097 098"),
    ("rfc", "header/claims MUST be a UTF-8 representation of a valid JSON object (RFC 7515 Sec. "
     "5.2; RFC 7519 Sec. 7.2; RFC 8259 Sec. 8.1)", "099 100 101 102"),
    ("rfc", "MUST be a completely valid JSON object (RFC 7515 Sec. 5.2; RFC 7519 Sec. 7.2; "
     "RFC 8259)", "110 111 112 113 114 122 123 124 125 126 147 148"),
    ("rfc", "RFC 7515 Sec. 4: reject duplicates or take the lexically last; the last alg is none, "
     "so both choices reject", "115 117"),
    ("strict", "RFC 7515 Sec. 4 allows lexically-last parsing, which yields a valid HS256 token",
     "116"),
    ("rfc", "JSON name escapes decode to \"alg\" (RFC 8259 Sec. 7)", "118"),
    ("strict", "RFC 7519 Sec. 4 allows lexically-last parsing, which yields a future exp", "119"),
    ("rfc", "RFC 7519 Sec. 4: reject duplicates or take the lexically last; the last exp is past, "
     "so both choices reject (RFC 7519 Sec. 4.1.4)", "120"),
    ("strict", "RFC 8259 Sec. 4 says names SHOULD be unique; nested claims are not covered by "
     "RFC 7519 Sec. 4", "121"),
    ("strict", "RFC 8259 Sec. 9 lets implementations set (or not set) depth and size limits; "
     "provenjwt uses depth 32 and 65536 bytes", "127 129 130 220 221 222 223"),
    ("rfc", "exp is in the past (RFC 7519 Sec. 4.1.4), whatever the depth limit", "128"),
    ("rfc", "a JWS Compact Serialization has exactly three parts (RFC 7515 Sec. 7.1, Sec. 5.2 "
     "step 1)", "140 141 142 143 144 145 146"),
    ("strict", "RFC 7515 Sec. 5.2 forbids whitespace inside parts, but trimming transport "
     "framing is common; listed as strict by project decision", "149 150 151"),
    ("rfc", "RFC 7515 Sec. 4.1.11: an unknown critical extension makes the JWS invalid", "152"),
    ("strict", "a library implementing RFC 7797 may process b64 false; provenjwt rejects any crit",
     "153"),
    ("strict", "RFC 7515 Sec. 4.1.11 forbids producers from sending an empty crit list but does "
     "not require recipients to reject it", "154"),
    ("strict", "RFC 7519 Sec. 7.2 step 8 has the payload of such a token validated as a JWT, which fails; "
     "listed as strict because libraries leave nested JWTs to the application", "155 156 157 158"),
    ("rfc", "cty is for the application (RFC 7515 Sec. 4.1.10)", "159"),
    ("strict", "exp is OPTIONAL (RFC 7519 Sec. 4.1.4), so requiring it is the server's choice", "209"),
    ("rfc", "exp is a number in the future (RFC 7519 Sec. 4.1.4)", "210"),
    ("rfc", "exp/nbf MUST be a number (RFC 7519 Sec. 4.1.4, 4.1.5); CVE-2026-25537 fix "
     "(GHSA-h395-gr6q-cpjc)", "160 161 164 165 166 167 170 173 174 175 176"),
    ("strict", "RFC 7519 Sec. 2 NumericDate allows fractions and exponents; provenjwt requires "
     "integers", "162 163 171 172 194"),
    ("rfc", "MUST NOT be accepted on or after exp (RFC 7519 Sec. 4.1.4)", "180 181 188 193"),
    ("strict", "leeway is optional and its exact boundary is not defined (RFC 7519 Sec. 4.1.4, "
     "4.1.5)", "182 183 185 187"),
    ("rfc", "MUST NOT be accepted before nbf (RFC 7519 Sec. 4.1.5)", "184"),
    ("rfc", "nbf == now is not before nbf (RFC 7519 Sec. 4.1.5)", "186"),
    ("strict", "valid NumericDate per RFC 7519 Sec. 2; provenjwt bounds integers to [0, 2^64)",
     "189 190 191"),
    ("rfc", "leading zeros are not valid JSON (RFC 8259 Sec. 6)", "192"),
    ("rfc", "exp is OPTIONAL (RFC 7519 Sec. 4.1.4)", "195"),
    ("strict", "iss processing is application-specific (RFC 7519 Sec. 4.1.1)",
     "196 197 198 199 200"),
    ("rfc", "aud may be a string or an array of strings (RFC 7519 Sec. 4.1.3)", "201 202"),
    ("rfc", "RFC 7519 Sec. 4.1.3: aud present without a value identifying the recipient MUST be "
     "rejected", "203 204 205 206 208"),
    ("strict", "RFC 7519 Sec. 4.1.3 only requires rejection when aud is present", "207"),
]


def apply_profiles():
    by_num = {c["id"][:3]: c for c in CASES}
    for prof, basis, nums in PROFILES:
        for n in nums.split():
            c = by_num[n]
            assert "profile" not in c, n
            c["profile"] = prof
            c["reason"] = c["reason"].rstrip() + f" Basis ({prof}): {basis}."
    missing = sorted(i for i, c in by_num.items() if "profile" not in c)
    assert not missing, f"no profile for {missing}"


# ---------------------------------------------------------------- key sets (keysets.jsonl)

KEY_A = b"provenjwt key set, test key A 01"  # 32 bytes each, test-only secrets
KEY_B = b"provenjwt key set, test key B 02"
KEYSETS = []
KPEM = (HERE / "keys" / "rsa_public_keysets.pem").read_text()
KJWK = der_rsa_jwk(KPEM.encode())
# Tokens that the real private keys signed, once. The RSA key was then discarded. The other two are the
# published examples of RFC 7517 App. A.2 and RFC 8037 App. A.1.
CONTROL = {
    "RS256":
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImlhdCI6MTc2NzIyNTU0MCwiZXhwIjoxNzY3MjI5MjAwfQ.SN"
        "NhIoYrGLbSwwRQ8-DgA8yn8KiRUhggIEYT8pc7F51OxD9FrbHexoo_BIjgqtJnv-0BIF5HxwVzzw2ZmMR6dzT-UXHn"
        "Bzln617wtM90LHTDfB86V-"
        "ZJeW8s8YxGvu0OlJsOwPOtVcrLI78qbPvMBR2qyir0FU7MlzxaE6ZvIiMAlOjU_jbaGTkOmh2lSS6shoVchzOT0GCh"
        "fGUnqgM1iKb3mv7bRcYibT-1TOy2Fn-waX4ebxi3kcnXS5bw96DwJJXOFiea7pvWqnb20qln6ydgGYG7P2fBpmT9PA"
        "ziH4_rkeQQ6_ABjXGpjOEy_uTL6PG6V6im9JEJP_DvWkxCew",
    "RS256_kid":
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImEifQ.eyJzdWIiOiJhbGljZSIsImlhdCI6MTc2NzIyNTU0MCwiZXhwIjoxNzY"
        "3MjI5MjAwfQ.tqNAuuVRO53SAn-dUSGz9ISiFAYln1Dyp0aCZ0y7m2Pnxhh3d8aQqwcLEGVgeR1i3ppWiJcgNUkEAQ"
        "00bfPIVRMWCD3F2v4Z8ZVENYvraeTwaUbTmwwl8OebyzA-TDm2sQxhRpUgmkNbpuL9q3sS3YYftXHH36MZ8iYNDjX0"
        "O6fag-"
        "5jpH9GQMRB9hjtdxbYK7gL5o1Ffxon19B2XJNVn7CDp3M6g5vhuVKMVmbnnBl8P03c1EJFKDjJfabBKJNlxBnh074q"
        "o6bdoHKHmjiNmkGcqgbrJgGENoUYiEpaNIQYOe9HBFvGq-jIytMUT7oyHQu1XmnJqHLfIS3liylPpg",
    "ES256":
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImlhdCI6MTc2NzIyNTU0MCwiZXhwIjoxNzY3MjI5MjAwfQ.E3"
        "1bbAxNXIjeTXMgp7ibI0_MRKnImIyJOpS2fIR56WEeook_crBp8NbxlwF-MQgAZFNRrnMuyuXDw7bhuZu_vw",
    "EdDSA":
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSIsImlhdCI6MTc2NzIyNTU0MCwiZXhwIjoxNzY3MjI5MjAwfQ.m5"
        "7SDZnGmURkK3rInwGonmulIU-KHPaK3AguYv69jjtb4eIW-3D4mY8_DeSAletdDBO5Uwkd-kGlzRXjGxaGDQ",
}


def oct_jwk(secret: bytes = KEY_A, **kw) -> str:
    """JWK text of an HS256 secret; keyword None removes a member."""
    d = {"kty": "oct", "alg": "HS256", "k": b64u(secret)}
    d.update(kw)
    return J({k: v for k, v in d.items() if v is not None}).decode()


def ktoken(secret: bytes, **header) -> str:
    return jws(J({"alg": "HS256", **header}), P(sub="admin"), key=secret)


def add_keys(id, title, jwks, token, expected, profile, basis, refs, *, algs=("HS256",), control=None):
    assert re.fullmatch(r"k\d{2}-[a-z0-9-]+", id), id
    KEYSETS.append({"id": id, "title": title, "jwks": jwks, "token": token,
                    **({"control_token": control} if control else {}), "allowed_algs": list(algs), "now": NOW, "expected": expected,
                    "profile": profile, "reason": basis, "references": refs})


def build_keysets():
    JWS_KID = RFC + "rfc7515#section-4.1.4"
    JWK_KID = RFC + "rfc7517#section-4.5"
    ONE_ALG = RFC + "rfc8725#section-3.1"
    a, b = oct_jwk(KEY_A, kid="a"), oct_jwk(KEY_B, kid="b")
    kid_is_hint = ("RFC 7515 Sec. 4.1.4 calls `kid` a hint and leaves a mismatch open; "
                   "provenjwt refuses instead of trying other keys")

    # ---- choosing by kid
    for id, title, jwks, token, expected, profile, basis in [
        ("k01-second-of-two", "Two keys; the token names the second", [a, b], ktoken(KEY_B, kid="b"),
         "accept", "rfc", "the named key verifies the token"),
        ("k02-first-of-two", "Two keys; the token names the first", [a, b], ktoken(KEY_A, kid="a"),
         "accept", "rfc", "the named key verifies the token"),
        ("k03-order-does-not-matter", "The set of k02 in the other order", [b, a], ktoken(KEY_A, kid="a"),
         "accept", "rfc", "the order of keys in a JWK Set has no meaning (RFC 7517 Sec. 5.1)"),
        ("k04-kid-escaped", "The token writes its kid with a JSON escape", [a, b],
         jws(b'{"alg":"HS256","kid":"\\u0061"}', P(sub="admin"), key=KEY_A),
         "accept", "rfc", "strings are compared after unescaping (RFC 8259 Sec. 8.3)"),
        ("k05-case-sensitive", "Keys \"a\" and \"A\"; the token names \"A\"", [a, oct_jwk(KEY_B, kid="A")],
         ktoken(KEY_B, kid="A"), "accept", "rfc", "`kid` is case-sensitive"),
        ("k06-case-folded", "Keys \"a\" and \"A\"; signed by \"a\" but names \"A\"",
         [a, oct_jwk(KEY_B, kid="A")], ktoken(KEY_A, kid="A"), "reject", "strict", kid_is_hint),
        ("k07-other-kid", "Signed by \"a\" but names \"b\"", [a, b], ktoken(KEY_A, kid="b"),
         "reject", "strict", kid_is_hint),
        ("k08-unknown-kid", "Signed by \"a\" but names a key that isn't there", [a, b],
         ktoken(KEY_A, kid="retired"), "reject", "strict", kid_is_hint),
        ("k09-empty-kid", "Signed by \"a\" with an empty kid", [a, b], ktoken(KEY_A, kid=""),
         "reject", "strict", kid_is_hint),
        ("k10-no-kid-two-keys", "Two keys and a token without kid", [a, b], ktoken(KEY_A),
         "reject", "strict", "`kid` is optional; provenjwt doesn't try keys one by one"),
        ("k11-no-kid-one-key", "One key and a token without kid", [a], ktoken(KEY_A),
         "accept", "strict", "`kid` is optional and there is nothing to choose, but a verifier may ask for it"),
        ("k12-unnamed-only-key", "One key without kid; the token has one", [oct_jwk()], ktoken(KEY_A, kid="a"),
         "accept", "strict", "`kid` is optional in a JWK and there is nothing to compare it with"),
        ("k13-other-kid-one-key", "One key \"a\"; signed by it but names \"b\"", [a], ktoken(KEY_A, kid="b"),
         "reject", "strict", kid_is_hint),
        ("k14-same-kid-first", "Two keys share a kid; signed by the first", [a, oct_jwk(KEY_B, kid="a")],
         ktoken(KEY_A, kid="a"), "reject", "strict",
         "RFC 7517 Sec. 4.5 says keys SHOULD have distinct `kid`s; provenjwt refuses an ambiguous one"),
        ("k15-same-kid-second", "Two keys share a kid; signed by the second", [a, oct_jwk(KEY_B, kid="a")],
         ktoken(KEY_B, kid="a"), "reject", "strict",
         "RFC 7517 Sec. 4.5 says keys SHOULD have distinct `kid`s; provenjwt refuses an ambiguous one"),
        ("k16-unnamed-is-no-wildcard", "An unnamed key next to \"b\"; signed by the unnamed one, names an "
         "unknown key", [oct_jwk(), b], ktoken(KEY_A, kid="retired"), "reject", "strict", kid_is_hint),
        ("k17-unnamed-does-not-block", "An unnamed key next to \"b\"; the token names \"b\"", [oct_jwk(), b],
         ktoken(KEY_B, kid="b"), "accept", "rfc", "the named key verifies the token"),
        ("k18-kid-number", "The kid is a number", [oct_jwk(kid="7")], ktoken(KEY_A, kid=7),
         "reject", "strict", "the header's `kid` MUST be a string, but a verifier with one key may never read it"),
        ("k19-kid-null", "The kid is null", [a], ktoken(KEY_A, kid=None), "reject", "strict",
         "the header's `kid` MUST be a string, but a verifier with one key may never read it"),
        ("k20-kid-array", "The kid is an array that holds the right name", [a], ktoken(KEY_A, kid=["a"]),
         "reject", "strict", "the header's `kid` MUST be a string, but a verifier with one key may never read it"),
        ("k21-kid-path", "The kid is a path to an empty file; signed with an empty key", [a, b],
         ktoken(b"", kid="../../../../dev/null"), "reject", "rfc", "no key of the server signed the token"),
        ("k22-kid-sql", "The kid is an SQL injection that returns a chosen key", [a, b],
         ktoken(b"x" * 32, kid="' UNION SELECT '" + "x" * 32), "reject", "rfc",
         "no key of the server signed the token"),
        ("k23-no-keys", "The server has no keys; signed with an empty key", [], ktoken(b""), "reject", "rfc",
         "no key of the server signed the token"),
    ]:
        add_keys(id, title, jwks, token, expected, profile, basis, [JWS_KID, JWK_KID])

    # ---- a public key as the HMAC secret, under every spelling that got past some library's guard
    rsa = json.loads(KJWK)
    pub = [
        ("k30-public-jwk", "a public RSA JWK", KJWK),
        ("k31-public-jwk-rs256", "the same with alg RS256", J({**rsa, "alg": "RS256"}).decode()),
        ("k32-public-jwk-spaces", "the same with spaces", json.dumps(rsa, indent=1)),
        ("k33-public-jwk-in-set", "the same inside a JWK Set", J({"keys": [rsa]}).decode()),
        ("k34-public-jwk-in-array", "the same inside an array", J([rsa]).decode()),
        ("k35-public-jwk-bom", "the same after a byte order mark", "\ufeff" + KJWK),
        ("k36-public-pem", "a public key in PEM", KPEM),
        ("k37-public-pem-spaces", "the PEM after a space and a line break", " \n" + KPEM),
        ("k38-public-pem-bom", "the PEM after a byte order mark", "\ufeff" + KPEM),
        ("k39-public-pem-comment", "the PEM after a line of text", "key of issuer.example\n" + KPEM),
        ("k40-public-pem-crlf", "the PEM with Windows line ends", KPEM.replace("\n", "\r\n")),
        ("k41-public-der-base64", "the PEM's body without its first and last line",
         "".join(KPEM.splitlines()[1:-1])),
        ("k42-public-ec-jwk", "a public P-256 JWK (the example of RFC 7517 App. A.1)", J({
            "kty": "EC", "crv": "P-256", "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}).decode()),
        ("k43-public-ed25519-jwk", "a public Ed25519 JWK (the example of RFC 8037 App. A.2)", J({
            "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}).decode()),
    ]
    confusion = [ONE_ALG] + GHSA["CVE-2026-48526"]
    for id, what, text in pub:
        alg = "ES256" if "-ec-" in id else "EdDSA" if "-ed25519-" in id else "RS256"
        add_keys(id, "The server's key is " + what + "; signed with that text as the secret", [text],
                 ktoken(text.encode()), "reject", "rfc", "a public key is never an HMAC secret", confusion,
                 algs=["HS256", alg], control=CONTROL[alg])
    add_keys("k44-public-next-to-secret", "A public RSA JWK \"a\" next to a secret \"b\"; signed with the text of \"a\"",
             [J({**rsa, "kid": "a"}).decode(), b], ktoken(J({**rsa, "kid": "a"}), kid="a"),
             "reject", "rfc", "a public key is never an HMAC secret", confusion,
             algs=["HS256", "RS256"], control=CONTROL["RS256_kid"])
    x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    add_keys("k45-ed25519-bytes", "The Ed25519 key of k43; signed with its 32 bytes as the secret",
             [J({"kty": "OKP", "crv": "Ed25519", "x": x}).decode()], ktoken(strict_b64(x)),
             "reject", "rfc", "a public key is never an HMAC secret", confusion,
             algs=["HS256", "EdDSA"], control=CONTROL["EdDSA"])

    # ---- what the JWK says about its secret; the token is always signed with it
    use, ops, dup = RFC + "rfc7517#section-4.2", RFC + "rfc7517#section-4.3", RFC + "rfc7517#section-4"
    one = "RFC 8725 Sec. 3.1: a key is used with one algorithm only, and this is checked"
    for id, title, jwk, expected, profile, basis, refs in [
        ("k50-alg-hs512", "The JWK says HS512", oct_jwk(alg="HS512"), "reject", "rfc", one, [ONE_ALG]),
        ("k51-alg-rs256", "The JWK says oct but RS256", oct_jwk(alg="RS256"), "reject", "rfc", one, [ONE_ALG]),
        ("k52-alg-missing", "The JWK names no algorithm", oct_jwk(alg=None), "reject", "strict",
         "RFC 7517 Sec. 4.4 makes `alg` optional; provenjwt needs it to bind the key", [ONE_ALG]),
        ("k53-kty-rsa-with-k", "The JWK says RSA, but has HS256 and a k", oct_jwk(kty="RSA"), "reject", "rfc",
         "RFC 7518 Sec. 6.1: `k` belongs to `oct` keys only", [RFC + "rfc7518#section-6.1"]),
        ("k54-kty-missing", "The JWK has no kty", oct_jwk(kty=None), "reject", "rfc",
         "RFC 7517 Sec. 4.1: `kty` MUST be present", [RFC + "rfc7517#section-4.1"]),
        ("k55-use-sig", "use is sig", oct_jwk(use="sig"), "accept", "rfc", "the key is for signatures", [use]),
        ("k56-use-enc", "use is enc", oct_jwk(use="enc"), "reject", "strict",
         "RFC 7517 Sec. 4.2 says what the key is for, without a MUST for the verifier", [use]),
        ("k57-ops-sign-verify", "key_ops is sign and verify", oct_jwk(key_ops=["sign", "verify"]), "accept", "rfc",
         "the key may verify", [ops]),
        ("k58-ops-sign-only", "key_ops is sign only", oct_jwk(key_ops=["sign"]), "reject", "strict",
         "RFC 7517 Sec. 4.3 says what the key is for, without a MUST for the verifier", [ops]),
        ("k59-ops-repeated", "key_ops has verify twice", oct_jwk(key_ops=["verify", "verify"]), "reject", "strict",
         "RFC 7517 Sec. 4.3 forbids repeated values, but asks no check of the reader", [ops]),
        ("k60-ops-mixed", "key_ops has verify and decrypt", oct_jwk(key_ops=["verify", "decrypt"]), "reject",
         "strict", "RFC 7517 Sec. 4.3: unrelated operations SHOULD NOT be combined", [ops]),
        ("k61-kty-twice", "kty stands twice, RSA then oct",
         '{"kty":"RSA",' + oct_jwk()[1:], "reject", "strict",
         "RFC 7517 Sec. 4 lets a reader refuse, or take the last one", [dup]),
        ("k62-k-padded", "k has base64 padding", oct_jwk(k=b64u(KEY_A) + "="), "reject", "strict",
         "RFC 7515 Sec. 2 omits padding; provenjwt wants the canonical form", [RFC + "rfc7518#section-6.4.1"]),
        ("k63-kid-number", "The JWK's kid is a number", oct_jwk(kid=7), "reject", "strict",
         "a JWK's `kid` MUST be a string, but a verifier with one key may never read it", [JWK_KID]),
        ("k64-unknown-member", "The JWK has a member that nobody knows", oct_jwk(note="x"), "accept", "rfc",
         "RFC 7517 Sec. 4: unknown members MUST be ignored", [dup]),
    ]:
        add_keys(id, title, [jwk], ktoken(KEY_A), expected, profile, basis, refs)
    for id, title, jwk, secret in [
        ("k65-k-missing", "The JWK has no k; signed with an empty key", oct_jwk(k=None), b""),
        ("k66-k-empty", "The JWK's k is empty; signed with an empty key", oct_jwk(b""), b""),
        ("k67-k-short", "The secret has 31 bytes", oct_jwk(b"s" * 31), b"s" * 31),
    ]:
        add_keys(id, title, [jwk], ktoken(secret), "reject", "rfc",
                 "RFC 7518 Sec. 3.2: an HS256 key MUST have at least 256 bits", [RFC + "rfc7518#section-3.2"])

    # ---- work that anyone can make the server do
    for id, size, expected in [("k70-header-4096", 3072, "accept"), ("k71-header-4098", 3073, "reject")]:
        head = J({"alg": "HS256", "x": ""})
        head = head[:-2] + b"x" * (size - len(head)) + head[-2:]
        add_keys(id, f"The header has {len(b64u(head))} characters in base64url", [oct_jwk()],
                 jws(head, P(sub="admin"), key=KEY_A), expected, "strict",
                 "provenjwt reads at most 4096 characters of header before it checks the signature",
                 [RFC + "rfc7515#section-5.2"])


def reference_key(text: str):
    """(kid or None, secret) of a JWK text, by the provenjwt rules."""
    d = strict_json_object(text.encode())
    if d.get("kty") != "oct" or d.get("alg") != "HS256" or d.get("use", "sig") != "sig":
        raise Reject("not an HS256 secret")
    if "key_ops" in d and d["key_ops"] not in (["verify"], ["sign", "verify"], ["verify", "sign"]):
        raise Reject("key_ops")
    if not isinstance(d.get("kid", ""), str) or not isinstance(d.get("k"), str):
        raise Reject("kid or k type")
    return d.get("kid"), strict_b64(d["k"])


def reference_keyset(c: dict) -> str:
    try:
        keys = [reference_key(t) for t in c["jwks"]]
        head = strict_json_object(strict_b64(c["token"].split(".")[0]))
        if not isinstance(head.get("kid", ""), str):
            raise Reject("kid type")
        asked = head.get("kid")
        if len(keys) == 1:
            found = [k for k in keys if None in (asked, k[0]) or asked == k[0]]
        else:
            found = [k for k in keys if asked is not None and asked == k[0]]
        if len(found) != 1:
            raise Reject("no key, or more than one")
    except Reject:
        return "reject"
    return reference_verify(c["token"], cfg(key_hex=found[0][1].hex(), allowed_algs=c["allowed_algs"], now=c["now"]))


# ---------------------------------------------------------------- self-checks


class Reject(Exception):
    pass


def strict_b64(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise Reject("base64url alphabet/length")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(b) != s:
        raise Reject("non-canonical base64url")
    return b


class _Float:
    pass


def _nul(v):
    if isinstance(v, str) and "\0" in v:
        raise Reject("NUL in string")
    if isinstance(v, list):
        for x in v:
            _nul(x)


def _pairs(pairs):
    for k, v in pairs:
        _nul(k)
        _nul(v)
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Reject("duplicate key")
    return dict(pairs)


def _const(_):
    raise Reject("non-JSON constant")


def json_depth(text: str) -> int:
    """Maximum nesting of [ and { outside strings."""
    depth = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            best = max(best, depth)
        elif ch in "]}":
            depth -= 1
    return best


def strict_json_object(b: bytes) -> dict:
    try:
        text = b.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Reject(f"bad UTF-8: {e}")
    if json_depth(text) > MAX_DEPTH:  # checked before parsing, so no recursion blow-up
        raise Reject("too deep")
    try:
        obj = json.loads(text, object_pairs_hook=_pairs,
                         parse_float=lambda _: _Float(), parse_constant=_const)
    except ValueError as e:
        raise Reject(f"bad JSON: {e}")
    if not isinstance(obj, dict):
        raise Reject("not an object")
    return obj


def int_claim(p, name):
    v = p.get(name)
    if name in p and not (type(v) is int and 0 <= v < 2 ** 64):
        raise Reject(f"{name} type/range")
    return v


def reference_verify(token: str, c: dict) -> str:
    """Reference verdict from the provenjwt rules; rule order does not affect the verdict."""
    try:
        if len(token.encode()) > MAX_TOKEN:
            raise Reject("too long")
        parts = token.split(".")
        if len(parts) != 3:
            raise Reject("parts")
        if len(parts[0]) > MAX_HEADER:
            raise Reject("header too long")
        key = bytes.fromhex(c["key_hex"])
        if len(key) < MIN_KEY:
            raise Reject("key shorter than 32 bytes")
        h = strict_json_object(strict_b64(parts[0]))
        if "crit" in h:
            raise Reject("crit")
        cty = h.get("cty", "")
        if not isinstance(cty, str) or cty.lower() in ("jwt", "application/jwt"):
            raise Reject("cty")
        alg = h.get("alg")
        if not isinstance(alg, str) or alg not in c["allowed_algs"] or alg != "HS256":
            raise Reject("alg")
        sig = strict_b64(parts[2])
        if len(sig) != 32 or not hmac.compare_digest(sig, mac(key, parts[0] + "." + parts[1])):
            raise Reject("signature")
        p = strict_json_object(strict_b64(parts[1]))
        exp, nbf = int_claim(p, "exp"), int_claim(p, "nbf")
        now, lw = c["now"], c["leeway"]
        if exp is None and c.get("require_exp"):
            raise Reject("no exp")
        if exp is not None and not now < exp + lw:
            raise Reject("expired")
        if nbf is not None and not nbf <= now + lw:
            raise Reject("not yet valid")
        if c["expected_iss"] is not None and p.get("iss") != c["expected_iss"]:
            raise Reject("iss")
        if c["expected_aud"] is not None:
            aud = p.get("aud")
            ok = aud == c["expected_aud"] if isinstance(aud, str) else (
                isinstance(aud, list) and c["expected_aud"] in [a for a in aud if isinstance(a, str)])
            if not ok:
                raise Reject("aud")
        return "accept"
    except Reject:
        return "reject"


def self_check():
    errors = []
    for c in CASES:
        cid, tok, conf = c["id"], c["token"], c["config"]
        if c["expected"] == "accept" and c["_sig"] != "valid":
            errors.append(f"{cid}: accept case must have a valid signature")
        if c["_sig"]:
            try:
                si, s = lenient_split(tok)
                valid = hmac.compare_digest(lenient_b64(s), mac(bytes.fromhex(conf["key_hex"]), si,
                                                                c["_hname"]))
            except Exception as e:
                errors.append(f"{cid}: cannot recompute HMAC: {e}")
                continue
            if valid != (c["_sig"] == "valid"):
                errors.append(f"{cid}: HMAC is {'valid' if valid else 'invalid'}, tagged {c['_sig']}")
        got = reference_verify(tok, conf)
        if got != c["expected"]:
            errors.append(f"{cid}: reference verifier says {got}, expected {c['expected']}")
        if not tok.isascii():
            errors.append(f"{cid}: token not ASCII")
    for c in KEYSETS:
        got = reference_keyset(c)
        if got != c["expected"]:
            errors.append(f"{c['id']}: reference verifier says {got}, expected {c['expected']}")
    ids = [c["id"] for c in KEYSETS]
    if ids != sorted(set(ids)):
        errors.append("keysets: ids repeated or out of order")
    if errors:
        sys.exit("self-check FAILED:\n  " + "\n  ".join(errors))


# ---------------------------------------------------------------- output

BEGIN, END = "<!-- cases:begin -->", "<!-- cases:end -->"
KBEGIN, KEND = "<!-- keysets:begin -->", "<!-- keysets:end -->"


def large_files() -> dict:
    """{file name: bytes} for the cases kept out of the repo (written by --large DIR)."""
    return {f"{c['id']}.jwt": c["token"].encode("ascii") for c in CASES if c["_file"]}


def render(readme_text: str) -> dict:
    """Return {relative path: bytes} for every file stored in the repo."""
    lines = []
    for c in sorted(CASES, key=lambda c: c["id"]):
        rec = {k: v for k, v in c.items() if not k.startswith("_") and k not in ("profile", "reason")}
        rec["profile"], rec["reason"] = c["profile"], c["reason"]
        if c["_file"]:
            tok = rec.pop("token").encode("ascii")
            rec = {**{k: rec[k] for k in ("id", "title", "category", "cve", "references", "idea")},
                   "token_file": f"{c['id']}.jwt",
                   "token_sha256": hashlib.sha256(tok).hexdigest(),
                   **{k: rec[k] for k in ("config", "expected", "profile", "reason")}}
        lines.append(json.dumps(rec, ensure_ascii=True))
    out = {"tokens.jsonl": ("\n".join(lines) + "\n").encode()}

    rows = ["| id | category | CVE | expected | profile |", "|---|---|---|---|---|"]
    for c in sorted(CASES, key=lambda c: c["id"]):
        rows.append(f"| `{c['id']}` | {c['category']} | {', '.join(c['cve']) or '-'} | "
                    f"{c['expected']} | {c['profile']} |")
    counts = {}
    for c in CASES:
        counts[c["category"]] = counts.get(c["category"], 0) + 1
    prof = {}
    for c in CASES:
        prof[c["profile"]] = prof.get(c["profile"], 0) + 1
    summary = (f"{len(CASES)} cases: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
               + ". Profiles: " + ", ".join(f"{k} {v}" for k, v in sorted(prof.items())) + ".")
    table = BEGIN + "\n" + summary + "\n\n" + "\n".join(rows) + "\n" + END
    pre, rest = readme_text.split(BEGIN, 1)
    _, post = rest.split(END, 1)
    text = pre + table + post
    out["keysets.jsonl"] = "".join(json.dumps(c, ensure_ascii=True) + "\n" for c in KEYSETS).encode()
    rows = ["| id | what | expected | profile |", "|---|---|---|---|"]
    rows += [f"| `{c['id']}` | {c['title']} | {c['expected']} | {c['profile']} |" for c in KEYSETS]
    pre, rest = text.split(KBEGIN, 1)
    _, post = rest.split(KEND, 1)
    text = pre + KBEGIN + f"\n{len(KEYSETS)} cases.\n\n" + "\n".join(rows) + "\n" + KEND + post
    out["README.md"] = text.encode()
    return out


def write(root: Path, files: dict):
    root.mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        (root / rel).write_bytes(data)


def main():
    args = sys.argv[1:]
    if not (args in ([], ["--check"]) or (len(args) == 2 and args[0] == "--large")):
        sys.exit("usage: python3 -I attacks/generate.py [--check | --large DIR]")
    build_cases()
    apply_profiles()
    build_keysets()
    self_check()
    if args[:1] == ["--large"]:
        write(Path(args[1]), large_files())
        print(f"wrote {len(large_files())} large tokens to {args[1]}")
        return
    files = render((HERE / "README.md").read_text(encoding="utf-8"))
    if not args:
        write(HERE, files)
        print(f"wrote {len(CASES)} cases to {HERE / 'tokens.jsonl'} and {len(KEYSETS)} to keysets.jsonl")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        write(tmp, files)
        bad = [rel for rel in files if not (HERE / rel).is_file()
               or not filecmp.cmp(tmp / rel, HERE / rel, shallow=False)]
        write(tmp / "large", large_files())
        want = {r["token_file"]: r["token_sha256"]
                for r in map(json.loads, (HERE / "tokens.jsonl").read_text().splitlines())
                if "token_file" in r}
        got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
               for p in (tmp / "large").iterdir()}
        if want != got:
            bad.append("large tokens (token_sha256 mismatch)")
    if bad:
        sys.exit(f"--check FAILED: {sorted(bad)}")
    print(f"--check OK: {len(files)} repo files byte-identical, {len(got)} large tokens match "
          f"token_sha256, {len(CASES)} tokens and {len(KEYSETS)} key sets")


if __name__ == "__main__":
    main()
