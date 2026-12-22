"""Reads each token of tokens.json with PyJWT, python-jose and Authlib; prints each value as '<type> <value>'."""
import json, sys, warnings
warnings.filterwarnings("ignore")
KEY = b"provenjwt semantic pilot key 001"
lib = sys.argv[1]
if lib == "pyjwt":
    import jwt
    read = lambda t: jwt.decode(t, KEY, algorithms=["HS256"])
elif lib == "python-jose":
    from jose import jwt
    read = lambda t: jwt.decode(t, KEY, algorithms=["HS256"])
else:
    from authlib.jose import JsonWebToken
    def read(t):
        c = JsonWebToken(["HS256"]).decode(t, KEY); c.validate(); return dict(c)
def show(v):
    if isinstance(v, str):
        return "str " + json.dumps(v, ensure_ascii=True)
    return type(v).__name__ + " " + repr(v)
res = {}
for name, t in json.load(open("/s/tokens.json")).items():
    try:
        c = read(t)
        res[name] = {k: show(c[k]) if k in c else "-" for k in ("role", "uid", "exp")}
    except Exception as e:
        res[name] = "reject: " + type(e).__name__
print(json.dumps(res))
