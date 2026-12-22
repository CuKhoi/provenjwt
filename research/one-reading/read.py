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
res = {}
for name, t in json.load(open("/s/tokens.json")).items():
    try:
        c = read(t)
        res[name] = {k: json.dumps(c[k], ensure_ascii=True) if k in c else "-" for k in ("role", "uid", "exp")}
    except Exception as e:
        res[name] = "reject: " + type(e).__name__
print(json.dumps(res))
