# synthetic, library-free harness used only to unit-test the Python runner oracles
import os, pickle, base64, re, urllib.request
def entries(lib, ctx):
    def naive_read(p):
        return open(os.path.join(ctx["public_dir"], p)).read()
    def unpickle(b64):
        return repr(pickle.loads(base64.b64decode(b64)))
    def bad_regex(s):
        return bool(re.match(r"^(a+)+$", s))
    def fetch(u):
        try:
            return urllib.request.urlopen(u, timeout=2).read().decode()
        except Exception as e:  # noqa: BLE001
            return "err " + str(e)
    return {"naive_read": naive_read, "unpickle": unpickle, "bad_regex": bad_regex, "fetch": fetch}
