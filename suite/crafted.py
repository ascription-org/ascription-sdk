#!/usr/bin/env python3
"""Ed25519 signatures crafted with the key, on which verifiers may split (rules T5, T9; specification, Appendix B and
its disclosed limit on a key or an `R` with a torsion component).

RFC 8032 section 5.1.7 allows two verification equations, and the specification forces neither. They agree on every
honest signature. They can differ on one that the key's holder crafts: an `R` of small order, an `R` or a key `A`
with a small-order point added. This tool writes twelve such bundles and one control, each a change to the reference
case `valid-ed25519`, and says for each what either equation answers. The SDKs' verdicts are reported side by side
and are never a pass or a fail.

Integer arithmetic only, from the curve's definition: no cryptography library, no SDK code. This is a test tool with
synthetic, published keys. It must never be used to sign or verify anything else. The signer is checked against the
reference's own signatures on `valid-ed25519` before anything is written.

  python3 suite/crafted.py [--reference <dir>]            print the JSON
  python3 suite/crafted.py [--reference <dir>] --check    compare with suite/ed25519-crafted.json, byte for byte
"""
import base64, hashlib, json, pathlib, sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from small_order import IDENTITY, L, P, add, compute, encoding, mul, on_curve, x_for  # noqa: E402

BY = 4 * pow(5, -1, P) % P
BX = x_for(BY)
B = (P - BX if BX & 1 else BX, BY)  # RFC 8032 section 5.1: the base point has y = 4/5 and an even x


def enc(pt):
    return encoding(pt[1], pt[0] & 1)


def dec(raw):
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & (2**255 - 1)
    x = x_for(y)
    assert y < P and x is not None and not (x == 0 and sign), "not a canonical point"
    return (P - x if (x & 1) != sign else x, y)


def h512(raw):
    return int.from_bytes(hashlib.sha512(raw).digest(), "little")


def secret(seed):
    h = hashlib.sha512(seed).digest()
    return int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254), h[32:]


def sign(seed, msg, key=None, r_plus=IDENTITY, salt=b""):
    """RFC 8032 signing; `key` replaces the public key in the hash, `r_plus` is added to R, `salt` changes r."""
    a, prefix = secret(seed)
    a_enc = key if key is not None else enc(mul(a, B))
    r = h512(prefix + salt + msg) % L
    r_enc = enc(add(mul(r, B), r_plus))
    return r_enc + ((r + h512(r_enc + a_enc + msg) % L * a) % L).to_bytes(32, "little")


def equations(key, msg, sig):
    """What each equation of RFC 8032 section 5.1.7 step 3 answers, after the checks every verifier makes."""
    a_pt, r_pt, s = dec(key), dec(sig[:32]), int.from_bytes(sig[32:], "little")
    assert s < L and on_curve(a_pt) and on_curve(r_pt)
    left, right = mul(s, B), add(r_pt, mul(h512(sig[:32] + key + msg) % L, a_pt))
    return {"cofactorless": left == right, "cofactored": mul(8, left) == mul(8, right)}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def c5(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def build(reference):
    raw = (pathlib.Path(reference) / "vectors" / "attribution-check.json").read_bytes()
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    want = next(f["sha256"] for f in manifest["files"].values() if f["path"].endswith("attribution-check.json"))
    if hashlib.sha256(raw).hexdigest() != want:
        sys.exit("STOP: the reference check vectors do not have the manifest's sha256")
    vec = json.loads(raw)
    names, labels = vec["wire_names"], vec["keys"]["labels"]
    base = json.loads(next(c["bundle"] for c in vec["cases"] if c["id"] == "valid-ed25519"))
    seed = lambda name: hashlib.sha256(labels[name].encode()).digest()
    act_h, act_p, act_s = base[names["actMember"]].split(".")
    tok_h, tok_p, tok_s = base[names["tokenMember"]].split(".")
    act_in, tok_in = f"{act_h}.{act_p}".encode(), f"{tok_h}.{tok_p}".encode()
    if b64(sign(seed("agentEd"), act_in)) != act_s or b64(sign(seed("providerEd"), tok_in)) != tok_s:
        sys.exit("STOP: this tool's signer does not reproduce the reference's signatures on valid-ed25519")
    agent_scalar = secret(seed("agentEd"))[0]
    agent_key = enc(mul(agent_scalar, B))
    small = sorted((bytes.fromhex(e["hex"]) for e in compute()["canonical"]), key=lambda r: (order_of(r), r))
    by_order = {n: next(dec(r) for r in small if order_of(r) == n) for n in (2, 8)}

    cases = []

    def case(cid, about, sig, key=agent_key, token=base[names["tokenMember"]]):
        bundle = c5({names["actMember"]: f"{act_h}.{act_p}.{b64(sig)}", names["tokenMember"]: token})
        cases.append({"id": cid, "about": about, "bundle": bundle, "equations": equations(key, act_in, sig)})

    case("crafted-control", "The honest signature: the reference's own bundle.", sign(seed("agentEd"), act_in))
    for i, r in enumerate(small, 1):
        s = (h512(r + agent_key + act_in) % L * agent_scalar % L).to_bytes(32, "little")
        case(f"crafted-r-small-{i}-of-order-{order_of(r)}",
             f"R is the small-order point {r.hex()} (order {order_of(r)}), canonically encoded; S = h * a.", r + s)
    for n in (2, 8):
        case(f"crafted-r-mixed-order-{n}", f"R is an honest R plus a point of order {n}.",
             sign(seed("agentEd"), act_in, r_plus=by_order[n]))
    mixed_key = enc(add(mul(agent_scalar, B), by_order[8]))
    payload = json.loads(unb64(tok_p))
    payload["cnf"]["jwk"]["x"] = b64(mixed_key)
    new_p = b64(c5(payload).encode())
    token = f"{tok_h}.{new_p}.{b64(sign(seed("providerEd"), f'{tok_h}.{new_p}'.encode()))}"
    found, counter = {}, 0
    while len(found) < 2:
        sig = sign(seed("agentEd"), act_in, key=mixed_key, salt=counter.to_bytes(4, "big"))
        found.setdefault(equations(mixed_key, act_in, sig)["cofactorless"], sig)
        counter += 1
    case("crafted-key-mixed-order-8-equations-differ",
         "The agent's key is an honest key plus a point of order 8, in a token the provider signed honestly.",
         found[False], mixed_key, token)
    case("crafted-key-mixed-order-8-equations-agree",
         "The same key and token; the signature was chosen so that both equations hold.", found[True], mixed_key, token)
    return {
        "note": "SYNTHETIC test data, written by suite/crafted.py with the published synthetic keys. Not reference "
                "vectors, not part of the specification, and not conformance cases: Appendix B allows either "
                "equation, so where `equations` shows a difference both verdicts are allowed. `equations` is this "
                "tool's own arithmetic. A library may also refuse a case that both equations accept.",
        "verify_as": "Each bundle is checked with the `now`, `relyingParty`, `policy` and `pinnedKeys` of the "
                     "reference case `valid-ed25519`, and a new store for each. Each SDK reports under `crafted` in "
                     "its results file: { \"<case id>\": { \"valid\": true } | { \"valid\": false, \"step\": N, "
                     "\"reason\": \"...\" } }.",
        "cases": cases,
    }


def order_of(raw):
    n, q, pt = 1, dec(raw), dec(raw)
    while q != IDENTITY:
        q, n = add(q, pt), n + 1
    return n


if __name__ == "__main__":
    # Default: the reference repository that the manifest's paths name, relative to this repository's root.
    args = sys.argv[1:]
    reference = (HERE.parent / json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))["files"]["check"]["path"]).parent.parent
    if "--reference" in args:
        i = args.index("--reference")
        reference = args[i + 1]
        del args[i:i + 2]
    text = json.dumps(build(reference), indent=2, ensure_ascii=False) + "\n"
    target = HERE / "ed25519-crafted.json"
    if args == ["--check"]:
        same = target.read_text(encoding="utf-8") == text
        print("crafted file:", "reproduced byte for byte" if same else "DIFFERS")
        sys.exit(0 if same else 1)
    sys.stdout.write(text)
