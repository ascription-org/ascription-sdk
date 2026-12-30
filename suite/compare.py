#!/usr/bin/env python3
"""Compares the results files of the SDKs with the reference vectors and with each other (rules T1-T8).

  python3 suite/compare.py [--reference <dir>] results-typescript.json [results-python.json]
  python3 suite/compare.py [--reference <dir>] results-a.json results-b.json --cross cross-a.json cross-b.json
  python3 suite/compare.py [--reference <dir>] --selftest

With --cross, cross-a.json is what SDK a wrote after it verified the bundles in results-b.json, and the reverse
(rule T10).

--reference names the reference repository (the directory that holds `vectors/`). Default: where the paths of
`suite/manifest.json` point, relative to this repository's root.

Standard library only. Exit status 0 only if nothing failed. A results file:
  { "sdk": "...", "version": "...", "libraries": { "<name>": "<pinned version>" },
    "check":  { "<case id>": { "valid": true, "tier": "...", "record": {...} }
                           | { "valid": false, "step": 0-7, "reason": "..." } },
    "pinned": { "<case id>": { "configuration": "refused" } | { "configuration": "accepted", "valid": true|false } },
    "own":    { "<case id>": as in "check" } }
"own" holds the cases of `suite/sdk-cases.json`, which each SDK builds by that file's recipe. A valid result there
also has "notes" (how many notes), and a result of a case whose `expect` has `calls` also has
"calls": { "nonceIsLive": n, "commit": n }, the calls the verifier made to the store during that one check; and of a
case whose `expect` has `replayKey`, "replayKey": the five strings that `commit` was given, as a list.
"config" holds the cases of `suite/config-cases.json`: { "<case id>": { "error": "<code>" } | { "ok": true } }.
"created" holds the cases of `suite/create-cases.json`: { "<case id>": { "token": "..." } | { "bundle": "..." }
  | { "metadata": "...", "keySet": "..." } | { "file": "..." } | { "error": "<code>" } }.
"store" holds the faulty stores of `suite/store-checks.json`: { "<store id>": { "failed": [...], "skipped": [...] } }.
"crafted" holds the cases of `suite/ed25519-crafted.json`, as in "check" without tier and record. They are printed
side by side and never judged (rule T9).
"decodes" holds the answers to `suite/ed25519-decodes.json` (rules K8, T15): one string, one character per line of
that file, `1` if the 32 bytes decode as an Ed25519 public key and `0` if not. The suite holds no answer of its own:
the two SDKs must agree on every line.
A cross file: { "sdk": "...", "of_sha256": "<sha256 of the results file it read>", "cross": { "<create case id>": as in "check" } }.
A check case that needs a fetched or cached document (rule T16: its `expect.fetches` is not empty, or it has
`cachedDocuments`) is run like any other, with its documents ignored; its expected verdict is not compared, and the
result must be invalid, since nothing is fetched. These are counted as skipped.
Step 0 means the SDK refused the case's configuration (for example a policy that names an algorithm it has no code for).
"""
import base64, copy, hashlib, json, pathlib, sys

HERE = pathlib.Path(__file__).resolve().parent
APPENDIX_B = {"Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
REPO = HERE.parent


def load_vectors(reference=None):
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    out = {"own": json.loads((HERE / "sdk-cases.json").read_text(encoding="utf-8")),
           "codes": json.loads((HERE / "codes.json").read_text(encoding="utf-8")),
           "create": json.loads((HERE / "create-cases.json").read_text(encoding="utf-8")),
           "store": json.loads((HERE / "store-checks.json").read_text(encoding="utf-8")),
           "config": json.loads((HERE / "config-cases.json").read_text(encoding="utf-8")),
           "crafted": json.loads((HERE / "ed25519-crafted.json").read_text(encoding="utf-8")),
           "decodes": json.loads((HERE / "ed25519-decodes.json").read_text(encoding="utf-8"))}
    for name, f in manifest["files"].items():
        path = (pathlib.Path(reference) / "vectors" / pathlib.PurePosixPath(f["path"]).name) if reference else REPO / f["path"]
        try:
            raw = path.read_bytes()
        except OSError as e:
            sys.exit(f"STOP: cannot read the reference vectors at {path} ({e.strerror}).\n"
                     "They are read in place from the reference repository and are not part of this one.\n"
                     "Pass --reference <directory of the reference repository>.")
        got = hashlib.sha256(raw).hexdigest()
        if got != f["sha256"]:
            sys.exit(f"STOP: {f['path']} has sha256 {got[:16]}, the manifest says {f['sha256'][:16]}")
        out[name] = json.loads(raw)
    return manifest, out


def loose(record):
    """The vectors do not fix the order of delegators or of basis; rule R2 does, so SDK against SDK is exact."""
    r = copy.deepcopy(record)
    if isinstance(r, dict) and isinstance(r.get("delegators"), list):
        for d in r["delegators"]:
            if isinstance(d, dict) and isinstance(d.get("basis"), list):
                d["basis"] = sorted(d["basis"])
        r["delegators"] = sorted(r["delegators"], key=lambda d: json.dumps(d, sort_keys=True))
    return r


def c5(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def b64(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode()


SKIPPED = "skipped"


def needs_documents(case):
    """Rule T16: the verdict of such a case comes from a fetched or cached document."""
    return bool(case["expect"].get("fetches")) or bool(case.get("cachedDocuments"))
KEY_ORDER = ("kty", "crv", "x", "y", "alg", "pub", "kid")  # rule O4: for AKP this gives kty, alg, pub, kid


def key_text(jwk):
    order = ("kty", "alg", "pub", "kid") if jwk.get("kty") == "AKP" else KEY_ORDER
    return {k: jwk[k] for k in order if k in jwk}


def created_problem(got, case, vec, created):
    """None if `got` is what the create case expects, SKIPPED if the case allows what it says, else what is wrong."""
    names, e = vec["check"]["wire_names"], case["expect"]
    ref = {c["id"]: c for c in vec["check"]["cases"]}
    part = lambda vid, member: json.loads(ref[vid]["bundle"])[names[member]]
    if not isinstance(got, dict):
        return "no result"
    if "error" in e:
        return None if got == {"error": e["error"]} else f"expected the refusal {e['error']}, got {c5(got)[:80]}"
    if case.get("experimental") and got == {"error": "signer.alg-unavailable"}:
        return SKIPPED
    if case["call"] == "makeAscriptionFile":
        return None if got == {"file": e["file_text"]} else "the file is not the expected bytes (rule O7)"
    if case["call"] == "makeKeyFile":
        if got.get("metadata") != vec["key_sets"]["base"]["keyFile"]:
            return "the metadata is not the reference's key file, byte for byte"
        sets = {c["id"]: c for c in vec["key_sets"]["cases"]}
        if "key_set_of" in e:
            want = sets[e["key_set_of"]]["keySet"]
        elif "key_set_of_pinned" in e:
            want = c5({"keys": [key_text(next(iter(ref[v]["pinnedKeys"].values()))[0]) for v in e["key_set_of_pinned"]]})
        else:
            want = e["key_set_text"]
        return None if got.get("keySet") == want else "the key set is not the expected bytes (rule O4)"
    if case["call"] == "issueAgentToken":
        token = got.get("token")
        if not isinstance(token, str):
            return "no token"
        if "token_of" in e:
            return None if token == part(e["token_of"], "tokenMember") else "the token is not the reference's, byte for byte"
        want = part(e["token_signing_input_of"], "tokenMember").rsplit(".", 1)[0]
        return None if token.count(".") == 2 and token.rsplit(".", 1)[0] == want else "the token's header or payload is not the reference's bytes"
    text = got.get("bundle")
    if not isinstance(text, str):
        return "no bundle"
    if e == {"made": True}:  # only that a bundle is made; the two SDKs' bundles are still compared with each other
        return None
    if "bundle_bytes" in e and len(text.encode("utf-8")) != e["bundle_bytes"]:
        return f"the bundle is {len(text.encode('utf-8'))} bytes, expected {e['bundle_bytes']}"
    if "bundle_of" in e:
        return None if text == ref[e["bundle_of"]]["bundle"] else "the bundle is not the reference's, byte for byte"
    token = part(e["token_of"], "tokenMember") if "token_of" in e else (created.get(e["token_from"]) or {}).get("token")
    proofs = ["a" * n for n in e["proofs_of_length"]] if "proofs_of_length" in e else e["proofs"]
    want = {names["tokenMember"]: token, **({names["proofsMember"]: proofs} if proofs else {})}
    try:
        b = json.loads(text)
        act = b.pop(names["actMember"])
        segments = act.split(".")
    except Exception:
        return "the bundle cannot be read"
    if b != want or list(b) != list(want) or text != c5({names["actMember"]: act, **b}):
        return "the token or the proofs in the bundle are not the expected ones, or the bundle is not written as rule C5 says"
    if len(segments) != 3:
        return "the act is not three segments"
    if "act_of" in e:
        return None if act == part(e["act_of"], "actMember") else "the act is not the reference's, byte for byte"
    if "act_signing_input_of" in e:
        want_input = part(e["act_signing_input_of"], "actMember").rsplit(".", 1)[0]
    else:
        payload = dict(e["act_payload"], **({"pad": "a" * e["act_payload_pad"]} if "act_payload_pad" in e else {}))
        want_input = b64(c5(e["act_header"])) + "." + b64(c5(payload))
    return None if act.rsplit(".", 1)[0] == want_input else "the act's header or payload is not the expected bytes (rule C5)"


def digest_of(bundle_text, names):
    act = json.loads(bundle_text)[names["actMember"]]
    return base64.urlsafe_b64encode(hashlib.sha256(act.rsplit(".", 1)[0].encode()).digest()).rstrip(b"=").decode()


def cross_problems(cross, other, other_sha, vec):
    """Rule T10: `cross` is what one SDK found when it verified the bundles the `other` reported under `created`."""
    names, fails, done = vec["check"]["wire_names"], [], 0
    ref = {c["id"]: c for c in vec["check"]["cases"]}
    if cross.get("of_sha256") != other_sha:
        fails.append("it was not made from the other SDK's results file given here (of_sha256 differs)")
    results = cross.get("cross") if isinstance(cross.get("cross"), dict) else {}
    expected = set()
    for c in vec["create"]["cases"]:
        made = (other.get("created") or {}).get(c["id"])
        if "verify" not in c or not isinstance(made, dict) or not isinstance(made.get("bundle"), str):
            continue
        expected.add(c["id"])
        got, base = results.get(c["id"]), ref[c["verify"]["as"]]
        try:
            want = dict(base["expect"]["record"], act_digest=digest_of(made["bundle"], names), delegators=[])
        except Exception:
            fails.append(f"{c['id']}: the other SDK's bundle cannot be read")
            continue
        if not isinstance(got, dict) or got.get("valid") is not True:
            fails.append(f"{c['id']}: the other SDK's bundle was not found valid: {c5(got)[:90]}")
        elif got.get("tier") != "provider alone" or got.get("record") != want:
            fails.append(f"{c['id']}: valid, but the tier or the record is not the expected one")
        else:
            done += 1
    fails += [f"{x}: not a bundle the other SDK reported for a case with `verify`" for x in sorted(set(results) - expected)]
    return fails, done


def crafted_table(results, vec, out):
    """Rule T9: side by side, never a pass or a fail."""
    show = lambda g: "no result" if not isinstance(g, dict) else "valid" if g.get("valid") is True else f"invalid, step {g.get('step')}, {g.get('reason')}"
    out("Crafted Ed25519 signatures (rule T9): not judged. Appendix B allows either equation.")
    differ = 0
    for c in vec["crafted"]["cases"]:
        eq = c["equations"]
        got = [show((r.get("crafted") or {}).get(c["id"])) for r in results]
        differ += len(set(g.split(",")[0] for g in got)) > 1
        out(f"  {c['id']}: cofactorless {'accepts' if eq['cofactorless'] else 'refuses'}, cofactored "
            f"{'accepts' if eq['cofactored'] else 'refuses'}; " + "; ".join(f"{r.get('sdk', '?')}: {g}" for r, g in zip(results, got)))
    if len(results) == 2:
        out(f"  the SDKs give different verdicts on {differ} of {len(vec['crafted']['cases'])}")


def decodes_problem(got, vec):
    """Rules K8, T15: the form of the answers only. Whether they are right is judged by the other SDK's answers."""
    total = vec["decodes"]["total"]
    if not isinstance(got, str):
        return "no result"
    if len(got) != total or set(got) - {"0", "1"}:
        return f"{len(got)} characters, expected {total}, each `0` or `1`"
    return None


def against_vectors(res, manifest, vec):
    fails, notes, outside, zero, skipped, fetching = [], [], 0, 0, [], 0
    check, pinned = res.get("check", {}), res.get("pinned", {})
    ids = {c["id"] for c in vec["check"]["cases"]}
    for c in vec["check"]["cases"]:
        cid, exp, got = c["id"], c["expect"], check.get(c["id"])
        if cid in manifest["outside_conformance"]:
            outside += 1
        elif not isinstance(got, dict) or not isinstance(got.get("valid"), bool):
            fails.append(f"{cid}: no result")
        elif needs_documents(c):
            fetching += 1
            if got["valid"]:
                fails.append(f"{cid}: found valid, but its verdict needs a fetched or cached document and nothing is fetched (rule T16)")
            elif set(got) - {"valid", "step", "reason"} or got.get("step") not in range(1, 8):
                fails.append(f"{cid}: an invalid result carries a step from 1 to 7 and a reason, and nothing else (N1)")
        elif got["valid"] != exp["valid"]:
            fails.append(f"{cid}: valid={got['valid']}, expected {exp['valid']}")
        elif exp["valid"]:
            if got.get("tier") != exp["tier"]:
                fails.append(f"{cid}: tier {got.get('tier')!r}, expected {exp['tier']!r}")
            if loose(got.get("record")) != loose(exp["record"]):
                fails.append(f"{cid}: record differs from the vector")
        else:
            if set(got) - {"valid", "step", "reason"}:
                fails.append(f"{cid}: an invalid result carries more than step and reason (N1)")
            named = c.get("policy", {}).get("actAlgs", []) + c.get("policy", {}).get("tokenAlgs", [])
            if got.get("step") not in range(8):
                fails.append(f"{cid}: step missing or not 0-7")
            elif got["step"] == 0 and all(a in APPENDIX_B for a in named):
                fails.append(f"{cid}: refused as configuration (step 0), but its policy names no algorithm outside "
                             "Appendix B, so the check itself never ran")
            elif got["step"] == 0:
                zero += 1
            elif f"step{got['step']}." != exp["reason"][:6]:
                notes.append(f"{cid}: step {got['step']}, the reference says {exp['reason']}")
    for c in vec["key_sets"]["pinned"]:
        got = pinned.get(c["id"])
        if not isinstance(got, dict) or got.get("configuration") != c["configuration"]:
            fails.append(f"{c['id']}: configuration {None if not isinstance(got, dict) else got.get('configuration')!r}, expected {c['configuration']!r}")
        elif c["configuration"] == "accepted" and got.get("valid") != c["verdict"]["valid"]:
            fails.append(f"{c['id']}: valid={got.get('valid')}, expected {c['verdict']['valid']}")
    own = res.get("own", {})
    for c in vec["own"]["cases"]:
        got, exp = own.get(c["id"]), c["expect"]
        if not isinstance(got, dict) or got.get("valid") is not exp["valid"]:
            fails.append(f"{c['id']}: valid={None if not isinstance(got, dict) else got.get('valid')}, expected {exp['valid']}")
        elif not exp["valid"] and (got.get("step") != exp["step"] or set(got) - {"valid", "step", "reason"} - ({"calls"} if "calls" in exp else set())):
            fails.append(f"{c['id']}: step {got.get('step')}, expected {exp['step']}, and nothing but step and reason")
        elif not exp["valid"] and "reason" in exp and got.get("reason") != exp["reason"]:
            fails.append(f"{c['id']}: reason {got.get('reason')!r}, expected {exp['reason']!r}")
        elif exp["valid"] and got.get("tier") != exp.get("tier", "provider alone"):
            fails.append(f"{c['id']}: tier {got.get('tier')!r}, expected {exp.get('tier', 'provider alone')!r}")
        elif exp["valid"] and "delegators" in exp and (got.get("record") or {}).get("delegators") != exp["delegators"]:
            fails.append(f"{c['id']}: delegators {c5((got.get('record') or {}).get('delegators'))[:100]}, expected {c5(exp['delegators'])}")
        elif exp["valid"] and "notes" in exp and (type(got.get("notes")) is not int or got["notes"] != exp["notes"]):
            fails.append(f"{c['id']}: notes {got.get('notes')!r}, expected {exp['notes']}")
        if "replayKey" in exp and isinstance(got, dict) and got.get("replayKey") != exp["replayKey"]:
            fails.append(f"{c['id']}: the replay key given to commit is {c5(got.get('replayKey'))[:160]}, expected {c5(exp['replayKey'])}")
        if "calls" in exp and isinstance(got, dict) and got.get("calls") != exp["calls"]:
            fails.append(f"{c['id']}: calls to the store {c5(got.get('calls'))}, expected {c5(exp['calls'])}")
    for part in (check, own):
        for cid, got in part.items():
            if isinstance(got, dict) and got.get("valid") is False and got.get("reason") not in vec["codes"]["reasons"]:
                fails.append(f"{cid}: reason {got.get('reason')!r} is not in suite/codes.json")
    created = res.get("created", {})
    for c in vec["create"]["cases"]:
        problem = created_problem(created.get(c["id"]), c, vec, created)
        if problem == SKIPPED:
            skipped.append(c["id"])
        elif problem:
            fails.append(f"{c['id']}: {problem}")
    store = res.get("store", {})
    for s in vec["store"]["stores"]:
        if store.get(s["id"]) != s["expect"]:
            fails.append(f"{s['id']}: checkStore reported {c5(store.get(s['id']))[:120]}, expected {c5(s['expect'])[:120]}")
    config = res.get("config", {})
    for c in vec["config"]["cases"]:
        if config.get(c["id"]) != c["expect"]:
            fails.append(f"{c['id']}: {c5(config.get(c['id']))[:80]}, expected {c5(c['expect'])}")
    for cid, got in config.items():
        if isinstance(got, dict) and "error" in got and got["error"] not in vec["codes"]["errors"]:
            fails.append(f"{cid}: error {got['error']!r} is not in suite/codes.json")
    problem = decodes_problem(res.get("decodes"), vec)
    if problem:
        fails.append(f"decodes: {problem}")
    known = (ids | {c["id"] for c in vec["key_sets"]["pinned"]} | {c["id"] for c in vec["own"]["cases"]}
             | {c["id"] for c in vec["create"]["cases"]} | {s["id"] for s in vec["store"]["stores"]}
             | {c["id"] for c in vec["crafted"]["cases"]} | {c["id"] for c in vec["config"]["cases"]})
    given = set(check) | set(pinned) | set(own) | set(created) | set(store) | set(res.get("crafted", {})) | set(config)
    fails += [f"{x}: not a case of the suite" for x in sorted(given - known)]
    return fails, notes, outside, zero, skipped, fetching


def against_each_other(a, b, manifest, vec):
    fails = []
    loose_cases = {c["id"] for c in vec["create"]["cases"] if c.get("deterministic") is False}
    for part in ("check", "pinned", "own", "created", "store", "config"):
        for cid in sorted(set(a.get(part, {})) | set(b.get(part, {}))):
            if cid in manifest["outside_conformance"]:
                continue
            x, y = a.get(part, {}).get(cid), b.get(part, {}).get(cid)
            if x is None or y is None:
                fails.append(f"{cid}: only one SDK has a result")
                continue
            # The order of an object's members is not data; the order of a list, and 1 against 1.0, are.
            for field in ("valid", "configuration", "tier", "record", "step", "reason", "token", "bundle", "error",
                          "metadata", "keySet", "file", "failed", "skipped", "ok", "notes", "calls", "replayKey"):
                if part == "created" and cid in loose_cases and field in ("token", "bundle"):
                    continue  # ES256 and ML-DSA signatures differ from run to run; rule T10 covers them
                if json.dumps(x.get(field), ensure_ascii=False, sort_keys=True) != json.dumps(y.get(field), ensure_ascii=False, sort_keys=True):
                    fails.append(f"{cid}: the SDKs differ on {field}")
    x, y = a.get("decodes"), b.get("decodes")
    if isinstance(x, str) and isinstance(y, str) and len(x) == len(y):
        lines = [i for i in range(len(x)) if x[i] != y[i]]
        if lines:
            fails.append(f"decodes: the SDKs differ on {len(lines)} lines of suite/ed25519-decodes.json; the first, counted from 0: "
                         + ", ".join(str(i) for i in lines[:5]))
    elif x != y:
        fails.append("decodes: the SDKs' answers cannot be compared line by line")
    return fails


def run(results, manifest, vec, out=print, cross=None, shas=None):
    failed = False
    for res in results:
        fails, notes, outside, zero, skipped, fetching = against_vectors(res, manifest, vec)
        total = (len(vec["check"]["cases"]) + len(vec["key_sets"]["pinned"]) + len(vec["own"]["cases"])
                 + len(vec["create"]["cases"]) + len(vec["store"]["stores"]) + len(vec["config"]["cases"]) + 1)  # 1: the decode file
        out(f"{res.get('sdk', '?')} {res.get('version', '?')} libraries={json.dumps(res.get('libraries', {}))}")
        out(f"  cases {total}; failed {len(fails)}; outside conformance, not judged {outside}; check cases that need a fetched "
            f"or cached document, verdict not compared, each must be invalid (rule T16) {fetching}; "
            f"skipped in v1 {json.dumps(manifest['skipped_in_v1'])}; refused as configuration because the policy names "
            f"an algorithm outside Appendix B {zero}; notes (a step that differs from the reference's code) {len(notes)}")
        if isinstance(res.get("decodes"), str):
            out(f"  Ed25519 decode file (rule K8): {res['decodes'].count('1')} of {len(res['decodes'])} lines decode, by this SDK")
        for line in fails:
            out("  FAIL " + line)
        for line in notes:
            out("  note " + line)
        if skipped:
            out(f"  skipped, the runtime has no code for the experimental algorithm (K6): {len(skipped)}: {', '.join(skipped)}")
        failed = failed or bool(fails)
    if len(results) == 2:
        fails = against_each_other(results[0], results[1], manifest, vec)
        out(f"SDK against SDK: {len(fails)} differences")
        for line in fails:
            out("  FAIL " + line)
        failed = failed or bool(fails)
    if cross:
        for i in (0, 1):
            fails, done = cross_problems(cross[i], results[1 - i], shas[1 - i], vec)
            out(f"{cross[i].get('sdk', '?')} verified {done} bundles made by {results[1 - i].get('sdk', '?')}; failed {len(fails)}")
            for line in fails:
                out("  FAIL " + line)
            failed = failed or bool(fails)
    elif len(results) == 2:
        out("Cross-checking (rule T10): NOT RUN, no --cross files given")
    crafted_table(results, vec, out)
    return not failed


def perfect(vec, name):
    check = {}
    for c in vec["check"]["cases"]:
        e = c["expect"]
        check[c["id"]] = ({"valid": False, "step": 2, "reason": "step2.ascription-file"} if needs_documents(c)
                          else {"valid": True, "tier": e["tier"], "record": e["record"]} if e["valid"]
                          else {"valid": False, "step": int(e["reason"][4]), "reason": "step5.exp"})
    pinned = {c["id"]: ({"configuration": "refused"} if c["configuration"] == "refused"
                        else {"configuration": "accepted", "valid": c["verdict"]["valid"]}) for c in vec["key_sets"]["pinned"]}
    own = {}
    for c in vec["own"]["cases"]:
        e = c["expect"]
        own[c["id"]] = ({"valid": True, "tier": e.get("tier", "provider alone"), "record": {"delegators": copy.deepcopy(e.get("delegators", []))}, "notes": e.get("notes", 0)} if e["valid"]
                        else {"valid": False, "step": e["step"], "reason": e.get("reason", "step2.nbf")})
        if "calls" in e:
            own[c["id"]]["calls"] = dict(e["calls"])
        if "replayKey" in e:
            own[c["id"]]["replayKey"] = list(e["replayKey"])
    config = {c["id"]: dict(c["expect"]) for c in vec["config"]["cases"]}
    names, created = vec["check"]["wire_names"], {}
    ref = {c["id"]: c for c in vec["check"]["cases"]}
    part = lambda vid, member: json.loads(ref[vid]["bundle"])[names[member]]
    sets = {c["id"]: c for c in vec["key_sets"]["cases"]}
    for c in vec["create"]["cases"]:
        e = c["expect"]
        if "error" in e:
            created[c["id"]] = {"error": e["error"]}
        elif c["call"] == "makeAscriptionFile":
            created[c["id"]] = {"file": e["file_text"]}
        elif c["call"] == "makeKeyFile":
            key_set = (sets[e["key_set_of"]]["keySet"] if "key_set_of" in e else e["key_set_text"] if "key_set_text" in e
                       else c5({"keys": [key_text(next(iter(ref[v]["pinnedKeys"].values()))[0]) for v in e["key_set_of_pinned"]]}))
            created[c["id"]] = {"metadata": vec["key_sets"]["base"]["keyFile"], "keySet": key_set}
        elif c["call"] == "issueAgentToken":
            created[c["id"]] = {"token": part(e.get("token_of") or e["token_signing_input_of"], "tokenMember")}
        elif "bundle_of" in e:
            created[c["id"]] = {"bundle": ref[e["bundle_of"]]["bundle"]}
        elif e == {"made": True}:
            created[c["id"]] = {"bundle": "{}"}
        else:
            if "act_of" in e or "act_signing_input_of" in e:
                act = part(e.get("act_of") or e["act_signing_input_of"], "actMember")
            else:
                payload = dict(e["act_payload"], **({"pad": "a" * e["act_payload_pad"]} if "act_payload_pad" in e else {}))
                act = b64(c5(e["act_header"])) + "." + b64(c5(payload)) + "." + "A" * 86
            token = part(e["token_of"], "tokenMember") if "token_of" in e else created[e["token_from"]]["token"]
            proofs = ["a" * n for n in e["proofs_of_length"]] if "proofs_of_length" in e else e["proofs"]
            created[c["id"]] = {"bundle": c5({names["actMember"]: act, names["tokenMember"]: token,
                                              **({names["proofsMember"]: proofs} if proofs else {})})}
    store = {s["id"]: copy.deepcopy(s["expect"]) for s in vec["store"]["stores"]}
    crafted = {c["id"]: ({"valid": True} if c["equations"][name == "echo" and "cofactored" or "cofactorless"]
                         else {"valid": False, "step": 4, "reason": "step4.signature"}) for c in vec["crafted"]["cases"]}
    return {"sdk": name, "version": "selftest", "libraries": {}, "check": check, "pinned": pinned, "own": own,
            "created": created, "store": store, "crafted": crafted, "config": config,
            "decodes": ("10" * vec["decodes"]["total"])[:vec["decodes"]["total"]]}


def perfect_cross(vec, name, other, other_sha):
    names, ref, cross = vec["check"]["wire_names"], {c["id"]: c for c in vec["check"]["cases"]}, {}
    for c in vec["create"]["cases"]:
        made = other["created"].get(c["id"], {})
        if "verify" in c and "bundle" in made:
            record = dict(ref[c["verify"]["as"]]["expect"]["record"], act_digest=digest_of(made["bundle"], names), delegators=[])
            cross[c["id"]] = {"valid": True, "tier": "provider alone", "record": record}
    return {"sdk": name, "of_sha256": other_sha, "cross": cross}


def size_cases_fit(vec):
    """The own cases that stand exactly at a size bound, recomputed from the reference bundle. An echo cannot see a
    stale number here: it answers what the case expects. (They were stale once, after the wire names changed.)"""
    ref = {c["id"]: c for c in vec["check"]["cases"]}
    own = {c["id"]: c for c in vec["own"]["cases"]}
    names = vec["check"]["wire_names"]
    raw = ref["valid-ed25519"]["bundle"]
    size = lambda proofs: len(c5({**json.loads(raw), names["proofsMember"]: proofs}).encode())
    base, text = len(raw.encode()), c5({**json.loads(raw), names["proofsMember"]: ["SYNTHETIC-\u00e9"]})
    letters = lambda i: own[i]["proofs"][0]["letters"]
    bound = lambda i: own[i]["policy"]["maxBundleBytes"]
    return (bound("sdk-bundle-at-the-policy-bound") == base
            and bound("sdk-bundle-one-byte-over-the-policy-bound") == base - 1
            and own["sdk-bundle-size-is-bytes-not-characters"]["proofs"] == ["SYNTHETIC-\u00e9"]
            and bound("sdk-bundle-size-is-bytes-not-characters") == len(text) == len(text.encode()) - 1
            and bound("sdk-bundle-size-in-bytes-fits") == len(text.encode())
            and size(["a" * letters("sdk-bundle-exactly-262144-bytes")]) == 262144
            and size(["a" * letters("sdk-bundle-262145-bytes")]) == 262145)


def selftest(manifest, vec):
    quiet = lambda *_: None
    good = perfect(vec, "echo")
    cases = {"an echo of the vectors passes": (run([good, copy.deepcopy(good)], manifest, vec, quiet), True)}
    def broken(change):
        r = copy.deepcopy(good)
        change(r)
        return r
    edits = {
        "a flipped verdict fails": lambda r: r["check"].__setitem__("valid-ed25519", {"valid": False, "step": 4, "reason": "step4.signature"}),
        "an accepted invalid case fails": lambda r: r["check"].__setitem__("act-expired", r["check"]["valid-ed25519"]),
        "a changed record fails": lambda r: r["check"]["valid-ed25519"]["record"].__setitem__("provider", "other.example"),
        "a missing case fails": lambda r: r["check"].pop("valid-es256"),
        "a record on an invalid result fails": lambda r: r["check"]["act-expired"].__setitem__("record", {}),
        "a pinned list wrongly accepted fails": lambda r: [r["pinned"].__setitem__(k, {"configuration": "accepted", "valid": True})
                                                          for k, v in list(r["pinned"].items()) if v["configuration"] == "refused"][:0],
    }
    edits["a token accepted before its nbf fails"] = lambda r: r["own"].__setitem__(
        "sdk-token-nbf-one-second-past-skew", {"valid": True, "tier": "provider alone", "record": {}, "notes": 0})
    edits["a configuration refusal that hides a check fails"] = lambda r: r["check"].__setitem__(
        "act-expired", {"valid": False, "step": 0, "reason": "config.alg-not-implemented"})
    edits["a wrong reason on a case that names one fails"] = lambda r: r["own"]["sdk-token-without-sub"].__setitem__("reason", "step3.host")
    edits["a created bundle that differs by one byte fails"] = lambda r: r["created"]["create-act-equals-reference"].__setitem__(
        "bundle", r["created"]["create-act-equals-reference"]["bundle"] + " ")
    edits["a created payload with members in another order fails"] = lambda r: r["created"]["create-act-with-nonce-and-proofs"].__setitem__(
        "bundle", r["created"]["create-act-with-nonce-and-proofs"]["bundle"].replace("eyJpc3Mi", "eyJhdWQi"))
    edits["a refusal with another code fails"] = lambda r: r["created"].__setitem__("create-lifetime-301", {"error": "input.claims"})
    edits["an attached bundle in another form fails"] = lambda r: r["created"]["attach-one-approval"].__setitem__(
        "bundle", r["created"]["attach-one-approval"]["bundle"].replace(",", ", ", 1))
    edits["a missing case of the suite's own fails"] = lambda r: r["own"].pop("sdk-token-nbf-is-true")
    for name, change in edits.items():
        cases[name] = (run([broken(change)], manifest, vec, quiet), False)
    other = broken(lambda r: r["check"]["act-expired"].__setitem__("step", 2))
    cases["two SDKs that differ on a step fail"] = (run([good, other], manifest, vec, quiet), False)
    other = broken(lambda r: r["check"]["act-expired"].__setitem__("reason", "step5.iat"))
    cases["two SDKs that differ on a reason code fail"] = (run([good, other], manifest, vec, quiet), False)
    def reorder(r):
        for x in r["check"].values():
            if x["valid"]:
                x["record"] = dict(sorted(x["record"].items(), reverse=True))
    cases["two SDKs that write a record's members in another order pass"] = (run([good, broken(reorder)], manifest, vec, quiet), True)
    def swap(r):
        d = r["check"]["proof-two-users"]["record"]["delegators"]
        d[0], d[1] = d[1], d[0]
    cases["two SDKs that order delegators differently fail"] = (run([good, broken(swap)], manifest, vec, quiet), False)
    cases["a reason code outside the list fails"] = (run([broken(lambda r: r["check"]["act-expired"].__setitem__("reason", "step5.made-up"))], manifest, vec, quiet), False)
    one = broken(lambda r: r["check"]["valid-ed25519"]["record"].__setitem__("verified_at", 1797000100.0))
    cases["a verified_at written as 1797000100.0 differs from 1797000100"] = (run([good, one], manifest, vec, quiet), False)
    edits2 = {
        "a 262144-byte bundle that is one byte short fails": lambda r: r["created"]["create-act-exactly-262144-bytes"].__setitem__(
            "bundle", r["created"]["create-act-exactly-262144-bytes"]["bundle"].replace("YWFh", "YWE", 1)),
        "a key set with its members in another order fails": lambda r: r["created"]["key-file-equals-reference"].__setitem__(
            "keySet", r["created"]["key-file-equals-reference"]["keySet"].replace('"kty":"OKP",', "").replace('"kid"', '"kty":"OKP","kid"')),
        "an ES256 token with another payload fails": lambda r: r["created"]["create-es256-token"].__setitem__(
            "token", r["created"]["create-ml-dsa-44-token"]["token"]),
        "a faulty store that checkStore did not catch fails": lambda r: r["store"]["lowercases"].__setitem__("failed", []),
        "a check reported as passed that had to be skipped fails": lambda r: r["store"]["good-without-helpers"].__setitem__("skipped", []),
        "a refusal of ML-DSA where it is experimental is skipped, not failed":
            lambda r: r["created"].__setitem__("create-ml-dsa-87-act", {"error": "signer.alg-unavailable"}),
        "a refusal of ES256 as unavailable fails": lambda r: r["created"].__setitem__("create-es256-act", {"error": "signer.alg-unavailable"}),
        "an own case valid with the wrong tier fails": lambda r: r["own"]["sdk-32-proofs"].__setitem__("tier", "user and provider"),
        "a proof left out because of an unreadable named key beside the agent fails": lambda r: r["own"].__setitem__(
            "sdk-evaluator-named-key-unreadable-beside-the-agent", copy.deepcopy(r["own"]["sdk-evaluator-verified-under-key-missing"])),
        "a proof counted under a key of 31 bytes fails": lambda r: r["own"].__setitem__(
            "sdk-evaluator-verified-under-an-act-type-key-of-31-bytes", copy.deepcopy(r["own"]["sdk-evaluator-good-facts"])),
        "a proof not counted under an unreadable key of another type fails": lambda r: r["own"].__setitem__(
            "sdk-evaluator-verified-under-an-ec-key-without-x-and-y", copy.deepcopy(r["own"]["sdk-evaluator-verified-under-key-missing"])),
        "a proof that starts within the skew left out fails": lambda r: r["own"].__setitem__(
            "sdk-evaluator-valid-from-after-now", copy.deepcopy(r["own"]["sdk-evaluator-verified-under-key-missing"])),
        "a token addressed to another party accepted fails": lambda r: r["own"].__setitem__(
            "sdk-token-aud-is-another-party", {"valid": True, "tier": "provider alone", "record": {}, "notes": 0}),
        "a token aud of the wrong type answered as a wrong value fails": lambda r: r["own"]["sdk-token-aud-a-number"].__setitem__("reason", "step2.aud"),
        "a header with b64 answered at step 2 fails": lambda r: r["own"].__setitem__(
            "sdk-token-header-b64-true", {"valid": False, "step": 2, "reason": "step2.token-header", "calls": {"nonceIsLive": 0, "commit": 0}}),
        "an Ed25519 key that does not decode found only at step 4 fails": lambda r: r["own"].__setitem__(
            "sdk-token-cnf-ed25519-point-does-not-decode", {"valid": False, "step": 4, "reason": "step4.signature"}),
        "a pinned key in a second spelling that was accepted fails": lambda r: r["config"].__setitem__("config-pins-key-x-with-unused-bits", {"ok": True}),
        "a pinned key without x refused when it is pinned fails": lambda r: r["config"].__setitem__("config-pins-key-without-x", {"error": "config.keys"}),
        "a token with a numeric aud that createAct signs with fails": lambda r: r["created"].__setitem__(
            "create-with-token-aud-a-number", copy.deepcopy(r["created"]["create-with-token-aud-another-party"])),
        "a token addressed to another party refused by createAct fails": lambda r: r["created"].__setitem__(
            "create-with-token-aud-another-party", {"error": "token.malformed"}),
        "no answers to the decode file fails": lambda r: r.pop("decodes"),
        "answers to the decode file that are one short fails": lambda r: r.__setitem__("decodes", r["decodes"][:-1]),
        "an answer to the decode file that is neither 0 nor 1 fails": lambda r: r.__setitem__("decodes", "2" + r["decodes"][1:]),
        "a failed evaluator without its note fails": lambda r: r["own"]["sdk-evaluator-fails"].__setitem__("notes", 0),
        "a delegator with another basis fails": lambda r: r["own"]["sdk-evaluator-good-facts"]["record"]["delegators"][0].__setitem__("basis", ["standing"]),
        "a nonce read that answered 1 taken as not live fails": lambda r: r["own"].__setitem__(
            "sdk-store-nonce-read-answers-1", {"valid": False, "step": 5, "reason": "step5.nonce", "calls": {"nonceIsLive": 1, "commit": 0}}),
        "a commit before the offline checks are done fails": lambda r: r["own"]["sdk-order-act-signature-and-aud"].__setitem__("calls", {"nonceIsLive": 0, "commit": 1}),
        "two faults answered at the later step fails": lambda r: r["own"].__setitem__(
            "sdk-order-token-signature-and-aud", {"valid": False, "step": 2, "reason": "step2.token-signature", "calls": {"nonceIsLive": 0, "commit": 0}}),
        "a clock reading of 2^53 that is used fails": lambda r: r["own"].__setitem__(
            "sdk-clock-answers-2-to-the-53", {"valid": False, "step": 2, "reason": "step2.exp", "calls": {"nonceIsLive": 0, "commit": 0}}),
        "a result without its calls fails": lambda r: r["own"]["sdk-store-commit-fails"].pop("calls"),
        "a token with no dwk that createAct signs with fails": lambda r: r["created"].__setitem__(
            "create-with-token-without-dwk", copy.deepcopy(r["created"]["create-with-token-iat-ahead-of-the-clock"])),
        "a token ahead of the sender's clock refused as malformed fails": lambda r: r["created"].__setitem__(
            "create-with-token-iat-ahead-of-the-clock", {"error": "token.malformed"}),
        "a token with a later nbf refused fails": lambda r: r["created"].__setitem__(
            "create-with-token-nbf-ahead-of-the-clock", {"error": "token.malformed"}),
        "a token with an exp that is a string called expired fails": lambda r: r["created"].__setitem__(
            "create-with-token-exp-a-string", {"error": "token.expired"}),
        "a nonce read before the key is used fails": lambda r: r["own"]["sdk-order-no-keys-and-nonce-not-live"].__setitem__("calls", {"nonceIsLive": 1, "commit": 0}),
        "a configuration error with another code fails": lambda r: r["config"].__setitem__("config-recipient-a-string", {"error": "config.options"}),
        "a refused configuration that was accepted fails": lambda r: r["config"].__setitem__("config-policy-require-nonce-1", {"ok": True}),
        "a missing configuration case fails": lambda r: r["config"].pop("config-control"),
        "a configuration error code outside the list fails": lambda r: r["config"].__setitem__("config-policy-null", {"error": "config.made-up"}),
    }
    edits2.update({
        "a record without the ascription domain fails": lambda r: r["check"]["valid-ed25519"]["record"].pop("ascription"),
        "a record with the provider as an issuer string fails": lambda r: r["check"]["valid-ed25519"]["record"].__setitem__("provider", "https://operator.example"),
        "a record that drops a claimed thread fails": lambda r: r["check"]["valid-thread-and-reply-claims"]["record"].pop("thread"),
        "a case that needs a fetched document and is found valid fails": lambda r: r["check"].__setitem__(
            "valid-fetched-one-domain", copy.deepcopy(r["check"]["valid-ed25519"])),
        "a case that needs a cached document and is found valid fails": lambda r: r["check"].__setitem__(
            "valid-cached-file-and-keys", copy.deepcopy(r["check"]["valid-ed25519"])),
        "a case that needs a document and has no result fails": lambda r: r["check"].pop("file-missing"),
        "a case that needs a document refused as configuration fails": lambda r: r["check"].__setitem__(
            "file-missing", {"valid": False, "step": 0, "reason": "config.alg-not-implemented"}),
        "an act accepted under an ascription pin for another provider fails": lambda r: r["own"].__setitem__(
            "sdk-ascription-pin-other-provider", {"valid": True, "tier": "provider alone", "record": {}, "notes": 0}),
        "a token whose issuer is written in capitals matched to the pinned name fails": lambda r: r["own"].__setitem__(
            "sdk-provider-domain-in-capitals", {"valid": True, "tier": "provider alone", "record": {}, "notes": 0}),
        "an access credential counted by naming the act key fails": lambda r: r["own"].__setitem__(
            "sdk-evaluator-issued-for-access-names-the-act-key-only", copy.deepcopy(r["own"]["sdk-evaluator-good-facts"])),
        "a missing ascription pin answered before step 6 fails": lambda r: r["own"].__setitem__(
            "sdk-order-listed-proof-missing-and-no-ascription-pin", {"valid": False, "step": 2, "reason": "step2.ascription-file", "calls": {"nonceIsLive": 0, "commit": 0}}),
        "an ascription pin without provider that was accepted fails": lambda r: r["config"].__setitem__("config-ascriptions-pair-without-provider", {"ok": True}),
        "a token issued with a mark in capitals fails": lambda r: r["created"].__setitem__(
            "issue-token-ascription-domain-in-capitals", copy.deepcopy(r["created"]["create-issue-token-equals-reference"])),
        "an ascription file with provider before type fails": lambda r: r["created"]["ascription-file-firm-on-a-platform"].__setitem__(
            "file", '{"domain":"firm.example","types":[{"provider":"operator.example","type":"aauth-1.0-draft-00"}]}'),
        "an act of 301 seconds made without the second argument fails": lambda r: r["created"].__setitem__(
            "create-lifetime-301", copy.deepcopy(r["created"]["create-lifetime-301-with-recipient-max-600"])),
        "an act of 301 seconds refused in spite of the second argument fails": lambda r: r["created"].__setitem__(
            "create-lifetime-301-with-recipient-max-600", {"error": "input.lifetime"}),
    })
    edits2.update({
        "a replay key with the issuer string in place of the provider's domain fails": lambda r: r["own"]["sdk-store-commit-is-given-the-five-strings"]["replayKey"].__setitem__(1, "https://operator.example"),
        "a replay key of three strings fails": lambda r: r["own"]["sdk-store-commit-is-given-the-five-strings"].__setitem__("replayKey", ["https://data.example", "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example", "SYNTHETIC-7c1e"]),
        "a result without its replay key fails": lambda r: r["own"]["sdk-store-commit-key-holds-the-provider-not-the-ascription-domain"].pop("replayKey"),
        "an evaluator's context that gives the provider as an issuer string fails": lambda r: r["own"]["sdk-evaluator-context-provider-is-the-bare-domain"]["record"]["delegators"][0].__setitem__("id", "https://operator.example"),
    })
    for name, change in edits2.items():
        cases[name] = (run([broken(change)], manifest, vec, quiet), name.endswith("not failed"))
    other = broken(lambda r: r["check"]["file-missing"].__setitem__("reason", "step2.token-invalid"))
    cases["two SDKs that differ on the code of a case that needs a document fail"] = (run([good, other], manifest, vec, quiet), False)
    other = perfect(vec, "echo two")
    other["created"]["create-es256-act"]["bundle"] = other["created"]["create-es256-act"]["bundle"].replace('","' + vec["check"]["wire_names"]["tokenMember"], 'A","' + vec["check"]["wire_names"]["tokenMember"], 1)[:]
    cases["two SDKs whose ES256 signatures differ pass"] = (run([good, other], manifest, vec, quiet), True)
    cases["two SDKs that differ on a crafted signature pass"] = (run([good, perfect(vec, "other library")], manifest, vec, quiet), True)
    other = broken(lambda r: r.__setitem__("decodes", r["decodes"][:70000] + ("1" if r["decodes"][70000] == "0" else "0") + r["decodes"][70001:]))
    cases["two SDKs that differ on one line of the decode file fail"] = (run([good, other], manifest, vec, quiet), False)
    cases["one SDK alone with well-formed answers to the decode file passes"] = (run([other], manifest, vec, quiet), True)
    sha = lambda r: hashlib.sha256(json.dumps(r).encode()).hexdigest()
    a, b = good, perfect(vec, "echo two")
    xa, xb = perfect_cross(vec, "echo", b, sha(b)), perfect_cross(vec, "echo two", a, sha(a))
    cases["two cross files made from each other's results pass"] = (run([a, b], manifest, vec, quiet, [xa, xb], [sha(a), sha(b)]), True)
    bad = copy.deepcopy(xa)
    bad["cross"]["create-es256-act"] = {"valid": False, "step": 4, "reason": "step4.signature"}
    cases["a bundle the other SDK refuses fails"] = (run([a, b], manifest, vec, quiet, [bad, xb], [sha(a), sha(b)]), False)
    bad = copy.deepcopy(xa)
    bad["cross"]["create-es256-act"]["record"]["act_digest"] = "A" * 43
    cases["a cross result with another act digest fails"] = (run([a, b], manifest, vec, quiet, [bad, xb], [sha(a), sha(b)]), False)
    bad = copy.deepcopy(xa)
    bad["cross"].pop("create-act-equals-reference")
    cases["a cross file that leaves a bundle out fails"] = (run([a, b], manifest, vec, quiet, [bad, xb], [sha(a), sha(b)]), False)
    cases["a cross file made from another results file fails"] = (run([a, b], manifest, vec, quiet, [xa, xb], [sha(a), "0" * 64]), False)
    cases["the suite's own exact-size cases are at their bounds, by the vectors' bytes"] = (size_cases_fit(vec), True)
    ok = True
    for name, (got, want) in cases.items():
        print(("ok   " if got == want else "FAIL ") + name)
        ok = ok and got == want
    return ok


if __name__ == "__main__":
    args, reference = sys.argv[1:], None
    if "--reference" in args:
        i = args.index("--reference")
        if i + 1 >= len(args):
            sys.exit("--reference needs a directory")
        reference = args[i + 1]
        del args[i:i + 2]
    manifest, vec = load_vectors(reference)
    if args == ["--selftest"]:
        sys.exit(0 if selftest(manifest, vec) else 1)
    cross = None
    if "--cross" in args:
        i = args.index("--cross")
        if len(args) != 5 or i != 2:
            sys.exit("--cross needs two results files before it and two cross files after it")
        cross = [json.loads(pathlib.Path(a).read_text(encoding="utf-8")) for a in args[3:5]]
        args = args[:2]
    if not 1 <= len(args) <= 2:
        sys.exit(__doc__)
    raw = [pathlib.Path(a).read_bytes() for a in args]
    results = [json.loads(r) for r in raw]
    sys.exit(0 if run(results, manifest, vec, cross=cross, shas=[hashlib.sha256(r).hexdigest() for r in raw]) else 1)
