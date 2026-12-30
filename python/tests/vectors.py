"""Runs the shared vectors, read in place by path and sha256 (rule T1), and writes a results file.

  python tests/vectors.py [results/results-python.json]
  python tests/vectors.py --full <results file>    also rule K8's 100,058 strings and its two checks: slow
  python tests/vectors.py --cross <the other SDK's results file> <cross file to write>

The suite is the directory that ASCRIPTION_SDK_SUITE names; else `../suite`, where this folder sits inside the
repository that holds the suite; else the suite of a repository `ascription-sdk` beside this one. Its manifest
says where the reference vectors are. ASCRIPTION_SDK_REFERENCE names another directory that holds `vectors/`.
The manifest's hashes hold wherever a file is read.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import re
import sys
from collections.abc import Callable, Mapping
from functools import cache
from importlib.metadata import version
from types import SimpleNamespace
from typing import Any

import faulty_stores
import k8
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ascription import (
    AscriptionError,
    Facts,
    OneProcessMemoryStore,
    Policy,
    ProofContext,
    Recipient,
    Result,
    Signer,
    Valid,
    Verifier,
    attach_proofs,
    pinned_ascriptions,
    pinned_keys,
    signer_from_private_key,
)
from ascription._algorithms import PublicKey, Refused
from ascription._encoding import Malformed, b64url_decode, b64url_encode, write_json
from ascription.create import _create
from ascription.domain import make_ascription_file
from ascription.provider import _issue, make_key_file
from ascription.verify import _parse_jws

ROOT = pathlib.Path(__file__).resolve().parent.parent


def suite_directory(root: pathlib.Path) -> pathlib.Path:
    if (root.parent / "suite" / "manifest.json").exists():
        return root.parent / "suite"
    return root.parent / "ascription-sdk" / "suite"


SUITE = pathlib.Path(os.environ.get("ASCRIPTION_SDK_SUITE", suite_directory(ROOT))).resolve()
REFERENCE = os.environ.get("ASCRIPTION_SDK_REFERENCE")


def reference_file(path: str) -> pathlib.Path:
    """A path of the manifest is relative to the root of the repository that holds the suite."""
    if REFERENCE is None:
        return SUITE.parent / path
    return pathlib.Path(REFERENCE) / "vectors" / pathlib.PurePosixPath(path).name


class HashMismatch(Exception):
    pass


@cache
def manifest() -> dict[str, Any]:
    result: dict[str, Any] = json.loads((SUITE / "manifest.json").read_bytes())
    return result


# Rule T17: every member of a reference case that this runner knows.
CHECK_MEMBERS = {
    "id", "rules", "about", "now", "relyingParty", "policy", "pinnedKeys", "ascriptionPins", "proofState",
    "issuedNonces", "before", "earlier", "bundle", "expect",
    "documents", "cachedDocuments",  # nothing is fetched and no cache is kept (rule T16)
    "noncesIssuedForOtherUses",  # never nonces for acts, so never put in the store
}  # fmt: skip
PINNED_MEMBERS = {"id", "about", "entries", "configuration", "verdict"}


class UnknownMember(Exception):
    pass


def stop_on_unknown(cases: list[dict[str, Any]], known: set[str]) -> None:
    for case in cases:
        if not case.keys() <= known:
            raise UnknownMember(f"{case['id']}: {sorted(case.keys() - known)}")


@cache
def load(name: str) -> dict[str, Any]:
    entry = manifest()["files"][name]
    data = reference_file(entry["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise HashMismatch(entry["path"])
    result: dict[str, Any] = json.loads(data)
    if name == "check":
        stop_on_unknown(result["cases"], CHECK_MEMBERS)
    elif name == "key_sets":
        stop_on_unknown(result["pinned"], PINNED_MEMBERS)
    return result


class SyntheticProofs:
    """The vectors' TEST-ONLY proof format, as suite/TEST-PROOF-FORMAT.md describes it. Never use it."""

    def __init__(self, state: Mapping[str, Any]) -> None:
        self.users, self.tied = state["users"], state["tied"]

    def __call__(self, proof: str, context: ProofContext) -> Facts | None:
        try:
            jws = _parse_jws(proof)
        except Malformed:
            return None
        claims: Any = jws.payload
        if jws.header.get("typ") != "synthetic-test-proof+jws":
            return None
        names = [claims.get("issuer"), claims.get("user")]
        if not all(isinstance(name, str) for name in names):
            return None
        user = json.dumps(names, ensure_ascii=False, separators=(",", ":"))
        bound = self.users.get(user)
        verified = False
        if bound is not None and bound.get("alg") == jws.header.get("alg"):
            try:
                PublicKey.from_jwk(bound).verify(jws.signature, jws.signing_input)
                verified = True
            except Refused:
                pass
        request: Any = context.act_payload.get("request")
        actions = claims.get("actions")
        approval = claims.get("kind") == "approval"

        def given(name: str, *kinds: type) -> Any:
            value = claims.get(name)
            return value if isinstance(value, kinds) and not isinstance(value, bool) else None

        return Facts(
            verified_for_user=verified,
            user_id=user,
            verified_under_key=bound,
            named_agent_id=given("agent", str),
            named_key=given("agent_key", dict),
            valid_from=given("nbf", int, float),
            valid_until=given("exp", int, float),
            covers_act=isinstance(request, Mapping)
            and isinstance(actions, list)
            and request.get("action") in actions,
            kind="approval" if approval else "standing",
            approved_act_digest=given("act_digest", str) if approval else None,
            user_tied_to_act_by_local_state=user in self.tied if approval else None,
            bearer=claims.get("bearer") is True,
            issued_for_access=claims.get("access") is True,
        )


def check_case(name: str) -> dict[str, Any]:
    found: dict[str, Any] = next(c for c in load("check")["cases"] if c["id"] == name)
    return found


def seed_of(name: str) -> bytes:
    """The seed of a published synthetic key, by its label in either vector file."""
    labels = {**load("key_sets")["keys"]["labels"], **load("check")["keys"]["labels"]}
    return hashlib.sha256(labels[name].encode()).digest()


def signer_of(name: str) -> Signer:
    data = seed_of(name)
    if name.endswith("Ec"):
        return signer_from_private_key(
            ec.derive_private_key(int.from_bytes(data, "big"), ec.SECP256R1())
        )
    for suffix, kind in (
        ("Ml44", mldsa.MLDSA44PrivateKey),
        ("Ml65", mldsa.MLDSA65PrivateKey),
        ("Ml87", mldsa.MLDSA87PrivateKey),
    ):
        if name.endswith(suffix):
            return signer_from_private_key(kind.from_seed_bytes(data))
    return signer_from_private_key(Ed25519PrivateKey.from_private_bytes(data))


def policy_of(case: Mapping[str, Any]) -> Policy:
    return Policy(**{snake(name): value for name, value in case["policy"].items()})


def recipient_of(case: Mapping[str, Any]) -> Recipient:
    given = case["relyingParty"]
    return Recipient(
        agent_id=given.get("agentId"),
        origin=given.get("origin"),
        group_ids=given.get("groupIds", ()),
    )


def snake(name: str) -> str:
    return re.sub("[A-Z]", lambda match: "_" + match[0].lower(), name)


def behaves(form: Any, usual: Callable[..., Any]) -> Callable[..., Any]:
    """The three forms in which a recipe says what a part supplied by the caller does."""

    def act(*args: Any, **named: Any) -> Any:
        if form == "fails":
            raise RuntimeError("SYNTHETIC failure")
        return form["answers"]

    if form is None:
        return usual
    assert form == "fails" or form.keys() == {"answers"}
    return act


class CountingStore:
    """The ordinary store. It counts the calls, keeps the replay keys, and does otherwise where a
    recipe says so."""

    def __init__(self, store: OneProcessMemoryStore, faults: Mapping[str, Any]) -> None:
        assert faults.keys() <= {"nonceIsLive", "commit"}
        self.calls = {"nonceIsLive": 0, "commit": 0}
        self.replay_keys: list[Any] = []
        self._live = behaves(faults.get("nonceIsLive"), store.nonce_is_live)
        self._commit = behaves(faults.get("commit"), store.commit)

    def nonce_is_live(self, nonce: str) -> Any:
        self.calls["nonceIsLive"] += 1
        return self._live(nonce)

    def commit(self, **given: Any) -> Any:
        self.calls["commit"] += 1
        self.replay_keys.append(given["replay_key"])
        return self._commit(**given)


def recipe_evaluator(form: Any) -> Callable[[str, ProofContext], Any]:
    if form == "fails" or "answers" in form:
        return behaves(form, lambda: None)
    assert form.keys() == {"facts"}

    def evaluate(proof: str, context: ProofContext) -> Facts:
        key = context.act_key
        symbols = {
            "$agent": context.agent,
            "$provider": context.provider,
            "$type": context.type,
            "$ascription": context.ascription,
            "$actDigest": context.act_digest,
            "$actKey": key,
            "$actKeyReordered": {"kid": "extra", **{name: key[name] for name in reversed(list(key))}},
        }
        given: dict[str, Any] = {
            snake(name): (
                symbols[value] if isinstance(value, str) and value.startswith("$") else value
            )
            for name, value in form["facts"].items()
        }
        return Facts(**given)

    return evaluate


def run_check(case: Mapping[str, Any]) -> tuple[Result, CountingStore]:
    now = case["now"]
    inner = OneProcessMemoryStore(now=lambda: now)
    for nonce in case["issuedNonces"]:
        inner.add_nonce(nonce)
    store = CountingStore(inner, case.get("store", {}))
    evaluators: list[Any] = [SyntheticProofs(case["proofState"])]
    if "evaluators" in case:
        evaluators = [recipe_evaluator(form) for form in case["evaluators"]]
    verifier = Verifier(
        recipient=recipient_of(case),
        keys=pinned_keys(case["pinnedKeys"]),
        ascriptions=pinned_ascriptions(case["ascriptionPins"]),
        store=store,
        policy=policy_of(case),
        proof_evaluators=evaluators,
        now=behaves(case.get("clock"), lambda: now),
    )
    for bundle in case["before"]:
        first = verifier.verify(bundle.encode("utf-8", "surrogatepass"))
        assert first.valid, f"a bundle of `before` is refused: {first}"
    for bundle in case.get("earlier", ()):  # checked first, whatever the verdict
        verifier.verify(bundle.encode("utf-8", "surrogatepass"))
    store.calls.update(nonceIsLive=0, commit=0)
    store.replay_keys.clear()
    return verifier.verify(case["bundle"].encode("utf-8", "surrogatepass")), store


def result_row(result: Result) -> dict[str, Any]:
    if isinstance(result, Valid):
        return {"valid": True, "tier": result.tier, "record": result.record.to_dict()}
    return {"valid": False, "step": result.step, "reason": result.reason}


def check_row(case: Mapping[str, Any]) -> dict[str, Any]:
    try:
        return result_row(run_check(case)[0])
    except AscriptionError as error:
        return {"valid": False, "step": 0, "reason": error.code}


@cache
def own_cases() -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = json.loads((SUITE / "sdk-cases.json").read_bytes())["cases"]
    return result


RECIPE_MEMBERS = {
    "id", "rule", "about", "base", "resign", "key", "remove", "set", "append", "expect",
    "proofs", "policy", "open", "relyingParty", "pinnedKeys", "ascriptionPins", "clock", "store",
    "evaluators", "r", "header",
}  # fmt: skip


def own_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """One of the suite's own cases, built by its recipe (rule T7)."""
    assert case.keys() <= RECIPE_MEMBERS, "a recipe this runner does not know"
    base = {**check_case(case["base"])}
    for name in ("policy", "relyingParty", "pinnedKeys", "ascriptionPins", "clock", "store", "evaluators"):
        if name in case:
            base[name] = case[name]
    bundle = json.loads(base["bundle"])
    if "resign" in case:
        _resign(bundle, case)
    if "proofs" in case:
        bundle["proofs"] = _recipe_proofs(case["proofs"])
    if "r" in case:
        assert case["r"].keys() == {"of", "hex"}
        member = {"token": "agent_token", "act": "signed_act"}[case["r"]["of"]]
        head, _, signature = bundle[member].rpartition(".")
        changed = bytes.fromhex(case["r"]["hex"]) + b64url_decode(signature)[32:]
        bundle[member] = f"{head}.{b64url_encode(changed)}"
    if not case.keys().isdisjoint({"resign", "proofs", "r"}):  # else the base bundle's own bytes
        base["bundle"] = write_json(bundle).decode()
    return base


def own_row(case: Mapping[str, Any]) -> dict[str, Any]:
    try:
        result, store = run_check(own_case(case))
    except AscriptionError as error:
        return {"valid": False, "step": 0, "reason": error.code}
    row = result_row(result)
    if isinstance(result, Valid):
        row["notes"] = len(result.notes)
    if "calls" in case["expect"]:
        row["calls"] = dict(store.calls)
    if "replayKey" in case["expect"]:
        (key,) = store.replay_keys
        row["replayKey"] = list(key)
    return row


@cache
def config_cases() -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = json.loads((SUITE / "config-cases.json").read_bytes())["cases"]
    return result


def config_row(case: Mapping[str, Any]) -> dict[str, Any]:
    """Build a verifier from the case's options (rule T13)."""

    def value(given: Any) -> Any:
        if isinstance(given, dict) and given.keys() == {"$number"}:
            return float(given["$number"].replace("Infinity", "inf"))
        return given

    def built(kind: Any, given: Any) -> Any:
        if not isinstance(given, dict):
            return given
        return kind(**{snake(name): value(member) for name, member in given.items()})

    options = dict(case["options"])
    try:
        named: dict[str, Any] = {"recipient": built(Recipient, options.pop("recipient"))}
        if "policy" in options:
            named["policy"] = built(Policy, options.pop("policy"))
        pins = options.pop("pins", {})
        if "keys" in options:
            assert options.pop("keys") == "not-from-pinnedKeys"
            named["keys"] = {}
        else:
            named["keys"] = pinned_keys(pins)
        named["ascriptions"] = pinned_ascriptions(options.pop("ascriptionPins", {}))
        if "ascriptions" in options:
            assert options.pop("ascriptions") == "not-from-pinnedAscriptions"
            named["ascriptions"] = {}
        store = options.pop("store", None)
        named["store"] = OneProcessMemoryStore() if store is None else store
        if store == "without-commit":
            named["store"] = SimpleNamespace(nonce_is_live=lambda nonce: True)
        if "proofEvaluators" in options:
            given = options.pop("proofEvaluators")
            named["proof_evaluators"] = (lambda *_: None) if given == "a-function" else given
        if "now" in options:
            named["now"] = options.pop("now")
        assert not options, f"options this runner does not know: {sorted(options)}"
        Verifier(**named)
    except AscriptionError as error:
        return {"error": error.code}
    return {"ok": True}


def _recipe_proofs(given: Any) -> list[str]:
    if isinstance(given, dict):
        assert given.keys() == {"count"}
        return [f"SYNTHETIC-proof-{number}" for number in range(1, given["count"] + 1)]
    return [proof if isinstance(proof, str) else "a" * proof["letters"] for proof in given]


def _resign(bundle: dict[str, Any], case: Mapping[str, Any]) -> None:
    key = Ed25519PrivateKey.from_private_bytes(seed_of(case["key"]))
    member = {"token": "agent_token", "act": "signed_act"}[case["resign"]]
    header, payload, _ = bundle[member].split(".")
    if "header" in case:
        assert case["header"].keys() == {"append"}
        named = json.loads(b64url_decode(header))
        assert named.keys().isdisjoint(case["header"]["append"])
        header = b64url_encode(write_json({**named, **case["header"]["append"]}))
    claims = json.loads(b64url_decode(payload))
    for name in case.get("remove", []):
        del claims[name]
    for name, value in case.get("set", {}).items():
        assert name in claims
        claims[name] = value
    for name, value in case.get("append", {}).items():
        assert name not in claims
        claims[name] = value
    data = f"{header}.{b64url_encode(write_json(claims))}"
    bundle[member] = f"{data}.{b64url_encode(key.sign(data.encode()))}"


@cache
def create_cases() -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = json.loads((SUITE / "create-cases.json").read_bytes())["cases"]
    return result


def created_row(case: Mapping[str, Any], made: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """Run one create case (rule T8). `made` holds the rows of the cases before it."""
    args = dict(case["args"])
    try:
        row = _CREATE[case["call"]](args, made)
    except AscriptionError as error:
        return {"error": error.code}
    assert not args, f"arguments this runner does not know: {sorted(args)}"
    return row


def _reference_member(name: str, member: str) -> str:
    return str(json.loads(check_case(name)["bundle"])[member])


def _given_proofs(args: dict[str, Any], token: str) -> list[str]:
    if args.pop("proofsIncludeAgentToken", False):
        return [token]
    if "proofs_of_length" in args:
        return ["a" * length for length in args.pop("proofs_of_length")]
    given: list[str] = args.pop("proofs", [])
    return given


def _row_attach(args: dict[str, Any], made: Mapping[str, Any]) -> dict[str, Any]:
    name = args.pop("bundle_of")
    proofs = _given_proofs(args, _reference_member(name, "agent_token"))
    return {"bundle": attach_proofs(check_case(name)["bundle"].encode(), proofs).decode()}


def _row_act(args: dict[str, Any], made: Mapping[str, Any]) -> dict[str, Any]:
    if "agentToken_from" in args:
        token = made[args.pop("agentToken_from")]["token"]
    elif "agentToken_of_own" in args:
        name = args.pop("agentToken_of_own")
        own = own_case(next(case for case in own_cases() if case["id"] == name))
        token = json.loads(own["bundle"])["agent_token"]
    else:
        token = _reference_member(args.pop("agentToken_of"), "agent_token")
    claims, now = args.pop("claims", {}), args.pop("now")
    if "claims_pad" in args:
        claims = {**claims, "pad": "a" * args.pop("claims_pad")}
    created = _create(
        signer=signer_of(args.pop("signerKey")),
        agent_token=token,
        aud=args.pop("aud"),
        claims=claims,
        proofs=_given_proofs(args, token),
        nonce=args.pop("nonce", None),
        lifetime_seconds=args.pop("lifetimeSeconds"),
        recipient_max_act_lifetime_seconds=args.pop("recipientMaxActLifetimeSeconds", None),
        thread=args.pop("thread", None),
        in_reply_to=args.pop("inReplyTo", None),
        now=lambda: now,
        jti=args.pop("jti"),
    )
    return {"bundle": created.bundle.decode()}


def _row_token(args: dict[str, Any], made: Mapping[str, Any]) -> dict[str, Any]:
    now = args.pop("now")
    if "agentJwk" in args:
        jwk = args.pop("agentJwk")
    else:
        jwk = {**signer_of(args.pop("agentKey")).public_jwk, **args.pop("agentKeyExtra", {})}
    if "agentKeyMemberOrder" in args:
        order = args.pop("agentKeyMemberOrder")
        assert sorted(order) == sorted(jwk)
        jwk = {name: jwk[name] for name in order}
    issued = _issue(
        signer=signer_of(args.pop("signerKey")),
        issuer=args.pop("issuer"),
        kid=args.pop("kid"),
        agent_public_jwk=jwk,
        ascription_domain=args.pop("ascriptionDomain"),
        agent_id=args.pop("agentId", None),
        lifetime_seconds=args.pop("lifetimeSeconds"),
        now=lambda: now,
        jti=args.pop("jti"),
    )
    return {"token": issued.agent_token}


def _row_key_file(args: dict[str, Any], made: Mapping[str, Any]) -> dict[str, Any]:
    keys = []
    for entry in args.pop("keys"):
        assert entry.keys() <= {"key", "kid", "jwk", "extra", "memberOrder"}
        if "jwk" in entry:
            keys.append(entry["jwk"])
            continue
        jwk = {**signer_of(entry["key"]).public_jwk, "kid": entry["kid"], **entry.get("extra", {})}
        order = entry.get("memberOrder", list(jwk))
        assert sorted(order) == sorted(jwk)
        keys.append({name: jwk[name] for name in order})
    written = make_key_file(issuer=args.pop("issuer"), jwks_uri=args.pop("jwksUri"), keys=keys)
    return {"metadata": written.metadata, "keySet": written.key_set}


def _row_ascription_file(args: dict[str, Any], made: Mapping[str, Any]) -> dict[str, Any]:
    return {"file": make_ascription_file(domain=args.pop("domain"), types=args.pop("types")).file}


_CREATE = {
    "attachProofs": _row_attach,
    "createAct": _row_act,
    "issueAgentToken": _row_token,
    "makeAscriptionFile": _row_ascription_file,
    "makeKeyFile": _row_key_file,
}


def created_rows() -> dict[str, dict[str, Any]]:
    made: dict[str, dict[str, Any]] = {}
    for case in create_cases():
        made[case["id"]] = created_row(case, made)
    return made


def crafted_rows() -> dict[str, dict[str, Any]]:
    """Rule T9: reported, never judged."""
    rows = {}
    for case in json.loads((SUITE / "ed25519-crafted.json").read_bytes())["cases"]:
        row = check_row({**check_case("valid-ed25519"), "bundle": case["bundle"]})
        rows[case["id"]] = {"valid": True} if row["valid"] else row
    return rows


def cross_file(other: bytes) -> dict[str, Any]:
    """Rule T10: verify what the other SDK made."""
    created = json.loads(other)["created"]
    rows = {}
    for case in create_cases():
        made = created.get(case["id"], {})
        if "verify" in case and "bundle" in made:
            settings = check_case(case["verify"]["as"])
            rows[case["id"]] = check_row({**settings, "before": [], "bundle": made["bundle"]})
    return {
        "sdk": "ascription (Python)",
        "of_sha256": hashlib.sha256(other).hexdigest(),
        "cross": rows,
    }


def pinned_row(case: Mapping[str, Any]) -> dict[str, Any]:
    base = load("key_sets")["base"]
    try:
        keys = pinned_keys({base["issuer"]: case["entries"]})
    except AscriptionError:
        return {"configuration": "refused"}
    verifier = Verifier(
        recipient=recipient_of(base),
        keys=keys,
        ascriptions=pinned_ascriptions(base["ascriptionPins"]),
        store=OneProcessMemoryStore(now=lambda: base["now"]),
        policy=policy_of(base),
        now=lambda: base["now"],
    )
    return {"configuration": "accepted", "valid": verifier.verify(base["bundle"].encode()).valid}


def results() -> dict[str, Any]:
    return {
        "sdk": "ascription (Python)",
        "version": "0.0.0",
        "libraries": {
            "cryptography": version("cryptography"),
            "openssl": backend.openssl_version_text(),
            "python": platform.python_version(),
        },
        "check": {case["id"]: check_row(case) for case in load("check")["cases"]},
        "pinned": {case["id"]: pinned_row(case) for case in load("key_sets")["pinned"]},
        "own": {case["id"]: own_row(case) for case in own_cases()},
        "config": {case["id"]: config_row(case) for case in config_cases()},
        "created": created_rows(),
        "store": faulty_stores.rows(),
        "crafted": crafted_rows(),
    }


def write(target: pathlib.Path, value: Mapping[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    target.write_text(text, encoding="utf-8")
    print(f"{target}  sha256 {hashlib.sha256(text.encode()).hexdigest()}")


if __name__ == "__main__":
    given = sys.argv[1:]
    if given[:1] == ["--cross"]:
        write(pathlib.Path(given[2]), cross_file(pathlib.Path(given[1]).read_bytes()))
    elif given[:1] == ["--full"]:
        answers = k8.answers(k8.lines(SUITE))
        write(pathlib.Path(given[1]), {**results(), "decodes": answers})
        k8.report(k8.lines(SUITE), answers)
    else:
        write(pathlib.Path(given[0]) if given else ROOT / "results/results-python.json", results())
