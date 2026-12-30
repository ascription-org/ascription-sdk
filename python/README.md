# Ascription SDK for Python

**DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without
notice.** Do not rely on a verdict of this software for money, access or legal effect.

Ascription lets an agent sign a message, an *act*, so that whoever receives it can check which agent signed it, which
provider vouches for that agent and in whose name it speaks. This package creates such acts, issues the tokens that
providers vouch with, and checks what arrives.

## Getting it

The Python package is **not on PyPI**. Use it from the repository, with Python 3.12 or later:

```
git clone https://github.com/ascription-org/ascription-sdk
cd ascription-sdk/python
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary :all: -r requirements-dev.txt
PYTHONPATH=src .venv/bin/python your_program.py
```

It has one dependency at run time, `cryptography`, pinned to one version.

It follows the Ascription specification, version 3.7.0
(`SPEC.md`, sha256 `96ef19dece568f7507c3c48ae0e06bc4e1756dceb87c9abfd8eed4d7b9e5443c`), which is itself a draft and lives in
[`ascription-org/ascription-spec`](https://github.com/ascription-org/ascription-spec), and the rules in `../rules`, which it
shares with the TypeScript SDK. The names inside a bundle are those of a draft: none is registered, and a bundle made now
may stop verifying when one changes. Keep no bundle as a lasting record.

## A short example

Here `key` is the agent's private key object, `token` the token its provider issued for it, and `provider_jwk` the
provider's public key with its `kid`. `../guide/GUIDE.md` is a whole program, from the keys to the check.

```python
from ascription import (
    TYPE_AAUTH, OneProcessMemoryStore, Recipient, Verifier, create_act, pinned_ascriptions, pinned_keys,
    signer_from_private_key,
)

created = create_act(signer=signer_from_private_key(key), agent_token=token, aud="https://data.example",
                     claims={"request": {"action": "summarize"}})

verifier = Verifier(recipient=Recipient(origin="https://data.example"),
                    keys=pinned_keys({"https://operator.example": [provider_jwk]}),
                    ascriptions=pinned_ascriptions(
                        {"firm.example": [{"provider": "operator.example", "type": TYPE_AAUTH}]}),
                    store=OneProcessMemoryStore())   # one process only; bring a shared store for more
result = verifier.verify(created.bundle)             # always the bytes as received
if result.valid:
    print(result.record.provider, result.record.ascription, result.tier)
else:
    print(result.step, result.reason)                # diagnostic only
```

`AsyncVerifier` is the same for an async store and async proof evaluators. The provider's side is separate:
`from ascription.provider import issue_agent_token, make_key_file`. So is the one function of an ascription domain's
holder: `from ascription.domain import make_ascription_file`.

## Using it

- **Two names.** The *provider* vouches for the agent's key and signs its token. The *ascription domain* is the domain
  in whose name the agent speaks: the provider's own, or a customer's. Show `record.ascription` as named, not
  attributed, never as having signed, sent or approved the act, and together with the provider where the two differ.
- **Two kinds of pin, and both are needed.** `keys` holds a provider's keys; `ascriptions` says which providers a domain
  uses. Neither follows from the other, so a domain that is its own provider is written twice. That is the cost of
  fetching nothing. An ascription pin is exclusive for its domain, and only pins protect against a repointed file.
- **Store.** Step 7 needs one store shared by every instance that accepts for the same recipient.
- **Nonces.** With `Policy(require_nonce=True)` an act must carry a nonce that you issued for acts. The verifier gives your
  store the value alone, so keep nonces issued for anything else, a login for example, out of what it answers "live" to.
  A nonce that is not required is not read.
- **Your data in an act.** Put it inside an object of your own, as `request` above. `create_act` refuses a claim with the
  name of one of the act's own claims, and `ascription_domain`, which belongs in the provider's token.
- **Approvals.** Show `created.act_digest` to the user, then add the approval with `attach_proofs(created.bundle, [approval])`.
- **Proofs.** An evaluator reports `Facts` about a proof in its format; this package decides whether it counts. Two
  duties stay with the evaluator's author, since this package cannot check them: two formats must never give the same
  `user_id` to different users, and a digest names the act key only if it is a cryptographic hash of 256 bits or more
  over the key's type, parameter set and public key bytes. The documentation of `Facts` says how.
  An access credential never counts by naming the act key: the evaluator says so with `issued_for_access`.
- **Conversations.** `thread` and `in_reply_to` are the sender's claims. Do not present an act as an answer, or as part of a
  conversation, without your own record of the act named; this package keeps none.
- **The mark.** `issue_agent_token` takes `ascription_domain` with no default. Its documentation lists the provider's
  duties, which nothing here can check.
- **Attribution grants nothing.** A valid act says who sent it, not that it should be obeyed.
- **Test your store.** `check_store` and `check_store_async` in `ascription.testing` run the shared checks on it. A
  pass does not prove that a store is atomic across machines, or that it survives a restart.

## Limits

- **Nothing is fetched.** This package opens no connection: keys and ascriptions are pinned. A relying party that pinned a
  key never sees the provider remove it, and one that holds an ascription pin never sees a provider or a type leave the
  domain's file. It must remove them itself.
- **The store in this package forgets.** `OneProcessMemoryStore` lives in the memory of one process. After a restart, or in
  a second process, an act that was accepted can be accepted again. Bring a store of your own.
- **No SLH-DSA, no hybrid acts, no proof format.** There is no code for them. Without a proof evaluator of yours, every
  valid act has the tier "provider alone".
- **ML-DSA is experimental.**
- **Ed25519 verifiers can split.** On signatures that a key's own holder crafts, two libraries may give different
  verdicts; the specification allows both. This package gives the verdict of `cryptography` 51.0.1, which on the
  suite's crafted set is that of the cofactorless equation.
- **One check of our own, on Ed25519 public keys.** The library under this package cannot tell that 32 bytes are no point
  of the curve until it verifies a signature, and the specification refuses such a key before that.
  `src/ascription/_k8_ed25519_decodes.py` answers that question, yes or no. It handles public keys only, computes no
  signature and no point, and can only refuse: the library does all verifying. It exists in the Python SDK alone, and
  there is no other arithmetic of this kind here.
- **Where the specification is silent,** this package decides in `src/ascription/_silent.py`, and nowhere else. Still open
  in the text, and so liable to change:
  - Proof evaluators run before the act is recorded as seen, so they also see an act that is then refused as a replay.
  - An evaluator that fails does not make the act invalid: its proof does not count, and a note says so.
  - The recipient's own origin, and the `jwks_uri` a provider writes, are accepted in one narrow form each.
  - In a key that an evaluator reports, a type or parameter set that is not a string says nothing, and one that is a string
    is compared exactly, letter case included.

## What has been run

The type check, the tests and every case of the conformance suite that this package can judge, on Python 3.14.6 on macOS
with Apple silicon, and nowhere else. **Not run:** Python 3.12, 3.13 and 3.15, any other system, and a build of the
package. In the suite, 62 cases need a document from the network and 3 an algorithm that is not here; they are skipped.

## Checks

```
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary :all: -r requirements-dev.txt
.venv/bin/mypy
.venv/bin/pytest
PYTHONPATH=src .venv/bin/python tests/vectors.py     # writes results/results-python.json
PYTHONPATH=src .venv/bin/python tests/vectors.py --full results/results-python.json    # with rule K8's 100,058 strings
PYTHONPATH=src .venv/bin/python tests/vectors.py --cross <other SDK's results> results/cross-python.json
```

The tests read the conformance suite in place, at `../suite`, and the specification's vectors where the suite's manifest
says: in a checkout of `ascription-org/ascription-spec` that lies beside this repository, in a folder named
`ascription-spec`. `ASCRIPTION_SDK_SUITE` and `ASCRIPTION_SDK_REFERENCE` name other places. The tests stop if a hash differs,
or if a case has a member they do not know. The vectors are synthetic and are not known-answer tests. Every key in the tests
is synthetic, made from a label that anyone can read. Never use one.

## Authors

Wanseob Lim (@wanseob), Simon Seojoon Kim (@seojoonkim).

## Licence

Apache License 2.0; see `LICENSE`.
