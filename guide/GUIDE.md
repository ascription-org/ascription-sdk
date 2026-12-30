# Guide: send an act and check it

<!-- guide-snippets: provider-key key-file ascription-file agent-key issue-token send verifier check permissions replay store-test -->

**Read this first.**

- **DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without
  notice.** Do not rely on a verdict of this software for money, access or legal effect.
- **The names inside a bundle are those of a draft** (`ascription-act+jwt`, `signed_act` and eight more). None is
  registered. **A bundle made now may stop verifying when a name or a rule changes.** Keep no bundle as a lasting
  record.
- **Everything is pinned.** This version fetches nothing from the network. A relying party is given the provider's
  public key by the provider, and is told which provider a domain uses by that domain's holder, each through a
  channel of their own.

This guide follows the Ascription specification at v3.7.0, a draft. A bundle made for an earlier version does not
verify under it, and the reverse.

The guide is one text for both SDKs. Names are written as in TypeScript (`createAct`); in Python they are the same
in snake_case (`create_act`), except that `createVerifier` is the class `Verifier`. Each step shows both languages.

## Who does what

| Role | What it holds | What it does |
|---|---|---|
| **Provider** | its own signing key | vouches for an agent's key with an agent token, and marks in it the domain in whose name the agent speaks; publishes its public keys |
| **Ascription domain** | no key | the domain in whose name an agent speaks; its holder says which provider it uses |
| **Agent** | its own signing key and the provider's token for it | signs each act and sends it in a bundle |
| **Relying party** | the provider's public key, which provider each domain uses, and a store | checks a bundle and gets a record of who stands behind the act |

In this guide the provider and the ascription domain are one: `operator.example` vouches for its own agents and
they speak in its name. A firm whose agents run on someone else's platform is the other case: the firm's domain is
the ascription domain and the platform is the provider. "Provider" is the role that is checked. Who runs an agent
day to day is not checked and appears nowhere in a record.

Ascription says **who** sent an act and who vouches for the sender: which agent, which provider, in which domain's
name, and which users if proofs count. It grants nothing. Whether the sender may do or ask for something is your
application's own check, made after this one: that is step 4.

## Three choices that are hard to undo

- **The agent's act key signs acts and nothing else.** An agent whose key already signs other things needs a
  separate key for its acts. Plan for it before the first token is issued.
- **The provider's host is part of every agent's name.** An agent identifier ends in the provider's host. So a
  provider that later changes its domain, or a domain that moves to another provider, gives every agent a new
  identifier, and nothing links the old name to the new one. Choose with care.
- **One agent identifier, one ascription domain, for its whole life.** A provider never marks the same identifier
  for a second domain. An agent that is to speak in another domain's name is another agent, with another identifier.

## 1. Set up keys

The SDK takes a **signer**: anything with an algorithm, a public key and a `sign` function. It never generates,
stores or exports a private key. In a pilot the key comes from your own key store.

The examples use keys made from a published label. **They are synthetic. Never use them.**

The provider's signer. The TypeScript example builds it with Node's own `crypto` module, so the guide's program
runs in Node; in a browser a signer comes from `signerFromCryptoKey`.

```ts guide:provider-key
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { Signer } from "@ascription/sdk";

// A signer is these three members. For a WebCrypto key there is signerFromCryptoKey.
function exampleSigner(label: string): Signer {
  const seed = createHash("sha256").update(label).digest(); // for this guide only
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const { kty, crv, x } = createPublicKey(key).export({ format: "jwk" });
  return { alg: "Ed25519", publicJwk: { kty, crv, x, alg: "Ed25519" }, sign: (bytes) => sign(null, bytes, key) };
}

const providerSigner = exampleSigner("SYNTHETIC pilot guide provider key. Published. Never use.");
```

```python guide:provider-key
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ascription import signer_from_private_key


def example_signer(label):
    seed = hashlib.sha256(label.encode()).digest()  # for this guide only
    return signer_from_private_key(Ed25519PrivateKey.from_private_bytes(seed))


provider_signer = example_signer("SYNTHETIC pilot guide provider key. Published. Never use.")
```

The two texts a provider publishes. `makeKeyFile` writes no file and opens no connection; serving them is yours.
In this version nobody fetches them: give the relying party the public key with its `kid`.

```ts guide:key-file
import { makeKeyFile } from "@ascription/sdk/provider";

const providerPublicKey = { ...providerSigner.publicJwk, kid: "SYNTHETIC-op-key-1" };
const keyFile = makeKeyFile({
  issuer: "https://operator.example",
  jwksUri: "https://operator.example/.well-known/jwks.json",
  keys: [providerPublicKey],
});
console.log(keyFile.metadata); // for https://operator.example/.well-known/aauth-agent.json
console.log(keyFile.keySet); // for the address given as jwksUri
```

```python guide:key-file
from ascription.provider import make_key_file

provider_public_key = {**provider_signer.public_jwk, "kid": "SYNTHETIC-op-key-1"}
key_file = make_key_file(
    issuer="https://operator.example",
    jwks_uri="https://operator.example/.well-known/jwks.json",
    keys=[provider_public_key],
)
print(key_file.metadata)  # for https://operator.example/.well-known/aauth-agent.json
print(key_file.key_set)  # for the address given as jwks_uri
```

The text an ascription domain publishes: which provider it uses. An entry without `provider` names the domain
itself, as here. `makeAscriptionFile` writes no file and opens no connection either, and in this version nobody
fetches this text: tell the relying party which provider the domain uses. The file is not signed. Whoever can
change it can name a provider of their own and so speak in the domain's name: guard it as you guard a key file.

```ts guide:ascription-file
import { TYPE_AAUTH } from "@ascription/sdk";
import { makeAscriptionFile } from "@ascription/sdk/domain";

const ascriptionFile = makeAscriptionFile({
  domain: "operator.example",
  types: [{ type: TYPE_AAUTH }],
});
console.log(ascriptionFile.file); // for https://operator.example/.well-known/ascription.json
```

```python guide:ascription-file
from ascription import TYPE_AAUTH
from ascription.domain import make_ascription_file

ascription_file = make_ascription_file(domain="operator.example", types=[{"type": TYPE_AAUTH}])
print(ascription_file.file)  # for https://operator.example/.well-known/ascription.json
```

The agent's signer.

```ts guide:agent-key
const agentSigner = exampleSigner("SYNTHETIC pilot guide agent key. Published. Never use.");
```

```python guide:agent-key
agent_signer = example_signer("SYNTHETIC pilot guide agent key. Published. Never use.")
```

The provider issues a token for the agent's public key and says in whose name the agent may sign acts:
`ascriptionDomain`, which has no default. It is the provider's own decision for this agent, made only at the
request of whoever proved to the provider that they control that domain, and never taken from a value that an agent
or a customer's software supplies. The call returns the token and the agent's identifier; keep the identifier, and
give it again, with the same domain, when you renew the token. A token lasts one hour unless you say otherwise, 24
hours at most.

```ts guide:issue-token
import { issueAgentToken } from "@ascription/sdk/provider";

const { agentToken, agentId } = await issueAgentToken({
  signer: providerSigner,
  issuer: "https://operator.example",
  kid: "SYNTHETIC-op-key-1",
  agentPublicJwk: agentSigner.publicJwk,
  ascriptionDomain: "operator.example", // in whose name this agent may sign acts
});
console.log(agentId); // keep it: give it as agentId when you renew the token
```

```python guide:issue-token
from ascription.provider import issue_agent_token

issued = issue_agent_token(
    signer=provider_signer,
    issuer="https://operator.example",
    kid="SYNTHETIC-op-key-1",
    agent_public_jwk=agent_signer.public_jwk,
    ascription_domain="operator.example",  # the mark: your own decision for this agent
)
print(issued.agent_id)  # keep it: give it as agent_id when you renew the token
```

## 2. Send

The agent signs one act for one recipient and gets the bundle, as bytes. Send those bytes as they are, by whatever
carries your messages. `aud` names the recipient: the origin you are contacting, or the identifier you were given.
The act names the ascription domain by itself, from the token; the sender cannot set it. An act lasts 120 seconds
unless you say otherwise, 300 at most, and is accepted once. A longer life needs a second setting that states what
the recipient allows, because until an act expires anyone who holds the bundle can present it.

```ts guide:send
import { createAct } from "@ascription/sdk";

const { bundle } = await createAct({
  signer: agentSigner,
  agentToken,
  aud: "https://data.example",
  claims: { request: { action: "summarize" } },
}); // bundle is bytes: send them as they are
```

```python guide:send
from ascription import create_act

created = create_act(
    signer=agent_signer,
    agent_token=issued.agent_token,
    aud="https://data.example",
    claims={"request": {"action": "summarize"}},
)
bundle = created.bundle  # bytes: send them as they are
```

## 3. Check

The relying party builds one verifier: who it is, what it has pinned, and its store. It pins two things, and an act
needs both:

- **keys**, by the provider's issuer string (`https://` and its domain): the provider's public keys;
- **ascriptions**, by ascription domain: which provider that domain uses, and with which identity type. This pin
  is exclusive: for a pinned domain only the pairs you pinned pass.

Neither follows from the other. Here one domain is both, so `operator.example` is written twice. That is the cost
of fetching nothing, and it is also the strongest setting there is: a pin cannot be repointed by anyone who gets
at a domain's file.

The **store** remembers which acts were accepted, so that none is accepted twice. Every instance of your service
that accepts acts for the same recipient must share one store. The store in the example lives in one process and
forgets on restart: it is for trying things out.

```ts guide:verifier
import { OneProcessMemoryStore, createVerifier, pinnedAscriptions, pinnedKeys } from "@ascription/sdk";

const verifier = createVerifier({
  recipient: { origin: "https://data.example" },
  keys: pinnedKeys({ "https://operator.example": [providerPublicKey] }),
  ascriptions: pinnedAscriptions({ "operator.example": [{ provider: "operator.example", type: TYPE_AAUTH }] }),
  store: new OneProcessMemoryStore(), // one process only
});
```

```python guide:verifier
from ascription import (
    OneProcessMemoryStore,
    Recipient,
    Verifier,
    pinned_ascriptions,
    pinned_keys,
)

verifier = Verifier(
    recipient=Recipient(origin="https://data.example"),
    keys=pinned_keys({"https://operator.example": [provider_public_key]}),
    ascriptions=pinned_ascriptions(
        {"operator.example": [{"provider": "operator.example", "type": TYPE_AAUTH}]}
    ),
    store=OneProcessMemoryStore(),  # one process only
)
```

Check the bytes exactly as they arrived. The answer is valid, with a record, or invalid, with a step and a reason.
Decide on `valid` alone; the step and the reason are for your logs and are not sent back to the sender.

```ts guide:check
const result = await verifier.verify(bundle);
if (result.valid) {
  console.log(result.record.agent, result.record.provider, result.record.ascription, result.tier);
}
```

```python guide:check
result = verifier.verify(bundle)
if result.valid:
    print(result.record.agent, result.record.provider, result.record.ascription, result.tier)
```

The record names the agent, the provider and the ascription domain. The provider vouched with its signature. The
ascription domain signed nothing: show it as the domain in whose name the agent speaks, never as having sent or
approved the act, and where it differs from the provider, only together with the provider. If an act says which
conversation it belongs to or which act it answers, the record carries that as the sender's claim (`thread`,
`in_reply_to`): do not present an act as an answer unless your own records hold the act it names.

No proof format is shipped, so without an evaluator of your own every valid act has the tier "provider alone".

## 4. Then apply your own permissions

A valid result tells you who stands behind the act; whether that act is allowed is your application's own
decision, made by its own rules after the check and never by the SDK. `yourOwnRules` below stands for a function
that you write.

```ts guide:permissions
if (result.valid) {
  yourOwnRules(result.record, result.payload); // a function you write
}
```

```python guide:permissions
if result.valid:
    your_own_rules(result.record, result.payload)  # a function you write
```

## What to expect

The same bundle a second time is refused. That is the store at work, not an error.

```ts guide:replay
const second = await verifier.verify(bundle);
if (!second.valid) {
  console.log(second.step, second.reason); // 7 step7.replay-or-nonce
}
```

```python guide:replay
second = verifier.verify(bundle)
if not second.valid:
    print(second.step, second.reason)  # 7 step7.replay-or-nonce
```

Before you rely on a store of your own, run the SDK's checks on it, against a test database. They can show a fault.
Passing them does not prove that a store is atomic across processes or machines, or that it keeps its entries
after a restart. A store takes five strings for each act and must keep them apart; one written for an earlier
version, with three, does not fit.

```ts guide:store-test
import { checkStore } from "@ascription/sdk/testing";

let clock = 0;
const testStore = new OneProcessMemoryStore({ now: () => clock }); // put your own store here
const report = await checkStore(testStore, {
  addNonce: (nonce) => testStore.addNonce(nonce),
  setTime: (seconds) => {
    clock = seconds;
  },
});
for (const check of report.checks) {
  console.log(check.id, check.outcome);
}
console.log(report.limits);
```

```python guide:store-test
from ascription.testing import check_store

clock = {"now": 0}
test_store = OneProcessMemoryStore(now=lambda: clock["now"])  # put your own store here
report = check_store(
    test_store,
    add_nonce=test_store.add_nonce,
    set_time=lambda seconds: clock.update(now=seconds),
)
for check in report.checks:
    print(check.id, check.outcome)
print(report.limits)
```

## Limits to know

- **A pin is yours to remove.** If the provider withdraws a key, or a domain stops using a provider, a relying
  party that pinned it does not find out by itself.
- **A domain trusts its provider completely.** The provider can mark any of its agents for a domain that uses it.
  No relying party can check that the mark went to the right customer's agent.
- **A reason that starts with `unavailable.`** means the check could not be made (the store or the clock failed),
  not that the act was bad. After `unavailable.store` the act may or may not have been recorded; the sender signs a
  new one.
- **Clocks.** Sender, provider and relying party each use their own. The default allowance of 60 seconds is for a
  sender or provider whose clock is ahead. Nothing is added at the end: an act or a token is refused once the
  relying party's clock reaches its `exp`.
- **Ed25519 is the algorithm to use.** ES256 works. ML-DSA is experimental. There is no code for anything else.
- **Two verifiers can disagree on a signature that a key's own holder crafts on purpose.** The specification says
  so. It does not arise with signatures made by this SDK.

## How this guide is tested

Every code line above runs in a test, in both languages.

- A code block is tagged with its language and an id: `ts guide:<id>` or `python guide:<id>`. The ids, in order,
  are listed in the comment at the top of this file. There is no other code block in the guide.
- Each SDK keeps one test that reads this file, takes the blocks of its language in order, joins them and runs
  them as one program. The test may put lines of its own **before** the blocks, and only these: imports of
  standard modules, and `yourOwnRules` (`your_own_rules`), a function of the test's own that takes the record and
  the payload. The guide shows no body for it.
- The same values in both languages: provider `https://operator.example`, which is also the ascription domain
  `operator.example`; key set address `https://operator.example/.well-known/jwks.json`; `kid`
  `SYNTHETIC-op-key-1`; recipient origin `https://data.example`; claims `{"request": {"action": "summarize"}}`;
  the provider's key from the SHA-256 of the label `SYNTHETIC pilot guide provider key. Published. Never use.`,
  the agent's from `SYNTHETIC pilot guide agent key. Published. Never use.`, both Ed25519. No block generates a key.
- After the blocks the test asserts: the result of `check` is valid, its record names the provider
  `operator.example`, the ascription domain `operator.example` and the agent identifier that `issue-token`
  returned, and its tier is "provider alone"; `yourOwnRules` was called once, after the check and only because the
  result was valid; the result of `replay` is invalid at step 7; the store test reports no failed check.
- `python3 -I suite/guide_check.py` checks the file itself: the ids, one block per language for each, none left
  unfilled, and no untagged code block.
