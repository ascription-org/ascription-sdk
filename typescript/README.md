# @ascription/sdk (TypeScript)

**DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without
notice.** Do not rely on a verdict of this software for money, access or legal effect.

Ascription answers one question about something an autonomous agent did: who is accountable for this act. This package
creates and signs such acts, checks them for a recipient, and issues the agent tokens that they need.

```
npm install @ascription/sdk@draft
```

This is a pre-release under the tag `draft`. There is no stable version. It needs Node 22.18 or later.

It follows the Ascription specification, version 3.7.0: `SPEC.md` (sha256
`96ef19dece568f7507c3c48ae0e06bc4e1756dceb87c9abfd8eed4d7b9e5443c`) in
[`ascription-org/ascription-spec`](https://github.com/ascription-org/ascription-spec). It also follows the rules of the
conformance suite in [`ascription-org/ascription-sdk`](https://github.com/ascription-org/ascription-sdk), where this package
is the folder `typescript`. The names inside a bundle, such as `ascription-act+jwt` and `signed_act`, are those of a draft,
and none is registered. A bundle made for an earlier version is invalid here, and the reverse; one made now may stop
verifying when a name or a rule changes.

## Creating an act

```ts
import { createAct, signerFromCryptoKey } from "@ascription/sdk";

const signer = await signerFromCryptoKey(privateKey, publicJwk); // or any { alg, publicJwk, sign(bytes) }
const { bundle, actDigest } = await createAct({
  signer,
  agentToken,
  aud: "https://data.example",
  claims: { request: { action: "summarize" } },
});
```

An application's claims are its own, under any name but those of the act itself: `iss`, `aud`, `iat`, `exp`, `jti`,
`ascription`, `nonce`, `proof_digests`, `thread` and `in_reply_to`. `createAct` also refuses `ascription_domain`. That is
this SDK's choice and stricter than the specification: the mark belongs in the provider's agent token, and in an act it
could only mislead. An act from elsewhere that carries it is judged as if it did not.

Claims are written in your order, except that JavaScript lists names that are whole numbers ("1", "10") first.

`aud` is yours to choose: the `iss` of the recipient's last verified act to you; else the origin you contact; else
the identifier you were given; for a group, the group's identifier. An agent key should sign nothing but acts.

A user's approval names `actDigest`, so it comes after signing: add it with `attachProofs(bundle, [approval])`, which
leaves the act's bytes alone.

The act speaks in the name of the **ascription domain** that your agent token's mark holds; you cannot choose another.

`inReplyTo` is the digest of the act you answer. `thread` is that act's own `thread`, or its digest if it has none; the
first act of a conversation carries no `thread`. Both are your claims: only their form is checked.

An act lives 120 seconds by default and at most 300. A longer `lifetimeSeconds` needs `recipientMaxActLifetimeSeconds`,
what you say the recipient's policy allows. Think before you use it: whoever holds the bundle can present the act until
it expires, a group's late joiners accept it until then, and a recipient with the default policy refuses it.

## Verifying one

```ts
import { TYPE_AAUTH, createVerifier, pinnedAscriptions, pinnedKeys } from "@ascription/sdk";

const verifier = createVerifier({
  recipient: { origin: "https://data.example" },
  keys: pinnedKeys({ "https://operator.example": [providerJwk] }), // by issuer, with https://
  ascriptions: pinnedAscriptions({ "firm.example": [{ provider: "operator.example", type: TYPE_AAUTH }] }), // domains alone
  store, // yours: see below
});
const result = await verifier.verify(bundleBytes); // the bytes as received
if (result.valid) use(result.record, result.tier, result.payload);
else log(result.step, result.reason);
```

What to know before relying on it:

- **You hold two kinds of pin, and an act needs both.** `pinnedKeys` says which keys a provider signs with;
  `pinnedAscriptions` says which providers an ascription domain uses, and accepts no other for that domain. Neither
  stands for the other, so a self-hosted agent's domain is written in both. That is the cost of fetching nothing.
- **You never see a pin go stale.** If a provider withdraws a key, or a domain's file stops naming a provider, you must
  change the pin yourself; until then such acts still verify.
- `record.ascription` is the domain in whose name the agent speaks: named, not attributed. Never show it as having
  signed, sent or approved the act, and where it differs from `record.provider`, show it only together with the provider.
- `record.thread` and `record.in_reply_to` are the sender's claims. Do not show an act as an answer, or as part of a
  conversation, without your own record of the act it names. The SDK keeps no such record.
- `policy.accept` is a second filter: a list of entries, each with any of `ascription`, `provider` and `type`, compared as
  exact strings. Names are domains without `https://`; one written with it matches nothing.
- Keep `result.providerKey` and `result.ascriptionPin` with the bundle and the record if you may need the attribution later.
- **The store must be shared by every instance that accepts for the same recipient.** `OneProcessMemoryStore` is for one
  process only: two instances would each accept the same act, and a restart forgets every act seen.
- **A nonce is for acts only.** With `policy.requireNonce`, an act must carry a nonce that you issued for acts. The store
  sees only its value, so a store of your own must answer "live" for no other: a value issued for a login is never live
  there. `issueNonce()` and `addNonce()` of `OneProcessMemoryStore` are for acts and for nothing else. Without
  `requireNonce`, an act's `nonce` is not read.
- `reason` starting with `unavailable.` means the check could not be made. After `unavailable.store` the act may or
  may not have been recorded; it is not retried, and the sender signs a new act.
- A valid result names who is behind the act. It grants nothing, and it is not evidence that a person was present,
  consented or intended it. A hijacked agent still signs valid acts.
- Group membership changes: build a new verifier, with the same keys and store, when yours does. A group identifier
  in a form the rules do not accept is ignored, not reported.
- Options are best plain data. An instance of your own class works too, but one with an extra method, field or getter
  is refused: every setting is read once, and a name the SDK does not know is refused, never ignored. A policy setting
  given as `undefined` or `null` is refused too.
- A number beyond 2^53 is rounded in `payload`; `payloadBytes` has it exactly.
- No proof format is included. Without an evaluator of yours, no proof counts. If you write one, two duties are yours,
  since the SDK cannot check them: two formats must never give the same `userId` to different users (start each with a
  label of its own for the format and a separator that no label contains), and a digest names the act key only if it
  is a cryptographic hash of 256 bits or more over the key's type, parameter set and public key bytes. The
  documentation of `ProofFacts` says more. Always report `issuedForAccess`: left out, the proof does not count.
- An agent token may name whom it is for (`aud`). One that does not name you is refused; `createAct` does not warn of
  it.

## Issuing agent tokens (providers)

```ts
import { issueAgentToken } from "@ascription/sdk/provider";

const { agentToken, agentId } = await issueAgentToken({ signer: providerSigner, issuer: "https://operator.example", kid, agentPublicJwk, ascriptionDomain: "firm.example" });
```

`ascriptionDomain` is your mark: your yes for this agent to sign acts in that domain's name. It has no default. Three
duties are yours, and the SDK cannot check them: write it only at the request of the party that proved to you that it
controls the domain, never from a value an agent or a tenant supplies; never mark one agent identifier for two domains,
so a renewal passes the same domain as before; and stop when the arrangement ends.

`agentPublicJwk` holds the key's own members and `alg`, and nothing else: the token travels with every act, and a
`kid` there could name a user. A signer's `publicJwk` fits; a key exported by WebCrypto has more members and is refused.

Keep `agentId` and pass it to renew the same agent's token; without it every call makes a new agent.

`makeKeyFile({ issuer, jwksUri, keys })` returns the two texts a provider publishes: `metadata`, for
`<issuer>/.well-known/aauth-agent.json`, and `keySet`, for `jwksUri`. Hosting them is yours. Taking a key out of the
file withdraws it only for relying parties that fetch the file, and only once their cached copy is too old; one that
pinned the key never sees its removal. This SDK does not fetch the file.

## Publishing an ascription domain's file

```ts
import { makeAscriptionFile } from "@ascription/sdk/domain";

const { file } = makeAscriptionFile({ domain: "firm.example", types: [{ type: TYPE_AAUTH, provider: "operator.example" }] });
```

Serve `file` at `https://firm.example/.well-known/ascription.json`. An entry without `provider` names the domain itself.
The file is unsigned and as critical as a key file: whoever can change it decides which providers' agents may speak in the
domain's name. This SDK does not read the file; relying parties that use it pin what it says.

## Checking your own store

The replay key is five strings: recipient, provider, type, agent identifier and `jti`, unjoined.

`commit` receives an object without a prototype: read its members, or copy it with `{ ...request }`; it has no
`hasOwnProperty`, and `String(request)` throws.

```ts
import { checkStore } from "@ascription/sdk/testing";

const { checks, limits } = await checkStore(myStore, { addNonce, setTime }); // a test database: nothing is removed
```

Each check is `pass`, `fail` or `skipped`; one that needs a helper you did not give is skipped, which is not a pass.
There is no time limit: a store that never answers keeps `checkStore` waiting.
These checks can show a fault. Passing them does not prove that a store is atomic across processes or machines, or
that it keeps its entries after a restart. Nor can they see whether your store keeps nonces issued for acts apart from others.

## Clocks

`createAct`, `issueAgentToken` and `createVerifier` take `now`, a function that gives whole seconds; the default is the
system's clock. A wrong clock where an act or a token is made weakens no check: the recipient refuses what was made. The
verifier's own clock must be right, because every time in an act and in a token is judged by it. If you give the verifier a
clock and use `OneProcessMemoryStore`, give the store the same one: `new OneProcessMemoryStore({ now })`.

## Limits

- **Nothing is fetched.** No key file, key set or ascription domain's file is read over the network: keys and ascriptions
  are pinned, and you learn of a withdrawal only by other means.
- **The store that comes with it is in memory.** It serves one process and forgets everything on restart. There is no
  durable store here.
- **SLH-DSA is off**: there is no code for it, and a policy that names it is refused. Hybrid acts are not supported.
- **ML-DSA is experimental** (`ML-DSA-44`, `-65`, `-87`): the runtime's WebCrypto, or `mlDsa` from `@ascription/sdk/ml-dsa`
  with the optional peer `@noble/post-quantum`.
- **No proof format is included**, so without an evaluator of yours every act has the tier "provider alone".
- **Where the specification is silent**, this SDK follows the conformance suite's `rules/SILENT-POINTS.md`; an answer in a
  later version may change it. The points: an evaluator runs before the act is recorded, so it also sees acts that are
  then refused as replays; an evaluator that fails makes its proof not count; the recipient's `origin` has one accepted
  spelling; `jwksUri` in a key file has the form of a group identifier; a reported key whose type is no string is not
  taken for another key, and its type is compared letter for letter.
- **It is not the reference verifier.** `DEPARTURES.md`, in this package's folder of the repository, lists every difference.
- **What has been run for this version: Node 26 on macOS only.** Not run for it: any other Node version (the package asks
  for 22.18 or later), any browser. `npm run browsers` and `npm run browsers:ios` are there for the second, with
  Playwright's builds of Firefox, WebKit and Chromium and with Safari in an iPhone simulator. Playwright's WebKit is not
  Safari. Never run with any version: Safari on a Mac, a real iPhone, Workers, Deno, Bun. The source uses web APIs only.

Reason and error codes are those of the conformance suite's `suite/codes.json`. They are for logs: branch on `valid` only.

The conformance suite's `guide/GUIDE.md` goes through all of this step by step; a test here runs its TypeScript blocks.

## Checking it

In a checkout of `ascription-org/ascription-sdk`, in the folder `typescript`, with `ascription-org/ascription-spec` checked out
beside that repository as `ascription-spec`: the vectors are read there, by hash, and no copy is made. The conformance suite is
found around this folder; `ASCRIPTION_SUITE=<folder that holds suite/>` names another.

```
npm ci --ignore-scripts
npm test         # builds first: one test reads dist/
npm run browsers:install && npm run browsers    # about 830 MB, into .browsers/; nothing machine-wide
npm run browsers:ios                            # macOS with Xcode: Safari, in a simulator it makes and deletes
npm run gates    # types, build, tests, vectors, removed-check controls
python3 -I ../suite/compare.py results/typescript.json
node tools/cross_check.ts <the other SDK's results file>    # verifies the bundles it made
```

The vectors are synthetic and are not known-answer tests, and this code started as a copy of the verifier that
produced them: passing them shows agreement, not correctness. Two correct verifiers can still disagree on an Ed25519
signature crafted by the key's own holder, because the specification allows either of two equations. This SDK uses the
cofactored one, of `@noble/curves` 2.5.1, and accepts all twelve crafted signatures of the conformance suite. Every key
in the tests is published. Never use one.

## Authors

Wanseob Lim (@wanseob), Simon Seojoon Kim (@seojoonkim).

## Licence

Apache License 2.0; see `LICENSE`, and `COPIED.md` for what was copied from the reference verifier. Runtime dependencies
`@noble/curves` 2.5.1 and `@noble/hashes` 2.5.1, and the optional `@noble/post-quantum` 0.8.0, are MIT.
