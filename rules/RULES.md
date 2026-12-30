# Shared behaviour rules

**DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without
notice.** These rules bind both SDKs of this repository, the one in `typescript/` and the one in `python/`. Their
source is the Ascription specification, version 3.7.0 ("S"; `SPEC.md` in
`ascription-org/ascription-spec`, sha256 `96ef19dece568f7507c3c48ae0e06bc4e1756dceb87c9abfd8eed4d7b9e5443c`). Where a rule and the specification disagree, the specification wins, and that
is a fault to report. Points on which the specification is silent are **not** here; they are in
`SILENT-POINTS.md`. A citation `S:nnn` is a line of an earlier version of the text, where the rule was first
written; step, section and `Nn` names are those of version 3.7.0.

**Version 3.7.0 for the SDKs.** The wire names are real and
are the final values of a draft (G5); the constant set is `WIRE_NAMES`. The reply claim and the record's member are
`in_reply_to`, the argument is `inReplyTo` (C1, C12, R1). A required nonce is a string (`step5.nonce-type`, V9) and
one that was issued for acts, which is the store's duty (S1, S2). A nonce that is not required is not read. The mark
`ascription_domain` counts only in the provider's token; in an act it is not read (V9), and `createAct` refuses to
write it (C3). C3 lists the claim names of an act and no longer every wire name. The suite's cases on a wrong
letter case build it from the name in upper case.

**The word "provider".** The checked role is the provider (S section 1). No name, code or sentence of
the SDKs uses "operator" for it; the synthetic host `operator.example` keeps its name. There is no alias under the
old word. A bundle made for another version of the specification is invalid here, and the reverse; the SDKs
follow one version at a time.

TypeScript names are camelCase, Python names snake_case; otherwise the names are the same.

## General

- **G1.** Fail closed. No switch skips or weakens a check. No function reads an unverified payload.
- **G2.** A difference between the SDKs on any vector is a bug or a question for the specification, never a language
  detail. Record it; do not align quietly.
- **G3.** No curve arithmetic of our own, and no arithmetic on any secret. Appendix B's named checks are comparisons
  on public bytes, written by us and run before the library verifies (K5). One exception, Python only: whether an
  Ed25519 public key decodes (RFC 8032 section 5.1.3) is tested with modular arithmetic on the key's public bytes,
  before the library verifies; the test can only refuse (K8). This is the one exception to this rule,
  decided for this one case; there is no second.
- **G4.** Synthetic seeds only, in tests, fixtures and examples. The SDK never generates, stores, exports or logs a
  private key.
- **G5.** Wire names live in one constant set per SDK, `WIRE_NAMES` (Python: the same name), and nothing else
  spells one: the act's `typ` `ascription-act+jwt`; the bundle's members `signed_act`, `agent_token`, `proofs`; the
  act's claims `proof_digests`, `nonce`, `thread`, `in_reply_to`; the token's claim `ascription_domain`; the type
  name `aauth-1.0-draft-00`. They are the names of a draft: none is registered, and a later version may change one.
  They are not a setting of the caller in v1. The two labels of Appendix E are not used by the SDK. Fixed by the
  pinned AAuth draft: `aa-agent+jwt`, `aauth-agent.json`, `aauth:`. Fixed by the specification's text and kept
  in the same one place: the claim `ascription` with its
  members `domain` and `type`, and the file name `ascription.json` with `domain`, `types`, `type`, `provider`.
  The type name is exported as one constant, `TYPE_AAUTH`; pins and policy name a type by that exact string.
- **G6.** Working package names, local only: `@ascription/sdk` (TypeScript), `ascription` (Python). The provider
  side is a separate entry point (`@ascription/sdk/provider`, `ascription.provider`), and so is the one function of
  an ascription domain's holder, `makeAscriptionFile` (`@ascription/sdk/domain`, `ascription.domain`): a firm on a
  rented platform holds no provider key and needs no provider code. Nothing is published.
- **G7.** Libraries, pinned: `@noble/curves` 2.5.1, `@noble/post-quantum` 0.8.0 (optional entry point), WebCrypto;
  `cryptography` 51.0.1. No JOSE library takes part in a verdict; one may be used in tests as a second opinion.

- **G8.** An option the SDK does not know is refused, never ignored, so that a misspelt option cannot silently
  weaken a check (`config.options`, `input.options`; in Python the language's own `TypeError` for an unknown
  keyword argument is enough). In TypeScript `null` is not "left out"; in Python `None` is, for plain optional arguments. The exception is P5.
  The same holds one level down: an unknown member of `policy` or of `recipient` is refused with `config.options`
  where they are plain data (TypeScript), and by the constructor's own `TypeError` where they are classes (Python).
  Each SDK keeps a test of its own for this; the suite has no shared case, since the two answers differ by
  language. A setting the caller's object carries is never ignored because of how it is carried: in TypeScript an
  inherited member or a getter of the options object counts as given (a `policy` on a class instance must not be
  replaced by the default policy in silence). Every setting that can weaken a check is read or refused, never
  ignored, whatever kind of object carries it: this holds for every option of every function, not for `policy`
  alone. A member of the language's root prototype is never a setting and never a fact, at the point where the
  caller's object is read and at every later read: in TypeScript a setting and an evaluator's fact are read from
  the object and the classes it inherits from, never from `Object.prototype`, and every object the SDK builds to
  carry them on (the policy, the recipient, the dependencies, the facts, the commit request) has no prototype, so
  that a member the caller left out cannot be supplied from the root further in. TypeScript keeps one control for
  each of those places in its own tests: the member is put on the root prototype and the result must not change.
  Python has no such object; the suite has no shared case. A required argument that is left out is answered by
  each language in its own way too.

## Create (`createAct`)

- **C1.** Inputs: `signer`, `agentToken`, `aud`, `claims`, `proofs` (default none), `nonce` (optional),
  `lifetimeSeconds` (default 120, at most 300 unless C13 raises it), `recipientMaxActLifetimeSeconds` (optional,
  C13), `thread` and `inReplyTo` (Python `in_reply_to`; optional, C12), `now` (optional, C10). For tests only: `jti` may be injected,
  through a door that is not part of the public interface: a repeated `jti` is a replay at the recipient.
- **C2.** The SDK sets `iss` to the token's `sub`, `iat` to the clock's one reading (C10), `exp` to `iat` plus the
  lifetime, and `jti` to 128 bits from the system's random source, written as 22 base64url characters. It sets
  `ascription` to `{"domain": <the string the token's mark holds>, "type": <the token's type>}` (S section 3); the
  type is `aauth-1.0-draft-00`, the one type there is. The caller cannot set or change it.
- **C3.** It refuses before signing, with an `AscriptionError`: a caller's claim named `iss`, `aud`, `iat`, `exp`,
  `jti`, `ascription`, `nonce`, `proof_digests`, `thread`, `in_reply_to` or `ascription_domain`, whatever its value
  (`input.reserved-claim`). The first ten are the claim names of an act (S section 3: "The claim names of this
  specification are its own"). The last is an SDK choice on the sender's side, stricter than the text, which lets an
  act carry it unread: the mark belongs in the provider's token, in an act it could only mislead, and the error's
  message says so. The list is written out; it is not "every wire name": `proofs`, `agent_token`, `signed_act`,
  `ascription-act+jwt` and `aauth-1.0-draft-00` are not claims of an act, and an application may use them as claim
  names. It also refuses: a signer whose public key or `alg` differs from the token's `cnf.jwk`; a token already expired; a key
  with `d` or `priv` in `publicJwk`; a lifetime above 300, or above what C13 allows; an `alg` that is not an Appendix B row; an `aud` that is
  not a string; a string anywhere with an unpaired surrogate; a number that is not finite; more than 32 proofs; a
  proof that E4 would never offer to an evaluator (this bundle's token, or a compact JWS whose header's `typ` is
  the act's or the agent token's); a bundle of more than 262144 bytes (`input.too-large`).
- **C4.** A signer is `{ alg, publicJwk, sign(bytes) }`. `sign` returns the signature in its JWS form: 64 bytes for
  `Ed25519`, `r` then `s` (64 bytes) for `ES256`, the raw signature for ML-DSA. A helper builds a signer from the
  platform's own key object; it gives `publicJwk` with its members in O4's order and without `kid`.
- **C5.** Writing, so that two SDKs give the same bytes. Header: `alg`, then `typ`. Payload: `iss`, `aud`,
  `ascription` (its members `domain`, then `type`), `iat`, `exp`, `jti`, the nonce claim if a nonce was given, the
  proofs claim if there are proofs, then the caller's claims in the caller's order, then the thread claim and the
  reply claim, those that were given, in that order. This is the reference's own order. JSON without insignificant white space, as `JSON.stringify(x)` and
  `json.dumps(x, ensure_ascii=False, separators=(",", ":"))` write it. Bundle: act, token, then proofs if any.
  Byte equality is tested with integers and strings only; other numbers are allowed but not compared.
  One limit of the language, to be said in the TypeScript documentation: a JavaScript object lists members whose
  names are whole numbers ("1", "10") first and in rising order, so `claims` given as an object cannot keep such
  names in the caller's order. Both orders are valid acts; no case uses such names.
- **C6.** Every proof given to `createAct` is a standing proof: it is listed by its digest in the proofs claim and
  carried in the bundle. An approval cannot be given there: it names the act's digest (N12), which exists only
  after signing, so it is never in the signed claim. `createAct` returns the digest to show to the user.
  Proofs are listed and carried in the given order, repeats included; C3 counts them as given.
- **C7.** `attachProofs(bundleBytes, proofs)` returns new bundle bytes with the given strings appended to the
  bundle's proofs member. The act and the token keep their exact bytes, so the signature and the act's digest do
  not change. It signs nothing and verifies nothing, and does not read what the act or the token contains.
  - The result is always written as C5 says, even when nothing is added: other white space or member order is
    normalised, and a proofs member with no proofs is left out.
  - A given proof that is already in the bundle, or that repeats an earlier one in the given list, is not added.
    Repeats already in the bundle are kept.
  - It refuses, with an `AscriptionError`: a bundle the strict reader refuses (`input.bundle`); a bundle whose act
    or token is missing or not a string, whose proofs member is not a list of strings, or that has a member other
    than the three known ones (`input.bundle`); a proof that is not a string or has an unpaired surrogate; a proof
    that E4 would never offer to an evaluator: this bundle's act or token, or any compact JWS whose header's `typ`
    is the act's or the agent token's (`input.proofs`); more than 32 proofs in the result, counted after repeats
    are dropped (`input.proofs`); a result of more than 262144 bytes (`input.too-large`).
- **C9.** Before they return, `createAct` and `issueAgentToken` verify the signature they were given under the
  signer's own public key. One that does not verify is refused with `signer.signature`: a faulty signer must not
  put a bad act or token into the world.
- **C8.** Nothing is offered on the relying party's side for an approval that arrives after the act was verified.
  The record is not amended; the relying party matches the approval by the act's digest in its own state.
- **C11.** What `createAct` checks in the agent token (the token is checked before it is used). It
  refuses, with `token.malformed`, what every recipient refuses whatever its clock, its policy and its keys: a
  token that is not a string or that the strict reader refuses as a compact JWS; a header whose `typ` is not
  `aa-agent+jwt`, whose `alg` is not an Appendix B row, whose `kid` is missing or not a string, or that has `crit`
  or `b64`;
  a `dwk` that is not `aauth-agent.json`; an `iss` that A.3 refuses; a mark (`ascription_domain`) that is missing, is
  not a string, or is not in the form A.3 gives for a host (N17, N18: every recipient refuses the act that would
  carry it); a `cnf.jwk` that is missing, has `d` or `priv`,
  has no accepted `alg` or fails its row's key checks; a `sub` that is missing or that step 3 refuses for that
  `iss`; an `iat` or `exp` that is missing or not a number; an `exp` that is not after `iat`; an `nbf` that is present and not a number
  (no clock is needed to refuse it); an `aud` that is present and neither a string nor an
  array of strings (A.3: its type alone; whether an entry names the recipient is the recipient's to judge, so an
  `aud` that names another party, and an empty array, are not refused here); a signature whose
  form is wrong (V9: its length, and for Ed25519 `S` < L and K5's two comparisons on `R`). Then it refuses, with
  `token.expired`, a token whose `exp` is not after the clock's one reading. Then, with `signer.not-token-key`, a
  signer that is not `cnf.jwk`. It judges nothing else by a clock or a policy: not `iat` against the clock, not
  the value of `nbf`, not the token's lifetime, not the provider. A sender whose clock is slow must not be told that a good
  token is malformed. It cannot check the token's signature: that needs the provider's key, which is the
  recipient's to hold. Cases `create-with-token-*`.
- **C12.** `thread` and `inReplyTo` (N20; the claim is `in_reply_to`) are optional. Each is a string of 43 characters that is the one unpadded
  base64url spelling of 32 bytes (A.2); anything else is refused (`input.thread`, `input.in-reply-to`). They are
  written as the thread claim and the reply claim. The SDK checks them against nothing: it holds no record of other
  acts. The documentation gives A.4's rule: `inReplyTo` is the digest of the act that is answered; `thread` is that
  act's own thread, or its digest if it has none; the first act of a conversation carries no `thread`.
- **C13.** The sender's lifetime (the plan's choice H10). `lifetimeSeconds` is a whole number from 1 to 300. With
  `recipientMaxActLifetimeSeconds` given, a whole number from 1 to 2^53 - 1, it may be anything from 1 to that
  number instead; the setting is what the sender says the recipient's policy allows, and it is refused where it is
  not such a number (`input.lifetime`, as for `lifetimeSeconds` itself). The specification sets no limit for a
  sender: the recipient's policy decides, and 5 minutes is its default (S section 4). The limit is the SDK's, and
  the second argument is the deliberate word it takes to pass it: an act can be presented by whoever holds the
  bundle until `exp`, and a group's late joiners accept until `exp` (S section 6). The documentation says so, and
  that a recipient with the default policy refuses every act of more than 300 seconds. An `exp` above 2^53 - 1,
  the clock's reading plus the lifetime, is refused with `input.lifetime` too: beyond it a language without exact
  integers would write another number than one with them, and the two SDKs' bytes would differ.
  Cases `create-lifetime-*`.
- **C10.** `now` is a public option of `createAct` and of `issueAgentToken`, as it is of the verifier (V5): a
  function that gives the time in whole seconds. It is read once per call; the default is the system's clock,
  rounded down. A clock that throws or raises, or gives a reading that is not a whole number (in Python: not an
  `int`), is refused with `input.clock`. The option weakens no check: a sender whose clock is wrong makes acts that
  recipients refuse. The documentation says so. A `now` that is not a function is wrong use like any other
  argument (`input.options`; for the verifier `config.options`); only a function that fails or misreads is
  `input.clock` (for the verifier, `unavailable.clock` at step 1, R5).

## Verify

- **V1.** The input is the bundle as bytes, as received. A parsed object is not accepted.
- **V2.** Steps 1-8 in the specification's order (S:160-184, N7): the checks that need no key before any key is
  asked for; nothing written to the store before step 7; step 7 only after every check of 1-6; the record last.
  V9 gives the order check by check.
- **V3.** One strict reader of ours decides what a bundle, header, payload or key is (A.2).
- **V4.** Signatures are verified over the bytes as received; `act_digest` is the SHA-256 of the signing input as
  received, never of a re-serialised act.
- **V5.** The clock is read once per check; every comparison and `verified_at` use that reading. It is the
  option `now` in both languages (a function; Python's first build called it `clock`) and gives whole seconds; the default clock rounds the system time down. `verified_at` is that integer. A
  reading that is not a whole number (in Python: not an `int`; `true` and `True` are not numbers), or whose size
  is above 2^53 - 1, is a failing clock (R5). The same bound holds for `now` in C10.
- **V6.** Bounds: 262144 bytes, 32 proofs (both policy settings), 32 levels of nesting: the outermost value of the
  bundle, of a header, of a payload or of a pinned key is level 0, and a value at a level above 32 is refused (§4
  defaults; the pinned key by the vectors `pinned-unselected-nested-32-deep` and `-33-deep`).
- **V7.** `verify` never throws or raises because of what a bundle contains. A failure of a part the caller
  supplied (store, key source, evaluator) never escapes as an exception either.
- **V8.** `aud`, `typ`, the mark, and every name in policy and in a pin are compared as exact strings. Nothing is
  normalised, and **no domain is ever found with a URL parser**. The provider's domain is found
  so: A.3's form is checked on the token's `iss` as received (`step2.iss`); the provider is then the characters
  after the eight characters `https://`. So `iss` is `https://` followed by the provider's domain exactly, and an
  `iss` written in any other way (capitals, a trailing dot, a port, a trailing slash, a path, user information, a
  percent-encoded character) is refused and is never matched to a pinned or accepted name. Cases
  `sdk-provider-domain-*` and the reference's `token-iss-*`.
- **V9.** The order of the checks, so that a bundle with two faults gets the same step and code from both SDKs
  (cases `sdk-order-*`). The first check that fails answers. With pinned keys no connection is opened, but the
  order is the same as if keys were fetched (N7). The codes are those of `suite/codes.json`.
  1. The clock is read (`unavailable.clock`).
  2. Step 1: `bundle-size`, `bundle-utf8`, `bundle-json`, `bundle-not-object`, `act-member`, `token-member`,
     `proofs-member`, `proofs-count`, `act-jws`, `token-jws`, `act-header` (its `b64` too), `token-header` (its
     `crit` or `b64`), `ascription-claim`, `ascription-domain`, `ascription-type`, `conversation-claim`,
     `proofs-claim`.
  3. Step 2 without a key: `token-header`, `dwk`, `iss`, `cnf`, `cnf-private`, `cnf-alg`, `cnf-key`,
     `token-signature-form`, `times`, `iat`, `exp`, `exp-not-after-iat`, `lifetime`, `nbf`, `aud-type`, `aud`,
     `mark-missing`, `mark`, `policy`, `never-fetched-ascription`, `never-fetched-provider`, `pinned-no-keys`.
  4. Step 3: `iss-sub`, then the form of `sub`.
  5. Step 4 without a signature check: `alg`, `signature-form`.
  6. Step 5 without the store: `aud-type`, `aud`, `times`, `iat`, `exp`, `exp-not-after-iat`, `lifetime`, `jti`,
     and, only if a nonce is required, `nonce-missing` (the act has no nonce claim), then `nonce-type` (it has one
     that is not a string; `null` is present and not a string). If no nonce is required the claim is not read,
     whatever its type: it is an application claim, the store is not asked about it and `commit` is given none.
     The mark's name in an act, `ascription_domain`, is never read at any step.
  7. Step 6: `listed-proof-missing`.
  8. Step 2 again, N19: what stands for the ascription domain's file. `ascription-file` if the relying party holds
     no ascription pin for the domain; `ascription-no-entry` if its pin does not name the provider with the type.
  9. Only now the provider's key is looked up and used, step 2: `token-invalid` (no single key), `token-key-private`,
     `token-key`, `token-signature`.
  10. Step 4: `signature`, the act's signature under `cnf.jwk`.
  11. Step 5's nonce read, if a nonce is required: `unavailable.store` (step 7) if the read fails, `step5.nonce` if
      the nonce is not live.
  12. The evaluators (SP5), then step 7: `unavailable.store` or `replay-or-nonce`; then the record.

  This is the order the reference's cases fix: the token's own
  offline checks, the mark, policy, the names that are never fetched, an empty list of pinned keys, then steps 3
  to 6, then the pin of N19, then the keys. In words:
  - `ascription-claim`: the act has no `ascription`, or it is not an object with exactly two members, or `domain`
    or `type` is missing or not a string. `ascription-domain`: `domain` is not in the form A.3 gives for a host.
    `ascription-type`: `type` is not `aauth-1.0-draft-00`, the one type of A.5 (N17: a type the relying party does not
    implement). `conversation-claim`: a thread or reply claim that is present and is not the one 43-character
    spelling of 32 bytes (A.2).
  - `mark-missing`: the token has no mark. `mark`: the mark is not a string that equals the act's
    `ascription.domain`, character for character (N18; a mark that is `true`, `null` or an array fails here too).
  - `policy`: `policy.accept` is given and no entry of it matches (P2).
  - `never-fetched-ascription`: the ascription domain's last label is `invalid`, `test` or `localhost` and the
    relying party holds no ascription pin for it. `never-fetched-provider`: the provider's domain has such a last
    label and no keys are pinned for its issuer (N19). The last label is the characters after the last dot,
    compared exactly.
  - `pinned-no-keys`: the provider's issuer is pinned with an empty list (S section 4: before any fetch).
  - A provider with no pin at all, whose name is not one of the never-fetched ones, fails where its keys would be
    asked for, at 9, with `token-invalid`, as before; an ascription domain with no pin at all fails at 8 with
    `ascription-file`. Nothing is fetched (K1): these are the places where a fetch would stand.

  The nonce read waits until both signatures have verified, so that only a signed act makes a relying party ask
  its store (case `sdk-order-no-keys-and-nonce-not-live`). N7 does not list the read
  among the offline checks, so its moment is ours to set; the reference reads it in step 5's place. Its step and
  its code do not change.

  The token's `aud` (A.3): if the token has the member, it is a string or an array of strings, else `aud-type`
  (an array with one entry that is not a string is `aud-type`, whatever its other entries); and one of those
  strings equals one of the recipient's own identifiers, else `aud`. The identifiers are those an act's `aud` is
  compared with, group identifiers included (N16); the comparison is exact (V8). A token without `aud` passes. An
  act's `aud` is still a single string. A header member that no rule names for that header is ignored and never
  used to find a key (A.2); `b64` in either header makes it invalid, whatever its value. Cases `sdk-token-aud-*`,
  `sdk-*-header-*`, `sdk-order-token-*`.

  A `-form` code is for what the bytes of a signature show without any key and without decoding a point: its
  length, and for Ed25519 `S` < L and K5's two comparisons on `R`. Whether `R` decodes is found by the library when
  it verifies, in both SDKs, so a signature whose `R` does not decode fails as `token-signature` or `signature`
  (cases `sdk-token-signature-r-does-not-decode`, `sdk-act-signature-r-does-not-decode`). This is not K8, which is
  about keys.

## Results and errors

- **R1.** The record has exactly seven members, spelled as in the specification in both languages: `act_digest`,
  `agent`, `provider`, `ascription`, `type`, `delegators` (each `{id, basis}`), `verified_at`; and `thread` and
  `in_reply_to`, each only when the act carries that claim, with the claim's value as claimed (step 8, N20). Nothing
  else is ever added to it (N13). `provider` is the provider's bare domain as V8 finds it, never normalised;
  `ascription` is the act's `ascription.domain` and `type` its `ascription.type`. In the SDK's own output the
  members stand in this order, `thread` and `in_reply_to` after `delegators` and before `verified_at`; the order of an
  object's members is not data and is not compared.
  The documentation says, in the specification's words: `ascription` may be shown as the domain in whose name the
  agent speaks, named and not attributed, never as having signed, sent or approved the act, and, where it differs
  from `provider`, only together with the provider (N1); `thread` and `in_reply_to` are the sender's claims, and a
  relying party must not present an act as an answer or as part of a conversation without its own record of the
  act named (N20). The SDK keeps no record of other acts and applies none of N20's conditions.
- **R2.** `delegators` are in bundle order of the first proof that counts for each user; `basis` is in the order
  `standing`, `approval`.
- **R3.** Valid: `valid: true`, `record`, `tier` (`"user and provider"` or `"provider alone"`), `payload`
  (read-only), `payloadBytes`, `providerKey` (the JWK used), `ascriptionPin` (the pin that stood for the domain's
  file: `{ domain, provider, type }`), `notes` (outside the record). `providerKey` and `ascriptionPin` are what N15
  asks a relying party to keep beside the bundle and the record.
- **R4.** Invalid: `valid: false`, `step`, `reason`, and nothing else: no record, no payload, no name (N1).
- **R5.** `step` is the number of the specification's step that lists the failing check: A.2 is step 1 (the form of `ascription` and of the two
  conversation claims among it, and a type that is no type of A.5); A.3, the mark, the policy, the names that are
  never fetched, the pins and the provider's keys are step 2. A check that A.2 lists is step 1 whichever JWS it concerns: `crit` and `b64` in the token's header,
  and the form of the proofs claim, are step 1 (the reference's own codes say 2 and 6 there; the comparer reports
  that as a note). A token whose `sub` is missing or not a string
  fails at step 3 (`step3.iss-sub`): A.3 does not list `sub`, and step 3 is where it is first used. In the
  agent's key a private member is checked before its `alg`. A clock that fails is step 1 with `unavailable.clock`. Any failure of the store, the nonce read
  included, is step 7. A store has failed when it throws or raises, and also when it answers outside its contract:
  a nonce read that answers anything but true or false (1, a string, nothing), a commit that answers anything
  but one of its two strings. Such an answer is never read as "not live" or as "present". A key source that fails is step 2 with `unavailable.keys`; a store that fails is step 7
  with `unavailable.store`. The SDK never retries; after a store failure the commit may or may not have happened.
- **R6.** `reason` is diagnostic: `step<N>.<detail>` or `unavailable.<what>`. The list is `suite/codes.json`,
  made from both SDKs' codes; an SDK emits no other code. Both SDKs give the same step and the same code on
  every case of the suite. A caller should branch on `valid` only: the codes are for logs.
- **R7.** Wrong use throws or raises `AscriptionError` with a `code`: `config.*` (verifier and policy),
  `input.*` (arguments of `createAct`, `attachProofs`, `verify` and `issueAgentToken`), `signer.*`, `token.*`.
  The list is in `suite/codes.json`; an SDK uses no other code.
  Configuration is checked when the verifier is built.

## Policy and the recipient

- **P1.** Policy: `accept`, `actAlgs`, `tokenAlgs`, `requireNonce`, `skewSeconds` (60),
  `maxActLifetimeSeconds` (300), `maxTokenLifetimeSeconds` (86400), `maxBundleBytes`, `maxProofs`. There is no
  setting for the size of a fetched document or for a cache age: nothing is fetched (K1), and a setting that does
  nothing is refused as unknown (G8).
- **P2.** `accept` absent: nothing is refused by policy (S section 4). Given, it is a list of entries, each an
  object with any of `ascription`, `provider` and `type`, each a string. An act passes if at least one entry
  matches: every name the entry gives equals the act's ascription domain, the provider's bare domain or the type,
  as exact strings (V8), and a name it leaves out is unrestricted. So an entry may name a type alone, and an entry
  that names nothing accepts every act. An empty list accepts none.
  Nothing is judged about a name's form: `https://operator.example` as a `provider` is no error and never matches,
  and neither is a type the SDK does not implement (answer 4). Refused at configuration (`config.policy`): an
  `accept` that is not a list, an entry that is not an object, a name that is not a string, and a member an entry
  does not know (G8). Policy is a second filter: with nothing fetched, an act also needs both pins (K1, W1).
- **P3.** `actAlgs` and `tokenAlgs` narrow the accepted rows; the default is every Appendix B row the SDK has code
  for. A name the SDK has no code for is a configuration error (`config.alg-not-implemented`). There is no code
  for SLH-DSA, leanSPHINCS, stateful schemes or hybrid acts.
- **P5.** `policy`, and every setting inside it, is either left out or given a real value. One given explicitly as
  `null`, `undefined` or `None` is a configuration error (`config.policy`), never "left out": a caller whose
  setting failed to load must not get a weaker check without noticing (`requireNonce` above all). In Python this
  needs a default that is not `None`.
- **P4.** The recipient is `{ agentId?, origin?, groupIds? }` with at least one of the first two. The replay key's
  recipient is `agentId`, or `origin` if there is none; never a group identifier (step 7). Checked when the
  verifier is built (`config.recipient`): `agentId` is an agent identifier as step 3 and A.3 define one; `origin`
  has the form of SP11. A group identifier in another form than N16's is not an error: it is not counted, for an
  act's `aud` and for a token's alike. N16's form: `https://`, a host as A.3 gives for `iss`, then a path that begins
  with `/` and has one or more further characters, all from `A-Za-z0-9-._~/`, with no segment equal to `.` or `..`;
  no port, user information, query or fragment. It is compared as a string and never parsed as a URL.

## Keys

- **K1.** Provider keys are pinned by the relying party: `pinnedKeys({ issuer: [jwk, ...] })`, keyed as before by
  the issuer string, `https://` followed by the provider's domain; they are pins for the one identity type, as in
  the reference vectors (`how_to_read.keys`). A pin is looked up by the token's `iss` as received, as an exact
  string. There is no other key source in v1 and no interface for a caller to write one. No code resolves a name
  or opens a connection. A second identity type will need the type beside the issuer; that is left until there is
  one. An issuer with no pin has no keys (`step2.token-invalid`, V9); one pinned with an empty list has none either
  and fails earlier (`step2.pinned-no-keys`).
- **K2.** `pinnedKeys` refuses a bad entry when it is configured (the `pinned-*` cases). It does not judge the
  issuer string: a malformed issuer is kept, so that A.3's check of `iss` runs at step 2 and is not replaced by a
  configuration error. What makes an entry bad (A.2, A.3):
  - it cannot be read: it is not a JSON object, or something in it breaks A.2's rules for JSON (a duplicate name, an
    unpaired surrogate, a number that converts to infinity, a value at a level above 32);
  - its `alg` is an Appendix B row and a member that row reads (Ed25519: `x`; ES256: `x` and `y`; ML-DSA: `pub`) is
    a string that is not the one unpadded base64url spelling of its bytes: unused bits set, padding, or a character
    outside the alphabet. This holds for every pinned key, selected by a token or not, and needs no code for the
    algorithm.

  Nothing else is judged when a key is pinned. A key without `alg`, or with an `alg` that is no Appendix B row, is
  never selected and is not an error, whatever its spelling; a member its row does not read is not judged. A key
  whose member is absent, is not a string, or is the one spelling of the wrong number of bytes is accepted when it
  is pinned and fails when a token selects it (`step2.token-key`). The text makes only the respelled string a
  configuration error; the reference's vector `pinned-selected-key-x-is-number` reads it the same way. Cases
  `config-pins-*`, `sdk-provider-key-*`.
- **K3.** Key choice per A.3: the one key whose `kid` and `alg` equal the token's; none, or more than one, is
  invalid; a key without `alg` never matches; a selected key with `d` or `priv` is refused.
- **K4.** The developer documentation says: a relying party that pinned a key never sees its removal, and one
  that holds an ascription pin never sees a provider or a type leaving the domain's file (S section 6).
- **K5.** Ed25519, before the library verifies, for the key `A` and the signature's `R`: `y` < p, and not `x` = 0
  with the sign bit set; for `A` also: not one of the eight small-order encodings. Each SDK tests its constants
  against `suite/ed25519-small-order.json`, which `suite/small_order.py` computes; none is typed from memory.
- **K6.** ML-DSA is **experimental**. Where neither the runtime nor the optional entry point supplies it, creating
  raises a clear error and verifying treats the name as not accepted. Where an option carries the optional ML-DSA
  code (TypeScript's `mlDsa`), the SDK accepts only its own entry point's export, checked by identity: a caller
  can never supply an implementation of its own.
- **K7.** ES256: a public key whose `x` and `y` are not 32 bytes each, or that the pinned library does not accept
  as a point of P-256, is not a key. It is refused where it is read: an agent's key at step 2 (`step2.cnf-key`),
  a selected provider key at step 2 (`step2.token-key`), and in wrong use by `issueAgentToken`
  (`input.agent-key`), `makeKeyFile` (`input.keys`) and a signer (`signer.key`). The check is the library's own
  (G3). Appendix B's ES256 row names only `kty` and `crv`, and the reference vectors have no such key: the step is
  this suite's choice.
- **K8.** An Ed25519 key that does not decode (its `y` has no `x` on the curve, RFC 8032 section 5.1.3) is not a
  key. Both SDKs refuse it where it is read, with the same step and code: an agent's key at step 2
  (`step2.cnf-key`), a selected provider key at step 2 (`step2.token-key`), and in wrong use by `issueAgentToken`
  (`input.agent-key`), `makeKeyFile` (`input.keys`), a signer (`signer.key`) and `createAct` for the token's
  `cnf.jwk` (`token.malformed`, C11). How each SDK does it differs, and the second way is the one
  exception to G3:
  - TypeScript asks its pinned library to decode the point, strictly. Nothing changes there.
  - Python's pinned library has no such call. Python runs one yes-or-no test of its own on the key's 32 public
    bytes, before the library verifies: `y` < p; x^2 = (y^2 - 1)/(d y^2 + 1) has a square root modulo p; and not
    x = 0 with the sign bit set. This is the one exception to G3. Its limits, each a condition of the decision:
    keys only, never a signature's `R` (V9 leaves `R` to the library, in both SDKs); no point is computed, added or
    multiplied, and `x` itself need not be found: the test asks only whether a square root exists; no secret is
    touched; the test can only refuse, and the library still verifies afterwards; its
    lines are kept apart in one place of their own, named for K8; the constant `d` is computed as -121665/121666
    modulo p and checked equal to the decimal that RFC 8032 section 5.1 prints, in a test that runs with every gate
    (a test, since Python can drop `assert` statements from a package), and no digits are typed by hand anywhere
    else. The Python SDK has its own lines, written from RFC 8032 and this rule.
  - Checked through the suite (T15): both SDKs answer every line of `suite/ed25519-decodes.json`, and the answers
    must be equal. TypeScript's answer is its library's strict decoding; Python's is its test.
  - Checked by Python's own tests, with the counts stated in its report: at least 10,000 keys that its library makes
    from synthetic seeds (the SHA-256 of a label and a number, G4) all pass the test; and for every line of the file
    that the test refuses, the library's verification fails on one fixed signature. The second is a sanity check: it
    cannot show that no signature verifies.

## Ascription pins

- **W1.** The relying party pins which provider an ascription domain uses:
  `pinnedAscriptions({ domain: [{ provider, type }, ...] })`, passed to the verifier as `ascriptions`. It is the
  only thing that can stand for the domain's file (N19): no file is read, fetched or accepted from the caller. The
  setting is required like `keys`; one that does not come from `pinnedAscriptions` is `config.ascriptions`.
- **W2.** A pin is **exclusive** for its domain: only the pairs pinned pass, and an act that names the domain with
  another provider or another type is invalid (`step2.ascription-no-entry`). A domain pinned with an empty list is
  allowed and accepts no provider (answer 3). A domain with no pin has nothing that stands for its file
  (`step2.ascription-file`, or `step2.never-fetched-ascription` for the three last labels).
- **W3.** Refused when the pins are given (`config.ascriptions`): pins that are not a plain mapping; a domain
  that is not in the form A.3 gives for a host; a value that is not a list; an entry that is not an object; an
  entry without `provider`, or whose `provider` is not a string in that form; a `type` that is missing or not a
  string; a member an entry does not know (G8). **`provider` is required in a pin**, also where it is the domain
  itself: "an entry without `provider` names the domain itself" is the file's rule, and a silent default in a pin
  would hide a mistake. A type the SDK does not implement is no error and never matches.
- **W4.** The two kinds of pin are independent and neither is derived from the other: keys pinned for a provider
  say nothing about which domains use it, and an ascription pin gives no key (N8, N19). A name therefore needs a
  pin for each role it holds; a self-hosted agent's domain is written twice, once in each. The guide says that
  this is the cost of fetching nothing, and that only pins protect against a repointed file (S section 6).
- **W5.** Reserved for fetching, with no code path and no setting: the file of N19 and its reader, the key file
  and its key set, refresh, the caches, their ages and bounds, and N9's rules for a connection.

## Proof evaluators

- **E1.** The caller supplies evaluators, one per proof format: `evaluate(proof, context)` answers nothing (not my
  format) or the **facts** it established. The SDK, not the evaluator, decides whether the proof counts.
  `context`: `agent`, `provider`, `type`, `ascription`, `actKey`, `actDigest`, `actPayload`, `now`. `provider` is
  the bare domain. A proof names the agent, never the ascription domain (N10): the documentation says so.
  The documentation of evaluators says two things the SDK cannot check. First (step 8): a relying party that
  accepts more than one proof format must make sure that two formats never give the same `userId` to different
  users, for example by starting each with a label of its own for the format and a separator that no label
  contains. Second (N11): an evaluator whose format names a key by a digest compares that digest with `actKey`
  itself, and reports `namedKey` as the act key only if the digest is a cryptographic hash of 256 bits or more over
  the key's type, its parameter set and its public key bytes (the RFC 7638 thumbprint with SHA-256 is one); a key
  identifier, a label, or a shorter or truncated digest names no key. Keeping that floor is the evaluator author's
  duty. There is no fact for a digest, and no shared case.
- **E2.** Facts: `verifiedForUser` (boolean), `userId` (one opaque string; the evaluator makes any join),
  `verifiedUnderKey` (the JWK it verified under), `namedAgentId` and `namedKey` (optional: what the proof names),
  `validFrom` (optional) and `validUntil` (seconds), `coversAct` (boolean), `kind` (`standing` or `approval`),
  `approvedActDigest` and `userTiedToActByLocalState` (approvals), `bearer` (boolean),
  `issuedForAccess` (boolean): true for a credential that was issued for access to a resource (an access token,
  AAuth's auth token included).
- **E3.** A proof counts for `userId` only if all of this holds; a missing or ill-typed fact never counts:
  `verifiedForUser` is true; `userId` is a well-formed string and not empty; `bearer` is false; `issuedForAccess`
  is given (a boolean, like `bearer`: left out, the proof does not count); `verifiedUnderKey` is given and is
  not the act key (N11); `namedAgentId` equals the act's `iss`, or `namedKey` is the act key (E6) and
  `issuedForAccess` is false: a credential issued for access never counts by naming the act key, and counts only
  if it names the agent identifier (N11; whether its scope covers acts is `coversAct`, the evaluator's to say); in date (N10): `validUntil` is given
  and `now` < `validUntil`, and `validFrom`, if given, <= `now` + skew, with the check's one clock reading and the
  policy's `skewSeconds`, as in step 5. The skew applies to the start only, and a proof with no end is not in date. Both dates are numbers
  (in Python an `int` or a `float`, never a `bool`) and finite, and they are compared as binary64 numbers, the sum
  `now` + skew included, as in step 5 (A.2): a whole number too large for a binary64 number is no date, and its
  condition fails. Otherwise a Python fact above 2^53 would be compared exactly and a TypeScript one could not be
  (cases `sdk-evaluator-valid-from-*-binary64-sum`).
  `coversAct` is true; and for `standing`, the proof's digest is in the signed
  proofs claim; for `approval`, `approvedActDigest` equals the act's digest and `userTiedToActByLocalState` is true.
  A fact of the wrong type fails its condition silently: the proof does not count, and no note is written.
- **E4.** Never offered to an evaluator, and never counted: a string equal to the bundle's act or token, or a
  compact JWS whose header's `typ` is the act's or the agent token's (N11). The header alone decides, so such a
  string is not offered even if its payload does not parse.
- **E5.** Every evaluator is asked about every other proof. The proof is considered only if exactly one answers
  with facts; a proof two formats claim is skipped. If any evaluator fails on a proof, that proof does not count
  and the failure is named in `notes`, once per proof; the other evaluators are still asked, the act stays valid
  and the other proofs are still evaluated. A failure is: the evaluator throws or raises, its answer is neither
  nothing nor a set of facts, or reading its facts throws. Nothing an evaluator returns may escape `verify` as an
  exception (V7): a number too large, or an object that throws when read, included.
- **E6.** How a key that an evaluator reports is compared with the act key (N11). Keys are compared as decoded
  public key bytes with their parameter set, never as JWK text. The **type** of a key is its `kty`; its
  **parameter set** is `crv` for `OKP` and `EC` and `alg` for `AKP`; its bytes are those its row reads (Ed25519:
  `x`, 32 bytes; ES256: `x` and `y`, 32 bytes each; ML-DSA: `pub`, of its parameter set's length). A reported key
  **cannot be decoded** if one of those members is absent, is not a string, is not the one base64url spelling of
  its bytes (A.2: unused bits set, padding, another character), or has the wrong length. No library is asked: a
  key of the right lengths that is no point of its curve is decoded bytes all the same. Since a value has one
  spelling, equal bytes are equal strings. The order of the members, and any other member, make no difference.
  - `verifiedUnderKey`, the key the proof was verified under. The proof counts only if this key is shown to differ
    from the act key:
    - another type than the act key's, or the act key's type and another parameter set: it differs, whether or not
      it can be decoded (an `RSA` key; an `EC` key without `x` beside an Ed25519 act key);
    - the act key's type and parameter set: it differs only if it can be decoded and its bytes are not the act
      key's. One that cannot be decoded is not shown to differ, and the proof does not count: otherwise the act key
      written in a second way would pass as another key;
    - no type (the fact is not an object, or has no `kty`), or the act key's type and no parameter set: not shown
      to differ, and the proof does not count.
  - `namedKey`, the key the proof names. It is the act key only if it has the act key's type and parameter set, can
    be decoded, and has the act key's bytes. In every other case it names no key, and it does no harm: the proof
    can then count only by `namedAgentId`. A `namedKey` that is left out is the same.
  - `kty` and the parameter set are compared as exact strings (V8): `okp` is another type than `OKP` (provisional,
    SP14: today's behaviour, kept). One that is present and not a string gives no type or no parameter set
    (provisional, SP13).

  Changed once: an unreadable `verifiedUnderKey` of another type or parameter set now differs; one of the
  act key's type with the wrong length no longer counts; an unreadable `namedKey` beside the agent's identifier no
  longer stops the proof. Cases `sdk-evaluator-verified-under-*`, `sdk-evaluator-es256-act-key-*`,
  `sdk-evaluator-names-*`, `sdk-evaluator-named-key-*`.

## Store

- **S1.** `store` has no default. The in-memory store must be named by the caller and carries its limit in its
  name: `OneProcessMemoryStore` in both languages. Its clock is the option `now`, as everywhere (V5). It refuses
  an unknown option, and a `now` that is not a function, with `config.options` (G8). Beside the two operations of
  S2 it has, under the same names in both languages: `addNonce(nonce)`, which makes a nonce the caller chose live
  (the name of `checkStore`'s helper), and `issueNonce()`, which makes a new one from 128 random bits, written as
  22 base64url characters, live and returns it. Both are for nonces issued **for acts** and for nothing else, and
  their documentation says so. Anything else it offers is for the SDK's own tests.
- **S2.** Interface: `nonceIsLive(nonce)`, which is given a string and answers true only for a nonce that was
  issued for acts and is not consumed (step 5 in v3.7.0: the check hands over the value alone, so a relying party
  that issues nonces for other uses keeps them apart, and a value issued for a login is never live here;
  `checkStore` cannot test this duty and says so), and
  `commit({ replayKey: [recipient, provider, type, iss, jti], keepUntil, nonce? })`, which answers "committed" or
  "present" in one atomic step (step 7). `provider` is the provider's bare domain and `type` the act's type; the
  ascription domain is not in the key. The five strings are passed unjoined. A store written for the three
  strings of an earlier version does not fit. `keepUntil` is
  `exp` plus skew, in whole seconds, rounded up.
- **S3.** One `commit` per check, and only after steps 1-6.
- **S4.** What a store must do, in full. `commit` records the key, consumes the nonce if one is given, and
  answers "committed", only if the key was absent and the nonce, if given, was live. Otherwise it changes nothing
  and answers "present". Two keys are the same only if all five strings are equal, exactly: letter case, Unicode
  normalisation form, a trailing space and length all distinguish. An entry is kept at least until `keepUntil`.
  The answers are those two strings and nothing else.
- **S5.** `checkStore(store, { addNonce?, setTime? })`, in a testing entry point (`@ascription/sdk/testing`,
  `ascription.testing`), runs the checks of `suite/store-checks.json` on a caller's own store and returns
  `{ checks, limits }`: `checks` holds, in that file's order, one `{ id, outcome, detail }` per check, with
  `outcome` one of "pass", "fail", "skipped"; `limits` is the sentence of S6. The shape is the same in both
  languages.
  `addNonce(nonce)` makes a nonce live in the caller's store and `setTime(seconds)` sets the clock that store
  reads; a check that needs one the caller did not give is "skipped", never "pass". A store that throws or
  raises, or answers anything but the two strings, fails that check; nothing a store does escapes `checkStore` as
  an exception; a helper that throws or raises fails the check that called it. It is meant for a test database:
  every replay key and nonce it writes starts with `SYNTHETIC-`, and it removes nothing. Python has two store
  protocols and so two functions, as for the verifier: `check_store` for a `Store` ("together" is 32 threads
  released at once) and `check_store_async` for an `AsyncStore` (32 tasks gathered), with one list of checks
  behind both and the same answers. A store of the other kind fails every check, with a detail that names the
  other function; it is never taken for a pass. The results file's `store` section comes from `check_store`.
  `checkStore` sets no time limit: a store that hangs makes it hang, and the documentation says so.
- **S6.** The result's `limits` says what the checks cannot show, in these words: "These checks can show a fault. Passing them does
  not prove that a store is atomic across processes or machines, or that it keeps its entries after a restart."

## Provider (`issueAgentToken`)

- **O1.** Inputs: `signer`, `issuer`, `kid`, `agentPublicJwk`, `ascriptionDomain` (**required, no default**),
  `agentId` (optional), `lifetimeSeconds` (default 3600, at most 86400), `now` (optional, C10).
  `ascriptionDomain` is written as the mark. It has no default because N18 makes the mark the provider's "own
  decision for that agent": a default would write a yes that nobody decided, and for a platform the wrong domain
  in silence. Left out, it is wrong use like any required argument; given and not a string in the form A.3 gives
  for a host, it is refused with `input.ascription-domain`. A name whose last label is `invalid`, `test` or
  `localhost` is in that form and is allowed: it is usable where pins are held. The documentation states N18's
  duties, none of which the SDK can check: the mark is written only at the request of the party that proved
  control of the domain to the provider, never from a value an agent or a tenant supplies; one agent identifier is
  never marked for two domains, so a renewal with `agentId` passes the same domain as before; marking stops when
  the arrangement ends.
  An `exp` above 2^53 - 1, the clock's reading plus the lifetime, is refused with `input.lifetime`, as in
  `createAct` and for the same reason (C13). Case
  `issue-token-exp-past-2-to-the-53-minus-1`. For tests only: `jti` may be injected, as in C1. `cnf` is `{"jwk": ...}` with
  the agent key's members in O4's order, whatever the caller's (O2 leaves only the type's own members, so no `kid`;
  every valid token in the vectors has this order, checked). Without `agentId` a new identifier is made: `local` is 128 random bits as 22 base64url
  characters and `sub` is `aauth:<local>@<host of issuer>`. With `agentId`, an agent's existing identifier, that
  string is `sub`, so that a renewed token keeps the agent's identifier; the result returns the identifier used.
  The result's two members are `agentToken` and `agentId` (Python: `agent_token`, `agent_id`), the names
  `createAct` and this function take them by.
  No `ps`.
  Header `alg`, `typ`, `kid`; payload `iss`, `dwk`, `sub`, `cnf`, the mark, `jti`, `iat`, `exp`, as in A.1.
- **O2.** It refuses: an `issuer` that A.3 would refuse; an `agentId` that step 3 would refuse for that issuer; an agent key equal to the signer's own key (N6); an agent
  key with `d` or `priv` or without `alg`; an `alg` that is not an Appendix B row; an agent key with any member
  other than its type's own (`input.agent-key`): `kty`, `crv`, `x`, `alg` for `OKP`; those and `y` for `EC`; `kty`,
  `alg`, `pub` for `AKP`. The token travels with every act, and a `kid` or any other member in `cnf.jwk` could
  carry a user's name (N4). Every valid token in the vectors has exactly these members (checked).
  Verifying does not refuse such a member: A.3 says that no other member of either key is read.
- **O3.** `makeKeyFile({ issuer, jwksUri, keys })`, in the provider entry point, returns the two texts a provider
  publishes: `metadata`, to serve at `{issuer}/.well-known/aauth-agent.json`, and `keySet`, to serve at `jwksUri`.
  `keys` is a list (in Python any sequence that is not a string) of public keys as JWKs, each with `alg` and `kid`, as `pinnedKeys` takes them. The function is
  pure: it writes no file and opens no connection. Hosting is the provider's.
- **O4.** Writing, as C5: `metadata` is `{"issuer":...,"jwks_uri":...}` with those two members only (A.1); `keySet`
  is `{"keys":[...]}` in the given order, each key with its members in this order whatever the caller's: `kty`,
  `crv`, `x`, `y` (those its type has), `alg`, `kid`; for `AKP`: `kty`, `alg`, `pub`, `kid`.
- **O5.** It refuses: an `issuer` that A.3 would refuse (`input.issuer`); a `jwksUri` outside SP12's form
  (`input.jwks-uri`); and with `input.keys`: `keys` that is not a list; a key that is not an object of strings; a
  key with a member other than its type's own (O2), `alg` and `kid`, so `d`, `priv` and `use` among them; a key
  without `alg`, or with one that is not an Appendix B row; a key that does not fit its `alg` or fails its row's
  checks (K5 for Ed25519, K7 for ES256, the size for ML-DSA, for which no ML-DSA code is needed); a `kid` that is missing or
  empty; two keys with the same `kid` and `alg`, which would make every token that names them invalid (A.3). An
  empty list is allowed: it withdraws every key.
- **O7.** `makeAscriptionFile({ domain, types })`, in the domain entry point (G6), returns `{ file }`: the text an
  ascription domain serves at `https://<domain>/.well-known/ascription.json` (N19). `types` is a list of entries
  `{ type, provider? }`; an entry without `provider` names the domain itself and is written without it. Written as
  C5 writes JSON: `{"domain":...,"types":[{"type":...,"provider":...}]}`, entries in the given order, `type`
  before `provider`. Pure: no file is written and no connection opened. It refuses: a `domain` that is not a
  string in the form A.3 gives for a host (`input.domain`); and with `input.types`: `types` that is not a list, an
  entry that is not an object, a `type` that is not `aauth-1.0-draft-00` (the function writes only types of A.5), a
  `provider` that is given and is not a string in that form, and any other member, since the file holds no path,
  URL or key. An empty list is allowed: it accepts none. The documentation carries the specification's sentence
  that the file is unsigned and as critical as a key file (S section 6). No SDK reads this file (W5).
- **O6.** The documentation says: removing a key from the file withdraws it only for relying parties that fetch
  the file, and only once their cached copy is too old (N7); one that pinned the key never sees its removal
  (S:272). Verifying by fetching this file is not in v1 (K1).

## Suite

- **T1.** The vectors are read where they are, by the path and sha256 in `suite/manifest.json`. A hash that differs
  stops the run. No copy.
- **T2.** Each SDK's tests write one results file in the form `suite/compare.py` documents.
- **T3.** Pass means: the same verdict, tier and record on every vector, and the two SDKs equal to each other,
  step included. Never "on every input". The statement names the pinned library versions.
- **T4.** Three cases are outside conformance (valid only under an SLH-DSA opt-in) and are not judged. Skipped in
  v1 and reported as skipped: 47 key sets as text, 195 addresses.
- **T16.** Check cases that need a document. (Counts are those of v3.7.0.) A reference case whose `expect.fetches` is not empty, or that has
  `cachedDocuments`, gets its verdict from a fetched or cached document; 62 of the 494 are such (the manifest
  counts them; the comparer lists them by this test, not by a list of names). Nothing is fetched (K1), so their
  expected verdict is **not compared and they are reported as skipped**, by number. Each SDK still runs every one
  of them, with the case's pins and with its `documents` and `cachedDocuments` ignored, and reports the result
  under `check` like any other. The comparer asks one thing of it: **invalid**. With nothing fetched there is
  nothing that could make such an act valid, the 20 the reference accepts included; one found valid is a failure,
  not a skipped case. The two SDKs must also agree on step and code there. A case that only has `documents`, with
  no fetch expected and nothing cached (five of them), is decided offline and is compared as usual.
- **T5.** Ed25519: both SDKs refuse all eight small-order keys and each of the six non-canonical forms, as an
  agent key and as a provider key, and refuse a point that does not decode, at the same step (K8).
- **T6.** The cases for a failing store, clock and evaluator and for two faults in one
  bundle (in `suite/sdk-cases.json`, T12) and for configuration errors (`suite/config-cases.json`, T13).
  `suite/TEST-PROOF-FORMAT.md` describes the vectors' test-only proof format in words, so that an SDK's tests can
  write its evaluator without the reference's code.
- **T8.** `suite/create-cases.json` holds the cases for `issueAgentToken`, `createAct` and `attachProofs`, reported
  and `makeKeyFile`, reported under `created`. Ed25519 signatures are deterministic, so there both SDKs give the
  same bytes; three cases must reproduce the reference's own token, bundle and key file byte for byte. A case
  marked `"deterministic": false` (ES256, ML-DSA) is compared on its header and payload bytes only. A case marked
  `"experimental": true` (ML-DSA, K6) may answer `signer.alg-unavailable`; that is reported as skipped.
- **T7.** `suite/sdk-cases.json` holds the suite's own cases, as recipes on reference cases. Each SDK's tests build
  them and report them under `own` in the results file. They are never mixed into the reference vectors.
- **T9.** `suite/ed25519-crafted.json` (written by `suite/crafted.py`) holds twelve Ed25519 signatures crafted
  with the key, and a control. Each SDK reports its verdicts under `crafted`. The comparer prints them side by
  side with what either equation of RFC 8032 answers. They are never a pass or a fail: Appendix B allows either
  equation, and the specification discloses that verifiers can split here. A difference between the two SDKs on
  one of these is a fact about the pinned libraries, stated in each SDK's documentation; it is not aligned by
  code of our own (G3).
- **T10.** Cross-checking. Given the other SDK's results file, each SDK verifies every bundle the other reported
  under `created` for a case that has `verify`, with the settings of the reference case that `verify.as` names and
  a new store, and writes a second file: `{ "sdk", "of_sha256": <sha256 of the file it read>, "cross": { "<case
  id>": <result as under "check"> } }`. Pass means: valid, with the agent, provider, ascription domain and type of the case, and an
  `act_digest` that is the SHA-256 of the signing input the other SDK wrote. This is how ES256 and ML-DSA
  bundles, whose signatures differ from run to run, are covered.
- **T11.** `suite/store-checks.json` holds the checks of `checkStore` (S5) and a list of faulty stores, each
  described by what it does; three of them fail on one of the five strings only (one ignores the
  provider, one the type, one joins only the last two), so that every check of every string has a store that
  only it catches. Each SDK builds those stores in its tests, runs `checkStore` on each, and reports
  under `store`: `{ "<store id>": { "failed": [check ids], "skipped": [check ids] } }`, in the file's order.
- **T12.** `suite/sdk-cases.json` also holds: `sdk-order-*` (V9), `sdk-store-*` (R5, S2, S3), `sdk-clock-*` (V5)
  and `sdk-evaluator-*` (E1-E6); `sdk-token-aud-*`, `sdk-*-header-*`, `sdk-provider-key-*` and
  `sdk-token-iat-*-binary64-sum`; and `sdk-provider-domain-*` (V8), `sdk-ascription-*`, `sdk-mark-*`,
  `sdk-policy-*` and `sdk-evaluator-issued-for-access-*`. A case whose `expect` has `replayKey` is answered with the
  five strings that `commit` was given (S2): no verdict shows a wrong string there, so the suite asks for them. Their recipe members `relyingParty`, `pinnedKeys`,
  `ascriptionPins`, `clock`, `store`, `evaluators`, `header` and `r` are described in that file. Where a reference vector and a case of ours test the same thing, both
  stay: ours also fix the code. A valid result carries `notes`, the number of notes; a case whose `expect`
  has `calls` is answered with the number of calls the verifier made to `nonceIsLive` and to `commit` during that
  check, which is how the suite shows that nothing is asked of the store before its step.
- **T13.** `suite/config-cases.json` holds configuration cases, reported under `config`: each builds a verifier and
  reports the error's code, or that it was built. `keys` that do not come from `pinnedKeys` are `config.keys`; a
  `recipient` that is not a recipient is `config.recipient`; `config.options` is for an unknown option and for
  `now`. A required argument left out, and an unknown option, have no shared case (G8).
- **T17.** A runner knows every member of a reference case and stops on one it does not know, so that a new member
  is never silently ignored. `noncesIssuedForOtherUses` (v3.7.0) lists values the relying party issued for something
  other than acts: a runner **never** loads them into the store as nonces; only `issuedNonces` are loaded.
- **T14.** `guide/GUIDE.md` is one guide for both SDKs (the provider is its own ascription domain,
  `operator.example`, and the relying party pins it twice): set up keys, send, check, then the application's own
  permissions (one general sentence; no example of a permission design). Its first screen carries the draft
  warning word for word ("DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules
  may change without notice.") and says that a bundle made now may stop verifying when a name changes. Every code line in it runs in a test, in both languages: the file's last section says how.
  The text is one for both; each SDK supplies the blocks of its language and keeps the test that runs them from
  this file, read in place. `suite/guide_check.py` checks the file's form. Its examples use keys from published
  labels only (G4), and no block generates a key.
- **T15.** `suite/ed25519-decodes.json` (written by `suite/decodes.py`, checked with `--check`) holds the 32-byte
  strings of K8's check: 58 chosen ones (every `y` from p to 2^255 - 1; `y` = 0, 1, 2, p - 1, p - 2, (p - 1)/2;
  each with both sign bits; the eight points of small order) and 100,000 made by SHA-256 from a published prefix
  and a counter. Each SDK answers, under `decodes` in its results file, one character per line: `1` if the string
  decodes as an Ed25519 public key by RFC 8032 section 5.1.3, `0` if not. The file holds no answers and the suite
  no decoding of its own: the comparer checks the form, and that the two SDKs agree on every line. One SDK alone is
  therefore not judged on its answers. Each SDK checks `sha256_of_all_lines` before it answers. An SDK's everyday
  tests may answer the 58 chosen lines only; the results file it hands in always has every line.
