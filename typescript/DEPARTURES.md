# Where this SDK departs from the reference verifier

This SDK started as a copy of the reference verifier in `ascription-org/ascription-spec`; `COPIED.md` says which files.
This file lists every place where it behaves or is built differently from the reference verifier for the specification,
version 3.7.0. Rule ids are those of the conformance suite (`rules/RULES.md`, `rules/SILENT-POINTS.md`).

## Different verdicts

| Id | Here | The reference | Code |
|---|---|---|---|
| E4 | the header alone makes a string an act or a token, never a proof | the whole string must parse, so one with a broken payload is offered to an evaluator | `proofs.ts`, `isActOrAgentToken` |
| V5 | the clock must give whole seconds, or the check is invalid | any finite number is used | `verify.ts`, `verify` |
| SP11, P4 | the recipient's own `origin` and `agentId` must have a fixed form, or the configuration is refused | taken as given | `verifier.ts`, `readRecipient` |
| P3, H4 | no code for SLH-DSA; a policy that names an algorithm without code is refused when the verifier is built | SLH-DSA is an opt-in experiment; other names are ignored | `algorithms.ts`, `verifier.ts` |
| K1, W5 | nothing is fetched: a provider without pinned keys has no keys, and an ascription domain without a pin is refused | the key file and the domain's file are fetched or read from a cache; 62 vectors, of which 20 are valid there and none here |
| E3 | an evaluator that leaves out `issuedForAccess` establishes nothing | left out means it is no such credential |
| K6 | ML-DSA where the runtime has none: the optional entry point, or the name is not accepted | needs the runtime's | `algorithms.ts`, `canVerify` |

## Same verdict, another step or code

| Id | Here | The reference |
|---|---|---|
| R5 | `crit` or `b64` in the token's header: `step1.token-header` (2 vectors) | `step2.token-header` |
| R5 | the form of the proofs claim: `step1.proofs-claim` (7 vectors) | `step6.claim-type` |
| R5 | a store that fails, the nonce read included, or answers outside its contract: step 7, `unavailable.store` | `step5.store-error`, `step7.store-error` |
| R5 | a clock that fails: step 1, `unavailable.clock` | `clock.error` |
| R6 | the token's `nbf` is not a number: `step2.nbf`; the bounds: `step1.bundle-size`, `step1.proofs-count` | `step2.nbf-type`; `step1.bundle-too-large`, `step1.too-many-proofs` |
| R6 | the token's signature does not verify: `step2.token-signature`; the selected provider key fails its row's checks: `step2.token-key` | `step2.token-equation-failed`; `step2.token-invalid` |
| R5 | a token whose `sub` is missing or not a string: `step3.iss-sub` | `step2.sub` |
| K7 | an ES256 key that is not a point of P-256: `step2.cnf-key`, `step2.token-key` | the key is imported only to verify, so `step4.signature`, `step2.token-equation-failed` |
| V9 | the nonce read waits until both signatures have verified, so that only a signed act makes the store be asked | in step 5's place, before any key is used |
| V9 | an `R` that is no point of the curve: `step4.signature`, `step2.token-signature` | `step4.signature-form`, `step2.token-signature-form` |
| P3 | 13 vectors whose policy names an algorithm without code: refused as configuration | steps 1, 2 and 4 |

## Built differently, no verdict changed

- E1: an evaluator is not told the skew; the comparison is made here. The reference puts it in the context.
- E5: the specification does not speak of an evaluator that fails; here, as in the reference, the proof does not count.
- K5: Appendix B's named Ed25519 checks are comparisons on bytes of our own, against constants tested with the
  conformance suite's computed file; the library's decoding still runs after them. The reference asks the library.
- G8: every options object is read once into a snapshot, whatever kind of object carries a setting; an unknown name is
  refused wherever it is found, and data that JSON would lose in silence is refused.
- G8: a member of `Object.prototype` is never a setting or a fact. Both are read from the caller's object and its
  classes only, and the policy, the recipient, the dependencies, the facts and the commit request are carried in
  objects without a prototype.
- S1: `addNonce(nonce)` and `issueNonce()`; the reference's `issueNonce(nonce)` is the first of these.
- S2: the store answers `committed` or `present`; any other answer is a failed store. `keepUntil` is whole seconds.
  The store is not told the time: `OneProcessMemoryStore` has a clock of its own.
- V7: an evaluator that answers something that is not facts, or facts that throw when read, is a failed evaluator;
  every fact is read once. In the reference such an answer can escape as an exception.
- What evaluators and the caller see of the payload is frozen.
- G5: the wire names are not a setting. K1: `pinnedKeys` returns an opaque value; no other key source is accepted.
  The one refresh of N7 is still in the inner check for keys, as copied, but no source here can refresh. The refresh of
  the ascription domain's file was not taken over: pins are never refreshed.
- W1: `pinnedAscriptions` returns an opaque value and is required; the inner check holds the pins as a map.
- Web APIs only: no `node:` import and no `Buffer`. Digests are async.
- Step 2's offline part and step 3's identifier check are functions of their own, so that `createAct` and
  `issueAgentToken` use the same code.
- New here, with no counterpart in the reference: creating (`createAct`, `attachProofs`, `issueAgentToken`,
  `makeKeyFile`, `makeAscriptionFile`) and `checkStore`.
- SP5: evaluators run before the commit, as in the reference, behind one marked function in `verify.ts`.
- Not copied: key fetching, key-set reading, the reader of the ascription domain's file, the document cache, the refused-address list, the vectors and their generators.
