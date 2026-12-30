# The vectors' test-only proof format, in words

**SYNTHETIC and test-only.** The specification defines no proof format. The reference vectors use one of their own
so that the counting rules of section 5 can be exercised. It is not part of the specification, it has had no review,
and it must never be used outside tests. This file describes it so that an SDK's tests can write the evaluator for
it without reading the reference's code (rule T6). It follows the reference verifier's own test support file.

## A proof

A compact JWS whose header has `typ` equal to `synthetic-test-proof+jws`, signed by a synthetic user key. Its
payload is a JSON object with these members:

| Member | Value |
|---|---|
| `issuer`, `user` | strings; together they name the user |
| `kind` | `"standing"` or `"approval"` |
| `agent` | optional: the agent identifier the proof names |
| `agent_key` | optional: the key the proof names, as a JWK |
| `bearer` | optional: `true` marks a proof that any holder could present |
| `access` | optional: `true` marks a credential that was issued for access to a resource (N11) |
| `nbf` | optional: the proof's start, in seconds |
| `exp` | the proof's end, in seconds |
| `actions` | an array of the actions the proof covers |
| `act_digest` | for an approval: the digest of the act it approves |

## What the relying party holds: `proofState`

Each reference case carries `proofState`, with two members:

- `users`: the keys the relying party has bound to users by its own means. A mapping from a user identifier (see
  below) to that user's public JWK.
- `tied`: a list of the user identifiers that the relying party's own state ties to the act being checked. It
  matters for approvals only.

## The evaluator

Given a proof string and the check's context, it answers "not my format" (nothing) if the string is not a compact
JWS that the strict reader accepts, if the header's `typ` is not the one above, or if `issuer` or `user` is not a
string. Otherwise it answers with these facts (rule E2):

| Fact | Value |
|---|---|
| `userId` | the JSON text of the two-element array `[issuer, user]`, written without white space as rule C5 writes JSON. For example `["https://users.example","SYNTHETIC-user-1"]` |
| `verifiedUnderKey` | the key that `proofState.users` holds for that `userId`; left out if it holds none. Only a member of `users` itself counts, never one it inherits |
| `verifiedForUser` | true only if there is such a key, the proof's header `alg` is an Appendix B row the SDK has code for, the key has an `alg` of its own that equals the header's, the key passes that row's key checks as an agent's key would (rules K5, K7, K8), and the proof's signature verifies under it over the proof's bytes as received. Otherwise false |
| `namedAgentId` | `agent`, if it is a string; otherwise left out |
| `namedKey` | `agent_key`, if it is an object; otherwise left out. It is passed on as it is, readable or not |
| `validFrom` | `nbf`, if it is a number; otherwise left out, so a proof whose `nbf` is not a number is treated as one without a start. That is what the reference's test evaluator does, and no more than that: this is a test format |
| `validUntil` | `exp`, if it is a number. If it is not, the proof has no end: the reference reports negative infinity, and leaving the fact out gives the same result (rule E3) |
| `coversAct` | true only if the act's payload has an object `request` and its `action` is one of the entries of `actions`. If `actions` is not an array it covers nothing |
| `kind` | `"approval"` if the payload's `kind` is exactly that; otherwise `"standing"` |
| `approvedActDigest` | for an approval: `act_digest`, if it is a string; otherwise left out |
| `userTiedToActByLocalState` | for an approval: whether `proofState.tied` contains the `userId`; left out for a standing proof |
| `bearer` | true only if the payload's `bearer` is `true`; otherwise false |
| `issuedForAccess` | true only if the payload's `access` is `true`; otherwise false. Always given: rule E3 does not count a proof whose evaluator leaves it out |

The SDK, not this evaluator, then decides whether the proof counts (rule E3). The evaluator does not compare keys,
dates or digests itself.

A delegator's `id` in a reference case's expected record is this `userId`. The join of issuer and user belongs to
this test format; the specification fixes its property (no two pairs give one string), not its encoding.
