# Silent points: provisional shared rules

**DRAFT. Not reviewed by any outside cryptographer. Not for production use.**

Where the specification says nothing on a point that an SDK must decide, the two SDKs of this repository decide it
alike, by the rule in this file. Each rule marked provisional holds until the specification answers, and a later
version may change it. Nothing here is part of the specification.

Most of these points have since been settled by the specification's text. The table keeps each point with what the
text now says; a settled point is no longer provisional and its rule is in `RULES.md`. **Still provisional under
version 3.7.0: SP5, SP6, SP11, SP12, SP13 and SP14.** SP12's form for the `jwks_uri` that `makeKeyFile` writes is
narrower than the form the specification gives a key set's URL (it requires a path and allows no query), and
stays so, on the writing side only.

"Looser" means that the reference verifier accepted what a strict reader refuses. The column "The reference" shows
what the reference verifier did when the point was first written down, before the text settled it; its file and
line numbers are those of that earlier state. The checked role is called the provider; this file keeps the word
"operator" where it quotes what was written before.

**Settled by the text:** SP1 (A.2: a base64url value is the one unpadded encoding of its bytes; digests are compared
as strings; in a pinned key with an Appendix B `alg` another spelling is a configuration error, rule K2). SP2 (N16
gives this form, compared as a string). SP3 (A.2: `iat`, `exp` and the token's `nbf` are compared as binary64
numbers, and the sums and differences are binary64 too: `now` plus the skew is added as binary64). SP4 (A.3: the
token's `nbf`; an act's `nbf` is not checked; no other claim of the token is read, except `aud`, which is new:
rule V9; no other member of a key is read). SP7 (A.2: no duplicate names at any depth, compared after unescaping).
SP8 (A.2: a byte order mark makes it invalid). SP9 (§4: an operator pinned with an empty list has no keys). SP10
(§4: the outermost value is level 0, a value at a level above 32 is invalid).

| Id | Point | The reference | Looser? | Provisional rule for both SDKs |
|---|---|---|---|---|
| SP1 | base64url with non-zero unused bits (`QR` for `QQ`) | accepts (`src/base64url.ts`) | yes | **Refuse**, in a JWS segment, a JWK value and a digest. Digests are matched as text.  |
| SP2 | The grammar of a group identifier (S:115-118) | Node's URL parser (`src/verify.ts:134-143`) | yes | **Refuse outside this form:** `https://`, a host as A.3 defines one, no port, then `/` and one or more of `A-Za-z0-9-._~/`, with no segment equal to `.` or `..`. One in another form is not counted among the recipient's identifiers; it is not a configuration error. The form is this suite's, not the specification's. |
| SP3 | Fractional `iat` and `exp` in the lifetime and expiry checks | binary64 arithmetic (`src/verify.ts:253`, `:281`) | yes, by under a microsecond | **Follow the reference:** convert to binary64, round to nearest, and compare as doubles. |
| SP4 | `nbf`; an agent token without `jti`; JWK `use` and `key_ops` | no check of any of them (searched, not read in full) | yes | **In the agent token, `nbf` if present must be a number and at most now plus the skew; otherwise the token is invalid (step 2).** The reading: A.3 verifies per the pinned draft, which verifies per RFC 7519. This differs from the reference by decision; the cases are `sdk-token-nbf-*` in `suite/sdk-cases.json`, not the shared vectors. **No other check is added:** an act's `nbf` is an application claim; a token without `jti`, and `use` and `key_ops`, are not checked. |
| SP5 | When proof evaluators run | after steps 1-6, before the commit (`src/verify.ts:343`) | no | **Follow the reference.** Evaluators therefore also see acts that step 7 then refuses as replays. |
| SP6 | An evaluator that fails | the act stays valid, the proof does not count, and a note is kept outside the record (`src/proofs.ts`, `countProofs`) | no | The proof does not count and is named in `notes`. An answer that is not well formed is a failure too. The other proofs are still evaluated. |
| SP7 | Duplicate member names below the top level | refused at any depth (`src/strict_json.ts:93`) | no | **Refuse.** |
| SP8 | A byte order mark before a bundle, header or payload | refused (`src/base64url.ts:20`) | no | **Refuse.** |
| SP9 | An empty list of pinned keys for an operator | NOT CHECKED | | No keys, so the token is invalid. Nothing is fetched. |
| SP10 | How the 32 levels of nesting are counted | the outermost value is at depth 0 and any value, of any kind, at a depth above 32 is refused (`src/strict_json.ts:77`, `:154`) | no | **Follow the reference**, exactly as in that column: an empty object or array at depth 32 passes, and anything inside it is refused. Counted separately in the bundle, each header, each payload and each pinned key. The shared vectors `pinned-unselected-nested-32-deep` (accepted) and `-33-deep` (refused) fix this. |
| SP11 | The form of the recipient's own origin | takes the caller's string as given (`src/verify.ts:181`) | yes | **Refused at configuration outside this form:** `https://`, then a host of one or more dot-separated labels of lowercase `a-z`, `0-9` and `-`, each of 1 to 63 characters and not starting or ending with `-`, then optionally `:` and a port of 1 to 5 digits with no leading zero, at most 65535 and not 443. Nothing follows. One-label hosts and IPv4 addresses fit; an IPv6 literal does not, in v1. No URL parser. The form is this suite's (a browser's origin); every origin in the vectors fits it (checked). |
| SP12 | What `jwks_uri` may be, in the key file an operator writes | NOT CHECKED; reading it belongs to N9, which is provisional | | **`makeKeyFile` writes one only in SP2's form:** `https://`, a host as A.3 defines one, no port, then `/` and one or more of `A-Za-z0-9-._~/`, with no segment equal to `.` or `..`; no query, no fragment. The host may differ from the issuer's (S:263). Narrow on purpose, on the writing side only: an operator who needs another form writes the file by hand. It follows N9 when N9 is settled. The reference's own key file fits it (checked). |

| SP13 | In a key that a proof's evaluator reports, a `kty`, `crv` or (for `AKP`) `alg` that is present and not a string | not looked at | | **It gives no type, or no parameter set:** the proof does not count under such a `verifiedUnderKey`, and such a `namedKey` names no key. A string the SDK does not know names another type or set. N11 has "gives no key type" and "names another key type" and does not say which this is; both SDKs read it this way, the stricter one. |
| SP14 | In such a key, a `kty` or parameter set that differs from the act key's only in letter case (`okp` for `OKP`) | not looked at | | **Compared as an exact string, as everything is (V8): it names another type or set.** So under a `verifiedUnderKey` written `okp` the proof counts, even beside the act key's own `x`, and a `namedKey` written so is not the act key. This is what N11's words give ("names another key type"); it is kept as it is, fixed by two cases. A relying party's evaluator reports the key it bound to the user by its own means (N10), so an agent does not choose this spelling. |

**Settled by the text, and never a provisional rule:** other header members are ignored and never used to find a key,
and `b64` makes a header invalid (A.2); an act's times are not compared with its token's (step 5).

**Read from the text:** a pinned key with an Appendix B `alg` whose member is absent, not a string, or of the wrong
length is accepted when pinned and fails when a token selects it, since A.2 makes only a respelled string a
configuration error (rule K2); and A.2 states the bound on nesting for "the bundle, a header or a payload" while the
vectors apply it to a pinned key too (V6).

**Still open:** when evaluators run (SP5). The rule stands until the specification answers; each SDK builds it
behind one marked function, so that it changes in one place.
