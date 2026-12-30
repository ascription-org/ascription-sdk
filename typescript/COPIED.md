# Where this code came from

These files began as copies of the reference verifier in `ascription-org/ascription-spec`, before its first public version, and
both have changed since. The licence is the same, Apache-2.0, and so are the authors. `DEPARTURES.md`, in the repository, says
where the behaviour differs.

- Source: `src/algorithms.ts`, `src/base64url.ts`, `src/header.ts`, `src/jws.ts`, `src/keys.ts`, `src/names.ts`,
  `src/proofs.ts`, `src/store.ts`, `src/strict_json.ts`, `src/verify.ts`.
- Tests and tools, which are in the repository and not in the package: `test/algorithms.test.ts`, `test/jws.test.ts`,
  `test/strict_json.test.ts`, `test/verify.test.ts`, `test/support/synthetic_proof_format.ts`, `tools/synthetic.ts`.
- `LICENSE`.

Later versions of the reference verifier were followed by hand, not as bytes:

- The comparison of two keys (`compareWithActKey`), the check on pinned keys that a row's own member
  is spelled as A.2 asks, `b64` in a header, the token's `aud`, and the tests of the first two.
- The word provider, the form of a domain name and the last labels that are never fetched
  (`src/host.ts`), the order of the checks on `ascription`, the mark, policy and pins, the record's new members, and the
  replay key of five strings.
- The wire names, and the reason for a required nonce that is not a string.

Not copied: the key-file reader, the reader of the ascription domain's file, the document cache, the key-set reader, the
refused-address list (this SDK fetches nothing), and the vectors with their generators (the vectors are read from
`ascription-org/ascription-spec`, by hash).
