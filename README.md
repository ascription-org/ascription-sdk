# Ascription SDK

**DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without
notice.** Do not rely on a verdict of this software for money, access or legal effect.

Code that creates, signs and checks Ascription acts, in TypeScript and in Python, to version 3.7.0 of the
Ascription attribution specification (a draft; `SPEC.md`, sha256
`96ef19dece568f7507c3c48ae0e06bc4e1756dceb87c9abfd8eed4d7b9e5443c`). The specification, its reference
verifier and the synthetic test vectors are in [`ascription-org/ascription-spec`](https://github.com/ascription-org/ascription-spec).

## Authors

Wanseob Lim (@wanseob), Simon Seojoon Kim (@seojoonkim).

## What is here

| Path | What |
|---|---|
| `typescript/` | The TypeScript SDK, the npm package `@ascription/sdk`. A pre-release under the tag `draft`; there is no stable version |
| `python/` | The Python SDK. **Not on PyPI**: it is used from this repository |
| `rules/RULES.md` | The behaviour both SDKs share, rule by rule. `rules/SILENT-POINTS.md`: what they do where the specification says nothing |
| `suite/` | The conformance suite: the cases both SDKs must answer alike, and `compare.py`, which judges their results |
| `guide/GUIDE.md` | One guide for both languages: keys, send an act, check it. Every code block in it runs in a test |

The two SDKs must agree on every case: the same verdict and the same record. A difference between them is a fault
here or a question for the specification, never a matter of language.

## What it is, and is not

- **A draft, like the specification.** Nobody outside has examined the specification or this code.
- The test vectors are **synthetic**. Every key comes from a seed printed in a file. The vectors show that this
  code agrees with the reference verifier and with itself; they are **not known-answer tests** from an independent
  source.
- The names inside a message (`ascription-act+jwt`, `signed_act`, `in_reply_to`, `ascription_domain` and the
  others) are names of a draft and may change. None is registered anywhere. A bundle made now may stop verifying.

## Limits to know

- **Nothing is fetched.** The SDKs open no connection. A relying party pins the provider's public keys and which
  provider an ascription domain uses; reading a provider's key file or a domain's file from the network is not
  built. Of the 494 reference cases, 62 need a fetched or cached document: both SDKs run them, must find each one
  invalid, and report them as skipped.
- **Replay protection is in memory only** in the store that comes with the SDKs: it works for one process and
  forgets on restart. A service brings its own store; the SDKs give a test for it.
- **SLH-DSA is off**, and there is no switch that skips verification.
- **ML-DSA is experimental.**
- Where the specification is silent, the SDKs follow `rules/SILENT-POINTS.md`; six points there are provisional.
- **Run so far:** Node 26 and Python 3.14, on macOS on Apple silicon. The packages name Node 22.18 and Python 3.12
  as their lowest versions; the tests here run those as well, and a red run means exactly that.
- Of the faults that were planted in the Python SDK to test the suite, one is not caught by the shared cases alone
  (a policy entry kept by reference); each SDK tests it itself.

## Running the tests

The suite reads the vectors where they are, by path and sha256 (`suite/manifest.json`), and stops if a file
differs. It expects `ascription-org/ascription-spec` beside this repository, in a folder named `ascription-spec`,
at the commit that the manifest names.

    python3 suite/compare.py --selftest          # the judge tests itself
    cd typescript && npm ci --ignore-scripts && npm run gates
    cd python && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/mypy && .venv/bin/pytest

## Reporting a problem

See `SECURITY.md`: an ordinary public issue; there is no private channel.

## Licence

Apache-2.0, see `LICENSE`.
