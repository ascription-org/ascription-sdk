// Appendix B: the accepted signature algorithms and their acceptance checks.
//
// Only the rows below are accepted; anything else is refused. The checks apply to acts (step 4) and to
// agent tokens (A.3). The ML-DSA rows are EXPERIMENTAL here. Hybrid acts are unsupported.
//
// SLH-DSA is not a row of Appendix B yet (pending registration), and this SDK has no code for it (rule P3). Stateful hash-based schemes (LMS/HSS, XMSS) stay excluded.

import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { decodeBase64url } from "./base64url.ts";
import type { CompactJws } from "./jws.ts";
import type { JsonObject } from "./strict_json.ts";

/**
 * The rows of Appendix B (specification v3.7.0): `Ed25519` MUST support; `ES256` and the three ML-DSA rows
 * SHOULD support. Accepted when the policy names no algorithms. Nothing else is implemented.
 */
export const APPENDIX_B_ALGS = ["Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type Alg = (typeof APPENDIX_B_ALGS)[number];

export function isImplementedAlg(a: unknown): a is Alg {
  return typeof a === "string" && (APPENDIX_B_ALGS as readonly string[]).includes(a);
}

/** A public key that passed its row's key checks. */
export type CheckedKey =
  | { readonly alg: "Ed25519"; readonly a: Uint8Array }
  | { readonly alg: "ES256"; readonly x: string; readonly y: string }
  | { readonly alg: MlDsaAlg; readonly pub: string };

export type MlDsaAlg = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

/**
 * ML-DSA verification for a runtime whose WebCrypto has none. `verify` is pure ML-DSA with the empty context
 * (RFC 9964). Only the export of `@ascription/sdk/ml-dsa` is accepted; it is used only when the runtime has none.
 */
export interface MlDsaVerifier {
  verify(alg: MlDsaAlg, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean | Promise<boolean>;
}

const OWN_ML_DSA = new WeakSet<object>();

/** For `ml_dsa.ts` only: marks the SDK's own implementation. Not exported by the package. */
export function ownMlDsa(implementation: MlDsaVerifier): MlDsaVerifier {
  const own = Object.freeze({ ...implementation });
  OWN_ML_DSA.add(own);
  return own;
}

/**
 * K6: whether `mlDsa` is left out or is the export of the SDK's own entry point, by identity. A caller's own
 * implementation is refused: one that always says yes would switch verification off.
 */
export function isOwnMlDsa(mlDsa: unknown): mlDsa is MlDsaVerifier | undefined {
  return mlDsa === undefined || (typeof mlDsa === "object" && mlDsa !== null && OWN_ML_DSA.has(mlDsa));
}

const probes = new Map<MlDsaAlg, Promise<boolean>>();

/** Whether this runtime's WebCrypto has the row. Asked once: an unknown name is refused before the key is looked at. */
function runtimeHas(alg: MlDsaAlg): Promise<boolean> {
  let probe = probes.get(alg);
  if (probe === undefined) {
    probe = crypto.subtle.importKey("jwk", { kty: "AKP", alg, pub: "AA" } as JsonWebKey, { name: alg }, false, ["verify"]).then(
      () => true,
      (e: unknown) => (e as { name?: unknown } | null)?.name !== "NotSupportedError",
    );
    probes.set(alg, probe);
  }
  return probe;
}

/** K6: whether a signature under `alg` can be checked here at all. */
export async function canVerify(alg: Alg, mlDsa?: MlDsaVerifier): Promise<boolean> {
  return !isMlDsa(alg) || mlDsa !== undefined || (await runtimeHas(alg));
}

// RFC 9964 lines 197-205 (FIPS 204 table 2): sizes in bytes.
const ML_DSA_SIZES: Readonly<Record<MlDsaAlg, { readonly pub: number; readonly sig: number }>> = {
  "ML-DSA-44": { pub: 1312, sig: 2420 },
  "ML-DSA-65": { pub: 1952, sig: 3309 },
  "ML-DSA-87": { pub: 2592, sig: 4627 },
};

function isMlDsa(alg: Alg): alg is MlDsaAlg {
  return Object.hasOwn(ML_DSA_SIZES, alg);
}

export type KeyCheck = { ok: true; key: CheckedKey } | { ok: false; why: string };

// The order of the prime-order subgroup of edwards25519 (RFC 8032 section 5.1).
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function littleEndianToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

// ---- Appendix B's named checks on an encoded point, as comparisons on public bytes (rules G3, K5) ----

/** The eight points of small order, canonically encoded. From the conformance suite's computed file, and tested against it. */
export const SMALL_ORDER_POINTS: readonly string[] = Object.freeze([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);

const hexOf = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

/** RFC 8032 section 5.1.3 steps 1 and 4: y < p, and not x = 0 (that is, y = 1 or y = p - 1) with the sign bit set. */
export function isCanonicalEncoding(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const low = bytes[0]!;
  const top = bytes[31]! & 0x7f;
  const signed = (bytes[31]! & 0x80) !== 0;
  const middle = bytes.subarray(1, 31);
  // p = 2^255 - 19 is ed, thirty times ff, 7f: every y >= p has those upper bytes.
  const highest = top === 0x7f && middle.every((b) => b === 0xff);
  if (highest && low >= 0xed) return false;
  const isOne = low === 1 && top === 0 && middle.every((b) => b === 0);
  const isMinusOne = highest && low === 0xec;
  return !(signed && (isOne || isMinusOne));
}

export function isSmallOrderPoint(bytes: Uint8Array): boolean {
  return SMALL_ORDER_POINTS.includes(hexOf(bytes));
}

/** The library's own RFC 8032 section 5.1.3 decoding, strict: refuses y >= p, a missing square root, and x = 0 with sign bit 1. */
export function decodes(bytes: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(bytes, false);
    return true;
  } catch {
    return false;
  }
}

/** The library's own check, on the uncompressed encoding (SEC 1 section 2.3.4). */
function isP256Point(x: Uint8Array, y: Uint8Array): boolean {
  try {
    p256.Point.fromBytes(new Uint8Array([0x04, ...x, ...y])).assertValidity();
    return true;
  } catch {
    return false;
  }
}

/**
 * The key checks of a row. `jwk` is the key as it appears in the token's `cnf.jwk` or in the provider's key set.
 * `alg` is the algorithm the caller expects; the key's own `alg` member must be present and equal (L:2254).
 */
export function checkPublicJwk(jwk: JsonObject, alg: Alg): KeyCheck {
  const keyAlg = jwk.get("alg");
  if (typeof keyAlg !== "string") return { ok: false, why: "key has no alg" };
  if (keyAlg !== alg) return { ok: false, why: "key alg differs" };
  const kty = jwk.get("kty");
  const crv = jwk.get("crv");
  if (alg === "Ed25519") {
    if (kty !== "OKP" || crv !== "Ed25519") return { ok: false, why: "kty or crv does not match alg" };
    const x = jwk.get("x");
    const a = typeof x === "string" ? decodeBase64url(x) : null;
    if (a === null || a.length !== 32) return { ok: false, why: "x is not 32 bytes of base64url" };
    if (!isCanonicalEncoding(a)) return { ok: false, why: "A is not canonically encoded" };
    if (isSmallOrderPoint(a)) return { ok: false, why: "A is of small order" };
    if (!decodes(a)) return { ok: false, why: "A does not decode" };
    return { ok: true, key: { alg, a } };
  }
  if (isMlDsa(alg)) {
    // Appendix B: `kty` `AKP`; the public key has the size of its parameter set.
    if (kty !== "AKP") return { ok: false, why: "kty does not match alg" };
    const pub = jwk.get("pub");
    const bytes = typeof pub === "string" ? decodeBase64url(pub) : null;
    if (bytes === null || bytes.length !== ML_DSA_SIZES[alg].pub) return { ok: false, why: "pub has the wrong size" };
    return { ok: true, key: { alg, pub: pub as string } };
  }
  // ES256
  if (kty !== "EC" || crv !== "P-256") return { ok: false, why: "kty or crv does not match alg" };
  const x = jwk.get("x");
  const y = jwk.get("y");
  if (typeof x !== "string" || typeof y !== "string") return { ok: false, why: "x or y missing" };
  const xb = decodeBase64url(x);
  const yb = decodeBase64url(y);
  if (xb === null || yb === null || xb.length !== 32 || yb.length !== 32) {
    return { ok: false, why: "x or y is not 32 bytes of base64url" };
  }
  // K7: a pair that is not a point of P-256 is not a key. The reference finds out only when it verifies.
  if (!isP256Point(xb, yb)) return { ok: false, why: "x and y are not a point of P-256" };
  return { ok: true, key: { alg, x, y } };
}

/** The answer to "is this key the act key?" (N11, N10). */
export type KeyComparison = "same" | "differs" | "not-shown-to-differ";

/** The members a row of Appendix B reads in a key of that type and parameter set, with their sizes in bytes. */
function membersOf(kty: string, set: string): ReadonlyArray<readonly [name: string, size: number]> | null {
  if (kty === "OKP" && set === "Ed25519") return [["x", 32]];
  if (kty === "EC" && set === "P-256") return [["x", 32], ["y", 32]];
  if (kty === "AKP" && isImplementedAlg(set) && isMlDsa(set)) return [["pub", ML_DSA_SIZES[set].pub]];
  return null;
}

/** A key's type and parameter set: `kty` with `crv`, or for an `AKP` key `kty` with `alg`. */
function typeOf(k: unknown): { readonly kty: string; readonly set: unknown } | null {
  if (typeof k !== "object" || k === null) return null;
  const o = k as Record<string, unknown>;
  const kty = o["kty"];
  if (typeof kty !== "string") return null;
  return { kty, set: kty === "AKP" ? o["alg"] : o["crv"] };
}

/**
 * E6, N11: keys are compared as decoded public key bytes with their parameter set, never as JWK text. `actKey` has
 * passed its row's checks; `key` is anything. This is the one place where two keys are compared.
 *
 * A key of another type, or of the act key's type and another parameter set, differs whether or not it can be
 * decoded. One of the act key's type and set that cannot be decoded (a member absent, not a string, not the one
 * base64url spelling, of the wrong length) is not shown to differ. Nor is one that gives no type or no set; one that
 * is present and not a string gives none (SP13). Names are exact strings (SP14).
 */
export function compareWithActKey(key: unknown, actKey: unknown): KeyComparison {
  const act = typeOf(actKey);
  const members = act !== null && typeof act.set === "string" ? membersOf(act.kty, act.set) : null;
  const other = typeOf(key);
  if (act === null || members === null || other === null) return "not-shown-to-differ";
  if (other.kty !== act.kty) return "differs";
  if (typeof other.set !== "string") return "not-shown-to-differ";
  if (other.set !== act.set) return "differs";
  let same = true;
  for (const [name, size] of members) {
    const [theirs, ours] = [key, actKey].map((k) => {
      const v = (k as Record<string, unknown>)[name];
      return typeof v === "string" ? decodeBase64url(v) : null;
    }) as [Uint8Array | null, Uint8Array | null];
    if (theirs === null || ours === null || theirs.length !== size || ours.length !== size) return "not-shown-to-differ";
    if (!theirs.every((b, i) => b === ours[i])) same = false;
  }
  return same ? "same" : "differs";
}

/** The length of a signature in its JWS form. */
export function signatureLength(alg: Alg): number {
  return isMlDsa(alg) ? ML_DSA_SIZES[alg].sig : 64;
}

export type SigCheck = { ok: true } | { ok: false; why: string };

/**
 * The signature checks that need no key: the length, and for Ed25519 `S` < L and
 * K5's comparisons on `R`. Whether `R` is a point is left to the library, when it verifies (V9).
 * They run before any key is fetched. A signature that fails here cannot be cured by another key, so such a
 * failure never triggers N7's refresh.
 */
export function precheckSignature(jws: CompactJws, alg: Alg): SigCheck {
  if (jws.header.get("alg") !== alg) return { ok: false, why: "header alg differs" };
  const sig = jws.signature;
  if (isMlDsa(alg)) {
    return sig.length === ML_DSA_SIZES[alg].sig ? { ok: true } : { ok: false, why: "signature has the wrong size" };
  }
  if (sig.length !== 64) return { ok: false, why: "signature is not 64 bytes" };
  if (alg === "Ed25519") {
    // RFC 8032 section 5.1.7 step 1: S is an integer in the range 0 <= S < L.
    if (littleEndianToBigInt(sig.subarray(32)) >= L) return { ok: false, why: "S is not below L" };
    const r = sig.subarray(0, 32);
    if (!isCanonicalEncoding(r)) return { ok: false, why: "R is not canonically encoded" };
  }
  return { ok: true };
}

/**
 * The verification equation, over the signing input exactly as received. The caller has run
 * `precheckSignature`. No JOSE library parses the header here: the reader in `jws.ts` is the only parser.
 */
export async function verifyEquation(jws: CompactJws, key: CheckedKey, mlDsa?: MlDsaVerifier): Promise<boolean> {
  if (jws.header.get("alg") !== key.alg) return false;
  try {
    if (key.alg === "Ed25519") {
      // Cofactored: the specification allows either equation. `zip215: false` is passed because the library's default for Ed25519 is
      // true, and that default accepts non-canonical encodings and small-order keys.
      return ed25519.verify(jws.signature, jws.signingInput, key.a, { zip215: false });
    }
    if ("pub" in key) {
      // Pure ML-DSA with the empty context (RFC 9964 lines 216-220): no `context` is passed, and the runtime
      // offers no pre-hash variant under these names. The key is rebuilt from its named members only.
      if (!(await runtimeHas(key.alg))) {
        if (mlDsa === undefined) return false;
        return (await mlDsa.verify(key.alg, decodeBase64url(key.pub)!, new Uint8Array(jws.signingInput), new Uint8Array(jws.signature))) === true;
      }
      const mlKey = await crypto.subtle.importKey("jwk", { kty: "AKP", alg: key.alg, pub: key.pub } as JsonWebKey, { name: key.alg }, false, ["verify"]);
      return await crypto.subtle.verify({ name: key.alg }, mlKey, new Uint8Array(jws.signature), new Uint8Array(jws.signingInput));
    }
    // ES256: the key is rebuilt from its named members only.
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: key.x, y: key.y },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, new Uint8Array(jws.signature), new Uint8Array(jws.signingInput));
  } catch {
    return false;
  }
}

/** Both parts in one call, for callers that hold the key already. */
export async function verifyJwsSignature(jws: CompactJws, key: CheckedKey, mlDsa?: MlDsaVerifier): Promise<SigCheck> {
  const pre = precheckSignature(jws, key.alg);
  if (!pre.ok) return pre;
  return (await verifyEquation(jws, key, mlDsa)) ? { ok: true } : { ok: false, why: "signature does not verify" };
}
