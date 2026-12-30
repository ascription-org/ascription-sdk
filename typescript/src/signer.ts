// Signers. The SDK takes a signer, never a key file: it does not generate, store, export or log private keys.

import { checkPublicJwk, isImplementedAlg, canVerify, precheckSignature, signatureLength, verifyEquation, type Alg, type MlDsaVerifier } from "./algorithms.ts";
import { encodeBase64url } from "./base64url.ts";
import { AscriptionError } from "./errors.ts";
import { parseCompactJws } from "./jws.ts";
import { notJsonData } from "./keys.ts";
import { isObject, parseStrictJson, toPlain, type JsonObject } from "./strict_json.ts";

/** A public JWK. Only its public members are ever read or written. */
export type PublicJwk = Readonly<Record<string, unknown>>;

/** Anything that can sign: a CryptoKey (`signerFromCryptoKey`), a key management service, an HSM. */
export interface Signer {
  /** A row of Appendix B. */
  readonly alg: Alg;
  /** The public key, with its `alg` member. */
  readonly publicJwk: PublicJwk;
  /** Signs the bytes as given. For ES256 the answer is `r || s`, 64 bytes, not DER. */
  sign(bytes: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

/** A plain JWK as the strict reader sees it, or null if it is not a JSON object. */
export function readJwk(jwk: unknown): JsonObject | null {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk) || notJsonData(jwk, 0) !== null) return null;
  try {
    const read = parseStrictJson(JSON.stringify(jwk));
    return isObject(read) ? read : null;
  } catch {
    return null;
  }
}

/**
 * The public members of a key that passed its row's checks, and nothing else, in a fixed order.
 * A key with a private member is refused, not trimmed: it should not have been handed over.
 */
export function publicMembers(jwk: unknown, alg: Alg): { ok: true; jwk: Readonly<Record<string, string>> } | { ok: false; why: string } {
  const read = readJwk(jwk);
  if (read === null) return { ok: false, why: "not a JSON object" };
  if (read.has("d") || read.has("priv")) return { ok: false, why: "it has a private member" };
  const check = checkPublicJwk(read, alg);
  if (!check.ok) return { ok: false, why: check.why };
  const names = alg === "Ed25519" ? ["kty", "crv", "x", "alg"] : alg === "ES256" ? ["kty", "crv", "x", "y", "alg"] : ["kty", "alg", "pub"];
  return { ok: true, jwk: Object.freeze(Object.fromEntries(names.map((n) => [n, read.get(n) as string]))) };
}

function algOfCryptoKey(key: CryptoKey): string {
  const { name, namedCurve } = key.algorithm as { name: string; namedCurve?: string };
  if (name === "ECDSA") return namedCurve === "P-256" ? "ES256" : `ECDSA ${String(namedCurve)}`;
  return name;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * A signer over a WebCrypto private key. `publicJwk` is its public key; a missing `alg` member is filled in,
 * because WebCrypto exports a P-256 key without one. The key may be non-extractable, and should be.
 */
export async function signerFromCryptoKey(privateKey: CryptoKey, publicJwk: PublicJwk): Promise<Signer> {
  if (typeof privateKey !== "object" || privateKey === null || privateKey.type !== "private" || !privateKey.usages?.includes("sign")) {
    throw new AscriptionError("signer.key", "the key is not a private CryptoKey with the usage `sign`");
  }
  const alg = algOfCryptoKey(privateKey);
  if (!isImplementedAlg(alg)) throw new AscriptionError("signer.alg", "the key's algorithm is not a row of Appendix B");
  const given = readJwk(publicJwk);
  if (given === null) throw new AscriptionError("signer.key", "the public key was refused: not a plain JSON object");
  if (!given.has("alg")) given.set("alg", alg);
  const pub = publicMembers(toPlain(given), alg);
  if (!pub.ok) throw new AscriptionError("signer.key", `the public key was refused: ${pub.why}`);
  const params = alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: alg };
  return Object.freeze({
    alg,
    publicJwk: pub.jwk,
    sign: async (bytes: Uint8Array) => new Uint8Array(await crypto.subtle.sign(params, privateKey, new Uint8Array(bytes))),
  });
}

export interface CheckedSigner {
  readonly alg: Alg;
  readonly jwk: Readonly<Record<string, string>>;
  readonly signer: Signer;
}

export function checkSigner(signer: unknown): CheckedSigner {
  const s = signer as Signer | null | undefined;
  const no = (): never => {
    throw new AscriptionError("input.options", "a signer has alg, publicJwk and sign");
  };
  if (typeof s !== "object" || s === null) return no();
  const { alg, publicJwk } = s as { alg: unknown; publicJwk: unknown }; // each read once
  if (typeof s.sign !== "function" || alg === undefined || publicJwk === undefined) return no();
  if (!isImplementedAlg(alg)) throw new AscriptionError("signer.alg", "the signer's alg is not a row of Appendix B");
  const pub = publicMembers(publicJwk, alg);
  if (!pub.ok) throw new AscriptionError("signer.key", `the signer's public key was refused: ${pub.why}`);
  return { alg, jwk: pub.jwk, signer: s };
}

const signingInput = (header: string, payload: string): string => [header, payload].map((s) => encodeBase64url(new TextEncoder().encode(s))).join(".");

/** What `signCompact` will return, with zeros for the signature: the same length, before the signer is asked. */
export function unsignedCompact(alg: Alg, header: string, payload: string): string {
  return `${signingInput(header, payload)}.${encodeBase64url(new Uint8Array(signatureLength(alg)))}`;
}

/**
 * C9: signs `header.payload` and checks the signature under the signer's own public key before handing it out, so
 * that a signer whose two halves do not match, or that answers in DER, fails here and not at a stranger's.
 * ML-DSA on a runtime that has none, with no `mlDsa` given, is refused before signing (K6).
 */
export async function signCompact(by: CheckedSigner, header: string, payload: string, mlDsa?: MlDsaVerifier): Promise<string> {
  const input = signingInput(header, payload);
  if (!(await canVerify(by.alg, mlDsa))) {
    throw new AscriptionError("signer.alg-unavailable", `this runtime has no ${by.alg}; pass mlDsa from @ascription/sdk/ml-dsa`);
  }
  let signature: unknown;
  try {
    signature = await by.signer.sign(new TextEncoder().encode(input));
  } catch (cause) {
    throw new AscriptionError("signer.failed", "the signer failed", { cause });
  }
  if (!(signature instanceof Uint8Array)) throw new AscriptionError("signer.signature", "the signer did not answer with bytes");
  const text = `${input}.${encodeBase64url(signature)}`;
  const parsed = parseCompactJws(text);
  const key = checkPublicJwk(readJwk(by.jwk)!, by.alg);
  if (!parsed.ok || !key.ok) throw new AscriptionError("signer.signature", "the signed text does not read back");
  const form = precheckSignature(parsed.jws, by.alg);
  if (!form.ok) throw new AscriptionError("signer.signature", `the signature was refused: ${form.why}`);
  if (!(await verifyEquation(parsed.jws, key.key, mlDsa))) {
    throw new AscriptionError("signer.signature", "the signature does not verify under the signer's public key");
  }
  return text;
}

/** 128 random bits, base64url: a `jti`, or the `local` part of an agent identifier (N3). */
export function random128(): string {
  return encodeBase64url(crypto.getRandomValues(new Uint8Array(16)));
}
