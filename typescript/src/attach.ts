// The bundle as it is written (C5), and attaching proofs to one after signing (C7).

import { decodeUtf8 } from "./base64url.ts";
import { AscriptionError } from "./errors.ts";
import { WIRE_NAMES as NAMES } from "./names.ts";
import { isActOrAgentToken } from "./proofs.ts";
import { isObject, parseStrictJson, type Json } from "./strict_json.ts";

const MAX_PROOFS = 32;
const MAX_BUNDLE_BYTES = 262144;

/** C3, C7: the given proofs as strings that a recipient could count, or an `input.proofs` error. */
export function checkProofs(given: unknown, act: string | null, token: string): readonly string[] {
  const proofs: unknown = Array.isArray(given) ? Array.from(given as unknown[]) : given; // holes included
  if (!Array.isArray(proofs) || !proofs.every((p) => typeof p === "string" && p.isWellFormed())) {
    throw new AscriptionError("input.proofs", "proofs must be an array of strings");
  }
  if (proofs.some((p: string) => p === act || p === token || isActOrAgentToken(p, NAMES))) {
    throw new AscriptionError("input.proofs", "an act or an agent token is never a proof");
  }
  return proofs as string[];
}

/** C5: act, token, then proofs if any, within the bounds every recipient has by default. */
export function writeBundle(act: string, token: string, proofs: readonly string[]): Uint8Array {
  if (proofs.length > MAX_PROOFS) throw new AscriptionError("input.proofs", `a bundle carries at most ${MAX_PROOFS} proofs`);
  const bytes = new TextEncoder().encode(
    JSON.stringify({ [NAMES.actMember]: act, [NAMES.tokenMember]: token, ...(proofs.length === 0 ? {} : { [NAMES.proofsMember]: proofs }) }),
  );
  if (bytes.length > MAX_BUNDLE_BYTES) throw new AscriptionError("input.too-large", `the bundle is larger than ${MAX_BUNDLE_BYTES} bytes`);
  return bytes;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Adds proofs to a bundle after signing: an approval, above all, which names the act's digest and so cannot exist
 * before (N12). The act and the token keep their exact bytes. It signs and verifies nothing, and does not read what
 * the act or the token says. A proof already there is not added again.
 */
export function attachProofs(bundle: Uint8Array, proofs: readonly string[]): Uint8Array {
  if (!(bundle instanceof Uint8Array)) throw new AscriptionError("input.bundle", "attachProofs takes the bundle's bytes");
  const no = (why: string, cause?: unknown): never => {
    throw new AscriptionError("input.bundle", why, { cause });
  };
  const text = decodeUtf8(bundle) ?? no("the bundle is not UTF-8");
  let read: Json;
  try {
    read = parseStrictJson(text);
  } catch (cause) {
    return no("the bundle is not JSON that a recipient accepts", cause);
  }
  if (!isObject(read)) return no("the bundle is not an object");
  const known: readonly string[] = [NAMES.actMember, NAMES.tokenMember, NAMES.proofsMember];
  for (const name of read.keys()) if (!known.includes(name)) no("the bundle has a member that is not known");
  const act = read.get(NAMES.actMember);
  const token = read.get(NAMES.tokenMember);
  if (typeof act !== "string" || typeof token !== "string") return no("the act or the token is missing or not a string");
  const there = read.has(NAMES.proofsMember) ? read.get(NAMES.proofsMember) : [];
  if (!Array.isArray(there) || !there.every((p) => typeof p === "string")) return no("the bundle's proofs are not a list of strings");
  const all = [...(there as string[])];
  for (const p of checkProofs(proofs, act, token)) if (!all.includes(p)) all.push(p);
  return writeBundle(act, token, all);
}
