// Step 2: where the provider's keys come from.
//
// The verifier asks a key source for the key set of one issuer (the token's `iss`). Two sources exist in the
// specification: keys the relying party has pinned for that issuer, and the provider's key file (A.1, N9).
// This SDK has the pinned source only (rule K1): it fetches nothing, and `createVerifier` takes no
// key source of the caller's own, because one that fetches would bypass N9's rules. The contract below stays
// internal, as copied, so that the check keeps the reference's shape.

import { isBase64url } from "./base64url.ts";
import { AscriptionError } from "./errors.ts";
import { isObject, parseStrictJson, type JsonObject } from "./strict_json.ts";

export type KeySet =
  | { readonly ok: true; readonly keys: readonly JsonObject[]; readonly cached: boolean }
  | { readonly ok: false; readonly why: string };

export interface ProviderKeySource {
  /** The keys pinned for `iss`, if any are; asking it is no fetch. An empty list: pinned, and no key is accepted. */
  pinned(iss: string): readonly JsonObject[] | undefined;
  /** The key set for `iss`. `cached` is true when it comes from a cache that a refresh might replace. */
  get(iss: string): Promise<KeySet>;
  /**
   * N7's one retry: a single refresh of the same issuer's key set. A source that cannot refresh (pinned keys,
   * or the once-per-minute floor) answers `ok: false`.
   */
  refresh(iss: string): Promise<KeySet>;
}

/** The provider keys a relying party has pinned. Made by `pinnedKeys` only. */
export interface PinnedKeys {
  readonly kind: "pinned";
}

const SOURCES = new WeakMap<object, ProviderKeySource>();

/** The key source behind a value that `pinnedKeys` made, or undefined for anything else. */
export function sourceOf(keys: unknown): ProviderKeySource | undefined {
  return typeof keys === "object" && keys !== null ? SOURCES.get(keys) : undefined;
}

const MAX_PINNED_DEPTH = 32;

/** Why `v` is not JSON data that survives being written as JSON unchanged, or null if it is. */
export function notJsonData(v: unknown, depth: number): string | null {
  if (depth > MAX_PINNED_DEPTH) return "nested too deep";
  if (v === null || typeof v === "boolean") return null;
  if (typeof v === "string") return v.isWellFormed() ? null : "a string with an unpaired surrogate";
  if (typeof v === "number") return Number.isFinite(v) ? null : "a number that is not finite";
  if (Array.isArray(v)) {
    // JSON writes the elements only: a member with a name, or a hole, would be lost in silence.
    if (Object.getOwnPropertyNames(v).length !== v.length + 1) return "a list with a hole or a named member";
    for (const x of v) {
      const why = notJsonData(x, depth + 1);
      if (why !== null) return why;
    }
    return null;
  }
  if (typeof v !== "object") return `a value of type ${typeof v}`;
  const proto: unknown = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return "an object that is not plain data";
  if (Object.getOwnPropertySymbols(v).length > 0) return "a member named by a symbol";
  if (Object.getOwnPropertyNames(v).length !== Object.keys(v).length) return "a member that is not enumerable";
  for (const [name, x] of Object.entries(v)) {
    if (!name.isWellFormed()) return "a member name with an unpaired surrogate";
    const why = notJsonData(x, depth + 1);
    if (why !== null) return why;
  }
  return null;
}

/** A.2: the members that each row of Appendix B reads in a key. */
const MEMBERS_READ: ReadonlyMap<unknown, readonly string[]> = new Map([["Ed25519", ["x"]], ["ES256", ["x", "y"]], ["ML-DSA-44", ["pub"]], ["ML-DSA-65", ["pub"]], ["ML-DSA-87", ["pub"]]]);

/**
 * K2: the first member that the row of the key's `alg` reads and that is a string but not the one base64url spelling
 * of its bytes, or undefined. Nothing else is judged here: a key without such a string fails when a token selects it.
 */
function respelledMember(key: JsonObject): string | undefined {
  return (MEMBERS_READ.get(key.get("alg")) ?? []).find((name) => {
    const value = key.get(name);
    return typeof value === "string" && !isBase64url(value);
  });
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Pinned keys. N9: a relying party that pins keys for an issuer uses only those and fetches none.
 * An issuer with no pinned keys has no keys here.
 *
 * Pins are the relying party's own configuration. An entry that is not a key is refused here, with a
 * `AscriptionError`, and never later from inside a check: every entry must be a plain object of JSON data
 * that the strict reader accepts, and in a key whose `alg` is a row of Appendix B, selected by a token or not, `x`, `y`
 * or `pub` as that row reads them must be spelled as A.2 asks. The error names the issuer and the entry's position, not its content.
 *
 * A relying party that pins a key never sees the provider remove it (section 6; K4). It must take the key out itself.
 */
export function pinnedKeys(pins: Readonly<Record<string, readonly unknown[]>>): PinnedKeys {
  const keys: PinnedKeys = Object.freeze({ kind: "pinned" });
  SOURCES.set(keys, pinnedSource(pins));
  return keys;
}

/** The source itself, for the check and its tests. */
export function pinnedSource(pins: Readonly<Record<string, readonly unknown[]>>): ProviderKeySource {
  if (typeof pins !== "object" || pins === null || Array.isArray(pins)) {
    throw new AscriptionError("config.keys", "pinned keys: not an object of lists by issuer");
  }
  // G8: a Map, a class instance or an object with an inherited or hidden issuer would lose keys in silence.
  const proto: unknown = Object.getPrototypeOf(pins);
  if ((proto !== Object.prototype && proto !== null) || Reflect.ownKeys(pins).length !== Object.keys(pins).length) {
    throw new AscriptionError("config.keys", "pinned keys: not a plain object of lists by issuer");
  }
  const table = new Map<string, readonly JsonObject[]>();
  for (const [iss, jwks] of Object.entries(pins)) {
    if (!Array.isArray(jwks)) throw new AscriptionError("config.keys", `pinned keys for ${iss}: not a list`);
    const keys: JsonObject[] = [];
    for (const [i, jwk] of jwks.entries()) {
      const refuse = (why: string): never => {
        throw new AscriptionError("config.keys", `pinned keys for ${iss}: entry ${i} is not a key (${why})`);
      };
      if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) refuse("not an object");
      let why: string | null;
      let read;
      try {
        why = notJsonData(jwk, 0);
        read = why === null ? parseStrictJson(JSON.stringify(jwk)) : undefined;
      } catch {
        why = "it cannot be read as JSON data";
      }
      if (why !== null) refuse(why);
      if (!isObject(read)) return refuse("not an object");
      const respelled = respelledMember(read);
      if (respelled !== undefined) refuse(`its ${respelled} is not the one unpadded base64url spelling of its bytes`);
      keys.push(read);
    }
    table.set(iss, keys);
  }
  return {
    pinned: (iss) => table.get(iss),
    async get(iss) {
      const keys = table.get(iss);
      return keys === undefined ? { ok: false, why: "no pinned keys for this issuer" } : { ok: true, keys, cached: false };
    },
    async refresh() {
      return { ok: false, why: "pinned keys are not refreshed" };
    },
  };
}
