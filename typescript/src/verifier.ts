// The relying party's side: `createVerifier`, over the check in verify.ts.
//
// Configuration is checked here, once and loudly. A bad bundle is never an error: it is an invalid result.

import { isImplementedAlg, isOwnMlDsa, type MlDsaVerifier } from "./algorithms.ts";
import { pinsOf, type AscriptionPair, type PinnedAscriptions } from "./ascriptions.ts";
import { AscriptionError, readSettings, withoutPrototype } from "./errors.ts";
import { isDomainName } from "./host.ts";
import { sourceOf, type ProviderKeySource, type PinnedKeys } from "./keys.ts";
import type { ProofEvaluator } from "./proofs.ts";
import type { CommitStore } from "./store.ts";
import { toReadOnly } from "./strict_json.ts";
import { agentIdProblem, tierOf, verify, type AcceptEntry, type AttributionRecord, type Policy, type RelyingParty, type Tier } from "./verify.ts";

export interface VerifierOptions {
  /** Who this relying party is: `agentId`, `origin` or both, and the groups it is a member of now. */
  readonly recipient: RelyingParty;
  /** The providers' keys, from `pinnedKeys`. A provider with no pinned key is never accepted. */
  readonly keys: PinnedKeys;
  /** Which providers each ascription domain uses, from `pinnedAscriptions`. An act for a domain with no pin is never accepted. */
  readonly ascriptions: PinnedAscriptions;
  /** The replay and nonce store, shared by every instance that accepts for this recipient. No default. */
  readonly store: CommitStore;
  readonly policy?: Policy;
  /** One evaluator per proof format this relying party verifies. Default: none, so no proof counts. */
  readonly proofEvaluators?: readonly ProofEvaluator[];
  /** ML-DSA for a runtime that has none: see `@ascription/sdk/ml-dsa`. */
  readonly mlDsa?: MlDsaVerifier;
  /** The clock, in whole seconds since the epoch. Default: this machine's, rounded down. */
  readonly now?: () => number;
}

export type Step = 1 | 2 | 3 | 4 | 5 | 6 | 7;

export interface ValidResult {
  readonly valid: true;
  /** Step 8. The only names that are attributed to the act (N1). */
  readonly record: AttributionRecord;
  readonly tier: Tier;
  /** The signed claims, read-only. A number beyond 2^53 is rounded here; `payloadBytes` has it exactly. */
  readonly payload: Readonly<Record<string, unknown>>;
  /** The payload as it was signed. */
  readonly payloadBytes: Uint8Array;
  /** The provider key the token verified under: keep it with the bundle and the record (N15). */
  readonly providerKey: Readonly<Record<string, unknown>>;
  /** The ascription pin that stood for the domain's own file: keep it as well (N15). */
  readonly ascriptionPin: AscriptionPair & { readonly domain: string };
  /** Outside the record: for example, a proof evaluator that failed. */
  readonly notes: readonly string[];
}

export interface InvalidResult {
  readonly valid: false;
  /** The step of section 4 that refused the act. */
  readonly step: Step;
  /**
   * For logs, from the shared list (R6); the specification defines no codes. Branch on `valid` only. One that starts with `unavailable.` means the check could
   * not be made, not that the act was bad: after `unavailable.store` the act may or may not have been recorded.
   */
  readonly reason: string;
}

export type VerifyResult = ValidResult | InvalidResult;

export interface Verifier {
  /** Runs steps 1-8 on the bundle's bytes exactly as received. An act can be verified once (step 7). */
  verify(bundle: Uint8Array): Promise<VerifyResult>;
}

// SP11: the recipient's own origin. A provisional shared form; no URL parser.
const ORIGIN = /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::([1-9][0-9]{0,4}))?$/;

function isOrigin(s: unknown): boolean {
  const m = typeof s === "string" ? ORIGIN.exec(s) : null;
  return m !== null && (m[1] === undefined || (Number(m[1]) <= 65535 && m[1] !== "443"));
}

/** A list as it is now, with every hole filled by `undefined`, so that no check skips one; anything else as it is. */
const copyOf = (v: unknown): unknown => (Array.isArray(v) ? Array.from(v as unknown[]) : v);
const isStrings = (v: unknown): v is readonly string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

function readRecipient(value: unknown): RelyingParty {
  const r = readSettings(value, "recipient", ["agentId", "origin", "groupIds"], "config.recipient", "config.options");
  const no = (why: string): never => {
    throw new AscriptionError("config.recipient", why);
  };
  const { agentId, origin } = r;
  const groupIds = copyOf(r["groupIds"]);
  if (agentId === undefined && origin === undefined) no("recipient needs an agentId or an origin");
  if (agentId !== undefined) {
    const provider = typeof agentId === "string" ? agentId.slice(agentId.lastIndexOf("@") + 1) : "";
    if (typeof agentId !== "string" || !isDomainName(provider) || agentIdProblem(agentId, provider) !== null) {
      no("recipient.agentId is not an agent identifier");
    }
  }
  // An origin in any other spelling (a trailing slash, a default port, a capital) would match no act.
  if (origin !== undefined && !isOrigin(origin)) no("recipient.origin is not an origin such as https://data.example");
  if (groupIds !== undefined && !isStrings(groupIds)) no("recipient.groupIds must be an array of strings");
  return withoutPrototype<RelyingParty>({
    ...(agentId === undefined ? {} : { agentId: agentId as string }),
    ...(origin === undefined ? {} : { origin: origin as string }),
    // N16: an identifier of another form counts as no group; the check ignores it, as the vectors expect.
    ...(groupIds === undefined ? {} : { groupIds: Object.freeze(groupIds as readonly string[]) }),
  });
}

const LISTS = ["actAlgs", "tokenAlgs"] as const;
const NUMBERS = ["skewSeconds", "maxActLifetimeSeconds", "maxTokenLifetimeSeconds", "maxBundleBytes", "maxProofs"] as const;

/** P2: `policy.accept`. The form of a name is not judged: one that no act can have never matches. */
function readAccept(value: unknown): readonly AcceptEntry[] {
  const list = copyOf(value);
  if (!Array.isArray(list)) throw new AscriptionError("config.policy", "policy.accept must be an array of entries");
  return Object.freeze(list.map((given: unknown, i) => {
    const entry = readSettings(given, `policy.accept, entry ${i}`, ["ascription", "provider", "type"], "config.policy", "config.policy");
    for (const [name, v] of Object.entries(entry)) {
      if (typeof v !== "string") throw new AscriptionError("config.policy", `policy.accept, entry ${i}: ${name} is given and is not a string`);
    }
    return Object.freeze(entry) as AcceptEntry; // without a prototype, so that a name left out stays left out (G8)
  }));
}

function readPolicy(value: unknown): Policy {
  const p = readSettings(value, "policy", ["accept", ...LISTS, ...NUMBERS, "requireNonce"], "config.policy", "config.options");
  // P5: a setting that failed to load must not become a weaker check in silence.
  for (const [name, setting] of Object.entries(p)) {
    if (setting === undefined || setting === null) throw new AscriptionError("config.policy", `policy.${name} is given but empty; leave it out or give it a value`);
  }
  const out = withoutPrototype<Record<string, unknown>>({});
  if (p["accept"] !== undefined) out["accept"] = readAccept(p["accept"]);
  for (const name of LISTS) {
    if (p[name] === undefined) continue;
    const list = copyOf(p[name]);
    if (!isStrings(list)) throw new AscriptionError("config.policy", `policy.${name} must be an array of strings`);
    // P3: a misspelt or unimplemented name is refused here, not ignored.
    if (!list.every(isImplementedAlg)) {
      throw new AscriptionError("config.alg-not-implemented", `policy.${name} names an algorithm this SDK has no code for`);
    }
    out[name] = Object.freeze(list);
  }
  for (const name of NUMBERS) {
    const n = p[name];
    if (n === undefined) continue;
    if (typeof n !== "number" || !Number.isFinite(n) || n < 0) throw new AscriptionError("config.policy", `policy.${name} must be a number, zero or more`);
    out[name] = n;
  }
  if (p["requireNonce"] !== undefined) {
    if (typeof p["requireNonce"] !== "boolean") throw new AscriptionError("config.policy", "policy.requireNonce must be true or false");
    out["requireNonce"] = p["requireNonce"];
  }
  return out as Policy;
}

function invalidResult(reason: string): InvalidResult {
  // R5: a store that fails is step 7, also when it failed at step 5's early read of the nonce; a clock is step 1.
  if (reason === "unavailable.store") return { valid: false, step: 7, reason };
  if (reason === "unavailable.clock") return { valid: false, step: 1, reason };
  return { valid: false, step: Number(reason.slice("step".length, reason.indexOf("."))) as Step, reason };
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Builds the check of section 4 for one relying party. A wrong setting throws here; a bad bundle is an invalid result.
 */
export function createVerifier(options: VerifierOptions): Verifier {
  const o = readSettings(options, "createVerifier", ["recipient", "keys", "ascriptions", "store", "policy", "proofEvaluators", "mlDsa", "now"], "config.options", "config.options");
  const recipient = readRecipient(o["recipient"]);
  const policy = readPolicy(Object.hasOwn(o, "policy") ? o["policy"] : {});
  const keys: ProviderKeySource | undefined = sourceOf(o["keys"]);
  if (keys === undefined) throw new AscriptionError("config.keys", "keys must come from pinnedKeys");
  const ascriptions = pinsOf(o["ascriptions"]);
  if (ascriptions === undefined) throw new AscriptionError("config.ascriptions", "ascriptions must come from pinnedAscriptions");
  const store = o["store"] as CommitStore | undefined;
  if (typeof store !== "object" || store === null || typeof store.commit !== "function" || typeof store.nonceIsLive !== "function") {
    throw new AscriptionError("config.store", "a store is required; OneProcessMemoryStore is for one process only");
  }
  const evaluators = o["proofEvaluators"] === undefined ? [] : copyOf(o["proofEvaluators"]);
  if (!Array.isArray(evaluators) || !evaluators.every((e) => typeof e === "function")) {
    throw new AscriptionError("config.evaluators", "proofEvaluators must be an array of functions");
  }
  const mlDsa = o["mlDsa"];
  if (!isOwnMlDsa(mlDsa)) throw new AscriptionError("config.options", "mlDsa must be the export of @ascription/sdk/ml-dsa");
  const now = (o["now"] === undefined ? () => Math.floor(Date.now() / 1000) : o["now"]) as () => number;
  if (typeof now !== "function") throw new AscriptionError("config.options", "now must be a function");
  const deps = withoutPrototype({ now, keys, ascriptions, store, proofEvaluators: evaluators as ProofEvaluator[], ...(mlDsa === undefined ? {} : { mlDsa }) });

  return Object.freeze({
    async verify(bundle: Uint8Array): Promise<VerifyResult> {
      if (!(bundle instanceof Uint8Array)) {
        throw new AscriptionError("input.bundle", "verify takes the bundle's bytes as received, not a string or a parsed object");
      }
      const v = await verify(bundle, recipient, policy, deps);
      if (!v.valid) return invalidResult(v.reason);
      return {
        valid: true,
        record: v.record,
        tier: tierOf(v.record),
        payload: toReadOnly(v.payload) as Readonly<Record<string, unknown>>,
        payloadBytes: v.payloadBytes,
        providerKey: toReadOnly(v.providerKey) as Readonly<Record<string, unknown>>,
        ascriptionPin: v.ascriptionPin,
        notes: v.diagnostics,
      };
    },
  });
}
