// Section 5: delegation proofs.
//
// The specification defines no proof format: `proofs` holds strings in formats the relying party
// already verifies. So the relying party supplies an evaluator per format, which reports FACTS about one
// proof. Wherever this code already holds the true value (the agent identifier, the act key, the clock, the
// act digest, the listed digests), the evaluator reports a VALUE and the comparison is made here, so that a
// mistake in an evaluator cannot say "yes" on its own. A fact that is missing never counts in favour.

import { compareWithActKey } from "./algorithms.ts";
import { decodeBase64url, decodeUtf8, sha256Base64url } from "./base64url.ts";
import { readMembers } from "./errors.ts";
import { AGENT_TOKEN_TYP, type WireNames } from "./names.ts";
import { isObject, parseStrictJson } from "./strict_json.ts";

export type Basis = "standing" | "approval";

/** What the relying party's evaluator found in one proof, under that proof format's own rules. */
export interface ProofFacts {
  /** N10: it verifies under its format's rules with a key the relying party binds to this user by its own means. */
  readonly verifiedForUser: boolean;
  /**
   * Step 8: the identifier the format gives the user, as one opaque string. Where the format scopes the
   * identifier by an issuer, the evaluator joins the two so that no two distinct pairs give the same string.
   * Two ids are the same user only if byte-equal: nothing here normalises or folds them. An empty one never counts.
   *
   * If you accept more than one proof format, make sure that two formats never give the same `userId` to different
   * users, for example by starting each with a label of its own for the format and a separator that no label
   * contains. The SDK cannot check it.
   */
  readonly userId: string;
  /**
   * The public key the proof verified under, as a JWK-like object. Compared here with the act key (N11): the proof
   * counts only if this key is shown to be another one.
   */
  readonly verifiedUnderKey: unknown;
  /** N10: the agent identifier the proof names, if it names one. Compared here with the act's `iss`. */
  readonly namedAgentId?: string;
  /**
   * N10: the public key the proof names, if it names one. Compared here with the act key; one that cannot be decoded
   * names no key.
   *
   * If your format names a key by a digest, compare that digest with `actKey` yourself, and report `actKey` here only
   * if the digest is a cryptographic hash of 256 bits or more over the key's type, its parameter set and its public
   * key bytes (the RFC 7638 thumbprint with SHA-256 is one). A key identifier, a label, or a shorter or truncated
   * digest names no key. The SDK cannot check it.
   */
  readonly namedKey?: unknown;
  /** The proof is in date from this time (seconds), if its format has a start. The policy's skew is allowed for. */
  readonly validFrom?: number;
  /** The proof is in date until this time (seconds), exclusive, with no skew. A proof with no end is not in date. */
  readonly validUntil: number;
  /** N10: it covers this act, as the relying party reads its scope. */
  readonly coversAct: boolean;
  /** A standing proof grants authority in advance; an approval is the user's yes to one act. */
  readonly kind: Basis;
  /** Approval only (N12): the `act_digest` the approval names. Compared here. */
  readonly approvedActDigest?: string;
  /** Approval only (N10): the relying party's own state ties this user to this act. */
  readonly userTiedToActByLocalState?: boolean;
  /** N11: any holder could present it. Such a proof never counts. */
  readonly bearer: boolean;
  /**
   * N11: true for a credential that was issued for access to a resource: an access token, AAuth's auth token included.
   * Always give it: left out, the proof does not count. Such a credential is the user's yes to requests, not to acts, so
   * it never counts by naming the act key; it counts only if it names the agent identifier and `coversAct` is true.
   */
  readonly issuedForAccess: boolean;
}

export interface ProofContext {
  readonly agent: string;
  /** The provider's domain, without `https://`. */
  readonly provider: string;
  /** The act's identity type. */
  readonly type: string;
  /** The ascription domain. A proof names the agent, never this domain, and never counts toward it (N10). */
  readonly ascription: string;
  /** The act key (`cnf.jwk`) as plain data. */
  readonly actKey: unknown;
  readonly actDigest: string;
  /** The act's payload as plain data. */
  readonly actPayload: unknown;
  /** The one clock reading of this check, in seconds. */
  readonly now: number;
}

/** Returns the facts, or null (not undefined) if the proof is not in this evaluator's format. */
export type ProofEvaluator = (proof: string, context: ProofContext) => ProofFacts | null | Promise<ProofFacts | null>;

export interface Delegator {
  readonly id: string;
  readonly basis: readonly Basis[];
}

export interface ProofCount {
  readonly delegators: Delegator[];
  /** Evaluator failures, reported outside the record. */
  readonly diagnostics: string[];
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Section 5: a proof's digest is the base64url SHA-256 of its UTF-8 bytes.
 */
export async function proofDigest(proof: string): Promise<string> {
  return sha256Base64url(new TextEncoder().encode(proof));
}

/**
 * N11: a signed act or an agent token is never a proof. It does not count; it does not fail the act.
 * E4: the header alone decides, so one whose payload does not parse is still never offered to an evaluator.
 */
export function isActOrAgentToken(proof: string, names: WireNames): boolean {
  const segments = proof.split(".");
  if (segments.length !== 3) return false;
  const bytes = decodeBase64url(segments[0]!);
  const text = bytes === null ? null : decodeUtf8(bytes);
  if (text === null) return false;
  try {
    const header = parseStrictJson(text);
    return isObject(header) && (header.get("typ") === names.actTyp || header.get("typ") === AGENT_TOKEN_TYP);
  } catch {
    return false;
  }
}

const FACTS = ["verifiedForUser", "userId", "verifiedUnderKey", "namedAgentId", "namedKey", "validFrom", "validUntil", "coversAct", "kind", "approvedActDigest", "userTiedToActByLocalState", "bearer", "issuedForAccess"] as const satisfies ReadonlyArray<keyof ProofFacts>;
const KEY_MEMBERS = ["kty", "crv", "x", "y", "alg", "pub"] as const;

/**
 * Reads every fact, and every member of a reported key, once, into plain data. Whatever an evaluator returned is
 * not touched again, so a getter or a Proxy can throw only here, where it is caught (V7, E5), and cannot answer
 * one thing to a check and another to the record. A member of the root prototype is no fact (G8).
 */
function readFacts(answer: object): ProofFacts {
  const unlisted = (name: string): never => {
    throw new TypeError(`${name} is not a member`);
  };
  const facts = readMembers(answer, FACTS, unlisted);
  for (const name of ["verifiedUnderKey", "namedKey"]) {
    const key = facts[name];
    if (typeof key === "object" && key !== null) facts[name] = readMembers(key, KEY_MEMBERS, unlisted);
  }
  return facts as unknown as ProofFacts;
}

function counts(facts: ProofFacts, digest: string, listedDigests: ReadonlySet<string>, context: ProofContext, skew: number): boolean {
  if (facts.verifiedForUser !== true || typeof facts.userId !== "string") return false;
  // An id with an unpaired surrogate has no bytes, so it cannot be compared byte for byte: nothing established.
  // E3: nor does an empty one name anybody.
  if (!facts.userId.isWellFormed() || facts.userId === "") return false;
  // N11, E6: a proof signed by the act key never counts, and the key must be shown to be another one.
  if (compareWithActKey(facts.verifiedUnderKey, context.actKey) !== "differs") return false;
  if (facts.bearer !== false) return false;
  if (typeof facts.issuedForAccess !== "boolean") return false;
  // N10: names this agent's act key or identifier.
  const namesId = typeof facts.namedAgentId === "string" && facts.namedAgentId === context.agent;
  const namesKey = compareWithActKey(facts.namedKey, context.actKey) === "same";
  // N11: a credential issued for access never counts by naming the act key.
  if (!namesId && !(namesKey && !facts.issuedForAccess)) return false;
  // N10: in date, by this check's one clock reading; the skew of step 5 is for the start only.
  if (!Number.isFinite(facts.validUntil) || !(context.now < facts.validUntil)) return false;
  if (facts.validFrom !== undefined && !(Number.isFinite(facts.validFrom) && facts.validFrom <= context.now + skew)) return false;
  if (facts.coversAct !== true) return false;
  if (facts.kind === "standing") {
    // N10: tied to the act by its digest in the signed proof_digests, so that no relay can swap it.
    return listedDigests.has(digest);
  }
  if (facts.kind === "approval") {
    // N10, N12: names this act's act_digest, and the relying party's own state ties the user to the act.
    return facts.approvedActDigest === context.actDigest && facts.userTiedToActByLocalState === true;
  }
  return false;
}

export async function countProofs(
  proofs: readonly string[],
  listedDigests: ReadonlySet<string>,
  evaluators: readonly ProofEvaluator[],
  context: ProofContext,
  skew: number,
  names: WireNames,
  bundleAct: string,
  bundleToken: string,
): Promise<ProofCount> {
  const counted = new Map<string, Set<Basis>>();
  const diagnostics: string[] = [];
  for (const [index, proof] of proofs.entries()) {
    if (proof === bundleAct || proof === bundleToken || isActOrAgentToken(proof, names)) continue;
    const recognised: ProofFacts[] = [];
    let failed = false;
    for (const evaluate of evaluators) {
      try {
        const answer: unknown = await evaluate(proof, context);
        if (answer === null) continue;
        if (typeof answer !== "object" || Array.isArray(answer)) throw new TypeError("not facts");
        recognised.push(readFacts(answer));
      } catch {
        failed = true;
      }
    }
    // One proof, at most one reading: a string that two formats claim is skipped.
    // E5: a proof on which any evaluator failed does not count, even if another gave facts (the reference: it may).
    if (failed) {
      diagnostics.push(`proof ${index}: an evaluator failed; the proof does not count`);
      continue;
    }
    if (recognised.length !== 1) continue;
    const facts = recognised[0]!;
    if (!counts(facts, await proofDigest(proof), listedDigests, context, skew)) continue;
    const basis = counted.get(facts.userId) ?? new Set<Basis>();
    basis.add(facts.kind);
    counted.set(facts.userId, basis);
  }
  // Each user counts once. The specification fixes no order; this one is stable.
  const delegators = [...counted].map(([id, basis]) => ({
    id,
    basis: (["standing", "approval"] as const).filter((b) => basis.has(b)),
  }));
  return { delegators, diagnostics };
}
