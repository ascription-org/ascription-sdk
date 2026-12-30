// Section 4 of the specification: the check, steps 1-8.
//
// Input: the bundle as received, the relying party's own identifiers, and its policy.
// Output: invalid, or valid with a record. There is no other outcome and no fallback (N7).
//
// Order (N7): every check that needs no key runs before the key source is asked; step 7 runs only after
// every check in steps 1-6 has passed; step 8 is last. Nothing is written to the store before step 7.

import { checkPublicJwk, isImplementedAlg, precheckSignature, canVerify, verifyEquation, APPENDIX_B_ALGS, type Alg, type CheckedKey, type MlDsaVerifier } from "./algorithms.ts";
import type { AscriptionPair, AscriptionPins } from "./ascriptions.ts";
import { decodeUtf8, isDigest, sha256Base64url } from "./base64url.ts";
import { withoutPrototype } from "./errors.ts";
import { checkActHeader, checkTokenHeader } from "./header.ts";
import { isDomainName, isNeverFetched } from "./host.ts";
import { parseCompactJws, type CompactJws } from "./jws.ts";
import type { KeySet, ProviderKeySource } from "./keys.ts";
import { AGENT_ID_SCHEME, AGENT_TOKEN_DWK, ASCRIPTION_CLAIM, WIRE_NAMES, TYPE_AAUTH } from "./names.ts";
import { countProofs, proofDigest, type Delegator, type ProofCount, type ProofEvaluator } from "./proofs.ts";
import type { CommitRequest, CommitStore } from "./store.ts";
import { isObject, parseStrictJson, toReadOnly, type Json, type JsonObject } from "./strict_json.ts";

/**
 * The relying party's own identifiers (section 3, "To"). Section 4: never an origin it does not alone answer
 * for, such as that of a platform that runs other agents. A relying party that runs its own agent on its own
 * site gives that site's origin here. The check cannot know who answers for an origin; the caller does.
 */
export interface RelyingParty {
  /** Its agent identifier, if it has one. */
  readonly agentId?: string;
  /** Its origin, if it alone answers for it. */
  readonly origin?: string;
  /** Each group identifier it is, by its own current state, a member of (N16). */
  readonly groupIds?: readonly string[];
}

/** One entry of `policy.accept`. A name it leaves out is unrestricted; an entry that names nothing accepts every act. */
export interface AcceptEntry {
  /** An ascription domain, such as `firm.example`. */
  readonly ascription?: string;
  /** A provider's domain, such as `operator.example`: without `https://`, which would match nothing. */
  readonly provider?: string;
  /** An identity type: `TYPE_AAUTH`. */
  readonly type?: string;
}

export interface Policy {
  /**
   * Algorithms accepted for the act. Default: the rows of Appendix B. A list narrows them; a name this SDK
   * has no code for is a configuration error (P3).
   */
  readonly actAlgs?: readonly Alg[];
  /** Algorithms accepted for the agent token. Same default, same rule. */
  readonly tokenAlgs?: readonly Alg[];
  /**
   * What is accepted (section 4). An act passes if at least one entry matches it in every name the entry gives, by
   * exact string (N8). Left out, nothing is refused by policy; an empty list accepts none. It is a second filter:
   * an act also needs keys pinned for its provider and an ascription pin for its domain.
   */
  readonly accept?: readonly AcceptEntry[];
  /** Default 60 s. */
  readonly skewSeconds?: number;
  /** Maximum `exp - iat` of the agent token. Default 24 h. */
  readonly maxTokenLifetimeSeconds?: number;
  /** Maximum `exp - iat` of the act. Default 5 minutes. */
  readonly maxActLifetimeSeconds?: number;
  /** Whether the act must carry a nonce this relying party issued for acts. Default false: a nonce is then not read. */
  readonly requireNonce?: boolean;
  /**
   * A.2: "A relying party MAY bound the size of a bundle, the number of proofs and the depth of JSON nesting
   * ...; a bundle beyond its bound is invalid." This relying party's bound on the size. Default 262144 bytes.
   */
  readonly maxBundleBytes?: number;
  /** The same permission: this relying party's bound on the number of proofs. Default 32. */
  readonly maxProofs?: number;
}

export interface Dependencies {
  /** The relying party's clock, in seconds since the epoch. */
  readonly now: () => number;
  readonly keys: ProviderKeySource;
  /** N19: the providers pinned for each ascription domain. Nothing else stands for a domain's file here. */
  readonly ascriptions: AscriptionPins;
  readonly store: CommitStore;
  /** One evaluator per proof format the relying party verifies. Default: none, so no proof counts. */
  readonly proofEvaluators?: readonly ProofEvaluator[];
  /** ML-DSA for a runtime that has none. */
  readonly mlDsa?: MlDsaVerifier;
}

/** Step 8. The record is local, not a wire object; only it grants a tier. */
export interface AttributionRecord {
  readonly act_digest: string;
  /** The act's `iss`. It names an agent only together with `provider`. */
  readonly agent: string;
  /** The provider's domain, without `https://`. */
  readonly provider: string;
  /**
   * The ascription domain. It may be shown as the domain in whose name the agent speaks, named and not attributed:
   * never as having signed, sent or approved the act, and, where it differs from `provider`, only together with the
   * provider (N1).
   */
  readonly ascription: string;
  /** The identity type. */
  readonly type: string;
  readonly delegators: readonly Delegator[];
  /**
   * N20: the sender's claims, as claimed and never as checked; present only if the act carries them. Do not present an
   * act as an answer, or as part of a conversation, without your own record of the act that is named. The SDK keeps none.
   */
  readonly thread?: string;
  readonly in_reply_to?: string;
  /** The time of the check, in seconds since the epoch (step 8). */
  readonly verified_at: number;
}

/**
 * An invalid result carries a reason code for diagnosis and nothing from the bundle (N1).
 * Reason codes belong to this implementation, not to the specification.
 */
export type Verdict =
  | { readonly valid: false; readonly reason: string }
  | {
      readonly valid: true;
      readonly record: AttributionRecord;
      /** Notes of this implementation, outside the record: for example, a proof evaluator that failed. */
      readonly diagnostics: readonly string[];
      /** The act's verified payload, and the exact bytes that were signed as its payload. */
      readonly payload: JsonObject;
      readonly payloadBytes: Uint8Array;
      /** The provider key the token verified under. */
      readonly providerKey: JsonObject;
      /** The ascription pin that stood for the domain's file (N15). */
      readonly ascriptionPin: AscriptionPair & { readonly domain: string };
    };

export type Tier = "user and provider" | "provider alone";

/** Section 2: the tier is read from the record only. An act with no record is anonymous. */
export function tierOf(record: AttributionRecord): Tier {
  return record.delegators.length > 0 ? "user and provider" : "provider alone";
}

const invalid = (reason: string): Verdict => ({ valid: false, reason });

const HTTPS = "https://";

/**
 * A.3: the token's `iss` is `https://` plus a host of two or more dot-separated labels of lowercase `a-z`,
 * `0-9` and `-`, each of 1 to 63 characters, no label starting or ending with `-`, the last label starting
 * with a letter, the host at most 253 characters; nothing follows the host. So no IP address, no one-label
 * name, no port, path, query, fragment or trailing slash.
 */
export function isProviderIdentifier(iss: string): boolean {
  return iss.startsWith(HTTPS) && isDomainName(iss.slice(HTTPS.length));
}

/** V8: the provider's domain, from an `iss` that has the form of A.3: the characters after `https://`. */
export function providerOf(iss: string): string {
  return iss.slice(HTTPS.length);
}

// Step 3: the part of `sub` before its last `@` is `aauth:` followed by 1 to 255 characters of `A-Za-z0-9-_+.`.
const LOCAL = /^[A-Za-z0-9\-_+.]{1,255}$/;

// N16: the characters of a group identifier's path.
const GROUP_PATH = /^\/[A-Za-z0-9\-._~/]+$/;

/**
 * N16: `https://`, a host in the form A.3 gives for `iss`, then a path that begins with `/` and has one or more
 * further characters, all from `A-Za-z0-9-._~/`, with no segment equal to `.` or `..`; so no port, user information,
 * query or fragment. An empty segment is allowed. It is compared as a string and never parsed as a URL.
 */
export function isGroupIdentifierForm(id: string): boolean {
  const slash = id.indexOf("/", HTTPS.length);
  if (slash < 0 || !isProviderIdentifier(id.slice(0, slash))) return false;
  const path = id.slice(slash);
  return GROUP_PATH.test(path) && !path.split("/").some((segment) => segment === "." || segment === "..");
}

function byteLength(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * A.3: "select the one key whose `kid` and `alg` equal the token's; if none or more than one matches, the token
 * is invalid (none matching is a `kid` miss for N7's one refresh); a key without `alg` never matches".
 * This selects; it never tries one key after another.
 */
function selectKey(keys: readonly JsonObject[], kid: string, alg: string): JsonObject | "kid-miss" | "no-single-key" {
  // A key source of the caller's own may hand over anything; what is not a parsed object is not a key.
  const matching = keys.filter((k) => isObject(k) && k.get("kid") === kid && k.get("alg") === alg);
  if (matching.length === 0) return "kid-miss";
  return matching.length === 1 ? matching[0]! : "no-single-key";
}

/** Step 3: why `sub` is not an agent identifier under the provider's domain, or null if it is one. */
export function agentIdProblem(sub: string, provider: string): "step3.no-at" | "step3.scheme" | "step3.local" | "step3.host" | null {
  const at = sub.lastIndexOf("@");
  if (at < 0) return "step3.no-at";
  const before = sub.slice(0, at);
  if (!before.startsWith(AGENT_ID_SCHEME)) return "step3.scheme";
  if (!LOCAL.test(before.slice(AGENT_ID_SCHEME.length))) return "step3.local";
  if (sub.slice(at + 1) !== provider) return "step3.host";
  return null;
}

/** A.3: the agent token's `nbf`, if present, is a number and at most now plus the skew. An act's is not checked. */
function tokenNotBeforeProblem(payload: JsonObject, now: number, skew: number): "step2.nbf" | null {
  if (!payload.has("nbf")) return null;
  const nbf = payload.get("nbf");
  return typeof nbf === "number" && nbf <= now + skew ? null : "step2.nbf";
}

/** A.3: the strings of the agent token's `aud`; undefined without one; null if it is neither a string nor an array of strings. */
export function tokenAudiences(payload: JsonObject): readonly string[] | null | undefined {
  if (!payload.has("aud")) return undefined;
  const aud = payload.get("aud");
  if (typeof aud === "string") return [aud];
  return Array.isArray(aud) && aud.every((a) => typeof a === "string") ? (aud as string[]) : null;
}

export type TokenReading =
  | { readonly ok: false; readonly reason: string }
  | {
      readonly ok: true;
      readonly alg: Alg;
      readonly kid: string;
      /** The token's `iss`, by which keys are pinned. */
      readonly issuer: string;
      /** The provider's domain: `issuer` without `https://`. */
      readonly provider: string;
      /** Null if missing or not a string. */
      readonly sub: string | null;
      readonly cnfJwk: JsonObject;
      readonly cnfAlg: Alg;
      readonly actKey: CheckedKey;
      readonly iat: number;
      readonly exp: number;
    };

/**
 * Step 2, offline part: what A.3 asks of an agent token whatever the clock and the policy on its times. Also used
 * before signing an act (C11), so that a sender hears of a token that every recipient refuses.
 */
export function readAgentToken(token: CompactJws, accepted: ReadonlySet<string>): TokenReading {
  const no = (reason: string): TokenReading => ({ ok: false, reason });
  const tokenHeader = checkTokenHeader(token.header, accepted);
  if (!tokenHeader.ok) return no("step2.token-header");
  if (token.payload.get("dwk") !== AGENT_TOKEN_DWK) return no("step2.dwk");
  const issuer = token.payload.get("iss");
  if (typeof issuer !== "string" || !isProviderIdentifier(issuer)) return no("step2.iss");
  const cnf = token.payload.get("cnf");
  const cnfJwk = isObject(cnf) ? cnf.get("jwk") : undefined;
  if (!isObject(cnfJwk)) return no("step2.cnf");
  // A.3: the agent's key has no member named `d` or `priv`, whatever its `kty`.
  if (cnfJwk.has("d") || cnfJwk.has("priv")) return no("step2.cnf-private");
  const cnfAlg = cnfJwk.get("alg");
  if (!isImplementedAlg(cnfAlg)) return no("step2.cnf-alg");
  const actKey = checkPublicJwk(cnfJwk, cnfAlg);
  if (!actKey.ok) return no("step2.cnf-key");
  // The part of the signature check that needs no key (lengths; for Ed25519, S < L and R decodes).
  if (!precheckSignature(token, tokenHeader.alg).ok) return no("step2.token-signature-form");
  const tokenIat = token.payload.get("iat");
  const tokenExp = token.payload.get("exp");
  if (typeof tokenIat !== "number" || typeof tokenExp !== "number") return no("step2.times");
  const sub = token.payload.get("sub"); // A.3 does not list it: step 3 is where it is first used (R5)
  return { ok: true, alg: tokenHeader.alg, kid: tokenHeader.kid, issuer, provider: providerOf(issuer), sub: typeof sub === "string" ? sub : null, cnfJwk, cnfAlg, actKey: actKey.key, iat: tokenIat, exp: tokenExp };
}

/** Step 2, offline part: the token's times, by the relying party's clock and policy. */
function tokenTimeProblem(token: CompactJws, iat: number, exp: number, now: number, skew: number, maxLifetime: number): string | null {
  if (!(iat <= now + skew)) return "step2.iat";
  if (!(now < exp)) return "step2.exp";
  if (!(iat < exp)) return "step2.exp-not-after-iat"; // A.3: `iat` < `exp`
  if (!(exp - iat <= maxLifetime)) return "step2.lifetime";
  return tokenNotBeforeProblem(token.payload, now, skew);
}

/** P2: every name the entry gives is the act's; a name it leaves out is unrestricted. */
function accepts(entry: AcceptEntry, ascription: string, provider: string, type: string): boolean {
  return (
    (entry.ascription === undefined || entry.ascription === ascription) &&
    (entry.provider === undefined || entry.provider === provider) &&
    (entry.type === undefined || entry.type === type)
  );
}

export async function verify(
  bundleBytes: Uint8Array | string,
  relyingParty: RelyingParty,
  policy: Policy,
  deps: Dependencies,
): Promise<Verdict> {
  const names = WIRE_NAMES; // G5: not a setting of the caller
  const skew = policy.skewSeconds ?? 60;
  const maxTokenLifetime = policy.maxTokenLifetimeSeconds ?? 24 * 60 * 60;
  const maxActLifetime = policy.maxActLifetimeSeconds ?? 5 * 60;
  // K6: a row that can be checked neither by the runtime nor by `mlDsa` is not accepted.
  const usable: Alg[] = [];
  for (const alg of APPENDIX_B_ALGS) if (await canVerify(alg, deps.mlDsa)) usable.push(alg);
  const actAlgs = new Set<string>(usable.filter((a) => policy.actAlgs === undefined || policy.actAlgs.includes(a)));
  const tokenAlgs = new Set<string>(usable.filter((a) => policy.tokenAlgs === undefined || policy.tokenAlgs.includes(a)));

  // The recipient identifier of step 7: the agent identifier, or the origin if it has none; never a group.
  const recipient = relyingParty.agentId ?? relyingParty.origin;
  if (recipient === undefined) {
    throw new TypeError("the relying party needs an agent identifier or an origin");
  }
  const ownIdentifiers = new Set<string>();
  if (relyingParty.agentId !== undefined) ownIdentifiers.add(relyingParty.agentId);
  if (relyingParty.origin !== undefined) ownIdentifiers.add(relyingParty.origin);
  for (const g of relyingParty.groupIds ?? []) {
    if (isGroupIdentifierForm(g)) ownIdentifiers.add(g); // N16: no other form counts as a group identifier
  }

  // The clock is read once; every comparison, every evaluator and `verified_at` use this reading.
  // V5: whole seconds. A clock that throws or answers anything else is a failed check, not a bad act.
  let now: number;
  try {
    now = deps.now();
  } catch {
    return invalid("unavailable.clock");
  }
  if (!Number.isSafeInteger(now)) return invalid("unavailable.clock");

  // ---- Step 1. Parse (A.2). ----
  const maxBundleBytes = policy.maxBundleBytes ?? 262144;
  if ((typeof bundleBytes === "string" ? byteLength(bundleBytes) : bundleBytes.length) > maxBundleBytes) {
    return invalid("step1.bundle-size");
  }
  const bundleText = typeof bundleBytes === "string" ? bundleBytes : decodeUtf8(bundleBytes);
  if (bundleText === null) return invalid("step1.bundle-utf8");
  let bundle: Json;
  try {
    bundle = parseStrictJson(bundleText);
  } catch {
    return invalid("step1.bundle-json");
  }
  if (!isObject(bundle)) return invalid("step1.bundle-not-object");
  const actText = bundle.get(names.actMember);
  const tokenText = bundle.get(names.tokenMember);
  if (typeof actText !== "string") return invalid("step1.act-member");
  if (typeof tokenText !== "string") return invalid("step1.token-member");
  const proofsValue = bundle.get(names.proofsMember);
  let proofs: string[] = [];
  if (proofsValue !== undefined) {
    // A.2: absent means an empty list; if present it is an array of strings.
    if (!Array.isArray(proofsValue)) return invalid("step1.proofs-member");
    for (const p of proofsValue) {
      if (typeof p !== "string") return invalid("step1.proofs-member");
    }
    proofs = proofsValue as string[];
    if (proofs.length > (policy.maxProofs ?? 32)) return invalid("step1.proofs-count");
  }
  const actParsed = parseCompactJws(actText);
  if (!actParsed.ok) return invalid("step1.act-jws");
  const tokenParsed = parseCompactJws(tokenText);
  if (!tokenParsed.ok) return invalid("step1.token-jws");
  const act = actParsed.jws;
  const token = tokenParsed.jws;

  const actHeader = checkActHeader(act.header, names, actAlgs);
  if (!actHeader.ok) return invalid("step1.act-header");
  // R5: what A.2 lists is step 1 whichever JWS it concerns. The reference says step 2 and step 6.
  if (token.header.has("crit") || token.header.has("b64")) return invalid("step1.token-header");
  // N17: a JSON object with exactly the two members `domain` and `type`, both strings; the type is one this SDK has.
  const ascriptionClaim = act.payload.get(ASCRIPTION_CLAIM);
  if (!isObject(ascriptionClaim) || ascriptionClaim.size !== 2) return invalid("step1.ascription-claim");
  const ascription = ascriptionClaim.get("domain");
  const type = ascriptionClaim.get("type");
  if (typeof ascription !== "string" || typeof type !== "string") return invalid("step1.ascription-claim");
  if (!isDomainName(ascription)) return invalid("step1.ascription-domain");
  if (type !== TYPE_AAUTH) return invalid("step1.ascription-type");
  // A.2, N20: each of the two is a digest or is not there.
  const thread = act.payload.get(names.threadClaim);
  const inReplyTo = act.payload.get(names.replyClaim);
  if (!(thread === undefined || isDigest(thread)) || !(inReplyTo === undefined || isDigest(inReplyTo))) return invalid("step1.conversation-claim");
  const listed = new Set<string>();
  const proofsClaim = act.payload.get(names.proofsClaim);
  if (proofsClaim !== undefined) {
    // A.2: an array of strings, each the unpadded base64url SHA-256 of one proof (43 characters).
    if (!Array.isArray(proofsClaim)) return invalid("step1.proofs-claim");
    for (const d of proofsClaim) {
      if (!isDigest(d)) return invalid("step1.proofs-claim");
      listed.add(d);
    }
  }

  // ---- Step 2, offline part. Agent token per A.3: everything that needs no key. ----
  const reading = readAgentToken(token, tokenAlgs);
  if (!reading.ok) return invalid(reading.reason);
  const timeProblem = tokenTimeProblem(token, reading.iat, reading.exp, now, skew, maxTokenLifetime);
  if (timeProblem !== null) return invalid(timeProblem);
  const { issuer, provider, sub, cnfJwk, cnfAlg, actKey } = reading;
  // A.3: a token with `aud` names this relying party, by one of the identifiers an act's `aud` is compared with.
  const audiences = tokenAudiences(token.payload);
  if (audiences === null) return invalid("step2.aud-type");
  if (audiences !== undefined && !audiences.some((a) => ownIdentifiers.has(a))) return invalid("step2.aud");
  // N18: the mark is the string that the act's `ascription.domain` holds, character for character.
  if (!token.payload.has(names.markClaim)) return invalid("step2.mark-missing");
  if (token.payload.get(names.markClaim) !== ascription) return invalid("step2.mark");
  // P2, N8: policy, by exact string.
  if (policy.accept !== undefined && !policy.accept.some((entry) => accepts(entry, ascription, provider, type))) return invalid("step2.policy");
  // N19: a name that is never fetched is usable only where the pin that stands for the fetch is held.
  const pinnedPairs = deps.ascriptions.get(ascription);
  const pinnedKeys = deps.keys.pinned(issuer);
  if (pinnedPairs === undefined && isNeverFetched(ascription)) return invalid("step2.never-fetched-ascription");
  if (pinnedKeys === undefined && isNeverFetched(provider)) return invalid("step2.never-fetched-provider");
  // Section 4: a provider pinned with an empty list has no keys, whatever else the bundle says.
  if (pinnedKeys !== undefined && pinnedKeys.length === 0) return invalid("step2.pinned-no-keys");

  // ---- Step 3. Bind. ----
  const agent = act.payload.get("iss");
  if (typeof agent !== "string" || sub === null || agent !== sub) return invalid("step3.iss-sub");
  const idProblem = agentIdProblem(sub, provider);
  if (idProblem !== null) return invalid(idProblem);

  // ---- Step 4, offline part: the act's `alg` equals `cnf.jwk.alg`. ----
  if (actHeader.alg !== cnfAlg) return invalid("step4.alg");
  if (!precheckSignature(act, actHeader.alg).ok) return invalid("step4.signature-form");

  // ---- Step 5. Audience and freshness. ----
  const aud = act.payload.get("aud");
  if (typeof aud !== "string") return invalid("step5.aud-type"); // an array is invalid
  if (!ownIdentifiers.has(aud)) return invalid("step5.aud"); // exact string; never normalised
  const iat = act.payload.get("iat");
  const exp = act.payload.get("exp");
  if (typeof iat !== "number" || typeof exp !== "number") return invalid("step5.times");
  if (!(iat <= now + skew)) return invalid("step5.iat");
  if (!(now < exp)) return invalid("step5.exp");
  if (!(iat < exp)) return invalid("step5.exp-not-after-iat"); // step 5: `iat` < `exp`
  if (!(exp - iat <= maxActLifetime)) return invalid("step5.lifetime");
  const jti = act.payload.get("jti");
  // Section 3: a string of 1 to 128 UTF-8 bytes.
  if (typeof jti !== "string" || byteLength(jti) < 1 || byteLength(jti) > 128) return invalid("step5.jti");
  // A nonce that is not required is not read, whatever its type: it is an application claim.
  let nonce: string | undefined;
  if (policy.requireNonce === true) {
    if (!act.payload.has(names.nonceClaim)) return invalid("step5.nonce-missing");
    const n = act.payload.get(names.nonceClaim);
    if (typeof n !== "string") return invalid("step5.nonce-type"); // `null` included: it is there, and it is no string
    nonce = n;
  }

  // ---- Step 6. Listed proofs present. ----
  if (listed.size > 0) {
    const present = new Set(await Promise.all(proofs.map(proofDigest)));
    for (const d of listed) if (!present.has(d)) return invalid("step6.listed-proof-missing");
  }

  // ---- Step 2, N19: the ascription domain uses this provider with this type. The pin is the only thing that says so
  // here (W5), and it is exclusive. After every check that needs neither a pin nor a key, and before any key (N7). ----
  if (pinnedPairs === undefined) return invalid("step2.ascription-file");
  const pair = pinnedPairs.find((p) => p.provider === provider && p.type === type);
  if (pair === undefined) return invalid("step2.ascription-no-entry");

  // ---- Step 2, with keys: the token's signature. This is the first point at which keys are asked for. ----
  let providerJwk: JsonObject | undefined;
  const checkToken = async (set: KeySet): Promise<"ok" | "kid-miss" | "signature" | "invalid" | "key" | "key-private"> => {
    if (!set.ok || !Array.isArray(set.keys)) return "invalid";
    const jwk = selectKey(set.keys, reading.kid, reading.alg);
    if (jwk === "kid-miss") return "kid-miss";
    if (jwk === "no-single-key") return "invalid";
    // A.3: the provider's key that the token selects, fetched or pinned, has no member named `d` or `priv`,
    // whatever its `kty`. Only the selected key is looked at. The refusal is final: it is neither a `kid`
    // miss nor a failed signature, so N7's one refresh is not spent on it.
    if (jwk.has("d") || jwk.has("priv")) return "key-private";
    const key = checkPublicJwk(jwk, reading.alg); // kty/crv match alg; the row's key checks
    if (!key.ok) return "key";
    providerJwk = jwk;
    return (await verifyEquation(token, key.key, deps.mlDsa)) ? "ok" : "signature";
  };
  const firstSet = await deps.keys.get(issuer);
  let tokenOutcome = await checkToken(firstSet);
  // N7: the one retry is a single refresh of the same issuer's key set, on a `kid` miss or a signature
  // failure under a cached key. A.3: no key with the token's `kid` and `alg` is a `kid` miss, also when
  // another key carries that `kid`. Never another token, key, identifier or scheme. A signature that no key
  // could cure was refused above, before any key was asked for, so it cannot spend the refresh.
  const mayRefresh = tokenOutcome === "kid-miss" || (tokenOutcome === "signature" && firstSet.ok && firstSet.cached);
  if (mayRefresh) tokenOutcome = await checkToken(await deps.keys.refresh(issuer));
  if (tokenOutcome === "kid-miss") return invalid("step2.token-invalid"); // R6: one code for "no single key"
  if (tokenOutcome !== "ok" || providerJwk === undefined) return invalid(`step2.token-${tokenOutcome}`);

  // ---- Step 4. The act's signature verifies under `cnf.jwk`. ----
  if (!(await verifyEquation(act, actKey, deps.mlDsa))) return invalid("step4.signature");

  // Step 5's nonce read waits until both signatures have verified (V9), so that only a signed act makes this relying
  // party ask its store. It is only an early exit: the store decides again, atomically, in step 7.
  if (nonce !== undefined) {
    let live: unknown;
    try {
      live = await deps.store.nonceIsLive(nonce);
    } catch {
      return invalid("unavailable.store");
    }
    if (live === false) return invalid("step5.nonce");
    if (live !== true) return invalid("unavailable.store"); // R5: not an answer of the contract
  }

  // The facts about each proof are gathered here, before the commit, so that an evaluator that fails cannot
  // do so after the `jti` is spent. Nothing is written by this; the record is still built last (step 8).
  const actDigest = await sha256Base64url(act.signingInput);
  // SP5 (provisional): evaluators run here, after steps 1-6 and before the commit, so they also see acts that
  // step 7 then refuses as replays. If the specification answers "after the commit", this one call moves below it.
  const evaluateProofs = (): Promise<ProofCount> =>
    countProofs(
      proofs,
      listed,
      deps.proofEvaluators ?? [],
      { agent, provider, type, ascription, actKey: toReadOnly(cnfJwk), actDigest, actPayload: toReadOnly(act.payload), now },
      skew,
      names,
      actText,
      tokenText,
    );
  const count = await evaluateProofs();

  // ---- Step 7. Commit: one atomic step, decided by the store. A store that fails is not asked again:
  // the call may have committed, so the act is spent and the sender signs a new one. ----
  let committed: unknown;
  try {
    committed = await deps.store.commit(withoutPrototype<CommitRequest>({
      replayKey: [recipient, provider, type, agent, jti],
      keepUntil: Math.ceil(exp + skew),
      ...(nonce === undefined ? {} : { nonce }),
    }));
  } catch {
    return invalid("unavailable.store");
  }
  if (committed === "present") return invalid("step7.replay-or-nonce");
  if (committed !== "committed") return invalid("unavailable.store"); // not an answer of the contract

  // ---- Step 8. Record. ----
  return {
    valid: true,
    record: {
      act_digest: actDigest,
      agent,
      provider,
      ascription,
      type,
      delegators: count.delegators,
      ...(thread === undefined ? {} : { thread }),
      ...(inReplyTo === undefined ? {} : { in_reply_to: inReplyTo }),
      verified_at: now,
    },
    diagnostics: count.diagnostics,
    payload: act.payload,
    payloadBytes: act.payloadBytes,
    providerKey: providerJwk,
    ascriptionPin: Object.freeze({ domain: ascription, ...pair }),
  };
}
