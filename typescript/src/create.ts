// Creating an act: the sender's side of section 3.

import { APPENDIX_B_ALGS, compareWithActKey, isOwnMlDsa, type MlDsaVerifier } from "./algorithms.ts";
import { checkProofs, writeBundle } from "./attach.ts";
import { isDigest, sha256Base64url } from "./base64url.ts";
import { AscriptionError, readSettings, readClock } from "./errors.ts";
import { isDomainName } from "./host.ts";
import { parseCompactJws } from "./jws.ts";
import { notJsonData } from "./keys.ts";
import { ASCRIPTION_CLAIM, WIRE_NAMES as NAMES, TYPE_AAUTH } from "./names.ts";
import { proofDigest } from "./proofs.ts";
import { checkSigner, random128, signCompact, unsignedCompact, type Signer } from "./signer.ts";
import { toPlain } from "./strict_json.ts";
import { agentIdProblem, readAgentToken, tokenAudiences } from "./verify.ts";

export const MAX_ACT_LIFETIME = 300;
export const DEFAULT_ACT_LIFETIME = 120;

/**
 * C3: what no claim of the caller may be named: the claims of an act (section 3), and the mark. The specification lets
 * an act carry the mark's name as an application claim that nobody reads; refusing to write it is this SDK's choice,
 * because there it could only mislead. The bundle's member names are not claims of an act, so they are free.
 */
export const RESERVED_CLAIMS: readonly string[] = Object.freeze(["iss", "aud", "iat", "exp", "jti", ASCRIPTION_CLAIM, NAMES.nonceClaim, NAMES.proofsClaim, NAMES.threadClaim, NAMES.replyClaim, NAMES.markClaim]);

export interface CreateActInput {
  /** The agent's own key: the one the token's `cnf.jwk` names. It should sign nothing but acts (N6). */
  readonly signer: Signer;
  /** The provider's agent token for this agent, a compact JWS. */
  readonly agentToken: string;
  /**
   * The recipient (section 3, To): the `iss` of the recipient's last verified act to this agent; else the origin
   * being contacted; else the identifier that was given; for a group, the group's identifier. The caller decides.
   */
  readonly aud: string;
  /**
   * Application claims: a plain object of JSON data. An integer beyond 2^53 cannot be held exactly by a JavaScript
   * number. They are written in your order, except that a JavaScript object always lists names that are whole
   * numbers ("1", "10") first, in rising order. A claim of the act itself (`iss`, `aud`, `iat`, `exp`, `jti`,
   * `ascription`, `nonce`, `proof_digests`, `thread`, `in_reply_to`) is refused, and so is `ascription_domain`: the mark
   * belongs in the provider's agent token.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Standing proofs to carry; an approval comes later, through `attachProofs` (C6). Each one's digest is listed in the signed act, so a recipient that lacks one refuses the act. */
  readonly proofs?: readonly string[];
  /** A nonce the recipient issued for an act. */
  readonly nonce?: string;
  /**
   * The act that started the conversation: the digest that act's own `thread` holds, or that act's digest if it is the
   * one you answer and has no `thread`. The first act of a conversation carries none. Nothing is checked but the form.
   */
  readonly thread?: string;
  /** The digest of the act that this act answers. Nothing is checked but the form. */
  readonly inReplyTo?: string;
  /** Whole seconds, 1 to 300; more only with `recipientMaxActLifetimeSeconds`. Default 120. */
  readonly lifetimeSeconds?: number;
  /**
   * What you say the recipient's policy allows, in whole seconds. With it, `lifetimeSeconds` may be anything up to it.
   * Whoever holds the bundle can present the act until it expires, and a group's late joiners accept it until then. A
   * recipient with the default policy refuses every act of more than 300 seconds.
   */
  readonly recipientMaxActLifetimeSeconds?: number;
  /**
   * The clock, in whole seconds since the epoch, read once. Default: the system's, rounded down. It weakens no
   * check: with a wrong clock you make what recipients refuse.
   */
  readonly now?: () => number;
  /** ML-DSA for a runtime that has none; needed there to create an ML-DSA act (K6). */
  readonly mlDsa?: MlDsaVerifier;
}

export interface CreatedAct {
  /** The bundle to send, as UTF-8 JSON bytes. */
  readonly bundle: Uint8Array;
  /** The act's digest (step 8): what an approval names (N12). */
  readonly actDigest: string;
}

/** What `createAct` draws at random. Tests fix it, to compare two implementations byte for byte. */
export interface Fixed {
  readonly jti: string;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Creates and signs one act, and returns the bundle to send. Every call makes a new `jti`, so every call is a new act.
 */
export async function createAct(input: CreateActInput): Promise<CreatedAct> {
  return createActWith(input, { jti: random128() });
}

/** Not exported by the package: a repeated `jti` is a replay at the recipient. */
export async function createActWith(given: CreateActInput, fixed: Fixed): Promise<CreatedAct> {
  const input = readSettings(given, "createAct", ["signer", "agentToken", "aud", "claims", "proofs", "nonce", "thread", "inReplyTo", "lifetimeSeconds", "recipientMaxActLifetimeSeconds", "now", "mlDsa"], "input.options", "input.options") as { readonly [K in keyof CreateActInput]: unknown };
  const { mlDsa } = input;
  if (!isOwnMlDsa(mlDsa)) throw new AscriptionError("input.options", "mlDsa must be the export of @ascription/sdk/ml-dsa");
  const by = checkSigner(input.signer);
  const now = readClock(input.now);

  const parsed = typeof input.agentToken === "string" ? parseCompactJws(input.agentToken) : null;
  if (parsed === null || !parsed.ok) throw new AscriptionError("token.malformed", "the agent token is not a compact JWS");
  // C11: what every recipient refuses, whatever its clock, policy and keys. Then expiry; nothing else by the clock.
  const agentToken = input.agentToken as string;
  const token = readAgentToken(parsed.jws, new Set(APPENDIX_B_ALGS));
  const malformed = (why: string): never => {
    throw new AscriptionError("token.malformed", `the agent token was refused: ${why}`);
  };
  if (!token.ok) return malformed(token.reason);
  const { sub } = token;
  if (sub === null) return malformed("it has no sub");
  const idProblem = agentIdProblem(sub, token.provider);
  if (idProblem !== null) return malformed(idProblem);
  // The value of a numeric `nbf` is the recipient's to judge; one that is no number needs no clock.
  const { payload: tokenClaims } = parsed.jws;
  if (tokenClaims.has("nbf") && typeof tokenClaims.get("nbf") !== "number") return malformed("its nbf is not a number");
  // Nor does the type of `aud`; whom it names is the recipient's to judge.
  if (tokenAudiences(tokenClaims) === null) return malformed("its aud is neither a string nor an array of strings");
  // N17, N18: a mark that no act could name: every recipient refuses the act that would carry it.
  const mark = tokenClaims.get(NAMES.markClaim);
  if (!isDomainName(mark)) return malformed("its mark is missing or is not a domain name");
  if (!(token.iat < token.exp)) return malformed("its exp is not after its iat");
  if (!(now < token.exp)) throw new AscriptionError("token.expired", "the agent token has expired");
  if (token.cnfAlg !== by.alg || compareWithActKey(by.jwk, toPlain(token.cnfJwk)) !== "same") {
    throw new AscriptionError("signer.not-token-key", "the signer is not the key the agent token names");
  }

  if (typeof input.aud !== "string" || !input.aud.isWellFormed()) {
    throw new AscriptionError("input.aud", "aud must be one string");
  }
  const lifetime = input.lifetimeSeconds === undefined ? DEFAULT_ACT_LIFETIME : input.lifetimeSeconds;
  const longest = input.recipientMaxActLifetimeSeconds === undefined ? MAX_ACT_LIFETIME : input.recipientMaxActLifetimeSeconds;
  if (typeof longest !== "number" || !Number.isSafeInteger(longest) || longest < 1) {
    throw new AscriptionError("input.lifetime", "recipientMaxActLifetimeSeconds must be a whole number from 1");
  }
  if (typeof lifetime !== "number" || !Number.isInteger(lifetime) || lifetime < 1 || lifetime > longest) {
    throw new AscriptionError("input.lifetime", `lifetimeSeconds must be a whole number from 1 to ${longest}`);
  }
  // C13: above 2^53 - 1 a number no longer holds every integer, and the act would carry a rounded `exp`.
  if (!Number.isSafeInteger(now + lifetime)) throw new AscriptionError("input.lifetime", "the act would expire after 2^53 - 1 seconds");
  if (input.nonce !== undefined && (typeof input.nonce !== "string" || !input.nonce.isWellFormed())) {
    throw new AscriptionError("input.nonce", "nonce must be a string");
  }
  if (input.thread !== undefined && !isDigest(input.thread)) throw new AscriptionError("input.thread", "thread must be an act's digest: 43 base64url characters");
  if (input.inReplyTo !== undefined && !isDigest(input.inReplyTo)) throw new AscriptionError("input.in-reply-to", "inReplyTo must be an act's digest: 43 base64url characters");
  const proofs = input.proofs === undefined ? [] : input.proofs;
  const carried = checkProofs(proofs, null, agentToken);

  const claims: unknown = input.claims === undefined ? {} : input.claims;
  const notData = typeof claims !== "object" || claims === null || Array.isArray(claims) ? "not an object" : notJsonData(claims, 0);
  if (notData !== null) throw new AscriptionError("input.claims", `claims are not JSON data: ${notData}`);
  const own = claims as Readonly<Record<string, unknown>>;
  for (const name of RESERVED_CLAIMS) {
    if (!Object.hasOwn(own, name)) continue;
    const why = name === NAMES.markClaim ? "the mark belongs in the provider's agent token, and in an act it could only mislead" : "it is a claim of the act itself";
    throw new AscriptionError("input.reserved-claim", `the claim ${name} may not be a claim of the caller: ${why}`);
  }

  // Written before anything is awaited, so that what was checked is what is signed.
  const written = Object.entries(own).map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`);

  // The payload is written member by member, so that a claim whose name looks like a number keeps its place.
  const digests = await Promise.all(carried.map(proofDigest));
  const members: Array<[string, unknown]> = [
    ["iss", sub],
    ["aud", input.aud],
    [ASCRIPTION_CLAIM, { domain: mark, type: TYPE_AAUTH }],
    ["iat", now],
    ["exp", now + lifetime],
    ["jti", fixed.jti],
    ...(input.nonce === undefined ? [] : [[NAMES.nonceClaim, input.nonce] as [string, unknown]]),
    ...(digests.length === 0 ? [] : [[NAMES.proofsClaim, digests] as [string, unknown]]),
  ];
  const conversation: Array<[string, unknown]> = [
    ...(input.thread === undefined ? [] : [[NAMES.threadClaim, input.thread] as [string, unknown]]),
    ...(input.inReplyTo === undefined ? [] : [[NAMES.replyClaim, input.inReplyTo] as [string, unknown]]),
  ];
  const write = (list: ReadonlyArray<[string, unknown]>): string[] => list.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`);
  const payload = `{${[...write(members), ...written, ...write(conversation)].join()}}`;

  const header = JSON.stringify({ alg: by.alg, typ: NAMES.actTyp });
  // C3: the bounds are checked before the signer is asked. A signature's length depends only on its algorithm.
  writeBundle(unsignedCompact(by.alg, header, payload), agentToken, carried);
  const act = await signCompact(by, header, payload, mlDsa);
  return {
    bundle: writeBundle(act, agentToken, carried),
    actDigest: await sha256Base64url(new TextEncoder().encode(act.slice(0, act.lastIndexOf(".")))),
  };
}
