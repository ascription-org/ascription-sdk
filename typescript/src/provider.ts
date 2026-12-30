// The provider's side: issuing agent tokens, and writing the key file. A separate entry point, `@ascription/sdk/provider` (G6).
//
// The token is the pinned AAuth agent token, unchanged (A.1).

import { APPENDIX_B_ALGS, compareWithActKey, isImplementedAlg, isOwnMlDsa, type MlDsaVerifier } from "./algorithms.ts";
import { AscriptionError, readSettings, readClock } from "./errors.ts";
import { isDomainName } from "./host.ts";
import { parseCompactJws } from "./jws.ts";
import { AGENT_ID_SCHEME, AGENT_TOKEN_DWK, AGENT_TOKEN_TYP, WIRE_NAMES as NAMES } from "./names.ts";
import { checkSigner, publicMembers, random128, readJwk, signCompact, type PublicJwk, type Signer } from "./signer.ts";
import { toPlain } from "./strict_json.ts";
import { agentIdProblem, isGroupIdentifierForm, isProviderIdentifier, providerOf, readAgentToken } from "./verify.ts";

export const MAX_TOKEN_LIFETIME = 24 * 60 * 60;
export const DEFAULT_TOKEN_LIFETIME = 60 * 60;

export interface IssueAgentTokenInput {
  /** The provider's key. */
  readonly signer: Signer;
  /** The provider: `https://` and a host, nothing after it (A.3). */
  readonly issuer: string;
  /** The provider key's identifier, as relying parties have pinned it. */
  readonly kid: string;
  /** The agent's public key, with its `alg` and its type's own members, and no other (N4): a signer's `publicJwk` fits. */
  readonly agentPublicJwk: PublicJwk;
  /**
   * The mark (N18): the domain in whose name this agent may sign acts, without `https://`. Your own domain, or that of a
   * firm whose agent you run. There is no default, because it is your decision for this agent. The SDK cannot check
   * your duties:
   * - mark a domain only at the request of the party that proved to you that it controls the domain, never from a value
   *   that an agent or a tenant supplies;
   * - never mark one agent identifier for two domains: a renewal with `agentId` passes the same domain as before;
   * - stop when the arrangement ends.
   */
  readonly ascriptionDomain: string;
  /**
   * The agent's existing identifier, to renew its token: `agentId` as an earlier call returned it. Leave it out for
   * a new agent. It must not contain or derive from a user identifier (N3); the SDK cannot check that.
   */
  readonly agentId?: string;
  /** Whole seconds, 1 to 86400. Default 3600. */
  readonly lifetimeSeconds?: number;
  /**
   * The clock, in whole seconds since the epoch, read once. Default: the system's, rounded down. It weakens no
   * check: with a wrong clock you make what recipients refuse.
   */
  readonly now?: () => number;
  /** ML-DSA for a runtime that has none; needed there to sign with an ML-DSA provider key (K6). */
  readonly mlDsa?: MlDsaVerifier;
}

export interface IssuedAgentToken {
  readonly agentToken: string;
  /** The identifier in the token: the one given, or a new one from 128 random bits (N3). Keep it for the renewal. */
  readonly agentId: string;
}

/** What `issueAgentToken` draws at random. Tests fix it. */
export interface FixedToken {
  readonly jti: string;
  readonly local: string;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Issues the agent token that names an agent's key and, as the mark, the domain it may sign acts for (A.3, N18).
 */
export async function issueAgentToken(input: IssueAgentTokenInput): Promise<IssuedAgentToken> {
  return issueAgentTokenWith(input, { jti: random128(), local: random128() });
}

/** For tests; not documented. */
export async function issueAgentTokenWith(options: IssueAgentTokenInput, fixed: FixedToken): Promise<IssuedAgentToken> {
  const input = readSettings(options, "issueAgentToken", ["signer", "issuer", "kid", "agentPublicJwk", "ascriptionDomain", "agentId", "lifetimeSeconds", "now", "mlDsa"], "input.options", "input.options") as { readonly [K in keyof IssueAgentTokenInput]: unknown };
  const { mlDsa } = input;
  if (!isOwnMlDsa(mlDsa)) throw new AscriptionError("input.options", "mlDsa must be the export of @ascription/sdk/ml-dsa");
  const by = checkSigner(input.signer);
  const now = readClock(input.now);
  if (typeof input.issuer !== "string" || !isProviderIdentifier(input.issuer)) {
    throw new AscriptionError("input.issuer", "issuer must be https:// and a host name, with nothing after it");
  }
  if (typeof input.kid !== "string" || input.kid === "" || !input.kid.isWellFormed()) {
    throw new AscriptionError("input.kid", "kid must be a non-empty string");
  }
  const lifetime = input.lifetimeSeconds === undefined ? DEFAULT_TOKEN_LIFETIME : input.lifetimeSeconds;
  if (typeof lifetime !== "number" || !Number.isInteger(lifetime) || lifetime < 1 || lifetime > MAX_TOKEN_LIFETIME) {
    throw new AscriptionError("input.lifetime", `lifetimeSeconds must be a whole number from 1 to ${MAX_TOKEN_LIFETIME}`);
  }
  // O1: as in `createAct` (C13), a token never carries a rounded `exp`.
  if (!Number.isSafeInteger(now + lifetime)) throw new AscriptionError("input.lifetime", "the token would expire after 2^53 - 1 seconds");
  const read = readJwk(input.agentPublicJwk);
  const agentAlg = read?.get("alg");
  if (read === null || !isImplementedAlg(agentAlg)) throw new AscriptionError("input.agent-key", "the agent key's alg is not a row of Appendix B");
  const agent = publicMembers(toPlain(read), agentAlg); // O1, O4: written in one order, whatever the caller's
  if (!agent.ok) throw new AscriptionError("input.agent-key", `the agent key was refused: ${agent.why}`);
  // O2, N4: the token travels with every act, and a `kid` or any other member could carry a user's name.
  for (const name of read.keys()) {
    if (!Object.hasOwn(agent.jwk, name)) throw new AscriptionError("input.agent-key", `the agent key has a member that is not its type's own: ${name}`);
  }
  // N6: an agent key signs only acts, so it cannot be the key that signs tokens.
  if (compareWithActKey(agent.jwk, by.jwk) === "same") throw new AscriptionError("input.agent-key", "the agent key is the provider's own key");

  if (!isDomainName(input.ascriptionDomain)) {
    throw new AscriptionError("input.ascription-domain", "ascriptionDomain is required: a domain name such as firm.example, with nothing before or after it");
  }

  const given: unknown = input.agentId;
  if (given !== undefined && (typeof given !== "string" || agentIdProblem(given, providerOf(input.issuer)) !== null)) {
    throw new AscriptionError("input.agent-id", "agentId is not an agent identifier of this issuer");
  }
  const agentId = given ?? `${AGENT_ID_SCHEME}${fixed.local}@${providerOf(input.issuer)}`;
  const payload = {
    iss: input.issuer,
    dwk: AGENT_TOKEN_DWK,
    sub: agentId,
    cnf: { jwk: agent.jwk },
    [NAMES.markClaim]: input.ascriptionDomain,
    jti: fixed.jti,
    iat: now,
    exp: now + lifetime,
  };
  const agentToken = await signCompact(by, JSON.stringify({ alg: by.alg, typ: AGENT_TOKEN_TYP, kid: input.kid }), JSON.stringify(payload), mlDsa);

  // What a relying party would check without the key, on the text that is handed out.
  const back = parseCompactJws(agentToken);
  const token = back.ok ? readAgentToken(back.jws, new Set(APPENDIX_B_ALGS)) : null;
  if (token === null || !token.ok || token.sub === null || agentIdProblem(token.sub, token.provider) !== null) {
    throw new AscriptionError("signer.signature", "the new token does not read back");
  }
  return { agentToken, agentId };
}

export interface MakeKeyFileInput {
  /** The provider: `https://` and a host, nothing after it (A.3). */
  readonly issuer: string;
  /** Where you will serve `keySet`: `https://`, a host, no port, and a plain path; no query. */
  readonly jwksUri: string;
  /** Public keys, each with `alg` and `kid`, as `pinnedKeys` takes them. An empty list withdraws every key. */
  readonly keys: readonly PublicJwk[];
}

export interface KeyFile {
  /** To serve at `{issuer}/.well-known/aauth-agent.json`. */
  readonly metadata: string;
  /** To serve at `jwksUri`. */
  readonly keySet: string;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * The two texts a provider publishes (A.1). It writes no file and opens no connection.
 *
 * Taking a key out of the file withdraws it only for relying parties that fetch the file, and only once their
 * cached copy is too old (N7). One that pinned the key never sees its removal.
 */
export function makeKeyFile(options: MakeKeyFileInput): KeyFile {
  const input = readSettings(options, "makeKeyFile", ["issuer", "jwksUri", "keys"], "input.options", "input.options") as { readonly [K in keyof MakeKeyFileInput]: unknown };
  if (typeof input.issuer !== "string" || !isProviderIdentifier(input.issuer)) {
    throw new AscriptionError("input.issuer", "issuer must be https:// and a host name, with nothing after it");
  }
  // SP12: the only form written is that of N16, a group identifier's.
  if (typeof input.jwksUri !== "string" || !isGroupIdentifierForm(input.jwksUri)) {
    throw new AscriptionError("input.jwks-uri", "jwksUri must be https://, a host, no port, and a plain path with no query");
  }
  const no = (i: number, why: string): never => {
    throw new AscriptionError("input.keys", `key ${i} was refused: ${why}`);
  };
  if (!Array.isArray(input.keys)) throw new AscriptionError("input.keys", "keys must be an array");
  const seen = new Set<string>();
  const keys = Array.from(input.keys as readonly unknown[], (given, i) => {
    const read = readJwk(given) ?? no(i, "not a JSON object");
    const alg = read.get("alg");
    if (!isImplementedAlg(alg)) return no(i, "its alg is missing or not a row of Appendix B");
    const kid = read.get("kid");
    if (typeof kid !== "string" || kid === "") return no(i, "it has no kid");
    const key = publicMembers(toPlain(read), alg);
    if (!key.ok) return no(i, key.why);
    for (const name of read.keys()) if (name !== "kid" && !Object.hasOwn(key.jwk, name)) no(i, `it has a member that is not its type's own: ${name}`);
    const id = JSON.stringify([kid, alg]);
    if (seen.has(id)) no(i, "another key has the same kid and alg, so no token could name either");
    seen.add(id);
    return { ...key.jwk, kid };
  });
  return { metadata: JSON.stringify({ issuer: input.issuer, jwks_uri: input.jwksUri }), keySet: JSON.stringify({ keys }) };
}
