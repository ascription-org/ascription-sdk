// Synthetic signers for tests. Every seed is a published label.

import type { CreateActInput } from "../../src/index.ts";
import type { Signer } from "../../src/signer.ts";
import { ed25519Key, es256Key, mlDsaKey, signBytes, type SyntheticKey } from "../../tools/synthetic.ts";
import { TYPE_AAUTH } from "../../src/names.ts";
import { issueAgentTokenWith, type FixedToken } from "../../src/provider.ts";

export const signerOf = (key: SyntheticKey): Signer => ({ alg: key.alg, publicJwk: key.jwk, sign: async (bytes) => signBytes(key, bytes) });

export const NOW = 1797000000;
export const ISSUER = "https://operator.example";
/** The provider is its own ascription domain in the fixtures, unless a test says otherwise. */
export const DOMAIN = "operator.example";
export const PINS = { [DOMAIN]: [{ provider: DOMAIN, type: TYPE_AAUTH }] };
/** When the fixtures' tokens are issued. */
export const ISSUED = NOW - 10;
export const KID = "SYNTHETIC-op-key-1";
export const FIXED: FixedToken = { jti: "SYNTHETIC-t1", local: "Qm7tX2vR9cLp4ZsW8nKd3A" };
export const AGENT_ID = `aauth:${FIXED.local}@operator.example`;

const seed = (what: string) => `SYNTHETIC ${what} for SDK tests. Published. Never use.`;
export const providerEd = ed25519Key(seed("provider Ed25519"));
export const providerEc = es256Key(seed("provider ES256"));
export const agentEd = ed25519Key(seed("agent Ed25519"));
export const agentEc = es256Key(seed("agent ES256"));
export const agentMl = mlDsaKey(seed("agent ML-DSA-44"), "ML-DSA-44");

export async function tokenFor(agent: SyntheticKey, provider: SyntheticKey = providerEd, issued: number = ISSUED, ascriptionDomain: string = DOMAIN): Promise<string> {
  const { agentToken } = await issueAgentTokenWith({ signer: signerOf(provider), issuer: ISSUER, kid: KID, agentPublicJwk: agent.jwk, ascriptionDomain, now: () => issued }, FIXED);
  return agentToken;
}

export async function actInput(agent: SyntheticKey = agentEd, more: Partial<CreateActInput> = {}): Promise<CreateActInput> {
  return { signer: signerOf(agent), agentToken: await tokenFor(agent), aud: "https://data.example", claims: { request: { action: "summarize" } }, now: () => NOW, ...more };
}
