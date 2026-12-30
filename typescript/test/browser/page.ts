// What runs inside the browser for `npm run browsers`. It uses the built package by its public names, through an
// import map, as an application would. The keys are made here and thrown away, or are published synthetic seeds.

import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import type { CreateActInput, Policy, RelyingParty, Signer, VerifyResult } from "../../src/index.ts";
import { syntheticProofEvaluator, type SyntheticProofState } from "../support/synthetic_proof_format.ts";

export interface BrowserCase {
  readonly id: string;
  readonly now: number;
  readonly relyingParty: RelyingParty;
  readonly policy: Policy;
  readonly pinnedKeys: Record<string, unknown[]>;
  readonly ascriptionPins: Record<string, Array<{ provider: string; type: string }>>;
  readonly proofState: SyntheticProofState;
  readonly issuedNonces: string[];
  readonly before: string[];
  readonly bundle: string;
}

export interface BrowserReport {
  readonly userAgent: string;
  readonly nativeMlDsa: boolean;
  /** One line per step, `ok` or what went wrong. */
  readonly steps: Record<string, string>;
  readonly vectors: Record<string, unknown>;
  readonly blocked: string[];
}

const load = async <T>(name: string): Promise<T> => (await import(name)) as T;
const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);

const ML = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 } as const;
const b64u = (b: Uint8Array): string => btoa(String.fromCharCode(...b)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

async function run(cases: readonly BrowserCase[]): Promise<BrowserReport> {
  const blocked: string[] = [];
  addEventListener("securitypolicyviolation", (e) => blocked.push(`${e.violatedDirective} ${e.blockedURI}`));

  const { createAct, createVerifier, pinnedAscriptions, pinnedKeys, TYPE_AAUTH, signerFromCryptoKey, OneProcessMemoryStore, AscriptionError } = await load<typeof import("../../src/index.ts")>("@ascription/sdk");
  const { issueAgentToken } = await load<typeof import("../../src/provider.ts")>("@ascription/sdk/provider");
  const { mlDsa } = await load<typeof import("../../src/ml_dsa.ts")>("@ascription/sdk/ml-dsa");

  const nativeMlDsa = await crypto.subtle.generateKey("ML-DSA-44", false, ["sign", "verify"]).then(() => true, () => false);

  const native = async (params: AlgorithmIdentifier | EcKeyGenParams): Promise<Signer> => {
    const pair = (await crypto.subtle.generateKey(params, false, ["sign", "verify"])) as CryptoKeyPair;
    return signerFromCryptoKey(pair.privateKey, (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, unknown>);
  };
  const inJavaScript = (alg: keyof typeof ML, label: string) => async (): Promise<Signer> => {
    const seed = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes(`SYNTHETIC ${label} ${alg} browser key. Published. Never use.`))));
    const { publicKey, secretKey } = ML[alg].keygen(seed);
    return { alg, publicJwk: { kty: "AKP", alg, pub: b64u(publicKey) }, sign: (m) => ML[alg].sign(m, secretKey) };
  };

  const steps: Record<string, string> = {};
  const say = (r: VerifyResult): string => (r.valid ? "valid" : `${r.step} ${r.reason}`);
  const expect = (name: string, got: string, want: string): void => {
    steps[name] = got === want ? "ok" : `expected ${want}, got ${got}`;
  };

  const rows: Array<[name: string, provider: () => Promise<Signer>, agent: () => Promise<Signer>]> = [
    ["Ed25519", () => native({ name: "Ed25519" }), () => native({ name: "Ed25519" })],
    ["ES256", () => native({ name: "ECDSA", namedCurve: "P-256" }), () => native({ name: "ECDSA", namedCurve: "P-256" })],
    ...(Object.keys(ML) as Array<keyof typeof ML>).map((alg) => [`${alg}, signed in JavaScript`, inJavaScript(alg, "provider"), inJavaScript(alg, "agent")] as (typeof rows)[number]),
    ...(nativeMlDsa ? [["ML-DSA-44, signed by the browser", () => native("ML-DSA-44"), () => native("ML-DSA-44")] as (typeof rows)[number]] : []),
  ];
  for (const [name, makeProvider, makeAgent] of rows) {
    try {
      const domain = "operator.example";
      const issuer = `https://${domain}`;
      const [provider, agent] = [await makeProvider(), await makeAgent()];
      const { agentToken, agentId } = await issueAgentToken({ signer: provider, issuer, kid: "SYNTHETIC-k", agentPublicJwk: agent.publicJwk, ascriptionDomain: domain, mlDsa });
      const input: CreateActInput = { signer: agent, agentToken, aud: "https://data.example", claims: { request: { action: "summarize" } }, mlDsa };
      const { bundle, actDigest } = await createAct(input);
      const verifier = () => createVerifier({ recipient: { origin: "https://data.example" }, keys: pinnedKeys({ [issuer]: [{ ...provider.publicJwk, kid: "SYNTHETIC-k" }] }), ascriptions: pinnedAscriptions({ [domain]: [{ provider: domain, type: TYPE_AAUTH }] }), store: new OneProcessMemoryStore(), mlDsa });

      const v = verifier();
      const r = await v.verify(bundle);
      expect(`${name}: issue, create, verify`, say(r), "valid");
      if (r.valid) expect(`${name}: the record`, JSON.stringify([r.record.act_digest, r.record.agent, r.record.provider, r.record.ascription, r.tier]), JSON.stringify([actDigest, agentId, domain, domain, "provider alone"]));
      expect(`${name}: a second look is a replay`, say(await v.verify(bundle)), "7 step7.replay-or-nonce");

      // The same act and token, each with the signature of another of its kind: well formed, and wrong.
      const swap = (mine: string, other: string): string => mine.slice(0, mine.lastIndexOf(".")) + other.slice(other.lastIndexOf("."));
      const read = (b: Uint8Array) => JSON.parse(new TextDecoder().decode(b)) as Record<string, string>;
      const [one, two] = [read(bundle), read((await createAct(input)).bundle)];
      const otherToken = (await issueAgentToken({ signer: provider, issuer, kid: "SYNTHETIC-k", agentPublicJwk: agent.publicJwk, ascriptionDomain: domain, mlDsa })).agentToken;
      const act = "signed_act";
      const token = "agent_token";
      expect(`${name}: another act's signature`, say(await verifier().verify(bytes(JSON.stringify({ ...one, [act]: swap(one[act]!, two[act]!) })))), "4 step4.signature");
      expect(`${name}: another token's signature`, say(await verifier().verify(bytes(JSON.stringify({ ...one, [token]: swap(one[token]!, otherToken) })))), "2 step2.token-signature");
    } catch (e) {
      steps[`${name}: no exception`] = String(e);
    }
  }

  const vectors: Record<string, unknown> = {};
  for (const c of cases) {
    const store = new OneProcessMemoryStore({ now: () => c.now });
    for (const n of c.issuedNonces) store.addNonce(n);
    try {
      const v = createVerifier({ recipient: c.relyingParty, keys: pinnedKeys(c.pinnedKeys), ascriptions: pinnedAscriptions(c.ascriptionPins), store, policy: c.policy, proofEvaluators: [syntheticProofEvaluator(c.proofState)], mlDsa, now: () => c.now });
      for (const b of c.before) await v.verify(bytes(b));
      const r = await v.verify(bytes(c.bundle));
      vectors[c.id] = r.valid ? { valid: true, tier: r.tier, record: r.record } : r;
    } catch (e) {
      vectors[c.id] = e instanceof AscriptionError ? { valid: false, step: 0, reason: e.code } : { exception: String(e) };
    }
  }
  return { userAgent: navigator.userAgent, nativeMlDsa, steps, vectors, blocked };
}

const out = document.getElementById("out")!;
let body: unknown;
try {
  if (!isSecureContext) throw new Error("not a secure context, so there is no WebCrypto here");
  body = await run((await (await fetch("/cases.json")).json()) as BrowserCase[]);
} catch (e) {
  body = { userAgent: navigator.userAgent, failed: String(e) };
}
await fetch(`/result${location.search}`, { method: "POST", body: JSON.stringify(body) });
out.textContent = "done";
