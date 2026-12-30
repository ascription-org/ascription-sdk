import assert from "node:assert/strict";
import { test } from "node:test";
import { AscriptionError, pinnedKeys } from "../src/index.ts";
import { issueAgentToken, issueAgentTokenWith, makeKeyFile, type IssueAgentTokenInput } from "../src/provider.ts";
import { ed25519Key } from "../tools/synthetic.ts";
import { AGENT_ID, DOMAIN, FIXED, ISSUED, ISSUER, KID, agentEc, agentEd, agentMl, providerEc, providerEd, signerOf } from "./support/fixtures.ts";

const input: IssueAgentTokenInput = { signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: DOMAIN, now: () => ISSUED };
const rejects = (more: object, code: string) => assert.rejects(issueAgentTokenWith({ ...input, ...more }, FIXED), (e) => e instanceof AscriptionError && e.code === code);
const part = (token: string, i: number) => Buffer.from(token.split(".")[i]!, "base64url").toString();

test("O1: the exact header and payload of A.1, and no ps", async () => {
  const { agentToken, agentId } = await issueAgentTokenWith(input, FIXED);
  assert.equal(agentId, AGENT_ID);
  assert.equal(part(agentToken, 0), `{"alg":"Ed25519","typ":"aa-agent+jwt","kid":"${KID}"}`);
  assert.equal(part(agentToken, 1), `{"iss":"${ISSUER}","dwk":"aauth-agent.json","sub":"${AGENT_ID}","cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"${agentEd.jwk["x"]}","alg":"Ed25519"}},"ascription_domain":"operator.example","jti":"SYNTHETIC-t1","iat":${ISSUED},"exp":${ISSUED + 3600}}`);
});

test("O1, O2: cnf.jwk is written in one order, whatever the caller's; any member that is not its type's own is refused", async () => {
  const jwk = { alg: "Ed25519", x: agentEd.jwk["x"]!, crv: "Ed25519", kty: "OKP" };
  const { agentToken } = await issueAgentTokenWith({ ...input, agentPublicJwk: jwk }, FIXED);
  assert.notEqual(JSON.stringify(jwk), JSON.stringify(agentEd.jwk));
  assert.ok(part(agentToken, 1).includes(`"cnf":{"jwk":${JSON.stringify(agentEd.jwk)}}`));
  for (const extra of [{ kid: "SYNTHETIC-user-name" }, { use: "sig" }, { y: "AA" }, { key_ops: ["verify"] }, { ext: true }]) await rejects({ agentPublicJwk: { ...jwk, ...extra } }, "input.agent-key");
  assert.ok(await issueAgentTokenWith({ ...input, agentPublicJwk: agentEc.jwk }, FIXED));
});

test("C10: the clock option of issueAgentToken", async () => {
  let reads = 0;
  const { agentToken } = await issueAgentTokenWith({ ...input, now: () => (reads++, 1234567890) }, FIXED);
  assert.deepEqual([reads, (JSON.parse(part(agentToken, 1)) as { iat: number }).iat], [1, 1234567890]);
  for (const now of [() => { throw new Error("no clock"); }, () => 1.5]) await rejects({ now }, "input.clock");
  const { now: _, ...noClock } = input;
  const iat = (JSON.parse(part((await issueAgentToken(noClock)).agentToken, 1)) as { iat: number }).iat;
  assert.ok(Math.abs(iat - Date.now() / 1000) < 5);
});

test("O1, N3: every call draws a new 128-bit local part", async () => {
  const ids = new Set<string>();
  for (let i = 0; i < 20; i++) {
    const { agentId } = await issueAgentToken(input);
    assert.match(agentId, /^aauth:[A-Za-z0-9_-]{22}@operator\.example$/);
    ids.add(agentId);
  }
  assert.equal(ids.size, 20);
});

test("O1: a renewal keeps the agent's identifier; one that step 3 would refuse for this issuer is refused", async () => {
  const first = await issueAgentToken(input);
  const renewed = await issueAgentToken({ ...input, agentId: first.agentId });
  assert.equal(renewed.agentId, first.agentId);
  assert.notEqual(renewed.agentToken, first.agentToken);
  assert.equal((JSON.parse(part(renewed.agentToken, 1)) as { sub: string }).sub, first.agentId);
  for (const agentId of [null, 1, "", "x@operator.example", "aauth:x@other.example", "aauth:@operator.example", "aauth:a b@operator.example"]) await rejects({ agentId }, "input.agent-id");
});

test("O2: refusals", async () => {
  for (const issuer of ["https://operator.example/", "http://operator.example", "https://localhost", "https://Operator.example", 1]) await rejects({ issuer }, "input.issuer");
  for (const kid of [undefined, 1, "", "\ud800"]) await rejects({ kid }, "input.kid");
  for (const lifetimeSeconds of [0, 86401, 1.5, null, "60"]) await rejects({ lifetimeSeconds }, "input.lifetime");
  assert.ok(await issueAgentTokenWith({ ...input, lifetimeSeconds: 86400 }, FIXED));
  // O1: an exp of exactly 2^53 - 1 is written; one second more is not.
  const { agentToken } = await issueAgentTokenWith({ ...input, now: () => Number.MAX_SAFE_INTEGER - 9, lifetimeSeconds: 9 }, FIXED);
  assert.ok(part(agentToken, 1).endsWith('"exp":9007199254740991}'));
  await rejects({ now: () => Number.MAX_SAFE_INTEGER - 9, lifetimeSeconds: 10 }, "input.lifetime");
  const { alg: _, ...noAlg } = agentEd.jwk;
  for (const agentPublicJwk of [null, noAlg, { ...agentEd.jwk, alg: "EdDSA" }, { ...agentEc.jwk, alg: "ES384" }, { ...agentEd.jwk, d: "x" }, { ...agentEd.jwk, priv: "x" }, { ...agentEd.jwk, kty: "EC" }]) await rejects({ agentPublicJwk }, "input.agent-key");
  // 32 bytes each, but not a point of the curve.
  await rejects({ agentPublicJwk: { ...agentEc.jwk, y: agentEc.jwk["x"] } }, "input.agent-key");
});

test("a P-256 key under another name is refused for its alg, not by a later check", async () => {
  const es384 = { ...agentEc.jwk, alg: "ES384", kid: "k" };
  const { kid: _, ...agent } = es384;
  await assert.rejects(issueAgentTokenWith({ ...input, agentPublicJwk: agent }, FIXED), /alg is not a row of Appendix B/);
  assert.throws(() => makeKeyFile({ issuer: ISSUER, jwksUri: "https://keys.example/a", keys: [es384] }), /not a row of Appendix B/);
});

test("K8: an Ed25519 key that does not decode is refused when issuing and in the key file", async () => {
  const jwk = { ...agentEd.jwk, x: Buffer.from([2, ...new Uint8Array(31)]).toString("base64url") };
  await rejects({ agentPublicJwk: jwk }, "input.agent-key");
  assert.throws(() => makeKeyFile({ issuer: ISSUER, jwksUri: "https://keys.example/a", keys: [{ ...jwk, kid: "k" }] }), (e) => e instanceof AscriptionError && e.code === "input.keys");
});

test("O2, N6: the agent key may not be the provider's own key, however it is written", async () => {
  await rejects({ agentPublicJwk: providerEd.jwk }, "input.agent-key");
  const { kty, crv, x, alg } = providerEd.jwk;
  await rejects({ agentPublicJwk: { alg, x, crv, kty } }, "input.agent-key");
  await rejects({ signer: signerOf(providerEc), agentPublicJwk: providerEc.jwk }, "input.agent-key");
  assert.ok(await issueAgentTokenWith({ ...input, agentPublicJwk: ed25519Key("SYNTHETIC any other key. Published. Never use.").jwk }, FIXED));
});

test("C9, G8, K6: a faulty signer, an unknown member and a foreign ML-DSA implementation are refused", async () => {
  const wrong = signerOf(ed25519Key("SYNTHETIC wrong half. Published. Never use."));
  await rejects({ signer: { ...signerOf(providerEd), sign: wrong.sign } }, "signer.signature");
  await rejects({ agentID: "x" }, "input.options");
  await rejects({ mlDsa: { verify: () => true } }, "input.options");
});

// ---- makeKeyFile (O3-O5). The suite's create cases have the exact bytes; these are the other refusals. ----

const file = { issuer: ISSUER, jwksUri: "https://keys.example/a/jwks.json", keys: [{ ...providerEd.jwk, kid: KID }] };
const refusesFile = (more: object, code: string) => assert.throws(() => makeKeyFile({ ...file, ...more } as never), (e) => e instanceof AscriptionError && e.code === code, JSON.stringify(more));

test("O3, O4: two texts; the key set may be on another host; pinnedKeys takes what it holds", () => {
  const { metadata, keySet } = makeKeyFile(file);
  assert.equal(metadata, `{"issuer":"${ISSUER}","jwks_uri":"https://keys.example/a/jwks.json"}`);
  assert.equal(keySet, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"${providerEd.jwk["x"]}","alg":"Ed25519","kid":"${KID}"}]}`);
  pinnedKeys({ [ISSUER]: (JSON.parse(keySet) as { keys: unknown[] }).keys });
  assert.equal(makeKeyFile({ ...file, keys: [{ ...agentMl.jwk, kid: "m" }] }).keySet, `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"${agentMl.jwk["pub"]}","kid":"m"}]}`);
});

test("O5: refusals", () => {
  const key = file.keys[0]! as Record<string, unknown>;
  for (const issuer of ["https://localhost", `${ISSUER}/`, 1]) refusesFile({ issuer }, "input.issuer");
  for (const jwksUri of ["https://keys.example", "https://keys.example/", "https://keys.example:8443/a", "https://keys.example/a#b", "https://keys.example/../a", "https://keys.example/a b", 1]) refusesFile({ jwksUri }, "input.jwks-uri");
  const { alg: _a, ...noAlg } = key;
  const { kid: _k, ...noKid } = key;
  for (const bad of [null, "key", [], noAlg, noKid, { ...key, alg: "EdDSA" }, { ...key, kid: 1 }, { ...key, kid: "\ud800" }, { ...key, priv: "AA" }, { ...key, x: "AA" }, { ...key, crv: "Ed448" }, { ...key, y: "AA" }, { ...agentEc.jwk, y: agentEc.jwk["x"], kid: "e" }, { ...agentMl.jwk, pub: "AA", kid: "m" }]) refusesFile({ keys: [bad] }, "input.keys");
  for (const keys of [null, {}, "x"]) refusesFile({ keys }, "input.keys");
  refusesFile({ kid: "x" }, "input.options");
});
