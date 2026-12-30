import assert from "node:assert/strict";
import { test } from "node:test";
import { AscriptionError, OneProcessMemoryStore, attachProofs, createVerifier, pinnedAscriptions, pinnedKeys, type ProofEvaluator } from "../src/index.ts";
import { createActWith } from "../src/create.ts";
import { b64uJson } from "../tools/synthetic.ts";
import { ISSUER, KID, NOW, PINS, actInput, agentEd, providerEc, providerEd } from "./support/fixtures.ts";

const fixed = { jti: "SYNTHETIC-7c1e" };
const made = await createActWith(await actInput(agentEd, { proofs: ["standing"] }), fixed);
const bytes = (v: unknown) => new TextEncoder().encode(typeof v === "string" ? v : JSON.stringify(v));
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const members = JSON.parse(text(made.bundle)) as { "signed_act": string; "agent_token": string; "proofs": string[] };
const { "signed_act": act, "agent_token": token } = members;
const refuses = (b: unknown, p: unknown, code: string) => assert.throws(() => attachProofs(b as Uint8Array, p as string[]), (e) => e instanceof AscriptionError && e.code === code, code);
const typed = (typ: string) => `${b64uJson({ typ })}.not*base64.AAAA`;

test("C7: an approval attached after signing counts, and the act's digest does not change", async () => {
  const approval: ProofEvaluator = (p, c) => (p !== "approval" ? null : { verifiedForUser: true, userId: "SYNTHETIC-user", verifiedUnderKey: providerEc.jwk, namedAgentId: c.agent, validUntil: NOW + 1, coversAct: true, kind: "approval", approvedActDigest: made.actDigest, userTiedToActByLocalState: true, bearer: false, issuedForAccess: false });
  const v = createVerifier({ recipient: { origin: "https://data.example" }, keys: pinnedKeys({ [ISSUER]: [{ ...providerEd.jwk, kid: KID }] }), ascriptions: pinnedAscriptions(PINS), store: new OneProcessMemoryStore({ now: () => NOW }), proofEvaluators: [approval], now: () => NOW });
  const r = await v.verify(attachProofs(made.bundle, ["approval"]));
  assert.ok(r.valid);
  assert.deepEqual(r.record.delegators, [{ id: "SYNTHETIC-user", basis: ["approval"] }]);
  assert.equal(r.record.act_digest, made.actDigest);
});

test("C7: the exact bytes; given repeats are dropped, repeats already there are kept, other spellings are normalised", () => {
  const with_ = (proofs: string[]) => JSON.stringify({ "signed_act": act, "agent_token": token, "proofs": proofs });
  assert.equal(text(attachProofs(made.bundle, ["b", "standing", "b", "a"])), with_(["standing", "b", "a"]));
  assert.equal(text(attachProofs(made.bundle, [])), text(made.bundle));
  assert.equal(text(attachProofs(bytes(with_(["x", "x"])), ["x", "y"])), with_(["x", "x", "y"]));
  const odd = JSON.stringify({ "proofs": [], "agent_token": token, "signed_act": act }, null, 2);
  assert.equal(text(attachProofs(bytes(odd), [])), JSON.stringify({ "signed_act": act, "agent_token": token }));
  assert.equal(text(attachProofs(bytes({ "signed_act": "a", "agent_token": "t" }), ["p"])), '{"signed_act":"a","agent_token":"t","proofs":["p"]}'); // content not read
});

test("C7: refusals", () => {
  assert.throws(() => attachProofs(text(made.bundle) as never, []), (e) => e instanceof AscriptionError && e.code === "input.bundle" && /takes the bundle's bytes/.test(e.message));
  for (const b of [new Uint8Array([0xff]), bytes("{"), bytes([]), bytes('{"signed_act":"a","signed_act":"a","agent_token":"t"}'), bytes({ ...members, x: 1 }), bytes({ "signed_act": act }), bytes({ ...members, "signed_act": 1 }), bytes({ ...members, "proofs": null }), bytes({ ...members, "proofs": [1] })]) refuses(b, [], "input.bundle");
  for (const p of [undefined, "p", [1], ["\ud800"], [act], [token], [typed("ascription-act+jwt")], [typed("aa-agent+jwt")]]) refuses(made.bundle, p, "input.proofs");
  refuses(bytes({ "signed_act": "a", "agent_token": "t" }), ["a"], "input.proofs");
  const many = Array.from({ length: 32 }, (_, i) => `p${i}`);
  refuses(made.bundle, many, "input.proofs"); // 33 with the one there
  assert.ok(attachProofs(made.bundle, [...many.slice(1), "standing", "p1"])); // 32 after repeats
  const room = 262144 - attachProofs(made.bundle, [""]).length;
  assert.equal(attachProofs(made.bundle, ["x".repeat(room)]).length, 262144);
  refuses(made.bundle, ["x".repeat(room + 1)], "input.too-large");
});

test("C3: createAct refuses the same proofs, more than 32, and a bundle that is too large", async () => {
  const rejects = async (more: object, code: string) => assert.rejects(createActWith(await actInput(agentEd, more), fixed), (e) => e instanceof AscriptionError && e.code === code);
  for (const p of [token, typed("ascription-act+jwt"), typed("aa-agent+jwt")]) await rejects({ proofs: [p] }, "input.proofs");
  const neverAsked = { alg: agentEd.alg, publicJwk: agentEd.jwk, sign: () => { throw new Error("asked to sign"); } };
  await rejects({ signer: neverAsked, proofs: Array.from({ length: 33 }, (_, i) => `p${i}`) }, "input.proofs");
  // Exactly the bound passes; one byte of payload more is refused, and the signer is not asked.
  await rejects({ signer: neverAsked, claims: { a: "x".repeat(262144) } }, "input.too-large");
  const size = async (n: number) => (await createActWith(await actInput(agentEd, { claims: { a: "x".repeat(n) } }), fixed)).bundle.length;
  let n = Math.floor(((262144 - (await size(0))) * 3) / 4) - 4;
  while ((await size(n + 1).catch(() => Infinity)) <= 262144) n++;
  assert.ok((await size(n)) >= 262143);
  await rejects({ signer: neverAsked, claims: { a: "x".repeat(n + 1) } }, "input.too-large");
});
