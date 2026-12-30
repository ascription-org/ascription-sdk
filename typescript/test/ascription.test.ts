// The ascription domain (N17-N20): the claim, the mark, the pin, the domain's own file, and the conversation claims.
// The shared cases hold most refusals; here is what they leave to each SDK, and the whole path for a firm on a platform.

import assert from "node:assert/strict";
import { test } from "node:test";
import { AscriptionError, OneProcessMemoryStore, TYPE_AAUTH, createAct, createVerifier, pinnedAscriptions, pinnedKeys, type Policy } from "../src/index.ts";
import { createActWith } from "../src/create.ts";
import { makeAscriptionFile } from "../src/domain.ts";
import { isDomainName, isNeverFetched } from "../src/host.ts";
import { issueAgentToken, issueAgentTokenWith } from "../src/provider.ts";
import { signCompact } from "../tools/synthetic.ts";
import { AGENT_ID, DOMAIN, FIXED, ISSUED, ISSUER, KID, NOW, PINS, actInput, agentEd, providerEd, signerOf, tokenFor } from "./support/fixtures.ts";

const code = (c: string) => (e: unknown) => e instanceof AscriptionError && e.code === c;
const pins = (o: unknown) => pinnedAscriptions(o as Parameters<typeof pinnedAscriptions>[0]);
const claimsOf = (jws: string) => JSON.parse(Buffer.from(jws.split(".")[1]!, "base64url").toString()) as Record<string, unknown>;
const bundleOf = (b: Uint8Array) => JSON.parse(new TextDecoder().decode(b)) as Record<string, string>;
const check = (bundle: Uint8Array, more: { ascriptions?: unknown; keys?: Record<string, unknown[]>; policy?: Policy } = {}) =>
  createVerifier({
    recipient: { origin: "https://data.example" },
    keys: pinnedKeys(more.keys ?? { [ISSUER]: [{ ...providerEd.jwk, kid: KID }] }),
    ascriptions: pins(more.ascriptions ?? PINS),
    store: new OneProcessMemoryStore({ now: () => NOW }),
    policy: more.policy ?? {},
    now: () => NOW,
  }).verify(bundle);
const reason = async (...a: Parameters<typeof check>) => {
  const r = await check(...a);
  return r.valid ? "valid" : `${r.step} ${r.reason}`;
};
const actFor = async (ascriptionDomain: string, more: object = {}) =>
  createActWith(await actInput(agentEd, { agentToken: await tokenFor(agentEd, providerEd, ISSUED, ascriptionDomain), ...more }), { jti: "SYNTHETIC-1" });

test("a firm on a platform: issued, created and verified, with both kinds of pin; the pin used is in the result, read-only", async () => {
  const { bundle } = await actFor("firm.example");
  const r = await check(bundle, { ascriptions: { "firm.example": [{ type: TYPE_AAUTH, provider: DOMAIN }] } });
  assert.ok(r.valid);
  assert.deepEqual(r.record, { act_digest: r.record.act_digest, agent: AGENT_ID, provider: DOMAIN, ascription: "firm.example", type: TYPE_AAUTH, delegators: [], verified_at: NOW });
  assert.deepEqual(r.ascriptionPin, { domain: "firm.example", provider: DOMAIN, type: TYPE_AAUTH });
  assert.throws(() => ((r.ascriptionPin as { domain: string }).domain = "x"), TypeError);
  // W4: neither pin stands for the other, and a pin for the provider's own name is none for the firm.
  assert.equal(await reason(bundle), "2 step2.ascription-file");
  assert.equal(await reason(bundle, { ascriptions: { "firm.example": [{ provider: DOMAIN, type: TYPE_AAUTH }] }, keys: {} }), "2 step2.token-invalid");
});

test("N19: a name that is never fetched needs a pin in each of its roles", async () => {
  const { bundle } = await actFor("family.test");
  assert.equal(await reason(bundle), "2 step2.never-fetched-ascription");
  assert.equal(await reason(bundle, { ascriptions: { "family.test": [] } }), "2 step2.ascription-no-entry");
  assert.equal(await reason(bundle, { ascriptions: { "family.test": [{ provider: DOMAIN, type: TYPE_AAUTH }] } }), "valid");
  const issuer = "https://family.test";
  const { agentToken } = await issueAgentToken({ signer: signerOf(providerEd), issuer, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: "family.test", now: () => ISSUED });
  const own = (await createActWith(await actInput(agentEd, { agentToken }), { jti: "SYNTHETIC-1" })).bundle;
  const ascriptions = { "family.test": [{ provider: "family.test", type: TYPE_AAUTH }] };
  assert.equal(await reason(own, { ascriptions }), "2 step2.never-fetched-provider");
  assert.equal(await reason(own, { ascriptions, keys: { [issuer]: [] } }), "2 step2.pinned-no-keys");
  assert.equal(await reason(own, { ascriptions, keys: { [issuer]: [{ ...providerEd.jwk, kid: KID }] } }), "valid");
  for (const host of ["a.invalid", "a.b.test", "a.localhost"]) assert.equal(isNeverFetched(host), true, host);
  for (const host of ["test.example", "a.testing", "invalid.localhost.example", "a.example"]) assert.equal(isNeverFetched(host), false, host);
});

test("P2: each name of an entry must match; one entry is enough; an entry that names nothing accepts every act", async () => {
  const { bundle } = await actFor("firm.example");
  const run = (accept: Policy["accept"] & object) => reason(bundle, { policy: { accept }, ascriptions: { "firm.example": [{ provider: DOMAIN, type: TYPE_AAUTH }] } });
  for (const accept of [[{}], [{ ascription: "firm.example" }], [{ provider: DOMAIN }], [{ type: TYPE_AAUTH }], [{ type: "x" }, { ascription: "firm.example", provider: DOMAIN, type: TYPE_AAUTH }]]) assert.equal(await run(accept), "valid", JSON.stringify(accept));
  for (const accept of [[], [{ ascription: DOMAIN }], [{ provider: "firm.example" }], [{ provider: ISSUER }], [{ type: "x" }], [{ ascription: "firm.example", type: "x" }], [{ ascription: "firm.example", provider: "other.example" }]]) assert.equal(await run(accept), "2 step2.policy", JSON.stringify(accept));
});

test("W1, W3: what pinnedAscriptions refuses, and that the setting is required", () => {
  const pair = { provider: DOMAIN, type: TYPE_AAUTH };
  for (const bad of [null, undefined, "x", [], { firm: [pair] }, { "": [pair] }, { [DOMAIN]: null }, { [DOMAIN]: [null] }, { [DOMAIN]: [[]] }, { [DOMAIN]: [{ type: TYPE_AAUTH }] }, { [DOMAIN]: [{ provider: undefined, type: TYPE_AAUTH }] }, { [DOMAIN]: [{ provider: ISSUER, type: TYPE_AAUTH }] }, { [DOMAIN]: [{ provider: DOMAIN }] }, { [DOMAIN]: [{ ...pair, type: null }] }, { [DOMAIN]: [{ ...pair, key: 1 }] }]) {
    assert.throws(() => pins(bad), code("config.ascriptions"), JSON.stringify(bad));
  }
  const keys = pinnedKeys({});
  for (const ascriptions of [undefined, null, {}, keys, { kind: "pinned-ascriptions" }, PINS]) {
    assert.throws(() => createVerifier({ recipient: { origin: "https://data.example" }, keys, ascriptions: ascriptions as never, store: new OneProcessMemoryStore() }), code("config.ascriptions"));
  }
  assert.throws(() => createVerifier({ recipient: { origin: "https://data.example" }, keys: pins({}) as never, ascriptions: pins({}), store: new OneProcessMemoryStore() }), code("config.keys"));
});

test("O1: ascriptionDomain has no default, and what the caller gives is written as it is", async () => {
  const input = { signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, now: () => ISSUED };
  for (const more of [{}, { ascriptionDomain: undefined }, { ascriptionDomain: ISSUER }, { ascriptionDomain: "Firm.example" }]) await assert.rejects(issueAgentTokenWith({ ...input, ...more } as never, FIXED), code("input.ascription-domain"));
  for (const ascriptionDomain of ["firm.example", "family.test"]) assert.equal(claimsOf((await issueAgentTokenWith({ ...input, ascriptionDomain }, FIXED)).agentToken)["ascription_domain"], ascriptionDomain);
});

test("C2, C11: the act names the domain of the token's mark; a token whose mark no act could name is refused", async () => {
  const made = await actFor("firm.example");
  assert.deepEqual(claimsOf(bundleOf(made.bundle)["signed_act"]!)["ascription"], { domain: "firm.example", type: TYPE_AAUTH });
  const claims = claimsOf(await tokenFor(agentEd));
  const header = { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID };
  for (const mark of [undefined, null, true, "", "localhost", "Firm.example", [DOMAIN]]) {
    await assert.rejects(createActWith(await actInput(agentEd, { agentToken: signCompact(providerEd, header, { ...claims, "ascription_domain": mark }) }), { jti: "j" }), code("token.malformed"), String(mark));
  }
});

test("C12, N20: thread and inReplyTo are written last and are in the record as claimed", async () => {
  const first = await actFor(DOMAIN);
  const second = await actFor(DOMAIN, { thread: first.actDigest, inReplyTo: first.actDigest, claims: { a: 1 } });
  assert.deepEqual(Object.keys(claimsOf(bundleOf(second.bundle)["signed_act"]!)).slice(-3), ["a", "thread", "in_reply_to"]);
  const r = await check(second.bundle);
  assert.ok(r.valid);
  assert.deepEqual([r.record.thread, r.record.in_reply_to], [first.actDigest, first.actDigest]);
  const alone = await check((await actFor(DOMAIN, { inReplyTo: first.actDigest })).bundle);
  assert.ok(alone.valid && !("thread" in alone.record) && alone.record.in_reply_to === first.actDigest);
  for (const bad of [null, "", first.actDigest.slice(1), `${first.actDigest}=`, 1]) {
    await assert.rejects(actFor(DOMAIN, { thread: bad }), code("input.thread"));
    await assert.rejects(actFor(DOMAIN, { inReplyTo: bad }), code("input.in-reply-to"));
  }
});

test("C13: more than 300 seconds only with what the recipient is said to allow; a default recipient still refuses it", async () => {
  await assert.rejects(actFor(DOMAIN, { lifetimeSeconds: 301 }), code("input.lifetime"));
  const { bundle } = await actFor(DOMAIN, { lifetimeSeconds: 600, recipientMaxActLifetimeSeconds: 600 });
  assert.equal(await reason(bundle), "5 step5.lifetime");
  assert.equal(await reason(bundle, { policy: { maxActLifetimeSeconds: 600 } }), "valid");
  for (const recipientMaxActLifetimeSeconds of [null, 0, 1.5, Infinity, NaN, 2 ** 53, "600"]) await assert.rejects(actFor(DOMAIN, { lifetimeSeconds: 1, recipientMaxActLifetimeSeconds }), code("input.lifetime"));
  await assert.rejects(actFor(DOMAIN, { recipientMaxActLifetimeSeconds: 119 }), code("input.lifetime")); // the default of 120 is above it
});

test("N17: the claim has exactly its two members, and only the one type is implemented", async () => {
  const parts = bundleOf((await actFor(DOMAIN)).bundle);
  const claims = claimsOf(parts["signed_act"]!);
  const run = (ascription: unknown) => reason(new TextEncoder().encode(JSON.stringify({ ...parts, "signed_act": signCompact(agentEd, { alg: "Ed25519", typ: "ascription-act+jwt" }, { ...claims, ascription }) })));
  assert.equal(await run({ type: TYPE_AAUTH, domain: DOMAIN }), "valid"); // the order of members is not data
  for (const bad of [undefined, null, DOMAIN, [], {}, { domain: DOMAIN }, { type: TYPE_AAUTH }, { domain: DOMAIN, type: 1 }, { domain: 1, type: TYPE_AAUTH }, { domain: DOMAIN, type: TYPE_AAUTH, x: 1 }, { domain: DOMAIN, x: TYPE_AAUTH }]) assert.equal(await run(bad), "1 step1.ascription-claim", JSON.stringify(bad));
  for (const domain of ["", "localhost", "Operator.example", "operator.example.", ISSUER]) assert.equal(await run({ domain, type: TYPE_AAUTH }), "1 step1.ascription-domain", domain);
  const otherCase = TYPE_AAUTH.toUpperCase();
  assert.notEqual(otherCase, TYPE_AAUTH);
  for (const type of ["", "aauth", otherCase]) assert.equal(await run({ domain: DOMAIN, type }), "1 step1.ascription-type", type);
});

test("O7: the ascription file: its bytes, and refusals of shape", () => {
  assert.deepEqual(makeAscriptionFile({ domain: "firm.example", types: [{ provider: DOMAIN, type: TYPE_AAUTH }, { type: TYPE_AAUTH }] }), { file: '{"domain":"firm.example","types":[{"type":"aauth-1.0-draft-00","provider":"operator.example"},{"type":"aauth-1.0-draft-00"}]}' });
  const file = (o: unknown) => () => makeAscriptionFile(o as never);
  assert.throws(file(null), code("input.options"));
  assert.throws(file({ domain: "firm.example", types: [], keys: [] }), code("input.options"));
  assert.throws(file({ types: [] }), code("input.domain"));
  for (const types of [undefined, {}, [null], [[]], [{}], [{ type: "x" }], [{ type: TYPE_AAUTH, provider: undefined }], [{ type: TYPE_AAUTH, provider: ISSUER }], [{ type: TYPE_AAUTH, path: "/x" }]]) assert.throws(file({ domain: "firm.example", types }), code("input.types"), JSON.stringify(types));
});

test("A.3: the form of a domain name: a string, never parsed as a URL", () => {
  for (const host of ["a.b", "xn--abc.example", "1.2.3.example", "family.test"]) assert.equal(isDomainName(host), true, host);
  for (const host of [undefined, null, 1, ["a.b"], "", "a", "A.b", "a.b.", ".a.b", "a..b", "a.b:443", "a.b/", "u@a.b", "a.b?", "a.b#", "a%2Eb", "a.1b", "-a.b", "a-.b", "a_b.c", "a.b\n", " a.b", "\u00e4.example", "https://a.b"]) assert.equal(isDomainName(host), false, String(host));
});

test("E1: an evaluator is told the provider's domain, the type and the ascription domain", async () => {
  const seen: unknown[] = [];
  const { now: _, ...input } = await actInput(agentEd, { proofs: ["SYNTHETIC-proof"] });
  const { bundle } = await createAct({ ...input, agentToken: await tokenFor(agentEd, providerEd, Math.floor(Date.now() / 1000), "firm.example") });
  const r = await createVerifier({
    recipient: { origin: "https://data.example" }, keys: pinnedKeys({ [ISSUER]: [{ ...providerEd.jwk, kid: KID }] }), ascriptions: pins({ "firm.example": [{ provider: DOMAIN, type: TYPE_AAUTH }] }), store: new OneProcessMemoryStore(),
    proofEvaluators: [(_p, c) => (seen.push([c.provider, c.type, c.ascription]), null)],
  }).verify(bundle);
  assert.ok(r.valid);
  assert.deepEqual(seen, [[DOMAIN, TYPE_AAUTH, "firm.example"]]);
});
