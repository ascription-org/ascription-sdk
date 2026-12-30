// G8: every setting is read or refused, never ignored, whatever kind of object carries it.

import assert from "node:assert/strict";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { AscriptionError, OneProcessMemoryStore, attachProofs, createVerifier, pinnedAscriptions, pinnedKeys, signerFromCryptoKey, TYPE_AAUTH, type VerifierOptions } from "../src/index.ts";
import { createActWith } from "../src/create.ts";
import { makeAscriptionFile } from "../src/domain.ts";
import { issueAgentTokenWith, makeKeyFile } from "../src/provider.ts";
import { checkStore } from "../src/testing.ts";
import { AGENT_ID, DOMAIN, FIXED, ISSUED, ISSUER, KID, NOW, PINS, actInput, agentEd, providerEd, signerOf } from "./support/fixtures.ts";

type Bag = Record<string, unknown>;
/** The ways an object can carry a member without it being an ordinary one of its own. */
const CARRIED: Record<string, (own: Bag, more: Bag) => object> = {
  inherited: (own, more) => Object.assign(Object.create(more) as Bag, own),
  "a getter of its class": (own, more) => {
    class Settings {}
    for (const [k, v] of Object.entries(more)) Object.defineProperty(Settings.prototype, k, { get: () => v });
    return Object.assign(new Settings(), own);
  },
  "not enumerable": (own, more) => {
    const o = { ...own };
    for (const [k, v] of Object.entries(more)) Object.defineProperty(o, k, { value: v });
    return o;
  },
};
const code = (c: string) => (e: unknown) => e instanceof AscriptionError && e.code === c;
const now = () => NOW;
const pins = { [ISSUER]: [{ ...providerEd.jwk, kid: KID }] };
const base = (): Bag => ({ recipient: { origin: "https://data.example" }, keys: pinnedKeys(pins), ascriptions: pinnedAscriptions(PINS), store: new OneProcessMemoryStore({ now }), now });
const { bundle } = await createActWith(await actInput(agentEd, { proofs: ["SYNTHETIC-proof"] }), { jti: "SYNTHETIC-1" });
const answer = async (o: object) => {
  const r = await createVerifier(o as VerifierOptions).verify(bundle);
  return r.valid ? "valid" : r.reason;
};

for (const [how, carry] of Object.entries(CARRIED)) {
  test(`createVerifier: each option counts when it is ${how}`, async () => {
    assert.equal(await answer(base()), "valid");
    for (const [policy, want] of [[{ requireNonce: true }, "step5.nonce-missing"], [{ accept: [] }, "step2.policy"], [{ actAlgs: ["ES256"] }, "step1.act-header"], [{ maxProofs: 0 }, "step1.proofs-count"]] as const) {
      assert.equal(await answer(carry(base(), { policy })), want);
      assert.equal(await answer({ ...base(), policy: carry({}, policy) }), want);
    }
    const { now: _n, ...noClock } = base();
    assert.equal(await answer(carry(noClock, { now: () => NOW + 9999999 })), "step2.exp");
    assert.equal(await answer({ ...base(), recipient: carry({}, { origin: "https://other.example" }) }), "step5.aud");
    let asked = 0;
    await answer(carry(base(), { proofEvaluators: [() => (asked++, null)] }));
    assert.equal(asked, 1);
    for (const missing of ["recipient", "keys", "ascriptions", "store"]) {
      const { [missing]: moved, ...rest } = base();
      assert.equal(await answer(carry(rest, { [missing]: moved })), "valid", missing);
    }
  });

  test(`an unknown name, and an empty policy setting, are refused when ${how}`, async () => {
    assert.throws(() => createVerifier(carry(base(), { polcy: {} }) as never), code("config.options"));
    assert.throws(() => createVerifier({ ...base(), policy: carry({}, { requireNonces: true }) } as never), code("config.options"));
    assert.throws(() => createVerifier({ ...base(), recipient: carry({ origin: "https://data.example" }, { groupId: [] }) } as never), code("config.options"));
    for (const empty of [null, undefined]) {
      assert.throws(() => createVerifier(carry(base(), { policy: empty }) as never), code("config.policy"));
      assert.throws(() => createVerifier({ ...base(), policy: carry({}, { requireNonce: empty }) } as never), code("config.policy"));
    }
    assert.throws(() => new OneProcessMemoryStore(carry({}, { clock: now }) as never), code("config.options"));
    for (const bad of [null, undefined, 5]) assert.throws(() => new OneProcessMemoryStore(carry({}, { now: bad }) as never), code("config.options"));
    await assert.rejects(createActWith(carry({ ...(await actInput()) }, { lifetime: 5 }) as never, { jti: "j" }), code("input.options"));
    await assert.rejects(issueAgentTokenWith(carry({ signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: DOMAIN }, { lifetime: 5 }) as never, FIXED), code("input.options"));
    assert.throws(() => makeKeyFile(carry({ issuer: ISSUER, jwksUri: "https://keys.example/a", keys: [] }, { key: [] }) as never), code("input.options"));
    assert.throws(() => makeAscriptionFile(carry({ domain: DOMAIN, types: [] }, { type: [] }) as never), code("input.options"));
    assert.throws(() => makeAscriptionFile({ domain: DOMAIN, types: [carry({ type: TYPE_AAUTH }, { url: "x" })] as never }), code("input.types"));
    assert.throws(() => createVerifier({ ...base(), policy: { accept: [carry({}, { domain: "x" })] } } as never), code("config.policy"));
    for (const name of ["ascription", "provider", "type"]) for (const empty of [null, undefined]) assert.throws(() => createVerifier({ ...base(), policy: { accept: [carry({}, { [name]: empty })] } } as never), code("config.policy"));
    assert.throws(() => pinnedAscriptions({ [DOMAIN]: [carry({ provider: DOMAIN, type: TYPE_AAUTH }, { keys: [] })] as never }), code("config.ascriptions"));
    await assert.rejects(checkStore(new OneProcessMemoryStore(), carry({}, { addNonces: () => {} }) as never), code("input.options"));
  });

  test(`a name in a policy entry, a pin or a file entry counts when ${how}`, async () => {
    assert.equal(await answer({ ...base(), policy: { accept: [carry({}, { provider: "other.example" })] } }), "step2.policy");
    assert.equal(await answer({ ...base(), ascriptions: pinnedAscriptions({ [DOMAIN]: [carry({ type: TYPE_AAUTH }, { provider: "other.example" })] as never }) }), "step2.ascription-no-entry");
    assert.equal(makeAscriptionFile({ domain: DOMAIN, types: [carry({ type: TYPE_AAUTH }, { provider: "other.example" })] as never }).file, '{"domain":"operator.example","types":[{"type":"aauth-1.0-draft-00","provider":"other.example"}]}');
  });

  test(`createAct, issueAgentToken, makeKeyFile and checkStore: options count when ${how}`, async () => {
    const claimsOf = (b: Uint8Array) => JSON.parse(Buffer.from((JSON.parse(new TextDecoder().decode(b)) as Record<string, string>)["signed_act"]!.split(".")[1]!, "base64url").toString()) as Bag;
    const { now: _n, ...input } = await actInput();
    const made = await createActWith(carry(input, { now: () => NOW + 1, nonce: "n-1", lifetimeSeconds: 7, proofs: ["p"] }) as never, { jti: "j" });
    const p = claimsOf(made.bundle);
    assert.deepEqual([p["iat"], p["exp"], p["nonce"], (p["proof_digests"] as unknown[]).length], [NOW + 1, NOW + 8, "n-1", 1]);
    const issue = { signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: DOMAIN };
    const token = await issueAgentTokenWith(carry(issue, { now: () => ISSUED, lifetimeSeconds: 9, agentId: AGENT_ID }) as never, { ...FIXED, local: "unused" });
    const t = JSON.parse(Buffer.from(token.agentToken.split(".")[1]!, "base64url").toString()) as Bag;
    assert.deepEqual([t["iat"], t["exp"], t["sub"]], [ISSUED, ISSUED + 9, AGENT_ID]);
    assert.equal(makeKeyFile(carry({ issuer: ISSUER, jwksUri: "https://keys.example/a" }, { keys: [] }) as never).keySet, '{"keys":[]}');
    const store = new OneProcessMemoryStore();
    const { checks } = await checkStore(store, carry({}, { addNonce: (n: string) => store.addNonce(n) }) as never);
    assert.deepEqual(checks.filter((c) => c.outcome !== "pass").map((c) => c.id), ["store.kept-until"]);
  });

  test(`data that would be lost in silence is refused: pinned keys, a key, claims, ${how}`, async () => {
    assert.throws(() => pinnedKeys(carry({}, pins) as never), code("config.keys"));
    assert.throws(() => pinnedAscriptions(carry({}, PINS) as never), code("config.ascriptions"));
    assert.throws(() => pinnedKeys({ [ISSUER]: [carry({ ...providerEd.jwk, kid: KID }, { d: "SYNTHETIC-not-a-real-private-part" })] }), code("config.keys"));
    await assert.rejects(createActWith(await actInput(agentEd, { claims: carry({ a: 1 }, { b: 2 }) as never }), { jti: "j" }), code("input.claims"));
    await assert.rejects(createActWith(await actInput(agentEd, { claims: { a: carry({ a: 1 }, { b: 2 }) } }), { jti: "j" }), code("input.claims"));
    assert.throws(() => makeKeyFile({ issuer: ISSUER, jwksUri: "https://keys.example/a", keys: [carry({ ...providerEd.jwk, kid: KID }, { d: "x" })] as never }), code("input.keys"));
    const pair = (await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Bag;
    await assert.rejects(signerFromCryptoKey(pair.privateKey, carry(jwk, { d: "x" }) as never), code("signer.key"));
  });
}

test("lists: a hole or a named member is refused, not skipped", async () => {
  const holed = (...v: unknown[]) => Object.assign([...v], { length: v.length + 1 });
  for (const policy of [{ accept: holed({ provider: DOMAIN }) }, { actAlgs: holed("Ed25519") }]) assert.throws(() => createVerifier({ ...base(), policy } as never), code("config.policy"));
  assert.throws(() => createVerifier({ ...base(), recipient: { origin: "https://data.example", groupIds: holed("https://chat.example/g") } } as never), code("config.recipient"));
  assert.throws(() => createVerifier({ ...base(), proofEvaluators: holed(() => null) } as never), code("config.evaluators"));
  assert.throws(() => attachProofs(bundle, holed("p") as never), code("input.proofs"));
  for (const list of [holed(1), Object.assign([1], { name: 2 })]) await assert.rejects(createActWith(await actInput(agentEd, { claims: { list } }), { jti: "j" }), code("input.claims"));
  assert.throws(() => pinnedAscriptions(new Map(Object.entries(PINS)) as never), code("config.ascriptions"));
  assert.throws(() => pinnedAscriptions({ [DOMAIN]: holed(PINS[DOMAIN]![0]) } as never), code("config.ascriptions"));
  assert.throws(() => makeAscriptionFile({ domain: DOMAIN, types: holed({ type: TYPE_AAUTH }) } as never), code("input.types"));
  assert.throws(() => pinnedKeys(new Map(Object.entries(pins)) as never), code("config.keys"));
});

test("each setting is read once: a getter cannot answer the check one thing and the use another", async () => {
  const once = <T>(first: T, later: T) => { let n = 0; return () => (n++ === 0 ? first : later); };
  const strict = once<unknown>(true, false);
  assert.equal(await answer({ ...base(), policy: { get requireNonce() { return strict(); } } }), "step5.nonce-missing");
  const mine = once<unknown>([], [{ provider: DOMAIN }]);
  assert.equal(await answer({ ...base(), policy: { get accept() { return mine(); } } }), "step2.policy");
  const input = { ...(await actInput()) } as Bag;
  const life = once<unknown>(5, 99999);
  Object.defineProperty(input, "lifetimeSeconds", { enumerable: true, get: life });
  const { bundle: b } = await createActWith(input as never, { jti: "j" });
  const p = JSON.parse(Buffer.from((JSON.parse(new TextDecoder().decode(b)) as Record<string, string>)["signed_act"]!.split(".")[1]!, "base64url").toString()) as { iat: number; exp: number };
  assert.equal(p.exp - p.iat, 5);
});

test("claims are taken as they are when createAct is called: a later change is not signed", async () => {
  const claims: Bag = { a: 1 };
  const making = createActWith(await actInput(agentEd, { claims, proofs: ["p"] }), { jti: "j" });
  claims["iss"] = "SYNTHETIC-someone-else";
  claims["a"] = 2;
  const { bundle: b } = await making;
  const text = Buffer.from((JSON.parse(new TextDecoder().decode(b)) as Record<string, string>)["signed_act"]!.split(".")[1]!, "base64url").toString();
  assert.ok(text.endsWith(',"a":1}') && !text.includes("someone-else"));
});

test("a settings class works as written: its methods keep `this`, and its constructor is no option", async () => {
  class Settings {
    #time = NOW;
    recipient = { origin: "https://data.example" };
    keys = pinnedKeys(pins);
    ascriptions = pinnedAscriptions(PINS);
    store = new OneProcessMemoryStore({ now });
    get policy() { return { accept: [{ provider: DOMAIN }] }; }
    now() { return this.#time; }
  }
  assert.equal(await answer(new Settings()), "valid");
  // An ordinary object of another realm (a frame, a test runner's context) is an ordinary object.
  const foreign = Object.assign(runInNewContext("({})") as Bag, base());
  assert.notEqual(Object.getPrototypeOf(foreign), Object.prototype);
  assert.equal(await answer(foreign), "valid");
});
