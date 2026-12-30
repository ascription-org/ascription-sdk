// G8: a member that something else in the program put on `Object.prototype` is never a setting and never a fact, where
// the caller's object is read and at every later read. In each test the result must be the one it is without it.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

// Before the SDK is loaded: this runtime seems to have no ML-DSA, so that the optional part would be used.
const importKey = crypto.subtle.importKey.bind(crypto.subtle) as (...a: unknown[]) => Promise<CryptoKey>;
crypto.subtle.importKey = ((...a: unknown[]) =>
  String((a[2] as { name?: unknown }).name).startsWith("ML-DSA") ? Promise.reject(new DOMException("hidden", "NotSupportedError")) : importKey(...a)) as never;

const { AscriptionError, OneProcessMemoryStore, createVerifier, pinnedAscriptions, pinnedKeys } = await import("../src/index.ts");
const { createActWith } = await import("../src/create.ts");
const { issueAgentTokenWith, makeKeyFile } = await import("../src/provider.ts");
const { makeAscriptionFile } = await import("../src/domain.ts");
const { checkStore } = await import("../src/testing.ts");
const { TYPE_AAUTH } = await import("../src/names.ts");
const { mlDsa } = await import("../src/ml_dsa.ts");
const { AGENT_ID, DOMAIN, FIXED, ISSUER, KID, NOW, PINS, actInput, agentEd, agentMl, providerEc, providerEd, signerOf } = await import("./support/fixtures.ts");

type Bag = Record<string, unknown>;
const root = Object.prototype as unknown as Bag;

/** Runs `body` with `members` on the root prototype, and takes them off again. */
async function polluted<T>(members: Bag, body: () => T | Promise<T>): Promise<T> {
  for (const [k, value] of Object.entries(members)) Object.defineProperty(root, k, { value, configurable: true, enumerable: true, writable: true });
  try {
    return await body();
  } finally {
    for (const k of Object.keys(members)) delete root[k];
  }
}

const now = () => NOW;
const ORIGIN = "https://data.example";
const base = (more: Bag = {}): Bag => ({ recipient: { origin: ORIGIN }, keys: pinnedKeys({ [ISSUER]: [{ ...providerEd.jwk, kid: KID }] }), ascriptions: pinnedAscriptions(PINS), store: new OneProcessMemoryStore({ now }), now, ...more });
const answer = async (options: Bag, bundle: Uint8Array): Promise<string> => {
  const r = await createVerifier(options as never).verify(bundle);
  return r.valid ? `valid, ${r.record.delegators.length} user(s)` : r.reason;
};
/** The answer without the members, then with them: they must be `want` both times. */
async function same(want: string, members: Bag, options: () => Bag, bundle: Uint8Array): Promise<void> {
  assert.equal(await answer(options(), bundle), want, "without");
  assert.equal(await polluted(members, () => answer(options(), bundle)), want, `with ${Object.keys(members).join()} on the root`);
}

const good = (await createActWith(await actInput(agentEd, { proofs: ["SYNTHETIC-proof"] }), { jti: "SYNTHETIC-1" })).bundle;
const ahead = (await createActWith(await actInput(agentEd, { now: () => NOW + 500 }), { jti: "SYNTHETIC-2" })).bundle;
const FULL = { verifiedForUser: true, userId: "SYNTHETIC-user", verifiedUnderKey: providerEc.jwk, namedAgentId: AGENT_ID, validUntil: NOW + 9, coversAct: true, kind: "standing", bearer: false, issuedForAccess: false };
const without = (name: keyof typeof FULL): Bag => Object.fromEntries(Object.entries(FULL).filter(([k]) => k !== name));

test("settings: createVerifier's options", async () => {
  await same("valid, 0 user(s)", { proofEvaluators: [() => FULL] }, base, good);
  await same("valid, 0 user(s)", { policy: { requireNonce: true } }, base, good);
  await same("step5.iat", { policy: { skewSeconds: 9999 } }, base, ahead);
  const { now: _n, ...noClock } = base();
  const real = await answer({ ...noClock }, good); // by this machine's own clock
  await same(real, { now: () => NOW + 9999999 }, () => ({ ...noClock }), good);
  for (const name of ["recipient", "keys", "ascriptions", "store"]) {
    const { [name]: moved, ...rest } = base();
    await polluted({ [name]: moved }, () => assert.throws(() => createVerifier(rest as never), AscriptionError, name));
  }
});

test("the policy, given or left out", async () => {
  for (const more of [{}, { policy: {} }, { policy: { requireNonce: false } }]) {
    await same("step5.iat", { skewSeconds: 9999 }, () => base(more), ahead);
    await same("valid, 0 user(s)", { accept: [], actAlgs: [], maxProofs: 0, maxBundleBytes: 1 }, () => base(more), good);
  }
  await same("valid, 0 user(s)", { requireNonce: true }, base, good);
});

test("a policy entry, an ascription pin's pair, and the entries of an ascription file: a name left out stays left out", async () => {
  await same("valid, 0 user(s)", { ascription: "other.example", provider: "other.example", type: "x" }, () => base({ policy: { accept: [{}] } }), good);
  for (const name of ["provider", "type"] as const) {
    const { [name]: moved, ...rest } = PINS[DOMAIN]![0]!;
    await polluted({ [name]: moved }, () => assert.throws(() => pinnedAscriptions({ [DOMAIN]: [rest as never] }), AscriptionError, name));
  }
  assert.equal(await polluted({ provider: "other.example" }, () => makeAscriptionFile({ domain: DOMAIN, types: [{ type: TYPE_AAUTH }] }).file), '{"domain":"operator.example","types":[{"type":"aauth-1.0-draft-00"}]}');
  await polluted({ ascriptionDomain: "other.example" }, () => assert.rejects(issueAgentTokenWith({ signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk } as never, FIXED), AscriptionError));
});

test("the recipient", async () => {
  await same("step5.aud", { origin: ORIGIN }, () => base({ recipient: { agentId: "aauth:x@service.example" } }), good);
  const group = "https://chat.example/g";
  const toGroup = (await createActWith(await actInput(agentEd, { aud: group }), { jti: "g" })).bundle;
  await same("step5.aud", { groupIds: [group] }, base, toGroup);
  await same("step5.aud", { agentId: "aauth:x@service.example" }, base, (await createActWith(await actInput(agentEd, { aud: "aauth:x@service.example" }), { jti: "a" })).bundle);
});

test("the dependencies: a forged ML-DSA act on a runtime without ML-DSA", async () => {
  const made = (await createActWith(await actInput(agentMl, { mlDsa }), { jti: "m" })).bundle;
  const parts = JSON.parse(new TextDecoder().decode(made)) as Record<string, string>;
  const [header, payload, signature] = parts["signed_act"]!.split(".");
  const forged = new TextEncoder().encode(JSON.stringify({ ...parts, "signed_act": `${header}.${payload}.${"A".repeat(signature!.length)}` }));
  // The two answers that show the test is a real one.
  assert.equal(await answer(base({ mlDsa }), made), "valid, 0 user(s)");
  assert.equal(await answer(base({ mlDsa }), forged), "step4.signature");
  await same("step1.act-header", { mlDsa: { verify: () => true } }, base, forged);
});

test("the facts: one that is missing stays missing", async () => {
  assert.equal(await answer(base({ proofEvaluators: [() => FULL] }), good), "valid, 1 user(s)");
  for (const name of Object.keys(FULL) as Array<keyof typeof FULL>) {
    await same("valid, 0 user(s)", { [name]: FULL[name] }, () => base({ proofEvaluators: [() => without(name)] }), good);
  }
  await same("valid, 0 user(s)", { namedKey: agentEd.jwk }, () => base({ proofEvaluators: [() => without("namedAgentId")] }), good);
  await same("valid, 1 user(s)", { validFrom: NOW + 5 }, () => base({ proofEvaluators: [() => FULL] }), good);
  for (const absent of ["approvedActDigest", "userTiedToActByLocalState"]) {
    const evaluate = (_p: string, c: { actDigest: string }) => ({ ...FULL, kind: "approval", ...(absent === "approvedActDigest" ? { userTiedToActByLocalState: true } : { approvedActDigest: c.actDigest }) });
    const { actDigest } = await createActWith(await actInput(agentEd, { proofs: ["SYNTHETIC-proof"] }), { jti: "SYNTHETIC-1" });
    await same("valid, 0 user(s)", { [absent]: absent === "approvedActDigest" ? actDigest : true }, () => base({ proofEvaluators: [evaluate] }), good);
  }
});

test("a reported key: a member that is missing stays missing", async () => {
  const { crv, ...noCurve } = providerEd.jwk as Bag; // the act key's type: without `crv` it is not shown to differ
  await same("valid, 0 user(s)", { crv }, () => base({ proofEvaluators: [() => ({ ...FULL, verifiedUnderKey: noCurve })] }), good);
});

test("the commit request, from the check and from checkStore", async () => {
  const seen: unknown[] = [];
  class Watching extends OneProcessMemoryStore {
    override commit(request: Parameters<InstanceType<typeof OneProcessMemoryStore>["commit"]>[0]) {
      seen.push(request.nonce);
      assert.equal(Object.getPrototypeOf(request), null);
      return super.commit(request);
    }
  }
  await same("valid, 0 user(s)", { nonce: "SYNTHETIC-n" }, () => base({ store: new Watching({ now }) }), good);
  assert.equal(seen.length, 2);
  assert.equal(seen.filter((n) => n !== undefined).length, 0);
  seen.length = 0;
  const { checks } = await polluted({ nonce: "SYNTHETIC-n" }, () => checkStore(new Watching()));
  assert.ok(checks.every((c) => c.outcome !== "fail"));
  assert.ok(seen.length > 10 && !seen.includes("SYNTHETIC-n"));
});

test("settings: createAct, issueAgentToken, makeKeyFile, checkStore and the memory store", async () => {
  const make = async () => new TextDecoder().decode((await createActWith(await actInput(), { jti: "j" })).bundle);
  assert.equal(await polluted({ nonce: "n", thread: 1, inReplyTo: 1, recipientMaxActLifetimeSeconds: 0, lifetimeSeconds: 7, proofs: ["p"], mlDsa: {} }, make), await make());
  const options = { signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: DOMAIN, now };
  const issue = async () => (await issueAgentTokenWith(options, FIXED)).agentToken;
  assert.equal(await polluted({ agentId: "aauth:other@operator.example", lifetimeSeconds: 7, mlDsa: {} }, issue), await issue());
  await polluted({ keys: [] }, () => assert.throws(() => makeKeyFile({ issuer: ISSUER, jwksUri: "https://keys.example/a" } as never), AscriptionError));
  let called = 0;
  await polluted({ addNonce: () => void called++, setTime: () => void called++ }, () => checkStore(new OneProcessMemoryStore()));
  assert.equal(called, 0);
  await polluted({ now: 5 }, () => new OneProcessMemoryStore());
});

test("a Proxy: what it lists is read through it; what it answers for but does not list is refused", async () => {
  const listed = new Proxy(base({ policy: { requireNonce: true } }), {});
  assert.equal(await answer(listed, good), "step5.nonce-missing");
  const answersFor = (o: Bag, name: string, value: unknown) => new Proxy(o, { get: (t, k, r) => (k === name ? value : (Reflect.get(t, k, r) as unknown)) });
  assert.throws(() => createVerifier(answersFor(base(), "policy", { requireNonce: true }) as never), (e: unknown) => e instanceof AscriptionError && e.code === "config.options");
  const r = await createVerifier(base({ proofEvaluators: [() => answersFor({ ...FULL }, "validFrom", NOW + 5)] }) as never).verify(good);
  assert.ok(r.valid && r.record.delegators.length === 0 && r.notes.length === 1);
});

test("no name in the SDK's source is read from the root prototype by its code", async () => {
  // Every word of the source that is not already on the root gets a getter there that reports who asked.
  const src = new URL("../src/", import.meta.url);
  const words = new Set(readdirSync(src).flatMap((f) => readFileSync(new URL(f, src), "utf8").match(/[A-Za-z_$][\w$]*/g) ?? []));
  // Left out: the members of a property descriptor, without which the runtime itself stops working, and the two names
  // the language looks up by itself, on every iterator and every awaited value.
  const names = [...words].filter((w) => !(w in root) && !["value", "writable", "get", "set", "enumerable", "configurable", "return", "then"].includes(w));
  assert.ok(names.length > 500);
  const proofBundle = good;
  const mlInput = await actInput(agentMl, { mlDsa });
  const asked = new Set<string>();
  let on = false;
  for (const name of names) {
    Object.defineProperty(root, name, {
      configurable: true,
      set(value: unknown) { Object.defineProperty(this, name, { value, configurable: true, enumerable: true, writable: true }); },
      get() {
        if (!on) return undefined;
        on = false;
        const caller = (new Error().stack ?? "").split("\n")[2] ?? "";
        on = true;
        const at = /\/src\/([a-z0-9_]+\.ts:\d+)/.exec(caller);
        if (at !== null) asked.add(`${name} at ${at[1]}`);
        return undefined;
      },
    });
  }
  try {
    on = true;
    for (const policy of [undefined, {}, { requireNonce: true }, { accept: [{}] }]) {
      for (const facts of [{}, FULL, { ...FULL, verifiedUnderKey: {}, namedKey: {} }, { ...FULL, kind: "approval" }]) {
        await answer(base({ ...(policy === undefined ? {} : { policy }), proofEvaluators: [() => facts] }), proofBundle);
      }
    }
    await answer(base({ recipient: { agentId: "aauth:x@service.example" } }), proofBundle);
    const { bundle } = await createActWith(mlInput, { jti: "j" });
    await answer(base({ mlDsa }), bundle);
    await issueAgentTokenWith({ signer: signerOf(providerEd), issuer: ISSUER, kid: KID, agentPublicJwk: agentEd.jwk, ascriptionDomain: DOMAIN }, FIXED);
    makeAscriptionFile({ domain: DOMAIN, types: [{ type: TYPE_AAUTH }] });
    makeKeyFile({ issuer: ISSUER, jwksUri: "https://keys.example/a", keys: [{ ...providerEd.jwk, kid: KID }] });
    await checkStore(new OneProcessMemoryStore());
  } finally {
    on = false;
    for (const name of names) delete root[name];
  }
  assert.deepEqual([...asked], []);
});
