import assert from "node:assert/strict";
import { test } from "node:test";
import { compactVerify, importJWK } from "jose";
import { readPins } from "../src/ascriptions.ts";
import { compareWithActKey } from "../src/algorithms.ts";
import { AscriptionError } from "../src/errors.ts";
import { pinnedSource as pinnedKeys, type KeySet, type ProviderKeySource } from "../src/keys.ts";
import { mlDsa } from "../src/ml_dsa.ts";
import type { ProofEvaluator } from "../src/proofs.ts";
import { OneProcessMemoryStore, type CommitRequest, type CommitStore } from "../src/store.ts";
import { isGroupIdentifierForm, isProviderIdentifier, tierOf, verify } from "../src/verify.ts";
import { parseStrictJson, type JsonObject } from "../src/strict_json.ts";
import { NOT_IMPLEMENTED, loadSuite, needsDocuments } from "../tools/run_vectors.ts";
import { ed25519Key, es256Key } from "../tools/synthetic.ts";
import { syntheticProofEvaluator, syntheticUserId } from "./support/synthetic_proof_format.ts";

// These tests came from the reference verifier and exercise the inner check with key sources of their own. The cases whose
// policy names an algorithm this SDK has no code for are the public API's to refuse (test/vectors.test.ts).
const cases = loadSuite().check.cases.filter((c) => !JSON.stringify(c.policy).includes(NOT_IMPLEMENTED) && !needsDocuments(c)); // T16: those are in test/vectors.test.ts
const byId = (id: string) => {
  const c = cases.find((x) => x.id === id);
  assert.ok(c, id);
  return c;
};
const base = byId("valid-ed25519");
const depsFor = (c: (typeof cases)[number], store: CommitStore = new OneProcessMemoryStore({ now: () => c.now }), keys: ProviderKeySource = pinnedKeys(c.pinnedKeys)) => ({
  now: () => c.now,
  keys,
  ascriptions: readPins(c.ascriptionPins),
  store,
  proofEvaluators: [syntheticProofEvaluator(c.proofState)] as ProofEvaluator[],
  mlDsa,
});
const runCase = async (c: (typeof cases)[number]) => {
  const store = new OneProcessMemoryStore({ now: () => c.now });
  for (const n of c.issuedNonces) store.addNonce(n);
  for (const earlier of c.before) assert.ok((await verify(earlier, c.relyingParty, c.policy, depsFor(c, store))).valid);
  return { got: await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, store)) };
};

test("N1: an invalid verdict carries a reason code and nothing from the bundle", async () => {
  for (const c of cases.filter((x) => !x.expect.valid)) {
    const v = (await runCase(c)).got;
    assert.deepEqual(Object.keys(v).sort(), ["reason", "valid"], c.id);
    assert.ok(!v.valid && /^step[1-7]\.[a-z0-9-]+$/.test(v.reason), c.id);
  }
});

test("N2, N13: a record has exactly the seven members of step 8, and the two conversation claims only where the act has them", async () => {
  for (const c of cases.filter((x) => x.expect.valid)) {
    const v = (await runCase(c)).got;
    assert.ok(v.valid);
    const claims = JSON.parse(new TextDecoder().decode(v.payloadBytes)) as Record<string, unknown>;
    const conversation = [...("thread" in claims ? ["thread"] : []), ...("in_reply_to" in claims ? ["in_reply_to"] : [])];
    assert.deepEqual(Object.keys(v.record), ["act_digest", "agent", "provider", "ascription", "type", "delegators", ...conversation, "verified_at"], c.id); // R1: in this order
    assert.deepEqual([v.record.thread, v.record.in_reply_to], [claims["thread"], claims["in_reply_to"]], c.id);
    for (const d of v.record.delegators) assert.deepEqual(Object.keys(d).sort(), ["basis", "id"], c.id);
  }
});

test("section 2: the tier is read from the record", () => {
  const record = { act_digest: "x", agent: "a", provider: "o", ascription: "o", type: "t", verified_at: 1 };
  assert.equal(tierOf({ ...record, delegators: [] }), "provider alone");
  assert.equal(tierOf({ ...record, delegators: [{ id: "u", basis: ["standing"] }] }), "user and provider");
});

test("N7: nothing is written to the store by an act that fails before step 7", async () => {
  for (const c of cases.filter((x) => !x.expect.valid && x.before.length === 0)) {
    const store = new OneProcessMemoryStore({ now: () => base.now });
    for (const n of c.issuedNonces) store.addNonce(n);
    const writes = store.writes;
    const v = await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, store));
    assert.equal(v.valid, false, c.id);
    assert.equal(store.writes, writes, c.id);
    assert.equal(store.replayKeyCount, 0, c.id);
  }
});

test("N7: no key is asked for until every keyless check has passed", async () => {
  const afterKeys = /^(step2\.token-(invalid|signature|key|key-private)|step4\.signature|step5\.nonce|step7\..*)$/;
  for (const c of cases.filter((x) => !x.expect.valid && x.before.length === 0)) {
    let asked = 0;
    const inner = pinnedKeys(c.pinnedKeys);
    const spy: ProviderKeySource = { pinned: (iss) => inner.pinned(iss), get: (iss) => (asked++, inner.get(iss)), refresh: (iss) => (asked++, inner.refresh(iss)) };
    const v = await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, new OneProcessMemoryStore({ now: () => base.now }), spy));
    assert.ok(!v.valid);
    if (afterKeys.test(v.reason)) assert.ok(asked >= 1, `${c.id}: ${v.reason}`);
    else assert.equal(asked, 0, `${c.id}: ${v.reason} asked for keys`);
  }
});

// ---- N7: the one refresh ----

const jwkObjects = (c: (typeof cases)[number]): JsonObject[] =>
  Object.values(c.pinnedKeys)[0]!.map((k) => parseStrictJson(JSON.stringify(k)) as JsonObject);
const wrongKeys = (): JsonObject[] => [
  parseStrictJson(JSON.stringify({ ...ed25519Key("SYNTHETIC stale provider key. Published. Never use.").jwk, kid: "SYNTHETIC-op-key-1" })) as JsonObject,
];

function source(first: KeySet, refreshed: KeySet) {
  const calls = { get: 0, refresh: 0 };
  const keys: ProviderKeySource = {
    pinned: () => undefined,
    get: async () => (calls.get++, first),
    refresh: async () => (calls.refresh++, refreshed),
  };
  return { keys, calls };
}

test("N7: a signature failure under a cached key is retried once, after one refresh", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
  assert.equal(v.valid, true);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("N7: a signature failure under a freshly fetched key is not retried", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: false }, { ok: true, keys: jwkObjects(base), cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
  assert.deepEqual(v, { valid: false, reason: "step2.token-signature" });
  assert.deepEqual(s.calls, { get: 1, refresh: 0 });
});

test("N7: a kid miss is retried once; a second miss is invalid", async () => {
  const s = source({ ok: true, keys: [], cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys))).valid, true);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
  const t = source({ ok: true, keys: [], cached: true }, { ok: true, keys: [], cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), t.keys)), {
    valid: false,
    reason: "step2.token-invalid",
  });
  assert.deepEqual(t.calls, { get: 1, refresh: 1 });
});

test("N7: a failed refresh is invalid; it is not asked again", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: true }, { ok: false, why: "floor" });
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys))).valid, false);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("N7: a token signature that no key could cure never reaches the key source", async () => {
  const c = byId("token-signature-s-plus-l");
  const s = source({ ok: true, keys: jwkObjects(c), cached: true }, { ok: true, keys: jwkObjects(c), cached: false });
  assert.equal((await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, new OneProcessMemoryStore({ now: () => base.now }), s.keys))).valid, false);
  assert.deepEqual(s.calls, { get: 0, refresh: 0 });
});

// ---- A.3: key choice, and what counts as a `kid` miss ----

const otherAlgSameKid = (): JsonObject[] => jwkObjects(byId("valid-es256")); // an ES256 key under the same `kid`

test("A.3, N7: a kid that is present only with another alg is a kid miss; the key added under that kid verifies after one refresh", async () => {
  // The provider adds an Ed25519 key under a `kid` that so far named an ES256 key. The first key set is
  // fresh, not cached: a `kid` miss spends the one refresh either way.
  for (const cached of [true, false]) {
    const s = source({ ok: true, keys: otherAlgSameKid(), cached }, { ok: true, keys: [...otherAlgSameKid(), ...jwkObjects(base)], cached: false });
    const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
    assert.equal(v.valid, true);
    assert.deepEqual(s.calls, { get: 1, refresh: 1 });
  }
});

test("A.3, N7: still no key with the token's kid and alg after the one refresh: invalid", async () => {
  const s = source({ ok: true, keys: otherAlgSameKid(), cached: true }, { ok: true, keys: otherAlgSameKid(), cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys)), {
    valid: false,
    reason: "step2.token-invalid",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: more than one key with the token's kid and alg is invalid, with no refresh and no key tried", async () => {
  const two = jwkObjects(byId("token-two-keys-same-kid-same-alg"));
  assert.equal(two.length, 2);
  // The first of the two is the provider's real key; it is not tried.
  const s = source({ ok: true, keys: two, cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys)), {
    valid: false,
    reason: "step2.token-invalid",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 0 });
});

test("A.3: a key without alg never matches, even when it is the key that signed the token", async () => {
  const noAlg = jwkObjects(byId("token-provider-key-no-alg"));
  assert.equal(noAlg[0]!.has("alg"), false);
  const s = source({ ok: true, keys: noAlg, cached: true }, { ok: true, keys: noAlg, cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys)), {
    valid: false,
    reason: "step2.token-invalid",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: the form of a provider identifier", () => {
  for (const iss of ["https://operator.example", "https://a.b", "https://agents-1.2nd.operator.example", "https://xn--abc.example", "https://1.2.3.example"]) {
    assert.equal(isProviderIdentifier(iss), true, iss);
  }
  for (const iss of [
    "https://localhost", "https://192.0.2.1", "https://[2001:db8::1]", "https://3232235777", "https://0x7f.0x1", "https://operator.example.7",
    "https://operator.1example", "https://operator.example.", "https://.operator.example", "https://provider..example", "https://-a.example",
    "https://a-.example", "https://operator.example-", "https://oper_ator.example", "https://Operator.example", "https://operator.Example",
    "https://operator.example:443", "https://operator.example/", "https://operator.example?x", "https://operator.example#f",
    "https://u@operator.example", "http://operator.example", "HTTPS://operator.example", "https://", "https://operator.ex\u00e4mple",
    "https://operator.example\n", " https://operator.example", "",
  ]) {
    assert.equal(isProviderIdentifier(iss), false, JSON.stringify(iss));
  }
});

test("section 4 defaults: with no policy every provider is accepted, and its keys are asked for; an empty list accepts none", async () => {
  const asked: string[] = [];
  const inner = pinnedKeys(base.pinnedKeys);
  const spy: ProviderKeySource = { pinned: (iss) => inner.pinned(iss), get: (iss) => (asked.push(iss), inner.get(iss)), refresh: (iss) => inner.refresh(iss) };
  assert.equal((await verify(base.bundle, base.relyingParty, {}, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), spy))).valid, true);
  assert.deepEqual(asked, ["https://operator.example"]);
  assert.deepEqual(await verify(base.bundle, base.relyingParty, { accept: [] }, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), spy)), {
    valid: false,
    reason: "step2.policy",
  });
  assert.equal(asked.length, 1, "a provider outside the policy is never asked for");
});

// ---- step 7 ----

/** A store whose calls take time, as a shared store would. The decision itself is still one atomic step. */
function slowStore(inner: OneProcessMemoryStore): CommitStore {
  const pause = () => new Promise((r) => setTimeout(r, 1 + Math.floor(Math.random() * 5)));
  return {
    nonceIsLive: async (n) => (await pause(), inner.nonceIsLive(n)),
    commit: async (r: CommitRequest) => (await pause(), inner.commit(r)),
  };
}

test("step 7: of many concurrent checks of one bundle, exactly one is valid", async () => {
  const store = new OneProcessMemoryStore({ now: () => base.now });
  const verdicts = await Promise.all(
    Array.from({ length: 25 }, () => verify(base.bundle, base.relyingParty, base.policy, depsFor(base, slowStore(store)))),
  );
  assert.equal(verdicts.filter((v) => v.valid).length, 1);
  assert.ok(verdicts.filter((v) => !v.valid).every((v) => !v.valid && v.reason === "step7.replay-or-nonce"));
  assert.equal(store.replayKeyCount, 1);
});

test("step 7: two acts with one nonce, checked together: one is valid, and the loser's replay key is not set", async () => {
  const first = byId("valid-nonce-required");
  const second = byId("nonce-consumed");
  const store = new OneProcessMemoryStore({ now: () => base.now });
  store.addNonce("SYNTHETIC-nonce-1");
  // Both checks pass the early read of step 5 (it answers before either commit); step 7 must decide.
  const slow: CommitStore = { nonceIsLive: async () => true, commit: slowStore(store).commit };
  const verdicts = await Promise.all([
    verify(first.bundle, first.relyingParty, first.policy, depsFor(first, slow)),
    verify(second.bundle, second.relyingParty, second.policy, depsFor(second, slow)),
  ]);
  assert.equal(verdicts.filter((v) => v.valid).length, 1);
  assert.deepEqual(verdicts.find((v) => !v.valid), { valid: false, reason: "step7.replay-or-nonce" });
  assert.equal(store.replayKeyCount, 1);
});

test("step 7: a replay leaves the nonce unconsumed", () => {
  const store = new OneProcessMemoryStore({ now: () => base.now });
  store.addNonce("n");
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", "j"], keepUntil: 9e9 }), "committed");
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", "j"], keepUntil: 9e9, nonce: "n" }), "present");
  assert.equal(store.nonceIsLive("n"), true);
});

test("step 7: the replay key is a structure, so its parts cannot run into each other", () => {
  const store = new OneProcessMemoryStore({ now: () => base.now });
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", 'b","c'], keepUntil: 9e9 }), "committed");
  assert.equal(store.commit({ replayKey: ["r", "p", "t", 'a","b', "c"], keepUntil: 9e9 }), "committed");
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", 'b","c'], keepUntil: 9e9 }), "present");
});

test("step 7: the replay key is kept until exp plus skew, then dropped", async () => {
  let time = base.now;
  const store = new OneProcessMemoryStore({ now: () => time });
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, store))).valid, true);
  assert.equal(store.replayKeyCount, 1);
  // exp is 1797000300, skew 60: at 1797000360 the key is still there; a later commit drops it.
  time = 1797000360;
  assert.equal(store.commit({ replayKey: ["x", "p", "t", "y", "z"], keepUntil: 1 }), "committed");
  assert.equal(store.replayKeyCount, 2);
  time = 1797000361;
  store.commit({ replayKey: ["x", "p", "t", "y", "w"], keepUntil: 9e9 });
  assert.equal(store.replayKeyCount, 1);
});

test("step 7: a store that fails makes the act invalid, and is not asked again", async () => {
  let calls = 0;
  const failing: CommitStore = {
    nonceIsLive: () => true,
    commit: () => {
      calls++;
      throw new Error("timeout");
    },
  };
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, failing)), {
    valid: false,
    reason: "unavailable.store",
  });
  assert.equal(calls, 1);
  const odd = { nonceIsLive: () => true, commit: () => true } as unknown as CommitStore;
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, odd))).valid, false, "an answer outside the contract is a failed store");
});

// ---- proofs ----

test("section 5: an evaluator that fails counts nothing, before the commit, and is reported outside the record", async () => {
  const c = byId("proof-standing-counts");
  const store = new OneProcessMemoryStore({ now: () => base.now });
  let writesWhenEvaluated = -1;
  const throwing: ProofEvaluator = () => {
    writesWhenEvaluated = store.writes;
    throw new Error("boom");
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c, store), proofEvaluators: [throwing] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
  assert.equal(v.diagnostics.length, 1);
  assert.equal(writesWhenEvaluated, 0, "the evaluator ran before the commit");
});

test("section 5: a proof that two evaluators both recognise is skipped", async () => {
  const c = byId("proof-standing-counts");
  const e = syntheticProofEvaluator(c.proofState);
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [e, e] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
});

test("section 5: a missing fact never counts in favour", async () => {
  const c = byId("proof-standing-counts");
  const real = syntheticProofEvaluator(c.proofState);
  for (const drop of ["verifiedForUser", "verifiedUnderKey", "validUntil", "coversAct", "bearer", "issuedForAccess", "kind", "userId", "namedAgentId"]) {
    const partial: ProofEvaluator = async (p, ctx) => {
      const f = { ...(await real(p, ctx)) } as Record<string, unknown>;
      delete f[drop];
      return f as never;
    };
    const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [partial] });
    assert.ok(v.valid);
    assert.deepEqual(v.record.delegators, [], drop);
  }
});

test("step 8: an id that has no bytes (an unpaired surrogate) does not count", async () => {
  const c = byId("proof-standing-counts");
  const real = syntheticProofEvaluator(c.proofState);
  const odd: ProofEvaluator = async (p, ctx) => {
    const f = await real(p, ctx);
    return f === null ? null : { ...f, userId: "SYNTHETIC-\ud800" };
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [odd] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
});

test("step 8: ids are compared byte for byte, as the evaluator gives them", async () => {
  // Two standing proofs for one user; the evaluator reports the second under an id that differs only in case.
  const c = byId("proof-same-user-twice-counts-once");
  const real = syntheticProofEvaluator(c.proofState);
  let n = 0;
  const twoSpellings: ProofEvaluator = async (p, ctx) => {
    const f = await real(p, ctx);
    return f === null ? null : { ...f, userId: n++ === 0 ? "SYNTHETIC-User" : "SYNTHETIC-user" };
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [twoSpellings] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators.map((d) => d.id).sort(), ["SYNTHETIC-User", "SYNTHETIC-user"]);
});

test("step 8: the test-only format joins issuer and user so that distinct pairs never give one string", () => {
  const pairs: Array<[string, string]> = [
    ["https://users.example", "a#b"], ["https://users.example#a", "b"],
    ["a", 'b","c'], ['a","b', "c"],
    ["a", ""], ["", "a"],
    ['a"', "b"], ["a", '"b'],
    ["a\\", "b"], ["a", "\\b"],
  ];
  const ids = pairs.map(([i, u]) => syntheticUserId(i, u));
  assert.equal(new Set(ids).size, pairs.length);
  for (const [k, id] of ids.entries()) assert.deepEqual(JSON.parse(id), pairs[k]);
});

test("step 8: verified_at is the one clock reading of the check, in seconds", async () => {
  let reads = 0;
  const v = await verify(base.bundle, base.relyingParty, base.policy, { ...depsFor(base), now: () => (reads++, base.now) });
  assert.ok(v.valid);
  assert.equal(v.record.verified_at, base.now);
  assert.equal(reads, 1);
});

test("with no evaluator, no proof counts and the act is the provider's alone", async () => {
  const c = byId("proof-standing-counts");
  const v = await verify(c.bundle, c.relyingParty, c.policy, { now: () => c.now, keys: pinnedKeys(c.pinnedKeys), ascriptions: readPins(c.ascriptionPins), store: new OneProcessMemoryStore({ now: () => base.now }), mlDsa });
  assert.ok(v.valid);
  assert.equal(tierOf(v.record), "provider alone");
});

/** The same bytes with an unused bit set: not a base64url value (A.2). */
const respell = (s: string): string => {
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const out = s.slice(0, -1) + letters[letters.indexOf(s.at(-1)!) + 1]!;
  assert.deepEqual(Buffer.from(out, "base64url"), Buffer.from(s, "base64url"));
  return out;
};
const first31 = (s: string): string => Buffer.from(s, "base64url").subarray(0, 31).toString("base64url");

test("E6, N11: keys are compared as decoded bytes with their parameter set, not as text", () => {
  const k = ed25519Key("SYNTHETIC compare key. Published. Never use.").jwk;
  const other = ed25519Key("SYNTHETIC other compare key.").jwk;
  const e = es256Key("SYNTHETIC compare key 2. Published. Never use.").jwk;
  const answers: Array<[want: string, key: unknown, actKey: unknown]> = [
    ["same", { ...k, alg: undefined, kid: "other" }, k],
    ["same", { x: k["x"], crv: "Ed25519", kty: "OKP" }, k],
    ["differs", { ...k, x: other["x"] }, k],
    // Another type or parameter set differs, whether or not it can be read.
    ["differs", { ...k, crv: "Ed448" }, k],
    ["differs", { kty: "RSA" }, k],
    ["differs", { kty: "EC", crv: "P-256" }, k],
    ["differs", e, k],
    ["differs", { ...k, kty: "okp" }, k],
    ["differs", { ...k, crv: "SYNTHETIC-unknown-curve" }, k],
    // The act key's type and set, and it cannot be decoded.
    ...[respell(k["x"]!), `${k["x"]}=`, first31(other["x"]!), first31(k["x"]!), `${k["x"]}A`, "", 7, null, undefined].map((x) => ["not-shown-to-differ", { ...k, x }, k] as [string, unknown, unknown]),
    // No type, or no parameter set.
    ...[{ ...k, crv: undefined }, { ...k, crv: 7 }, { ...k, crv: null }, { ...k, kty: 7 }, { x: other["x"] }, {}, "a key", null, undefined].map((key) => ["not-shown-to-differ", key, k] as [string, unknown, unknown]),
    // ES256: both coordinates.
    ["same", { y: e["y"], x: e["x"], crv: "P-256", kty: "EC" }, e],
    ["differs", { ...e, y: e["x"] }, e],
    ["not-shown-to-differ", { ...e, y: respell(e["y"]!) }, e],
    ["not-shown-to-differ", { ...e, y: undefined }, e],
  ];
  for (const [want, key, actKey] of answers) assert.equal(compareWithActKey(key, actKey), want, JSON.stringify(key));
});

test("A.3: a key source's selected key whose x is respelled, absent or not a string is refused without spending the refresh; an unselected one is left alone", async () => {
  const good = base.pinnedKeys["https://operator.example"]![0] as Record<string, string>;
  const { x: _x, ...withoutX } = good;
  const run = async (keys: unknown[]) => {
    let refreshes = 0;
    const source: ProviderKeySource = {
      pinned: () => undefined,
      get: async () => ({ ok: true, keys: keys.map((k) => parseStrictJson(JSON.stringify(k)) as JsonObject), cached: true }),
      refresh: async () => (refreshes++, { ok: false, why: "not refreshed" }),
    };
    const v = await verify(base.bundle, base.relyingParty, base.policy, { ...depsFor(base), keys: source });
    return [v.valid ? "valid" : v.reason, refreshes];
  };
  for (const key of [{ ...good, x: respell(good["x"]!) }, withoutX, { ...good, x: 7 }]) {
    assert.deepEqual(await run([key]), ["step2.token-key", 0]);
    assert.deepEqual(await run([good, key]), ["step2.token-invalid", 0]); // two keys with one kid and alg
  }
  assert.deepEqual(await run([good, { ...good, kid: "SYNTHETIC-other", x: respell(good["x"]!) }]), ["valid", 0]);
});

// ---- input ----

test("the bundle may be given as bytes; ill-formed UTF-8 is invalid", async () => {
  const bytes = new TextEncoder().encode(base.bundle);
  assert.equal((await verify(bytes, base.relyingParty, base.policy, depsFor(base))).valid, true);
  const broken = new Uint8Array([...bytes.subarray(0, 5), 0xff, ...bytes.subarray(5)]);
  assert.deepEqual(await verify(broken, base.relyingParty, base.policy, depsFor(base)), { valid: false, reason: "step1.bundle-utf8" });
});

test("a string with an unpaired surrogate is invalid", async () => {
  const withSurrogate = `${base.bundle.slice(0, -1)},"x":"\\ud800"}`;
  assert.deepEqual(await verify(withSurrogate, base.relyingParty, base.policy, depsFor(base)), { valid: false, reason: "step1.bundle-json" });
});

test("A.2: a relying party may bound the size of a bundle and the number of proofs; beyond its bound is invalid", async () => {
  assert.deepEqual(await verify(base.bundle, base.relyingParty, { maxBundleBytes: 100 }, depsFor(base)), { valid: false, reason: "step1.bundle-size" });
  const c = byId("proof-two-users");
  assert.deepEqual(await verify(c.bundle, c.relyingParty, { maxProofs: 1 }, depsFor(c)), { valid: false, reason: "step1.proofs-count" });
});

test("a relying party with neither an agent identifier nor an origin is a configuration error", async () => {
  await assert.rejects(() => verify(base.bundle, { groupIds: ["https://chat.example/g/1"] }, {}, depsFor(base)), TypeError);
});

test("N16: the form of a group identifier", () => {
  for (const g of ["https://chat.example/groups/SYNTHETIC-g42", "https://chat.example/g", "https://chat.example/a.b/..c/~x_y-z//", "https://chat.example/g/", "https://chat.example//"]) {
    assert.equal(isGroupIdentifierForm(g), true, g);
  }
  for (const g of ["https://chat.example", "https://chat.example/", "http://chat.example/g", "https://chat.example/g?x=1", "https://chat.example/g#f", "https://u@chat.example/g", "aauth:x@chat.example", "HTTPS://chat.example/g", "https:///g", "",
    // A port, a host that A.3 does not give, a character outside the path's alphabet, a dot segment.
    "https://chat.example:8443/g", "https://chat.example/a b", "https://chat.example\\g", "https://chat.example/a\\b", "https://chat.example/a/../b", "https://chat.example/./b", "https://chat.example/..", "https://chat.example/%67", "https://Chat.example/g", "https://localhost/g", "https://192.0.2.1/g", "https://chat.example/g\n", "https://chat.example/\u00e4"]) {
    assert.equal(isGroupIdentifierForm(g), false, g);
  }
});

// ---- an independent JOSE library agrees on every accepted signature ----

// jose uses the runtime's WebCrypto, so without ML-DSA there the second opinion is @noble/post-quantum.
const joseHasMlDsa = (globalThis as unknown as { SubtleCrypto: { supports?: (op: string, alg: string) => boolean } }).SubtleCrypto.supports?.("verify", "ML-DSA-44") === true;
async function noble(jws: string, jwk: Record<string, string>): Promise<void> {
  const [h, p, s] = jws.split(".") as [string, string, string];
  const bytes = (t: string) => new Uint8Array(Buffer.from(t, "base64url"));
  assert.equal(await mlDsa.verify(jwk["alg"] as "ML-DSA-44", bytes(jwk["pub"]!), new TextEncoder().encode(`${h}.${p}`), bytes(s)), true);
}

test("cross-check: the act and token of every valid vector also verify under a second implementation", async () => {
  let checked = 0;
  for (const c of cases.filter((x) => x.expect.valid)) {
    const bundle = JSON.parse(c.bundle) as Record<string, string>;
    const act = bundle["signed_act"]!;
    const token = bundle["agent_token"]!;
    const tokenParts = token.split(".");
    const tokenHeader = JSON.parse(Buffer.from(tokenParts[0]!, "base64url").toString()) as { alg: string; kid: string };
    const tokenPayload = JSON.parse(Buffer.from(tokenParts[1]!, "base64url").toString()) as { iss: string; cnf: { jwk: Record<string, string> } };
    const opJwk = (c.pinnedKeys[tokenPayload.iss] as Array<Record<string, string>>).find((k) => k["kid"] === tokenHeader.kid && k["alg"] === tokenHeader.alg)!;
    for (const [jws, jwk] of [[token, opJwk], [act, tokenPayload.cnf.jwk]] as const) {
      const alg = jwk["alg"]!;
      // A.3: a key is built from the members its row names and from no other; this library refuses some of the others.
      const named = Object.fromEntries(Object.entries(jwk).filter(([name]) => ["kty", "crv", "x", "y", "pub", "alg"].includes(name)));
      await (alg.startsWith("ML-DSA") && !joseHasMlDsa ? noble(jws, jwk) : compactVerify(jws, await importJWK(named, alg)));
    }
    checked++;
  }
  assert.equal(checked, 127); // the 150 valid cases less the 3 outside conformance and the 20 that need a document
});

test("ML-DSA stays accepted with no policy, as the specification's table says", async () => {
  const c = byId("valid-ml-dsa-44-act-and-token");
  assert.deepEqual(c.policy, {});
  assert.equal((await verify(c.bundle, c.relyingParty, {}, depsFor(c))).valid, true);
});

// ---- the form of a host, private members in a key, and numbers ----

test("A.3: each label of the provider's host has 1 to 63 characters, and the host at most 253", () => {
  const label = (n: number, c = "a"): string => c.repeat(n);
  assert.equal(isProviderIdentifier(`https://${label(63)}.example`), true);
  assert.equal(isProviderIdentifier(`https://${label(64)}.example`), false);
  assert.equal(isProviderIdentifier(`https://operator.${label(63, "e")}`), true);
  assert.equal(isProviderIdentifier(`https://operator.${label(64, "e")}`), false);
  const host253 = [label(63), label(63, "b"), label(63, "c"), label(61, "d")].join(".");
  assert.equal(host253.length, 253);
  assert.equal(isProviderIdentifier(`https://${host253}`), true);
  assert.equal(isProviderIdentifier(`https://${host253}d`), false); // 254 characters, no label over 63
  // Many short labels: the host limit alone decides.
  const short = (n: number): string => Array.from({ length: n }, () => "a").join(".");
  assert.equal(short(127).length, 253);
  assert.equal(isProviderIdentifier(`https://${short(127)}`), true);
  assert.equal(isProviderIdentifier(`https://${short(128)}`), false); // 255 characters
});

test("A.3, N7: a provider key with a private member is refused when the token selects it, and the refresh is not spent", async () => {
  for (const name of ["d", "priv"]) {
    const withPrivate = jwkObjects(base);
    withPrivate[0]!.set(name, "SYNTHETIC-not-a-real-private-part");
    // Cached, so that a refresh would be allowed if this were treated as a failed signature.
    const s = source({ ok: true, keys: withPrivate, cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
    const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
    assert.deepEqual(v, { valid: false, reason: "step2.token-key-private" }, name);
    assert.deepEqual(s.calls, { get: 1, refresh: 0 }, name);
  }
});

test("A.3, N7: after a kid miss and the one refresh, a selected key with a private member is still refused", async () => {
  // First answer: no key under the token's kid. The refresh then brings the right key, with a private member.
  const withPrivate = jwkObjects(base);
  withPrivate[0]!.set("d", "SYNTHETIC-not-a-real-private-part");
  const s = source({ ok: true, keys: wrongKeys().map((k) => (k.set("kid", "SYNTHETIC-another-kid"), k)), cached: true }, { ok: true, keys: withPrivate, cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
  assert.deepEqual(v, { valid: false, reason: "step2.token-key-private" });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: a private member on a key the token does not select changes nothing", async () => {
  const other = parseStrictJson(JSON.stringify({ ...ed25519Key("SYNTHETIC other provider key for this test. Published. Never use.").jwk, kid: "SYNTHETIC-other", d: "x" })) as JsonObject;
  const s = source({ ok: true, keys: [other, ...jwkObjects(base)], cached: false }, { ok: false, why: "no refresh" });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new OneProcessMemoryStore({ now: () => base.now }), s.keys));
  assert.equal(v.valid, true);
});

test("step 5, A.3: no vector that is valid has an exp that is not after its iat", () => {
  const payloadOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  let seen = 0;
  for (const c of cases) {
    if (!c.expect.valid) continue;
    const bundle = JSON.parse(c.bundle) as Record<string, string>;
    for (const member of ["signed_act", "agent_token"]) {
      const p = payloadOf(bundle[member]!);
      assert.ok((p["iat"] as number) < (p["exp"] as number), `${c.id} ${member}`);
      seen++;
    }
  }
  assert.equal(seen, 2 * 127);
});

test("A.2: a number that converts to an infinity is refused at any depth; one that rounds to a finite double is not", () => {
  for (const text of ["1e400", "-1e400", "[1e400]", '{"a":{"b":[0,{"c":1e999}]}}', "1.7976931348623159e308", "17976931348623159e292"]) {
    assert.throws(() => parseStrictJson(text), /number out of range/, text);
  }
  for (const [text, value] of [["1.7976931348623158e308", Number.MAX_VALUE], ["1e-400", 0], ["-1e-400", -0], ["9007199254740993", 9007199254740992], ["1e308", 1e308], ["123456789e300", 1.23456789e308]] as const) {
    assert.equal(parseStrictJson(text), value, text);
  }
});
