import assert from "node:assert/strict";
import { test } from "node:test";
import { AscriptionError, OneProcessMemoryStore, TYPE_AAUTH, createVerifier, pinnedAscriptions, pinnedKeys, type CommitStore, type ProofEvaluator, type VerifierOptions } from "../src/index.ts";
import { createActWith } from "../src/create.ts";
import { mlDsa } from "../src/ml_dsa.ts";
import { DOMAIN, ISSUER, KID, NOW, PINS, actInput, agentEd, agentMl, providerEc, providerEd, tokenFor } from "./support/fixtures.ts";
import { signCompact, signCompactRaw, b64u, b64uJson } from "../tools/synthetic.ts";

const fixed = { jti: "SYNTHETIC-7c1e" };
const pins = () => pinnedKeys({ [ISSUER]: [{ ...providerEd.jwk, kid: KID }] });
const options = (more: object = {}): VerifierOptions => ({ recipient: { origin: "https://data.example" }, keys: pins(), ascriptions: pinnedAscriptions(PINS), store: new OneProcessMemoryStore({ now: () => NOW }), now: () => NOW, ...more });
const refused = (o: unknown, code: string) => assert.throws(() => createVerifier(o as VerifierOptions), (e) => e instanceof AscriptionError && e.code === code, JSON.stringify(o));
const made = await createActWith(await actInput(agentEd, { proofs: ["SYNTHETIC-proof"], nonce: "n-1" }), fixed);

test("R3: a valid result has what is documented, read-only", async () => {
  const r = await createVerifier(options()).verify(made.bundle);
  assert.ok(r.valid);
  assert.deepEqual(Object.keys(r).sort(), ["ascriptionPin", "notes", "payload", "payloadBytes", "providerKey", "record", "tier", "valid"]);
  assert.equal(r.tier, "provider alone");
  assert.deepEqual(JSON.parse(new TextDecoder().decode(r.payloadBytes)), JSON.parse(JSON.stringify(r.payload)));
  assert.deepEqual({ ...r.providerKey }, { ...providerEd.jwk, kid: KID });
  assert.throws(() => ((r.payload["request"] as Record<string, unknown>)["action"] = "delete"), TypeError);
  assert.throws(() => ((r.providerKey as Record<string, unknown>)["x"] = ""), TypeError);
});

test("R3: payloadBytes keeps an integer that a JavaScript number cannot", async () => {
  const [, tokenOf] = [0, (JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>)["agent_token"]!];
  const payload = `{"iss":"aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example","aud":"https://data.example","ascription":{"domain":"operator.example","type":"aauth-1.0-draft-00"},"iat":${NOW},"exp":${NOW + 60},"jti":"j","n":9007199254740993}`;
  const act = signCompactRaw(agentEd, b64uJson({ alg: "Ed25519", typ: "ascription-act+jwt" }), b64u(new TextEncoder().encode(payload)));
  const r = await createVerifier(options()).verify(new TextEncoder().encode(JSON.stringify({ "signed_act": act, "agent_token": tokenOf })));
  assert.ok(r.valid);
  assert.equal(r.payload["n"], 9007199254740992);
  assert.equal(new TextDecoder().decode(r.payloadBytes), payload);
});

test("R4: an invalid result has step and reason only; a second look at one act is a replay", async () => {
  const v = createVerifier(options());
  assert.equal((await v.verify(made.bundle)).valid, true);
  assert.deepEqual(await v.verify(made.bundle), { valid: false, step: 7, reason: "step7.replay-or-nonce" });
  assert.deepEqual(await v.verify(new Uint8Array()), { valid: false, step: 1, reason: "step1.bundle-json" });
});

test("V1: verify takes bytes only", async () => {
  const v = createVerifier(options());
  for (const bad of [new TextDecoder().decode(made.bundle), {}, null, [...made.bundle]]) {
    await assert.rejects(v.verify(bad as never), (e) => e instanceof AscriptionError && e.code === "input.bundle");
  }
  assert.equal((await v.verify(Buffer.from(made.bundle))).valid, true);
});

test("P4: the recipient", () => {
  for (const recipient of [undefined, {}, { groupIds: ["https://chat.example/g"] }, { agentId: "x@operator.example" }, { agentId: "aauth:x@localhost" }, { agentId: 1 },
    { origin: "https://data.example/" }, { origin: "https://data.example:443" }, { origin: "https://Data.example" }, { origin: "data.example" }, { origin: "http://data.example" },
    { origin: "https://data.example", groupIds: "https://chat.example/g" }]) refused(options({ recipient }), "config.recipient");
  refused(options({ recipient: { origin: "https://data.example", agentID: "x" } }), "config.options");
  createVerifier(options({ recipient: { agentId: "aauth:x@operator.example", origin: "https://data.example:8443", groupIds: ["http://not-a-group.example/g"] } })); // SP2: not an error
});

test("SP11: the form of the recipient's own origin", () => {
  const l63 = "a".repeat(63);
  for (const origin of ["https://localhost", "https://192.0.2.1", "https://a-b.1.example:1", `https://${l63}.example`, "https://data.example:4430", "https://data.example:65535", "https://data.example:80"]) createVerifier(options({ recipient: { origin } }));
  for (const origin of ["https://", "https://data.example:0443", "https://data.example:", "https://data.example:123456", "https://data.example:65536", "https://data.example:443", "https://data.example:0", "https://-a.example", "https://a-.example", "https://a..example", "https://a.example.", `https://${l63}a.example`,
    "https://[2001:db8::1]", "https://u@data.example", "https://data.example?x", "https://data.example#x", "https://data.example\n", " https://data.example", "https://d\u00e4ta.example", "HTTPS://data.example", null, 1]) refused(options({ recipient: { origin } }), "config.recipient");
});

test("K6: only the SDK's own ML-DSA export is accepted, by identity", async () => {
  for (const other of [{ verify: () => true }, { ...mlDsa }, Object.create(mlDsa), new Proxy(mlDsa, {}), null]) refused(options({ mlDsa: other }), "config.options");
  assert.equal((await createVerifier(options({ mlDsa })).verify(made.bundle)).valid, true);
  assert.throws(() => ((mlDsa as { verify: unknown }).verify = () => true), TypeError);
});

test("P5: policy, or a setting in it, given as null or undefined is refused, never left out", () => {
  const names = ["accept", "actAlgs", "tokenAlgs", "requireNonce", "skewSeconds", "maxActLifetimeSeconds", "maxTokenLifetimeSeconds", "maxBundleBytes", "maxProofs"];
  for (const empty of [null, undefined]) {
    refused({ ...options(), policy: empty }, "config.policy");
    for (const name of names) refused(options({ policy: { [name]: empty } }), "config.policy");
  }
  createVerifier(options({ policy: {} }));
});

test("G8, S1: the in-memory store refuses an option it does not know, and a clock that is not a function", () => {
  for (const bad of [{ clock: () => NOW }, { now: NOW }, { now: null }, { now: undefined }, null]) {
    assert.throws(() => new OneProcessMemoryStore(bad as never), (e) => e instanceof AscriptionError && e.code === "config.options");
  }
  assert.ok(new OneProcessMemoryStore());
});

test("K1, S1, P1, P3: keys, store, policy and options are checked when the verifier is built", () => {
  for (const keys of [undefined, {}, { kind: "pinned" }, { get: async () => ({}), refresh: async () => ({}) }]) refused(options({ keys }), "config.keys");
  for (const store of [undefined, null, {}, { commit: () => "committed" }]) refused(options({ store }), "config.store");
  for (const policy of [null, { accept: DOMAIN }, { actAlgs: "Ed25519" }, { tokenAlgs: [1] }, { requireNonce: "true" }, { skewSeconds: "60" }, { maxProofs: NaN }, { maxBundleBytes: -1 }, { skewSeconds: Infinity }]) refused(options({ policy }), "config.policy");
  for (const policy of [{ actAlgs: ["ed25519"] }, { tokenAlgs: ["SLH-DSA-SHA2-128s"] }, { actAlgs: ["Ed25519", "none"] }]) refused(options({ policy }), "config.alg-not-implemented");
  for (const more of [{ proofEvaluator: [] }, { policy: { operators: [ISSUER] } }, { mlDsa: {} }, { now: 5 }, { now: null }]) refused(options(more), "config.options");
  for (const proofEvaluators of [[1], null, () => null]) refused(options({ proofEvaluators }), "config.evaluators");
  refused(undefined, "config.options");
});

test("the configuration is copied: changing the caller's objects later changes nothing", async () => {
  const entry = { provider: DOMAIN };
  const accept = [entry];
  const pairs = { [DOMAIN]: [{ provider: DOMAIN, type: TYPE_AAUTH }] };
  const recipient = { origin: "https://data.example" };
  const v = createVerifier(options({ recipient, policy: { accept }, ascriptions: pinnedAscriptions(pairs) }));
  entry.provider = "other.example";
  accept.length = 0;
  pairs[DOMAIN]!.length = 0;
  recipient.origin = "https://other.example";
  assert.equal((await v.verify(made.bundle)).valid, true);
});

test("R5, S3: a store that fails at the nonce or at the commit is step 7, unavailable.store, asked once", async () => {
  const fail = async (): Promise<never> => { throw new Error("database down"); };
  for (const [store, policy] of [[{ nonceIsLive: () => true, commit: fail }, {}], [{ nonceIsLive: fail, commit: fail }, { requireNonce: true }], [{ nonceIsLive: () => true, commit: () => true as never }, {}]] as Array<[CommitStore, object]>) {
    let commits = 0;
    const counted: CommitStore = { nonceIsLive: (n) => store.nonceIsLive(n), commit: (r) => (commits++, store.commit(r)) };
    assert.deepEqual(await createVerifier(options({ store: counted, policy })).verify(made.bundle), { valid: false, step: 7, reason: "unavailable.store" });
    assert.ok(commits <= 1);
  }
});

test("V9, R5: the store is asked for the nonce only after both signatures verify, and must answer true or false", async () => {
  const run = async (b: Uint8Array, live: unknown) => {
    const calls: string[] = [];
    const store = { nonceIsLive: () => (calls.push("read"), live), commit: () => (calls.push("commit"), "committed") } as unknown as CommitStore;
    const seen: ProofEvaluator = () => (calls.push("evaluator"), null);
    const r = await createVerifier(options({ store, policy: { requireNonce: true }, proofEvaluators: [seen] })).verify(b);
    return [r.valid ? "valid" : `${r.step} ${r.reason}`, ...calls];
  };
  assert.deepEqual(await run(made.bundle, true), ["valid", "read", "evaluator", "commit"]);
  assert.deepEqual(await run(made.bundle, false), ["5 step5.nonce", "read"]);
  for (const odd of [1, 0, "yes", "", null, undefined, {}]) assert.deepEqual(await run(made.bundle, odd), ["7 unavailable.store", "read"]);
  const b = JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>;
  const flip = (jws: string) => `${jws.slice(0, jws.lastIndexOf(".") + 1)}${signCompact(providerEd, {}, {}).split(".")[2]!}`;
  for (const [name, want] of [["signed_act", "4 step4.signature"], ["agent_token", "2 step2.token-signature"]] as const) {
    assert.deepEqual(await run(new TextEncoder().encode(JSON.stringify({ ...b, [name]: flip(b[name]!) })), false), [want]);
  }
});

test("V9: with a store of one's own, a required nonce that is not a string never reaches the store", async () => {
  const claims = JSON.parse(Buffer.from((JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>)["signed_act"]!.split(".")[1]!, "base64url").toString()) as object;
  const agentToken = (JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>)["agent_token"]!;
  const proofs = ["SYNTHETIC-proof"];
  for (const [nonce, want, asked] of [[7, "step5.nonce-type", 0], [null, "step5.nonce-type", 0], [["n-1"], "step5.nonce-type", 0], [undefined, "step5.nonce-missing", 0], ["", "step5.nonce", 1]] as const) {
    let reads = 0;
    const store: CommitStore = { nonceIsLive: () => (reads++, false), commit: () => "committed" };
    const act = signCompactRaw(agentEd, b64uJson({ alg: "Ed25519", typ: "ascription-act+jwt" }), b64uJson({ ...claims, nonce }));
    const bundle = new TextEncoder().encode(JSON.stringify({ signed_act: act, agent_token: agentToken, proofs }));
    assert.deepEqual(await createVerifier(options({ store, policy: { requireNonce: true } })).verify(bundle), { valid: false, step: 5, reason: want });
    assert.equal(reads, asked);
    // Not required, it is not read: the store is given none.
    let given: unknown = "not called";
    const other: CommitStore = { nonceIsLive: () => (reads++, false), commit: (r) => ((given = r.nonce), "committed") };
    assert.equal((await createVerifier(options({ store: other })).verify(bundle)).valid, true);
    assert.deepEqual([reads, given], [asked, undefined]);
  }
});

test("S1: the in-memory store's two ways to make a nonce live", async () => {
  const store = new OneProcessMemoryStore({ now: () => NOW });
  const issued = Array.from({ length: 20 }, () => store.issueNonce());
  assert.equal(new Set(issued).size, 20);
  for (const n of issued) assert.ok(/^[A-Za-z0-9_-]{22}$/.test(n) && store.nonceIsLive(n));
  assert.equal(store.nonceIsLive("n-1"), false);
  store.addNonce("n-1");
  assert.equal((await createVerifier(options({ store, policy: { requireNonce: true } })).verify(made.bundle)).valid, true);
  assert.equal(store.nonceIsLive("n-1"), false);
  assert.throws(() => store.addNonce(undefined as never), (e) => e instanceof AscriptionError && e.code === "input.nonce");
});

test("S2: the store gets five unjoined strings, the nonce, and a keep-until in whole seconds, rounded up", async () => {
  let seen: unknown;
  const store: CommitStore = { nonceIsLive: () => true, commit: (r) => ((seen = r), "committed") };
  const v = createVerifier(options({ store, policy: { requireNonce: true, skewSeconds: 0.5 } }));
  assert.equal((await v.verify(made.bundle)).valid, true);
  assert.equal(Object.getPrototypeOf(seen), null);
  assert.deepEqual({ ...(seen as object) }, { replayKey: ["https://data.example", "operator.example", "aauth-1.0-draft-00", "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example", "SYNTHETIC-7c1e"], keepUntil: NOW + 121, nonce: "n-1" });
});

test("V7, SP6, E5: an evaluator that throws or answers nonsense is one note per proof; the act stays valid and others still run", async () => {
  const context: unknown[] = [];
  const bad: unknown[] = [() => { throw new Error("x"); }, () => undefined, () => "yes", () => true, () => [], () => () => 1, async () => Promise.reject(new Error("y"))];
  const watcher: ProofEvaluator = (_p, c) => (context.push(c), null);
  for (const one of bad) {
    const r = await createVerifier(options({ proofEvaluators: [one] })).verify(made.bundle);
    assert.ok(r.valid && r.notes.length === 1 && r.record.delegators.length === 0);
  }
  const r = await createVerifier(options({ proofEvaluators: [...bad, watcher] })).verify(made.bundle);
  assert.ok(r.valid);
  assert.equal(r.notes.length, 1);
  assert.equal(context.length, 1);
});

test("an evaluator cannot change what the next one, or the caller, sees", async () => {
  const meddler: ProofEvaluator = (_p, c) => { (c.actPayload as { request: { action: string } }).request.action = "delete"; return null; };
  const r = await createVerifier(options({ proofEvaluators: [meddler] })).verify(made.bundle);
  assert.ok(r.valid && r.notes.length === 1);
  assert.equal((r.payload["request"] as { action: string }).action, "summarize");
});

test("a token whose sub is missing or not a string is step 3", async () => {
  const bundle = JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>;
  const claims = JSON.parse(Buffer.from(bundle["agent_token"]!.split(".")[1]!, "base64url").toString()) as object;
  for (const sub of [undefined, null, 1, ["aauth:x@operator.example"]]) {
    const token = signCompact(providerEd, { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID }, { ...claims, sub });
    assert.deepEqual(await createVerifier(options()).verify(new TextEncoder().encode(JSON.stringify({ ...bundle, "agent_token": token }))), { valid: false, step: 3, reason: "step3.iss-sub" });
  }
});

test("K7: a selected provider key that is not a point of P-256 is step2.token-key", async () => {
  const { bundle } = await createActWith({ ...(await actInput(agentEd)), agentToken: await tokenFor(agentEd, providerEc) }, fixed);
  const check = (jwk: object) => createVerifier(options({ keys: pinnedKeys({ [ISSUER]: [{ ...jwk, kid: KID }] }) })).verify(bundle);
  assert.equal((await check(providerEc.jwk)).valid, true);
  assert.deepEqual(await check({ ...providerEc.jwk, y: providerEc.jwk["x"] }), { valid: false, step: 2, reason: "step2.token-key" });
});

test("SP4: nbf in the token: also refused when it is null; policy's skew applies", async () => {
  const bundle = JSON.parse(new TextDecoder().decode(made.bundle)) as Record<string, string>;
  const claims = JSON.parse(Buffer.from(bundle["agent_token"]!.split(".")[1]!, "base64url").toString()) as object;
  const check = async (nbf: unknown, policy = {}) => {
    const token = signCompact(providerEd, { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID }, { ...claims, nbf });
    return createVerifier(options({ policy })).verify(new TextEncoder().encode(JSON.stringify({ ...bundle, "agent_token": token })));
  };
  assert.deepEqual(await check(null), { valid: false, step: 2, reason: "step2.nbf" });
  assert.equal((await check(NOW + 10)).valid, true);
  assert.deepEqual(await check(NOW + 10, { skewSeconds: 9 }), { valid: false, step: 2, reason: "step2.nbf" });
});

test("V5: a clock that throws, or gives anything but whole seconds, is unavailable.clock at step 1, and nothing is recorded", async () => {
  const store = new OneProcessMemoryStore({ now: () => NOW });
  for (const now of [() => { throw new Error("no clock"); }, () => NaN, () => NOW + 0.5, () => String(NOW), async () => NOW]) {
    assert.deepEqual(await createVerifier(options({ store, now })).verify(made.bundle), { valid: false, step: 1, reason: "unavailable.clock" });
  }
  assert.equal(store.writes, 0);
});

const facts = { verifiedForUser: true, userId: "SYNTHETIC-user", verifiedUnderKey: providerEd.jwk, namedAgentId: "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example", validUntil: NOW + 1, coversAct: true, kind: "standing", bearer: false, issuedForAccess: false };
const delegatorsWith = async (...proofEvaluators: unknown[]) => {
  const r = await createVerifier(options({ proofEvaluators })).verify(made.bundle);
  assert.ok(r.valid);
  return r;
};

test("E5: one evaluator's facts count; if any other fails on that proof, they do not", async () => {
  const good = () => facts;
  const fails = () => { throw new Error("x"); };
  assert.deepEqual((await delegatorsWith(good, () => null)).record.delegators, [{ id: "SYNTHETIC-user", basis: ["standing"] }]);
  for (const order of [[good, fails], [fails, good]]) {
    const r = await delegatorsWith(...order);
    assert.deepEqual([r.record.delegators.length, r.notes.length, r.tier], [0, 1, "provider alone"]);
  }
});

test("V7: facts, or a key object, that throw when a member is read, on any read, are a failed evaluator", async () => {
  const boom = (): never => { throw new Error("trap"); };
  /** Every member answers `left` times over the whole object, and then throws. */
  const trapAfter = (target: object, left: number) => new Proxy(target, { get: (t, k) => (k === "then" ? undefined : left-- > 0 ? Reflect.get(t, k) : boom()) });
  const failed = async (answer: unknown, what: string) => {
    const r = await delegatorsWith(() => answer);
    assert.deepEqual([r.record.delegators.length, r.notes.length], [0, 1], what);
  };
  for (const name of Object.keys(facts)) await failed(Object.defineProperty({ ...facts }, name, { get: boom }), name);
  for (let left = 0; left < 13; left++) await failed(trapAfter(facts, left), `facts, read ${left}`); // 13 facts, each read once
  assert.equal((await delegatorsWith(() => trapAfter(facts, 13))).record.delegators.length, 1);
  for (let left = 0; left < 6; left++) await failed({ ...facts, verifiedUnderKey: trapAfter(providerEd.jwk, left) }, `key, read ${left}`);
  await failed({ ...facts, namedKey: trapAfter(agentEd.jwk, 0) }, "namedKey");
  await failed(new Proxy(facts, { get: boom }), "a Proxy whose `then` throws");
});

test("V7, E3: times that are not finite numbers never count; an absurdly large finite one does no harm", async () => {
  const count = async (more: object) => (await delegatorsWith(() => ({ ...facts, ...more }))).record.delegators.length;
  for (const bad of [NaN, Infinity, -Infinity, "9e9", null, undefined, true, 10n ** 400n, new Date(9e15), {}]) assert.equal(await count({ validUntil: bad }), 0, String(bad));
  for (const bad of [NaN, Infinity, -Infinity, "0", null, true, 0n]) assert.equal(await count({ validFrom: bad }), 0, String(bad));
  assert.equal(await count({ validUntil: Number.MAX_VALUE, validFrom: -Number.MAX_VALUE }), 1);
  assert.equal(await count({ validUntil: NOW }), 0);
  // N10: the skew is for the start only, and it is the policy's.
  assert.equal(await count({ validFrom: NOW + 60 }), 1);
  assert.equal(await count({ validFrom: NOW + 61 }), 0);
});

test("E3: an empty userId never counts", async () => {
  const r = await delegatorsWith(() => ({ ...facts, userId: "" }));
  assert.deepEqual([r.record.delegators, r.notes, r.tier], [[], [], "provider alone"]);
});

test("E4: a string whose header has the act's or the token's typ is never offered, whatever its payload", async () => {
  const jws = (typ: string, payload: string) => `${b64uJson({ alg: "Ed25519", typ })}.${payload}.AAAA`;
  const never = ["ascription-act+jwt", "aa-agent+jwt"].flatMap((t) => [jws(t, b64uJson({})), jws(t, "not*base64"), jws(t, b64u(new TextEncoder().encode("{")))]);
  const offered = jws("another+jws", "not*base64");
  const made4 = JSON.parse(new TextDecoder().decode((await createActWith(await actInput(agentEd, { proofs: [offered] }), { ...fixed, jti: "SYNTHETIC-e4" })).bundle)) as Record<string, unknown>;
  // Written by hand: createAct and attachProofs refuse such strings (C3, C7).
  const bundle = new TextEncoder().encode(JSON.stringify({ ...made4, "proofs": [...never, offered] }));
  const seen: string[] = [];
  const r = await createVerifier(options({ proofEvaluators: [(p: string) => (seen.push(p), null)] })).verify(bundle);
  assert.ok(r.valid);
  assert.deepEqual(seen, [offered]);
});

test("E6: under a key that cannot be told from the act key no proof counts; a named key that cannot be read names nothing and does no harm", async () => {
  const x = providerEd.jwk["x"]!;
  const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const respell = (s: string) => s.slice(0, -1) + last[last.indexOf(s.at(-1)!) + 1]!; // the same bytes, with an unused bit set
  assert.deepEqual(Buffer.from(respell(x), "base64url"), Buffer.from(x, "base64url"));
  const count = async (more: object) => (await delegatorsWith(() => ({ ...facts, ...more }))).record.delegators.length;
  assert.equal(await count({ namedKey: agentEd.jwk, namedAgentId: undefined }), 1);
  for (const bad of [{ ...providerEd.jwk, x: respell(x) }, { ...providerEd.jwk, x: `${x}=` }, { ...providerEd.jwk, x: undefined }, "key", null, {}]) {
    assert.equal(await count({ verifiedUnderKey: bad }), 0, JSON.stringify(bad));
    assert.equal(await count({ namedKey: bad, namedAgentId: undefined }), 0, JSON.stringify(bad));
    assert.equal(await count({ namedKey: bad }), 1, JSON.stringify(bad)); // by namedAgentId alone
  }
  assert.equal(await count({ verifiedUnderKey: { ...agentEd.jwk, x: respell(agentEd.jwk["x"]!) } }), 0, "the act key in a second encoding");
});

test("E3, N11: a key that cannot be told apart from the act key establishes nothing", async () => {
  const x = agentEd.jwk["x"]!;
  for (const verifiedUnderKey of [null, "key", {}, { kty: 1 }, agentEd.jwk, { ...agentEd.jwk, x: `${x}=` }, { ...agentEd.jwk, crv: undefined }]) {
    assert.deepEqual((await delegatorsWith(() => ({ ...facts, verifiedUnderKey }))).record.delegators, [], JSON.stringify(verifiedUnderKey));
  }
  // A key of another type, or of another parameter set, is another key, whether or not it can be read.
  for (const verifiedUnderKey of [{ kty: "RSA", n: "AQAB", e: "AQAB" }, { kty: "EC", crv: "P-256", x }, { ...agentEd.jwk, crv: "X25519" }]) {
    assert.equal((await delegatorsWith(() => ({ ...facts, verifiedUnderKey }))).record.delegators.length, 1, JSON.stringify(verifiedUnderKey));
  }
});

// ---- K6: a runtime without ML-DSA. The names are hidden from this process's WebCrypto in a child process. ----

test("K6: without ML-DSA, verifying does not accept the name and creating says why; with the entry point both work", async () => {
  const { spawnSync } = await import("node:child_process");
  const script = `
    const real = crypto.subtle.importKey.bind(crypto.subtle);
    crypto.subtle.importKey = (f, k, a, ...rest) => String(a.name).startsWith("ML-DSA") ? Promise.reject(new DOMException("hidden", "NotSupportedError")) : real(f, k, a, ...rest);
    const { createVerifier, pinnedAscriptions, pinnedKeys, OneProcessMemoryStore } = await import("./src/index.ts");
    const { createActWith } = await import("./src/create.ts");
    const { mlDsa } = await import("./src/ml_dsa.ts");
    const f = await import("./test/support/fixtures.ts");
    const input = await f.actInput(f.agentMl);
    const fixed = { jti: "j" };
    const code = await createActWith(input, fixed).then(() => "made", (e) => e.code);
    const { bundle } = await createActWith({ ...input, mlDsa }, fixed);
    const check = (more) => createVerifier({ recipient: { origin: "https://data.example" }, keys: pinnedKeys({ [f.ISSUER]: [{ ...f.providerEd.jwk, kid: f.KID }] }), ascriptions: pinnedAscriptions(f.PINS), store: new OneProcessMemoryStore({ now: () => f.NOW }), now: () => f.NOW, ...more }).verify(bundle);
    console.log(JSON.stringify([code, await check({}), (await check({ mlDsa })).valid]));`;
  const child = spawnSync(process.execPath, ["--input-type=module", "--eval", script], { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });
  assert.equal(child.status, 0, child.stderr);
  assert.deepEqual(JSON.parse(child.stdout), ["signer.alg-unavailable", { valid: false, step: 1, reason: "step1.act-header" }, true]);
});

test("the ML-DSA entry point refuses a changed message and another key", async () => {
  const { signBytes } = await import("../tools/synthetic.ts");
  const m = new TextEncoder().encode("SYNTHETIC message");
  const pub = new Uint8Array(Buffer.from(agentMl.jwk["pub"]!, "base64url"));
  const sig = signBytes(agentMl, m);
  assert.equal(await mlDsa.verify("ML-DSA-44", pub, m, sig), true);
  assert.equal(await mlDsa.verify("ML-DSA-44", pub, new Uint8Array([...m, 1]), sig), false);
  assert.equal(await mlDsa.verify("ML-DSA-44", pub.map((b, i) => (i === 0 ? b ^ 1 : b)), m, sig), false);
});
