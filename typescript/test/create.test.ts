import assert from "node:assert/strict";
import { test } from "node:test";
import { AscriptionError, OneProcessMemoryStore, createAct, createVerifier, pinnedAscriptions, pinnedKeys, proofDigest, signerFromCryptoKey, type CreateActInput } from "../src/index.ts";
import { createActWith } from "../src/create.ts";
import { mlDsa } from "../src/ml_dsa.ts";
import { WIRE_NAMES } from "../src/names.ts";
import { b64uJson, ed25519Key, signCompact } from "../tools/synthetic.ts";
import { AGENT_ID, DOMAIN, ISSUED, ISSUER, KID, NOW, PINS, actInput, agentEc, agentEd, agentMl, providerEc, providerEd, signerOf, tokenFor } from "./support/fixtures.ts";

const fixed = { jti: "SYNTHETIC-7c1e" };
const code = (c: string) => (e: unknown) => e instanceof AscriptionError && e.code === c;
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const partsOf = (bundle: Uint8Array) => {
  const b = JSON.parse(text(bundle)) as Record<string, string>;
  const [h, p] = b["signed_act"]!.split(".").map((s) => Buffer.from(s, "base64url").toString());
  return { names: Object.keys(b), header: h!, payload: p! };
};
const verifierFor = (provider = providerEd, now = NOW) =>
  createVerifier({ recipient: { origin: "https://data.example" }, keys: pinnedKeys({ [ISSUER]: [{ ...provider.jwk, kid: KID }] }), ascriptions: pinnedAscriptions(PINS), store: new OneProcessMemoryStore({ now: () => now }), now: () => now, mlDsa });
const rejects = async (more: Partial<CreateActInput>, want: string) => assert.rejects(createActWith(await actInput(agentEd, more), fixed), code(want));

test("an act made here verifies here, for each algorithm, and the digest is the record's", async () => {
  for (const [agent, provider] of [[agentEd, providerEd], [agentEc, providerEc], [agentMl, providerEd]] as const) {
    const made = await createActWith({ ...(await actInput(agent, { mlDsa })), agentToken: await tokenFor(agent, provider) }, fixed);
    const r = await verifierFor(provider).verify(made.bundle);
    assert.ok(r.valid, JSON.stringify(r));
    assert.deepEqual(r.record, { act_digest: made.actDigest, agent: AGENT_ID, provider: DOMAIN, ascription: DOMAIN, type: WIRE_NAMES.typeAauth, delegators: [], verified_at: NOW });
  }
});

test("C2: createAct draws its own time and a fresh 128-bit jti", async () => {
  const now = Math.floor(Date.now() / 1000);
  const agentToken = await tokenFor(agentEd, providerEd, now - 1);
  const jtis = new Set<string>();
  for (let i = 0; i < 20; i++) {
    const { now: _, ...input } = await actInput(agentEd, { agentToken }); // no clock given
    const { bundle } = await createAct(input);
    const p = JSON.parse(partsOf(bundle).payload) as { iat: number; exp: number; jti: string };
    assert.ok(Math.abs(p.iat - now) <= 5 && Number.isInteger(p.iat));
    assert.equal(p.exp - p.iat, 120);
    assert.match(p.jti, /^[A-Za-z0-9_-]{22}$/);
    jtis.add(p.jti);
  }
  assert.equal(jtis.size, 20);
});

test("C5: the exact bytes: member order, no white space, raw non-ASCII, the caller's order kept", async () => {
  const proofs = ["proof-b", "proof-a"];
  const input = await actInput(agentEd, { claims: { zeta: "é\u2028", "2": 1, "1": [true, null] }, proofs, nonce: "n-1", lifetimeSeconds: 300 });
  const { bundle } = await createActWith(input, fixed);
  const { names, header, payload } = partsOf(bundle);
  const digests = JSON.stringify([await proofDigest("proof-b"), await proofDigest("proof-a")]);
  assert.equal(header, '{"alg":"Ed25519","typ":"ascription-act+jwt"}');
  // JavaScript itself orders names that are array indices first and ascending; the SDK's own claims still lead.
  assert.equal(payload, `{"iss":"${AGENT_ID}","aud":"https://data.example","ascription":{"domain":"operator.example","type":"aauth-1.0-draft-00"},"iat":${NOW},"exp":${NOW + 300},"jti":"SYNTHETIC-7c1e","nonce":"n-1","proof_digests":${digests},"1":[true,null],"2":1,"zeta":"é\u2028"}`);
  assert.deepEqual(names, ["signed_act", "agent_token", "proofs"]);
  assert.deepEqual((JSON.parse(text(bundle)) as Record<string, unknown>)["proofs"], proofs);
  assert.ok(!text(bundle).includes(" "));
  assert.deepEqual((await createActWith(input, fixed)).bundle, bundle, "Ed25519 is deterministic");
  assert.deepEqual(partsOf((await createActWith(await actInput(), fixed)).bundle).names, ["signed_act", "agent_token"]);
});

test("C3: the claims of an act and the mark are refused, and no other wire name", async () => {
  const names = ["iss", "aud", "iat", "exp", "jti", "ascription", "nonce", "proof_digests", "thread", "in_reply_to", "ascription_domain"];
  for (const name of names) await rejects({ claims: { [name]: "x" } }, "input.reserved-claim");
  // The mark's refusal says where the mark belongs.
  await assert.rejects(createActWith(await actInput(agentEd, { claims: { ascription_domain: "operator.example" } }), fixed), /belongs in the provider's agent token/);
  await assert.rejects(createActWith(await actInput(agentEd, { claims: { nonce: "x" } }), fixed), /a claim of the act itself/);
  // The other wire names are not claims of an act.
  const free = Object.values(WIRE_NAMES).filter((name) => !names.includes(name));
  assert.equal(free.length, 5);
  const claims = Object.fromEntries(free.map((name) => [name, "x"]));
  const r = await verifierFor().verify((await createActWith(await actInput(agentEd, { claims }), fixed)).bundle);
  assert.ok(r.valid && free.every((name) => r.payload[name] === "x"));
});

test("C3: claims that are not JSON data, or that a recipient would refuse, are refused", async () => {
  const deep = (n: number): unknown => (n === 0 ? 1 : [deep(n - 1)]);
  const bad = [[], null, { a: undefined }, { a: 1n }, { a: NaN }, { a: Infinity }, { a: () => 1 }, { a: new Date(0) }, { a: "\ud800" }, { "\ud800": 1 }, { a: new Map() }, { a: deep(32) }];
  for (const claims of bad) await rejects({ claims: claims as never }, "input.claims");
  const ok = await createActWith(await actInput(agentEd, { claims: { a: deep(31) } }), fixed);
  assert.equal((await verifierFor().verify(ok.bundle)).valid, true);
});

test("C3: aud, nonce, proofs and lifetime", async () => {
  for (const aud of [["https://data.example"], undefined, 1, "\ud800"]) await rejects({ aud: aud as never }, "input.aud");
  for (const nonce of [1, null, "\ud800"]) await rejects({ nonce: nonce as never }, "input.nonce");
  for (const proofs of ["p", null, [1], ["\ud800"]]) await rejects({ proofs: proofs as never }, "input.proofs");
  for (const lifetimeSeconds of [0, -1, 301, 1.5, NaN, null, "60"]) await rejects({ lifetimeSeconds: lifetimeSeconds as never }, "input.lifetime");
  for (const lifetimeSeconds of [1, 300]) assert.ok(await createActWith(await actInput(agentEd, { lifetimeSeconds }), fixed));
});

test("C3: the signer must be the key the token names", async () => {
  await rejects({ signer: signerOf(ed25519Key("SYNTHETIC another agent key. Published. Never use.")) }, "signer.not-token-key");
  await rejects({ signer: signerOf(agentEc) }, "signer.not-token-key");
});

test("C3: the token must be one a recipient could accept, and not expired", async () => {
  const input = await actInput();
  await assert.rejects(createActWith({ ...input, now: () => ISSUED + 3600 }, fixed), code("token.expired"));
  assert.ok(await createActWith({ ...input, now: () => ISSUED + 3599 }, fixed));
  const [h, p, s] = input.agentToken.split(".") as [string, string, string];
  const claims = JSON.parse(Buffer.from(p, "base64url").toString()) as Record<string, unknown>;
  const header = { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID };
  const bad = [
    "not a token", 7, `${h}.${p}`, `${b64uJson({ alg: "Ed25519", typ: "JWT", kid: KID })}.${p}.${s}`,
    signCompact(providerEd, header, { ...claims, cnf: { jwk: { ...agentEd.jwk, d: "SYNTHETIC-not-a-real-private-part" } } }),
    signCompact(providerEd, header, { ...claims, sub: "aauth:x@other.example" }),
  ];
  for (const agentToken of bad) await rejects({ agentToken: agentToken as never }, "token.malformed");
});

test("a signer that is malformed, fails, or signs wrongly is refused", async () => {
  const good = signerOf(agentEd);
  const priv = { ...agentEd.jwk, d: "SYNTHETIC-not-a-real-private-part" };
  for (const signer of [null, {}, { ...good, sign: 1 }, { ...good, alg: undefined }, { ...good, publicJwk: undefined }]) await rejects({ signer: signer as never }, "input.options");
  for (const signer of [{ ...good, publicJwk: priv }, { ...good, publicJwk: { ...agentEd.jwk, alg: undefined } }]) await rejects({ signer: signer as never }, "signer.key");
  await rejects({ signer: { ...good, alg: "EdDSA" as never } }, "signer.alg");
  await rejects({ signer: { ...good, sign: () => { throw new Error("offline"); } } }, "signer.failed");
  const other = signerOf(ed25519Key("SYNTHETIC wrong half. Published. Never use."));
  for (const [sign, why] of [[() => new Uint8Array(70), /not 64 bytes/], [() => "sig", /did not answer with bytes/], [other.sign, /does not verify/]] as const) {
    await assert.rejects(createActWith(await actInput(agentEd, { signer: { ...good, sign: sign as never } }), fixed), (e) => code("signer.signature")(e) && why.test((e as Error).message));
  }
  const offCurve = { ...agentEc.jwk, y: agentEc.jwk["x"] }; // K7
  await rejects({ signer: { ...signerOf(agentEc), publicJwk: offCurve } }, "signer.key");
  // A P-256 key under another name: the row's checks alone would read it as ES256.
  await rejects({ signer: { ...signerOf(agentEc), alg: "ES384" as never, publicJwk: { ...agentEc.jwk, alg: "ES384" } } }, "signer.alg");
});

test("signerFromCryptoKey: each algorithm of the runtime; a wrong key object or a private member is refused", async () => {
  // Keys made at run time and thrown away; only the SDK never makes one.
  for (const [params, alg] of [[{ name: "Ed25519" }, "Ed25519"], [{ name: "ECDSA", namedCurve: "P-256" }, "ES256"]] as const) {
    const pair = (await crypto.subtle.generateKey(params as EcKeyGenParams, false, ["sign", "verify"])) as CryptoKeyPair;
    const signer = await signerFromCryptoKey(pair.privateKey, (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, unknown>);
    assert.equal(signer.alg, alg);
    assert.equal(signer.publicJwk["alg"], alg);
    assert.deepEqual(Object.keys(signer.publicJwk), alg === "ES256" ? ["kty", "crv", "x", "y", "alg"] : ["kty", "crv", "x", "alg"]); // C4
    const agentToken = await tokenFor({ ...agentEd, jwk: signer.publicJwk as Record<string, string> });
    assert.ok((await verifierFor().verify((await createActWith({ signer, agentToken, aud: "https://data.example", now: () => NOW }, fixed)).bundle)).valid);
    await assert.rejects(signerFromCryptoKey(pair.publicKey, signer.publicJwk), code("signer.key"));
    await assert.rejects(signerFromCryptoKey(pair.privateKey, { ...signer.publicJwk, d: "x" }), code("signer.key"));
    await assert.rejects(signerFromCryptoKey(pair.privateKey, alg === "ES256" ? agentEd.jwk : agentEc.jwk), code("signer.key"));
  }
  const p384 = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"])) as CryptoKeyPair;
  await assert.rejects(signerFromCryptoKey(p384.privateKey, agentEc.jwk), code("signer.alg"));
});

test("G8, K6: an unknown member, and an ML-DSA implementation that is not the SDK's own, are refused", async () => {
  await rejects({ lifetime: 60 } as never, "input.options");
  for (const other of [null, { verify: () => true }, { ...mlDsa }, Object.create(mlDsa), new Proxy(mlDsa, {})]) await rejects({ mlDsa: other as never }, "input.options");
  assert.ok(await createActWith(await actInput(agentEd, { mlDsa }), fixed));
  await assert.rejects(createActWith(null as never, fixed), code("input.options"));
});

test("a token without a sub is token.malformed", async () => {
  const [, p] = (await tokenFor(agentEd)).split(".") as [string, string];
  const { sub: _, ...claims } = JSON.parse(Buffer.from(p, "base64url").toString()) as Record<string, unknown>;
  await rejects({ agentToken: signCompact(providerEd, { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID }, claims) }, "token.malformed");
});

test("C10: the clock is an option, read once; one that fails or is not in whole seconds is input.clock", async () => {
  let reads = 0;
  const { bundle } = await createActWith(await actInput(agentEd, { now: () => (reads++, NOW + 7) }), fixed);
  const p = JSON.parse(partsOf(bundle).payload) as { iat: number; exp: number };
  assert.deepEqual([reads, p.iat, p.exp], [1, NOW + 7, NOW + 127]);
  for (const now of [() => { throw new Error("no clock"); }, () => NOW + 0.5, () => NaN, () => String(NOW), async () => NOW]) await rejects({ now: now as never }, "input.clock");
  for (const now of [null, NOW]) await rejects({ now: now as never }, "input.options");
});

test("C6: proofs are listed and carried as given, repeats included", async () => {
  const { bundle } = await createActWith(await actInput(agentEd, { proofs: ["p", "q", "p"] }), fixed);
  const [p, q] = [await proofDigest("p"), await proofDigest("q")];
  assert.deepEqual((JSON.parse(partsOf(bundle).payload) as Record<string, unknown>)["proof_digests"], [p, q, p]);
  assert.deepEqual((JSON.parse(text(bundle)) as Record<string, unknown>)["proofs"], ["p", "q", "p"]);
});

test("C11: the token's iat, nbf and lifetime are not judged by the sender's clock; expiry and a wrong order of times are", async () => {
  const [, p] = (await tokenFor(agentEd)).split(".") as [string, string];
  const claims = JSON.parse(Buffer.from(p, "base64url").toString()) as Record<string, unknown>;
  const token = (more: object) => signCompact(providerEd, { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID }, { ...claims, ...more });
  for (const more of [{ iat: NOW + 9000, exp: NOW + 9999 }, { nbf: NOW + 9000 }, { exp: NOW + 10 ** 8 }]) assert.ok(await createActWith(await actInput(agentEd, { agentToken: token(more) }), fixed));
  for (const nbf of ["1", true, null]) await rejects({ agentToken: token({ nbf }) }, "token.malformed");
  await rejects({ agentToken: token({ exp: NOW }) }, "token.expired");
  await rejects({ agentToken: token({ iat: NOW - 5, exp: NOW - 5 }) }, "token.malformed"); // expired too: malformed comes first
  await rejects({ agentToken: token({ exp: NOW }), signer: signerOf(agentEc) }, "token.expired"); // and expiry before the signer
});
