// T5, K5: Appendix B's named checks against the conformance suite's computed points.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { SMALL_ORDER_POINTS, checkPublicJwk, isCanonicalEncoding, isSmallOrderPoint, precheckSignature } from "../src/algorithms.ts";
import { parseCompactJws } from "../src/jws.ts";
import { parseStrictJson, type JsonObject } from "../src/strict_json.ts";
import { loadSuite, suiteDir } from "../tools/run_vectors.ts";
import { b64u, b64uJson, ed25519Key, signCompact } from "../tools/synthetic.ts";
import { OneProcessMemoryStore, createVerifier, pinnedAscriptions, pinnedKeys } from "../src/index.ts";

interface Point { hex: string; x: string }
const file = JSON.parse(readFileSync(resolve(suiteDir(), "suite/ed25519-small-order.json"), "utf8")) as { canonical: Point[]; non_canonical: Point[] };
const raw = (hex: string) => new Uint8Array(Buffer.from(hex, "hex"));
const jwk = (x: string) => ({ kty: "OKP", crv: "Ed25519", x, alg: "Ed25519" });
const read = (v: unknown) => parseStrictJson(JSON.stringify(v)) as JsonObject;

// y = 2 is not on the curve: the library says so, and nothing of ours does.
const OFF_CURVE = raw(`02${"00".repeat(31)}`);

test("K5: the constants are the eight points the conformance suite computed", () => {
  assert.equal(file.canonical.length, 8);
  assert.equal(file.non_canonical.length, 6);
  assert.deepEqual([...SMALL_ORDER_POINTS].sort(), file.canonical.map((p) => p.hex).sort());
});

test("T5: as a key: small order, not canonical, and undecodable are each refused for that reason", () => {
  for (const p of file.canonical) assert.deepEqual(checkPublicJwk(read(jwk(p.x)), "Ed25519"), { ok: false, why: "A is of small order" }, p.hex);
  for (const p of file.non_canonical) assert.deepEqual(checkPublicJwk(read(jwk(p.x)), "Ed25519"), { ok: false, why: "A is not canonically encoded" }, p.hex);
  assert.throws(() => ed25519.Point.fromBytes(OFF_CURVE, true));
  assert.deepEqual(checkPublicJwk(read(jwk(b64u(OFF_CURVE))), "Ed25519"), { ok: false, why: "A does not decode" });
});

test("K5: as R: a non-canonical encoding is refused; a small-order one is not (Appendix B)", () => {
  const verdict = (r: Uint8Array) => {
    const parsed = parseCompactJws(`${b64uJson({ alg: "Ed25519" })}.${b64uJson({})}.${b64u(new Uint8Array([...r, ...new Uint8Array(32)]))}`);
    assert.ok(parsed.ok);
    return precheckSignature(parsed.jws, "Ed25519");
  };
  for (const p of file.non_canonical) assert.deepEqual(verdict(raw(p.hex)), { ok: false, why: "R is not canonically encoded" }, p.hex);
  for (const p of file.canonical) assert.deepEqual(verdict(raw(p.hex)), { ok: true }, p.hex);
  assert.deepEqual(verdict(OFF_CURVE), { ok: true }, "left to the library, when it verifies (V9)");
});

test("K5: the boundary y < p, for both sign bits", () => {
  const y = (low: number, top: number) => new Uint8Array([low, ...new Uint8Array(30).fill(0xff), top]);
  for (const top of [0x7f, 0xff]) {
    for (let low = 0; low < 256; low++) {
      const want = low < 0xed && !(low === 0xec && top === 0xff);
      assert.equal(isCanonicalEncoding(y(low, top)), want, `${low} ${top}`);
    }
  }
  assert.equal(isCanonicalEncoding(new Uint8Array(31)), false);
  for (let i = 0; i < 200; i++) {
    const { x } = ed25519Key(`SYNTHETIC ordinary key ${i}. Published. Never use.`).jwk as { x: string };
    const bytes = new Uint8Array(Buffer.from(x, "base64url"));
    assert.ok(isCanonicalEncoding(bytes) && !isSmallOrderPoint(bytes));
  }
});

test("T5: end to end, every such point is refused as an agent key and as a provider key", async () => {
  const base = loadSuite().check.cases.find((c) => c.id === "valid-ed25519")!;
  const provider = ed25519Key("SYNTHETIC provider key for small-order tests. Published. Never use.");
  const act = (JSON.parse(base.bundle) as Record<string, string>)["signed_act"]!;
  const claims = JSON.parse(Buffer.from((JSON.parse(base.bundle) as Record<string, string>)["agent_token"]!.split(".")[1]!, "base64url").toString()) as Record<string, unknown>;
  const check = async (token: string, key: object) => {
    const v = createVerifier({ recipient: base.relyingParty, keys: pinnedKeys({ "https://operator.example": [{ ...key, kid: "k" }] }), ascriptions: pinnedAscriptions(base.ascriptionPins), store: new OneProcessMemoryStore({ now: () => base.now }), now: () => base.now });
    return v.verify(new TextEncoder().encode(JSON.stringify({ "signed_act": act, "agent_token": token })));
  };
  const token = (payload: object) => signCompact(provider, { alg: "Ed25519", typ: "aa-agent+jwt", kid: "k" }, payload);
  assert.equal((await check(token(claims), provider.jwk)).valid, true); // the control
  for (const x of [...file.canonical, ...file.non_canonical].map((p) => p.x).concat(b64u(OFF_CURVE))) {
    assert.deepEqual(await check(token({ ...claims, cnf: { jwk: jwk(x) } }), provider.jwk), { valid: false, step: 2, reason: "step2.cnf-key" }, x);
    assert.deepEqual(await check(token(claims), jwk(x)), { valid: false, step: 2, reason: "step2.token-key" }, x);
  }
});
