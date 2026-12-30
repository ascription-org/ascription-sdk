// The shared vectors through the public API.

import assert from "node:assert/strict";
import { test } from "node:test";
import { NOT_IMPLEMENTED, checkCase, crossCheck, loadApi, loadSuite, needsDocuments, readPinned, runAll, runCase, runDecodes } from "../tools/run_vectors.ts";

const api = await loadApi("src");
const { suite, results } = await runAll(api);

test("T3: every vector inside conformance gives the expected verdict, tier and record", () => {
  let valid = 0;
  let documents = 0;
  for (const c of suite.check.cases) {
    if (suite.outside.has(c.id)) continue;
    const got = results.check[c.id]!;
    if (needsDocuments(c)) {
      assert.equal(got.valid, false, `T16: ${c.id}`); // nothing is fetched, so nothing can make it valid
      documents++;
      continue;
    }
    assert.equal(got.valid, c.expect.valid, c.id);
    if (got.valid && c.expect.valid) {
      assert.equal(got.tier, c.expect.tier, c.id);
      assert.deepEqual(got.record, c.expect.record, c.id);
      valid++;
    }
  }
  assert.equal(suite.check.cases.length, 494);
  assert.equal(suite.outside.size, 3);
  assert.equal(valid, 127); // 150 less the 3 outside conformance and the 20 that need a document
  assert.equal(documents, 62);
});

test("each refusal is the reference's own reason, except where the policy names what this SDK has no code for", () => {
  // Stricter than the suite asks (R6 compares steps): a case cannot pass here for another reason.
  // R5: what A.2 lists is step 1 whichever JWS it concerns. Nine cases; the others are renames (R6).
  const moved: Record<string, string> = { "token-header-crit": "step1.token-header", "token-header-b64-false": "step1.token-header", "token-provider-key-small-order": "step2.token-key", "token-provider-key-crv-absent": "step2.token-key" };
  for (const c of suite.check.cases) if (!c.expect.valid && c.expect.reason === "step6.claim-type") moved[c.id] = "step1.proofs-claim";
  assert.equal(Object.keys(moved).length, 11);
  const renamed: Record<string, string> = { "step2.token-equation-failed": "step2.token-signature", "step2.nbf-type": "step2.nbf", "step1.too-many-proofs": "step1.proofs-count", "step1.bundle-too-large": "step1.bundle-size" };
  for (const c of suite.check.cases) if (!c.expect.valid && Object.hasOwn(renamed, c.expect.reason)) moved[c.id] = renamed[c.expect.reason]!;
  let configuration = 0;
  for (const c of suite.check.cases) {
    const got = results.check[c.id];
    if (got === undefined || got.valid || c.expect.valid || needsDocuments(c)) continue;
    if (got.step === 0) {
      assert.equal(got.reason, "config.alg-not-implemented", c.id);
      assert.match(JSON.stringify(c.policy), new RegExp(`${NOT_IMPLEMENTED}|HSS-LMS|XMSS`), c.id);
      configuration++;
    } else {
      const want = moved[c.id] ?? c.expect.reason;
      assert.equal(got.reason, want, c.id);
      assert.equal(got.step, Number(want[4]), c.id);
    }
  }
  assert.equal(configuration, 13);
});

test("K2: every pinned list is accepted or refused as expected, with the expected verdict", () => {
  assert.equal(suite.keySets.pinned.length, 21);
  for (const c of suite.keySets.pinned) {
    const want = c.configuration === "refused" ? { configuration: "refused" } : { configuration: "accepted", valid: c.verdict!.valid };
    assert.deepEqual(results.pinned[c.id], want, c.id);
  }
});

test("T7: the suite's own cases, built by its recipes", () => {
  assert.equal(suite.own.cases.length, 251);
  for (const c of suite.own.cases) {
    const got = results.own[c.id]!;
    assert.equal(got.valid, c.expect.valid, c.id);
    if (c.expect.calls !== undefined) assert.deepEqual(got.calls, c.expect.calls, c.id);
    if (got.valid) {
      assert.equal(got.tier, c.expect.tier ?? "provider alone", c.id);
      if (c.expect.delegators !== undefined) assert.deepEqual(got.record.delegators, c.expect.delegators, c.id);
      assert.deepEqual(got.replayKey, c.expect.replayKey, c.id);
      if (c.expect.notes !== undefined) assert.equal(got.notes, c.expect.notes, c.id);
    }
    else assert.deepEqual([got.step, got.reason], [c.expect.step, c.expect.reason ?? "step2.nbf"], c.id);
  }
});

test("T8: creating: each refusal has its code; outputs equal the reference's where the case names one", () => {
  // The shared comparer judges every byte; this keeps the main points inside `npm test`.
  type Expect = { error?: string; bundle_of?: string; token_of?: string; act_of?: string; key_set_of?: string; bundle_bytes?: number };
  const cases = suite.create.cases as unknown as Array<{ id: string; call: string; expect: Expect }>;
  assert.equal(cases.length, 176);
  let refusals = 0;
  for (const { id, call, expect: e } of cases) {
    const got = results.created[id]! as unknown as { token?: string; bundle?: string; error?: string };
    const { token, bundle } = got;
    if (e.error !== undefined) (refusals++, assert.deepEqual(got, { error: e.error }, id));
    else assert.equal(got.error, undefined, id);
    if (e.bundle_of !== undefined) assert.equal(bundle, suite.check.cases.find((c) => c.id === e.bundle_of)!.bundle, id);
    if (e.bundle_bytes !== undefined) assert.equal(Buffer.byteLength(bundle!), e.bundle_bytes, id);
    if (call === "issueAgentToken" && e.token_of !== undefined) assert.equal(token, (JSON.parse(suite.check.cases.find((c) => c.id === e.token_of)!.bundle) as Record<string, string>)["agent_token"], id);
  }
  assert.equal(refusals, 123);
});

test("T13: every configuration case", () => {
  assert.equal(suite.config.cases.length, 105);
  for (const c of suite.config.cases) assert.deepEqual(results.config[c.id], c.expect, c.id);
});

test("T10: every bundle made here verifies here; a changed one, and an unknown maker's silence, do not pass", async () => {
  const api = await loadApi("src");
  const text = JSON.stringify(results);
  const { cross } = await crossCheck(api, suite, text);
  const wanted = suite.create.cases.filter((c) => c.verify !== undefined).map((c) => c.id);
  assert.deepEqual(Object.keys(cross).sort(), wanted.sort());
  for (const [id, r] of Object.entries(cross)) assert.ok(r.valid && r.tier === "provider alone", id);
  const broken = structuredClone(results) as unknown as { created: Record<string, { bundle: string }> };
  const es = broken.created["create-es256-act"]!;
  es.bundle = es.bundle.replace(/"signed_act":"([^"]*)A?"/, (_m, act: string) => `"signed_act":"${act.slice(0, -4)}AAAA"`);
  assert.deepEqual((await crossCheck(api, suite, JSON.stringify(broken))).cross["create-es256-act"], { valid: false, step: 4, reason: "step4.signature" });
});

test("T9: the crafted signatures have a verdict each, and the honest control is valid", () => {
  assert.equal(Object.keys(results.crafted).length, 13);
  assert.equal(results.crafted["crafted-control"]!.valid, true);
});

test("T15, K8: the chosen lines of the decode file, by the library's strict decoding; changed lines stop the run", async () => {
  const { edge } = suite.decodes;
  assert.equal(results.decodes.length, 58);
  // By RFC 8032 section 5.1.3 alone: no y of p or more, no x = 0 with the sign bit, and y = 2 has no x.
  const answer = (about: string) => results.decodes[edge.findIndex((e) => e.about === about)];
  for (const [i, e] of edge.entries()) if (/^y = p( \+|,)/.test(e.about)) assert.equal(results.decodes[i], "0", e.about);
  assert.deepEqual(["y = 1, sign bit 0", "y = 1, sign bit 1", "y = p - 1, sign bit 0", "y = p - 1, sign bit 1", "y = 2, sign bit 0"].map(answer), ["1", "0", "1", "0", "0"]);
  const api = await loadApi("src");
  assert.throws(() => runDecodes(api, { ...suite.decodes, edge: [...edge].reverse() }, "edge"), /STOP/);
});

test("T1: a vector file whose hash differs stops the run", () => {
  assert.throws(() => readPinned(new URL("../package.json", import.meta.url).pathname, "0".repeat(64)), /STOP/);
  assert.ok(loadSuite());
});

test("T17: a case member that the runner does not know stops it, and values issued for another use are never loaded", async () => {
  const honest = suite.check.cases.find((c) => c.id === "valid-ed25519")!;
  checkCase(honest);
  assert.throws(() => checkCase({ ...honest, SYNTHETIC: 1 } as never), /STOP: .*SYNTHETIC/);
  assert.throws(() => checkCase({ ...honest, earlier: [] } as never), /STOP: .*earlier/);
  // Each of these values is in the act and would make it valid if it were loaded.
  const other = suite.check.cases.filter((c) => c.noncesIssuedForOtherUses !== undefined);
  assert.equal(other.length, 1);
  for (const c of other) {
    assert.deepEqual(results.check[c.id], { valid: false, step: 5, reason: "step5.nonce" });
    assert.equal((await runCase(api, { ...c, issuedNonces: c.noncesIssuedForOtherUses! })).valid, true);
  }
});
