import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { AscriptionError, OneProcessMemoryStore, type CommitRequest, type CommitStore } from "../src/index.ts";
import { STORE_LIMITS, checkStore } from "../src/testing.ts";
import { suiteDir } from "../tools/run_vectors.ts";
import { runStores } from "./support/faulty_stores.ts";

const list = JSON.parse(readFileSync(resolve(suiteDir(), "suite/store-checks.json"), "utf8")) as {
  note: string; checks: Array<{ id: string; needs: string[] }>; stores: Array<{ id: string; expect: { failed: string[]; skipped: string[] } }>;
};

test("T11: each faulty store of the suite fails exactly the checks it should, and the good one none", async () => {
  const got = await runStores(OneProcessMemoryStore, checkStore);
  assert.equal(list.stores.length, 13);
  assert.deepEqual(Object.keys(got).sort(), list.stores.map((s) => s.id).sort());
  for (const s of list.stores) assert.deepEqual(got[s.id], s.expect, s.id);
});

test("S5, S6: every check of the list, in its order, and what they cannot show", async () => {
  const r = await checkStore(new OneProcessMemoryStore());
  assert.deepEqual(r.checks.map((c) => c.id), list.checks.map((c) => c.id));
  assert.equal(r.limits, STORE_LIMITS);
  assert.ok(list.note.endsWith(STORE_LIMITS));
});

test("S5: what is written: the prefix, no string longer than a verifier can send, and nothing twice between runs", async () => {
  const seen: CommitRequest[] = [];
  const inner = new OneProcessMemoryStore();
  const spy: CommitStore = { nonceIsLive: (n) => inner.nonceIsLive(n), commit: (r) => (seen.push(r), inner.commit(r)) };
  const helpers = { addNonce: (n: string) => (assert.match(n, /^SYNTHETIC-/), inner.addNonce(n)) };
  await checkStore(spy, helpers);
  const first = new Set(seen.map((r) => r.replayKey[0]));
  for (const r of seen) {
    assert.match(r.replayKey[0], /^SYNTHETIC-[A-Za-z0-9_-]{16}-/);
    assert.ok(Buffer.byteLength(r.replayKey[4]) <= 128);
    assert.deepEqual(Object.keys(r).filter((k) => !["replayKey", "keepUntil", "nonce"].includes(k)), []);
  }
  assert.ok(seen.some((r) => Buffer.byteLength(r.replayKey[4]) === 128));
  seen.length = 0;
  const again = await checkStore(spy, helpers); // the same database, a second time
  assert.ok(again.checks.every((c) => c.outcome !== "fail"));
  assert.ok(seen.every((r) => !first.has(r.replayKey[0])));
});

test("S5: a store or a helper that throws fails its check and nothing escapes; a helper's fault stays with the checks that use it", async () => {
  const boom = (): never => { throw new Error("database down"); };
  const dead = await checkStore({ commit: boom, nonceIsLive: boom }, { addNonce: boom, setTime: boom });
  assert.ok(dead.checks.every((c) => c.outcome === "fail" && c.detail !== ""));
  const helpersDown = await checkStore(new OneProcessMemoryStore(), { addNonce: boom, setTime: async () => boom() });
  assert.deepEqual(helpersDown.checks.filter((c) => c.outcome === "fail").map((c) => c.id), list.checks.filter((c) => c.needs.length > 0).map((c) => c.id));
  let calls = 0;
  const firstCall = await checkStore(new OneProcessMemoryStore(), { setTime: () => { if (calls++ === 0) boom(); } });
  assert.deepEqual(firstCall.checks.filter((c) => c.outcome === "fail").map((c) => [c.id, c.detail]), [["store.kept-until", "setTime failed"]]);
  const oddLive = await checkStore({ commit: (r) => new OneProcessMemoryStore().commit(r), nonceIsLive: () => 0 as never });
  assert.equal(oddLive.checks.find((c) => c.id === "store.nonce-unknown")!.outcome, "fail");
});

test("wrong use of checkStore", async () => {
  const code = (c: string) => (e: unknown) => e instanceof AscriptionError && e.code === c;
  for (const store of [null, {}, { commit: () => "committed" }]) await assert.rejects(checkStore(store as never), code("config.store"));
  for (const helpers of [null, { addNonces: () => {} }, { setTime: 5 }]) await assert.rejects(checkStore(new OneProcessMemoryStore(), helpers as never), code("input.options"));
});
