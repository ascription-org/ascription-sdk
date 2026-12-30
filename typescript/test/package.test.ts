// What the package offers and what it depends on. `npm run build` comes first: this reads dist/.

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { resolve } from "node:path";
import { loadApi, runAll, suiteDir } from "../tools/run_vectors.ts";

const root = new URL("..", import.meta.url);
const text = (p: string) => readFileSync(new URL(p, root), "utf8");

test("the built package gives the same results as the source", async () => {
  assert.ok(existsSync(new URL("dist/index.js", root)), "run `npm run build` first");
  // By package name, through the `exports` map; it hands out the same modules as the files.
  const name = "@ascription/sdk";
  const built = await loadApi("dist");
  assert.equal(((await import(name)) as Record<string, unknown>)["createVerifier"], built.index.createVerifier);
  assert.equal(((await import(`${name}/ml-dsa`)) as Record<string, unknown>)["mlDsa"], built.mlDsa.mlDsa);
  assert.equal(((await import(`${name}/testing`)) as Record<string, unknown>)["checkStore"], built.testing.checkStore);
  assert.equal(typeof (await import(`${name}/provider`) as Record<string, unknown>)["issueAgentToken"], "function");
  assert.deepEqual(Object.keys(await import(`${name}/domain`) as object), ["makeAscriptionFile"]); // G6: no provider code
  const source = await loadApi("src");
  assert.deepEqual((await runAll(built)).results, (await runAll(source)).results);
});

test("the public names are exactly these", async () => {
  assert.deepEqual(Object.keys(await import("../src/index.ts")).sort(), ["APPENDIX_B_ALGS", "AscriptionError", "OneProcessMemoryStore", "TYPE_AAUTH", "WIRE_NAMES", "attachProofs", "createAct", "createVerifier", "pinnedAscriptions", "pinnedKeys", "proofDigest", "signerFromCryptoKey"]);
});

test("the source uses no Node API, opens no connection, and only the ML-DSA entry point loads the optional library", () => {
  for (const file of readdirSync(new URL("src/", root))) {
    const code = text(`src/${file}`).replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    assert.doesNotMatch(code, /node:|\bBuffer\b|\bprocess\.|\bfetch\(|WebSocket|XMLHttpRequest|console\./, file);
    assert.equal(code.includes("@noble/post-quantum"), file === "ml_dsa.ts", file);
  }
});

test("R6, R7: the source uses the shared list's codes, and no other", () => {
  const list = JSON.parse(readFileSync(resolve(suiteDir(), "suite/codes.json"), "utf8")) as { reasons: Record<string, string>; errors: Record<string, string> };
  const all = readdirSync(new URL("src/", root)).map((f) => text(`src/${f}`)).join("\n");
  const found = (re: RegExp) => new Set([...all.matchAll(re)].map((m) => m[1]!));
  const reasons = found(/"((?:step[1-7]|unavailable)\.[a-z0-9-]+)"/g);
  for (const v of ["signature", "invalid", "key", "key-private"]) reasons.add(`step2.token-${v}`); // the one template
  // Never made here: a pinned source cannot fail, and the last is a results file's name for a configuration error.
  assert.deepEqual([...reasons].sort(), Object.keys(list.reasons).filter((r) => r !== "unavailable.keys" && r !== "config.alg-not-implemented").sort());
  assert.deepEqual([...found(/"((?:config|input|signer|token)\.[a-z-]+)"/g)].sort(), Object.keys(list.errors).sort());
});
