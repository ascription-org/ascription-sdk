// The draft warning stands where a reader meets the package first: the README, the package's description, and what an
// editor shows for everything that the entry points let one call.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const root = new URL("..", import.meta.url);
const text = (p: string) => readFileSync(new URL(p, root), "utf8");
const WARNING = "DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change without notice. Do not rely on a verdict of this software for money, access or legal effect.";
const SHORT = "DRAFT. Not reviewed by any outside cryptographer. Not for production use.";

test("the README opens with the whole warning, before any code, and the description begins with the short one", () => {
  const first = text("README.md").split("```")[0]!.split("\n## ")[0]!.replaceAll("**", "").replace(/\s+/g, " ");
  assert.ok(first.includes(WARNING));
  const { description, exports } = JSON.parse(text("package.json")) as { description: string; exports: object };
  assert.ok(description.startsWith("DRAFT, not reviewed, not for production: "));
  assert.equal(Object.keys(exports).length, 5);
});

test("a publish without flags is a public pre-release under the tag draft, no script runs at install, and no person's address is given", () => {
  const p = JSON.parse(text("package.json")) as { version: string; publishConfig: object; scripts: Record<string, string> };
  assert.match(p.version, /^\d+\.\d+\.\d+-draft\.\d+$/);
  assert.deepEqual(p.publishConfig, { access: "public", tag: "draft" });
  for (const name of ["preinstall", "install", "postinstall", "prepare", "prepublish"]) assert.equal(p.scripts[name], undefined, name);
  assert.equal((JSON.parse(text("package-lock.json")) as { version: string }).version, p.version);
  for (const f of ["package.json", "README.md", "COPIED.md", "DEPARTURES.md"]) assert.doesNotMatch(text(f), /[\w.+-]+@[\w-]+\.[a-z]{2,}/i, f);
});

test("whatever an entry point lets one call says first that it is a draft", async () => {
  const sources = readdirSync(new URL("src/", root)).map((f) => text(`src/${f}`));
  const names = new Set<string>();
  for (const entry of ["index", "provider", "domain", "ml_dsa", "testing"]) {
    for (const [name, value] of Object.entries((await import(`../src/${entry}.ts`)) as object)) if (typeof value === "function") names.add(name);
  }
  names.delete("AscriptionError"); // thrown, not called
  names.delete("issueAgentTokenWith"); // for the tests only
  names.add("mlDsa");
  assert.deepEqual([...names].sort(), ["OneProcessMemoryStore", "attachProofs", "checkStore", "createAct", "createVerifier", "issueAgentToken", "makeAscriptionFile", "makeKeyFile", "mlDsa", "pinnedAscriptions", "pinnedKeys", "proofDigest", "signerFromCryptoKey"]);
  for (const name of names) {
    const at = new RegExp(`^export (?:async )?(?:function|class|const) ${name}\\b`, "m");
    const source = sources.filter((s) => at.test(s));
    assert.equal(source.length, 1, name);
    const before = source[0]!.slice(0, at.exec(source[0]!)!.index);
    assert.match(before, /\*\/\n$/, name);
    assert.ok(before.slice(before.lastIndexOf("/**")).startsWith(`/**\n * ${SHORT}\n`), name);
  }
});
