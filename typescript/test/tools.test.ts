// The tools refuse a command line that they do not understand: it must never pass for the run that was meant.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { suiteDir } from "../tools/run_vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));

for (const [tool, ...bad] of [
  ["run_vectors", ["--cross", "x.json"], ["x.json"], ["--out"], ["--api", "distt"], ["--ap", "dist"]],
  ["cross_check", [], ["a.json", "b.json"], ["a.json", "--cross"], ["a.json", "--out"], ["a.json", "--ou", "b.json"]],
  ["controls", ["--all"], ["SYNTHETIC no such control"], ["K5", "K6"]],
  ["browser_check", ["--ipad"], ["ios"]],
] as Array<[string, ...string[][]]>) {
  test(`${tool}: an unknown flag, a missing value or a stray argument is an error, and nothing is run`, () => {
    for (const args of bad) {
      const r = spawnSync(process.execPath, [`tools/${tool}.ts`, ...args], { cwd: root, encoding: "utf8" });
      assert.notEqual(r.status, 0, args.join(" "));
      assert.match(r.stderr, /ERR_PARSE_ARGS|usage: |--api is src or dist/, args.join(" "));
      assert.equal(r.stdout, "", args.join(" "));
    }
  });
}

test("the suite is where the variable says, else around this folder, else beside it", () => {
  const base = resolve(root, "results/layouts");
  rmSync(base, { recursive: true, force: true });
  const put = (dir: string): string => {
    mkdirSync(resolve(base, dir, "suite"), { recursive: true });
    writeFileSync(resolve(base, dir, "suite/manifest.json"), "{}");
    return resolve(base, dir);
  };
  try {
    const beside = put("beside/ascription-sdk");
    assert.equal(suiteDir(resolve(base, "beside/sdk"), {}), beside);
    put("around/ascription-sdk");
    const around = put("around");
    assert.equal(suiteDir(resolve(base, "around/typescript"), {}), around);
    assert.equal(suiteDir(resolve(base, "around/typescript"), { ASCRIPTION_SUITE: beside }), beside);
    assert.throws(() => suiteDir(resolve(base, "nowhere/sdk"), {}), /STOP: no conformance suite/);
    assert.throws(() => suiteDir(resolve(base, "around/typescript"), { ASCRIPTION_SUITE: resolve(base, "nowhere") }), /STOP: no conformance suite/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
