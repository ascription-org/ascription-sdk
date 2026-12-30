// T14: the TypeScript blocks of the guide, read in place, joined in order, type checked and run as one
// program against the built package. The guide's last section says what may stand before them and what must follow.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { suiteDir } from "../tools/run_vectors.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

// The only line before the blocks that is not theirs: the reader's own function.
const BEFORE = `
function yourOwnRules(record: unknown, payload: unknown): void { yourOwnRules.calls.push({ record, payload }); }
yourOwnRules.calls = [] as unknown[];
`;
const AFTER = `
console.log("RESULT " + JSON.stringify({ result, second, agentId, calls: yourOwnRules.calls, checks: report.checks }));
`;

interface Outcome {
  readonly result: { valid: boolean; tier: string; record: { agent: string; provider: string; ascription: string } };
  readonly second: { valid: boolean; step: number; reason: string };
  readonly agentId: string;
  readonly calls: Array<{ record: unknown; payload: { request: unknown } }>;
  readonly checks: Array<{ id: string; outcome: string }>;
}

function run(dir: string, name: string, program: string): Outcome {
  writeFileSync(resolve(dir, name), program);
  const child = spawnSync(process.execPath, [resolve(dir, name)], { cwd: ROOT, encoding: "utf8" });
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout.split("\n").find((l) => l.startsWith("RESULT "))!.slice("RESULT ".length)) as Outcome;
}

test("T14: the guide's blocks type check, run, and do what the guide says", () => {
  const guide = readFileSync(resolve(suiteDir(), "guide/GUIDE.md"), "utf8");
  const ids = /<!-- guide-snippets: ([a-z -]+) -->/.exec(guide)![1]!.trim().split(" ");
  const blocks = [...guide.matchAll(/^```ts guide:([a-z-]+)\n([\s\S]*?)^```$/gm)];
  assert.deepEqual(blocks.map((b) => b[1]), ids);
  assert.equal(ids.length, 11);

  const dir = resolve(ROOT, "results/guide");
  mkdirSync(dir, { recursive: true });
  const program = BEFORE + blocks.map((b) => b[2]).join("\n") + AFTER;
  const { result, second, agentId, calls, checks } = run(dir, "guide.ts", program);
  writeFileSync(resolve(dir, "tsconfig.json"), JSON.stringify({ extends: "../../tsconfig.json", include: ["guide.ts"] }));
  const types = spawnSync(process.execPath, [resolve(ROOT, "node_modules/typescript/bin/tsc"), "-p", dir], { cwd: ROOT, encoding: "utf8" });
  assert.equal(types.status, 0, types.stdout);

  assert.equal(result.valid, true);
  assert.deepEqual([result.record.agent, result.record.provider, result.record.ascription, result.tier], [agentId, "operator.example", "operator.example", "provider alone"]);
  // Called once, with the record and payload that the check gave.
  assert.deepEqual(calls.map((c) => [c.record, c.payload.request]), [[result.record, { action: "summarize" }]]);
  assert.deepEqual([second.valid, second.step, second.reason], [false, 7, "step7.replay-or-nonce"]);
  assert.equal(checks.length, 13);
  assert.ok(checks.every((c) => c.outcome === "pass"), JSON.stringify(checks));

  // The same program with an act for somebody else: the reader's own function is not called.
  const aud = 'aud: "https://data.example"';
  assert.equal(program.split(aud).length, 2);
  const other = run(dir, "guide-invalid.ts", program.replace(aud, 'aud: "https://other.example"'));
  assert.deepEqual([other.result.valid, other.calls], [false, []]);
});
