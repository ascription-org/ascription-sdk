// Rule T10: verifies the bundles that the other SDK reported under `created`, and writes the cross file.
//
//   node tools/cross_check.ts <the other SDK's results file> [--out results/cross-typescript.json]

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { crossCheck, loadApi, loadSuite } from "./run_vectors.ts";

const { values, positionals } = parseArgs({ allowPositionals: true, options: { out: { type: "string", default: "results/cross-typescript.json" } } });
const [from, ...stray] = positionals;
if (from === undefined || stray.length > 0) throw new Error("usage: cross_check.ts <results file> [--out <file>]");
const out = resolve(values.out);
const file = await crossCheck(await loadApi("src"), loadSuite(), readFileSync(from, "utf8"));
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, `${JSON.stringify(file, null, 1)}\n`);
const all = Object.values(file.cross);
console.log(`${all.length} bundles, ${all.filter((r) => r.valid).length} valid; wrote ${out}`);
process.exitCode = all.length > 0 && all.every((r) => r.valid) ? 0 : 1;
