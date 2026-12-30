// Runs the built package in real browser engines: issue, create and verify for each algorithm, then every shared
// vector, whose results must equal Node's.
//
//   npm run browsers:install                    once: Playwright's pinned builds, into .browsers/ (ignored by git)
//   npm run browsers                            those builds of Firefox, WebKit and Chromium
//   npm run browsers:ios                        Safari in an iPhone simulator that this creates and deletes (macOS)
//
// Playwright's WebKit is built from WebKit's source: it is not Safari. Each engine also runs three controls, in
// which the page is served a package whose signature check always says yes; the check must then fail.

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import type { AddressInfo } from "node:net";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import type { BrowserReport } from "../test/browser/page.ts";
import { loadApi, runAll } from "./run_vectors.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SERVED = ["dist", "src", "test/browser", "test/support", "node_modules/@noble"].map((d) => resolve(ROOT, d) + sep);

/** Each takes one signature check out of the built package. */
const CONTROLS: ReadonlyArray<readonly [alg: string, from: string, to: string]> = [
  ["Ed25519", "return ed25519.verify(jws.signature, jws.signingInput, key.a, { zip215: false });", "return true;"],
  ["ES256", 'return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, cryptoKey,', "return true || await crypto.subtle.verify({}, cryptoKey,"],
  ["ML-DSA", "if (!(await runtimeHas(key.alg))) {", "if (true) return true; {"],
];

const nested = "/node_modules/@noble/post-quantum/node_modules/@noble/";
const IMPORTS = JSON.stringify({
  imports: {
    "@ascription/sdk": "/dist/index.js",
    "@ascription/sdk/provider": "/dist/provider.js",
    "@ascription/sdk/domain": "/dist/domain.js",
    "@ascription/sdk/ml-dsa": "/dist/ml_dsa.js",
    "@noble/curves/": "/node_modules/@noble/curves/",
    "@noble/hashes/": "/node_modules/@noble/hashes/",
    "@noble/post-quantum/": "/node_modules/@noble/post-quantum/",
  },
  // npm gives post-quantum its own copies of these two.
  scopes: { "/node_modules/@noble/post-quantum/": { "@noble/curves/": `${nested}curves/`, "@noble/hashes/": `${nested}hashes/` } },
});

type Posted = BrowserReport | { userAgent: string; failed: string };

async function serve(cases: string) {
  const waiting = new Map<string, (r: Posted) => void>();
  let broken: (typeof CONTROLS)[number] | undefined;
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    const send = (type: string, body: string | Buffer): void => {
      res.writeHead(200, { "content-type": type, "cache-control": "no-store" }).end(body);
    };
    if (req.method === "POST" && url.pathname === "/result") {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c)).on("end", () => {
        waiting.get(url.searchParams.get("run") ?? "")?.(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Posted);
        res.writeHead(204).end();
      });
      return;
    }
    if (url.pathname === "/cases.json") return send("application/json", cases);
    if (url.pathname === "/") {
      const nonce = randomUUID();
      // Nothing but this server may be reached, and no text may be run as code.
      res.setHeader("content-security-policy", `default-src 'none'; script-src 'self' 'nonce-${nonce}'; connect-src 'self'`);
      return send("text/html; charset=utf-8", `<!doctype html><title>check</title><link rel="icon" href="data:,"><script type="importmap" nonce="${nonce}">${IMPORTS}</script><pre id="out">running</pre><script type="module" src="/test/browser/page.ts"></script>`);
    }
    const path = resolve(ROOT, `.${decodeURIComponent(url.pathname)}`);
    if (!SERVED.some((d) => path.startsWith(d)) || !existsSync(path)) return void res.writeHead(404).end();
    let text = readFileSync(path, "utf8");
    if (path.endsWith(".ts")) text = stripTypeScriptTypes(text);
    if (broken !== undefined && path === resolve(ROOT, "dist/algorithms.js")) {
      if (text.split(broken[1]).length !== 2) throw new Error(`BAD CONTROL ${broken[0]}: the text to remove is not there once`);
      text = text.replace(broken[1], () => broken![2]);
    }
    send("text/javascript; charset=utf-8", text);
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    /** Opens the page by `open` and waits for what it posts. */
    async visit(open: (url: string) => Promise<unknown>, control?: (typeof CONTROLS)[number]): Promise<Posted> {
      broken = control;
      const run = randomUUID();
      let timer: NodeJS.Timeout | undefined;
      const answer = new Promise<Posted>((done, fail) => {
        waiting.set(run, done);
        timer = setTimeout(() => fail(new Error("no answer from the page within three minutes")), 180_000);
      });
      try {
        await Promise.all([open(`${origin}/?run=${run}`), answer]);
        return await answer;
      } finally {
        clearTimeout(timer);
        waiting.delete(run);
      }
    },
    close: () => server.closeAllConnections() ?? server.close(),
  };
}

type Server = Awaited<ReturnType<typeof serve>>;
type Engine = { readonly name: string; readonly run: (use: (version: string, open: (url: string) => Promise<unknown>) => Promise<void>) => Promise<void> };

async function playwright(): Promise<Engine[]> {
  process.env["PLAYWRIGHT_BROWSERS_PATH"] = resolve(ROOT, ".browsers"); // before it is loaded, and never the shared cache
  const { chromium, firefox, webkit } = await import("playwright-core");
  // A home inside the repository: Firefox writes to ~/Library on macOS, whatever profile it is given, and does not
  // start where it cannot. CFFIXED_USER_HOME is how macOS is told; the other two serve Linux.
  const home = resolve(ROOT, ".browsers/home");
  mkdirSync(home, { recursive: true });
  const env = { ...process.env, HOME: home, CFFIXED_USER_HOME: home, XDG_CACHE_HOME: resolve(home, ".cache") };
  return [["Firefox", firefox], ["WebKit (not Safari)", webkit], ["Chromium", chromium]].map(([name, type]) => ({
    name: `Playwright's ${name as string}`,
    run: async (use) => {
      const browser = await (type as typeof firefox).launch({ env });
      try {
        const page = await browser.newPage();
        await use(browser.version(), (url) => page.goto(url));
      } finally {
        await browser.close();
      }
    },
  }));
}

/** Safari in a simulator of this tool's own, in a device set of its own, so that no other device is touched. */
function iosSafari(): Engine {
  const set = resolve(ROOT, ".browsers/simulators");
  const simctl = (...args: string[]): string => {
    const r = spawnSync("xcrun", ["simctl", "--set", set, ...args], { encoding: "utf8", timeout: 600_000 });
    if (r.status !== 0) throw new Error(`simctl ${args[0]}: ${r.stderr.trim()}`);
    return r.stdout.trim();
  };
  return {
    name: "Safari in the iPhone simulator",
    run: async (use) => {
      mkdirSync(set, { recursive: true });
      const { runtimes } = JSON.parse(simctl("list", "-j", "runtimes")) as { runtimes: Array<{ identifier: string; name: string; buildversion: string; platform: string; isAvailable: boolean; supportedDeviceTypes: Array<{ identifier: string; name: string }> }> };
      const runtime = runtimes.filter((r) => r.platform === "iOS" && r.isAvailable).at(-1);
      const phone = runtime?.supportedDeviceTypes.filter((d) => d.name.startsWith("iPhone")).at(-1);
      if (runtime === undefined || phone === undefined) throw new Error("no iOS simulator runtime is installed");
      const id = simctl("create", "ascription-sdk-check", phone.identifier, runtime.identifier);
      try {
        simctl("bootstatus", id, "-b");
        await use(`${runtime.name} (${runtime.buildversion}), ${phone.name}`, async (url) => simctl("openurl", id, url));
      } finally {
        try {
          simctl("shutdown", id);
        } finally {
          simctl("delete", id);
        }
      }
    },
  };
}

const failures = (r: Posted, node: Readonly<Record<string, unknown>>): string[] => {
  if ("failed" in r) return [r.failed];
  const bad = Object.entries(r.steps).filter(([, v]) => v !== "ok").map(([k, v]) => `${k}: ${v}`);
  if (Object.keys(r.steps).length < 25) bad.push(`only ${Object.keys(r.steps).length} steps ran`);
  for (const id of new Set([...Object.keys(node), ...Object.keys(r.vectors)])) {
    if (JSON.stringify(r.vectors[id]) !== JSON.stringify(node[id])) bad.push(`${id}: ${JSON.stringify(r.vectors[id])}, in Node ${JSON.stringify(node[id])}`);
  }
  return [...bad, ...r.blocked.map((b) => `blocked by the page's policy: ${b}`)];
};

const { ios } = parseArgs({ options: { ios: { type: "boolean", default: false } } }).values; // strict: an unknown flag is an error
const { suite, results } = await runAll(await loadApi("dist"));
const server: Server = await serve(JSON.stringify(suite.check.cases.filter((c) => !suite.outside.has(c.id))));
const engines = ios ? [iosSafari()] : await playwright();
const report: unknown[] = [];
let bad = 0;
for (const engine of engines) {
  try {
    await engine.run(async (version, open) => {
      const r = await server.visit(open);
      const wrong = failures(r, results.check);
      const controls: Record<string, string> = {};
      for (const control of CONTROLS) {
        const got = await server.visit(open, control);
        // Caught means: the page ran, and it was this algorithm's signature steps that failed.
        const steps = "failed" in got ? [] : Object.entries(got.steps).filter(([, v]) => v !== "ok").map(([k]) => k);
        controls[control[0]] = steps.length > 0 && steps.every((s) => s.startsWith(control[0]) && s.endsWith("signature")) ? "caught" : `NOT CAUGHT: ${steps.join("; ")}`;
      }
      const missed = Object.values(controls).filter((c) => c !== "caught").length;
      bad += wrong.length + missed;
      const count = "failed" in r ? { steps: 0, vectors: 0, nativeMlDsa: null } : { steps: Object.keys(r.steps).length, vectors: Object.keys(r.vectors).length, nativeMlDsa: r.nativeMlDsa };
      report.push({ engine: engine.name, version, userAgent: r.userAgent, ...count, wrong, controls });
      console.log(`${wrong.length + missed === 0 ? "ok  " : "FAIL"} ${engine.name} ${version}: ${count.steps} steps, ${count.vectors} vectors as in Node, ${CONTROLS.length - missed} of ${CONTROLS.length} controls caught; built-in ML-DSA: ${count.nativeMlDsa}\n     ${r.userAgent}`);
      for (const w of [...wrong, ...Object.entries(controls).filter(([, c]) => c !== "caught").map(([k, c]) => `control ${k}: ${c}`)].slice(0, 20)) console.log(`     ${w}`);
    });
  } catch (e) {
    bad++;
    report.push({ engine: engine.name, notRun: String(e) });
    console.log(`NOT RUN ${engine.name}: ${String(e).slice(0, 600)}`);
  }
}
server.close();
mkdirSync(resolve(ROOT, "results"), { recursive: true });
const out = resolve(ROOT, ios ? "results/browsers-ios.json" : "results/browsers.json");
writeFileSync(out, `${JSON.stringify({ node: process.version, engines: report }, null, 1)}\n`);
console.log(`wrote ${out}`);
process.exitCode = bad === 0 ? 0 : 1;
