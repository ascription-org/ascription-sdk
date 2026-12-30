// Runs the shared vectors through the package's public API and writes the results file that the conformance suite's
// `compare.py` reads (rules T1-T4, T7-T9, T11-T13, T17).
//
//   node tools/run_vectors.ts [--out results/typescript.json] [--api src|dist]
//
// To verify the other SDK's bundles (T10): node tools/cross_check.ts <its results file> [--out <file>]
//
// The vectors are read where they are, never copied: the suite's manifest names each file by path and sha256, and
// a hash that differs stops the run. The suite is where ASCRIPTION_SUITE says; else the repository that this folder is
// inside; else a folder `ascription-sdk` beside this one.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import type { Policy, RelyingParty, Tier, AttributionRecord, CommitStore, ProofEvaluator, VerifyResult } from "../src/index.ts";
import { ed25519Key, es256Key, mlDsaKey, signBytes, signCompactRaw, type SyntheticKey } from "./synthetic.ts";
import { runStores } from "../test/support/faulty_stores.ts";
import { syntheticProofEvaluator, type SyntheticProofState } from "../test/support/synthetic_proof_format.ts";

export interface Case {
  readonly id: string;
  readonly now: number;
  readonly relyingParty: RelyingParty;
  readonly policy: Policy;
  readonly pinnedKeys: Record<string, unknown[]>;
  readonly ascriptionPins: AscriptionPinsGiven;
  /** Documents already in a cache. Read for T16 only: nothing here fetches or caches. */
  readonly cachedDocuments: object;
  readonly proofState: SyntheticProofState;
  readonly issuedNonces: string[];
  /** Values issued for something other than acts (T17). Never loaded: no store of a run holds them. */
  readonly noncesIssuedForOtherUses?: string[];
  readonly before: string[];
  readonly bundle: string;
  readonly expect: ({ valid: false; reason: string } | { valid: true; tier: Tier; record: AttributionRecord }) & { fetches: string[] };
}

/** Ascription pins as the vector files write them. */
export type AscriptionPinsGiven = Record<string, Array<{ provider: string; type: string }>>;

/** T16: the reference's verdict comes from a fetched or cached document. Here the case is run without it and must be invalid. */
export const needsDocuments = (c: Case): boolean => c.expect.fetches.length > 0 || Object.keys(c.cachedDocuments).length > 0;

export interface PinnedCase {
  readonly id: string;
  readonly entries: unknown[];
  readonly configuration: "accepted" | "refused";
  readonly verdict?: { valid: boolean; reason?: string };
}

/** What a part given by the caller does in a case: it throws, or it answers this JSON value. */
type Does = "fails" | { answers: unknown };

/** `suite/ed25519-decodes.json` (T15): 32-byte strings, and no answers. */
export interface DecodeFile {
  readonly edge: ReadonlyArray<{ readonly hex: string; readonly about: string }>;
  readonly random: { readonly prefix: string; readonly count: number };
  readonly total: number;
  readonly sha256_of_all_lines: string;
}

/** A case of the suite's own: a recipe on a reference case (T7). */
export interface OwnCase {
  readonly id: string;
  readonly base: string;
  readonly resign?: "token" | "act";
  readonly key?: string;
  readonly proofs?: { count: number } | Array<string | { letters: number }>;
  readonly policy?: Policy;
  readonly remove?: string[];
  readonly set?: Record<string, unknown>;
  readonly append?: Record<string, unknown>;
  /** Members added after the last of the header of the JWS named by `resign`. */
  readonly header?: { readonly append: Record<string, unknown> };
  readonly relyingParty?: RelyingParty;
  readonly pinnedKeys?: Record<string, unknown[]>;
  readonly ascriptionPins?: AscriptionPinsGiven;
  readonly clock?: Does;
  readonly store?: { nonceIsLive?: Does; commit?: Does };
  readonly evaluators?: Array<Does | { facts: Record<string, unknown> }>;
  readonly r?: { of: "act" | "token"; hex: string };
  readonly expect: { valid: boolean; tier?: Tier; notes?: number; delegators?: unknown[]; replayKey?: string[]; calls?: { nonceIsLive: number; commit: number }; step?: number; reason?: string };
}

/** A case for creating (T8). `jti` is injected, which the package itself does not offer. */
export interface CreateCase {
  readonly id: string;
  readonly call: "issueAgentToken" | "createAct" | "attachProofs" | "makeKeyFile" | "makeAscriptionFile";
  readonly deterministic?: false;
  readonly experimental?: true;
  readonly verify?: { readonly as: string };
  readonly args: {
    readonly signerKey?: string; readonly agentKey?: string; readonly agentToken_of?: string; readonly bundle_of?: string; readonly proofsIncludeAgentToken?: true;
    readonly agentToken_from?: string; readonly agentToken_of_own?: string;
    readonly now?: number; readonly jti?: string; readonly proofs?: string[]; readonly proofs_of_length?: number[]; readonly claims_pad?: number; readonly agentJwk?: object; readonly agentKeyExtra?: object; readonly agentKeyMemberOrder?: string[];
    readonly keys?: Array<{ key?: string; kid?: string; memberOrder?: string[]; extra?: object; jwk?: object }>; readonly [plain: string]: unknown;
  };
}

export interface Suite {
  readonly create: { readonly cases: CreateCase[] };
  readonly crafted: { readonly cases: Array<{ id: string; bundle: string }> };
  readonly config: { readonly cases: Array<{ id: string; options: Record<string, unknown>; expect: ConfigResult }> };
  readonly dir: string;
  readonly outside: ReadonlySet<string>;
  readonly skipped: Readonly<Record<string, number>>;
  readonly check: { readonly cases: Case[]; readonly keys: { readonly labels: Record<string, string> } };
  readonly own: { readonly cases: OwnCase[] };
  readonly decodes: DecodeFile;
  readonly keySets: { readonly keys: { readonly labels: Record<string, string> }; readonly base: { ascriptionPins: AscriptionPinsGiven; issuer: string; now: number; relyingParty: RelyingParty; policy: Policy; bundle: string }; readonly pinned: PinnedCase[] };
}

/** The family of names in the vectors' policies that this SDK has no code for. */
export const NOT_IMPLEMENTED = "SLH-DSA";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** The root of the conformance suite: the folder that holds `suite/`, `rules/` and `guide/`. */
export function suiteDir(root: string = ROOT, env: Readonly<Record<string, string | undefined>> = process.env): string {
  const given = env["ASCRIPTION_SUITE"];
  const around = resolve(root, "..");
  const dir = given !== undefined ? resolve(given) : existsSync(resolve(around, "suite/manifest.json")) ? around : resolve(around, "ascription-sdk");
  if (!existsSync(resolve(dir, "suite/manifest.json"))) throw new Error(`STOP: no conformance suite at ${dir}; set ASCRIPTION_SUITE`);
  return dir;
}

export function readPinned(path: string, sha256: string): unknown {
  const raw = readFileSync(path);
  const got = createHash("sha256").update(raw).digest("hex");
  if (got !== sha256) throw new Error(`STOP: ${path} has sha256 ${got.slice(0, 16)}, the manifest says ${sha256.slice(0, 16)}`);
  return JSON.parse(raw.toString("utf8"));
}

// T17: every member of a reference case. The first five say what a case is about, or concern fetching: this SDK fetches
// nothing, so `documents` and `earlier` change nothing here, and a case with `earlier` must be one that needs a document.
const CASE_MEMBERS: ReadonlySet<string> = new Set(["rules", "about", "documents", "earlier", "noncesIssuedForOtherUses",
  "id", "now", "relyingParty", "policy", "pinnedKeys", "ascriptionPins", "cachedDocuments", "proofState", "issuedNonces", "before", "bundle", "expect"]);
const PINNED_MEMBERS: ReadonlySet<string> = new Set(["about", "id", "entries", "configuration", "verdict"]);

/** T17: a member that this runner does not know stops the run, so that a new one is never ignored in silence. */
export function checkMembers(c: { readonly id: string }, known: ReadonlySet<string>): void {
  for (const name of Object.keys(c)) if (!known.has(name)) throw new Error(`STOP: the case ${c.id} has ${name}, which this runner does not know`);
}

export function checkCase(c: Case): void {
  checkMembers(c, CASE_MEMBERS);
  if (Object.hasOwn(c, "earlier") && !needsDocuments(c)) throw new Error(`STOP: the case ${c.id} has earlier bundles and needs no document`);
}

export function loadSuite(): Suite {
  const dir = suiteDir();
  const manifest = JSON.parse(readFileSync(resolve(dir, "suite/manifest.json"), "utf8")) as {
    files: Record<"check" | "key_sets", { path: string; sha256: string }>;
    outside_conformance: string[];
    skipped_in_v1: Record<string, number>;
  };
  const read = (f: { path: string; sha256: string }) => readPinned(resolve(dir, f.path), f.sha256);
  const check = read(manifest.files.check) as Suite["check"];
  const keySets = read(manifest.files.key_sets) as Suite["keySets"];
  for (const c of check.cases) checkCase(c);
  for (const c of keySets.pinned) checkMembers(c, PINNED_MEMBERS);
  return {
    dir,
    outside: new Set(manifest.outside_conformance),
    skipped: manifest.skipped_in_v1,
    config: JSON.parse(readFileSync(resolve(dir, "suite/config-cases.json"), "utf8")) as Suite["config"],
    crafted: JSON.parse(readFileSync(resolve(dir, "suite/ed25519-crafted.json"), "utf8")) as Suite["crafted"],
    create: JSON.parse(readFileSync(resolve(dir, "suite/create-cases.json"), "utf8")) as Suite["create"],
    own: JSON.parse(readFileSync(resolve(dir, "suite/sdk-cases.json"), "utf8")) as Suite["own"],
    decodes: JSON.parse(readFileSync(resolve(dir, "suite/ed25519-decodes.json"), "utf8")) as DecodeFile,
    check,
    keySets,
  };
}

export interface Api {
  readonly index: typeof import("../src/index.ts");
  readonly mlDsa: typeof import("../src/ml_dsa.ts");
  readonly testing: typeof import("../src/testing.ts");
  /** The two modules that take injected values, by file: the package does not export them. */
  readonly create: typeof import("../src/create.ts");
  readonly provider: typeof import("../src/provider.ts");
  readonly domain: typeof import("../src/domain.ts");
  readonly algorithms: typeof import("../src/algorithms.ts");
}

export async function loadApi(from: "src" | "dist"): Promise<Api> {
  const load = (name: string) => import(new URL(`../${from}/${name}.${from === "src" ? "ts" : "js"}`, import.meta.url).href);
  return { index: await load("index"), mlDsa: await load("ml_dsa"), testing: await load("testing"), create: await load("create"), provider: await load("provider"), domain: await load("domain"), algorithms: await load("algorithms") } as Api;
}

export type CaseResult =
  | { valid: true; tier: Tier; record: AttributionRecord }
  | { valid: false; step: number; reason: string };

const outcome = (r: VerifyResult): CaseResult => (r.valid ? { valid: true, tier: r.tier, record: r.record } : r);
const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);

interface Changes {
  readonly now?: () => number;
  readonly proofEvaluators?: ProofEvaluator[];
  readonly watch?: (store: CommitStore) => CommitStore;
  readonly notes?: (count: number) => void;
}

export async function runCase({ index, mlDsa }: Api, c: Case, changes: Changes = {}): Promise<CaseResult> {
  const store = new index.OneProcessMemoryStore({ now: () => c.now });
  for (const n of c.issuedNonces) store.addNonce(n);
  let verifier;
  try {
    verifier = index.createVerifier({
      recipient: c.relyingParty,
      keys: index.pinnedKeys(c.pinnedKeys),
      ascriptions: index.pinnedAscriptions(c.ascriptionPins),
      store: changes.watch?.(store) ?? store,
      policy: c.policy,
      proofEvaluators: changes.proofEvaluators ?? [syntheticProofEvaluator(c.proofState)],
      mlDsa: mlDsa.mlDsa,
      now: changes.now ?? (() => c.now),
    });
  } catch (e) {
    if (!(e instanceof index.AscriptionError)) throw e;
    return { valid: false, step: 0, reason: e.code }; // the suite's step 0: the configuration was refused
  }
  for (const [i, earlier] of c.before.entries()) {
    if (!(await verifier.verify(bytes(earlier))).valid) throw new Error(`${c.id}: the earlier bundle ${i} was not accepted`);
  }
  const result = await verifier.verify(bytes(c.bundle));
  if (result.valid) changes.notes?.(result.notes.length);
  return outcome(result);
}

/** Builds the bundle of one of the suite's own cases, by the recipe in `suite/sdk-cases.json`. */
export function buildOwn(suite: Suite, c: OwnCase): Case {
  const base = suite.check.cases.find((x) => x.id === c.base);
  if (base === undefined) throw new Error(`STOP: ${c.id} names a case that the vectors lack`);
  const changed = { ...base, id: c.id, policy: c.policy ?? base.policy, relyingParty: c.relyingParty ?? base.relyingParty, pinnedKeys: c.pinnedKeys ?? base.pinnedKeys, ascriptionPins: c.ascriptionPins ?? base.ascriptionPins };
  const bundle = JSON.parse(base.bundle) as Record<string, unknown>;
  if (c.proofs !== undefined) {
    bundle["proofs"] = Array.isArray(c.proofs) ? c.proofs.map((p) => (typeof p === "string" ? p : "a".repeat(p.letters))) : Array.from({ length: c.proofs.count }, (_, i) => `SYNTHETIC-proof-${i + 1}`);
  }
  /** The case's `r`, last of all: another R in a signature that is not made again. */
  const finish = (): Case => {
    if (c.r !== undefined) {
      const name = c.r.of === "act" ? "signed_act" : "agent_token";
      const jws = bundle[name] as string;
      const signature = Buffer.from(jws.slice(jws.lastIndexOf(".") + 1), "base64url");
      Buffer.from(c.r.hex, "hex").copy(signature, 0);
      bundle[name] = `${jws.slice(0, jws.lastIndexOf("."))}.${signature.toString("base64url")}`;
    }
    return { ...changed, bundle: c.proofs === undefined && c.resign === undefined && c.r === undefined ? base.bundle : JSON.stringify(bundle) };
  };
  if (c.resign === undefined) return finish();
  const label = suite.check.keys.labels[c.key!];
  if (label === undefined) throw new Error(`STOP: ${c.id} names a key that the vectors lack`);
  const member = c.resign === "token" ? "agent_token" : "signed_act";
  const [sent, payload] = (bundle[member] as string).split(".") as [string, string, string];
  const read = (segment: string) => JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;
  const write = (members: object): string => Buffer.from(JSON.stringify(members), "utf8").toString("base64url");
  const header = c.header === undefined ? sent : write({ ...read(sent), ...c.header.append });
  const claims = read(payload);
  for (const name of c.remove ?? []) delete claims[name];
  for (const [name, value] of Object.entries(c.set ?? {})) {
    if (!Object.hasOwn(claims, name)) throw new Error(`STOP: ${c.id} sets ${name}, which is not there`);
    claims[name] = value; // in its place
  }
  bundle[member] = signCompactRaw(ed25519Key(label), header, write({ ...claims, ...c.append }));
  return finish();
}

const act = (what: Does): unknown => {
  if (what === "fails") throw new Error("SYNTHETIC failure");
  return what.answers;
};

/** An evaluator of a case: `$agent` and the like in its facts stand for the context's values. */
const evaluatorOf = (what: Does | { facts: Record<string, unknown> }): ProofEvaluator => (_proof, context) => {
  if (what === "fails" || !("facts" in what)) return act(what) as null;
  const key = context.actKey as Record<string, unknown>;
  const stands: Record<string, unknown> = { $agent: context.agent, $provider: context.provider, $type: context.type, $ascription: context.ascription, $actDigest: context.actDigest, $actKey: context.actKey, $actKeyReordered: { kid: "extra", alg: key["alg"], x: key["x"], crv: key["crv"], kty: key["kty"] } };
  return Object.fromEntries(Object.entries(what.facts).map(([k, v]) => [k, typeof v === "string" && Object.hasOwn(stands, v) ? stands[v] : v])) as never;
};

export type OwnResult = CaseResult & { notes?: number; replayKey?: readonly string[]; calls?: { nonceIsLive: number; commit: number } };

export async function runOwn(api: Api, suite: Suite, c: OwnCase): Promise<OwnResult> {
  const built = buildOwn(suite, c);
  const calls = { nonceIsLive: 0, commit: 0 };
  const seen: { notes?: number } = {};
  let replayKey: readonly string[] = [];
  const result = await runCase(api, built, {
    ...(c.clock === undefined ? {} : { now: () => act(c.clock!) as number }),
    ...(c.evaluators === undefined ? {} : { proofEvaluators: c.evaluators.map(evaluatorOf) }),
    watch: (store) => ({
      nonceIsLive: (n) => (calls.nonceIsLive++, c.store?.nonceIsLive === undefined ? store.nonceIsLive(n) : (act(c.store.nonceIsLive) as boolean)),
      commit: (r) => (calls.commit++, (replayKey = [...r.replayKey]), c.store?.commit === undefined ? store.commit(r) : (act(c.store.commit) as "present")),
    }),
    notes: (n) => (seen.notes = n),
  });
  return { ...result, ...seen, ...(c.expect.replayKey === undefined ? {} : { replayKey }), ...(c.expect.calls === undefined ? {} : { calls }) };
}

/** T13: builds a verifier and says which error it was, or that it was built. */
export type ConfigResult = { ok: true } | { error: string };
export function runConfig({ index }: Api, options: Record<string, unknown>): ConfigResult {
  const { recipient, pins, keys, ascriptionPins, ascriptions, store, policy, proofEvaluators, now, ...rest } = options;
  if (Object.keys(rest).length > 0) throw new Error(`STOP: a configuration case has ${Object.keys(rest).join()}, which this runner does not know`);
  const value = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(value);
    if (typeof v !== "object" || v === null) return v;
    if ("$number" in v) return Number(v["$number"]);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, value(x)]));
  };
  const memory = new index.OneProcessMemoryStore();
  try {
    index.createVerifier({
      recipient,
      keys: keys === "not-from-pinnedKeys" ? {} : index.pinnedKeys(("pins" in options ? value(pins) : {}) as Record<string, unknown[]>),
      ascriptions: ascriptions === "not-from-pinnedAscriptions" ? {} : index.pinnedAscriptions(("ascriptionPins" in options ? value(ascriptionPins) : {}) as AscriptionPinsGiven),
      store: store === undefined ? memory : store === "without-commit" ? { nonceIsLive: () => true } : store,
      ...("policy" in options ? { policy: value(policy) } : {}),
      ...("proofEvaluators" in options ? { proofEvaluators: proofEvaluators === "a-function" ? () => null : proofEvaluators } : {}),
      ...("now" in options ? { now } : {}),
    } as unknown as Parameters<typeof index.createVerifier>[0]);
    return { ok: true };
  } catch (e) {
    if (!(e instanceof index.AscriptionError)) throw e;
    return { error: e.code };
  }
}

export type CreateResult = { token: string } | { bundle: string } | { metadata: string; keySet: string } | { file: string } | { error: string };

const ordered = (jwk: Record<string, unknown>, order?: string[]): object => (order === undefined ? jwk : Object.fromEntries(order.map((m) => [m, jwk[m]])));

/** A key named in the suite, derived from its published label as the vector files say. */
function namedKey(suite: Suite, name: string): SyntheticKey {
  const label = suite.check.keys.labels[name] ?? suite.keySets.keys.labels[name];
  if (label === undefined) throw new Error(`STOP: no label for the key ${name}`);
  const ml = /Ml(44|65|87)$/.exec(name);
  if (ml !== null) return mlDsaKey(label, `ML-DSA-${ml[1]}` as "ML-DSA-44");
  return name.endsWith("Ec") ? es256Key(label) : ed25519Key(label);
}

export async function runCreate({ index, create, provider, domain, mlDsa }: Api, suite: Suite, c: CreateCase, made: Readonly<Record<string, CreateResult>>): Promise<CreateResult> {
  const { signerKey, agentKey, agentToken_of, agentToken_from, agentToken_of_own, bundle_of, proofsIncludeAgentToken, now, jti, proofs_of_length, claims_pad, agentJwk, agentKeyExtra, agentKeyMemberOrder, keys, ...plain } = c.args;
  const signer = (name: string) => {
    const key = namedKey(suite, name);
    return { alg: key.alg, publicJwk: key.jwk, sign: (m: Uint8Array) => signBytes(key, m) };
  };
  const bundleOf = (id: string) => suite.check.cases.find((x) => x.id === id)!.bundle;
  const tokenOf = (id: string) => (JSON.parse(bundleOf(id)) as Record<string, string>)["agent_token"]!;
  const proofs = proofsIncludeAgentToken ? [tokenOf((agentToken_of ?? bundle_of)!)] : proofs_of_length !== undefined ? proofs_of_length.map((n) => "a".repeat(n)) : plain.proofs;
  const text = (b: Uint8Array) => new TextDecoder().decode(b);
  const common = { now: () => now!, mlDsa: mlDsa.mlDsa };
  try {
    if (c.call === "attachProofs") return { bundle: text(index.attachProofs(bytes(bundleOf(bundle_of!)), proofs!)) };
    if (c.call === "makeAscriptionFile") return { ...domain.makeAscriptionFile(plain as unknown as Parameters<typeof domain.makeAscriptionFile>[0]) };
    if (c.call === "makeKeyFile") {
      const jwks = keys!.map((k) => {
        if (k.jwk !== undefined) return k.jwk;
        return ordered({ ...namedKey(suite, k.key!).jwk, kid: k.kid, ...k.extra }, k.memberOrder);
      });
      return { ...provider.makeKeyFile({ ...plain, keys: jwks } as unknown as Parameters<typeof provider.makeKeyFile>[0]) };
    }
    if (c.call === "issueAgentToken") {
      const input = { ...plain, ...common, signer: signer(signerKey!), agentPublicJwk: agentJwk ?? ordered({ ...namedKey(suite, agentKey!).jwk, ...agentKeyExtra }, agentKeyMemberOrder) } as unknown as Parameters<typeof provider.issueAgentToken>[0];
      return { token: (await provider.issueAgentTokenWith(input, { jti: jti!, local: "not-used" })).agentToken };
    }
    const ownToken = (id: string) => (JSON.parse(buildOwn(suite, suite.own.cases.find((x) => x.id === id)!).bundle) as Record<string, string>)["agent_token"]!;
    const agentToken = agentToken_of_own !== undefined ? ownToken(agentToken_of_own) : agentToken_from === undefined ? tokenOf(agentToken_of!) : (made[agentToken_from] as { token: string }).token;
    const claims = { ...(plain["claims"] as object), ...(claims_pad === undefined ? {} : { pad: "a".repeat(claims_pad) }) };
    const input = { ...plain, ...common, claims, ...(proofs === undefined ? {} : { proofs }), signer: signer(signerKey!), agentToken } as unknown as Parameters<typeof create.createActWith>[0];
    return { bundle: text((await create.createActWith(input, { jti: jti! })).bundle) };
  } catch (e) {
    if (!(e instanceof index.AscriptionError)) throw e;
    return { error: e.code };
  }
}

/** T10: what this SDK says of a bundle the other one made, with the settings of the case `verify.as` and a new store. */
export async function crossCheck(api: Api, suite: Suite, otherText: string) {
  const other = JSON.parse(otherText) as { created?: Record<string, { bundle?: unknown }> };
  const cross: Record<string, CaseResult> = {};
  for (const c of suite.create.cases) {
    const bundle = other.created?.[c.id]?.bundle;
    if (c.verify === undefined || typeof bundle !== "string") continue;
    const as = suite.check.cases.find((x) => x.id === c.verify!.as)!;
    cross[c.id] = await runCase(api, { ...as, id: c.id, before: [], bundle });
  }
  return { sdk: "typescript", of_sha256: createHash("sha256").update(otherText, "utf8").digest("hex"), cross };
}

export type PinnedResult = { configuration: "refused" } | { configuration: "accepted"; valid: boolean };

export async function runPinned({ index }: Api, base: Suite["keySets"]["base"], c: PinnedCase): Promise<PinnedResult> {
  let keys;
  try {
    keys = index.pinnedKeys({ [base.issuer]: c.entries });
  } catch (e) {
    if (!(e instanceof index.AscriptionError)) throw e;
    return { configuration: "refused" };
  }
  const verifier = index.createVerifier({ recipient: base.relyingParty, keys, ascriptions: index.pinnedAscriptions(base.ascriptionPins), store: new index.OneProcessMemoryStore({ now: () => base.now }), policy: base.policy, now: () => base.now });
  return { configuration: "accepted", valid: (await verifier.verify(bytes(base.bundle))).valid };
}

/**
 * T15, K8: one character per line of the decode file, `1` if the library's strict decoding takes the 32 bytes. The
 * lines are checked against the file's own hash first. With `"edge"`, only the chosen lines are answered.
 */
export function runDecodes({ algorithms }: Pick<Api, "algorithms">, file: DecodeFile, lines: "all" | "edge"): string {
  const edge = file.edge.map((e) => new Uint8Array(Buffer.from(e.hex, "hex")));
  const all = [...edge, ...Array.from({ length: file.random.count }, (_, i) => new Uint8Array(createHash("sha256").update(`${file.random.prefix}${i}`, "utf8").digest()))];
  const hash = createHash("sha256");
  for (const line of all) hash.update(line);
  if (all.length !== file.total || hash.digest("hex") !== file.sha256_of_all_lines) throw new Error("STOP: the lines of the decode file are not those its hash names");
  return (lines === "all" ? all : edge).map((line) => (algorithms.decodes(line) ? "1" : "0")).join("");
}

/** Every section of the results file. The file handed in answers every line of the decode file; a test need not. */
export async function runAll(api: Api, decodeLines: "all" | "edge" = "edge") {
  const suite = loadSuite();
  const check: Record<string, CaseResult> = {};
  for (const c of suite.check.cases) if (!suite.outside.has(c.id)) check[c.id] = await runCase(api, c);
  const pinned: Record<string, PinnedResult> = {};
  for (const c of suite.keySets.pinned) pinned[c.id] = await runPinned(api, suite.keySets.base, c);
  const own: Record<string, OwnResult> = {};
  for (const c of suite.own.cases) own[c.id] = await runOwn(api, suite, c);
  const config: Record<string, ConfigResult> = {};
  for (const c of suite.config.cases) config[c.id] = runConfig(api, c.options);
  const created: Record<string, CreateResult> = {};
  for (const c of suite.create.cases) created[c.id] = await runCreate(api, suite, c, created);
  const crafted: Record<string, CaseResult> = {};
  const honest = suite.check.cases.find((c) => c.id === "valid-ed25519")!;
  for (const c of suite.crafted.cases) crafted[c.id] = await runCase(api, { ...honest, id: c.id, bundle: c.bundle });
  const store = await runStores(api.index.OneProcessMemoryStore, api.testing.checkStore);
  const installed = (name: string) => (JSON.parse(readFileSync(resolve(ROOT, "node_modules", name, "package.json"), "utf8")) as { version: string }).version;
  // The last two are the copies that @noble/post-quantum brings for itself.
  const inner = "@noble/post-quantum/node_modules/";
  const libraries = Object.fromEntries(["@noble/curves", "@noble/hashes", "@noble/post-quantum", `${inner}@noble/curves`, `${inner}@noble/hashes`].map((n) => [n.replace("/node_modules/", " > "), installed(n)]));
  return {
    suite,
    results: {
      sdk: "typescript",
      version: (JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8")) as { version: string }).version,
      libraries: { ...libraries, node: process.version, openssl: process.versions.openssl },
      check,
      pinned,
      own,
      created,
      store,
      config,
      crafted,
      decodes: runDecodes(api, suite.decodes, decodeLines),
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // Strict: an unknown flag, a flag without its value or a stray argument is an error, never a normal run.
  const { values } = parseArgs({ options: { out: { type: "string", default: "results/typescript.json" }, api: { type: "string", default: "src" } } });
  if (values.api !== "src" && values.api !== "dist") throw new Error("--api is src or dist");
  const api = await loadApi(values.api);
  const out = resolve(ROOT, values.out);
  const { suite, results } = await runAll(api, "all");
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(results, null, 1)}\n`);
  let failed = 0;
  for (const c of suite.check.cases) {
    const got = results.check[c.id];
    if (got !== undefined && got.valid !== (c.expect.valid && !needsDocuments(c))) failed++;
  }
  for (const c of suite.keySets.pinned) if (results.pinned[c.id]!.configuration !== c.configuration) failed++;
  for (const c of suite.own.cases) if (results.own[c.id]!.valid !== c.expect.valid) failed++;
  console.log(`check ${Object.keys(results.check).length} run, of which ${suite.check.cases.filter(needsDocuments).length} need a document and must be invalid here (T16), ${suite.outside.size} outside conformance (not run); pinned ${Object.keys(results.pinned).length} run; own ${Object.keys(results.own).length} run; created ${Object.keys(results.created).length} run, store ${Object.keys(results.store).length} run, config ${Object.keys(results.config).length} run (judged by compare.py); crafted ${Object.keys(results.crafted).length} (never judged); decode file ${results.decodes.length} lines; skipped ${JSON.stringify(suite.skipped)}; wrong ${failed}`);
  console.log(`wrote ${out}; the conformance suite's compare.py is the judge`);
  process.exitCode = failed === 0 ? 0 : 1;
}
