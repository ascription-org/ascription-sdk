// Checks for a relying party's own replay-and-nonce store (rules S4-S6). A separate entry point,
// `@ascription/sdk/testing`. Run it against a test database: it writes strings that start with `SYNTHETIC-` and
// removes nothing. The checks and their strings are those of the conformance suite's `store-checks.json`.

import { AscriptionError, readSettings, withoutPrototype } from "./errors.ts";
import { random128 } from "./signer.ts";
import type { CommitRequest, CommitStore } from "./store.ts";

export interface StoreHelpers {
  /** Makes a nonce live in your store, as if you had issued it for an act. */
  readonly addNonce?: (nonce: string) => void | Promise<void>;
  /** Sets the clock your store reads, in seconds. */
  readonly setTime?: (seconds: number) => void | Promise<void>;
}

export interface StoreCheck {
  readonly id: string;
  /** `skipped`: it needs a helper that was not given. That is not a pass. */
  readonly outcome: "pass" | "fail" | "skipped";
  readonly detail: string;
}

export interface StoreReport {
  readonly checks: readonly StoreCheck[];
  /** What these checks cannot show. */
  readonly limits: string;
}

export const STORE_LIMITS =
  "These checks can show a fault. Passing them does not prove that a store is atomic across processes or machines, or that it keeps its entries after a restart.";

const SEPARATORS = ["", ":", "|", "/", ",", " ", "\n", "\t"];
const TOGETHER = 32;

class Fault extends Error {}

const shown = (v: unknown): string => (typeof v === "string" ? JSON.stringify(v.slice(0, 40)) : v instanceof Error ? "an exception" : `${typeof v} ${String(v)}`.slice(0, 60));

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Runs every check, one after another, and never throws because of what the store does. It sets no time limit: a
 * store that never answers keeps it waiting. Nor can it see whether your store keeps the nonces you issued for acts apart
 * from those you issued for something else: only the first may ever be live.
 */
export async function checkStore(store: CommitStore, helpers: StoreHelpers = {}): Promise<StoreReport> {
  if (typeof store !== "object" || store === null || typeof store.commit !== "function" || typeof store.nonceIsLive !== "function") {
    throw new AscriptionError("config.store", "a store has commit and nonceIsLive");
  }
  const { addNonce, setTime } = readSettings(helpers, "checkStore", ["addNonce", "setTime"], "input.options", "input.options") as StoreHelpers;
  for (const helper of [addNonce, setTime]) {
    if (helper !== undefined && typeof helper !== "function") throw new AscriptionError("input.options", "addNonce and setTime are functions");
  }

  const run = `SYNTHETIC-${random128().slice(0, 16)}-`;
  const base = Math.floor(Date.now() / 1000);
  type Key = CommitRequest["replayKey"];
  /** The suite's `[a | b | c]`: the provider and the type are `p` and `t`. */
  const k = (a: string, b: string, c: string): Key => [a, "p", "t", b, c];

  const ask = async (key: Key, nonce?: string, keepUntil = base + 3600): Promise<unknown> => {
    const [recipient, ...rest] = key;
    // Only the first string carries `run`: enough to keep runs apart, and it leaves a `jti` its full 128 bytes.
    return store.commit(withoutPrototype<CommitRequest>({ replayKey: [run + recipient, ...rest], keepUntil, ...(nonce === undefined ? {} : { nonce: run + nonce }) }));
  };
  const commit = async (want: "committed" | "present", key: Key, nonce?: string, keepUntil?: number): Promise<void> => {
    const got = await ask(key, nonce, keepUntil);
    if (got !== want) throw new Fault(`commit of ${shown(key.join(" | "))}: expected "${want}", got ${shown(got)}`);
  };
  const live = async (want: boolean, nonce: string): Promise<void> => {
    const got: unknown = await store.nonceIsLive(run + nonce);
    if (got !== want) throw new Fault(`nonceIsLive: expected ${want}, got ${shown(got)}`);
  };
  const together = async (keyOf: (k: number) => Key, nonce?: string): Promise<void> => {
    const answers = await Promise.all(Array.from({ length: TOGETHER }, (_, k) => ask(keyOf(k), nonce).catch(() => "an exception")));
    const count = (a: string): number => answers.filter((x) => x === a).length;
    if (count("committed") !== 1 || count("present") !== TOGETHER - 1) {
      throw new Fault(`${TOGETHER} commits at once: expected 1 "committed" and ${TOGETHER - 1} "present", got ${count("committed")} and ${count("present")}`);
    }
  };

  const J = "j".repeat(127);
  const I = "i".repeat(300);
  const checks: ReadonlyArray<readonly [id: string, needs: ReadonlyArray<unknown>, body: () => Promise<void>]> = [
    ["store.new-key", [], () => commit("committed", k("1", "i", "j"))],
    ["store.same-key", [], async () => {
      await commit("committed", k("2", "i", "j"));
      await commit("present", k("2", "i", "j"));
    }],
    ["store.each-part-counts", [], async () => {
      for (const key of [k("4", "i", "j"), k("4x", "i", "j"), ["4", "px", "t", "i", "j"], ["4", "p", "tx", "i", "j"], k("4", "ix", "j"), k("4", "i", "jx")] as Key[]) await commit("committed", key);
    }],
    ["store.parts-not-joined", [], async () => {
      for (const [n, s] of SEPARATORS.entries()) {
        // Joined with `s`, the two keys of a pair are one string. One pair for each place where two parts meet.
        const at = (pair: number): string => `5.${n}.${pair}.a`;
        const pairs: Key[] = [
          [`${at(1)}${s}b`, "c", "d", "e", "f"], [at(1), `b${s}c`, "d", "e", "f"],
          [at(2), `b${s}c`, "d", "e", "f"], [at(2), "b", `c${s}d`, "e", "f"],
          [at(3), "b", `c${s}d`, "e", "f"], [at(3), "b", "c", `d${s}e`, "f"],
          [at(4), "b", "c", `d${s}e`, "f"], [at(4), "b", "c", "d", `e${s}f`],
        ];
        for (const key of pairs) await commit("committed", key);
      }
    }],
    ["store.exact-strings", [], async () => {
      for (const j of ["Aa", "aa", "\u00e9", "e\u0301", "s", "s "]) await commit("committed", k("6", "i", j));
    }],
    ["store.long-strings", [], async () => {
      await commit("committed", k("7", "i", `${J}0`));
      await commit("committed", k("7", "i", `${J}1`));
      await commit("present", k("7", "i", `${J}0`));
      await commit("committed", k("7", `${I}0`, "j"));
      await commit("committed", k("7", `${I}1`, "j"));
    }],
    ["store.any-jti", [], async () => {
      for (const j of ["a\u0000b", "\u{1F600}".repeat(32)]) {
        await commit("committed", k("8", "i", j));
        await commit("present", k("8", "i", j));
      }
    }],
    ["store.at-once", [], () => together(() => k("9", "i", "j"))],
    ["store.nonce-unknown", [], async () => {
      await live(false, "10.n");
      await commit("present", k("10", "i", "j"), "10.n");
      await commit("committed", k("10", "i", "j"));
    }],
    ["store.nonce-consumed", [addNonce], async () => {
      await addNonce!(`${run}11.n`);
      await live(true, "11.n");
      await commit("committed", k("11.a", "i", "j"), "11.n");
      await live(false, "11.n");
      await commit("present", k("11.b", "i", "j"), "11.n");
      await commit("committed", k("11.b", "i", "j"));
    }],
    ["store.replay-leaves-nonce", [addNonce], async () => {
      await commit("committed", k("12", "i", "j"));
      await addNonce!(`${run}12.n`);
      await commit("present", k("12", "i", "j"), "12.n");
      await live(true, "12.n");
    }],
    ["store.nonce-at-once", [addNonce], async () => {
      await addNonce!(`${run}13.n`);
      await together((n) => k(`13.${n}`, "i", "j"), "13.n");
    }],
    ["store.kept-until", [setTime], async () => {
      try {
        await commit("committed", k("14", "i", "j"), undefined, base + 100);
        await setTime!(base + 99);
        await commit("present", k("14", "i", "j"), undefined, base + 100);
      } finally {
        await setTime!(base);
      }
    }],
  ];

  const out: StoreCheck[] = [];
  let clock = "";
  try {
    if (setTime !== undefined) await setTime(base);
  } catch {
    clock = "setTime failed";
  }
  for (const [id, needs, body] of checks) {
    if (needs.includes(undefined)) {
      out.push({ id, outcome: "skipped", detail: `needs ${id === "store.kept-until" ? "setTime" : "addNonce"}` });
      continue;
    }
    try {
      if (clock !== "" && id === "store.kept-until") throw new Fault(clock);
      await body();
      out.push({ id, outcome: "pass", detail: "" });
    } catch (e) {
      out.push({ id, outcome: "fail", detail: e instanceof Fault ? e.message : "the store or a helper threw" });
    }
  }
  return { checks: out, limits: STORE_LIMITS };
}
