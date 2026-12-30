// T11: the faulty stores of the conformance suite's `store-checks.json`, as changes to a correct one-process store.
// TEST ONLY: every store here but the first is wrong on purpose.

import type { OneProcessMemoryStore } from "../../src/store.ts";
import type { checkStore, StoreReport } from "../../src/testing.ts";

type Key = readonly string[];
interface Request { readonly replayKey: Key; readonly keepUntil: number; readonly nonce?: string }

/** A correct store with the seams at which the faulty ones differ. Written apart from `OneProcessMemoryStore`. */
class Plain {
  readonly keys = new Map<string, number>();
  readonly nonces = new Set<string>();
  time = 0;
  name(key: Key): string { return JSON.stringify(key); }
  forgetAt(keepUntil: number): number { return keepUntil + 1; }
  has(name: string): boolean {
    const until = this.keys.get(name);
    return until !== undefined && this.time < this.forgetAt(until);
  }
  nonceIsLive(nonce: string): boolean { return this.nonces.has(nonce); }
  commit(r: Request): unknown {
    const name = this.name(r.replayKey);
    if (this.has(name) || (r.nonce !== undefined && !this.nonces.has(r.nonce))) return "present";
    this.keys.set(name, r.keepUntil);
    if (r.nonce !== undefined) this.nonces.delete(r.nonce);
    return "committed";
  }
}

const FAULTY: Record<string, () => Plain> = {
  "joins-with-a-colon": () => new (class extends Plain { override name(k: Key) { return k.join(":"); } })(),
  "ignores-the-provider": () => new (class extends Plain { override name([r, , t, i, j]: Key) { return JSON.stringify([r, t, i, j]); } })(),
  "ignores-the-type": () => new (class extends Plain { override name([r, p, , i, j]: Key) { return JSON.stringify([r, p, i, j]); } })(),
  "joins-the-last-two-with-a-colon": () => new (class extends Plain { override name([r, p, t, i, j]: Key) { return JSON.stringify([r, p, t, `${i}:${j}`]); } })(),
  lowercases: () => new (class extends Plain { override name(k: Key) { return JSON.stringify(k.map((s) => s.toLowerCase())); } })(),
  "keeps-64-characters": () => new (class extends Plain { override name(k: Key) { return JSON.stringify(k.map((s) => s.slice(0, 64))); } })(),
  "reads-then-writes": () => new (class extends Plain {
    override async commit(r: Request): Promise<unknown> {
      const name = this.name(r.replayKey);
      const refused = this.has(name) || (r.nonce !== undefined && !this.nonces.has(r.nonce));
      await new Promise((done) => setTimeout(done, 1)); // every commit started together has read by now
      if (refused) return "present";
      this.keys.set(name, r.keepUntil);
      if (r.nonce !== undefined) this.nonces.delete(r.nonce);
      return "committed";
    }
  })(),
  "records-before-the-nonce": () => new (class extends Plain {
    override commit(r: Request): unknown {
      const name = this.name(r.replayKey);
      if (this.has(name)) return "present";
      this.keys.set(name, r.keepUntil);
      return r.nonce !== undefined && !this.nonces.delete(r.nonce) ? "present" : "committed";
    }
  })(),
  "replay-consumes-the-nonce": () => new (class extends Plain {
    override commit(r: Request): unknown {
      if (r.nonce !== undefined && !this.nonces.delete(r.nonce)) return "present";
      const name = this.name(r.replayKey);
      if (this.has(name)) return "present";
      this.keys.set(name, r.keepUntil);
      return "committed";
    }
  })(),
  "forgets-early": () => new (class extends Plain { override forgetAt(k: number) { return k - 50; } })(),
  "answers-true-and-false": () => new (class extends Plain { override commit(r: Request) { return super.commit(r) === "committed"; } })(),
};

export async function runStores(Memory: typeof OneProcessMemoryStore, check: typeof checkStore): Promise<Record<string, { failed: string[]; skipped: string[] }>> {
  const summary = ({ checks }: StoreReport) => ({ failed: checks.filter((c) => c.outcome === "fail").map((c) => c.id), skipped: checks.filter((c) => c.outcome === "skipped").map((c) => c.id) });
  const memory = () => {
    let time = 0;
    const store = new Memory({ now: () => time });
    return { store, helpers: { addNonce: (n: string) => store.addNonce(n), setTime: (t: number) => void (time = t) } };
  };
  const good = memory();
  const out: Record<string, { failed: string[]; skipped: string[] }> = {
    good: summary(await check(good.store, good.helpers)),
    "good-without-helpers": summary(await check(memory().store)),
  };
  for (const [id, make] of Object.entries(FAULTY)) {
    const store = make();
    out[id] = summary(await check(store as never, { addNonce: (n) => void store.nonces.add(n), setTime: (t) => void (store.time = t) }));
  }
  return out;
}
