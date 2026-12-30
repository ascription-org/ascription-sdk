// Step 7: the replay-and-nonce store.
//
// The specification asks for ONE store shared by every instance that accepts for the same recipient, and for
// the check-and-set of the replay key and the consumption of the nonce to be one atomic step. `CommitStore` is
// that contract. `OneProcessMemoryStore` below satisfies it for a single process only; it is a reference, not a
// deployment.

import { encodeBase64url } from "./base64url.ts";
import { AscriptionError, readSettings } from "./errors.ts";

/**
 * What the check hands to `commit`: an object without a prototype, so it has no `hasOwnProperty` and `String(request)`
 * throws. It has no `nonce` member when none is required.
 */
export interface CommitRequest {
  /**
   * Five strings, unjoined: the recipient identifier (never a group identifier), the provider's domain, the identity
   * type, the act's `iss` and its `jti`. Two keys are the same only if all five are equal, exactly.
   */
  readonly replayKey: readonly [recipient: string, provider: string, type: string, iss: string, jti: string];
  /** Whole seconds since the epoch: the act's `exp` plus the skew, rounded up. The key is kept until then. */
  readonly keepUntil: number;
  /** The required nonce to consume, if the relying party requires one. */
  readonly nonce?: string;
}

/** `present`: the replay key is there, or the nonce is not live. Any other answer is a failed store. */
export type CommitAnswer = "committed" | "present";

export interface CommitStore {
  /**
   * Step 5, read only: true if this relying party issued the nonce **for acts** and has not consumed it. The check hands
   * over the value alone, so keep nonces that you issue for anything else, such as a login, apart: they are never live here.
   */
  nonceIsLive(nonce: string): boolean | Promise<boolean>;
  /**
   * Step 7, atomic: if the replay key is absent and the nonce (when given) is live, record the key, consume
   * the nonce and answer `committed`. Otherwise change nothing and answer `present`.
   */
  commit(request: CommitRequest): CommitAnswer | Promise<CommitAnswer>;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * ONE PROCESS ONLY. Two instances of a service that each hold a `OneProcessMemoryStore` accept the same act twice, and a
 * restart forgets every act seen. Use it for tests, examples and a service that is one process; anything else
 * needs one store shared by every instance (step 7).
 */
export class OneProcessMemoryStore implements CommitStore {
  readonly #replay = new Map<string, number>();
  readonly #liveNonces = new Set<string>();
  readonly #now: () => number;

  /** `now` is the store's clock, in seconds; give it the verifier's, if that one is not the system's. */
  constructor(options: { readonly now?: () => number } = {}) {
    const settings = readSettings(options, "OneProcessMemoryStore", ["now"], "config.options", "config.options");
    if ("now" in settings && typeof settings["now"] !== "function") throw new AscriptionError("config.options", "now must be a function");
    this.#now = (settings["now"] as (() => number) | undefined) ?? (() => Math.floor(Date.now() / 1000));
  }

  /** For this SDK's own tests. Counts every state change, so that tests can show that nothing is written before step 7. */
  writes = 0;

  /** Makes live a nonce that you chose, issued for acts and for nothing else. It should be impossible to guess. */
  addNonce(nonce: string): void {
    if (typeof nonce !== "string") throw new AscriptionError("input.nonce", "nonce must be a string");
    this.#liveNonces.add(nonce);
    this.writes++;
  }

  /** Makes a new nonce from 128 random bits, live, and returns it: send it to the agent that will act. For acts only. */
  issueNonce(): string {
    const nonce = encodeBase64url(crypto.getRandomValues(new Uint8Array(16)));
    this.addNonce(nonce);
    return nonce;
  }

  nonceIsLive(nonce: string): boolean {
    return this.#liveNonces.has(nonce);
  }

  commit(request: CommitRequest): CommitAnswer {
    const now = this.#now();
    for (const [key, until] of this.#replay) {
      if (until < now) this.#replay.delete(key);
    }
    const key = JSON.stringify(request.replayKey);
    if (this.#replay.has(key)) return "present";
    if (request.nonce !== undefined && !this.#liveNonces.has(request.nonce)) return "present";
    this.#replay.set(key, request.keepUntil);
    if (request.nonce !== undefined) this.#liveNonces.delete(request.nonce);
    this.writes++;
    return "committed";
  }

  /** For this SDK's own tests. */
  get replayKeyCount(): number {
    return this.#replay.size;
  }
}
