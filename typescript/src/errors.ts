/**
 * Wrong use of the SDK: bad configuration, a bad key, or bad input to `createAct` or `issueAgentToken`.
 * A bad bundle is never an error: `verify` answers it with an invalid result.
 *
 * The codes are the list `suite/codes.json` of the conformance suite (rule R7).
 */
export type AscriptionErrorCode =
  | "config.options"
  | "config.recipient"
  | "config.keys"
  | "config.ascriptions"
  | "config.store"
  | "config.policy"
  | "config.evaluators"
  | "config.alg-not-implemented"
  | "input.options"
  | "input.clock"
  | "input.jwks-uri"
  | "input.keys"
  | "input.bundle"
  | "input.too-large"
  | "input.aud"
  | "input.claims"
  | "input.reserved-claim"
  | "input.proofs"
  | "input.nonce"
  | "input.thread"
  | "input.in-reply-to"
  | "input.lifetime"
  | "input.issuer"
  | "input.kid"
  | "input.agent-id"
  | "input.agent-key"
  | "input.ascription-domain"
  | "input.domain"
  | "input.types"
  | "signer.key"
  | "signer.alg"
  | "signer.not-token-key"
  | "signer.alg-unavailable"
  | "signer.failed"
  | "signer.signature"
  | "token.malformed"
  | "token.expired";

export class AscriptionError extends Error {
  override readonly name = "AscriptionError";
  readonly code: AscriptionErrorCode;
  constructor(code: AscriptionErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.code = code;
  }
}

/**
 * G8: the settings of an options object, each read once into a plain object that nobody else holds.
 *
 * How the caller's object carries a setting makes no difference: its own member, one it inherits, a getter of its
 * class. A name that is not in `names` is refused wherever it is found, so nothing the caller wrote is ignored. What
 * is checked is then what is used, even if a getter would answer otherwise the next time. A setting that is a
 * function keeps the object as its `this`.
 */
export function readSettings(value: unknown, what: string, names: readonly string[], wrongType: AscriptionErrorCode, unknown: AscriptionErrorCode): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new AscriptionError(wrongType, `${what} must be an object`);
  for (let o: object | null = value; o !== null && !isRootPrototype(o, value); o = Object.getPrototypeOf(o) as object | null) {
    for (const name of Object.getOwnPropertyNames(o)) {
      if (names.includes(name) || (name === "constructor" && o !== value)) continue;
      throw new AscriptionError(unknown, `${what} has no member ${JSON.stringify(name)}`);
    }
  }
  const settings = readMembers(value, names, (name) => {
    throw new AscriptionError(unknown, `${what} answers for ${JSON.stringify(name)} but does not have it as a member`);
  });
  for (const [name, setting] of Object.entries(settings)) {
    if (typeof setting === "function") settings[name] = setting.bind(value) as unknown;
  }
  return settings;
}

/**
 * The members of `value` that are in `names`, each read once: its own and those of its classes, never one of the
 * root prototype, which every object in the program would seem to have. The answer has no prototype, so a member
 * that is absent here stays absent at every later read. A Proxy that gives a value for a member it does not list is
 * reported to `unlisted`, not ignored.
 */
export function readMembers(value: object, names: readonly string[], unlisted: (name: string) => never): Record<string, unknown> {
  const members = withoutPrototype<Record<string, unknown>>({});
  for (const name of names) {
    let o: object | null = value;
    while (o !== null && !isRootPrototype(o, value) && !Object.hasOwn(o, name)) o = Object.getPrototypeOf(o) as object | null;
    if (o !== null && !isRootPrototype(o, value)) members[name] = (value as Record<string, unknown>)[name];
    else if ((o === null || !(name in o)) && (value as Record<string, unknown>)[name] !== undefined) unlisted(name);
  }
  return members;
}

/** The same members on an object without a prototype: nothing can be read from it that was not put there. */
export function withoutPrototype<T extends object>(members: T): T {
  return Object.assign(Object.create(null) as T, members);
}

/** `Object.prototype`, of this realm or of another (a frame, a test runner's context). */
function isRootPrototype(o: object, value: object): boolean {
  return o === Object.prototype || (o !== value && Object.getPrototypeOf(o) === null && Object.hasOwn(o, "isPrototypeOf"));
}

/** C10: the one reading of the clock given as `now`, or of the system's, rounded down. */
export function readClock(now: unknown): number {
  if (now === undefined) return Math.floor(Date.now() / 1000);
  if (typeof now !== "function") throw new AscriptionError("input.options", "now must be a function");
  let reading: unknown;
  try {
    reading = (now as () => unknown)();
  } catch (cause) {
    throw new AscriptionError("input.clock", "the clock failed", { cause });
  }
  if (!Number.isSafeInteger(reading)) throw new AscriptionError("input.clock", "the clock did not give whole seconds");
  return reading as number;
}
