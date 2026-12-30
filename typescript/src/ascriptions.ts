// N19: which provider an ascription domain uses, as the relying party has pinned it.
//
// The specification lets the domain's own file or an ascription pin say it. This SDK has the pin only (rule W5): it
// reads no file, fetches none, and takes none from the caller.

import { AscriptionError, readSettings } from "./errors.ts";
import { isDomainName } from "./host.ts";

/** One provider that an ascription domain uses, with the identity type. */
export interface AscriptionPair {
  /** The provider's domain, without `https://`. Required, also where it is the ascription domain itself. */
  readonly provider: string;
  /** The identity type: `TYPE_AAUTH`. Another name is no error and matches no act. */
  readonly type: string;
}

/** The ascription pins of a relying party. Made by `pinnedAscriptions` only. */
export interface PinnedAscriptions {
  readonly kind: "pinned-ascriptions";
}

/** The pairs pinned for each ascription domain. A domain that is not in it has no pin. */
export type AscriptionPins = ReadonlyMap<string, readonly AscriptionPair[]>;

const PINS = new WeakMap<object, AscriptionPins>();

/** The pins behind a value that `pinnedAscriptions` made, or undefined for anything else. */
export function pinsOf(ascriptions: unknown): AscriptionPins | undefined {
  return typeof ascriptions === "object" && ascriptions !== null ? PINS.get(ascriptions) : undefined;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * Pins which providers each ascription domain uses: `{ "firm.example": [{ provider: "operator.example", type: TYPE_AAUTH }] }`.
 *
 * A pin is exclusive: for its domain only these pairs pass, and an empty list accepts no provider. A domain with no pin
 * is not accepted at all, since nothing is fetched. It is independent of `pinnedKeys`: a provider's keys say nothing
 * about the domains that use it, and this pin gives no key. A self-hosted agent's domain is written in both.
 *
 * A relying party that holds a pin never sees a provider or a type leave the domain's own file (section 6; K4). It
 * must change the pin itself.
 */
export function pinnedAscriptions(pins: Readonly<Record<string, readonly AscriptionPair[]>>): PinnedAscriptions {
  const ascriptions: PinnedAscriptions = Object.freeze({ kind: "pinned-ascriptions" });
  PINS.set(ascriptions, readPins(pins));
  return ascriptions;
}

/** The pins themselves, for the check and its tests. */
export function readPins(pins: unknown): AscriptionPins {
  const no = (why: string): never => {
    throw new AscriptionError("config.ascriptions", `pinned ascriptions: ${why}`);
  };
  if (typeof pins !== "object" || pins === null || Array.isArray(pins)) return no("not an object of lists by domain");
  // G8: a Map, a class instance or an object with an inherited or hidden domain would lose a pin in silence.
  const proto: unknown = Object.getPrototypeOf(pins);
  if ((proto !== Object.prototype && proto !== null) || Reflect.ownKeys(pins).length !== Object.keys(pins).length) {
    return no("not a plain object of lists by domain");
  }
  const table = new Map<string, readonly AscriptionPair[]>();
  for (const [domain, given] of Object.entries(pins) as Array<[string, unknown]>) {
    if (!isDomainName(domain)) return no(`${JSON.stringify(domain)} is not a domain name as A.3 writes one`);
    if (!Array.isArray(given)) return no(`${domain}: not a list`);
    table.set(domain, Array.from(given as unknown[], (entry, i) => {
      const { provider, type } = readSettings(entry, `pinned ascriptions, ${domain}: entry ${i}`, ["provider", "type"], "config.ascriptions", "config.ascriptions");
      // No default: "an entry without `provider` names the domain itself" is the file's rule, not a pin's (W3).
      if (!isDomainName(provider)) return no(`${domain}: entry ${i} has no provider that is a domain name`);
      if (typeof type !== "string") return no(`${domain}: entry ${i} has no type`);
      return Object.freeze({ provider, type });
    }));
  }
  return table;
}
