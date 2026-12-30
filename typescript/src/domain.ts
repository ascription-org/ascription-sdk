// The side of an ascription domain's holder: writing the domain's file. A separate entry point, `@ascription/sdk/domain`
// (G6): a firm whose agent runs on a rented platform holds no provider key and needs no provider code.

import { AscriptionError, readSettings } from "./errors.ts";
import { isDomainName } from "./host.ts";
import { TYPE_AAUTH } from "./names.ts";

export interface AscriptionFileEntry {
  /** The identity type: `TYPE_AAUTH`, the one there is. */
  readonly type: string;
  /** The provider's domain, without `https://`. Left out, the entry names the ascription domain itself. */
  readonly provider?: string;
}

export interface MakeAscriptionFileInput {
  /** The ascription domain, without `https://`. */
  readonly domain: string;
  /** The providers this domain uses. Any one that matches is enough; an empty list accepts none. */
  readonly types: readonly AscriptionFileEntry[];
}

export interface AscriptionFile {
  /** To serve at `https://<domain>/.well-known/ascription.json`. */
  readonly file: string;
}

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * The text an ascription domain publishes (N19). It writes no file and opens no connection.
 *
 * The file is unsigned and as critical as a key file (section 6): whoever can change it, or serve another in its place,
 * decides which providers' agents may speak in the domain's name. It names providers, never single agents, so the
 * domain trusts each of them completely. This SDK does not read the file: a relying party pins what it says.
 */
export function makeAscriptionFile(options: MakeAscriptionFileInput): AscriptionFile {
  const input = readSettings(options, "makeAscriptionFile", ["domain", "types"], "input.options", "input.options");
  const { domain } = input;
  if (!isDomainName(domain)) throw new AscriptionError("input.domain", "domain must be a domain name such as firm.example, with nothing before or after it");
  if (!Array.isArray(input["types"])) throw new AscriptionError("input.types", "types must be an array");
  const types = Array.from(input["types"] as unknown[], (given, i) => {
    const entry = readSettings(given, `types, entry ${i}`, ["type", "provider"], "input.types", "input.types");
    if (entry["type"] !== TYPE_AAUTH) throw new AscriptionError("input.types", `types, entry ${i}: its type is not one of A.5`);
    if (!("provider" in entry)) return { type: TYPE_AAUTH };
    if (!isDomainName(entry["provider"])) throw new AscriptionError("input.types", `types, entry ${i}: its provider is not a domain name`);
    return { type: TYPE_AAUTH, provider: entry["provider"] };
  });
  return { file: JSON.stringify({ domain, types }) };
}
