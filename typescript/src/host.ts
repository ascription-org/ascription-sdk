// Domain names (A.3, N17, N19). A name is judged as the string it is: no URL parser, and nothing is normalised (V8).

const LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const LETTER_FIRST = /^[a-z]/;
const MAX_LABEL = 63;
const MAX_HOST = 253;

/**
 * A.3's form for the host of `iss`, which N17 gives an ascription domain too: two or more dot-separated labels of
 * lowercase `a-z`, `0-9` and `-`, each of 1 to 63 characters, no label starting or ending with `-`, the last label
 * starting with a letter, the host at most 253 characters.
 */
export function isDomainName(host: unknown): host is string {
  if (typeof host !== "string" || host.length > MAX_HOST) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((label) => label.length <= MAX_LABEL && LABEL.test(label))) return false;
  return LETTER_FIRST.test(labels[labels.length - 1]!);
}

const NEVER_FETCHED: ReadonlySet<string> = new Set(["invalid", "test", "localhost"]);

/** N19: whether nothing may be fetched from this host, whoever names it. The name is usable only where a pin stands for the fetch. */
export function isNeverFetched(host: string): boolean {
  return NEVER_FETCHED.has(host.slice(host.lastIndexOf(".") + 1));
}
