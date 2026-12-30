// Unpadded base64url (RFC 7515 section 2), strict on input: no character outside the alphabet, no padding, and
// no non-zero unused bits. A.2: "A base64url value is the one unpadded encoding of its bytes", so `QR` for `QQ` is
// not one. This is the only decoder in the package.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const VALID = /^[A-Za-z0-9_-]*$/;
const VALUE = new Map([...ALPHABET].map((c, i) => [c, i]));

export function isBase64url(s: string): boolean {
  if (!VALID.test(s) || s.length % 4 === 1) return false;
  // A.2: the last character of a partial group carries unused bits (4 after one byte, 2 after two); all zero.
  const partial = s.length % 4;
  if (partial === 0) return true;
  const last = VALUE.get(s[s.length - 1]!)!;
  return (last & (partial === 2 ? 0b1111 : 0b11)) === 0;
}

/** A.2: a string that is the one unpadded spelling of 32 bytes: 43 characters, the form of every digest here. */
export function isDigest(v: unknown): v is string {
  return typeof v === "string" && v.length === 43 && isBase64url(v);
}

export function decodeBase64url(s: string): Uint8Array | null {
  if (!isBase64url(s)) return null;
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let bits = 0;
  let held = 0;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    held = ((held << 6) | VALUE.get(s[i]!)!) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (held >> bits) & 0xff;
    }
  }
  return out;
}

export function encodeBase64url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const left = bytes.length - i;
    const group = (bytes[i]! << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += ALPHABET[group >> 18]! + ALPHABET[(group >> 12) & 63]!;
    if (left > 1) out += ALPHABET[(group >> 6) & 63]!;
    if (left > 2) out += ALPHABET[group & 63]!;
  }
  return out;
}

/** The unpadded base64url SHA-256 of `bytes`: the form of every digest in the specification. */
export async function sha256Base64url(bytes: Uint8Array): Promise<string> {
  return encodeBase64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes))));
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Decodes UTF-8, refusing ill-formed input. A byte order mark is kept, so a JSON reader will refuse it. */
export function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}
