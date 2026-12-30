import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeBase64url, encodeBase64url, isBase64url } from "../src/base64url.ts";
import { parseCompactJws } from "../src/jws.ts";
import { b64u, b64uJson } from "../tools/synthetic.ts";

const H = b64uJson({ alg: "Ed25519", typ: "ascription-act+jwt" });
const P = b64uJson({ iss: "aauth:SYNTHETIC@operator.example" });
const S = b64u(new Uint8Array(64));

test("base64url: alphabet and length", () => {
  assert.ok(isBase64url("AQID"));
  assert.ok(isBase64url(""));
  for (const bad of ["AQI=", "AQ+D", "AQ/D", "AQ D", "A", "AQID\n"]) assert.equal(decodeBase64url(bad), null, bad);
});

test("SP1: non-zero unused bits are refused, for every last character", () => {
  // Every two- and three-character group: accepted exactly when Node's encoder would have written it.
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let accepted = 0;
  for (const prefix of ["Q", "QU"]) {
    for (const c of alphabet) {
      const s = prefix + c;
      const canonical = Buffer.from(s, "base64url").toString("base64url") === s;
      assert.equal(decodeBase64url(s) !== null, canonical, s);
      if (canonical) accepted++;
    }
  }
  assert.equal(accepted, 4 + 16);
  assert.equal(decodeBase64url("QR"), null);
  assert.equal(parseCompactJws(`${H}.${P}.${S.slice(0, -1)}B`).ok, false);
});

test("base64url: agrees with Node's encoder and decoder at every length", () => {
  for (let n = 0; n < 100; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 151 + n * 37) & 0xff);
    const text = Buffer.from(bytes).toString("base64url");
    assert.equal(encodeBase64url(bytes), text);
    assert.deepEqual(decodeBase64url(text), bytes);
  }
});

test("parses a compact JWS and keeps the signing input as received", () => {
  const r = parseCompactJws(`${H}.${P}.${S}`);
  assert.ok(r.ok);
  assert.equal(new TextDecoder().decode(r.jws.signingInput), `${H}.${P}`);
  assert.equal(r.jws.header.get("alg"), "Ed25519");
  assert.equal(r.jws.signature.length, 64);
});

const cases: Array<[string, string]> = [
  ["two segments", `${H}.${P}`],
  ["four segments", `${H}.${P}.${S}.${S}`],
  ["padded header", `${H}=.${P}.${S}`],
  ["standard-alphabet character", `${H}.${P}.${S.slice(0, -1)}+`],
  ["whitespace", `${H}.${P}.${S} `],
  ["empty header", `.${P}.${S}`],
  ["header is not JSON", `${b64u(new TextEncoder().encode("{"))}.${P}.${S}`],
  ["header is an array", `${b64uJson([])}.${P}.${S}`],
  ["payload is a string", `${H}.${b64uJson("x")}.${S}`],
  ["duplicate name in the header", `${b64u(new TextEncoder().encode('{"alg":"none","alg":"Ed25519"}'))}.${P}.${S}`],
  ["duplicate name in the payload", `${H}.${b64u(new TextEncoder().encode('{"aud":"a","aud":"b"}'))}.${S}`],
  ["ill-formed UTF-8", `${H}.${b64u(new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]))}.${S}`],
];
for (const [name, text] of cases) {
  test(`refuses: ${name}`, () => {
    assert.equal(parseCompactJws(text).ok, false);
  });
}
