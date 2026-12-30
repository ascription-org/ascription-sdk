// Removed-check controls. For each check this SDK adds to the copied verifier, or adds of its own, the check is
// taken out of a scratch copy and the named test file must then fail. A control that still passes means that no
// test notices the check. Nothing here changes the repository; the scratch copy is under results/, which is ignored.
//
//   node tools/controls.ts [name part]

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { suiteDir } from "./run_vectors.ts";

type Control = readonly [name: string, file: string, from: string, to: string, test: string];

const CONTROLS: readonly Control[] = [
  // Departures from the copy
  ["A.2 unused bits", "base64url.ts", "return (last & (partial === 2 ? 0b1111 : 0b11)) === 0;", "return last >= 0;", "jws"],
  ["N16 group host", "verify.ts", "slash < 0 || !isProviderIdentifier(id.slice(0, slash))", "slash < 0", "verify"],
  ["N16 group path characters", "verify.ts", "GROUP_PATH.test(path) &&", "path.length > 1 &&", "verify"],
  ["N16 dot segments", "verify.ts", '&& !path.split("/").some((segment) => segment === "." || segment === "..")', "", "verify"],
  ["A.3 token nbf too early", "verify.ts", 'typeof nbf === "number" && nbf <= now + skew', 'typeof nbf === "number"', "vectors"],
  ["A.3 token nbf type", "verify.ts", 'typeof nbf === "number" && nbf <= now + skew', "Number(nbf) <= now + skew", "vectors"],
  ["R5 token crit is step 1", "verify.ts", 'token.header.has("crit") || ', "", "vectors"],
  ["R5 token b64 is step 1", "verify.ts", ' || token.header.has("b64")', "", "vectors"],
  ["A.2 b64", "header.ts", 'if (header.has("b64")) return { ok: false, why: "b64 is present" };', "", "vectors"],
  ["A.3 token aud", "verify.ts", "if (audiences !== undefined && !audiences.some((a) => ownIdentifiers.has(a))) return", "if (false) return", "vectors"],
  ["A.3 token aud, one entry is enough", "verify.ts", "!audiences.some((a) => ownIdentifiers.has(a))", "!audiences.every((a) => ownIdentifiers.has(a))", "vectors"],
  ["A.3 token aud type", "verify.ts", 'if (audiences === null) return invalid("step2.aud-type");', 'if (audiences === null) return invalid("step2.aud");', "vectors"],
  ["A.3 every entry of aud is a string", "verify.ts", 'Array.isArray(aud) && aud.every((a) => typeof a === "string")', "Array.isArray(aud)", "vectors"],
  ["K2 respelled member", "keys.ts", "if (respelled !== undefined) refuse(", "if (false) refuse(", "vectors"],
  ["K2 only a row's own members", "keys.ts", '["Ed25519", ["x"]]', '["Ed25519", ["x", "y"]]', "vectors"],
  ["K2 only a string is respelled", "keys.ts", 'typeof value === "string" && !isBase64url(value)', 'typeof value !== "string" || !isBase64url(value)', "vectors"],
  ["K2 only under a row's alg", "keys.ts", 'MEMBERS_READ.get(key.get("alg")) ?? []', '["x"]', "vectors"],
  ["E6 verifiedUnderKey must differ", "proofs.ts", 'if (compareWithActKey(facts.verifiedUnderKey, context.actKey) !== "differs") return false;', 'if (compareWithActKey(facts.verifiedUnderKey, context.actKey) === "same") return false;', "vectors"],
  ["E6 namedKey must be the same", "proofs.ts", 'compareWithActKey(facts.namedKey, context.actKey) === "same"', 'compareWithActKey(facts.namedKey, context.actKey) !== "differs"', "vectors"],
  ["E6 another type differs", "algorithms.ts", 'if (other.kty !== act.kty) return "differs";', 'if (other.kty !== act.kty) return "not-shown-to-differ";', "vectors"],
  ["E6 another parameter set differs", "algorithms.ts", 'if (other.set !== act.set) return "differs";', 'if (other.set !== act.set) return "not-shown-to-differ";', "vectors"],
  ["SP13 a set that is no string", "algorithms.ts", 'if (typeof other.set !== "string") return "not-shown-to-differ";', "", "vectors"],
  ["SP13 a kty that is no string", "algorithms.ts", 'if (typeof kty !== "string") return null;', "", "vectors"],
  ["E6 length", "algorithms.ts", " || theirs.length !== size || ours.length !== size", "", "vectors"],
  ["E6 an AKP key's set is its alg", "algorithms.ts", 'kty === "AKP" ? o["alg"] : o["crv"]', 'o["crv"]', "vectors"],
  ["E3 skew on the start", "proofs.ts", "facts.validFrom <= context.now + skew", "facts.validFrom <= context.now", "vectors"],
  ["E3 no skew on the end", "proofs.ts", "context.now < facts.validUntil", "context.now - skew < facts.validUntil", "vectors"],
  ["E3 validFrom finite", "proofs.ts", "Number.isFinite(facts.validFrom) &&", "", "verifier"],
  ["T15 the lines are those of the hash", "../tools/run_vectors.ts", 'if (all.length !== file.total || hash.digest("hex") !== file.sha256_of_all_lines) throw', "if (false) throw", "vectors"],
  ["R5 proofs claim is an array", "verify.ts", 'if (!Array.isArray(proofsClaim)) return invalid("step1.proofs-claim");', "if (!Array.isArray(proofsClaim)) return invalid(\"step6.claim-type\");", "vectors"],
  ["R5 proofs claim digests", "verify.ts", 'if (!isDigest(d)) return invalid("step1.proofs-claim");', 'if (typeof d !== "string") continue;', "vectors"],
  ["step 6 listed proofs, rewritten", "verify.ts", 'if (!present.has(d)) return invalid("step6.listed-proof-missing");', "void d;", "vectors"],
  ["V5 clock throws", "verify.ts", '  } catch {\n    return invalid("unavailable.clock");\n  }', "  } finally {\n  }", "verifier"],
  ["V5 clock in whole seconds", "verify.ts", "if (!Number.isSafeInteger(now)) return", "if (false) return", "verifier"],
  ["E5 any failure on a proof", "proofs.ts", "    if (failed) {", "    if (failed && recognised.length !== 1) {", "verifier"],
  ["K5 y < p", "algorithms.ts", "if (highest && low >= 0xed) return false;", "", "small_order"],
  ["K5 x = 0 with the sign bit", "algorithms.ts", "return !(signed && (isOne || isMinusOne));", "return true;", "small_order"],
  ["K5 A canonical", "algorithms.ts", 'if (!isCanonicalEncoding(a)) return { ok: false, why: "A is not canonically encoded" };', "", "small_order"],
  ["K5 A small order", "algorithms.ts", 'if (isSmallOrderPoint(a)) return { ok: false, why: "A is of small order" };', "", "small_order"],
  ["K5 A decodes", "algorithms.ts", 'if (!decodes(a)) return { ok: false, why: "A does not decode" };', "", "small_order"],
  ["K5 R canonical", "algorithms.ts", 'if (!isCanonicalEncoding(r)) return { ok: false, why: "R is not canonically encoded" };', "", "small_order"],
  ["K6 verify without ML-DSA", "verify.ts", "if (await canVerify(alg, deps.mlDsa)) usable.push(alg);", "usable.push(alg);", "verifier"],
  ["K6 create without ML-DSA", "signer.ts", "if (!(await canVerify(by.alg, mlDsa))) {", "if (false) {", "verifier"],
  ["V7 evaluator answers nonsense", "proofs.ts", 'if (typeof answer !== "object" || Array.isArray(answer)) throw new TypeError("not facts");', "", "verifier"],
  ["V7 facts are read once", "proofs.ts", "recognised.push(readFacts(answer));", "recognised.push(answer as ProofFacts);", "verifier"],
  ["E3 empty userId", "proofs.ts", ' || facts.userId === "") return false;', ") return false;", "verifier"],
  ["E3 validUntil finite", "proofs.ts", "!Number.isFinite(facts.validUntil) ||", 'typeof facts.validUntil !== "number" ||', "verifier"],
  ["E4 header alone decides", "proofs.ts", "return isObject(header) && (", "return isObject(header) && decodeBase64url(segments[1]!) !== null && (", "verifier"],
  ["evaluators see frozen data", "verify.ts", "actPayload: toReadOnly(act.payload)", "actPayload: ((x: unknown) => structuredClone(x))({ request: { action: \"x\" } })", "verifier"],
  ["store answer outside the contract", "verify.ts", 'if (committed !== "committed") return invalid("unavailable.store");', "", "verifier"],
  ["S2 keep-until rounded up", "verify.ts", "Math.ceil(exp + skew)", "exp + skew", "verifier"],
  ["R5 store failure is step 7", "verifier.ts", 'if (reason === "unavailable.store") return { valid: false, step: 7, reason };', "", "verifier"],
  ["R5 clock failure is step 1", "verifier.ts", 'if (reason === "unavailable.clock") return { valid: false, step: 1, reason };', "", "verifier"],
  // G8: a setting that could be dropped, by the way it is carried and by the place that reads it
  ["G8 inherited names are looked at", "errors.ts", "isRootPrototype(o, value); o = Object.getPrototypeOf(o) as object | null", "isRootPrototype(o, value); o = null", "settings"],
  ["G8 hidden names are looked at", "errors.ts", "of Object.getOwnPropertyNames(o)", "of Object.keys(o)", "settings"],
  ["G8 unknown names", "errors.ts", "throw new AscriptionError(unknown, `${what} has no member", "void (`${what} has no member", "settings"],
  ["G8 inherited settings are read", "errors.ts", "!Object.hasOwn(o, name)) o = Object.getPrototypeOf(o) as object | null;", "!Object.hasOwn(o, name)) o = null;", "settings"],
  ["G8 a method keeps this", "errors.ts", "setting.bind(value) as unknown", "setting", "settings"],
  ["G8 another realm's object", "errors.ts", ' || (o !== value && Object.getPrototypeOf(o) === null && Object.hasOwn(o, "isPrototypeOf"))', "", "settings"],
  // G8: a member of the root prototype is never a setting or a fact, where it is read and at every later read
  ["root: settings read", "errors.ts", "const settings = readMembers(value, names,", "const settings = ((v: object, n: readonly string[], ..._: unknown[]): Record<string, unknown> => Object.fromEntries(n.filter((k) => k in v).map((k) => [k, (v as Record<string, unknown>)[k]])))(value, names,", "root"],
  ["root: facts read", "proofs.ts", "const facts = readMembers(answer, FACTS, unlisted);", "const facts = Object.fromEntries(FACTS.map((k) => [k, (answer as Record<string, unknown>)[k]]));", "root"],
  ["root: a reported key read", "proofs.ts", "facts[name] = readMembers(key, KEY_MEMBERS, unlisted);", "facts[name] = Object.fromEntries(KEY_MEMBERS.map((k) => [k, (key as Record<string, unknown>)[k]]));", "root"],
  ["root: policy carried", "verifier.ts", "const out = withoutPrototype<Record<string, unknown>>({});", "const out: Record<string, unknown> = {};", "root"],
  ["root: recipient carried", "verifier.ts", "return withoutPrototype<RelyingParty>({", "return ({", "root"],
  ["root: dependencies carried", "verifier.ts", "const deps = withoutPrototype({", "const deps = ({", "root"],
  ["root: facts carried", "proofs.ts", "return facts as unknown as ProofFacts;", "return { ...facts } as unknown as ProofFacts;", "root"],
  ["root: commit request carried", "verify.ts", "withoutPrototype<CommitRequest>({", "({", "root"],
  ["root: checkStore's request carried", "testing.ts", "withoutPrototype<CommitRequest>({", "({", "root"],
  ["root: the helper removes it", "errors.ts", "Object.assign(Object.create(null) as T, members)", "({ ...members })", "root"],
  ["a Proxy's unlisted setting", "errors.ts", "throw new AscriptionError(unknown, `${what} answers for", "void (`${what} answers for", "root"],
  ["a Proxy's unlisted fact", "proofs.ts", "    throw new TypeError(`${name} is not a member`);", "    return undefined as never;", "root"],
  ["G8 read by createVerifier", "verifier.ts", 'const o = readSettings(options, "createVerifier"', 'const o = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(options, "createVerifier"', "settings"],
  ["G8 read by policy", "verifier.ts", 'const p = readSettings(value, "policy"', 'const p = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(value, "policy"', "settings"],
  ["G8 read by recipient", "verifier.ts", 'const r = readSettings(value, "recipient"', 'const r = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(value, "recipient"', "settings"],
  ["G8 read by the memory store", "store.ts", 'const settings = readSettings(options, "OneProcessMemoryStore"', 'const settings = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(options, "OneProcessMemoryStore"', "settings"],
  ["G8 read by createAct", "create.ts", 'const input = readSettings(given, "createAct"', 'const input = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(given, "createAct"', "settings"],
  ["G8 read by issueAgentToken", "provider.ts", 'const input = readSettings(options, "issueAgentToken"', 'const input = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(options, "issueAgentToken"', "settings"],
  ["G8 read by makeKeyFile", "provider.ts", 'const input = readSettings(options, "makeKeyFile"', 'const input = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(options, "makeKeyFile"', "settings"],
  ["G8 read by checkStore", "testing.ts", 'readSettings(helpers, "checkStore"', '((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(helpers, "checkStore"', "settings"],
  ["G8 pins are a plain object", "keys.ts", "(proto !== Object.prototype && proto !== null) || Reflect.ownKeys(pins).length !== Object.keys(pins).length", "false", "settings"],
  ["G8 hidden pinned issuer", "keys.ts", " || Reflect.ownKeys(pins).length !== Object.keys(pins).length", "", "settings"],
  ["G8 hidden member of data", "keys.ts", 'if (Object.getOwnPropertyNames(v).length !== Object.keys(v).length) return "a member that is not enumerable";', "", "settings"],
  ["G8 lists in data", "keys.ts", 'if (Object.getOwnPropertyNames(v).length !== v.length + 1) return "a list with a hole or a named member";', "", "settings"],
  ["G8 holes in settings", "verifier.ts", "Array.from(v as unknown[])", "v", "settings"],
  ["G8 holes in proofs", "attach.ts", "Array.isArray(given) ? Array.from(given as unknown[]) : given", "given", "settings"],
  ["G8 a CryptoKey's public JWK", "signer.ts", "const given = readJwk(publicJwk);", "const given = readJwk({ ...publicJwk });", "settings"],
  ["G8 claims written at once", "create.ts", "  const digests = await Promise.all(carried.map(proofDigest));", "  const digests = await Promise.all(carried.map(proofDigest));\n  written.splice(0, written.length, ...Object.entries(own).map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`));", "settings"],
  ["P5 policy given as nothing", "verifier.ts", "if (setting === undefined || setting === null) throw", "if (false) throw", "settings"],
  ["S1 memory store clock", "store.ts", 'if ("now" in settings && typeof settings["now"] !== "function") throw', "if (false) throw", "settings"],
  ["S1 addNonce type", "store.ts", 'if (typeof nonce !== "string") throw', "if (false) throw", "verifier"],
  ["S1 issueNonce makes it live", "store.ts", "    this.addNonce(nonce);\n    return nonce;", "    return nonce;", "verifier"],
  ["R5 nonce read outside the contract", "verify.ts", 'if (live !== true) return invalid("unavailable.store");', "", "verifier"],
  ["V9 a required nonce is a string", "verify.ts", 'if (typeof n !== "string") return invalid("step5.nonce-type");', 'if (typeof n !== "string") return invalid("step5.nonce-missing");', "vectors"],
  ["V9 a required nonce is there", "verify.ts", 'if (!act.payload.has(names.nonceClaim)) return invalid("step5.nonce-missing");', "", "vectors"],
  ["V9 a nonce that is not required is not read", "verify.ts", "if (policy.requireNonce === true) {", "if (policy.requireNonce === true || act.payload.has(names.nonceClaim)) {", "vectors"],
  ["V9 R that does not decode is the library's", "algorithms.ts", 'if (!isCanonicalEncoding(r)) return { ok: false, why: "R is not canonically encoded" };', 'if (!isCanonicalEncoding(r) || !decodes(r)) return { ok: false, why: "R is not canonically encoded" };', "vectors"],
  ["V9 nonce read after the signatures", "verify.ts", "  // ---- Step 2, with keys:", '  if (nonce !== undefined && (await deps.store.nonceIsLive(nonce)) === false) return invalid("step5.nonce");\n\n  // ---- Step 2, with keys:', "verifier"],
  // createVerifier
  ["P3 algorithm names", "verifier.ts", "if (!list.every(isImplementedAlg)) {", "if (false) {", "verifier"],
  ["policy lists", "verifier.ts", "if (!isStrings(list)) throw", "if (false) throw", "verifier"],
  ["algorithm lists copied", "verifier.ts", "const list = copyOf(p[name]);", "const list = p[name];", "settings"],
  ["V1 bytes only", "verifier.ts", "if (!(bundle instanceof Uint8Array)) {", "if (false) {", "verifier"],
  ["P4 agentId or origin", "verifier.ts", "if (agentId === undefined && origin === undefined) no(", "if (false) no(", "verifier"],
  ["P4 agentId form", "verifier.ts", 'if (typeof agentId !== "string" || !isDomainName(provider) || agentIdProblem(agentId, provider) !== null) {', "if (false) {", "verifier"],
  ["SP11 origin form", "verifier.ts", 'if (origin !== undefined && !isOrigin(origin)) no(', "if (false) no(", "verifier"],
  ["SP11 port 443", "verifier.ts", ' && m[1] !== "443"', "", "verifier"],
  ["SP11 highest port", "verifier.ts", "Number(m[1]) <= 65535 && ", "", "verifier"],
  ["P5 empty setting", "verifier.ts", "if (setting === undefined || setting === null) throw", "if (false) throw", "verifier"],
  ["P5 empty policy", "verifier.ts", 'readPolicy(Object.hasOwn(o, "policy") ? o["policy"] : {})', 'readPolicy(o["policy"] ?? {})', "verifier"],
  ["P4 groupIds type", "verifier.ts", "if (groupIds !== undefined && !isStrings(groupIds)) no(", "if (false) no(", "verifier"],
  ["policy numbers", "verifier.ts", 'if (typeof n !== "number" || !Number.isFinite(n) || n < 0) throw', "if (false) throw", "verifier"],
  ["policy requireNonce", "verifier.ts", 'if (typeof p["requireNonce"] !== "boolean") throw', "if (false) throw", "verifier"],
  ["K1 pinned keys only", "verifier.ts", "if (keys === undefined) throw", "if (false) throw", "verifier"],
  ["S1 a store is required", "verifier.ts", 'if (typeof store !== "object" || store === null || typeof store.commit !== "function" || typeof store.nonceIsLive !== "function") {', "if (false) {", "verifier"],
  ["evaluators are functions", "verifier.ts", '!evaluators.every((e) => typeof e === "function")', "false", "verifier"],
  ["K6 own ML-DSA only, verifier", "verifier.ts", "if (!isOwnMlDsa(mlDsa)) throw", "if (false) throw", "verifier"],
  ["K6 by identity", "algorithms.ts", "OWN_ML_DSA.has(mlDsa)", 'typeof (mlDsa as MlDsaVerifier).verify === "function"', "verifier"],
  ["R5 sub at step 3", "verify.ts", 'sub === null || agent !== sub', "(sub !== null && agent !== sub)", "verifier"],
  ["now is a function", "verifier.ts", 'if (typeof now !== "function") throw', "if (false) throw", "verifier"],
  ["payload is read-only", "verifier.ts", "payload: toReadOnly(v.payload)", "payload: { request: {} }", "verifier"],
  // createAct
  ["C3 reserved claims", "create.ts", "if (!Object.hasOwn(own, name)) continue;", "if (true) continue;", "create"],
  ["C3 the nonce and the digests are reserved", "create.ts", "NAMES.nonceClaim, NAMES.proofsClaim, NAMES.threadClaim", "NAMES.threadClaim", "vectors"],
  ["C3 the conversation claims are reserved", "create.ts", "NAMES.threadClaim, NAMES.replyClaim, NAMES.markClaim]", "NAMES.markClaim]", "vectors"],
  ["C3 the mark is reserved", "create.ts", ", NAMES.markClaim]", "]", "vectors"],
  ["C3 the mark's refusal says where it belongs", "create.ts", "name === NAMES.markClaim ?", "false ?", "create"],
  ["C3 bundle member names are free", "create.ts", '["iss", "aud", "iat", "exp", "jti", ASCRIPTION_CLAIM,', '["proofs", "agent_token", "signed_act", "iss", "aud", "iat", "exp", "jti", ASCRIPTION_CLAIM,', "vectors"],
  ["C3 claims are JSON data", "create.ts", "if (notData !== null) throw", "if (false) throw", "create"],
  ["C3 aud", "create.ts", 'if (typeof input.aud !== "string" || !input.aud.isWellFormed()) {', "if (false) {", "create"],
  ["C3 nonce", "create.ts", 'if (input.nonce !== undefined && (typeof input.nonce !== "string" || !input.nonce.isWellFormed())) {', "if (false) {", "create"],
  ["C3, C7 proofs are strings", "attach.ts", 'if (!Array.isArray(proofs) || !proofs.every((p) => typeof p === "string" && p.isWellFormed())) {', "if (false) {", "attach"],
  ["C7 this act or token", "attach.ts", "p === act || p === token ||", "", "attach"],
  ["C3, C7 any act or token", "attach.ts", " || isActOrAgentToken(p, NAMES)", "", "attach"],
  ["C7 32 proofs", "attach.ts", "if (proofs.length > MAX_PROOFS) throw", "if (false) throw", "attach"],
  ["C3, C7 bundle size", "attach.ts", "if (bytes.length > MAX_BUNDLE_BYTES) throw", "if (false) throw", "attach"],
  ["C7 bytes only", "attach.ts", "if (!(bundle instanceof Uint8Array)) throw", "if (false) throw", "attach"],
  ["C7 known members", "attach.ts", "if (!known.includes(name)) no(", "if (false) no(", "attach"],
  ["C7 act and token are strings", "attach.ts", 'if (typeof act !== "string" || typeof token !== "string") return', "if (false) return", "attach"],
  ["C7 proofs member", "attach.ts", 'if (!Array.isArray(there) || !there.every((p) => typeof p === "string")) return', "if (false) return", "attach"],
  ["C7 repeats dropped", "attach.ts", "if (!all.includes(p)) all.push(p);", "all.push(p);", "attach"],
  ["C3 lifetime", "create.ts", "lifetime > longest", "false", "create"],
  ["C3 lifetime is whole and positive", "create.ts", "!Number.isInteger(lifetime) || lifetime < 1 ||", "", "create"],
  ["C3 signer is the token's key", "create.ts", 'if (token.cnfAlg !== by.alg || compareWithActKey(by.jwk, toPlain(token.cnfJwk)) !== "same") {', "if (false) {", "create"],
  ["K6 own ML-DSA only, createAct", "create.ts", "if (!isOwnMlDsa(mlDsa)) throw", "if (false) throw", "create"],
  ["C3 bounds before signing", "create.ts", "  writeBundle(unsignedCompact(by.alg, header, payload), agentToken, carried);\n", "", "attach"],
  ["C11 token refused", "create.ts", "if (!token.ok) return malformed(token.reason);", "if (!token.ok) return undefined as never;", "create"],
  ["C11 token without sub", "create.ts", 'if (sub === null) return malformed("it has no sub");', "if (sub === null) return undefined as never;", "create"],
  ["C11 agent identifier", "create.ts", "if (idProblem !== null) return malformed(idProblem);", "", "create"],
  ["C11 nbf is a number", "create.ts", 'if (tokenClaims.has("nbf") && typeof tokenClaims.get("nbf") !== "number") return malformed("its nbf is not a number");', "", "create"],
  ["C11 aud type", "create.ts", "if (tokenAudiences(tokenClaims) === null) return malformed(", "if (false) return malformed(", "vectors"],
  ["C11 exp after iat", "create.ts", 'if (!(token.iat < token.exp)) return malformed("its exp is not after its iat");', "", "create"],
  ["C11 expired", "create.ts", 'if (!(now < token.exp)) throw', "if (false) throw", "create"],
  // signers
  ["a signer's three members", "signer.ts", " || alg === undefined || publicJwk === undefined", "", "create"],
  ["signer alg", "signer.ts", 'if (!isImplementedAlg(alg)) throw new AscriptionError("signer.alg", "the signer\'s alg', 'if (false) throw new AscriptionError("signer.alg", "the signer\'s alg', "create"],
  ["C3 private member in publicJwk", "signer.ts", 'if (read.has("d") || read.has("priv")) return { ok: false, why: "it has a private member" };', "", "create"],
  ["signature form", "signer.ts", "if (!form.ok) throw", "if (false) throw", "create"],
  ["signature verifies", "signer.ts", "if (!(await verifyEquation(parsed.jws, key.key, mlDsa))) {", "if (false) {", "create"],
  ["signature is bytes", "signer.ts", "if (!(signature instanceof Uint8Array)) throw", "if (false) throw", "create"],
  ["CryptoKey is a private signing key", "signer.ts", 'if (typeof privateKey !== "object" || privateKey === null || privateKey.type !== "private" || !privateKey.usages?.includes("sign")) {', "if (false) {", "create"],
  ["CryptoKey curve", "signer.ts", 'return namedCurve === "P-256" ? "ES256"', 'return namedCurve !== "" ? "ES256"', "create"],
  // issueAgentToken
  ["K6 own ML-DSA only, issueAgentToken", "provider.ts", "if (!isOwnMlDsa(mlDsa)) throw", "if (false) throw", "provider"],
  ["O1 lifetime", "provider.ts", 'if (typeof lifetime !== "number" || !Number.isInteger(lifetime) || lifetime < 1 || lifetime > MAX_TOKEN_LIFETIME) {', "if (false) {", "provider"],
  ["C9 the token's signature verifies", "signer.ts", "if (!(await verifyEquation(parsed.jws, key.key, mlDsa))) {", "if (false) {", "provider"],
  ["O2 issuer", "provider.ts", 'if (typeof input.issuer !== "string" || !isProviderIdentifier(input.issuer)) {\n    throw new AscriptionError("input.issuer", "issuer must be https:// and a host name, with nothing after it");\n  }\n  if (typeof input.kid', "if (typeof input.kid", "provider"],
  ["O2 kid", "provider.ts", 'if (typeof input.kid !== "string" || input.kid === "" || !input.kid.isWellFormed()) {', "if (false) {", "provider"],
  ["O2 kid not empty", "provider.ts", ' || input.kid === ""', "", "provider"],
  ["O2 agentId", "provider.ts", 'if (given !== undefined && (typeof given !== "string" || agentIdProblem(given, providerOf(input.issuer)) !== null)) {', "if (false) {", "provider"],
  ["O2 agent alg", "provider.ts", "if (read === null || !isImplementedAlg(agentAlg)) throw", "if (read === null) throw", "provider"],
  ["O2 agent key", "provider.ts", "if (!agent.ok) throw", "if (false) throw", "provider"],
  ["K7 P-256 point", "algorithms.ts", 'if (!isP256Point(xb, yb)) return { ok: false, why: "x and y are not a point of P-256" };', "", "vectors"],
  ["O2 the provider's own key", "provider.ts", 'if (compareWithActKey(agent.jwk, by.jwk) === "same") throw', "if (false) throw", "provider"],
  ["O2 only the type's own members", "provider.ts", "if (!Object.hasOwn(agent.jwk, name)) throw", "if (false) throw", "provider"],
  ["C10 clock throws", "errors.ts", '    throw new AscriptionError("input.clock", "the clock failed", { cause });', "    throw cause;", "create"],
  ["C10 clock in whole seconds", "errors.ts", "if (!Number.isSafeInteger(reading)) throw", "if (false) throw", "create"],
  ["C10 clock is a function", "errors.ts", 'if (typeof now !== "function") throw new AscriptionError("input.options"', 'if (false) throw new AscriptionError("input.options"', "create"],
  // makeKeyFile
  ["O5 issuer", "provider.ts", 'if (typeof input.issuer !== "string" || !isProviderIdentifier(input.issuer)) {\n    throw new AscriptionError("input.issuer", "issuer must be https:// and a host name, with nothing after it");\n  }\n  // SP12', "// SP12", "provider"],
  ["SP12 jwksUri", "provider.ts", 'if (typeof input.jwksUri !== "string" || !isGroupIdentifierForm(input.jwksUri)) {', "if (false) {", "provider"],
  ["O5 keys is a list", "provider.ts", "if (!Array.isArray(input.keys)) throw", "if (false) throw", "provider"],
  ["O5 key alg", "provider.ts", "if (!isImplementedAlg(alg)) return no(i, \"its alg", "if (false) return no(i, \"its alg", "provider"],
  ["O5 kid", "provider.ts", 'if (typeof kid !== "string" || kid === "") return no(', "if (false) return no(", "provider"],
  ["O5 key checks", "provider.ts", "if (!key.ok) return no(i, key.why);", "if (!key.ok) return { kid };", "provider"],
  ["O5 own members only", "provider.ts", 'if (name !== "kid" && !Object.hasOwn(key.jwk, name)) no(', "if (false) no(", "provider"],
  ["O5 kid and alg twice", "provider.ts", "if (seen.has(id)) no(", "if (false) no(", "vectors"],
  // checkStore: each comparison it makes, seen through the faulty stores
  ["S5 the answer to a commit", "testing.ts", "if (got !== want) throw new Fault(`commit", "if (false) throw new Fault(`commit", "testing"],
  ["S5 the answer of nonceIsLive", "testing.ts", "if (got !== want) throw new Fault(`nonceIsLive", "if (false) throw new Fault(`nonceIsLive", "testing"],
  ["S5 exactly one of 32", "testing.ts", 'if (count("committed") !== 1 || count("present") !== TOGETHER - 1) {', "if (false) {", "testing"],
  ["S5 the provider counts", "testing.ts", '["4", "px", "t", "i", "j"], ', "", "testing"],
  ["S5 the type counts", "testing.ts", '["4", "p", "tx", "i", "j"], ', "", "testing"],
  ["S5 the last two parts are not joined", "testing.ts", '[at(4), "b", "c", `d${s}e`, "f"], [at(4), "b", "c", "d", `e${s}f`],', "", "testing"],
  ["S5 skipped is not a pass", "testing.ts", "if (needs.includes(undefined)) {", "if (false) {", "testing"],
  ["S5 setTime at the start", "testing.ts", 'if (clock !== "" && id === "store.kept-until") throw new Fault(clock);', "", "testing"],
  ["S5 a store has two operations", "testing.ts", 'if (typeof store !== "object" || store === null || typeof store.commit !== "function" || typeof store.nonceIsLive !== "function") {', "if (false) {", "testing"],
  ["S5 helpers are functions", "testing.ts", 'if (helper !== undefined && typeof helper !== "function") throw', "if (false) throw", "testing"],
  // N17: the claim, and its place
  ["N17 the claim is an object of two members", "verify.ts", "if (!isObject(ascriptionClaim) || ascriptionClaim.size !== 2) return", "if (!isObject(ascriptionClaim)) return", "vectors"],
  ["N17 both members are strings", "verify.ts", 'if (typeof ascription !== "string" || typeof type !== "string") return invalid("step1.ascription-claim");', "", "ascription"],
  ["N17 form of the domain", "verify.ts", 'if (!isDomainName(ascription)) return invalid("step1.ascription-domain");', "", "vectors"],
  ["N17 one type", "verify.ts", 'if (type !== TYPE_AAUTH) return invalid("step1.ascription-type");', "", "vectors"],
  ["A.2 thread claim", "verify.ts", "!(thread === undefined || isDigest(thread)) || ", "", "vectors"],
  ["A.2 reply claim", "verify.ts", " || !(inReplyTo === undefined || isDigest(inReplyTo))", "", "vectors"],
  ["a digest is 43 characters", "base64url.ts", "v.length === 43 && isBase64url(v)", "isBase64url(v)", "vectors"],
  ["a digest is one spelling", "base64url.ts", "v.length === 43 && isBase64url(v)", "v.length === 43", "vectors"],
  // N18: the mark
  ["N18 no mark", "verify.ts", 'if (!token.payload.has(names.markClaim)) return invalid("step2.mark-missing");', "", "vectors"],
  ["N18 another mark", "verify.ts", 'if (token.payload.get(names.markClaim) !== ascription) return invalid("step2.mark");', "", "vectors"],
  // P2: policy.accept
  ["P2 accept", "verify.ts", "if (policy.accept !== undefined && !policy.accept.some(", "if (false && !policy.accept!.some(", "vectors"],
  ["P2 one entry is enough", "verify.ts", "!policy.accept.some(", "!policy.accept.every(", "vectors"],
  ["P2 the entry's ascription", "verify.ts", "(entry.ascription === undefined || entry.ascription === ascription) &&", "", "vectors"],
  ["P2 the entry's provider", "verify.ts", "(entry.provider === undefined || entry.provider === provider) &&", "", "vectors"],
  ["P2 the entry's type", "verify.ts", "(entry.type === undefined || entry.type === type)", "true", "ascription"],
  ["P2 accept is a list", "verifier.ts", 'if (!Array.isArray(list)) throw new AscriptionError("config.policy", "policy.accept', 'if (false) throw new AscriptionError("config.policy", "policy.accept', "verifier"],
  ["P2 names are strings", "verifier.ts", 'if (typeof v !== "string") throw', "if (false) throw", "vectors"],
  ["P2 an entry is a copy", "verifier.ts", "const entry = readSettings(given, `policy.accept", "const entry = ((v: unknown, ..._: unknown[]) => v as Record<string, unknown>)(given, `policy.accept", "verifier"],
  ["E1 context's provider is the bare domain", "verify.ts", "{ agent, provider, type, ascription, actKey:", "{ agent, provider: issuer, type, ascription, actKey:", "vectors"],
  ["P2 accept copied", "verifier.ts", "const list = copyOf(value);", "const list = value;", "settings"],
  ["G8 read by a policy entry", "verifier.ts", "const entry = readSettings(given, `policy.accept", "const entry = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(given, `policy.accept", "settings"],
  ["root: a policy entry carried", "verifier.ts", "return Object.freeze(entry) as AcceptEntry;", "return Object.freeze({ ...entry }) as AcceptEntry;", "root"],
  // N19, W1-W3: names that are never fetched, and the pins
  ["N19 never fetched, ascription domain", "verify.ts", 'if (pinnedPairs === undefined && isNeverFetched(ascription)) return invalid("step2.never-fetched-ascription");', "", "vectors"],
  ["N19 never fetched, provider", "verify.ts", 'if (pinnedKeys === undefined && isNeverFetched(provider)) return invalid("step2.never-fetched-provider");', "", "vectors"],
  ["N19 only the last label", "host.ts", 'NEVER_FETCHED.has(host.slice(host.lastIndexOf(".") + 1))', 'host.split(".").some((l) => NEVER_FETCHED.has(l))', "ascription"],
  ["section 4 an empty list of keys", "verify.ts", 'if (pinnedKeys !== undefined && pinnedKeys.length === 0) return invalid("step2.pinned-no-keys");', "", "vectors"],
  ["W2 no pin", "verify.ts", '  if (pinnedPairs === undefined) return invalid("step2.ascription-file");\n  const pair = pinnedPairs.find(', "  const pair = (pinnedPairs ?? [{ provider, type }]).find(", "vectors"],
  ["W2 the pin is exclusive", "verify.ts", 'if (pair === undefined) return invalid("step2.ascription-no-entry");', "if (pair === undefined) return undefined as never;", "ascription"],
  ["W2 the pair's provider", "verify.ts", "p.provider === provider && p.type === type", "p.type === type", "vectors"],
  ["W2 the pair's type", "verify.ts", "p.provider === provider && p.type === type", "p.provider === provider", "vectors"],
  ["W1 pins from pinnedAscriptions only", "verifier.ts", "if (ascriptions === undefined) throw", "if (false) throw", "vectors"],
  ["W3 domain form", "ascriptions.ts", "if (!isDomainName(domain)) return no(", "if (false) return no(", "vectors"],
  ["W3 pairs are a list", "ascriptions.ts", "if (!Array.isArray(given)) return no(", "if (false) return no(", "vectors"],
  ["W3 provider is required", "ascriptions.ts", "if (!isDomainName(provider)) return no(", "if (provider !== undefined && !isDomainName(provider)) return no(", "vectors"],
  ["W3 type is a string", "ascriptions.ts", 'if (typeof type !== "string") return no(', "if (false) return no(", "vectors"],
  ["G8 read by a pin's pair", "ascriptions.ts", "= readSettings(entry,", "= ((v: unknown, ..._: unknown[]) => ({ ...(v as { provider: string; type: string }) }))(entry,", "vectors"],
  ["G8 ascription pins are a plain object", "ascriptions.ts", "(proto !== Object.prototype && proto !== null) || Reflect.ownKeys(pins).length !== Object.keys(pins).length", "false", "settings"],
  // the result, the store and the evaluators
  ["S2 the provider is in the replay key", "verify.ts", "replayKey: [recipient, provider, type, agent, jti]", 'replayKey: [recipient, "", type, agent, jti]', "verifier"],
  ["S2 the type is in the replay key", "verify.ts", "replayKey: [recipient, provider, type, agent, jti]", 'replayKey: [recipient, provider, "", agent, jti]', "verifier"],
  ["R1 thread", "verify.ts", "...(thread === undefined ? {} : { thread }),", "", "vectors"],
  ["R1 in_reply_to", "verify.ts", "...(inReplyTo === undefined ? {} : { in_reply_to: inReplyTo }),", "", "vectors"],
  ["R3 the pin is read-only", "verify.ts", "Object.freeze({ domain: ascription, ...pair })", "{ domain: ascription, ...pair }", "ascription"],
  ["E1 context's ascription", "verify.ts", "{ agent, provider, type, ascription, actKey:", '{ agent, provider, type, ascription: "", actKey:', "ascription"],
  ["E3 issuedForAccess is given", "proofs.ts", 'if (typeof facts.issuedForAccess !== "boolean") return false;', "", "vectors"],
  ["N11 access never counts by the act key", "proofs.ts", "!(namesKey && !facts.issuedForAccess)", "!namesKey", "vectors"],
  // creating
  ["C11 mark", "create.ts", 'if (!isDomainName(mark)) return malformed("its mark is missing or is not a domain name");', "", "vectors"],
  ["C3 ascription is reserved", "create.ts", '"jti", ASCRIPTION_CLAIM, ', '"jti", ', "vectors"],
  ["C2 the mark's own string", "create.ts", "{ domain: mark, type: TYPE_AAUTH }", "{ domain: token.provider, type: TYPE_AAUTH }", "vectors"],
  ["C12 thread", "create.ts", "if (input.thread !== undefined && !isDigest(input.thread)) throw", "if (false) throw", "vectors"],
  ["C12 inReplyTo", "create.ts", "if (input.inReplyTo !== undefined && !isDigest(input.inReplyTo)) throw", "if (false) throw", "vectors"],
  ["C13 the recipient's maximum", "create.ts", 'if (typeof longest !== "number" || !Number.isSafeInteger(longest) || longest < 1) {', "if (false) {", "vectors"],
  ["C13 exp within 2^53 - 1", "create.ts", "if (!Number.isSafeInteger(now + lifetime)) throw", "if (false) throw", "vectors"],
  ["O1 exp within 2^53 - 1", "provider.ts", "if (!Number.isSafeInteger(now + lifetime)) throw", "if (false) throw", "provider"],
  ["O1 ascriptionDomain", "provider.ts", "if (!isDomainName(input.ascriptionDomain)) {", "if (false) {", "vectors"],
  ["O1 ascriptionDomain has no default", "provider.ts", "if (!isDomainName(input.ascriptionDomain)) {", "if (input.ascriptionDomain !== undefined && !isDomainName(input.ascriptionDomain)) {", "ascription"],
  ["O7 domain", "domain.ts", "if (!isDomainName(domain)) throw", "if (false) throw", "vectors"],
  ["O7 types is a list", "domain.ts", 'if (!Array.isArray(input["types"])) throw', "if (false) throw", "ascription"],
  ["O7 type of A.5", "domain.ts", 'if (entry["type"] !== TYPE_AAUTH) throw', "if (false) throw", "vectors"],
  ["O7 provider", "domain.ts", 'if (!isDomainName(entry["provider"])) throw', "if (false) throw", "vectors"],
  ["G8 read by makeAscriptionFile", "domain.ts", 'const input = readSettings(options, "makeAscriptionFile"', 'const input = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(options, "makeAscriptionFile"', "settings"],
  ["G8 read by a file entry", "domain.ts", "const entry = readSettings(given,", "const entry = ((v: unknown, ..._: unknown[]) => ({ ...(v as Record<string, unknown>) }))(given,", "vectors"],
  // A.3: the form of a host
  ["A.3 a string", "host.ts", 'typeof host !== "string" || ', "", "ascription"],
  ["A.3 host length", "host.ts", " || host.length > MAX_HOST", "", "verify"],
  ["A.3 two labels", "host.ts", "if (labels.length < 2) return false;", "", "vectors"],
  ["A.3 label form", "host.ts", "label.length <= MAX_LABEL && LABEL.test(label)", "label.length <= MAX_LABEL", "vectors"],
  ["A.3 label length", "host.ts", "label.length <= MAX_LABEL && LABEL.test(label)", "LABEL.test(label)", "verify"],
  ["A.3 last label", "host.ts", "return LETTER_FIRST.test(labels[labels.length - 1]!);", "return true;", "vectors"],
  ["V8 https", "verify.ts", "iss.startsWith(HTTPS) && ", "", "vectors"],
  // T16
  // Not taken out whole: the cases with `earlier` bundles have three fetches, and without them T17 would stop the file.
  ["T16 a case with a fetched document", "../tools/run_vectors.ts", "c.expect.fetches.length > 0 || ", "c.expect.fetches.length > 2 || ", "vectors"],
  ["T16 a case with a cached document", "../tools/run_vectors.ts", " || Object.keys(c.cachedDocuments).length > 0", "", "vectors"],
  // T17
  ["T17 an unknown case member stops the run", "../tools/run_vectors.ts", "if (!known.has(name)) throw", "if (false) throw", "vectors"],
  ["T17 earlier bundles only with documents", "../tools/run_vectors.ts", 'if (Object.hasOwn(c, "earlier") && !needsDocuments(c)) throw', "if (false) throw", "vectors"],
  ["T17 values issued for another use are not loaded", "../tools/run_vectors.ts", "for (const n of c.issuedNonces) store", "for (const n of [...c.issuedNonces, ...(c.noncesIssuedForOtherUses ?? [])]) store", "vectors"],
  // the two layouts
  ["the suite around this folder", "../tools/run_vectors.ts", 'existsSync(resolve(around, "suite/manifest.json")) ? around : ', "", "tools"],
  ["the variable comes first", "../tools/run_vectors.ts", "given !== undefined ? resolve(given) : ", "", "tools"],
  // the tools: a flag that is not known is refused
  ["run_vectors refuses what it does not know", "../tools/run_vectors.ts", 'parseArgs({ options: {', "parseArgs({ strict: false, options: {", "tools"],
  ["cross_check refuses what it does not know", "../tools/cross_check.ts", "parseArgs({ allowPositionals: true, options: {", "parseArgs({ strict: false, allowPositionals: true, options: {", "tools"],
  ["cross_check refuses a stray argument", "../tools/cross_check.ts", "from === undefined || stray.length > 0", "from === undefined", "tools"],
  // the warning
  ["an entry point says it is a draft", "verifier.ts", " * DRAFT. Not reviewed by any outside cryptographer. Not for production use.\n *\n", "", "wording"],
  ["the README opens with the warning", "../README.md", "Not reviewed by any outside cryptographer. ", "", "wording"],
  // the ML-DSA entry point and the suite
  ["ML-DSA verifies", "ml_dsa.ts", "ROWS[alg].verify(signature, message, publicKey)", "true", "verifier"],
  ["T1 vector hash", "../tools/run_vectors.ts", "if (got !== sha256) throw", "if (false) throw", "vectors"],
];

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SCRATCH = resolve(ROOT, "results/controls");
const env = { ...process.env, ASCRIPTION_SUITE: suiteDir() };

function fresh(): void {
  rmSync(SCRATCH, { recursive: true, force: true });
  mkdirSync(SCRATCH, { recursive: true });
  for (const d of ["src", "test", "tools", "package.json", "package-lock.json", "README.md", "COPIED.md", "DEPARTURES.md"]) cpSync(resolve(ROOT, d), resolve(SCRATCH, d), { recursive: true });
  symlinkSync(resolve(ROOT, "node_modules"), resolve(SCRATCH, "node_modules"));
}

function run(test: string): { passed: number; failed: string[] } {
  const r = spawnSync(process.execPath, ["--test", "--test-reporter=tap", `test/${test}.test.ts`], { cwd: SCRATCH, env, encoding: "utf8" });
  const lines = r.stdout.split("\n");
  return {
    passed: lines.filter((l) => /^\s*ok /.test(l)).length,
    failed: lines.filter((l) => /^\s*not ok /.test(l)).map((l) => l.replace(/^\s*not ok \d+ - /, "")),
  };
}

const [wanted = "", ...stray] = parseArgs({ allowPositionals: true }).positionals;
if (stray.length > 0 || !CONTROLS.some(([name]) => name.includes(wanted))) throw new Error("usage: controls.ts [part of a control's name]; no control has that name, or there is more than one argument");
let bad = 0;
fresh();
for (const test of new Set(CONTROLS.map((c) => c[4]))) {
  const base = run(test);
  if (base.failed.length > 0 || base.passed === 0) {
    console.log(`BASELINE FAILS ${test}: ${base.failed.join("; ")}`);
    bad++;
  }
}
let n = 0;
for (const [name, file, from, to, test] of CONTROLS) {
  if (!name.includes(wanted)) continue;
  n++;
  const path = resolve(SCRATCH, "src", file);
  const original = readFileSync(path, "utf8");
  if (original.split(from).length !== 2) {
    console.log(`BAD CONTROL  ${name}: the text to remove is there ${original.split(from).length - 1} times`);
    bad++;
    continue;
  }
  writeFileSync(path, original.replace(from, () => to));
  const r = run(test);
  writeFileSync(path, original);
  // At least one test must still pass, or the change broke the file rather than the check.
  const caught = r.failed.length > 0 && r.passed > 0;
  if (!caught) bad++;
  console.log(`${caught ? "caught      " : "NOT CAUGHT  "} ${name}  [${test}: ${r.failed.length} failed, ${r.passed} passed]${caught ? ` ${r.failed[0]!.slice(0, 90)}` : ""}`);
}
rmSync(SCRATCH, { recursive: true, force: true });
console.log(`${n} controls, ${bad} bad`);
process.exitCode = bad === 0 ? 0 : 1;
