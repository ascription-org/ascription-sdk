// EXPERIMENTAL. ML-DSA verification in JavaScript, for a runtime whose WebCrypto has none (Node 22, for one).
// A separate entry point, `@ascription/sdk/ml-dsa`; it needs the optional peer `@noble/post-quantum`.

import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ownMlDsa, type MlDsaVerifier } from "./algorithms.ts";

const ROWS = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 } as const;

/**
 * DRAFT. Not reviewed by any outside cryptographer. Not for production use.
 *
 * EXPERIMENTAL. Pass it as `mlDsa` to `createVerifier`, `createAct` and `issueAgentToken`. Pure ML-DSA, empty context: none is passed.
 */
export const mlDsa: MlDsaVerifier = ownMlDsa({
  verify: (alg: keyof typeof ROWS, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean =>
    ROWS[alg].verify(signature, message, publicKey),
});
