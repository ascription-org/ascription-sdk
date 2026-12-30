// Wire names.
//
// The names that specification v3.7.0 gives. They are the names of a draft: none is registered, and a later version may
// change one. This is the SDK's one constant set (G5): nothing else in the source spells a wire name.

export interface WireNames {
  /** Value of the act's `typ` header. */
  readonly actTyp: string;
  /** Bundle member that holds the act (a compact JWS). */
  readonly actMember: string;
  /** Bundle member that holds the agent token (a compact JWS). */
  readonly tokenMember: string;
  /** Bundle member that holds the proofs (an array of strings). */
  readonly proofsMember: string;
  /** Payload claim that lists the digests of the standing proofs. */
  readonly proofsClaim: string;
  /** Payload claim that carries a nonce the relying party issued for acts. */
  readonly nonceClaim: string;
  /** Claim of the agent token that holds the provider's mark: the ascription domain (N18). */
  readonly markClaim: string;
  /** Payload claim: the digest of the act that started the conversation (N20). */
  readonly threadClaim: string;
  /** Payload claim: the digest of the act that this act answers (N20). */
  readonly replyClaim: string;
  /** The name of the one identity type of A.5: AAuth, at the one draft that the specification pins. */
  readonly typeAauth: string;
}

/** The wire names, for reading. They are not a setting: changing what a bundle is called is not possible. */
export const WIRE_NAMES: WireNames = Object.freeze({
  actTyp: "ascription-act+jwt",
  actMember: "signed_act",
  tokenMember: "agent_token",
  proofsMember: "proofs",
  proofsClaim: "proof_digests",
  nonceClaim: "nonce",
  markClaim: "ascription_domain",
  threadClaim: "thread",
  replyClaim: "in_reply_to",
  typeAauth: "aauth-1.0-draft-00",
});

/** The name of the one identity type, as pins and policy give it. */
export const TYPE_AAUTH: string = WIRE_NAMES.typeAauth;

// Fixed by the specification's text.
export const ASCRIPTION_CLAIM = "ascription"; // N17, with the members `domain` and `type`

// Fixed by the pinned AAuth draft.
export const AGENT_TOKEN_TYP = "aa-agent+jwt"; // L:551
export const AGENT_TOKEN_DWK = "aauth-agent.json"; // L:554
export const AGENT_ID_SCHEME = "aauth:";
