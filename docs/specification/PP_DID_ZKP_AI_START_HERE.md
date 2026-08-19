# PP-DID-ZKP — AI START HERE (Post-Iteration-4)

This is the entrypoint for any coding AI working on the project **Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP**.

**Status:** Iteration 4 PASSED on 2026-08-19. Production Milestone 1 is active. The root Cargo workspace and the `domain-model`, `credential-profiles`, and `crypto-adapter` crate shells exist and compile, but their current generated `add()` examples are placeholders rather than project functionality.

## Your role

Implement the researched, validated, and frozen architecture one RED/GREEN slice at a time. Do not independently redesign the cryptographic protocol, rerun Iteration 4 as if it were pending, or broaden the product scope.

When documents disagree, use this authority order:

1. `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md` — compact normative register for protocol-critical constants.
2. `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md` — normative protocol, security, data-model, and system contract.
3. `docs/validation/iteration4/FINDINGS.md` together with the archived Iteration-4 evidence — validated backend/API/serialization/runtime facts.
4. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md` — module boundaries, dependency direction, flows, and implementation architecture.
5. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md` — implementation sequence and milestone gates only.
6. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.2_Post_Iteration4.md` — rationale, literature, comparisons, security explanations, and panel preparation.

If the Protocol Constants register and Technical Specification appear to conflict, STOP and report the conflict rather than choosing one value silently.

Historical Review-1 documents and all pre-Iteration-4 documents are non-normative. They may be used to understand project evolution and college-scope continuity, but not as implementation instructions.

## Read in this order

1. `PP_DID_ZKP_AI_START_HERE.md`
2. `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`
3. `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`
4. `docs/validation/iteration4/FINDINGS.md`
5. `docs/validation/iteration4/iteration4-output.txt`
6. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md`
7. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md`
8. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.2_Post_Iteration4.md` only when rationale, literature context, comparisons, or panel-safe explanations are needed.
9. `experiments/iteration4-poc/` only as frozen implementation evidence and a regression reference. Do not edit it while building production crates.

## Architecture in one paragraph

The system has two independent issuers (university and employer), a local holder wallet, and a verifier. The wallet generates one hidden random `holder_link_secret`. Both issuers independently authenticate the subject in their simulated issuance flow and blind-sign that same hidden secret together with their own credential claims using the pinned AnonCreds v2 BBS backend. The wallet stores both credentials encrypted locally. A verifier sends a DID-authenticated, signed, short-lived `VerificationRequestV1` containing exact policy semantics and a random 32-byte nonce. The wallet locally creates one compound presentation proving two credential signatures, equality of the hidden holder binding, ISCED range, income threshold, and both credentials' validity windows. The verifier reconstructs the deterministic schema from its own stored request, authenticates issuer definitions through DID keys, applies an explicit contextual trust registry, verifies the proof, and atomically consumes the request to prevent replay.

## Non-negotiable rules

- Only `crypto-adapter` may import `credx`, `blsful`, or `bulletproofs-bls`.
- `credential-profiles` is a standalone backend-independent crate. It owns credential-profile identifiers, versions, claim counts, exact claim indexes, and semantic validation rules.
- `domain-model` must remain backend-independent.
- `protocol` owns protocol constants, RFC 8785 canonicalization rules, JCS integer validation, request/definition digests, schema-ID construction, statement/generator derivation, presentation limits, and canonical API/wire constants.
- No raw credential transmission in the main verification flow.
- No plaintext `holder_link_secret` outside unlocked wallet Rust memory.
- No blockchain in the mandatory core.
- No arbitrary PDF/OCR/Aadhaar/PAN/passport support in the mandatory core.
- No random production statement IDs.
- DID resolution is not issuer trust.
- The verifier's server-stored request is authoritative. Never use holder-supplied policy values as the verification source of truth.
- `request_digest` and the independent 32-byte presentation nonce are separate security bindings.
- `PresentationSchema.id` is exactly:

  ```text
  "ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)
  ```

  Never use the bare request digest, another prefix, padded base64url, or standard Base64.
- The six v1 range logical names are exactly:
  education.isced_level
  employment.annual_income_inr
  education.valid_from_day
  education.valid_until_day
  employment.valid_from_day
  employment.valid_until_day
- Generator derivation uses those logical names directly. Do not prepend commit. or range. to the generator logical name.
- Integer-valued fields entering RFC 8785 JCS must be inside:
  [-9007199254740991, 9007199254740991]
  Internal credential/backend arithmetic may remain signed 64-bit after validation.
- IssuerCredentialDefinitionV1 is static/bootstrap-authenticated material. Dynamic revocation state is separate.
- Core revocation result is NOT_CHECKED until a real non-revocation proof is implemented and verified.
- Equality of hidden link secrets is described as same hidden holder binding under the trusted-issuance assumption, not legal, biometric, or unconditional same-person proof.
- Blind issuance uses Issuer::blind_sign_credential(). Never call BlindCredentialRequest::verify() directly.
- Presentation wire serialization uses the validated Serde BARE representation.
- IssuerPublic<BbsScheme> uses the validated Serde JSON representation.
- Issuer<BbsScheme> secret-state plaintext representation uses explicit versioned Serde JSON and must be authenticated-encrypted before persistence. Never persist it as plaintext or Serde BARE.
- Issuer/verifier service identities are created only through explicit bootstrap.
- Ordinary service startup must never generate replacement BBS issuer state, Ed25519 DID keys, or service master secrets.
- Each long-lived issuer/verifier service has its own independent 32-byte master secret protecting private persistent records with XChaCha20-Poly1305.
- Missing, malformed, mismatched, or undecryptable required service secrets are fatal startup errors. Never silently regenerate identity.
- crypto_adapter::decode_presentation_bounded() is the sole production path from untrusted presentation input into a backend Presentation<BbsScheme>.
- HTTP/application/verifier crates must never directly call serde_bare::from_slice::<Presentation<_>>() on untrusted input.
- Hostile presentation input must be subject to version checks, encoded-size limits, decoded-size limits, strict transport decoding, panic-contained backend deserialization, structural validation, and stable application error mapping.
- Preserve credx 0.2.1 at revision:
  691297a7f9ffcc1f51a5d30741086402d64544c9
  and preserve the archived validated Cargo.lock. Dependency changes require a new recorded validation event.
- Use only the canonical v1 HTTP routes defined in the Technical Specification and Protocol Constants register. Do not resurrect aliases from older planning documents.
- Use synthetic data only.
- Do not claim full W3C BBS conformance.
- Do not claim complete OpenID4VP implementation.

## Current milestone

Iteration 4 and workspace scaffolding are complete. Start Production Milestone 1 with the smallest shared foundations:

1. replace generated placeholder functions through meaningful RED/GREEN slices;
2. define domain-level version/profile identifiers and error types without importing `credx`;
3. encode the exact frozen claim indexes in `credential-profiles` as named constants with compile-time/runtime validation;
4. establish the `crypto-adapter` error and bounded-decoding boundary before exposing raw backend types;
5. port validated PoC behavior incrementally without changing the proof relation.

Before adding a test, answer: **What realistic bug does this test catch that is not already caught by an existing test?** The RED test must fail because behavior is missing, not because of an artificial assertion.

## 50% milestone

The project is approximately 50% implemented when the complete two-issuer flow works from issuance through encrypted wallet storage, signed verifier request, local compound proof generation, issuer trust checking, proof verification, atomic replay prevention, and core negative tests, even if the UI is still minimal.

## Stop conditions for the AI

Stop and report rather than silently changing architecture when:

- the pinned `credx` API cannot express a frozen relation;
- JSON issuer-state or Serde BARE presentation serialization does not reproduce the validated behavior;
- hostile presentation input escapes the bounded panic-safe adapter boundary or terminates the process;
- deterministic wallet/verifier schema reconstruction differs;
- a frozen dependency cannot compile after a clean lockfile-resolved build;
- a security property requires changing a public/private input;
- implementation would call `BlindCredentialRequest::verify()` directly or persist issuer state as Serde BARE;
- an agent proposes changing the validated revision, lockfile, claim ordering, statement IDs, or generator domains without an explicit revalidation decision;
- a proposed feature would expose a stable identifier or raw hidden claim not allowed by the specification.
