# PP-DID-ZKP — AI START HERE (Post-Iteration-4)

This is the entrypoint for any coding AI working on the project **Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP**.

**Status:** Iteration 4 PASSED on 2026-08-19. Production Milestone 1 is active. The root Cargo workspace and the `domain-model`, `credential-profiles`, and `crypto-adapter` crate shells exist and compile, but their current generated `add()` examples are placeholders rather than project functionality.

## Your role

Implement the researched, validated, and frozen architecture one RED/GREEN slice at a time. Do not independently redesign the cryptographic protocol, rerun Iteration 4 as if it were pending, or broaden the product scope.

When documents disagree, use this authority order:

1. `PP_DID_ZKP_Technical_Specification_v1.1.md` — normative protocol and security contract.
2. `docs/validation/iteration4/FINDINGS.md` plus the archived evidence — validated backend/API/serialization/runtime facts.
3. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.1.md` — module boundaries and implementation flow.
4. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md` — current sequencing and milestone gates.
5. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_Post_Iteration4.md` — rationale, literature, comparisons, and panel explanations.

## Read in this order

1. This file.
2. `PP_DID_ZKP_Technical_Specification_v1.1.md`.
3. `docs/validation/iteration4/FINDINGS.md` and `iteration4-output.txt`.
4. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.1.md`.
5. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md`.
6. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_Post_Iteration4.md` when rationale or research context is needed.
7. `experiments/iteration4-poc/` only as frozen implementation evidence and a regression reference; do not edit it while building production crates.

## Architecture in one paragraph

The system has two independent issuers (university and employer), a local holder wallet, and a verifier. The wallet generates one hidden random `holder_link_secret`. Both issuers independently authenticate the subject in their simulated issuance flow and blind-sign that same hidden secret together with their own credential claims using the pinned AnonCreds v2 BBS backend. The wallet stores both credentials encrypted locally. A verifier sends a DID-authenticated, signed, short-lived `VerificationRequestV1` containing exact policy semantics and a random 32-byte nonce. The wallet locally creates one compound presentation proving two credential signatures, equality of the hidden holder binding, ISCED range, income threshold, and both credentials' validity windows. The verifier reconstructs the deterministic schema from its own stored request, authenticates issuer definitions through DID keys, applies an explicit contextual trust registry, verifies the proof, and atomically consumes the request to prevent replay.

## Non-negotiable rules

- Only `crypto-adapter` imports `credx`.
- No raw credential transmission in the main flow.
- No plaintext `holder_link_secret` outside unlocked wallet memory.
- No blockchain in the core.
- No arbitrary PDF/OCR/Aadhaar/PAN/passport core support.
- No random production statement IDs.
- DID resolution is not issuer trust.
- The verifier's stored request is authoritative; never use a holder-supplied policy as the verification source of truth.
- `request_digest` and the 32-byte nonce are separate bindings.
- `IssuerCredentialDefinitionV1` is static/bootstrap-authenticated material; dynamic revocation state is separate.
- Core revocation result is `NOT_CHECKED` until a real non-revocation proof is implemented.
- Equality of hidden link secrets is described as **same hidden holder binding under the trusted-issuance assumption**, not legal/biometric same-person proof.
- Blind issuance uses `Issuer::blind_sign_credential()`. Never call `BlindCredentialRequest::verify()` directly.
- Presentation transport uses the validated Serde BARE representation.
- Issuer public state uses Serde JSON. Issuer secret state uses an explicit versioned Serde JSON plaintext representation protected by authenticated encryption at rest; never persist it as plaintext or Serde BARE.
- Enforce envelope/version and byte limits before presentation deserialization. Contain dependency panics inside `crypto-adapter`; malformed, truncated, random range-proof, and oversized inputs must be rejected without terminating the verifier process.
- Preserve `credx` 0.2.1 at revision `691297a7f9ffcc1f51a5d30741086402d64544c9` and the archived validated `Cargo.lock`. Dependency changes require a new recorded validation run.
- Use synthetic data only.
- Do not claim full W3C BBS or OpenID4VP conformance.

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
