# PP-DID-ZKP - AI START HERE

This is the entrypoint for any coding AI working on the project **Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP**.

## Your role

Implement the already researched and frozen architecture. Do not independently redesign the cryptographic protocol or broaden the product scope.

## Read in this order

1. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md` - immediate critical path and milestone gates.
2. `PP_DID_ZKP_Technical_Specification_v1.0.md` - normative technical contract.
3. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.0.md` - module boundaries, flows, and deployment.
4. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_Pre_Iteration4.md` - full reasoning, literature, comparisons, security model, and panel-safe explanations.
5. `ppdidzkp_iteration4_poc/` - exact pre-production crypto feasibility code.
6. `docs/validation/iteration4/*` - after the user runs the PoC, treat this output as the source of truth for build/API/performance validation.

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
- Use synthetic data only.
- Do not claim full W3C BBS or OpenID4VP conformance.

## First milestone

Do not start the main application until the Iteration-4 PoC has been run on the user's project machine. After it passes, pin the exact crypto revision and commit `Cargo.lock`.

## 50% milestone

The project is approximately 50% implemented when the complete two-issuer flow works from issuance through encrypted wallet storage, signed verifier request, local compound proof generation, issuer trust checking, proof verification, atomic replay prevention, and core negative tests, even if the UI is still minimal.

## Stop conditions for the AI

Stop and report rather than silently changing architecture when:

- the pinned `credx` API cannot express a frozen relation;
- serialization does not round-trip safely;
- deterministic wallet/verifier schema reconstruction differs;
- a frozen dependency cannot compile after a clean lockfile-resolved build;
- a security property requires changing a public/private input;
- a proposed feature would expose a stable identifier or raw hidden claim not allowed by the specification.
