# PP-DID-ZKP - Fastest Safe Path to 50% Implementation

**Project:** Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP  
**Build objective:** Reach a defensible ~50% implementation as quickly as possible without creating throwaway code or changing the frozen architecture.  
**Current status:** Architecture/specification are frozen for implementation. Iteration-4 integrated crypto validation has not yet been executed on the project machine.

---

# 1. What “50% built” should mean

Do **not** measure 50% by number of screens or files. For this project, 50% should mean that the difficult end-to-end technical spine works even if the UI is still ugly or CLI-driven.

The project is at a real 50% milestone when all of the following are true:

- [ ] Iteration-4 PoC compiles and its required valid/invalid crypto cases behave correctly.
- [ ] The Rust workspace and module boundaries exist and compile.
- [ ] `EducationCredentialV1` and `EmploymentIncomeCredentialV1` are implemented as frozen profiles.
- [ ] A university issuer can bootstrap once, persist its issuer state, publish/export its credential definition, and blind-issue an education credential.
- [ ] An employer issuer can do the same for the employment/income credential.
- [ ] The wallet owns one hidden `holder_link_secret`, uses it in both blind-issuance flows, validates returned credentials, and stores them encrypted locally.
- [ ] The verifier can create and persist a signed `VerificationRequestV1` with policy, verifier identity, expiry, verification day, accepted issuer-definition digests, request digest, and 32-byte nonce.
- [ ] The wallet can authenticate that request and generate the final compound presentation locally.
- [ ] The verifier can reconstruct the deterministic presentation schema and verify the presentation.
- [ ] Contextual issuer trust is enforced separately from cryptographic proof validity.
- [ ] One valid proof is accepted and atomically changes request state from `ISSUED` to `CONSUMED`.
- [ ] Replaying the same accepted request/presentation is rejected.
- [ ] Mismatched link secrets are rejected.
- [ ] Income below threshold is rejected.
- [ ] ISCED below the accepted range is rejected.
- [ ] At least one expired/not-yet-valid credential case is rejected.
- [ ] An integration test performs the entire flow without manually editing intermediate data.

At this point the project has its **research core**. UI polish, complete DID hosting, benchmark campaigns, all negative tests, optional selective disclosure, and revocation stretch work can come afterward.

---

# 2. The critical path

```mermaid
flowchart LR
    POC[Iteration-4 PoC]:::proof
    WS[Workspace + domain types]:::base
    ISS[Two issuer cores]:::control
    WAL[Wallet core + encrypted vault]:::wallet
    REQ[Signed verifier request]:::control
    CMP[Deterministic policy compiler]:::proof
    ZKP[Compound presentation]:::proof
    VER[Verifier trust + replay pipeline]:::control
    INT[End-to-end integration test]:::test
    UI[Minimal UI]:::actor

    POC --> WS --> ISS --> WAL --> REQ --> CMP --> ZKP --> VER --> INT --> UI

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef wallet fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef test fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef base fill:#f5f5f5,stroke:#999999,color:#333333,stroke-width:1px;
```

The important point is that **the UI is not on the critical path to the research core**.

---

# 3. Phase 0 - Run Iteration 4 before production coding

**Target duration:** a few hours, not days.

Use the already prepared Iteration-4 PoC. Do not rewrite it into the production workspace first.

## 3.1 Tasks

- [ ] Create a clean local directory for the PoC.
- [ ] Install/confirm Rust toolchain.
- [ ] Run `cargo check`.
- [ ] Run the PoC tests.
- [ ] Fix only actual API/build incompatibilities.
- [ ] Do not redesign the proof relation because of a trivial import/type error.
- [ ] Confirm `IssuerPublic<BbsScheme> -> JSON -> IssuerPublic<BbsScheme>` round-trip.
- [ ] Confirm two independently issued credentials with the same hidden secret can participate in one equality proof.
- [ ] Confirm the ISCED and income ranges.
- [ ] Confirm all four validity comparisons.
- [ ] Confirm wrong nonce/request schema breaks verification.
- [ ] Record presentation size, proof-generation time, verification time, and dependency versions.

## 3.2 Freeze immediately after success

Once the PoC succeeds:

- [ ] Pin the exact `credx` Git revision.
- [ ] Commit `Cargo.lock`.
- [ ] Record Rust version.
- [ ] Record target architecture (`x86_64`, 64-bit).
- [ ] Record the successful serialization format.
- [ ] Save the PoC output in `docs/validation/iteration4/`.
- [ ] Add an ADR: `ADR-001-crypto-backend-freeze.md`.

### Gate

Do not start the main `crypto-adapter` until this gate passes.

---

# 4. Phase 1 - Create the production workspace

**Target duration:** half a day.

Create only the modules needed by the frozen architecture.

```text
pp-did-zkp/
├── Cargo.toml
├── Cargo.lock
├── crates/
│   ├── domain-model/
│   ├── protocol/
│   ├── credential-profiles/
│   ├── crypto-adapter/
│   ├── did-resolver/
│   ├── issuer-definition/
│   ├── trust-policy/
│   ├── wallet-core/
│   └── verifier-core/
├── apps/
│   ├── university-issuer/
│   ├── employer-issuer/
│   ├── verifier-service/
│   └── holder-wallet/
├── fixtures/
├── tests/
│   ├── integration/
│   └── adversarial/
└── docs/
    ├── adr/
    └── validation/
```

## 4.1 First types to implement

Implement types before HTTP routes or UI:

```text
CredentialProfileId
IssuerCredentialDefinitionV1
IssuerDefinitionEnvelopeV1
VerificationRequestV1
VerifierRequestEnvelopeV1
VerificationPolicyV1
PresentationEnvelopeV1
VerificationResultV1
RequestStatus = ISSUED | CONSUMED | EXPIRED
```

## 4.2 Dependency rule

This is non-negotiable:

```mermaid
flowchart LR
    APP[Application crates] --> CORE[wallet-core / verifier-core]
    CORE --> ADAPTER[crypto-adapter]
    ADAPTER --> CREDX[credx / AnonCreds v2]

    BAD[Other application crate] -. forbidden direct import .-> CREDX
```

Only `crypto-adapter` imports `credx`.

### Gate

```bash
cargo check --workspace
cargo test --workspace
```

must pass even if most modules still contain minimal implementations.

---

# 5. Phase 2 - Implement the credential profiles and issuer bootstrap

**Target duration:** 1 day.

This is the first production feature.

## 5.1 EducationCredentialV1

Frozen claim ordering:

| Index | Claim | Crypto type | Main use |
|---:|---|---|---|
| 0 | `revocation_id` | `RevocationClaim` | hidden; future revocation compatibility |
| 1 | `holder_link_secret` | `ScalarClaim` | blind + hidden; equality across credentials |
| 2 | `isced_level` | `NumberClaim` | hidden range `6 <= L <= 8` |
| 3 | `degree_name` | `HashedClaim` | hidden; optional selective disclosure |
| 4 | `field_of_study` | `HashedClaim` | hidden/optional |
| 5 | `graduation_day` | `NumberClaim` | hidden metadata |
| 6 | `valid_from_day` | `NumberClaim` | hidden range against verification day |
| 7 | `valid_until_day` | `NumberClaim` | hidden range against verification day |

## 5.2 EmploymentIncomeCredentialV1

| Index | Claim | Crypto type | Main use |
|---:|---|---|---|
| 0 | `revocation_id` | `RevocationClaim` | hidden; future revocation compatibility |
| 1 | `holder_link_secret` | `ScalarClaim` | blind + hidden; equality across credentials |
| 2 | `annual_income_inr` | `NumberClaim` | hidden lower-bound proof |
| 3 | `employment_start_day` | `NumberClaim` | hidden metadata |
| 4 | `valid_from_day` | `NumberClaim` | hidden range against verification day |
| 5 | `valid_until_day` | `NumberClaim` | hidden range against verification day |

## 5.3 Issuer bootstrap

For each issuer:

```mermaid
sequenceDiagram
    participant A as Admin / Bootstrap Command
    participant I as Issuer Core
    participant FS as Persistent State
    participant DEF as Credential Definition

    A->>I: bootstrap once
    I->>I: create schema
    I->>I: create Issuer<BbsScheme>
    I->>FS: persist encrypted/private issuer state
    I->>DEF: create IssuerCredentialDefinitionV1
    I->>FS: store definition digest + version
    Note over I,FS: Restart = load existing state, never regenerate.
```

Implement a bootstrap CLI first. HTTP can come next.

Example commands:

```bash
cargo run -p university-issuer -- bootstrap --state ./dev-state/university
cargo run -p employer-issuer -- bootstrap --state ./dev-state/employer
```

### Gate

- [ ] Restarting the issuer does not change schema ID.
- [ ] Restarting does not change issuer signing/public material.
- [ ] Credential-definition digest remains identical.
- [ ] Separate university and employer definitions are distinct.

---

# 6. Phase 3 - Implement blind issuance end to end

**Target duration:** 1 day.

Start CLI/integration-first. Do not wait for the desktop UI.

## 6.1 Wallet secret lifecycle

On wallet creation:

```text
holder_link_secret = random cryptographic scalar
```

Rules:

- never supplied by an issuer;
- never sent to an issuer in plaintext;
- reused for the education and employment credential of the same wallet identity profile;
- encrypted at rest;
- never logged;
- loss of the secret means existing holder-bound compound presentations cannot be reconstructed; recovery is out of v1 scope.

## 6.2 Issuance flow

```mermaid
sequenceDiagram
    participant W as Wallet Core
    participant I as Issuer

    W->>W: load holder_link_secret
    W->>W: BlindCredentialRequest(link_secret)
    W->>I: authenticated issuance session + blind request
    I->>I: load authoritative synthetic claims
    I->>I: add revocation_id
    I->>I: blind_sign_credential
    I-->>W: BlindCredentialBundle
    W->>W: unblind credential
    W->>W: validate issuer/profile
    W->>W: encrypt and store
```

Create one shared issuance abstraction so university/employer flows differ only by profile and issuer-side claims.

### Gate

A single integration test must produce both credentials for the same wallet secret without exposing that secret to either issuer.

---

# 7. Phase 4 - Implement the encrypted wallet core

**Target duration:** 0.5-1 day.

Do not build fancy wallet screens yet.

## 7.1 Minimal wallet storage model

Use SQLite for indexing and encrypted record payloads.

Store safe metadata separately only when needed for local selection, for example:

```text
record_id
credential_profile
issuer_definition_digest
created_at
encrypted_payload
nonce
```

Do not store exact income or the link secret in plaintext database columns.

## 7.2 Crypto at rest

Recommended construction:

```text
password
   -> Argon2id(password, random_salt)
   -> vault master key
   -> XChaCha20-Poly1305 encrypted records
```

Use AEAD associated data for fields that affect interpretation, such as record version/profile.

### Gate

- [ ] A copied SQLite file contains no plaintext `1200000`, `B.Tech`, link secret, or raw credential JSON.
- [ ] Changing ciphertext bytes makes decryption fail.
- [ ] Wallet can lock and clear decrypted secrets from long-lived state.

---

# 8. Phase 5 - Implement signed verification requests

**Target duration:** half a day.

This is easier than the ZK layer and can be developed while crypto work is being completed.

## 8.1 Request contents

Implement exactly the frozen semantics:

```json
{
  "version": "PPDIDZKP-REQUEST-V1",
  "request_id": "...",
  "verifier": {
    "did": "did:web:verifier.example",
    "audience": "..."
  },
  "created_at": 0,
  "expires_at": 0,
  "verification_day": 0,
  "nonce": "<32 random bytes, base64url>",
  "proof_profile": "anoncreds-v2-bbs-v1",
  "policy": {
    "policy_id": "employment-eligibility-v1",
    "policy_version": 1,
    "education": {
      "credential_profile": "EducationCredentialV1",
      "accepted_issuer_definition_digests": ["..."],
      "minimum_isced_level": 6,
      "maximum_isced_level": 8
    },
    "employment": {
      "credential_profile": "EmploymentIncomeCredentialV1",
      "accepted_issuer_definition_digests": ["..."],
      "minimum_annual_income_inr": 800000
    },
    "require_same_holder_binding": true,
    "require_current_validity": true
  }
}
```

## 8.2 Digest

```text
request_digest =
SHA256(
  UTF8("PPDIDZKP-REQUEST-V1\0") ||
  RFC8785_JCS(VerificationRequestV1)
)
```

The digest covers the unsigned request object, not its envelope signature.

## 8.3 Signature

Verifier signs the digest with the DID `authentication` key.

### Gate

Changing any policy field must change `request_digest` and make the old signature invalid.

---

# 9. Phase 6 - Deterministic policy compiler and compound proof

**Target duration:** 1 day after Iteration-4 succeeds.

Move the working PoC logic into `crypto-adapter` without changing semantics.

## 9.1 Fixed statement IDs

```text
sig.education
sig.employment

eq.holder_link_secret

commit.education.isced_level
range.education.isced_level

commit.employment.annual_income_inr
range.employment.annual_income_inr

commit.education.valid_from_day
range.education.valid_from_day

commit.education.valid_until_day
range.education.valid_until_day

commit.employment.valid_from_day
range.employment.valid_from_day

commit.employment.valid_until_day
range.employment.valid_until_day
```

No random statement IDs.

## 9.2 Exact proof relation

For education credential `C_U`, employment credential `C_E`, hidden link secrets `s_U,s_E`, hidden ISCED `L`, hidden income `I`, verification day `D`, and income threshold `T`:

```text
ValidBBS(pk_U, C_U)
AND ValidBBS(pk_E, C_E)
AND s_U = s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom(C_U) <= D
AND validUntil(C_U) >= D
AND validFrom(C_E) <= D
AND validUntil(C_E) >= D
```

The complete transcript is additionally bound to:

```text
PresentationSchema.id = base64url(request_digest)
nonce = exact 32-byte verifier nonce
```

## 9.3 API exposed by crypto-adapter

Keep it small:

```rust
pub trait PrivacyCredentialEngine {
    fn create_blind_request(...);
    fn finalize_blind_credential(...);
    fn create_presentation(...);
    fn verify_presentation(...);
}
```

Application crates should not construct raw credx statements.

### Gate

A valid two-credential proof can be generated using only `crypto-adapter` public APIs.

---

# 10. Phase 7 - Verifier core, trust, and replay

**Target duration:** 1 day.

## 10.1 Verifier pipeline

```mermaid
flowchart TB
    IN[Receive request_id + presentation]:::actor
    LOAD[Load server-stored request]:::control
    PRE[Cheap checks: state, version, expiry, size]:::control
    DID[Resolve issuer DIDs]:::identity
    DEF[Authenticate issuer definitions]:::identity
    TRUST[Apply contextual trust registry]:::trust
    ZK[Rebuild deterministic schema + verify ZK]:::proof
    CAS[Atomic ISSUED -> CONSUMED]:::data
    OUT[Structured VerificationResultV1]:::control

    IN --> LOAD --> PRE --> DID --> DEF --> TRUST --> ZK --> CAS --> OUT

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef identity fill:#eef7fb,stroke:#69a8b8,color:#174b59,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef data fill:#fff7e8,stroke:#c89c50,color:#62450f,stroke-width:1px;
```

## 10.2 Trust registry

The trust registry should answer a narrow question:

```text
Is issuer definition digest X trusted for credential profile Y under this verifier policy?
```

Do not treat `DID resolved = true` as `trusted = true`.

## 10.3 Replay database

Minimum table semantics:

```text
request_id
request_json_or_canonical_bytes
request_digest
status
created_at
expires_at
consumed_at
```

Acceptance requires an atomic state transition such as:

```sql
UPDATE verification_requests
SET status = 'CONSUMED', consumed_at = ?
WHERE request_id = ? AND status = 'ISSUED';
```

Accept only when exactly one row changes.

### Gate

The first valid presentation is accepted; the second submission of the same request is rejected even if the cryptographic proof itself is still mathematically valid.

---

# 11. Phase 8 - The integration test that proves you are around 50%

Create one test named something like:

```text
full_two_issuer_privacy_flow.rs
```

It should:

1. bootstrap university;
2. bootstrap employer;
3. create wallet and hidden link secret;
4. blind-issue education credential;
5. blind-issue employment credential;
6. persist both in wallet;
7. create verifier trust entries;
8. create signed verification request;
9. wallet authenticates request;
10. wallet generates compound presentation;
11. verifier resolves/authenticates definitions;
12. verifier applies trust;
13. verifier verifies proof;
14. request transitions to `CONSUMED`;
15. structured result is `overall = true`;
16. replay is rejected.

Then create compact negative variants:

- `different_link_secret_rejected`
- `low_income_rejected`
- `isced_5_rejected`
- `expired_credential_rejected`
- `changed_nonce_rejected`
- `changed_threshold_rejected`
- `untrusted_definition_rejected`
- `replay_rejected`

When these pass, stop and tag the repo:

```bash
git tag milestone-50-percent
```

---

# 12. What NOT to build before the 50% tag

Do not burn time on these yet:

- production mobile wallet;
- biometric/physical-person binding;
- Aadhaar/PAN/passport support;
- OCR or arbitrary PDFs;
- blockchain;
- on-chain proof verification;
- full OpenID4VP;
- full OpenID4VCI;
- universal policy language;
- multiple proof backends;
- issuer hiding;
- pairwise pseudonyms;
- QR/cross-device flow;
- complete private revocation;
- social recovery or multi-device synchronization;
- polished animations/design system;
- public-cloud deployment.

If a coding agent proposes one of these before the integration core works, reject it.

---

# 13. Parallel work split for fastest progress

If the project members work in parallel, use boundaries that minimize merge conflicts.

## Track A - Crypto and policy compiler

Own:

- Iteration-4 run/fixes;
- `crypto-adapter`;
- deterministic presentation schema;
- range/equality/signature proof integration;
- cryptographic negative tests;
- proof serialization;
- baseline crypto timings.

## Track B - Issuer, DID, and trust

Own:

- credential profiles;
- issuer bootstrap/persistence;
- `IssuerCredentialDefinitionV1`;
- Ed25519 definition envelope;
- DID fixtures/resolver;
- trust registry;
- university/employer issuer APIs.

## Track C - Wallet, verifier, and integration

Own:

- encrypted wallet database;
- link-secret lifecycle;
- request database;
- `VerificationRequestV1` and signed envelope;
- verifier pipeline;
- replay atomic transition;
- integration harness;
- minimal demo UI after the core passes.

All tracks share `domain-model` and `protocol`, so freeze those types early and review changes before merging.

---

# 14. Suggested aggressive schedule

This is an implementation order, not a promise. If one phase exposes a real cryptographic incompatibility, solve it before continuing.

| Day | Main target | End-of-day proof |
|---|---|---|
| Day 1 | Iteration-4 + workspace + domain types | PoC passes; workspace compiles; dependency frozen |
| Day 2 | Credential profiles + two issuer bootstraps | persisted definitions and issuer state survive restarts |
| Day 3 | Blind issuance + encrypted wallet core | wallet stores university + employer credentials using one hidden secret |
| Day 4 | Signed request + deterministic compiler | request authentication/digest tests pass; schema reconstructs identically |
| Day 5 | Compound presentation + verifier core | valid end-to-end proof accepted |
| Day 6 | Trust/replay + negative integration tests | replay, mixed secret, low income, ISCED 5, untrusted issuer rejected |
| Day 7 | Minimal Tauri/API demo | basic usable flow around the working core |

If you have less time, **Days 1-6 matter more than Day 7**.

---

# 15. Minimal HTTP/API surface for the first build

Keep service APIs tiny.

## University / Employer issuer

```text
GET  /.well-known/project-issuer-definition
POST /v1/issuance/session
POST /v1/issuance/blind-credential
```

## Verifier

```text
POST /v1/requests
GET  /v1/requests/{request_id}
POST /v1/presentations
GET  /v1/results/{request_id}
```

Do not create CRUD endpoints for every internal object just because a framework makes it easy.

---

# 16. First UI after the 50% core

Only after the full integration flow passes, build these screens:

1. Wallet unlock/create.
2. Credentials list.
3. “Get university credential”.
4. “Get employer credential”.
5. Incoming verifier request.
6. Consent screen separating **will reveal** from **will prove privately**.
7. Generating-proof progress state.
8. Verification result.
9. Verifier demo page that creates a policy request and shows structured results.

The first UI can look plain. The important property is that it calls the already tested Rust core rather than reimplementing business/crypto logic in TypeScript.

---

# 17. Repository discipline

Use small commits around architecture boundaries.

Suggested commits:

```text
chore: scaffold frozen rust workspace
feat(protocol): add v1 request and result models
feat(profile): add education and employment credential profiles
feat(crypto): port iteration4 compound proof into adapter
feat(issuer): persist university issuer and publish definition
feat(issuer): persist employer issuer and publish definition
feat(wallet): add link secret and encrypted credential vault
feat(verifier): add signed request lifecycle
feat(trust): add contextual issuer-definition allowlist
feat(verifier): add compound presentation verification
feat(verifier): add atomic request consumption
 test: add full two-issuer integration flow
 test: add core adversarial cases
```

Avoid one giant “implemented project” commit. It will make debugging and report writing much harder.

---

# 18. AI coding-agent rules

When you give this project to Codex/another coding agent, include these instructions:

```text
You are implementing a frozen final-year project architecture.
Do not redesign the protocol unless a test proves a frozen assumption impossible.
Read the handbook, technical specification, architecture plan, and Iteration-4 validation output first.
Implement one milestone at a time.
Do not add unrelated libraries/features.
Do not import credx outside crypto-adapter.
Do not expose raw credentials or holder_link_secret over HTTP.
Do not trust holder-supplied verification policy; verifier loads its stored request by request_id.
Do not generate random production statement IDs.
Do not conflate DID resolution with issuer trust.
Do not claim revocation unless a revocation proof is actually verified.
Every milestone must include tests before moving to the next one.
If the code conflicts with the written frozen architecture, stop and report the conflict rather than silently changing the design.
```

---

# 19. Ingestion order for an AI agent

Give the agent files in this order:

1. `PP_DID_ZKP_AI_START_HERE.md`
2. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md`
3. `PP_DID_ZKP_Technical_Specification_v1.0.md`
4. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.0.md`
5. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_Pre_Iteration4.md`
6. Iteration-4 PoC source and then its **actual output after you run it**.

The handbook teaches context. The technical specification defines the contract. The architecture plan defines boundaries. The build plan defines order. The Iteration-4 output confirms the crypto assumptions.

---

# 20. The next command-level step

Before creating the production repository, do this first:

```bash
unzip ppdidzkp_iteration4_poc.zip
cd ppdidzkp_iteration4_poc
cargo check
cargo test -- --nocapture
```

If it compiles and the expected cases pass, save the output and freeze the crypto dependency. Then begin Phase 1.

If it fails, capture the **complete compiler/test output**. Fix the smallest implementation incompatibility first. Do not jump to a new ZK framework until the failure has been diagnosed.
