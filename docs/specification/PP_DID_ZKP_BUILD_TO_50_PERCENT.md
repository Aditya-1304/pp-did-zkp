# PP-DID-ZKP — Fastest Safe Path to 50% Implementation (Post-Iteration-4)

**Project:** Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP  
**Build objective:** Reach a defensible ~50% implementation as quickly as possible without creating throwaway code or changing the frozen architecture.  
**Current status:** Iteration 4 PASSED on 2026-08-19. The validated evidence and dependency snapshot are frozen. The root workspace plus `domain-model`, `credential-profiles`, and `crypto-adapter` crate shells exist and pass `cargo test --workspace --locked`; their generated example functions are placeholders. Production Milestone 1 is now in progress.

**Normative sources:** `PP_DID_ZKP_Technical_Specification_v1.1.md`, `docs/validation/iteration4/FINDINGS.md`, and `PP_DID_ZKP_Architecture_Implementation_Plan_v1.1.md`. If this sequencing guide conflicts with those sources, the normative sources win.

---

# 1. What “50% built” should mean

Do **not** measure 50% by number of screens or files. For this project, 50% should mean that the difficult end-to-end technical spine works even if the UI is still ugly or CLI-driven.

The project is at a real 50% milestone when all of the following are true:

- [x] Iteration-4 PoC compiles and its required valid/invalid crypto cases behave correctly.
- [x] The initial Rust workspace and three Production Milestone 1 crate boundaries exist and compile; project behavior remains to be implemented.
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
    POC[Iteration-4 PASSED + evidence frozen]:::done
    WS[Current: Production Milestone 1 foundations]:::base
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
    classDef done fill:#e8f7ec,stroke:#4f9a63,color:#1f5f31,stroke-width:2px;
```

The important point is that **the UI is not on the critical path to the research core**.

---

# 3. Phase 0 - Iteration-4 validation record — COMPLETE

Iteration 4 is not pending work. The archived PoC ended with:

```text
ALL ITERATION-4 POC CHECKS PASSED
```

## 3.1 Frozen evidence

- `credx` 0.2.1 at revision `691297a7f9ffcc1f51a5d30741086402d64544c9`;
- `bulletproofs-bls` 4.0.0;
- Rust/Cargo 1.95.0 on x86_64 Arch Linux;
- validated `Cargo.lock` SHA-256: `22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9`;
- validated PoC `src/main.rs` SHA-256: `c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0`;
- exact output, findings, hashes, and validated lockfile under `docs/validation/iteration4/`;
- exact reference experiment under `experiments/iteration4-poc/`.

Do not edit the archived experiment while extracting production behavior. Use `--locked` when reproducing it. Any crypto dependency change is a new validation event.

## 3.2 Validated results and constraints

Thirty release-mode measurements after three warmups produced:

| Metric | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Compound proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Compound proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serde BARE presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

Production constraints discovered by validation:

1. use `Issuer::blind_sign_credential()`; never call `BlindCredentialRequest::verify()` directly;
2. use Serde BARE for presentation transport;
3. use versioned Serde JSON plaintext for issuer secret-state serialization, then protect it with authenticated encryption at rest; never persist issuer state as plaintext or Serde BARE;
4. enforce version and byte limits before presentation deserialization and contain dependency panics inside `crypto-adapter`;
5. malformed, truncated, random range-proof, and oversized inputs must reject without killing the verifier process.

### Gate

**PASSED.** Production Milestone 1 may proceed. The selected backend fallback contingency is closed unless a new explicit architecture decision reopens it with evidence.

---

# 4. Phase 1 - Create the production workspace

**Status:** IN PROGRESS. The workspace and three initial crate shells already exist and compile.

Implement only the foundations required by the next production slice. Do not scaffold every future service before shared contracts are stable.

```text
pp-did-zkp/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── crates/
│   ├── domain-model/
│   ├── credential-profiles/
│   └── crypto-adapter/
├── experiments/iteration4-poc/       # frozen evidence
└── docs/validation/iteration4/       # frozen findings/output/hashes
```

Add `protocol`, DID, trust, wallet, verifier, app, fixture, and broader integration-test crates/directories when their first real behavior is implemented. The full target topology remains in the architecture plan.

## 4.1 First types to implement

Remove generated `add()` examples only through real RED/GREEN slices. Implement types before HTTP routes or UI. The first shared contracts should include only what the next slice needs, selected from:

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

`domain-model` owns backend-independent application data. `credential-profiles` owns the exact frozen claim order, indexes, profile identifiers, and semantic validators. `crypto-adapter` owns all backend types, validated serialization, blind issuance, proof construction/verification, and hostile-input containment.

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

The gate is not satisfied merely by generated placeholder tests. Before moving to Phase 2, each crate must have at least one project-specific RED/GREEN behavior and no generated `add()` example.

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
    I->>FS: persist versioned JSON state under authenticated encryption
    I->>DEF: create IssuerCredentialDefinitionV1
    I->>FS: store definition digest + version
    Note over I,FS: Restart = load existing state, never regenerate.
```

Implement a bootstrap CLI first. HTTP can come next.

The inner issuer-state representation is the validated Serde JSON form of `Issuer<BbsScheme>`. The outer storage record is explicitly versioned and authenticated-encrypted. JSON is not permission to store secrets in plaintext, and Serde BARE must not be used for issuer persistence.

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
- [ ] Decrypting and loading the versioned JSON issuer state retains the ability to issue under the frozen public definition.
- [ ] The persistent files contain no plaintext issuer secret material.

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
    I->>I: Issuer::blind_sign_credential
    I-->>W: BlindCredentialBundle
    W->>W: unblind credential
    W->>W: validate issuer/profile
    W->>W: encrypt and store
```

Create one shared issuance abstraction so university/employer flows differ only by profile and issuer-side claims.

Do not call `BlindCredentialRequest::verify()` directly. The validated `Issuer::blind_sign_credential()` path performs the required blind-context verification after the application has validated the issuance session and selected authoritative claims.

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
  "proof_profile": "credx-bbs-v1",
  "policy": {
    "policy_id": "employment-eligibility-v1",
    "policy_version": 1,
    "education": {
      "credential_profile": "EducationCredentialV1",
      "accepted_definition_digests": ["..."],
      "minimum_isced_level": 6,
      "maximum_isced_level": 8
    },
    "employment": {
      "credential_profile": "EmploymentIncomeCredentialV1",
      "accepted_definition_digests": ["..."],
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

**Target duration:** approximately 1 day after the Phase 1 profile/domain foundations are green.

Extract the archived working PoC logic into `crypto-adapter` without changing semantics or editing the evidence copy.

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

## 9.1.1 Exact v1 range logical names

The deterministic range compiler accepts exactly these six logical names:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```
For an exact logical name X:
commit_statement_id = "commit." || X
range_statement_id  = "range."  || X

message_generator_domain =
    "PPDIDZKP-V1:commit:" || X || ":message"

blinder_generator_domain =
    "PPDIDZKP-V1:commit:" || X || ":blinder"
X never contains commit. or range..
These values must come from the shared protocol implementation and must have golden/snapshot tests. Do not derive them from UI/display labels.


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
PresentationSchema.id =
    "ppdidzkp:req:v1:"
    || BASE64URL_NO_PAD(request_digest)

nonce = exact decoded 32-byte verifier nonce

The schema-ID prefix and encoding are protocol-critical. Wallet and verifier must call the same shared function from the protocol crate. Do not implement separate string-formatting logic or use the bare request digest.
```

## 9.3 API exposed by crypto-adapter

Keep it small:

```rust
pub trait PrivacyCredentialEngine {
    fn create_blind_request(...);
    fn finalize_blind_credential(...);
    fn create_presentation(...);
    fn decode_presentation_bounded(...);
    fn verify_presentation(...);
}
```

Application crates should not construct raw credx statements.

The exact Rust API may use free functions or smaller traits, but the security boundary is fixed: check protocol version and encoded/decoded size before backend deserialization, then contain unwinding dependency panics inside `crypto-adapter`. With `panic=abort`, use worker-process isolation because in-process `catch_unwind` cannot recover an abort.

### Gate

- [ ] A valid two-credential proof can be generated using only `crypto-adapter` public APIs.
- [ ] Bit-flipped, truncated, random range-proof, and oversized presentations are rejected without uncaught panic or verifier-process termination.
- [ ] A valid presentation still verifies in the same process after every hostile decoding attempt.

---

# 10. Phase 7 - Verifier core, trust, and replay

**Target duration:** 1 day.

## 10.1 Verifier pipeline

```mermaid
flowchart TB
    IN[Receive request_id + presentation]:::actor
    LOAD[Load server-stored request]:::control
    PRE[Cheap checks: state, version, expiry, envelope + size]:::control
    DECODE[Bounded panic-contained decode]:::proof
    DID[Resolve issuer DIDs]:::identity
    DEF[Authenticate issuer definitions]:::identity
    TRUST[Apply contextual trust registry]:::trust
    ZK[Rebuild deterministic schema + verify ZK]:::proof
    CAS[Atomic ISSUED -> CONSUMED]:::data
    OUT[Structured VerificationResultV1]:::control

    IN --> LOAD --> PRE --> DECODE --> DID --> DEF --> TRUST --> ZK --> CAS --> OUT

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

- [ ] The first valid presentation is accepted; the second submission of the same request is rejected even if the cryptographic proof itself is still mathematically valid.
- [ ] Malformed/truncated input cannot consume the request and cannot terminate the verifier process.
- [ ] Concurrent valid submissions produce exactly one `ISSUED -> CONSUMED` transition.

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
- `truncated_presentation_process_safe`
- `malformed_range_proof_process_safe`
- `oversized_presentation_rejected_before_deserialize`

Each hostile-input test must verify both the rejection result and service health by successfully verifying a subsequent valid presentation in the same verifier process.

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

- archived Iteration-4 regression/reference checks without editing the evidence copy;
- `crypto-adapter`;
- deterministic presentation schema;
- range/equality/signature proof integration;
- cryptographic negative tests;
- Serde BARE presentation serialization and bounded panic-safe decoding;
- validated blind-signing path and JSON issuer-state adapter serialization;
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
| Day 1 from now | Production Milestone 1 domain/profile/adapter foundations | generated placeholders removed through RED/GREEN slices; workspace gates pass |
| Day 2 | Two issuer bootstraps | encrypted versioned JSON states and frozen definitions survive restarts |
| Day 3 | Validated blind issuance + encrypted wallet core | wallet stores university + employer credentials using one hidden secret |
| Day 4 | Signed request + deterministic compiler | request authentication/digest tests pass; schema reconstructs identically |
| Day 5 | Compound presentation + bounded decoder + verifier core | valid proof accepted; hostile payloads reject process-safely |
| Day 6 | Trust/replay + negative integration tests | replay, mixed secret, low income, ISCED 5, untrusted issuer, malformed input rejected |
| Day 7 | Minimal Tauri/API demo | basic usable flow around the working core |

If you have less time, **Days 1-6 matter more than Day 7**.

---

# 15. Canonical v1 HTTP/API surface

Keep the first service APIs small, but use the final canonical v1 route names from the Technical Specification and Protocol Constants register.

Do not create aliases from earlier planning drafts.

## University / Employer issuer

```text
GET  /health
GET  /.well-known/did.json
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
POST /v1/issuance/sessions
Responsibilities:
- perform the controlled simulated issuer-authentication flow;
- identify the issuer's internal subject record;
- create a short-lived one-time issuance session;
- return the issuance-session identifier.
POST /v1/credentials/blind-issue
Accepts only:
- supported protocol/profile version;
- issuance-session identifier;
- blind credential request.
The issuer selects authoritative claims from its own synthetic dataset.
The holder must never provide authoritative degree, ISCED, employment, or income values through this endpoint.
Verifier
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
A separate mandatory:
GET /v1/results/{request_id}
route does not exist in v1.
If the UI later needs persisted result retrieval, introduce it only through an explicit architecture/API decision rather than silently treating an older draft route as normative.
Forbidden obsolete aliases
Do not implement these older planning names:
/.well-known/project-issuer-definition
/v1/issuance/session
/v1/issuance/blind-credential
/v1/requests
/v1/requests/{request_id}
/v1/results/{request_id}
The canonical route set is a shared application contract and should be tested as such.
```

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

Use RED/GREEN development for every new behavior:

1. state the realistic bug the test catches and confirm an existing test does not already cover it;
2. add a meaningful test that fails because the required behavior is absent;
3. implement the smallest clear behavior that makes it green;
4. refactor only while the focused test and relevant workspace gates remain green.

Do not add artificial failures, mechanical coverage tests, unstable call-sequence assertions, or duplicate scenarios at another layer.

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

When you give this project to Codex or another coding agent, include these instructions:

```text
You are implementing a frozen final-year project architecture.

Iteration 4 has passed. Do not treat it as pending and do not modify its archived evidence.

Read files in the exact authority/ingestion order specified below.

The PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md file and Technical Specification v1.2 are normative for protocol-critical implementation values.

Do not redesign the protocol unless new evidence explicitly reopens an architecture decision.

Implement one milestone at a time using meaningful RED/GREEN slices.

Before adding a test, state the realistic bug that the test catches which is not already covered.

Do not add unrelated libraries or features.

Only crypto-adapter may import credx, blsful, or bulletproofs-bls.

credential-profiles is a standalone backend-independent crate and owns exact profile/index semantics.

Do not expose raw credentials or holder_link_secret over HTTP.

The verifier's server-stored VerificationRequestV1 is authoritative. Never trust a holder-supplied policy as the source of verification semantics.

PresentationSchema.id is exactly:
"ppdidzkp:req:v1:" + BASE64URL_NO_PAD(request_digest)

Do not use another prefix or the bare digest.

Use only the six frozen v1 range logical names from PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md.

Do not generate random production statement IDs or commitment generators.

Integer fields entering RFC 8785 JCS must remain in:
[-9007199254740991, 9007199254740991]

Use Issuer::blind_sign_credential().
Never call BlindCredentialRequest::verify() directly.

Use Serde BARE for presentation transport.

Use versioned Serde JSON plaintext under authenticated encryption for issuer secret-state persistence.
Never persist issuer state as plaintext or Serde BARE.

Issuer/verifier identity material is created only through explicit bootstrap.
Ordinary startup never regenerates issuer state, Ed25519 DID keys, or service master secrets.

crypto_adapter::decode_presentation_bounded() is the sole production decoder for attacker-controlled presentation input.

Bound encoded and decoded presentation sizes before backend deserialization.

Contain unwinding dependency panics inside crypto-adapter or isolate decoding in a worker process when the build panic strategy cannot recover in process.

Malformed, truncated, random range-proof, and oversized input must reject without terminating the verifier.

Do not conflate DID resolution with issuer trust.

Use only the canonical v1 HTTP routes from the Technical Specification/Protocol Constants register.

Do not claim non-revocation unless a real non-revocation proof was verified.
The mandatory core reports NOT_CHECKED.

Every milestone must include positive, negative, and where relevant restart/process-safety tests before moving on.

If implementation conflicts with a frozen protocol value or validated Iteration-4 behavior, STOP and report the conflict instead of silently changing the architecture.
```

---

# 19. Ingestion order for an AI agent

Give the coding agent the files in this exact order:

1. `PP_DID_ZKP_AI_START_HERE.md`
2. `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`
3. `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`
4. `docs/validation/iteration4/FINDINGS.md`
5. `docs/validation/iteration4/iteration4-output.txt`
6. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md`
7. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md`
8. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.2_Post_Iteration4.md` only when rationale, literature, comparisons, or panel explanations are required.
9. `experiments/iteration4-poc/` only as frozen implementation evidence and regression reference.

Authority meaning:

```text
AI_START_HERE
    -> tells the agent how to behave

PROTOCOL_CONSTANTS_V1
    -> exact machine-oriented protocol constants

Technical Specification v1.2
    -> normative semantics and security contract

Iteration-4 evidence
    -> validated backend/API/runtime facts

Architecture Plan v1.2
    -> crate boundaries and system flow

Build-to-50
    -> implementation sequence only

Handbook
    -> rationale and research explanation

Iteration-4 PoC
    -> frozen reference implementation evidence
Historical Review-1 material, old PDFs/PPTs, v1.0/v1.1 implementation documents, and pre-Iteration-4 documents are non-normative. Do not use them to choose implementation constants or APIs.
```
---

# 20. The next command-level step

The repository and three initial crates already exist. Establish the clean Production Milestone 1 baseline:

```bash
cd ~/Projects/pp-did-zkp

cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Then implement the first focused RED/GREEN slice in `credential-profiles`: freeze the two profile identifiers, claim counts, and exact claim-index constants from Sections 5.1–5.2. The realistic bugs are claim reordering, wrong cross-credential link-secret index, or a validity/range statement targeting the wrong signed claim.

After that slice is green, proceed to backend-independent domain versions/errors and the `crypto-adapter` bounded-decoding error boundary. Do not start HTTP, Tauri, DID networking, issuer databases, or the full proof port before these foundations are explicit and tested.
