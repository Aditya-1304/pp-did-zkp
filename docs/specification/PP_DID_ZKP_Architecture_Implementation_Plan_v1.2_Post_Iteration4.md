# Privacy-Preserving DID Verification Framework Using ZKP
## Frozen Architecture and Implementation Plan v1.2 — Pre-Implementation Freeze

**Freeze date:** 2026-08-10  
**Post-validation update:** 2026-08-19  
**Status:** Iteration 4 PASSED; v1.2 resolves the pre-build consistency issues and Production Milestone 1 is now active.  
**Companion documents:** `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md` and `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`

> The archived Iteration-4 evidence, v1.2 technical specification, and v1 constants register supersede pre-validation instructions. Protocol claim indexes, statement IDs, DID/trust semantics, the exact compound relation, benchmark results, and the core `NOT_CHECKED` revocation boundary are unchanged.

---

# 1. Architectural Goal

Build a bounded, testable system in which two independent issuers create privacy-native credentials, a holder keeps those credentials locally, and a verifier requests one compound proof that establishes issuer-authenticated credential possession, hidden policy satisfaction, hidden cross-credential holder binding, temporal validity, and exact request/session binding without receiving the complete credentials.

The architecture is deliberately modular so that the evolving anonymous-credential library is an implementation detail behind one adapter rather than the architecture itself.

---

# 2. System Context

```mermaid
flowchart LR
    U[University Issuer]
    E[Employer Issuer]
    UDID[University DID Document]
    EDID[Employer DID Document]
    VDID[Verifier DID Document]
    W[Holder Wallet\nTauri + React + Rust]
    V[Verifier Service]
    TR[Verifier Trust Registry]
    DB[(Verifier Request DB)]

    U -->|signed credential definition| UDID
    E -->|signed credential definition| EDID

    U -->|blind BBS issuance| W
    E -->|blind BBS issuance| W

    V -->|signed VerificationRequestV1| W
    W -->|compound ZK presentation| V

    UDID -->|resolve issuer assertion key| V
    EDID -->|resolve issuer assertion key| V
    VDID -->|resolve verifier authentication key| W

    TR --> V
    DB --> V
```

---

# 3. Four Architectural Planes

## 3.1 Identity and trust plane

Responsibilities:

- DID resolution;
- issuer-definition signature authentication;
- verifier-request signature authentication;
- contextual issuer trust;
- credential-definition versioning.

This plane answers **who controls the keys and whether the verifier accepts them**.

## 3.2 Credential plane

Responsibilities:

- issuer bootstrap;
- credential schemas;
- blind holder secret;
- credential issuance;
- wallet storage.

This plane creates long-lived holder credentials.

## 3.3 Presentation plane

Responsibilities:

- high-level verification request;
- deterministic statement compilation;
- user consent;
- local proof creation;
- serialized presentation transport.

This plane creates ephemeral proof artifacts.

## 3.4 Decision plane

Responsibilities:

- replay/freshness;
- DID and definition checks;
- trust checks;
- composite proof verification;
- status evaluation;
- atomic request consume;
- structured result.

This plane produces the application decision without collapsing distinct checks into one `valid` boolean.

---

# 4. Component Architecture

```mermaid
flowchart TB
    subgraph IssuerA[University Issuer Process]
        UAPI[Axum API]
        UDATA[Synthetic Subject Dataset]
        UCORE[Issuer Core]
        USTATE[(Persistent Issuer State)]
        UDEF[IssuerCredentialDefinitionV1]
        UAPI --> UCORE
        UDATA --> UCORE
        USTATE <--> UCORE
        UCORE --> UDEF
    end

    subgraph IssuerB[Employer Issuer Process]
        EAPI[Axum API]
        EDATA[Synthetic Subject Dataset]
        ECORE[Issuer Core]
        ESTATE[(Persistent Issuer State)]
        EDEF[IssuerCredentialDefinitionV1]
        EAPI --> ECORE
        EDATA --> ECORE
        ESTATE <--> ECORE
        ECORE --> EDEF
    end

    subgraph WalletApp[Holder Desktop Wallet]
        UI[React/TypeScript UI]
        TCMD[Tauri Commands]
        WC[Wallet Core]
        CRYPTO[Crypto Adapter]
        VAULT[Encrypted Vault]
        DRESW[DID Resolver]
        UI --> TCMD --> WC
        WC --> CRYPTO
        WC --> VAULT
        WC --> DRESW
    end

    subgraph VerifierProc[Verifier Process]
        VAPI[Axum API]
        VC[Verifier Core]
        COMP[Policy -> Statement Compiler]
        DRESV[DID Resolver]
        TRUST[Trust Policy]
        VDB[(SQLite Request State)]
        VCRYPTO[Crypto Adapter]
        VAPI --> VC
        VC --> COMP
        VC --> DRESV
        VC --> TRUST
        VC --> VDB
        VC --> VCRYPTO
    end

    UAPI --> WalletApp
    EAPI --> WalletApp
    VerifierProc --> WalletApp
    WalletApp --> VerifierProc
```

---

# 5. Rust Workspace

```text
pp-did-zkp/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
│
├── crates/
│   ├── domain-model/
│   │   ├── verification_request.rs
│   │   ├── issuer_definition.rs
│   │   ├── verification_result.rs
│   │   └── errors.rs
│   │
│   ├── credential-profiles/
│   │   ├── education.rs
│   │   ├── employment_income.rs
│   │   ├── indexes.rs
│   │   └── validation.rs
│   │
│   ├── protocol/
│   │   ├── canonicalization.rs
│   │   ├── request_digest.rs
│   │   ├── domain_separation.rs
│   │   └── wire.rs
│   │
│   ├── crypto-adapter/
│   │   ├── issuer.rs
│   │   ├── blind_issuance.rs
│   │   ├── statement_compiler.rs
│   │   ├── presentation.rs
│   │   ├── serialization.rs
│   │   └── backend_invariants.rs
│   │
│   ├── did-resolver/
│   │   ├── model.rs
│   │   ├── did_web.rs
│   │   ├── did_key.rs
│   │   └── key_validation.rs
│   │
│   ├── issuer-definition/
│   │   ├── definition.rs
│   │   ├── signing.rs
│   │   └── verification.rs
│   │
│   ├── trust-policy/
│   │   ├── registry.rs
│   │   └── evaluator.rs
│   │
│   ├── wallet-core/
│   │   ├── vault.rs
│   │   ├── kdf.rs
│   │   ├── record_crypto.rs
│   │   ├── credential_store.rs
│   │   ├── consent.rs
│   │   └── wallet_identity.rs
│   │
│   ├── verifier-core/
│   │   ├── requests.rs
│   │   ├── verifier_signature.rs
│   │   ├── verification_pipeline.rs
│   │   ├── replay.rs
│   │   └── result.rs
│   │
│   └── benchmark-core/
│       ├── metrics.rs
│       ├── baselines.rs
│       └── environment.rs
│
├── apps/
│   ├── university-issuer/
│   ├── employer-issuer/
│   ├── verifier-service/
│   └── holder-wallet/
│       ├── src-tauri/
│       └── frontend/
│
├── fixtures/
│   ├── university-subjects.json
│   ├── employer-subjects.json
│   ├── policies/
│   ├── did-documents/
│   └── invalid-cases/
│
├── tests/
│   ├── integration/
│   ├── adversarial/
│   └── replay/
│
├── benches/
│   ├── crypto/
│   ├── end-to-end/
│   └── baselines/
│
└── docs/
    ├── technical-spec.md
    ├── threat-model.md
    ├── benchmark-methodology.md
    └── adr/
```

---

# 6. Dependency Rules

The dependency graph is intentionally one-directional.

```mermaid
flowchart LR
    DM[domain-model]
    CP[credential-profiles]
    P[protocol]
    CA[crypto-adapter]
    DR[did-resolver]
    ID[issuer-definition]
    TP[trust-policy]
    WC[wallet-core]
    VC[verifier-core]
    APPS[apps]

    CP --> DM
    P --> DM
    CA --> DM
    CA --> CP
    CA --> P
    DR --> DM
    ID --> DM
    ID --> P
    ID --> DR
    TP --> DM
    WC --> DM
    WC --> CP
    WC --> P
    WC --> CA
    WC --> DR
    WC --> ID
    VC --> DM
    VC --> CP
    VC --> P
    VC --> CA
    VC --> DR
    VC --> ID
    VC --> TP
    APPS --> WC
    APPS --> VC
```

Rules:

1. only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`;
2. `domain-model` remains backend-independent and domain objects never depend on Tauri/Axum;
3. `credential-profiles` owns protocol-critical profile identifiers, versions, claim counts, claim order/index semantics, and backend-independent validation, but contains no backend-specific types;
4. `protocol` owns application-level canonicalization, JCS integer validation, digests, domain separation, schema-ID construction, presentation limits, protocol versions, and wire constants;
5. HTTP request DTOs are converted to domain types at service edges;
6. SQLite types never leak into domain interfaces;
7. DID resolver does not make trust decisions;
8. trust policy never verifies BBS proofs;
9. UI never receives secret-bearing backend types.

## 6.1 Canonical JSON numeric invariant

Before RFC 8785 JCS canonicalization, `protocol` validates every integer-valued member of a hashed or signed application object. The inclusive accepted range is `[-9007199254740991, 9007199254740991]`. Internal credential/backend arithmetic remains signed `i64` after that boundary. Values outside the JCS-safe range, non-finite numbers, fractional representations for integer fields, and negative zero fail before hashing or signing.

---

# 7. Iteration-4 Validation Record — PASSED

The `ppdidzkp_iteration4_poc` gate completed on 2026-08-19 with:

```text
ALL ITERATION-4 POC CHECKS PASSED
```

The exact PoC source, manifest, Rust toolchain file, output, reproducibility hashes, and `Cargo.lock` are archived and SHALL remain unchanged as evidence. The dependency snapshot is `credx` 0.2.1 at revision `691297a7f9ffcc1f51a5d30741086402d64544c9`, `bulletproofs-bls` 4.0.0, and `Cargo.lock` SHA-256 `22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9`.

## 7.1 Validated runtime

| Item | Value |
|---|---|
| Host | Arch Linux, kernel 7.1.8-arch1-3, x86_64 |
| CPU | 13th Gen Intel Core i7-13620H, 10 cores / 16 logical CPUs |
| Rust | 1.95.0, commit `59807616e1fa2540724bfbac14d7976d7e4a3860` |
| Cargo | 1.95.0, commit `f2d3ce0bd` |
| LLVM | 22.1.2 |

## 7.2 Validated PoC baseline

Thirty release-mode measurements after three warmups produced:

| Metric | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| `serde_bare` presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

These numbers are the Iteration-4 machine baseline, not the final multi-baseline evaluation.

## 7.3 Validated adapter constraints

1. Use `Issuer::blind_sign_credential()` for blind issuance. Do not call `BlindCredentialRequest::verify()` directly; blind-context verification occurs in the supported blind-signing path.
2. Use `serde_bare` for presentation transport.
3. Use an explicit, versioned Serde JSON plaintext representation for `Issuer<BbsScheme>` persistence, then encrypt and integrity-protect it at rest. Do not use Serde BARE for issuer state.
4. Treat presentation bytes as bounded hostile input. Malformed range-proof deserialization can panic, so decoding belongs inside a size-bounded, panic-contained `crypto-adapter` boundary and must return a stable rejection without killing the verifier process.

---

# 8. Credential-Definition Bootstrap

## 8.1 University

One-time command concept:

```text
university-issuer bootstrap
  --did did:web:<university-host>
  --profile EducationCredentialV1
```

Creates:

- exact credential schema;
- BBS issuer secret state;
- frozen initial `IssuerPublic<BbsScheme>`;
- `IssuerCredentialDefinitionV1` body;
- definition digest;
- Ed25519 definition signature.

The issuer secret-state persistence pipeline is:

```text
Issuer<BbsScheme>
  -> versioned Serde JSON plaintext
  -> authenticated encryption at rest
  -> issuer-state.enc
```

On startup, reverse this pipeline, validate the version, deserialize JSON inside the adapter, and check consistency with the frozen public definition before accepting requests. Serde BARE is forbidden for issuer persistent state.

Persist:

```text
data/university/
  issuer-state.enc
  issuer-definition.json
  issuer-definition.sig.json
```

## 8.2 Employer

Same flow with `EmploymentIncomeCredentialV1`.

## 8.3 Invariant

Never call `Issuer::new` on ordinary application startup.

Service startup is:

```text
read config
 -> load existing 32-byte service master secret
 -> authenticate/decrypt Ed25519 and issuer state
 -> load frozen definition
 -> verify service identity, DID key, and definition consistency
 -> start HTTP listener
```

Ordinary startup is load-only. A missing, malformed, unauthentic, mismatched, or unreadable master secret, encrypted state envelope, Ed25519 key, issuer state, DID public artifact, or frozen definition is fatal. Startup never calls `Issuer::new`, generates an Ed25519 key or master secret, overwrites state, or silently repairs identity.

## 8.4 Service identity bootstrap and encrypted state

Each issuer and the verifier has an independent cryptographically random 32-byte service master secret. Each issuer also has its BBS state and an Ed25519 `assertionMethod` definition-signing key; the verifier has an Ed25519 `authentication` request-signing key. These values are created only by an explicit, non-overwriting bootstrap command.

Every persistent secret object is wrapped independently:

```text
versioned secret plaintext
  -> XChaCha20-Poly1305
     key: service-local 32-byte master secret
     nonce: fresh random 24 bytes per encryption
     AAD: storage version + service role + service ID + object type + key ID
  -> authenticated encrypted envelope
```

The master secret is supplied separately through a permission-restricted secret file or environment/secret-manager injection and is never stored beside the ciphertext as ordinary application data. Startup decrypts and validates every required object before binding the HTTP listener. Rotation, migration, overwrite, and recovery are explicit administrative operations; none are automatic fallback behavior.

## 8.5 Canonical v1 HTTP routes

Issuer services expose exactly:

```text
GET  /health
GET  /.well-known/did.json
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

The verifier exposes exactly:

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

Older aliases such as `/v1/requests`, `/v1/issuance/session`, `/v1/issuance/blind-credential`, `/.well-known/project-issuer-definition`, or `/v1/results/{request_id}` are non-normative and are not part of the mandatory v1 API.

---

# 9. DID Setup

## 9.1 Final demonstration

Create three DIDs:

- university issuer;
- employer issuer;
- verifier.

Recommended final demonstration form:

```text
did:web:<HTTPS-host>
```

Each issuer DID document contains an Ed25519 JWK referenced by `assertionMethod`.

The verifier DID document contains an Ed25519 JWK referenced by `authentication`.

## 9.2 Development/tests

Use fixture DID documents and `did:key` to eliminate network dependence from cryptographic unit/integration tests.

DID resolution network performance is benchmarked separately from proof verification.

---

# 10. University Issuance Sequence

```mermaid
sequenceDiagram
    participant H as Holder Wallet
    participant U as University Issuer
    participant D as DID/Definition Hosting

    H->>D: Resolve university DID + credential definition
    D-->>H: DID doc + signed IssuerCredentialDefinitionV1
    H->>H: Verify assertionMethod signature and definition digest
    H->>U: Start simulated authenticated issuance session
    U-->>H: Short-lived issuance_session_id
    H->>H: Load/generate holder_link_secret
    H->>H: Create BlindCredentialRequest(link_secret)
    H->>U: issuance_session_id + blind request
    U->>U: Verify session; call Issuer::blind_sign_credential
    U->>U: Load authoritative education claims
    U->>U: Generate hidden revocation_id
    U->>U: Blind-sign credential
    U-->>H: BlindCredentialBundle
    H->>H: Unblind credential
    H->>H: Encrypt and store credential + definition digest
```

Employer issuance is structurally identical, but uses an independent issuer, schema, signing key, and internal subject record.

`BlindCredentialRequest::verify()` is never called directly. In this diagram, request verification is the verification performed within the validated `Issuer::blind_sign_credential()` path after session and issuer-controlled claim checks.

---

# 11. Verification Request Sequence

```mermaid
sequenceDiagram
    participant RP as Relying Party / Demo UI
    participant V as Verifier
    participant W as Wallet
    participant VD as Verifier DID Hosting

    RP->>V: Request policy employment-eligibility-v1
    V->>V: Generate request_id + 32-byte nonce
    V->>V: Set verifier/audience/day/expiry/policy
    V->>V: JCS + SHA-256 request_digest
    V->>V: Persist request as ISSUED
    V->>V: Sign digest with verifier authentication key
    V-->>W: VerifierRequestEnvelopeV1
    W->>VD: Resolve verifier DID
    VD-->>W: DID document
    W->>W: Verify authentication relationship + signature
    W->>W: Display requested predicates/disclosures
    W->>W: User consent
```

---

# 12. Proof Creation Sequence

```mermaid
sequenceDiagram
    participant W as Wallet Core
    participant VLT as Encrypted Vault
    participant C as Crypto Adapter

    W->>VLT: Load education + employment credentials
    VLT-->>W: Decrypted records in Rust memory
    W->>W: Select credentials matching trusted definition digests
    W->>C: request + credentials + frozen issuer definitions
    C->>C: Rebuild deterministic PresentationSchema
    C->>C: Add 2 SignatureStatements
    C->>C: Add EqualityStatement(link_secret indexes)
    C->>C: Add 6 Commitment/Range pairs
    C->>C: Schema ID = "ppdidzkp:req:v1:" + BASE64URL_NO_PAD(request_digest)
    C->>C: Decode 32-byte nonce
    C->>C: Presentation::create
    C-->>W: BARE presentation bytes
    W->>W: Base64url/binary envelope
```

No proving RPC is sent to an external server.

---

# 13. Verification Sequence

```mermaid
sequenceDiagram
    participant W as Wallet
    participant V as Verifier Core
    participant DB as Request DB
    participant D as DID Resolver
    participant T as Trust Registry
    participant C as Crypto Adapter

    W->>V: request_id + presentation
    V->>DB: Load stored request
    DB-->>V: ISSUED request
    V->>V: Check expiry + canonical digest
    V->>D: Resolve issuer DIDs
    D-->>V: DID documents
    V->>V: Authenticate issuer definitions
    V->>T: Check definitions trusted for profiles
    T-->>V: Trust decisions
    V->>C: Trusted definitions + stored request + bounded presentation
    C->>C: decode_presentation_bounded(input, expected schema shape)
    C->>C: Strict base64url + encoded/decoded limits
    C->>C: Panic-contained deserialize + structural validation
    C->>C: Rebuild presentation schema
    C->>C: Presentation::verify
    C-->>V: Crypto result
    V->>DB: Atomic ISSUED -> CONSUMED
    DB-->>V: affected_rows = 1
    V-->>W: Structured verification result
```

`crypto_adapter::decode_presentation_bounded()` is the sole untrusted presentation decode path. Before allocation-heavy/backend work it rejects unsupported versions, non-canonical base64url, more than `87_382` encoded characters, or more than `65_536` decoded/binary bytes. Serde BARE deserialization and immediate validation against the exact compiled statement/proof and disclosure shape run inside one unwind-containment boundary. Size violations map to `PRESENTATION_TOO_LARGE`; base64, Serde, backend-decoder errors, and unwinding panics map to `PRESENTATION_DESERIALIZATION_FAILED`; structural mismatch maps to `PRESENTATION_STRUCTURE_INVALID`. No raw backend error or panic payload crosses the service API.

Neither HTTP handlers nor `verifier-core` may call `serde_bare::from_slice` or any backend decoder directly. The production panic strategy must support unwinding for this boundary, or decoding must be isolated in a worker process; an aborting panic cannot be caught in process.

---

# 14. Replay State Machine

```mermaid
stateDiagram-v2
    [*] --> ISSUED: request created
    ISSUED --> CONSUMED: valid proof + atomic consume
    ISSUED --> EXPIRED: expiry reached
    CONSUMED --> [*]
    EXPIRED --> [*]
```

Invalid proof attempts do not transition state.

A scheduled cleanup may delete expired rows after the benchmark/audit retention period.

---

# 15. Policy Compiler

One module transforms `VerificationRequestV1.policy` into backend statements.

The compiler has no free-form expression language in v1.

Supported operations are explicitly enumerated:

```text
EDUCATION_LEVEL_BETWEEN
ANNUAL_INCOME_AT_LEAST
SAME_HOLDER_BINDING
CREDENTIAL_VALID_ON_DAY
DISCLOSE_DEGREE_NAME      # optional demo mode
```

This avoids parsing an unnecessary general policy DSL.

## 15.1 Main policy

```text
education credential definition in trusted accepted set
employment credential definition in trusted accepted set
6 <= isced_level <= 8
annual_income_inr >= 800000
same hidden holder link secret
education valid on verifier day
employment valid on verifier day
no raw credential disclosure
```

Income threshold remains request-configurable.

---

# 16. Statement Compiler Constants

Store all protocol constants in the shared `protocol` crate, mirror them in `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`, and snapshot-test them.

```text
SIG_EDU = sig.education
SIG_EMP = sig.employment
EQ_LINK = eq.holder_link_secret

RANGE_LOGICAL_EDU_ISCED = education.isced_level
RANGE_LOGICAL_EMP_INCOME = employment.annual_income_inr
RANGE_LOGICAL_EDU_VALID_FROM = education.valid_from_day
RANGE_LOGICAL_EDU_VALID_UNTIL = education.valid_until_day
RANGE_LOGICAL_EMP_VALID_FROM = employment.valid_from_day
RANGE_LOGICAL_EMP_VALID_UNTIL = employment.valid_until_day

REQUEST_SCHEMA_ID_PREFIX = ppdidzkp:req:v1:
```

For each exact range logical name `X`:

```text
commit statement ID = "commit." || X
range statement ID  = "range."  || X

message generator domain =
    "PPDIDZKP-V1:commit:" || X || ":message"

blinder generator domain =
    "PPDIDZKP-V1:commit:" || X || ":blinder"
```

`X` never includes `commit.` or `range.`. Holder and verifier derive:

```text
PresentationSchema.id =
    REQUEST_SCHEMA_ID_PREFIX
    || BASE64URL_NO_PAD(request_digest)
```

They call the same `protocol` crate implementation and do not carry ad-hoc formatting logic.

Add golden/snapshot tests for every claim index, statement ID, range logical name, generator-domain string, request digest prefix, schema-ID prefix and formatting result, JCS integer boundary, canonical route set, and presentation-size limit. Also serialize the generated presentation schema for a known request and compare its digest to a checked-in golden value. A golden-value change requires an explicit architecture decision record and, where cryptographically relevant, a revalidation run.

---

# 17. Wallet Vault Build Plan

## Step 1 — vault creation

- user selects password;
- generate 16-byte KDF salt;
- derive 32-byte key using Argon2id 64 MiB/t=3/p=4;
- generate encrypted key-check record;
- initialize SQLite schema.

## Step 2 — encrypted record layer

Every encrypted record:

```text
record_id: random UUID
record_type: enum
record_version: integer
nonce: 24 random bytes
ciphertext: XChaCha20-Poly1305 output
AAD: record_type || record_id || record_version
```

## Step 3 — stored objects

Encrypted:

- holder link secret;
- education credential;
- employment credential;
- private wallet settings if sensitive.

Public/cacheable:

- DID docs;
- issuer definitions;
- policy templates.

## Step 4 — UI boundary

Tauri commands:

```text
create_vault
unlock_vault
lock_vault
list_credential_summaries
start_issuance
complete_issuance
inspect_verification_request
approve_and_create_presentation
```

Do not expose a generic `read_vault_record` command to frontend code.

---

# 18. Verifier Database Build Plan

Tables:

```sql
CREATE TABLE verification_requests (
    request_id TEXT PRIMARY KEY,
    canonical_request_json BLOB NOT NULL,
    request_digest BLOB NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE TABLE trusted_issuer_definitions (
    issuer_did TEXT NOT NULL,
    credential_profile TEXT NOT NULL,
    profile_version INTEGER NOT NULL,
    definition_digest TEXT NOT NULL,
    verification_method_id TEXT NOT NULL,
    trust_status TEXT NOT NULL,
    trust_valid_from INTEGER NOT NULL,
    trust_valid_until INTEGER,
    PRIMARY KEY (credential_profile, definition_digest)
);

CREATE TABLE verification_audit (
    audit_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    completed_at INTEGER NOT NULL,
    overall INTEGER NOT NULL,
    reason_codes_json TEXT NOT NULL,
    latency_us INTEGER NOT NULL
);
```

SQLite transactions are required for the atomic consume operation.

---

# 19. Issuer Data Fixtures

Keep issuer source data separate so the holder never chooses authoritative claims.

Example university fixture:

```json
{
  "local_subject_ref": "uni-001",
  "degree_name": "B.Tech",
  "field_of_study": "Computer Engineering",
  "isced_level": 6,
  "graduation_day": 20300,
  "valid_from_day": 20454,
  "valid_until_day": 20818
}
```

Employer fixture:

```json
{
  "local_subject_ref": "emp-A17",
  "annual_income_inr": 1200000,
  "employment_start_day": 20500,
  "valid_from_day": 20454,
  "valid_until_day": 20818
}
```

The two local subject references deliberately differ.

Do not add a hidden common Aadhaar/PAN-like identifier merely to simplify the demo.

---

# 20. Main Demo Story

The demo should be understandable in a few minutes.

1. Open holder wallet.
2. Show no credentials initially.
3. Obtain university credential through blind issuance.
4. Obtain employer credential through blind issuance.
5. Show only safe credential summaries in wallet.
6. Verifier creates request: Bachelor's-equivalent or above, income at least ₹800,000/year, both current, same hidden holder.
7. Wallet resolves and authenticates verifier request.
8. Consent screen explicitly says what will and will not be revealed.
9. Holder approves.
10. Local proof-generation timing is shown.
11. Verifier receives one presentation, not two credentials.
12. Verifier shows structured result.
13. Show hidden-value panel confirming verifier does not receive exact income/link secret/raw credential.
14. Replay the same accepted proof and show rejection.
15. Change the requested threshold and show old proof fails.
16. Optional: disclose `degree_name` to demonstrate selective disclosure separately from predicate proof.

---

# 21. Required Negative-Demo Cases

Keep a deterministic demo mode for at least these failures:

- low income;
- ISCED level 5;
- mismatched link secrets;
- expired education credential;
- untrusted university definition;
- replayed proof;
- changed audience or threshold.

The UI should display high-level reason codes rather than raw cryptographic exceptions.

---

# 22. Testing Pyramid

## Unit tests

- JCS/digest deterministic vectors;
- JCS safe-integer boundary and out-of-range rejection;
- epoch-day conversion;
- fixed claim indexes;
- generator-domain strings;
- DID JWK parsing;
- trust-policy matching;
- vault AEAD failure cases;
- request state transitions.

## Crypto adapter tests

- archived Iteration-4 matrix remains green;
- issuer public JSON round-trip;
- encrypted, versioned JSON issuer-state round-trip;
- independent presentation-schema reconstruction;
- serialization tampering;
- direct external use of backend presentation decoders is forbidden by code ownership/review checks;
- malformed, truncated, random range-proof, and oversized payloads reject without uncaught panic or process termination;
- a valid proof still verifies after each hostile decode attempt.

## Integration tests

- university issuance -> wallet;
- employer issuance -> wallet;
- wallet -> verifier proof;
- DID resolver + definition authentication;
- trust rejection;
- replay.

## Adversarial tests

- every request-field mutation;
- malformed DID document;
- wrong DID relationship;
- fake definition signed by wrong key;
- altered vault ciphertext;
- concurrent duplicate submissions;
- presentation length-limit bypass attempts and malformed-proof panic containment.

---

# 23. Benchmark Architecture

Benchmarks are separate from interactive UI.

```mermaid
flowchart LR
    FIX[Deterministic fixtures]
    BM[Benchmark Runner]
    CR[Crypto Adapter]
    E2E[In-process E2E Harness]
    OUT[CSV/JSON Results]

    FIX --> BM
    BM --> CR
    BM --> E2E
    CR --> OUT
    E2E --> OUT
```

The benchmark runner writes machine-readable results first. Plots/tables are generated later from stored raw data so benchmark execution is never coupled to presentation/report formatting.

---

# 24. Benchmark Scenarios

## B0 — full disclosure

Transfer full credential payloads and validate signatures/policy directly.

## B1 — education proof only

One signature proof + ISCED + education validity.

## B2 — employment proof only

One signature proof + income + employment validity.

## B3 — two independent proofs

B1 + B2 separately.

## B4 — compound without equality

Two credentials and all ranges in one presentation, no link equality.

## B5 — final compound

Two credentials + equality + all ranges.

## B6 — final compound + optional disclosed degree

Measure selective-disclosure delta.

## B7 — stretch revocation

Final compound + non-revocation proof if implemented.

This progression isolates the cost of each feature.

---

# 25. Metrics File Format

Each run row should include:

```text
run_id
scenario
iteration
rust_version
project_git_sha
credx_revision
cpu_model
prove_us
verify_us
wire_bytes
peak_rss_kib
issuer_resolution_us
wallet_decrypt_us
end_to_end_us
success
```

Store as CSV plus a JSON environment manifest.

---

# 26. Privacy Disclosure Matrix

Create a report table like:

| Data | Full disclosure | Final compound proof |
|---|---|---|
| University issuer | visible | visible |
| Employer issuer | visible | visible |
| Exact degree | visible | hidden by default |
| Education threshold result | derivable | visible result |
| Field of study | visible | hidden |
| Exact income | visible | hidden |
| Income threshold result | derivable | visible result |
| Link secret | potentially exposed if naïvely transferred | hidden |
| Employment start | visible | hidden |
| Validity dates | visible | hidden values; validity proven |
| Revocation ID | visible in raw credential | hidden |
| Raw credentials | transferred | not transferred |

---

# 27. Security Review Checklist Before Final Demo

- [ ] No holder secret in logs.
- [ ] No exact income in verifier logs.
- [ ] No raw credentials sent in proof flow.
- [ ] `Issuer::new` absent from normal server startup path.
- [ ] Frozen public definition is not replaced after issuance.
- [ ] Verifier uses trusted definition, not holder-supplied parameters.
- [ ] All presentation statement IDs deterministic.
- [ ] All range generators deterministic.
- [ ] 32-byte nonce generated with CSPRNG.
- [ ] Request digest recomputed from stored request.
- [ ] Audience included in request digest.
- [ ] Verification day included in request digest.
- [ ] Trust status checked separately from crypto result.
- [ ] Request consume is atomic.
- [ ] `revocation_status` says `NOT_CHECKED` unless implemented.
- [ ] Wallet is locked before screenshots/recording unrelated to demo.
- [ ] DID resolver rejects unexpected relationship/key usage.
- [ ] Dependency lockfiles committed.

---

# 28. Implementation Milestones

## Milestone 0 — Iteration-4 crypto validation

**Status:** COMPLETE — PASSED on 2026-08-19.

**Archived deliverable:** exact PoC source, output, environment capture, hashes, and lockfile.

Acceptance:

- all PoC checks pass;
- proof size/timings recorded;
- no fundamental backend blocker.

## Milestone 1 — Domain + protocol foundation

Build:

- workspace;
- domain model;
- credential profile constants;
- request model;
- JCS/digest;
- statement compiler extracted from PoC;
- test vectors.

Acceptance:

- deterministic schema reconstruction test passes across two independently created objects/processes.

## Milestone 2 — Issuer definition + DID identity

Build:

- Ed25519 key handling;
- DID JWK model;
- did:web resolver;
- signed issuer definitions;
- definition digest;
- trust registry.

Acceptance:

- valid definition accepted;
- wrong DID/key/relationship/digest rejected.

## Milestone 3 — University and employer issuance services

Build:

- one-time bootstrap;
- state persistence;
- synthetic subject DB;
- issuance sessions;
- blind issuance endpoints.

Acceptance:

- wallet-side CLI test obtains both valid credentials;
- holder cannot select authoritative income/degree values.

## Milestone 4 — Encrypted wallet core

Build:

- SQLite;
- Argon2id vault;
- XChaCha record encryption;
- link-secret management;
- credential store.

Acceptance:

- wrong password fails;
- tampered record fails;
- restart persistence works;
- no plaintext credentials in SQLite inspection.

## Milestone 5 — Verifier core

Build:

- request creation;
- request signing;
- SQLite state;
- verification pipeline;
- atomic consume;
- structured result.

Acceptance:

- headless end-to-end valid flow passes;
- replay and mutated-request tests pass.

## Milestone 6 — Tauri holder UI

Build:

- vault create/unlock;
- credential summaries;
- issuance screens;
- verifier request inspection;
- consent;
- proof generation status/result.

Acceptance:

- frontend has no direct access to raw secret key material;
- complete human demo works without command-line intervention except starting services.

## Milestone 7 — Adversarial suite

Build all mandatory negative cases and concurrency replay test.

Acceptance:

- entire security test matrix green;
- reason codes correct.

## Milestone 8 — Benchmark + baselines

Build automated scenarios B0-B6 and optional B7.

Acceptance:

- machine-readable raw results;
- reproducible environment manifest;
- no benchmark target invented before measurement.

## Milestone 9 — Revocation stretch

Only start when all core gates are green.

Acceptance if implemented:

- active credential non-revocation succeeds;
- revoked credential fails;
- authenticated dynamic revocation state;
- overhead benchmarked separately.

## Milestone 10 — Final documentation/paper/demo

Update:

- technical spec implementation-status appendix;
- architecture diagrams;
- evaluation tables;
- threat model;
- literature comparison;
- project contribution;
- demo script.

---

# 29. Suggested Build Order Inside Each Milestone

Use vertical slices rather than building entire UIs before security logic.

Recommended pattern:

```text
domain type
 -> pure unit test
 -> adapter/service implementation
 -> integration test
 -> negative test
 -> UI exposure last
```

For cryptographic behavior, always establish a failing negative test before calling a feature complete.

---

# 30. Architecture Decision Records

Create `docs/adr/` and record any future change that touches:

- credential claim ordering;
- cryptographic backend revision;
- domain-separation strings;
- request digest fields;
- statement IDs;
- trust semantics;
- DID method;
- revocation behavior;
- wallet KDF parameters;
- proof serialization.

Suggested ADR format:

```text
Status
Context
Decision
Alternatives considered
Security impact
Compatibility impact
Required migration/tests
```

Do not change a frozen protocol value only because a library API becomes inconvenient.

---

# 31. Deployment Topology for Final Demo

```mermaid
flowchart LR
    subgraph Laptop[Demo Machine]
        W[Holder Wallet]
        U[University Issuer :8101]
        E[Employer Issuer :8102]
        V[Verifier :8200]
    end

    HTTPS[HTTPS DID/Definition Hosting]

    W <-->|HTTP/HTTPS demo APIs| U
    W <-->|HTTP/HTTPS demo APIs| E
    W <-->|HTTP/HTTPS verification| V

    U -. publish .-> HTTPS
    E -. publish .-> HTTPS
    V -. publish .-> HTTPS

    W -->|resolve verifier DID| HTTPS
    V -->|resolve issuer DIDs| HTTPS
```

For local development, fixture resolution may replace external HTTPS. The final standards-oriented demo should resolve at least one real `did:web` over HTTPS if practical.

---

# 32. Demo Resilience Plan

Because final presentations should not depend entirely on network availability:

- cache authenticated DID docs/definitions with displayed cache age;
- keep a deterministic offline fixture mode clearly marked as demo/test mode;
- record benchmark results before presentation day;
- preserve a successful proof trace without secret data;
- retain negative-test output;
- never silently fall back from a failed live DID trust check to fixture trust in production/demo-normal mode.

---

# 33. Panel-Question Architecture Answers

## “Why not blockchain?”

The verification problem is solved by signed credentials, DIDs, explicit trust, and local ZK presentations. Putting proof generation or verification on-chain would add public metadata, cost, and complexity without being required for the research objective.

## “Is DID enough to trust a university?”

No. DID resolution authenticates key control. The verifier's contextual trust registry separately decides which credential-definition digest is accepted for an education profile.

## “How do you know both credentials are for the same person?”

Each supported issuer authenticates the holder during issuance and blindly signs the same wallet-generated hidden link secret. The compound presentation proves equality of that hidden secret across the two authentic credentials. The system calls this same-subject binding under the trusted-issuance assumption; it does not claim biometric human binding.

## “Why use AnonCreds if it already solves ZKP?”

AnonCreds provides cryptographic building blocks. The project defines the DID-authenticated credential-definition layer, contextual trust model, concrete profiles, request-to-statement compiler, verifier/session binding, replay lifecycle, encrypted wallet, structured decision semantics, threat model, adversarial suite, and comparative evaluation. The upstream project still tracks higher-level W3C mapping and presentation-request format as open work.

## “What is actually new?”

The contribution is the bounded system architecture and its evaluated combination of multi-issuer trust, hidden holder binding, compound predicates, deterministic session binding, and privacy-preserving end-to-end verification, not a new signature equation.

---

# 34. Freeze Rules

The architecture is frozen after the successful Iteration-4 result unless one of these occurs:

1. a regression shows that the exact archived compound PoC no longer works under the pinned dependency snapshot;
2. a security test demonstrates that the request context is not cryptographically bound as specified;
3. the backend serialization cannot safely round-trip the required public/credential objects;
4. a new requirement is imposed by the academic supervisor that changes the research problem.

Normal implementation inconvenience is not a reason to redesign the architecture.

---

# 35. Immediate Next Actions

1. Begin Production Milestone 1 by creating the final Cargo workspace and its initial `domain-model`, `credential-profiles`, and `crypto-adapter` crates.
2. Keep the archived Iteration-4 PoC, validated `Cargo.lock`, output, and hashes read-only; use `--locked` for reproduction.
3. Encode the exact credential-profile claim indexes and fixed statement/generator identifiers as named protocol constants.
4. Extract the tested statement-building and serialization behavior into `crypto-adapter`; do not rewrite the relation from memory.
5. Implement the bounded panic-safe presentation-decoding boundary before exposing verifier deserialization to HTTP input.
6. Implement issuer bootstrap persistence as versioned JSON plaintext protected by authenticated encryption at rest.
7. Use RED/GREEN slices for each new production behavior; the archived PoC is evidence and is not rewritten as the production module.

---

# Appendix A. Post-Iteration-4 Implementation Contract

- Iteration 4 is complete and shall not be presented as pending work.
- The exact proof relation, claim ordering, statement identifiers, verifier-request binding, DID authentication versus trust separation, and revocation boundary remain normative.
- Only `crypto-adapter` may depend directly on `credx`, `blsful`, or `bulletproofs-bls`.
- `credential-profiles` is a standalone backend-independent crate and owns exact profile and claim-index semantics.
- `PresentationSchema.id` is exactly `"ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)`.
- The six range logical names and their twelve generator domains are exact constants; logical names never include `commit.` or `range.`.
- Integer-valued members of JCS-hashed/signed objects remain within `[-9007199254740991, 9007199254740991]`.
- Blind issuance must use `Issuer::blind_sign_credential()` and must not directly call `BlindCredentialRequest::verify()`.
- Presentation transport remains Serde BARE; issuer secret-state persistence is versioned Serde JSON plaintext under encryption at rest.
- Issuer/verifier Ed25519 keys and independent 32-byte service master secrets use explicit non-overwriting bootstrap and fail-closed load lifecycles; ordinary startup never regenerates them.
- `crypto_adapter::decode_presentation_bounded()` is the only untrusted presentation decode path and enforces encoded/decoded size limits, panic containment, structural validation, and stable error mapping.
