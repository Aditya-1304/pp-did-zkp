# PP-DID-ZKP Master Source of Truth v2.0

## Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP

**Document role:** Authoritative engineering, security, research, implementation, evaluation, and paper-building reference  
**Research cut-off:** 12 September 2026  
**Repository snapshot audited:** `Aditya-1304/pp-did-zkp` at `87fb7fd4dc9ae6c197d5ee96c7b4ef350bbeca92` (`milestone 9 done`)  
**Frozen baseline backend:** `credx` 0.2.1 at `691297a7f9ffcc1f51a5d30741086402d64544c9`  
**Current stable proof profile:** `credx-bbs-v1`  
**Status of this file:** New source of truth. It supersedes old documents for current status, audit findings, performance direction, and future changes. Historical frozen v1 values remain authoritative where this file explicitly marks them as unchanged.

---

# 0. How to Use This Document

This document is intentionally large. It has four jobs at once:

1. explain the entire project to a person who has never seen it;
2. specify enough exact behavior that another engineer can rebuild the project from scratch;
3. preserve the validated `credx-bbs-v1` baseline as reproducible research evidence;
4. define the safe path for performance optimization and the research paper without silently weakening security.

The first half is the **current normative source of truth**. The appendices include the older project documents and the earlier performance report as archived evidence. Those appendices are retained so that no useful rationale, literature note, panel answer, implementation detail, or design history is lost. If an archived appendix contradicts the current normative sections, the current normative sections win.

## 0.1 Authority order from now on

When implementing or writing the paper, use this authority order:

1. **This Master Source of Truth v2.0**, especially Parts A-M and the resolved-issue register.
2. **Current repository code and tests at the audited/frozen commit** for statements about what is actually implemented.
3. **Current benchmark evidence** committed under `benchmark-results/` for statements about measured performance.
4. **Archived Iteration-4 validation evidence** for the original backend feasibility and original frozen relation.
5. `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md` for unchanged `credx-bbs-v1` constants.
6. `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md` for historical v1 semantics not superseded here.
7. `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md` for historical architecture rationale.
8. `PP_DID_ZKP_BUILD_TO_50_PERCENT.md` only as historical implementation sequencing.
9. `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.1_Post_Iteration4.md` for explanations, literature, and panel preparation where not superseded here.
10. `improvement.md` as the first performance-research pass. Several conclusions from it are explicitly corrected in this master document.

A change to an already validated cryptographic constant, credential claim order, request digest rule, statement identity, trust meaning, wire encoding, or security relation requires an explicit ADR, new proof-profile/version decision when applicable, new golden vectors, and a new validation event.

## 0.2 Source snapshots incorporated

| Source | SHA-256 of uploaded snapshot | Role |
|---|---|---|
| `PP_DID_ZKP_AI_START_HERE.md` | `ccd868692b4364d1939aed05f55589af579f7f138b920e8e01dd3d1a778e38a0` | Historical AI handoff, now stale on milestone status |
| `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md` | `c37e9fd0cdb78511117770557fb9167b92b58e780ee15740c464a20eeaf60379` | Frozen v1 constants |
| `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md` | `a8ab50b9867768ec230901b9d42252c5cab3f392accf5ab4eb0cd3f2e4a309fe` | Historical v1 normative spec |
| `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md` | `9714e39123a4955c9fe7b3029bb44dc9b73d9c81cdf76378ff8abd2a94b88929` | Historical architecture plan |
| `PP_DID_ZKP_BUILD_TO_50_PERCENT.md` | `7bd5668ef0edf2bfe58ba323e8ae53a6d6a25dd006ddba039fb06541790c8da7` | Historical sequencing plan |
| `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.1_Post_Iteration4.md` | `4af05392ab98738bb62c5e06b4e66424cc9b92f209c4dd43cba89e2fa981d91f` | Full rationale/literature archive |
| `improvement.md` | `ca5ba6a3f18de8ad5d0f782ce74b64c56116676757b9d43e586e910e6ffd745f` | Earlier performance study |
| `SKILL.md` | `43619bdc0e33a922ce87297900ca4a3f555277c4287ba40e0e2b0cfdefc849c6` | Research methodology used for this revision |

---

# Part A. Research Contract and Practical Conclusion

## 1. Research contract

**Topic:** Privacy-preserving, multi-issuer decentralized-identity verification using anonymous credentials and zero-knowledge proofs, with a specific focus on preserving the security relation while reducing proving latency.

**Decision supported:** What architecture should be treated as the project source of truth now that Milestones 0-9 are substantially implemented, and what changes are safe and worthwhile for performance and the final research paper?

**Scope:** University education credential + employer income credential; local holder wallet; DID-authenticated service metadata; contextual verifier trust; blind hidden holder binding; six private numeric predicates; replay-safe signed verification requests; optional privacy-preserving revocation; Rust implementation; benchmark and paper methodology.

**Time horizon:** Current implementation through 12 September 2026, plus explicitly versioned next-stage performance work.

**Constraints:** Preserve credential authenticity, hidden holder binding, request/audience/nonce binding, privacy, issuer trust semantics, replay resistance, hostile-input safety, and revocation correctness. Do not trade correctness or security for speed.

## 2. Practical conclusion

The project should **not** be rewritten.

The system architecture is fundamentally sound. The current release benchmark shows that B5 cryptographic proof creation is about **1.224 s median** and verification is about **125.5 ms median**, with about **1.351 s median cryptographic end-to-end time** on the recorded i7-13620H benchmark machine. The user's interactive ~6 s observation is therefore not the same metric and must be decomposed before optimization claims are made.

The dominant cost is the current **six-predicate `credx` range layer**, not the hidden cross-credential equality. B4 -> B5 adds only about 9.8 ms median proving time. The equality relation is an important security property and must stay.

The next safe optimization sequence is:

1. preserve `credx-bbs-v1` as the immutable baseline;
2. instrument the full UX path and benchmark release/production builds only;
3. maintain a project-pinned fork of the exact `credx` revision and fix its range-linkage guard bug;
4. cache public deterministic generator material and replace repeated JSON issuer comparison with a typed/fingerprinted static identity;
5. add profile/domain validation needed for narrower proofs;
6. introduce a **new proof profile**, tentatively `credx-bbs-domain-range-v2`, for direct-delta range proofs with domain-sized widths and aggregation;
7. benchmark post-challenge parallel range proving/verification without changing transcript order;
8. only after that, evaluate Dock BBS+/Bulletproofs++ as a separate experimental backend profile;
9. treat Vega, zk-creds, and Crescent as important state-of-the-art comparators and future redesign options, not drop-in replacements;
10. rerun the final paper benchmark from a clean Git tree on the exact frozen commit.

No measured speedup is claimed for the proposed v2 path until it is implemented and benchmarked.

---

# Part B. Project Definition, Contribution, and Boundaries

## 3. One-sentence project definition

The project is a framework in which a holder locally stores credentials issued by independent trusted organizations and produces one request-bound zero-knowledge presentation proving that the credentials are authentic, are bound to the same hidden wallet secret, satisfy private education/income/time predicates, and optionally satisfy private non-revocation, without sending the raw credentials or hidden values to the verifier.

## 4. Problem being solved

Traditional verification commonly asks for documents even when a relying party needs only a decision. A degree certificate or salary record reveals names, identifiers, exact values, dates, fields of study, employer metadata, and other facts that are irrelevant to a single eligibility decision.

The project converts that workflow from **document disclosure** to **cryptographic predicate verification**.

Example policy:

- education level is Bachelor's-equivalent or above, represented by ISCED `6 <= L <= 8`;
- annual income is at least a verifier-selected threshold `I >= T`;
- education credential is valid on the verifier-selected day;
- employment credential is valid on the verifier-selected day;
- both independently issued credentials contain the same hidden wallet-generated holder binding;
- both credentials were signed under issuer definitions accepted by the verifier;
- the presentation is fresh and bound to the exact verifier request.

## 5. What is actually contributed

The contribution is **not** a new signature scheme, a new accumulator, or a new mathematical ZKP primitive.

The contribution is a bounded, implemented, testable, and measurable systems/security architecture that integrates:

- privacy-native credentials;
- blind holder-secret issuance;
- multi-issuer proof composition;
- hidden cross-credential equality;
- hidden numeric predicates;
- deterministic request-to-proof compilation;
- DID-authenticated service keys;
- contextual issuer trust separate from DID resolution;
- local encrypted wallet custody;
- verifier audience/nonce/request binding;
- replay-safe request state;
- bounded hostile presentation decoding;
- optional dynamic privacy-preserving revocation;
- controlled baselines and performance decomposition.

The stronger paper story after Milestone 8 is that the project also experimentally identifies the dominant cost of compound private verification and evaluates performance improvements without weakening the relation.

## 6. Core research questions

- **RQ1, compound verification:** Can independently issued credentials be verified in one private presentation while proving equality of a hidden holder binding?
- **RQ2, performance:** What compute, memory, and wire overhead does the compound private relation add over full disclosure and simpler private baselines, and where is that cost concentrated?
- **RQ3, session security:** Does binding to a signed semantic request, verifier identity/audience, nonce, expiry, and atomic request state prevent replay and policy/context substitution?
- **RQ4, privacy:** Which values are hidden, which are intentionally visible, and which metadata may still permit correlation?
- **RQ5, revocation:** What additional correctness requirements and overhead arise when private non-revocation is added?
- **RQ6, optimization:** Which performance improvements preserve the same security semantics, and when does a new proof profile outperform source-level optimization enough to justify migration?

## 7. Explicit non-goals

The project does not claim to solve:

- physical or biometric human binding;
- deliberate transfer of the whole wallet and secret by a malicious holder;
- real government ID integration;
- Aadhaar/PAN/passport/OCR/PDF verification;
- a production global issuer-governance network;
- issuer truthfulness about real-world facts;
- issuer hiding;
- network anonymity or browser fingerprinting;
- post-quantum security;
- production HSM/mobile secure-element integration;
- full OpenID4VCI/OpenID4VP interoperability;
- byte-level W3C BBS Data Integrity conformance;
- blockchain/on-chain verification.

The final paper must preserve these boundaries.

---

# Part C. Current System Architecture

## 8. Architecture at a glance

```mermaid
flowchart LR
    U[University Issuer]:::issuer
    E[Employer Issuer]:::issuer
    W[Holder Wallet\nTauri + React + Rust]:::wallet
    V[Verifier Service]:::verifier
    T[(Contextual Trust Registry)]:::trust
    R[(Request / Replay DB)]:::data
    UD[University DID / Definition]:::identity
    ED[Employer DID / Definition]:::identity
    VD[Verifier DID]:::identity

    U -->|blind education credential| W
    E -->|blind employment credential| W
    V -->|signed VerificationRequestV1| W
    W -->|one B5 presentation| V

    U --> UD
    E --> ED
    V --> VD

    UD -->|authenticate issuer material| W
    ED -->|authenticate issuer material| W
    VD -->|authenticate request key| W

    UD -->|bootstrap-authenticated / refreshable material| V
    ED -->|bootstrap-authenticated / refreshable material| V
    T --> V
    R --> V

    classDef issuer fill:#eef7fb,stroke:#4788a8,color:#173d4c;
    classDef wallet fill:#eef8ee,stroke:#5b9863,color:#224b29;
    classDef verifier fill:#f1edfb,stroke:#806cad,color:#39275f;
    classDef trust fill:#fff4df,stroke:#b48b47,color:#5d4210;
    classDef data fill:#fff7e8,stroke:#b48b47,color:#5d4210;
    classDef identity fill:#eaf3ff,stroke:#6f9ed6,color:#17365d;
```

### Important implementation truth

The `did-resolver` crate contains a hardened live `did:web` resolver, but the current verifier runtime at the audited commit loads authenticated issuer DID documents and issuer definitions from bootstrap-persisted files rather than performing a live network resolution for every presentation. The holder demo obtains DID documents from the configured service endpoints and authenticates their keys/relationships before use. Therefore:

- it is correct to say **live did:web resolution is implemented and benchmarkable**;
- it is not correct to say **every production demo verification currently performs a fresh network DID resolution**;
- the current verifier behavior is better described as **pinned authenticated trust material loaded at bootstrap**, with a separate resolver capability available for network-refresh modes.

This distinction must be preserved in the paper.

## 9. Four planes

### 9.1 Identity and trust plane

Answers:

- which DID controls the relevant Ed25519 key;
- which key purpose is authorized (`assertionMethod` for issuer definitions, `authentication` for verifier requests);
- whether a specific signed issuer-definition digest is trusted for a credential profile.

DID resolution and trust are deliberately separate.

### 9.2 Credential plane

Owns:

- fixed credential profiles;
- one-time issuer bootstrap;
- blind signing of the wallet link secret;
- issuer-authoritative claims;
- encrypted holder storage.

### 9.3 Presentation plane

Owns:

- signed verification request;
- exact request digest and nonce;
- consent;
- deterministic proof-schema construction;
- local proof creation;
- bounded presentation wire format.

### 9.4 Decision plane

Owns:

- server-stored request authority;
- trust decisions;
- proof verification;
- optional revocation-state authentication;
- atomic `ISSUED -> CONSUMED` replay transition;
- structured result.

## 10. Current Rust workspace

At the audited commit the production workspace contains:

```text
crates/
  domain-model
  credential-profiles
  protocol
  crypto-adapter
  did-resolver
  issuer-definition
  trust-policy
  issuer-service
  wallet-core
  request-auth
  verifier-core
  benchmark-core

apps/
  university-issuer
  employer-issuer
  verifier-service
  holder-wallet/src-tauri

holder frontend/
  React + TypeScript + Vite

tools/
  milestone3-wallet-cli

experiments/
  iteration4-poc   # excluded from production workspace
```

The architectural dependency rule remains non-negotiable: **only `crypto-adapter` may import `credx`, `blsful`, or `bulletproofs-bls`.**

```mermaid
flowchart LR
    DM[domain-model]
    CP[credential-profiles]
    P[protocol]
    CA[crypto-adapter]
    DR[did-resolver]
    ID[issuer-definition]
    TP[trust-policy]
    IS[issuer-service]
    WC[wallet-core]
    RA[request-auth]
    VC[verifier-core]
    APPS[apps]
    CX[credx / blsful / bulletproofs-bls]

    CP --> DM
    P --> DM
    CA --> DM
    CA --> CP
    CA --> P
    CA --> CX
    DR --> DM
    ID --> DM
    ID --> P
    ID --> DR
    TP --> DM
    IS --> CA
    IS --> ID
    WC --> CA
    WC --> RA
    WC --> ID
    VC --> CA
    VC --> RA
    VC --> ID
    VC --> TP
    APPS --> IS
    APPS --> WC
    APPS --> VC
```

## 11. Current milestone status

The August documents saying “Milestone 1 active” are historical. Current repository history and code show the project has progressed through the Milestone-9 cryptographic revocation extension.

| Milestone | Current interpretation |
|---|---|
| Iteration 4 / M0 | Completed and archived |
| M1 domain/protocol foundation | Implemented |
| M2 DID/issuer definition/trust | Implemented |
| M3 issuer services/blind issuance | Implemented |
| M4 encrypted wallet core | Implemented |
| M5 verifier request/trust/replay core | Implemented |
| M6 Tauri holder UI | Implemented |
| M7 adversarial/integration hardening | Substantially implemented; final paper gate still requires a clean full rerun |
| M8 benchmark campaign B0-B6 | Implemented; committed result set exists |
| M9 optional B7 cryptographic revocation extension | Cryptographic code + tests + benchmark runner implemented; final committed M9 result set and complete public network/state lifecycle are not yet evidenced |
| M10 final optimization/paper/demo freeze | Not complete; this document defines the path |

Do not equate the Git commit message “milestone 9 done” with “production revocation deployment complete.” The current B7 code is a strong cryptographic extension, but the public verifier route remains B5 and the anti-rollback helper is not wired into persisted verifier state.

---

# Part D. Exact Stable v1 Protocol

## 12. Stable versions and core constants

```text
REQUEST_VERSION                    = PPDIDZKP-REQUEST-V1
ISSUER_DEFINITION_VERSION          = IssuerCredentialDefinitionV1
EDUCATION_PROFILE                  = EducationCredentialV1
EMPLOYMENT_PROFILE                 = EmploymentIncomeCredentialV1
PROOF_PROFILE                      = credx-bbs-v1
CREDX_VERSION                      = 0.2.1
CREDX_GIT_REVISION                 = 691297a7f9ffcc1f51a5d30741086402d64544c9

JCS_INTEGER_MIN                    = -9007199254740991
JCS_INTEGER_MAX                    =  9007199254740991
REQUEST_DIGEST_DOMAIN              = "PPDIDZKP-REQUEST-V1\\0"
ISSUER_DEFINITION_DIGEST_DOMAIN    = "PPDIDZKP-ISSUER-DEFINITION-V1\\0"
REQUEST_DIGEST_BYTES               = 32
REQUEST_NONCE_BYTES                = 32
REQUEST_DEFAULT_LIFETIME_SECONDS   = 300
REQUEST_SCHEMA_ID_PREFIX           = "ppdidzkp:req:v1:"

MINIMUM_ISCED_LEVEL                = 6
MAXIMUM_ISCED_LEVEL                = 8
DEFAULT_MINIMUM_ANNUAL_INCOME_INR  = 800000

PRESENTATION_ENVELOPE_VERSION      = PPDIDZKP-PRESENTATION-V1
MAX_PRESENTATION_BASE64URL_CHARS   = 87382
MAX_PRESENTATION_DECODED_BYTES     = 65536
CORE_REVOCATION_STATUS             = NOT_CHECKED
```

Exact derivations:

```text
request_digest =
    SHA256("PPDIDZKP-REQUEST-V1\\0" || RFC8785_JCS(VerificationRequestV1))

PresentationSchema.id =
    "ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)
```

The nonce is a separate fresh 32-byte transaction value and is passed to the backend proof transcript. Request digest and nonce are not substitutes for each other.

## 13. Credential profiles

### 13.1 `EducationCredentialV1`

| Index | Claim | Backend meaning | Privacy behavior |
|---:|---|---|---|
| 0 | `revocation_id` | Revocation claim | hidden |
| 1 | `holder_link_secret` | Scalar blind claim | blind + hidden |
| 2 | `isced_level` | Number | hidden range |
| 3 | `degree_name` | Hashed claim | hidden by default / optional disclosure |
| 4 | `field_of_study` | Hashed claim | hidden |
| 5 | `graduation_day` | Number | hidden |
| 6 | `valid_from_day` | Number | hidden range |
| 7 | `valid_until_day` | Number | hidden range |

Credential semantic domains:

```text
isced_level:     0 .. 8
UTC epoch day:   0 .. 100000
```

### 13.2 `EmploymentIncomeCredentialV1`

| Index | Claim | Backend meaning | Privacy behavior |
|---:|---|---|---|
| 0 | `revocation_id` | Revocation claim | hidden |
| 1 | `holder_link_secret` | Scalar blind claim | blind + hidden |
| 2 | `annual_income_inr` | Number | hidden lower bound |
| 3 | `employment_start_day` | Number | hidden |
| 4 | `valid_from_day` | Number | hidden range |
| 5 | `valid_until_day` | Number | hidden range |

Credential semantic domains:

```text
annual_income_inr:  0 .. 1,000,000,000,000
UTC epoch day:      0 .. 100000
```

The cross-credential equality always links claim index `1` in both credentials.

## 14. Holder binding and its exact claim

The wallet creates one high-entropy random scalar `holder_link_secret`. Both issuers independently authenticate their local subject during the simulated issuance process and blind-sign that same secret without learning it in plaintext.

The proof establishes:

> both valid signed credentials contain the same hidden holder-controlled secret and the presenter knows the witness required for the presentation.

The project may call this **same-subject binding under the trusted-issuance assumption**. It must not call it biometric proof, legal identity proof, or unconditional proof that two documents belong to one physical human.

## 15. B5 statement graph

The current B5 relation is exactly 15 statements:

```text
2 SignatureStatements
1 EqualityStatement
6 CommitmentStatements
6 RangeStatements
```

Fixed IDs:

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

Logical range names:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

For v1 logical name `X`:

```text
message_generator_domain = "PPDIDZKP-V1:commit:" || X || ":message"
blinder_generator_domain = "PPDIDZKP-V1:commit:" || X || ":blinder"
```

No random statement IDs or generator domains are allowed.

## 16. Exact B5 relation

Let:

- `C_U` = education credential;
- `C_E` = employment credential;
- `pk_U`, `pk_E` = authenticated/trusted frozen issuer public snapshots;
- `s_U`, `s_E` = hidden holder link secrets;
- `L` = hidden ISCED level;
- `I` = hidden annual income;
- `D` = public verifier-selected verification day;
- `T` = public minimum income threshold.

Then the core relation is:

```text
ValidBBS(pk_U, C_U)
AND ValidBBS(pk_E, C_E)
AND s_U = s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom(C_U) <= D
AND D <= validUntil(C_U)
AND validFrom(C_E) <= D
AND D <= validUntil(C_E)
```

The proof is additionally bound to the request-derived schema ID and exact 32-byte nonce.

## 17. What the verifier learns and does not learn

Learns:

- education issuer identity/accepted definition;
- employment issuer identity/accepted definition;
- profile types;
- policy itself;
- that the education predicate succeeds;
- that the income predicate succeeds;
- that both credentials share the hidden link binding;
- that both credentials are valid on `D`;
- request/audience/session context;
- final trust/policy result.

Does not receive in normal B5:

- raw credentials;
- holder link secret;
- exact income;
- exact ISCED level;
- degree name by default;
- field of study;
- graduation date;
- employment start date;
- validity date values;
- revocation IDs;
- a holder DID.

Repeated BBS proofs are randomized, but issuer/profile/policy/network metadata can still correlate users. The correct claim is **credential-layer cryptographic unlinkability subject to metadata limitations**, not global anonymity.

---

# Part E. Identity, Trust, Issuance, Wallet, and Verification

## 18. DID identity is not trust

The trust chain is intentionally explicit:

```text
DID identifier
  -> DID document
  -> verification method authorized for the correct relationship
  -> signed project object
  -> canonical digest
  -> verifier-local accepted definition digest
  -> credential proof under that definition
  -> policy decision
```

`DID resolved = true` never means `issuer trusted = true`.

The project uses:

- issuer definition signature key under DID `assertionMethod`;
- verifier request signature key under DID `authentication`;
- Ed25519 JWK (`kty=OKP`, `crv=Ed25519`) for those ordinary service signatures;
- `did:web` as the network-oriented method;
- `did:key` only for deterministic fixtures/tests.

This is aligned with DID Core's separation of verification relationships.

## 19. Issuer credential definition

`IssuerCredentialDefinitionV1` is the bridge between an institutional DID and the backend-specific public credential parameters.

Conceptually:

```json
{
  "version": "IssuerCredentialDefinitionV1",
  "issuer_did": "did:web:university.example",
  "credential_profile": "EducationCredentialV1",
  "credential_profile_version": 1,
  "proof_suite": "credx-bbs-v1",
  "credx_revision": "691297a7f9ffcc1f51a5d30741086402d64544c9",
  "issuer_public": { "...": "frozen IssuerPublic<BbsScheme>" },
  "valid_from": 0,
  "valid_until": 0,
  "verification_method": "did:web:university.example#credential-definition-key"
}
```

Digest:

```text
definition_digest =
  SHA256("PPDIDZKP-ISSUER-DEFINITION-V1\\0" || JCS(definition_body))
```

The issuer signs the digest with the DID assertion key. The verifier does not accept arbitrary holder-supplied `IssuerPublic` material as authoritative.

## 20. Static issuer definition versus dynamic revocation state

The pinned backend's `IssuerPublic<BbsScheme>` contains both static credential-verification material and a dynamic revocation accumulator. Issuance mutates the issuer revocation registry.

The project therefore freezes the **initial public snapshot** as the credential-definition identity and treats dynamic accumulator state separately.

This invariant must remain true for B5 and B7:

```text
static credential definition identity != current dynamic accumulator state
```

A credential's later embedded issuer snapshot must never silently redefine the trusted credential definition.

## 21. Contextual trust registry

The verifier stores trust keyed by `(credential_profile, issuer_definition_digest)` and checks:

- issuer DID;
- profile and profile version;
- verification-method ID;
- administrative trust state (`ACTIVE`, `SUSPENDED`, `REVOKED`);
- trust validity interval.

A university trusted for education is not automatically trusted for employment/income.

### Current implementation boundary

At bootstrap the demo verifier builds trust entries from the two authenticated issuer definitions supplied to it. This is a valid deterministic prototype configuration, but it is not a production governance system. A production-like deployment would require explicit administrative provisioning, update authorization, audit history, and key/definition rotation procedures.

## 22. Service bootstrap and secret lifecycle

Each long-lived issuer/verifier service has an explicit bootstrap mode and a load-only serve mode.

### Issuer bootstrap creates once

- backend BBS issuer secret state;
- initial frozen `IssuerPublic<BbsScheme>`;
- Ed25519 definition-signing key;
- DID document/public key;
- signed issuer credential definition;
- independent 32-byte service master secret.

### Verifier bootstrap creates once

- Ed25519 request-signing key;
- verifier DID document;
- independent 32-byte service master secret;
- trust registry based on explicitly supplied authenticated definitions;
- request-state database.

Ordinary startup does **not** regenerate missing state. Missing, unreadable, unauthentic, mismatched, or malformed required state is fatal before the HTTP listener binds.

## 23. Service secret storage

Persistent issuer backend state and Ed25519 keys are encrypted with XChaCha20-Poly1305 under a service-local 32-byte master secret.

The implementation uses:

- fresh 24-byte XChaCha nonce per encryption;
- AAD binding storage version + role + service ID + object type + key ID;
- zeroizing master-secret buffers;
- non-overwriting bootstrap;
- Unix `0600` mode for newly created master-secret files;
- atomic encrypted-state replacement via write + `fsync` + rename + parent directory sync.

Issuer secret inner encoding remains versioned Serde JSON; it is never persisted as plaintext and never persisted using the presentation's Serde BARE encoding.

### Issuer persistence failure rule added by this audit

Blind signing mutates backend revocation state in memory. The current service correctly attempts to persist that mutation **before** returning the credential response. However, if persistence fails, the in-memory state has already advanced while disk state has not.

The normative rule from this document is now:

> If post-signing issuer-state persistence fails, the issuer process enters a fail-closed poisoned state and MUST refuse further issuance until it is restarted/recovered from the last authenticated durable state. It must not continue issuing from the divergent in-memory state.

An even stronger future implementation may use candidate-state/copy-on-write commit semantics if the backend can support them safely.

A crash after durable persistence but before the response can leave an unused issuance in the issuer's state. That is operationally wasteful but does not weaken credential authenticity; the holder never received a usable credential from that failed request.

## 24. Blind issuance flow

The issuer owns authoritative education/employment claims. The holder cannot submit its own salary or degree as authoritative data.

```mermaid
sequenceDiagram
    participant W as Holder Wallet
    participant I as Issuer
    participant S as Issuer Subject Store
    participant P as Durable Issuer State

    W->>I: fetch DID + signed definition
    W->>W: authenticate definition
    W->>I: simulated login / issuance-session request
    I->>S: authenticate local subject
    S-->>I: issuer-authoritative subject data
    I-->>W: one-time short-lived issuance_session_id
    W->>W: load hidden holder_link_secret
    W->>W: create blind credential request
    W->>I: session ID + blind request
    I->>I: Issuer::blind_sign_credential()
    I->>P: atomically persist mutated issuer state
    P-->>I: durable success
    I-->>W: BlindCredentialBundle
    W->>W: finalize/unblind and validate
    W->>W: encrypt credential locally
```

`BlindCredentialRequest::verify()` is never called directly by project code. The validated integration path is `Issuer::blind_sign_credential()`.

## 25. Issuance session properties

For the prototype:

- subject authentication is synthetic/demo-only;
- university and employer use independent local subject references;
- no common Aadhaar/PAN-like identifier is introduced;
- issuance sessions are short-lived and one-time;
- the server consumes the session before blind signing;
- each credential receives a random hidden revocation identifier.

Real institutional SSO/identity proofing is explicitly outside scope.

## 26. Wallet security model

The holder wallet is Tauri 2 + React/TypeScript/Vite with secret-bearing logic in Rust.

### Vault key derivation

Initial KDF profile is the RFC 9106 second recommended Argon2id configuration:

```text
memory = 64 MiB
iterations = 3
parallelism = 4
salt = 16 random bytes
output = 32 bytes
```

### Record protection

Sensitive records use XChaCha20-Poly1305 with:

- 32-byte key;
- fresh 24-byte nonce;
- AAD covering record identity/type/version;
- rejection on authentication failure.

Sensitive plaintext includes:

- holder link secret;
- education credential;
- employment credential.

Exact hidden salary and link secret are not plaintext index columns.

### Lock semantics

- wallet starts locked;
- explicit lock is supported;
- app closes locked;
- idle auto-lock default is 10 minutes;
- decrypted long-lived state is cleared on lock where practical;
- password strings entering Tauri commands are wrapped in zeroizing buffers.

### Frontend boundary

The JavaScript UI receives display-safe summaries and results. The final `PresentationEnvelopeV1` is generated in Rust and submitted from Rust directly to the verifier; it is not returned to JavaScript.

## 27. Wallet remote-service networking modes

The current Tauri network layer intentionally supports both `http` and `https` service base URLs for the local demo. It disables redirects, has bounded response sizes, and sets connect/request timeouts, but an arbitrary base URL is still more permissive than a production identity wallet should be.

This document now defines two explicit modes:

### 27.1 `DEMO_LOCAL`

Allowed:

- localhost/controlled LAN HTTP endpoints;
- manually entered base URLs;
- service-hosted `/.well-known/did.json` fetched from that configured endpoint.

The UI/demo must visibly identify this as test/demo networking.

### 27.2 `NETWORK_HARDENED`

Required before claiming production-like network behavior:

- HTTPS only;
- configured/approved service origins or a DID-derived endpoint policy;
- no redirects;
- no environment proxy surprises;
- DNS/private-network defenses equivalent to the hardened `DidWebResolver` when untrusted identifiers can trigger fetches;
- bounded body/timeouts;
- certificate validation through the normal TLS stack;
- explicit policy for DID/document refresh and key rotation;
- **never treat a DID document returned by an arbitrary configured service base URL as authoritative merely because its `id` string matches the claimed DID**;
- after obtaining a verifier request, resolve `request.verifier.did` from its canonical DID method location and authenticate the request under that independently resolved document;
- after obtaining an issuer definition, resolve `definition.issuer_did` independently and authenticate the definition under that resolved DID document;
- bind the signed request audience/verifier identity to the transport/service origin expected by the wallet, unless an explicitly designed relay transport is being used.

The audited Tauri demo path currently fetches `/.well-known/did.json` from the manually configured service base URL. That is acceptable only in `DEMO_LOCAL`. In an internet-facing wallet, a malicious endpoint could otherwise serve a self-consistent forged DID document claiming another `did:web` identifier. The signature would then prove control of the attacker's supplied key, not control of the canonical `did:web` key.

This closes DID-origin substitution, relay/phishing, SSRF, and general service-origin confusion classes that are acceptable only in the controlled local demo.

## 28. Verification request

The verifier creates and stores `VerificationRequestV1` before handing it to the wallet.

Important fields:

```text
version
request_id
verifier.did
verifier.audience
created_at
expires_at
verification_day
nonce (32 random bytes, base64url)
proof_profile
policy ID/version
education accepted definition digests and exact 6..8 bounds
employment accepted definition digests and minimum income threshold
require_same_holder_binding = true
require_current_validity = true
```

The verifier signs the canonical request digest with an Ed25519 key authorized under its DID `authentication` relationship.

## 29. Request authentication and consent

The wallet:

1. obtains the server-stored request state;
2. rejects consumed/expired request state;
3. in `DEMO_LOCAL`, obtains the verifier DID document from the controlled service endpoint; in `NETWORK_HARDENED`, independently resolves `request.verifier.did` through the canonical DID-method resolver;
4. authenticates the exact request digest and Ed25519 signature;
5. verifies the DID `authentication` relationship;
6. obtains issuer definitions and, in `NETWORK_HARDENED`, independently resolves each `definition.issuer_did` rather than trusting a DID document supplied by the same arbitrary service origin;
7. authenticates both issuer definitions and checks that the exact definition digests are accepted by the signed request;
8. checks signed verifier audience/origin expectations for the active transport mode;
9. constructs a display-safe consent description;
10. on approval, authenticates the same context again before proof creation;
11. uses a one-shot pending consent handle.

This prevents a UI from describing one policy while the prover executes another.

## 30. New mandatory request-domain checks

The audit found one domain-validation gap that matters especially for the optimized range profile.

Current shared `validate_request_v1()` validates JCS integer safety, time ordering, nonce representation, definition digest representation, fixed ISCED 6..8, and required booleans. The verifier's own request creator separately checks the income threshold domain. The shared validator does not yet universally enforce:

```text
0 <= verification_day <= 100000
0 <= minimum_annual_income_inr <= 1_000_000_000_000
```

These constraints are already the V1 credential semantic domains. They must be checked before proof compilation, especially for externally authenticated requests and for `credx-bbs-domain-range-v2` where proof widths rely on those bounds.

### Required implementation rule

Because `protocol` intentionally does not reverse-depend on `credential-profiles`, implement one of these safe designs:

- a higher-level shared request/profile validation function in a crate allowed to depend on both `protocol` and `credential-profiles`; or
- explicit identical checks in wallet and verifier proof-entry paths, backed by shared profile-domain helpers from `credential-profiles` and cross-crate tests.

Do **not** duplicate numeric literals ad hoc across UI/service code.

## 31. Presentation envelope and untrusted decode boundary

B5 presentation bytes use Serde BARE and strict unpadded base64url transport.

`crypto_adapter::decode_presentation_bounded()` is the sole allowed attacker-controlled decode path.

Order of defense:

1. exact presentation/proof-profile version;
2. encoded length limit;
3. strict no-pad URL-safe base64 decode;
4. decoded length limit;
5. backend Serde BARE decode inside `catch_unwind`;
6. exact proof/statement/disclosure structure validation;
7. cryptographic verification, also panic-contained.

Stable error categories separate too-large, deserialization, structural, and cryptographic failures.

### Panic profile rule

The current in-process containment depends on unwind-capable panics. Do not globally switch production to `panic="abort"` while hostile backend decode/verify remains in-process. If abort semantics are later desired, isolate dependency decoding/verification inside a worker process so a crash cannot terminate the verifier service.

## 32. Verifier pipeline

```mermaid
flowchart TB
    IN[Receive request_id + presentation] --> LOAD[Load server-stored request]
    LOAD --> STATE[Require ISSUED and not expired]
    STATE --> CTX[Compare request_digest/context]
    CTX --> ID[Authenticate issuer definitions]
    ID --> TRUST[Evaluate contextual trust]
    TRUST --> SCHEMA[Compile deterministic schema]
    SCHEMA --> DECODE[Bounded panic-contained decode]
    DECODE --> VERIFY[Composite proof verification]
    VERIFY --> CAS[Atomic ISSUED -> CONSUMED]
    CAS --> RESULT[Structured result]
```

The holder does not submit an alternate policy or authoritative issuer key material with the presentation. The server-stored request is the source of truth.

## 33. Replay state

```mermaid
stateDiagram-v2
    [*] --> ISSUED: signed request stored
    ISSUED --> CONSUMED: valid proof + trust + atomic CAS
    ISSUED --> EXPIRED: time passes
    CONSUMED --> [*]
    EXPIRED --> [*]
```

The database accepts a proof only if an atomic update changes exactly one row from `ISSUED` to `CONSUMED`. Concurrent valid duplicate submissions may both complete expensive cryptography, but only one may win the state transition.

Failed proofs must never consume the request.

## 34. Structured result semantics

Do not collapse all dimensions into one generic `valid` flag.

The result separately represents:

- request authentication/freshness/state;
- cryptographic proof validity;
- issuer definition authentication;
- contextual issuer trust;
- hidden holder binding;
- predicate satisfaction;
- revocation status;
- final `overall`.

In current B5, predicate subfields are set `true` after the complete compiled cryptographic relation verifies. The paper should phrase them as **conditions established by successful verification of the compiled relation**, not as six independently returned backend booleans.

---

# Part F. Revocation: Implemented Cryptography and Missing Production Lifecycle

## 35. Stable core versus B7

The mandatory stable B5 profile remains:

```text
revocation_status = NOT_CHECKED
```

Milestone 9 adds an optional B7 relation. It does not mutate B5.

B7 adds exactly two hidden accumulator-membership statements:

```text
revocation.education
revocation.employment
```

so the relation grows from 15 to 17 statements.

## 36. Dynamic `RevocationStateV1`

Current M9 defines signed dynamic state including:

```text
version
issuer_definition_digest
sequence_number
updated_at
accumulator
signature_verification_method
signature
```

The state is domain-separated under:

```text
PPDIDZKP-REVOCATION-STATE-V1\0
```

and signed under the issuer DID `assertionMethod` key. The verifier authenticates the exact expected issuer-definition digest so state for one credential definition cannot be substituted for another definition under the same DID.

B7 schema identity is separately domain-separated and bound to the exact selected accumulator states.

## 37. Revocation witness behavior

- a credential has a hidden revocation claim;
- the issuer maintains an accumulator;
- after unrelated revocation, an active credential's witness can be refreshed against the new accumulator;
- a revoked credential cannot obtain a valid refreshed membership witness;
- B7 creation verifies that the credential's current witness matches exactly the signed accumulator state selected for the presentation;
- B7 verification proves hidden membership without disclosing the revocation identifier.

## 38. Critical anti-rollback requirement

A valid signature on a revocation state proves who signed it, not that it is the newest state. An attacker who can supply an old still-valid signed accumulator could otherwise attempt stale-state verification.

The project already implements and unit-tests:

```text
ensure_revocation_state_not_rollback(previous, candidate)
```

which rejects lower sequence numbers, conflicting equal-sequence states, and decreasing update timestamps.

However, at the audited commit this helper is not wired into a persisted production verifier state lifecycle.

### B7 may be called production-ready only after all of the following exist

1. issuer publishes an authenticated current revocation-state endpoint/object;
2. verifier independently obtains the state or uses a trusted cache, rather than treating holder-supplied state as authoritative;
3. verifier persists last accepted state digest/sequence per issuer-definition digest;
4. every candidate state is authenticated and checked against the persisted previous state;
5. a maximum acceptable state age/freshness policy is defined;
6. rollback/conflict/future/stale state has stable errors and negative tests;
7. holder has a defined way to obtain current state and refresh witnesses;
8. public API/proof-profile semantics distinguish B5 and B7 explicitly;
9. the signed verification request itself explicitly states whether non-revocation is required, so the consented relation and verifier relation cannot differ;
10. B7 is not exposed under the frozen `PPDIDZKP-REQUEST-V1` + `credx-bbs-v1` contract as though revocation were already part of that signed policy; promotion requires a new versioned request/proof-profile contract or an equally explicit versioned policy extension;
11. B7 benchmark evidence is committed from a clean run.

Until then, the accurate statement is:

> The project implements and tests the B7 privacy-preserving revocation cryptographic path and benchmark runner, while the default public verifier flow remains B5 and reports `NOT_CHECKED`. B7 is not yet a complete signed request/consent protocol.

### 38.1 Why request-version semantics matter for B7

`VerificationRequestV1` currently signs the B5 policy but has no field saying that fresh private non-revocation is mandatory. The optional verifier method can choose a B7 schema only because the caller passes authenticated revocation states out of band. That is acceptable for an internal extension test and benchmark, but not for a public protocol claiming that the holder consented to, and the verifier enforced, one exact signed policy.

A production B7 promotion therefore needs a new explicit contract. The safest rule is:

```text
PPDIDZKP-REQUEST-V1 + credx-bbs-v1
    => B5 only, revocation_status = NOT_CHECKED

Any request that requires private non-revocation
    => new versioned request/proof-profile semantics
       containing an authenticated revocation requirement
       and freshness policy.
```

The exact future identifier is an ADR decision, but it must not silently reuse the frozen v1 meaning.

## 39. Revocation architecture after hardening

```mermaid
sequenceDiagram
    participant I as Issuer
    participant RS as Signed Revocation State Publication
    participant W as Wallet
    participant V as Verifier
    participant DB as Verifier Revocation Cache

    I->>I: revoke ID / advance accumulator
    I->>RS: publish signed RevocationStateV1(seq, accumulator)

    W->>RS: obtain current authenticated state
    W->>I: obtain/refresh witness through defined protocol
    W->>W: check witness against selected state

    V->>RS: independently obtain or refresh state
    V->>V: authenticate DID assertionMethod signature
    V->>DB: compare to last accepted seq/digest/time
    DB-->>V: previous state
    V->>V: enforce no rollback + freshness
    V->>DB: persist accepted state

    W->>V: B7 presentation bound to exact signed state
    V->>V: verify B7 under exact accepted accumulator
```

---

# Part G. Performance Evidence and Root-Cause Analysis

## 40. Formal Milestone-8 environment

The committed M8 run records:

```text
CPU:               Intel Core i7-13620H
physical cores:    10
logical CPUs:      16
RAM:               ~16 GiB
OS/kernel:         Arch Linux, Linux 7.2.3-arch1-2 x86_64
rustc:             1.95.0
Cargo:             1.95.0
backend revision:  691297a7f9ffcc1f51a5d30741086402d64544c9
build profile:     release
warmups:           5
samples/scenario:  100
repeats:           3
proof encoding:    Serde BARE + strict unpadded base64url
```

The recorded benchmark tree was dirty. Therefore M8 is high-value development/research evidence, but the final publication benchmark must be repeated from a clean frozen tree.

## 41. M8 baseline measurements

| Scenario | Median prove | Median verify | Median crypto E2E | Wire | Main meaning |
|---|---:|---:|---:|---:|---|
| B0 | 0.271 ms | 5.992 ms | 6.265 ms | 6,404 B | full disclosure |
| B1 | 693.344 ms | 68.565 ms | 762.004 ms | 5,395 B | education proof only |
| B2 | 479.831 ms | 49.565 ms | 529.304 ms | 5,234 B | employment proof only |
| B3 | 1,140.312 ms | 114.717 ms | 1,255.726 ms | 10,629 B | two independent private proofs |
| B4 | 1,214.684 ms | 121.661 ms | 1,338.521 ms | 10,583 B | compound without hidden equality |
| B5 | **1,224.483 ms** | **125.520 ms** | **1,351.207 ms** | **10,643 B** | final compound |
| B6 | ~1,231.306 ms | ~126.182 ms | ~1,358.984 ms | measured in result set | B5 + disclosed degree |

B5 serialized binary payload is 7,982 bytes before base64url transport.

## 42. The interactive ~6 s observation is not the M8 cryptographic baseline

Do not write “proof generation takes six seconds” in the paper unless a separately instrumented full UX benchmark shows exactly that and identifies the build mode and stages.

The formal M8 release result is roughly:

```text
B5 proof generation:    1.224 s median
B5 verification:        0.126 s median
crypto E2E:             1.351 s median
```

The interactive delay can include:

- development/non-optimized build;
- wallet unlock/decrypt;
- request HTTP calls;
- verifier request authentication;
- issuer material fetch/parsing;
- schema compilation;
- repeated public-generator derivation;
- credential loading;
- proof creation;
- serialization/base64;
- HTTP submission;
- verifier decode/verification;
- SQLite replay state;
- frontend state/rendering.

Instrument these stages before assigning blame.

## 43. Equality is not the performance problem

B4 -> B5 adds approximately:

```text
1,224.483 ms - 1,214.684 ms = 9.799 ms
```

That is below 1% of B5 median proving time.

Removing hidden holder equality would destroy one of the strongest project guarantees for almost no useful latency gain.

**Decision: keep equality.**

## 44. Current range cost

The pinned `credx` range implementation hardcodes 64-bit Bulletproofs for every numeric predicate and constructs `BulletproofGens` inside every range operation.

The six logical predicates expand to seven 64-bit values because the two-sided ISCED relation proves both lower and upper components.

```text
ISCED two-sided:      2 x 64 = 128 bits
income lower bound:   1 x 64 =  64 bits
four date bounds:     4 x 64 = 256 bits
-------------------------------------
current effective range vector = 448 bits
```

This is grossly larger than the business domains require.

The current statement compiler also derives 12 deterministic curve generators on every compile:

```text
6 ranges x (message_generator + blinder_generator) = 12
```

Those domains are invariant public protocol material.

## 45. Current `credx` linkage guard bug

Source inspection of the pinned exact revision found:

```rust
if statement.claim != commitment_builder.statement.claim
    && statement.signature_id != commitment_builder.statement.reference_id
{
    return Err(...);
}
```

For a range statement to be linked correctly, both the signature reference and claim index must match. Rejection should happen when **either** is wrong, not only when both are wrong.

The project compiler currently constructs the correct graph deterministically, so this is not evidence of a current application exploit. It is nevertheless a correctness defect at the backend API boundary.

### Required fork patch

Use logical OR:

```rust
if claim_mismatch || signature_reference_mismatch {
    reject
}
```

Required tests:

- correct signature reference + wrong claim index -> reject;
- wrong signature reference + correct claim index -> reject;
- both correct -> accept;
- both wrong -> reject.

This fix is mandatory before relying on a project-maintained range fork.

## 46. Protocol-preserving optimizations for `credx-bbs-v1`

The following do **not** require changing the public proof relation when implemented correctly:

### 46.1 Cache `BulletproofGens`

Do not construct 64-bit generator sets for every prove/verify operation. Use immutable lazy public parameter caches in the pinned fork.

### 46.2 Cache the 12 v1 commitment generators

The six logical domains are fixed. Hash-to-curve results can be initialized once and reused.

### 46.3 Replace JSON hot-path static issuer comparison

Current code serializes two `IssuerPublic` objects to `serde_json::Value`, removes `revocation_registry`, and compares JSON trees on every proof creation.

Replace with:

- direct typed comparison of immutable fields; or
- a canonical static identity fingerprint computed once when trusted issuer material is loaded.

The dynamic accumulator remains excluded.

### 46.4 Precompile request-invariant schema material

Issuer-public objects, statement names, claim references, and generator material are stable. Threshold/day values are request-dependent. Cache/templates may separate invariant from request-dependent work.

Only public material may be precomputed before consent. Secret-dependent proof state must not be prepared speculatively unless a proof system explicitly supports safe rerandomizable reusable preparation.

### 46.5 Post-challenge parallelism

Do not parallelize transcript construction or reorder Fiat-Shamir contributions.

Safe experimental shape:

```text
A. build statements/commitments in canonical order
B. derive the shared challenge exactly as today
C. generate independent heavy range proofs in parallel
D. reinsert outputs in canonical statement order
```

Apply the analogous strategy on verification only after reconstructing the expected transcript/challenge in canonical order.

Benchmark worker counts `1, 2, 4, 6` at minimum. The i7-13620H is a hybrid CPU; maximum logical-thread count is not automatically fastest.

### 46.6 Production compiler profile

Keep normal `--release` as the reproducible paper baseline. Separately benchmark a deployment profile such as:

```toml
[profile.production]
inherits = "release"
opt-level = 3
lto = "fat"
codegen-units = 1
```

Also test `RUSTFLAGS="-C target-cpu=native"` only as a machine-specific deployment experiment. If used, report it explicitly.

PGO should be considered only after the final workload is stable and must be trained on a representative mix of B5/B6/B7, issuance, and hostile decode/verify workloads.

Do not use `panic="abort"` while the current in-process hostile-input containment relies on unwinding.

---

# Part H. New Optimized Proof Profile: `credx-bbs-domain-range-v2`

## 47. Why a new proof profile is required

Changing range representation, proof widths, aggregation, generator grouping, or transcript descriptors is not merely a compiler optimization. It changes the cryptographic presentation protocol.

Therefore the baseline stays:

```text
credx-bbs-v1
```

and the proposed optimized path is independently versioned, tentatively:

```text
credx-bbs-domain-range-v2
```

The name is provisional until the ADR is accepted. The important property is that v1 remains reproducible and immutable.

## 48. Important correction to the earlier performance report

The earlier `improvement.md` said narrower numeric proofs would necessarily require `EducationCredentialV2` / `EmploymentIncomeCredentialV2`.

That conclusion is too broad.

The current V1 credential profiles already validate finite semantic domains:

```text
ISCED:   0 .. 8
dates:   0 .. 100000
income:  0 .. 1e12
```

A presentation may use those already-authenticated domain guarantees to choose narrower **proof widths** without changing the signed credential representation.

Therefore:

- changing only presentation proof representation/width/aggregation -> new **proof profile**, not necessarily new credential profile;
- changing the credential claim semantic domain itself -> new **credential profile version**.

Existing V1 credentials are expected to remain reusable under `credx-bbs-domain-range-v2`, but this is a design hypothesis until cross-profile issuance/presentation tests confirm it.

## 49. Direct-delta range construction

The pinned backend maps a signed integer `v` into a scalar through:

```text
zero_center(v) = (v as u64) XOR 2^63
```

For all project numeric domains, values are non-negative, so:

```text
z(v) = 2^63 + v
```

Suppose the existing linked Pedersen commitment is:

```text
C = z(v)G + bH
```

where `C` is already cryptographically linked to the hidden signed BBS message.

### 49.1 Lower bound `v >= L`

Derive publicly:

```text
C_lower = C - z(L)G
        = (v - L)G + bH
```

Then prove:

```text
0 <= v - L < 2^n
```

### 49.2 Upper bound `v <= U`

Derive publicly:

```text
C_upper = z(U)G - C
        = (U - v)G - bH
```

Then prove:

```text
0 <= U - v < 2^n
```

The blinding is `-b` for the upper transformed commitment.

### 49.3 Two-sided bound `L <= v <= U`

Prove both ordered deltas:

```text
[v - L, U - v]
```

using transformed commitments derived from the same original linked commitment.

The transcript must bind the exact order and descriptor labels so a prover/verifier cannot permute semantic meanings.

## 50. Mandatory safety conditions for delta proofs

Before deriving deltas:

- validate the credential profile semantic domain;
- validate request threshold/day inside that domain;
- use checked integer subtraction before converting to unsigned proof values;
- reject negative/out-of-domain values rather than relying on field modular arithmetic;
- bind lower/upper public values to the authenticated request;
- bind original commitment identity, transformed commitment identity, bit width, and ordered semantic descriptor into the v2 transcript;
- verify that the original commitment is still linked to the correct signature statement and exact claim index.

The v2 design is invalid if it permits proving a range about an arbitrary unlinked value.

## 51. Domain-sized widths

Using the already frozen credential domains:

### ISCED

Policy is exactly 6..8. Each delta is at most 2.

Bulletproof API's minimum supported width is 8 bits:

```text
2 deltas x 8 bits = 16 bits
```

### Dates

Every supported date and `verification_day` is inside 0..100000. A validity delta is therefore at most 100000.

16 bits is too small (`65535`), so use 32 bits:

```text
4 date deltas x 32 bits = 128 bits
```

### Income

Credential maximum is `1,000,000,000,000`. The worst allowed delta may require about 40 bits. The standard Bulletproof API permits 8/16/32/64, so income remains 64 bits:

```text
1 x 64 bits = 64 bits
```

### Total

```text
v1 effective range bits = 448
v2 proposed range bits  = 208
reduction                = 240 bits = 53.57%
```

This is a reduction in logical range dimension, **not a claim of 53.57% lower latency**. Fixed costs, commitment linkage, transcript work, MSM behavior, serialization, and parallelism affect real performance.

## 52. Aggregation plan

The Bulletproof API supports aggregation where both bit width `n` and number of values `m` are powers of two.

Proposed grouping:

```text
ISCED group:   n = 8,  m = 2
Date group:    n = 32, m = 4
Income group:  n = 64, m = 1
```

This reduces six logical range-proof objects to three Bulletproof proof objects.

### 52.1 Date group values in canonical order

```text
1. D - education.valid_from_day
2. education.valid_until_day - D
3. D - employment.valid_from_day
4. employment.valid_until_day - D
```

### 52.2 Shared Pedersen bases

Standard aggregated Bulletproof APIs use one Pedersen generator pair for all values in an aggregate. Current v1 intentionally derives a different generator pair for each logical claim.

Therefore v2 must define a new generator protocol, for example:

```text
PPDIDZKP-V2:range-group:isced:message
PPDIDZKP-V2:range-group:isced:blinder
PPDIDZKP-V2:range-group:dates:message
PPDIDZKP-V2:range-group:dates:blinder
PPDIDZKP-V2:range-group:income:message
PPDIDZKP-V2:range-group:income:blinder
```

Exact strings must be frozen only after implementation review.

Each original hidden signed claim still requires a separate proof link from the BBS witness into its commitment. Sharing public Pedersen bases does not mean sharing blinders; every claim commitment keeps independent blinding randomness.

## 53. v2 generator caching

The `bulletproofs-bls` generator API is reusable across smaller bit widths and aggregation sizes. A single immutable public generator set with capacity `64` bits and at least `4` parties may be sufficient for all three proposed groups, subject to exact fork API verification.

Do not assume this without tests. Required test matrix:

```text
(8,2)
(32,4)
(64,1)
```

for both prove and verify with the same cached set.

## 54. v2 transcript requirements

The v2 transcript/schema must bind at least:

- public proof-profile version;
- complete request-derived schema identity;
- issuer public definition identities;
- original linked claim statement IDs;
- ordered group descriptor;
- public threshold/day values;
- group bit width;
- group generator-domain identity;
- transformed commitments;
- independent verifier nonce.

Never derive semantic ordering from map iteration that can change independently across implementations.

## 55. v2 acceptance gates

`credx-bbs-domain-range-v2` cannot replace v1 until all of these pass:

### Functional

- valid B5-equivalent relation succeeds;
- ISCED 5 fails;
- income just below threshold fails;
- income exactly threshold succeeds;
- date exact boundary succeeds;
- one-day-before/after boundary negatives fail;
- mismatched holder secrets fail.

### Linkage

- correct signature ID + wrong claim fails;
- wrong signature ID + correct claim fails;
- arbitrary unlinked value cannot satisfy predicate;
- transformed upper/lower commitment cannot be swapped;
- date aggregate order permutation fails.

### Context

- nonce mutation fails;
- verifier DID/audience mutation fails;
- threshold mutation fails;
- verification day mutation fails;
- accepted definition mutation fails;
- proof-profile mutation fails.

### Serialization/process safety

- bit flip/truncation/random proof reject;
- oversized input rejects before backend decode;
- hostile decode cannot terminate service;
- subsequent valid proof still verifies.

### Compatibility

- existing V1 credentials can create v2 presentation, if that remains the design;
- v1 verifier rejects v2 proof profile;
- v2 verifier rejects v1 presentation when a v2 request was issued;
- v1 golden vectors remain unchanged.

### Performance

Measure at least 300 observations per scenario in the same 5-warmup/100-sample/3-repeat structure and compare on identical hardware.

## 56. v2 performance targets

Targets are engineering goals, not claims:

```text
Primary target: B5-equivalent prover p50 < 500 ms
Stretch target:                         < 250 ms
```

If only low-single-digit or ~10% gains are achieved, a risky cryptographic redesign is not justified. A clear multi-fold gain or at least a robust ~30-40% improvement with equivalent security makes migration worth serious consideration.

---

# Part I. Alternative Proof Backends and State of the Art

## 57. Dock composite proof + Bulletproofs++

Dock's Rust cryptography stack is the strongest close-fit alternate backend found because it already composes:

- BBS/BBS+ signature proofs;
- hidden witness equality across statements;
- numeric bounds;
- Bulletproofs++ bound checks;
- accumulator membership/non-membership;
- parallel execution in its default Rust build.

Its composite system explicitly connects the signed message witness to another proof statement using witness-equality relations. That linkage is essential.

### Why Dock is attractive

It can potentially reproduce the project's core semantics without inventing a custom cross-proof equality protocol.

### Why it is not a drop-in replacement

A likely practical route uses BBS+ for blind issuance and Dock-specific statement/proof serialization. That can change:

- issuance format;
- credential storage;
- wallet adapter;
- issuer state;
- proof wire format;
- revocation integration;
- test vectors.

Therefore define an independent candidate profile, e.g.:

```text
dock-bbsplus-bpp-v1
```

and reproduce B5 before attempting B7.

## 58. Bulletproofs++ evidence

The BP++ paper reports that a standalone 64-bit proof in its secp256k1 implementation takes roughly 4 ms to prove and 0.9 ms to verify and is materially faster/smaller than earlier Bulletproof variants.

Those numbers are **not predictions** for this project because curve, implementation, linkage, transcript, batching, and hardware differ. Their importance is conceptual: hundreds of milliseconds per simple range predicate are not a fundamental property of private range proofs.

## 59. Vega

Microsoft Research's IEEE S&P 2026 Vega work changes an important assumption in the older handbook: general-purpose ZK over existing credentials is not inherently doomed to multi-second online latency.

Reported examples include:

```text
~1920-byte credential: 92 ms prove, 23 ms verify, 108 kB proof
~896-byte credential:  62 ms prove, 17 ms verify, 83 kB proof
```

Vega uses fold-and-reuse proving, rerandomizable once-per-credential precomputation, folding, Spartan, and lookup-centric arithmetization.

### Why Vega is not the immediate migration

Our system would still need to implement:

- the chosen credential signature verification relation;
- two-credential composition;
- same-holder equality;
- six exact predicates;
- request/nonce binding;
- B7-equivalent revocation.

Its reported 83-108 kB proof sizes also exceed the current v1 65,536-byte decoded presentation cap. A Vega-like profile therefore requires a new versioned wire/DoS budget.

Treat Vega as a major state-of-the-art comparator and future full redesign option.

## 60. zk-creds

The IEEE S&P 2023 zk-creds work shows flexible anonymous credentials derived from existing identity infrastructure and reports practical proof/presentation performance, including an age-restricted video case with sub-150 ms `ShowCred` behavior in the paper's setting.

This further invalidates any blanket paper claim that “general-purpose ZK is necessarily slower than anonymous-credential composition.” The correct argument for not switching now is **engineering disruption and mismatch to the already validated architecture**, not an absolute performance impossibility.

## 61. Crescent

Microsoft Crescent upgrades existing JWT/mDL credentials through a heavy once-per-credential preparation step and very fast repeated online presentations.

Preliminary reported examples:

```text
JWT: prepare ~19.2 s, show ~28.5 ms, verify ~11.7 ms
mDL: prepare ~149.7 s, show ~42.7 ms, verify ~18.5 ms
```

This is useful evidence for an offline/online split but not a direct match to our privacy-native BBS issuance architecture.

## 62. Classic CL AnonCreds

Classic CL-style AnonCreds remains a mature comparator because it supports link secrets, hidden predicates, multi-credential presentations, and revocation. It is not the preferred migration because it changes the credential signature family and would complicate interpretation of the existing BBS-focused work.

## 63. Alternatives rejected for the core

### Arbitrary set membership for education

The existing `credx` membership primitive is accumulator membership, not “prove this hidden signed arbitrary string belongs to verifier-provided set `{B.Tech, BE, ...}`.” ISCED numeric semantics remain the simpler defensible core.

### Standalone range proof on another curve

A Ristretto/secp256k1 range proof over `y` is useless unless the system also proves that `y` equals the hidden BLS/BBS signed message `x`. Cross-group/cross-field equality would create additional cryptographic complexity.

### Handwritten new range protocol

Do not implement novel cryptography simply because a paper looks fast. Prefer a maintained composable implementation or a minimal project fork whose security relation can be exhaustively tested.

---

# Part J. Canonical APIs, Flows, Build-from-Scratch Blueprint

## 64. Canonical v1 issuer HTTP surface

Exactly:

```text
GET  /health
GET  /.well-known/did.json
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

Do not resurrect historical aliases.

### `POST /v1/issuance/sessions`

Accepts controlled simulated authentication input and returns a one-time short-lived issuance session linked to an issuer-side local subject.

### `POST /v1/credentials/blind-issue`

Accepts only:

- supported issuance version;
- issuance session ID;
- blind credential request.

The issuer supplies authoritative claims from its own synthetic subject store.

## 65. Canonical v1 verifier HTTP surface

Exactly:

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

There is no mandatory `/v1/results/{request_id}` route in v1.

At the audited commit `/v1/presentations` is the stable B5 path. B7 must not be silently substituted behind the same semantics until its state lifecycle is complete and an explicit version/API decision is made.

## 66. Stable API error families

At minimum maintain stable project errors equivalent to:

```text
INVALID_REQUEST
REQUEST_EXPIRED
REQUEST_ALREADY_CONSUMED
REQUEST_CONTEXT_MISMATCH
VERIFIER_DID_RESOLUTION_FAILED
VERIFIER_SIGNATURE_INVALID
ISSUER_DID_RESOLUTION_FAILED
ISSUER_DEFINITION_INVALID
ISSUER_NOT_TRUSTED
UNSUPPORTED_CREDENTIAL_PROFILE
UNSUPPORTED_PROOF_PROFILE
PRESENTATION_DESERIALIZATION_FAILED
PRESENTATION_TOO_LARGE
PRESENTATION_STRUCTURE_INVALID
PRESENTATION_CRYPTO_INVALID
POLICY_NOT_SATISFIED
CREDENTIAL_TIME_INVALID
REVOCATION_NOT_CHECKED
REVOCATION_STATE_INVALID
REVOCATION_STATE_ROLLBACK
REVOCATION_STATE_STALE
WALLET_LOCKED
VAULT_AUTHENTICATION_FAILED
```

Do not expose raw backend errors or panic payloads through HTTP/UI.

## 67. End-to-end B5 flow

```mermaid
sequenceDiagram
    participant U as University
    participant E as Employer
    participant W as Holder Wallet
    participant V as Verifier
    participant T as Trust Registry
    participant DB as Request DB

    W->>U: authenticate + blind request(holder_link_secret)
    U-->>W: blind education credential
    W->>W: finalize + encrypted store

    W->>E: authenticate + blind request(same holder_link_secret)
    E-->>W: blind employment credential
    W->>W: finalize + encrypted store

    V->>V: build VerificationRequestV1
    V->>DB: persist ISSUED request
    V->>V: sign request digest with DID authentication key
    V-->>W: signed request / request_id

    W->>W: authenticate verifier request + issuer definitions
    W->>W: display exact consent semantics
    W->>W: user approves
    W->>W: load matching credentials in Rust
    W->>W: compile deterministic 15-statement schema
    W->>W: create request+nonce-bound compound proof
    W->>V: PresentationEnvelopeV1

    V->>DB: load authoritative stored request
    V->>T: evaluate issuer definitions
    V->>V: rebuild deterministic schema
    V->>V: bounded decode + verify proof
    V->>DB: atomic ISSUED -> CONSUMED
    DB-->>V: affected rows = 1
    V-->>W: structured result
```

## 68. Full rebuild sequence

A competent engineer should be able to rebuild the project in this order without inventing semantics.

### Stage 0: toolchain and repository

- Rust 1.95.0 for the frozen baseline;
- committed `Cargo.lock`;
- Node/npm for holder frontend;
- no crypto dependency updates during reproduction;
- keep `experiments/iteration4-poc` excluded from the production workspace.

Baseline commands:

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

### Stage 1: domain/profile/protocol

Implement first:

- backend-independent identifiers/newtypes;
- exact two credential profile layouts/indexes/domains;
- RFC 8785 canonicalization/JCS safe-integer gate;
- strict base64url helpers;
- request/definition digests;
- schema ID;
- fixed statement/range logical names;
- presentation size limits;
- stable error categories.

Gate: holder/verifier independent processes reconstruct the same schema fingerprint for identical trusted material and request.

### Stage 2: crypto adapter

Implement:

- exact backend schemas;
- issuer bootstrap wrapper;
- versioned issuer-secret JSON serialization;
- blind issuance wrapper;
- opaque credentials/public parameters;
- exact B5 statement compiler;
- Serde BARE presentation creation;
- sole bounded decode boundary;
- negative/process-safety tests.

No other crate imports `credx`.

### Stage 3: DID/definition/trust

Implement:

- narrow Ed25519 JWK handling;
- DID document model and relationship validation;
- signed issuer definitions;
- did:web resolver with SSRF/DNS-rebinding defenses;
- contextual trust registry.

Gate: key-control authenticity and institutional trust remain separate.

### Stage 4: issuer services

Implement explicit bootstrap and serve modes:

- independent master secret;
- encrypted backend/Ed25519 state;
- synthetic subject store;
- one-time issuance sessions;
- blind issuance;
- persist issuer mutation before response;
- fail-closed poison behavior on persistence failure.

### Stage 5: wallet

Implement:

- Argon2id vault creation/unlock;
- XChaCha encrypted records;
- one hidden holder link secret;
- issuer-material authentication before simulated authentication secret is sent;
- blind issuance finalization;
- display-safe credential summaries;
- request inspection and consent;
- Rust-only proof generation/submission.

### Stage 6: verifier

Implement:

- explicit bootstrap/load-only signing identity;
- authenticated issuer material/trust;
- signed request creation;
- SQLite request persistence;
- stored-request authoritative verification;
- bounded decode + crypto verification;
- atomic replay consume;
- structured results.

### Stage 7: UI and integration

UI is a client of the tested Rust core, not a second implementation of security logic.

Required human demo:

1. create/unlock wallet;
2. issue university credential;
3. issue employer credential;
4. create verifier request;
5. inspect exact consent;
6. approve;
7. generate/send local proof;
8. show structured result;
9. replay same request and show rejection;
10. run deterministic failing cases.

### Stage 8: benchmark

Run B0-B6 from a clean release build and capture environment/raw CSV/JSON before paper tables.

### Stage 9: optional B7

Only claim complete private revocation after the dynamic state distribution, verifier nonrollback persistence, freshness policy, holder witness refresh, and public API semantics are complete.

### Stage 10: performance research/paper freeze

Implement safe source-level optimization first; then v2/alternate backend experiments under equivalent-security gates.

## 69. Current repository invariants future contributors must preserve

- no backend crypto imports outside `crypto-adapter`;
- no raw credentials in normal verification HTTP flow;
- no plaintext holder link secret outside unlocked Rust memory;
- no service key generation on ordinary startup;
- no holder-supplied authoritative degree/income claim at issuance;
- no holder-supplied policy as verifier source of truth;
- no DID-success-equals-trust shortcut;
- no random production statement IDs;
- no alternate presentation decoder;
- no silent proof-profile mutation;
- no B7 `NON_REVOKED` result without authenticated current state;
- no publication benchmark from an undocumented/dirty environment without clearly labeling it.

---

# Part K. Threat Model and Strict Security Audit

## 70. Trust assumptions

Security depends on these assumptions:

- issuer BBS and Ed25519 private state is protected;
- verifier request-signing private key is protected;
- issuers authenticate the correct real/demo subject during issuance;
- issuer-authoritative source data is truthful enough for the application context;
- holder endpoint is not fully compromised while unlocked;
- cryptographic primitives/backends satisfy their assumptions;
- verifier local trust configuration is authorized;
- transport uses an appropriate secure mode for the deployment.

Cryptography cannot detect an institution that honestly signs false real-world data.

## 71. Attack matrix

| Attack | Defense | Residual / scope note |
|---|---|---|
| Alter signed credential claim | BBS signature proof | issuer truthfulness not solved |
| Mix Alice education + Bob income | hidden link-secret equality | deliberate whole-wallet sharing not solved |
| Prove range about unrelated value | commitment-to-signed-claim linkage | backend guard bug must be fixed in fork |
| Change income threshold after proof | threshold inside signed request/schema relation | shared domain validation also required |
| Change verification day | request digest/schema binding | enforce profile domain |
| Replay accepted proof | nonce + server request + atomic consume | duplicate can still spend CPU before CAS |
| Forward to another verifier | verifier DID/audience in signed request + request-bound proof | correct audience semantics must be configured |
| Substitute issuer key | signed definition + DID relationship + accepted digest | pinned material needs refresh policy for key rotation |
| DID exists but malicious institution | contextual trust registry | governance is local prototype config |
| Raw credential disclosure | local proof creation; no raw credential presentation route | frontend credential detail views need separate review |
| Malformed BARE crashes verifier | size bound + `catch_unwind` + shape validation | stronger worker isolation is future hardening |
| Oversized payload DoS | encoded + decoded hard limits | HTTP server/body layer should also enforce request limits |
| DID SSRF/DNS rebinding | hardened `DidWebResolver` | Tauri demo arbitrary base URLs need mode restriction |
| Wallet DB theft | Argon2id + XChaCha AEAD | weak user password still limits security |
| Ciphertext tampering | AEAD authentication | metadata leakage remains for non-encrypted columns |
| Service-state swap | AEAD AAD + service/config consistency | OS account compromise remains outside app boundary |
| Service key/state loss | fail-closed load-only startup | recovery/rotation operational procedure needed |
| Old signed revocation accumulator | persisted sequence/digest anti-rollback | not yet wired into public B7 lifecycle |
| Stale but monotonic revocation state | maximum state-age/freshness SLA | must be defined for B7 |
| Multiple trust-entry ambiguity | registry keyed by profile+digest; duplicate rejected | admin governance needed |
| Multiple wallet credentials same digest/profile | wallet rejects ambiguous selection | future credential chooser can safely make choice explicit |
| Development timing mistaken for crypto performance | formal release benchmark | full UX instrumentation still needed |

## 72. Security findings introduced by this master audit

### F-01, shared domain validation

**Severity:** high for v2 correctness, medium for current v1 hardening.  
**Finding:** shared request validation lacks exact `verification_day` and income-profile domain checks.  
**Resolution:** add profile-aware domain validation before proof compile on both holder and verifier paths; required before v2.

### F-02, pinned `credx` range reference guard

**Severity:** high in a generic backend/fork API, currently mitigated by deterministic compiler.  
**Finding:** `&&` should be `||` when validating claim/signature linkage.  
**Resolution:** patch project fork and add asymmetric mismatch regression tests.

### F-03, B7 rollback lifecycle

**Severity:** high if B7 is exposed as current non-revocation.  
**Finding:** anti-rollback helper exists but is not persisted/applied in production verifier flow.  
**Resolution:** B7 remains experimental until state publication, independent retrieval, persisted nonrollback, freshness, and witness update protocol exist.

### F-04, issuer persistence failure after in-memory mutation

**Severity:** medium operational consistency.  
**Finding:** blind signing mutates issuer state before persistence; failed persistence can leave RAM ahead of disk.  
**Resolution:** poison/fail-closed issuer after persistence failure or introduce transactional candidate-state commit.

### F-05, networking mode ambiguity

**Severity:** medium outside controlled local demo.  
**Finding:** wallet base URLs allow HTTP/arbitrary hosts for demo convenience.  
**Resolution:** explicitly separate `DEMO_LOCAL` from `NETWORK_HARDENED` and add HTTPS/origin/DNS policy before production-like claims.

### F-06, DID freshness claim ambiguity

**Severity:** medium documentation/trust-rotation risk.  
**Finding:** hardened live resolver exists, but default verifier core uses bootstrap-persisted authenticated issuer material.  
**Resolution:** paper accurately states pinned bootstrap material; future refresh mode must define rotation/cache policy.

### F-07, M9 evidence status

**Severity:** research integrity.  
**Finding:** M9 benchmark runner exists, but no committed `benchmark-results/milestone9/...` evidence was visible at the audited commit.  
**Resolution:** do not report B7 overhead as measured until a clean result set is generated and archived.

### F-08, dirty M8 publication environment

**Severity:** research reproducibility.  
**Finding:** M8 environment has `project_git_dirty=true`.  
**Resolution:** retain M8 as development evidence, rerun final paper campaign clean.

### F-09, static issuer comparison hot path

**Severity:** performance only if semantic replacement is exact.  
**Finding:** repeated JSON serialization/removal/comparison.  
**Resolution:** typed/fingerprint static identity plus equivalence tests.

### F-10, secret-dependent precomputation temptation

**Severity:** potentially high privacy/security.  
**Finding:** performance work may tempt reusing proof witness state across sessions.  
**Resolution:** cache only public deterministic material unless a formally designed rerandomizable preparation protocol (e.g. Vega-style) is adopted as a new proof system.

## 73. No-loophole criteria

The architecture is considered closed enough for the final-year scope when:

- every accepted result derives from the server-stored signed request;
- every credential proof is under an authenticated definition digest trusted for that profile;
- every range predicate is linked to the exact signed message;
- both credentials are linked by hidden equality;
- all public policy values are request-bound;
- replay consumption is atomic;
- attacker-controlled serialization is bounded and crash-contained;
- all long-lived secrets fail closed on missing/tampered state;
- B7 is either explicitly `NOT_CHECKED` or verified against independently accepted nonrollback state;
- no UI/network path silently weakens the Rust core.

No software architecture can honestly be called “proven to have zero loopholes.” This document instead records all decision-critical gaps found by the requested repeated audit and defines blocking gates for any area not yet closed.

---

# Part L. Evidence Ledger and Ten-Pass Recursive Research Log

## 74. Evidence ledger

The ledger distinguishes direct evidence from design inference. Confidence refers to the conclusion stated here, not to cryptographic security beyond the cited system's own analysis.

| Claim / question | Evidence lane | Evidence | Interpretation | Confidence / remaining gap |
|---|---|---|---|---|
| B5 release proving cost is ~1.224 s median | project benchmark | committed M8 `summary.json`, 300 observations | direct measurement on recorded machine | High; rerun clean for paper |
| Equality is not main bottleneck | project benchmark | B4 1.214684 s vs B5 1.224483 s | ~9.8 ms median delta | High |
| Current range layer hardcodes 64 bits | pinned source | exact `credx` `presentation/range.rs` and verifier source | direct source fact | High |
| Range layer reconstructs Bulletproof generators | pinned source | `BulletproofGens::new(64,1/2)` in each range | avoidable public setup work | High; quantify with microbench |
| Compiler repeats 12 deterministic G1 derivations | project source | six range pairs x message+blinder generator | safe cache candidate | High |
| `credx` range linkage guard is too weak | pinned source | mismatch test uses `&&` | fix to `||` in project fork | High |
| Existing V1 domains support narrower proof widths | profile source + math | ISCED 0..8, dates 0..100000, income 0..1e12 | proof-profile change can use domain-sized deltas | High, v2 needs implementation validation |
| 208-bit v2 logical range dimension | math + BP API | 2x8 + 4x32 + 64 | 53.57% lower logical bit dimension than 448 | High; latency effect unknown |
| BP aggregation supports m=2/4 and n=8/32/64 | library docs | Bulletproof `RangeProof` docs | proposed grouping is API-shaped correctly | High; exact BLS fork integration still to test |
| BP++ is materially faster than original BP in its reference setting | academic | Bulletproofs++ paper | supports backend experiment | High for paper result; transferability unknown |
| Dock can compose signature/equality/range/accumulator proofs | OSS source | Dock crypto README/tests | strongest close-fit alternate backend | High for feature availability; project migration effort unknown |
| General-purpose credential ZK can have low online latency | academic/closed-source public | Vega, zk-creds, Crescent | older blanket dismissal is false | High |
| Vega does not fit current 64KiB cap | direct comparison | Vega 83-108kB reported proof vs 65,536-byte project limit | new wire profile required | High |
| DID key control != institutional trust | standard + project | DID Core + trust registry | architecture choice is correct | High |
| nonce/audience binding is standard security practice | standard | OpenID4VP 1.0 | supports project request design | High |
| JCS is appropriate for hash/sign bytes | standard | RFC 8785 | canonicalization choice is justified | High |
| wallet Argon2id profile matches RFC 9106 second recommendation | standard + source | 64MiB,t=3,p=4,16-byte salt,32-byte output | good baseline | High; hardware tuning still possible |
| B7 cryptographic path exists | project source | revocation adapter, signed state, tests/runner | direct implementation fact | High |
| B7 public lifecycle is incomplete | project source | default route B5; no public state endpoint; antirollback helper unused in runtime | block production revocation claim | High |
| hardened live did:web resolver exists | project source | HTTPS/no-proxy/no-redirect/DNS pin/private-range reject | direct implementation fact | High |
| every verifier proof currently live-resolves DID | project source | verifier loads persisted DID/definition material | false; must not claim | High |
| M9 final measured overhead exists in committed results | repository listing | only M8 folders visible | not supported | High; run benchmark |

## 75. Pass 1 - framing and terminology

New findings:

- separated credential authenticity, issuer trust, hidden policy satisfaction, holder binding, request/session integrity, and revocation freshness into independent properties;
- separated measured release cryptography from observed interactive UX delay;
- separated source-level optimization from cryptographic proof-profile redesign.

Recommendation change: performance work became a constrained optimization problem rather than a general rewrite.

Highest-value gap after pass: identify which primitive dominates B5.

## 76. Pass 2 - primary standards

Reviewed current W3C VC/DID material, OpenID4VP 1.0, RFC 8785, RFC 9106, current W3C BBS cryptosuite status, and CFRG BBS draft material.

New findings:

- VC Data Model 2.0 is a W3C Recommendation as of 15 May 2025;
- current W3C BBS Data Integrity remains a Candidate Recommendation Draft, so the project must not claim final BBS DI conformance;
- OpenID4VP final 1.0 explicitly requires fresh random nonce and verifier/audience transaction binding, supporting the project's independent request digest + nonce design;
- DID verification relationships support the project's `assertionMethod` vs `authentication` split;
- RFC 9106 exactly supports the chosen memory-constrained Argon2id baseline.

Recommendation change: standards framing strengthened, no architecture rewrite.

## 77. Pass 3 - academic literature

Reviewed the project's existing literature set and searched recent credential/privacy work, especially Vega, zk-creds, Crescent, Bulletproofs++, revocation, selective disclosure, holder binding, and anonymous credential comparisons.

New findings:

- general-purpose or existing-credential ZK can achieve low online latency with different offline/online trade-offs;
- Bulletproofs++ shows that the current range cost is not fundamental;
- performance discussion in the older handbook must be updated to avoid a false anonymous-credentials-fast/general-ZK-slow dichotomy.

Recommendation change: keep current architecture for final-stretch feasibility, but elevate Vega/Crescent/zk-creds as serious comparators/future work.

## 78. Pass 4 - open-source implementations

Inspected exact pinned `credx`, current project source, Dock crypto, and Bulletproof generator/range APIs.

New findings:

- all current `credx` range predicates are 64-bit;
- generator sets are repeatedly built;
- range statements are generated serially after the common challenge;
- deterministic compiler repeats public generator derivation;
- Dock provides the composable witness linkage needed for a safe BP++ migration;
- exact `credx` linkage guard uses `&&` where `||` is required for defensive correctness.

Recommendation change: project-maintained pinned fork became the immediate next step; Dock became the preferred alternate backend experiment.

## 79. Pass 5 - publicly documented closed-source/company work

Reviewed Microsoft Research's public Vega and Crescent materials and open-source repositories.

New findings:

- Vega's reuse strategy demonstrates how reusable credential work can be rerandomized safely when the proof system is designed for it;
- Crescent demonstrates extreme once-per-credential preprocessing in exchange for tens-of-ms online showing;
- these systems reinforce the rule that ad hoc secret-state caching in `credx` is not safe merely because precomputation is fast elsewhere.

Recommendation change: cache only public invariant material in v1; treat reusable secret preparation as a separate cryptographic design.

## 80. Pass 6 - practitioner/implementation failure modes

Reviewed current service/network/storage code and practical runtime boundaries.

New findings:

- master secret files are already created `0600` on Unix and encrypted-state writes are atomic;
- issuer mutation before persistence creates a narrower fail-closed durability issue on write failure;
- wallet demo networking permits arbitrary HTTP/HTTPS base URLs, which must be explicitly scoped as demo-local rather than production-like;
- the live did:web resolver is hardened, but not the default verifier path for every proof.

Recommendation change: add deployment modes and issuer poison-on-persistence-failure rule.

## 81. Pass 7 - deliberate counter-evidence/security search

Searched for ways leading recommendations fail.

Counter-findings:

- faster standalone range proofs are useless if they are not cryptographically linked to the signed credential witness;
- an old correctly signed revocation state remains cryptographically authentic, so signature verification alone cannot prevent rollback;
- aggregation under shared Pedersen bases is not a free source optimization because v1 intentionally uses distinct domain-separated bases;
- shrinking proof widths without strict request/credential domain validation risks invalid modular/wrap semantics;
- `panic=abort` would defeat the existing in-process hostile-decode recovery boundary.

Recommendation change: v2 became an explicit new proof profile with domain checks, transcript redesign, and revalidation rather than an informal patch.

## 82. Pass 8 - contradiction reconciliation

Resolved major contradictions:

1. **“6 seconds” vs formal 1.35 seconds:** different metric/build/path; paper uses measured benchmark and separately measures UX.
2. **“narrower ranges require CredentialV2” vs current profile domains:** changing proof width does not require changing credential semantics; new proof profile is sufficient unless credential domains change.
3. **“M9 revocation done” vs public B5 route:** cryptographic extension is implemented, public state lifecycle is not yet complete; describe both facts precisely.
4. **“DID resolution in verifier” vs source:** hardened resolver exists but current verifier uses persisted authenticated material; no live-per-request overclaim.
5. **“general SNARKs are too slow” vs Vega/Crescent/zk-creds:** architecture disruption, not universal latency inferiority, is the correct rejection reason now.

Recommendation change: document wording tightened substantially.

## 83. Pass 9 - options and decision criteria

Options ranked:

1. **Keep v1 unchanged:** lowest risk, insufficient performance research value.
2. **Protocol-preserving v1 implementation optimization:** lowest-risk next step and mandatory first experiment.
3. **`credx-bbs-domain-range-v2`:** strongest in-place algorithmic optimization hypothesis; reuse credential semantics while changing proof profile.
4. **Dock BBS+/BP++ profile:** strongest alternate backend experiment; more migration cost.
5. **Vega/Crescent-style full redesign:** state-of-the-art future work, too disruptive for the current final-year implementation unless v1/v2 fail badly.
6. **Custom new cryptography:** reject.

Selection criteria, in order:

```text
correctness/security equivalence
privacy equivalence
revocation compatibility
process safety
reproducibility
prover latency
verifier latency
wire size
implementation complexity
maintenance risk
```

Recommendation unchanged: optimize v1 first, then v2, then Dock bake-off if justified.

## 84. Pass 10 - final source and claim audit

Final checks performed:

- rechecked current repo status and exact latest commit;
- rechecked current protocol constants and current benchmark result files;
- rechecked request validation, credential domains, compiler relation, hostile decode boundary, revocation implementation, antirollback helper usage, DID resolver, wallet networking, issuer secret persistence, verifier public routes;
- refreshed 2025-2026 standards/research status;
- removed or qualified claims unsupported by current code/evidence.

Stopping condition reached for this research pass:

- all decision-critical architecture questions found in the requested audit have either a resolved design, a blocking implementation gate, or an explicit honest scope limitation;
- remaining uncertainties are benchmark results that can only be resolved by implementing/running the proposed changes, not by further web reading.

---

# Part M. Paper-Building Guide

## 85. Strong paper thesis

A defensible thesis is:

> We design and evaluate a privacy-preserving multi-issuer DID verification framework that combines authenticated issuer definitions, contextual trust, blind hidden holder binding, compound BBS credential proofs, hidden education/income/validity predicates, and request-bound replay-safe verification. Controlled baselines decompose the performance overhead and show that the range-predicate layer dominates proving cost, motivating versioned protocol-preserving and proof-profile optimizations evaluated under the same security relation.

Do not claim a novel ZKP primitive.

## 86. Suggested paper structure

### I. Introduction

- over-disclosure problem;
- multi-credential verification challenge;
- why “same hidden holder” and exact request binding matter;
- concise contributions.

### II. Background and Related Work

- DID and VC semantics;
- BBS anonymous/selective disclosure credentials;
- blind issuance and holder binding;
- Bulletproof range proofs;
- anonymous credential systems;
- zk-creds/Crescent/Vega existing-credential ZK;
- revocation accumulators.

### III. Threat Model and System Requirements

- actors/trust boundaries;
- honest/malicious assumptions;
- non-goals;
- security properties.

### IV. Architecture

- four planes;
- trust chain;
- credential profiles;
- wallet/service boundaries;
- request/replay lifecycle.

### V. Compound Proof Construction

- exact 15-statement B5 relation;
- hidden equality;
- six linked ranges;
- request digest/schema ID/nonce;
- optional B7 extension.

### VI. Implementation

- Rust workspace;
- pinned backend;
- crypto adapter isolation;
- Tauri wallet;
- Axum services;
- encrypted storage;
- hostile input boundary;
- current DID-resolution deployment detail.

### VII. Evaluation Methodology

- B0-B6;
- environment;
- sample/warmup/repeat policy;
- privacy disclosure matrix;
- adversarial matrix;
- microbenchmark family for optimization attribution.

### VIII. Results

- M8 B0-B6 measured data;
- B4-B5 equality result;
- range-layer diagnosis;
- optimized results only after new clean benchmark.

### IX. Performance Redesign

If v2 is implemented in time:

- direct-delta construction;
- width/aggregation reduction;
- security equivalence tests;
- v1 vs v1-optimized vs v2 comparison.

If v2 is not implemented, present it as future work, not measured contribution.

### X. Security and Privacy Analysis

- credential authenticity;
- mix-and-match resistance;
- request substitution/replay;
- issuer trust;
- malicious serialization;
- revocation rollback boundary;
- residual metadata linkability.

### XI. Limitations and Future Work

- physical holder binding;
- production trust governance;
- live DID key rotation;
- B7 lifecycle if incomplete;
- Dock/Vega experiments;
- hardware-backed holder key/device binding.

### XII. Conclusion

Keep claims narrow and measured.

## 87. Paper contribution bullets

Use variants of these only if implementation/evidence supports them at submission time:

1. A multi-issuer privacy-preserving DID verification architecture that separates DID key authentication from contextual issuer trust.
2. A single compound presentation proving two credential signatures, hidden same-holder binding, education/income predicates, and credential validity without raw credential disclosure.
3. A signed semantic request + nonce + atomic replay lifecycle binding proofs to the exact verifier transaction.
4. A bounded hostile-input cryptographic adapter protecting the verifier from malformed backend presentation data.
5. A reproducible baseline decomposition showing the cost contribution of full disclosure, single-credential proofs, independent proofs, compound composition, and hidden equality.
6. If completed: a versioned range-proof optimization evaluated under the same security relation.
7. If completed: privacy-preserving dynamic revocation overhead and lifecycle evaluation.

## 88. Claims that must not appear

Do not write:

- “DID proves the issuer is trusted.”
- “The ZKP proves both documents belong to the same physical person.”
- “The project is fully W3C BBS compliant.”
- “The project implements OpenID4VP.”
- “The system is anonymous.”
- “Revocation is checked” for B5.
- “M9 overhead is X” until evidence exists.
- “The proof takes 6 seconds” without a defined measured path/build.
- “General-purpose ZK is inherently too slow.”
- “v2 will be 53.57% faster” merely because logical range bits fall by 53.57%.
- “There are no loopholes.”

## 89. Benchmark methodology for the final paper

### System scenarios

Keep:

```text
B0 full disclosure
B1 education proof only
B2 employment proof only
B3 two independent proofs
B4 compound without equality
B5 final compound
B6 B5 + selective degree disclosure
B7 B5 + private non-revocation, only when lifecycle is valid
```

### Optimization microbenchmarks

Add:

```text
M0 BBS education possession only
M1 BBS employment possession only
M2 equality incremental cost
M3 BulletproofGens construction (64,1)
M4 BulletproofGens construction (64,2)
M5 8-bit single/aggregate range
M6 32-bit single/aggregate range
M7 64-bit single range
M8 current v1 64-bit two-sided range
M9 deterministic G1 domain generator derivation
M10 schema compile only
M11 static issuer identity check
M12 presentation serialization
M13 bounded deserialization/structure validation
M14 verifier crypto only
M15 wallet credential decrypt/load
M16 request authentication/inspection
M17 worker count 1
M18 worker count 2
M19 worker count 4
M20 worker count 6
M21 full release-wallet click-to-result stage trace
```

### Final clean-run evidence

Every final result directory records:

- project Git SHA;
- `git_dirty=false`;
- Cargo lock SHA-256;
- rustc/cargo versions;
- backend/fork SHA;
- CPU/core topology/RAM/kernel;
- build profile;
- `RUSTFLAGS`;
- worker count;
- warmups/samples/repeats;
- raw samples;
- summary generation script/version.

Do not overwrite result directories. Results are append-only evidence.

## 90. Privacy evaluation

Build an explicit disclosure matrix for every scenario. Count not only wire bytes but semantic values exposed.

At minimum track:

```text
issuer identities
profile types
exact degree
field of study
exact income
employment start
validity dates
holder link secret
revocation ID
raw credential
holder DID
stable credential signature
```

Repeated fresh presentation bytes should differ, but byte inequality is only a regression test, not a formal proof of unlinkability.

---

# Part N. Adversarial Judge Audit

## 91. Audit summary

Total materially distinct questions: **130**.  Status counts: **Answered: 124**, **Partially answered: 6**.

Questions marked partially answered are not silently treated as solved. They have explicit blocking evidence/implementation requirements in the main architecture. No question in this audit required inaccessible proprietary information to decide the current architecture.

| Category | Count |
|---|---:|
| Definitions and hidden assumptions | 10 |
| Evidence quality and reproducibility | 10 |
| Architecture and implementation | 10 |
| Request, replay, and context security | 10 |
| Credential issuance and wallet | 10 |
| DID, trust, and networking | 10 |
| Proof construction and linkage | 10 |
| Range optimization and concurrency | 10 |
| Revocation | 10 |
| Performance and benchmarking | 10 |
| Alternatives and opportunity cost | 10 |
| Operations, failure recovery, and observability | 10 |
| Paper claims, usability, and future work | 10 |

## 92. Full judge question bank and answers

### Definitions and hidden assumptions

**Q1. What exactly does same-holder binding prove?**  
**Status:** Answered.  
**Answer:** Equality of the hidden wallet-generated secret across two valid signed credentials; it is same-subject binding only under the trusted-issuance assumption, not biometric identity.

**Q2. Does resolving an issuer DID prove that the institution is trusted?**  
**Status:** Answered.  
**Answer:** No. DID resolution authenticates key-control material; the verifier separately accepts a specific issuer-definition digest for a credential profile.

**Q3. Does a valid BBS proof prove the issuer's real-world claim was truthful?**  
**Status:** Answered.  
**Answer:** No. It proves integrity/authorship under the accepted issuer key. Issuer truthfulness and source-record correctness remain external trust assumptions.

**Q4. Does zero knowledge make the holder globally anonymous?**  
**Status:** Answered.  
**Answer:** No. Credential witnesses are hidden, but issuer combinations, policy, timing, IP, account state, and device metadata can still correlate activity.

**Q5. Is the holder link secret a public identifier?**  
**Status:** Answered.  
**Answer:** No. It is a hidden scalar generated and stored by the wallet and blind-signed into both credentials.

**Q6. Is the request digest the replay nonce?**  
**Status:** Answered.  
**Answer:** No. The digest binds complete request semantics; the independent random 32-byte nonce supplies transaction freshness.

**Q7. Is the verifier allowed to accept holder-supplied policy values?**  
**Status:** Answered.  
**Answer:** No. The server-stored signed request is authoritative; presentation submission carries only request identity/context plus proof.

**Q8. Is revocation part of the stable B5 guarantee?**  
**Status:** Answered.  
**Answer:** No. Stable B5 reports NOT_CHECKED. Private non-revocation belongs to optional B7.

**Q9. Are W3C VC semantics identical to the internal credx credential bytes?**  
**Status:** Answered.  
**Answer:** No. The project is VCDM-aligned semantically and uses an AnonCreds/credx cryptographic representation; it does not claim byte-level W3C Data Integrity conformance.

**Q10. Does 'decentralized identity' imply a blockchain?**  
**Status:** Answered.  
**Answer:** No. DIDs and independently controlled issuer/verifier keys are sufficient for the project; blockchain is intentionally out of scope.

### Evidence quality and reproducibility

**Q11. Are the M8 numbers direct measurements or estimates?**  
**Status:** Answered.  
**Answer:** Direct committed benchmark measurements: 5 warmups, 100 samples, 3 repeats, release build.

**Q12. Can M8 be the final publication dataset unchanged?**  
**Status:** Answered.  
**Answer:** It is strong development evidence but the environment records git_dirty=true, so the final paper campaign should be rerun from a clean frozen tree.

**Q13. Is the interactive six-second observation comparable to B5 M8?**  
**Status:** Answered.  
**Answer:** No. M8 measures release cryptographic paths; the UI observation includes unknown build/runtime stages and needs instrumentation.

**Q14. Is a B7 benchmark result committed at the audited commit?**  
**Status:** Answered.  
**Answer:** No committed milestone9 result directory was visible; only the runner/tests were present.

**Q15. Can external BP++ benchmark milliseconds be quoted as our expected result?**  
**Status:** Answered.  
**Answer:** No. They demonstrate feasibility/frontier performance only; curve, implementation, composition, hardware, and workload differ.

**Q16. Can citation count alone increase confidence in a claim?**  
**Status:** Answered.  
**Answer:** No. Sources that repeat the same underlying paper/vendor statement are not independent evidence.

**Q17. Are current standards statuses time-sensitive?**  
**Status:** Answered.  
**Answer:** Yes. VC 2.0 is a Recommendation; BBS Data Integrity remains a Candidate Recommendation Draft as of the research date; final paper should recheck statuses.

**Q18. Does the repo commit message 'milestone 9 done' prove complete production revocation?**  
**Status:** Answered.  
**Answer:** No. Source inspection shows B7 crypto is implemented while the default public API remains B5 and rollback persistence is not wired.

**Q19. Should paper tables be generated from hand-copied values?**  
**Status:** Answered.  
**Answer:** No. Generate tables/plots from immutable raw benchmark result files with scripts to avoid transcription drift.

**Q20. Must dependency SHAs and lock hashes be captured for optimized profiles?**  
**Status:** Answered.  
**Answer:** Yes. Crypto/backend changes are separate validation events and must be exactly reproducible.

### Architecture and implementation

**Q21. Why is crypto-adapter the only backend-dependent crate?**  
**Status:** Answered.  
**Answer:** It prevents credx/blsful/bulletproofs types and quirks from becoming application architecture and enables controlled backend experiments.

**Q22. Why are credential claim indexes frozen?**  
**Status:** Answered.  
**Answer:** Statement references are positional; reordering can make a proof target the wrong signed claim.

**Q23. Why are statement IDs deterministic?**  
**Status:** Answered.  
**Answer:** Holder and verifier independently reconstruct the transcript/schema. Random IDs would change the proven statement.

**Q24. Why are generator domains protocol constants?**  
**Status:** Answered.  
**Answer:** Commitment generators are cryptographic public parameters; inconsistent domains break linkage/transcript agreement.

**Q25. Can UI code construct proofs directly?**  
**Status:** Answered.  
**Answer:** No. The frontend receives display-safe data and invokes Rust commands; secret/proof construction stays in Rust.

**Q26. Can the verifier deserialize Serde BARE directly in an HTTP handler?**  
**Status:** Answered.  
**Answer:** No. All untrusted presentation decode must pass through decode_presentation_bounded.

**Q27. Can ordinary issuer startup generate a replacement issuer if state is missing?**  
**Status:** Answered.  
**Answer:** No. Startup is load-only and fails closed; regeneration would silently change identity.

**Q28. Why is frozen IssuerPublic distinct from dynamic accumulator state?**  
**Status:** Answered.  
**Answer:** The backend public object includes a mutable revocation registry. Static definition identity must not change when revocation state advances.

**Q29. What if multiple credentials match one requested profile/digest in the wallet?**  
**Status:** Answered.  
**Answer:** Current wallet fails as ambiguous instead of choosing nondeterministically; a future chooser must be explicit and consented.

**Q30. Can v2 reuse existing V1 credentials?**  
**Status:** Partially answered.  
**Answer:** The credential semantics/signatures need not change for direct-delta presentation, so reuse is expected, but this must be proven by interoperability tests before the v2 contract is frozen.

### Request, replay, and context security

**Q31. What prevents threshold substitution after consent?**  
**Status:** Answered.  
**Answer:** The exact threshold is inside the signed JCS request and request-derived presentation schema; changed threshold reconstructs a different statement.

**Q32. What prevents audience substitution?**  
**Status:** Answered.  
**Answer:** Verifier DID/audience are part of the signed request digest and therefore the request-bound proof context.

**Q33. What prevents nonce replay?**  
**Status:** Answered.  
**Answer:** Fresh CSPRNG nonce is passed into proof create/verify and the accepted request is atomically consumed.

**Q34. Why is atomic consume needed if nonce is unique?**  
**Status:** Answered.  
**Answer:** A mathematically valid presentation can be resubmitted for the same still-open request. Atomic state enforces one application acceptance under races.

**Q35. Do invalid proof attempts consume a request?**  
**Status:** Answered.  
**Answer:** No. Consumption occurs only after successful cryptographic and trust checks.

**Q36. Can two concurrent valid requests both be accepted?**  
**Status:** Answered.  
**Answer:** They can both verify cryptographically, but exactly one can change the same request row from ISSUED to CONSUMED.

**Q37. What happens after request expiry?**  
**Status:** Answered.  
**Answer:** The request is rejected; state can transition/be treated as EXPIRED and cannot be consumed by a late proof.

**Q38. Is verification_day chosen by the holder?**  
**Status:** Answered.  
**Answer:** No. It is verifier-defined and signed in the request.

**Q39. Are request timestamps allowed outside JCS exact integer range?**  
**Status:** Answered.  
**Answer:** No. All integer fields entering JCS hashing/signing are validated within the safe IEEE-754 interoperable integer range.

**Q40. What additional request-domain checks did this audit require?**  
**Status:** Answered.  
**Answer:** verification_day must be within 0..100000 and income threshold within 0..1e12 before proof compilation, especially for v2.

### Credential issuance and wallet

**Q41. Can the holder tell the university its own ISCED level as authoritative input?**  
**Status:** Answered.  
**Answer:** No. Authoritative claims come from issuer-side synthetic subject records.

**Q42. Can the issuer learn holder_link_secret during blind issuance?**  
**Status:** Answered.  
**Answer:** The intended blind issuance path commits/signs the hidden claim without plaintext disclosure; project code uses the validated blind_sign_credential API.

**Q43. Why reuse one holder secret across both credentials?**  
**Status:** Answered.  
**Answer:** It enables later hidden equality without introducing a public common identifier.

**Q44. What if the link secret is lost?**  
**Status:** Answered.  
**Answer:** Existing holder-bound presentations cannot be recreated; v1 recovery is out of scope and reissuance under a new wallet profile is required.

**Q45. Does the wallet store exact income in plaintext SQLite columns?**  
**Status:** Answered.  
**Answer:** No. Sensitive credential payloads are encrypted records; only safe indexing metadata is separate.

**Q46. How is the vault key derived?**  
**Status:** Answered.  
**Answer:** Argon2id, 64 MiB, t=3, p=4, 16-byte random salt, 32-byte output under the initial profile.

**Q47. How are wallet records protected from tampering?**  
**Status:** Answered.  
**Answer:** XChaCha20-Poly1305 AEAD with fresh nonce and associated data binds record interpretation.

**Q48. Can JavaScript read the raw generated presentation?**  
**Status:** Answered.  
**Answer:** Current Tauri flow submits it from Rust and does not return it to JavaScript.

**Q49. What if issuer persistence fails after blind signing mutates state?**  
**Status:** Answered.  
**Answer:** New normative rule: poison/fail-close further issuance until restart/recovery; do not continue from RAM state ahead of durable state.

**Q50. What if state persisted but the response is lost?**  
**Status:** Answered.  
**Answer:** Issuer may contain an unused issuance/revocation entry. This is operational waste but safer than returning a credential whose state was not durable.

### DID, trust, and networking

**Q51. Does the project have a real hardened did:web resolver?**  
**Status:** Answered.  
**Answer:** Yes. It uses HTTPS in production mode, rejects private/internal targets, disables redirects/proxies, pins checked DNS addresses, bounds bodies, caches, and times out.

**Q52. Does every current verifier proof live-resolve issuer DIDs over the network?**  
**Status:** Answered.  
**Answer:** No. Current verifier core loads authenticated issuer DID/definition snapshots persisted at bootstrap.

**Q53. Does the holder use DID method derivation for every issuer fetch?**  
**Status:** Answered.  
**Answer:** The current demo fetches service-hosted did.json and definition via configured service base URL, then authenticates semantics. Hardened network mode should tighten origin/DID derivation.

**Q54. Can an arbitrary HTTP base URL be appropriate for a production wallet?**  
**Status:** Answered.  
**Answer:** No. It is acceptable only in explicit demo-local mode; hardened mode requires HTTPS/origin and SSRF-style protections.

**Q55. What happens if an issuer rotates its DID assertion key after verifier bootstrap?**  
**Status:** Partially answered.  
**Answer:** Current pinned bootstrap material does not automatically refresh. A network refresh/rotation policy must be added before claiming dynamic key-rotation support.

**Q56. Can a suspended trust entry still pass because the proof is valid?**  
**Status:** Answered.  
**Answer:** Cryptography can be valid, but trust evaluation returns not trusted and overall must fail.

**Q57. Can one issuer definition be trusted for the wrong profile?**  
**Status:** Answered.  
**Answer:** No. Trust is keyed and checked per credential profile/version and digest.

**Q58. Can a malicious DID document authorize a key under the wrong relationship?**  
**Status:** Answered.  
**Answer:** The resolver/model requires the specific relationship: assertionMethod for issuer definitions and authentication for verifier requests.

**Q59. Is trust-registry administration production-grade?**  
**Status:** Partially answered.  
**Answer:** The semantics are explicit and tested, but production governance, admin authorization, audit history, and rotation workflows are outside the current prototype.

**Q60. Can a DID resolver cache indefinitely?**  
**Status:** Answered.  
**Answer:** No. Current resolver cache is bounded with TTL; production refresh/rotation policy should be explicit.

### Proof construction and linkage

**Q61. How many statements are in stable B5?**  
**Status:** Answered.  
**Answer:** 15: two signatures, one equality, six commitments, six ranges.

**Q62. How many logical range predicates are there?**  
**Status:** Answered.  
**Answer:** Six: ISCED, income, education valid-from/until, employment valid-from/until.

**Q63. Why does ISCED contribute two range values?**  
**Status:** Answered.  
**Answer:** The current two-sided Bulletproof construction proves lower and upper distance components.

**Q64. How many effective v1 range bits are proven?**  
**Status:** Answered.  
**Answer:** 448: 2x64 for ISCED, 64 income, 4x64 dates.

**Q65. Why is v2 proposed as 208 bits?**  
**Status:** Answered.  
**Answer:** ISCED 2x8, dates 4x32, income 1x64 using profile-domain bounds and supported BP widths.

**Q66. Does fewer logical bits guarantee proportionally less latency?**  
**Status:** Answered.  
**Answer:** No. It is a complexity/input reduction; actual latency must be measured.

**Q67. How is a lower bound transformed in v2?**  
**Status:** Answered.  
**Answer:** From linked commitment C=z(v)G+bH derive C-z(L)G=(v-L)G+bH, then prove nonnegative bounded delta.

**Q68. How is an upper bound transformed?**  
**Status:** Answered.  
**Answer:** Derive z(U)G-C=(U-v)G-bH and prove the nonnegative delta.

**Q69. What prevents integer wrap in v2?**  
**Status:** Answered.  
**Answer:** Profile-aware domain validation and checked integer subtraction occur before scalar/range encoding.

**Q70. Can a transformed range proof be detached from the signed claim?**  
**Status:** Answered.  
**Answer:** Not in an acceptable v2: the original commitment remains linked to the exact BBS signature/claim and transformed commitments are verifier-derived from it.

### Range optimization and concurrency

**Q71. Can BulletproofGens be safely reused?**  
**Status:** Answered.  
**Answer:** They are public deterministic parameters designed for reuse; exact cached capacities still require implementation tests.

**Q72. Can the twelve v1 commitment generators be cached?**  
**Status:** Answered.  
**Answer:** Yes. They derive only from fixed public domain strings and do not depend on secrets or sessions.

**Q73. Can full secret-dependent proof states be cached between sessions?**  
**Status:** Answered.  
**Answer:** No, not ad hoc. Only a proof system explicitly designed for rerandomizable reusable preparation can safely do this.

**Q74. Why not parallelize the entire presentation builder?**  
**Status:** Answered.  
**Answer:** Fiat-Shamir transcript ordering/challenge construction is security-critical and must remain canonical.

**Q75. When is range proving safe to parallelize experimentally?**  
**Status:** Answered.  
**Answer:** After the common challenge and independent per-range state is fixed, with outputs reinserted in canonical order and equivalent tests.

**Q76. Why benchmark several worker counts?**  
**Status:** Answered.  
**Answer:** Crypto libraries may already parallelize/native-optimize and the i7-13620H is hybrid; oversubscription can regress latency/tails.

**Q77. Can four date predicates be aggregated under current v1 domains without protocol change?**  
**Status:** Answered.  
**Answer:** Not as a transparent v1 source optimization because current v1 uses distinct Pedersen generator domains; grouping requires a new proof profile.

**Q78. What canonical date aggregation order is proposed?**  
**Status:** Answered.  
**Answer:** D-edu.from, edu.until-D, D-emp.from, emp.until-D.

**Q79. Can one Bulletproof generator set potentially support all v2 groups?**  
**Status:** Partially answered.  
**Answer:** The library design supports max capacity reuse, so 64-bit/4-party capacity should cover smaller groups; exact bulletproofs-bls fork behavior must be validated.

**Q80. What optimization should be benchmarked before changing algorithms?**  
**Status:** Answered.  
**Answer:** Release end-to-end instrumentation, generator caching, static issuer fingerprinting, and controlled post-challenge parallelism.

### Revocation

**Q81. What does stable B5 report for revocation?**  
**Status:** Answered.  
**Answer:** NOT_CHECKED.

**Q82. What does B7 add?**  
**Status:** Answered.  
**Answer:** Two hidden accumulator-membership statements linked to the credential revocation claims.

**Q83. Is dynamic revocation state part of the frozen issuer definition digest?**  
**Status:** Answered.  
**Answer:** No. It is a separately signed evolving state bound back to the definition digest.

**Q84. Why is a signed accumulator not enough?**  
**Status:** Answered.  
**Answer:** An older signed accumulator may still verify; the verifier must enforce monotonic state and freshness.

**Q85. Does the project have an anti-rollback function?**  
**Status:** Answered.  
**Answer:** Yes, it compares sequence, digest consistency, and update time.

**Q86. Is anti-rollback currently persisted in the public verifier flow?**  
**Status:** Answered.  
**Answer:** No. This is a blocking gap before B7 can become the default/public non-revocation claim.

**Q87. Who should select authoritative revocation state?**  
**Status:** Answered.  
**Answer:** The verifier through independent retrieval/trusted cache, not the holder as sole authority.

**Q88. How does an active credential survive unrelated revocation?**  
**Status:** Answered.  
**Answer:** Its membership witness must be refreshed for the new accumulator and verified before B7 proof creation.

**Q89. What happens to a revoked credential during witness refresh?**  
**Status:** Answered.  
**Answer:** The backend update fails to provide a valid active membership witness; B7 cannot be created successfully under current state.

**Q90. What revocation freshness threshold should production use?**  
**Status:** Partially answered.  
**Answer:** Not frozen yet. It depends on issuer publication cadence and risk tolerance; the prototype must define a maximum accepted state age before production-like B7 claims.

### Performance and benchmarking

**Q91. What is B5 median prove latency in M8?**  
**Status:** Answered.  
**Answer:** 1,224,482.5 microseconds.

**Q92. What is B5 median verify latency?**  
**Status:** Answered.  
**Answer:** 125,520 microseconds.

**Q93. What is B5 serialized binary size?**  
**Status:** Answered.  
**Answer:** 7,982 bytes; base64url wire size is 10,643 bytes in the benchmark envelope metric.

**Q94. How much does hidden equality add from B4 to B5?**  
**Status:** Answered.  
**Answer:** About 9.799 ms median prove, confirming it is not the dominant cost.

**Q95. Why is B1 slower than B2?**  
**Status:** Answered.  
**Answer:** B1 has a two-sided ISCED range plus two date predicates, while B2 has three one-sided predicates; all are currently 64-bit.

**Q96. Can dev/Tauri-dev latency appear much worse?**  
**Status:** Answered.  
**Answer:** Yes. Debug builds are unoptimized and the full UX includes non-crypto stages. Measure and label build/profile.

**Q97. Should production LTO numbers replace release baseline?**  
**Status:** Answered.  
**Answer:** No. Keep standard release for fair reproducibility and report tuned production profile as a separate deployment experiment.

**Q98. Is target-cpu=native portable?**  
**Status:** Answered.  
**Answer:** No. It generates host-specific code and must be labeled; do not make it the sole paper baseline.

**Q99. When should PGO be tested?**  
**Status:** Answered.  
**Answer:** After final workloads stabilize, using representative training traffic and reporting the workflow.

**Q100. What result would justify a backend migration?**  
**Status:** Answered.  
**Answer:** A clearly material robust gain with full security equivalence; roughly multi-fold or at least ~30-40% is a reasonable project decision threshold, not a formal requirement.

### Alternatives and opportunity cost

**Q101. Why not remove equality for speed?**  
**Status:** Answered.  
**Answer:** It saves <1% median proving time while losing mix-and-match resistance.

**Q102. Why not switch to Dock immediately?**  
**Status:** Answered.  
**Answer:** It is promising but changes credential/proof integration and must reproduce B5/B7 semantics before performance can decide.

**Q103. Why is Dock the strongest close-fit alternate?**  
**Status:** Answered.  
**Answer:** It already composes BBS/BBS+, witness equality, bound checks including BP++, and accumulators in Rust.

**Q104. Why not directly use a standalone fast Ristretto range proof?**  
**Status:** Answered.  
**Answer:** It would not prove equality to the hidden BLS/BBS signed message without additional cross-group linkage.

**Q105. Why not encode arbitrary degree names as set membership now?**  
**Status:** Answered.  
**Answer:** Current credx membership is accumulator membership; ISCED numeric semantics are simpler and already validated.

**Q106. Why not redesign around Vega now?**  
**Status:** Answered.  
**Answer:** Vega is excellent state-of-the-art evidence but integrating two credentials, current signature semantics, equality, six predicates, request binding, and revocation is a much larger redesign.

**Q107. What does Crescent teach this project?**  
**Status:** Answered.  
**Answer:** Once-per-credential preparation can make online showing very fast, but the trade-off is heavy preparation/setup and different credential architecture.

**Q108. What does zk-creds change in our related-work argument?**  
**Status:** Answered.  
**Answer:** It shows flexible general-purpose credential ZK can be practical; reject it for architecture fit/engineering cost rather than an absolute speed claim.

**Q109. Should CL AnonCreds replace BBS?**  
**Status:** Answered.  
**Answer:** Not by default. It is a mature comparator/fallback but would change the signature family and muddy the current BBS-focused baseline.

**Q110. Should the team implement a new cryptographic proof from a paper?**  
**Status:** Answered.  
**Answer:** No. Final-year scope should prefer maintained implementations and versioned adapters over unaudited novel crypto.

### Operations, failure recovery, and observability

**Q111. What happens if a service master-secret file is missing?**  
**Status:** Answered.  
**Answer:** Startup fails closed; no replacement identity is generated.

**Q112. Are master-secret files permission-restricted on Unix?**  
**Status:** Answered.  
**Answer:** Yes, new files are opened with mode 0600.

**Q113. Are encrypted issuer-state writes durable/atomic enough for the prototype?**  
**Status:** Answered.  
**Answer:** They use temp write, fsync, rename, and parent-directory sync; post-mutation persistence failure still requires process poison behavior.

**Q114. Can logs contain exact income or holder link secret?**  
**Status:** Answered.  
**Answer:** No. Logging rules forbid secret/hidden credential values and raw private material.

**Q115. Should verifier store full presentations in audit logs?**  
**Status:** Answered.  
**Answer:** No by default. Store request/policy/issuer digests/result/latency unless a controlled experiment explicitly requires proof retention.

**Q116. How should expired request rows be cleaned?**  
**Status:** Answered.  
**Answer:** After audit/benchmark retention needs, by bounded scheduled cleanup; cleanup must not alter acceptance semantics.

**Q117. What if system clock is unavailable or moves backwards?**  
**Status:** Partially answered.  
**Answer:** Current code fails on clock acquisition errors, but strong production monotonic/clock-drift operational policy is not fully specified. Final demo should use stable NTP-synchronized system time.

**Q118. What if DID network is unavailable during final demo?**  
**Status:** Answered.  
**Answer:** Use clearly marked cached/test fixture modes; never silently downgrade a failed live trust check into fixture trust.

**Q119. Should benchmark output directories be overwritten?**  
**Status:** Answered.  
**Answer:** No. Treat them as append-only evidence with unique timestamp/run identity.

**Q120. What observability is needed before optimizing the six-second UX?**  
**Status:** Answered.  
**Answer:** Stage timers around unlock, network, auth, schema compile, proof, serialization, submit, verify, DB, and UI completion.

### Paper claims, usability, and future work

**Q121. Can the paper claim a new ZKP algorithm?**  
**Status:** Answered.  
**Answer:** No. The contribution is system architecture/integration/evaluation and possibly a versioned optimization of an existing range construction.

**Q122. Can the paper say the verifier learns nothing?**  
**Status:** Answered.  
**Answer:** No. It learns issuer/profile/policy/results/request context, and network/application metadata may remain.

**Q123. Can the paper call B7 complete if only crypto tests pass?**  
**Status:** Answered.  
**Answer:** No. State distribution, nonrollback persistence, freshness, witness refresh, API, and benchmark evidence are part of the end-to-end property.

**Q124. Should consent distinguish revealed data from privately proven predicates?**  
**Status:** Answered.  
**Answer:** Yes. The current inspection model explicitly separates will_reveal, will_prove_privately, and kept_hidden concepts.

**Q125. Can exact degree be optionally disclosed?**  
**Status:** Answered.  
**Answer:** Yes as a separate selective-disclosure demonstration; it must be explicit in the request/consent/proof profile path.

**Q126. How should the project describe novelty?**  
**Status:** Answered.  
**Answer:** As a bounded DID/trust + multi-credential hidden-binding + predicate + replay-safe verification architecture with experimental decomposition/optimization.

**Q127. What is the strongest current limitation?**  
**Status:** Answered.  
**Answer:** Production governance/rotation and complete B7 state lifecycle are prototype-level; physical non-transferability is out of scope.

**Q128. What result would reverse the v2 recommendation?**  
**Status:** Answered.  
**Answer:** If direct-delta/aggregation cannot preserve exact witness linkage or produces negligible/unstable gains, retain optimized v1 and move to Dock experiment or stop.

**Q129. What result would reverse the Dock recommendation?**  
**Status:** Answered.  
**Answer:** If migration cannot reproduce blind holder binding/B7/privacy semantics cleanly or maintenance risk is too high, do not adopt it even if microbenchmarks are fast.

**Q130. When is the project ready for paper freeze?**  
**Status:** Answered.  
**Answer:** After current security gaps are either implemented or accurately scoped, final clean tests pass, chosen profiles are frozen, and all reported benchmark results are immutable and reproducible.


## 93. Gap-closing result

The high-impact partially answered questions reduce to implementation/measurement work rather than unresolved architecture theory: V1-credential/v2-presentation interoperability, exact cached Bulletproof generator capacity behavior, DID/trust rotation governance, B7 revocation-state freshness SLA, and stronger system-clock policy. Each is now a named gate. The research stopping condition is therefore satisfied: additional browsing is unlikely to close these without implementing and measuring the relevant path.


# Part O. Final Resolved-Issue Register and Change Control

## 94. Resolved architecture decisions

| ID | Decision | Final rule |
|---|---|---|
| ADR-M1 | Credential/proof family | Keep privacy-native BBS/AnonCreds baseline; do not move stable project to a custom SNARK merely for flexibility |
| ADR-M2 | Education semantics | Use numeric ISCED 6..8 for core; optional exact degree disclosure is separate |
| ADR-M3 | Cross-credential identity | Hidden wallet secret equality, described only under trusted-issuance assumption |
| ADR-M4 | DID/trust | DID authenticates key control; verifier-local definition digest governs trust |
| ADR-M5 | Request binding | JCS+SHA256 semantic digest + independent random nonce + audience/verifier + server state |
| ADR-M6 | Replay | Atomic `ISSUED -> CONSUMED` after all checks |
| ADR-M7 | Backend isolation | Only `crypto-adapter` imports the anonymous-credential backend |
| ADR-M8 | Untrusted proof decode | One bounded/panic-contained adapter path; no raw handler decode |
| ADR-M9 | Static/dynamic issuer state | Frozen public definition separate from evolving accumulator |
| ADR-M10 | Baseline performance | Preserve `credx-bbs-v1` M8 as baseline; equality stays |
| ADR-M11 | Immediate optimization | Project-pinned fork + bug fix + public generator/static identity caching + instrumentation |
| ADR-M12 | Narrow range optimization | New `credx-bbs-domain-range-v2` proof profile, not silent v1 mutation |
| ADR-M13 | Credential profile version | V1 credentials may remain if signed semantic domains stay unchanged; only credential-domain changes force CredentialV2 |
| ADR-M14 | Range aggregation | New v2 shared generator groups + explicit ordered descriptors; never retrofit invisibly into v1 |
| ADR-M15 | Parallelism | Only post-challenge independent cryptographic work; transcript remains sequential/canonical |
| ADR-M16 | Revocation | B5 remains NOT_CHECKED; B7 production claim requires verifier-owned nonrollback/fresh state lifecycle |
| ADR-M17 | Network modes | Controlled HTTP local demo separated from HTTPS hardened network mode |
| ADR-M18 | Final paper benchmark | Clean Git tree, exact SHA/lock/backend/flags/raw samples required |
| ADR-M19 | Alternate backend | Dock BBS+/BP++ is first alternate experiment if v1/v2 optimization is insufficient |
| ADR-M20 | General ZK comparison | Vega/zk-creds/Crescent are serious comparators/future work, not dismissed as inherently slow |

## 95. Change-control matrix

### Does not require new public proof profile if wire/verification compatibility remains exact

- caching immutable `BulletproofGens`;
- caching v1 domain-derived public commitment generators;
- static issuer fingerprint optimization;
- internal allocations/buffer reuse;
- compiler/LTO/codegen tuning;
- safe post-challenge parallel execution whose serialized/verification semantics remain compatible;
- instrumentation/observability.

Every one still requires tests and benchmark evidence.

### Requires new proof profile

- different range bit widths/transformed commitments;
- range aggregation/generator grouping;
- changed statement graph/transcript descriptors;
- different range proof algorithm;
- different backend proof serialization;
- changed proof-size/hostile-input budgets;
- changed revocation statement semantics.

### Requires new credential profile/version

- claim order/index change;
- claim type change;
- credential semantic numeric domain change;
- different blind-claim semantics;
- changed subject-binding meaning;
- removal/addition of signed credential claims in a way affecting profile identity.

## 96. Final pre-paper blocking checklist

### Correctness/security

- [ ] Add profile-aware request domain validation for `verification_day` and income threshold.
- [ ] If creating project `credx` fork, patch `&&` linkage guard to `||` with asymmetric mismatch tests.
- [ ] Re-run entire workspace + adversarial suite on chosen backend SHA.
- [ ] Confirm no direct untrusted backend decoder outside crypto-adapter.
- [ ] Add issuer fail-closed poisoned state on post-signing persistence failure.
- [ ] Preserve B5 public default unless B7 lifecycle gates are completed.

### B7 if paper claims active revocation

- [ ] Current signed revocation-state publication endpoint/object.
- [ ] Independent verifier retrieval/trusted cache.
- [ ] Persist last accepted sequence/digest per definition.
- [ ] Apply anti-rollback check in runtime path.
- [ ] Define max acceptable state age.
- [ ] Holder witness refresh transport/procedure.
- [ ] Stable rollback/stale/conflict error codes.
- [ ] Committed clean B7 benchmark evidence.

### Performance

- [ ] Instrument click-to-result full path.
- [ ] Benchmark normal release before any changes.
- [ ] Add M0-M21 microbench family.
- [ ] Cache immutable public generators.
- [ ] Replace JSON static issuer hot-path comparison.
- [ ] Benchmark 1/2/4/6 post-challenge worker counts.
- [ ] Benchmark production LTO/cgu1 separately.
- [ ] Implement v2 only under new proof profile and golden vectors.
- [ ] Do not claim predicted speedups as measured.

### Research reproducibility

- [ ] Final run `git_dirty=false`.
- [ ] Record project SHA, fork SHA, `Cargo.lock` hash, Rust/Cargo, kernel, CPU/RAM, flags.
- [ ] Preserve raw samples and scripts.
- [ ] Generate paper tables from raw evidence.
- [ ] Recheck standards statuses and paper bibliographic data on submission date.

---

# Part P. Current Research Bibliography by Source Lane

The older handbook bibliography is preserved in the historical appendix. This section lists the sources that materially changed or confirmed the September 2026 architecture/performance conclusions.

## 97. Standards and primary specifications

1. W3C, **Verifiable Credentials Data Model v2.0** and VC 2.0 Recommendation announcement, 15 May 2025.  
   https://www.w3.org/TR/vc-data-model-2.0/  
   https://www.w3.org/news/2025/the-verifiable-credentials-2-0-family-of-specifications-is-now-a-w3c-recommendation/

2. W3C, **Decentralized Identifiers (DIDs) v1.0**.  
   https://www.w3.org/TR/did/

3. OpenID Foundation, **OpenID for Verifiable Presentations 1.0**, Final, July 2025.  
   https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html

4. RFC 8785, **JSON Canonicalization Scheme (JCS)**.  
   https://www.rfc-editor.org/rfc/rfc8785.html

5. RFC 9106, **Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications**.  
   https://www.rfc-editor.org/rfc/rfc9106.html

6. W3C, **Data Integrity BBS Cryptosuites v1.0**, Candidate Recommendation Draft, 7 April 2026.  
   https://www.w3.org/TR/vc-di-bbs/

7. IRTF/CFRG draft, **The BBS Signature Scheme**, draft-10, January 2026.  
   https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-10

## 98. Project and backend primary evidence

8. Project repository, `Aditya-1304/pp-did-zkp`, audited commit `87fb7fd4dc9ae6c197d5ee96c7b4ef350bbeca92`.

9. `anoncreds/anoncreds-v2-rs`, pinned `credx` revision `691297a7f9ffcc1f51a5d30741086402d64544c9`.

10. Rust Cargo Book, **Profiles**.  
    https://doc.rust-lang.org/cargo/reference/profiles.html

11. Rustc Book, **Codegen Options**.  
    https://doc.rust-lang.org/rustc/codegen-options/

12. Rust Compiler Development Guide, **Profile-guided optimization**.  
    https://rustc-dev-guide.rust-lang.org/profile-guided-optimization.html

13. `bulletproofs` Rust documentation, **RangeProof** and **BulletproofGens**.  
    https://docs.rs/bulletproofs/latest/bulletproofs/struct.RangeProof.html  
    https://docs.rs/bulletproofs/latest/bulletproofs/struct.BulletproofGens.html

14. `bulletproofs-bls` Rust documentation, **BulletproofGens**.  
    https://docs.rs/bulletproofs-bls/latest/bulletproofs_bls/struct.BulletproofGens.html

## 99. Academic evidence

15. Bünz et al., **Bulletproofs: Short Proofs for Confidential Transactions and More**, IEEE S&P 2018.

16. Eagen et al., **Bulletproofs++: Next Generation Confidential Transactions**.  
    https://eprint.iacr.org/2022/510

17. Florian et al./zk-creds authors, **zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure**, IEEE S&P 2023. The project copy is retained in the literature archive.

18. Darya Kaviani and Srinath Setty, **Vega: Low-Latency Zero-Knowledge Proofs over Existing Credentials**, IEEE S&P 2026.  
    https://www.microsoft.com/en-us/research/publication/vega-low-latency-zero-knowledge-proofs-over-existing-credentials/

19. Christian Paquin, Guru-Vamsi Policharla, Greg Zaverucha, **Crescent: Stronger Privacy for Existing Credentials**, 2024.  
    https://www.microsoft.com/en-us/research/publication/crescent-stronger-privacy-for-existing-credentials/

20. Flamini et al., **On Cryptographic Mechanisms for the Selective Disclosure of Verifiable Credentials**, 2024. Retained in the project's literature set.

21. Hesse et al., **How to Bind Anonymous Credentials to Humans**, USENIX Security 2023. Retained in the project's literature set.

22. Yeoh et al., **FIDO-AC** / privacy-preserving credential and authenticator binding, USENIX Security 2023. Retained in the project's literature set.

23. Mazzocca et al., **EVOKE** privacy-preserving VC revocation, USENIX Security 2024. Retained in the project's literature set.

## 100. Open-source implementation evidence

24. Dock Network, **crypto**, Rust privacy cryptography/composite proof repository.  
    https://github.com/docknetwork/crypto

25. Microsoft, **vega-prover**, Rust implementation.  
    https://github.com/microsoft/vega-prover

26. Microsoft, **crescent-credentials**.  
    https://github.com/microsoft/crescent-credentials

## 101. Evidence-use rules for the paper

- Prefer the original paper/spec/source code over secondary blogs.
- When quoting performance, state hardware/workload/setup and do not compare unlike systems as if they are the same benchmark.
- Vendor/company research numbers are useful but remain their reported results until reproduced.
- GitHub source behavior should be cited by exact commit/tag when possible.
- Current standards status must be rechecked at submission.
- Do not use archived historical planning text as evidence of implemented behavior when current source disagrees.

---

# Part Q. AI/Coding-Agent Operating Contract

## 102. Read order for any future coding AI

1. This master file through Part Q.
2. Current branch/commit and tests.
3. Current `crates/protocol/src/constants.rs` and profile source.
4. Current `crypto-adapter` compiler/presentation/revocation implementation.
5. Current verifier/wallet/issuer service implementation.
6. Current raw benchmark evidence.
7. Historical appendices only for rationale and frozen-v1 history.

## 103. Stop conditions

A coding agent must stop and report rather than silently alter architecture when:

- a change would alter claim indexes or meanings;
- a public cryptographic generator/domain/statement/schema identifier would change under the same proof profile;
- an optimization weakens signed-claim linkage;
- request semantics can no longer be reconstructed from server-stored authoritative state;
- a new proof format exceeds old wire/resource limits but no new profile/version is created;
- a backend change breaks blind holder binding or B7 compatibility;
- hostile input can bypass the bounded adapter or terminate the process;
- B7 would accept a stale/rollback state without verifier-owned freshness state;
- an implementation path needs to trust holder-supplied issuer public parameters;
- a secret-dependent reusable cache is proposed without a cryptographic rerandomization proof/design;
- benchmark claims cannot be traced to immutable raw evidence.

## 104. Required RED/GREEN behavior

Before every test, state the realistic bug it catches that is not already covered. For every security-relevant change:

```text
positive case
negative/adversarial case
boundary case
restart/process-safety case when applicable
regression against v1 golden behavior
benchmark if performance-sensitive
```

Do not create artificial tests whose only purpose is coverage percentage.

---

# Part R. Archived Source Material

Everything below is retained verbatim as historical/research context. It is **not** allowed to override Parts A-Q when milestone status, B7 lifecycle, performance conclusions, v2 profile decisions, or current code behavior differ.


---

## Archived source snapshot: `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`

# PP-DID-ZKP Protocol Constants v1

**Status:** Normative implementation register for the v1.2 Pre-Implementation Freeze  
**Last updated:** 2026-08-19  
**Companion specification:** `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`

This file is the compact implementation source of truth for v1 protocol constants. It does not replace the Technical Specification's semantics or the archived Iteration-4 evidence. A change to a cryptographic constant requires an explicit protocol-version decision, updated golden vectors, and revalidation of the compound presentation.

## 1. Versions and pinned backend

```text
REQUEST_VERSION                    = PPDIDZKP-REQUEST-V1
ISSUER_DEFINITION_VERSION          = IssuerCredentialDefinitionV1
EDUCATION_PROFILE                  = EducationCredentialV1
EMPLOYMENT_PROFILE                 = EmploymentIncomeCredentialV1
PROOF_PROFILE                      = credx-bbs-v1
CREDX_VERSION                      = 0.2.1
CREDX_GIT_REVISION                 = 691297a7f9ffcc1f51a5d30741086402d64544c9
```

## 2. Canonicalization, digest, and request binding

```text
CANONICAL_JSON                     = RFC 8785 JCS UTF-8
JCS_INTEGER_MIN                    = -9007199254740991
JCS_INTEGER_MAX                    =  9007199254740991

REQUEST_DIGEST_DOMAIN              = "PPDIDZKP-REQUEST-V1\0"
ISSUER_DEFINITION_DIGEST_DOMAIN    = "PPDIDZKP-ISSUER-DEFINITION-V1\0"
REVOCATION_STATE_DIGEST_DOMAIN     = "PPDIDZKP-REVOCATION-STATE-V1\0"

REQUEST_DIGEST_BYTES               = 32
REQUEST_NONCE_BYTES                = 32
REQUEST_DEFAULT_LIFETIME_SECONDS   = 300
REQUEST_SCHEMA_ID_PREFIX           = "ppdidzkp:req:v1:"
```

Exact derivations:

```text
request_digest =
    SHA256(REQUEST_DIGEST_DOMAIN || JCS(VerificationRequestV1))

PresentationSchema.id =
    REQUEST_SCHEMA_ID_PREFIX
    || BASE64URL_NO_PAD(request_digest)
```

`BASE64URL_NO_PAD` is RFC 4648 base64url using `-` and `_`, with no `=` padding. Integer-valued members of JCS-hashed/signed objects must be within the inclusive JCS range above. Internal backend arithmetic may remain signed `i64` after validation.

## 3. Credential profile claim indexes

```text
EducationCredentialV1 claim count = 8
0 = revocation_id
1 = holder_link_secret
2 = isced_level
3 = degree_name
4 = field_of_study
5 = graduation_day
6 = valid_from_day
7 = valid_until_day

EmploymentIncomeCredentialV1 claim count = 6
0 = revocation_id
1 = holder_link_secret
2 = annual_income_inr
3 = employment_start_day
4 = valid_from_day
5 = valid_until_day
```

The cross-credential equality relation always binds claim index `1` in both credentials.

## 4. Fixed statement identifiers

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

## 5. Range logical names and generator domains

The only v1 range logical names are:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

The logical name never includes `commit.` or `range.`. For logical name `X`:

```text
commit_id = "commit." || X
range_id  = "range."  || X

message_domain = "PPDIDZKP-V1:commit:" || X || ":message"
blinder_domain = "PPDIDZKP-V1:commit:" || X || ":blinder"
```

The twelve exact ASCII generator-domain strings are:

```text
PPDIDZKP-V1:commit:education.isced_level:message
PPDIDZKP-V1:commit:education.isced_level:blinder
PPDIDZKP-V1:commit:employment.annual_income_inr:message
PPDIDZKP-V1:commit:employment.annual_income_inr:blinder
PPDIDZKP-V1:commit:education.valid_from_day:message
PPDIDZKP-V1:commit:education.valid_from_day:blinder
PPDIDZKP-V1:commit:education.valid_until_day:message
PPDIDZKP-V1:commit:education.valid_until_day:blinder
PPDIDZKP-V1:commit:employment.valid_from_day:message
PPDIDZKP-V1:commit:employment.valid_from_day:blinder
PPDIDZKP-V1:commit:employment.valid_until_day:message
PPDIDZKP-V1:commit:employment.valid_until_day:blinder
```

## 6. Main compound policy constants

```text
MINIMUM_ISCED_LEVEL                = 6
MAXIMUM_ISCED_LEVEL                = 8
DEFAULT_MINIMUM_ANNUAL_INCOME_INR  = 800000
DATE_REPRESENTATION                = signed UTC epoch day
```

The income threshold remains request-configurable. The validated core relation, statement set, and four credential-validity inequalities are unchanged.

## 7. Canonical v1 HTTP routes

Issuer services:

```text
GET  /health
GET  /.well-known/did.json
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

Verifier service:

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

No shorter aliases or separate mandatory `/v1/results/{request_id}` route exist in v1.

## 8. DID and trust constants

```text
FINAL_DEMO_DID_METHOD              = did:web
TEST_DID_METHOD                    = did:key
ISSUER_DEFINITION_KEY_RELATIONSHIP = assertionMethod
VERIFIER_REQUEST_KEY_RELATIONSHIP  = authentication
SERVICE_SIGNATURE_ALGORITHM        = Ed25519
ED25519_PUBLIC_JWK_KTY             = OKP
ED25519_PUBLIC_JWK_CRV             = Ed25519
```

DID resolution authenticates control of a key; contextual trust is a separate local decision keyed by the accepted issuer-definition digest.

## 9. Secret-state lifecycle and storage constants

```text
SERVICE_MASTER_SECRET_BYTES        = 32
SERVICE_SECRET_STATE_AEAD           = XChaCha20-Poly1305
XCHACHA20_POLY1305_KEY_BYTES        = 32
XCHACHA20_POLY1305_NONCE_BYTES      = 24
ISSUER_SECRET_INNER_ENCODING        = versioned Serde JSON
ISSUER_SECRET_INNER_ENCODING_BANNED = Serde BARE
```

Every service has an independent master secret. Every encrypted object uses a fresh nonce and authenticates storage version, service role, service ID, object type, and key ID as additional data. Issuer/verifier Ed25519 keys and issuer backend state are created only by explicit non-overwriting bootstrap. Ordinary startup is load-only and fails closed; it never silently regenerates a key, master secret, issuer, or identity.

## 10. Presentation wire and untrusted decode constants

```text
PRESENTATION_WIRE_ENCODING             = Serde BARE
PRESENTATION_BASE64URL                 = strict RFC 4648 URL-safe, no padding
MAX_PRESENTATION_BASE64URL_CHARS        = 87382
MAX_PRESENTATION_DECODED_BYTES          = 65536
SOLE_UNTRUSTED_PRESENTATION_DECODER     = crypto_adapter::decode_presentation_bounded()
```

The sole decoder checks version, encoded size/alphabet, decoded/binary size, panic-contained backend deserialization, exact expected statement/proof and disclosure shape, duplicates, unknown/missing entries, and collection bounds.

Stable error mapping:

```text
encoded/decoded limit exceeded  -> PRESENTATION_TOO_LARGE
base64url/Serde/backend failure -> PRESENTATION_DESERIALIZATION_FAILED
unwinding dependency panic      -> PRESENTATION_DESERIALIZATION_FAILED
structural/schema mismatch      -> PRESENTATION_STRUCTURE_INVALID
cryptographic verification fail -> PRESENTATION_CRYPTO_INVALID
```

## 11. Mandatory-core revocation boundary

```text
CORE_REVOCATION_STATUS = NOT_CHECKED
```

The mandatory core never claims a credential is non-revoked. `VALID` or equivalent non-revocation wording is permitted only after a real non-revocation proof has been verified against authenticated current revocation state.

## 12. Ownership invariants

- `credential-profiles` is a standalone backend-independent crate that owns exact profile/index semantics.
- `protocol` owns the constants and derivation rules in this register.
- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`.
- holder and verifier use the same `protocol` functions for schema-ID, statement-ID, generator-domain, canonicalization, and digest construction.
- only `crypto_adapter::decode_presentation_bounded()` decodes untrusted presentation input.


---

## Archived source snapshot: `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`

# Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP
## Frozen Technical Specification v1.2 — Pre-Implementation Freeze

**Architecture freeze date:** 2026-08-10  
**Post-validation update:** 2026-08-19  
**Status:** Iteration 4 PASSED; v1.2 resolves all pre-build consistency issues while preserving the validated relation, dependency revision, benchmark evidence, serialization choices, and adapter safety requirements for Production Milestone 1.  
**Primary implementation language:** Rust  
**Primary privacy-credential engine:** AnonCreds v2 `credx`, BBS backend, pinned revision `691297a7f9ffcc1f51a5d30741086402d64544c9`

> **Normative pre-implementation rule:** If older project material conflicts with this v1.2 document, `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`, or `docs/validation/iteration4/FINDINGS.md`, this v1.2 document and the archived Iteration-4 evidence take precedence. Protocol constants are copied into the constants register for implementation convenience; where prose is ambiguous, the constants register controls. The exact claim indexes, statement identifiers, proof relation, DID/trust separation, and core revocation boundary remain unchanged.

---

# 1. Project Definition

The project designs, implements, and evaluates a DID-integrated privacy-preserving credential verification framework in which a holder locally stores credentials issued by independent trusted entities and produces one session-bound composite zero-knowledge presentation proving possession of authentic credentials, equality of a hidden holder-binding secret across credentials, hidden numeric predicates, and credential validity while revealing only policy-required information.

The project is an **integration, architecture, security-binding, and evaluation contribution**. It does not claim invention of BBS signatures, Bulletproof range proofs, DIDs, anonymous credentials, or a new zero-knowledge proof system.

The system combines five concerns that must remain logically separate:

1. **Issuer identity:** who controls the issuer DID and its DID verification key.
2. **Issuer trust:** whether that issuer is trusted for a specific credential profile.
3. **Credential authenticity:** whether the holder possesses a credential signed under the trusted credential definition.
4. **Private policy satisfaction:** whether hidden credential attributes satisfy the verifier policy.
5. **Session integrity:** whether the proof is bound to the exact verifier, policy, nonce, request lifetime, and verification context.

---

# 2. Problem Statement

Conventional identity verification often transfers complete documents or complete digital credentials even when a verifier requires only a small fact. This causes unnecessary disclosure of identifiers, exact values, and unrelated personal attributes. Repeated presentation of stable identifiers can also make activity linkable across services.

A privacy-preserving alternative must solve more than selective disclosure. It must simultaneously answer:

- Was each credential issued by an authentic issuer?
- Is the issuer trusted for the requested credential type?
- Does the hidden value satisfy the requested condition?
- Do two independently issued credentials refer to the same holder-binding secret without exposing that secret?
- Are the credentials currently valid?
- Is the proof fresh and intended for this verifier and this exact policy?
- Can a verifier distinguish cryptographic validity from institutional trust, temporal validity, and revocation status?

This project provides a bounded framework answering those questions for two synthetic credential profiles.

---

# 3. Core Research Questions

**RQ1 — Compound verification:** Can credentials issued independently by different trusted issuers be verified in one privacy-preserving presentation while proving equality of a hidden holder binding?

**RQ2 — Performance:** What computational and communication overhead does compound private verification introduce relative to full credential transfer and simpler single-credential privacy proofs?

**RQ3 — Session security:** Does binding the proof to a verifier, request digest, nonce, policy, and expiry prevent replay, cross-verifier forwarding, and policy substitution?

**RQ4 — Privacy:** Which credential-layer values remain hidden and which metadata can still contribute to linkability despite randomized cryptographic presentations?

**RQ5 — Optional stretch:** What additional proof size and computational cost are introduced by privacy-preserving non-revocation verification?

---

# 4. Scope

## 4.1 Core scope

The final core implementation contains:

- two test issuers: a university and an employer;
- two concrete credential profiles;
- synthetic issuer-authoritative credential data;
- blind incorporation of one wallet-generated holder link secret;
- local encrypted wallet storage;
- DID-based issuer and verifier identity resolution;
- a verifier-side contextual trust registry;
- one compound BBS/zero-knowledge presentation;
- hidden education-level predicate;
- hidden income-threshold predicate;
- hidden credential-validity checks;
- hidden cross-credential holder-binding equality;
- exact verifier/request/policy/nonce binding;
- replay prevention;
- structured verification output;
- negative security testing;
- reproducible performance benchmarking;
- comparison against full disclosure and simpler privacy baselines.

## 4.2 Explicitly out of scope

The project does not implement or claim:

- Aadhaar, passport, PAN, or real government identity integration;
- OCR or PDF-document verification;
- biometric or physical-human binding;
- prevention of deliberate wallet/secret sharing by a malicious holder;
- production identity proofing;
- production mobile secure-element integration;
- blockchain or on-chain proof verification;
- issuer hiding;
- network anonymity;
- browser-fingerprint resistance;
- post-quantum signature security;
- complete OpenID4VP/OpenID4VCI interoperability;
- a production-scale trust governance network;
- a full production revocation service in the mandatory core.

---

# 5. Standards Position

## 5.1 DID

The framework uses the W3C DID architectural model for issuer and verifier identifiers. DID Core 1.0 is the normative baseline. `did:web` is implemented as the main network-resolved DID method for the final demonstration, with `did:key` support restricted to deterministic fixtures and tests.

`did:web` itself is treated as a practical DID method specification, not as a W3C Recommendation.

## 5.2 Verifiable Credential semantics

The credential profiles are described as:

> **W3C Verifiable Credentials Data Model 2.0-aligned credential semantics with an AnonCreds v2 cryptographic profile.**

The project does not claim that the internal `credx` credential byte representation is itself a fully conformant W3C Data Integrity Verifiable Credential.

The application maps concepts including issuer, credential type, schema/profile, validity interval, status, and subject claims to VCDM terminology. Cryptographic values are encoded in the representation required by the anonymous-credential backend.

## 5.3 BBS

BBS is used through the pinned AnonCreds v2 implementation. The project does not claim byte-level conformance with the evolving W3C BBS Data Integrity cryptosuite or the IRTF BBS Internet-Draft. Those specifications remain work in progress as of the architecture freeze.

## 5.4 OpenID4VP

The core transport is project-defined. It adopts the security principles of transaction nonce and intended-verifier binding, but does not claim complete OpenID4VP implementation.

A future transport adapter may map `VerificationRequestV1` and the project presentation format into OpenID4VP.

---

# 6. Actors and Trust Boundaries

## 6.1 Actors

### University Issuer
Authenticates a subject in a simulated issuance flow and issues `EducationCredentialV1` using a BBS credential definition.

### Employer Issuer
Authenticates a subject in a simulated issuance flow and issues `EmploymentIncomeCredentialV1` using an independent BBS credential definition.

### Holder / Wallet
Creates and owns the hidden link secret, obtains credentials through blind issuance, stores them encrypted locally, interprets verifier requests, obtains user consent, and generates proofs locally.

### Verifier
Creates signed verification requests, resolves issuer DIDs, authenticates issuer credential definitions, applies local trust policy, verifies the composite presentation, enforces freshness/replay rules, and returns structured results.

### DID Hosting / Resolution Infrastructure
Publishes or resolves issuer/verifier DID documents. It establishes key-control information but does not decide whether an issuer is institutionally trusted.

## 6.2 Trust separation

The following implication is forbidden:

`DID resolved successfully => issuer trusted`

Instead:

`DID resolution -> definition authentication -> contextual trust lookup -> cryptographic proof verification -> policy decision`

---

# 7. Threat Model and Assumptions

## 7.1 Protected against

The design aims to detect or prevent:

- modified credential claims;
- forged credentials under the selected cryptographic assumptions;
- mixing credentials bound to different hidden holder secrets;
- satisfying range predicates with out-of-range hidden values;
- replay of a previously accepted presentation;
- forwarding a presentation to a different verifier context;
- changing an income threshold after proof generation;
- changing the education requirement after proof generation;
- changing accepted issuer definitions after proof generation;
- changing verification day after proof generation;
- use of expired or not-yet-valid credentials;
- use of a cryptographically valid credential from an issuer not trusted for the requested profile;
- substitution of issuer credential-definition material;
- tampering with a serialized presentation;
- disclosure of the full credential to the verifier during the normal privacy-preserving flow.

## 7.2 Assumptions

The system assumes:

- issuers protect their private signing state;
- verifier authentication private keys remain secure;
- issuers correctly authenticate the subject in the issuance process;
- a supported credential is issued to the authenticated holder and is not a delegated credential;
- the holder machine is not fully compromised while the wallet is unlocked;
- TLS protects remote HTTP transport;
- the pinned cryptographic implementation behaves according to its tested primitives;
- verifier policy configuration is trusted local configuration.

## 7.3 Non-goals in the threat model

The framework does not cryptographically prove that the holder secret corresponds to an immutable biological human. A person who deliberately transfers the entire wallet secret and credentials can transfer the ability to present them. Solving physical non-transferability requires additional hardware, biometric, or identity-proofing assumptions.

Issuer truthfulness is also outside the cryptographic guarantee. A valid signature proves what an issuer signed, not that the issuer's real-world claim was correct.

---

# 8. Core Cryptographic Backend

## 8.1 Backend

The primary backend is:

- repository: AnonCreds v2 Rust implementation;
- crate/package: `credx`;
- signature scheme: BBS backend;
- pinned Git revision: `691297a7f9ffcc1f51a5d30741086402d64544c9`;
- Rust toolchain for reproducible PoC/benchmarking: 1.95.0;
- range-proof backend: `bulletproofs-bls` 4.0.0;
- validated `Cargo.lock` SHA-256: `22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9`;
- validated PoC source (`src/main.rs`) SHA-256: `c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0`.

The exact PoC manifest, source, `Cargo.lock`, output log, and reproducibility hashes SHALL remain archived. Production and CI builds SHALL use the pinned Git revision and committed lockfile with `--locked`. A dependency update is a new validation event, not a routine refactor.

All direct `credx` access is isolated in `crypto-adapter`.

## 8.2 Why this backend

The selected backend directly provides the primitives needed by the project:

- BBS credential signatures;
- blind signing of selected claims;
- proof of knowledge of signed credentials;
- equality relationships across hidden signed claims;
- commitments linked to hidden signed numeric claims;
- Bulletproof-style range statements;
- optional revocation statements;
- one composed presentation transcript;
- nonce-bound proof creation and verification.

This avoids the substantially larger research task of encoding an ordinary legacy signature verifier inside a custom SNARK circuit.

## 8.3 Backend isolation

Application modules SHALL NOT import `credx` directly.

The `crypto-adapter` exports domain-level methods such as:

```rust
trait PrivacyCredentialEngine {
    fn bootstrap_issuer(...);
    fn create_blind_issuance_request(...);
    fn blind_issue(...);
    fn finalize_credential(...);
    fn create_presentation(...);
    fn verify_presentation(...);
}
```

The exact Rust trait may be adjusted for ownership and async boundaries, but the dependency direction is fixed.

---

# 9. Holder Binding

## 9.1 Definition

The wallet creates one high-entropy random scalar:

`holder_link_secret ∈ Fr`

It is stored only in the encrypted wallet and is submitted to issuers through the backend blind-signing protocol.

Each credential profile marks `holder_link_secret` as the only blindable claim.

## 9.2 Cross-credential proof

For two credentials:

- education claim index 1 = `holder_link_secret`;
- employment claim index 1 = `holder_link_secret`.

The presentation contains one equality relation between those claim indexes.

## 9.3 Exact security claim

The proof establishes:

> The two valid signed credentials contain the same hidden holder-controlled secret, and the presenter knows the witness necessary to produce the presentation.

The project may describe this as **same-subject binding under the trusted-issuance assumption**, but must not claim unconditional proof that two documents belong to the same physical human.

## 9.4 Secret lifecycle

- generated once when a wallet identity profile is initialized;
- reused across compatible credentials that need cross-credential binding;
- never disclosed to issuers or verifiers;
- encrypted at rest;
- never returned to JavaScript UI code;
- loss requires re-issuance of credentials for a new wallet secret;
- deliberate sharing is outside the core adversary model.

---

# 10. Credential Profiles

All indexes are protocol constants and SHALL NOT change without incrementing the credential-profile version.

## 10.1 EducationCredentialV1

| Index | Claim | Backend type | Normal presentation behavior |
|---:|---|---|---|
| 0 | `revocation_id` | RevocationClaim | hidden |
| 1 | `holder_link_secret` | ScalarClaim | blind + hidden |
| 2 | `isced_level` | NumberClaim | hidden range proof |
| 3 | `degree_name` | HashedClaim | hidden; optionally disclosed |
| 4 | `field_of_study` | HashedClaim | hidden; optionally disclosed |
| 5 | `graduation_day` | NumberClaim | hidden |
| 6 | `valid_from_day` | NumberClaim | hidden range proof |
| 7 | `valid_until_day` | NumberClaim | hidden range proof |

### Semantics

`isced_level` uses integer ISCED education levels. The main policy accepts values 6 through 8, representing Bachelor's-equivalent through doctoral-equivalent levels.

`degree_name` and `field_of_study` are human-readable values retained as claims for optional selective-disclosure demonstrations but are not revealed in the default policy.

## 10.2 EmploymentIncomeCredentialV1

| Index | Claim | Backend type | Normal presentation behavior |
|---:|---|---|---|
| 0 | `revocation_id` | RevocationClaim | hidden |
| 1 | `holder_link_secret` | ScalarClaim | blind + hidden |
| 2 | `annual_income_inr` | NumberClaim | hidden range proof |
| 3 | `employment_start_day` | NumberClaim | hidden |
| 4 | `valid_from_day` | NumberClaim | hidden range proof |
| 5 | `valid_until_day` | NumberClaim | hidden range proof |

### Income semantics

`annual_income_inr` means gross annual income denominated in whole Indian rupees per year. No floating-point values are allowed.

## 10.3 Date encoding

Externally, validity follows VCDM-style UTC date/time semantics. For the ZK representation, dates are normalized to a UTC epoch day:

`epoch_day = floor(unix_seconds_utc / 86400)`

The project-level numeric type is signed 64-bit integer. The crypto backend converts validated values into its `NumberClaim` representation.

The implementation supports 64-bit Rust targets only.

## 10.4 Integer representation in canonical JSON protocol objects

Internal credential and backend arithmetic may continue to use signed 64-bit integers after project-level validation.

Every integer-valued field contained in an application-layer object that is hashed or signed through RFC 8785 JCS SHALL, however, be exactly interoperable under the JCS/I-JSON number model. Such values SHALL be in the inclusive range:

```text
-9007199254740991 to 9007199254740991
```

This rule applies to all integer-valued members of canonicalized protocol objects, including timestamps, epoch days, profile and policy versions encoded as numbers, income thresholds, issuer-definition validity values, and revocation-state sequence or time values. The implementation SHALL reject the complete object before hashing or signing if any such integer is outside the range.

`NaN`, positive or negative infinity, fractional encodings for integer-valued fields, and negative zero are not permitted. If a future protocol version needs a larger exact integer, it SHALL define a canonical decimal-string representation instead of relying on JSON number behavior.

---

# 11. Issuer Bootstrap and Credential Definition

## 11.1 One-time bootstrap

`CredentialSchema::new` and `Issuer::new` generate random identifiers and cryptographic state. Therefore they SHALL only be called in explicit issuer bootstrap, never on each server restart.

Bootstrap flow:

1. build the fixed credential schema;
2. call `Issuer<BbsScheme>::new` once;
3. serialize issuer secret state as the validated, explicit, versioned JSON plaintext representation, then protect that plaintext with encryption at rest before persistence;
4. preserve the **initial `IssuerPublic<BbsScheme>` snapshot** returned at bootstrap;
5. create and sign `IssuerCredentialDefinitionV1`;
6. publish the definition;
7. add its digest to verifier trust configuration.

Normal service restart loads existing state and SHALL NOT regenerate the issuer.

The validated plaintext serialization boundary is:

`Issuer<BbsScheme> -> Serde JSON -> Issuer<BbsScheme>`

`serde_bare` SHALL NOT be used for issuer persistent state. JSON is the inner representation, not permission to store secret state in cleartext: the serialized bytes remain secret key material and SHALL be encrypted and integrity-protected at rest. The outer encrypted record SHALL carry a storage-format version so future migrations can be explicit and testable.

## 11.2 Why the initial public snapshot is frozen

The current backend `IssuerPublic` contains both static cryptographic parameters and a revocation accumulator. Issuance mutates the issuer's revocation registry. The signature-statement transcript nevertheless includes the complete `IssuerPublic` structure.

Therefore the project adapter uses the immutable public snapshot created at credential-definition bootstrap for all normal signature statements. It does not replace that definition with the per-credential `CredentialBundle.issuer` snapshot.

Dynamic revocation state is handled separately.

This is a backend-specific adapter invariant and must be covered by integration tests.

## 11.3 Service identity keys and master-secret lifecycle

Issuer and verifier services SHALL separate public artifacts from secret state and SHALL use explicit `bootstrap` and ordinary `serve`/load modes.

Each issuer bootstrap creates exactly once:

- the backend issuer state described above;
- one Ed25519 private key whose public key is authorized by the issuer DID under `assertionMethod` for credential-definition signatures; and
- one cryptographically random, service-local 32-byte master secret used only to protect that issuer service's persistent secret-state envelopes.

Verifier bootstrap creates exactly once:

- one Ed25519 private key whose public key is authorized by the verifier DID under `authentication` for verification-request signatures; and
- one independent cryptographically random, service-local 32-byte master secret used only to protect that verifier service's persistent secret-state envelopes.

Secret state, including Ed25519 private keys and the issuer's versioned JSON backend state, SHALL be persisted in versioned XChaCha20-Poly1305 envelopes. Every encryption uses a fresh 24-byte nonce and authenticates immutable envelope metadata—including storage version, service role, service identifier, object type, and key identifier—as additional authenticated data. The 32-byte master secret SHALL NOT be stored in the same envelope or alongside the ciphertext as ordinary application data. For the prototype it may be supplied by a separately permission-restricted secret file or environment/secret-manager injection; production deployment should use an operating-system or managed secret store.

Ordinary startup SHALL:

1. load configuration and the existing 32-byte master secret;
2. load every required encrypted secret-state envelope;
3. authenticate and decrypt each envelope before deserialization;
4. validate storage version, service role/identifier, key identifier, DID public-key match, and—for issuers—consistency with the frozen credential definition;
5. start the HTTP listener only after all checks succeed.

Startup SHALL fail closed if a master secret, encrypted state file, required public artifact, or configured key is missing, malformed, unauthentic, mismatched, or unreadable. Ordinary startup SHALL NOT call a key generator, `Issuer::new`, create a replacement master secret, overwrite state, or silently regenerate any identity. Bootstrap SHALL refuse to overwrite an existing initialized service. Key rotation, recovery, or migration requires a separate explicit administrative command and auditable procedure.

---

# 12. IssuerCredentialDefinitionV1

The purpose of the object is to bridge DID-authenticated institutional identity to the exact AnonCreds public material accepted by the verifier.

Conceptual structure:

```json
{
  "version": "IssuerCredentialDefinitionV1",
  "issuer_did": "did:web:university.example",
  "credential_profile": "EducationCredentialV1",
  "credential_profile_version": 1,
  "proof_suite": "credx-bbs-v1",
  "credx_revision": "691297a7f9ffcc1f51a5d30741086402d64544c9",
  "issuer_public": { "...": "frozen serialized IssuerPublic<BbsScheme>" },
  "valid_from": 0,
  "valid_until": 0,
  "verification_method": "did:web:university.example#credential-definition-key"
}
```

The definition body is canonicalized with RFC 8785 JCS.

`definition_digest = SHA256("PPDIDZKP-ISSUER-DEFINITION-V1\0" || JCS(definition_body))`

An Ed25519 signature is produced over the digest using a verification method authorized in the issuer DID document under `assertionMethod`.

The signature envelope contains:

- algorithm identifier;
- verification-method DID URL;
- base64url signature;
- base64url definition digest.

The verifier SHALL:

1. resolve the DID;
2. confirm DID document `id` equals the expected DID;
3. find the requested verification method;
4. require it to be authorized under `assertionMethod`;
5. parse the Ed25519 public JWK;
6. canonicalize the definition body;
7. recompute the digest;
8. compare the supplied digest;
9. verify the Ed25519 signature;
10. compare the trusted definition digest in local policy;
11. deserialize the frozen `IssuerPublic<BbsScheme>`;
12. construct the cryptographic presentation schema from that trusted value.

Holder-supplied arbitrary issuer public parameters SHALL never become authoritative.

---

# 13. DID Documents and Resolver

## 13.1 Main DID method

The final network demo uses `did:web` for institutional issuer/verifier identities. `did:key` is supported for fixtures/unit tests.

## 13.2 Key representation

For the project's ordinary Ed25519 DID authentication keys, DID documents use an Ed25519 `publicKeyJwk` with:

- `kty = OKP`;
- `crv = Ed25519`;
- `x = base64url(public_key_bytes)`.

This avoids requiring the project to implement a separate Multibase/Multicodec stack merely for ordinary request/definition signatures.

## 13.3 Verification relationships

- issuer credential-definition signing key: `assertionMethod`;
- verifier request-signing key: `authentication`;
- encryption key agreement: not needed in core.

A key SHALL only be accepted for the relationship under which the DID document authorizes it.

## 13.4 Resolver security requirements

`DidWebResolver` SHALL:

- accept only syntactically valid `did:web` identifiers;
- use HTTPS outside explicit test mode;
- enforce a response-size limit;
- enforce connection/read timeout;
- validate returned DID document `id`;
- reject malformed verification methods;
- avoid unbounded redirect following;
- reject cross-origin redirects unless explicitly allowed by the method rules;
- implement bounded caching;
- prevent arbitrary internal-network fetches when processing untrusted DID values;
- return distinct errors for resolution failure, malformed DID document, missing verification method, and wrong verification relationship.

DID resolution proves key-control information, not trust.

---

# 14. Trust Registry

The verifier maintains local contextual trust configuration.

Conceptual entry:

```text
TrustedIssuerDefinition {
    issuer_did,
    credential_profile,
    credential_profile_version,
    issuer_definition_digest,
    verification_method_id,
    trust_status,
    trust_valid_from,
    trust_valid_until
}
```

`trust_status ∈ { ACTIVE, SUSPENDED, REVOKED }`

Trust is evaluated per credential profile. A university trusted for education credentials is not automatically trusted for income credentials.

For the prototype, trust changes are administrator-managed configuration changes. No Web-of-Trust or reputation graph is implemented.

---

# 15. Issuance Protocol

## 15.1 Issuance principle

Issuer-controlled claims SHALL be loaded from the issuer's synthetic authoritative dataset. The holder may not self-submit their degree or income value as an authoritative claim.

## 15.2 Simulated authentication

Because real identity proofing is out of scope, each issuer provides a controlled demo authentication/session mechanism. Each issuer maintains a separate local subject reference; the university and employer do not rely on a shared government identifier.

The demo SHALL make clear that this authentication substitutes for real institutional login/identity proofing.

## 15.3 Flow

1. wallet obtains issuer definition;
2. wallet verifies issuer definition authentication;
3. user completes simulated issuer authentication;
4. issuer creates a short-lived issuance session linked to an internal subject record;
5. wallet creates a blind credential request containing only `holder_link_secret` as a blind claim;
6. wallet sends issuance-session identifier and blind request;
7. issuer passes the request to `Issuer::blind_sign_credential()`, which is the supported and validated path that performs the required blind-context verification as part of blind signing;
8. issuer loads authoritative claims for the session;
9. issuer generates a random hidden revocation identifier;
10. issuer blind-signs the credential;
11. wallet unblinds it;
12. wallet validates the resulting credential structure;
13. wallet stores only the credential plus the trusted issuer-definition digest and local metadata in the encrypted vault.

The current `CredentialBundle.issuer` snapshot is not used as the verifier's trusted definition identity.

The application SHALL NOT call `BlindCredentialRequest::verify()` directly. That method is not the validated integration path for this revision. Any API or diagram wording such as “verify the blind request” means validation performed within `Issuer::blind_sign_credential()`, after the issuance session and issuer-controlled claims have been checked.

---

# 16. VerificationRequestV1

Conceptual request:

```json
{
  "version": "PPDIDZKP-REQUEST-V1",
  "request_id": "...",
  "verifier": {
    "did": "did:web:verifier.example",
    "audience": "https://verifier.example"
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

## 16.1 Nonce

The verifier generates 32 cryptographically random bytes for every request and sends them as unpadded base64url.

The decoded 32 bytes are passed directly to `Presentation::create` and `Presentation::verify`.

## 16.2 Request digest

`request_digest = SHA256("PPDIDZKP-REQUEST-V1\0" || JCS(VerificationRequestV1))`

`PresentationSchema.id = "ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)`

Thus the proof transcript is committed to the complete semantic request in addition to the independent nonce and statement contents.

## 16.3 Presentation schema identifier invariant

The schema identifier is a protocol constant and SHALL be constructed exactly as:

```text
PresentationSchema.id =
    "ppdidzkp:req:v1:"
    || BASE64URL_NO_PAD(request_digest)
```

`request_digest` is exactly 32 SHA-256 bytes. `BASE64URL_NO_PAD` means the RFC 4648 URL-safe alphabet with no `=` padding. A bare digest, a shortened prefix such as `req:`, standard Base64, or padded base64url is not equivalent and SHALL NOT be accepted.

Holder and verifier SHALL call the same shared `protocol` implementation. Changing the prefix or encoding is a protocol-version change and requires compound-presentation revalidation.

## 16.4 Request validity

Default request lifetime: five minutes.

The verifier records the request server-side before sending it to a wallet.

Request clock skew may be tolerated for transport timestamps, but `verification_day` is a verifier-defined UTC date and is not holder-controlled.

---

# 17. VerifierRequestEnvelopeV1

The verifier signs the request digest using an Ed25519 DID verification method authorized under `authentication`.

Conceptual structure:

```json
{
  "request": { "...": "VerificationRequestV1" },
  "request_digest": "...",
  "signature": {
    "algorithm": "Ed25519",
    "verification_method": "did:web:verifier.example#request-auth-key",
    "value": "..."
  }
}
```

Wallet processing:

1. recompute request digest;
2. resolve verifier DID;
3. require the verification method under `authentication`;
4. verify Ed25519 signature;
5. validate request time window;
6. validate supported proof/profile versions;
7. show the user the exact requested statements and disclosed values;
8. require explicit consent before proof creation.

---

# 18. Deterministic Presentation Schema

Holder and verifier reconstruct the presentation schema independently. Therefore no cryptographically relevant statement identifier or generator may be randomly generated during request processing.

## 18.1 Fixed statement IDs

Core IDs:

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

## 18.2 Commitment generator logical names

The six allowed v1 range-commitment logical names are fixed protocol constants:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

The logical name `X` SHALL be one of those exact strings and SHALL NOT include the `commit.` or `range.` statement-ID prefix.

For each exact logical name `X`:

```text
message_generator =
    create_domain_proof_generator(
        UTF8("PPDIDZKP-V1:commit:" || X || ":message")
    )

blinder_generator =
    create_domain_proof_generator(
        UTF8("PPDIDZKP-V1:commit:" || X || ":blinder")
    )
```

The resulting twelve generator-domain strings are exactly:

```text
PPDIDZKP-V1:commit:education.isced_level:message
PPDIDZKP-V1:commit:education.isced_level:blinder
PPDIDZKP-V1:commit:employment.annual_income_inr:message
PPDIDZKP-V1:commit:employment.annual_income_inr:blinder
PPDIDZKP-V1:commit:education.valid_from_day:message
PPDIDZKP-V1:commit:education.valid_from_day:blinder
PPDIDZKP-V1:commit:education.valid_until_day:message
PPDIDZKP-V1:commit:education.valid_until_day:blinder
PPDIDZKP-V1:commit:employment.valid_from_day:message
PPDIDZKP-V1:commit:employment.valid_from_day:blinder
PPDIDZKP-V1:commit:employment.valid_until_day:message
PPDIDZKP-V1:commit:employment.valid_until_day:blinder
```

The corresponding statement IDs are `commit.<logical-name>` and `range.<logical-name>`. For example, `education.isced_level` produces statement IDs `commit.education.isced_level` and `range.education.isced_level`, but its generator domain remains `PPDIDZKP-V1:commit:education.isced_level:message` or `:blinder`. A domain containing `commit.commit.` or `commit.range.` is invalid.

Any change to these six logical names or twelve ASCII generator-domain strings is a protocol-version change and requires revalidation.

---

# 19. Compound ZK Relation

Let:

- `CU` = education credential;
- `CE` = employment credential;
- `pkU`, `pkE` = trusted BBS issuer public definitions;
- `sU`, `sE` = hidden link secrets;
- `L` = hidden ISCED level;
- `I` = hidden annual income;
- `D` = public verification day;
- `T` = public minimum-income threshold.

The main presentation proves:

```text
ValidBBS(pkU, CU)
AND ValidBBS(pkE, CE)
AND sU = sE
AND 6 <= L <= 8
AND I >= T
AND validFrom(CU) <= D
AND D <= validUntil(CU)
AND validFrom(CE) <= D
AND D <= validUntil(CE)
```

The presentation transcript is additionally bound to the verifier request digest and 256-bit random nonce.

The core implementation maps this to:

- 2 `SignatureStatement`s;
- 1 `EqualityStatement`;
- 6 `CommitmentStatement`s;
- 6 `RangeStatement`s.

No arbitrary set-membership proof is required in the core.

---

# 20. Privacy Disclosure Policy

## 20.1 Main demonstration

The verifier learns:

- accepted university issuer identity;
- accepted employer issuer identity;
- credential profile types;
- education-level predicate result;
- income-threshold predicate result;
- same-hidden-holder-binding result;
- credential-validity result;
- request context and policy;
- final structured decision.

The verifier does not learn:

- the link secret;
- exact income;
- exact ISCED level unless separately requested;
- exact degree name in predicate mode;
- field of study;
- graduation date;
- employment start date;
- revocation IDs;
- raw credentials;
- student number or employee number because they are not part of the core profiles;
- holder DID because none is required for the privacy proof.

## 20.2 Selective-disclosure demonstration

A second mode may explicitly request disclosure of `degree_name` to demonstrate the difference between:

- hidden predicate proof; and
- deliberate selective disclosure.

All disclosure requests SHALL appear in the consent UI before proof generation.

---

# 21. Unlinkability Claim

The project claims **credential-layer cryptographic unlinkability properties**, not global anonymity.

Repeated BBS presentations randomize proof material and do not expose a stable credential signature or hidden holder identifier. However, correlation can still arise from:

- issuer DID combinations;
- credential-profile combinations;
- disclosed attributes;
- rare policy choices;
- timing;
- application account state;
- IP/network metadata;
- browser/device fingerprinting.

Issuer hiding is not implemented.

Issuer key policy SHALL avoid one signing key per holder. A credential definition is shared by an issuer/profile/version cohort.

---

# 22. Wallet Architecture

## 22.1 Application

The holder application uses Tauri 2 with a React/TypeScript/Vite frontend and Rust backend commands.

All cryptographic operations and secret-bearing storage operations occur in Rust.

The JavaScript layer may receive only display-safe metadata needed for UI rendering. It SHALL NOT receive:

- plaintext link secret;
- vault master key;
- issuer private state;
- raw decrypted credential payloads unless an explicit user-facing credential-details view is implemented and the risk is accepted.

## 22.2 Local storage

SQLite is the local storage container. `rusqlite` with bundled SQLite is preferred to minimize host dependency variance.

The database is not considered the confidentiality boundary. Sensitive records are encrypted before insertion.

Suggested tables:

```text
vault_meta(
  vault_version,
  kdf_salt,
  kdf_memory_kib,
  kdf_iterations,
  kdf_parallelism,
  created_at
)

encrypted_records(
  record_id,
  record_type,
  record_version,
  nonce,
  ciphertext,
  created_at,
  updated_at
)

cached_public_objects(
  object_digest,
  object_type,
  json,
  fetched_at,
  expires_at
)
```

Issuer/profile metadata that is not required for database indexing SHOULD remain inside the encrypted record to reduce local metadata leakage.

## 22.3 Password KDF

Use Argon2id with the RFC 9106 second recommended configuration as the initial fixed profile:

- memory: 64 MiB;
- iterations: 3;
- lanes: 4;
- random salt: 16 bytes;
- output: 32 bytes.

The actual unlock latency is benchmarked on the project machine. If changed, the parameters are stored in `vault_meta` and the change is documented as a KDF profile version.

## 22.4 Record encryption

Use XChaCha20-Poly1305:

- 256-bit key;
- unique random 24-byte nonce per encryption;
- authenticated associated data containing `record_type`, `record_id`, and `record_version`;
- authentication failure causes record rejection with no partial parsing.

Sensitive key buffers SHALL be wrapped in zeroizing memory containers where practical.

## 22.5 Lock behavior

- locked on process start;
- explicit lock command;
- locked when the app closes;
- default idle auto-lock: 10 minutes;
- decrypted credentials and master key removed from application state on lock.

---

# 23. Issuer Services

Each issuer is a separate Rust HTTP service using Axum.

The following route names are the canonical v1 issuer API. Aliases from older planning drafts SHALL NOT be implemented.

```text
GET  /health
GET  /.well-known/did.json              # when service itself hosts its did:web document
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

`POST /v1/issuance/sessions` performs simulated subject authentication and returns a short-lived one-time session token.

`POST /v1/credentials/blind-issue` accepts only:

- issuance session;
- blind request;
- protocol version.

The issuer, not the wallet, selects authoritative education/employment claims from its synthetic dataset.

Issuer secret state SHALL use the validated versioned Serde JSON plaintext representation and SHALL be persisted only after authenticated encryption and integrity protection. It must never be stored as plaintext or as Serde BARE. Production HSM/key-management design is outside project scope.

The issuer's BBS state and Ed25519 definition-signing key are loaded through the explicit bootstrap/load lifecycle in Section 11.3. The HTTP listener SHALL NOT start if required secret state cannot be authenticated and loaded.

---

# 24. Verifier Service

The verifier is a Rust Axum service.

The following route names are the canonical v1 verifier API. Aliases from older planning drafts SHALL NOT be implemented. A separate `/v1/results/{request_id}` route is not part of the mandatory v1 API.

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

The verifier request-signing key is loaded through the explicit bootstrap/load lifecycle in Section 11.3. The HTTP listener SHALL NOT start if its master secret or authenticated Ed25519 secret state cannot be loaded.

## 24.1 Request persistence

SQLite table:

```text
verification_requests(
  request_id PRIMARY KEY,
  canonical_request_json,
  request_digest,
  status,
  created_at,
  expires_at,
  consumed_at
)
```

`status ∈ { ISSUED, CONSUMED, EXPIRED }`

## 24.2 Atomic replay protection

After all cryptographic, identity, trust, time, and policy checks pass:

```sql
UPDATE verification_requests
SET status = 'CONSUMED', consumed_at = ?
WHERE request_id = ? AND status = 'ISSUED';
```

The presentation is accepted only when exactly one row is updated.

This handles simultaneous duplicate submissions: both may complete expensive cryptographic verification, but only one may consume the request.

Failed presentations do not consume a request.

---

# 25. Verification Pipeline

The verifier SHALL execute checks in this order or an equivalent order that preserves the same security properties:

1. parse request/presentation envelope;
2. locate stored request by `request_id`;
3. require request status `ISSUED`;
4. require request not expired;
5. compare stored canonical request/digest with submitted context;
6. independently resolve required issuer DIDs;
7. authenticate each `IssuerCredentialDefinitionV1`;
8. check contextual trust registry;
9. rebuild the deterministic presentation schema from trusted definitions and stored request;
10. decode the 32-byte stored nonce;
11. call `crypto_adapter::decode_presentation_bounded()` as the sole untrusted BARE presentation decode path;
12. verify the composite presentation;
13. evaluate disclosure constraints and expected statement set;
14. determine revocation result (`NOT_CHECKED` in core unless stretch enabled);
15. atomically consume the request;
16. return structured result.

The verifier SHALL never use public parameters supplied solely by the holder to decide which credential definition is trusted.

---

# 26. Structured Verification Result

Conceptual result:

```json
{
  "request": {
    "authenticated": true,
    "fresh": true,
    "not_expired": true,
    "not_previously_consumed": true
  },
  "cryptographic_proof_valid": true,
  "issuers": [
    {
      "role": "education",
      "did_resolved": true,
      "credential_definition_authenticated": true,
      "trusted_for_profile": true
    },
    {
      "role": "employment",
      "did_resolved": true,
      "credential_definition_authenticated": true,
      "trusted_for_profile": true
    }
  ],
  "holder_binding": {
    "same_hidden_binding": true
  },
  "predicates": {
    "minimum_education_level": true,
    "minimum_income": true,
    "education_currently_valid": true,
    "employment_currently_valid": true
  },
  "revocation_status": "NOT_CHECKED",
  "policy_satisfied": true,
  "overall": true,
  "reason_codes": []
}
```

A cryptographically valid proof from an untrusted issuer SHALL produce:

`cryptographic_proof_valid = true`, `trusted_for_profile = false`, `overall = false`.

The result model intentionally prevents the application from confusing mathematical proof validity with trust or status.

---

# 27. Revocation

## 27.1 Core

Credential issuance includes the backend-required hidden revocation claim and witness, but the mandatory core does not claim active revocation checking.

Core output:

`revocation_status = NOT_CHECKED`

The system SHALL NOT label the credential non-revoked unless a real non-revocation proof has been verified against authenticated current revocation state.

## 27.2 Dynamic RevocationStateV1

Revocation state is separate from the static trusted credential-definition identity.

Conceptual object:

```text
RevocationStateV1 {
    issuer_definition_digest,
    sequence_number,
    updated_at,
    accumulator,
    signature_verification_method,
    signature
}
```

The issuer signs the state. Verifiers/holders authenticate it through the issuer DID.

## 27.3 Stretch goal

If core functionality is complete, implement one privacy-preserving non-revocation flow using the backend revocation statement. Benchmark its proof-generation, verification, proof-size, and witness-update costs separately.

---

# 28. Serialization and Wire Formats

| Object | Encoding |
|---|---|
| VerificationRequestV1 | JSON |
| VerifierRequestEnvelopeV1 | JSON |
| IssuerCredentialDefinitionV1 | JSON |
| DID document | JSON / JSON-LD as method requires |
| Objects hashed/signed at application layer | RFC 8785 JCS UTF-8 |
| ZK presentation | `serde_bare` bytes, transported as base64url or binary body |
| `IssuerPublic<BbsScheme>` inside definition | validated Serde JSON representation |
| issuer secret state | validated versioned Serde JSON plaintext representation, encrypted and integrity-protected at rest; never Serde BARE |
| wallet encrypted payloads | versioned serialized payload encrypted with XChaCha20-Poly1305 |

All external structures include an explicit version field.

## 28.1 Sole bounded panic-safe presentation decode path

Presentation bytes are attacker-controlled input. `crypto_adapter::decode_presentation_bounded()` is the sole function permitted to turn an externally supplied presentation payload into `Presentation<BbsScheme>`. HTTP handlers, `verifier-core`, application crates, and tests exercising service input SHALL NOT call `serde_bare::from_slice`, a backend decoder, or a second wrapper directly.

The boundary accepts the transport form and the expected compiled schema shape and SHALL perform, in this order:

1. require the supported protocol/proof-profile version before backend decoding;
2. for base64url transport, reject non-URL-safe characters, whitespace, and `=` padding, and reject more than `87_382` encoded characters before allocating the decoded buffer;
3. decode with the strict no-pad base64url variant and reject more than `65_536` decoded bytes; binary transport is subject directly to the same `65_536`-byte limit;
4. execute Serde BARE deserialization and immediate backend-facing structural validation inside one unwind-containment boundary;
5. require the exact statement/proof set and supported disclosed-message shape compiled from the stored request, reject duplicates or unknown/missing entries, and enforce collection/count bounds before cryptographic verification;
6. return only the validated decoded value or a stable project error.

Stable mapping is:

```text
encoded or decoded size limit exceeded -> PRESENTATION_TOO_LARGE
strict base64url failure               -> PRESENTATION_DESERIALIZATION_FAILED
Serde BARE/backend decode error        -> PRESENTATION_DESERIALIZATION_FAILED
unwinding dependency panic             -> PRESENTATION_DESERIALIZATION_FAILED
schema/shape mismatch                  -> PRESENTATION_STRUCTURE_INVALID
```

Raw dependency errors and panic payloads SHALL be logged only through sanitized internal diagnostics and SHALL NOT cross the API boundary.

This boundary is required because Iteration 4 demonstrated that malformed range-proof bytes can panic during dependency deserialization. `catch_unwind` is a containment measure for unwinding panics, not a substitute for size limits, structural validation, resource limits, or worker-process isolation where stronger containment is required. Production builds SHALL use an unwind-capable strategy for this boundary or isolate decoding in a worker process; `panic=abort` cannot provide in-process recovery.

---

# 29. Domain Separation

Application-level cryptographic hashes SHALL use fixed domain-separation prefixes.

Mandatory prefixes:

```text
PPDIDZKP-REQUEST-V1\0
PPDIDZKP-ISSUER-DEFINITION-V1\0
PPDIDZKP-REVOCATION-STATE-V1\0
PPDIDZKP-V1:commit:<logical-name>:message
PPDIDZKP-V1:commit:<logical-name>:blinder
```

Prefixes are ASCII and are protocol constants. `<logical-name>` is exactly one of the six names in Section 18.2 and never includes `commit.` or `range.`.

---

# 30. Recommended Rust Technology Stack

## Core/reproducibility

- Rust 1.95.0 for pinned crypto PoC and benchmark reproduction;
- AnonCreds v2 `credx` pinned Git revision;
- `serde` / `serde_json`;
- `serde_bare`;
- `sha2`;
- `base64`;
- `serde_json_canonicalizer` 0.3.2.

## Wallet security

- `argon2` 0.5.3;
- `chacha20poly1305` 0.11.x using XChaCha20-Poly1305;
- `zeroize`;
- `rusqlite` 0.40.x with `bundled`.

## Service identity/request signatures

- `ed25519-dalek` 2.2.x;
- JWK parsing implemented as a narrow project type for `OKP`/`Ed25519` rather than a general JOSE stack unless needed.

## HTTP services

- Axum 0.8.x;
- Tokio 1.x;
- Tower/Tower HTTP where needed;
- Reqwest 0.12.x for DID/definition retrieval with strict resolver limits.

## Holder UI

- Tauri 2;
- React;
- TypeScript;
- Vite.

Exact non-crypto patch versions are frozen by `Cargo.lock` and frontend lockfile at the implementation milestone. Security-sensitive dependency changes after benchmarking require re-running the relevant tests.

---

# 31. Rust Workspace Boundaries

The production workspace uses a dedicated `credential-profiles` crate. Credential-profile semantics and claim-index constants SHALL NOT be embedded inside `domain-model`.

```text
workspace/
├── crates/
│   ├── domain-model/
│   ├── credential-profiles/
│   ├── protocol/
│   ├── crypto-adapter/
│   ├── did-resolver/
│   ├── issuer-definition/
│   ├── trust-policy/
│   ├── wallet-core/
│   ├── verifier-core/
│   └── benchmark-core/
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
│   ├── did-documents/
│   ├── issuer-data/
│   └── policies/
│
├── tests/
│   ├── integration/
│   └── adversarial/
│
└── benches/
```

Dependency rules:

- `domain-model` contains backend-independent application/domain data and SHALL NOT depend on `credx`.
- `credential-profiles` owns the exact credential-profile identifiers, versions, claim counts, claim indexes, and backend-independent semantic validation rules.
- `credential-profiles` may depend on `domain-model` for shared identifiers/types, but SHALL NOT depend on `credx`.
- `protocol` owns canonicalization, request/definition digests, domain-separation constants, protocol versions, schema-ID construction, presentation limits, and wire-level application rules.
- `crypto-adapter` depends on `domain-model`, `credential-profiles`, `protocol`, and the pinned `credx` backend.
- only `crypto-adapter` may import `credx`, `blsful`, or `bulletproofs-bls` directly.
- application crates depend on project crates and never directly on those backend libraries.

---

# 32. API Error Model

All service errors use a stable machine-readable code plus safe human message.

Example categories:

```text
INVALID_REQUEST
REQUEST_EXPIRED
REQUEST_ALREADY_CONSUMED
VERIFIER_DID_RESOLUTION_FAILED
VERIFIER_SIGNATURE_INVALID
ISSUER_DID_RESOLUTION_FAILED
ISSUER_DEFINITION_INVALID
ISSUER_NOT_TRUSTED
UNSUPPORTED_CREDENTIAL_PROFILE
UNSUPPORTED_PROOF_PROFILE
PRESENTATION_DESERIALIZATION_FAILED
PRESENTATION_TOO_LARGE
PRESENTATION_STRUCTURE_INVALID
PRESENTATION_CRYPTO_INVALID
POLICY_NOT_SATISFIED
CREDENTIAL_TIME_INVALID
REVOCATION_NOT_CHECKED
WALLET_LOCKED
VAULT_AUTHENTICATION_FAILED
```

Do not return raw cryptographic internals or secret material in production responses.

---

# 33. Logging and Audit

Logs SHALL NOT contain:

- holder link secret;
- decrypted credential payloads;
- exact hidden income;
- blind-request witnesses/blinders;
- wallet password or derived key;
- raw issuer private keys.

Verifier audit records may store:

- request ID;
- policy ID/version;
- issuer DIDs/definition digests;
- high-level result flags;
- reason codes;
- latency metrics;
- timestamp.

The audit log should not store the full presentation unless explicitly required for a controlled experiment.

---

# 34. Functional Test Matrix

Mandatory automated tests include:

1. valid two-issuer compound presentation succeeds;
2. different hidden link secrets fail;
3. ISCED 6 with accepted range succeeds;
4. ISCED 5 fails;
5. income above threshold succeeds;
6. income below threshold fails;
7. education expired fails;
8. employment not yet valid fails;
9. wrong presentation nonce fails;
10. changed audience fails;
11. changed income threshold fails;
12. changed verification day fails;
13. changed request/policy version fails;
14. wrong education issuer public definition fails;
15. wrong employer issuer public definition fails;
16. untrusted but cryptographically valid issuer yields overall failure;
17. malformed issuer definition fails;
18. issuer-definition signature under wrong DID key fails;
19. DID key not authorized for assertion method fails;
20. verifier request signed with unauthorized DID key fails;
21. replay after successful consume fails;
22. two concurrent successful submissions result in exactly one acceptance;
23. bit-flipped presentation is rejected without an uncaught panic or process termination;
24. truncated presentation is rejected without an uncaught panic or process termination;
25. malformed/random range-proof bytes are rejected without an uncaught panic or process termination;
26. oversized presentation is rejected before dependency deserialization;
27. unsupported profile version fails;
28. wallet wrong password fails without decrypting records;
29. modified vault ciphertext fails AEAD authentication;
30. encrypted, versioned JSON issuer secret-state save/load retains ability to issue under the frozen definition;
31. `IssuerPublic` JSON round-trip preserves proof verification;
32. two fresh presentation sessions yield different serialized proof bytes.

---

# 35. Evaluation Methodology

## 35.1 Environment capture

Every benchmark run records:

- CPU model;
- logical/physical core count;
- RAM;
- operating system/kernel;
- Rust version;
- Cargo version;
- Git commit of project;
- pinned `credx` revision;
- Cargo.lock SHA-256;
- build profile;
- benchmark configuration.

## 35.2 Warm-up and samples

For final measurements:

- release build;
- at least 5 warm-up operations;
- normally 100 measured operations per scenario unless runtime makes that impractical;
- report median, p95, minimum, maximum, and standard deviation where useful;
- repeat the entire benchmark run at least three times.

## 35.3 Metrics

Mandatory:

- blind-request creation time;
- blind-signing time;
- credential finalization time;
- presentation generation time;
- presentation verification time;
- serialized presentation size;
- end-to-end verification latency;
- peak resident memory during proving;
- peak resident memory during verification;
- DID resolution cold and warm latency;
- wallet unlock/KDF latency;
- attributes disclosed per scenario.

Optional:

- revocation witness update time;
- non-revocation proof overhead.

---

# 36. Evaluation Baselines

## Baseline A — Full credential transfer

Transfer the complete education and employment credential payloads to the verifier. Verify signatures and evaluate the same semantic policy outside zero knowledge.

Measure:

- transferred bytes;
- verification time;
- end-to-end time;
- number and type of exposed attributes.

## Baseline B — Independent private proofs

Create separate privacy-preserving presentations for the education and employment requirements without one cross-credential equality relation.

Measure:

- combined proof size;
- combined proof time;
- combined verification time;
- missing semantic guarantee: no single compound proof that both source credentials share the same hidden holder binding.

## Proposed — Compound presentation

One presentation containing both credential signature proofs, hidden equality, hidden predicates, hidden time validity, and request binding.

This baseline structure lets the final paper quantify both privacy and integration overhead.

---

# 37. Privacy Evaluation

Privacy evaluation is not limited to timing.

For each scenario create a disclosure matrix of:

- issuer identity;
- profile type;
- exact degree;
- field of study;
- exact income;
- employment date;
- link secret;
- revocation identifier;
- raw credential;
- holder DID;
- stable credential signature.

Compare full disclosure with the proposed proof.

Generate repeated presentations from the same credentials under fresh requests and confirm serialized proof bytes differ as a regression test. This empirical test is not itself a proof of formal unlinkability; the cryptographic property must be supported by the underlying scheme/literature.

---

# 38. Security Evaluation

Run request-mutation tests for every security-relevant public field. Starting from one valid proof, independently modify:

- nonce;
- verifier DID;
- audience;
- policy ID;
- policy version;
- proof-profile version;
- income threshold;
- ISCED bounds;
- verification day;
- accepted education definition digest;
- accepted employment definition digest;
- expiry.

All mutations must result in rejection.

Additionally test malformed, truncated, random range-proof, and oversized proof payloads plus concurrent replay.

Malformed, truncated, random, and oversized presentation cases are **process-safety tests**, not merely error-value tests. Each must prove that the verifier remains alive and can successfully verify a subsequent valid presentation after rejecting the hostile input.

---

# 39. Iteration-4 Validation Result — PASSED

Iteration 4 is complete. The archived `ppdidzkp_iteration4_poc` ended with:

`ALL ITERATION-4 POC CHECKS PASSED`

It validated the exact two-credential compound relation in Section 19, request/context and 32-byte nonce binding, all required negative cases, randomized fresh presentations, presentation BARE round-trip, issuer-public JSON round-trip, and issuer-secret JSON restart round-trip.

The validated environment was:

| Item | Validated value |
|---|---|
| Run timestamp | 2026-08-19T11:07:41+05:30 |
| OS/kernel | Arch Linux; Linux 7.1.8-arch1-3; x86_64 |
| CPU | 13th Gen Intel Core i7-13620H; 10 cores / 16 logical CPUs |
| Rust | rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`) |
| LLVM | 22.1.2 |
| Cargo | 1.95.0 (`f2d3ce0bd`) |
| `credx` | 0.2.1 at `691297a7f9ffcc1f51a5d30741086402d64544c9` |
| BBS backend | `BbsScheme` |
| Range backend | `bulletproofs-bls` 4.0.0 |

After 3 warmups and 30 measured release-mode runs:

| Metric | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Compound proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Compound proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serialized presentation (`serde_bare`) | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

These are a validated PoC baseline on the recorded machine, not a universal performance claim. Production benchmarks and comparison baselines in Sections 35–36 remain future implementation work.

The previous fallback-backend contingency is closed for the frozen core because the selected backend passed. Reopening the backend now requires a new explicit architecture decision supported by evidence.

---

# 40. Project Contribution / Novelty Statement

The project SHALL NOT claim a novel cryptographic primitive.

The concrete contribution is the design and evaluation of a bounded verification framework that defines and integrates:

- DID-authenticated issuer credential definitions;
- contextual verifier trust separated from DID resolution;
- two privacy-minimal credential profiles;
- blind holder-binding across independently issued credentials;
- one compound multi-credential proof;
- hidden education, income, and validity predicates;
- deterministic mapping from a high-level verification request into cryptographic statements;
- full request/audience/policy/session binding;
- replay state with atomic consume semantics;
- encrypted local holder storage and consent;
- structured verifier output separating crypto, trust, status, and policy;
- adversarial mutation testing;
- reproducible performance/privacy evaluation.

This boundary is especially defensible because the selected AnonCreds v2 implementation itself leaves higher-level W3C mapping and presentation-request format work as open project tasks. The final-year project builds a specific bounded system layer rather than presenting the toolkit itself as the finished application.

---

# 41. Claims the Final Report May Make

Safe wording:

- “The framework uses zero-knowledge presentations to prove hidden predicates over issuer-signed credentials.”
- “The framework proves equality of a hidden holder-binding secret across independently issued credentials.”
- “Under the trusted-issuance assumption, the equality relation provides same-subject binding for the supported holder-equals-subject profiles.”
- “The proof is bound to a verifier-generated nonce and a digest of the complete verification request.”
- “DID resolution authenticates key control; a separate trust policy determines whether an issuer is accepted.”
- “The credential semantics are aligned with W3C VC Data Model 2.0 concepts while the privacy credential cryptography uses an AnonCreds v2 profile.”

Unsafe wording:

- “ZKP proves the two credentials belong to the same biological person.”
- “DID resolution proves the issuer is trustworthy.”
- “The system is fully anonymous.”
- “The system is fully W3C BBS compliant.”
- “The credential can never be shared.”
- “Revocation is checked” when the core outputs `NOT_CHECKED`.
- “The project invents BBS/ZKP selective disclosure.”

---

# 42. Definition of Done

The project is considered technically complete when all of the following are true:

1. Iteration-4 PoC has passed on the project machine and its exact evidence is archived.
2. Both issuers bootstrap once and persist state.
3. DID documents and signed issuer definitions resolve and authenticate.
4. Wallet creates and safely stores one link secret.
5. Wallet receives both credentials through blind issuance.
6. Wallet stores credentials encrypted at rest.
7. Verifier creates and signs `VerificationRequestV1`.
8. Wallet validates verifier DID/request signature and displays consent.
9. Wallet produces the complete compound proof locally.
10. Verifier independently reconstructs the presentation schema from trusted data.
11. Valid proof succeeds.
12. Mandatory negative tests pass.
13. Replay and concurrent replay are rejected.
14. Structured result cleanly separates cryptographic validity, trust, time, revocation status, policy, and overall decision.
15. Full-disclosure and independent-proof baselines run.
16. Final benchmark dataset is reproducible.
17. Threat-model and privacy claims match measured/implemented behavior.
18. Documentation contains no claim of full revocation or W3C BBS conformance unless actually implemented and tested.

---

# 43. Frozen Decision Register

| Decision | Frozen choice |
|---|---|
| Credential crypto | AnonCreds v2 BBS |
| Backend revision | `691297a7...544c9` |
| Validated dependency snapshot | archived `Cargo.lock` with SHA-256 `22ec5f0d...4617a9` |
| Crypto integration | isolated `crypto-adapter` |
| Credential profiles | EducationCredentialV1 + EmploymentIncomeCredentialV1 |
| Credential-profile ownership | standalone backend-independent `credential-profiles` crate |
| Hidden holder binding | one wallet-generated blind ScalarClaim |
| Cross-credential relation | EqualityStatement at claim index 1 |
| Education predicate | `6 <= isced_level <= 8` |
| Income predicate | `annual_income_inr >= threshold` |
| Validity | hidden epoch-day range proofs |
| Arbitrary degree set membership | removed from core |
| Request canonicalization | RFC 8785 JCS |
| Request digest | SHA-256 with domain separation |
| JCS integer range | `[-9007199254740991, 9007199254740991]` for integer-valued canonicalized objects |
| Presentation schema ID | `"ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)` |
| Presentation nonce | 32 random bytes |
| Statement IDs | fixed deterministic protocol constants |
| Range logical names | the six exact names in Section 18.2, without `commit.` or `range.` prefixes |
| Commitment generators | the twelve exact domain-separated strings in Section 18.2 |
| Issuer identity | DID |
| Main DID method | did:web |
| Test DID method | did:key |
| Issuer-definition DID purpose | assertionMethod |
| Verifier-request DID purpose | authentication |
| DID -> credx bridge | IssuerCredentialDefinitionV1 |
| Trusted issuer representation | contextual local trust registry by definition digest |
| Backend public snapshot | frozen initial IssuerPublic from bootstrap |
| Dynamic revocation state | separate RevocationStateV1 |
| Core revocation result | NOT_CHECKED |
| Revocation proof | stretch goal |
| Holder proof location | local wallet only |
| Holder app | Tauri 2 + React/TypeScript |
| Wallet DB | SQLite |
| Wallet KDF | Argon2id, 64 MiB / t=3 / p=4 / 16-byte salt / 32-byte output |
| Wallet AEAD | XChaCha20-Poly1305 |
| Services | Rust + Axum |
| Request/definition signature | Ed25519 |
| Service identity lifecycle | explicit bootstrap/load; no ordinary-startup regeneration |
| Service master secret | independent 32-byte secret per issuer/verifier service |
| Service secret-state AEAD | XChaCha20-Poly1305 with fresh 24-byte nonce and authenticated metadata |
| ZK wire representation | Serde BARE |
| Issuer public-state representation | Serde JSON |
| Issuer secret-state representation | versioned Serde JSON plaintext protected by encryption at rest; never Serde BARE |
| Blind request validation | only through `Issuer::blind_sign_credential()`; never direct `BlindCredentialRequest::verify()` |
| Untrusted presentation decoding | only `crypto_adapter::decode_presentation_bounded()`; 87,382 encoded characters / 65,536 decoded bytes; panic-contained and structurally validated |
| Blockchain | none in critical path |
| Full OpenID4VP | future extension |
| W3C VC positioning | VCDM 2.0-aligned semantics, not full Data Integrity conformance |
| Human/biometric binding | out of scope |
| Issuer hiding | out of scope |
| Network anonymity | out of scope |
| Supported CPU target | 64-bit |

---

# 44. Primary Source Basis Used for the Freeze

The architecture was checked against the project's literature collection and current primary specifications/implementations, including:

- W3C Verifiable Credentials Data Model 2.0;
- W3C DID Core 1.0 and current DID 1.1 work;
- `did:web` and `did:key` method specifications;
- OpenID for Verifiable Presentations 1.0;
- RFC 8785 JSON Canonicalization Scheme;
- RFC 9106 Argon2 recommendations;
- W3C Data Integrity BBS Cryptosuites current draft;
- current IRTF BBS signature draft;
- pinned AnonCreds v2 source code, tests, CI, and open design issues;
- Rust standard-library and Reference documentation for `catch_unwind`, unwind safety, and `panic=abort` limitations;
- Cargo Book guidance for pinned Git revisions, committed lockfiles, and `--locked` reproducibility;
- the 21 research papers collected for the final-year project, particularly work on selective disclosure, BBS-based credentials, multi-credential subject binding, legacy-signature proofs, revocation, SSI trust, and credential/human binding.

---

# Appendix A. Iteration-4 Validated Findings

## A.1 Validated construction and negative cases

The PoC created and verified one compound presentation proving two valid BBS credentials, equality of the hidden holder link secret, ISCED in `[6, 8]`, income at or above the verifier threshold, both credentials valid on the verification day, exact request/context binding, and a 32-byte verifier nonce. It rejected wrong nonce, changed threshold, changed day, changed audience, wrong issuer definition, tampered challenge, mismatched link secrets, low ISCED, low income, expired education, and not-yet-valid employment inputs.

## A.2 Serialization findings

- Presentation transport: `Presentation<BbsScheme> -> serde_bare -> Presentation<BbsScheme>` passed.
- Issuer public state: `IssuerPublic<BbsScheme> -> JSON -> IssuerPublic<BbsScheme>` passed.
- Issuer secret state: `Issuer<BbsScheme> -> JSON -> Issuer<BbsScheme>` passed and the restored issuer issued a credential verifiable under the frozen definition.
- Serde BARE is rejected for issuer persistent state.

## A.3 Integration and safety findings

- Direct `BlindCredentialRequest::verify()` is forbidden; `Issuer::blind_sign_credential()` is the supported validated path and performs the required blind-context verification.
- Malformed range-proof deserialization may panic in the dependency. All untrusted presentation decoding must therefore be bounded and panic-contained at the adapter boundary, with process-safe rejection tests.

## A.4 Evidence freeze

Archive and do not modify the validated PoC source, manifest, `rust-toolchain.toml`, `Cargo.lock`, output log, and reproducibility hashes. Production implementation may extract behavior through the adapter, but it must not silently edit the evidence copy or alter the frozen protocol relation.

---

## Archived source snapshot: `PP_DID_ZKP_Architecture_Implementation_Plan_v1.2_Post_Iteration4.md`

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

---

## Archived source snapshot: `PP_DID_ZKP_BUILD_TO_50_PERCENT.md`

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

---

## Archived source snapshot: `PP_DID_ZKP_AI_START_HERE.md`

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

---

## Archived source snapshot: `PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.1_Post_Iteration4.md`

# Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP

**Complete Project Understanding, Architecture, Design Decisions, Literature Map, Evaluation Plan, and Panel Preparation Handbook — v1.1 Post-Iteration-4**

> AI-ingestion Markdown edition updated from the 71-page pre-Iteration-4 handbook after the completed validation run. The original technical depth and Mermaid diagrams are preserved; stale pre-validation instructions are replaced by the validated findings and Production Milestone 1 handoff.

> **Validation status:** Iteration 4 PASSED on 2026-08-19. The exact relation, `credx` revision, dependency lockfile, runtime environment, serialization decisions, negative cases, and PoC benchmark are archived. Production Milestone 1 is the current phase.

---

Internal learning and technical reference document

Post-validation revision: 19 August 2026

Document status: Post-Iteration-4 implementation handbook aligned to the v1.2 Pre-Implementation Freeze. When older wording conflicts with this revision, `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`, `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`, and archived `docs/validation/iteration4/FINDINGS.md` take precedence. The exact protocol relation, claim indexes, statement IDs, DID/trust separation, benchmark evidence, and mandatory-core revocation boundary were not changed by the freeze.

Primary purpose: This document is written for the project team to study. It explains not only what will be built, but why every important choice was made, how the pieces connect, which claims are safe to make, which claims would be technically wrong, and how to answer a panel that challenges the design.

How to read it: Use the Reading Map on the next page. If time is short, first understand Parts I and II, then the end-to-end walkthrough, the literature decisions, and the panel questions. For implementation, return to the exact blueprint and build-plan parts.


# Reading Map

This handbook is intentionally detailed. Read it in layers rather than trying to memorize every field at once.

Part I - Understand the Project Before the Cryptography: the problem, demo story, privacy goal, and project boundaries.

Part II - Architecture Journey: what changed across the design iterations and why earlier ideas were removed or corrected.

Part III - Cryptography in Easy Technical Language: signatures, BBS, blind issuance, equality, commitments, range proofs, canonicalization, transcript binding, and nonces.

Part IV - Frozen Technical Blueprint: the exact credential profiles, DID/trust bridge, request model, compound proof relation, wallet, services, and structured result.

Part V - End-to-End Flow: every step from issuer bootstrap and blind issuance to proof generation, verification, and replay rejection.

Part VI - Security and Privacy: attacks, trust assumptions, linkability, revocation boundary, and honest claims.

Part VII - Literature: what each of the nine formal papers and the wider research set taught us, and what we actually borrowed from each.

Part VIII - Comparisons: full disclosure, Merkle disclosure, SD-JWT, W3C BBS, general-purpose SNARKs, AnonCreds v2, and Dock.

Part IX - Evaluation and Build Plan: completed Iteration-4 validation record, future comparison benchmarks, negative tests, implementation milestones, and deployment.

Part X - Panel and Judge Preparation: short, deep, and judge-safe answers to the questions most likely to be asked.

Part XI - Quick Reference: exact profiles, statement IDs, proof relation, glossary, standards notes, and references.

The most important habit while reading is to keep four questions separate: Who signed? Is that issuer trusted? What hidden policy is proved? Is this proof fresh and bound to this exact request?


# Part I - Understand the Project Before the Cryptography


## 1. The project in one sentence

We are building a framework in which a holder keeps credentials from independent trusted issuers in a local encrypted wallet and produces one session-bound zero-knowledge presentation proving that those credentials are authentic, are bound to the same hidden wallet secret, satisfy hidden education and income conditions, and are currently valid, without sending the complete credentials or the hidden values to the verifier.

That sentence contains almost the entire project. The rest of the handbook explains each word precisely.


## 2. The 30-second explanation for a panel

Suppose a company wants to check two facts about an applicant: the applicant has at least a Bachelor’s-equivalent qualification and the applicant’s annual income is at least INR 800,000. The normal approach is to upload a degree certificate and a salary or employment document. Those documents reveal much more information than the company needs.

In our framework, a university issues an education credential and an employer issues an employment/income credential. Both credentials are stored only in the holder’s encrypted wallet. The holder creates one zero-knowledge presentation that proves the two credentials were signed by accepted issuers, both credentials are bound to the same hidden holder secret, the education level is at least the required level, the income is above the threshold, and both credentials are within their validity period. The verifier receives the proof and the minimum protocol metadata, not the raw credentials or the exact hidden values.

DIDs are used to authenticate issuer and verifier key control, while a separate local trust policy decides whether an issuer is actually trusted for a credential type. The proof is tied to a signed verifier request, a complete request digest, and a fresh random nonce so that it cannot simply be replayed or moved to another verifier.


## 3. The two-minute explanation

The framework has four logical planes. The first is the identity and trust plane. Issuers and the verifier have DIDs. Resolving a DID gives cryptographic control information, but that alone does not mean the organization is trusted. Therefore, each issuer publishes a signed project-specific IssuerCredentialDefinitionV1, and the verifier keeps a contextual trust registry of accepted credential-definition digests.

The second is the credential plane. We define exactly two profiles: EducationCredentialV1 and EmploymentIncomeCredentialV1. A wallet creates one random hidden scalar called holder_link_secret. The university and employer independently authenticate the holder during issuance, but they blind-sign the same hidden secret, so neither needs to learn it. The credentials are stored locally and encrypted.

The third is the presentation plane. A verifier signs VerificationRequestV1, which contains the verifier identity, audience, policy, exact thresholds, accepted issuer-definition digests, a verification date, expiry, and a 32-byte random nonce. The wallet verifies this request and shows consent. It then constructs one composite AnonCreds v2 BBS presentation containing two credential-signature proofs, an equality proof over the hidden link secret, a hidden ISCED range proof, a hidden income range proof, and hidden validity range proofs. The complete request is canonicalized with RFC 8785 JCS and hashed; that digest becomes part of the presentation schema identity while the independent nonce supplies transaction freshness.

The fourth is the decision plane. The verifier reconstructs the proof schema from trusted local data, resolves issuer DIDs, authenticates issuer definitions, applies the trust registry, verifies the cryptographic presentation, and atomically consumes the request. It returns a structured result where cryptographic validity, issuer trust, holder binding, predicates, time validity, replay state, and revocation status are separate fields.

Our novelty is not a new ZKP equation. It is the bounded system architecture and evaluation of all these security bindings together above a cryptographic toolkit.


## 4. The everyday problem we are solving

Digital verification often asks for a document when the verifier really needs a decision. This distinction is the central motivation.

A verifier might need only one of these facts:

- the person holds at least a Bachelor’s-equivalent qualification

- income is at least a specified threshold

- a credential is current

two credentials are associated with the same credential holder under the issuance assumptions.

A complete degree certificate or salary record contains many more facts. Sending the whole record creates over-disclosure. The privacy problem remains even if TLS is used. TLS protects bytes while they travel over the network; after decryption the verifier still sees the plaintext document.

The problem becomes more serious when two credentials must be combined. A naive system might match them using a name, Aadhaar number, PAN, email address, employee number, or another stable identifier. That identifier itself becomes a correlation handle. Our design deliberately does not add a public common identity number. Instead, both credentials contain the same hidden wallet-generated scalar, and the proof shows equality without revealing it.


## 5. Why ordinary redaction is not enough

If a user blackens out the salary in a PDF, the verifier cannot cryptographically know whether the hidden value satisfies the threshold. If a UI simply does not display a field, the server might still receive it. If a hash of a low-entropy value is sent, an attacker may guess candidate values and hash them.

What the verifier needs is a cryptographic statement of the form:


```text
I know an issuer-authenticated hidden value I such that I >= T.
```

The proof must also show that the value belongs to the signed credential, not merely that the holder knows some number above the threshold. This connection between credential authenticity and hidden predicates is one of the most important ideas in the project.


## 6. The main demonstration scenario

The final demonstration is intentionally narrow because a narrow system can be implemented, attacked, measured, and defended academically.

Credential A - Education is issued by a simulated university. The main hidden policy value is isced_level. The final education condition is:


```text
6 <= isced_level <= 8.
```

ISCED level 6 corresponds to Bachelor’s or equivalent, 7 to Master’s or equivalent, and 8 to Doctoral or equivalent. The exact degree name can remain hidden. In a separate selective-disclosure demonstration, the verifier may explicitly ask to reveal degree_name = "B.Tech" so the panel can see the difference between revealing a claim and proving a predicate about a hidden claim.

Credential B - Employment/Income is issued by a simulated employer. The main condition is:


```text
annual_income_inr >= T.
```

A default demonstration threshold is INR 800,000 per year, but the threshold is part of the signed request and therefore can be changed for a new verification session.

For both credentials, the verifier additionally proves hidden validity dates against a public verification_day, and proves that both credentials contain the same hidden holder_link_secret.

System context: two issuers, local holder wallet, DID sources, and verifier.


## 7. What the verifier finally learns

In the main privacy-preserving mode, the verifier can learn:

- which accepted university issuer definition was used

- which accepted employer issuer definition was used

- the credential profile types

- that the education-level condition passed

- that the income-threshold condition passed

- that the two credentials have the same hidden holder binding

- that both credentials are valid on the requested verification day

the request, policy, nonce context, and final structured decision.

The verifier does not receive:

- the raw education credential

- the raw employment credential

- the exact income

- the hidden link secret

- the exact ISCED level by default

- the field of study by default

- graduation date

- employment start date

- revocation identifiers

- a holder DID for the privacy proof

student number or employee number, because they are not even included in the core credential profiles.

This is stronger data minimization than simply encrypting the documents in transit.


## 8. What the project deliberately does not solve

The project is not a universal identity system. The core does not attempt real Aadhaar, PAN, passport, arbitrary PDF, OCR, biometric, or physical-person verification. It does not build a production mobile secure element, social recovery scheme, global trust network, blockchain, issuer-hiding system, network-anonymity layer, browser-fingerprint defense, or post-quantum credential suite.

These exclusions are important. They let the research focus on a well-defined question: can we correctly integrate multi-issuer credential authenticity, hidden predicates, hidden cross-credential binding, DID-authenticated issuer information, contextual trust, local custody, and session/replay protection in one bounded prototype?

A panel should hear these exclusions as evidence of a controlled threat model, not as missing features hidden by the team.


# Part II - The Architecture Journey and Why the Final Design Changed


## 9. Why the original 43-page working specification was not the final architecture

The original working specification was intentionally exploratory. It compared multiple architecture families, including a general-purpose SNARK over signed credentials and privacy-native anonymous credentials. It also considered arbitrary set membership for degree categories, broader document support, and several choices that had not yet been validated against a maintained implementation.

That was the correct state for an early research document. It was not a design freeze. The later iterations narrowed the claims after reading more papers, standards, and source code.

The most important lesson is that the final architecture was not chosen because one technology sounded fashionable. Each iteration removed an assumption that was difficult to defend or implement.

How the design moved from the old working specification through the successful Iteration-4 validation gate.


## 10. Iteration 1 - choosing the credential/proof family

The original design leaned toward a Family B architecture: ordinary signed structured credentials whose signatures and predicates would be verified inside a general-purpose zero-knowledge circuit. This is very flexible, but it would require us to implement or integrate expensive signature, hashing, parsing, range, and equality logic inside a circuit.

After comparing the available literature and maintained implementations, the design changed to Family A/composite anonymous credentials, using the AnonCreds v2 Rust toolkit with its BBS backend.

Why this changed:

The project does not need arbitrary computation. Its core relations are credential-signature knowledge, hidden equality, and numeric ranges.

AnonCreds v2 already exposes building blocks for BBS credential signatures, blind signing, equality, commitments, ranges, and composed presentations.

Building a custom SNARK circuit for an ordinary signature would add circuit-audit risk and implementation time without directly improving the research question.

The system-level research gap remains because the toolkit does not itself define our DID-authenticated issuer-definition layer, contextual trust model, exact credential profiles, request compiler, replay lifecycle, wallet, consent flow, and evaluation methodology.

Dock’s composite-proof system remains a comparison/reference architecture. The fallback contingency is closed for the frozen core because the selected AnonCreds v2 backend passed Iteration 4; changing backends now requires a new explicit architecture decision and revalidation.


## 11. Iteration 2 - removing arbitrary hidden degree set membership

At one point the education requirement was described as “degree belongs to an accepted category set.” That sounds natural, but the current AnonCreds v2 set-membership primitive is a separate membership-credential construction. It is not simply “take any hidden BBS string claim and let the verifier provide an arbitrary set.”

Keeping that requirement would force extra registries, keys, credential types, and proof logic into the core project. It would also make the panel explanation harder without improving the main research contribution.

The final decision is therefore to use the UNESCO ISCED education level as a numerical semantic layer:

- level 6 - Bachelor’s or equivalent

- level 7 - Master’s or equivalent

level 8 - Doctoral or equivalent.

The main proof checks 6 <= isced_level <= 8. The exact degree name remains a signed claim and can be disclosed only when a policy explicitly needs it.

This is a good example of research engineering: a requirement was changed because implementation semantics were studied deeply enough to discover that the earlier abstraction was inaccurate.


## 12. Iteration 2 - correcting the meaning of “same person”

An equality proof over a secret does not magically identify a biological human.

The wallet generates a secret scalar s. During university issuance, the university authenticates its subject using the simulated issuance process and blindly incorporates s into the education credential. During employer issuance, the employer independently authenticates its subject and blindly incorporates the same s into the employment credential.

Later the wallet proves:


```text
s_U = s_E.
```

What this proves is that both authentic credentials were bound to the same hidden wallet secret. Under the additional issuance assumption that both issuers issued their credential to the authenticated holder using that wallet’s secret, this gives us same-subject binding for our supported holder-equals-subject profiles.

It does not prove:

- that the wallet cannot be deliberately shared

- that the secret is physically tied to a human body

- that two issuers performed perfect real-world identity proofing

that biometrics were checked.

The project therefore uses the phrases cross-credential hidden holder binding and same-subject binding under the trusted-issuance assumption.


## 13. Iteration 2 - separating DID identity from issuer trust

An early simplification was “resolve the issuer DID and get the BBS key.” This is not enough.

The AnonCreds v2 IssuerPublic object is toolkit-specific and contains more than a normal W3C BBS Multikey. A verifier also needs a governance answer: even if this DID controls this key, do I trust this organization to issue this specific credential profile?

The final architecture introduces IssuerCredentialDefinitionV1 as the bridge.

Trust chain from DID control to an accepted credential definition.

The trust chain is deliberately explicit:

DID -> DID Document -> authorized DID key -> signed issuer credential definition -> definition digest -> local contextual trust entry -> credential signature proof -> policy decision.

This prevents the dangerous implication DID resolved = trusted issuer.


## 14. Iteration 2 and 3 - request authenticity and semantic binding

A proof should not only be fresh. It must have the same meaning for the wallet and verifier.

The verifier therefore constructs a complete VerificationRequestV1. The request includes the verifier DID, audience, policy ID/version, exact thresholds, accepted issuer-definition digests, verification date, request lifetime, proof profile, and a fresh 32-byte nonce.

The unsigned request is canonicalized using RFC 8785 JCS and domain-separated before SHA-256 hashing. The resulting request_digest identifies the presentation schema. Independently, the random nonce is passed into the proof transcript as transaction freshness.

The verifier signs the request digest using an Ed25519 verification method authorized for DID authentication. The wallet verifies this signature before showing consent or doing expensive proof work.

This separation gives two distinct security properties:

- semantic integrity: changing any policy field changes the request digest and therefore the proof context

freshness: every transaction has a new unpredictable nonce, even when the policy is identical.


## 15. Iteration 3 - deterministic proof-schema construction

The holder and verifier must independently reconstruct the same presentation schema. If statement identifiers or commitment generators are created randomly, the two parties could build semantically similar but cryptographically different transcripts.

The final protocol therefore fixes statement IDs and derives commitment generators using fixed domain-separated labels. These values are protocol constants. This is not cosmetic naming. In a Fiat-Shamir style transcript, statement descriptions and generators contribute to what is being proved.


## 16. The Iteration-4 design correction - static issuer definition vs dynamic revocation state

Source inspection exposed a subtle but important issue. In the current AnonCreds v2 implementation, IssuerPublic contains not only the credential verification material and schema, but also revocation-related public state. Issuing credentials can evolve the issuer’s revocation registry. At the same time, the signature statement contributes the issuer public object to the presentation transcript.

Therefore the project must not casually treat every later CredentialBundle.issuer snapshot as a new identity for the same credential definition.

The architecture now separates:

a frozen bootstrap public snapshot used by IssuerCredentialDefinitionV1 and normal core signature statements; and

dynamic RevocationStateV1 that may evolve separately if the revocation stretch goal is implemented.

One-time issuer bootstrap and the static/dynamic separation.

Iteration 4 confirmed that the final relation works with the frozen initial issuer-public definitions and that `IssuerPublic<BbsScheme>` survives JSON round-trip. It also confirmed issuer restart behavior using a JSON round-trip of `Issuer<BbsScheme>`. The static-definition/dynamic-revocation separation therefore remains frozen.


## 17. What Iteration 4 is and is not

Iteration 4 was the executable validation gate before production implementation, and it has passed.

It tested the exact final relation with two issuers, the same blind link secret, two signature statements, one equality statement, the education and income ranges, validity ranges, the exact nonce/request context, stable public serialization, issuer persistence, negative cases, and proof size/timing.

On the validated Arch Linux machine, every required check passed. After three warmups and 30 measured release-mode runs, proof generation was 1019.844 ms median / 1044.759 ms p95, verification was 99.599 ms median / 102.130 ms p95, and the serialized presentation was 7,982 bytes.

Validation also established three implementation constraints: use `Issuer::blind_sign_credential()` rather than directly calling `BlindCredentialRequest::verify()`; persist issuer secret state through a versioned JSON plaintext representation protected by encryption at rest rather than Serde BARE; and isolate hostile presentation decoding behind size limits and panic containment because malformed range-proof deserialization may panic in the dependency.


# Part III - Cryptographic Ideas in Easy but Technical Language


## 18. Credential authenticity: what a signature contributes

A digital credential is useful only if a verifier can establish who endorsed the claims and whether the claims were changed after issuance. A signature scheme conceptually has:


```text
(sk, pk) <- KeyGen(),
```


```text
sigma <- Sign(sk, m),
```


```text
Verify(pk, m, sigma) in {0,1}.
```

The issuer protects sk, while verifiers obtain pk through the authenticated credential-definition/trust process. A valid signature proves integrity and cryptographic authorship under that key. It does not prove that the issuer told the truth in the real world. A dishonest but trusted issuer can sign a false salary; cryptography cannot detect that external lie.


## 19. Why BBS-style anonymous credentials fit this project

A conventional signature is normally verified by presenting the signed message and signature. That defeats our goal when the signed message contains private claims.

BBS-style credentials support proof of knowledge of a signature over multiple messages. The holder can prove possession of a valid signature while keeping selected signed messages hidden. The proof is randomized, so the original signature does not have to be shown directly in every presentation.

For this project, BBS gives a natural foundation for:

- authentic hidden claims

- selective disclosure when needed

- blind signing of the holder secret

- equality relationships across hidden claims

composition with commitment/range statements.

We use the BBS backend supplied by the selected AnonCreds v2 implementation. We do not implement the pairing mathematics ourselves.


## 20. Blind issuance: why the holder secret can remain secret from issuers

The holder needs the same secret in credentials from independent issuers, but revealing that secret to every issuer would create unnecessary exposure.

Blind signing solves this. At a high level, the holder creates a blinded commitment to holder_link_secret. The issuer signs the credential with its own authoritative claims and the blinded claim. The holder later finalizes the credential.

The exact cryptographic protocol is implemented by the library. The important system property is that the issuer can bind its credential to a secret chosen by the wallet without learning that secret in plaintext.

Blind issuance of the same hidden wallet secret by two independent issuers.


## 21. Equality proofs: preventing mix-and-match

Imagine Alice has a valid university credential and Bob has a high-income employment credential. If the verifier checks two independent proofs with no relationship between them, someone could try to combine Alice’s degree proof with Bob’s income proof.

The final compound presentation includes an EqualityStatement over claim index 1 of both supported credential profiles:


```text
holder_link_secret_education
=
holder_link_secret_employment.
```

Because the equality is inside the same composite presentation as both credential-signature proofs, the verifier receives a stronger semantic statement than “I saw two individually valid private proofs.”


## 22. Commitments and why range proofs need them

A commitment can be understood as a mathematical sealed envelope. It binds the prover to a value while hiding the value. A typical conceptual form is:


```text
C = vG + rH,
```

where v is the message and r is fresh blinding randomness.

In our composite proof, commitment statements connect hidden signed numeric claims to range statements. The range proof must be about the same value that belongs to the authentic credential. A free-standing proof that some number is above INR 800,000 would be meaningless.


## 23. Range proofs

A range proof establishes an inequality over a hidden value. Our final policy uses six range relations:

- 6 <= isced_level <= 8

- annual_income_inr >= T

- education.valid_from_day <= D

- education.valid_until_day >= D

- employment.valid_from_day <= D

employment.valid_until_day >= D.

Here D is the public verification day from the signed request and T is the public income threshold.

The verifier learns the truth of these conditions, not the hidden numeric inputs.


## 24. Why validity dates are represented as epoch days

Human-readable dates contain formatting and timezone ambiguity. Inside a numeric proof, we need one deterministic integer representation.

A credential date is encoded as:


```text
epoch_day=<=ftfloor( (unix_seconds)/(86400) right)
```

using UTC semantics. The verifier request also includes a verification_day. This avoids calculating fuzzy concepts such as “today” inside the proof and makes boundary tests precise.

Request creation and request expiry still use Unix seconds because request lifetime is measured at a finer granularity than credential validity.


## 25. Fiat-Shamir transcript and context binding

Non-interactive zero-knowledge proofs need a challenge that cannot be chosen after seeing the proof in a way that breaks soundness. Many proof systems use a Fiat-Shamir transcript, where public statement data and proof commitments are hashed to derive the challenge.

For our system, this makes it important that the exact schema, statement identifiers, issuer information, ranges, and nonce are reconstructed consistently. It is also why random application-level statement IDs would be a mistake.

The project uses the library’s transcript implementation. We do not invent a new Fiat-Shamir transform.


## 26. Request canonicalization: why JSON needs a canonical form

Two JSON objects can be semantically identical but have properties in different orders or different insignificant whitespace. A digital signature or hash operates on bytes, not on a human interpretation.

RFC 8785 JCS gives a deterministic canonical JSON representation. The project computes:


```text
request_digest = SHA256(
"PPDIDZKP-REQUEST-V1
0" || JCS(request)
).
```

The domain separator prevents the same digest construction from being confused with another protocol object.


## 27. The nonce: freshness, not policy meaning

The nonce is 32 random bytes generated with a cryptographically secure random source. It answers a simple question: is this a fresh verification transaction?

The nonce is not a substitute for the request digest. Two requests with the same nonce but different policies must still be different statements. Likewise, two identical policies in different sessions should have different nonces.


## 28. Ed25519 request and definition signatures

The project uses Ed25519 for two ordinary application-layer signatures:

- issuers sign IssuerCredentialDefinitionV1 using a DID key authorized for assertionMethod

the verifier signs VerificationRequestV1 using a DID key authorized for authentication.

These Ed25519 signatures are not the anonymous credential signatures. They authenticate system metadata and request origin. The anonymous credential engine uses its BBS backend for privacy-preserving credential proofs.


## 29. Zero knowledge does not mean invisible

A ZKP hides the witness defined by the protocol. It does not automatically hide:

- issuer identities

- the policy itself

- the fact that a user satisfied a sensitive condition

- IP address

- cookies

- browser fingerprint

- account login

- timing

rare combinations of issuer and credential type.

Therefore the correct privacy claim is credential-layer minimization and cryptographic unlinkability properties under stated metadata assumptions, not perfect anonymity.


# Part IV - Exact Frozen Technical Blueprint

The following chapters are the exact protocol-oriented reference derived from the frozen technical specification. Earlier parts explained the ideas. This part gives the values, object boundaries, algorithms, storage decisions, and test requirements that implementation should follow.


## 30. Core Cryptographic Backend


### Backend

The primary backend is:

- repository: AnonCreds v2 Rust implementation

- crate/package: credx

- signature scheme: BBS backend

- pinned Git revision: 691297a7f9ffcc1f51a5d30741086402d64544c9

- Rust toolchain for reproducible PoC/benchmarking: 1.95.0

- range backend: bulletproofs-bls 4.0.0

- exact validated Cargo.lock SHA-256: 22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9

- exact validated PoC src/main.rs SHA-256: c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0

The archived manifest, source, lockfile, environment output, and hashes are frozen evidence. Production and CI reproduction use the pinned revision and committed lockfile with `--locked`.

All direct credx access is isolated in crypto-adapter.


### Why this backend

The selected backend directly provides the primitives needed by the project:

- BBS credential signatures

- blind signing of selected claims

- proof of knowledge of signed credentials

- equality relationships across hidden signed claims

- commitments linked to hidden signed numeric claims

- Bulletproof-style range statements

- optional revocation statements

- one composed presentation transcript

nonce-bound proof creation and verification.

This avoids the substantially larger research task of encoding an ordinary legacy signature verifier inside a custom SNARK circuit.


### Backend isolation

Application modules SHALL NOT import credx directly.

The crypto-adapter exports domain-level methods such as:


```text
trait PrivacyCredentialEngine {
fn bootstrap_issuer(...);
fn create_blind_issuance_request(...);
fn blind_issue(...);
fn finalize_credential(...);
fn create_presentation(...);
fn verify_presentation(...);
}
```

The exact Rust trait may be adjusted for ownership and async boundaries, but the dependency direction is fixed.


## 31. Holder Binding


### Definition

The wallet creates one high-entropy random scalar:

holder_link_secret  Fr ∈

It is stored only in the encrypted wallet and is submitted to issuers through the backend blind-signing protocol.

Each credential profile marks holder_link_secret as the only blindable claim.


### Cross-credential proof

For two credentials:

- education claim index 1 = holder_link_secret

employment claim index 1 = holder_link_secret.

The presentation contains one equality relation between those claim indexes.


### Exact security claim

The proof establishes:

The two valid signed credentials contain the same hidden holder-controlled secret, and the presenter knows the witness necessary to produce the presentation.

The project may describe this as same-subject binding under the trusted-issuance assumption, but must not claim unconditional proof that two documents belong to the same physical human.


### Secret lifecycle

- generated once when a wallet identity profile is initialized

- reused across compatible credentials that need cross-credential binding

- never disclosed to issuers or verifiers

- encrypted at rest

- never returned to JavaScript UI code

- loss requires re-issuance of credentials for a new wallet secret

deliberate sharing is outside the core adversary model.


## 32. Credential Profiles

All indexes are protocol constants and SHALL NOT change without incrementing the credential-profile version.


### EducationCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Normal presentation behavior: hidden

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Normal presentation behavior: blind + hidden

2 - Claim: isced_level; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

3 - Claim: degree_name; Backend type: HashedClaim; Normal presentation behavior: hidden; optionally disclosed

4 - Claim: field_of_study; Backend type: HashedClaim; Normal presentation behavior: hidden; optionally disclosed

5 - Claim: graduation_day; Backend type: NumberClaim; Normal presentation behavior: hidden

6 - Claim: valid_from_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

7 - Claim: valid_until_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

Semantics

isced_level uses integer ISCED education levels. The main policy accepts values 6 through 8, representing Bachelor’s-equivalent through doctoral-equivalent levels.

degree_name and field_of_study are human-readable values retained as claims for optional selective-disclosure demonstrations but are not revealed in the default policy.


### EmploymentIncomeCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Normal presentation behavior: hidden

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Normal presentation behavior: blind + hidden

2 - Claim: annual_income_inr; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

3 - Claim: employment_start_day; Backend type: NumberClaim; Normal presentation behavior: hidden

4 - Claim: valid_from_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

5 - Claim: valid_until_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

Income semantics

annual_income_inr means gross annual income denominated in whole Indian rupees per year. No floating-point values are allowed.


### Date encoding

Externally, validity follows VCDM-style UTC date/time semantics. For the ZK representation, dates are normalized to a UTC epoch day:

epoch_day = floor(unix_seconds_utc / 86400)

The project-level numeric type is signed 64-bit integer. The crypto backend converts validated values into its NumberClaim representation.

The implementation supports 64-bit Rust targets only.


### Integer representation in canonical JSON protocol objects

The backend may use signed 64-bit integers internally after validation. Every integer-valued member of an application object hashed or signed with RFC 8785 JCS must be within the inclusive range `[-9007199254740991, 9007199254740991]`. This covers timestamps, epoch days, numeric profile/policy versions, thresholds, issuer-definition validity values, and revocation-state sequence/time values.

Reject the entire object before hashing or signing when an integer is outside this range. Integer fields do not accept fractions, `NaN`, infinity, or negative zero. A future version that needs a larger exact value must specify a canonical decimal string.


## 33. Issuer Bootstrap and Credential Definition


### One-time bootstrap

CredentialSchema::new and Issuer::new generate random identifiers and cryptographic state. Therefore they SHALL only be called in explicit issuer bootstrap, never on each server restart.

Bootstrap flow:

- build the fixed credential schema

- call Issuer<BbsScheme>::new once

- serialize issuer secret state to the validated versioned JSON plaintext representation, encrypt and integrity-protect it at rest, and persist the encrypted record

- preserve the initial IssuerPublic<BbsScheme> snapshot returned at bootstrap

- create and sign IssuerCredentialDefinitionV1

- publish the definition

add its digest to verifier trust configuration.

Normal service restart loads existing state and SHALL NOT regenerate the issuer.

Serde BARE SHALL NOT be used for issuer persistent state. JSON is only the validated inner serialization; it still contains issuer secret key material and must never be written to disk unencrypted. The encrypted outer record carries an explicit storage version so migrations are deliberate.


### Service identity key and master-secret lifecycle

Bootstrap and ordinary startup are separate modes. Each issuer bootstrap creates its BBS state, one Ed25519 `assertionMethod` key for definition signatures, and one independent random 32-byte service master secret. Verifier bootstrap creates one Ed25519 `authentication` key for request signatures and a different random 32-byte service master secret.

Ed25519 private keys and issuer backend state are stored as versioned XChaCha20-Poly1305 envelopes under that service's master secret. Each encryption uses a fresh 24-byte nonce and authenticates the storage version, service role, service ID, object type, and key ID as additional data. The master secret is supplied separately through a permission-restricted secret file or environment/secret-manager injection; it is not stored beside the ciphertext as ordinary application data.

Ordinary startup only loads. It authenticates and decrypts every required envelope, validates the service identity and public-key/DID match, validates issuer state against the frozen definition where applicable, and starts HTTP only after all checks pass. Missing, malformed, unauthentic, mismatched, or unreadable secrets make startup fail closed. No normal startup path may call `Issuer::new`, generate an Ed25519 key or master secret, overwrite state, or silently regenerate an identity. Bootstrap also refuses to overwrite an initialized service; rotation, recovery, and migration are explicit administrative operations.


### Why the initial public snapshot is frozen

The current backend IssuerPublic contains both static cryptographic parameters and a revocation accumulator. Issuance mutates the issuer’s revocation registry. The signature-statement transcript nevertheless includes the complete IssuerPublic structure.

Therefore the project adapter uses the immutable public snapshot created at credential-definition bootstrap for all normal signature statements. It does not replace that definition with the per-credential CredentialBundle.issuer snapshot.

Dynamic revocation state is handled separately.

This is a backend-specific adapter invariant and must be covered by integration tests.


## 34. IssuerCredentialDefinitionV1

The purpose of the object is to bridge DID-authenticated institutional identity to the exact AnonCreds public material accepted by the verifier.

Conceptual structure:


```json
{
"version": "IssuerCredentialDefinitionV1",
"issuer_did": "did:web:university.example",
"credential_profile": "EducationCredentialV1",
"credential_profile_version": 1,
"proof_suite": "credx-bbs-v1",
"credx_revision": "691297a7f9ffcc1f51a5d30741086402d64544c9",
"issuer_public": { "...": "frozen serialized IssuerPublic<BbsScheme>" },
"valid_from": 0,
"valid_until": 0,
"verification_method": "did:web:university.example#credential-definition-key"
}
```

The definition body is canonicalized with RFC 8785 JCS.

definition_digest = SHA256("PPDIDZKP-ISSUER-DEFINITION-V1\0" || JCS(definition_body))

An Ed25519 signature is produced over the digest using a verification method authorized in the issuer DID document under assertionMethod.

The signature envelope contains:

- algorithm identifier

- verification-method DID URL

- base64url signature

base64url definition digest.

The verifier SHALL:

- resolve the DID

- confirm DID document id equals the expected DID

- find the requested verification method

- require it to be authorized under assertionMethod

- parse the Ed25519 public JWK

- canonicalize the definition body

- recompute the digest

- compare the supplied digest

- verify the Ed25519 signature

- compare the trusted definition digest in local policy

- deserialize the frozen IssuerPublic<BbsScheme>

construct the cryptographic presentation schema from that trusted value.

Holder-supplied arbitrary issuer public parameters SHALL never become authoritative.


## 35. DID Documents and Resolver


### Main DID method

The final network demo uses did:web for institutional issuer/verifier identities. did:key is supported for fixtures/unit tests.


### Key representation

For the project’s ordinary Ed25519 DID authentication keys, DID documents use an Ed25519 publicKeyJwk with:

- kty = OKP

- crv = Ed25519

x = base64url(public_key_bytes).

This avoids requiring the project to implement a separate Multibase/Multicodec stack merely for ordinary request/definition signatures.


### Verification relationships

- issuer credential-definition signing key: assertionMethod

- verifier request-signing key: authentication

encryption key agreement: not needed in core.

A key SHALL only be accepted for the relationship under which the DID document authorizes it.


### Resolver security requirements

DidWebResolver SHALL:

- accept only syntactically valid did:web identifiers

- use HTTPS outside explicit test mode

- enforce a response-size limit

- enforce connection/read timeout

- validate returned DID document id

- reject malformed verification methods

- avoid unbounded redirect following

- reject cross-origin redirects unless explicitly allowed by the method rules

- implement bounded caching

- prevent arbitrary internal-network fetches when processing untrusted DID values

return distinct errors for resolution failure, malformed DID document, missing verification method, and wrong verification relationship.

DID resolution proves key-control information, not trust.


## 36. Trust Registry

The verifier maintains local contextual trust configuration.

Conceptual entry:


```text
TrustedIssuerDefinition {
issuer_did,
credential_profile,
credential_profile_version,
issuer_definition_digest,
verification_method_id,
trust_status,
trust_valid_from,
trust_valid_until
}
```

trust_status  { ACTIVE, SUSPENDED, REVOKED } ∈

Trust is evaluated per credential profile. A university trusted for education credentials is not automatically trusted for income credentials.

For the prototype, trust changes are administrator-managed configuration changes. No Web-of-Trust or reputation graph is implemented.


## 37. Issuance Protocol


### Issuance principle

Issuer-controlled claims SHALL be loaded from the issuer’s synthetic authoritative dataset. The holder may not self-submit their degree or income value as an authoritative claim.


### Simulated authentication

Because real identity proofing is out of scope, each issuer provides a controlled demo authentication/session mechanism. Each issuer maintains a separate local subject reference; the university and employer do not rely on a shared government identifier.

The demo SHALL make clear that this authentication substitutes for real institutional login/identity proofing.


### Flow

- wallet obtains issuer definition

- wallet verifies issuer definition authentication

- user completes simulated issuer authentication

- issuer creates a short-lived issuance session linked to an internal subject record

- wallet creates a blind credential request containing only holder_link_secret as a blind claim

- wallet sends issuance-session identifier and blind request

- issuer checks the issuance session and passes the request to `Issuer::blind_sign_credential()`, which performs the required blind-context verification as part of the supported blind-signing path

- issuer loads authoritative claims for the session

- issuer generates a random hidden revocation identifier

- issuer blind-signs the credential

- wallet unblinds it

- wallet validates the resulting credential structure

wallet stores only the credential plus the trusted issuer-definition digest and local metadata in the encrypted vault.

The current CredentialBundle.issuer snapshot is not used as the verifier’s trusted definition identity.

The application must not call `BlindCredentialRequest::verify()` directly. In any older explanation, “issuer verifies the blind request” means the validation performed inside `Issuer::blind_sign_credential()` after session and authoritative-claim checks.


## 38. VerificationRequestV1

Conceptual request:


```json
{
"version": "PPDIDZKP-REQUEST-V1",
"request_id": "...",
"verifier": {
"did": "did:web:verifier.example",
"audience": "https://verifier.example"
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


### Nonce

The verifier generates 32 cryptographically random bytes for every request and sends them as unpadded base64url.

The decoded 32 bytes are passed directly to Presentation::create and Presentation::verify.


### Request digest

request_digest = SHA256("PPDIDZKP-REQUEST-V1\0" || JCS(VerificationRequestV1))

PresentationSchema.id = "ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)

Thus the proof transcript is committed to the complete semantic request in addition to the independent nonce and statement contents.

This exact schema identifier is a protocol invariant. `request_digest` is exactly 32 SHA-256 bytes, and `BASE64URL_NO_PAD` uses the RFC 4648 URL-safe alphabet without `=` padding. A bare digest, different/shortened prefix, padded base64url, or standard Base64 is not equivalent. Holder and verifier call the same `protocol` crate function; changing the prefix or encoding requires a protocol-version decision and revalidation.


### Request validity

Default request lifetime: five minutes.

The verifier records the request server-side before sending it to a wallet.

Request clock skew may be tolerated for transport timestamps, but verification_day is a verifier-defined UTC date and is not holder-controlled.


## 39. VerifierRequestEnvelopeV1

The verifier signs the request digest using an Ed25519 DID verification method authorized under authentication.

Conceptual structure:


```json
{
"request": { "...": "VerificationRequestV1" },
"request_digest": "...",
"signature": {
"algorithm": "Ed25519",
"verification_method": "did:web:verifier.example#request-auth-key",
"value": "..."
}
}
```

Wallet processing:

- recompute request digest

- resolve verifier DID

- require the verification method under authentication

- verify Ed25519 signature

- validate request time window

- validate supported proof/profile versions

- show the user the exact requested statements and disclosed values

require explicit consent before proof creation.


## 40. Deterministic Presentation Schema

Holder and verifier reconstruct the presentation schema independently. Therefore no cryptographically relevant statement identifier or generator may be randomly generated during request processing.


### Fixed statement IDs

Core IDs:


```text
sig.education
sig.employment
```


```text
eq.holder_link_secret
```


```text
commit.education.isced_level
range.education.isced_level
```


```text
commit.employment.annual_income_inr
range.employment.annual_income_inr
```


```text
commit.education.valid_from_day
range.education.valid_from_day
```


```text
commit.education.valid_until_day
range.education.valid_until_day
```


```text
commit.employment.valid_from_day
range.employment.valid_from_day
```


```text
commit.employment.valid_until_day
range.employment.valid_until_day
```


### Commitment generator logical names

The range compiler accepts exactly six v1 logical names:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

The logical name `X` never contains the `commit.` or `range.` statement-ID prefix. For each exact `X`:

```text
message_generator = create_domain_proof_generator(
    UTF8("PPDIDZKP-V1:commit:" || X || ":message")
)

blinder_generator = create_domain_proof_generator(
    UTF8("PPDIDZKP-V1:commit:" || X || ":blinder")
)
```

The twelve exact generator-domain strings are:

```text
PPDIDZKP-V1:commit:education.isced_level:message
PPDIDZKP-V1:commit:education.isced_level:blinder
PPDIDZKP-V1:commit:employment.annual_income_inr:message
PPDIDZKP-V1:commit:employment.annual_income_inr:blinder
PPDIDZKP-V1:commit:education.valid_from_day:message
PPDIDZKP-V1:commit:education.valid_from_day:blinder
PPDIDZKP-V1:commit:education.valid_until_day:message
PPDIDZKP-V1:commit:education.valid_until_day:blinder
PPDIDZKP-V1:commit:employment.valid_from_day:message
PPDIDZKP-V1:commit:employment.valid_from_day:blinder
PPDIDZKP-V1:commit:employment.valid_until_day:message
PPDIDZKP-V1:commit:employment.valid_until_day:blinder
```

Statement IDs are separately derived as `commit.<logical-name>` and `range.<logical-name>`. A domain containing `commit.commit.` or `commit.range.` is invalid. Any change to these strings is a protocol-version change and requires revalidation.


## 41. Compound ZK Relation

Let:

- CU = education credential

- CE = employment credential

- pkU, pkE = trusted BBS issuer public definitions

- sU, sE = hidden link secrets

- L = hidden ISCED level

- I = hidden annual income

- D = public verification day

T = public minimum-income threshold.

The main presentation proves:


```text
ValidBBS(pkU, CU)
AND ValidBBS(pkE, CE)
AND sU = sE
AND 6 <= L <= 8
AND I >= T
AND validFrom(CU) <= D
AND D <= validUntil(CU)
AND validFrom(CE) <= D
AND D <= validUntil(CE)
```

The presentation transcript is additionally bound to the verifier request digest and 256-bit random nonce.

The core implementation maps this to:

- 2 SignatureStatements

- 1 EqualityStatement

- 6 CommitmentStatements

6 RangeStatements.

No arbitrary set-membership proof is required in the core.


## 42. Privacy Disclosure Policy


### Main demonstration

The verifier learns:

- accepted university issuer identity

- accepted employer issuer identity

- credential profile types

- education-level predicate result

- income-threshold predicate result

- same-hidden-holder-binding result

- credential-validity result

- request context and policy

final structured decision.

The verifier does not learn:

- the link secret

- exact income

- exact ISCED level unless separately requested

- exact degree name in predicate mode

- field of study

- graduation date

- employment start date

- revocation IDs

- raw credentials

- student number or employee number because they are not part of the core profiles

holder DID because none is required for the privacy proof.


### Selective-disclosure demonstration

A second mode may explicitly request disclosure of degree_name to demonstrate the difference between:

hidden predicate proof; and

deliberate selective disclosure.

All disclosure requests SHALL appear in the consent UI before proof generation.


## 43. Unlinkability Claim

The project claims credential-layer cryptographic unlinkability properties, not global anonymity.

Repeated BBS presentations randomize proof material and do not expose a stable credential signature or hidden holder identifier. However, correlation can still arise from:

- issuer DID combinations

- credential-profile combinations

- disclosed attributes

- rare policy choices

- timing

- application account state

- IP/network metadata

browser/device fingerprinting.

Issuer hiding is not implemented.

Issuer key policy SHALL avoid one signing key per holder. A credential definition is shared by an issuer/profile/version cohort.


## 44. Wallet Architecture


### Application

The holder application uses Tauri 2 with a React/TypeScript/Vite frontend and Rust backend commands.

All cryptographic operations and secret-bearing storage operations occur in Rust.

The JavaScript layer may receive only display-safe metadata needed for UI rendering. It SHALL NOT receive:

- plaintext link secret

- vault master key

- issuer private state

raw decrypted credential payloads unless an explicit user-facing credential-details view is implemented and the risk is accepted.


### Local storage

SQLite is the local storage container. rusqlite with bundled SQLite is preferred to minimize host dependency variance.

The database is not considered the confidentiality boundary. Sensitive records are encrypted before insertion.

Suggested tables:


```text
vault_meta(
vault_version,
kdf_salt,
kdf_memory_kib,
kdf_iterations,
kdf_parallelism,
created_at
)
```


```text
encrypted_records(
record_id,
record_type,
record_version,
nonce,
ciphertext,
created_at,
updated_at
)
```


```text
cached_public_objects(
object_digest,
object_type,
json,
fetched_at,
expires_at
)
```

Issuer/profile metadata that is not required for database indexing SHOULD remain inside the encrypted record to reduce local metadata leakage.


### Password KDF

Use Argon2id with the RFC 9106 second recommended configuration as the initial fixed profile:

- memory: 64 MiB

- iterations: 3

- lanes: 4

- random salt: 16 bytes

output: 32 bytes.

The actual unlock latency is benchmarked on the project machine. If changed, the parameters are stored in vault_meta and the change is documented as a KDF profile version.


### Record encryption

Use XChaCha20-Poly1305:

- 256-bit key

- unique random 24-byte nonce per encryption

- authenticated associated data containing record_type, record_id, and record_version

authentication failure causes record rejection with no partial parsing.

Sensitive key buffers SHALL be wrapped in zeroizing memory containers where practical.


### Lock behavior

- locked on process start

- explicit lock command

- locked when the app closes

- default idle auto-lock: 10 minutes

decrypted credentials and master key removed from application state on lock.


## 45. Issuer Services

Each issuer is a separate Rust HTTP service using Axum. These are the canonical v1 issuer routes; older aliases are not implemented.


```text
GET  /health
GET  /.well-known/did.json              # when service itself hosts its did:web document
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

POST /v1/issuance/sessions performs simulated subject authentication and returns a short-lived one-time session token.

POST /v1/credentials/blind-issue accepts only:

- issuance session

- blind request

protocol version.

The issuer, not the wallet, selects authoritative education/employment claims from its synthetic dataset.

Issuer secret state SHALL be serialized as versioned JSON plaintext and then protected with authenticated encryption at rest. It must never be persisted as plaintext or as Serde BARE. Production HSM/key-management design is outside project scope.

The BBS state and Ed25519 definition-signing key follow the explicit bootstrap/load lifecycle described above. The service fails closed before binding HTTP when the master secret or authenticated state cannot be loaded.


## 46. Verifier Service

The verifier is a Rust Axum service. These are the canonical v1 verifier routes; older aliases and a separate `/v1/results/{request_id}` route are not part of the mandatory v1 API.


```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

The verifier's Ed25519 request-signing key follows the explicit bootstrap/load lifecycle described above. The service fails closed before binding HTTP when its master secret or authenticated key state cannot be loaded.


### Request persistence

SQLite table:


```text
verification_requests(
request_id PRIMARY KEY,
canonical_request_json,
request_digest,
status,
created_at,
expires_at,
consumed_at
)
```

status  { ISSUED, CONSUMED, EXPIRED } ∈


### Atomic replay protection

After all cryptographic, identity, trust, time, and policy checks pass:


```text
UPDATE verification_requests
SET status = 'CONSUMED', consumed_at = ?
WHERE request_id = ? AND status = 'ISSUED';
```

The presentation is accepted only when exactly one row is updated.

This handles simultaneous duplicate submissions: both may complete expensive cryptographic verification, but only one may consume the request.

Failed presentations do not consume a request.


## 47. Verification Pipeline

The verifier SHALL execute checks in this order or an equivalent order that preserves the same security properties:

- parse request/presentation envelope

- locate stored request by request_id

- require request status ISSUED

- require request not expired

- compare stored canonical request/digest with submitted context

- independently resolve required issuer DIDs

- authenticate each IssuerCredentialDefinitionV1

- check contextual trust registry

- rebuild the deterministic presentation schema from trusted definitions and stored request

- decode the 32-byte stored nonce

- call `crypto_adapter::decode_presentation_bounded()` as the sole untrusted BARE decode path

- verify the composite presentation

- evaluate disclosure constraints and expected statement set

- determine revocation result (NOT_CHECKED in core unless stretch enabled)

- atomically consume the request

return structured result.

The verifier SHALL never use public parameters supplied solely by the holder to decide which credential definition is trusted.


## 48. Structured Verification Result

Conceptual result:


```json
{
"request": {
"authenticated": true,
"fresh": true,
"not_expired": true,
"not_previously_consumed": true
},
"cryptographic_proof_valid": true,
"issuers": [
{
"role": "education",
"did_resolved": true,
"credential_definition_authenticated": true,
"trusted_for_profile": true
},
{
"role": "employment",
"did_resolved": true,
"credential_definition_authenticated": true,
"trusted_for_profile": true
}
],
"holder_binding": {
"same_hidden_binding": true
},
"predicates": {
"minimum_education_level": true,
"minimum_income": true,
"education_currently_valid": true,
"employment_currently_valid": true
},
"revocation_status": "NOT_CHECKED",
"policy_satisfied": true,
"overall": true,
```


```text
"reason_codes": []
}
```

A cryptographically valid proof from an untrusted issuer SHALL produce:

cryptographic_proof_valid = true, trusted_for_profile = false, overall = false.

The result model intentionally prevents the application from confusing mathematical proof validity with trust or status.


## 49. Revocation


### Core

Credential issuance includes the backend-required hidden revocation claim and witness, but the mandatory core does not claim active revocation checking.

Core output:

revocation_status = NOT_CHECKED

The system SHALL NOT label the credential non-revoked unless a real non-revocation proof has been verified against authenticated current revocation state.


### Dynamic RevocationStateV1

Revocation state is separate from the static trusted credential-definition identity.

Conceptual object:


```text
RevocationStateV1 {
issuer_definition_digest,
sequence_number,
updated_at,
accumulator,
signature_verification_method,
signature
}
```

The issuer signs the state. Verifiers/holders authenticate it through the issuer DID.


### Stretch goal

If core functionality is complete, implement one privacy-preserving non-revocation flow using the backend revocation statement. Benchmark its proof-generation, verification, proof-size, and witness-update costs separately.


## 50. Serialization and Wire Formats

Structured summary

VerificationRequestV1: JSON

VerifierRequestEnvelopeV1: JSON

IssuerCredentialDefinitionV1: JSON

DID document: JSON / JSON-LD as method requires

Objects hashed/signed at application layer: RFC 8785 JCS UTF-8

ZK presentation: serde_bare bytes, transported as base64url or binary body

IssuerPublic<BbsScheme> inside definition: validated Serde JSON representation

issuer secret state: validated versioned Serde JSON plaintext representation inside authenticated encrypted storage; never Serde BARE

wallet encrypted payloads: versioned serialized payload encrypted with XChaCha20-Poly1305

All external structures include an explicit version field.

Untrusted presentation decoding is a security boundary. `crypto_adapter::decode_presentation_bounded()` is the only function allowed to convert externally supplied bytes into `Presentation<BbsScheme>`; HTTP handlers and `verifier-core` never call Serde BARE or a backend decoder directly.

The function checks the protocol/proof-profile version, rejects non-canonical base64url and more than `87_382` encoded characters before allocation-heavy work, then rejects more than `65_536` decoded or binary bytes. Serde BARE deserialization and immediate validation against the exact compiled statement/proof and disclosure shape run inside one unwind-containment boundary. Duplicates and unknown/missing entries are rejected before cryptographic verification.

Size failures map to `PRESENTATION_TOO_LARGE`; strict base64url, Serde, backend decoder, or unwinding-panic failures map to `PRESENTATION_DESERIALIZATION_FAILED`; structural mismatch maps to `PRESENTATION_STRUCTURE_INVALID`. Raw dependency errors and panic payloads never cross the API boundary. Panic containment complements, but does not replace, byte limits, structural validation, resource limits, or worker-process isolation. An aborting panic cannot be caught in-process, so production either uses an unwind-capable boundary or isolates decoding in a worker process.


## 51. Domain Separation

Application-level cryptographic hashes SHALL use fixed domain-separation prefixes.

Mandatory prefixes:


```text
PPDIDZKP-REQUEST-V1\0
PPDIDZKP-ISSUER-DEFINITION-V1\0
PPDIDZKP-REVOCATION-STATE-V1\0
PPDIDZKP-V1:commit:<logical-name>:message
PPDIDZKP-V1:commit:<logical-name>:blinder
```

Prefixes are ASCII and are protocol constants.

`<logical-name>` is exactly one of the six names in Section 40 and never includes `commit.` or `range.`.


## 52. Recommended Rust Technology Stack


### Core/reproducibility

- Rust 1.95.0 for pinned crypto PoC and benchmark reproduction

- AnonCreds v2 credx pinned Git revision

- serde / serde_json

- serde_bare

- sha2

- base64

serde_json_canonicalizer 0.3.2.


### Wallet security

- argon2 0.5.3

- chacha20poly1305 0.11.x using XChaCha20-Poly1305

- zeroize

rusqlite 0.40.x with bundled.


### Service identity/request signatures

- ed25519-dalek 2.2.x

JWK parsing implemented as a narrow project type for OKP/Ed25519 rather than a general JOSE stack unless needed.


### HTTP services

- Axum 0.8.x

- Tokio 1.x

- Tower/Tower HTTP where needed

Reqwest 0.12.x for DID/definition retrieval with strict resolver limits.


### Holder UI

- Tauri 2

- React

- TypeScript

Vite.

Exact non-crypto patch versions are frozen by Cargo.lock and frontend lockfile at the implementation milestone. Security-sensitive dependency changes after benchmarking require re-running the relevant tests.


## 53. Rust Workspace Boundaries

`credential-profiles` is a standalone backend-independent crate. It owns credential profile identifiers, versions, claim counts, exact claim indexes, and semantic validation rules; these semantics do not live inside `domain-model` or `crypto-adapter`.


```text
workspace/
├── crates/
│   ├── domain-model/
│   ├── credential-profiles/
│   ├── protocol/
│   ├── crypto-adapter/
│   ├── did-resolver/
│   ├── issuer-definition/
│   ├── trust-policy/
│   ├── wallet-core/
│   ├── verifier-core/
│   └── benchmark-core/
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
│   ├── did-documents/
│   ├── issuer-data/
│   └── policies/
│
├── tests/
│   ├── integration/
│   └── adversarial/
│
└── benches/
```

Dependency rules:

- `domain-model` remains backend-independent.
- `credential-profiles` may depend on shared domain identifiers/types but never on `credx`.
- `protocol` owns canonicalization, JCS integer checks, digests, domain separation, schema-ID construction, route/wire constants, and presentation limits.
- `crypto-adapter` depends on `domain-model`, `credential-profiles`, `protocol`, and the pinned backend.
- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`.
- application crates depend on project crates, never directly on backend libraries.


## 54. API Error Model

All service errors use a stable machine-readable code plus safe human message.

Example categories:


```text
INVALID_REQUEST
REQUEST_EXPIRED
REQUEST_ALREADY_CONSUMED
VERIFIER_DID_RESOLUTION_FAILED
VERIFIER_SIGNATURE_INVALID
ISSUER_DID_RESOLUTION_FAILED
ISSUER_DEFINITION_INVALID
ISSUER_NOT_TRUSTED
UNSUPPORTED_CREDENTIAL_PROFILE
UNSUPPORTED_PROOF_PROFILE
PRESENTATION_DESERIALIZATION_FAILED
PRESENTATION_CRYPTO_INVALID
POLICY_NOT_SATISFIED
CREDENTIAL_TIME_INVALID
REVOCATION_NOT_CHECKED
WALLET_LOCKED
VAULT_AUTHENTICATION_FAILED
```

Do not return raw cryptographic internals or secret material in production responses.


## 55. Logging and Audit

Logs SHALL NOT contain:

- holder link secret

- decrypted credential payloads

- exact hidden income

- blind-request witnesses/blinders

- wallet password or derived key

raw issuer private keys.

Verifier audit records may store:

- request ID

- policy ID/version

- issuer DIDs/definition digests

- high-level result flags

- reason codes

- latency metrics

timestamp.

The audit log should not store the full presentation unless explicitly required for a controlled experiment.


## 56. Functional Test Matrix

Mandatory automated tests include:

- valid two-issuer compound presentation succeeds

- different hidden link secrets fail

- ISCED 6 with accepted range succeeds

- ISCED 5 fails

- income above threshold succeeds

- income below threshold fails

- education expired fails

- employment not yet valid fails

- wrong presentation nonce fails

- changed audience fails

- changed income threshold fails

- changed verification day fails

- changed request/policy version fails

- wrong education issuer public definition fails

- wrong employer issuer public definition fails

- untrusted but cryptographically valid issuer yields overall failure

- malformed issuer definition fails

- issuer-definition signature under wrong DID key fails

- DID key not authorized for assertion method fails

- verifier request signed with unauthorized DID key fails

- replay after successful consume fails

- two concurrent successful submissions result in exactly one acceptance

- bit-flipped presentation rejects without uncaught panic or process termination

- truncated presentation rejects without uncaught panic or process termination

- malformed/random range-proof bytes reject without uncaught panic or process termination

- oversized presentation rejects before dependency deserialization

- unsupported profile version fails

- wallet wrong password fails without decrypting records

- modified vault ciphertext fails AEAD authentication

- encrypted, versioned JSON issuer secret-state save/load retains ability to issue under frozen definition

- IssuerPublic JSON round-trip preserves proof verification

two fresh presentation sessions yield different serialized proof bytes.

Every hostile presentation-decoding test must also verify that the same process remains healthy and successfully verifies a subsequent valid presentation.


# Part V - End-to-End Flow: What Actually Happens on Demo Day


## 57. Four architectural planes in one picture


```mermaid
flowchart LR
    U[University Issuer]:::actor
    E[Employer Issuer]:::actor
    W[Holder Wallet<br/>Tauri + React + Rust]:::wallet
    V[Verifier Service]:::control
    DID[DID Documents / Resolver]:::identity
    TR[Contextual Trust Registry]:::trust
    DB[(Verifier Request DB)]:::data

    U -->|blind BBS issuance| W
    E -->|blind BBS issuance| W
    V -->|signed VerificationRequestV1| W
    W -->|one compound ZK presentation| V
    U -->|publish DID + signed credential definition| DID
    E -->|publish DID + signed credential definition| DID
    V -->|publish verifier DID| DID
    DID -->|authenticated verification methods| W
    DID -->|authenticated issuer definitions| V
    TR -->|accepted issuer/profile definitions| V
    DB -->|request state: ISSUED / CONSUMED / EXPIRED| V

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef wallet fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef identity fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef data fill:#fff7e8,stroke:#c89c50,color:#62450f,stroke-width:1px;
```

The system is easier to understand if each responsibility is kept in its own plane.

The four planes: identity/trust, credentials, presentation, and final decision.

A panel may ask why these are separate. The answer is that each plane answers a different security question. A correct zero-knowledge proof cannot replace issuer governance. A trusted issuer cannot replace proof freshness. An encrypted wallet cannot prove a salary threshold. Keeping these concerns separate makes both code and academic claims clearer.


## 58. First-time system bootstrap


```mermaid
sequenceDiagram
    participant A as Issuer Administrator
    participant I as Issuer Core
    participant S as Persistent Issuer State
    participant D as DID / Definition Hosting

    A->>I: Bootstrap credential profile once
    I->>I: Create CredentialSchema + Issuer<BbsScheme>
    I->>S: Persist versioned JSON state under authenticated encryption
    I->>I: Freeze bootstrap IssuerPublic
    I->>D: Publish DID document
    I->>D: Publish signed IssuerCredentialDefinitionV1
    Note over I,S: Normal restarts load state. They do not regenerate issuer keys or schema IDs.
```

Before any holder receives credentials, each issuer performs a one-time bootstrap.

For the university:

Define EducationCredentialV1 in the exact frozen claim order.

Create the AnonCreds issuer once.

Serialize the issuer secret state as versioned JSON and persist it only after authenticated encryption.

Preserve the initial public snapshot used for the credential definition.

Build IssuerCredentialDefinitionV1 around that snapshot.

Canonicalize and hash the definition body.

Sign the digest with the university DID assertionMethod key.

Publish the DID document and signed definition.

Add the expected definition digest to verifier trust configuration.

The employer follows the same pattern for EmploymentIncomeCredentialV1.

Normal service restarts load existing issuer state. Calling Issuer::new on every startup would create new key material and break the stable credential-definition model.


## 59. Wallet creation

The wallet is initialized locally. It creates:

- the vault database

- a random KDF salt

- a password-derived encryption key using Argon2id

one random holder_link_secret for the wallet identity profile.

The link secret is encrypted at rest and is never displayed in normal UI. Losing it means existing credentials bound to it cannot be used for the compound holder-binding relation. Production-grade secret recovery is outside the core project.


## 60. University credential issuance


```mermaid
sequenceDiagram
    participant W as Holder Wallet
    participant U as University Issuer
    participant D as DID / Definition Hosting

    W->>D: Resolve university DID + credential definition
    D-->>W: DID document + signed IssuerCredentialDefinitionV1
    W->>W: Authenticate assertionMethod + definition digest
    W->>U: Start simulated authenticated issuance session
    U-->>W: Short-lived issuance_session_id
    W->>W: Load/generate holder_link_secret
    W->>W: Create BlindCredentialRequest(link_secret)
    W->>U: issuance_session_id + blind request
    U->>U: Load authoritative education claims
    U->>U: Add hidden revocation_id; call Issuer::blind_sign_credential
    U-->>W: BlindCredentialBundle
    W->>W: Unblind, validate, encrypt, and store credential
```

The holder starts a simulated university issuance session. The university authenticates the subject using the fixture/session logic. This authentication step matters because the later equality proof is meaningful only if issuers bind the wallet secret to the intended subject.

The wallet sends a blind issuance request for holder_link_secret. The university supplies authoritative education claims from its own data source; the holder must not be able to choose isced_level or graduation data arbitrarily. The issuer blind-signs the combined credential. The wallet finalizes it and stores it encrypted.

The validated issuer path is `Issuer::blind_sign_credential()`. The application does not separately invoke `BlindCredentialRequest::verify()`.

A safe UI may display a summary such as “Education credential received from Example University” while keeping raw cryptographic objects in Rust-side storage.


## 61. Employer credential issuance

The employer flow is independent. The employer has a different issuer key and a different local subject reference. The wallet nevertheless uses the same hidden holder_link_secret in the blind issuance request.

The employer supplies authoritative annual_income_inr, employment dates, and validity dates. The holder finalizes and stores the second credential.

At this point the wallet has two valid credentials. There is no public field saying they are the same person. The cross-credential relationship becomes visible only as a zero-knowledge equality result when a verifier explicitly requests it.


## 62. Verifier creates an eligibility request


```mermaid
sequenceDiagram
    participant RP as Relying Party
    participant V as Verifier
    participant W as Wallet
    participant VD as Verifier DID Hosting

    RP->>V: Request employment-eligibility-v1
    V->>V: Generate request_id + 32-byte nonce
    V->>V: Set audience, verification day, expiry, policy, thresholds
    V->>V: RFC 8785 JCS + SHA-256 request_digest
    V->>V: Persist request as ISSUED
    V->>V: Sign digest with DID authentication key
    V-->>W: VerifierRequestEnvelopeV1
    W->>VD: Resolve verifier DID
    VD-->>W: DID document
    W->>W: Verify authentication relationship + signature
    W->>W: Display exact disclosures and hidden predicates
    W->>W: User consent
```

For the main demonstration, the verifier policy asks for:

- an accepted EducationCredentialV1 definition

- 6 <= isced_level <= 8

- an accepted EmploymentIncomeCredentialV1 definition

- annual_income_inr >= 800000

- same hidden holder binding

both credentials valid on verification_day.

It also supplies a verifier DID, audience, request ID, created time, expiry, proof-profile version, and 32 random nonce bytes.

The verifier calculates and signs the request digest. It stores the request in state ISSUED before sending the envelope to the wallet.

Creation, signing, authentication, and consent for a verifier request.


## 63. Wallet authenticates the request and asks for consent

Before choosing credentials or creating a proof, the wallet:

- parses the request defensively

- resolves the verifier DID

- checks that the referenced verification method is authorized for authentication

- recomputes the canonical request digest

- verifies the Ed25519 request signature

- checks request lifetime and supported proof profile

- compiles the request into the supported fixed proof template

- identifies the credentials it can use

shows the user what will be proved and what will be disclosed.

A good consent screen does not say “nothing is shared.” It says, for example:

Will prove privately: education level is Bachelor’s-equivalent or higher; annual income is at least INR 800,000; both credentials are currently valid; both credentials share the same hidden holder binding.

Will reveal: issuer identities, credential profile types, verifier/policy context, and any explicitly requested disclosed attribute. In the main mode no exact degree or income value is disclosed.


## 64. Wallet constructs one compound presentation


```mermaid
flowchart TB
    CU[Education Credential]:::cred
    CE[Employment / Income Credential]:::cred
    SU[Signature PoK - Education]:::proof
    SE[Signature PoK - Employment]:::proof
    EQ[Equality Proof<br/>holder_link_secret U = E]:::proof
    EDU[Range Proof<br/>6 <= ISCED <= 8]:::proof
    INC[Range Proof<br/>income >= threshold]:::proof
    VU1[Range Proof<br/>edu valid_from <= D]:::proof
    VU2[Range Proof<br/>edu valid_until >= D]:::proof
    VE1[Range Proof<br/>employment valid_from <= D]:::proof
    VE2[Range Proof<br/>employment valid_until >= D]:::proof
    CTX[Request digest + 256-bit nonce]:::ctx
    P[One Compound Presentation]:::out

    CU --> SU --> P
    CE --> SE --> P
    CU --> EQ --> P
    CE --> EQ
    CU --> EDU --> P
    CE --> INC --> P
    CU --> VU1 --> P
    CU --> VU2 --> P
    CE --> VE1 --> P
    CE --> VE2 --> P
    CTX --> P

    classDef cred fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef ctx fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef out fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
```

The request compiler independently constructs the deterministic presentation schema. The crypto adapter then uses the two credentials and the hidden witness values.

Structure of the final compound proof.

The proof relation is:


```text
ValidBBS(pk_U,C_U)
AND ValidBBS(pk_E,C_E)
AND s_U=s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom(C_U) <= D <= validUntil(C_U)
AND validFrom(C_E) <= D <= validUntil(C_E).
```

The proof transcript is additionally bound to the request digest through the presentation schema ID and to the independent nonce.


## 65. What travels over the network

The wallet does not send two complete credentials. It sends the serialized compound presentation plus the minimum public/disclosed data required by the presentation format and protocol envelope.

The validated Iteration-4 compound presentation is exactly 7,982 bytes in Serde BARE form across all 30 measured runs. This is the PoC baseline for the frozen relation. Final end-to-end wire size, framing overhead, and comparison-baseline sizes still require Production Milestone 8 measurements.


## 66. Verifier verification pipeline


```mermaid
sequenceDiagram
    participant W as Wallet
    participant V as Verifier Core
    participant DB as Request DB
    participant D as DID Resolver
    participant T as Trust Registry
    participant C as Crypto Adapter

    W->>V: request_id + presentation
    V->>DB: Load server-stored request
    DB-->>V: ISSUED request
    V->>V: Check request expiry + canonical digest
    V->>D: Resolve issuer DIDs
    D-->>V: DID documents
    V->>V: Authenticate IssuerCredentialDefinitionV1 objects
    V->>T: Check definitions trusted for profiles
    T-->>V: Trust decisions
    V->>C: Trusted definitions + stored request + presentation
    C->>C: Rebuild deterministic PresentationSchema
    C->>C: Presentation::verify(request nonce)
    C-->>V: Cryptographic result
    V->>DB: Atomic ISSUED -> CONSUMED
    DB-->>V: affected_rows = 1
    V-->>W: Structured verification result
```

The verifier should not blindly call a single cryptographic verify function and return true.

Verifier pipeline from cheap defensive checks to atomic request consumption.

The pipeline first handles cheap parsing and state checks, then identity/trust, then expensive cryptography, then the atomic state transition. This order reduces unnecessary crypto work and prevents an invalid proof from consuming the request.


## 67. Replay prevention


```mermaid
stateDiagram-v2
    [*] --> ISSUED: signed request created
    ISSUED --> CONSUMED: valid proof + atomic consume
    ISSUED --> EXPIRED: expires_at reached
    CONSUMED --> [*]
    EXPIRED --> [*]
    note right of ISSUED
      Invalid proof attempts do not consume the request.
      Concurrent valid submissions can both perform crypto,
      but only one atomic state transition can succeed.
    end note
```

The request lifecycle is deliberately stateful.

Request state machine used to reject replay and expired requests.

The successful path ends with an atomic database operation equivalent to:


```text
UPDATE verification_requests
SET status = 'CONSUMED'
WHERE request_id = ? AND status = 'ISSUED';
```

Acceptance requires exactly one updated row. If two identical submissions arrive concurrently, both might spend CPU verifying, but only one can win the atomic consume transition. The other is rejected as replay.


## 68. Structured decision shown to the relying application

The verifier result is designed to demonstrate an important academic point: cryptographic proof validity is not the same thing as application acceptance.

A valid BBS proof from an untrusted university must still fail overall. An expired request must fail even if the credential proof itself is mathematically valid. Revocation must remain NOT_CHECKED unless a non-revocation proof was actually performed.

The final UI can display separate rows for:

- request authenticated

- request fresh

- proof cryptographically valid

- university definition authenticated and trusted

- employer definition authenticated and trusted

- same hidden holder binding passed

- education predicate passed

- income predicate passed

- education validity passed

- employment validity passed

- revocation status: NOT_CHECKED

overall result.


## 69. Optional selective-disclosure mode

After the core predicate mode works, the verifier may use a second demonstration request that explicitly reveals degree_name.

This lets the panel see three different privacy operations:

- hidden predicate: ISCED is in the accepted range without revealing exact level

- selective disclosure: degree name is deliberately disclosed

hidden equality: the two credentials share a secret without revealing the secret.

These are different capabilities and should not be described as one generic “ZKP hides everything” feature.


# Part VI - Security, Privacy, and Honest Limits


## 70. Threat model in plain language

The system mainly protects against a malicious holder trying to forge or combine claims, an attacker replaying or modifying protocol messages, a verifier receiving more private data than required, and trust-confusion errors such as treating any DID as trusted.

The system assumes issuer private keys and verifier request-signing keys are protected, supported issuers perform the simulated subject-authentication step correctly, TLS protects network transport, and the holder device is not completely controlled by malware while the wallet is unlocked.


## 71. Attack: change a signed credential value

If an attacker changes income from 600,000 to 1,200,000 after issuance, the credential signature relationship no longer matches. A correct presentation cannot be constructed or verified for the modified claim under the issuer’s authentic public definition.


## 72. Attack: mix one person’s education with another person’s income

Individually valid credentials are not enough. The equality statement requires the same hidden link secret in both signed credentials. If the secrets differ, the compound relation fails.

This is why our baseline comparison includes two independent private proofs. That baseline can preserve claim privacy but does not provide the same single compound cross-credential guarantee.


## 73. Attack: replay an old valid proof

A proof can remain mathematically valid for the original statement. Therefore replay protection is protocol state, not a magical side effect of zero knowledge.

The defense combines:

- a random per-request nonce

- request expiry

- verifier/audience binding in the canonical request

stateful one-time consumption.


## 74. Attack: forward a proof to another verifier

The verifier DID and audience are part of VerificationRequestV1. Changing them changes the request digest. The verifier also loads its own stored request rather than accepting a holder-supplied replacement as authoritative.


## 75. Attack: silently change the income threshold

The threshold is part of the canonical signed request. A proof generated for INR 800,000 cannot be presented as proof of INR 1,500,000 merely by editing UI text. The verifier reconstructs the schema from its stored request and the request digest changes when the threshold changes.


## 76. Attack: use a valid credential from an untrusted issuer

The cryptographic signature proof might be valid. Overall verification still fails because the definition digest is not accepted by the verifier’s contextual trust registry for that profile.

This is one of the strongest panel talking points because it demonstrates why DID resolution and trust are not the same operation.


## 77. Attack: substitute issuer public parameters

The verifier does not trust arbitrary public parameters sent by the holder. The expected issuer definition is authenticated through the issuer DID key and matched against a locally trusted definition digest. The proof is checked using that trusted definition material.


## 78. Attack: steal the encrypted wallet file

The vault uses a password-derived key and authenticated encryption. Copying the SQLite file should not reveal plaintext credentials or the holder secret. Modifying ciphertext should cause authentication failure.

This does not protect against malware after the wallet is unlocked. That is a separate endpoint-security problem.


## 79. Linkability: the five layers to discuss

A good privacy answer separates five layers:

Proof layer: is the cryptographic presentation randomized or does it expose a stable signature/secret?

Disclosed claims: did the holder reveal a unique degree, identifier, or other stable value?

Issuer/profile metadata: is the combination of university and employer rare enough to identify someone?

Protocol/application metadata: verifier account, request purpose, timestamps, cookies, sessions.

Network/device metadata: IP address, browser fingerprint, device identifiers, timing.

Our guarantee is strongest at layers 1 and 2. Layers 3-5 are documented residual metadata and out-of-scope anonymity channels.


## 80. Why “fully anonymous” is the wrong claim

The verifier intentionally learns the issuer identities and policy results. The relying application may already know the user through another account. Network traffic can reveal IP addresses. Therefore perfect anonymity would be false.

The safe claim is:

Repeated cryptographic presentations generated from the same credentials do not expose the original stable credential signature or hidden holder secret, while system-level unlinkability still depends on disclosed attributes, issuer/profile combinations, application metadata, and network metadata.


## 81. Why “same person” needs a qualifier

The proof does not inspect fingerprints, face, DNA, or a government master identifier. It proves equality of an issuer-signed hidden wallet secret.

The panel-safe wording is:

The framework provides cross-credential hidden holder binding. Under the trusted-issuance assumption that both issuers authenticated the subject and issued to that subject’s wallet session, the equality proof provides same-subject binding for the supported profiles.


## 82. Revocation: what the core can and cannot say

The current credential profile retains a hidden revocation_id because the selected library’s issuance model expects revocation-related state and because we want a future extension path. However, the mandatory core does not claim an online or zero-knowledge non-revocation proof.

The verifier result therefore says:

revocation_status = NOT_CHECKED

Expiry/current-validity is still proved. If ALLOSAUR or another privacy-preserving revocation mechanism is later implemented and tested, revocation can become a measured stretch feature.


## 83. Legal and ethical boundary

Data minimization supports privacy-by-design, but ZKP does not automatically make a policy lawful or fair. A verifier can ask for a privacy-preserving proof of an unnecessary or discriminatory condition. The wallet should therefore make requested predicates visible to the user.

The prototype uses synthetic credentials and should not collect real Aadhaar, PAN, passport, or salary data. A technical demonstration must not be presented as legal compliance certification or official integration with government systems.


# Part VII - Literature: What We Learned and What We Took From Each Work

The literature did not give us one complete system to copy. Different papers solve different layers: social motivation, selective disclosure, anonymous credentials, range proofs, replay resistance, revocation, SSI governance, multi-credential composition, and deployment constraints. The project architecture is the result of deciding which ideas belong in the bounded core and which ones should remain comparisons or future work.


## 84. Paper 1 - Cao et al. (2026), educational zero-knowledge range proof

Title: A Method for Secure Verification and Classification of Educational Credentials Based on Zero-Knowledge Range Proof.

What it studies. The paper focuses on proving that a hidden educational value lies in a required numerical range. Its EduRangeProof construction, inspired by Cuproof, is useful because it demonstrates that educational attributes can be transformed from exact-value disclosure into a range-verification problem.

What we learned. Range proofs can give a verifier an eligibility decision without revealing the raw educational value. The paper also gives a useful benchmark mindset: proof generation, verification, and proof size should be measured, not merely described.

What we use. We keep the range-predicate idea but not the paper’s full construction. In our final system, isced_level is a hidden numeric claim and the composite proof checks 6 <= isced_level <= 8.

What we do differently. Our education predicate is not a free-standing educational range proof. It is tied to an authentic BBS credential, combined with a second independent credential, cross-credential hidden equality, request binding, DID-authenticated issuer definitions, trust policy, and replay protection.

Why ours is not “better in every way.” EduRangeProof is specialized and may be faster for its narrow relation. Our research asks a broader systems question. We must measure the cost of that extra composition instead of claiming superiority before benchmarks.

Panel answer. “We use the paper to justify and understand hidden educational range verification, but we extend the problem into an authenticated, multi-issuer, multi-credential session-bound framework.”


## 85. Paper 2 - Wiraatmaja and Kasahara (2025), NPAuth

Title: Scalable Anonymous Authentication Scheme Based on Zero-Knowledge Set-Membership Proof.

What it studies. NPAuth focuses on anonymous set membership and authentication, including replay-resistance ideas and a reproducible evaluation structure.

What we learned. A privacy proof needs freshness and replay handling at the protocol level. Anonymous membership is also different from proving a predicate over credential content.

What we use. We take the security mindset around one-time/fresh authentication and negative testing. We also use NPAuth as a comparison showing that set-membership authentication is not the same research problem as structured multi-credential verification.

What we deliberately do not use. The final education predicate is not built using NPAuth-style membership. Current AnonCreds membership primitives would add a separate membership credential/registry path that is unnecessary for our core.

Panel answer. “NPAuth helped us with replay-resistant anonymous authentication thinking, but our proof must authenticate issuer-signed credential content, compare hidden numeric claims, and bind two independent credentials.”


## 86. Paper 3 - Slamanig (2025), theory versus practice

Title: Privacy-Preserving Authentication: Theory vs. Practice.

What it studies. This work surveys anonymous credentials, selective disclosure, unlinkability, pseudonyms, holder binding, revocation, recovery, hardware, standardization, and deployment difficulties.

What we learned. A mathematically private credential protocol is only one layer of a usable system. Recovery, revocation, wallet compromise, issuer hiding, hardware binding, and metadata can change the real privacy story. The paper is a major reason our threat model distinguishes cryptographic holder binding from human/biometric binding.

What we use. We use its vocabulary and deployment warnings to avoid overclaiming. Blind issuance of a holder secret, linkability analysis, revocation as a separate problem, and explicit out-of-scope recovery/hardware are all shaped by this line of work.

What we do differently. The paper is primarily analytical. We implement one bounded architecture and test it end to end on student-accessible hardware.

Panel answer. “This paper prevented us from treating zero knowledge as automatically equal to anonymity or practical identity security. We use it to define honest system boundaries.”


## 87. Paper 4 - Ramic et al. (2024), selective disclosure review

Title: Selective Disclosure in Digital Credentials: A Review.

What it studies. The review organizes hash-based disclosure, selective-disclosure signatures, zero-knowledge proofs, and hybrid methods, and highlights requirements such as credential binding, subject/holder binding, unlinkability, and multi-credential support.

What we learned. No single phrase such as “selective disclosure” is enough to describe a complete system. A scheme can hide claims but fail cross-credential binding, replay resistance, or issuer-trust requirements.

What we use. The paper helps define our requirement checklist and comparison dimensions.

What we do differently. Instead of surveying mechanisms, we choose a specific composite BBS path and integrate it into a DID/trust/wallet/verifier architecture.


## 88. Paper 5 - Flamini et al. (2024), cryptographic mechanism comparison

Title: On Cryptographic Mechanisms for the Selective Disclosure of Verifiable Credentials.

What it studies. The paper compares commitment lists, Merkle trees, CL signatures, BBS/BBS+ signatures, and Pointcheval-Sanders signatures using Rust implementations.

What we learned. Different disclosure mechanisms have very different privacy and performance characteristics. BBS-based approaches are attractive when randomized presentations and hidden-message proof capabilities are required.

What we use. This work is one of the strongest reasons for treating BBS-based anonymous credentials as a serious implementation family rather than defaulting to Merkle disclosure or a generic circuit.

What we do differently. The paper compares primitives. Our project defines the higher-level credential profiles, two-issuer holder binding, request compiler, DID trust, local wallet, replay lifecycle, and structured decision semantics.

Panel answer. “Flamini et al. helped us select the cryptographic family. Our contribution starts where the primitive comparison ends: how to make a complete bounded verification framework around it.”


## 89. Paper 6 - Roio et al. (2024), SD-BLS

Title: SD-BLS: Privacy Preserving Selective Disclosure of Verifiable Credentials with Unlinkable Threshold Revocation.

What it studies. SD-BLS combines BLS-based selective disclosure, proof of possession, replay protection, publicly verifiable secret sharing, and threshold-oriented revocation.

What we learned. Revocation can destroy privacy if every verification contacts an issuer or exposes a stable identifier. Privacy-aware revocation is a research problem of its own.

What we use. The paper influences our revocation threat model, our refusal to claim that a simple public status check is privacy-neutral, and our decision to leave private revocation as a stretch feature after the core proof works.

What we do differently. Our core focuses on hidden numeric predicates and multi-credential equality rather than threshold revocation. We keep expiry mandatory and report revocation honestly as NOT_CHECKED until implemented.


## 90. Paper 7 - Satybaldy et al. (2024), SSI challenge taxonomy

Title: A Taxonomy of Challenges for Self-Sovereign Identity Systems.

What it studies. The work categorizes technical, operational, governance, legal, interoperability, usability, recovery, and revocation challenges in SSI ecosystems.

What we learned. A DID is not a complete trust system. Key recovery, issuer governance, interoperability, and usability cannot be waved away by saying “decentralized.”

What we use. The paper supports our explicit separation of DID resolution from contextual issuer trust and our bounded scope around recovery/governance.

What we do differently. We turn selected concerns into testable implementation requirements rather than another taxonomy.


## 91. Paper 8 - Mirza et al. (2024), Media Talks Privacy

Title: Media Talks Privacy: Unraveling a Decade of Privacy Discourse around the World.

What it studies. This is not a cryptographic identity paper. It studies global privacy discourse using large-scale media analysis.

Why it is still useful. It provides social motivation: concerns around data breaches, tracking, surveillance, online abuse, and corporate handling of personal information are not niche cryptographic concerns.

What we use. Motivation only. We do not cite it as evidence that BBS or DIDs are technically correct.

Panel answer. “This paper establishes the broader privacy problem; our technical design comes from the cryptographic and identity literature.”


## 92. Paper 9 - Dieye et al. (2023), SSI using ZKP and blockchain

Title: A Self-Sovereign Identity Based on Zero-Knowledge Proof and Blockchain.

What it studies. It proposes an SSI architecture that combines blockchain with zero-knowledge protocols and demonstrates privacy-preserving identity relationships.

What we learned. The issuer-holder-verifier model and registry thinking are useful, but blockchain is an architectural choice, not a requirement for zero-knowledge verification.

What we use. We keep the actor separation and the idea that cryptographic identity material must be discoverable and governed.

What we do differently. Our critical verification path is off-chain. DIDs, authenticated issuer definitions, local trust policy, and local composite proof verification solve the research problem without placing proofs or holder activity on a blockchain.

Panel answer. “The paper showed one SSI architecture. We specifically evaluate whether the privacy proof can be built without blockchain overhead and permanent public metadata.”


## 93. Extended paper set that influenced the final decisions

Beyond the nine papers used in the formal review table, the architecture study included additional work because several important questions were not answered by the original nine.


### zk-creds

zk-creds demonstrates general zero-knowledge credentials and issuer-agnostic proof ideas. It influenced our early Family-B thinking and our benchmark mindset. Its reference Rust repository being archived also reinforced the need to evaluate maintenance status rather than choosing a paper implementation only because its cryptography is elegant.


### BLS-MT-ZKP

BLS-MT-ZKP is directly relevant to multi-credential and multi-issuer composition using BLS/Merkle/range-proof ideas. It showed that multi-credential privacy composition is a real research direction. We do not copy its complete architecture because our final system uses AnonCreds v2 BBS credentials, DID-authenticated credential definitions, and a different session/trust model.


### Anonymous Credentials from ECDSA

This work studies how to obtain anonymous-credential privacy properties from widely deployed ECDSA-signed data. It is important evidence for the alternative “legacy credential inside ZK” family. We decided not to make that compatibility problem the core because it dramatically increases circuit/signature complexity for a three-person final-year project.


### Crescent: Stronger Privacy for Existing Credentials

Crescent is another important reference for adding stronger privacy to existing credential ecosystems. It supports the argument that legacy-signature compatibility is feasible but non-trivial. Our project intentionally chooses privacy-native issuance in the bounded prototype.


### FIDO-AC

FIDO-AC shows anonymous-credential ideas combined with practical authentication and device/platform concerns. It informed our understanding that holder/device binding and deployment security are separate from merely proving hidden claims. We do not claim its hardware-binding properties.


### Multi-Holder Anonymous Credentials from BBS Signatures

This work highlights more advanced holder-sharing/threshold scenarios. It helps us explain why deliberate wallet-secret sharing and multi-device recovery are outside our core rather than pretending one scalar solves every non-transferability problem.


### How to Bind Anonymous Credentials to Humans

This line of work directly supports the distinction between a credential bound to a cryptographic secret and a credential bound to a physical human. It is the reason our report must never say the equality statement proves biological identity.


### Issuer-hiding multi-authority anonymous credentials

Issuer-hiding work shows that even the identity or combination of credential issuers can be privacy-sensitive. Our prototype does not implement issuer hiding; therefore issuer identities are documented as visible metadata that can reduce the anonymity set.


### Anon Aadhaar, Self, and zkPassport

These systems are valuable implementation exemplars for proving facts about issuer-authenticated structured identity data. They also show how large the engineering surface becomes when supporting real passports, Aadhaar, certificate chains, many signature algorithms, browser/mobile integration, and document parsing. Their scale supports our decision to avoid “upload any signed PDF” as a student-project claim.


### Dock crypto composite proof system

Dock provides low-level Rust cryptographic components for BBS/BBS+, equality/range composition, accumulators, and related primitives. It remains a useful comparison/reference, but it is not an active fallback after the successful AnonCreds v2 validation. Adopting it would reopen the architecture and increase integration responsibility.


## 94. How the papers connect instead of competing

A useful way to explain the literature is as a stack:

Structured summary

Motivation - Main sources: Media Talks Privacy; What they contribute: Why data minimization matters socially

SSI architecture/governance - Main sources: Dieye et al.; Satybaldy et al.; What they contribute: Actors, trust, deployment challenges

Selective-disclosure taxonomy - Main sources: Ramic et al.; Flamini et al.; What they contribute: Mechanism comparison and requirements

Hidden numeric predicates - Main sources: EduRangeProof; Bulletproof literature; What they contribute: Range-proof model and performance questions

Anonymous authentication/replay - Main sources: NPAuth; What they contribute: Freshness, membership, replay thinking

Practical anonymous credentials - Main sources: Slamanig; FIDO-AC; What they contribute: Holder binding, deployment, recovery, metadata

Revocation privacy - Main sources: SD-BLS; anonymous-credential literature; What they contribute: Why status is a separate privacy problem

Multi-credential/privacy composition - Main sources: BLS-MT-ZKP; AnonCreds v2; Dock; What they contribute: Equality and composed proof direction

Legacy-credential alternatives - Main sources: zk-creds; ECDSA credentials; Crescent; zkPassport; What they contribute: Evidence for the Family-B path we did not choose

The project contribution is the bounded integration and evaluation across these layers, not a claim that every layer is novel.


# Part VIII - What We Compared and Why the Final Approach Was Selected


## 95. Comparison against full-document verification

Full-document verification is easy to integrate because the verifier sees everything. It has the worst disclosure profile in our study. It is therefore Baseline B0, not a cryptographic competitor we expect to beat on CPU time.

Our framework intentionally accepts extra proving computation to reduce disclosure. A fair comparison must report both computation and information exposure.


## 96. Comparison against Merkle selective disclosure

Merkle disclosure can authenticate selected leaves against a signed root. It is useful when the selected value may be revealed. However, a normal Merkle proof does not prove income >= T while hiding income. It also does not automatically create cross-credential hidden equality.

Merkle methods remain useful as a conceptual comparison and were important in BLS-MT-ZKP and the selective-disclosure literature, but they are not the final core primitive.


## 97. Comparison against SD-JWT

SD-JWT is practical for selectively revealing salted claims and has a mature standards story. If a verifier needs the exact degree name, SD-JWT-style disclosure can be a strong solution.

But if the credential contains an exact income or date of birth and the verifier needs only a threshold result, ordinary disclosure still reveals the value. The issuer could pre-issue Boolean claims such as incomeOver800k, but then the issuer must anticipate every useful policy threshold.

Our project focuses on hidden predicates and cross-credential relations, so it uses a privacy-credential/composite proof backend rather than making SD-JWT the core.


## 98. Comparison against W3C Data Integrity BBS

The W3C BBS Data Integrity work is an important standards direction for selective disclosure and unlinkable derived proofs. Our project follows the same privacy motivation but does not claim byte-level conformance with that cryptosuite.

The AnonCreds v2 BBS public/credential representation is toolkit-specific. The project’s DID-to-crypto adapter therefore authenticates IssuerCredentialDefinitionV1 rather than pretending an AnonCreds IssuerPublic is a W3C BBS Multikey.

This distinction makes the standards claim honest: VCDM-aligned semantics and DID-based identities with project-specific AnonCreds v2 cryptography.


## 99. Comparison against a general-purpose SNARK

A general SNARK could express almost any relation we want, including legacy signature verification, arbitrary set membership, custom parsers, and complex business rules.

That flexibility costs engineering effort. The team would need to understand circuit constraints, signature gadgets, hash gadgets, setup/parameter lifecycle, circuit under-constraint bugs, and performance optimization. It would also enlarge the trusted code base.

Our final core relation is sufficiently structured that a composite anonymous-credential toolkit already exposes the required primitives. Therefore the general SNARK path remains an important alternative and literature comparison, not the chosen implementation.


## 100. Comparison against AnonCreds v2 itself

This is the panel question that matters most.

AnonCreds v2 is the cryptographic toolkit we use. Our project is not merely “run an AnonCreds demo.”

The project-specific layer defines:

- exactly two minimized credential profiles

- the ISCED/income/validity semantics

- the blind common holder-secret issuance rule

- DID-authenticated IssuerCredentialDefinitionV1

- explicit verifier trust by definition digest

- the static-bootstrap-public/dynamic-revocation adapter rule

- the signed VerificationRequestV1 envelope

- RFC 8785 request canonicalization and domain-separated digest

- deterministic statement IDs and generators

- exact mapping from a high-level policy to the compound proof

- local encrypted wallet and consent boundary

- replay state and atomic consume semantics

- structured verifier result

- security mutation suite

comparative benchmark methodology.

The upstream AnonCreds v2 project itself describes higher-level opinionated VCDM data models, APIs, and ecosystem interactions as further work above the toolkit. That is precisely the layer in which our bounded project contribution sits.


## 101. Comparison against Dock composite proofs

Dock can express similar low-level cryptographic relations and remains technically relevant. We did not choose to make the application depend directly on a large low-level crypto surface because AnonCreds v2 provides a credential-oriented abstraction closer to our use case.

The architecture isolates credx inside crypto-adapter, so a backend change does not require every application module to learn a new cryptographic API.


## 102. Comparison matrix

Structured summary

Full credential transfer - Hidden exact values: No; Hidden numeric predicate: Evaluated after disclosure; Cross-credential hidden equality: Usually public matching; DID/trust layer included: Application-specific; Replay/session layer included: Application-specific; Role in our work: Baseline B0

Merkle selective disclosure - Hidden exact values: Undisclosed leaves hidden; Hidden numeric predicate: Needs extra ZK; Cross-credential hidden equality: Needs extra construction; DID/trust layer included: No; Replay/session layer included: No; Role in our work: Mechanism comparison

SD-JWT - Hidden exact values: Undisclosed claims hidden; Hidden numeric predicate: Not general by itself; Cross-credential hidden equality: Not general by itself; DID/trust layer included: Can be integrated; Replay/session layer included: Key binding/protocol dependent; Role in our work: Standards comparison

W3C BBS DI - Hidden exact values: Strong selective disclosure; Hidden numeric predicate: Extra relation/composition needed; Cross-credential hidden equality: Extra relation/composition needed; DID/trust layer included: Uses VC/DID ecosystem; Replay/session layer included: Transport-specific; Role in our work: Standards/privacy reference

General-purpose SNARK - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Must be built; Replay/session layer included: Must be built; Role in our work: Alternative Family B

AnonCreds v2 toolkit - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Higher-level system not our exact design; Replay/session layer included: Application layer needed; Role in our work: Selected crypto engine

Dock composite crypto - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Application layer needed; Replay/session layer included: Application layer needed; Role in our work: Comparison/reference; not active frozen backend

Our framework - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: DID + signed definition + contextual trust; Replay/session

layer included: signed request + digest + nonce + atomic consume; Role in our work: Integrated research system


## 103. Why we do not claim “better” without a dimension

A specialized range-proof paper may be faster than our compound proof. A full-disclosure flow may be simpler. SD-JWT may interoperate more easily for reveal-only use cases. A mature production wallet may have better recovery and mobile security.

Therefore the correct academic comparison is multidimensional:

- privacy/disclosure

- semantic guarantee

- proving time

- verification time

- proof size

- memory

- trust integration

- replay behavior

- implementation complexity

standards alignment.

We aim to show where our design gives a stronger combination of privacy and compound semantics, and what that combination costs.


# Part IX - Evaluation, Completed Iteration-4 Validation, and Implementation Plan


## 104. Evaluation Methodology


### Environment capture

Every benchmark run records:

- CPU model

- logical/physical core count

- RAM

- operating system/kernel

- Rust version

- Cargo version

- Git commit of project

- pinned credx revision

- Cargo.lock SHA-256

- build profile

benchmark configuration.


### Warm-up and samples

For final measurements:

- release build

- at least 5 warm-up operations

- normally 100 measured operations per scenario unless runtime makes that impractical

- report median, p95, minimum, maximum, and standard deviation where useful

repeat the entire benchmark run at least three times.


### Metrics

Mandatory:

- blind-request creation time

- blind-signing time

- credential finalization time

- presentation generation time

- presentation verification time

- serialized presentation size

- end-to-end verification latency

- peak resident memory during proving

- peak resident memory during verification

- DID resolution cold and warm latency

- wallet unlock/KDF latency

attributes disclosed per scenario.

Optional:

- revocation witness update time

non-revocation proof overhead.


## 105. Evaluation Baselines


### Baseline A - Full credential transfer

Transfer the complete education and employment credential payloads to the verifier. Verify signatures and evaluate the same semantic policy outside zero knowledge.

Measure:

- transferred bytes

- verification time

- end-to-end time

number and type of exposed attributes.


### Baseline B - Independent private proofs

Create separate privacy-preserving presentations for the education and employment requirements without one cross-credential equality relation.

Measure:

- combined proof size

- combined proof time

- combined verification time

missing semantic guarantee: no single compound proof that both source credentials share the same hidden holder binding.


### Proposed - Compound presentation

One presentation containing both credential signature proofs, hidden equality, hidden predicates, hidden time validity, and request binding.

This baseline structure lets the final paper quantify both privacy and integration overhead.


## 106. Privacy Evaluation

Privacy evaluation is not limited to timing.

For each scenario create a disclosure matrix of:

- issuer identity

- profile type

- exact degree

- field of study

- exact income

- employment date

- link secret

- revocation identifier

- raw credential

- holder DID

stable credential signature.

Compare full disclosure with the proposed proof.

Generate repeated presentations from the same credentials under fresh requests and confirm serialized proof bytes differ as a regression test. This empirical test is not itself a proof of formal unlinkability; the cryptographic property must be supported by the underlying scheme/literature.


## 107. Security Evaluation

Run request-mutation tests for every security-relevant public field. Starting from one valid proof, independently modify:

- nonce

- verifier DID

- audience

- policy ID

- policy version

- proof-profile version

- income threshold

- ISCED bounds

- verification day

- accepted education definition digest

- accepted employment definition digest

expiry.

All mutations must result in rejection.

Additionally test malformed, truncated, random range-proof, and oversized payloads plus concurrent replay. Hostile decoding must be process-safe: rejection is insufficient if the verifier panics, exits, or cannot verify a later valid proof.


## 108. Iteration-4 Validation Result - PASSED

The archived `ppdidzkp_iteration4_poc` completed on 2026-08-19 with `ALL ITERATION-4 POC CHECKS PASSED`.

Validated environment:

- Arch Linux, kernel 7.1.8-arch1-3, x86_64
- 13th Gen Intel Core i7-13620H, 10 physical cores / 16 logical CPUs
- rustc 1.95.0, commit 59807616e1fa2540724bfbac14d7976d7e4a3860
- Cargo 1.95.0, commit f2d3ce0bd
- LLVM 22.1.2
- credx 0.2.1 at 691297a7f9ffcc1f51a5d30741086402d64544c9
- BbsScheme with bulletproofs-bls 4.0.0

Three warmups and 30 measured release runs produced:

| Metric | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serde BARE presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

The run passed the happy path, request/nonce/policy/issuer mutation cases, cross-credential equality failure, range and temporal failures, randomized fresh-proof check, public JSON round-trip, presentation BARE round-trip, and restored-issuer JSON restart issuance. These measurements are machine-specific PoC baselines, not universal or production-readiness claims.


## 109. Project Contribution / Novelty Statement

The project SHALL NOT claim a novel cryptographic primitive.

The concrete contribution is the design and evaluation of a bounded verification framework that defines and integrates:

- DID-authenticated issuer credential definitions

- contextual verifier trust separated from DID resolution

- two privacy-minimal credential profiles

- blind holder-binding across independently issued credentials

- one compound multi-credential proof

- hidden education, income, and validity predicates

- deterministic mapping from a high-level verification request into cryptographic statements

- full request/audience/policy/session binding

- replay state with atomic consume semantics

- encrypted local holder storage and consent

- structured verifier output separating crypto, trust, status, and policy

- adversarial mutation testing

reproducible performance/privacy evaluation.

This boundary is especially defensible because the selected AnonCreds v2 implementation itself leaves higher-level W3C mapping and presentation-request format work as open project tasks. The final-year project builds a specific bounded system layer rather than presenting the toolkit itself as the finished application.


## 110. Claims the Final Report May Make

Safe wording:

“The framework uses zero-knowledge presentations to prove hidden predicates over issuer-signed credentials.”

“The framework proves equality of a hidden holder-binding secret across independently issued credentials.”

“Under the trusted-issuance assumption, the equality relation provides same-subject binding for the supported holder-equals-subject profiles.”

“The proof is bound to a verifier-generated nonce and a digest of the complete verification request.”

“DID resolution authenticates key control; a separate trust policy determines whether an issuer is accepted.”

“The credential semantics are aligned with W3C VC Data Model 2.0 concepts while the privacy credential cryptography uses an AnonCreds v2 profile.”

Unsafe wording:

“ZKP proves the two credentials belong to the same biological person.”

“DID resolution proves the issuer is trustworthy.”

“The system is fully anonymous.”

“The system is fully W3C BBS compliant.”

“The credential can never be shared.”

“Revocation is checked” when the core outputs NOT_CHECKED.

“The project invents BBS/ZKP selective disclosure.”


## 111. Definition of Done

The project is considered technically complete when all of the following are true:

Iteration-4 PoC has passed on the project machine and its exact evidence is archived.

Both issuers bootstrap once and persist state.

DID documents and signed issuer definitions resolve and authenticate.

Wallet creates and safely stores one link secret.

Wallet receives both credentials through blind issuance.

Wallet stores credentials encrypted at rest.

Verifier creates and signs VerificationRequestV1.

Wallet validates verifier DID/request signature and displays consent.

Wallet produces the complete compound proof locally.

Verifier independently reconstructs the presentation schema from trusted data.

Valid proof succeeds.

Mandatory negative tests pass.

Replay and concurrent replay are rejected.

Structured result cleanly separates cryptographic validity, trust, time, revocation status, policy, and overall decision.

Full-disclosure and independent-proof baselines run.

Final benchmark dataset is reproducible.

Threat-model and privacy claims match measured/implemented behavior.

Documentation contains no claim of full revocation or W3C BBS conformance unless actually implemented and tested.


## 112. Frozen Decision Register

Structured summary

Credential crypto: AnonCreds v2 BBS

Backend revision: 691297a7...544c9

Crypto integration: isolated crypto-adapter

Credential profiles: EducationCredentialV1 + EmploymentIncomeCredentialV1

Hidden holder binding: one wallet-generated blind ScalarClaim

Cross-credential relation: EqualityStatement at claim index 1

Education predicate: 6 <= isced_level <= 8

Income predicate: annual_income_inr >= threshold

Validity: hidden epoch-day range proofs

Arbitrary degree set membership: removed from core

Request canonicalization: RFC 8785 JCS

Request digest: SHA-256 with domain separation

Presentation schema ID: derived from request digest

Presentation nonce: 32 random bytes

Statement IDs: fixed deterministic protocol constants

Commitment generators: deterministic domain-separated hash-to-group generators

Issuer identity: DID

Main DID method: did:web

Test DID method: did:key

Issuer-definition DID purpose: assertionMethod

Verifier-request DID purpose: authentication

DID -> credx bridge: IssuerCredentialDefinitionV1

Trusted issuer representation: contextual local trust registry by definition digest

Backend public snapshot: frozen initial IssuerPublic from bootstrap

Dynamic revocation state: separate RevocationStateV1

Core revocation result: NOT_CHECKED

Revocation proof: stretch goal

Holder proof location: local wallet only

Holder app: Tauri 2 + React/TypeScript

Wallet DB: SQLite

Wallet KDF: Argon2id, 64 MiB / t=3 / p=4 / 16-byte salt / 32-byte output

Wallet AEAD: XChaCha20-Poly1305

Services: Rust + Axum

Request/definition signature: Ed25519

ZK wire representation: Serde BARE

Blockchain: none in critical path

Full OpenID4VP: future extension

W3C VC positioning: VCDM 2.0-aligned semantics, not full Data Integrity conformance

Human/biometric binding: out of scope

Issuer hiding: out of scope

Network anonymity: out of scope

Supported CPU target: 64-bit


## 113. Primary Source Basis Used for the Freeze

The architecture was checked against the project’s literature collection and current primary specifications/implementations, including:

- W3C Verifiable Credentials Data Model 2.0

- W3C DID Core 1.0 and current DID 1.1 work

- did:web and did:key method specifications

- OpenID for Verifiable Presentations 1.0

- RFC 8785 JSON Canonicalization Scheme

- RFC 9106 Argon2 recommendations

- W3C Data Integrity BBS Cryptosuites current draft

- current IRTF BBS signature draft

- pinned AnonCreds v2 source code, tests, CI, and open design issues

the 21 research papers collected for the final-year project, particularly work on selective disclosure, BBS-based credentials, multi-credential subject binding, legacy-signature proofs, revocation, SSI trust, and credential/human binding.


## 114. Evaluation ladder

The benchmark is designed as a ladder rather than a single final number.

Benchmark scenarios from full disclosure to the final compound presentation.

This lets us isolate the cost added by privacy and by each semantic guarantee. For example, comparing B4 and B5 isolates the cost of cross-credential equality, while comparing B3 and B5 compares two independent private proofs with one compound proof.


## 115. How to interpret the validated millisecond baseline

Iteration 4 now provides a real machine-specific baseline: about 1.02 seconds median to generate the compound proof and 99.6 milliseconds median to verify it on the recorded i7-13620H Arch Linux machine. These values describe the frozen PoC relation and must not be generalized to all devices, deployments, or future dependency revisions.

The production evaluation will still report full environment details, distribution statistics, end-to-end overhead, memory, DID resolution, wallet KDF time, and comparison baselines. A different result in production is valid research evidence if the build profile, code revision, dependency snapshot, relation, and environment are recorded and the difference is explained.


## 116. The exact negative-test story

A final-year project becomes much more defensible when the team can show not only “success” but controlled failures.

The mandatory negative suite includes:

- income below threshold

- ISCED level below 6

- different link secrets in the two credentials

- not-yet-valid or expired education credential

- not-yet-valid or expired employment credential

- wrong nonce

- changed verifier DID/audience

- changed income threshold

- changed education bound

- changed accepted issuer definition

- expired request

- second use of the same consumed request

- concurrent duplicate submissions

- cryptographically valid credential from untrusted issuer

- wrong DID key relationship

- issuer-definition signature mismatch

- issuer-definition digest mismatch

- tampered blind issuance

- modified proof bytes

- truncated/random presentation bytes

- wrong wallet password

- modified encrypted wallet record

repeated fresh presentations should both verify but have different serialized proof bytes.

The panel should be able to select several of these cases live or see deterministic captured results.


## 117. Component Architecture


```mermaid
flowchart TB
    subgraph University[University Issuer]
        UAPI[Axum API]:::control
        UCORE[Issuer Core]:::control
        USTATE[(Encrypted Persistent Issuer State)]:::data
        UDEF[IssuerCredentialDefinitionV1]:::identity
        UAPI --> UCORE
        USTATE <--> UCORE
        UCORE --> UDEF
    end

    subgraph Employer[Employer Issuer]
        EAPI[Axum API]:::control
        ECORE[Issuer Core]:::control
        ESTATE[(Encrypted Persistent Issuer State)]:::data
        EDEF[IssuerCredentialDefinitionV1]:::identity
        EAPI --> ECORE
        ESTATE <--> ECORE
        ECORE --> EDEF
    end

    subgraph Wallet[Holder Desktop Wallet]
        UI[React / TypeScript UI]:::actor
        TAURI[Tauri Commands]:::control
        WC[wallet-core]:::control
        CRYPTO[crypto-adapter]:::proof
        VAULT[(SQLite + encrypted payloads)]:::data
        WRES[did-resolver]:::identity
        UI --> TAURI --> WC
        WC --> CRYPTO
        WC --> VAULT
        WC --> WRES
    end

    subgraph Verifier[Verifier Service]
        VAPI[Axum API]:::control
        VC[verifier-core]:::control
        DB[(Request DB)]:::data
        TRUST[trust-policy]:::trust
        VRES[did-resolver]:::identity
        VCRYPTO[crypto-adapter]:::proof
        VAPI --> VC
        VC --> DB
        VC --> TRUST
        VC --> VRES
        VC --> VCRYPTO
    end

    UAPI -->|blind issuance| WC
    EAPI -->|blind issuance| WC
    VAPI -->|signed request| WC
    WC -->|compound presentation| VAPI

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef data fill:#fff7e8,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef identity fill:#eef7fb,stroke:#69a8b8,color:#174b59,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
```


```text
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
```


```text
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
```


```text
subgraph WalletApp[Holder Desktop Wallet]
UI[React/TypeScript UI]
TCMD[Tauri Commands]
WC[Wallet Core]
CRYPTO[Crypto Adapter]
VAULT[Encrypted Vault]
DRESW[DID Resolver]
UI --> TCMD --> WC
WC --> CRYPTO
```


```text
WC --> VAULT
WC --> DRESW
end
```


```text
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
```


```text
UAPI --> WalletApp
EAPI --> WalletApp
VerifierProc --> WalletApp
WalletApp --> VerifierProc
```


## 118. Rust Workspace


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
```


```text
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


## 119. Dependency Rules


```mermaid
flowchart LR
    DM[domain-model]:::base
    P[protocol]:::base
    CA[crypto-adapter]:::proof
    CP[credential-profiles]:::base
    DR[did-resolver]:::identity
    ID[issuer-definition]:::identity
    TP[trust-policy]:::trust
    WC[wallet-core]:::control
    VC[verifier-core]:::control
    APPS[apps]:::actor

    P --> DM
    CA --> DM
    CA --> CP
    CA --> P
    CP --> DM
    DR --> DM
    ID --> DM
    ID --> P
    ID --> DR
    TP --> DM
    WC --> DM
    WC --> P
    WC --> CA
    WC --> CP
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

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef identity fill:#eef7fb,stroke:#69a8b8,color:#174b59,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef base fill:#f5f5f5,stroke:#999999,color:#333333,stroke-width:1px;
```

The dependency graph is intentionally one-directional.


```text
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
```


```text
P --> DM
CP --> DM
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

- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`

- `domain-model` remains backend-independent and domain objects never depend on Tauri/Axum

- `credential-profiles` owns profile identifiers, versions, claim counts/indexes, and backend-independent validation; it does not depend on the crypto backend

- `protocol` owns application canonicalization, JCS integer validation, digest/domain constants, schema-ID construction, route/wire constants, and presentation limits

- HTTP request DTOs are converted to domain types at service edges

- SQLite types never leak into domain interfaces

- DID resolver does not make trust decisions

- trust policy never verifies BBS proofs

UI never receives secret-bearing backend types.


## 120. Iteration-4 Evidence Freeze and Production Handoff

Iteration 4 is complete. The frozen evidence set contains the exact PoC source, manifest, `rust-toolchain.toml`, release output, reproducibility hashes, and validated `Cargo.lock`. Do not edit that evidence copy while extracting behavior into production crates.

The validated dependency and representation rules are:

- credx 0.2.1 at revision 691297a7f9ffcc1f51a5d30741086402d64544c9
- Cargo.lock SHA-256 22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9
- presentations use Serde BARE
- issuer public and secret state use the validated Serde JSON representation
- secret-state JSON is versioned and encrypted at rest
- issuer/verifier Ed25519 keys and independent 32-byte service master secrets use explicit non-overwriting bootstrap and fail-closed load lifecycles
- blind issuance uses `Issuer::blind_sign_credential()` without a direct `BlindCredentialRequest::verify()` call
- `crypto_adapter::decode_presentation_bounded()` is the sole untrusted presentation decode path and is size-bounded, panic-contained, structurally validated, and stably mapped to project errors

Production work begins with Milestone 1. The PoC remains a reproducible reference and regression oracle, not the production module.


## 121. Wallet Vault Build Plan


### Step 1 - vault creation

- user selects password

- generate 16-byte KDF salt

- derive 32-byte key using Argon2id 64 MiB/t=3/p=4

- generate encrypted key-check record

initialize SQLite schema.


### Step 2 - encrypted record layer

Every encrypted record:


```text
record_id: random UUID
record_type: enum
record_version: integer
nonce: 24 random bytes
ciphertext: XChaCha20-Poly1305 output
AAD: record_type || record_id || record_version
```


### Step 3 - stored objects

Encrypted:

- holder link secret

- education credential

- employment credential

private wallet settings if sensitive.

Public/cacheable:

- DID docs

- issuer definitions

policy templates.


### Step 4 - UI boundary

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

Do not expose a generic read_vault_record command to frontend code.


## 122. Verifier Database Build Plan

Tables:


```text
CREATE TABLE verification_requests (
request_id TEXT PRIMARY KEY,
canonical_request_json BLOB NOT NULL,
request_digest BLOB NOT NULL,
status TEXT NOT NULL,
created_at INTEGER NOT NULL,
expires_at INTEGER NOT NULL,
consumed_at INTEGER
);
```


```text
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
```


```text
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


## 123. Issuer Data Fixtures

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


## 124. Main Demo Story

The demo should be understandable in a few minutes.

Open holder wallet.

Show no credentials initially.

Obtain university credential through blind issuance.

Obtain employer credential through blind issuance.

Show only safe credential summaries in wallet.

Verifier creates request: Bachelor’s-equivalent or above, income at least INR 800,000/year, both current, same hidden holder.

Wallet resolves and authenticates verifier request.

Consent screen explicitly says what will and will not be revealed.

Holder approves.

Local proof-generation timing is shown.

Verifier receives one presentation, not two credentials.

Verifier shows structured result.

Show hidden-value panel confirming verifier does not receive exact income/link secret/raw credential.

Replay the same accepted proof and show rejection.

Change the requested threshold and show old proof fails.

Optional: disclose degree_name to demonstrate selective disclosure separately from predicate proof.


## 125. Required Negative-Demo Cases

Keep a deterministic demo mode for at least these failures:

- low income

- ISCED level 5

- mismatched link secrets

- expired education credential

- untrusted university definition

- replayed proof

changed audience or threshold.

The UI should display high-level reason codes rather than raw cryptographic exceptions.


## 126. Testing Pyramid


### Unit tests

- JCS/digest deterministic vectors

- epoch-day conversion

- fixed claim indexes

- generator-domain strings

- DID JWK parsing

- trust-policy matching

- vault AEAD failure cases

request state transitions.


### Crypto adapter tests

- archived Iteration-4 matrix remains green

- issuer public JSON round-trip

- encrypted, versioned JSON issuer-state round-trip

- independent presentation-schema reconstruction

- serialization tampering

- malformed, truncated, random range-proof, and oversized input rejects without uncaught panic or process termination

- a valid presentation verifies after every hostile decoding attempt.


### Integration tests

- university issuance -> wallet

- employer issuance -> wallet

- wallet -> verifier proof

- DID resolver + definition authentication

- trust rejection

replay.


### Adversarial tests

- every request-field mutation

- malformed DID document

- wrong DID relationship

- fake definition signed by wrong key

- altered vault ciphertext

- concurrent duplicate submissions

- length-limit bypass attempts and malformed-proof panic containment.


## 127. Benchmark Architecture

Benchmarks are separate from interactive UI.


```text
flowchart LR
FIX[Deterministic fixtures]
BM[Benchmark Runner]
CR[Crypto Adapter]
E2E[In-process E2E Harness]
```


```text
OUT[CSV/JSON Results]
```


```text
FIX --> BM
BM --> CR
BM --> E2E
CR --> OUT
E2E --> OUT
```

The benchmark runner writes machine-readable results first. Plots/tables are generated later from stored raw data so benchmark execution is never coupled to presentation/report formatting.


## 128. Benchmark Scenarios


### B0 - full disclosure

Transfer full credential payloads and validate signatures/policy directly.


### B1 - education proof only

One signature proof + ISCED + education validity.


### B2 - employment proof only

One signature proof + income + employment validity.


### B3 - two independent proofs

B1 + B2 separately.


### B4 - compound without equality

Two credentials and all ranges in one presentation, no link equality.


### B5 - final compound

Two credentials + equality + all ranges.


### B6 - final compound + optional disclosed degree

Measure selective-disclosure delta.


### B7 - stretch revocation

Final compound + non-revocation proof if implemented.

This progression isolates the cost of each feature.


## 129. Metrics File Format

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


## 130. Privacy Disclosure Matrix

Create a report table like:

Structured summary

University issuer - Full disclosure: visible; Final compound proof: visible

Employer issuer - Full disclosure: visible; Final compound proof: visible

Exact degree - Full disclosure: visible; Final compound proof: hidden by default

Education threshold result - Full disclosure: derivable; Final compound proof: visible result

Field of study - Full disclosure: visible; Final compound proof: hidden

Exact income - Full disclosure: visible; Final compound proof: hidden

Income threshold result - Full disclosure: derivable; Final compound proof: visible result

Link secret - Full disclosure: potentially exposed if naïvely transferred; Final compound proof: hidden

Employment start - Full disclosure: visible; Final compound proof: hidden

Validity dates - Full disclosure: visible; Final compound proof: hidden values; validity proven

Revocation ID - Full disclosure: visible in raw credential; Final compound proof: hidden

Raw credentials - Full disclosure: transferred; Final compound proof: not transferred


## 131. Security Review Checklist Before Final Demo

No holder secret in logs. ☐

No exact income in verifier logs. ☐

No raw credentials sent in proof flow. ☐

Issuer::new absent from normal server startup path. ☐

Frozen public definition is not replaced after issuance. ☐

Verifier uses trusted definition, not holder-supplied parameters. ☐

All presentation statement IDs deterministic. ☐

All range generators deterministic. ☐

32-byte nonce generated with CSPRNG. ☐

Request digest recomputed from stored request. ☐

Audience included in request digest. ☐

Verification day included in request digest. ☐

Trust status checked separately from crypto result. ☐

Request consume is atomic. ☐

revocation_status says NOT_CHECKED unless implemented. ☐

Wallet is locked before screenshots/recording unrelated to demo. ☐

DID resolver rejects unexpected relationship/key usage. ☐

Dependency lockfiles committed. ☐


## 132. Implementation Milestones


### Milestone 0 - Iteration-4 crypto validation

Status: COMPLETE - PASSED on 2026-08-19.

Archived deliverable: exact PoC source, output, environment capture, hashes, and lockfile.

Acceptance:

- all PoC checks pass

- proof size/timings recorded

no fundamental backend blocker.


### Milestone 1 - Domain + protocol foundation

Build:

- workspace

- domain model

- credential profile constants

- request model

- JCS/digest

- statement compiler extracted from PoC

test vectors.

Acceptance:

deterministic schema reconstruction test passes across two independently created objects/processes.


### Milestone 2 - Issuer definition + DID identity

Build:

- Ed25519 key handling

- DID JWK model

- did:web resolver

- signed issuer definitions

- definition digest

trust registry.

Acceptance:

- valid definition accepted

wrong DID/key/relationship/digest rejected.


### Milestone 3 - University and employer issuance services

Build:

- one-time bootstrap

- state persistence

- synthetic subject DB

- issuance sessions

blind issuance endpoints.

Acceptance:

- wallet-side CLI test obtains both valid credentials

holder cannot select authoritative income/degree values.


### Milestone 4 - Encrypted wallet core

Build:

- SQLite

- Argon2id vault

- XChaCha record encryption

- link-secret management

credential store.

Acceptance:

- wrong password fails

- tampered record fails

- restart persistence works

no plaintext credentials in SQLite inspection.


### Milestone 5 - Verifier core

Build:

- request creation

- request signing

- SQLite state

- verification pipeline

- atomic consume

structured result.

Acceptance:

- headless end-to-end valid flow passes

replay and mutated-request tests pass.


### Milestone 6 - Tauri holder UI

Build:

- vault create/unlock

- credential summaries

- issuance screens

- verifier request inspection

- consent

proof generation status/result.

Acceptance:

- frontend has no direct access to raw secret key material

complete human demo works without command-line intervention except starting services.


### Milestone 7 - Adversarial suite

Build all mandatory negative cases and concurrency replay test.

Acceptance:

- entire security test matrix green

reason codes correct.


### Milestone 8 - Benchmark + baselines

Build automated scenarios B0-B6 and optional B7.

Acceptance:

- machine-readable raw results

- reproducible environment manifest

no benchmark target invented before measurement.


### Milestone 9 - Revocation stretch

Only start when all core gates are green.

Acceptance if implemented:

- active credential non-revocation succeeds

- revoked credential fails

- authenticated dynamic revocation state

overhead benchmarked separately.


### Milestone 10 - Final documentation/paper/demo

Update:

- technical spec implementation-status appendix

- architecture diagrams

- evaluation tables

- threat model

- literature comparison

- project contribution

demo script.


## 133. Suggested Build Order Inside Each Milestone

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


## 134. Architecture Decision Records

Create docs/adr/ and record any future change that touches:

- credential claim ordering

- cryptographic backend revision

- domain-separation strings

- request digest fields

- statement IDs

- trust semantics

- DID method

- revocation behavior

- wallet KDF parameters

proof serialization.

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


## 135. Deployment Topology for Final Demo


```text
flowchart LR
subgraph Laptop[Demo Machine]
W[Holder Wallet]
U[University Issuer :8101]
E[Employer Issuer :8102]
V[Verifier :8200]
end
```


```text
HTTPS[HTTPS DID/Definition Hosting]
```


```text
W <-->|HTTP/HTTPS demo APIs| U
W <-->|HTTP/HTTPS demo APIs| E
W <-->|HTTP/HTTPS verification| V
```


```text
U -. publish .-> HTTPS
E -. publish .-> HTTPS
V -. publish .-> HTTPS
```


```text
W -->|resolve verifier DID| HTTPS
V -->|resolve issuer DIDs| HTTPS
```

For local development, fixture resolution may replace external HTTPS. The final standards-oriented demo should resolve at least one real did:web over HTTPS if practical.


## 136. Demo Resilience Plan

Because final presentations should not depend entirely on network availability:

- cache authenticated DID docs/definitions with displayed cache age

- keep a deterministic offline fixture mode clearly marked as demo/test mode

- record benchmark results before presentation day

- preserve a successful proof trace without secret data

- retain negative-test output

never silently fall back from a failed live DID trust check to fixture trust in production/demo-normal mode.


## 137. Panel-Question Architecture Answers


### “Why not blockchain?”

The verification problem is solved by signed credentials, DIDs, explicit trust, and local ZK presentations. Putting proof generation or verification on-chain would add public metadata, cost, and complexity without being required for the research objective.


### “Is DID enough to trust a university?”

No. DID resolution authenticates key control. The verifier’s contextual trust registry separately decides which credential-definition digest is accepted for an education profile.


### “How do you know both credentials are for the same person?”

Each supported issuer authenticates the holder during issuance and blindly signs the same wallet-generated hidden link secret. The compound presentation proves equality of that hidden secret across the two authentic

credentials. The system calls this same-subject binding under the trusted-issuance assumption; it does not claim biometric human binding.


### “Why use AnonCreds if it already solves ZKP?”

AnonCreds provides cryptographic building blocks. The project defines the DID-authenticated credential-definition layer, contextual trust model, concrete profiles, request-to-statement compiler, verifier/session binding, replay lifecycle, encrypted wallet, structured decision semantics, threat model, adversarial suite, and comparative evaluation. The upstream project still tracks higher-level W3C mapping and presentation-request format as open work.


### “What is actually new?”

The contribution is the bounded system architecture and its evaluated combination of multi-issuer trust, hidden holder binding, compound predicates, deterministic session binding, and privacy-preserving end-to-end verification, not a new signature equation.


## 138. Freeze Rules

The architecture is frozen after the successful Iteration-4 result unless one of these occurs:

- a regression shows that the exact archived compound PoC no longer works under the pinned dependency snapshot

- a security test demonstrates that the request context is not cryptographically bound as specified

- the backend serialization cannot safely round-trip the required public/credential objects

a new requirement is imposed by the academic supervisor that changes the research problem.

Normal implementation inconvenience is not a reason to redesign the architecture.


## 139. Immediate Next Actions

Begin Production Milestone 1 by creating the final Cargo workspace and the initial `domain-model`, `credential-profiles`, and `crypto-adapter` crates.

Keep the Iteration-4 PoC, output, hashes, and validated lockfile unchanged as evidence; reproduce them with `--locked`.

Encode the frozen claim indexes, statement IDs, and generator-domain strings as named constants.

Extract the validated statement construction, presentation Serde BARE transport, JSON issuer-state persistence, and blind-signing path into the adapter instead of rewriting them from memory.

Build the bounded panic-safe presentation-decoding boundary before any verifier HTTP endpoint accepts presentation bytes.

Use focused RED/GREEN slices for new production behavior. Iteration 4 is no longer a pending gate.


# Part X - Panel and Judge Preparation


## 140. The single most important answer: “What exactly is new?”

Do not answer “we invented ZKP selective disclosure.” That is false.

A strong answer is:

We are not proposing a new cryptographic primitive. Our contribution is the architecture and experimental evaluation of a bounded DID-integrated verification framework above an anonymous-credential toolkit. We define DID-authenticated issuer credential definitions, contextual issuer trust, privacy-minimal education and employment profiles, blind cross-credential holder binding, one compound proof of two authentic credentials plus hidden ranges and equality, exact signed-request/session binding, replay state, an encrypted local wallet, structured verification semantics, and adversarial/comparative evaluation.

Then add:

Existing papers or toolkits cover many of these elements individually. Our research question is whether they can be integrated correctly and measured together in a realistic student-accessible implementation.


## 141. “Isn’t this already built by AnonCreds?”

Answer in two layers.

First: yes, AnonCreds v2 gives us the cryptographic primitives. We should say that clearly because hiding a dependency weakens credibility.

Second: no, the toolkit is not our complete application architecture. Point to the project-specific DID-authenticated credential definition, trust registry, exact profiles, request compiler, verifier-authenticated request, request digest, replay lifecycle, wallet encryption/consent, structured result, benchmark baselines, and security tests.

The strongest evidence is that the AnonCreds v2 project itself describes higher-level standardized VCDM models, APIs, and interactions as ongoing work above the toolkit.


## 142. “Why do you need DID? Can’t you just store a public key?”

For a tiny local demo, a pinned public key could verify a signature. DID gives a standards-aligned identifier and key-discovery/control layer that can represent verification methods and key purposes. It also lets the same architecture move from fixed fixtures to network-resolved issuer/verifier identities.

But DID is deliberately not treated as trust. The local trust registry answers whether that DID-controlled credential definition is acceptable for the requested profile.


## 143. “If DID doesn’t give trust, what does?”

Our verifier has contextual trust configuration. For example:

Example University definition digest X is trusted for EducationCredentialV1 version 1 during this validity interval.

The DID signature authenticates who published the definition. The trust registry says the relying party accepts it. This is similar to the general separation between cryptographic identity and application authorization.


## 144. “How can two independent issuers use the same secret if they don’t know it?”

The wallet creates the secret. Each issuer uses the blind-signing protocol to incorporate the secret without learning its plaintext. Both issuance sessions receive commitments to the same wallet secret. Later the holder proves equality of the two signed hidden claims.


## 145. “Does that prove they are the same human?”

No. It proves the same hidden wallet secret is bound into both authentic credentials. Under our trusted-issuance assumption, each issuer authenticated the subject and issued to that subject’s wallet session, so this provides same-subject binding for our supported profiles. Preventing deliberate wallet sharing needs hardware/biometric or stronger identity-proofing assumptions and is out of scope.


## 146. “Why not use Aadhaar or PAN as the common hidden identifier?”

A stable government identifier would create unnecessary sensitivity and dependence on real identity data. It can also become a correlation handle if mishandled. Our goal is to test the cryptographic relationship with synthetic credentials, so a wallet-generated random secret is cleaner and avoids collecting real government identifiers.


## 147. “Why ISCED? Why not just prove B.Tech/M.Tech is in a set?”

We originally considered arbitrary hidden set membership. Source/API study showed that the available set-membership construction is a separate credential/registry mechanism rather than a simple arbitrary-set predicate over our hidden BBS claim. For the core, ISCED gives a recognized numerical education level and

maps directly to supported hidden range proofs. Exact degree name remains available for optional selective disclosure.


## 148. “Why range 6 to 8 instead of only >= 6?”

ISCED tertiary attainment levels relevant to this main policy are bounded. Explicitly constraining the accepted encoded domain also avoids accidentally accepting an unsupported or malformed numeric level above the defined range. The exact profile validators should enforce the allowed value domain as well.


## 149. “Why is the verifier allowed to see issuer identities?”

The verifier needs to apply contextual trust, so the bounded core reveals issuer definitions. Issuer-hiding anonymous credentials are a separate research direction. We document issuer identity and issuer combinations as residual linkability metadata rather than pretending they are hidden.


## 150. “Why no blockchain?”

Nothing in our core proof requires a blockchain. Credential authenticity comes from signatures, key control from DID resolution, institutional acceptance from a trust policy, and freshness from signed requests/nonces/state. Putting proof verification or holder activity on-chain would add public metadata, latency, cost, and deployment complexity without answering the main research question.


## 151. “Then why call it decentralized identity?”

The architecture does not depend on one centralized identity provider that stores all holder credentials and answers every verification request. Issuers independently issue credentials; the holder stores them locally; identifiers and verification methods use DID architecture; the verifier applies its own trust context. “Decentralized” does not mean “no servers exist” or “everything is blockchain.”


## 152. “Why do you sign the verifier request?”

The wallet should know who is asking before it approves a sensitive predicate. A network attacker should not be able to change the verifier identity, audience, threshold, or policy while preserving a valid request. The DID-authenticated Ed25519 signature protects request origin and integrity before proof generation.


## 153. “Why both a request digest and nonce?”

They solve different problems. The digest binds meaning: verifier, audience, policy, thresholds, accepted definitions, dates, version, and other request fields. The nonce binds freshness: this is a unique transaction. Keeping them separate is easier to reason about and matches the backend’s ability to include both schema data and nonce in the transcript.


## 154. “Why canonical JSON?”

Signatures and hashes operate on bytes. JSON permits different property ordering and whitespace. RFC 8785 JCS produces a deterministic representation so wallet and verifier hash the same semantic request consistently.


## 155. “What if the user changes the threshold in their wallet before proving?”

The verifier stores the authoritative request. The wallet can only generate a proof for the schema compiled from the signed request. At verification, the server independently reconstructs the schema from its stored request. A threshold mutation changes the digest and/or range statement, so the old proof does not satisfy the reconstructed statement.


## 156. “How does replay protection work exactly?”

The request starts as ISSUED. It has an expiry and fresh nonce. After all checks and cryptographic verification pass, the verifier atomically updates ISSUED -> CONSUMED. A second submission cannot

perform that transition. The state operation occurs after proof verification so an attacker cannot consume a valid request just by sending garbage.


## 157. “Is your credential a fully W3C BBS Verifiable Credential?”

No. The application follows W3C VC role/data-model concepts and uses W3C DID identifiers, but the privacy credential representation comes from the AnonCreds v2 BBS toolkit through a project-specific adapter. We do not claim byte-level W3C BBS Data Integrity conformance.


## 158. “Why not full OpenID4VP?”

OpenID4VP is valuable for interoperable presentation transport. Our research focus is the compound proof, trust, wallet, and session-security architecture. We align the request with nonce/audience security principles and leave a full OpenID4VP transport adapter as future work so protocol breadth does not displace proof correctness.


## 159. “How is the wallet protected?”

The wallet stores encrypted records locally in SQLite. A password-derived key uses Argon2id with the chosen memory-hard parameters, and records use XChaCha20-Poly1305 authenticated encryption with unique nonces. This protects a copied storage file, but not a fully compromised device while the wallet is unlocked.


## 160. “Why not store everything in the browser?”

The final holder app uses Tauri so secret-bearing cryptographic and storage operations remain in Rust. The JavaScript/React layer receives only the UI-safe information it needs. This reduces accidental exposure of secrets to frontend code and gives better control over native crypto dependencies and memory than a pure web prototype.


## 161. “What happens if the wallet secret is lost?”

The existing credentials remain cryptographically bound to that secret, so the holder cannot recreate the same compound binding without recovery. Production identity wallets require sophisticated backup/recovery. We document it as out of scope rather than adding an insecure backup just for the demo.


## 162. “Can the issuer track every presentation?”

In the core proof flow, the wallet does not contact the issuer to generate the proof. That avoids a direct online issuer-observes-every-use channel. However, issuer identity remains visible to the verifier, and our core revocation status is not checked. A future private revocation design must preserve this privacy property carefully.


## 163. “What exactly will your benchmark prove?”

It will not prove universal scalability. It will measure our implementation on declared hardware. The benchmark isolates full disclosure, single-credential proofs, independent proofs, compound proof without equality, final compound proof, optional selective disclosure, and possibly revocation. We measure proving time, verification time, wire size, peak memory, resolution overhead, end-to-end time, and disclosure.


## 164. “What result would make the project fail?”

A slower-than-expected proof is not automatically a failure if we can measure and explain it. A more serious failure would be inability to construct the exact compound relation correctly, inability for wallet/verifier to independently reconstruct compatible schemas, unsafe serialization, broken replay/context binding, or a negative test that incorrectly verifies.


## 165. “Why are there so many negative tests?”

Because security claims are easiest to challenge at boundaries. A demo that only shows one success path proves little. Mutating every public policy field, using wrong issuers, wrong secrets, expired credentials, and

replayed requests demonstrates that the implementation enforces the formal relation and surrounding protocol assumptions.


## 166. Judge-safe one-paragraph novelty statement

This project does not introduce a new signature or zero-knowledge proof scheme. It designs and evaluates a bounded DID-integrated verification framework that turns privacy-credential primitives into an end-to-end multi-issuer verification protocol. The framework authenticates project-specific AnonCreds issuer definitions through DIDs, applies contextual trust separately, blind-binds two independently issued credentials to one hidden wallet secret, proves education, income, and validity predicates in one compound presentation, binds that presentation to a signed verifier request and fresh nonce, prevents replay with atomic request state, stores credentials locally under authenticated encryption, and evaluates both security failures and performance against full-disclosure and simpler private-proof baselines.


## 167. Statements the team should never say

Never say:

“Our ZKP proves the two documents belong to the same biological person.”

“A DID proves the university is trusted.”

“Zero knowledge means the verifier learns nothing.”

“The system is fully anonymous.”

“We invented selective disclosure.”

“We invented BBS.”

“AnonCreds is our own ZKP algorithm.”

“The project is fully W3C BBS compliant.”

“Revocation is checked” if the output is NOT_CHECKED.

“Blockchain makes the credential true.”

“Any signed PDF can be safely supported.”

“The wallet cannot ever be shared.”

“The proof cannot be linked in any way.”

Replace absolute claims with the exact property and its assumptions.


# Part XI - Quick Reference Appendices


## 168. Final architecture at a glance

Module/dependency view. Only the crypto adapter imports the selected AnonCreds backend.

Core crypto: AnonCreds v2 credx 0.2.1, BBS backend, validated revision 691297a7f9ffcc1f51a5d30741086402d64544c9, bulletproofs-bls 4.0.0, and archived Cargo.lock.

Identity: did:web main demonstration, did:key deterministic tests.

Issuer bridge: signed IssuerCredentialDefinitionV1, authenticated by DID assertionMethod, trusted by local definition digest.

Verifier request: signed VerificationRequestV1, DID authentication key, RFC 8785 JCS + SHA-256 digest, independent 32-byte nonce.

Holder binding: one wallet-generated blind ScalarClaim, equality proof across both credentials.

Predicates: ISCED 6..8; income >= request threshold; four validity inequalities.

Wallet: Tauri 2 + React/TypeScript UI, Rust core, SQLite, Argon2id, XChaCha20-Poly1305.

Verifier: Rust/Axum, request state in SQLite, atomic consume, structured decision.

Revocation: hidden ID retained, mandatory core result NOT_CHECKED, privacy-preserving non-revocation stretch.

Blockchain: none in critical path.


## 169. Exact core credential profiles


### EducationCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Main-mode visibility: hidden; Purpose: future status/revocation path

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Main-mode visibility: blind + hidden; Purpose: cross-credential holder binding

2 - Claim: isced_level; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: education eligibility

3 - Claim: degree_name; Backend type: HashedClaim; Main-mode visibility: hidden by default; Purpose: optional selective disclosure

4 - Claim: field_of_study; Backend type: HashedClaim; Main-mode visibility: hidden; Purpose: credential semantics

5 - Claim: graduation_day; Backend type: NumberClaim; Main-mode visibility: hidden; Purpose: credential semantics

6 - Claim: valid_from_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof

7 - Claim: valid_until_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof


### EmploymentIncomeCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Main-mode visibility: hidden; Purpose: future status/revocation path

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Main-mode visibility: blind + hidden; Purpose: cross-credential holder binding

2 - Claim: annual_income_inr; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: threshold proof

3 - Claim: employment_start_day; Backend type: NumberClaim; Main-mode visibility: hidden; Purpose: credential semantics

4 - Claim: valid_from_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof

5 - Claim: valid_until_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof


## 170. Fixed statement identifiers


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


## 171. Main proof relation to memorize


```text
ValidBBS(pk_U,C_U)
AND ValidBBS(pk_E,C_E)
AND s_U=s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom_U <= D <= validUntil_U
AND validFrom_E <= D <= validUntil_E.
```

Plus the presentation transcript is bound to the complete request digest and an independent random nonce.


## 172. Glossary

Structured summary

DID: Identifier that resolves to cryptographic control metadata; not itself proof of institutional trust

DID document: Document containing verification methods and relationships such as assertionMethod or authentication

Credential: Issuer-signed structured claims held by the wallet

Holder: Wallet/user possessing credentials and generating presentations

Subject: Entity the credential claims describe

Verifier: Party requesting and checking a presentation

Relying party: Application using the verifier’s structured result

BBS: Privacy-oriented multi-message signature family used through the selected backend

Blind signing: Issuer signs a credential containing a holder-chosen hidden claim without learning its plaintext

Link secret: Wallet-generated random scalar hidden in both credentials

Equality proof: Proof that hidden signed values in two credentials are equal

Commitment: Hiding, binding mathematical representation of a value used in linked predicates

Range proof: Proof that a hidden numeric claim lies above/below bounds

Selective disclosure: Deliberately revealing a chosen signed claim while other claims remain hidden

Request digest: Domain-separated SHA-256 of canonical VerificationRequestV1

Nonce: Fresh 32-byte random transaction challenge

Contextual trust: Local policy saying which authenticated issuer definition is accepted for which credential profile

Revocation: Early invalidation/status of an issued credential; not checked in mandatory core

Unlinkability: Difficulty of correlating presentations through cryptographic output; does not imply network anonymity


## 173. Old working specification vs final design crosswalk

Structured summary

General-purpose SNARK as likely core - Final decision: AnonCreds v2 BBS composite proof; Why changed: exact relation supported with smaller implementation surface

Arbitrary hidden degree-category membership - Final decision: ISCED numeric range 6..8; Why changed: membership backend semantics require separate membership credential/registry

“same person” proof - Final decision: hidden holder equality under trusted issuance; Why changed: equality of a cryptographic secret is not biometric identity

DID directly gives BBS key/trust - Final decision: signed IssuerCredentialDefinitionV1 + separate trust registry; Why changed: toolkit public material is project/backend-specific and trust is contextual

Request binding described abstractly - Final decision: JCS request digest + signed envelope + independent 32-byte nonce; Why changed: explicit semantic integrity and freshness

Random statement construction acceptable - Final decision: fixed IDs + deterministic generators; Why changed: wallet/verifier must reconstruct identical transcript

Credential issuer public state treated as ordinary static key - Final decision: frozen bootstrap snapshot + separate dynamic revocation state; Why changed: current backend public object includes revocation-related state

Full revocation could be core - Final decision: expiry core; revocation NOT_CHECKED; private revocation stretch; Why changed: protect core scope and avoid false status/privacy claims

“W3C DID/VC standards throughout” - Final decision: DID Core + VCDM-aligned semantics + project-specific AnonCreds crypto adapter; Why changed: avoid false BBS/Data Integrity conformance claim

Potential arbitrary signed PDF support - Final decision: explicit structured synthetic credentials only; Why changed: parsing/OCR/legacy signatures are separate research problems


## 174. Standards and implementation status notes as of the handbook date

W3C DID Core v1.0 is the stable Recommendation baseline. DID v1.1 has newer work, but the project does not need to chase every draft change to demonstrate the architecture.

W3C Verifiable Credentials Data Model v2.0 is the role/data-model baseline used for semantic alignment.

W3C Data Integrity BBS Cryptosuites v1.0 remains a Candidate Recommendation Draft, so the project must not describe itself as certified against a final BBS Data Integrity Recommendation.

OpenID for Verifiable Presentations 1.0 is a Final Specification. The core project borrows nonce/intended-verifier security ideas but does not implement the complete transport.

RFC 8785 JCS supplies deterministic JSON canonicalization for request/definition hashing.

RFC 9106 Argon2 motivates the chosen Argon2id memory-hard wallet KDF parameters.

The selected AnonCreds v2 repository presents itself as a toolkit ready for verifiable-credential use cases while higher-level opinionated VCDM/API/interoperability work remains a continuing goal.


## 175. Reference list - formal nine-paper literature survey

K. Cao et al., “A Method for Secure Verification and Classification of Educational Credentials Based on Zero-Knowledge Range Proof,” CSEDU 2026.

C. Wiraatmaja and S. Kasahara, “Scalable Anonymous Authentication Scheme Based on Zero-Knowledge Set-Membership Proof,” Distributed Ledger Technologies: Research and Practice, 2025.

D. Slamanig, “Privacy-Preserving Authentication: Theory vs. Practice,” IFIP AICT, Springer, 2025.

S. Becirovic Ramic et al., “Selective Disclosure in Digital Credentials: A Review,” ICT Express, 2024.

A. Flamini et al., “On Cryptographic Mechanisms for the Selective Disclosure of Verifiable Credentials,” Journal of Information Security and Applications, 2024.

D. Roio et al., “SD-BLS: Privacy Preserving Selective Disclosure of Verifiable Credentials with Unlinkable Threshold Revocation,” IEEE Blockchain 2024.

A. Satybaldy, M. S. Ferdous, and M. Nowostawski, “A Taxonomy of Challenges for Self-Sovereign Identity Systems,” IEEE Access, 2024.

S. Mirza, C. Villa, and C. Popper, “Media Talks Privacy: Unraveling a Decade of Privacy Discourse around the World,” Proceedings on Privacy Enhancing Technologies, 2024.

M. Dieye et al., “A Self-Sovereign Identity Based on Zero-Knowledge Proof and Blockchain,” IEEE Access, 2023.


## 176. Additional research and engineering references

zk-creds and its reference implementation.

BLS-MT-ZKP.

Anonymous Credentials from ECDSA.

Crescent: Stronger Privacy for Existing Credentials.

FIDO-AC.

Multi-Holder Anonymous Credentials from BBS Signatures.

Research on binding anonymous credentials to humans.

Issuer-hiding / multi-authority anonymous credentials.

Anon Aadhaar.

Self identity protocol.

zkPassport circuits.

AnonCreds v2 Rust implementation.

Dock crypto composite-proof system.

Bulletproofs and related range-proof literature.

BBS signature standardization work.


## 177. Standards and official technical references

W3C, Decentralized Identifiers (DIDs) v1.0.

W3C, Verifiable Credentials Data Model v2.0.

W3C, Data Integrity BBS Cryptosuites v1.0 (current Candidate Recommendation Draft at handbook time).

OpenID Foundation, OpenID for Verifiable Presentations 1.0.

RFC 8785, JSON Canonicalization Scheme (JCS).

RFC 9106, Argon2 Memory-Hard Function.

UNESCO Institute for Statistics, International Standard Classification of Education (ISCED 2011).


## 178. Final mental model

If only one diagram is remembered, remember this chain:


```text
Real-world issuer authentication at issuance
|
v
Blind wallet link secret + issuer-authoritative claims
|
v
BBS-signed education / employment credentials
|
v
Encrypted local holder wallet
```


```text
|
v
Verifier DID-authenticated signed policy request
|
v
One compound proof:
two authentic credentials
+ same hidden holder secret
+ hidden ISCED range
+ hidden income range
+ hidden validity ranges
+ request digest
+ fresh nonce
|
v
Verifier independently resolves DID definitions + trust
|
v
Cryptographic verification
|
v
Atomic replay-state consume
|
v
Structured decision
```

The project is not “a ZKP website.” It is a carefully bound verification protocol whose central research value comes from connecting privacy-preserving credential cryptography to identity, trust, policy, wallet custody, replay state, and measurable system behavior without collapsing those concerns into one vague word such as “verified.”


---

# AI Implementation Contract

This section is intentionally machine-oriented. Give it to a coding agent together with the Technical Specification and Architecture Plan.

## Non-negotiable architecture rules

1. Do not replace the validated AnonCreds v2 BBS backend with a SNARK, zkVM, SD-JWT, plain BBS Data Integrity, or blockchain unless a new explicit architecture decision reopens the frozen backend with evidence.
2. Application crates must not import `credx` directly. Only `crypto-adapter` owns the backend dependency.
3. `holder_link_secret` is wallet-generated, random, blindable, hidden, and reused only within one wallet identity profile so equality can be proved across independently issued credentials.
4. Do not describe equality of link secrets as biometric or legal identity. It proves same hidden holder binding under the trusted-issuance assumption.
5. The verifier must load its own stored request by `request_id`. Never trust a holder-supplied copy of the policy as authoritative.
6. `request_digest` is SHA-256 over RFC 8785 JCS of the unsigned `VerificationRequestV1`, with the fixed project domain separator. The 32-byte nonce is independent and is passed separately to the presentation API.
7. Statement IDs and commitment-generator domain strings are deterministic protocol constants. Never generate them randomly in the production request compiler.
8. DID resolution and issuer trust are separate. A resolvable DID is not automatically trusted.
9. `IssuerCredentialDefinitionV1` is authenticated by the issuer DID `assertionMethod`; verifier requests use a verifier DID `authentication` key.
10. The issuer schema, issuer key material, and bootstrap IDs are created once and persisted. Issuer secret state uses versioned Serde JSON plaintext protected by authenticated encryption at rest; never use Serde BARE. Normal process restarts load state rather than regenerate it.
11. Revocation is not claimed in the core. The structured result must report `NOT_CHECKED` unless an actual non-revocation proof is implemented and verified.
12. Raw credentials, exact income, exact ISCED level, holder link secret, and revocation identifiers must never be sent to the verifier in the main privacy-preserving mode or logged in plaintext.
13. Replay acceptance requires an atomic `ISSUED -> CONSUMED` transition. Invalid proofs do not consume requests.
14. Use synthetic data only. No real Aadhaar, PAN, passport, salary, or student records are required.
15. Do not claim full W3C BBS, full OpenID4VP, universal identity support, perfect anonymity, or production readiness.
16. Do not call `BlindCredentialRequest::verify()` directly. Use the validated `Issuer::blind_sign_credential()` flow, which performs blind-context verification.
17. Enforce version and byte limits before presentation deserialization. Contain dependency panics inside `crypto-adapter` and prove malformed/truncated/random/oversized input is process-safe.
18. Preserve the exact archived Iteration-4 PoC, dependency revision, and `Cargo.lock`; dependency changes require a new validation run.

## Implementation order

Iteration-4 PASSED and evidence frozen -> scaffold Production Milestone 1 workspace -> implement domain/profile constants -> build crypto-adapter with bounded panic-safe decoding -> issuer bootstrap + encrypted versioned JSON state -> two validated blind-issuance flows -> encrypted wallet core -> signed verification requests -> deterministic policy compiler -> compound presentation -> verifier trust/replay pipeline -> integration/process-safety tests -> minimal UI -> production comparison benchmarks -> stretch features only after core is stable.

---

# Appendix A - Iteration-4 Validated Findings

## A.1 Result and exact construction

Iteration 4 ended with `ALL ITERATION-4 POC CHECKS PASSED`. One compound presentation proved two valid issuer credentials, equality of their hidden holder link secrets, ISCED in `[6, 8]`, annual income at or above the verifier threshold, education and employment validity on the verification day, full request/context binding, and the 32-byte verifier nonce.

The negative matrix rejected wrong nonce, changed threshold, changed verification day, changed audience, wrong education issuer definition, tampered presentation challenge, different link secrets, ISCED below 6, income below threshold, expired education, and not-yet-valid employment inputs. Two fresh presentations from the same credentials serialized differently and both verified.

## A.2 Validated environment and benchmark

| Item | Validated value |
|---|---|
| Run time | 2026-08-19T11:07:41+05:30 |
| Host | Arch Linux 7.1.8-arch1-3, x86_64 |
| CPU | Intel Core i7-13620H, 10 cores / 16 logical CPUs |
| Rust / Cargo / LLVM | 1.95.0 / 1.95.0 / 22.1.2 |
| credx | 0.2.1 at 691297a7f9ffcc1f51a5d30741086402d64544c9 |
| Range backend | bulletproofs-bls 4.0.0 |

| Metric, 3 warmups + 30 measured release runs | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serde BARE presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

## A.3 Serialization and integration findings

- `Presentation<BbsScheme> -> serde_bare -> Presentation<BbsScheme>` passed.
- `IssuerPublic<BbsScheme> -> JSON -> IssuerPublic<BbsScheme>` passed.
- `Issuer<BbsScheme> -> JSON -> Issuer<BbsScheme>` passed, and the restored issuer issued a credential verifiable under the frozen definition.
- Serde BARE is rejected for issuer persistent state; versioned JSON plaintext must be encrypted and integrity-protected at rest.
- `Issuer::blind_sign_credential()` is the supported validated blind-issuance path. Direct `BlindCredentialRequest::verify()` calls are forbidden.
- Malformed range-proof bytes may panic during dependency deserialization. Untrusted presentation decoding must be bounded, panic-contained, and tested for process-safe rejection.

## A.4 Evidence freeze

The validated `Cargo.lock` SHA-256 is `22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9`; the validated PoC `src/main.rs` SHA-256 is `c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0`. Archive the exact evidence and do not silently update it. Production dependency changes require a new recorded validation run.

---

## Archived source snapshot: `improvement.md`

# Final Research Result: Performance Redesign for PP-DID-ZKP

I have finished the architecture, implementation, literature, backend-source, and benchmark review far enough to make a concrete decision.

The most important conclusion is:

> Do not replace BBS, same-holder equality, DID binding, request binding, or revocation first. The current performance problem is overwhelmingly concentrated in the hidden numeric predicate implementation, specifically the `credx` + original Bulletproof range layer.

Your existing architecture remains fundamentally sound. The part that needs redesign is much narrower than it initially appeared.

---

# 1. First correction: the cryptographic core is not taking 6 seconds in the formal benchmark

Your Milestone-8 300-sample release benchmark gives:

|Scenario|Median prove|Median verify|Median total|
|---|---|---|---|
|B0 full disclosure|0.271 ms|5.992 ms|6.265 ms|
|B1 education proof|693.344 ms|68.565 ms|762.004 ms|
|B2 employment proof|479.831 ms|49.565 ms|529.304 ms|
|B3 two independent proofs|1,140.312 ms|114.717 ms|1,255.726 ms|
|B4 compound, no holder equality|1,214.684 ms|121.661 ms|1,338.521 ms|
|B5 final compound|**1,224.483 ms**|**125.520 ms**|**1,351.207 ms**|

These are direct measurements from your current implementation.

So your actual release cryptographic baseline is approximately:

```
Prover:       1.22 s
Verifier:     0.126 s
Crypto total: 1.35 s
```

The ~6 second figure you see interactively is therefore a different metric.

A strong explanation is that development builds are being used. Cargo's default `dev` profile uses:

```
opt-level = 0
debug-assertions = true
lto = false
codegen-units = 256
```

whereas release uses `opt-level = 3`, disables debug assertions and uses far fewer codegen units. [Rust Documentation](https://doc.rust-lang.org/cargo/reference/profiles.html?highlight=lto&utm_source=chatgpt.com)

This matters particularly badly here because `credx`'s range generation contains `debug_assert_eq!` checks involving curve operations after proof construction.

So:

> Never evaluate this project's ZKP UX using `tauri dev`.

Run the wallet as an optimized production binary before judging actual latency.

---

# 2. The real bottleneck has now been isolated

The strongest evidence is B4 versus B5.

B4:

```
compound proof without hidden holder equality
prove ≈ 1.2147 s
```

B5:

```
same proof + hidden holder equality
prove ≈ 1.2245 s
```

Difference:

```
≈ 9.8 ms
```

That means your same-subject proof costs around 0.8% of total proving time.

Removing it would destroy one of your best research properties while barely improving performance.

So:

```
holder_link_secret equality = KEEP
```

The current design correctly treats the holder link secret as a hidden claim shared across the two independently signed credentials.

---

# 3. The six range predicates are the problem

Your compiled relation contains:

```
2 BBS signature possession statements
1 cross-credential hidden equality

6 commitment statements
6 range statements
```

The six predicates are:

```
6 <= education.isced_level <= 8

employment.annual_income_inr >= threshold

education.valid_from_day <= verification_day
education.valid_until_day >= verification_day

employment.valid_from_day <= verification_day
employment.valid_until_day >= verification_day
```

The compiler constructs exactly these six range pairs.

The crucial implementation detail is that `credx`'s range layer uses a fixed:

```
64 bits
```

for every predicate.

Even ISCED:

```
6 <= value <= 8
```

is handled as a 64-bit Bulletproof.

Dates are handled as 64-bit values.

Income is handled as 64-bit.

And because ISCED has both a lower and an upper bound, it internally calls:

```
RangeProof::prove_multiple(..., &[upper, lower], ..., 64)
```

meaning that one logical ISCED predicate becomes two Bulletproof range values.

Therefore B5 is effectively proving seven 64-bit range values.

That is:

```
7 × 64 = 448 range bits
```

despite the actual business domains being vastly smaller.

This matches the benchmark beautifully.

B2 contains three one-sided employment predicates and takes approximately:

```
480 ms
```

B1 contains the two-sided ISCED predicate plus two education validity predicates and takes:

```
693 ms
```

B5 combines both sides and takes:

```
1.224 s
```

The almost linear growth with range work is strong empirical evidence that the range subsystem dominates.

---

# 4. There is a serious inefficiency inside `credx`

Every range proof executes:

```
BulletproofGens::new(64, ...)
```

inside `RangeBuilder::gen_proof()`.

For one-sided predicates:

```
BulletproofGens::new(64, 1)
```

For two-sided ISCED:

```
BulletproofGens::new(64, 2)
```

Then it immediately proves the range.

That generator object is precisely the sort of object normally intended to be generated once and reused.

A BLS Bulletproof generator structure contains precomputed G/H generator vectors and explicitly supports reuse at a chosen capacity.

Yet your backend reconstructs it per predicate.

Worse, current AnonCreds v2 `main` still does the same thing. This has not been fixed upstream.

---

# 5. Range proofs are also generated sequentially

Current upstream presentation creation effectively does:

```
for builder in range_builders {
    builder.gen_proof(challenge);
}
```

one range after another.

Once the global challenge has been established, these individual range proof computations are independent.

That creates a legitimate parallelization opportunity.

However, outer parallelism needs benchmarking rather than blindly spawning six jobs because underlying BLS operations may themselves use optimized native routines.

Test:

```
1 worker
2 workers
3 workers
4 workers
6 workers
```

and retain whichever gives the lowest p50 and p95.

---

# 6. Your statement compiler is also repeating deterministic curve work

Each range has its own:

```
message_generator
blinder_generator
```

derived using deterministic domain separation.

Six predicates therefore mean twelve deterministic generators.

Your compiler currently calls:

```
create_domain_proof_generator(...)
```

every time a presentation schema is compiled.

These domains are protocol constants. They do not depend on the holder, nonce, credential, policy threshold or verifier.

Therefore these 12 curve points should be initialized once.

For example conceptually:

```
OnceLock<RangeGeneratorSet>
```

or equivalent immutable lazy initialization.

This changes no cryptographic relation whatsoever.

---

# 7. Another avoidable hot-path cost exists in issuer validation

`static_identity_matches_backend()` currently:

```
serialize expected IssuerPublic -> serde_json::Value
serialize actual IssuerPublic   -> serde_json::Value

remove revocation_registry
compare resulting JSON trees
```

every time.

This is correct semantically but inappropriate for a hot cryptographic path.

The static identity consists of well-defined immutable fields such as:

```
issuer id
schema
BBS verifying key
revocation verifying key
verifiable-encryption key
```

while only the dynamic accumulator must be ignored. The upstream structure makes these fields explicit.

Compute a canonical static fingerprint once or compare fields directly.

Do not repeatedly serialize full cryptographic structures into JSON during presentation generation.

---

# 8. There is also a small upstream correctness issue worth fixing

Current `credx` checks:

```
if statement.claim != commitment.claim
    && statement.signature_id != commitment.reference_id
{
    reject
}
```

Logically the condition should reject when either component is wrong:

```
if claim_mismatch || signature_mismatch
```

because the range proof is meant to reference both the correct signed claim and the correct signature statement.

Your deterministic compiler currently prevents this from becoming an application vulnerability because it constructs these references itself.

Still, if you create a project-maintained `credx` fork for performance, fix this and add regression tests simultaneously.

---

# 9. The first optimization phase should preserve `credx-bbs-v1`

I would implement this before changing cryptographic algorithms.

This phase preserves:

```
BBS credentials
blind issuance
holder_link_secret
6 current predicates
DID architecture
request digest
nonce
policy binding
replay protection
revocation
wire format
credential profiles
```

Your project's research question remains identical.

The changes are implementation optimizations.

## Frozen execution order

1. Add fine-grained stage instrumentation before optimizing anything. Record wallet unlock/decryption, request authentication, issuer-definition parsing, static issuer validation, schema compilation, proof construction, serialization, HTTP submission and verifier cryptography separately.
    
2. Benchmark the release Tauri binary. Keep `tauri dev` timings completely outside the paper.
    
3. Add microbenchmarks for `BulletproofGens::new(64,1)`, `new(64,2)`, one single range proof, one two-sided range proof, BBS possession only, equality only, schema compilation and issuer-identity validation.
    
4. Cache the 12 deterministic commitment generators.
    
5. Replace JSON-based repeated issuer-public equality with a precomputed static identity fingerprint or direct field comparison.
    
6. Move request-dependent schema compilation before the user presses final consent where safe. Consent must still authorize the exact authenticated request.
    
7. Create a pinned project fork of the exact AnonCreds revision rather than silently updating dependencies.
    
8. Make `BulletproofGens` reusable instead of constructing new instances for every range proof and verification.
    
9. Benchmark controlled parallel generation and verification at worker counts 1, 2, 3, 4 and 6.
    
10. Add an optimized production profile using LTO/codegen tuning as a secondary deployment benchmark, while preserving a normal `--release` result for reproducibility and fair comparison.
    

Rust officially documents that LTO enables whole-program optimization and that reducing codegen units can improve generated-code performance. [Rust Documentation](https://doc.rust-lang.org/cargo/reference/profiles.html?highlight=lto&utm_source=chatgpt.com)

A reasonable tuned profile to test is:

```
[profile.production]
inherits = "release"
lto = "fat"
codegen-units = 1
```

Dock itself uses LTO in release and `fat` LTO plus `codegen-units = 1` in its production profile.

Do not claim a percentage improvement for any of these until measured.

---

# 10. I would not change BBS yet

Modern BBS selective-disclosure implementations are capable of significantly lower presentation times than what your complete predicate-heavy relation shows.

The literature and implementations strongly suggest that BBS itself is not responsible for your 1.22-second proving time.

Your own B0/B1/B2/B5 decomposition already establishes this more convincingly than an external benchmark.

Therefore changing:

```
BBS -> another credential signature
```

before fixing the range subsystem would be optimizing the wrong component.

---

# 11. Bulletproofs++ is the strongest algorithmic candidate

The original Bulletproofs design is no longer the performance frontier.

Bulletproofs++ preserves desirable properties relevant to you:

```
transparent setup
discrete-logarithm security
aggregation
zero knowledge
range proofs
```

and reports substantial improvements.

The reference BP++ implementation reports approximately:

```
single 64-bit proof:
~4 ms proving
~0.9 ms verification
```

on its secp256k1 implementation, and significant gains relative to original Bulletproofs/Bulletproofs+. Aggregated proofs improve even more. [IACR Eprint Archive](https://eprint.iacr.org/2022/510.pdf?utm_source=chatgpt.com)

These exact milliseconds must not be used as projected numbers for your machine because your system uses a different curve, different proof composition and different implementation.

But the result demonstrates something important:

> A 64-bit zero-knowledge range predicate fundamentally does not need to cost hundreds of milliseconds.

Your present latency is primarily an implementation/backend characteristic.

---

# 12. Dock is now the best backend migration candidate

This was the strongest result of the backend-comparison research.

Dock's Rust `crypto` repository contains a complete composite proof framework.

It supports:

```
proof of BBS/BBS+ signature possession
multiple credentials
hidden witness equality
range/bound predicates
accumulator membership/non-membership
Pedersen commitments
R1CS predicates
multiple range-proof systems
```

Its architecture explicitly provides `EqualWitnesses` for connecting a signed BBS message to the witness used by another predicate.

That solves the exact problem that makes plugging arbitrary standalone range proofs into your project dangerous.

Even more importantly, Dock now contains:

```
BoundCheckBpp
```

using Bulletproofs++.

And their own test demonstrates exactly:

```
BBS+ signed message
        |
        | EqualWitnesses
        v
Bulletproofs++ bound proof
```

on:

```
ark_bls12_381::Bls12_381
```

This is almost exactly the cryptographic relationship you need.

---

# 13. Therefore the strongest `proof_profile_v2` experiment is Dock + Bulletproofs++

Do not rewrite the entire application.

Your architecture already has a very good isolation boundary:

```
crypto-adapter
```

The technical specification deliberately isolates direct backend access there. PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.mdMD

Exploit that.

Conceptually:

```
PrivacyCredentialEngine
        |
        +---- CredxBbsV1
        |
        +---- DockBbsBppV2
```

Everything above this layer remains:

```
VerificationRequest
DID
trust
wallet
replay protection
policy
UI
credential semantics
benchmark framework
```

This gives you a scientifically strong comparison:

```
same application architecture
same policy
same machine
same attributes
same security properties

different proof construction
```

That is much stronger research than merely saying "we optimized Rust."

---

# 14. Do not immediately make Dock production

First perform a controlled bake-off.

The candidate must reproduce all core guarantees:

|Requirement|Required|
|---|---|
|issuer-authenticated credential|Yes|
|hidden ISCED predicate|Yes|
|hidden income threshold|Yes|
|both hidden validity checks|Yes|
|hidden cross-credential equality|Yes|
|zero attribute disclosure in B5|Yes|
|verifier/request binding|Yes|
|nonce binding|Yes|
|replay semantics|Yes|
|selective disclosure B6|Yes|
|revocation-compatible architecture|Yes|
|malicious wrong-witness rejection|Yes|
|tampered proof rejection|Yes|

Only after these pass should performance decide which profile becomes the final optimized implementation.

---

# 15. Do not hand-build a new aggregated Bulletproof protocol first

There is an attractive idea:

```
combine all range predicates into one aggregated Bulletproof
```

The original Bulletproof API supports aggregation.

However, your current system intentionally gives each hidden claim its own domain-separated Pedersen generators:

```
education ISCED generators
income generators
education validity generators
employment validity generators
...
```

`prove_multiple` normally aggregates values under a common Pedersen generator pair.

Therefore combining your current six statements is not a trivial API optimization.

You would need to redesign:

```
commitment construction
witness equality
transcript
generator domains
statement identifiers
verification
```

That is cryptographic protocol engineering.

I would prefer Dock's already implemented composite witness-linking framework before designing this ourselves.

---

# 16. Narrower numeric domains are valuable, but they are `CredentialV2`

Current education date domain:

```
0 .. 100,000
```

Current employment date domain:

```
0 .. 100,000
```

and income:

```
0 .. 1,000,000,000,000 INR
```

These were deliberately chosen very broadly.

They are unnecessary for your actual demonstration.

For example:

```
ISCED = 0..8
```

is tiny.

Modern dates use only a small part of the 0..100000 epoch-day space.

Typical employment income is many orders of magnitude below ₹1 trillion/year.

A future profile could therefore use tighter domain definitions.

But this is a credential semantic change.

Your own profile documentation correctly states that changing numeric domains requires a credential version change and revalidation.

Therefore:

```
EducationCredentialV1     remains frozen
EmploymentIncomeCredentialV1 remains frozen

EducationCredentialV2
EmploymentIncomeCredentialV2
```

may introduce narrower ranges if the v2 benchmark demonstrates worthwhile benefit.

Do not silently modify V1.

---

# 17. Do not replace ISCED with the existing `credx` membership proof

This was investigated.

`credx` has a membership statement, but it is accumulator-registry membership:

```
MembershipStatement {
    accumulator,
    verification_key,
    claim
}
```

It requires membership credential material and uses the VB20 accumulator proof mechanism.

It is not simply:

```
prove hidden signed ISCED ∈ {6,7,8}
```

Your handbook had already reached the same correct conclusion.

So do not revive that design.

---

# 18. EduRangeProof is useful literature but not a drop-in backend

The educational range-proof paper is useful because it demonstrates that educational predicates can be proven much faster than your current implementation.

However, its fast standalone range mechanism does not automatically establish:

```
the value satisfying the range
=
the exact hidden message covered by this BBS credential signature
```

That witness-linking relation is essential.

Your implementation has that link.

Dropping it would allow someone to prove:

```
"I know some value ≥ threshold"
```

instead of:

```
"the income signed inside my authentic employer credential is ≥ threshold"
```

So that paper is a comparison/reference, not a direct replacement.

---

# 19. Standalone Ristretto Bulletproofs++ is also the wrong integration route

Many optimized Bulletproof libraries operate over Ristretto255/secp256k1.

Your credential proof operates in the BLS12-381 ecosystem.

Simply proving:

```
x in BLS scalar field = signed attribute
```

and separately:

```
y in Ristretto scalar field satisfies a range
```

does not establish:

```
x = y
```

A cross-group/cross-field equality mechanism is then required.

That removes much of the simplicity.

This is another reason Dock's BLS12-381-native composition is substantially more attractive.

---

# 20. Classic CL AnonCreds should remain a benchmark fallback, not the main migration

AnonCreds v1 using CL signatures already has:

```
link secrets
hidden predicates
multi-credential proofs
revocation
```

and is mature.

But migrating would change your:

```
credential signature family
credential representation
proof protocol
revocation construction
benchmark interpretation
```

That is much more disruptive than changing the range subsystem.

Use CL AnonCreds only as an optional comparative backend if there is sufficient implementation time.

It is not my first recommendation.

---

# 21. General-purpose Groth16/PLONK/SNARK migration remains unnecessary

Your existing design originally considered it and correctly moved away from it. PP_DID_ZKP_Complete_Project_Understanding_Handbook_v1.1_Post_Iteration4.mdMD

The project does not need arbitrary computation.

Its core relation is:

```
signature possession
+
six simple numerical predicates
+
one equality
+
revocation
```

Building a circuit would introduce:

```
circuit correctness risk
constraint-system complexity
setup/key management depending on scheme
additional implementation surface
new serialization
new credential-to-circuit witness linkage
```

without solving a research requirement that the composite credential system cannot solve.

Keep this rejected.

---

# 22. Revocation must survive the optimization

Milestone 9 extends the normal relation by exactly two hidden accumulator-membership statements:

```
revocation.education
revocation.employment
```

Any final optimized backend must therefore either:

```
preserve B7 directly
```

or provide a demonstrably equivalent private non-revocation composition.

A speedup that makes B5 fast but destroys your B7 result is not a valid final architecture improvement.

Dock supports accumulator membership/non-membership as part of its composite proof framework, making it particularly relevant here.

---

# 23. Your current benchmark methodology needs one final upgrade

The existing B0-B6 design is good for answering RQ2 at system level.

It is insufficient for optimization attribution.

Add a second benchmark family.

I would call it:

```
M0  BBS possession only, education
M1  BBS possession only, employment
M2  hidden equality only added
M3  generator construction 64×1
M4  generator construction 64×2
M5  one lower-bound range
M6  one upper-bound range
M7  one two-sided range
M8  compile schema only
M9  static issuer identity validation
M10 presentation serialization
M11 presentation deserialization
M12 verifier range-only cost
M13 wallet credential decrypt/load
M14 authenticated request inspection
```

Then the paper can legitimately say why the system improved.

---

# 24. The benchmark evidence also needs to be regenerated cleanly

Your final paper dataset should satisfy:

```
git_dirty = false
exact Git SHA
Cargo.lock hash
rustc --version --verbose
CPU model
logical/physical core count
RAM
kernel
build profile
RUSTFLAGS
dependency SHAs
benchmark command
warmup count
sample count
```

The existing Milestone-8 result is useful development evidence, but the final publication dataset should be regenerated once the implementation is frozen.

Also, the repository currently exposes Milestone-8 benchmark evidence under `benchmark-results`; I did not find a committed Milestone-9 result directory in the current root result set.

Do not describe Milestone-9 benchmarking as complete until that evidence exists.

---

# 25. Final architecture decision

My recommendation after the full research is:

```
Application architecture:
KEEP

DID/trust separation:
KEEP

BBS credentials:
KEEP for current production baseline

blind holder-link-secret issuance:
KEEP

cross-credential equality:
KEEP

request digest + nonce + audience:
KEEP

replay lifecycle:
KEEP

revocation:
KEEP

encrypted local wallet:
KEEP


credx range implementation:
OPTIMIZE

credx generator lifecycle:
CHANGE

sequential range execution:
BENCHMARK AND LIKELY CHANGE

repeated curve-generator derivation:
CHANGE

JSON issuer comparison:
CHANGE

debug-mode demo benchmarking:
STOP

release compiler configuration:
BENCHMARK AND TUNE


Proof profile v1:
PRESERVE AS BASELINE

Proof profile v1.1:
optimized credx implementation, same relation

Proof profile v2 candidate:
Dock composite proof + BBS/BBS+ + Bulletproofs++

custom aggregated Bulletproof protocol:
DO NOT BUILD unless Dock fails

general SNARK redesign:
REJECT

CL AnonCreds migration:
OPTIONAL FALLBACK/COMPARATOR
```

---

# 26. The new project structure I would freeze

```
credx-bbs-v1
    |
    | existing archived baseline
    v
B5 ≈ 1.224 s prover


credx-bbs-v1-opt
    |
    + generator caching
    + deterministic point caching
    + issuer fingerprint caching
    + controlled parallel ranges
    + schema precomputation
    + production compiler profile
    + upstream guard fix
    |
    v
same cryptographic relation


dock-bbs-bpp-v2
    |
    + composite BBS/BBS+
    + EqualWitnesses
    + Bulletproofs++
    + BLS12-381
    + bounds
    + accumulator compatibility
    |
    v
algorithmic performance candidate
```

That gives you three academically meaningful datapoints.

---

# 27. What improvement should we realistically expect?

I do not want to fabricate a number before implementing the optimizations.

There are, however, three levels of confidence.

### Very high confidence

Running the real wallet in release instead of dev should substantially reduce the observed interactive ~6-second delay because debug builds are `opt-level=0` and retain expensive assertions. [Rust Documentation](https://doc.rust-lang.org/cargo/reference/profiles.html?highlight=lto&utm_source=chatgpt.com)

### High confidence

Caching `BulletproofGens`, deterministic range generators, precompiled schema state and issuer fingerprints should improve the current `credx` implementation because all four currently redo invariant work.

### Strong research hypothesis

Moving the range subsystem from original Bulletproofs to a composable Bulletproofs++ implementation could produce a much larger speedup. BP++ literature reports multi-fold improvements over older Bulletproof families, especially when multiple ranges are involved. [IACR Eprint Archive](https://eprint.iacr.org/2022/510.pdf?utm_source=chatgpt.com)

This third number must be measured in your exact BLS12-381 credential composition.

---

# 28. What I would consider a successful optimization pass

The main target should no longer be:

```
"make everything as fast as possible"
```

The scientific target should be:

```
minimize prover latency
subject to:

same credential authenticity guarantee
same hidden predicates
same cross-credential holder binding
same request/session binding
same replay protection
same issuer trust semantics
same or stronger revocation guarantee
no additional disclosure
```

That is a defensible optimization problem.

If `credx-bbs-v1-opt` becomes fast enough, stay on it.

If Dock BP++ gives a major additional improvement while all security tests pass, v2 becomes the final optimized profile.

I would require at least a clearly material improvement before accepting a backend migration. For a project of this size, a 5–15% difference is not worth replacing a validated backend. A multi-fold or clearly ≥30–40% improvement would justify serious consideration.

---

# 29. One plan rule needs to be amended

The current architecture says the protocol remains frozen except for security failures, backend breakage or new supervisor requirements.

That was correct during implementation.

It is too restrictive now that RQ2 has produced an important research result.

I would amend it to:

```
The validated credx-bbs-v1 architecture remains an immutable baseline.

Performance experiments MAY introduce a new explicitly versioned
proof profile or credential profile provided that:

1. the original baseline remains reproducible;
2. the new profile is treated as a new validation event;
3. all original positive and negative security cases are rerun;
4. semantics are documented;
5. performance is compared on identical hardware and workloads;
6. the optimized profile is adopted only after correctness,
   security and benchmark gates pass.
```

This closes the design loophole without destroying your frozen evidence.

---

# 30. What this gives you for the research paper

This actually improves the paper substantially.

Instead of reporting:

```
"our ZKP takes 1.35 seconds"
```

you can tell a much stronger research story:

```
1. We implemented the complete privacy-preserving DID verification relation.

2. Controlled baselines localized most prover overhead to hidden
   numerical predicates rather than BBS possession or cross-credential
   holder binding.

3. Source-level analysis showed repeated Bulletproof generator
   construction, fixed 64-bit ranges and sequential range evaluation.

4. We introduced protocol-preserving implementation optimizations.

5. We then evaluated a newer range-proof construction using the same
   application-level security semantics.

6. We quantify the difference among:
      full disclosure,
      original compound ZKP,
      optimized original ZKP,
      modern range-proof profile.

7. All variants are evaluated under the same threat model and
   adversarial test suite.
```

That is a much better systems/security research contribution.

Your paper stops being only:

```
"We assembled DID + BBS + ZKP."
```

It becomes:

```
"We implemented and experimentally decomposed a multi-credential
privacy-preserving DID verifier, identified the dominant cryptographic
cost in its compound predicate layer, and evaluated performance
optimizations while preserving its security relation."
```

That is significantly more defensible.

---

# Final recommendation

Do not rewrite the project.

Your architecture is good.

Your same-holder proof is good.

Your trust/session/replay design is good.

Your current performance problem comes mainly from an inefficient implementation of six hidden numerical predicates.

The next development phase should therefore be:

```
baseline freeze
        ↓
fine-grained instrumentation
        ↓
release-wallet benchmark
        ↓
credx v1 protocol-preserving optimization
        ↓
new 300-run benchmark
        ↓
Dock + BLS12-381 + Bulletproofs++ experimental profile
        ↓
full security equivalence suite
        ↓
300-run backend bake-off
        ↓
select final proof profile
        ↓
Milestone-9 benchmark
        ↓
final clean benchmark campaign
        ↓
paper
```

If I were locking the project today, that is the path I would use.

The single most important implementation experiment to do first is **reusing `BulletproofGens` instead of constructing it inside every range proof**. The most important algorithmic experiment after that is **Dock's BLS12-381 composite BBS/Bulletproofs++ bound-check path**. Everything else is secondary.

