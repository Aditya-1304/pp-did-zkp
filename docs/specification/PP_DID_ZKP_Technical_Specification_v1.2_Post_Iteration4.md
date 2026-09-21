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

# Appendix B. Implementation Status and Validation — 2026-09-21

This appendix records the current implementation evidence without changing the frozen v1 request or B5 proof semantics. Results below were collected from a modified working tree and are development evidence, not a clean publication run.

## B.1 Verified implementation

- The normal signed `VerificationRequestV1` and `credx-bbs-v1` path remains the B5 relation and reports revocation as `NOT_CHECKED`.
- The Rust workspace test suite passes with `cargo test --workspace --locked`, including the two-issuer request, proof, result-persistence, replay-rejection, and adversarial paths.
- The profile-aware proof boundary rejects `verification_day` outside `0..=100000` and minimum annual income outside the employment profile's `0..=1000000000000` domain. The holder applies the same checks before displaying consent.
- Issuer blind issuance fails closed after a persistence error. Issuer BBS state, revocation sequence, and publication timestamp are stored in one encrypted atomic snapshot.
- Each issuer exposes `GET /v1/revocation-state`, returning a DID assertionMethod-signed `RevocationStateV1`. The sequence advances after issuance and remains stable across restart. Legacy issuer state is migrated before the first publication.
- The optional verifier-core B7 method authenticates the supplied issuer states, rejects state older than a 24-hour prototype limit, and stores each definition's accepted sequence, digest, and timestamp in the verifier SQLite database. Its rollback and same-sequence conflict checks are transactional and survive verifier restart; legacy request databases receive the new table when opened.
- The verifier demo-web proxy reaches the university issuer, employer issuer, and verifier service routes. HTTP smoke checks created an issuance session and verification request, observed request state `ISSUED`, and confirmed the result endpoint rejects access before proof acceptance.
- `apps/demo-web` tests pass (2 tests); production builds pass for both `apps/demo-web` and `apps/holder-wallet`.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo fmt --all -- --check`, and `git diff --check` pass.

## B.2 Remaining B7 and release gates

B7 remains an experimental cryptographic extension. The issuer state endpoint and verifier-side freshness/high-water checks exist, but the following lifecycle pieces are still required before a public non-revocation claim:

- verifier-side independent state retrieval or trusted-cache selection; the current optional Rust method receives the signed states out of band;
- a holder protocol for obtaining current state and refreshing a witness;
- explicit versioned signed request and proof-profile semantics that require B7 when the holder consents to non-revocation;
- committed B7 benchmark evidence from a clean, reproducible run.

The freshness limit is a prototype policy, not a production SLA. The Tauri wallet was compiled and its wallet-core consent boundary was tested, but an interactive UI click-through was not run in this environment. The modified working tree also means the passing workspace run does not satisfy the clean final-paper rerun gate.

The M10 release package still needs the clean B0-B6 measurement campaign, performance investigations under the frozen security relation, updated architecture and evaluation material, and a repeatable human demo runbook. The existing M8 archive is development evidence until it is regenerated from the frozen tree with its environment manifest and raw samples.
