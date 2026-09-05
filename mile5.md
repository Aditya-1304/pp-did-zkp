Milestone 4 is complete enough to close. I checked the actual pushed `main` at `13654ca340b76c2d07f9fdfa9655730c73c793ac`; the substantive wallet implementation is in `521141a...`.

The required Milestone-4 properties are present:

- Argon2id is exactly `m=65536 KiB, t=3, p=4`, 32-byte output.
- KDF metadata is validated before Argon2 allocation.
- SQLite stores ciphertext records rather than credential plaintext.
- XChaCha20-Poly1305 uses fresh 24-byte nonces.
- AAD binds record type + record ID + record version.
- one encrypted persistent `holder_link_secret` is generated at vault creation.
- reopening starts locked.
- wrong-password handling is fail-closed.
- holder secret survives restart.
- both credentials survive restart.
- ciphertext tampering is tested.
- SQLite/WAL plaintext inspection is tested.
- `credx`/`blsful` remain outside `wallet-core`.
- the Milestone-3 config-integrity patch and directory `fsync` are present.
- `/dev-state/` and `/dev-secrets/` are ignored.

There is still no GitHub CI run attached to the commit, so I cannot independently prove the pushed SHA compiled on GitHub. Assuming the local `fmt`, `clippy -D warnings`, and `cargo test --workspace --locked` gates you ran before pushing were green, **Milestone 4 is DONE**.

The unused `DEFAULT_IDLE_AUTO_LOCK_SECONDS` is not a Milestone-4 blocker: the encrypted vault provides explicit locking now; the actual idle timer belongs to the Tauri application lifecycle in Milestone 6.

---

# Milestone 5 — Verifier Core

This is the most important milestone so far.

After this is complete, the research spine becomes:

```text
University ──┐
             ├── credentials ──> encrypted wallet
Employer ────┘                         |
                                       |
Verifier creates signed request        |
           |                           |
           v                           |
       wallet authenticates request <--+
           |
           v
    local compound ZKP
           |
           v
      verifier
           |
           +-- trusted issuer definitions
           +-- exact stored request
           +-- request nonce
           +-- bounded hostile decode
           +-- ZKP verification
           +-- atomic replay consume
           |
           v
    VerificationResultV1
```

The frozen Milestone-5 acceptance gate is:

```text
headless valid end-to-end flow passes
replay fails
mutated request fails
```

and the verifier must use only the canonical routes:

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

There is **no `/v1/results/...` route**.

---

# 1. Workspace additions

In root `Cargo.toml`, add these workspace members:

```toml
"crates/request-auth",
"crates/verifier-core",
"apps/verifier-service",
```

So the members section becomes:

```toml
members = [
    "crates/domain-model",
    "crates/credential-profiles",
    "crates/protocol",
    "crates/crypto-adapter",
    "crates/did-resolver",
    "crates/issuer-definition",
    "crates/trust-policy",
    "crates/issuer-service",
    "crates/wallet-core",
    "crates/request-auth",
    "crates/verifier-core",
    "apps/university-issuer",
    "apps/employer-issuer",
    "apps/verifier-service",
    "tools/milestone3-wallet-cli",
]
```

Add:

```toml
serde_bare = "=0.5.0"
```

to `[workspace.dependencies]`.

Do not change the `credx` revision.

---

# 2. Add protocol-level envelope/result models

Create:

```text
crates/domain-model/src/verification_protocol.rs
```

```rust
//! backend-independent verifier request, presentation and result envelopes

use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    ProofProfileId,
    RequestId,
    RequestStatus,
    VerificationMethodId,
    VerificationRequestV1,
};

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestSignatureV1 {
    pub algorithm: String,
    pub verification_method: VerificationMethodId,
    pub value: String,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestEnvelopeV1 {
    pub request: VerificationRequestV1,
    pub request_digest: String,
    pub signature: VerifierRequestSignatureV1,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct PresentationEnvelopeV1 {
    pub version: String,
    pub request_id: RequestId,
    pub request_digest: String,
    pub proof_profile: ProofProfileId,
    pub presentation: String,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequestStateV1 {
    pub envelope: VerifierRequestEnvelopeV1,
    pub status: RequestStatus,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct RequestVerificationResultV1 {
    pub authenticated: bool,
    pub fresh: bool,
    pub not_expired: bool,
    pub not_previously_consumed: bool,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct IssuerVerificationResultV1 {
    pub role: String,
    pub did_resolved: bool,
    pub credential_definition_authenticated: bool,
    pub trusted_for_profile: bool,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct HolderBindingVerificationResultV1 {
    pub same_hidden_binding: bool,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct PredicateVerificationResultV1 {
    pub minimum_education_level: bool,
    pub minimum_income: bool,
    pub education_currently_valid: bool,
    pub employment_currently_valid: bool,
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationStatus {
    NotChecked,
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultV1 {
    pub version: String,

    pub request: RequestVerificationResultV1,

    pub cryptographic_proof_valid: bool,

    pub issuers: Vec<IssuerVerificationResultV1>,

    pub holder_binding: HolderBindingVerificationResultV1,

    pub predicates: PredicateVerificationResultV1,

    pub revocation_status: RevocationStatus,

    pub policy_satisfied: bool,

    pub overall: bool,

    pub reason_codes: Vec<String>,
}
```

---

# 3. Export the new models

In:

```text
crates/domain-model/src/lib.rs
```

add:

```rust
pub mod verification_protocol;
```

and:

```rust
pub use verification_protocol::{
    HolderBindingVerificationResultV1,
    IssuerVerificationResultV1,
    PredicateVerificationResultV1,
    PresentationEnvelopeV1,
    RequestVerificationResultV1,
    RevocationStatus,
    VerificationRequestStateV1,
    VerificationResultV1,
    VerifierRequestEnvelopeV1,
    VerifierRequestSignatureV1,
};
```

---

# 4. Add Milestone-5 protocol constants

In:

```text
crates/protocol/src/constants.rs
```

add:

```rust
/// application envelope carrying one base64url serde-bare presentation.
pub const PRESENTATION_ENVELOPE_VERSION: &str =
    "PPDIDZKP-PRESENTATION-V1";

/// version attached to structured verification results.
pub const VERIFICATION_RESULT_VERSION: &str =
    "PPDIDZKP-VERIFICATION-RESULT-V1";

/// mandatory core does not claim active non-revocation.
pub const CORE_REVOCATION_STATUS: &str =
    "NOT_CHECKED";
```

These do **not** change the validated ZKP relation.

---

# 5. Add variable-length strict base64url decoding

Replace the decode portion of:

```text
crates/protocol/src/wire.rs
```

with this structure:

```rust
/// decodes strict canonical unpadded base64url.
pub fn decode_base64url_no_pad(
    field: &'static str,
    encoded: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let decoded =
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| {
                ProtocolError::InvalidBase64Url {
                    field,
                }
            })?;

    if encode_base64url_no_pad(
        &decoded,
    ) != encoded
    {
        return Err(
            ProtocolError::InvalidBase64Url {
                field,
            },
        );
    }

    Ok(decoded)
}

/// decodes one exact fixed-length value using strict canonical base64url.
pub fn decode_base64url_exact<const N: usize>(
    field: &'static str,
    encoded: &str,
) -> Result<[u8; N], ProtocolError> {
    let decoded =
        decode_base64url_no_pad(
            field,
            encoded,
        )?;

    if decoded.len() != N {
        return Err(
            ProtocolError::InvalidDecodedLength {
                field,
                expected: N,
                actual: decoded.len(),
            },
        );
    }

    let mut bytes =
        [0_u8; N];

    bytes.copy_from_slice(
        &decoded,
    );

    Ok(bytes)
}
```

Then export it from `protocol/src/lib.rs`:

```rust
pub use wire::{
    decode_base64url_exact,
    decode_base64url_no_pad,
    decode_issuer_definition_digest,
    decode_request_nonce,
    encode_base64url_no_pad,
    encode_issuer_definition_digest,
    encode_request_nonce,
};
```

---

# 6. Create the shared verifier-request authentication crate

Create:

```text
crates/request-auth/Cargo.toml
```

```toml
[package]
name = "request-auth"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
did-resolver = { path = "../did-resolver" }
domain-model = { path = "../domain-model" }
issuer-definition = { path = "../issuer-definition" }
protocol = { path = "../protocol" }
thiserror.workspace = true
```

Create:

```text
crates/request-auth/src/lib.rs
```

```rust
//! did-authenticated verifier request signatures
//!
//! the verifier signs the exact request digest with a did key authorized under
//! `authentication`. holder and verifier both use this same implementation.

#![forbid(unsafe_code)]

use did_resolver::{
    DidDocument,
    VerificationRelationship,
};

use domain_model::{
    VerificationMethodId,
    VerificationRequestV1,
    VerifierRequestEnvelopeV1,
    VerifierRequestSignatureV1,
};

use issuer_definition::{
    Ed25519PublicKey,
    Ed25519SigningKey,
};

use protocol::{
    RequestDigest,
    decode_base64url_exact,
    request_digest,
    validate_request_v1,
};

use protocol::constants::{
    ED25519_SIGNATURE_BYTES,
    SERVICE_SIGNATURE_ALGORITHM,
};

use thiserror::Error;

#[derive(
    Debug,
    Error,
)]
pub enum RequestAuthError {
    #[error(transparent)]
    Protocol(
        #[from]
        protocol::ProtocolError,
    ),

    #[error(transparent)]
    Did(
        #[from]
        did_resolver::DidResolverError,
    ),

    #[error(
        "request verification method does not belong to verifier did"
    )]
    VerificationMethodVerifierMismatch,

    #[error(
        "resolved verifier did does not match request verifier"
    )]
    VerifierDidMismatch,

    #[error(
        "unsupported verifier request signature algorithm"
    )]
    UnsupportedSignatureAlgorithm,

    #[error(
        "request digest does not match request body"
    )]
    RequestDigestMismatch,

    #[error(
        "verifier request verification key is invalid"
    )]
    InvalidVerificationKey,

    #[error(
        "verifier request signature is invalid"
    )]
    SignatureInvalid,

    #[error(
        "verification request is not valid yet"
    )]
    RequestNotYetValid,

    #[error(
        "verification request has expired"
    )]
    RequestExpired,
}

#[derive(
    Clone,
    Debug,
)]
pub struct AuthenticatedVerifierRequest {
    request:
        VerificationRequestV1,

    digest:
        RequestDigest,
}

impl AuthenticatedVerifierRequest {
    pub fn request(
        &self,
    ) -> &VerificationRequestV1 {
        &self.request
    }

    pub const fn digest(
        &self,
    ) -> &RequestDigest {
        &self.digest
    }
}

pub fn sign_verifier_request(
    request:
        VerificationRequestV1,
    signing_key:
        &Ed25519SigningKey,
    verification_method:
        &VerificationMethodId,
) -> Result<
    VerifierRequestEnvelopeV1,
    RequestAuthError,
> {
    validate_request_v1(
        &request,
    )?;

    let expected_prefix =
        format!(
            "{}#",
            request
                .verifier
                .did
        );

    if !verification_method
        .as_str()
        .starts_with(
            &expected_prefix,
        )
    {
        return Err(
            RequestAuthError::VerificationMethodVerifierMismatch,
        );
    }

    let digest =
        request_digest(
            &request,
        )?;

    let signature =
        signing_key.sign(
            digest.as_bytes(),
        );

    Ok(
        VerifierRequestEnvelopeV1 {
            request_digest:
                digest.to_base64url(),

            signature:
                VerifierRequestSignatureV1 {
                    algorithm:
                        SERVICE_SIGNATURE_ALGORITHM
                            .to_owned(),

                    verification_method:
                        verification_method
                            .clone(),

                    value:
                        protocol::encode_base64url_no_pad(
                            &signature,
                        ),
                },

            request,
        },
    )
}

pub fn authenticate_verifier_request(
    envelope:
        &VerifierRequestEnvelopeV1,
    did_document:
        &DidDocument,
    verification_time:
        i64,
) -> Result<
    AuthenticatedVerifierRequest,
    RequestAuthError,
> {
    did_document.validate()?;

    if did_document.id
        != envelope
            .request
            .verifier
            .did
    {
        return Err(
            RequestAuthError::VerifierDidMismatch,
        );
    }

    if envelope
        .signature
        .algorithm
        != SERVICE_SIGNATURE_ALGORITHM
    {
        return Err(
            RequestAuthError::UnsupportedSignatureAlgorithm,
        );
    }

    let computed =
        request_digest(
            &envelope.request,
        )?;

    if envelope.request_digest
        != computed.to_base64url()
    {
        return Err(
            RequestAuthError::RequestDigestMismatch,
        );
    }

    let expected_prefix =
        format!(
            "{}#",
            envelope
                .request
                .verifier
                .did
        );

    if !envelope
        .signature
        .verification_method
        .as_str()
        .starts_with(
            &expected_prefix,
        )
    {
        return Err(
            RequestAuthError::VerificationMethodVerifierMismatch,
        );
    }

    let method =
        did_document
            .verification_method_for_relationship(
                &envelope
                    .signature
                    .verification_method,

                VerificationRelationship::Authentication,
            )?;

    let public_key =
        Ed25519PublicKey::from_jwk(
            &method
                .public_key_jwk,
        )
        .map_err(
            |_| {
                RequestAuthError::InvalidVerificationKey
            },
        )?;

    let signature =
        decode_base64url_exact::<
            ED25519_SIGNATURE_BYTES,
        >(
            "request.signature.value",

            &envelope
                .signature
                .value,
        )?;

    public_key
        .verify(
            computed.as_bytes(),
            &signature,
        )
        .map_err(
            |_| {
                RequestAuthError::SignatureInvalid
            },
        )?;

    // semantic acceptance happens after authentication of the exact request.
    validate_request_v1(
        &envelope.request,
    )?;

    if verification_time
        < envelope
            .request
            .created_at
    {
        return Err(
            RequestAuthError::RequestNotYetValid,
        );
    }

    if verification_time
        > envelope
            .request
            .expires_at
    {
        return Err(
            RequestAuthError::RequestExpired,
        );
    }

    Ok(
        AuthenticatedVerifierRequest {
            request:
                envelope
                    .request
                    .clone(),

            digest:
                computed,
        },
    )
}
```

This crate is shared between verifier and wallet. There must not be two request-signature implementations.

---

# 7. Request mutation test

Create:

```text
crates/request-auth/tests/request_authentication.rs
```

```rust
use did_resolver::{
    DidDocument,
    PublicKeyJwk,
    VerificationMethod,
    VerificationRelationshipEntry,
};

use domain_model::{
    Audience,
    CredentialProfileId,
    Did,
    EducationPolicyV1,
    EmploymentPolicyV1,
    IssuerDefinitionDigest,
    PolicyId,
    PolicyVersion,
    ProofProfileId,
    RequestId,
    RequestNonce,
    RequestVersion,
    VerificationMethodId,
    VerificationPolicyV1,
    VerificationRequestV1,
    VerifierContextV1,
};

use issuer_definition::Ed25519SigningKey;

use protocol::{
    constants::{
        PROOF_PROFILE,
        REQUEST_VERSION,
    },
    encode_issuer_definition_digest,
};

use request_auth::{
    authenticate_verifier_request,
    sign_verifier_request,
};

fn request(
) -> VerificationRequestV1 {
    VerificationRequestV1 {
        version:
            RequestVersion::new(
                REQUEST_VERSION,
            )
            .unwrap(),

        request_id:
            RequestId::new(
                "mutation-test",
            )
            .unwrap(),

        verifier:
            VerifierContextV1 {
                did:
                    Did::new(
                        "did:web:verifier.example",
                    )
                    .unwrap(),

                audience:
                    Audience::new(
                        "https://verifier.example",
                    )
                    .unwrap(),
            },

        created_at:
            1_800_000_000,

        expires_at:
            1_800_000_300,

        verification_day:
            20_833,

        nonce:
            RequestNonce::new(
                protocol::encode_request_nonce(
                    &[0x44; 32],
                ),
            )
            .unwrap(),

        proof_profile:
            ProofProfileId::new(
                PROOF_PROFILE,
            )
            .unwrap(),

        policy:
            VerificationPolicyV1 {
                policy_id:
                    PolicyId::new(
                        "employment-eligibility-v1",
                    )
                    .unwrap(),

                policy_version:
                    PolicyVersion::new(
                        1,
                    ),

                education:
                    EducationPolicyV1 {
                        credential_profile:
                            CredentialProfileId::new(
                                "EducationCredentialV1",
                            )
                            .unwrap(),

                        accepted_definition_digests:
                            vec![
                                IssuerDefinitionDigest::new(
                                    encode_issuer_definition_digest(
                                        &[0x11; 32],
                                    ),
                                )
                                .unwrap(),
                            ],

                        minimum_isced_level:
                            6,

                        maximum_isced_level:
                            8,
                    },

                employment:
                    EmploymentPolicyV1 {
                        credential_profile:
                            CredentialProfileId::new(
                                "EmploymentIncomeCredentialV1",
                            )
                            .unwrap(),

                        accepted_definition_digests:
                            vec![
                                IssuerDefinitionDigest::new(
                                    encode_issuer_definition_digest(
                                        &[0x22; 32],
                                    ),
                                )
                                .unwrap(),
                            ],

                        minimum_annual_income_inr:
                            800_000,
                    },

                require_same_holder_binding:
                    true,

                require_current_validity:
                    true,
            },
    }
}

fn verifier_identity(
    key: &Ed25519SigningKey,
) -> (
    VerificationMethodId,
    DidDocument,
) {
    let did =
        Did::new(
            "did:web:verifier.example",
        )
        .unwrap();

    let method =
        VerificationMethodId::new(
            "did:web:verifier.example#request-auth-key",
        )
        .unwrap();

    let jwk:
        PublicKeyJwk =
        key
            .public_key()
            .to_jwk();

    (
        method.clone(),

        DidDocument {
            id:
                did.clone(),

            verification_method:
                vec![
                    VerificationMethod {
                        id:
                            method.clone(),

                        method_type:
                            "JsonWebKey2020"
                                .to_owned(),

                        controller:
                            did,

                        public_key_jwk:
                            jwk,
                    },
                ],

            authentication:
                vec![
                    VerificationRelationshipEntry::Reference(
                        method
                            .as_str()
                            .to_owned(),
                    ),
                ],

            assertion_method:
                vec![],
        },
    )
}

#[test]
fn any_request_mutation_invalidates_existing_digest_and_signature(
) {
    let key =
        Ed25519SigningKey::from_secret_bytes(
            [0x31; 32],
        );

    let (
        method,
        did,
    ) =
        verifier_identity(
            &key,
        );

    let envelope =
        sign_verifier_request(
            request(),
            &key,
            &method,
        )
        .unwrap();

    authenticate_verifier_request(
        &envelope,
        &did,
        1_800_000_100,
    )
    .unwrap();

    let mut changed =
        envelope.clone();

    changed
        .request
        .policy
        .employment
        .minimum_annual_income_inr =
        900_000;

    assert!(
        authenticate_verifier_request(
            &changed,
            &did,
            1_800_000_100,
        )
        .is_err()
    );
}
```

---

# 8. Add presentation support to crypto-adapter

Update:

```text
crates/crypto-adapter/Cargo.toml
```

Add:

```toml
serde_bare.workspace = true
```

---

# 9. Add crypto errors

In `CryptoAdapterError`, add:

```rust
#[error("credential issuer does not match expected frozen issuer material")]
CredentialIssuerMismatch,

#[error("compound presentation creation failed")]
PresentationCreationFailed,

#[error("presentation serialization failed")]
PresentationSerializationFailed,

#[error("presentation exceeds the supported transport size")]
PresentationTooLarge,

#[error("presentation deserialization failed")]
PresentationDeserializationFailed,

#[error("presentation structure does not match the compiled schema")]
PresentationStructureInvalid,

#[error("presentation cryptographic verification failed")]
PresentationCryptoInvalid,
```

---

# 10. Make BBS credential available inside the adapter only

Change:

```rust
pub struct BbsCredential {
    inner: CredentialBundle<BbsScheme>,
}
```

to:

```rust
pub struct BbsCredential {
    pub(crate) inner:
        CredentialBundle<BbsScheme>,
}
```

This does **not** expose it outside `crypto-adapter`.

---

# 11. Add the production presentation boundary

Create:

```text
crates/crypto-adapter/src/presentation.rs
```

```rust
//! compound presentation creation, transport and hostile-input containment

use std::panic::{
    AssertUnwindSafe,
    catch_unwind,
};

use credx::{
    knox::bbs::BbsScheme,
    presentation::{
        Presentation,
        PresentationCredential,
        PresentationProofs,
    },
    statement::Statements,
};

use indexmap::IndexMap;

use domain_model::VerificationRequestV1;

use protocol::{
    decode_base64url_no_pad,
    decode_request_nonce,
    encode_base64url_no_pad,
};

use protocol::constants::{
    MAX_PRESENTATION_BASE64URL_CHARS,
    MAX_PRESENTATION_DECODED_BYTES,
    PRESENTATION_ENVELOPE_VERSION,
    PROOF_PROFILE,
};

use crate::{
    BbsCredential,
    BbsIssuerPublic,
    CompiledPresentationSchema,
    CryptoAdapterError,
    compile_presentation_schema,
};

pub struct DecodedPresentation {
    inner:
        Presentation<BbsScheme>,
}

pub fn create_compound_presentation(
    education:
        &BbsCredential,
    employment:
        &BbsCredential,
    education_public:
        &BbsIssuerPublic,
    employment_public:
        &BbsIssuerPublic,
    request:
        &VerificationRequestV1,
) -> Result<String, CryptoAdapterError> {
    if !education_public
        .static_identity_matches_backend(
            &education
                .inner
                .issuer,
        )?
    {
        return Err(
            CryptoAdapterError::CredentialIssuerMismatch,
        );
    }

    if !employment_public
        .static_identity_matches_backend(
            &employment
                .inner
                .issuer,
        )?
    {
        return Err(
            CryptoAdapterError::CredentialIssuerMismatch,
        );
    }

    let schema =
        compile_presentation_schema(
            education_public,
            employment_public,
            request,
        )?;

    let nonce =
        decode_request_nonce(
            &request.nonce,
        )?;

    let credentials:
        IndexMap<
            String,
            PresentationCredential<BbsScheme>,
        > =
        IndexMap::from([
            (
                protocol::SIG_EDUCATION
                    .to_owned(),

                education
                    .inner
                    .credential
                    .clone()
                    .into(),
            ),
            (
                protocol::SIG_EMPLOYMENT
                    .to_owned(),

                employment
                    .inner
                    .credential
                    .clone()
                    .into(),
            ),
        ]);

    let presentation =
        Presentation::create(
            &credentials,
            &schema.inner,
            &nonce,
        )
        .map_err(
            |_| {
                CryptoAdapterError::PresentationCreationFailed
            },
        )?;

    let bytes =
        serde_bare::to_vec(
            &presentation,
        )
        .map_err(
            |_| {
                CryptoAdapterError::PresentationSerializationFailed
            },
        )?;

    if bytes.len()
        > MAX_PRESENTATION_DECODED_BYTES
    {
        return Err(
            CryptoAdapterError::PresentationTooLarge,
        );
    }

    let encoded =
        encode_base64url_no_pad(
            &bytes,
        );

    if encoded.len()
        > MAX_PRESENTATION_BASE64URL_CHARS
    {
        return Err(
            CryptoAdapterError::PresentationTooLarge,
        );
    }

    Ok(encoded)
}

/// sole permitted decoder for an externally supplied presentation.
///
/// all dependency deserialization and immediate structural validation run
/// inside the same unwind boundary because iteration 4 demonstrated a panic
/// path in malformed range-proof deserialization.
pub fn decode_presentation_bounded(
    envelope_version:
        &str,
    proof_profile:
        &str,
    encoded:
        &str,
    schema:
        &CompiledPresentationSchema,
) -> Result<
    DecodedPresentation,
    CryptoAdapterError,
> {
    if envelope_version
        != PRESENTATION_ENVELOPE_VERSION
        || proof_profile
            != PROOF_PROFILE
    {
        return Err(
            CryptoAdapterError::PresentationStructureInvalid,
        );
    }

    if encoded.len()
        > MAX_PRESENTATION_BASE64URL_CHARS
    {
        return Err(
            CryptoAdapterError::PresentationTooLarge,
        );
    }

    let bytes =
        decode_base64url_no_pad(
            "presentation",
            encoded,
        )
        .map_err(
            |_| {
                CryptoAdapterError::PresentationDeserializationFailed
            },
        )?;

    if bytes.len()
        > MAX_PRESENTATION_DECODED_BYTES
    {
        return Err(
            CryptoAdapterError::PresentationTooLarge,
        );
    }

    let decoded =
        catch_unwind(
            AssertUnwindSafe(
                || -> Result<
                    Presentation<BbsScheme>,
                    CryptoAdapterError,
                > {
                    let presentation =
                        serde_bare::from_slice::<
                            Presentation<BbsScheme>,
                        >(
                            &bytes,
                        )
                        .map_err(
                            |_| {
                                CryptoAdapterError::PresentationDeserializationFailed
                            },
                        )?;

                    validate_structure(
                        &presentation,
                        schema,
                    )?;

                    Ok(presentation)
                },
            ),
        );

    match decoded {
        Ok(
            Ok(
                presentation,
            ),
        ) => {
            Ok(
                DecodedPresentation {
                    inner:
                        presentation,
                },
            )
        }

        Ok(
            Err(
                error,
            ),
        ) => {
            Err(error)
        }

        Err(_) => {
            Err(
                CryptoAdapterError::PresentationDeserializationFailed,
            )
        }
    }
}

pub fn verify_decoded_presentation(
    presentation:
        &DecodedPresentation,
    schema:
        &CompiledPresentationSchema,
    request:
        &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    let nonce =
        decode_request_nonce(
            &request.nonce,
        )?;

    let result =
        catch_unwind(
            AssertUnwindSafe(
                || {
                    presentation
                        .inner
                        .verify(
                            &schema.inner,
                            &nonce,
                        )
                },
            ),
        );

    match result {
        Ok(
            Ok(()),
        ) => {
            Ok(())
        }

        Ok(
            Err(_),
        )
        | Err(_) => {
            Err(
                CryptoAdapterError::PresentationCryptoInvalid,
            )
        }
    }
}

fn validate_structure(
    presentation:
        &Presentation<BbsScheme>,
    schema:
        &CompiledPresentationSchema,
) -> Result<(), CryptoAdapterError> {
    if presentation
        .proofs
        .len()
        != schema
            .inner
            .statements
            .len()
    {
        return Err(
            CryptoAdapterError::PresentationStructureInvalid,
        );
    }

    let mut expected_signature_ids =
        Vec::new();

    for (
        id,
        statement,
    ) in &schema
        .inner
        .statements
    {
        let proof =
            presentation
                .proofs
                .get(
                    id,
                )
                .ok_or(
                    CryptoAdapterError::PresentationStructureInvalid,
                )?;

        if proof.id()
            != id
            || !proof_matches_statement(
                statement,
                proof,
            )
        {
            return Err(
                CryptoAdapterError::PresentationStructureInvalid,
            );
        }

        if matches!(
            statement,
            Statements::Signature(_)
        ) {
            expected_signature_ids
                .push(
                    id,
                );
        }
    }

    if presentation
        .disclosed_messages
        .len()
        != expected_signature_ids
            .len()
    {
        return Err(
            CryptoAdapterError::PresentationStructureInvalid,
        );
    }

    for id in
        expected_signature_ids
    {
        let disclosed =
            presentation
                .disclosed_messages
                .get(
                    id,
                )
                .ok_or(
                    CryptoAdapterError::PresentationStructureInvalid,
                )?;

        // core v1 deliberately discloses nothing.
        if !disclosed.is_empty() {
            return Err(
                CryptoAdapterError::PresentationStructureInvalid,
            );
        }
    }

    Ok(())
}

fn proof_matches_statement(
    statement:
        &Statements<BbsScheme>,
    proof:
        &PresentationProofs<BbsScheme>,
) -> bool {
    matches!(
        (
            statement,
            proof,
        ),
        (
            Statements::Signature(_),
            PresentationProofs::Signature(_)
        )
            | (
                Statements::Equality(_),
                PresentationProofs::Equality(_)
            )
            | (
                Statements::Commitment(_),
                PresentationProofs::Commitment(_)
            )
            | (
                Statements::Range(_),
                PresentationProofs::Range(_)
            )
            | (
                Statements::Revocation(_),
                PresentationProofs::Revocation(_)
            )
            | (
                Statements::VerifiableEncryption(_),
                PresentationProofs::VerifiableEncryption(_)
            )
            | (
                Statements::Membership(_),
                PresentationProofs::Membership(_)
            )
            | (
                Statements::VerifiableEncryptionDecryption(_),
                PresentationProofs::VerifiableEncryptionDecryption(_)
            )
    )
}
```

This is now the sole hostile presentation decoder.

---

# 12. Export the presentation API

In:

```text
crates/crypto-adapter/src/lib.rs
```

add:

```rust
mod presentation;
```

and export:

```rust
pub use presentation::{
    DecodedPresentation,
    create_compound_presentation,
    decode_presentation_bounded,
    verify_decoded_presentation,
};
```

No other crate may call `serde_bare::from_slice()`.

---

# 13. Extend wallet-core dependencies

Add to:

```text
crates/wallet-core/Cargo.toml
```

```toml
did-resolver = { path = "../did-resolver" }
issuer-definition = { path = "../issuer-definition" }
request-auth = { path = "../request-auth" }
```

---

# 14. Extend wallet errors

Add:

```rust
#[error("verifier request authentication failed")]
RequestAuthenticationFailed,

#[error("issuer credential definition authentication failed")]
IssuerDefinitionAuthenticationFailed,

#[error("issuer definition is not accepted by the verifier request")]
IssuerDefinitionNotAccepted,

#[error("wallet does not contain a compatible {profile} credential")]
MissingCredentialForRequest {
    profile: &'static str,
},

#[error("wallet contains more than one matching {profile} credential")]
AmbiguousCredentialForRequest {
    profile: &'static str,
},

#[error("local compound presentation creation failed")]
PresentationCreationFailed,
```

---

# 15. Add local wallet proof generation

Create:

```text
crates/wallet-core/src/presentation.rs
```

```rust
//! authenticated request handling and local proof generation

use credential_profiles::{
    education,
    employment_income,
};

use crypto_adapter::{
    BbsCredential,
    BbsIssuerPublic,
    create_compound_presentation,
};

use did_resolver::DidDocument;

use domain_model::{
    IssuerDefinitionEnvelopeV1,
    PresentationEnvelopeV1,
    VerifierRequestEnvelopeV1,
};

use issuer_definition::authenticate_issuer_definition;

use request_auth::authenticate_verifier_request;

use protocol::constants::PRESENTATION_ENVELOPE_VERSION;

use crate::{
    StoredCredential,
    WalletCore,
    WalletError,
};

pub(crate) fn create_after_consent(
    wallet:
        &WalletCore,
    request_envelope:
        &VerifierRequestEnvelopeV1,
    verifier_did_document:
        &DidDocument,
    education_did_document:
        &DidDocument,
    education_definition:
        &IssuerDefinitionEnvelopeV1,
    employment_did_document:
        &DidDocument,
    employment_definition:
        &IssuerDefinitionEnvelopeV1,
    now:
        i64,
) -> Result<
    PresentationEnvelopeV1,
    WalletError,
> {
    let authenticated =
        authenticate_verifier_request(
            request_envelope,
            verifier_did_document,
            now,
        )
        .map_err(
            |_| {
                WalletError::RequestAuthenticationFailed
            },
        )?;

    let request =
        authenticated
            .request();

    authenticate_issuer_definition(
        education_definition,
        education_did_document,
        now,
    )
    .map_err(
        |_| {
            WalletError::IssuerDefinitionAuthenticationFailed
        },
    )?;

    authenticate_issuer_definition(
        employment_definition,
        employment_did_document,
        now,
    )
    .map_err(
        |_| {
            WalletError::IssuerDefinitionAuthenticationFailed
        },
    )?;

    if education_definition
        .definition
        .credential_profile
        .as_str()
        != education::PROFILE_ID
        || education_definition
            .definition
            .credential_profile_version
            .get()
            != education::PROFILE_VERSION
        || !request
            .policy
            .education
            .accepted_definition_digests
            .contains(
                &education_definition
                    .definition_digest,
            )
    {
        return Err(
            WalletError::IssuerDefinitionNotAccepted,
        );
    }

    if employment_definition
        .definition
        .credential_profile
        .as_str()
        != employment_income::PROFILE_ID
        || employment_definition
            .definition
            .credential_profile_version
            .get()
            != employment_income::PROFILE_VERSION
        || !request
            .policy
            .employment
            .accepted_definition_digests
            .contains(
                &employment_definition
                    .definition_digest,
            )
    {
        return Err(
            WalletError::IssuerDefinitionNotAccepted,
        );
    }

    let credentials =
        wallet
            .load_credentials()?;

    let education_credential =
        select_credential(
            credentials
                .iter(),
            education::PROFILE_ID,
            &education_definition
                .definition_digest,
            education_definition
                .definition
                .issuer_did
                .as_str(),
        )?;

    let employment_credential =
        select_credential(
            credentials
                .iter(),
            employment_income::PROFILE_ID,
            &employment_definition
                .definition_digest,
            employment_definition
                .definition
                .issuer_did
                .as_str(),
        )?;

    let education_public =
        BbsIssuerPublic::from_json_value(
            &education_definition
                .definition
                .issuer_public,
        )
        .map_err(
            |_| {
                WalletError::PresentationCreationFailed
            },
        )?;

    let employment_public =
        BbsIssuerPublic::from_json_value(
            &employment_definition
                .definition
                .issuer_public,
        )
        .map_err(
            |_| {
                WalletError::PresentationCreationFailed
            },
        )?;

    let presentation =
        create_compound_presentation(
            &education_credential
                .credential,

            &employment_credential
                .credential,

            &education_public,

            &employment_public,

            request,
        )
        .map_err(
            |_| {
                WalletError::PresentationCreationFailed
            },
        )?;

    Ok(
        PresentationEnvelopeV1 {
            version:
                PRESENTATION_ENVELOPE_VERSION
                    .to_owned(),

            request_id:
                request
                    .request_id
                    .clone(),

            request_digest:
                request_envelope
                    .request_digest
                    .clone(),

            proof_profile:
                request
                    .proof_profile
                    .clone(),

            presentation,
        },
    )
}

fn select_credential<'a>(
    credentials:
        impl Iterator<
            Item =
                &'a StoredCredential,
        >,
    profile:
        &'static str,
    digest:
        &domain_model::IssuerDefinitionDigest,
    issuer_did:
        &str,
) -> Result<
    &'a StoredCredential,
    WalletError,
> {
    let matches =
        credentials
            .filter(
                |credential| {
                    credential
                        .credential_profile
                        .as_str()
                        == profile
                        && credential
                            .issuer_definition_digest
                            == *digest
                        && credential
                            .issuer_did
                            .as_str()
                            == issuer_did
                },
            )
            .collect::<Vec<_>>();

    match matches.as_slice() {
        [
            credential,
        ] => {
            Ok(
                *credential,
            )
        }

        [] => {
            Err(
                WalletError::MissingCredentialForRequest {
                    profile,
                },
            )
        }

        _ => {
            Err(
                WalletError::AmbiguousCredentialForRequest {
                    profile,
                },
            )
        }
    }
}
```

---

# 16. Export wallet proof generation

In `wallet-core/src/lib.rs`:

add:

```rust
mod presentation;
```

add these imports:

```rust
use did_resolver::DidDocument;

use domain_model::{
    IssuerDefinitionEnvelopeV1,
    PresentationEnvelopeV1,
    VerifierRequestEnvelopeV1,
};
```

and inside `impl WalletCore` add:

```rust
/// creates the proof only after the caller has obtained explicit user consent.
///
/// milestone 6 will place the consent screen immediately before this call.
pub fn create_compound_presentation_after_consent(
    &self,
    request:
        &VerifierRequestEnvelopeV1,
    verifier_did:
        &DidDocument,
    education_did:
        &DidDocument,
    education_definition:
        &IssuerDefinitionEnvelopeV1,
    employment_did:
        &DidDocument,
    employment_definition:
        &IssuerDefinitionEnvelopeV1,
    now:
        i64,
) -> Result<
    PresentationEnvelopeV1,
    WalletError,
> {
    presentation::create_after_consent(
        self,
        request,
        verifier_did,
        education_did,
        education_definition,
        employment_did,
        employment_definition,
        now,
    )
}
```

Proof generation still occurs entirely inside Rust.

---

# 17. Create verifier-core

Create:

```text
crates/verifier-core/Cargo.toml
```

```toml
[package]
name = "verifier-core"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
axum.workspace = true
chacha20poly1305.workspace = true
credential-profiles = { path = "../credential-profiles" }
crypto-adapter = { path = "../crypto-adapter" }
did-resolver = { path = "../did-resolver" }
domain-model = { path = "../domain-model" }
issuer-definition = { path = "../issuer-definition" }
protocol = { path = "../protocol" }
rand_core.workspace = true
request-auth = { path = "../request-auth" }
rusqlite.workspace = true
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
trust-policy = { path = "../trust-policy" }
uuid.workspace = true
zeroize.workspace = true
```

---

# 18. Verifier models

Create:

```text
crates/verifier-core/src/model.rs
```

```rust
use std::{
    net::SocketAddr,
    path::PathBuf,
};

use domain_model::{
    Audience,
    Did,
    VerificationMethodId,
};

use serde::{
    Deserialize,
    Serialize,
};

pub const VERIFIER_SERVICE_CONFIG_VERSION:
    &str =
    "PPDIDZKP-VERIFIER-SERVICE-V1";

pub const VERIFIER_SERVICE_ID:
    &str =
    "verifier-service";

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct PersistedVerifierConfigV1 {
    pub version: String,
    pub service_id: String,
    pub verifier_did: Did,
    pub audience: Audience,
    pub verification_method_id: VerificationMethodId,
}

#[derive(
    Clone,
    Debug,
)]
pub struct VerifierBootstrapConfig {
    pub state_dir: PathBuf,
    pub master_secret_file: PathBuf,

    pub verifier_did: String,
    pub audience: String,

    pub education_did_file: PathBuf,
    pub education_definition_file: PathBuf,

    pub employment_did_file: PathBuf,
    pub employment_definition_file: PathBuf,
}

#[derive(
    Clone,
    Debug,
)]
pub struct VerifierServeConfig {
    pub state_dir: PathBuf,
    pub master_secret_file: PathBuf,

    pub listen: SocketAddr,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct VerifierBootstrapSummary {
    pub verifier_did: String,

    pub education_definition_digest: String,

    pub employment_definition_digest: String,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct VerifierHealthResponseV1 {
    pub status: &'static str,
    pub service: &'static str,
}

#[derive(
    Clone,
    Debug,
    Default,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct CreateVerificationRequestV1 {
    pub minimum_annual_income_inr:
        Option<i64>,
}
```

---

# 19. Verifier error model

Create:

```text
crates/verifier-core/src/errors.rs
```

```rust
use std::io;

use crypto_adapter::CryptoAdapterError;

use domain_model::RequestStatus;

use request_auth::RequestAuthError;

use thiserror::Error;

#[derive(
    Debug,
    Error,
)]
pub enum VerifierCoreError {
    #[error("verifier state already exists")]
    StateAlreadyExists,

    #[error("verifier master secret already exists")]
    MasterSecretAlreadyExists,

    #[error("required verifier state is missing")]
    StateMissing,

    #[error("verifier state is malformed")]
    StateMalformed,

    #[error("verifier public configuration is inconsistent")]
    ConfigurationMismatch,

    #[error("verifier secret state authentication failed")]
    StateAuthenticationFailed,

    #[error("issuer material is invalid")]
    IssuerMaterialInvalid,

    #[error("trust registry is invalid")]
    TrustRegistryInvalid,

    #[error("verification request was not found")]
    RequestNotFound,

    #[error("verification request is no longer issued: {status}")]
    RequestNotIssued {
        status: RequestStatus,
    },

    #[error("verification request has expired")]
    RequestExpired,

    #[error("verification request has already been consumed")]
    RequestAlreadyUsed,

    #[error("submitted presentation context does not match stored request")]
    RequestContextMismatch,

    #[error("configured issuer is not currently trusted")]
    TrustedIssuerUnavailable,

    #[error("minimum annual income threshold is outside supported range")]
    InvalidIncomeThreshold,

    #[error("stored verification request failed integrity checks")]
    RequestStoreCorrupt,

    #[error(transparent)]
    RequestAuth(
        #[from]
        RequestAuthError,
    ),

    #[error(transparent)]
    Crypto(
        #[from]
        CryptoAdapterError,
    ),

    #[error("verifier database operation failed")]
    Database(
        #[from]
        rusqlite::Error,
    ),

    #[error("verifier filesystem operation failed")]
    Io(
        #[from]
        io::Error,
    ),
}
```

---

# 20. Verifier secret-state encryption

Create:

```text
crates/verifier-core/src/secret_state.rs
```

```rust
use std::{
    fs::{
        self,
        OpenOptions,
    },
    io::Write,
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use chacha20poly1305::{
    XChaCha20Poly1305,
    XNonce,
    aead::{
        Aead,
        KeyInit,
        Payload,
    },
};

use rand_core::{
    OsRng,
    RngCore,
};

use serde::{
    Deserialize,
    Serialize,
};

use zeroize::Zeroizing;

use crate::VerifierCoreError;

const SECRET_VERSION:
    &str =
    "PPDIDZKP-VERIFIER-SECRET-V1";

const MASTER_SECRET_BYTES:
    usize =
    32;

const NONCE_BYTES:
    usize =
    24;

pub(crate) struct VerifierMasterSecret(
    Zeroizing<
        [u8; MASTER_SECRET_BYTES],
    >,
);

impl VerifierMasterSecret {
    pub(crate) fn generate(
    ) -> Self {
        let mut bytes =
            [0_u8; MASTER_SECRET_BYTES];

        OsRng.fill_bytes(
            &mut bytes,
        );

        Self(
            Zeroizing::new(
                bytes,
            ),
        )
    }

    pub(crate) fn load(
        path: &Path,
    ) -> Result<
        Self,
        VerifierCoreError,
    > {
        let text =
            fs::read_to_string(
                path,
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMissing
                },
            )?;

        let bytes =
            protocol::decode_base64url_exact::<
                MASTER_SECRET_BYTES,
            >(
                "verifier_master_secret",
                text.trim(),
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMalformed
                },
            )?;

        Ok(
            Self(
                Zeroizing::new(
                    bytes,
                ),
            ),
        )
    }

    pub(crate) fn write_new(
        &self,
        path: &Path,
    ) -> Result<(), VerifierCoreError> {
        if path.exists() {
            return Err(
                VerifierCoreError::MasterSecretAlreadyExists,
            );
        }

        if let Some(parent) =
            path.parent()
        {
            fs::create_dir_all(
                parent,
            )?;
        }

        let mut options =
            OpenOptions::new();

        options
            .write(
                true,
            )
            .create_new(
                true,
            );

        #[cfg(unix)]
        options.mode(
            0o600,
        );

        let mut file =
            options.open(
                path,
            )?;

        file.write_all(
            protocol::encode_base64url_no_pad(
                &*self.0,
            )
            .as_bytes(),
        )?;

        file.write_all(
            b"\n",
        )?;

        file.sync_all()?;

        Ok(())
    }

    fn as_bytes(
        &self,
    ) -> &[u8; MASTER_SECRET_BYTES] {
        &self.0
    }
}

pub(crate) struct VerifierSecretMetadata<'a> {
    pub service_id: &'a str,
    pub object_type: &'a str,
    pub key_id: &'a str,
    pub verifier_did: &'a str,
    pub audience: &'a str,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub(crate) struct EncryptedVerifierSecretV1 {
    version: String,
    service_id: String,
    object_type: String,
    key_id: String,
    nonce: String,
    ciphertext: String,
}

pub(crate) fn encrypt_secret(
    master:
        &VerifierMasterSecret,
    metadata:
        &VerifierSecretMetadata<'_>,
    plaintext:
        &[u8],
) -> Result<
    EncryptedVerifierSecretV1,
    VerifierCoreError,
> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(
            master.as_bytes(),
        )
        .map_err(
            |_| {
                VerifierCoreError::StateAuthenticationFailed
            },
        )?;

    let mut nonce =
        [0_u8; NONCE_BYTES];

    OsRng.fill_bytes(
        &mut nonce,
    );

    let aad =
        aad(
            metadata,
        );

    let ciphertext =
        cipher
            .encrypt(
                &XNonce::from(
                    nonce,
                ),

                Payload {
                    msg:
                        plaintext,

                    aad:
                        &aad,
                },
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateAuthenticationFailed
                },
            )?;

    Ok(
        EncryptedVerifierSecretV1 {
            version:
                SECRET_VERSION
                    .to_owned(),

            service_id:
                metadata
                    .service_id
                    .to_owned(),

            object_type:
                metadata
                    .object_type
                    .to_owned(),

            key_id:
                metadata
                    .key_id
                    .to_owned(),

            nonce:
                protocol::encode_base64url_no_pad(
                    &nonce,
                ),

            ciphertext:
                protocol::encode_base64url_no_pad(
                    &ciphertext,
                ),
        },
    )
}

pub(crate) fn decrypt_secret(
    master:
        &VerifierMasterSecret,
    metadata:
        &VerifierSecretMetadata<'_>,
    envelope:
        &EncryptedVerifierSecretV1,
) -> Result<
    Vec<u8>,
    VerifierCoreError,
> {
    if envelope.version
        != SECRET_VERSION
        || envelope.service_id
            != metadata.service_id
        || envelope.object_type
            != metadata.object_type
        || envelope.key_id
            != metadata.key_id
    {
        return Err(
            VerifierCoreError::StateAuthenticationFailed,
        );
    }

    let nonce =
        protocol::decode_base64url_exact::<
            NONCE_BYTES,
        >(
            "verifier_secret.nonce",
            &envelope.nonce,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let ciphertext =
        protocol::decode_base64url_no_pad(
            "verifier_secret.ciphertext",
            &envelope.ciphertext,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(
            master.as_bytes(),
        )
        .map_err(
            |_| {
                VerifierCoreError::StateAuthenticationFailed
            },
        )?;

    let aad =
        aad(
            metadata,
        );

    cipher
        .decrypt(
            &XNonce::from(
                nonce,
            ),

            Payload {
                msg:
                    &ciphertext,

                aad:
                    &aad,
            },
        )
        .map_err(
            |_| {
                VerifierCoreError::StateAuthenticationFailed
            },
        )
}

pub(crate) fn write_encrypted(
    path: &Path,
    envelope:
        &EncryptedVerifierSecretV1,
) -> Result<(), VerifierCoreError> {
    let bytes =
        serde_json::to_vec_pretty(
            envelope,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    atomic_write(
        path,
        &bytes,
    )
}

pub(crate) fn read_encrypted(
    path: &Path,
) -> Result<
    EncryptedVerifierSecretV1,
    VerifierCoreError,
> {
    let bytes =
        fs::read(
            path,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMissing
            },
        )?;

    serde_json::from_slice(
        &bytes,
    )
    .map_err(
        |_| {
            VerifierCoreError::StateMalformed
        },
    )
}

fn aad(
    metadata:
        &VerifierSecretMetadata<'_>,
) -> Vec<u8> {
    format!(
        "{SECRET_VERSION}\0{}\0{}\0{}\0{}\0{}",
        metadata.service_id,
        metadata.object_type,
        metadata.key_id,
        metadata.verifier_did,
        metadata.audience,
    )
    .into_bytes()
}

fn atomic_write(
    path: &Path,
    bytes: &[u8],
) -> Result<(), VerifierCoreError> {
    let mut random =
        [0_u8; 8];

    OsRng.fill_bytes(
        &mut random,
    );

    let temporary =
        path.with_extension(
            format!(
                "tmp-{}",
                protocol::encode_base64url_no_pad(
                    &random,
                ),
            ),
        );

    {
        let mut file =
            OpenOptions::new()
                .write(
                    true,
                )
                .create_new(
                    true,
                )
                .open(
                    &temporary,
                )?;

        file.write_all(
            bytes,
        )?;

        file.sync_all()?;
    }

    fs::rename(
        &temporary,
        path,
    )?;

    #[cfg(unix)]
    if let Some(parent) =
        path.parent()
    {
        fs::File::open(
            parent,
        )?
        .sync_all()?;
    }

    Ok(())
}
```

Notice DID and audience are authenticated as part of key-envelope AAD. A modified public verifier config therefore cannot silently cause the legitimate private key to sign a new attacker-selected audience.

---

# 21. SQLite replay/request store

Create:

```text
crates/verifier-core/src/request_store.rs
```

```rust
use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use domain_model::{
    RequestId,
    RequestStatus,
    VerificationRequestStateV1,
    VerifierRequestEnvelopeV1,
};

use rusqlite::{
    Connection,
    OptionalExtension,
    params,
};

use crate::VerifierCoreError;

const DATABASE_VERSION:
    i64 =
    1;

const SCHEMA:
    &str =
    r#"
CREATE TABLE verification_requests (
    request_id TEXT PRIMARY KEY,

    canonical_request_json BLOB NOT NULL,

    request_digest TEXT NOT NULL,

    envelope_json TEXT NOT NULL,

    status TEXT NOT NULL
        CHECK(status IN ('ISSUED', 'CONSUMED', 'EXPIRED')),

    created_at INTEGER NOT NULL,

    expires_at INTEGER NOT NULL,

    consumed_at INTEGER
);

CREATE INDEX verification_requests_status_idx
ON verification_requests(status);
"#;

#[derive(Clone)]
pub(crate) struct RequestStore {
    path:
        PathBuf,
}

pub(crate) struct StoredRequest {
    pub envelope:
        VerifierRequestEnvelopeV1,

    pub status:
        RequestStatus,
}

impl RequestStore {
    pub(crate) fn create_new(
        path: &Path,
    ) -> Result<Self, VerifierCoreError> {
        if path.exists() {
            return Err(
                VerifierCoreError::StateAlreadyExists,
            );
        }

        let connection =
            Connection::open(
                path,
            )?;

        #[cfg(unix)]
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(
                0o600,
            ),
        )?;

        configure(
            &connection,
        )?;

        connection.execute_batch(
            SCHEMA,
        )?;

        connection.pragma_update(
            None,
            "user_version",
            DATABASE_VERSION,
        )?;

        Ok(
            Self {
                path:
                    path.to_path_buf(),
            },
        )
    }

    pub(crate) fn open_existing(
        path: &Path,
    ) -> Result<Self, VerifierCoreError> {
        if !path.is_file() {
            return Err(
                VerifierCoreError::StateMissing,
            );
        }

        let connection =
            Connection::open(
                path,
            )?;

        configure(
            &connection,
        )?;

        let version:
            i64 =
            connection.query_row(
                "PRAGMA user_version",
                [],
                |row| row.get(0),
            )?;

        if version
            != DATABASE_VERSION
        {
            return Err(
                VerifierCoreError::StateMalformed,
            );
        }

        Ok(
            Self {
                path:
                    path.to_path_buf(),
            },
        )
    }

    pub(crate) fn insert(
        &self,
        envelope:
            &VerifierRequestEnvelopeV1,
    ) -> Result<(), VerifierCoreError> {
        let canonical =
            protocol::canonicalize_request_v1(
                &envelope.request,
            )?;

        let digest =
            protocol::request_digest(
                &envelope.request,
            )?;

        if envelope.request_digest
            != digest.to_base64url()
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        let envelope_json =
            serde_json::to_string(
                envelope,
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMalformed
                },
            )?;

        let connection =
            self.connection()?;

        connection.execute(
            r#"
            INSERT INTO verification_requests (
                request_id,
                canonical_request_json,
                request_digest,
                envelope_json,
                status,
                created_at,
                expires_at,
                consumed_at
            )
            VALUES (
                ?1,
                ?2,
                ?3,
                ?4,
                'ISSUED',
                ?5,
                ?6,
                NULL
            )
            "#,

            params![
                envelope
                    .request
                    .request_id
                    .as_str(),

                canonical,

                envelope
                    .request_digest,

                envelope_json,

                envelope
                    .request
                    .created_at,

                envelope
                    .request
                    .expires_at,
            ],
        )?;

        Ok(())
    }

    pub(crate) fn load(
        &self,
        request_id:
            &RequestId,
        now:
            i64,
    ) -> Result<
        StoredRequest,
        VerifierCoreError,
    > {
        let connection =
            self.connection()?;

        let row =
            connection
                .query_row(
                    r#"
                    SELECT
                        canonical_request_json,
                        request_digest,
                        envelope_json,
                        status,
                        created_at,
                        expires_at
                    FROM verification_requests
                    WHERE request_id = ?1
                    "#,

                    params![
                        request_id
                            .as_str(),
                    ],

                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(
                                0,
                            )?,

                            row.get::<_, String>(
                                1,
                            )?,

                            row.get::<_, String>(
                                2,
                            )?,

                            row.get::<_, String>(
                                3,
                            )?,

                            row.get::<_, i64>(
                                4,
                            )?,

                            row.get::<_, i64>(
                                5,
                            )?,
                        ))
                    },
                )
                .optional()?
                .ok_or(
                    VerifierCoreError::RequestNotFound,
                )?;

        let (
            stored_canonical,
            stored_digest,
            envelope_json,
            status,
            created_at,
            expires_at,
        ) =
            row;

        let mut status =
            parse_status(
                &status,
            )?;

        if status
            == RequestStatus::Issued
            && now
                > expires_at
        {
            connection.execute(
                r#"
                UPDATE verification_requests
                SET status = 'EXPIRED'
                WHERE request_id = ?1
                  AND status = 'ISSUED'
                "#,

                params![
                    request_id
                        .as_str(),
                ],
            )?;

            status =
                RequestStatus::Expired;
        }

        let envelope =
            serde_json::from_str::<
                VerifierRequestEnvelopeV1,
            >(
                &envelope_json,
            )
            .map_err(
                |_| {
                    VerifierCoreError::RequestStoreCorrupt
                },
            )?;

        if envelope
            .request
            .request_id
            != *request_id
            || envelope
                .request
                .created_at
                != created_at
            || envelope
                .request
                .expires_at
                != expires_at
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        let canonical =
            protocol::canonicalize_request_v1(
                &envelope.request,
            )?;

        let digest =
            protocol::request_digest(
                &envelope.request,
            )?
            .to_base64url();

        if canonical
            != stored_canonical
            || digest
                != stored_digest
            || envelope
                .request_digest
                != stored_digest
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        Ok(
            StoredRequest {
                envelope,
                status,
            },
        )
    }

    pub(crate) fn state(
        &self,
        request_id:
            &RequestId,
        now:
            i64,
    ) -> Result<
        VerificationRequestStateV1,
        VerifierCoreError,
    > {
        let stored =
            self.load(
                request_id,
                now,
            )?;

        Ok(
            VerificationRequestStateV1 {
                envelope:
                    stored.envelope,

                status:
                    stored.status,
            },
        )
    }

    /// atomic replay-protection transition.
    pub(crate) fn consume(
        &self,
        request_id:
            &RequestId,
        now:
            i64,
    ) -> Result<bool, VerifierCoreError> {
        let connection =
            self.connection()?;

        let changed =
            connection.execute(
                r#"
                UPDATE verification_requests
                SET
                    status = 'CONSUMED',
                    consumed_at = ?1
                WHERE request_id = ?2
                  AND status = 'ISSUED'
                  AND expires_at >= ?1
                "#,

                params![
                    now,
                    request_id
                        .as_str(),
                ],
            )?;

        Ok(
            changed
                == 1,
        )
    }

    fn connection(
        &self,
    ) -> Result<Connection, VerifierCoreError> {
        let connection =
            Connection::open(
                &self.path,
            )?;

        configure(
            &connection,
        )?;

        Ok(connection)
    }
}

fn configure(
    connection:
        &Connection,
) -> Result<(), VerifierCoreError> {
    connection.busy_timeout(
        Duration::from_secs(
            5,
        ),
    )?;

    connection.pragma_update(
        None,
        "journal_mode",
        "WAL",
    )?;

    connection.pragma_update(
        None,
        "synchronous",
        "FULL",
    )?;

    connection.pragma_update(
        None,
        "foreign_keys",
        "ON",
    )?;

    Ok(())
}

fn parse_status(
    status:
        &str,
) -> Result<
    RequestStatus,
    VerifierCoreError,
> {
    match status {
        "ISSUED" =>
            Ok(
                RequestStatus::Issued,
            ),

        "CONSUMED" =>
            Ok(
                RequestStatus::Consumed,
            ),

        "EXPIRED" =>
            Ok(
                RequestStatus::Expired,
            ),

        _ =>
            Err(
                VerifierCoreError::RequestStoreCorrupt,
            ),
    }
}
```

The replay protection is the required compare-and-set:

```sql
UPDATE verification_requests
SET status='CONSUMED'
WHERE request_id=? AND status='ISSUED';
```

Only one concurrent request can change exactly one row.

---

# 22. Verifier core implementation

Create:

```text
crates/verifier-core/src/core.rs
```

```rust
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use credential_profiles::{
    education,
    employment_income,
};

use crypto_adapter::{
    BbsIssuerPublic,
    compile_presentation_schema,
    decode_presentation_bounded,
    verify_decoded_presentation,
};

use did_resolver::{
    DidDocument,
    VerificationMethod,
    VerificationRelationship,
    VerificationRelationshipEntry,
};

use domain_model::{
    Audience,
    CredentialProfileId,
    CredentialProfileVersion,
    Did,
    EducationPolicyV1,
    EmploymentPolicyV1,
    HolderBindingVerificationResultV1,
    IssuerDefinitionEnvelopeV1,
    IssuerVerificationResultV1,
    PolicyId,
    PolicyVersion,
    PredicateVerificationResultV1,
    PresentationEnvelopeV1,
    ProofProfileId,
    RequestId,
    RequestNonce,
    RequestStatus,
    RequestVerificationResultV1,
    RequestVersion,
    RevocationStatus,
    VerificationMethodId,
    VerificationPolicyV1,
    VerificationRequestStateV1,
    VerificationRequestV1,
    VerificationResultV1,
    VerifierContextV1,
    VerifierRequestEnvelopeV1,
};

use issuer_definition::{
    Ed25519SigningKey,
    authenticate_issuer_definition,
};

use rand_core::{
    OsRng,
    RngCore,
};

use request_auth::{
    authenticate_verifier_request,
    sign_verifier_request,
};

use trust_policy::{
    TrustDecision,
    TrustRegistry,
    TrustStatus,
    TrustedIssuerDefinition,
};

use uuid::Uuid;

use crate::{
    CreateVerificationRequestV1,
    PersistedVerifierConfigV1,
    RequestStore,
    VerifierBootstrapConfig,
    VerifierBootstrapSummary,
    VerifierCoreError,
    VerifierMasterSecret,
    VerifierSecretMetadata,
    VerifierServeConfig,
    VERIFIER_SERVICE_CONFIG_VERSION,
    VERIFIER_SERVICE_ID,
    decrypt_secret,
    encrypt_secret,
    read_encrypted,
    write_encrypted,
};

const SERVICE_CONFIG_FILE:
    &str =
    "service-config.json";

const DID_DOCUMENT_FILE:
    &str =
    "did.json";

const ED25519_STATE_FILE:
    &str =
    "ed25519-key.enc.json";

const EDUCATION_DID_FILE:
    &str =
    "education-did.json";

const EDUCATION_DEFINITION_FILE:
    &str =
    "education-definition.json";

const EMPLOYMENT_DID_FILE:
    &str =
    "employment-did.json";

const EMPLOYMENT_DEFINITION_FILE:
    &str =
    "employment-definition.json";

const TRUST_FILE:
    &str =
    "trust-registry.json";

const REQUEST_DATABASE_FILE:
    &str =
    "verification-requests.db";

const ED25519_SECRET_VERSION:
    &str =
    "PPDIDZKP-VERIFIER-ED25519-V1";

#[derive(
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
struct Ed25519SecretV1 {
    version: String,
    secret_key: String,
}

#[derive(Clone)]
struct IssuerMaterial {
    did_document:
        DidDocument,

    definition:
        IssuerDefinitionEnvelopeV1,

    public:
        BbsIssuerPublic,
}

#[derive(Clone)]
pub struct VerifierCore {
    inner:
        Arc<
            VerifierCoreInner,
        >,
}

struct VerifierCoreInner {
    config:
        PersistedVerifierConfigV1,

    did_document:
        DidDocument,

    request_signing_key:
        Ed25519SigningKey,

    education:
        IssuerMaterial,

    employment:
        IssuerMaterial,

    trust:
        TrustRegistry,

    requests:
        RequestStore,
}

pub fn bootstrap_verifier(
    config:
        VerifierBootstrapConfig,
) -> Result<
    VerifierBootstrapSummary,
    VerifierCoreError,
> {
    if config
        .state_dir
        .exists()
    {
        return Err(
            VerifierCoreError::StateAlreadyExists,
        );
    }

    if config
        .master_secret_file
        .exists()
    {
        return Err(
            VerifierCoreError::MasterSecretAlreadyExists,
        );
    }

    let result =
        bootstrap_inner(
            &config,
        );

    if result.is_err() {
        let _ =
            fs::remove_dir_all(
                &config.state_dir,
            );

        let _ =
            fs::remove_file(
                &config.master_secret_file,
            );
    }

    result
}

fn bootstrap_inner(
    config:
        &VerifierBootstrapConfig,
) -> Result<
    VerifierBootstrapSummary,
    VerifierCoreError,
> {
    fs::create_dir_all(
        &config.state_dir,
    )?;

    let now =
        unix_seconds()?;

    let education =
        load_issuer_material(
            &config
                .education_did_file,

            &config
                .education_definition_file,

            now,

            education::PROFILE_ID,

            education::PROFILE_VERSION,
        )?;

    let employment =
        load_issuer_material(
            &config
                .employment_did_file,

            &config
                .employment_definition_file,

            now,

            employment_income::PROFILE_ID,

            employment_income::PROFILE_VERSION,
        )?;

    let verifier_did =
        Did::new(
            config
                .verifier_did
                .clone(),
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let audience =
        Audience::new(
            config
                .audience
                .clone(),
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let verification_method_id =
        VerificationMethodId::new(
            format!(
                "{}#request-auth-key",
                verifier_did
            ),
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let signing_key =
        Ed25519SigningKey::generate();

    let did_document =
        build_verifier_did(
            verifier_did.clone(),
            verification_method_id
                .clone(),
            &signing_key,
        );

    let persisted =
        PersistedVerifierConfigV1 {
            version:
                VERIFIER_SERVICE_CONFIG_VERSION
                    .to_owned(),

            service_id:
                VERIFIER_SERVICE_ID
                    .to_owned(),

            verifier_did:
                verifier_did.clone(),

            audience:
                audience.clone(),

            verification_method_id:
                verification_method_id
                    .clone(),
        };

    let trust_entries =
        vec![
            trust_entry(
                &education,
            ),

            trust_entry(
                &employment,
            ),
        ];

    TrustRegistry::new(
        trust_entries
            .clone(),
    )
    .map_err(
        |_| {
            VerifierCoreError::TrustRegistryInvalid
        },
    )?;

    let master =
        VerifierMasterSecret::generate();

    let secret =
        Ed25519SecretV1 {
            version:
                ED25519_SECRET_VERSION
                    .to_owned(),

            secret_key:
                protocol::encode_base64url_no_pad(
                    &signing_key
                        .to_secret_bytes(),
                ),
        };

    let plaintext =
        serde_json::to_vec(
            &secret,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let metadata =
        VerifierSecretMetadata {
            service_id:
                VERIFIER_SERVICE_ID,

            object_type:
                "request-signing-key",

            key_id:
                verification_method_id
                    .as_str(),

            verifier_did:
                verifier_did
                    .as_str(),

            audience:
                audience
                    .as_str(),
        };

    let encrypted =
        encrypt_secret(
            &master,
            &metadata,
            &plaintext,
        )?;

    write_json_new(
        &config
            .state_dir
            .join(
                SERVICE_CONFIG_FILE,
            ),

        &persisted,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                DID_DOCUMENT_FILE,
            ),

        &did_document,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                EDUCATION_DID_FILE,
            ),

        &education
            .did_document,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                EDUCATION_DEFINITION_FILE,
            ),

        &education
            .definition,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                EMPLOYMENT_DID_FILE,
            ),

        &employment
            .did_document,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                EMPLOYMENT_DEFINITION_FILE,
            ),

        &employment
            .definition,
    )?;

    write_json_new(
        &config
            .state_dir
            .join(
                TRUST_FILE,
            ),

        &trust_entries,
    )?;

    write_encrypted(
        &config
            .state_dir
            .join(
                ED25519_STATE_FILE,
            ),

        &encrypted,
    )?;

    RequestStore::create_new(
        &config
            .state_dir
            .join(
                REQUEST_DATABASE_FILE,
            ),
    )?;

    master.write_new(
        &config
            .master_secret_file,
    )?;

    Ok(
        VerifierBootstrapSummary {
            verifier_did:
                verifier_did
                    .to_string(),

            education_definition_digest:
                education
                    .definition
                    .definition_digest
                    .as_str()
                    .to_owned(),

            employment_definition_digest:
                employment
                    .definition
                    .definition_digest
                    .as_str()
                    .to_owned(),
        },
    )
}

pub fn load_verifier(
    config:
        &VerifierServeConfig,
) -> Result<
    VerifierCore,
    VerifierCoreError,
> {
    if !config
        .state_dir
        .is_dir()
    {
        return Err(
            VerifierCoreError::StateMissing,
        );
    }

    let persisted =
        read_json::<
            PersistedVerifierConfigV1,
        >(
            &config
                .state_dir
                .join(
                    SERVICE_CONFIG_FILE,
                ),
        )?;

    if persisted.version
        != VERIFIER_SERVICE_CONFIG_VERSION
        || persisted.service_id
            != VERIFIER_SERVICE_ID
    {
        return Err(
            VerifierCoreError::ConfigurationMismatch,
        );
    }

    let did_document =
        read_json::<
            DidDocument,
        >(
            &config
                .state_dir
                .join(
                    DID_DOCUMENT_FILE,
                ),
        )?;

    if did_document.id
        != persisted
            .verifier_did
    {
        return Err(
            VerifierCoreError::ConfigurationMismatch,
        );
    }

    let master =
        VerifierMasterSecret::load(
            &config
                .master_secret_file,
        )?;

    let metadata =
        VerifierSecretMetadata {
            service_id:
                VERIFIER_SERVICE_ID,

            object_type:
                "request-signing-key",

            key_id:
                persisted
                    .verification_method_id
                    .as_str(),

            verifier_did:
                persisted
                    .verifier_did
                    .as_str(),

            audience:
                persisted
                    .audience
                    .as_str(),
        };

    let encrypted =
        read_encrypted(
            &config
                .state_dir
                .join(
                    ED25519_STATE_FILE,
                ),
        )?;

    let plaintext =
        decrypt_secret(
            &master,
            &metadata,
            &encrypted,
        )?;

    let secret =
        serde_json::from_slice::<
            Ed25519SecretV1,
        >(
            &plaintext,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    if secret.version
        != ED25519_SECRET_VERSION
    {
        return Err(
            VerifierCoreError::StateMalformed,
        );
    }

    let secret_key =
        protocol::decode_base64url_exact::<
            32,
        >(
            "verifier.ed25519.secret_key",
            &secret.secret_key,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let signing_key =
        Ed25519SigningKey::from_secret_bytes(
            secret_key,
        );

    let method =
        did_document
            .verification_method_for_relationship(
                &persisted
                    .verification_method_id,

                VerificationRelationship::Authentication,
            )
            .map_err(
                |_| {
                    VerifierCoreError::ConfigurationMismatch
                },
            )?;

    if signing_key
        .public_key()
        .to_jwk()
        != method
            .public_key_jwk
    {
        return Err(
            VerifierCoreError::ConfigurationMismatch,
        );
    }

    let now =
        unix_seconds()?;

    let education =
        load_issuer_material(
            &config
                .state_dir
                .join(
                    EDUCATION_DID_FILE,
                ),

            &config
                .state_dir
                .join(
                    EDUCATION_DEFINITION_FILE,
                ),

            now,

            education::PROFILE_ID,

            education::PROFILE_VERSION,
        )?;

    let employment =
        load_issuer_material(
            &config
                .state_dir
                .join(
                    EMPLOYMENT_DID_FILE,
                ),

            &config
                .state_dir
                .join(
                    EMPLOYMENT_DEFINITION_FILE,
                ),

            now,

            employment_income::PROFILE_ID,

            employment_income::PROFILE_VERSION,
        )?;

    let trust_entries =
        read_json::<
            Vec<
                TrustedIssuerDefinition,
            >,
        >(
            &config
                .state_dir
                .join(
                    TRUST_FILE,
                ),
        )?;

    let trust =
        TrustRegistry::new(
            trust_entries,
        )
        .map_err(
            |_| {
                VerifierCoreError::TrustRegistryInvalid
            },
        )?;

    let requests =
        RequestStore::open_existing(
            &config
                .state_dir
                .join(
                    REQUEST_DATABASE_FILE,
                ),
        )?;

    Ok(
        VerifierCore {
            inner:
                Arc::new(
                    VerifierCoreInner {
                        config:
                            persisted,

                        did_document,

                        request_signing_key:
                            signing_key,

                        education,

                        employment,

                        trust,

                        requests,
                    },
                ),
        },
    )
}

impl VerifierCore {
    pub fn did_document(
        &self,
    ) -> DidDocument {
        self.inner
            .did_document
            .clone()
    }

    pub fn create_request(
        &self,
        options:
            CreateVerificationRequestV1,
        now:
            i64,
    ) -> Result<
        VerifierRequestEnvelopeV1,
        VerifierCoreError,
    > {
        let threshold =
            options
                .minimum_annual_income_inr
                .unwrap_or(
                    protocol::constants::DEFAULT_MINIMUM_ANNUAL_INCOME_INR,
                );

        if !(
            employment_income::ANNUAL_INCOME_INR_MIN
                ..=
            employment_income::ANNUAL_INCOME_INR_MAX
        )
            .contains(
                &threshold,
            )
        {
            return Err(
                VerifierCoreError::InvalidIncomeThreshold,
            );
        }

        if !self
            .issuer_is_trusted(
                &self
                    .inner
                    .education,
                now,
            )
            || !self
                .issuer_is_trusted(
                    &self
                        .inner
                        .employment,
                    now,
                )
        {
            return Err(
                VerifierCoreError::TrustedIssuerUnavailable,
            );
        }

        let mut nonce =
            [0_u8; 32];

        OsRng.fill_bytes(
            &mut nonce,
        );

        let request =
            VerificationRequestV1 {
                version:
                    RequestVersion::new(
                        protocol::constants::REQUEST_VERSION,
                    )
                    .map_err(
                        |_| {
                            VerifierCoreError::StateMalformed
                        },
                    )?,

                request_id:
                    RequestId::new(
                        Uuid::new_v4()
                            .to_string(),
                    )
                    .map_err(
                        |_| {
                            VerifierCoreError::StateMalformed
                        },
                    )?,

                verifier:
                    VerifierContextV1 {
                        did:
                            self
                                .inner
                                .config
                                .verifier_did
                                .clone(),

                        audience:
                            self
                                .inner
                                .config
                                .audience
                                .clone(),
                    },

                created_at:
                    now,

                expires_at:
                    now
                        + protocol::constants::REQUEST_DEFAULT_LIFETIME_SECONDS,

                verification_day:
                    now.div_euclid(
                        86_400,
                    ),

                nonce:
                    RequestNonce::new(
                        protocol::encode_request_nonce(
                            &nonce,
                        ),
                    )
                    .map_err(
                        |_| {
                            VerifierCoreError::StateMalformed
                        },
                    )?,

                proof_profile:
                    ProofProfileId::new(
                        protocol::constants::PROOF_PROFILE,
                    )
                    .map_err(
                        |_| {
                            VerifierCoreError::StateMalformed
                        },
                    )?,

                policy:
                    VerificationPolicyV1 {
                        policy_id:
                            PolicyId::new(
                                "employment-eligibility-v1",
                            )
                            .map_err(
                                |_| {
                                    VerifierCoreError::StateMalformed
                                },
                            )?,

                        policy_version:
                            PolicyVersion::new(
                                1,
                            ),

                        education:
                            EducationPolicyV1 {
                                credential_profile:
                                    CredentialProfileId::new(
                                        education::PROFILE_ID,
                                    )
                                    .map_err(
                                        |_| {
                                            VerifierCoreError::StateMalformed
                                        },
                                    )?,

                                accepted_definition_digests:
                                    vec![
                                        self
                                            .inner
                                            .education
                                            .definition
                                            .definition_digest
                                            .clone(),
                                    ],

                                minimum_isced_level:
                                    protocol::constants::MINIMUM_ISCED_LEVEL,

                                maximum_isced_level:
                                    protocol::constants::MAXIMUM_ISCED_LEVEL,
                            },

                        employment:
                            EmploymentPolicyV1 {
                                credential_profile:
                                    CredentialProfileId::new(
                                        employment_income::PROFILE_ID,
                                    )
                                    .map_err(
                                        |_| {
                                            VerifierCoreError::StateMalformed
                                        },
                                    )?,

                                accepted_definition_digests:
                                    vec![
                                        self
                                            .inner
                                            .employment
                                            .definition
                                            .definition_digest
                                            .clone(),
                                    ],

                                minimum_annual_income_inr:
                                    threshold,
                            },

                        require_same_holder_binding:
                            true,

                        require_current_validity:
                            true,
                    },
            };

        let envelope =
            sign_verifier_request(
                request,

                &self
                    .inner
                    .request_signing_key,

                &self
                    .inner
                    .config
                    .verification_method_id,
            )?;

        // persistence is complete before the request leaves the verifier.
        self.inner
            .requests
            .insert(
                &envelope,
            )?;

        Ok(envelope)
    }

    pub fn request_state(
        &self,
        request_id:
            &RequestId,
        now:
            i64,
    ) -> Result<
        VerificationRequestStateV1,
        VerifierCoreError,
    > {
        self.inner
            .requests
            .state(
                request_id,
                now,
            )
    }

    pub fn verify_presentation(
        &self,
        envelope:
            &PresentationEnvelopeV1,
        now:
            i64,
    ) -> Result<
        VerificationResultV1,
        VerifierCoreError,
    > {
        let stored =
            self.inner
                .requests
                .load(
                    &envelope
                        .request_id,

                    now,
                )?;

        match stored.status {
            RequestStatus::Issued => {}

            RequestStatus::Consumed => {
                return Err(
                    VerifierCoreError::RequestAlreadyUsed,
                );
            }

            RequestStatus::Expired => {
                return Err(
                    VerifierCoreError::RequestExpired,
                );
            }
        }

        if envelope.version
            != protocol::constants::PRESENTATION_ENVELOPE_VERSION
            || envelope.request_digest
                != stored
                    .envelope
                    .request_digest
            || envelope.proof_profile
                != stored
                    .envelope
                    .request
                    .proof_profile
        {
            return Err(
                VerifierCoreError::RequestContextMismatch,
            );
        }

        authenticate_verifier_request(
            &stored
                .envelope,

            &self
                .inner
                .did_document,

            now,
        )?;

        authenticate_issuer_definition(
            &self
                .inner
                .education
                .definition,

            &self
                .inner
                .education
                .did_document,

            now,
        )
        .map_err(
            |_| {
                VerifierCoreError::IssuerMaterialInvalid
            },
        )?;

        authenticate_issuer_definition(
            &self
                .inner
                .employment
                .definition,

            &self
                .inner
                .employment
                .did_document,

            now,
        )
        .map_err(
            |_| {
                VerifierCoreError::IssuerMaterialInvalid
            },
        )?;

        let request =
            &stored
                .envelope
                .request;

        if !request
            .policy
            .education
            .accepted_definition_digests
            .contains(
                &self
                    .inner
                    .education
                    .definition
                    .definition_digest,
            )
            || !request
                .policy
                .employment
                .accepted_definition_digests
                .contains(
                    &self
                        .inner
                        .employment
                        .definition
                        .definition_digest,
                )
        {
            return Err(
                VerifierCoreError::RequestContextMismatch,
            );
        }

        let education_trust =
            self.inner
                .trust
                .evaluate(
                    &self
                        .inner
                        .education
                        .definition
                        .definition,

                    &self
                        .inner
                        .education
                        .definition
                        .definition_digest,

                    now,
                );

        let employment_trust =
            self.inner
                .trust
                .evaluate(
                    &self
                        .inner
                        .employment
                        .definition
                        .definition,

                    &self
                        .inner
                        .employment
                        .definition
                        .definition_digest,

                    now,
                );

        let schema =
            compile_presentation_schema(
                &self
                    .inner
                    .education
                    .public,

                &self
                    .inner
                    .employment
                    .public,

                request,
            )?;

        let presentation =
            decode_presentation_bounded(
                &envelope.version,

                envelope
                    .proof_profile
                    .as_str(),

                &envelope
                    .presentation,

                &schema,
            )?;

        verify_decoded_presentation(
            &presentation,
            &schema,
            request,
        )?;

        let education_trusted =
            education_trust
                .is_trusted();

        let employment_trusted =
            employment_trust
                .is_trusted();

        let trusted =
            education_trusted
                && employment_trusted;

        let mut reason_codes =
            Vec::new();

        if !education_trusted {
            reason_codes.push(
                "EDUCATION_ISSUER_NOT_TRUSTED"
                    .to_owned(),
            );
        }

        if !employment_trusted {
            reason_codes.push(
                "EMPLOYMENT_ISSUER_NOT_TRUSTED"
                    .to_owned(),
            );
        }

        // the compound proof itself establishes every predicate below.
        let policy_satisfied =
            true;

        let overall =
            trusted
                && policy_satisfied;

        if overall
            && !self
                .inner
                .requests
                .consume(
                    &request
                        .request_id,

                    now,
                )?
        {
            return Err(
                VerifierCoreError::RequestAlreadyUsed,
            );
        }

        Ok(
            VerificationResultV1 {
                version:
                    protocol::constants::VERIFICATION_RESULT_VERSION
                        .to_owned(),

                request:
                    RequestVerificationResultV1 {
                        authenticated:
                            true,

                        fresh:
                            true,

                        not_expired:
                            true,

                        not_previously_consumed:
                            true,
                    },

                cryptographic_proof_valid:
                    true,

                issuers:
                    vec![
                        IssuerVerificationResultV1 {
                            role:
                                "education"
                                    .to_owned(),

                            did_resolved:
                                true,

                            credential_definition_authenticated:
                                true,

                            trusted_for_profile:
                                education_trusted,
                        },

                        IssuerVerificationResultV1 {
                            role:
                                "employment"
                                    .to_owned(),

                            did_resolved:
                                true,

                            credential_definition_authenticated:
                                true,

                            trusted_for_profile:
                                employment_trusted,
                        },
                    ],

                holder_binding:
                    HolderBindingVerificationResultV1 {
                        same_hidden_binding:
                            true,
                    },

                predicates:
                    PredicateVerificationResultV1 {
                        minimum_education_level:
                            true,

                        minimum_income:
                            true,

                        education_currently_valid:
                            true,

                        employment_currently_valid:
                            true,
                    },

                revocation_status:
                    RevocationStatus::NotChecked,

                policy_satisfied,

                overall,

                reason_codes,
            },
        )
    }

    fn issuer_is_trusted(
        &self,
        material:
            &IssuerMaterial,
        now:
            i64,
    ) -> bool {
        self.inner
            .trust
            .evaluate(
                &material
                    .definition
                    .definition,

                &material
                    .definition
                    .definition_digest,

                now,
            )
            == TrustDecision::Trusted
    }
}

fn load_issuer_material(
    did_file:
        &Path,
    definition_file:
        &Path,
    now:
        i64,
    profile_id:
        &'static str,
    profile_version:
        u32,
) -> Result<
    IssuerMaterial,
    VerifierCoreError,
> {
    let did_document =
        read_json::<
            DidDocument,
        >(
            did_file,
        )?;

    let definition =
        read_json::<
            IssuerDefinitionEnvelopeV1,
        >(
            definition_file,
        )?;

    authenticate_issuer_definition(
        &definition,
        &did_document,
        now,
    )
    .map_err(
        |_| {
            VerifierCoreError::IssuerMaterialInvalid
        },
    )?;

    if definition
        .definition
        .credential_profile
        .as_str()
        != profile_id
        || definition
            .definition
            .credential_profile_version
            .get()
            != profile_version
    {
        return Err(
            VerifierCoreError::IssuerMaterialInvalid,
        );
    }

    let public =
        BbsIssuerPublic::from_json_value(
            &definition
                .definition
                .issuer_public,
        )
        .map_err(
            |_| {
                VerifierCoreError::IssuerMaterialInvalid
            },
        )?;

    Ok(
        IssuerMaterial {
            did_document,
            definition,
            public,
        },
    )
}

fn trust_entry(
    material:
        &IssuerMaterial,
) -> TrustedIssuerDefinition {
    TrustedIssuerDefinition {
        issuer_did:
            material
                .definition
                .definition
                .issuer_did
                .clone(),

        credential_profile:
            material
                .definition
                .definition
                .credential_profile
                .clone(),

        credential_profile_version:
            material
                .definition
                .definition
                .credential_profile_version,

        issuer_definition_digest:
            material
                .definition
                .definition_digest
                .clone(),

        verification_method_id:
            material
                .definition
                .definition
                .verification_method
                .clone(),

        trust_status:
            TrustStatus::Active,

        trust_valid_from:
            material
                .definition
                .definition
                .valid_from,

        trust_valid_until:
            Some(
                material
                    .definition
                    .definition
                    .valid_until,
            ),
    }
}

fn build_verifier_did(
    did:
        Did,
    method:
        VerificationMethodId,
    key:
        &Ed25519SigningKey,
) -> DidDocument {
    DidDocument {
        id:
            did.clone(),

        verification_method:
            vec![
                VerificationMethod {
                    id:
                        method.clone(),

                    method_type:
                        "JsonWebKey2020"
                            .to_owned(),

                    controller:
                        did,

                    public_key_jwk:
                        key
                            .public_key()
                            .to_jwk(),
                },
            ],

        authentication:
            vec![
                VerificationRelationshipEntry::Reference(
                    method
                        .as_str()
                        .to_owned(),
                ),
            ],

        assertion_method:
            vec![],
    }
}

fn unix_seconds(
) -> Result<i64, VerifierCoreError> {
    let seconds =
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMalformed
                },
            )?
            .as_secs();

    i64::try_from(
        seconds,
    )
    .map_err(
        |_| {
            VerifierCoreError::StateMalformed
        },
    )
}

fn write_json_new<
    T:
        serde::Serialize,
>(
    path:
        &Path,
    value:
        &T,
) -> Result<(), VerifierCoreError> {
    use std::io::Write;

    let bytes =
        serde_json::to_vec_pretty(
            value,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    let mut file =
        std::fs::OpenOptions::new()
            .write(
                true,
            )
            .create_new(
                true,
            )
            .open(
                path,
            )?;

    file.write_all(
        &bytes,
    )?;

    file.sync_all()?;

    Ok(())
}

fn read_json<
    T:
        for<'de>
        serde::Deserialize<'de>,
>(
    path:
        &Path,
) -> Result<
    T,
    VerifierCoreError,
> {
    let bytes =
        fs::read(
            path,
        )
        .map_err(
            |_| {
                VerifierCoreError::StateMissing
            },
        )?;

    serde_json::from_slice(
        &bytes,
    )
    .map_err(
        |_| {
            VerifierCoreError::StateMalformed
        },
    )
}
```

---

# 23. HTTP verifier service

Create:

```text
crates/verifier-core/src/http.rs
```

```rust
use axum::{
    Json,
    Router,
    extract::{
        Path,
        State,
    },
    http::StatusCode,
    response::{
        IntoResponse,
        Response,
    },
    routing::{
        get,
        post,
    },
};

use domain_model::{
    PresentationEnvelopeV1,
    RequestId,
    VerificationRequestStateV1,
    VerificationResultV1,
    VerifierRequestEnvelopeV1,
};

use serde::Serialize;

use tokio::net::TcpListener;

use crate::{
    CreateVerificationRequestV1,
    VerifierCore,
    VerifierCoreError,
    VerifierHealthResponseV1,
    VerifierServeConfig,
    load_verifier,
};

pub fn verifier_router(
    verifier:
        VerifierCore,
) -> Router {
    Router::new()
        .route(
            "/health",
            get(
                health,
            ),
        )
        .route(
            "/.well-known/did.json",
            get(
                did_document,
            ),
        )
        .route(
            "/v1/verification-requests",
            post(
                create_request,
            ),
        )
        .route(
            "/v1/verification-requests/{request_id}",
            get(
                get_request,
            ),
        )
        .route(
            "/v1/presentations",
            post(
                submit_presentation,
            ),
        )
        .with_state(
            verifier,
        )
}

pub async fn serve_verifier(
    config:
        VerifierServeConfig,
) -> Result<(), VerifierCoreError> {
    let listen =
        config.listen;

    // secret state and all trusted public material are authenticated before bind.
    let verifier =
        load_verifier(
            &config,
        )?;

    let listener =
        TcpListener::bind(
            listen,
        )
        .await
        .map_err(
            |_| {
                VerifierCoreError::StateMalformed
            },
        )?;

    axum::serve(
        listener,
        verifier_router(
            verifier,
        ),
    )
    .await
    .map_err(
        |_| {
            VerifierCoreError::StateMalformed
        },
    )
}

async fn health(
) -> Json<
    VerifierHealthResponseV1,
> {
    Json(
        VerifierHealthResponseV1 {
            status:
                "ok",

            service:
                crate::VERIFIER_SERVICE_ID,
        },
    )
}

async fn did_document(
    State(
        verifier,
    ):
        State<
            VerifierCore,
        >,
) -> Json<
    did_resolver::DidDocument,
> {
    Json(
        verifier
            .did_document(),
    )
}

async fn create_request(
    State(
        verifier,
    ):
        State<
            VerifierCore,
        >,
    Json(
        options,
    ):
        Json<
            CreateVerificationRequestV1,
        >,
) -> Result<
    Json<
        VerifierRequestEnvelopeV1,
    >,
    ApiError,
> {
    Ok(
        Json(
            verifier
                .create_request(
                    options,
                    unix_seconds()?,
                )?,
        ),
    )
}

async fn get_request(
    State(
        verifier,
    ):
        State<
            VerifierCore,
        >,
    Path(
        request_id,
    ):
        Path<
            String,
        >,
) -> Result<
    Json<
        VerificationRequestStateV1,
    >,
    ApiError,
> {
    let request_id =
        RequestId::new(
            request_id,
        )
        .map_err(
            |_| {
                ApiError::bad_request(
                    "INVALID_REQUEST_ID",
                    "request id is invalid",
                )
            },
        )?;

    Ok(
        Json(
            verifier
                .request_state(
                    &request_id,
                    unix_seconds()?,
                )?,
        ),
    )
}

async fn submit_presentation(
    State(
        verifier,
    ):
        State<
            VerifierCore,
        >,
    Json(
        envelope,
    ):
        Json<
            PresentationEnvelopeV1,
        >,
) -> Result<
    Json<
        VerificationResultV1,
    >,
    ApiError,
> {
    Ok(
        Json(
            verifier
                .verify_presentation(
                    &envelope,
                    unix_seconds()?,
                )?,
        ),
    )
}

#[derive(Debug)]
struct ApiError {
    status:
        StatusCode,

    code:
        &'static str,

    message:
        &'static str,
}

impl ApiError {
    fn bad_request(
        code:
            &'static str,
        message:
            &'static str,
    ) -> Self {
        Self {
            status:
                StatusCode::BAD_REQUEST,

            code,

            message,
        }
    }
}

#[derive(Serialize)]
struct ApiErrorBody {
    code:
        &'static str,

    message:
        &'static str,
}

impl From<
    VerifierCoreError,
> for ApiError {
    fn from(
        error:
            VerifierCoreError,
    ) -> Self {
        use crypto_adapter::CryptoAdapterError;

        match error {
            VerifierCoreError::RequestNotFound => {
                Self {
                    status:
                        StatusCode::NOT_FOUND,

                    code:
                        "REQUEST_NOT_FOUND",

                    message:
                        "verification request was not found",
                }
            }

            VerifierCoreError::RequestExpired => {
                Self {
                    status:
                        StatusCode::GONE,

                    code:
                        "REQUEST_EXPIRED",

                    message:
                        "verification request has expired",
                }
            }

            VerifierCoreError::RequestAlreadyUsed
            | VerifierCoreError::RequestNotIssued {
                ..
            } => {
                Self {
                    status:
                        StatusCode::CONFLICT,

                    code:
                        "REQUEST_ALREADY_USED",

                    message:
                        "verification request is no longer usable",
                }
            }

            VerifierCoreError::RequestContextMismatch => {
                Self::bad_request(
                    "REQUEST_CONTEXT_MISMATCH",
                    "presentation context does not match stored request",
                )
            }

            VerifierCoreError::InvalidIncomeThreshold => {
                Self::bad_request(
                    "INVALID_POLICY",
                    "minimum income threshold is unsupported",
                )
            }

            VerifierCoreError::Crypto(
                CryptoAdapterError::PresentationTooLarge,
            ) => {
                Self {
                    status:
                        StatusCode::PAYLOAD_TOO_LARGE,

                    code:
                        "PRESENTATION_TOO_LARGE",

                    message:
                        "presentation exceeds supported size",
                }
            }

            VerifierCoreError::Crypto(
                CryptoAdapterError::PresentationDeserializationFailed,
            ) => {
                Self::bad_request(
                    "PRESENTATION_DESERIALIZATION_FAILED",
                    "presentation could not be decoded",
                )
            }

            VerifierCoreError::Crypto(
                CryptoAdapterError::PresentationStructureInvalid,
            ) => {
                Self::bad_request(
                    "PRESENTATION_STRUCTURE_INVALID",
                    "presentation structure is invalid",
                )
            }

            VerifierCoreError::Crypto(
                CryptoAdapterError::PresentationCryptoInvalid,
            ) => {
                Self {
                    status:
                        StatusCode::UNPROCESSABLE_ENTITY,

                    code:
                        "PRESENTATION_CRYPTO_INVALID",

                    message:
                        "cryptographic presentation verification failed",
                }
            }

            VerifierCoreError::RequestAuth(_) => {
                Self::bad_request(
                    "REQUEST_AUTHENTICATION_FAILED",
                    "stored or submitted request authentication failed",
                )
            }

            VerifierCoreError::IssuerMaterialInvalid => {
                Self::bad_request(
                    "ISSUER_DEFINITION_AUTHENTICATION_FAILED",
                    "issuer credential definition authentication failed",
                )
            }

            _ => {
                Self {
                    status:
                        StatusCode::INTERNAL_SERVER_ERROR,

                    code:
                        "INTERNAL_ERROR",

                    message:
                        "verifier could not complete the request",
                }
            }
        }
    }
}

impl IntoResponse
    for ApiError
{
    fn into_response(
        self,
    ) -> Response {
        (
            self.status,

            Json(
                ApiErrorBody {
                    code:
                        self.code,

                    message:
                        self.message,
                },
            ),
        )
            .into_response()
    }
}

fn unix_seconds(
) -> Result<i64, ApiError> {
    use std::time::{
        SystemTime,
        UNIX_EPOCH,
    };

    let seconds =
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .map_err(
                |_| {
                    ApiError {
                        status:
                            StatusCode::INTERNAL_SERVER_ERROR,

                        code:
                            "INTERNAL_ERROR",

                        message:
                            "system clock is unavailable",
                    }
                },
            )?
            .as_secs();

    i64::try_from(
        seconds,
    )
    .map_err(
        |_| {
            ApiError {
                status:
                    StatusCode::INTERNAL_SERVER_ERROR,

                code:
                    "INTERNAL_ERROR",

                message:
                    "system clock is unavailable",
            }
        },
    )
}
```

---

# 24. verifier-core `lib.rs`

Create:

```text
crates/verifier-core/src/lib.rs
```

```rust
//! verifier request creation, trust evaluation, compound-proof verification
//! and atomic replay prevention

#![forbid(unsafe_code)]

mod core;
mod errors;
mod http;
mod model;
mod request_store;
mod secret_state;

pub use core::{
    VerifierCore,
    bootstrap_verifier,
    load_verifier,
};

pub use errors::VerifierCoreError;

pub use http::{
    serve_verifier,
    verifier_router,
};

pub use model::{
    CreateVerificationRequestV1,
    PersistedVerifierConfigV1,
    VERIFIER_SERVICE_CONFIG_VERSION,
    VERIFIER_SERVICE_ID,
    VerifierBootstrapConfig,
    VerifierBootstrapSummary,
    VerifierHealthResponseV1,
    VerifierServeConfig,
};

pub(crate) use request_store::RequestStore;

pub(crate) use secret_state::{
    VerifierMasterSecret,
    VerifierSecretMetadata,
    decrypt_secret,
    encrypt_secret,
    read_encrypted,
    write_encrypted,
};
```

---

# 25. Create verifier application

Create:

```text
apps/verifier-service/Cargo.toml
```

```toml
[package]
name = "verifier-service"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
clap.workspace = true
serde_json.workspace = true
tokio.workspace = true
verifier-core = { path = "../../crates/verifier-core" }
```

Create:

```text
apps/verifier-service/src/main.rs
```

```rust
use std::{
    error::Error,
    net::SocketAddr,
    path::PathBuf,
};

use clap::{
    Parser,
    Subcommand,
};

use verifier_core::{
    VerifierBootstrapConfig,
    VerifierServeConfig,
    bootstrap_verifier,
    serve_verifier,
};

#[derive(Parser)]
#[command(
    name =
        "verifier-service"
)]
struct Cli {
    #[command(subcommand)]
    command:
        Command,
}

#[derive(Subcommand)]
enum Command {
    Bootstrap {
        #[arg(long)]
        state_dir:
            PathBuf,

        #[arg(long)]
        master_secret_file:
            PathBuf,

        #[arg(long)]
        did:
            String,

        #[arg(long)]
        audience:
            String,

        #[arg(long)]
        education_did_file:
            PathBuf,

        #[arg(long)]
        education_definition_file:
            PathBuf,

        #[arg(long)]
        employment_did_file:
            PathBuf,

        #[arg(long)]
        employment_definition_file:
            PathBuf,
    },

    Serve {
        #[arg(long)]
        state_dir:
            PathBuf,

        #[arg(long)]
        master_secret_file:
            PathBuf,

        #[arg(
            long,
            default_value =
                "127.0.0.1:8200"
        )]
        listen:
            SocketAddr,
    },
}

#[tokio::main]
async fn main(
) -> Result<
    (),
    Box<
        dyn Error,
    >,
> {
    let cli =
        Cli::parse();

    match cli.command {
        Command::Bootstrap {
            state_dir,
            master_secret_file,
            did,
            audience,
            education_did_file,
            education_definition_file,
            employment_did_file,
            employment_definition_file,
        } => {
            let summary =
                bootstrap_verifier(
                    VerifierBootstrapConfig {
                        state_dir,
                        master_secret_file,
                        verifier_did:
                            did,
                        audience,
                        education_did_file,
                        education_definition_file,
                        employment_did_file,
                        employment_definition_file,
                    },
                )?;

            println!(
                "{}",
                serde_json::to_string_pretty(
                    &summary,
                )?
            );
        }

        Command::Serve {
            state_dir,
            master_secret_file,
            listen,
        } => {
            serve_verifier(
                VerifierServeConfig {
                    state_dir,
                    master_secret_file,
                    listen,
                },
            )
            .await?;
        }
    }

    Ok(())
}
```

---

# 26. Add verifier runtime directories to `.gitignore`

Add:

```gitignore
/verifier-state/
/verifier-secrets/
```

---

# 27. Full two-issuer end-to-end Milestone-5 test

This is the main gate.

Create:

```text
crates/verifier-core/tests/full_two_issuer_privacy_flow.rs
```

Add dev dependencies to `verifier-core/Cargo.toml`:

```toml
[dev-dependencies]
wallet-core = { path = "../wallet-core" }
```

Then use:

```rust
use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use credential_profiles::{
    education::{
        self,
        EducationCredentialData,
    },
    employment_income::{
        self,
        EmploymentIncomeCredentialData,
    },
};

use crypto_adapter::{
    HolderLinkSecret,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

use did_resolver::{
    DidDocument,
    VerificationMethod,
    VerificationRelationshipEntry,
};

use domain_model::{
    CredentialProfileId,
    CredentialProfileVersion,
    Did,
    IssuerCredentialDefinitionV1,
    IssuerDefinitionEnvelopeV1,
    IssuerDefinitionVersion,
    ProofProfileId,
    VerificationMethodId,
};

use issuer_definition::{
    Ed25519SigningKey,
    sign_issuer_definition,
};

use uuid::Uuid;

use verifier_core::{
    CreateVerificationRequestV1,
    VerifierBootstrapConfig,
    VerifierCoreError,
    VerifierServeConfig,
    bootstrap_verifier,
    load_verifier,
};

use wallet_core::{
    WalletCore,
    WalletError,
};

const PASSWORD:
    &str =
    "milestone-five-wallet-password";

struct TestArea {
    root:
        PathBuf,
}

impl TestArea {
    fn new(
    ) -> Self {
        let root =
            std::env::temp_dir()
                .join(
                    format!(
                        "ppdidzkp-m5-{}",
                        Uuid::new_v4(),
                    ),
                );

        fs::create_dir_all(
            &root,
        )
        .unwrap();

        Self {
            root,
        }
    }

    fn path(
        &self,
        value:
            &str,
    ) -> PathBuf {
        self.root
            .join(
                value,
            )
    }
}

impl Drop
    for TestArea
{
    fn drop(
        &mut self,
    ) {
        let _ =
            fs::remove_dir_all(
                &self.root,
            );
    }
}

#[test]
fn valid_flow_consumes_request_replay_fails_and_mutated_request_is_rejected(
) {
    let area =
        TestArea::new();

    let now =
        unix_seconds();

    let verification_day =
        now.div_euclid(
            86_400,
        );

    let (
        education_public,
        mut education_issuer,
    ) =
        bootstrap_education_issuer()
            .unwrap();

    let (
        employment_public,
        mut employment_issuer,
    ) =
        bootstrap_employment_issuer()
            .unwrap();

    let (
        education_did,
        education_definition,
    ) =
        issuer_material(
            "did:web:university.example",
            "credential-definition-key",
            education::PROFILE_ID,
            education::PROFILE_VERSION,
            education_public
                .to_json_value()
                .unwrap(),
            now,
        );

    let (
        employment_did,
        employment_definition,
    ) =
        issuer_material(
            "did:web:employer.example",
            "credential-definition-key",
            employment_income::PROFILE_ID,
            employment_income::PROFILE_VERSION,
            employment_public
                .to_json_value()
                .unwrap(),
            now,
        );

    let education_did_file =
        area.path(
            "education-did.json",
        );

    let education_definition_file =
        area.path(
            "education-definition.json",
        );

    let employment_did_file =
        area.path(
            "employment-did.json",
        );

    let employment_definition_file =
        area.path(
            "employment-definition.json",
        );

    write_json(
        &education_did_file,
        &education_did,
    );

    write_json(
        &education_definition_file,
        &education_definition,
    );

    write_json(
        &employment_did_file,
        &employment_did,
    );

    write_json(
        &employment_definition_file,
        &employment_definition,
    );

    let wallet_path =
        area.path(
            "wallet.db",
        );

    let wallet =
        WalletCore::create(
            &wallet_path,
            PASSWORD,
        )
        .unwrap();

    let holder_secret =
        wallet
            .holder_link_secret()
            .unwrap();

    let education_request =
        prepare_education_blind_request(
            &education_public,
            &holder_secret,
        )
        .unwrap();

    let (
        education_request,
        education_continuation,
    ) =
        education_request
            .into_parts();

    let education_response =
        blind_issue_education(
            &mut education_issuer,
            &education_request,
            "edu-m5-001",

            &EducationCredentialData {
                isced_level:
                    6,

                degree_name:
                    "B.Tech"
                        .to_owned(),

                field_of_study:
                    "Computer Engineering"
                        .to_owned(),

                graduation_day:
                    verification_day
                        - 400,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )
        .unwrap();

    let education_credential =
        finalize_blind_credential(
            &education_response,
            education_continuation,
        )
        .unwrap();

    let employment_request =
        prepare_employment_blind_request(
            &employment_public,
            &holder_secret,
        )
        .unwrap();

    let (
        employment_request,
        employment_continuation,
    ) =
        employment_request
            .into_parts();

    let employment_response =
        blind_issue_employment(
            &mut employment_issuer,
            &employment_request,
            "emp-m5-001",

            &EmploymentIncomeCredentialData {
                annual_income_inr:
                    1_200_000,

                employment_start_day:
                    verification_day
                        - 100,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )
        .unwrap();

    let employment_credential =
        finalize_blind_credential(
            &employment_response,
            employment_continuation,
        )
        .unwrap();

    wallet
        .store_education_credential(
            education_definition
                .definition
                .issuer_did
                .clone(),

            education_definition
                .definition_digest
                .clone(),

            education_credential,
        )
        .unwrap();

    wallet
        .store_employment_credential(
            employment_definition
                .definition
                .issuer_did
                .clone(),

            employment_definition
                .definition_digest
                .clone(),

            employment_credential,
        )
        .unwrap();

    let verifier_state =
        area.path(
            "verifier-state",
        );

    let verifier_master =
        area.path(
            "verifier.master",
        );

    bootstrap_verifier(
        VerifierBootstrapConfig {
            state_dir:
                verifier_state
                    .clone(),

            master_secret_file:
                verifier_master
                    .clone(),

            verifier_did:
                "did:web:verifier.example"
                    .to_owned(),

            audience:
                "https://verifier.example"
                    .to_owned(),

            education_did_file,
            education_definition_file,

            employment_did_file,
            employment_definition_file,
        },
    )
    .unwrap();

    let verifier =
        load_verifier(
            &VerifierServeConfig {
                state_dir:
                    verifier_state,

                master_secret_file:
                    verifier_master,

                listen:
                    "127.0.0.1:0"
                        .parse()
                        .unwrap(),
            },
        )
        .unwrap();

    let request =
        verifier
            .create_request(
                CreateVerificationRequestV1 {
                    minimum_annual_income_inr:
                        Some(
                            800_000,
                        ),
                },

                now,
            )
            .unwrap();

    let presentation =
        wallet
            .create_compound_presentation_after_consent(
                &request,

                &verifier
                    .did_document(),

                &education_did,

                &education_definition,

                &employment_did,

                &employment_definition,

                now,
            )
            .unwrap();

    let result =
        verifier
            .verify_presentation(
                &presentation,
                now,
            )
            .unwrap();

    assert!(
        result.overall,
    );

    assert!(
        result
            .cryptographic_proof_valid,
    );

    assert_eq!(
        result
            .revocation_status,

        domain_model::RevocationStatus::NotChecked
    );

    assert!(matches!(
        verifier.verify_presentation(
            &presentation,
            now,
        ),
        Err(
            VerifierCoreError::RequestAlreadyUsed
        )
    ));

    let request_for_mutation =
        verifier
            .create_request(
                CreateVerificationRequestV1 {
                    minimum_annual_income_inr:
                        Some(
                            800_000,
                        ),
                },

                now,
            )
            .unwrap();

    let mut mutated =
        request_for_mutation
            .clone();

    mutated
        .request
        .policy
        .employment
        .minimum_annual_income_inr =
        900_000;

    assert!(matches!(
        wallet
            .create_compound_presentation_after_consent(
                &mutated,
                &verifier
                    .did_document(),
                &education_did,
                &education_definition,
                &employment_did,
                &employment_definition,
                now,
            ),
        Err(
            WalletError::RequestAuthenticationFailed
        )
    ));
}

fn issuer_material(
    did_value:
        &str,
    key_fragment:
        &str,
    profile_id:
        &str,
    profile_version:
        u32,
    issuer_public:
        serde_json::Value,
    now:
        i64,
) -> (
    DidDocument,
    IssuerDefinitionEnvelopeV1,
) {
    let key =
        Ed25519SigningKey::generate();

    let did =
        Did::new(
            did_value,
        )
        .unwrap();

    let method =
        VerificationMethodId::new(
            format!(
                "{did_value}#{key_fragment}"
            ),
        )
        .unwrap();

    let document =
        DidDocument {
            id:
                did.clone(),

            verification_method:
                vec![
                    VerificationMethod {
                        id:
                            method.clone(),

                        method_type:
                            "JsonWebKey2020"
                                .to_owned(),

                        controller:
                            did.clone(),

                        public_key_jwk:
                            key
                                .public_key()
                                .to_jwk(),
                    },
                ],

            authentication:
                vec![],

            assertion_method:
                vec![
                    VerificationRelationshipEntry::Reference(
                        method
                            .as_str()
                            .to_owned(),
                    ),
                ],
        };

    let definition =
        IssuerCredentialDefinitionV1 {
            version:
                IssuerDefinitionVersion::new(
                    protocol::constants::ISSUER_DEFINITION_VERSION,
                )
                .unwrap(),

            issuer_did:
                did,

            credential_profile:
                CredentialProfileId::new(
                    profile_id,
                )
                .unwrap(),

            credential_profile_version:
                CredentialProfileVersion::new(
                    profile_version,
                ),

            proof_suite:
                ProofProfileId::new(
                    protocol::constants::PROOF_PROFILE,
                )
                .unwrap(),

            credx_revision:
                protocol::constants::CREDX_GIT_REVISION
                    .to_owned(),

            issuer_public,

            valid_from:
                now
                    - 3600,

            valid_until:
                now
                    + 86_400,

            verification_method:
                method,
        };

    let envelope =
        sign_issuer_definition(
            definition,
            &key,
        )
        .unwrap();

    (
        document,
        envelope,
    )
}

fn write_json<
    T:
        serde::Serialize,
>(
    path:
        &Path,
    value:
        &T,
) {
    fs::write(
        path,

        serde_json::to_vec_pretty(
            value,
        )
        .unwrap(),
    )
    .unwrap();
}

fn unix_seconds(
) -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
```

That one test proves the research core.

---

# 28. Add a presentation-boundary regression test

Create:

```text
crates/crypto-adapter/tests/presentation_boundary.rs
```

Use the same issuer/credential setup pattern from `issuer_restart_and_blind.rs`, then test the new boundary.

The core assertions should be:

```rust
let encoded =
    create_compound_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
    )
    .unwrap();

let schema =
    compile_presentation_schema(
        &education_public,
        &employment_public,
        &request,
    )
    .unwrap();

let valid =
    decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &encoded,
        &schema,
    )
    .unwrap();

verify_decoded_presentation(
    &valid,
    &schema,
    &request,
)
.unwrap();

let oversized =
    "A".repeat(
        protocol::constants::MAX_PRESENTATION_BASE64URL_CHARS
            + 1,
    );

assert_eq!(
    decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &oversized,
        &schema,
    )
    .unwrap_err(),
    CryptoAdapterError::PresentationTooLarge
);

let truncated =
    &encoded[..encoded.len() - 1];

assert!(
    decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        truncated,
        &schema,
    )
    .is_err()
);

// hostile decode attempts must not poison the process.
let valid_again =
    decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &encoded,
        &schema,
    )
    .unwrap();

verify_decoded_presentation(
    &valid_again,
    &schema,
    &request,
)
.unwrap();
```

Reuse the existing `sample_request()` logic from your statement-compiler tests instead of inventing new statement semantics.

---

# 29. Bootstrap the verifier against your existing issuer state

Assuming Milestone 3 state is still:

```text
./dev-state/university
./dev-state/employer
```

create directories:

```bash
mkdir -p verifier-secrets
```

Bootstrap:

```bash
cargo run \
  -p verifier-service \
  -- \
  bootstrap \
  --state-dir ./verifier-state \
  --master-secret-file ./verifier-secrets/verifier.master \
  --did did:web:verifier.example \
  --audience https://verifier.example \
  --education-did-file ./dev-state/university/did.json \
  --education-definition-file ./dev-state/university/issuer-definition.json \
  --employment-did-file ./dev-state/employer/did.json \
  --employment-definition-file ./dev-state/employer/issuer-definition.json
```

It should print both exact trusted definition digests.

Run it a second time.

It must refuse overwrite.

---

# 30. Verifier state after bootstrap

Expected:

```text
verifier-state/
├── service-config.json
├── did.json
├── ed25519-key.enc.json
├── education-did.json
├── education-definition.json
├── employment-did.json
├── employment-definition.json
├── trust-registry.json
└── verification-requests.db

verifier-secrets/
└── verifier.master
```

The request signing private key must not appear in plaintext.

Check:

```bash
rg \
  'secret_key' \
  verifier-state
```

You should not find the actual key bytes in plaintext.

---

# 31. Start verifier

```bash
cargo run \
  -p verifier-service \
  -- \
  serve \
  --state-dir ./verifier-state \
  --master-secret-file ./verifier-secrets/verifier.master \
  --listen 127.0.0.1:8200
```

Startup must load/decrypt/validate everything before binding 8200.

---

# 32. Health

```bash
curl \
  http://127.0.0.1:8200/health
```

Expected:

```json
{
  "status": "ok",
  "service": "verifier-service"
}
```

---

# 33. Verifier DID

```bash
curl \
  http://127.0.0.1:8200/.well-known/did.json
```

The request key must be under:

```text
authentication
```

not:

```text
assertionMethod
```

That relationship distinction is mandatory.

---

# 34. Create signed request

```bash
curl \
  -X POST \
  http://127.0.0.1:8200/v1/verification-requests \
  -H 'content-type: application/json' \
  -d '{
    "minimum_annual_income_inr": 800000
  }'
```

The returned object must contain:

```text
request
request_digest
signature
```

and the request should contain:

```text
EducationCredentialV1
EmploymentIncomeCredentialV1
6 <= ISCED <= 8
income >= 800000
same-holder = true
current-validity = true
32-byte nonce
5-minute expiry
exact trusted definition digests
```

---

# 35. Get stored authoritative request

```bash
curl \
  http://127.0.0.1:8200/v1/verification-requests/<request-id>
```

Expected:

```json
{
  "envelope": {
    "...": "..."
  },
  "status": "ISSUED"
}
```

The server-stored object is authoritative.

The verifier **never** reconstructs policy from fields supplied in the presentation submission.

---

# 36. The presentation submission body

The wallet will eventually POST:

```json
{
  "version": "PPDIDZKP-PRESENTATION-V1",
  "request_id": "...",
  "request_digest": "...",
  "proof_profile": "credx-bbs-v1",
  "presentation": "<strict unpadded base64url Serde BARE>"
}
```

No issuer public keys.

No income.

No degree.

No link secret.

No policy.

No verification day.

Those values come from the verifier's stored request and authenticated definitions.

---

# 37. Expected successful result

The response should have the frozen structure:

```json
{
  "version": "PPDIDZKP-VERIFICATION-RESULT-V1",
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

The `NOT_CHECKED` wording is deliberate.

Do not change it to:

```text
VALID
NOT_REVOKED
ACTIVE
```

because we have not implemented private non-revocation yet.

---

# 38. Replay semantics

After successful verification:

```sql
status = CONSUMED
```

Submitting exactly the same presentation again must produce:

```text
REQUEST_ALREADY_USED
```

The proof can still be mathematically valid.

That is irrelevant.

The application request has already been consumed.

---

# 39. Request mutation semantics

Take a valid signed request and change:

```text
800000
```

to:

```text
900000
```

without replacing its digest/signature.

Wallet authentication must fail.

If an attacker instead changes the digest as well, the old Ed25519 signature fails.

If an attacker somehow generates a proof for a different legitimately signed request but submits it under the old `request_id`, the presentation schema ID/nonce no longer match the verifier's stored request and cryptographic verification fails.

So request binding now has three independent layers:

```text
request body
   |
   v
JCS + request_digest
   |
   +---- Ed25519 verifier signature
   |
   +---- PresentationSchema.id
   |
   +---- server-stored request comparison
   |
   +---- independent 32-byte presentation nonce
```

---

# 40. Backend boundary audit

Run:

```bash
rg \
  'use credx|credx::|use blsful|blsful::|serde_bare::from_slice' \
  crates \
  apps \
  tools \
  --glob '*.rs'
```

Allowed:

```text
crates/crypto-adapter/
```

and archived Iteration-4 evidence.

Not allowed:

```text
request-auth
wallet-core
verifier-core
verifier-service
issuer-service
domain-model
protocol
trust-policy
did-resolver
```

Specifically:

```bash
rg \
  'serde_bare::from_slice' \
  crates \
  apps \
  tools
```

Production result must be exactly one location:

```text
crates/crypto-adapter/src/presentation.rs
```

That is now a security boundary, not just code organization.

---

# 41. Check request-signing relationship

```bash
rg \
  'VerificationRelationship::Authentication' \
  crates/request-auth \
  crates/verifier-core
```

and issuer definitions should still use:

```text
AssertionMethod
```

This is how the system distinguishes:

```text
issuer definition signing
    assertionMethod

verifier request signing
    authentication
```

---

# 42. Focused tests

Run:

```bash
cargo test \
  -p request-auth \
  --locked
```

Then:

```bash
cargo test \
  -p crypto-adapter \
  --locked \
  -- \
  --nocapture
```

Then:

```bash
cargo test \
  -p wallet-core \
  --locked \
  -- \
  --nocapture
```

Then the most important gate:

```bash
cargo test \
  -p verifier-core \
  --test full_two_issuer_privacy_flow \
  --locked \
  -- \
  --nocapture
```

This must prove:

```text
two independent credentials
same hidden wallet binding
encrypted wallet
signed verifier request
request authentication
local compound proof
trusted issuer definitions
proof verification
structured result overall=true
atomic request consume
replay rejection
request mutation rejection
```

---

# 43. Full workspace gates

```bash
cargo fmt --all
```

```bash
cargo fmt \
  --all \
  -- \
  --check
```

```bash
cargo clippy \
  --workspace \
  --all-targets \
  --locked \
  -- \
  -D warnings
```

```bash
cargo test \
  --workspace \
  --locked
```

All green.

---

# 44. Dependency lock verification

Check frozen backend revision:

```bash
rg -n \
  '691297a7f9ffcc1f51a5d30741086402d64544c9' \
  Cargo.toml \
  Cargo.lock
```

And frozen proof transport:

```bash
rg -n \
  'serde_bare' \
  Cargo.toml \
  Cargo.lock
```

Expected direct version:

```text
0.5.0
```

---

# 45. Archived evidence remains frozen

```bash
git diff -- \
  experiments/iteration4-poc \
  docs/validation/iteration4
```

Expected:

```text
no output
```

---

# 46. What Milestone 5 does NOT include

Do not add these yet:

```text
Tauri
React
consent UI
QR codes
browser extension
OpenID4VP
OpenID4VCI
revocation proof
blockchain
public cloud
benchmark dashboard
selective disclosure of degree_name
```

Milestone 6 is the Tauri human UI.

Milestone 7 is the expanded adversarial/concurrency suite.

---

# 47. Milestone-5 definition of done

Do not push until every one is true:

- [ ] verifier bootstrap is explicit/non-overwriting;
- [ ] verifier has its own independent 32-byte master secret;
- [ ] request Ed25519 private key is encrypted;
- [ ] request key is authorized under DID `authentication`;
- [ ] ordinary verifier startup never generates a replacement key;
- [ ] verifier DID/audience are AEAD-bound to the secret state;
- [ ] trusted education definition is authenticated;
- [ ] trusted employment definition is authenticated;
- [ ] trust is stored separately from DID authentication;
- [ ] request IDs are random;
- [ ] request nonces are random 32-byte values;
- [ ] request expiry is 300 seconds;
- [ ] verification day is verifier-generated UTC epoch day;
- [ ] exact request JCS digest is signed;
- [ ] request persisted before it is returned;
- [ ] stored request remains authoritative;
- [ ] wallet authenticates verifier DID/key/signature;
- [ ] changed threshold invalidates request authentication;
- [ ] wallet creates proof locally;
- [ ] presentation serialization is Serde BARE;
- [ ] presentation transport is strict unpadded base64url;
- [ ] encoded limit = 87,382 chars;
- [ ] binary limit = 65,536 bytes;
- [ ] sole untrusted decoder is `crypto_adapter::decode_presentation_bounded`;
- [ ] dependency panic is caught during decode;
- [ ] exact 15-proof structure is enforced;
- [ ] disclosed messages are empty;
- [ ] verifier uses frozen trusted issuer public values;
- [ ] verifier reconstructs schema from stored request;
- [ ] exact stored nonce enters proof verification;
- [ ] valid compound proof succeeds;
- [ ] same hidden holder binding is proven;
- [ ] ISCED predicate is proven;
- [ ] income predicate is proven;
- [ ] both validity windows are proven;
- [ ] result says `revocation_status = NOT_CHECKED`;
- [ ] successful request atomically becomes `CONSUMED`;
- [ ] failed proof does not consume;
- [ ] replay fails;
- [ ] mutated request fails;
- [ ] no `credx`/`blsful` outside `crypto-adapter`;
- [ ] no direct hostile `serde_bare::from_slice` outside `crypto-adapter`;
- [ ] `fmt` green;
- [ ] clippy warnings denied;
- [ ] workspace tests green.

When that is green, your implementation has crossed the **real ~50% research milestone** described in the frozen architecture: the entire difficult privacy-preserving path works headlessly from two independent issuers through encrypted wallet storage to signed request, compound ZKP, trust verification, and replay-safe acceptance. 

---

# 48. Stage Milestone 5 explicitly

```bash
git status --short
```

Then:

```bash
git add -- \
  .gitignore \
  Cargo.toml \
  Cargo.lock \
  crates/domain-model/src/lib.rs \
  crates/domain-model/src/verification_protocol.rs \
  crates/protocol/src/constants.rs \
  crates/protocol/src/wire.rs \
  crates/protocol/src/lib.rs \
  crates/request-auth \
  crates/crypto-adapter/Cargo.toml \
  crates/crypto-adapter/src/errors.rs \
  crates/crypto-adapter/src/blind_issuance.rs \
  crates/crypto-adapter/src/presentation.rs \
  crates/crypto-adapter/src/lib.rs \
  crates/crypto-adapter/tests/presentation_boundary.rs \
  crates/wallet-core/Cargo.toml \
  crates/wallet-core/src/errors.rs \
  crates/wallet-core/src/presentation.rs \
  crates/wallet-core/src/lib.rs \
  crates/verifier-core \
  apps/verifier-service
```

Inspect:

```bash
git diff --cached --stat
git diff --cached
```

Then:

```bash
git commit \
  -m "feat(verifier): add signed request and replay-safe proof verification"
```

After this Milestone is pushed, the next inspection is particularly important: I need to inspect the actual `presentation.rs`, request-store CAS, wallet selection logic, and full-two-issuer test from GitHub before we declare the **50% core milestone** closed and move to the Tauri UI.