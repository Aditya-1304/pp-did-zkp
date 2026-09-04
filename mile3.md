Milestone 2 is **verified and safe to build on**.

I checked the pushed `main` at commit `4b8cfa18b1fb0ebc59b9b970094f80a7256b14f6` against the frozen Milestone-2 contract. The expected crates and acceptance tests are present, the `credx` revision is still frozen, backend imports remain inside `crypto-adapter`, issuer-definition authentication checks DID/key/relationship/digest substitution, and contextual trust remains separate from DID resolution. That matches the architecture requirement exactly. 

There is one **non-blocking backlog item**: you still don't have a `did:key` resolver implementation for deterministic tests. Milestone 2's formal build/acceptance only requires the `did:web` resolver, so I would not reopen Milestone 2 for it; we'll add `did:key` before the broader wallet/verifier integration suite.

There is also no GitHub Actions/CI result attached to that commit. So source review is green, but keep running your local:

```bash
cargo fmt --all -- --check

cargo clippy \
  --workspace \
  --all-targets \
  --locked \
  -- \
  -D warnings

cargo test \
  --workspace \
  --locked
```

Now we move to **Milestone 3 — University + Employer Issuance Services**.

The frozen requirements are:

- explicit one-time bootstrap;
- encrypted persistent BBS issuer state;
- encrypted Ed25519 service identity;
- independent 32-byte service master secret;
- fail-closed/load-only ordinary startup;
- synthetic issuer-authoritative subject database;
- short-lived one-time issuance sessions;
- blind issuance through `Issuer::blind_sign_credential()`;
- holder cannot submit authoritative degree/income values;
- both university and employer services;
- canonical v1 HTTP routes.  

I also rechecked the exact pinned `credx` implementation and your archived Iteration-4 PoC. The validated flow is still:

```rust
let (request, blinder) =
    BlindCredentialRequest::new(static_public, &blind_claims)?;

let blind_bundle =
    issuer.blind_sign_credential(&request, &known_claims)?;

let credential =
    blind_bundle.to_unblinded(&blind_claims, blinder)?;
```

We will preserve exactly that integration path. The issuer-state persistence remains `Issuer<BbsScheme> -> Serde JSON -> encryption`, never Serde BARE. 

For state encryption I'm using `chacha20poly1305 0.11.0`, which is now the stable current line and includes XChaCha20-Poly1305 with its 24-byte nonce; this also matches your frozen technical specification.  Axum's current `0.8.x` API still supports the `Router`/`serve` model we're using. 

---

# Milestone 3 architecture

We're adding one small internal reusable crate:

```text
crates/issuer-service/
```

This is **not a protocol redesign**. Your frozen component diagram already has an issuer core inside both issuer processes; we're just sharing that implementation instead of copy-pasting hundreds of lines between university and employer.

Result:

```text
crypto-adapter
     |
     | BBS bootstrap / blind issuance
     v
issuer-service
     |
     +------------------------+
     |                        |
     v                        v
university-issuer       employer-issuer
```

The service itself never imports `credx`.

---

# 1. Root `Cargo.toml`

Replace your root `Cargo.toml` with:

```toml
[workspace]
resolver = "2"

members = [
    "crates/domain-model",
    "crates/credential-profiles",
    "crates/protocol",
    "crates/crypto-adapter",
    "crates/did-resolver",
    "crates/issuer-definition",
    "crates/trust-policy",
    "crates/issuer-service",
    "apps/university-issuer",
    "apps/employer-issuer",
    "tools/milestone3-wallet-cli",
]

# archived validation code remains a standalone cargo package and must not
# inherit dependency resolution or lock state from the production workspace.
exclude = [
    "experiments/iteration4-poc",
]

[workspace.package]
edition = "2024"
rust-version = "1.95.0"
license = "MIT"

[workspace.dependencies]
axum = "=0.8.9"

base64 = "=0.22.1"

blsful = "=3.0.0-pre8"

chacha20poly1305 = "=0.11.0"

clap = {
    version = "4.5",
    features = ["derive"]
}

credx = {
    git = "https://github.com/anoncreds/anoncreds-v2-rs",
    rev = "691297a7f9ffcc1f51a5d30741086402d64544c9"
}

ed25519-dalek = {
    version = "=2.2.0",
    features = ["rand_core"]
}

indexmap = "2"

percent-encoding = "2.3"

rand_core = {
    version = "0.6",
    features = ["getrandom"]
}

reqwest = {
    version = "0.12",
    default-features = false,
    features = [
        "json",
        "rustls-tls",
    ]
}

serde = {
    version = "1",
    features = ["derive"]
}

serde_json = "1"

serde_json_canonicalizer = "=0.3.2"

sha2 = "=0.10.9"

thiserror = "2"

tokio = {
    version = "1",
    features = [
        "io-util",
        "macros",
        "net",
        "rt-multi-thread",
        "sync",
        "time",
    ]
}

tower = {
    version = "0.5",
    features = ["util"]
}

url = "2"

zeroize = "1.8"
```

Do not touch the archived Iteration-4 manifest or lockfile.

---

# 2. Add authoritative credential-data models

These do **not** contain the hidden holder secret.

They describe only the issuer-controlled fields loaded from its synthetic database.

## `crates/credential-profiles/src/education.rs`

Keep your current constants and add this at the bottom:

```rust
/// issuer-authoritative education values used during credential issuance.
///
/// holder-controlled values such as `holder_link_secret` deliberately do not
/// appear here. the service obtains this structure only from its own subject
/// dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EducationCredentialData {
    pub isced_level: i64,
    pub degree_name: String,
    pub field_of_study: String,
    pub graduation_day: i64,
    pub valid_from_day: i64,
    pub valid_until_day: i64,
}

impl EducationCredentialData {
    pub fn validate(
        &self,
    ) -> Result<(), crate::validation::CredentialDataError> {
        crate::validation::validate_education_data(self)
    }
}
```

---

# 3. Employment authoritative model

## `crates/credential-profiles/src/employment_income.rs`

Add:

```rust
/// issuer-authoritative employment values used during credential issuance.
///
/// the holder never supplies these values to the blind issuance endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmploymentIncomeCredentialData {
    pub annual_income_inr: i64,
    pub employment_start_day: i64,
    pub valid_from_day: i64,
    pub valid_until_day: i64,
}

impl EmploymentIncomeCredentialData {
    pub fn validate(
        &self,
    ) -> Result<(), crate::validation::CredentialDataError> {
        crate::validation::validate_employment_income_data(self)
    }
}
```

---

# 4. Extend profile validation

Replace:

```text
crates/credential-profiles/src/validation.rs
```

with:

```rust
use std::{
    error::Error,
    fmt,
};

use crate::{
    education::{
        self,
        EducationCredentialData,
    },
    employment_income::{
        self,
        EmploymentIncomeCredentialData,
    },
    indexes,
};

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
pub enum ProfileLayoutError {
    EducationClaimOrder,
    EducationIndexOrder,
    EmploymentIncomeClaimOrder,
    EmploymentIncomeIndexOrder,
    HolderLinkSecretIndexMismatch,
}

impl fmt::Display
    for ProfileLayoutError
{
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match self {
            Self::EducationClaimOrder => {
                f.write_str(
                    "EducationCredentialV1 claim order does not match the frozen v1 protocol",
                )
            }

            Self::EducationIndexOrder => {
                f.write_str(
                    "EducationCredentialV1 claim indexes do not match the frozen v1 protocol",
                )
            }

            Self::EmploymentIncomeClaimOrder => {
                f.write_str(
                    "EmploymentIncomeCredentialV1 claim order does not match the frozen v1 protocol",
                )
            }

            Self::EmploymentIncomeIndexOrder => {
                f.write_str(
                    "EmploymentIncomeCredentialV1 claim indexes do not match the frozen v1 protocol",
                )
            }

            Self::HolderLinkSecretIndexMismatch => {
                f.write_str(
                    "holder_link_secret must remain claim index 1 in both v1 credential profiles",
                )
            }
        }
    }
}

impl Error
    for ProfileLayoutError
{
}

/// semantic failure in issuer-authoritative credential data.
///
/// these failures are evaluated before a backend claim is constructed so an
/// invalid fixture never reaches signing.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
)]
pub enum CredentialDataError {
    EmptyText {
        field: &'static str,
    },

    NumberOutOfRange {
        field: &'static str,
        value: i64,
        minimum: i64,
        maximum: i64,
    },

    InvalidValidityWindow {
        profile: &'static str,
        valid_from_day: i64,
        valid_until_day: i64,
    },
}

impl fmt::Display
    for CredentialDataError
{
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match self {
            Self::EmptyText {
                field,
            } => {
                write!(
                    f,
                    "{field} must not be empty"
                )
            }

            Self::NumberOutOfRange {
                field,
                value,
                minimum,
                maximum,
            } => {
                write!(
                    f,
                    "{field} is outside the supported range: value={value}, minimum={minimum}, maximum={maximum}"
                )
            }

            Self::InvalidValidityWindow {
                profile,
                valid_from_day,
                valid_until_day,
            } => {
                write!(
                    f,
                    "{profile} validity window is invalid: valid_from_day={valid_from_day}, valid_until_day={valid_until_day}"
                )
            }
        }
    }
}

impl Error
    for CredentialDataError
{
}

pub fn validate_frozen_layout(
) -> Result<
    (),
    ProfileLayoutError,
> {
    const EXPECTED_EDUCATION_LABELS:
        [&str; 8] =
        [
            "revocation_id",
            "holder_link_secret",
            "isced_level",
            "degree_name",
            "field_of_study",
            "graduation_day",
            "valid_from_day",
            "valid_until_day",
        ];

    const EXPECTED_EMPLOYMENT_INCOME_LABELS:
        [&str; 6] =
        [
            "revocation_id",
            "holder_link_secret",
            "annual_income_inr",
            "employment_start_day",
            "valid_from_day",
            "valid_until_day",
        ];

    if education::CLAIM_LABELS
        != EXPECTED_EDUCATION_LABELS
    {
        return Err(
            ProfileLayoutError::EducationClaimOrder,
        );
    }

    if indexes::education::ALL
        != [
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
        ]
    {
        return Err(
            ProfileLayoutError::EducationIndexOrder,
        );
    }

    if employment_income::CLAIM_LABELS
        != EXPECTED_EMPLOYMENT_INCOME_LABELS
    {
        return Err(
            ProfileLayoutError::EmploymentIncomeClaimOrder,
        );
    }

    if indexes::employment_income::ALL
        != [
            0,
            1,
            2,
            3,
            4,
            5,
        ]
    {
        return Err(
            ProfileLayoutError::EmploymentIncomeIndexOrder,
        );
    }

    if indexes::education::HOLDER_LINK_SECRET
        != 1
        || indexes::employment_income::HOLDER_LINK_SECRET
            != 1
        || indexes::education::HOLDER_LINK_SECRET
            != indexes::employment_income::HOLDER_LINK_SECRET
    {
        return Err(
            ProfileLayoutError::HolderLinkSecretIndexMismatch,
        );
    }

    Ok(())
}

pub fn validate_education_data(
    data: &EducationCredentialData,
) -> Result<
    (),
    CredentialDataError,
> {
    validate_text(
        "education.degree_name",
        &data.degree_name,
    )?;

    validate_text(
        "education.field_of_study",
        &data.field_of_study,
    )?;

    validate_number(
        "education.isced_level",
        data.isced_level,
        education::ISCED_LEVEL_MIN,
        education::ISCED_LEVEL_MAX,
    )?;

    validate_number(
        "education.graduation_day",
        data.graduation_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "education.valid_from_day",
        data.valid_from_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "education.valid_until_day",
        data.valid_until_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    if data.valid_from_day
        > data.valid_until_day
    {
        return Err(
            CredentialDataError::InvalidValidityWindow {
                profile:
                    education::PROFILE_ID,

                valid_from_day:
                    data.valid_from_day,

                valid_until_day:
                    data.valid_until_day,
            },
        );
    }

    Ok(())
}

pub fn validate_employment_income_data(
    data:
        &EmploymentIncomeCredentialData,
) -> Result<
    (),
    CredentialDataError,
> {
    validate_number(
        "employment.annual_income_inr",
        data.annual_income_inr,
        employment_income::ANNUAL_INCOME_INR_MIN,
        employment_income::ANNUAL_INCOME_INR_MAX,
    )?;

    validate_number(
        "employment.employment_start_day",
        data.employment_start_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "employment.valid_from_day",
        data.valid_from_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "employment.valid_until_day",
        data.valid_until_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    if data.valid_from_day
        > data.valid_until_day
    {
        return Err(
            CredentialDataError::InvalidValidityWindow {
                profile:
                    employment_income::PROFILE_ID,

                valid_from_day:
                    data.valid_from_day,

                valid_until_day:
                    data.valid_until_day,
            },
        );
    }

    Ok(())
}

fn validate_text(
    field: &'static str,
    value: &str,
) -> Result<
    (),
    CredentialDataError,
> {
    if value.trim().is_empty() {
        return Err(
            CredentialDataError::EmptyText {
                field,
            },
        );
    }

    Ok(())
}

fn validate_number(
    field: &'static str,
    value: i64,
    minimum: i64,
    maximum: i64,
) -> Result<
    (),
    CredentialDataError,
> {
    if !(
        minimum
            ..=
        maximum
    )
        .contains(
            &value,
        )
    {
        return Err(
            CredentialDataError::NumberOutOfRange {
                field,
                value,
                minimum,
                maximum,
            },
        );
    }

    Ok(())
}
```

---

# 5. Update credential-profiles exports

## `crates/credential-profiles/src/lib.rs`

```rust
#![forbid(unsafe_code)]

pub mod education;
pub mod employment_income;
pub mod indexes;
pub mod validation;

pub use validation::{
    CredentialDataError,
    ProfileLayoutError,
    validate_education_data,
    validate_employment_income_data,
    validate_frozen_layout,
};
```

---

# 6. Add `blsful` and RNG to crypto-adapter

Replace:

## `crates/crypto-adapter/Cargo.toml`

```toml
[package]
name = "crypto-adapter"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
blsful.workspace = true
credential-profiles = { path = "../credential-profiles" }
credx.workspace = true
domain-model = { path = "../domain-model" }
indexmap.workspace = true
protocol = { path = "../protocol" }
rand_core.workspace = true
serde.workspace = true
serde_json.workspace = true
sha2.workspace = true
thiserror.workspace = true
```

Only `crypto-adapter` gets the direct `blsful` dependency.

---

# 7. Make your backend schema builders production-usable

In:

```text
crates/crypto-adapter/src/backend_schema.rs
```

remove `#[cfg(test)]` from:

```rust
use credx::credential::ClaimSchema;
```

and from:

```rust
const EDUCATION_DESCRIPTION: &str =
    "PP-DID-ZKP education credential profile";

const EMPLOYMENT_DESCRIPTION: &str =
    "PP-DID-ZKP employment and income credential profile";
```

and from these existing functions:

```rust
pub(crate) fn education_credential_schema(
) -> Result<
    CredentialSchema,
    CryptoAdapterError,
>
```

```rust
pub(crate) fn employment_credential_schema(
) -> Result<
    CredentialSchema,
    CryptoAdapterError,
>
```

```rust
fn range_validator(
    field: &'static str,
    min: i64,
    max: i64,
) -> Result<
    ClaimValidator,
    CryptoAdapterError,
>
```

**Do not change their bodies.**

Your current bodies already reproduce the frozen Iteration-4 schemas correctly.

---

# 8. Expand crypto-adapter errors

Replace:

## `crates/crypto-adapter/src/errors.rs`

```rust
//! stable failures exposed by the anonymous credential adapter
//!
//! backend error details stay inside this crate. application crates receive
//! errors describing the failed security boundary without depending on credx
//! internals.

use protocol::ProtocolError;
use thiserror::Error;

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Error,
)]
pub enum CryptoAdapterError {
    #[error(transparent)]
    Protocol(
        #[from]
        ProtocolError,
    ),

    #[error(
        "credential profile layout invariant failed"
    )]
    ProfileLayoutInvariantViolation,

    #[error(
        "credential data failed semantic validation"
    )]
    CredentialDataInvalid,

    #[error(
        "unsupported {slot} credential profile: expected {expected}, got {found}"
    )]
    UnsupportedCredentialProfile {
        slot: &'static str,
        expected: &'static str,
        found: String,
    },

    #[error(
        "{slot} issuer public schema does not match frozen profile {profile}"
    )]
    IssuerSchemaMismatch {
        slot: &'static str,
        profile: &'static str,
    },

    #[error(
        "numeric field {field} cannot be represented by the pinned backend: {value}"
    )]
    BackendIntegerOutOfRange {
        field: &'static str,
        value: i64,
    },

    #[error(
        "backend credential schema construction failed for {profile}"
    )]
    BackendSchemaConstructionFailed {
        profile: &'static str,
    },

    #[error(
        "issuer public json deserialization failed"
    )]
    IssuerPublicDeserializationFailed,

    #[error(
        "issuer public json serialization failed"
    )]
    IssuerPublicSerializationFailed,

    #[error(
        "issuer secret state serialization failed"
    )]
    IssuerStateSerializationFailed,

    #[error(
        "issuer secret state deserialization failed"
    )]
    IssuerStateDeserializationFailed,

    #[error(
        "unsupported issuer secret state version: {found}"
    )]
    UnsupportedIssuerStateVersion {
        found: String,
    },

    #[error(
        "restored issuer state does not match the frozen issuer definition"
    )]
    IssuerStatePublicMismatch,

    #[error(
        "blind credential request creation failed"
    )]
    BlindRequestCreationFailed,

    #[error(
        "blind credential request serialization failed"
    )]
    BlindRequestSerializationFailed,

    #[error(
        "blind credential request deserialization failed"
    )]
    BlindRequestDeserializationFailed,

    #[error(
        "blind credential signing failed"
    )]
    BlindSigningFailed,

    #[error(
        "blind credential response serialization failed"
    )]
    BlindCredentialSerializationFailed,

    #[error(
        "blind credential response deserialization failed"
    )]
    BlindCredentialDeserializationFailed,

    #[error(
        "blind credential was returned under unexpected issuer material"
    )]
    BlindCredentialIssuerMismatch,

    #[error(
        "credential finalization failed"
    )]
    CredentialFinalizationFailed,

    #[error(
        "credential serialization failed"
    )]
    CredentialSerializationFailed,

    #[error(
        "credential deserialization failed"
    )]
    CredentialDeserializationFailed,

    #[error(
        "revocation id must not be empty"
    )]
    InvalidRevocationId,

    #[error(
        "compiled presentation schema serialization failed"
    )]
    CompiledSchemaSerializationFailed,

    #[error(
        "duplicate statement id detected while compiling the presentation schema"
    )]
    StatementIdCollision,

    #[error(
        "compiled statement count is invalid: expected {expected}, got {actual}"
    )]
    StatementShapeInvariant {
        expected: usize,
        actual: usize,
    },
}
```

---

# 9. Expand issuer-public wrapper

Replace:

## `crates/crypto-adapter/src/issuer_public.rs`

```rust
//! opaque wrapper around the pinned backend issuer public snapshot
//!
//! application crates never import `credx::IssuerPublic`. this adapter keeps
//! backend public material behind a project-owned type.

use credx::{
    issuer::IssuerPublic,
    knox::bbs::BbsScheme,
};

use serde_json::Value;

use crate::CryptoAdapterError;

#[derive(
    Clone,
    Debug,
)]
pub struct BbsIssuerPublic {
    pub(crate) inner:
        IssuerPublic<BbsScheme>,
}

impl BbsIssuerPublic {
    pub fn from_json_slice(
        bytes: &[u8],
    ) -> Result<
        Self,
        CryptoAdapterError,
    > {
        let inner =
            serde_json::from_slice::<
                IssuerPublic<BbsScheme>,
            >(
                bytes,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::IssuerPublicDeserializationFailed
                },
            )?;

        Ok(
            Self {
                inner,
            },
        )
    }

    pub fn from_json_value(
        value: &Value,
    ) -> Result<
        Self,
        CryptoAdapterError,
    > {
        let inner =
            serde_json::from_value::<
                IssuerPublic<BbsScheme>,
            >(
                value.clone(),
            )
            .map_err(
                |_| {
                    CryptoAdapterError::IssuerPublicDeserializationFailed
                },
            )?;

        Ok(
            Self {
                inner,
            },
        )
    }

    pub fn to_json_vec(
        &self,
    ) -> Result<
        Vec<u8>,
        CryptoAdapterError,
    > {
        serde_json::to_vec(
            &self.inner,
        )
        .map_err(
            |_| {
                CryptoAdapterError::IssuerPublicSerializationFailed
            },
        )
    }

    pub fn to_json_value(
        &self,
    ) -> Result<
        Value,
        CryptoAdapterError,
    > {
        serde_json::to_value(
            &self.inner,
        )
        .map_err(
            |_| {
                CryptoAdapterError::IssuerPublicSerializationFailed
            },
        )
    }

    pub fn issuer_id(
        &self,
    ) -> &str {
        &self.inner.id
    }

    pub(crate) fn as_backend(
        &self,
    ) -> &IssuerPublic<BbsScheme> {
        &self.inner
    }

    pub(crate) fn from_backend(
        inner:
            IssuerPublic<BbsScheme>,
    ) -> Self {
        Self {
            inner,
        }
    }

    /// compares immutable issuer identity while intentionally ignoring the
    /// revocation accumulator which evolves as credentials are issued.
    pub(crate) fn static_identity_matches_backend(
        &self,
        other:
            &IssuerPublic<BbsScheme>,
    ) -> Result<
        bool,
        CryptoAdapterError,
    > {
        let mut expected =
            serde_json::to_value(
                &self.inner,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::IssuerPublicSerializationFailed
                },
            )?;

        let mut actual =
            serde_json::to_value(
                other,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::IssuerPublicSerializationFailed
                },
            )?;

        remove_dynamic_revocation_state(
            &mut expected,
        );

        remove_dynamic_revocation_state(
            &mut actual,
        );

        Ok(
            expected
                == actual,
        )
    }
}

fn remove_dynamic_revocation_state(
    value: &mut Value,
) {
    if let Some(
        object,
    ) =
        value.as_object_mut()
    {
        object.remove(
            "revocation_registry",
        );
    }
}
```

The ignored `revocation_registry` field is intentional: your frozen architecture explicitly separates the bootstrap public definition from evolving revocation state. 

---

# 10. Add production issuer bootstrap/state wrapper

Create:

## `crates/crypto-adapter/src/issuer.rs`

```rust
//! production issuer bootstrap and restart serialization
//!
//! `Issuer::new` is confined to the explicit bootstrap functions in this file.
//! ordinary service startup restores the versioned json state instead.

use std::fmt;

use credx::{
    issuer::{
        Issuer,
        IssuerPublic,
    },
    knox::bbs::BbsScheme,
};

use serde::{
    Deserialize,
    Serialize,
};

use crate::{
    BbsIssuerPublic,
    CryptoAdapterError,
    backend_schema::{
        education_credential_schema,
        education_issuer_schema_matches,
        employment_credential_schema,
        employment_issuer_schema_matches,
    },
};

pub const ISSUER_STATE_PLAINTEXT_VERSION:
    &str =
    "PPDIDZKP-ISSUER-STATE-V1";

pub struct BbsIssuerSecretState {
    pub(crate) inner:
        Issuer<BbsScheme>,
}

impl fmt::Debug
    for BbsIssuerSecretState
{
    fn fmt(
        &self,
        formatter:
            &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        formatter
            .debug_struct(
                "BbsIssuerSecretState",
            )
            .field(
                "secret",
                &"<redacted>",
            )
            .finish()
    }
}

impl BbsIssuerSecretState {
    pub fn to_versioned_json(
        &self,
    ) -> Result<
        Vec<u8>,
        CryptoAdapterError,
    > {
        let plaintext =
            IssuerStatePlaintextRef {
                version:
                    ISSUER_STATE_PLAINTEXT_VERSION,

                issuer:
                    &self.inner,
            };

        serde_json::to_vec(
            &plaintext,
        )
        .map_err(
            |_| {
                CryptoAdapterError::IssuerStateSerializationFailed
            },
        )
    }

    pub fn from_versioned_json(
        bytes: &[u8],
        frozen_public:
            &BbsIssuerPublic,
    ) -> Result<
        Self,
        CryptoAdapterError,
    > {
        let plaintext =
            serde_json::from_slice::<
                IssuerStatePlaintextOwned,
            >(
                bytes,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::IssuerStateDeserializationFailed
                },
            )?;

        if plaintext.version
            != ISSUER_STATE_PLAINTEXT_VERSION
        {
            return Err(
                CryptoAdapterError::UnsupportedIssuerStateVersion {
                    found:
                        plaintext.version,
                },
            );
        }

        let current_public:
            IssuerPublic<BbsScheme> =
            IssuerPublic::from(
                &plaintext.issuer,
            );

        if !frozen_public
            .static_identity_matches_backend(
                &current_public,
            )?
        {
            return Err(
                CryptoAdapterError::IssuerStatePublicMismatch,
            );
        }

        Ok(
            Self {
                inner:
                    plaintext.issuer,
            },
        )
    }
}

pub fn bootstrap_education_issuer(
) -> Result<
    (
        BbsIssuerPublic,
        BbsIssuerSecretState,
    ),
    CryptoAdapterError,
> {
    let schema =
        education_credential_schema()?;

    let (
        public,
        issuer,
    ) =
        Issuer::<BbsScheme>::new(
            &schema,
        );

    if !education_issuer_schema_matches(
        &public,
    )?
    {
        return Err(
            CryptoAdapterError::IssuerSchemaMismatch {
                slot:
                    "education",

                profile:
                    credential_profiles::education::PROFILE_ID,
            },
        );
    }

    Ok((
        BbsIssuerPublic::from_backend(
            public,
        ),
        BbsIssuerSecretState {
            inner:
                issuer,
        },
    ))
}

pub fn bootstrap_employment_issuer(
) -> Result<
    (
        BbsIssuerPublic,
        BbsIssuerSecretState,
    ),
    CryptoAdapterError,
> {
    let schema =
        employment_credential_schema()?;

    let (
        public,
        issuer,
    ) =
        Issuer::<BbsScheme>::new(
            &schema,
        );

    if !employment_issuer_schema_matches(
        &public,
    )?
    {
        return Err(
            CryptoAdapterError::IssuerSchemaMismatch {
                slot:
                    "employment",

                profile:
                    credential_profiles::employment_income::PROFILE_ID,
            },
        );
    }

    Ok((
        BbsIssuerPublic::from_backend(
            public,
        ),
        BbsIssuerSecretState {
            inner:
                issuer,
        },
    ))
}

#[derive(
    Serialize,
)]
struct IssuerStatePlaintextRef<
    'a,
> {
    version:
        &'static str,

    issuer:
        &'a Issuer<BbsScheme>,
}

#[derive(
    Deserialize,
)]
struct IssuerStatePlaintextOwned {
    version:
        String,

    issuer:
        Issuer<BbsScheme>,
}
```

This is the **only production module** where `Issuer::new` should appear.

---

# 11. Add blind issuance adapter

Create:

## `crates/crypto-adapter/src/blind_issuance.rs`

```rust
//! blind holder-binding issuance using the validated credx path
//!
//! the holder supplies only the hidden link secret through the blind request.
//! issuer-authoritative claims are supplied separately by the issuer service.

use std::{
    collections::BTreeMap,
    fmt,
};

use blsful::inner_types::*;

use credx::{
    blind::{
        BlindCredentialBundle,
        BlindCredentialRequest,
    },
    claim::{
        ClaimData,
        HashedClaim,
        NumberClaim,
        RevocationClaim,
        ScalarClaim,
    },
    credential::CredentialBundle,
    knox::bbs::BbsScheme,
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

use serde_json::Value;

use crate::{
    BbsIssuerPublic,
    BbsIssuerSecretState,
    CryptoAdapterError,
    backend_schema::{
        education_issuer_schema_matches,
        employment_issuer_schema_matches,
        to_backend_isize,
    },
};

#[derive(
    Clone,
    Copy,
)]
pub struct HolderLinkSecret(
    Scalar,
);

impl fmt::Debug
    for HolderLinkSecret
{
    fn fmt(
        &self,
        formatter:
            &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        formatter
            .debug_tuple(
                "HolderLinkSecret",
            )
            .field(
                &"<redacted>",
            )
            .finish()
    }
}

impl HolderLinkSecret {
    pub fn generate(
    ) -> Self {
        Self(
            Scalar::random(
                rand_core::OsRng,
            ),
        )
    }

    fn claim(
        &self,
    ) -> ClaimData {
        ScalarClaim::from(
            self.0,
        )
        .into()
    }
}

pub struct BlindRequestContinuation {
    blind_claims:
        BTreeMap<
            String,
            ClaimData,
        >,

    blinder:
        Scalar,

    expected_public:
        BbsIssuerPublic,
}

pub struct PreparedBlindRequest {
    request:
        Value,

    continuation:
        BlindRequestContinuation,
}

impl PreparedBlindRequest {
    pub fn request(
        &self,
    ) -> &Value {
        &self.request
    }

    pub fn into_parts(
        self,
    ) -> (
        Value,
        BlindRequestContinuation,
    ) {
        (
            self.request,
            self.continuation,
        )
    }
}

pub struct BbsCredential {
    inner:
        CredentialBundle<BbsScheme>,
}

impl fmt::Debug
    for BbsCredential
{
    fn fmt(
        &self,
        formatter:
            &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        formatter
            .debug_struct(
                "BbsCredential",
            )
            .field(
                "issuer_id",
                &self
                    .inner
                    .issuer
                    .id,
            )
            .field(
                "credential",
                &"<redacted>",
            )
            .finish()
    }
}

impl BbsCredential {
    pub fn to_json_vec(
        &self,
    ) -> Result<
        Vec<u8>,
        CryptoAdapterError,
    > {
        serde_json::to_vec(
            &self.inner,
        )
        .map_err(
            |_| {
                CryptoAdapterError::CredentialSerializationFailed
            },
        )
    }

    pub fn from_json_slice(
        bytes: &[u8],
    ) -> Result<
        Self,
        CryptoAdapterError,
    > {
        let inner =
            serde_json::from_slice::<
                CredentialBundle<BbsScheme>,
            >(
                bytes,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::CredentialDeserializationFailed
                },
            )?;

        Ok(
            Self {
                inner,
            },
        )
    }

    pub fn issuer_id(
        &self,
    ) -> &str {
        &self
            .inner
            .issuer
            .id
    }
}

pub fn prepare_education_blind_request(
    public:
        &BbsIssuerPublic,
    link_secret:
        &HolderLinkSecret,
) -> Result<
    PreparedBlindRequest,
    CryptoAdapterError,
> {
    if !education_issuer_schema_matches(
        public.as_backend(),
    )?
    {
        return Err(
            CryptoAdapterError::IssuerSchemaMismatch {
                slot:
                    "education",

                profile:
                    education::PROFILE_ID,
            },
        );
    }

    prepare_blind_request(
        public,
        link_secret,
    )
}

pub fn prepare_employment_blind_request(
    public:
        &BbsIssuerPublic,
    link_secret:
        &HolderLinkSecret,
) -> Result<
    PreparedBlindRequest,
    CryptoAdapterError,
> {
    if !employment_issuer_schema_matches(
        public.as_backend(),
    )?
    {
        return Err(
            CryptoAdapterError::IssuerSchemaMismatch {
                slot:
                    "employment",

                profile:
                    employment::PROFILE_ID,
            },
        );
    }

    prepare_blind_request(
        public,
        link_secret,
    )
}

fn prepare_blind_request(
    public:
        &BbsIssuerPublic,
    link_secret:
        &HolderLinkSecret,
) -> Result<
    PreparedBlindRequest,
    CryptoAdapterError,
> {
    let blind_claims:
        BTreeMap<
            String,
            ClaimData,
        > =
        BTreeMap::from([
            (
                "holder_link_secret"
                    .to_owned(),

                link_secret.claim(),
            ),
        ]);

    let (
        request,
        blinder,
    ) =
        BlindCredentialRequest::new(
            public.as_backend(),
            &blind_claims,
        )
        .map_err(
            |_| {
                CryptoAdapterError::BlindRequestCreationFailed
            },
        )?;

    let request =
        serde_json::to_value(
            &request,
        )
        .map_err(
            |_| {
                CryptoAdapterError::BlindRequestSerializationFailed
            },
        )?;

    Ok(
        PreparedBlindRequest {
            request,

            continuation:
                BlindRequestContinuation {
                    blind_claims,
                    blinder,
                    expected_public:
                        public.clone(),
                },
        },
    )
}

pub fn blind_issue_education(
    issuer:
        &mut BbsIssuerSecretState,
    blind_request:
        &Value,
    revocation_id:
        &str,
    data:
        &EducationCredentialData,
) -> Result<
    Value,
    CryptoAdapterError,
> {
    data.validate()
        .map_err(
            |_| {
                CryptoAdapterError::CredentialDataInvalid
            },
        )?;

    ensure_revocation_id(
        revocation_id,
    )?;

    let request =
        parse_blind_request(
            blind_request,
        )?;

    let claims:
        BTreeMap<
            String,
            ClaimData,
        > =
        BTreeMap::from([
            (
                "revocation_id"
                    .to_owned(),

                RevocationClaim::from(
                    revocation_id,
                )
                .into(),
            ),
            (
                "isced_level"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "education.isced_level",
                        data.isced_level,
                    )?,
                )
                .into(),
            ),
            (
                "degree_name"
                    .to_owned(),

                HashedClaim::from(
                    data
                        .degree_name
                        .clone(),
                )
                .into(),
            ),
            (
                "field_of_study"
                    .to_owned(),

                HashedClaim::from(
                    data
                        .field_of_study
                        .clone(),
                )
                .into(),
            ),
            (
                "graduation_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "education.graduation_day",
                        data.graduation_day,
                    )?,
                )
                .into(),
            ),
            (
                "valid_from_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "education.valid_from_day",
                        data.valid_from_day,
                    )?,
                )
                .into(),
            ),
            (
                "valid_until_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "education.valid_until_day",
                        data.valid_until_day,
                    )?,
                )
                .into(),
            ),
        ]);

    blind_sign(
        issuer,
        &request,
        &claims,
    )
}

pub fn blind_issue_employment(
    issuer:
        &mut BbsIssuerSecretState,
    blind_request:
        &Value,
    revocation_id:
        &str,
    data:
        &EmploymentIncomeCredentialData,
) -> Result<
    Value,
    CryptoAdapterError,
> {
    data.validate()
        .map_err(
            |_| {
                CryptoAdapterError::CredentialDataInvalid
            },
        )?;

    ensure_revocation_id(
        revocation_id,
    )?;

    let request =
        parse_blind_request(
            blind_request,
        )?;

    let claims:
        BTreeMap<
            String,
            ClaimData,
        > =
        BTreeMap::from([
            (
                "revocation_id"
                    .to_owned(),

                RevocationClaim::from(
                    revocation_id,
                )
                .into(),
            ),
            (
                "annual_income_inr"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "employment.annual_income_inr",
                        data.annual_income_inr,
                    )?,
                )
                .into(),
            ),
            (
                "employment_start_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "employment.employment_start_day",
                        data.employment_start_day,
                    )?,
                )
                .into(),
            ),
            (
                "valid_from_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "employment.valid_from_day",
                        data.valid_from_day,
                    )?,
                )
                .into(),
            ),
            (
                "valid_until_day"
                    .to_owned(),

                NumberClaim::from(
                    to_backend_isize(
                        "employment.valid_until_day",
                        data.valid_until_day,
                    )?,
                )
                .into(),
            ),
        ]);

    blind_sign(
        issuer,
        &request,
        &claims,
    )
}

pub fn finalize_blind_credential(
    response:
        &Value,
    continuation:
        BlindRequestContinuation,
) -> Result<
    BbsCredential,
    CryptoAdapterError,
> {
    let bundle =
        serde_json::from_value::<
            BlindCredentialBundle<BbsScheme>,
        >(
            response.clone(),
        )
        .map_err(
            |_| {
                CryptoAdapterError::BlindCredentialDeserializationFailed
            },
        )?;

    if !continuation
        .expected_public
        .static_identity_matches_backend(
            &bundle.issuer,
        )?
    {
        return Err(
            CryptoAdapterError::BlindCredentialIssuerMismatch,
        );
    }

    let credential =
        bundle
            .to_unblinded(
                &continuation
                    .blind_claims,

                continuation
                    .blinder,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::CredentialFinalizationFailed
                },
            )?;

    Ok(
        BbsCredential {
            inner:
                credential,
        },
    )
}

fn parse_blind_request(
    value:
        &Value,
) -> Result<
    BlindCredentialRequest<BbsScheme>,
    CryptoAdapterError,
> {
    serde_json::from_value(
        value.clone(),
    )
    .map_err(
        |_| {
            CryptoAdapterError::BlindRequestDeserializationFailed
        },
    )
}

fn blind_sign(
    issuer:
        &mut BbsIssuerSecretState,
    request:
        &BlindCredentialRequest<BbsScheme>,
    claims:
        &BTreeMap<
            String,
            ClaimData,
        >,
) -> Result<
    Value,
    CryptoAdapterError,
> {
    // this is the validated integration path. do not add a direct
    // BlindCredentialRequest::verify call here.
    let bundle =
        issuer
            .inner
            .blind_sign_credential(
                request,
                claims,
            )
            .map_err(
                |_| {
                    CryptoAdapterError::BlindSigningFailed
                },
            )?;

    serde_json::to_value(
        bundle,
    )
    .map_err(
        |_| {
            CryptoAdapterError::BlindCredentialSerializationFailed
        },
    )
}

fn ensure_revocation_id(
    value:
        &str,
) -> Result<
    (),
    CryptoAdapterError,
> {
    if value.is_empty() {
        return Err(
            CryptoAdapterError::InvalidRevocationId,
        );
    }

    Ok(())
}
```

There is **no direct** `BlindCredentialRequest::verify()` here.

---

# 12. Update crypto-adapter exports

Replace:

## `crates/crypto-adapter/src/lib.rs`

```rust
//! isolated integration boundary around the pinned anonymous credential backend
//!
//! no application crate imports credx or blsful directly. this crate translates
//! frozen project semantics into backend schemas, issuance operations and proof
//! structures.

#![forbid(unsafe_code)]

#[cfg(
    not(
        target_pointer_width =
            "64"
    )
)]
compile_error!(
    "pp-did-zkp crypto adapter requires a 64-bit rust target"
);

mod backend_schema;
mod blind_issuance;
mod errors;
mod issuer;
mod issuer_public;
mod statement_compiler;

pub use blind_issuance::{
    BbsCredential,
    BlindRequestContinuation,
    HolderLinkSecret,
    PreparedBlindRequest,
    blind_issue_education,
    blind_issue_employment,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

pub use errors::CryptoAdapterError;

pub use issuer::{
    BbsIssuerSecretState,
    ISSUER_STATE_PLAINTEXT_VERSION,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
};

pub use issuer_public::BbsIssuerPublic;

pub use statement_compiler::{
    CompiledPresentationSchema,
    compile_presentation_schema,
};
```

---

# 13. Add a crypto issuance/restart test

Create:

## `crates/crypto-adapter/tests/issuer_restart_and_blind.rs`

```rust
use credential_profiles::{
    education::EducationCredentialData,
    employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    HolderLinkSecret,
    BbsIssuerSecretState,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

#[test]
fn restored_issuers_can_blind_issue_both_profiles_using_one_holder_secret(
) {
    let (
        education_public,
        education_state,
    ) =
        bootstrap_education_issuer()
            .unwrap();

    let (
        employment_public,
        employment_state,
    ) =
        bootstrap_employment_issuer()
            .unwrap();

    let education_json =
        education_state
            .to_versioned_json()
            .unwrap();

    let employment_json =
        employment_state
            .to_versioned_json()
            .unwrap();

    let mut education_state =
        BbsIssuerSecretState::from_versioned_json(
            &education_json,
            &education_public,
        )
        .unwrap();

    let mut employment_state =
        BbsIssuerSecretState::from_versioned_json(
            &employment_json,
            &employment_public,
        )
        .unwrap();

    let holder_secret =
        HolderLinkSecret::generate();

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
            &mut education_state,
            &education_request,
            "edu-rev-000001",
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
                    20_300,

                valid_from_day:
                    20_454,

                valid_until_day:
                    20_818,
            },
        )
        .unwrap();

    let education =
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
            &mut employment_state,
            &employment_request,
            "emp-rev-000001",
            &EmploymentIncomeCredentialData {
                annual_income_inr:
                    1_200_000,

                employment_start_day:
                    20_500,

                valid_from_day:
                    20_454,

                valid_until_day:
                    20_818,
            },
        )
        .unwrap();

    let employment =
        finalize_blind_credential(
            &employment_response,
            employment_continuation,
        )
        .unwrap();

    assert!(
        !education
            .to_json_vec()
            .unwrap()
            .is_empty()
    );

    assert!(
        !employment
            .to_json_vec()
            .unwrap()
            .is_empty()
    );

    let education_state_after_issue =
        education_state
            .to_versioned_json()
            .unwrap();

    let employment_state_after_issue =
        employment_state
            .to_versioned_json()
            .unwrap();

    BbsIssuerSecretState::from_versioned_json(
        &education_state_after_issue,
        &education_public,
    )
    .unwrap();

    BbsIssuerSecretState::from_versioned_json(
        &employment_state_after_issue,
        &employment_public,
    )
    .unwrap();
}
```

This catches a very important backend invariant:

> issuance mutates revocation state, but the issuer must remain reloadable against the original frozen definition.

---

# 14. Create shared issuer-service crate

Create:

## `crates/issuer-service/Cargo.toml`

```toml
[package]
name = "issuer-service"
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
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
zeroize.workspace = true
```

---

# 15. Issuer-service data model

Create:

## `crates/issuer-service/src/model.rs`

```rust
use std::{
    path::PathBuf,
    str::FromStr,
};

use domain_model::{
    CredentialProfileId,
    CredentialProfileVersion,
    Did,
    IssuerDefinitionDigest,
    VerificationMethodId,
};

use serde::{
    Deserialize,
    Serialize,
};

use serde_json::Value;

pub const SERVICE_CONFIG_VERSION:
    &str =
    "PPDIDZKP-ISSUER-SERVICE-V1";

pub const ISSUANCE_SESSION_VERSION:
    &str =
    "PPDIDZKP-ISSUANCE-SESSION-V1";

pub const BLIND_ISSUANCE_VERSION:
    &str =
    "PPDIDZKP-BLIND-ISSUANCE-V1";

pub const ISSUANCE_SESSION_LIFETIME_SECONDS:
    i64 =
    300;

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
#[serde(
    rename_all =
        "kebab-case"
)]
pub enum IssuerServiceRole {
    University,
    Employer,
}

impl IssuerServiceRole {
    pub const fn service_id(
        self,
    ) -> &'static str {
        match self {
            Self::University => {
                "university-issuer"
            }

            Self::Employer => {
                "employer-issuer"
            }
        }
    }

    pub const fn profile_id(
        self,
    ) -> &'static str {
        match self {
            Self::University => {
                credential_profiles::education::PROFILE_ID
            }

            Self::Employer => {
                credential_profiles::employment_income::PROFILE_ID
            }
        }
    }

    pub const fn profile_version(
        self,
    ) -> u32 {
        match self {
            Self::University => {
                credential_profiles::education::PROFILE_VERSION
            }

            Self::Employer => {
                credential_profiles::employment_income::PROFILE_VERSION
            }
        }
    }
}

impl FromStr
    for IssuerServiceRole
{
    type Err =
        &'static str;

    fn from_str(
        value: &str,
    ) -> Result<
        Self,
        Self::Err,
    > {
        match value {
            "university" => {
                Ok(
                    Self::University,
                )
            }

            "employer" => {
                Ok(
                    Self::Employer,
                )
            }

            _ => {
                Err(
                    "unknown issuer service role",
                )
            }
        }
    }
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct PersistedIssuerServiceConfigV1 {
    pub version:
        String,

    pub service_id:
        String,

    pub role:
        IssuerServiceRole,

    pub issuer_did:
        Did,

    pub credential_profile:
        CredentialProfileId,

    pub credential_profile_version:
        CredentialProfileVersion,

    pub verification_method_id:
        VerificationMethodId,
}

#[derive(
    Clone,
    Debug,
)]
pub struct BootstrapConfig {
    pub role:
        IssuerServiceRole,

    pub issuer_did:
        String,

    pub state_dir:
        PathBuf,

    pub master_secret_file:
        PathBuf,

    pub definition_valid_from:
        i64,

    pub definition_valid_until:
        i64,
}

#[derive(
    Clone,
    Debug,
)]
pub struct ServeConfig {
    pub expected_role:
        IssuerServiceRole,

    pub state_dir:
        PathBuf,

    pub master_secret_file:
        PathBuf,

    pub subjects_file:
        PathBuf,

    pub listen:
        std::net::SocketAddr,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct BootstrapSummary {
    pub role:
        IssuerServiceRole,

    pub issuer_did:
        String,

    pub credential_profile:
        String,

    pub issuer_definition_digest:
        String,

    pub backend_issuer_id:
        String,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct HealthResponseV1 {
    pub status:
        &'static str,

    pub service:
        String,

    pub credential_profile:
        String,
}

#[derive(
    Clone,
    Debug,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct IssuanceSessionRequestV1 {
    pub version:
        String,

    pub local_subject_ref:
        String,

    pub demo_auth_code:
        String,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct IssuanceSessionResponseV1 {
    pub version:
        String,

    pub issuance_session_id:
        String,

    pub expires_at:
        i64,
}

#[derive(
    Clone,
    Debug,
    Deserialize,
    Serialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct BlindIssueRequestV1 {
    pub version:
        String,

    pub issuance_session_id:
        String,

    pub blind_request:
        Value,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct BlindIssueResponseV1 {
    pub version:
        String,

    pub credential_profile:
        String,

    pub issuer_definition_digest:
        IssuerDefinitionDigest,

    pub blind_credential_bundle:
        Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holder_cannot_submit_authoritative_income_through_blind_issue_body(
    ) {
        let value =
            serde_json::json!({
                "version":
                    BLIND_ISSUANCE_VERSION,

                "issuance_session_id":
                    "session-1",

                "blind_request":
                    {},

                "annual_income_inr":
                    9_999_999_999_i64
            });

        assert!(
            serde_json::from_value::<
                BlindIssueRequestV1,
            >(
                value,
            )
            .is_err()
        );
    }

    #[test]
    fn holder_cannot_submit_authoritative_degree_through_blind_issue_body(
    ) {
        let value =
            serde_json::json!({
                "version":
                    BLIND_ISSUANCE_VERSION,

                "issuance_session_id":
                    "session-1",

                "blind_request":
                    {},

                "degree_name":
                    "fake degree"
            });

        assert!(
            serde_json::from_value::<
                BlindIssueRequestV1,
            >(
                value,
            )
            .is_err()
        );
    }
}
```

Those last two tests directly enforce the Milestone-3 acceptance requirement.

---

# 16. Issuer-service error model

Create:

## `crates/issuer-service/src/errors.rs`

```rust
use std::io;

use axum::{
    Json,
    http::StatusCode,
    response::{
        IntoResponse,
        Response,
    },
};

use serde::Serialize;
use thiserror::Error;

#[derive(
    Debug,
    Error,
)]
pub enum IssuerServiceError {
    #[error(
        "issuer service state already exists"
    )]
    StateAlreadyExists,

    #[error(
        "service master secret already exists"
    )]
    MasterSecretAlreadyExists,

    #[error(
        "required issuer service state is missing"
    )]
    StateMissing,

    #[error(
        "issuer service state is malformed"
    )]
    StateMalformed,

    #[error(
        "issuer service configuration does not match expected role"
    )]
    RoleMismatch,

    #[error(
        "issuer service state authentication failed"
    )]
    StateAuthenticationFailed,

    #[error(
        "subject fixture is invalid"
    )]
    SubjectFixtureInvalid,

    #[error(
        "issuer definition validation failed"
    )]
    IssuerDefinitionInvalid,

    #[error(
        "issuer backend operation failed"
    )]
    CryptoFailure,

    #[error(
        "i/o operation failed"
    )]
    Io,

    #[error(
        "http server failed"
    )]
    HttpServer,
}

impl From<io::Error>
    for IssuerServiceError
{
    fn from(
        _: io::Error,
    ) -> Self {
        Self::Io
    }
}

#[derive(
    Debug,
)]
pub(crate) struct ApiError {
    status:
        StatusCode,

    code:
        &'static str,

    message:
        &'static str,
}

impl ApiError {
    pub(crate) fn invalid_request(
    ) -> Self {
        Self {
            status:
                StatusCode::BAD_REQUEST,

            code:
                "INVALID_REQUEST",

            message:
                "the request is invalid",
        }
    }

    pub(crate) fn authentication_failed(
    ) -> Self {
        Self {
            status:
                StatusCode::UNAUTHORIZED,

            code:
                "ISSUANCE_AUTHENTICATION_FAILED",

            message:
                "simulated issuer authentication failed",
        }
    }

    pub(crate) fn session_invalid(
    ) -> Self {
        Self {
            status:
                StatusCode::UNAUTHORIZED,

            code:
                "ISSUANCE_SESSION_INVALID",

            message:
                "issuance session is invalid or expired",
        }
    }

    pub(crate) fn blind_issuance_failed(
    ) -> Self {
        Self {
            status:
                StatusCode::BAD_REQUEST,

            code:
                "BLIND_ISSUANCE_FAILED",

            message:
                "blind issuance could not be completed",
        }
    }

    pub(crate) fn persistence_failed(
    ) -> Self {
        Self {
            status:
                StatusCode::INTERNAL_SERVER_ERROR,

            code:
                "ISSUER_STATE_PERSISTENCE_FAILED",

            message:
                "issuer state could not be committed",
        }
    }
}

#[derive(
    Serialize,
)]
struct ApiErrorBody {
    code:
        &'static str,

    message:
        &'static str,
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
```

No raw crypto errors leave the HTTP boundary.

---

# 17. Secret-state encryption

Create:

## `crates/issuer-service/src/secret_state.rs`

```rust
//! authenticated encryption for long-lived issuer service secrets
//!
//! master secrets are stored separately from encrypted application state.
//! every encrypted object receives a fresh xchacha20-poly1305 nonce and binds
//! immutable object metadata as aad.

use std::{
    fs::{
        self,
        OpenOptions,
    },
    io::{
        Read,
        Write,
    },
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

use protocol::{
    decode_base64url_exact,
    encode_base64url_no_pad,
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

use crate::{
    IssuerServiceError,
    IssuerServiceRole,
};

pub const SECRET_ENVELOPE_VERSION:
    &str =
    "PPDIDZKP-SERVICE-SECRET-V1";

pub const MASTER_SECRET_BYTES:
    usize =
    32;

pub const XCHACHA_NONCE_BYTES:
    usize =
    24;

pub struct MasterSecret(
    Zeroizing<
        [u8; MASTER_SECRET_BYTES],
    >,
);

impl MasterSecret {
    pub fn generate(
    ) -> Self {
        let mut bytes =
            [
                0_u8;
                MASTER_SECRET_BYTES
            ];

        OsRng.fill_bytes(
            &mut bytes,
        );

        Self(
            Zeroizing::new(
                bytes,
            ),
        )
    }

    pub fn load(
        path: &Path,
    ) -> Result<
        Self,
        IssuerServiceError,
    > {
        let text =
            fs::read_to_string(
                path,
            )
            .map_err(
                |_| {
                    IssuerServiceError::StateMissing
                },
            )?;

        let bytes =
            decode_base64url_exact::<
                MASTER_SECRET_BYTES,
            >(
                "service_master_secret",
                text.trim(),
            )
            .map_err(
                |_| {
                    IssuerServiceError::StateMalformed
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

    pub fn write_new(
        &self,
        path: &Path,
    ) -> Result<
        (),
        IssuerServiceError,
    > {
        if path.exists() {
            return Err(
                IssuerServiceError::MasterSecretAlreadyExists,
            );
        }

        if let Some(
            parent,
        ) =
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
            encode_base64url_no_pad(
                self.as_bytes(),
            )
            .as_bytes(),
        )?;

        file.write_all(
            b"\n",
        )?;

        file.sync_all()?;

        Ok(())
    }

    pub fn as_bytes(
        &self,
    ) -> &[u8; MASTER_SECRET_BYTES] {
        &self.0
    }
}

#[derive(
    Clone,
    Debug,
)]
pub struct SecretObjectMetadata {
    pub role:
        IssuerServiceRole,

    pub service_id:
        String,

    pub object_type:
        String,

    pub key_id:
        String,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
pub struct EncryptedSecretEnvelopeV1 {
    pub version:
        String,

    pub service_role:
        IssuerServiceRole,

    pub service_id:
        String,

    pub object_type:
        String,

    pub key_id:
        String,

    pub nonce:
        String,

    pub ciphertext:
        String,
}

pub fn encrypt_secret(
    master:
        &MasterSecret,
    metadata:
        &SecretObjectMetadata,
    plaintext:
        &[u8],
) -> Result<
    EncryptedSecretEnvelopeV1,
    IssuerServiceError,
> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(
            master.as_bytes(),
        )
        .map_err(
            |_| {
                IssuerServiceError::StateAuthenticationFailed
            },
        )?;

    let mut nonce_bytes =
        [
            0_u8;
            XCHACHA_NONCE_BYTES
        ];

    OsRng.fill_bytes(
        &mut nonce_bytes,
    );

    let nonce =
        XNonce::from(
            nonce_bytes,
        );

    let aad =
        aad_bytes(
            metadata,
        );

    let ciphertext =
        cipher
            .encrypt(
                &nonce,

                Payload {
                    msg:
                        plaintext,

                    aad:
                        &aad,
                },
            )
            .map_err(
                |_| {
                    IssuerServiceError::StateAuthenticationFailed
                },
            )?;

    Ok(
        EncryptedSecretEnvelopeV1 {
            version:
                SECRET_ENVELOPE_VERSION
                    .to_owned(),

            service_role:
                metadata.role,

            service_id:
                metadata
                    .service_id
                    .clone(),

            object_type:
                metadata
                    .object_type
                    .clone(),

            key_id:
                metadata
                    .key_id
                    .clone(),

            nonce:
                encode_base64url_no_pad(
                    &nonce_bytes,
                ),

            ciphertext:
                encode_base64url_no_pad(
                    &ciphertext,
                ),
        },
    )
}

pub fn decrypt_secret(
    master:
        &MasterSecret,
    metadata:
        &SecretObjectMetadata,
    envelope:
        &EncryptedSecretEnvelopeV1,
) -> Result<
    Vec<u8>,
    IssuerServiceError,
> {
    if envelope.version
        != SECRET_ENVELOPE_VERSION
        || envelope.service_role
            != metadata.role
        || envelope.service_id
            != metadata.service_id
        || envelope.object_type
            != metadata.object_type
        || envelope.key_id
            != metadata.key_id
    {
        return Err(
            IssuerServiceError::StateAuthenticationFailed,
        );
    }

    let nonce_bytes =
        decode_base64url_exact::<
            XCHACHA_NONCE_BYTES,
        >(
            "encrypted_state.nonce",
            &envelope.nonce,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    let ciphertext =
        decode_variable_base64url(
            &envelope.ciphertext,
        )?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(
            master.as_bytes(),
        )
        .map_err(
            |_| {
                IssuerServiceError::StateAuthenticationFailed
            },
        )?;

    let nonce =
        XNonce::from(
            nonce_bytes,
        );

    let aad =
        aad_bytes(
            metadata,
        );

    cipher
        .decrypt(
            &nonce,

            Payload {
                msg:
                    &ciphertext,

                aad:
                    &aad,
            },
        )
        .map_err(
            |_| {
                IssuerServiceError::StateAuthenticationFailed
            },
        )
}

pub fn read_encrypted_secret(
    path: &Path,
) -> Result<
    EncryptedSecretEnvelopeV1,
    IssuerServiceError,
> {
    let bytes =
        fs::read(
            path,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMissing
            },
        )?;

    serde_json::from_slice(
        &bytes,
    )
    .map_err(
        |_| {
            IssuerServiceError::StateMalformed
        },
    )
}

pub fn write_encrypted_secret_atomic(
    path: &Path,
    envelope:
        &EncryptedSecretEnvelopeV1,
) -> Result<
    (),
    IssuerServiceError,
> {
    let bytes =
        serde_json::to_vec_pretty(
            envelope,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    atomic_write(
        path,
        &bytes,
    )
}

fn aad_bytes(
    metadata:
        &SecretObjectMetadata,
) -> Vec<u8> {
    format!(
        "{}\0{:?}\0{}\0{}\0{}",
        SECRET_ENVELOPE_VERSION,
        metadata.role,
        metadata.service_id,
        metadata.object_type,
        metadata.key_id,
    )
    .into_bytes()
}

fn decode_variable_base64url(
    value:
        &str,
) -> Result<
    Vec<u8>,
    IssuerServiceError,
> {
    use base64::{
        Engine as _,
        engine::general_purpose::URL_SAFE_NO_PAD,
    };

    let decoded =
        URL_SAFE_NO_PAD
            .decode(
                value,
            )
            .map_err(
                |_| {
                    IssuerServiceError::StateMalformed
                },
            )?;

    if URL_SAFE_NO_PAD
        .encode(
            &decoded,
        )
        != value
    {
        return Err(
            IssuerServiceError::StateMalformed,
        );
    }

    Ok(
        decoded,
    )
}

pub(crate) fn atomic_write(
    path: &Path,
    bytes: &[u8],
) -> Result<
    (),
    IssuerServiceError,
> {
    let mut random =
        [
            0_u8;
            8
        ];

    OsRng.fill_bytes(
        &mut random,
    );

    let temporary =
        path.with_extension(
            format!(
                "tmp-{}",
                encode_base64url_no_pad(
                    &random,
                )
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

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tampered_ciphertext_fails_authentication(
    ) {
        let master =
            MasterSecret::generate();

        let metadata =
            SecretObjectMetadata {
                role:
                    IssuerServiceRole::University,

                service_id:
                    "university-issuer"
                        .to_owned(),

                object_type:
                    "issuer-state"
                        .to_owned(),

                key_id:
                    "issuer-1"
                        .to_owned(),
            };

        let mut envelope =
            encrypt_secret(
                &master,
                &metadata,
                b"secret issuer state",
            )
            .unwrap();

        envelope
            .ciphertext
            .push(
                'A',
            );

        assert!(
            decrypt_secret(
                &master,
                &metadata,
                &envelope,
            )
            .is_err()
        );
    }
}
```

Add `base64.workspace = true` to `issuer-service/Cargo.toml`, because the variable-length ciphertext decoder uses it.

Final dependencies section therefore includes:

```toml
base64.workspace = true
```

---

# 18. Synthetic subject store

Create:

## `crates/issuer-service/src/subjects.rs`

```rust
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};

use credential_profiles::{
    education::EducationCredentialData,
    employment_income::EmploymentIncomeCredentialData,
};

use serde::Deserialize;

use crate::{
    IssuerServiceError,
    IssuerServiceRole,
};

#[derive(
    Clone,
    Debug,
)]
pub(crate) enum SubjectData {
    Education(
        EducationCredentialData,
    ),

    Employment(
        EmploymentIncomeCredentialData,
    ),
}

#[derive(
    Clone,
    Debug,
)]
pub(crate) struct SubjectStore {
    entries:
        BTreeMap<
            String,
            SubjectEntry,
        >,
}

#[derive(
    Clone,
    Debug,
)]
struct SubjectEntry {
    demo_auth_code:
        String,

    data:
        SubjectData,
}

#[derive(
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
struct UniversitySubjectRecord {
    local_subject_ref:
        String,

    demo_auth_code:
        String,

    degree_name:
        String,

    field_of_study:
        String,

    isced_level:
        i64,

    graduation_day:
        i64,

    valid_from_day:
        i64,

    valid_until_day:
        i64,
}

#[derive(
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
struct EmployerSubjectRecord {
    local_subject_ref:
        String,

    demo_auth_code:
        String,

    annual_income_inr:
        i64,

    employment_start_day:
        i64,

    valid_from_day:
        i64,

    valid_until_day:
        i64,
}

impl SubjectStore {
    pub(crate) fn load(
        role:
            IssuerServiceRole,
        path:
            &Path,
    ) -> Result<
        Self,
        IssuerServiceError,
    > {
        let bytes =
            fs::read(
                path,
            )
            .map_err(
                |_| {
                    IssuerServiceError::SubjectFixtureInvalid
                },
            )?;

        match role {
            IssuerServiceRole::University => {
                let records =
                    serde_json::from_slice::<
                        Vec<
                            UniversitySubjectRecord,
                        >,
                    >(
                        &bytes,
                    )
                    .map_err(
                        |_| {
                            IssuerServiceError::SubjectFixtureInvalid
                        },
                    )?;

                Self::from_university(
                    records,
                )
            }

            IssuerServiceRole::Employer => {
                let records =
                    serde_json::from_slice::<
                        Vec<
                            EmployerSubjectRecord,
                        >,
                    >(
                        &bytes,
                    )
                    .map_err(
                        |_| {
                            IssuerServiceError::SubjectFixtureInvalid
                        },
                    )?;

                Self::from_employer(
                    records,
                )
            }
        }
    }

    pub(crate) fn authenticate(
        &self,
        subject_ref:
            &str,
        auth_code:
            &str,
    ) -> Option<
        SubjectData,
    > {
        let entry =
            self
                .entries
                .get(
                    subject_ref,
                )?;

        if entry.demo_auth_code
            != auth_code
        {
            return None;
        }

        Some(
            entry.data
                .clone(),
        )
    }

    fn from_university(
        records:
            Vec<
                UniversitySubjectRecord,
            >,
    ) -> Result<
        Self,
        IssuerServiceError,
    > {
        let mut entries =
            BTreeMap::new();

        for record in
            records
        {
            if record
                .local_subject_ref
                .trim()
                .is_empty()
                || record
                    .demo_auth_code
                    .trim()
                    .is_empty()
            {
                return Err(
                    IssuerServiceError::SubjectFixtureInvalid,
                );
            }

            let data =
                EducationCredentialData {
                    isced_level:
                        record.isced_level,

                    degree_name:
                        record.degree_name,

                    field_of_study:
                        record.field_of_study,

                    graduation_day:
                        record.graduation_day,

                    valid_from_day:
                        record.valid_from_day,

                    valid_until_day:
                        record.valid_until_day,
                };

            data.validate()
                .map_err(
                    |_| {
                        IssuerServiceError::SubjectFixtureInvalid
                    },
                )?;

            if entries
                .insert(
                    record
                        .local_subject_ref,

                    SubjectEntry {
                        demo_auth_code:
                            record
                                .demo_auth_code,

                        data:
                            SubjectData::Education(
                                data,
                            ),
                    },
                )
                .is_some()
            {
                return Err(
                    IssuerServiceError::SubjectFixtureInvalid,
                );
            }
        }

        Ok(
            Self {
                entries,
            },
        )
    }

    fn from_employer(
        records:
            Vec<
                EmployerSubjectRecord,
            >,
    ) -> Result<
        Self,
        IssuerServiceError,
    > {
        let mut entries =
            BTreeMap::new();

        for record in
            records
        {
            if record
                .local_subject_ref
                .trim()
                .is_empty()
                || record
                    .demo_auth_code
                    .trim()
                    .is_empty()
            {
                return Err(
                    IssuerServiceError::SubjectFixtureInvalid,
                );
            }

            let data =
                EmploymentIncomeCredentialData {
                    annual_income_inr:
                        record
                            .annual_income_inr,

                    employment_start_day:
                        record
                            .employment_start_day,

                    valid_from_day:
                        record
                            .valid_from_day,

                    valid_until_day:
                        record
                            .valid_until_day,
                };

            data.validate()
                .map_err(
                    |_| {
                        IssuerServiceError::SubjectFixtureInvalid
                    },
                )?;

            if entries
                .insert(
                    record
                        .local_subject_ref,

                    SubjectEntry {
                        demo_auth_code:
                            record
                                .demo_auth_code,

                        data:
                            SubjectData::Employment(
                                data,
                            ),
                    },
                )
                .is_some()
            {
                return Err(
                    IssuerServiceError::SubjectFixtureInvalid,
                );
            }
        }

        Ok(
            Self {
                entries,
            },
        )
    }
}
```

---

# 19. One-time session store

Create:

## `crates/issuer-service/src/sessions.rs`

```rust
use std::{
    collections::BTreeMap,
    sync::Arc,
};

use protocol::encode_base64url_no_pad;

use rand_core::{
    OsRng,
    RngCore,
};

use tokio::sync::Mutex;

use crate::{
    ISSUANCE_SESSION_LIFETIME_SECONDS,
    SubjectData,
};

#[derive(
    Clone,
)]
pub(crate) struct SessionStore {
    inner:
        Arc<
            Mutex<
                BTreeMap<
                    String,
                    SessionRecord,
                >,
            >,
        >,
}

struct SessionRecord {
    subject:
        SubjectData,

    expires_at:
        i64,
}

pub(crate) struct CreatedSession {
    pub id:
        String,

    pub expires_at:
        i64,
}

impl SessionStore {
    pub(crate) fn new(
    ) -> Self {
        Self {
            inner:
                Arc::new(
                    Mutex::new(
                        BTreeMap::new(),
                    ),
                ),
        }
    }

    pub(crate) async fn create(
        &self,
        subject:
            SubjectData,
        now:
            i64,
    ) -> CreatedSession {
        let mut bytes =
            [
                0_u8;
                32
            ];

        OsRng.fill_bytes(
            &mut bytes,
        );

        let id =
            encode_base64url_no_pad(
                &bytes,
            );

        let expires_at =
            now
                + ISSUANCE_SESSION_LIFETIME_SECONDS;

        self.inner
            .lock()
            .await
            .insert(
                id.clone(),

                SessionRecord {
                    subject,
                    expires_at,
                },
            );

        CreatedSession {
            id,
            expires_at,
        }
    }

    /// removes the session before signing so two concurrent requests can never
    /// issue twice from one authenticated session.
    pub(crate) async fn take(
        &self,
        id:
            &str,
        now:
            i64,
    ) -> Option<
        SubjectData,
    > {
        let session =
            self.inner
                .lock()
                .await
                .remove(
                    id,
                )?;

        if now
            > session
                .expires_at
        {
            return None;
        }

        Some(
            session.subject,
        )
    }
}
```

---

# 20. Main issuer-service implementation

Create:

## `crates/issuer-service/src/service.rs`

```rust
use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
    sync::Arc,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use axum::{
    Json,
    Router,
    extract::State,
    routing::{
        get,
        post,
    },
};

use crypto_adapter::{
    BbsIssuerPublic,
    BbsIssuerSecretState,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
};

use did_resolver::{
    DidDocument,
    VerificationMethod,
    VerificationRelationship,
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
    authenticate_issuer_definition,
    sign_issuer_definition,
};

use protocol::{
    decode_base64url_exact,
    encode_base64url_no_pad,
};

use protocol::constants::{
    CREDX_GIT_REVISION,
    ISSUER_DEFINITION_VERSION,
    PROOF_PROFILE,
};

use rand_core::{
    OsRng,
    RngCore,
};

use serde::{
    Deserialize,
    Serialize,
};

use tokio::{
    net::TcpListener,
    sync::Mutex,
};

use crate::{
    ApiError,
    BLIND_ISSUANCE_VERSION,
    BlindIssueRequestV1,
    BlindIssueResponseV1,
    BootstrapConfig,
    BootstrapSummary,
    HealthResponseV1,
    ISSUANCE_SESSION_VERSION,
    IssuanceSessionRequestV1,
    IssuanceSessionResponseV1,
    IssuerServiceError,
    IssuerServiceRole,
    MasterSecret,
    PersistedIssuerServiceConfigV1,
    SecretObjectMetadata,
    ServeConfig,
    SessionStore,
    SubjectData,
    SubjectStore,
    SERVICE_CONFIG_VERSION,
    decrypt_secret,
    encrypt_secret,
    read_encrypted_secret,
    write_encrypted_secret_atomic,
};

const SERVICE_CONFIG_FILE:
    &str =
    "service-config.json";

const DID_DOCUMENT_FILE:
    &str =
    "did.json";

const DEFINITION_FILE:
    &str =
    "issuer-definition.json";

const ISSUER_STATE_FILE:
    &str =
    "issuer-state.enc.json";

const ED25519_STATE_FILE:
    &str =
    "ed25519-key.enc.json";

const ED25519_SECRET_VERSION:
    &str =
    "PPDIDZKP-ED25519-KEY-V1";

#[derive(
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
struct Ed25519SecretPlaintextV1 {
    version:
        String,

    secret_key:
        String,
}

#[derive(
    Clone,
)]
pub struct LoadedIssuerService {
    inner:
        Arc<
            LoadedIssuerInner,
        >,
}

struct LoadedIssuerInner {
    config:
        PersistedIssuerServiceConfigV1,

    did_document:
        DidDocument,

    definition:
        IssuerDefinitionEnvelopeV1,

    frozen_public:
        BbsIssuerPublic,

    issuer:
        Mutex<
            BbsIssuerSecretState,
        >,

    master_secret:
        MasterSecret,

    state_dir:
        PathBuf,

    subjects:
        SubjectStore,

    sessions:
        SessionStore,
}

pub fn bootstrap_issuer(
    config:
        BootstrapConfig,
) -> Result<
    BootstrapSummary,
    IssuerServiceError,
> {
    if config.state_dir
        .exists()
    {
        return Err(
            IssuerServiceError::StateAlreadyExists,
        );
    }

    if config
        .master_secret_file
        .exists()
    {
        return Err(
            IssuerServiceError::MasterSecretAlreadyExists,
        );
    }

    let result =
        bootstrap_issuer_inner(
            &config,
        );

    if result.is_err() {
        let _ =
            fs::remove_dir_all(
                &config
                    .state_dir,
            );

        let _ =
            fs::remove_file(
                &config
                    .master_secret_file,
            );
    }

    result
}

fn bootstrap_issuer_inner(
    config:
        &BootstrapConfig,
) -> Result<
    BootstrapSummary,
    IssuerServiceError,
> {
    fs::create_dir_all(
        &config.state_dir,
    )?;

    let issuer_did =
        Did::new(
            config
                .issuer_did
                .clone(),
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    let verification_method_id =
        VerificationMethodId::new(
            format!(
                "{}#credential-definition-key",
                issuer_did
            ),
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    let (
        frozen_public,
        issuer_state,
    ) =
        match config.role {
            IssuerServiceRole::University => {
                bootstrap_education_issuer()
                    .map_err(
                        |_| {
                            IssuerServiceError::CryptoFailure
                        },
                    )?
            }

            IssuerServiceRole::Employer => {
                bootstrap_employment_issuer()
                    .map_err(
                        |_| {
                            IssuerServiceError::CryptoFailure
                        },
                    )?
            }
        };

    let identity_key =
        Ed25519SigningKey::generate();

    let did_document =
        build_did_document(
            issuer_did.clone(),
            verification_method_id
                .clone(),
            &identity_key,
        );

    let definition =
        IssuerCredentialDefinitionV1 {
            version:
                IssuerDefinitionVersion::new(
                    ISSUER_DEFINITION_VERSION,
                )
                .map_err(
                    |_| {
                        IssuerServiceError::StateMalformed
                    },
                )?,

            issuer_did:
                issuer_did.clone(),

            credential_profile:
                CredentialProfileId::new(
                    config
                        .role
                        .profile_id(),
                )
                .map_err(
                    |_| {
                        IssuerServiceError::StateMalformed
                    },
                )?,

            credential_profile_version:
                CredentialProfileVersion::new(
                    config
                        .role
                        .profile_version(),
                ),

            proof_suite:
                ProofProfileId::new(
                    PROOF_PROFILE,
                )
                .map_err(
                    |_| {
                        IssuerServiceError::StateMalformed
                    },
                )?,

            credx_revision:
                CREDX_GIT_REVISION
                    .to_owned(),

            issuer_public:
                frozen_public
                    .to_json_value()
                    .map_err(
                        |_| {
                            IssuerServiceError::CryptoFailure
                        },
                    )?,

            valid_from:
                config
                    .definition_valid_from,

            valid_until:
                config
                    .definition_valid_until,

            verification_method:
                verification_method_id
                    .clone(),
        };

    let definition =
        sign_issuer_definition(
            definition,
            &identity_key,
        )
        .map_err(
            |_| {
                IssuerServiceError::IssuerDefinitionInvalid
            },
        )?;

    let persisted_config =
        PersistedIssuerServiceConfigV1 {
            version:
                SERVICE_CONFIG_VERSION
                    .to_owned(),

            service_id:
                config
                    .role
                    .service_id()
                    .to_owned(),

            role:
                config.role,

            issuer_did:
                issuer_did
                    .clone(),

            credential_profile:
                CredentialProfileId::new(
                    config
                        .role
                        .profile_id(),
                )
                .map_err(
                    |_| {
                        IssuerServiceError::StateMalformed
                    },
                )?,

            credential_profile_version:
                CredentialProfileVersion::new(
                    config
                        .role
                        .profile_version(),
                ),

            verification_method_id:
                verification_method_id
                    .clone(),
        };

    let master_secret =
        MasterSecret::generate();

    let issuer_state_json =
        issuer_state
            .to_versioned_json()
            .map_err(
                |_| {
                    IssuerServiceError::CryptoFailure
                },
            )?;

    let issuer_metadata =
        SecretObjectMetadata {
            role:
                config.role,

            service_id:
                persisted_config
                    .service_id
                    .clone(),

            object_type:
                "issuer-backend-state"
                    .to_owned(),

            key_id:
                frozen_public
                    .issuer_id()
                    .to_owned(),
        };

    let issuer_envelope =
        encrypt_secret(
            &master_secret,
            &issuer_metadata,
            &issuer_state_json,
        )?;

    let key_plaintext =
        Ed25519SecretPlaintextV1 {
            version:
                ED25519_SECRET_VERSION
                    .to_owned(),

            secret_key:
                encode_base64url_no_pad(
                    &identity_key
                        .to_secret_bytes(),
                ),
        };

    let key_plaintext =
        serde_json::to_vec(
            &key_plaintext,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    let key_metadata =
        SecretObjectMetadata {
            role:
                config.role,

            service_id:
                persisted_config
                    .service_id
                    .clone(),

            object_type:
                "ed25519-definition-signing-key"
                    .to_owned(),

            key_id:
                verification_method_id
                    .as_str()
                    .to_owned(),
        };

    let key_envelope =
        encrypt_secret(
            &master_secret,
            &key_metadata,
            &key_plaintext,
        )?;

    write_json_new(
        &config
            .state_dir
            .join(
                SERVICE_CONFIG_FILE,
            ),
        &persisted_config,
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
                DEFINITION_FILE,
            ),
        &definition,
    )?;

    write_encrypted_secret_atomic(
        &config
            .state_dir
            .join(
                ISSUER_STATE_FILE,
            ),
        &issuer_envelope,
    )?;

    write_encrypted_secret_atomic(
        &config
            .state_dir
            .join(
                ED25519_STATE_FILE,
            ),
        &key_envelope,
    )?;

    master_secret
        .write_new(
            &config
                .master_secret_file,
        )?;

    Ok(
        BootstrapSummary {
            role:
                config.role,

            issuer_did:
                issuer_did
                    .to_string(),

            credential_profile:
                config
                    .role
                    .profile_id()
                    .to_owned(),

            issuer_definition_digest:
                definition
                    .definition_digest
                    .as_str()
                    .to_owned(),

            backend_issuer_id:
                frozen_public
                    .issuer_id()
                    .to_owned(),
        },
    )
}

pub fn load_issuer(
    config:
        &ServeConfig,
) -> Result<
    LoadedIssuerService,
    IssuerServiceError,
> {
    if !config
        .state_dir
        .is_dir()
    {
        return Err(
            IssuerServiceError::StateMissing,
        );
    }

    let persisted_config =
        read_json::<
            PersistedIssuerServiceConfigV1,
        >(
            &config
                .state_dir
                .join(
                    SERVICE_CONFIG_FILE,
                ),
        )?;

    if persisted_config.version
        != SERVICE_CONFIG_VERSION
        || persisted_config.role
            != config
                .expected_role
    {
        return Err(
            IssuerServiceError::RoleMismatch,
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

    let definition =
        read_json::<
            IssuerDefinitionEnvelopeV1,
        >(
            &config
                .state_dir
                .join(
                    DEFINITION_FILE,
                ),
        )?;

    let frozen_public =
        BbsIssuerPublic::from_json_value(
            &definition
                .definition
                .issuer_public,
        )
        .map_err(
            |_| {
                IssuerServiceError::CryptoFailure
            },
        )?;

    let master_secret =
        MasterSecret::load(
            &config
                .master_secret_file,
        )?;

    let issuer_metadata =
        SecretObjectMetadata {
            role:
                persisted_config
                    .role,

            service_id:
                persisted_config
                    .service_id
                    .clone(),

            object_type:
                "issuer-backend-state"
                    .to_owned(),

            key_id:
                frozen_public
                    .issuer_id()
                    .to_owned(),
        };

    let issuer_envelope =
        read_encrypted_secret(
            &config
                .state_dir
                .join(
                    ISSUER_STATE_FILE,
                ),
        )?;

    let issuer_plaintext =
        decrypt_secret(
            &master_secret,
            &issuer_metadata,
            &issuer_envelope,
        )?;

    let issuer =
        BbsIssuerSecretState::from_versioned_json(
            &issuer_plaintext,
            &frozen_public,
        )
        .map_err(
            |_| {
                IssuerServiceError::CryptoFailure
            },
        )?;

    let key_metadata =
        SecretObjectMetadata {
            role:
                persisted_config
                    .role,

            service_id:
                persisted_config
                    .service_id
                    .clone(),

            object_type:
                "ed25519-definition-signing-key"
                    .to_owned(),

            key_id:
                persisted_config
                    .verification_method_id
                    .as_str()
                    .to_owned(),
        };

    let key_envelope =
        read_encrypted_secret(
            &config
                .state_dir
                .join(
                    ED25519_STATE_FILE,
                ),
        )?;

    let key_plaintext =
        decrypt_secret(
            &master_secret,
            &key_metadata,
            &key_envelope,
        )?;

    let key_plaintext =
        serde_json::from_slice::<
            Ed25519SecretPlaintextV1,
        >(
            &key_plaintext,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    if key_plaintext.version
        != ED25519_SECRET_VERSION
    {
        return Err(
            IssuerServiceError::StateMalformed,
        );
    }

    let secret_key =
        decode_base64url_exact::<
            32,
        >(
            "ed25519.secret_key",
            &key_plaintext
                .secret_key,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
            },
        )?;

    let identity_key =
        Ed25519SigningKey::from_secret_bytes(
            secret_key,
        );

    let method =
        did_document
            .verification_method_for_relationship(
                &persisted_config
                    .verification_method_id,

                VerificationRelationship::AssertionMethod,
            )
            .map_err(
                |_| {
                    IssuerServiceError::IssuerDefinitionInvalid
                },
            )?;

    if identity_key
        .public_key()
        .to_jwk()
        != method
            .public_key_jwk
    {
        return Err(
            IssuerServiceError::IssuerDefinitionInvalid,
        );
    }

    authenticate_issuer_definition(
        &definition,
        &did_document,
        unix_seconds()?,
    )
    .map_err(
        |_| {
            IssuerServiceError::IssuerDefinitionInvalid
        },
    )?;

    let subjects =
        SubjectStore::load(
            persisted_config
                .role,

            &config
                .subjects_file,
        )?;

    Ok(
        LoadedIssuerService {
            inner:
                Arc::new(
                    LoadedIssuerInner {
                        config:
                            persisted_config,

                        did_document,

                        definition,

                        frozen_public,

                        issuer:
                            Mutex::new(
                                issuer,
                            ),

                        master_secret,

                        state_dir:
                            config
                                .state_dir
                                .clone(),

                        subjects,

                        sessions:
                            SessionStore::new(),
                    },
                ),
        },
    )
}

pub fn issuer_router(
    service:
        LoadedIssuerService,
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
            "/v1/credential-definition",
            get(
                credential_definition,
            ),
        )
        .route(
            "/v1/issuance/sessions",
            post(
                create_session,
            ),
        )
        .route(
            "/v1/credentials/blind-issue",
            post(
                blind_issue,
            ),
        )
        .with_state(
            service,
        )
}

pub async fn serve_issuer(
    config:
        ServeConfig,
) -> Result<
    (),
    IssuerServiceError,
> {
    // all required persistent secrets are authenticated before this point.
    let listen =
        config.listen;

    let service =
        load_issuer(
            &config,
        )?;

    let router =
        issuer_router(
            service,
        );

    let listener =
        TcpListener::bind(
            listen,
        )
        .await
        .map_err(
            |_| {
                IssuerServiceError::HttpServer
            },
        )?;

    axum::serve(
        listener,
        router,
    )
    .await
    .map_err(
        |_| {
            IssuerServiceError::HttpServer
        },
    )
}

async fn health(
    State(
        service,
    ):
        State<
            LoadedIssuerService,
        >,
) -> Json<
    HealthResponseV1,
> {
    Json(
        HealthResponseV1 {
            status:
                "ok",

            service:
                service
                    .inner
                    .config
                    .service_id
                    .clone(),

            credential_profile:
                service
                    .inner
                    .config
                    .credential_profile
                    .as_str()
                    .to_owned(),
        },
    )
}

async fn did_document(
    State(
        service,
    ):
        State<
            LoadedIssuerService,
        >,
) -> Json<
    DidDocument,
> {
    Json(
        service
            .inner
            .did_document
            .clone(),
    )
}

async fn credential_definition(
    State(
        service,
    ):
        State<
            LoadedIssuerService,
        >,
) -> Json<
    IssuerDefinitionEnvelopeV1,
> {
    Json(
        service
            .inner
            .definition
            .clone(),
    )
}

async fn create_session(
    State(
        service,
    ):
        State<
            LoadedIssuerService,
        >,
    Json(
        request,
    ):
        Json<
            IssuanceSessionRequestV1,
        >,
) -> Result<
    Json<
        IssuanceSessionResponseV1,
    >,
    ApiError,
> {
    if request.version
        != ISSUANCE_SESSION_VERSION
    {
        return Err(
            ApiError::invalid_request(),
        );
    }

    let subject =
        service
            .inner
            .subjects
            .authenticate(
                &request
                    .local_subject_ref,

                &request
                    .demo_auth_code,
            )
            .ok_or_else(
                ApiError::authentication_failed,
            )?;

    let session =
        service
            .inner
            .sessions
            .create(
                subject,
                unix_seconds()
                    .map_err(
                        |_| {
                            ApiError::invalid_request()
                        },
                    )?,
            )
            .await;

    Ok(
        Json(
            IssuanceSessionResponseV1 {
                version:
                    ISSUANCE_SESSION_VERSION
                        .to_owned(),

                issuance_session_id:
                    session.id,

                expires_at:
                    session.expires_at,
            },
        ),
    )
}

async fn blind_issue(
    State(
        service,
    ):
        State<
            LoadedIssuerService,
        >,
    Json(
        request,
    ):
        Json<
            BlindIssueRequestV1,
        >,
) -> Result<
    Json<
        BlindIssueResponseV1,
    >,
    ApiError,
> {
    if request.version
        != BLIND_ISSUANCE_VERSION
    {
        return Err(
            ApiError::invalid_request(),
        );
    }

    let now =
        unix_seconds()
            .map_err(
                |_| {
                    ApiError::invalid_request()
                },
            )?;

    let subject =
        service
            .inner
            .sessions
            .take(
                &request
                    .issuance_session_id,

                now,
            )
            .await
            .ok_or_else(
                ApiError::session_invalid,
            )?;

    let revocation_id =
        random_revocation_id();

    let mut issuer =
        service
            .inner
            .issuer
            .lock()
            .await;

    let blind_credential_bundle =
        match (
            service
                .inner
                .config
                .role,
            subject,
        ) {
            (
                IssuerServiceRole::University,
                SubjectData::Education(
                    data,
                ),
            ) => {
                blind_issue_education(
                    &mut issuer,
                    &request
                        .blind_request,
                    &revocation_id,
                    &data,
                )
            }

            (
                IssuerServiceRole::Employer,
                SubjectData::Employment(
                    data,
                ),
            ) => {
                blind_issue_employment(
                    &mut issuer,
                    &request
                        .blind_request,
                    &revocation_id,
                    &data,
                )
            }

            _ => {
                return Err(
                    ApiError::blind_issuance_failed(),
                );
            }
        }
        .map_err(
            |_| {
                ApiError::blind_issuance_failed()
            },
        )?;

    // signing mutates revocation state. commit the updated state before the
    // credential is allowed to leave the process.
    persist_issuer_state(
        &service,
        &issuer,
    )
    .map_err(
        |_| {
            ApiError::persistence_failed()
        },
    )?;

    Ok(
        Json(
            BlindIssueResponseV1 {
                version:
                    BLIND_ISSUANCE_VERSION
                        .to_owned(),

                credential_profile:
                    service
                        .inner
                        .config
                        .credential_profile
                        .as_str()
                        .to_owned(),

                issuer_definition_digest:
                    service
                        .inner
                        .definition
                        .definition_digest
                        .clone(),

                blind_credential_bundle,
            },
        ),
    )
}

fn persist_issuer_state(
    service:
        &LoadedIssuerService,
    issuer:
        &BbsIssuerSecretState,
) -> Result<
    (),
    IssuerServiceError,
> {
    let plaintext =
        issuer
            .to_versioned_json()
            .map_err(
                |_| {
                    IssuerServiceError::CryptoFailure
                },
            )?;

    let metadata =
        SecretObjectMetadata {
            role:
                service
                    .inner
                    .config
                    .role,

            service_id:
                service
                    .inner
                    .config
                    .service_id
                    .clone(),

            object_type:
                "issuer-backend-state"
                    .to_owned(),

            key_id:
                service
                    .inner
                    .frozen_public
                    .issuer_id()
                    .to_owned(),
        };

    let envelope =
        encrypt_secret(
            &service
                .inner
                .master_secret,

            &metadata,
            &plaintext,
        )?;

    write_encrypted_secret_atomic(
        &service
            .inner
            .state_dir
            .join(
                ISSUER_STATE_FILE,
            ),
        &envelope,
    )
}

fn build_did_document(
    issuer_did:
        Did,
    verification_method_id:
        VerificationMethodId,
    signing_key:
        &Ed25519SigningKey,
) -> DidDocument {
    DidDocument {
        id:
            issuer_did
                .clone(),

        verification_method:
            vec![
                VerificationMethod {
                    id:
                        verification_method_id
                            .clone(),

                    method_type:
                        "JsonWebKey2020"
                            .to_owned(),

                    controller:
                        issuer_did,

                    public_key_jwk:
                        signing_key
                            .public_key()
                            .to_jwk(),
                },
            ],

        authentication:
            vec![],

        assertion_method:
            vec![
                VerificationRelationshipEntry::Reference(
                    verification_method_id
                        .as_str()
                        .to_owned(),
                ),
            ],
    }
}

fn random_revocation_id(
) -> String {
    // twelve random bytes encode to sixteen unpadded base64url characters.
    let mut bytes =
        [
            0_u8;
            12
        ];

    OsRng.fill_bytes(
        &mut bytes,
    );

    encode_base64url_no_pad(
        &bytes,
    )
}

fn unix_seconds(
) -> Result<
    i64,
    IssuerServiceError,
> {
    let duration =
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .map_err(
                |_| {
                    IssuerServiceError::StateMalformed
                },
            )?;

    i64::try_from(
        duration.as_secs(),
    )
    .map_err(
        |_| {
            IssuerServiceError::StateMalformed
        },
    )
}

fn write_json_new<
    T: Serialize,
>(
    path: &Path,
    value: &T,
) -> Result<
    (),
    IssuerServiceError,
> {
    use std::io::Write;

    let bytes =
        serde_json::to_vec_pretty(
            value,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMalformed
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
        Deserialize<'de>,
>(
    path: &Path,
) -> Result<
    T,
    IssuerServiceError,
> {
    let bytes =
        fs::read(
            path,
        )
        .map_err(
            |_| {
                IssuerServiceError::StateMissing
            },
        )?;

    serde_json::from_slice(
        &bytes,
    )
    .map_err(
        |_| {
            IssuerServiceError::StateMalformed
        },
    )
}
```

Notice the durability ordering:

```text
blind_sign_credential
      ↓
issuer state mutated
      ↓
serialize state
      ↓
fresh XChaCha nonce
      ↓
atomic encrypted state replace
      ↓
ONLY THEN send credential response
```

That is the correct crash boundary for issuance.

---

# 21. Issuer-service exports

Create:

## `crates/issuer-service/src/lib.rs`

```rust
//! reusable issuer core for the university and employer services
//!
//! this crate owns service lifecycle, authenticated state persistence,
//! synthetic subject lookup, one-time issuance sessions and the canonical
//! issuer http api. anonymous credential backend types remain inside
//! `crypto-adapter`.

#![forbid(unsafe_code)]

mod errors;
mod model;
mod secret_state;
mod service;
mod sessions;
mod subjects;

pub use errors::IssuerServiceError;

pub use model::{
    BLIND_ISSUANCE_VERSION,
    BlindIssueRequestV1,
    BlindIssueResponseV1,
    BootstrapConfig,
    BootstrapSummary,
    HealthResponseV1,
    ISSUANCE_SESSION_LIFETIME_SECONDS,
    ISSUANCE_SESSION_VERSION,
    IssuanceSessionRequestV1,
    IssuanceSessionResponseV1,
    IssuerServiceRole,
    PersistedIssuerServiceConfigV1,
    SERVICE_CONFIG_VERSION,
    ServeConfig,
};

pub use secret_state::{
    EncryptedSecretEnvelopeV1,
    MASTER_SECRET_BYTES,
    MasterSecret,
    SECRET_ENVELOPE_VERSION,
    SecretObjectMetadata,
    decrypt_secret,
    encrypt_secret,
    read_encrypted_secret,
    write_encrypted_secret_atomic,
};

pub use service::{
    LoadedIssuerService,
    bootstrap_issuer,
    issuer_router,
    load_issuer,
    serve_issuer,
};

pub(crate) use errors::ApiError;

pub(crate) use sessions::SessionStore;

pub(crate) use subjects::{
    SubjectData,
    SubjectStore,
};
```

---

# 22. University app

Create:

## `apps/university-issuer/Cargo.toml`

```toml
[package]
name = "university-issuer"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
clap.workspace = true
issuer-service = { path = "../../crates/issuer-service" }
tokio.workspace = true
```

Create:

## `apps/university-issuer/src/main.rs`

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

use issuer_service::{
    BootstrapConfig,
    IssuerServiceRole,
    ServeConfig,
    bootstrap_issuer,
    serve_issuer,
};

#[derive(
    Parser,
)]
#[command(
    name =
        "university-issuer"
)]
struct Cli {
    #[command(
        subcommand
    )]
    command:
        Command,
}

#[derive(
    Subcommand,
)]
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
        valid_from:
            i64,

        #[arg(long)]
        valid_until:
            i64,
    },

    Serve {
        #[arg(long)]
        state_dir:
            PathBuf,

        #[arg(long)]
        master_secret_file:
            PathBuf,

        #[arg(long)]
        subjects_file:
            PathBuf,

        #[arg(
            long,
            default_value =
                "127.0.0.1:8101"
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
            valid_from,
            valid_until,
        } => {
            let summary =
                bootstrap_issuer(
                    BootstrapConfig {
                        role:
                            IssuerServiceRole::University,

                        issuer_did:
                            did,

                        state_dir,

                        master_secret_file,

                        definition_valid_from:
                            valid_from,

                        definition_valid_until:
                            valid_until,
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
            subjects_file,
            listen,
        } => {
            serve_issuer(
                ServeConfig {
                    expected_role:
                        IssuerServiceRole::University,

                    state_dir,

                    master_secret_file,

                    subjects_file,

                    listen,
                },
            )
            .await?;
        }
    }

    Ok(())
}
```

We used `serde_json` here, so add to its Cargo dependencies:

```toml
serde_json.workspace = true
```

Final university Cargo:

```toml
[package]
name = "university-issuer"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
clap.workspace = true
issuer-service = { path = "../../crates/issuer-service" }
serde_json.workspace = true
tokio.workspace = true
```

---

# 23. Employer app

## `apps/employer-issuer/Cargo.toml`

```toml
[package]
name = "employer-issuer"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
clap.workspace = true
issuer-service = { path = "../../crates/issuer-service" }
serde_json.workspace = true
tokio.workspace = true
```

## `apps/employer-issuer/src/main.rs`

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

use issuer_service::{
    BootstrapConfig,
    IssuerServiceRole,
    ServeConfig,
    bootstrap_issuer,
    serve_issuer,
};

#[derive(
    Parser,
)]
#[command(
    name =
        "employer-issuer"
)]
struct Cli {
    #[command(
        subcommand
    )]
    command:
        Command,
}

#[derive(
    Subcommand,
)]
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
        valid_from:
            i64,

        #[arg(long)]
        valid_until:
            i64,
    },

    Serve {
        #[arg(long)]
        state_dir:
            PathBuf,

        #[arg(long)]
        master_secret_file:
            PathBuf,

        #[arg(long)]
        subjects_file:
            PathBuf,

        #[arg(
            long,
            default_value =
                "127.0.0.1:8102"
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
            valid_from,
            valid_until,
        } => {
            let summary =
                bootstrap_issuer(
                    BootstrapConfig {
                        role:
                            IssuerServiceRole::Employer,

                        issuer_did:
                            did,

                        state_dir,

                        master_secret_file,

                        definition_valid_from:
                            valid_from,

                        definition_valid_until:
                            valid_until,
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
            subjects_file,
            listen,
        } => {
            serve_issuer(
                ServeConfig {
                    expected_role:
                        IssuerServiceRole::Employer,

                    state_dir,

                    master_secret_file,

                    subjects_file,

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

# 24. University synthetic fixture

Create:

## `fixtures/issuer-data/university-subjects.json`

```json
[
  {
    "local_subject_ref": "uni-001",
    "demo_auth_code": "university-demo-001",
    "degree_name": "B.Tech",
    "field_of_study": "Computer Engineering",
    "isced_level": 6,
    "graduation_day": 20300,
    "valid_from_day": 20454,
    "valid_until_day": 20818
  },
  {
    "local_subject_ref": "uni-low-level",
    "demo_auth_code": "university-demo-low",
    "degree_name": "Diploma",
    "field_of_study": "Computer Engineering",
    "isced_level": 5,
    "graduation_day": 20300,
    "valid_from_day": 20454,
    "valid_until_day": 20818
  }
]
```

The second fixture will become useful for later negative proof tests.

---

# 25. Employer fixture

Create:

## `fixtures/issuer-data/employer-subjects.json`

```json
[
  {
    "local_subject_ref": "emp-A17",
    "demo_auth_code": "employer-demo-A17",
    "annual_income_inr": 1200000,
    "employment_start_day": 20500,
    "valid_from_day": 20454,
    "valid_until_day": 20818
  },
  {
    "local_subject_ref": "emp-low-income",
    "demo_auth_code": "employer-demo-low",
    "annual_income_inr": 500000,
    "employment_start_day": 20500,
    "valid_from_day": 20454,
    "valid_until_day": 20818
  }
]
```

Again, the low-income subject is intentionally preserved for Milestone 7.

---

# 26. Add the wallet-side smoke CLI

This is not the final wallet. It exists purely to close Milestone 3's acceptance gate.

Create:

## `tools/milestone3-wallet-cli/Cargo.toml`

```toml
[package]
name = "milestone3-wallet-cli"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish = false

[dependencies]
clap.workspace = true
crypto-adapter = { path = "../../crates/crypto-adapter" }
did-resolver = { path = "../../crates/did-resolver" }
domain-model = { path = "../../crates/domain-model" }
issuer-definition = { path = "../../crates/issuer-definition" }
issuer-service = { path = "../../crates/issuer-service" }
reqwest.workspace = true
serde_json.workspace = true
tokio.workspace = true
```

Create:

## `tools/milestone3-wallet-cli/src/main.rs`

```rust
use std::{
    error::Error,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use clap::Parser;

use crypto_adapter::{
    BbsCredential,
    BbsIssuerPublic,
    HolderLinkSecret,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

use did_resolver::DidDocument;

use domain_model::IssuerDefinitionEnvelopeV1;

use issuer_definition::authenticate_issuer_definition;

use issuer_service::{
    BLIND_ISSUANCE_VERSION,
    BlindIssueRequestV1,
    BlindIssueResponseV1,
    ISSUANCE_SESSION_VERSION,
    IssuanceSessionRequestV1,
    IssuanceSessionResponseV1,
};

#[derive(
    Parser,
)]
struct Cli {
    #[arg(
        long,
        default_value =
            "http://127.0.0.1:8101"
    )]
    university_url:
        String,

    #[arg(
        long,
        default_value =
            "http://127.0.0.1:8102"
    )]
    employer_url:
        String,

    #[arg(
        long,
        default_value =
            "uni-001"
    )]
    university_subject:
        String,

    #[arg(
        long,
        default_value =
            "university-demo-001"
    )]
    university_auth:
        String,

    #[arg(
        long,
        default_value =
            "emp-A17"
    )]
    employer_subject:
        String,

    #[arg(
        long,
        default_value =
            "employer-demo-A17"
    )]
    employer_auth:
        String,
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

    let client =
        reqwest::Client::new();

    // one wallet secret is deliberately reused for both compatible credentials.
    let holder_secret =
        HolderLinkSecret::generate();

    let education =
        obtain_education(
            &client,
            &cli
                .university_url,
            &cli
                .university_subject,
            &cli
                .university_auth,
            &holder_secret,
        )
        .await?;

    let employment =
        obtain_employment(
            &client,
            &cli
                .employer_url,
            &cli
                .employer_subject,
            &cli
                .employer_auth,
            &holder_secret,
        )
        .await?;

    println!(
        "milestone 3 issuance succeeded"
    );

    println!(
        "education credential bytes: {}",
        education
            .to_json_vec()?
            .len()
    );

    println!(
        "employment credential bytes: {}",
        employment
            .to_json_vec()?
            .len()
    );

    println!(
        "same hidden holder secret used for both credentials: yes"
    );

    Ok(())
}

async fn obtain_education(
    client:
        &reqwest::Client,
    base:
        &str,
    subject:
        &str,
    auth:
        &str,
    holder_secret:
        &HolderLinkSecret,
) -> Result<
    BbsCredential,
    Box<
        dyn Error,
    >,
> {
    let (
        definition,
        public,
    ) =
        authenticate_definition(
            client,
            base,
        )
        .await?;

    let session =
        create_session(
            client,
            base,
            subject,
            auth,
        )
        .await?;

    let prepared =
        prepare_education_blind_request(
            &public,
            holder_secret,
        )?;

    let (
        blind_request,
        continuation,
    ) =
        prepared
            .into_parts();

    let response =
        blind_issue(
            client,
            base,
            &session
                .issuance_session_id,
            blind_request,
        )
        .await?;

    if response
        .issuer_definition_digest
        != definition
            .definition_digest
    {
        return Err(
            "issuer definition digest changed during issuance"
                .into(),
        );
    }

    Ok(
        finalize_blind_credential(
            &response
                .blind_credential_bundle,
            continuation,
        )?,
    )
}

async fn obtain_employment(
    client:
        &reqwest::Client,
    base:
        &str,
    subject:
        &str,
    auth:
        &str,
    holder_secret:
        &HolderLinkSecret,
) -> Result<
    BbsCredential,
    Box<
        dyn Error,
    >,
> {
    let (
        definition,
        public,
    ) =
        authenticate_definition(
            client,
            base,
        )
        .await?;

    let session =
        create_session(
            client,
            base,
            subject,
            auth,
        )
        .await?;

    let prepared =
        prepare_employment_blind_request(
            &public,
            holder_secret,
        )?;

    let (
        blind_request,
        continuation,
    ) =
        prepared
            .into_parts();

    let response =
        blind_issue(
            client,
            base,
            &session
                .issuance_session_id,
            blind_request,
        )
        .await?;

    if response
        .issuer_definition_digest
        != definition
            .definition_digest
    {
        return Err(
            "issuer definition digest changed during issuance"
                .into(),
        );
    }

    Ok(
        finalize_blind_credential(
            &response
                .blind_credential_bundle,
            continuation,
        )?,
    )
}

async fn authenticate_definition(
    client:
        &reqwest::Client,
    base:
        &str,
) -> Result<
    (
        IssuerDefinitionEnvelopeV1,
        BbsIssuerPublic,
    ),
    Box<
        dyn Error,
    >,
> {
    let did_document =
        client
            .get(
                format!(
                    "{base}/.well-known/did.json"
                ),
            )
            .send()
            .await?
            .error_for_status()?
            .json::<
                DidDocument,
            >()
            .await?;

    let definition =
        client
            .get(
                format!(
                    "{base}/v1/credential-definition"
                ),
            )
            .send()
            .await?
            .error_for_status()?
            .json::<
                IssuerDefinitionEnvelopeV1,
            >()
            .await?;

    authenticate_issuer_definition(
        &definition,
        &did_document,
        unix_seconds()?,
    )?;

    let public =
        BbsIssuerPublic::from_json_value(
            &definition
                .definition
                .issuer_public,
        )?;

    Ok((
        definition,
        public,
    ))
}

async fn create_session(
    client:
        &reqwest::Client,
    base:
        &str,
    subject:
        &str,
    auth:
        &str,
) -> Result<
    IssuanceSessionResponseV1,
    Box<
        dyn Error,
    >,
> {
    Ok(
        client
            .post(
                format!(
                    "{base}/v1/issuance/sessions"
                ),
            )
            .json(
                &serde_json::json!({
                    "version":
                        ISSUANCE_SESSION_VERSION,

                    "local_subject_ref":
                        subject,

                    "demo_auth_code":
                        auth
                }),
            )
            .send()
            .await?
            .error_for_status()?
            .json::<
                IssuanceSessionResponseV1,
            >()
            .await?,
    )
}

async fn blind_issue(
    client:
        &reqwest::Client,
    base:
        &str,
    session:
        &str,
    blind_request:
        serde_json::Value,
) -> Result<
    BlindIssueResponseV1,
    Box<
        dyn Error,
    >,
> {
    let request =
        BlindIssueRequestV1 {
            version:
                BLIND_ISSUANCE_VERSION
                    .to_owned(),

            issuance_session_id:
                session
                    .to_owned(),

            blind_request,
        };

    Ok(
        client
            .post(
                format!(
                    "{base}/v1/credentials/blind-issue"
                ),
            )
            .json(
                &request,
            )
            .send()
            .await?
            .error_for_status()?
            .json::<
                BlindIssueResponseV1,
            >()
            .await?,
    )
}

fn unix_seconds(
) -> Result<
    i64,
    Box<
        dyn Error,
    >,
> {
    Ok(
        i64::try_from(
            SystemTime::now()
                .duration_since(
                    UNIX_EPOCH,
                )?
                .as_secs(),
        )?,
    )
}
```

You can remove these two unused imports from that file:

```rust
IssuanceSessionRequestV1
```

and any other import `cargo clippy` flags. The actual used import block should therefore be:

```rust
use issuer_service::{
    BLIND_ISSUANCE_VERSION,
    BlindIssueRequestV1,
    BlindIssueResponseV1,
    ISSUANCE_SESSION_VERSION,
    IssuanceSessionResponseV1,
};
```

---

# 27. One compilation issue in `secret_state.rs`

Because the code there directly uses the `base64` crate, make sure:

```text
crates/issuer-service/Cargo.toml
```

is exactly:

```toml
[package]
name = "issuer-service"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
axum.workspace = true
base64.workspace = true
chacha20poly1305.workspace = true
credential-profiles = { path = "../credential-profiles" }
crypto-adapter = { path = "../crypto-adapter" }
did-resolver = { path = "../did-resolver" }
domain-model = { path = "../domain-model" }
issuer-definition = { path = "../issuer-definition" }
protocol = { path = "../protocol" }
rand_core.workspace = true
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
zeroize.workspace = true
```

---

# 28. Bootstrap the issuers

First create secret/state directories:

```bash
mkdir -p dev-state
mkdir -p dev-secrets
```

Pick a validity period that includes today.

For example:

```text
valid_from  = 1788489000
valid_until = 1819938600
```

You can use whatever explicit sensible values you want as long as:

```text
valid_from < now < valid_until
```

Bootstrap university:

```bash
cargo run \
  -p university-issuer \
  -- \
  bootstrap \
  --state-dir ./dev-state/university \
  --master-secret-file ./dev-secrets/university.master \
  --did did:web:university.example \
  --valid-from 1788489000 \
  --valid-until 1819938600
```

Bootstrap employer:

```bash
cargo run \
  -p employer-issuer \
  -- \
  bootstrap \
  --state-dir ./dev-state/employer \
  --master-secret-file ./dev-secrets/employer.master \
  --did did:web:employer.example \
  --valid-from 1788489000 \
  --valid-until 1819938600
```

Both commands must succeed exactly once.

Run either one again.

Expected:

```text
issuer service state already exists
```

It must **not** regenerate anything.

---

# 29. Inspect state directories

You should now have:

```text
dev-state/
├── university/
│   ├── service-config.json
│   ├── did.json
│   ├── issuer-definition.json
│   ├── issuer-state.enc.json
│   └── ed25519-key.enc.json
│
└── employer/
    ├── service-config.json
    ├── did.json
    ├── issuer-definition.json
    ├── issuer-state.enc.json
    └── ed25519-key.enc.json
```

and separately:

```text
dev-secrets/
├── university.master
└── employer.master
```

This separation is intentional.

Do:

```bash
cat dev-state/university/issuer-state.enc.json
```

You should see:

```text
metadata
nonce
ciphertext
```

not the BBS signing key.

Check:

```bash
rg \
  'signing_key|revocation_key|verifiable_decryption_key' \
  dev-state
```

Expected:

```text
no plaintext secret state
```

You may see those words only if they somehow occur randomly inside encoded ciphertext, which is extraordinarily unlikely.

---

# 30. Start both services

Terminal 1:

```bash
cargo run \
  -p university-issuer \
  -- \
  serve \
  --state-dir ./dev-state/university \
  --master-secret-file ./dev-secrets/university.master \
  --subjects-file ./fixtures/issuer-data/university-subjects.json \
  --listen 127.0.0.1:8101
```

Terminal 2:

```bash
cargo run \
  -p employer-issuer \
  -- \
  serve \
  --state-dir ./dev-state/employer \
  --master-secret-file ./dev-secrets/employer.master \
  --subjects-file ./fixtures/issuer-data/employer-subjects.json \
  --listen 127.0.0.1:8102
```

The important startup property is:

```text
load master secret
     ↓
decrypt Ed25519 key
     ↓
decrypt BBS issuer state
     ↓
validate frozen public identity
     ↓
validate DID/key
     ↓
authenticate signed definition
     ↓
validate subject dataset
     ↓
ONLY THEN bind HTTP port
```

That is exactly the fail-closed lifecycle required by the specification. 

---

# 31. Health check

```bash
curl \
  http://127.0.0.1:8101/health
```

Expected:

```json
{
  "status": "ok",
  "service": "university-issuer",
  "credential_profile": "EducationCredentialV1"
}
```

Employer:

```bash
curl \
  http://127.0.0.1:8102/health
```

Expected profile:

```text
EmploymentIncomeCredentialV1
```

---

# 32. Check the canonical routes

University:

```bash
curl \
  http://127.0.0.1:8101/.well-known/did.json
```

```bash
curl \
  http://127.0.0.1:8101/v1/credential-definition
```

Employer:

```bash
curl \
  http://127.0.0.1:8102/.well-known/did.json
```

```bash
curl \
  http://127.0.0.1:8102/v1/credential-definition
```

These are the exact frozen routes. Do **not** add the old aliases. 

---

# 33. Run the wallet-side issuance acceptance test

With both services running:

```bash
cargo run \
  -p milestone3-wallet-cli
```

Expected shape:

```text
milestone 3 issuance succeeded
education credential bytes: <non-zero>
employment credential bytes: <non-zero>
same hidden holder secret used for both credentials: yes
```

This is important:

```text
HolderLinkSecret::generate()
          |
          +-------------------+
          |                   |
          v                   v
  university request    employer request
          |                   |
          v                   v
 education credential  employment credential
```

The holder secret itself never appears in either HTTP body in plaintext.

---

# 34. Prove authoritative values cannot come from the holder

Try this manually:

```bash
curl \
  -X POST \
  http://127.0.0.1:8102/v1/credentials/blind-issue \
  -H 'content-type: application/json' \
  -d '{
    "version": "PPDIDZKP-BLIND-ISSUANCE-V1",
    "issuance_session_id": "anything",
    "blind_request": {},
    "annual_income_inr": 9999999999
  }'
```

Because the DTO uses:

```rust
#[serde(deny_unknown_fields)]
```

this is rejected before issuance.

Same for:

```json
{
  "degree_name": "PhD"
}
```

There is literally no accepted API field allowing the holder to choose those values.

The real flow is:

```text
holder
  |
  | subject ref + simulated auth
  v
issuance session
  |
  v
issuer subject store
  |
  +--> degree/income
  +--> validity
  +--> education level
  |
  v
blind_sign_credential
```

This directly satisfies Milestone 3's second acceptance criterion. 

---

# 35. Test that sessions are one-time

Run the smoke flow once.

A session is removed by:

```rust
SessionStore::take()
```

before signing.

Therefore this:

```text
same session ID
       |
       +--> first blind issue   accepted
       |
       +--> second blind issue  rejected
```

holds even if two requests arrive concurrently.

This is important because otherwise one simulated login could mint unlimited copies.

---

# 36. Test issuer restart persistence

After the smoke CLI succeeds:

stop both servers.

Record hashes:

```bash
sha256sum \
  dev-state/university/issuer-definition.json \
  dev-state/employer/issuer-definition.json
```

Restart both servers.

Run:

```bash
cargo run \
  -p milestone3-wallet-cli
```

again.

It must succeed.

Then:

```bash
sha256sum \
  dev-state/university/issuer-definition.json \
  dev-state/employer/issuer-definition.json
```

The **definition files must have exactly the same hashes**.

The encrypted issuer-state files should change after new credentials are issued because:

1. the internal revocation state changed;
2. encryption uses a fresh XChaCha nonce.

That distinction is correct:

```text
issuer definition       static
definition digest       static
BBS signing identity    static

revocation registry     evolves
encrypted state nonce   changes every write
```

This is one of the more subtle invariants discovered during Iteration 4. 

---

# 37. Test wrong master secret

Copy:

```bash
cp \
  dev-secrets/university.master \
  /tmp/university.master.backup
```

Replace the actual file temporarily with random data.

Then start:

```bash
cargo run \
  -p university-issuer \
  -- \
  serve \
  --state-dir ./dev-state/university \
  --master-secret-file ./dev-secrets/university.master \
  --subjects-file ./fixtures/issuer-data/university-subjects.json
```

It must fail **before binding port 8101**.

Restore:

```bash
mv \
  /tmp/university.master.backup \
  dev-secrets/university.master
```

This proves startup is fail-closed rather than silently generating replacement identity.

---

# 38. Test ciphertext tampering

Backup:

```bash
cp \
  dev-state/university/issuer-state.enc.json \
  /tmp/issuer-state.enc.json.backup
```

Modify one character in:

```text
ciphertext
```

Then start university issuer.

Expected:

```text
startup fails
```

Restore afterward.

This proves XChaCha authentication is actually enforced, not just encryption.

---

# 39. Dependency boundary check

Run:

```bash
rg \
  'use credx|credx::|use blsful|blsful::' \
  crates \
  apps \
  tools \
  --glob '*.rs'
```

Allowed matches:

```text
crates/crypto-adapter/
```

Forbidden matches:

```text
crates/issuer-service/
apps/university-issuer/
apps/employer-issuer/
tools/milestone3-wallet-cli/
domain-model/
credential-profiles/
protocol/
did-resolver/
issuer-definition/
trust-policy/
```

Then:

```bash
rg \
  'BlindCredentialRequest::verify' \
  crates \
  apps \
  tools
```

Expected:

```text
no production call
```

Comments mentioning it are okay.

---

# 40. `Issuer::new` boundary

Run:

```bash
rg \
  'Issuer::<BbsScheme>::new|Issuer::new' \
  crates \
  apps \
  tools
```

Production match should be confined to:

```text
crates/crypto-adapter/src/issuer.rs
```

Tests inside `crypto-adapter` may also use it.

Ordinary server startup must have no path to it.

---

# 41. Run focused tests

```bash
cargo test \
  -p credential-profiles \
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

You should see the new:

```text
restored_issuers_can_blind_issue_both_profiles_using_one_holder_secret
```

green.

Then:

```bash
cargo test \
  -p issuer-service \
  --locked \
  -- \
  --nocapture
```

Important checks include:

```text
holder_cannot_submit_authoritative_income_through_blind_issue_body
holder_cannot_submit_authoritative_degree_through_blind_issue_body
tampered_ciphertext_fails_authentication
```

---

# 42. Full workspace gates

Once the focused tests pass:

```bash
cargo fmt \
  --all
```

Then:

```bash
cargo fmt \
  --all \
  -- \
  --check
```

Then:

```bash
cargo clippy \
  --workspace \
  --all-targets \
  --locked \
  -- \
  -D warnings
```

Then:

```bash
cargo test \
  --workspace \
  --locked
```

Do not move to Milestone 4 until all three are green.

---

# 43. What Milestone 3 now proves

When everything above passes, we have:

```text
                       BOOTSTRAP ONLY
                            |
             +--------------+--------------+
             |                             |
             v                             v
     university issuer             employer issuer
             |                             |
     exact frozen schema            exact frozen schema
             |                             |
       Issuer::new                    Issuer::new
             |                             |
      frozen public                  frozen public
             |                             |
      Ed25519 key                    Ed25519 key
             |                             |
             +--------------+--------------+
                            |
                     encrypt secrets
                            |
                            v
                      persistent state
```

Then ordinary runtime:

```text
master secret
     |
     v
decrypt state
     |
     v
validate identity
     |
     v
start service
```

And issuance:

```text
wallet
  |
  | simulated auth
  v
one-time issuance session
  |
  | blind holder secret only
  v
issuer
  |
  | loads authoritative fixture
  |
  | degree/income cannot come from wallet
  v
Issuer::blind_sign_credential
  |
  v
persist mutated encrypted issuer state
  |
  v
blind credential
  |
  v
wallet unblinds
```

That's exactly the frozen Milestone-3 credential-plane flow. 

---

# 44. Milestone 3 definition of done

Do not call it complete until all of these are true:

- [ ] university bootstrap succeeds exactly once;
- [ ] employer bootstrap succeeds exactly once;
- [ ] repeating bootstrap refuses overwrite;
- [ ] BBS issuer secret state exists only encrypted;
- [ ] Ed25519 private key exists only encrypted;
- [ ] university/employer have different service master secrets;
- [ ] ordinary startup works after restart;
- [ ] wrong master secret prevents startup;
- [ ] modified ciphertext prevents startup;
- [ ] frozen issuer-definition digest survives restart unchanged;
- [ ] university subject values come only from university fixture;
- [ ] employer income comes only from employer fixture;
- [ ] issuance sessions expire and are one-time;
- [ ] only `crypto-adapter` imports `credx`/`blsful`;
- [ ] no production direct `BlindCredentialRequest::verify()`;
- [ ] only bootstrap path reaches `Issuer::new`;
- [ ] wallet-side CLI obtains education credential;
- [ ] same CLI obtains employment credential;
- [ ] both use one hidden `holder_link_secret`;
- [ ] holder cannot submit `degree_name`;
- [ ] holder cannot submit `isced_level`;
- [ ] holder cannot submit `annual_income_inr`;
- [ ] holder cannot submit validity dates;
- [ ] updated issuer state is durably committed before response;
- [ ] `cargo fmt --check` green;
- [ ] `cargo clippy -D warnings` green;
- [ ] `cargo test --workspace --locked` green.

Once those are green, **Milestone 3 is genuinely complete**.

---

# 45. Stage only Milestone-3 files

First:

```bash
git status --short
```

Then:

```bash
git add -- \
  Cargo.toml \
  Cargo.lock \
  crates/credential-profiles/src/education.rs \
  crates/credential-profiles/src/employment_income.rs \
  crates/credential-profiles/src/validation.rs \
  crates/credential-profiles/src/lib.rs \
  crates/crypto-adapter/Cargo.toml \
  crates/crypto-adapter/src/backend_schema.rs \
  crates/crypto-adapter/src/errors.rs \
  crates/crypto-adapter/src/issuer_public.rs \
  crates/crypto-adapter/src/issuer.rs \
  crates/crypto-adapter/src/blind_issuance.rs \
  crates/crypto-adapter/src/lib.rs \
  crates/crypto-adapter/tests/issuer_restart_and_blind.rs \
  crates/issuer-service \
  apps/university-issuer \
  apps/employer-issuer \
  tools/milestone3-wallet-cli \
  fixtures/issuer-data/university-subjects.json \
  fixtures/issuer-data/employer-subjects.json
```

Do **not** use:

```bash
git add .
```

Inspect:

```bash
git diff --cached --stat
```

Then:

```bash
git diff --cached
```

Also verify the archived evidence didn't move:

```bash
git diff -- \
  experiments/iteration4-poc \
  docs/validation/iteration4
```

Expected:

```text
no output
```

Commit:

```bash
git commit \
  -m "feat(issuer): add persistent blind issuance services"
```

After you implement and push this milestone, send me the result/output. I’ll do the same thing we just did for Milestone 2: **inspect the actual new `main`, audit every security/durability invariant, verify the tests and boundaries, and only then give you Milestone 4 — the encrypted wallet core.**