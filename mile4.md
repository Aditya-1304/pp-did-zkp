I checked the pushed `main` rather than assuming the previous Milestone-3 code was copied exactly. The current head is `a44edb27457b3def6e1776c3a04fbf23756c5a86`; the substantive Milestone-3 implementation is in the preceding `09d0f103...` commit, while `a44edb2` only adjusts `.gitignore`/the temporary milestone notes.

## Milestone 3 verification

The important parts are correct.

The production `credx` and `blsful` imports are still isolated to `crypto-adapter`; `Issuer::<BbsScheme>::new` occurs only in the explicit bootstrap implementation and tests; the issuance path calls `blind_sign_credential()` rather than directly calling `BlindCredentialRequest::verify()`; the BBS state and Ed25519 private key are separately encrypted using XChaCha20-Poly1305; the 32-byte master secret is stored separately; startup decrypts and authenticates state before binding the listener; the issuer definition remains the frozen bootstrap public state; sessions are removed before signing so they are one-time under concurrency; authoritative education/employment data comes from the server fixture; and `BlindIssueRequestV1` uses `deny_unknown_fields`, preventing the wallet from slipping income/degree fields into the issuance request.

That satisfies the actual Milestone-3 functional boundary in the frozen plan. Milestone 4 is explicitly SQLite + Argon2id + XChaCha record encryption + link-secret management + credential storage, with wrong-password, tampering, restart, and plaintext-inspection acceptance gates. 

There is **one real Milestone-3 integrity issue I want fixed before we call it completely frozen**. `service-config.json` itself is public and unauthenticated. Startup checks its `version` and `role`, but does not currently assert that its DID/profile/profile-version/verification-method exactly equal the signed issuer definition. This cannot expose the encrypted signing keys, but an attacker with local write access can alter the profile metadata returned by `/health` and `/v1/credentials/blind-issue`. The frozen startup contract says public service identity and frozen definition consistency must be checked, so this should fail closed. 

There is also no GitHub CI/status attached to the latest commit, so I can verify the actual pushed source and invariants, but I cannot truthfully claim GitHub independently compiled that commit. Your local `fmt + clippy + workspace tests` remain the final runtime gate.

---

# 0. Small Milestone-3 hardening patch first

Do this before the wallet code.

### `crates/issuer-service/src/errors.rs`

Add this variant after `RoleMismatch`:

```rust
#[error("issuer service public configuration does not match signed identity material")]
PublicConfigurationMismatch,
```

### `crates/issuer-service/src/service.rs`

Immediately after:

```rust
let definition =
    read_json::<IssuerDefinitionEnvelopeV1>(&config.state_dir.join(DEFINITION_FILE))?;
```

add:

```rust
validate_public_configuration(
    &persisted_config,
    &did_document,
    &definition,
)?;
```

Then add this function near the other private helpers:

```rust
fn validate_public_configuration(
    config: &PersistedIssuerServiceConfigV1,
    did_document: &DidDocument,
    envelope: &IssuerDefinitionEnvelopeV1,
) -> Result<(), IssuerServiceError> {
    let definition = &envelope.definition;

    if config.service_id != config.role.service_id()
        || config.issuer_did != did_document.id
        || config.issuer_did != definition.issuer_did
        || config.credential_profile.as_str() != config.role.profile_id()
        || config.credential_profile != definition.credential_profile
        || config.credential_profile_version.get() != config.role.profile_version()
        || config.credential_profile_version != definition.credential_profile_version
        || config.verification_method_id != definition.verification_method
    {
        return Err(IssuerServiceError::PublicConfigurationMismatch);
    }

    Ok(())
}
```

This makes:

```text
service-config.json
        │
        ├── role
        ├── DID
        ├── profile
        ├── version
        └── verification method
                │
                ▼
        must exactly equal
                │
                ▼
signed issuer definition + DID document
```

instead of trusting the public config independently.

### Improve the atomic issuer-state durability

In:

```text
crates/issuer-service/src/secret_state.rs
```

change the end of `atomic_write()` from:

```rust
fs::rename(&temporary, path)?;

Ok(())
```

to:

```rust
fs::rename(&temporary, path)?;

#[cfg(unix)]
if let Some(parent) = path.parent() {
    fs::File::open(parent)?.sync_all()?;
}

Ok(())
```

The file was already `sync_all()`'d before rename. Syncing the directory after rename closes the remaining Unix filesystem durability gap around the directory entry.

### `.gitignore`

Your current file does not ignore the exact `dev-state` / `dev-secrets` directories used by our Milestone-3 commands.

Add:

```gitignore
/dev-state/
/dev-secrets/
```

That avoids accidentally committing the service master secret.

After those three tiny changes, I would freeze Milestone 3.

---

# Milestone 4 design

We now add:

```text
crates/wallet-core/
├── Cargo.toml
├── src/
│   ├── lib.rs
│   ├── errors.rs
│   ├── model.rs
│   ├── kdf.rs
│   ├── record_crypto.rs
│   ├── vault.rs
│   ├── wallet_identity.rs
│   └── credential_store.rs
└── tests/
    └── vault_acceptance.rs
```

The design follows the frozen wallet specification exactly:

```text
password
   │
   ▼
Argon2id
64 MiB / t=3 / p=4
16-byte salt
   │
   ▼
32-byte vault key
   │
   ├───────────────┐
   ▼               ▼
key-check       encrypted records
                  │
                  ├─ holder_link_secret
                  ├─ education credential
                  └─ employment credential
```

Every encrypted record has a random UUID, 24-byte XChaCha nonce and AAD containing record type, ID and version, exactly as frozen. 

For dependencies, `rusqlite 0.40.2` is the current 0.40 release and its documentation specifically recommends the `bundled` feature when the application controls its own database.  `uuid 1.26.0` currently provides `Uuid::new_v4()` under its `v4` feature. 

Argon2 has just released `0.6.0`, but I am **not** moving us to it: your frozen architecture explicitly selected 0.5.3 and the exact 64 MiB / 3 / 4 profile. `argon2 0.5.3`'s `Params::new` interprets memory cost in KiB, so `65_536` gives exactly 64 MiB. 

---

# 1. Root workspace changes

In the root `Cargo.toml`, add:

```toml
"crates/wallet-core",
```

to `members`.

Add these workspace dependencies:

```toml
argon2 = "=0.5.3"

rusqlite = {
    version = "=0.40.2",
    features = ["bundled"]
}

uuid = {
    version = "=1.26.0",
    features = ["v4"]
}
```

Do **not** alter:

```toml
credx = {
    git = "https://github.com/anoncreds/anoncreds-v2-rs",
    rev = "691297a7f9ffcc1f51a5d30741086402d64544c9"
}
```

---

# 2. Allow encrypted persistence of the holder secret

We need one narrow persistence boundary in `crypto-adapter`; the wallet must never know what a `blsful::Scalar` is.

### `crates/crypto-adapter/Cargo.toml`

Add:

```toml
zeroize.workspace = true
```

---

# 3. Crypto adapter error

In:

```text
crates/crypto-adapter/src/errors.rs
```

add:

```rust
#[error("stored holder link secret has an invalid scalar encoding")]
InvalidHolderLinkSecretEncoding,
```

---

# 4. Update `HolderLinkSecret`

In:

```text
crates/crypto-adapter/src/blind_issuance.rs
```

add:

```rust
use zeroize::Zeroizing;
```

Change:

```rust
#[derive(Clone, Copy)]
pub struct HolderLinkSecret(Scalar);
```

to:

```rust
#[derive(Clone)]
pub struct HolderLinkSecret(Scalar);
```

I deliberately remove `Copy`. A secret scalar should not be silently duplicated around memory just because Rust permits it.

Replace the `HolderLinkSecret` implementation with:

```rust
impl HolderLinkSecret {
    pub fn generate() -> Self {
        Self(Scalar::random(rand_core::OsRng))
    }

    /// exposes the scalar encoding only for an authenticated encrypted-storage
    /// boundary. callers should keep the returned buffer zeroizing.
    pub fn export_for_encrypted_storage(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_be_bytes())
    }

    /// restores a holder secret only after the wallet has authenticated and
    /// decrypted its protected record.
    pub fn import_from_encrypted_storage(
        bytes: &[u8; 32],
    ) -> Result<Self, CryptoAdapterError> {
        let scalar = Option::<Scalar>::from(
            Scalar::from_be_bytes(bytes),
        )
        .ok_or(
            CryptoAdapterError::InvalidHolderLinkSecretEncoding,
        )?;

        Ok(Self(scalar))
    }

    fn claim(&self) -> ClaimData {
        ScalarClaim::from(self.0).into()
    }
}
```

This keeps the backend scalar representation entirely inside `crypto-adapter`.

---

# 5. Add JSON-value helpers to `BbsCredential`

Still in `blind_issuance.rs`, add these methods inside `impl BbsCredential`:

```rust
pub fn to_json_value(
    &self,
) -> Result<Value, CryptoAdapterError> {
    serde_json::to_value(&self.inner)
        .map_err(
            |_| CryptoAdapterError::CredentialSerializationFailed,
        )
}

pub fn from_json_value(
    value: &Value,
) -> Result<Self, CryptoAdapterError> {
    // credx contains human-readable deserializers which work more reliably
    // through a borrowed JSON string than serde_json::from_value.
    let serialized = serde_json::to_string(value)
        .map_err(
            |_| CryptoAdapterError::CredentialDeserializationFailed,
        )?;

    let inner = serde_json::from_str::<CredentialBundle<BbsScheme>>(
        &serialized,
    )
    .map_err(
        |_| CryptoAdapterError::CredentialDeserializationFailed,
    )?;

    Ok(Self { inner })
}
```

That mirrors the workaround you already correctly added for `BbsIssuerPublic`.

---

# 6. Create `wallet-core`

### `crates/wallet-core/Cargo.toml`

```toml
[package]
name = "wallet-core"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
argon2.workspace = true
chacha20poly1305.workspace = true
credential-profiles = { path = "../credential-profiles" }
crypto-adapter = { path = "../crypto-adapter" }
domain-model = { path = "../domain-model" }
protocol = { path = "../protocol" }
rand_core.workspace = true
rusqlite.workspace = true
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
uuid.workspace = true
zeroize.workspace = true
```

No `credx`.

No `blsful`.

No Axum.

No Tauri.

---

# 7. Wallet error model

### `crates/wallet-core/src/errors.rs`

```rust
use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet vault already exists")]
    VaultAlreadyExists,

    #[error("wallet vault does not exist")]
    VaultMissing,

    #[error("wallet database schema is invalid")]
    InvalidVaultSchema,

    #[error("unsupported wallet vault version: {found}")]
    UnsupportedVaultVersion {
        found: String,
    },

    #[error("wallet uses an unsupported kdf profile")]
    UnsupportedKdfProfile,

    #[error("wallet password must not be empty")]
    EmptyPassword,

    #[error("argon2id key derivation failed")]
    KeyDerivationFailed,

    #[error("wallet is locked")]
    WalletLocked,

    #[error("wallet is already unlocked")]
    WalletAlreadyUnlocked,

    #[error("wallet password or key-check authentication failed")]
    VaultAuthenticationFailed,

    #[error("record encryption failed")]
    RecordEncryptionFailed,

    #[error("encrypted record authentication failed")]
    RecordAuthenticationFailed,

    #[error("encrypted record structure is invalid")]
    RecordStructureInvalid,

    #[error("unsupported encrypted record type: {found}")]
    UnsupportedRecordType {
        found: String,
    },

    #[error("unsupported encrypted record version: {found}")]
    UnsupportedRecordVersion {
        found: i64,
    },

    #[error("missing singleton wallet record: {record_type}")]
    MissingSingletonRecord {
        record_type: &'static str,
    },

    #[error("duplicate singleton wallet record: {record_type}")]
    DuplicateSingletonRecord {
        record_type: &'static str,
    },

    #[error("wallet record serialization failed")]
    RecordSerializationFailed,

    #[error("wallet credential payload has an unsupported version: {found}")]
    UnsupportedCredentialPayloadVersion {
        found: String,
    },

    #[error("credential record profile does not match its encrypted record type")]
    CredentialProfileMismatch,

    #[error("stored issuer definition digest is invalid")]
    InvalidIssuerDefinitionDigest,

    #[error("holder link secret could not be restored")]
    InvalidHolderLinkSecret,

    #[error("crypto adapter rejected stored credential material")]
    CryptoAdapterFailure,

    #[error("wallet database operation failed")]
    Database(
        #[from]
        rusqlite::Error,
    ),

    #[error("wallet filesystem operation failed")]
    Io(
        #[from]
        io::Error,
    ),
}
```

---

# 8. Wallet models

### `crates/wallet-core/src/model.rs`

```rust
use crypto_adapter::BbsCredential;

use domain_model::{
    CredentialProfileId,
    CredentialProfileVersion,
    Did,
    IssuerDefinitionDigest,
};

use serde::Serialize;

use crate::WalletError;

pub const VAULT_VERSION: &str =
    "PPDIDZKP-WALLET-VAULT-V1";

pub const DATABASE_SCHEMA_VERSION: i64 = 1;

pub const RECORD_VERSION: i64 = 1;

pub const DEFAULT_IDLE_AUTO_LOCK_SECONDS: u64 = 600;

pub(crate) const RECORD_AAD_PREFIX: &str =
    "PPDIDZKP-WALLET-RECORD-V1";

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
)]
pub(crate) enum RecordType {
    KeyCheck,
    HolderLinkSecret,
    EducationCredential,
    EmploymentCredential,
}

impl RecordType {
    pub(crate) const fn as_str(
        self,
    ) -> &'static str {
        match self {
            Self::KeyCheck =>
                "KEY_CHECK",

            Self::HolderLinkSecret =>
                "HOLDER_LINK_SECRET",

            Self::EducationCredential =>
                "EDUCATION_CREDENTIAL",

            Self::EmploymentCredential =>
                "EMPLOYMENT_CREDENTIAL",
        }
    }

    pub(crate) fn from_db(
        value: &str,
    ) -> Result<Self, WalletError> {
        match value {
            "KEY_CHECK" =>
                Ok(Self::KeyCheck),

            "HOLDER_LINK_SECRET" =>
                Ok(Self::HolderLinkSecret),

            "EDUCATION_CREDENTIAL" =>
                Ok(Self::EducationCredential),

            "EMPLOYMENT_CREDENTIAL" =>
                Ok(Self::EmploymentCredential),

            _ =>
                Err(
                    WalletError::UnsupportedRecordType {
                        found: value.to_owned(),
                    },
                ),
        }
    }
}

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    Serialize,
)]
pub struct CredentialSummary {
    pub record_id: String,

    pub issuer_did: Did,

    pub credential_profile:
        CredentialProfileId,

    pub credential_profile_version:
        CredentialProfileVersion,

    pub issuer_definition_digest:
        IssuerDefinitionDigest,
}

#[derive(Debug)]
pub struct StoredCredential {
    pub record_id: String,

    pub issuer_did: Did,

    pub credential_profile:
        CredentialProfileId,

    pub credential_profile_version:
        CredentialProfileVersion,

    pub issuer_definition_digest:
        IssuerDefinitionDigest,

    pub credential:
        BbsCredential,
}

#[derive(Clone)]
pub(crate) struct VaultMetadata {
    pub kdf_salt:
        [u8; crate::kdf::KDF_SALT_BYTES],

    pub kdf_memory_kib:
        u32,

    pub kdf_iterations:
        u32,

    pub kdf_parallelism:
        u32,
}
```

---

# 9. Argon2id KDF

### `crates/wallet-core/src/kdf.rs`

```rust
use argon2::{
    Algorithm,
    Argon2,
    Params,
    Version,
};

use rand_core::{
    OsRng,
    RngCore,
};

use zeroize::Zeroizing;

use crate::{
    VaultMetadata,
    WalletError,
};

pub(crate) const KDF_ALGORITHM: &str =
    "ARGON2ID-V1";

pub(crate) const KDF_SALT_BYTES: usize =
    16;

pub(crate) const VAULT_KEY_BYTES: usize =
    32;

/// rfc 9106 second recommended profile retained by the frozen project design.
pub(crate) const KDF_MEMORY_KIB: u32 =
    65_536;

pub(crate) const KDF_ITERATIONS: u32 =
    3;

pub(crate) const KDF_PARALLELISM: u32 =
    4;

pub(crate) const KDF_OUTPUT_BYTES: u32 =
    32;

pub(crate) struct VaultKey(
    Zeroizing<[u8; VAULT_KEY_BYTES]>,
);

impl VaultKey {
    pub(crate) fn as_bytes(
        &self,
    ) -> &[u8; VAULT_KEY_BYTES] {
        &self.0
    }
}

pub(crate) fn generate_salt(
) -> [u8; KDF_SALT_BYTES] {
    let mut salt =
        [0_u8; KDF_SALT_BYTES];

    OsRng.fill_bytes(
        &mut salt,
    );

    salt
}

pub(crate) fn validate_kdf_metadata(
    metadata: &VaultMetadata,
) -> Result<(), WalletError> {
    if metadata.kdf_memory_kib
        != KDF_MEMORY_KIB
        || metadata.kdf_iterations
            != KDF_ITERATIONS
        || metadata.kdf_parallelism
            != KDF_PARALLELISM
    {
        return Err(
            WalletError::UnsupportedKdfProfile,
        );
    }

    Ok(())
}

pub(crate) fn derive_vault_key(
    password: &str,
    salt: &[u8; KDF_SALT_BYTES],
    metadata: &VaultMetadata,
) -> Result<VaultKey, WalletError> {
    if password.is_empty() {
        return Err(
            WalletError::EmptyPassword,
        );
    }

    validate_kdf_metadata(
        metadata,
    )?;

    let params =
        Params::new(
            metadata.kdf_memory_kib,
            metadata.kdf_iterations,
            metadata.kdf_parallelism,
            Some(VAULT_KEY_BYTES),
        )
        .map_err(
            |_| WalletError::KeyDerivationFailed,
        )?;

    let argon2 =
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        );

    let mut key =
        Zeroizing::new(
            [0_u8; VAULT_KEY_BYTES],
        );

    argon2
        .hash_password_into(
            password.as_bytes(),
            salt,
            &mut *key,
        )
        .map_err(
            |_| WalletError::KeyDerivationFailed,
        )?;

    Ok(
        VaultKey(key),
    )
}
```

The memory parameter is in KiB, so `65_536` = 64 MiB. 

---

# 10. Per-record AEAD

### `crates/wallet-core/src/record_crypto.rs`

```rust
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

use zeroize::Zeroizing;

use crate::{
    RECORD_AAD_PREFIX,
    RecordType,
    VaultKey,
    WalletError,
};

pub(crate) const RECORD_NONCE_BYTES: usize =
    24;

pub(crate) struct EncryptedRecordData {
    pub nonce:
        [u8; RECORD_NONCE_BYTES],

    pub ciphertext:
        Vec<u8>,
}

pub(crate) fn encrypt_record(
    key: &VaultKey,
    record_type: RecordType,
    record_id: &str,
    record_version: i64,
    plaintext: &[u8],
) -> Result<EncryptedRecordData, WalletError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(
            key.as_bytes(),
        )
        .map_err(
            |_| WalletError::RecordEncryptionFailed,
        )?;

    let mut nonce =
        [0_u8; RECORD_NONCE_BYTES];

    OsRng.fill_bytes(
        &mut nonce,
    );

    let aad =
        record_aad(
            record_type,
            record_id,
            record_version,
        );

    let ciphertext =
        cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(
                |_| WalletError::RecordEncryptionFailed,
            )?;

    Ok(
        EncryptedRecordData {
            nonce,
            ciphertext,
        },
    )
}

pub(crate) fn decrypt_record(
    key: &VaultKey,
    record_type: RecordType,
    record_id: &str,
    record_version: i64,
    nonce: &[u8; RECORD_NONCE_BYTES],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(
            key.as_bytes(),
        )
        .map_err(
            |_| WalletError::RecordAuthenticationFailed,
        )?;

    let aad =
        record_aad(
            record_type,
            record_id,
            record_version,
        );

    let plaintext =
        cipher
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(
                |_| WalletError::RecordAuthenticationFailed,
            )?;

    Ok(
        Zeroizing::new(
            plaintext,
        ),
    )
}

fn record_aad(
    record_type: RecordType,
    record_id: &str,
    record_version: i64,
) -> Vec<u8> {
    format!(
        "{RECORD_AAD_PREFIX}\0{}\0{record_id}\0{record_version}",
        record_type.as_str(),
    )
    .into_bytes()
}
```

Changing the ID, type, version, nonce or ciphertext therefore prevents authentication.

---

# 11. SQLite vault

### `crates/wallet-core/src/vault.rs`

```rust
use std::{
    ffi::OsString,
    fs,
    path::{
        Path,
        PathBuf,
    },
    time::{
        Duration,
        SystemTime,
        UNIX_EPOCH,
    },
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusqlite::{
    Connection,
    OpenFlags,
    params,
};

use uuid::Uuid;

use zeroize::Zeroizing;

use crate::{
    DATABASE_SCHEMA_VERSION,
    KDF_ALGORITHM,
    KDF_ITERATIONS,
    KDF_MEMORY_KIB,
    KDF_OUTPUT_BYTES,
    KDF_PARALLELISM,
    KDF_SALT_BYTES,
    RECORD_VERSION,
    RecordType,
    VaultKey,
    VaultMetadata,
    WalletError,
    decrypt_record,
    derive_vault_key,
    encrypt_record,
    generate_salt,
    validate_kdf_metadata,
};

const KEY_CHECK_PLAINTEXT: &[u8] =
    b"PPDIDZKP-WALLET-KEY-CHECK-V1";

const SCHEMA: &str = r#"
CREATE TABLE vault_meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    vault_version TEXT NOT NULL,
    vault_id TEXT NOT NULL UNIQUE,

    kdf_algorithm TEXT NOT NULL,
    kdf_salt BLOB NOT NULL CHECK(length(kdf_salt) = 16),
    kdf_memory_kib INTEGER NOT NULL,
    kdf_iterations INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    kdf_output_bytes INTEGER NOT NULL,

    created_at INTEGER NOT NULL
);

CREATE TABLE encrypted_records (
    record_id TEXT PRIMARY KEY,
    record_type TEXT NOT NULL,
    record_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX encrypted_records_type_idx
ON encrypted_records(record_type);

CREATE TABLE cached_public_objects (
    object_digest TEXT PRIMARY KEY,
    object_type TEXT NOT NULL,
    json TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER
);
"#;

pub(crate) struct DecryptedRecord {
    pub record_id:
        String,

    pub record_type:
        RecordType,

    pub plaintext:
        Zeroizing<Vec<u8>>,
}

struct StoredEncryptedRecord {
    record_id:
        String,

    record_type:
        String,

    record_version:
        i64,

    nonce:
        Vec<u8>,

    ciphertext:
        Vec<u8>,
}

pub(crate) struct WalletVault {
    connection:
        Connection,

    metadata:
        VaultMetadata,

    key:
        Option<VaultKey>,
}

impl WalletVault {
    pub(crate) fn create(
        path: &Path,
        password: &str,
    ) -> Result<Self, WalletError> {
        if path.exists() {
            return Err(
                WalletError::VaultAlreadyExists,
            );
        }

        if let Some(parent) =
            path.parent()
        {
            fs::create_dir_all(
                parent,
            )?;
        }

        let result =
            Self::create_inner(
                path,
                password,
            );

        if result.is_err() {
            Self::remove_files(
                path,
            );
        }

        result
    }

    fn create_inner(
        path: &Path,
        password: &str,
    ) -> Result<Self, WalletError> {
        if password.is_empty() {
            return Err(
                WalletError::EmptyPassword,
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

        configure_connection(
            &connection,
        )?;

        connection.execute_batch(
            SCHEMA,
        )?;

        connection.pragma_update(
            None,
            "user_version",
            DATABASE_SCHEMA_VERSION,
        )?;

        let salt =
            generate_salt();

        let metadata =
            VaultMetadata {
                kdf_salt:
                    salt,

                kdf_memory_kib:
                    KDF_MEMORY_KIB,

                kdf_iterations:
                    KDF_ITERATIONS,

                kdf_parallelism:
                    KDF_PARALLELISM,
            };

        let created_at =
            unix_seconds()?;

        connection.execute(
            r#"
            INSERT INTO vault_meta (
                id,
                vault_version,
                vault_id,
                kdf_algorithm,
                kdf_salt,
                kdf_memory_kib,
                kdf_iterations,
                kdf_parallelism,
                kdf_output_bytes,
                created_at
            )
            VALUES (
                1,
                ?1,
                ?2,
                ?3,
                ?4,
                ?5,
                ?6,
                ?7,
                ?8,
                ?9
            )
            "#,
            params![
                crate::VAULT_VERSION,
                Uuid::new_v4().to_string(),
                KDF_ALGORITHM,
                metadata.kdf_salt.as_slice(),
                i64::from(metadata.kdf_memory_kib),
                i64::from(metadata.kdf_iterations),
                i64::from(metadata.kdf_parallelism),
                i64::from(KDF_OUTPUT_BYTES),
                created_at,
            ],
        )?;

        let key =
            derive_vault_key(
                password,
                &metadata.kdf_salt,
                &metadata,
            )?;

        let vault =
            Self {
                connection,
                metadata,
                key:
                    Some(key),
            };

        vault.insert_singleton_record(
            RecordType::KeyCheck,
            KEY_CHECK_PLAINTEXT,
        )?;

        Ok(vault)
    }

    pub(crate) fn open(
        path: &Path,
    ) -> Result<Self, WalletError> {
        if !path.is_file() {
            return Err(
                WalletError::VaultMissing,
            );
        }

        let connection =
            Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE,
            )?;

        configure_connection(
            &connection,
        )?;

        let schema_version:
            i64 =
            connection.query_row(
                "PRAGMA user_version",
                [],
                |row| row.get(0),
            )?;

        if schema_version
            != DATABASE_SCHEMA_VERSION
        {
            return Err(
                WalletError::InvalidVaultSchema,
            );
        }

        let metadata =
            load_metadata(
                &connection,
            )?;

        validate_kdf_metadata(
            &metadata,
        )?;

        Ok(
            Self {
                connection,
                metadata,
                key:
                    None,
            },
        )
    }

    pub(crate) fn is_unlocked(
        &self,
    ) -> bool {
        self.key.is_some()
    }

    pub(crate) fn unlock(
        &mut self,
        password: &str,
    ) -> Result<(), WalletError> {
        if self.key.is_some() {
            return Err(
                WalletError::WalletAlreadyUnlocked,
            );
        }

        let candidate =
            derive_vault_key(
                password,
                &self.metadata.kdf_salt,
                &self.metadata,
            )?;

        let check =
            match self
                .read_singleton_with_key(
                    RecordType::KeyCheck,
                    &candidate,
                )
            {
                Ok(value) =>
                    value,

                Err(
                    WalletError::RecordAuthenticationFailed,
                ) => {
                    return Err(
                        WalletError::VaultAuthenticationFailed,
                    );
                }

                Err(error) =>
                    return Err(error),
            };

        if check.as_slice()
            != KEY_CHECK_PLAINTEXT
        {
            return Err(
                WalletError::VaultAuthenticationFailed,
            );
        }

        self.key =
            Some(candidate);

        Ok(())
    }

    pub(crate) fn lock(
        &mut self,
    ) {
        // dropping VaultKey zeroizes the derived 32-byte key.
        self.key =
            None;
    }

    pub(crate) fn insert_record(
        &self,
        record_type: RecordType,
        plaintext: &[u8],
    ) -> Result<String, WalletError> {
        let key =
            self
                .key
                .as_ref()
                .ok_or(
                    WalletError::WalletLocked,
                )?;

        let record_id =
            Uuid::new_v4()
                .to_string();

        let encrypted =
            encrypt_record(
                key,
                record_type,
                &record_id,
                RECORD_VERSION,
                plaintext,
            )?;

        let now =
            unix_seconds()?;

        self.connection.execute(
            r#"
            INSERT INTO encrypted_records (
                record_id,
                record_type,
                record_version,
                nonce,
                ciphertext,
                created_at,
                updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            "#,
            params![
                record_id,
                record_type.as_str(),
                RECORD_VERSION,
                encrypted.nonce.as_slice(),
                encrypted.ciphertext,
                now,
            ],
        )?;

        Ok(
            record_id,
        )
    }

    pub(crate) fn insert_singleton_record(
        &self,
        record_type: RecordType,
        plaintext: &[u8],
    ) -> Result<String, WalletError> {
        let count:
            i64 =
            self.connection
                .query_row(
                    r#"
                    SELECT COUNT(*)
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
                    params![
                        record_type.as_str(),
                    ],
                    |row| row.get(0),
                )?;

        if count != 0 {
            return Err(
                WalletError::DuplicateSingletonRecord {
                    record_type:
                        record_type.as_str(),
                },
            );
        }

        self.insert_record(
            record_type,
            plaintext,
        )
    }

    pub(crate) fn read_singleton_record(
        &self,
        record_type: RecordType,
    ) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        let key =
            self
                .key
                .as_ref()
                .ok_or(
                    WalletError::WalletLocked,
                )?;

        self.read_singleton_with_key(
            record_type,
            key,
        )
    }

    fn read_singleton_with_key(
        &self,
        record_type: RecordType,
        key: &VaultKey,
    ) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        let count:
            i64 =
            self.connection
                .query_row(
                    r#"
                    SELECT COUNT(*)
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
                    params![
                        record_type.as_str(),
                    ],
                    |row| row.get(0),
                )?;

        if count == 0 {
            return Err(
                WalletError::MissingSingletonRecord {
                    record_type:
                        record_type.as_str(),
                },
            );
        }

        if count != 1 {
            return Err(
                WalletError::DuplicateSingletonRecord {
                    record_type:
                        record_type.as_str(),
                },
            );
        }

        let stored =
            self.connection
                .query_row(
                    r#"
                    SELECT
                        record_id,
                        record_type,
                        record_version,
                        nonce,
                        ciphertext
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
                    params![
                        record_type.as_str(),
                    ],
                    |row| {
                        Ok(
                            StoredEncryptedRecord {
                                record_id:
                                    row.get(0)?,

                                record_type:
                                    row.get(1)?,

                                record_version:
                                    row.get(2)?,

                                nonce:
                                    row.get(3)?,

                                ciphertext:
                                    row.get(4)?,
                            },
                        )
                    },
                )?;

        decrypt_stored_record(
            key,
            stored,
        )
        .map(
            |record| record.plaintext,
        )
    }

    /// returns every non-singleton encrypted record.
    ///
    /// querying all non-singletons instead of only known credential types means
    /// a tampered unknown record type cannot silently disappear from validation.
    pub(crate) fn application_records(
        &self,
    ) -> Result<Vec<DecryptedRecord>, WalletError> {
        let key =
            self
                .key
                .as_ref()
                .ok_or(
                    WalletError::WalletLocked,
                )?;

        let mut statement =
            self.connection.prepare(
                r#"
                SELECT
                    record_id,
                    record_type,
                    record_version,
                    nonce,
                    ciphertext
                FROM encrypted_records
                WHERE record_type NOT IN (?1, ?2)
                ORDER BY created_at, record_id
                "#,
            )?;

        let rows =
            statement.query_map(
                params![
                    RecordType::KeyCheck.as_str(),
                    RecordType::HolderLinkSecret.as_str(),
                ],
                |row| {
                    Ok(
                        StoredEncryptedRecord {
                            record_id:
                                row.get(0)?,

                            record_type:
                                row.get(1)?,

                            record_version:
                                row.get(2)?,

                            nonce:
                                row.get(3)?,

                            ciphertext:
                                row.get(4)?,
                        },
                    )
                },
            )?;

        let stored =
            rows.collect::<
                Result<Vec<_>, _>
            >()?;

        drop(statement);

        stored
            .into_iter()
            .map(
                |record| {
                    decrypt_stored_record(
                        key,
                        record,
                    )
                },
            )
            .collect()
    }

    pub(crate) fn remove_files(
        path: &Path,
    ) {
        for candidate in [
            path.to_path_buf(),
            path_with_suffix(
                path,
                "-wal",
            ),
            path_with_suffix(
                path,
                "-shm",
            ),
        ] {
            match fs::remove_file(
                candidate,
            ) {
                Ok(()) => {}

                Err(error)
                    if error.kind()
                        == std::io::ErrorKind::NotFound => {}

                Err(_) => {}
            }
        }
    }
}

fn decrypt_stored_record(
    key: &VaultKey,
    stored: StoredEncryptedRecord,
) -> Result<DecryptedRecord, WalletError> {
    let record_type =
        RecordType::from_db(
            &stored.record_type,
        )?;

    if stored.record_version
        != RECORD_VERSION
    {
        return Err(
            WalletError::UnsupportedRecordVersion {
                found:
                    stored.record_version,
            },
        );
    }

    let nonce:
        [u8; crate::record_crypto::RECORD_NONCE_BYTES] =
        stored
            .nonce
            .as_slice()
            .try_into()
            .map_err(
                |_| WalletError::RecordStructureInvalid,
            )?;

    let plaintext =
        decrypt_record(
            key,
            record_type,
            &stored.record_id,
            stored.record_version,
            &nonce,
            &stored.ciphertext,
        )?;

    Ok(
        DecryptedRecord {
            record_id:
                stored.record_id,

            record_type,

            plaintext,
        },
    )
}

fn load_metadata(
    connection: &Connection,
) -> Result<VaultMetadata, WalletError> {
    let count:
        i64 =
        connection.query_row(
            "SELECT COUNT(*) FROM vault_meta",
            [],
            |row| row.get(0),
        )?;

    if count != 1 {
        return Err(
            WalletError::InvalidVaultSchema,
        );
    }

    let (
        vault_version,
        vault_id,
        kdf_algorithm,
        salt,
        memory_kib,
        iterations,
        parallelism,
        output_bytes,
    ): (
        String,
        String,
        String,
        Vec<u8>,
        i64,
        i64,
        i64,
        i64,
    ) =
        connection.query_row(
            r#"
            SELECT
                vault_version,
                vault_id,
                kdf_algorithm,
                kdf_salt,
                kdf_memory_kib,
                kdf_iterations,
                kdf_parallelism,
                kdf_output_bytes
            FROM vault_meta
            WHERE id = 1
            "#,
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )?;

    if vault_version
        != crate::VAULT_VERSION
    {
        return Err(
            WalletError::UnsupportedVaultVersion {
                found:
                    vault_version,
            },
        );
    }

    if Uuid::parse_str(
        &vault_id,
    )
    .is_err()
    {
        return Err(
            WalletError::InvalidVaultSchema,
        );
    }

    if kdf_algorithm
        != KDF_ALGORITHM
        || output_bytes
            != i64::from(KDF_OUTPUT_BYTES)
    {
        return Err(
            WalletError::UnsupportedKdfProfile,
        );
    }

    let kdf_salt:
        [u8; KDF_SALT_BYTES] =
        salt
            .as_slice()
            .try_into()
            .map_err(
                |_| WalletError::InvalidVaultSchema,
            )?;

    let metadata =
        VaultMetadata {
            kdf_salt,

            kdf_memory_kib:
                u32::try_from(
                    memory_kib,
                )
                .map_err(
                    |_| WalletError::UnsupportedKdfProfile,
                )?,

            kdf_iterations:
                u32::try_from(
                    iterations,
                )
                .map_err(
                    |_| WalletError::UnsupportedKdfProfile,
                )?,

            kdf_parallelism:
                u32::try_from(
                    parallelism,
                )
                .map_err(
                    |_| WalletError::UnsupportedKdfProfile,
                )?,
        };

    validate_kdf_metadata(
        &metadata,
    )?;

    Ok(metadata)
}

fn configure_connection(
    connection: &Connection,
) -> Result<(), WalletError> {
    connection.busy_timeout(
        Duration::from_secs(
            5,
        ),
    )?;

    connection.pragma_update(
        None,
        "foreign_keys",
        "ON",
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
        "temp_store",
        "MEMORY",
    )?;

    connection.pragma_update(
        None,
        "trusted_schema",
        "OFF",
    )?;

    Ok(())
}

fn unix_seconds(
) -> Result<i64, WalletError> {
    let seconds =
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .map_err(
                |_| WalletError::InvalidVaultSchema,
            )?
            .as_secs();

    i64::try_from(
        seconds,
    )
    .map_err(
        |_| WalletError::InvalidVaultSchema,
    )
}

fn path_with_suffix(
    path: &Path,
    suffix: &str,
) -> PathBuf {
    let mut value:
        OsString =
        path.as_os_str()
            .to_os_string();

    value.push(
        suffix,
    );

    PathBuf::from(
        value,
    )
}
```

The SQLite connection deliberately stores only salts, KDF parameters, record metadata and ciphertext. Decryption is done in Rust memory, not inside SQLite. SQLite's bundled mode avoids depending on whatever SQLite your machine happens to have installed. 

---

# 12. Holder identity lifecycle

### `crates/wallet-core/src/wallet_identity.rs`

```rust
use crypto_adapter::HolderLinkSecret;

use zeroize::Zeroizing;

use crate::{
    RecordType,
    WalletError,
    WalletVault,
};

const HOLDER_LINK_SECRET_BYTES:
    usize =
    32;

pub(crate) fn initialize_holder_identity(
    vault: &WalletVault,
) -> Result<(), WalletError> {
    let secret =
        HolderLinkSecret::generate();

    let bytes =
        secret
            .export_for_encrypted_storage();

    vault.insert_singleton_record(
        RecordType::HolderLinkSecret,
        &*bytes,
    )?;

    Ok(())
}

pub(crate) fn load_holder_link_secret(
    vault: &WalletVault,
) -> Result<HolderLinkSecret, WalletError> {
    let plaintext =
        vault.read_singleton_record(
            RecordType::HolderLinkSecret,
        )?;

    if plaintext.len()
        != HOLDER_LINK_SECRET_BYTES
    {
        return Err(
            WalletError::InvalidHolderLinkSecret,
        );
    }

    let mut bytes =
        Zeroizing::new(
            [0_u8; HOLDER_LINK_SECRET_BYTES],
        );

    bytes.copy_from_slice(
        plaintext.as_slice(),
    );

    HolderLinkSecret::import_from_encrypted_storage(
        &*bytes,
    )
    .map_err(
        |_| WalletError::InvalidHolderLinkSecret,
    )
}
```

There is no "regenerate if missing" behavior.

Missing identity means corrupted/incomplete vault and returns an error.

---

# 13. Credential store

### `crates/wallet-core/src/credential_store.rs`

```rust
use credential_profiles::{
    education,
    employment_income,
};

use crypto_adapter::{
    BbsCredential,
};

use domain_model::{
    CredentialProfileId,
    CredentialProfileVersion,
    Did,
    IssuerDefinitionDigest,
};

use serde::{
    Deserialize,
    Serialize,
};

use serde_json::Value;

use zeroize::Zeroizing;

use crate::{
    CredentialSummary,
    DecryptedRecord,
    RecordType,
    StoredCredential,
    WalletError,
    WalletVault,
};

const STORED_CREDENTIAL_VERSION: &str =
    "PPDIDZKP-WALLET-CREDENTIAL-V1";

#[derive(
    Serialize,
    Deserialize,
)]
#[serde(
    deny_unknown_fields
)]
struct StoredCredentialPayloadV1 {
    version:
        String,

    issuer_did:
        Did,

    credential_profile:
        CredentialProfileId,

    credential_profile_version:
        CredentialProfileVersion,

    issuer_definition_digest:
        IssuerDefinitionDigest,

    credential:
        Value,
}

pub(crate) fn store_education_credential(
    vault: &WalletVault,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    store_credential(
        vault,
        RecordType::EducationCredential,
        education::PROFILE_ID,
        education::PROFILE_VERSION,
        issuer_did,
        definition_digest,
        credential,
    )
}

pub(crate) fn store_employment_credential(
    vault: &WalletVault,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    store_credential(
        vault,
        RecordType::EmploymentCredential,
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
        issuer_did,
        definition_digest,
        credential,
    )
}

fn store_credential(
    vault: &WalletVault,
    record_type: RecordType,
    profile_id: &'static str,
    profile_version: u32,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    validate_definition_digest(
        &definition_digest,
    )?;

    let credential =
        credential
            .to_json_value()
            .map_err(
                |_| WalletError::CryptoAdapterFailure,
            )?;

    let payload =
        StoredCredentialPayloadV1 {
            version:
                STORED_CREDENTIAL_VERSION
                    .to_owned(),

            issuer_did,

            credential_profile:
                CredentialProfileId::new(
                    profile_id,
                )
                .map_err(
                    |_| WalletError::RecordStructureInvalid,
                )?,

            credential_profile_version:
                CredentialProfileVersion::new(
                    profile_version,
                ),

            issuer_definition_digest:
                definition_digest,

            credential,
        };

    let plaintext =
        Zeroizing::new(
            serde_json::to_vec(
                &payload,
            )
            .map_err(
                |_| WalletError::RecordSerializationFailed,
            )?,
        );

    vault.insert_record(
        record_type,
        plaintext.as_slice(),
    )
}

pub(crate) fn credential_summaries(
    vault: &WalletVault,
) -> Result<Vec<CredentialSummary>, WalletError> {
    vault
        .application_records()?
        .into_iter()
        .map(
            |record| {
                let record_id =
                    record
                        .record_id
                        .clone();

                let payload =
                    parse_payload(
                        &record,
                    )?;

                Ok(
                    CredentialSummary {
                        record_id,

                        issuer_did:
                            payload
                                .issuer_did,

                        credential_profile:
                            payload
                                .credential_profile,

                        credential_profile_version:
                            payload
                                .credential_profile_version,

                        issuer_definition_digest:
                            payload
                                .issuer_definition_digest,
                    },
                )
            },
        )
        .collect()
}

pub(crate) fn load_credentials(
    vault: &WalletVault,
) -> Result<Vec<StoredCredential>, WalletError> {
    vault
        .application_records()?
        .into_iter()
        .map(
            |record| {
                let record_id =
                    record
                        .record_id
                        .clone();

                let payload =
                    parse_payload(
                        &record,
                    )?;

                let credential =
                    BbsCredential::from_json_value(
                        &payload
                            .credential,
                    )
                    .map_err(
                        |_| WalletError::CryptoAdapterFailure,
                    )?;

                Ok(
                    StoredCredential {
                        record_id,

                        issuer_did:
                            payload
                                .issuer_did,

                        credential_profile:
                            payload
                                .credential_profile,

                        credential_profile_version:
                            payload
                                .credential_profile_version,

                        issuer_definition_digest:
                            payload
                                .issuer_definition_digest,

                        credential,
                    },
                )
            },
        )
        .collect()
}

fn parse_payload(
    record: &DecryptedRecord,
) -> Result<StoredCredentialPayloadV1, WalletError> {
    let payload =
        serde_json::from_slice::<
            StoredCredentialPayloadV1,
        >(
            record
                .plaintext
                .as_slice(),
        )
        .map_err(
            |_| WalletError::RecordSerializationFailed,
        )?;

    if payload.version
        != STORED_CREDENTIAL_VERSION
    {
        return Err(
            WalletError::UnsupportedCredentialPayloadVersion {
                found:
                    payload.version,
            },
        );
    }

    match record.record_type {
        RecordType::EducationCredential => {
            if payload
                .credential_profile
                .as_str()
                != education::PROFILE_ID
                || payload
                    .credential_profile_version
                    .get()
                    != education::PROFILE_VERSION
            {
                return Err(
                    WalletError::CredentialProfileMismatch,
                );
            }
        }

        RecordType::EmploymentCredential => {
            if payload
                .credential_profile
                .as_str()
                != employment_income::PROFILE_ID
                || payload
                    .credential_profile_version
                    .get()
                    != employment_income::PROFILE_VERSION
            {
                return Err(
                    WalletError::CredentialProfileMismatch,
                );
            }
        }

        _ => {
            return Err(
                WalletError::CredentialProfileMismatch,
            );
        }
    }

    validate_definition_digest(
        &payload
            .issuer_definition_digest,
    )?;

    Ok(payload)
}

fn validate_definition_digest(
    digest: &IssuerDefinitionDigest,
) -> Result<(), WalletError> {
    protocol::decode_issuer_definition_digest(
        digest,
        "wallet.issuer_definition_digest",
    )
    .map(
        |_| (),
    )
    .map_err(
        |_| WalletError::InvalidIssuerDefinitionDigest,
    )
}
```

Notice what is **not** plaintext in the SQL row:

```text
issuer DID
definition digest
credential profile/version
raw BBS credential
degree
field of study
income
validity dates
revocation ID
holder link secret
```

The only visible credential metadata at SQLite level is the broad `record_type`, which we require for record selection.

---

# 14. Public wallet-core API

### `crates/wallet-core/src/lib.rs`

```rust
//! encrypted rust wallet core
//!
//! sqlite is only the storage container. sensitive records are encrypted before
//! they cross the sqlite boundary and are decrypted only while the vault is
//! unlocked.

#![forbid(unsafe_code)]

mod credential_store;
mod errors;
mod kdf;
mod model;
mod record_crypto;
mod vault;
mod wallet_identity;

use std::path::Path;

use crypto_adapter::{
    BbsCredential,
    HolderLinkSecret,
};

use domain_model::{
    Did,
    IssuerDefinitionDigest,
};

pub use errors::WalletError;

pub use model::{
    CredentialSummary,
    DEFAULT_IDLE_AUTO_LOCK_SECONDS,
    StoredCredential,
    VAULT_VERSION,
};

pub(crate) use kdf::{
    KDF_ALGORITHM,
    KDF_ITERATIONS,
    KDF_MEMORY_KIB,
    KDF_OUTPUT_BYTES,
    KDF_PARALLELISM,
    KDF_SALT_BYTES,
    VaultKey,
    derive_vault_key,
    generate_salt,
    validate_kdf_metadata,
};

pub(crate) use model::{
    DATABASE_SCHEMA_VERSION,
    RECORD_AAD_PREFIX,
    RECORD_VERSION,
    RecordType,
    VaultMetadata,
};

pub(crate) use record_crypto::{
    decrypt_record,
    encrypt_record,
};

pub(crate) use vault::{
    DecryptedRecord,
    WalletVault,
};

pub struct WalletCore {
    vault:
        WalletVault,
}

impl WalletCore {
    /// creates a new vault and its one permanent holder-binding identity.
    ///
    /// the returned vault is unlocked because the user has just supplied the
    /// password during creation. reopening the database later always starts
    /// locked.
    pub fn create(
        path: impl AsRef<Path>,
        password: &str,
    ) -> Result<Self, WalletError> {
        let path =
            path
                .as_ref()
                .to_path_buf();

        let vault =
            WalletVault::create(
                &path,
                password,
            )?;

        if let Err(error) =
            wallet_identity::initialize_holder_identity(
                &vault,
            )
        {
            drop(vault);

            WalletVault::remove_files(
                &path,
            );

            return Err(error);
        }

        Ok(
            Self {
                vault,
            },
        )
    }

    /// opens an existing vault in the locked state.
    pub fn open(
        path: impl AsRef<Path>,
    ) -> Result<Self, WalletError> {
        Ok(
            Self {
                vault:
                    WalletVault::open(
                        path.as_ref(),
                    )?,
            },
        )
    }

    pub fn unlock(
        &mut self,
        password: &str,
    ) -> Result<(), WalletError> {
        self.vault.unlock(
            password,
        )
    }

    pub fn lock(
        &mut self,
    ) {
        self.vault.lock();
    }

    pub fn is_unlocked(
        &self,
    ) -> bool {
        self.vault
            .is_unlocked()
    }

    /// this remains a rust-only secret-bearing API. milestone-6 tauri commands
    /// must never return this value to javascript.
    pub fn holder_link_secret(
        &self,
    ) -> Result<HolderLinkSecret, WalletError> {
        wallet_identity::load_holder_link_secret(
            &self.vault,
        )
    }

    pub fn store_education_credential(
        &self,
        issuer_did: Did,
        definition_digest: IssuerDefinitionDigest,
        credential: BbsCredential,
    ) -> Result<String, WalletError> {
        credential_store::store_education_credential(
            &self.vault,
            issuer_did,
            definition_digest,
            credential,
        )
    }

    pub fn store_employment_credential(
        &self,
        issuer_did: Did,
        definition_digest: IssuerDefinitionDigest,
        credential: BbsCredential,
    ) -> Result<String, WalletError> {
        credential_store::store_employment_credential(
            &self.vault,
            issuer_did,
            definition_digest,
            credential,
        )
    }

    /// safe metadata boundary intended for the future frontend.
    pub fn list_credential_summaries(
        &self,
    ) -> Result<Vec<CredentialSummary>, WalletError> {
        credential_store::credential_summaries(
            &self.vault,
        )
    }

    /// rust-only path used later by local proof generation.
    pub fn load_credentials(
        &self,
    ) -> Result<Vec<StoredCredential>, WalletError> {
        credential_store::load_credentials(
            &self.vault,
        )
    }
}
```

This already establishes the future UI boundary from the architecture: JavaScript will eventually call `list_credential_summaries`, not "read arbitrary record". The frozen handbook explicitly forbids a generic `read_vault_record` Tauri command. 

---

# 15. Milestone-4 acceptance tests

Create:

### `crates/wallet-core/tests/vault_acceptance.rs`

```rust
use std::{
    fs,
    path::{
        Path,
        PathBuf,
    },
};

use credential_profiles::{
    education::EducationCredentialData,
    employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    BbsCredential,
    HolderLinkSecret,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

use domain_model::{
    Did,
    IssuerDefinitionDigest,
};

use rusqlite::{
    Connection,
    params,
};

use uuid::Uuid;

use wallet_core::{
    WalletCore,
    WalletError,
};

const PASSWORD:
    &str =
    "correct horse battery staple";

const DEGREE_MARKER:
    &str =
    "PRIVATE-DEGREE-MARKER-51C3A7F4";

const FIELD_MARKER:
    &str =
    "PRIVATE-FIELD-MARKER-A2D7E930";

struct TestVault {
    directory:
        PathBuf,

    database:
        PathBuf,
}

impl TestVault {
    fn new(
        label: &str,
    ) -> Self {
        let directory =
            std::env::temp_dir()
                .join(
                    format!(
                        "ppdidzkp-{label}-{}",
                        Uuid::new_v4(),
                    ),
                );

        fs::create_dir_all(
            &directory,
        )
        .unwrap();

        let database =
            directory.join(
                "wallet.db",
            );

        Self {
            directory,
            database,
        }
    }
}

impl Drop
    for TestVault
{
    fn drop(
        &mut self,
    ) {
        let _ =
            fs::remove_dir_all(
                &self.directory,
            );
    }
}

#[test]
fn vault_rejects_wrong_password_persists_identity_and_credentials_and_leaks_no_plaintext(
) {
    let test =
        TestVault::new(
            "restart",
        );

    let wallet =
        WalletCore::create(
            &test.database,
            PASSWORD,
        )
        .unwrap();

    assert!(
        wallet.is_unlocked(),
    );

    let holder_secret =
        wallet
            .holder_link_secret()
            .unwrap();

    let secret_before =
        holder_secret
            .export_for_encrypted_storage();

    let (
        education,
        employment,
    ) =
        issue_pair(
            &holder_secret,
        );

    wallet
        .store_education_credential(
            Did::new(
                "did:web:university.example",
            )
            .unwrap(),

            digest(
                0x11,
            ),

            education,
        )
        .unwrap();

    wallet
        .store_employment_credential(
            Did::new(
                "did:web:employer.example",
            )
            .unwrap(),

            digest(
                0x22,
            ),

            employment,
        )
        .unwrap();

    let summaries =
        wallet
            .list_credential_summaries()
            .unwrap();

    assert_eq!(
        summaries.len(),
        2,
    );

    drop(wallet);

    let disk_bytes =
        read_sqlite_artifacts(
            &test.database,
        );

    assert!(
        !contains_subslice(
            &disk_bytes,
            DEGREE_MARKER.as_bytes(),
        ),
        "degree plaintext found in sqlite artifacts"
    );

    assert!(
        !contains_subslice(
            &disk_bytes,
            FIELD_MARKER.as_bytes(),
        ),
        "field plaintext found in sqlite artifacts"
    );

    assert!(
        !contains_subslice(
            &disk_bytes,
            b"did:web:university.example",
        ),
        "encrypted credential metadata leaked into sqlite plaintext"
    );

    assert!(
        !contains_subslice(
            &disk_bytes,
            &*secret_before,
        ),
        "holder link secret appeared in sqlite artifacts"
    );

    let mut reopened =
        WalletCore::open(
            &test.database,
        )
        .unwrap();

    assert!(
        !reopened.is_unlocked(),
    );

    assert!(
        matches!(
            reopened.unlock(
                "wrong password",
            ),
            Err(
                WalletError::VaultAuthenticationFailed,
            )
        )
    );

    assert!(
        !reopened.is_unlocked(),
    );

    reopened
        .unlock(
            PASSWORD,
        )
        .unwrap();

    let secret_after =
        reopened
            .holder_link_secret()
            .unwrap()
            .export_for_encrypted_storage();

    assert_eq!(
        &*secret_before,
        &*secret_after,
    );

    let credentials =
        reopened
            .load_credentials()
            .unwrap();

    assert_eq!(
        credentials.len(),
        2,
    );
}

#[test]
fn tampered_credential_ciphertext_is_rejected_after_unlock(
) {
    let test =
        TestVault::new(
            "tamper",
        );

    let wallet =
        WalletCore::create(
            &test.database,
            PASSWORD,
        )
        .unwrap();

    let holder_secret =
        wallet
            .holder_link_secret()
            .unwrap();

    let (
        education,
        _employment,
    ) =
        issue_pair(
            &holder_secret,
        );

    let record_id =
        wallet
            .store_education_credential(
                Did::new(
                    "did:web:university.example",
                )
                .unwrap(),

                digest(
                    0x11,
                ),

                education,
            )
            .unwrap();

    drop(wallet);

    let connection =
        Connection::open(
            &test.database,
        )
        .unwrap();

    let mut ciphertext:
        Vec<u8> =
        connection
            .query_row(
                r#"
                SELECT ciphertext
                FROM encrypted_records
                WHERE record_id = ?1
                "#,
                params![
                    record_id,
                ],
                |row| row.get(0),
            )
            .unwrap();

    assert!(
        !ciphertext.is_empty(),
    );

    ciphertext[0] ^=
        0x80;

    connection
        .execute(
            r#"
            UPDATE encrypted_records
            SET ciphertext = ?1
            WHERE record_id = ?2
            "#,
            params![
                ciphertext,
                record_id,
            ],
        )
        .unwrap();

    drop(connection);

    let mut reopened =
        WalletCore::open(
            &test.database,
        )
        .unwrap();

    reopened
        .unlock(
            PASSWORD,
        )
        .unwrap();

    assert!(
        matches!(
            reopened.list_credential_summaries(),
            Err(
                WalletError::RecordAuthenticationFailed,
            )
        )
    );
}

#[test]
fn locked_vault_does_not_release_holder_or_credential_data(
) {
    let test =
        TestVault::new(
            "locked",
        );

    let wallet =
        WalletCore::create(
            &test.database,
            PASSWORD,
        )
        .unwrap();

    drop(wallet);

    let locked =
        WalletCore::open(
            &test.database,
        )
        .unwrap();

    assert!(
        matches!(
            locked.holder_link_secret(),
            Err(
                WalletError::WalletLocked,
            )
        )
    );

    assert!(
        matches!(
            locked.list_credential_summaries(),
            Err(
                WalletError::WalletLocked,
            )
        )
    );
}

fn issue_pair(
    holder_secret:
        &HolderLinkSecret,
) -> (
    BbsCredential,
    BbsCredential,
) {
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

    let education_request =
        prepare_education_blind_request(
            &education_public,
            holder_secret,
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
            "edu-wallet-00001",
            &EducationCredentialData {
                isced_level:
                    6,

                degree_name:
                    DEGREE_MARKER
                        .to_owned(),

                field_of_study:
                    FIELD_MARKER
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
            holder_secret,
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
            "emp-wallet-00001",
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

    (
        education,
        employment,
    )
}

fn digest(
    byte: u8,
) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(
        protocol::encode_issuer_definition_digest(
            &[byte; 32],
        ),
    )
    .unwrap()
}

fn contains_subslice(
    haystack: &[u8],
    needle: &[u8],
) -> bool {
    if needle.is_empty() {
        return true;
    }

    haystack
        .windows(
            needle.len(),
        )
        .any(
            |window| window == needle,
        )
}

fn read_sqlite_artifacts(
    database: &Path,
) -> Vec<u8> {
    let mut output =
        Vec::new();

    for path in [
        database.to_path_buf(),
        path_with_suffix(
            database,
            "-wal",
        ),
        path_with_suffix(
            database,
            "-shm",
        ),
    ] {
        if let Ok(
            bytes,
        ) =
            fs::read(
                path,
            )
        {
            output.extend_from_slice(
                &bytes,
            );
        }
    }

    output
}

fn path_with_suffix(
    path: &Path,
    suffix: &str,
) -> PathBuf {
    let mut value =
        path.as_os_str()
            .to_os_string();

    value.push(
        suffix,
    );

    PathBuf::from(
        value,
    )
}
```

These tests aren't superficial unit tests. Together they prove all four frozen Milestone-4 acceptance requirements: wrong password rejection, authenticated tamper rejection, restart persistence, and absence of actual credential/holder-secret plaintext in the SQLite database/WAL artifacts. 

---

# 16. One important design detail about KDF metadata

Notice that `load_metadata()` does **not** blindly accept whatever Argon2 cost is present in SQLite.

It requires:

```text
memory      = 65536 KiB
iterations  = 3
parallelism = 4
output      = 32 bytes
algorithm   = ARGON2ID-V1
```

before running Argon2.

That's intentional. Otherwise a modified local database could set something like:

```text
memory = 4 TB
```

and turn vault unlock into a resource-exhaustion attack.

If we intentionally change KDF parameters later, the architecture says that is an ADR-worthy change. 

---

# 17. Format and test in this order

First update the lockfile through a normal build/test, not `cargo update`.

```bash
cargo test \
  -p wallet-core
```

Then:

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

Then focused crypto regression:

```bash
cargo test \
  -p crypto-adapter \
  --locked
```

Issuer regression:

```bash
cargo test \
  -p issuer-service \
  --locked
```

Wallet acceptance:

```bash
cargo test \
  -p wallet-core \
  --locked \
  -- \
  --nocapture
```

The Argon2 tests are intentionally slower than ordinary unit tests because they actually execute the frozen 64 MiB / t=3 profile.

Then full Clippy:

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

---

# 18. Re-check backend isolation

```bash
rg \
  'use credx|credx::|use blsful|blsful::' \
  crates \
  apps \
  tools \
  --glob '*.rs'
```

Production backend imports must still occur only under:

```text
crates/crypto-adapter/
```

The frozen dependency graph explicitly requires `wallet-core -> crypto-adapter`, never `wallet-core -> credx`. 

Also:

```bash
rg \
  '^credx\s*=|^blsful\s*=' \
  crates \
  --glob 'Cargo.toml'
```

Expected direct crate dependency:

```text
crates/crypto-adapter/Cargo.toml
```

only.

---

# 19. Inspect the resulting SQLite database manually

The automated test is stronger, but after you eventually create a real development vault you can also inspect it.

The SQL rows should look conceptually like:

```text
record_id
record_type
record_version
nonce
ciphertext
```

not:

```text
B.Tech
Computer Engineering
1200000
holder_link_secret scalar
raw CredentialBundle JSON
```

Even SQLite WAL pages contain only the same encrypted record bytes because plaintext credentials never cross the SQLite API boundary.

---

# 20. Milestone 4 acceptance gate

Before pushing, verify this one checklist:

- [ ] the Milestone-3 public-config consistency patch is applied; [ ] `dev-state/` and `dev-secrets/` are ignored; [ ] `wallet-core` imports no backend crypto crate directly; [ ] vault creation generates exactly one 16-byte salt; [ ] Argon2id is exactly 64 MiB / t=3 / p=4 / 32-byte output; [ ] KDF metadata is validated before allocating Argon2 memory; [ ] one encrypted key-check record is created; [ ] wallet opens locked after restart; [ ] wrong password does not set the in-memory key; [ ] `lock()` drops/zeroizes the vault key; [ ] holder-link secret is generated once during vault creation; [ ] missing holder-link secret does not silently regenerate; [ ] credential records use random UUIDs; [ ] every encryption uses a fresh 24-byte nonce; [ ] record type + ID + version are AEAD-bound; [ ] education credential is encrypted; [ ] employment credential is encrypted; [ ] definition digest and issuer DID stay inside encrypted credential payloads; [ ] bit-flipped ciphertext fails; [ ] exact holder-link secret survives restart; [ ] both credentials survive restart; [ ] no degree marker appears in DB/WAL/SHM; [ ] no raw holder-secret bytes appear in DB/WAL/SHM; [ ] `cargo fmt --check` passes; [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes; [ ] `cargo test --workspace --locked` passes.

The frozen architecture requires exactly these wallet properties rather than SQLCipher or database-wide encryption: SQLite is the container, while the sensitive records themselves are authenticated-encrypted before insertion. 


## What we are deliberately **not** building in Milestone 4

No Tauri frontend yet. No consent screen. No verifier request handling. No DID fetching/cache API. No proof generation from the wallet. No generic frontend record reader. No revocation handling. No wallet recovery/password-change system yet.

Milestone 4 has one job: make the holder's long-lived secret and both credentials survive restart **without ever existing as plaintext in SQLite**, and make the vault fail closed on a wrong password or modified encrypted record.

Once you push this, I'll inspect the actual resulting `main` again—including the generated schema, KDF implementation, SQLite record paths, tests, dependency leakage and any compiler-driven changes you had to make—before we start Milestone 5's verifier/request/replay core.