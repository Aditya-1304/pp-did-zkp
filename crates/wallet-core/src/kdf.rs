use argon2::{Algorithm, Argon2, Params, Version};

use rand_core::{OsRng, RngCore};

use zeroize::Zeroizing;

use crate::{VaultMetadata, WalletError};

pub(crate) const KDF_ALGORITHM: &str = "ARGON2ID-V1";

pub(crate) const KDF_SALT_BYTES: usize = 16;

pub(crate) const VAULT_KEY_BYTES: usize = 32;

/// RFC 9106 second recommended profile retained by
/// the frozen project design.
pub(crate) const KDF_MEMORY_KIB: u32 = 65_536;

pub(crate) const KDF_ITERATIONS: u32 = 3;

pub(crate) const KDF_PARALLELISM: u32 = 4;

pub(crate) const KDF_OUTPUT_BYTES: u32 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletKdfParameters {
    pub algorithm: &'static str,

    pub salt_bytes: usize,

    pub memory_kib: u32,

    pub iterations: u32,

    pub parallelism: u32,

    pub output_bytes: u32,
}

pub fn wallet_kdf_parameters() -> WalletKdfParameters {
    WalletKdfParameters {
        algorithm: KDF_ALGORITHM,

        salt_bytes: KDF_SALT_BYTES,

        memory_kib: KDF_MEMORY_KIB,

        iterations: KDF_ITERATIONS,

        parallelism: KDF_PARALLELISM,

        output_bytes: KDF_OUTPUT_BYTES,
    }
}

pub(crate) struct VaultKey(Zeroizing<[u8; VAULT_KEY_BYTES]>);

impl VaultKey {
    pub(crate) fn as_bytes(&self) -> &[u8; VAULT_KEY_BYTES] {
        &self.0
    }
}

pub(crate) fn generate_salt() -> [u8; KDF_SALT_BYTES] {
    let mut salt = [0_u8; KDF_SALT_BYTES];

    OsRng.fill_bytes(&mut salt);

    salt
}

pub(crate) fn validate_kdf_metadata(metadata: &VaultMetadata) -> Result<(), WalletError> {
    if metadata.kdf_memory_kib != KDF_MEMORY_KIB
        || metadata.kdf_iterations != KDF_ITERATIONS
        || metadata.kdf_parallelism != KDF_PARALLELISM
    {
        return Err(WalletError::UnsupportedKdfProfile);
    }

    Ok(())
}

pub(crate) fn derive_vault_key(
    password: &str,
    salt: &[u8; KDF_SALT_BYTES],
    metadata: &VaultMetadata,
) -> Result<VaultKey, WalletError> {
    if password.is_empty() {
        return Err(WalletError::EmptyPassword);
    }

    validate_kdf_metadata(metadata)?;

    let params = Params::new(
        metadata.kdf_memory_kib,
        metadata.kdf_iterations,
        metadata.kdf_parallelism,
        Some(VAULT_KEY_BYTES),
    )
    .map_err(|_| WalletError::KeyDerivationFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0_u8; VAULT_KEY_BYTES]);

    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| WalletError::KeyDerivationFailed)?;

    Ok(VaultKey(key))
}
