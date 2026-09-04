use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

use rand_core::{OsRng, RngCore};

use zeroize::Zeroizing;

use crate::{RECORD_AAD_PREFIX, RecordType, VaultKey, WalletError};

pub(crate) const RECORD_NONCE_BYTES: usize = 24;

pub(crate) struct EncryptedRecordData {
    pub nonce: [u8; RECORD_NONCE_BYTES],

    pub ciphertext: Vec<u8>,
}

pub(crate) fn encrypt_record(
    key: &VaultKey,
    record_type: RecordType,
    record_id: &str,
    record_version: i64,
    plaintext: &[u8],
) -> Result<EncryptedRecordData, WalletError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| WalletError::RecordEncryptionFailed)?;

    let mut nonce = [0_u8; RECORD_NONCE_BYTES];

    OsRng.fill_bytes(&mut nonce);

    let aad = record_aad(record_type, record_id, record_version);

    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WalletError::RecordEncryptionFailed)?;

    Ok(EncryptedRecordData { nonce, ciphertext })
}

pub(crate) fn decrypt_record(
    key: &VaultKey,
    record_type: RecordType,
    record_id: &str,
    record_version: i64,
    nonce: &[u8; RECORD_NONCE_BYTES],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| WalletError::RecordAuthenticationFailed)?;

    let aad = record_aad(record_type, record_id, record_version);

    let plaintext = cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| WalletError::RecordAuthenticationFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn record_aad(record_type: RecordType, record_id: &str, record_version: i64) -> Vec<u8> {
    format!(
        "{RECORD_AAD_PREFIX}\0{}\0{record_id}\0{record_version}",
        record_type.as_str(),
    )
    .into_bytes()
}
