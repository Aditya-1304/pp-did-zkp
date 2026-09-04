//! authenticated encryption for long-lived issuer service secrets
//!
//! master secrets are stored separately from encrypted application state.
//! every encrypted object receives a fresh xchacha20-poly1305 nonce and binds
//! immutable object metadata as aad.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

use protocol::{decode_base64url_exact, encode_base64url_no_pad};

use rand_core::{OsRng, RngCore};

use serde::{Deserialize, Serialize};

use zeroize::Zeroizing;

use crate::{IssuerServiceError, IssuerServiceRole};

pub const SECRET_ENVELOPE_VERSION: &str = "PPDIDZKP-SERVICE-SECRET-V1";

pub const MASTER_SECRET_BYTES: usize = 32;

pub const XCHACHA_NONCE_BYTES: usize = 24;

pub struct MasterSecret(Zeroizing<[u8; MASTER_SECRET_BYTES]>);

impl MasterSecret {
    pub fn generate() -> Self {
        let mut bytes = [0_u8; MASTER_SECRET_BYTES];

        OsRng.fill_bytes(&mut bytes);

        Self(Zeroizing::new(bytes))
    }

    pub fn load(path: &Path) -> Result<Self, IssuerServiceError> {
        let text = fs::read_to_string(path).map_err(|_| IssuerServiceError::StateMissing)?;

        let bytes =
            decode_base64url_exact::<MASTER_SECRET_BYTES>("service_master_secret", text.trim())
                .map_err(|_| IssuerServiceError::StateMalformed)?;

        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn write_new(&self, path: &Path) -> Result<(), IssuerServiceError> {
        if path.exists() {
            return Err(IssuerServiceError::MasterSecretAlreadyExists);
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut options = OpenOptions::new();

        options.write(true).create_new(true);

        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options.open(path)?;

        file.write_all(encode_base64url_no_pad(self.as_bytes()).as_bytes())?;

        file.write_all(b"\n")?;

        file.sync_all()?;

        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_SECRET_BYTES] {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct SecretObjectMetadata {
    pub role: IssuerServiceRole,

    pub service_id: String,

    pub object_type: String,

    pub key_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSecretEnvelopeV1 {
    pub version: String,

    pub service_role: IssuerServiceRole,

    pub service_id: String,

    pub object_type: String,

    pub key_id: String,

    pub nonce: String,

    pub ciphertext: String,
}

pub fn encrypt_secret(
    master: &MasterSecret,
    metadata: &SecretObjectMetadata,
    plaintext: &[u8],
) -> Result<EncryptedSecretEnvelopeV1, IssuerServiceError> {
    let cipher = XChaCha20Poly1305::new_from_slice(master.as_bytes())
        .map_err(|_| IssuerServiceError::StateAuthenticationFailed)?;

    let mut nonce_bytes = [0_u8; XCHACHA_NONCE_BYTES];

    OsRng.fill_bytes(&mut nonce_bytes);

    let nonce = XNonce::from(nonce_bytes);

    let aad = aad_bytes(metadata);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,

                aad: &aad,
            },
        )
        .map_err(|_| IssuerServiceError::StateAuthenticationFailed)?;

    Ok(EncryptedSecretEnvelopeV1 {
        version: SECRET_ENVELOPE_VERSION.to_owned(),

        service_role: metadata.role,

        service_id: metadata.service_id.clone(),

        object_type: metadata.object_type.clone(),

        key_id: metadata.key_id.clone(),

        nonce: encode_base64url_no_pad(&nonce_bytes),

        ciphertext: encode_base64url_no_pad(&ciphertext),
    })
}

pub fn decrypt_secret(
    master: &MasterSecret,
    metadata: &SecretObjectMetadata,
    envelope: &EncryptedSecretEnvelopeV1,
) -> Result<Vec<u8>, IssuerServiceError> {
    if envelope.version != SECRET_ENVELOPE_VERSION
        || envelope.service_role != metadata.role
        || envelope.service_id != metadata.service_id
        || envelope.object_type != metadata.object_type
        || envelope.key_id != metadata.key_id
    {
        return Err(IssuerServiceError::StateAuthenticationFailed);
    }

    let nonce_bytes =
        decode_base64url_exact::<XCHACHA_NONCE_BYTES>("encrypted_state.nonce", &envelope.nonce)
            .map_err(|_| IssuerServiceError::StateMalformed)?;

    let ciphertext = decode_variable_base64url(&envelope.ciphertext)?;

    let cipher = XChaCha20Poly1305::new_from_slice(master.as_bytes())
        .map_err(|_| IssuerServiceError::StateAuthenticationFailed)?;

    let nonce = XNonce::from(nonce_bytes);

    let aad = aad_bytes(metadata);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,

                aad: &aad,
            },
        )
        .map_err(|_| IssuerServiceError::StateAuthenticationFailed)
}

pub fn read_encrypted_secret(path: &Path) -> Result<EncryptedSecretEnvelopeV1, IssuerServiceError> {
    let bytes = fs::read(path).map_err(|_| IssuerServiceError::StateMissing)?;

    serde_json::from_slice(&bytes).map_err(|_| IssuerServiceError::StateMalformed)
}

pub fn write_encrypted_secret_atomic(
    path: &Path,
    envelope: &EncryptedSecretEnvelopeV1,
) -> Result<(), IssuerServiceError> {
    let bytes =
        serde_json::to_vec_pretty(envelope).map_err(|_| IssuerServiceError::StateMalformed)?;

    atomic_write(path, &bytes)
}

fn aad_bytes(metadata: &SecretObjectMetadata) -> Vec<u8> {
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

fn decode_variable_base64url(value: &str) -> Result<Vec<u8>, IssuerServiceError> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| IssuerServiceError::StateMalformed)?;

    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(IssuerServiceError::StateMalformed);
    }

    Ok(decoded)
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), IssuerServiceError> {
    let mut random = [0_u8; 8];

    OsRng.fill_bytes(&mut random);

    let temporary = path.with_extension(format!("tmp-{}", encode_base64url_no_pad(&random,)));

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;

        file.write_all(bytes)?;

        file.sync_all()?;
    }

    fs::rename(&temporary, path)?;

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let master = MasterSecret::generate();

        let metadata = SecretObjectMetadata {
            role: IssuerServiceRole::University,

            service_id: "university-issuer".to_owned(),

            object_type: "issuer-state".to_owned(),

            key_id: "issuer-1".to_owned(),
        };

        let mut envelope = encrypt_secret(&master, &metadata, b"secret issuer state").unwrap();

        envelope.ciphertext.push('A');

        assert!(decrypt_secret(&master, &metadata, &envelope,).is_err());
    }
}
