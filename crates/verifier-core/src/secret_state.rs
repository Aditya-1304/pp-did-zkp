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

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::VerifierCoreError;

const SECRET_VERSION: &str = "PPDIDZKP-VERIFIER-SECRET-V1";
const MASTER_SECRET_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;

pub(crate) struct VerifierMasterSecret(Zeroizing<[u8; MASTER_SECRET_BYTES]>);

impl VerifierMasterSecret {
    pub(crate) fn generate() -> Self {
        let mut bytes = [0_u8; MASTER_SECRET_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn load(path: &Path) -> Result<Self, VerifierCoreError> {
        let text = fs::read_to_string(path).map_err(|_| VerifierCoreError::StateMissing)?;
        let bytes = protocol::decode_base64url_exact::<MASTER_SECRET_BYTES>(
            "verifier_master_secret",
            text.trim(),
        )
        .map_err(|_| VerifierCoreError::StateMalformed)?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub(crate) fn write_new(&self, path: &Path) -> Result<(), VerifierCoreError> {
        if path.exists() {
            return Err(VerifierCoreError::MasterSecretAlreadyExists);
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        options.mode(0o600);

        let mut file = options.open(path)?;
        file.write_all(protocol::encode_base64url_no_pad(&*self.0).as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    fn as_bytes(&self) -> &[u8; MASTER_SECRET_BYTES] {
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

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    master: &VerifierMasterSecret,
    metadata: &VerifierSecretMetadata<'_>,
    plaintext: &[u8],
) -> Result<EncryptedVerifierSecretV1, VerifierCoreError> {
    let cipher = XChaCha20Poly1305::new_from_slice(master.as_bytes())
        .map_err(|_| VerifierCoreError::StateAuthenticationFailed)?;
    let mut nonce = [0_u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    let aad = aad(metadata);

    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VerifierCoreError::StateAuthenticationFailed)?;

    Ok(EncryptedVerifierSecretV1 {
        version: SECRET_VERSION.to_owned(),
        service_id: metadata.service_id.to_owned(),
        object_type: metadata.object_type.to_owned(),
        key_id: metadata.key_id.to_owned(),
        nonce: protocol::encode_base64url_no_pad(&nonce),
        ciphertext: protocol::encode_base64url_no_pad(&ciphertext),
    })
}

pub(crate) fn decrypt_secret(
    master: &VerifierMasterSecret,
    metadata: &VerifierSecretMetadata<'_>,
    envelope: &EncryptedVerifierSecretV1,
) -> Result<Vec<u8>, VerifierCoreError> {
    if envelope.version != SECRET_VERSION
        || envelope.service_id != metadata.service_id
        || envelope.object_type != metadata.object_type
        || envelope.key_id != metadata.key_id
    {
        return Err(VerifierCoreError::StateAuthenticationFailed);
    }

    let nonce =
        protocol::decode_base64url_exact::<NONCE_BYTES>("verifier_secret.nonce", &envelope.nonce)
            .map_err(|_| VerifierCoreError::StateMalformed)?;
    let ciphertext =
        protocol::decode_base64url_no_pad("verifier_secret.ciphertext", &envelope.ciphertext)
            .map_err(|_| VerifierCoreError::StateMalformed)?;
    let cipher = XChaCha20Poly1305::new_from_slice(master.as_bytes())
        .map_err(|_| VerifierCoreError::StateAuthenticationFailed)?;
    let aad = aad(metadata);

    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VerifierCoreError::StateAuthenticationFailed)
}

pub(crate) fn write_encrypted(
    path: &Path,
    envelope: &EncryptedVerifierSecretV1,
) -> Result<(), VerifierCoreError> {
    let bytes =
        serde_json::to_vec_pretty(envelope).map_err(|_| VerifierCoreError::StateMalformed)?;
    atomic_write(path, &bytes)
}

pub(crate) fn read_encrypted(path: &Path) -> Result<EncryptedVerifierSecretV1, VerifierCoreError> {
    let bytes = fs::read(path).map_err(|_| VerifierCoreError::StateMissing)?;
    serde_json::from_slice(&bytes).map_err(|_| VerifierCoreError::StateMalformed)
}

fn aad(metadata: &VerifierSecretMetadata<'_>) -> Vec<u8> {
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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), VerifierCoreError> {
    let mut random = [0_u8; 8];
    OsRng.fill_bytes(&mut random);
    let temporary = path.with_extension(format!(
        "tmp-{}",
        protocol::encode_base64url_no_pad(&random)
    ));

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
