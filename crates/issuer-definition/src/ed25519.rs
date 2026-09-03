//! narrow ed25519 service identity wrapper
//!
//! persistence is intentionally absent here. milestone 3 will encrypt the
//! exported secret bytes under each service's independent master secret.

use std::fmt;

use did_resolver::PublicKeyJwk;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

use protocol::{decode_base64url_exact, encode_base64url_no_pad};

use protocol::constants::{
    ED25519_PUBLIC_JWK_CRV, ED25519_PUBLIC_JWK_KTY, ED25519_PUBLIC_KEY_BYTES,
    ED25519_SIGNATURE_BYTES,
};

use rand_core::OsRng;

use crate::IssuerDefinitionError;

/// secret ed25519 signing key used by issuer/verifier service identities.
///
/// debug output intentionally contains no secret bytes.
pub struct Ed25519SigningKey {
    inner: SigningKey,
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519SigningKey")
            .field("public_key", &self.public_key().to_jwk().x)
            .finish()
    }
}

impl Ed25519SigningKey {
    /// generates a fresh key using the operating system csprng.
    ///
    /// application code must call this only from explicit bootstrap paths.
    pub fn generate() -> Self {
        let mut rng = OsRng;

        Self {
            inner: SigningKey::generate(&mut rng),
        }
    }

    /// reconstructs a key from already protected persistent secret bytes.
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(&bytes),
        }
    }

    /// exports the seed bytes for milestone-3 encrypted persistence.
    pub fn to_secret_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey {
            inner: self.inner.verifying_key(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_BYTES] {
        let signature: Signature = self.inner.sign(message);

        signature.to_bytes()
    }
}

/// validated ed25519 public verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519PublicKey {
    inner: VerifyingKey,
}

impl Ed25519PublicKey {
    pub fn from_jwk(jwk: &PublicKeyJwk) -> Result<Self, IssuerDefinitionError> {
        if jwk.kty != ED25519_PUBLIC_JWK_KTY {
            return Err(IssuerDefinitionError::InvalidJwkKeyType {
                found: jwk.kty.clone(),
            });
        }

        if jwk.crv != ED25519_PUBLIC_JWK_CRV {
            return Err(IssuerDefinitionError::InvalidJwkCurve {
                found: jwk.crv.clone(),
            });
        }

        let bytes = decode_base64url_exact::<ED25519_PUBLIC_KEY_BYTES>("publicKeyJwk.x", &jwk.x)?;

        let inner = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| IssuerDefinitionError::InvalidEd25519PublicKey)?;

        if inner.is_weak() {
            return Err(IssuerDefinitionError::InvalidEd25519PublicKey);
        }

        Ok(Self { inner })
    }

    pub fn to_jwk(&self) -> PublicKeyJwk {
        PublicKeyJwk {
            kty: ED25519_PUBLIC_JWK_KTY.to_owned(),

            crv: ED25519_PUBLIC_JWK_CRV.to_owned(),

            x: encode_base64url_no_pad(self.inner.as_bytes()),
        }
    }

    pub fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_BYTES] {
        self.inner.to_bytes()
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_BYTES],
    ) -> Result<(), IssuerDefinitionError> {
        let signature = Signature::from_bytes(signature);

        self.inner
            .verify_strict(message, &signature)
            .map_err(|_| IssuerDefinitionError::SignatureInvalid)
    }
}
