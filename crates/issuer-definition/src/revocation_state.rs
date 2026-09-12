//! DID-authenticated dynamic revocation-state publication.
//!
//! This module authenticates accumulator state but does not decide
//! contextual issuer trust. The same separation used for credential
//! definitions is retained here:
//!
//! DID key control -> signed revocation state -> verifier policy.

use did_resolver::{DidDocument, VerificationRelationship};

use domain_model::{
    IssuerDefinitionDigest, RevocationStateEnvelopeV1, RevocationStateSignatureV1,
    RevocationStateV1,
};

use protocol::{
    decode_base64url_exact, decode_issuer_definition_digest, encode_base64url_no_pad,
    revocation_state_digest, validated_revocation_state_digest,
};

use protocol::constants::{
    ED25519_SIGNATURE_BYTES, REVOCATION_ACCUMULATOR_BYTES, REVOCATION_STATE_VERSION,
    SERVICE_SIGNATURE_ALGORITHM,
};

use crate::{Ed25519PublicKey, Ed25519SigningKey, IssuerDefinitionError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedRevocationState {
    state: RevocationStateV1,

    state_digest: String,
}

impl AuthenticatedRevocationState {
    pub fn state(&self) -> &RevocationStateV1 {
        &self.state
    }

    pub fn digest(&self) -> &str {
        &self.state_digest
    }

    pub fn into_parts(self) -> (RevocationStateV1, String) {
        (self.state, self.state_digest)
    }
}

pub fn sign_revocation_state(
    state: RevocationStateV1,
    signing_key: &Ed25519SigningKey,
) -> Result<RevocationStateEnvelopeV1, IssuerDefinitionError> {
    validate_revocation_state_semantics(&state)?;

    let digest = revocation_state_digest(&state)?;

    let signature = signing_key.sign(digest.as_bytes());

    Ok(RevocationStateEnvelopeV1 {
        state,

        state_digest: digest.to_base64url(),

        signature: RevocationStateSignatureV1 {
            algorithm: SERVICE_SIGNATURE_ALGORITHM.to_owned(),

            value: encode_base64url_no_pad(&signature),
        },
    })
}

/// Authenticates one dynamic accumulator state using the
/// issuer DID assertionMethod.
///
/// `expected_definition_digest` is essential: dynamic state
/// for one credential definition must never be silently
/// applied to another definition controlled by the same DID.
pub fn authenticate_revocation_state(
    envelope: &RevocationStateEnvelopeV1,
    did_document: &DidDocument,
    expected_definition_digest: &IssuerDefinitionDigest,
    verification_time: i64,
) -> Result<AuthenticatedRevocationState, IssuerDefinitionError> {
    did_document.validate()?;

    let state = &envelope.state;

    if &state.issuer_definition_digest != expected_definition_digest {
        return Err(IssuerDefinitionError::RevocationStateDefinitionMismatch);
    }

    if envelope.signature.algorithm != SERVICE_SIGNATURE_ALGORITHM {
        return Err(IssuerDefinitionError::UnsupportedSignatureAlgorithm {
            found: envelope.signature.algorithm.clone(),
        });
    }

    // Recompute before signature verification.
    let digest = validated_revocation_state_digest(envelope)?;

    let method = did_document.verification_method_for_relationship(
        &state.signature_verification_method,
        VerificationRelationship::AssertionMethod,
    )?;

    let public_key = Ed25519PublicKey::from_jwk(&method.public_key_jwk)?;

    let signature = decode_base64url_exact::<ED25519_SIGNATURE_BYTES>(
        "revocation_state.signature.value",
        &envelope.signature.value,
    )?;

    public_key.verify(digest.as_bytes(), &signature)?;

    // Semantic checks come after authenticating the bytes.
    validate_revocation_state_semantics(state)?;

    if state.updated_at > verification_time {
        return Err(IssuerDefinitionError::RevocationStateFromFuture);
    }

    Ok(AuthenticatedRevocationState {
        state: state.clone(),

        state_digest: envelope.state_digest.clone(),
    })
}

/// Enforces anti-rollback once a holder/verifier has already
/// observed a newer signed state.
///
/// Equal sequence numbers are allowed only when they refer to
/// exactly the same signed state digest.
pub fn ensure_revocation_state_not_rollback(
    previous: &AuthenticatedRevocationState,
    candidate: &AuthenticatedRevocationState,
) -> Result<(), IssuerDefinitionError> {
    if previous.state().issuer_definition_digest != candidate.state().issuer_definition_digest {
        return Err(IssuerDefinitionError::RevocationStateDefinitionMismatch);
    }

    if candidate.state().sequence_number < previous.state().sequence_number {
        return Err(IssuerDefinitionError::RevocationStateRollback {
            previous: previous.state().sequence_number,

            candidate: candidate.state().sequence_number,
        });
    }

    if candidate.state().sequence_number == previous.state().sequence_number
        && candidate.digest() != previous.digest()
    {
        return Err(IssuerDefinitionError::RevocationStateSequenceConflict);
    }

    if candidate.state().updated_at < previous.state().updated_at {
        return Err(IssuerDefinitionError::RevocationStateRollback {
            previous: previous.state().sequence_number,

            candidate: candidate.state().sequence_number,
        });
    }

    Ok(())
}

pub fn validate_revocation_state_semantics(
    state: &RevocationStateV1,
) -> Result<(), IssuerDefinitionError> {
    if state.version != REVOCATION_STATE_VERSION {
        return Err(IssuerDefinitionError::UnsupportedRevocationStateVersion {
            found: state.version.clone(),
        });
    }

    if state.sequence_number < 0 {
        return Err(IssuerDefinitionError::InvalidRevocationStateSequence {
            sequence_number: state.sequence_number,
        });
    }

    if state.updated_at < 0 {
        return Err(IssuerDefinitionError::InvalidRevocationStateTimestamp {
            updated_at: state.updated_at,
        });
    }

    decode_issuer_definition_digest(
        &state.issuer_definition_digest,
        "revocation_state.issuer_definition_digest",
    )?;

    decode_base64url_exact::<REVOCATION_ACCUMULATOR_BYTES>(
        "revocation_state.accumulator",
        &state.accumulator,
    )?;

    // Runs JCS integer checks and guarantees the body
    // itself can be canonicalized.
    revocation_state_digest(state)?;

    Ok(())
}
