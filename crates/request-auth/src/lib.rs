//! DID-authenticated verifier request signatures.
//!
//! The verifier signs the exact request digest with a DID key authorized under
//! `authentication`. Holder and verifier both use this implementation so the
//! request-signing contract cannot diverge between the two sides.

#![forbid(unsafe_code)]

use did_resolver::{DidDocument, VerificationRelationship};

use domain_model::{
    VerificationMethodId, VerificationRequestB7V1, VerificationRequestV1,
    VerifierRequestB7EnvelopeV1, VerifierRequestEnvelopeV1, VerifierRequestSignatureV1,
};

use issuer_definition::{Ed25519PublicKey, Ed25519SigningKey};

use protocol::{
    RequestDigest, decode_base64url_exact, request_digest, request_digest_b7_v1,
    validate_request_b7_v1, validate_request_v1,
};

use protocol::constants::{ED25519_SIGNATURE_BYTES, SERVICE_SIGNATURE_ALGORITHM};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RequestAuthError {
    #[error(transparent)]
    Protocol(#[from] protocol::ProtocolError),

    #[error(transparent)]
    Did(#[from] did_resolver::DidResolverError),

    #[error("request verification method does not belong to verifier did")]
    VerificationMethodVerifierMismatch,

    #[error("resolved verifier did does not match request verifier")]
    VerifierDidMismatch,

    #[error("unsupported verifier request signature algorithm")]
    UnsupportedSignatureAlgorithm,

    #[error("request digest does not match request body")]
    RequestDigestMismatch,

    #[error("verifier request verification key is invalid")]
    InvalidVerificationKey,

    #[error("verifier request signature is invalid")]
    SignatureInvalid,

    #[error("verification request is not valid yet")]
    RequestNotYetValid,

    #[error("verification request has expired")]
    RequestExpired,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedVerifierRequest {
    request: VerificationRequestV1,
    digest: RequestDigest,
}

impl AuthenticatedVerifierRequest {
    pub fn request(&self) -> &VerificationRequestV1 {
        &self.request
    }

    pub const fn digest(&self) -> &RequestDigest {
        &self.digest
    }
}

#[derive(Clone, Debug)]
pub struct AuthenticatedVerifierRequestB7 {
    request: VerificationRequestB7V1,
    digest: RequestDigest,
}

impl AuthenticatedVerifierRequestB7 {
    pub fn request(&self) -> &VerificationRequestB7V1 {
        &self.request
    }

    pub const fn digest(&self) -> &RequestDigest {
        &self.digest
    }
}

/// Validates the request semantics, derives its canonical digest, and signs
/// that digest with the verifier's DID authentication key.
pub fn sign_verifier_request(
    request: VerificationRequestV1,
    signing_key: &Ed25519SigningKey,
    verification_method: &VerificationMethodId,
) -> Result<VerifierRequestEnvelopeV1, RequestAuthError> {
    validate_request_v1(&request)?;

    let expected_prefix = format!("{}#", request.verifier.did);

    if !verification_method.as_str().starts_with(&expected_prefix) {
        return Err(RequestAuthError::VerificationMethodVerifierMismatch);
    }

    let digest = request_digest(&request)?;
    let signature = signing_key.sign(digest.as_bytes());

    Ok(VerifierRequestEnvelopeV1 {
        request_digest: digest.to_base64url(),
        signature: VerifierRequestSignatureV1 {
            algorithm: SERVICE_SIGNATURE_ALGORITHM.to_owned(),
            verification_method: verification_method.clone(),
            value: protocol::encode_base64url_no_pad(&signature),
        },
        request,
    })
}

/// Signs the complete B7 request, including the mandatory revocation
/// requirement and maximum accepted revocation-state age.
pub fn sign_verifier_request_b7(
    request: VerificationRequestB7V1,
    signing_key: &Ed25519SigningKey,
    verification_method: &VerificationMethodId,
) -> Result<VerifierRequestB7EnvelopeV1, RequestAuthError> {
    validate_request_b7_v1(&request)?;

    let expected_prefix = format!("{}#", request.base_request.verifier.did);
    if !verification_method.as_str().starts_with(&expected_prefix) {
        return Err(RequestAuthError::VerificationMethodVerifierMismatch);
    }

    let digest = request_digest_b7_v1(&request)?;
    let signature = signing_key.sign(digest.as_bytes());

    Ok(VerifierRequestB7EnvelopeV1 {
        request_digest: digest.to_base64url(),
        signature: VerifierRequestSignatureV1 {
            algorithm: SERVICE_SIGNATURE_ALGORITHM.to_owned(),
            verification_method: verification_method.clone(),
            value: protocol::encode_base64url_no_pad(&signature),
        },
        request,
    })
}

/// Authenticates the DID relationship, digest, signature, and request time
/// window before returning the exact request that was authenticated.
pub fn authenticate_verifier_request(
    envelope: &VerifierRequestEnvelopeV1,
    did_document: &DidDocument,
    verification_time: i64,
) -> Result<AuthenticatedVerifierRequest, RequestAuthError> {
    did_document.validate()?;

    if did_document.id != envelope.request.verifier.did {
        return Err(RequestAuthError::VerifierDidMismatch);
    }

    if envelope.signature.algorithm != SERVICE_SIGNATURE_ALGORITHM {
        return Err(RequestAuthError::UnsupportedSignatureAlgorithm);
    }

    let computed = request_digest(&envelope.request)?;

    if envelope.request_digest != computed.to_base64url() {
        return Err(RequestAuthError::RequestDigestMismatch);
    }

    let expected_prefix = format!("{}#", envelope.request.verifier.did);

    if !envelope
        .signature
        .verification_method
        .as_str()
        .starts_with(&expected_prefix)
    {
        return Err(RequestAuthError::VerificationMethodVerifierMismatch);
    }

    let method = did_document.verification_method_for_relationship(
        &envelope.signature.verification_method,
        VerificationRelationship::Authentication,
    )?;

    let public_key = Ed25519PublicKey::from_jwk(&method.public_key_jwk)
        .map_err(|_| RequestAuthError::InvalidVerificationKey)?;

    let signature = decode_base64url_exact::<ED25519_SIGNATURE_BYTES>(
        "request.signature.value",
        &envelope.signature.value,
    )?;

    public_key
        .verify(computed.as_bytes(), &signature)
        .map_err(|_| RequestAuthError::SignatureInvalid)?;

    // Semantic acceptance happens only after authentication of the exact body.
    validate_request_v1(&envelope.request)?;

    if verification_time < envelope.request.created_at {
        return Err(RequestAuthError::RequestNotYetValid);
    }

    if verification_time > envelope.request.expires_at {
        return Err(RequestAuthError::RequestExpired);
    }

    Ok(AuthenticatedVerifierRequest {
        request: envelope.request.clone(),
        digest: computed,
    })
}

/// Authenticates the B7 request envelope, DID authorization, complete digest,
/// signature, mandatory revocation requirement, and request time window.
pub fn authenticate_verifier_request_b7(
    envelope: &VerifierRequestB7EnvelopeV1,
    did_document: &DidDocument,
    verification_time: i64,
) -> Result<AuthenticatedVerifierRequestB7, RequestAuthError> {
    did_document.validate()?;

    let request = &envelope.request;
    let verifier_did = &request.base_request.verifier.did;
    if did_document.id != *verifier_did {
        return Err(RequestAuthError::VerifierDidMismatch);
    }

    if envelope.signature.algorithm != SERVICE_SIGNATURE_ALGORITHM {
        return Err(RequestAuthError::UnsupportedSignatureAlgorithm);
    }

    let computed = request_digest_b7_v1(request)?;
    if envelope.request_digest != computed.to_base64url() {
        return Err(RequestAuthError::RequestDigestMismatch);
    }

    let expected_prefix = format!("{}#", verifier_did);
    if !envelope
        .signature
        .verification_method
        .as_str()
        .starts_with(&expected_prefix)
    {
        return Err(RequestAuthError::VerificationMethodVerifierMismatch);
    }

    let method = did_document.verification_method_for_relationship(
        &envelope.signature.verification_method,
        VerificationRelationship::Authentication,
    )?;
    let public_key = Ed25519PublicKey::from_jwk(&method.public_key_jwk)
        .map_err(|_| RequestAuthError::InvalidVerificationKey)?;
    let signature = decode_base64url_exact::<ED25519_SIGNATURE_BYTES>(
        "request.signature.value",
        &envelope.signature.value,
    )?;
    public_key
        .verify(computed.as_bytes(), &signature)
        .map_err(|_| RequestAuthError::SignatureInvalid)?;

    // The signed policy is accepted only after the complete B7 envelope is authenticated.
    validate_request_b7_v1(request)?;

    if verification_time < request.base_request.created_at {
        return Err(RequestAuthError::RequestNotYetValid);
    }
    if verification_time > request.base_request.expires_at {
        return Err(RequestAuthError::RequestExpired);
    }

    Ok(AuthenticatedVerifierRequestB7 {
        request: request.clone(),
        digest: computed,
    })
}
