//! compound presentation creation, transport and hostile-input containment

use std::panic::{AssertUnwindSafe, catch_unwind};

use credx::{
    knox::bbs::BbsScheme,
    presentation::{Presentation, PresentationCredential, PresentationProofs},
    statement::Statements,
};

use indexmap::IndexMap;

use domain_model::{VerificationRequestB7V1, VerificationRequestV1};

use protocol::{decode_base64url_no_pad, decode_request_nonce, encode_base64url_no_pad};

use protocol::constants::{
    B7_PRESENTATION_ENVELOPE_VERSION, B7_PROOF_PROFILE, MAX_PRESENTATION_BASE64URL_CHARS,
    MAX_PRESENTATION_DECODED_BYTES, PRESENTATION_ENVELOPE_VERSION, PROOF_PROFILE,
};

use crate::{
    BbsCredential, BbsIssuerPublic, CompiledPresentationSchema, CryptoAdapterError,
    compile_presentation_schema,
};

/// Opaque decoded presentation kept inside the adapter so backend proof types
/// cannot cross into wallet, verifier, or application crates.
pub struct DecodedPresentation {
    inner: Presentation<BbsScheme>,
}

pub fn create_compound_presentation(
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<String, CryptoAdapterError> {
    if !education_public.static_identity_matches_backend(&education.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    if !employment_public.static_identity_matches_backend(&employment.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    let schema = compile_presentation_schema(education_public, employment_public, request)?;
    let nonce = decode_request_nonce(&request.nonce)?;

    let credentials: IndexMap<String, PresentationCredential<BbsScheme>> = IndexMap::from([
        (
            protocol::SIG_EDUCATION.to_owned(),
            education.inner.credential.clone().into(),
        ),
        (
            protocol::SIG_EMPLOYMENT.to_owned(),
            employment.inner.credential.clone().into(),
        ),
    ]);

    let presentation = Presentation::create(&credentials, &schema.inner, &nonce)
        .map_err(|_| CryptoAdapterError::PresentationCreationFailed)?;

    let bytes = serde_bare::to_vec(&presentation)
        .map_err(|_| CryptoAdapterError::PresentationSerializationFailed)?;

    if bytes.len() > MAX_PRESENTATION_DECODED_BYTES {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let encoded = encode_base64url_no_pad(&bytes);

    if encoded.len() > MAX_PRESENTATION_BASE64URL_CHARS {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    Ok(encoded)
}

/// Sole permitted decoder for an externally supplied presentation.
///
/// All dependency deserialization and immediate structural validation run
/// inside the same unwind boundary because malformed range-proof data may
/// panic inside the pinned backend dependency.
pub fn decode_presentation_bounded(
    envelope_version: &str,
    proof_profile: &str,
    encoded: &str,
    schema: &CompiledPresentationSchema,
) -> Result<DecodedPresentation, CryptoAdapterError> {
    if envelope_version != PRESENTATION_ENVELOPE_VERSION || proof_profile != PROOF_PROFILE {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    decode_presentation_payload_bounded(encoded, schema)
}

/// Decodes a presentation only under the separate signed B7 transport profile.
pub fn decode_b7_presentation_bounded(
    envelope_version: &str,
    proof_profile: &str,
    encoded: &str,
    schema: &CompiledPresentationSchema,
) -> Result<DecodedPresentation, CryptoAdapterError> {
    if envelope_version != B7_PRESENTATION_ENVELOPE_VERSION || proof_profile != B7_PROOF_PROFILE {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    decode_presentation_payload_bounded(encoded, schema)
}

fn decode_presentation_payload_bounded(
    encoded: &str,
    schema: &CompiledPresentationSchema,
) -> Result<DecodedPresentation, CryptoAdapterError> {
    if encoded.len() > MAX_PRESENTATION_BASE64URL_CHARS {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let bytes = decode_base64url_no_pad("presentation", encoded)
        .map_err(|_| CryptoAdapterError::PresentationDeserializationFailed)?;

    if bytes.len() > MAX_PRESENTATION_DECODED_BYTES {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let decoded = catch_unwind(AssertUnwindSafe(|| {
        let presentation = serde_bare::from_slice::<Presentation<BbsScheme>>(&bytes)
            .map_err(|_| CryptoAdapterError::PresentationDeserializationFailed)?;

        validate_structure(&presentation, schema)?;

        Ok::<Presentation<BbsScheme>, CryptoAdapterError>(presentation)
    }));

    match decoded {
        Ok(Ok(presentation)) => Ok(DecodedPresentation {
            inner: presentation,
        }),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(CryptoAdapterError::PresentationDeserializationFailed),
    }
}

pub fn verify_decoded_presentation(
    presentation: &DecodedPresentation,
    schema: &CompiledPresentationSchema,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    let nonce = decode_request_nonce(&request.nonce)?;

    verify_presentation_nonce(presentation, schema, &nonce)
}

/// Verifies a decoded B7 presentation with the nonce in its embedded B5 policy.
pub fn verify_decoded_b7_presentation(
    presentation: &DecodedPresentation,
    schema: &CompiledPresentationSchema,
    request: &VerificationRequestB7V1,
) -> Result<(), CryptoAdapterError> {
    let nonce = decode_request_nonce(&request.base_request.nonce)?;

    verify_presentation_nonce(presentation, schema, &nonce)
}

fn verify_presentation_nonce(
    presentation: &DecodedPresentation,
    schema: &CompiledPresentationSchema,
    nonce: &[u8; protocol::constants::REQUEST_NONCE_BYTES],
) -> Result<(), CryptoAdapterError> {
    let result = catch_unwind(AssertUnwindSafe(|| {
        presentation.inner.verify(&schema.inner, nonce)
    }));

    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(CryptoAdapterError::PresentationCryptoInvalid),
    }
}

fn validate_structure(
    presentation: &Presentation<BbsScheme>,
    schema: &CompiledPresentationSchema,
) -> Result<(), CryptoAdapterError> {
    if presentation.proofs.len() != schema.inner.statements.len() {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    let mut expected_signature_ids = Vec::new();

    for (id, statement) in &schema.inner.statements {
        let proof = presentation
            .proofs
            .get(id)
            .ok_or(CryptoAdapterError::PresentationStructureInvalid)?;

        if proof.id() != id || !proof_matches_statement(statement, proof) {
            return Err(CryptoAdapterError::PresentationStructureInvalid);
        }

        if matches!(statement, Statements::Signature(_)) {
            expected_signature_ids.push(id);
        }
    }

    if presentation.disclosed_messages.len() != expected_signature_ids.len() {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    for id in expected_signature_ids {
        let disclosed = presentation
            .disclosed_messages
            .get(id)
            .ok_or(CryptoAdapterError::PresentationStructureInvalid)?;

        // Core v1 deliberately discloses no claim values.
        if !disclosed.is_empty() {
            return Err(CryptoAdapterError::PresentationStructureInvalid);
        }
    }

    Ok(())
}

fn proof_matches_statement(
    statement: &Statements<BbsScheme>,
    proof: &PresentationProofs<BbsScheme>,
) -> bool {
    matches!(
        (statement, proof),
        (Statements::Signature(_), PresentationProofs::Signature(_))
            | (Statements::Equality(_), PresentationProofs::Equality(_))
            | (Statements::Commitment(_), PresentationProofs::Commitment(_))
            | (Statements::Range(_), PresentationProofs::Range(_))
            | (Statements::Revocation(_), PresentationProofs::Revocation(_))
            | (
                Statements::VerifiableEncryption(_),
                PresentationProofs::VerifiableEncryption(_)
            )
            | (Statements::Membership(_), PresentationProofs::Membership(_))
            | (
                Statements::VerifiableEncryptionDecryption(_),
                PresentationProofs::VerifiableEncryptionDecryption(_)
            )
    )
}
