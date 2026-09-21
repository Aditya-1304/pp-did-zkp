//! Optional Milestone-9 privacy-preserving revocation extension.
//!
//! The frozen core presentation remains unchanged.
//!
//! B7 extends the normal 15-statement relation with exactly two
//! hidden accumulator-membership statements:
//!
//!   revocation.education
//!   revocation.employment
//!
//! Dynamic accumulator state is authenticated outside this crate
//! through the issuer DID. This adapter only consumes the already
//! selected state and compiles/verifies the backend relation.

use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, catch_unwind},
};

use credx::{
    claim::{ClaimData, RevocationClaim},
    issuer::IssuerPublic,
    knox::{
        accumulator::vb20::{Accumulator, Element},
        bbs::BbsScheme,
    },
    presentation::{Presentation, PresentationCredential, PresentationSchema},
    statement::{RevocationStatement, Statements},
};

use credential_profiles::indexes;

use domain_model::{
    PresentationEnvelopeB7V1, RevocationStateEnvelopeV1, VerificationRequestB7V1,
    VerificationRequestV1,
};

use indexmap::IndexMap;

use protocol::{
    REVOCATION_EDUCATION, REVOCATION_EMPLOYMENT, REVOCATION_STATEMENT_COUNT,
    b7_revocation_presentation_schema_id, decode_base64url_exact, decode_request_nonce,
    encode_base64url_no_pad, request_digest_b7_v1, revocation_presentation_schema_id,
    validate_request_b7_v1,
};

use protocol::constants::{
    B7_PRESENTATION_ENVELOPE_VERSION, MAX_PRESENTATION_BASE64URL_CHARS,
    MAX_PRESENTATION_DECODED_BYTES, PRESENTATION_ENVELOPE_VERSION, PROOF_PROFILE,
    REVOCATION_ACCUMULATOR_BYTES,
};

use crate::{
    BbsCredential, BbsIssuerPublic, BbsIssuerSecretState, CompiledPresentationSchema,
    CryptoAdapterError, compile_presentation_schema, decode_b7_presentation_bounded,
    decode_presentation_bounded, verify_decoded_b7_presentation, verify_decoded_presentation,
};

/// Returns the issuer's current dynamic accumulator.
///
/// The frozen `BbsIssuerPublic` inside the signed credential
/// definition must remain static. This function therefore reads
/// the live accumulator from issuer secret state instead.
pub fn current_revocation_accumulator(issuer: &BbsIssuerSecretState) -> String {
    let current_public: IssuerPublic<BbsScheme> = IssuerPublic::from(&issuer.inner);

    encode_base64url_no_pad(&current_public.revocation_registry.to_bytes())
}

/// Revokes exactly one credential handle.
///
/// In the final application an administrative layer decides which
/// credential should be revoked. That governance decision is
/// intentionally outside crypto-adapter.
pub fn revoke_revocation_id(
    issuer: &mut BbsIssuerSecretState,
    revocation_id: &str,
) -> Result<(), CryptoAdapterError> {
    if revocation_id.is_empty() {
        return Err(CryptoAdapterError::InvalidRevocationId);
    }

    issuer
        .inner
        .revoke_credentials(&[RevocationClaim::from(revocation_id)])
        .map_err(|_| CryptoAdapterError::RevocationMutationFailed)
}

/// Recomputes the credential's membership witness using the
/// issuer's current accumulator.
///
/// The pinned backend deliberately allows this operation only
/// while the hidden revocation claim remains in the issuer's
/// active set.
///
/// This is the exact primitive whose cost Milestone 9 benchmarks.
///
/// The application transport for obtaining an updated witness is
/// intentionally not invented here. The pinned backend describes
/// that as a holder/issuer protocol; crypto-adapter only owns the
/// cryptographic operation.
pub fn refresh_credential_revocation_witness(
    credential: &mut BbsCredential,
    issuer: &BbsIssuerSecretState,
) -> Result<(), CryptoAdapterError> {
    let current_public: IssuerPublic<BbsScheme> = IssuerPublic::from(&issuer.inner);

    let current_wrapper = BbsIssuerPublic::from_backend(current_public.clone());

    if !current_wrapper.static_identity_matches_backend(&credential.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    let revocation_claim = credential_revocation_claim(credential)?;

    let witness = issuer
        .inner
        .update_revocation_handle(revocation_claim.clone())
        .map_err(|_| CryptoAdapterError::CredentialRevoked)?;

    let element = Element::hash(revocation_claim.value.as_bytes());

    if !witness.verify(
        element,
        current_public.revocation_verifying_key,
        current_public.revocation_registry,
    ) {
        return Err(CryptoAdapterError::RevocationWitnessRefreshFailed);
    }

    credential.inner.credential.revocation_handle = witness;

    credential.inner.issuer.revocation_registry = current_public.revocation_registry;

    Ok(())
}

/// Builds the optional 17-statement B7 relation.
///
/// `education_state` and `employment_state` must already have
/// been DID-authenticated by issuer-definition before an
/// application calls this function.
pub fn compile_revocation_presentation_schema(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<CompiledPresentationSchema, CryptoAdapterError> {
    ensure_revocation_definitions_accepted(request, education_state, employment_state)?;
    let schema_id = revocation_presentation_schema_id(request, education_state, employment_state)?;

    compile_revocation_relation(
        education_public,
        employment_public,
        request,
        education_state,
        employment_state,
        schema_id,
    )
}

/// Builds the separately versioned B7 relation from a signed B7 request.
pub fn compile_b7_revocation_presentation_schema(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestB7V1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<CompiledPresentationSchema, CryptoAdapterError> {
    validate_request_b7_v1(request)?;
    ensure_revocation_definitions_accepted(
        &request.base_request,
        education_state,
        employment_state,
    )?;
    let schema_id =
        b7_revocation_presentation_schema_id(request, education_state, employment_state)?;

    compile_revocation_relation(
        education_public,
        employment_public,
        &request.base_request,
        education_state,
        employment_state,
        schema_id,
    )
}

fn ensure_revocation_definitions_accepted(
    request: &VerificationRequestV1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<(), CryptoAdapterError> {
    if !request
        .policy
        .education
        .accepted_definition_digests
        .contains(&education_state.state.issuer_definition_digest)
    {
        return Err(CryptoAdapterError::RevocationDefinitionNotAccepted { slot: "education" });
    }

    if !request
        .policy
        .employment
        .accepted_definition_digests
        .contains(&employment_state.state.issuer_definition_digest)
    {
        return Err(CryptoAdapterError::RevocationDefinitionNotAccepted { slot: "employment" });
    }

    Ok(())
}

fn compile_revocation_relation(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
    schema_id: String,
) -> Result<CompiledPresentationSchema, CryptoAdapterError> {
    let base = compile_presentation_schema(education_public, employment_public, request)?;

    let education_accumulator = decode_accumulator(&education_state.state.accumulator)?;

    let employment_accumulator = decode_accumulator(&employment_state.state.accumulator)?;

    let mut statements: Vec<Statements<BbsScheme>> =
        base.inner.statements.values().cloned().collect();

    statements.push(
        RevocationStatement {
            id: REVOCATION_EDUCATION.to_owned(),

            reference_id: protocol::SIG_EDUCATION.to_owned(),

            accumulator: education_accumulator,

            verification_key: education_public.as_backend().revocation_verifying_key,

            claim: indexes::education::REVOCATION_ID,
        }
        .into(),
    );

    statements.push(
        RevocationStatement {
            id: REVOCATION_EMPLOYMENT.to_owned(),

            reference_id: protocol::SIG_EMPLOYMENT.to_owned(),

            accumulator: employment_accumulator,

            verification_key: employment_public.as_backend().revocation_verifying_key,

            claim: indexes::employment_income::REVOCATION_ID,
        }
        .into(),
    );

    ensure_revocation_statement_shape(&statements)?;

    let inner = PresentationSchema::new_with_id(&statements, &schema_id);

    Ok(CompiledPresentationSchema { inner })
}

/// Creates B7.
///
/// Before calling the backend, this verifies that each credential
/// currently carries a valid witness for exactly the accumulator
/// selected by the signed dynamic state.
pub fn create_revocation_checked_presentation(
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<String, CryptoAdapterError> {
    let schema = compile_revocation_presentation_schema(
        education_public,
        employment_public,
        request,
        education_state,
        employment_state,
    )?;

    create_revocation_presentation_with_schema(
        education,
        employment,
        education_public,
        employment_public,
        request,
        (education_state, employment_state),
        schema,
    )
}

/// Creates the B7 presentation envelope bound to the complete signed B7
/// request contract and its exact issuer accumulator states.
pub fn create_b7_revocation_checked_presentation(
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestB7V1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<PresentationEnvelopeB7V1, CryptoAdapterError> {
    let schema = compile_b7_revocation_presentation_schema(
        education_public,
        employment_public,
        request,
        education_state,
        employment_state,
    )?;
    let presentation = create_revocation_presentation_with_schema(
        education,
        employment,
        education_public,
        employment_public,
        &request.base_request,
        (education_state, employment_state),
        schema,
    )?;
    let digest = request_digest_b7_v1(request)?;

    Ok(PresentationEnvelopeB7V1 {
        version: B7_PRESENTATION_ENVELOPE_VERSION.to_owned(),
        request_id: request.base_request.request_id.clone(),
        request_digest: digest.to_base64url(),
        proof_profile: request.proof_profile.clone(),
        presentation,
    })
}

fn create_revocation_presentation_with_schema(
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
    states: (&RevocationStateEnvelopeV1, &RevocationStateEnvelopeV1),
    schema: CompiledPresentationSchema,
) -> Result<String, CryptoAdapterError> {
    if !education_public.static_identity_matches_backend(&education.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    if !employment_public.static_identity_matches_backend(&employment.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    ensure_credential_witness_current("education", education, states.0)?;

    ensure_credential_witness_current("employment", employment, states.1)?;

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

    let result = catch_unwind(AssertUnwindSafe(|| {
        Presentation::create(&credentials, &schema.inner, &nonce)
    }));

    let presentation = match result {
        Ok(Ok(value)) => value,

        Ok(Err(_)) | Err(_) => {
            return Err(CryptoAdapterError::PresentationCreationFailed);
        }
    };

    encode_presentation(&presentation)
}

/// Verifies B7 under exactly the two authenticated dynamic
/// accumulator states selected by the verifier.
pub fn verify_revocation_checked_presentation(
    encoded: &str,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<(), CryptoAdapterError> {
    let schema = compile_revocation_presentation_schema(
        education_public,
        employment_public,
        request,
        education_state,
        employment_state,
    )?;

    let decoded = decode_presentation_bounded(
        PRESENTATION_ENVELOPE_VERSION,
        PROOF_PROFILE,
        encoded,
        &schema,
    )?;

    verify_decoded_presentation(&decoded, &schema, request)
}

/// Verifies the B7 envelope only when it matches the exact signed B7 request
/// and the authenticated accumulator states selected for its proof schema.
pub fn verify_b7_revocation_checked_presentation(
    envelope: &PresentationEnvelopeB7V1,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestB7V1,
    education_state: &RevocationStateEnvelopeV1,
    employment_state: &RevocationStateEnvelopeV1,
) -> Result<(), CryptoAdapterError> {
    validate_request_b7_v1(request)?;
    let digest = request_digest_b7_v1(request)?;
    if envelope.version != B7_PRESENTATION_ENVELOPE_VERSION
        || envelope.request_id != request.base_request.request_id
        || envelope.request_digest != digest.to_base64url()
        || envelope.proof_profile != request.proof_profile
    {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    let schema = compile_b7_revocation_presentation_schema(
        education_public,
        employment_public,
        request,
        education_state,
        employment_state,
    )?;
    let decoded = decode_b7_presentation_bounded(
        &envelope.version,
        envelope.proof_profile.as_str(),
        &envelope.presentation,
        &schema,
    )?;

    verify_decoded_b7_presentation(&decoded, &schema, request)
}

fn credential_revocation_claim(
    credential: &BbsCredential,
) -> Result<RevocationClaim, CryptoAdapterError> {
    let index = credential.inner.credential.revocation_index;

    match credential.inner.credential.claims.get(index) {
        Some(ClaimData::Revocation(claim)) => Ok(claim.clone()),

        _ => Err(CryptoAdapterError::RevocationWitnessRefreshFailed),
    }
}

fn ensure_credential_witness_current(
    slot: &'static str,
    credential: &BbsCredential,
    state: &RevocationStateEnvelopeV1,
) -> Result<(), CryptoAdapterError> {
    let accumulator = decode_accumulator(&state.state.accumulator)?;

    if credential.inner.issuer.revocation_registry != accumulator {
        return Err(CryptoAdapterError::CredentialRevocationStateMismatch { slot });
    }

    let claim = credential_revocation_claim(credential)?;

    let element = Element::hash(claim.value.as_bytes());

    if !credential.inner.credential.revocation_handle.verify(
        element,
        credential.inner.issuer.revocation_verifying_key,
        accumulator,
    ) {
        return Err(CryptoAdapterError::CredentialRevocationStateMismatch { slot });
    }

    Ok(())
}

fn decode_accumulator(encoded: &str) -> Result<Accumulator, CryptoAdapterError> {
    let bytes = decode_base64url_exact::<REVOCATION_ACCUMULATOR_BYTES>(
        "revocation_state.accumulator",
        encoded,
    )?;

    Accumulator::try_from(&bytes).map_err(|_| CryptoAdapterError::RevocationAccumulatorInvalid)
}

fn ensure_revocation_statement_shape(
    statements: &[Statements<BbsScheme>],
) -> Result<(), CryptoAdapterError> {
    if statements.len() != REVOCATION_STATEMENT_COUNT {
        return Err(CryptoAdapterError::StatementShapeInvariant {
            expected: REVOCATION_STATEMENT_COUNT,

            actual: statements.len(),
        });
    }

    let mut ids = BTreeSet::new();

    for statement in statements {
        if !ids.insert(statement.id()) {
            return Err(CryptoAdapterError::StatementIdCollision);
        }
    }

    Ok(())
}

fn encode_presentation(
    presentation: &Presentation<BbsScheme>,
) -> Result<String, CryptoAdapterError> {
    let bytes = serde_bare::to_vec(presentation)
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
