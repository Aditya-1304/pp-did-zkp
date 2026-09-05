//! blind holder-binding issuance using the validated credx path
//!
//! the holder supplies only the hidden link secret through the blind request.
//! issuer-authoritative claims are supplied separately by the issuer service.

use std::{collections::BTreeMap, fmt};

use blsful::inner_types::*;

use credx::{
    blind::{BlindCredentialBundle, BlindCredentialRequest},
    claim::{ClaimData, HashedClaim, NumberClaim, RevocationClaim, ScalarClaim},
    credential::CredentialBundle,
    knox::bbs::BbsScheme,
};

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use serde_json::Value;

use zeroize::Zeroizing;

use crate::{
    BbsIssuerPublic, BbsIssuerSecretState, CryptoAdapterError,
    backend_schema::{
        education_issuer_schema_matches, employment_issuer_schema_matches, to_backend_isize,
    },
};

#[derive(Clone)]
pub struct HolderLinkSecret(Scalar);

impl fmt::Debug for HolderLinkSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("HolderLinkSecret")
            .field(&"<redacted>")
            .finish()
    }
}

impl HolderLinkSecret {
    pub fn generate() -> Self {
        Self(Scalar::random(rand_core::OsRng))
    }

    /// Exposes the scalar encoding only for an authenticated encrypted-storage
    /// boundary. Callers should keep the returned buffer zeroizing.
    pub fn export_for_encrypted_storage(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_be_bytes())
    }

    /// Restores a holder secret only after the wallet has authenticated and
    /// decrypted its protected record.
    pub fn import_from_encrypted_storage(bytes: &[u8; 32]) -> Result<Self, CryptoAdapterError> {
        let scalar = Option::<Scalar>::from(Scalar::from_be_bytes(bytes))
            .ok_or(CryptoAdapterError::InvalidHolderLinkSecretEncoding)?;

        Ok(Self(scalar))
    }

    fn claim(&self) -> ClaimData {
        ScalarClaim::from(self.0).into()
    }
}

pub struct BlindRequestContinuation {
    blind_claims: BTreeMap<String, ClaimData>,

    blinder: Scalar,

    expected_public: BbsIssuerPublic,
}

pub struct PreparedBlindRequest {
    request: Value,

    continuation: BlindRequestContinuation,
}

impl PreparedBlindRequest {
    pub fn request(&self) -> &Value {
        &self.request
    }

    pub fn into_parts(self) -> (Value, BlindRequestContinuation) {
        (self.request, self.continuation)
    }
}

pub struct BbsCredential {
    pub(crate) inner: CredentialBundle<BbsScheme>,
}

impl fmt::Debug for BbsCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BbsCredential")
            .field("issuer_id", &self.inner.issuer.id)
            .field("credential", &"<redacted>")
            .finish()
    }
}

impl BbsCredential {
    pub fn to_json_vec(&self) -> Result<Vec<u8>, CryptoAdapterError> {
        serde_json::to_vec(&self.inner)
            .map_err(|_| CryptoAdapterError::CredentialSerializationFailed)
    }

    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, CryptoAdapterError> {
        let inner = serde_json::from_slice::<CredentialBundle<BbsScheme>>(bytes)
            .map_err(|_| CryptoAdapterError::CredentialDeserializationFailed)?;

        Ok(Self { inner })
    }

    pub fn to_json_value(&self) -> Result<Value, CryptoAdapterError> {
        serde_json::to_value(&self.inner)
            .map_err(|_| CryptoAdapterError::CredentialSerializationFailed)
    }

    pub fn from_json_value(value: &Value) -> Result<Self, CryptoAdapterError> {
        // credx contains human-readable deserializers which work more reliably
        // through a borrowed JSON string than serde_json::from_value.
        let serialized = serde_json::to_string(value)
            .map_err(|_| CryptoAdapterError::CredentialDeserializationFailed)?;

        let inner = serde_json::from_str::<CredentialBundle<BbsScheme>>(&serialized)
            .map_err(|_| CryptoAdapterError::CredentialDeserializationFailed)?;

        Ok(Self { inner })
    }

    pub fn issuer_id(&self) -> &str {
        &self.inner.issuer.id
    }
}

pub fn prepare_education_blind_request(
    public: &BbsIssuerPublic,
    link_secret: &HolderLinkSecret,
) -> Result<PreparedBlindRequest, CryptoAdapterError> {
    if !education_issuer_schema_matches(public.as_backend())? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "education",

            profile: education::PROFILE_ID,
        });
    }

    prepare_blind_request(public, link_secret)
}

pub fn prepare_employment_blind_request(
    public: &BbsIssuerPublic,
    link_secret: &HolderLinkSecret,
) -> Result<PreparedBlindRequest, CryptoAdapterError> {
    if !employment_issuer_schema_matches(public.as_backend())? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "employment",

            profile: employment_income::PROFILE_ID,
        });
    }

    prepare_blind_request(public, link_secret)
}

fn prepare_blind_request(
    public: &BbsIssuerPublic,
    link_secret: &HolderLinkSecret,
) -> Result<PreparedBlindRequest, CryptoAdapterError> {
    let blind_claims: BTreeMap<String, ClaimData> =
        BTreeMap::from([("holder_link_secret".to_owned(), link_secret.claim())]);

    let (request, blinder) = BlindCredentialRequest::new(public.as_backend(), &blind_claims)
        .map_err(|_| CryptoAdapterError::BlindRequestCreationFailed)?;

    let request = serde_json::to_value(&request)
        .map_err(|_| CryptoAdapterError::BlindRequestSerializationFailed)?;

    Ok(PreparedBlindRequest {
        request,

        continuation: BlindRequestContinuation {
            blind_claims,
            blinder,
            expected_public: public.clone(),
        },
    })
}

pub fn blind_issue_education(
    issuer: &mut BbsIssuerSecretState,
    blind_request: &Value,
    revocation_id: &str,
    data: &EducationCredentialData,
) -> Result<Value, CryptoAdapterError> {
    data.validate()
        .map_err(|_| CryptoAdapterError::CredentialDataInvalid)?;

    ensure_revocation_id(revocation_id)?;

    let request = parse_blind_request(blind_request)?;

    let claims: BTreeMap<String, ClaimData> = BTreeMap::from([
        (
            "revocation_id".to_owned(),
            RevocationClaim::from(revocation_id).into(),
        ),
        (
            "isced_level".to_owned(),
            NumberClaim::from(to_backend_isize("education.isced_level", data.isced_level)?).into(),
        ),
        (
            "degree_name".to_owned(),
            HashedClaim::from(data.degree_name.clone()).into(),
        ),
        (
            "field_of_study".to_owned(),
            HashedClaim::from(data.field_of_study.clone()).into(),
        ),
        (
            "graduation_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "education.graduation_day",
                data.graduation_day,
            )?)
            .into(),
        ),
        (
            "valid_from_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "education.valid_from_day",
                data.valid_from_day,
            )?)
            .into(),
        ),
        (
            "valid_until_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "education.valid_until_day",
                data.valid_until_day,
            )?)
            .into(),
        ),
    ]);

    blind_sign(issuer, &request, &claims)
}

pub fn blind_issue_employment(
    issuer: &mut BbsIssuerSecretState,
    blind_request: &Value,
    revocation_id: &str,
    data: &EmploymentIncomeCredentialData,
) -> Result<Value, CryptoAdapterError> {
    data.validate()
        .map_err(|_| CryptoAdapterError::CredentialDataInvalid)?;

    ensure_revocation_id(revocation_id)?;

    let request = parse_blind_request(blind_request)?;

    let claims: BTreeMap<String, ClaimData> = BTreeMap::from([
        (
            "revocation_id".to_owned(),
            RevocationClaim::from(revocation_id).into(),
        ),
        (
            "annual_income_inr".to_owned(),
            NumberClaim::from(to_backend_isize(
                "employment.annual_income_inr",
                data.annual_income_inr,
            )?)
            .into(),
        ),
        (
            "employment_start_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "employment.employment_start_day",
                data.employment_start_day,
            )?)
            .into(),
        ),
        (
            "valid_from_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "employment.valid_from_day",
                data.valid_from_day,
            )?)
            .into(),
        ),
        (
            "valid_until_day".to_owned(),
            NumberClaim::from(to_backend_isize(
                "employment.valid_until_day",
                data.valid_until_day,
            )?)
            .into(),
        ),
    ]);

    blind_sign(issuer, &request, &claims)
}

pub fn finalize_blind_credential(
    response: &Value,
    continuation: BlindRequestContinuation,
) -> Result<BbsCredential, CryptoAdapterError> {
    let serialized = serde_json::to_string(response)
        .map_err(|_| CryptoAdapterError::BlindCredentialDeserializationFailed)?;

    let bundle = serde_json::from_str::<BlindCredentialBundle<BbsScheme>>(&serialized)
        .map_err(|_| CryptoAdapterError::BlindCredentialDeserializationFailed)?;

    if !continuation
        .expected_public
        .static_identity_matches_backend(&bundle.issuer)?
    {
        return Err(CryptoAdapterError::BlindCredentialIssuerMismatch);
    }

    let credential = bundle
        .to_unblinded(&continuation.blind_claims, continuation.blinder)
        .map_err(|_| CryptoAdapterError::CredentialFinalizationFailed)?;

    Ok(BbsCredential { inner: credential })
}

fn parse_blind_request(
    value: &Value,
) -> Result<BlindCredentialRequest<BbsScheme>, CryptoAdapterError> {
    let serialized = serde_json::to_string(value)
        .map_err(|_| CryptoAdapterError::BlindRequestDeserializationFailed)?;

    serde_json::from_str(&serialized)
        .map_err(|_| CryptoAdapterError::BlindRequestDeserializationFailed)
}

fn blind_sign(
    issuer: &mut BbsIssuerSecretState,
    request: &BlindCredentialRequest<BbsScheme>,
    claims: &BTreeMap<String, ClaimData>,
) -> Result<Value, CryptoAdapterError> {
    // this is the validated integration path. do not add a direct
    // BlindCredentialRequest::verify call here.
    let bundle = issuer
        .inner
        .blind_sign_credential(request, claims)
        .map_err(|_| CryptoAdapterError::BlindSigningFailed)?;

    serde_json::to_value(bundle).map_err(|_| CryptoAdapterError::BlindCredentialSerializationFailed)
}

fn ensure_revocation_id(value: &str) -> Result<(), CryptoAdapterError> {
    if value.is_empty() {
        return Err(CryptoAdapterError::InvalidRevocationId);
    }

    Ok(())
}
