//! issuer credential-definition signing and authentication
//!
//! authentication and contextual trust stay separate. successful execution of
//! this module proves that the definition is intact and signed by a did key
//! authorized for assertionMethod. it does not make the issuer trusted.

use did_resolver::{DidDocument, VerificationRelationship};

use domain_model::{
    IssuerCredentialDefinitionV1, IssuerDefinitionDigest, IssuerDefinitionEnvelopeV1,
    IssuerDefinitionSignatureV1,
};

use protocol::{
    decode_base64url_exact, decode_issuer_definition_digest, encode_base64url_no_pad,
    issuer_definition_digest,
};

use protocol::constants::{
    CREDX_GIT_REVISION, ED25519_SIGNATURE_BYTES, FINAL_DEMO_DID_METHOD, ISSUER_DEFINITION_VERSION,
    PROOF_PROFILE, SERVICE_SIGNATURE_ALGORITHM, TEST_DID_METHOD,
};

use crate::{Ed25519PublicKey, Ed25519SigningKey, IssuerDefinitionError};

/// authenticated definition returned only after did/signature validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedIssuerDefinition {
    definition: IssuerCredentialDefinitionV1,

    definition_digest: IssuerDefinitionDigest,
}

impl AuthenticatedIssuerDefinition {
    pub fn definition(&self) -> &IssuerCredentialDefinitionV1 {
        &self.definition
    }

    pub fn digest(&self) -> &IssuerDefinitionDigest {
        &self.definition_digest
    }

    pub fn into_parts(self) -> (IssuerCredentialDefinitionV1, IssuerDefinitionDigest) {
        (self.definition, self.definition_digest)
    }
}

/// signs one semantically valid definition using the issuer's bootstrap key.
pub fn sign_issuer_definition(
    definition: IssuerCredentialDefinitionV1,
    signing_key: &Ed25519SigningKey,
) -> Result<IssuerDefinitionEnvelopeV1, IssuerDefinitionError> {
    validate_definition_semantics(&definition)?;

    let digest = issuer_definition_digest(&definition)?;

    let signature = signing_key.sign(digest.as_bytes());

    let definition_digest = IssuerDefinitionDigest::new(digest.to_base64url())
        .map_err(|_| IssuerDefinitionError::InternalInvariant)?;

    Ok(IssuerDefinitionEnvelopeV1 {
        signature: IssuerDefinitionSignatureV1 {
            algorithm: SERVICE_SIGNATURE_ALGORITHM.to_owned(),

            verification_method: definition.verification_method.clone(),

            value: encode_base64url_no_pad(&signature),
        },

        definition_digest,

        definition,
    })
}

/// authenticates the definition against one already resolved did document.
///
/// the returned object is authenticated but not automatically trusted.
pub fn authenticate_issuer_definition(
    envelope: &IssuerDefinitionEnvelopeV1,
    did_document: &DidDocument,
    verification_time: i64,
) -> Result<AuthenticatedIssuerDefinition, IssuerDefinitionError> {
    did_document.validate()?;

    let definition = &envelope.definition;

    if did_document.id != definition.issuer_did {
        return Err(IssuerDefinitionError::IssuerDidMismatch {
            expected: definition.issuer_did.as_str().to_owned(),

            found: did_document.id.as_str().to_owned(),
        });
    }

    if envelope.signature.verification_method != definition.verification_method {
        return Err(IssuerDefinitionError::SignatureVerificationMethodMismatch);
    }

    if envelope.signature.algorithm != SERVICE_SIGNATURE_ALGORITHM {
        return Err(IssuerDefinitionError::UnsupportedSignatureAlgorithm {
            found: envelope.signature.algorithm.clone(),
        });
    }

    let computed_digest = issuer_definition_digest(definition)?;

    let supplied_digest =
        decode_issuer_definition_digest(&envelope.definition_digest, "definition_digest")?;

    if supplied_digest != computed_digest.into_bytes() {
        return Err(IssuerDefinitionError::DefinitionDigestMismatch);
    }

    let method = did_document.verification_method_for_relationship(
        &definition.verification_method,
        VerificationRelationship::AssertionMethod,
    )?;

    let public_key = Ed25519PublicKey::from_jwk(&method.public_key_jwk)?;

    let signature = decode_base64url_exact::<ED25519_SIGNATURE_BYTES>(
        "signature.value",
        &envelope.signature.value,
    )?;

    public_key.verify(computed_digest.as_bytes(), &signature)?;

    // semantic support is checked after authenticating the signed bytes.
    // this preserves the distinction between "authentic but unsupported" and
    // "not authentically signed by this did".
    validate_definition_semantics(definition)?;

    if verification_time < definition.valid_from {
        return Err(IssuerDefinitionError::DefinitionNotYetValid);
    }

    if verification_time > definition.valid_until {
        return Err(IssuerDefinitionError::DefinitionExpired);
    }

    Ok(AuthenticatedIssuerDefinition {
        definition: definition.clone(),

        definition_digest: envelope.definition_digest.clone(),
    })
}

/// validates project-level issuer definition semantics before use.
pub fn validate_definition_semantics(
    definition: &IssuerCredentialDefinitionV1,
) -> Result<(), IssuerDefinitionError> {
    if definition.version.as_str() != ISSUER_DEFINITION_VERSION {
        return Err(IssuerDefinitionError::UnsupportedDefinitionVersion {
            found: definition.version.as_str().to_owned(),
        });
    }

    if definition.proof_suite.as_str() != PROOF_PROFILE {
        return Err(IssuerDefinitionError::UnsupportedProofSuite {
            found: definition.proof_suite.as_str().to_owned(),
        });
    }

    if definition.credx_revision != CREDX_GIT_REVISION {
        return Err(IssuerDefinitionError::UnsupportedCredxRevision {
            found: definition.credx_revision.clone(),
        });
    }

    let issuer_did = definition.issuer_did.as_str();

    let supported_network = issuer_did.starts_with(&format!("{FINAL_DEMO_DID_METHOD}:"));

    let supported_test = issuer_did.starts_with(&format!("{TEST_DID_METHOD}:"));

    if !supported_network && !supported_test {
        return Err(IssuerDefinitionError::UnsupportedIssuerDidMethod {
            did: issuer_did.to_owned(),
        });
    }

    if definition.credential_profile_version.get() == 0 {
        return Err(IssuerDefinitionError::InvalidCredentialProfileVersion);
    }

    if definition
        .issuer_public
        .as_object()
        .is_none_or(|object| object.is_empty())
    {
        return Err(IssuerDefinitionError::InvalidIssuerPublic);
    }

    if definition.valid_until <= definition.valid_from {
        return Err(IssuerDefinitionError::InvalidDefinitionTimeWindow {
            valid_from: definition.valid_from,

            valid_until: definition.valid_until,
        });
    }

    let expected_prefix = format!("{}#", definition.issuer_did);

    if !definition
        .verification_method
        .as_str()
        .starts_with(&expected_prefix)
    {
        return Err(IssuerDefinitionError::VerificationMethodIssuerMismatch);
    }

    Ok(())
}
