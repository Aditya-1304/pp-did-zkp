//! backend independent issuer credential-definition objects
//!
//! the definition is the authenticated bridge between an institutional did and
//! the exact anonymous-credential public material accepted by the verifier.
//!
//! cryptographic hashing, did resolution, signature verification and trust
//! evaluation deliberately live outside this domain crate.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerDefinitionDigest,
    IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

/// static issuer material authenticated during credential-definition bootstrap.
///
/// `issuer_public` is intentionally opaque json here. only `crypto-adapter` may
/// interpret that value as a concrete credx issuer public object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerCredentialDefinitionV1 {
    pub version: IssuerDefinitionVersion,
    pub issuer_did: Did,
    pub credential_profile: CredentialProfileId,
    pub credential_profile_version: CredentialProfileVersion,
    pub proof_suite: ProofProfileId,
    pub credx_revision: String,
    pub issuer_public: Value,
    pub valid_from: i64,
    pub valid_until: i64,
    pub verification_method: VerificationMethodId,
}

/// detached ed25519 signature metadata for one credential definition.
///
/// the signature is made over the already domain-separated sha-256 definition
/// digest rather than over an ad-hoc json representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerDefinitionSignatureV1 {
    pub algorithm: String,
    pub verification_method: VerificationMethodId,
    pub value: String,
}

/// complete transport object for one signed issuer credential definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerDefinitionEnvelopeV1 {
    pub definition: IssuerCredentialDefinitionV1,
    pub definition_digest: IssuerDefinitionDigest,
    pub signature: IssuerDefinitionSignatureV1,
}
