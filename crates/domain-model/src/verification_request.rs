//! domain objects for one verifier request and its compound verification policy
//!
//! this file defines only the semantic shape of the request. it deliberately
//! does not contain hashing, base64url, jcs, did resolution or crypto logic.
//! those rules belong to the protocol and identity layers.
//!
//! keeping the request as plain backend independent data lets the verifier,
//! wallet and tests share the exact same structure without importing credx.

use serde::{Deserialize, Serialize};

use crate::{
    Audience, CredentialProfileId, Did, IssuerDefinitionDigest, PolicyId, PolicyVersion,
    ProofProfileId, RequestId, RequestNonce, RequestVersion,
};

/// identity and application audience for the verifier that created the request.
///
/// both values become part of the request digest, which prevents moving an
/// otherwise valid proof into another verifier context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierContextV1 {
    pub did: Did,
    pub audience: Audience,
}

/// education requirement carried by the compound verification policy.
///
/// accepted definition digests describe which authenticated issuer
/// definitions the verifier is willing to accept for this request. actual
/// trust evaluation happens later in the verifier trust layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EducationPolicyV1 {
    pub credential_profile: CredentialProfileId,
    pub accepted_definition_digests: Vec<IssuerDefinitionDigest>,
    pub minimum_isced_level: i64,
    pub maximum_isced_level: i64,
}

/// employment and income requirement carried by the compound policy.
///
/// the income threshold is expressed in whole indian rupees per year. the
/// exact credential value remains hidden during the normal proof flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmploymentPolicyV1 {
    pub credential_profile: CredentialProfileId,
    pub accepted_definition_digests: Vec<IssuerDefinitionDigest>,
    pub minimum_annual_income_inr: i64,
}

/// complete application policy that will later compile into proof statements.
///
/// the two boolean fields stay explicit in the request because they are part
/// of what the user consents to and part of what the request digest binds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPolicyV1 {
    pub policy_id: PolicyId,
    pub policy_version: PolicyVersion,
    pub education: EducationPolicyV1,
    pub employment: EmploymentPolicyV1,
    pub require_same_holder_binding: bool,
    pub require_current_validity: bool,
}

/// unsigned semantic request that is hashed before the verifier signs it.
///
/// all fields here are intentionally part of the digest. a change to the
/// verifier context, policy, time, nonce or proof profile therefore produces
/// a different request digest.
///
/// `created_at` and `expires_at` are unix seconds. `verification_day` is the
/// verifier selected signed utc epoch day used by the hidden validity proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequestV1 {
    pub version: RequestVersion,
    pub request_id: RequestId,
    pub verifier: VerifierContextV1,
    pub created_at: i64,
    pub expires_at: i64,
    pub verification_day: i64,
    pub nonce: RequestNonce,
    pub proof_profile: ProofProfileId,
    pub policy: VerificationPolicyV1,
}
