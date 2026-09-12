use serde::{Deserialize, Serialize};

use crate::{IssuerDefinitionDigest, VerificationMethodId};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationStateV1 {
    pub version: String,

    pub issuer_definition_digest: IssuerDefinitionDigest,

    pub sequence_number: i64,

    pub updated_at: i64,

    pub accumulator: String,

    pub signature_verification_method: VerificationMethodId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationStateSignatureV1 {
    pub algorithm: String,

    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationStateEnvelopeV1 {
    pub state: RevocationStateV1,

    pub state_digest: String,

    pub signature: RevocationStateSignatureV1,
}
