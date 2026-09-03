//! narrow did document model used by the project identity layer
//!
//! the project needs only verification methods backed by public jwks and the
//! authentication/assertion relationships used by verifier requests and issuer
//! credential definitions. unrelated did document properties remain ignored.

use std::collections::BTreeSet;

use domain_model::{Did, VerificationMethodId};

use serde::{Deserialize, Serialize};

use crate::DidResolverError;

/// public jwk carried by the supported did verification methods.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

/// one did verification method.
///
/// key interpretation is deliberately deferred to the component that knows the
/// required algorithm. this crate only models and validates the did structure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub id: VerificationMethodId,

    #[serde(rename = "type")]
    pub method_type: String,

    pub controller: Did,

    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: PublicKeyJwk,
}

/// did relationships may reference a top-level method or embed one directly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VerificationRelationshipEntry {
    Reference(String),
    Embedded(VerificationMethod),
}

/// the two did relationships used by the mandatory protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationRelationship {
    Authentication,
    AssertionMethod,
}

impl VerificationRelationship {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",

            Self::AssertionMethod => "assertionMethod",
        }
    }
}

/// project subset of a did document.
///
/// unknown did properties are intentionally ignored so normal service and
/// metadata fields do not make an otherwise valid document unparsable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidDocument {
    pub id: Did,

    #[serde(default, rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,

    #[serde(default)]
    pub authentication: Vec<VerificationRelationshipEntry>,

    #[serde(default, rename = "assertionMethod")]
    pub assertion_method: Vec<VerificationRelationshipEntry>,
}

impl DidDocument {
    /// validates project-critical verification-method structure.
    pub fn validate(&self) -> Result<(), DidResolverError> {
        let mut ids = BTreeSet::new();

        for method in &self.verification_method {
            self.validate_method(method)?;

            if !ids.insert(method.id.as_str().to_owned()) {
                return Err(DidResolverError::DuplicateVerificationMethod {
                    id: method.id.as_str().to_owned(),
                });
            }
        }

        self.validate_relationship(&self.authentication)?;

        self.validate_relationship(&self.assertion_method)?;

        Ok(())
    }

    /// returns the requested key only when the did document authorizes it for
    /// the exact protocol relationship.
    pub fn verification_method_for_relationship(
        &self,
        id: &VerificationMethodId,
        relationship: VerificationRelationship,
    ) -> Result<&VerificationMethod, DidResolverError> {
        let entries = match relationship {
            VerificationRelationship::Authentication => &self.authentication,

            VerificationRelationship::AssertionMethod => &self.assertion_method,
        };

        for entry in entries {
            match entry {
                VerificationRelationshipEntry::Reference(reference) if reference == id.as_str() => {
                    return self
                        .verification_method
                        .iter()
                        .find(|method| method.id.as_str() == id.as_str())
                        .ok_or_else(|| DidResolverError::MissingVerificationMethod {
                            id: id.as_str().to_owned(),
                        });
                }

                VerificationRelationshipEntry::Embedded(method)
                    if method.id.as_str() == id.as_str() =>
                {
                    return Ok(method);
                }

                _ => {}
            }
        }

        Err(DidResolverError::WrongVerificationRelationship {
            verification_method: id.as_str().to_owned(),

            relationship: relationship.as_str(),
        })
    }

    fn validate_method(&self, method: &VerificationMethod) -> Result<(), DidResolverError> {
        let expected_prefix = format!("{}#", self.id);

        if !method.id.as_str().starts_with(&expected_prefix) {
            return Err(DidResolverError::InvalidVerificationMethodId {
                id: method.id.as_str().to_owned(),
            });
        }

        if method.controller != self.id {
            return Err(DidResolverError::VerificationMethodControllerMismatch {
                id: method.id.as_str().to_owned(),

                controller: method.controller.as_str().to_owned(),

                expected_controller: self.id.as_str().to_owned(),
            });
        }

        if method.method_type.trim().is_empty()
            || method.public_key_jwk.kty.trim().is_empty()
            || method.public_key_jwk.crv.trim().is_empty()
            || method.public_key_jwk.x.trim().is_empty()
        {
            return Err(DidResolverError::MalformedVerificationMethod {
                id: method.id.as_str().to_owned(),
            });
        }

        Ok(())
    }

    fn validate_relationship(
        &self,
        entries: &[VerificationRelationshipEntry],
    ) -> Result<(), DidResolverError> {
        for entry in entries {
            match entry {
                VerificationRelationshipEntry::Reference(id) => {
                    if !id.starts_with("did:") {
                        return Err(DidResolverError::InvalidVerificationMethodId {
                            id: id.clone(),
                        });
                    }

                    if !self
                        .verification_method
                        .iter()
                        .any(|method| method.id.as_str() == id)
                    {
                        return Err(DidResolverError::MissingVerificationMethod { id: id.clone() });
                    }
                }

                VerificationRelationshipEntry::Embedded(method) => {
                    self.validate_method(method)?;
                }
            }
        }

        Ok(())
    }
}
