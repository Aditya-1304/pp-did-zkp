use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::errors::{DomainModelError, DomainValueKind, ensure_non_empty};

macro_rules! define_non_empty_string_type {
    ($name:ident, $kind:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, DomainModelError> {
                let value = value.into();

                ensure_non_empty(&value, $kind)?;

                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = DomainModelError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = DomainModelError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.into_inner()
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;

                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_non_empty_string_type!(RequestId, DomainValueKind::RequestId);

define_non_empty_string_type!(Did, DomainValueKind::Did);

define_non_empty_string_type!(Audience, DomainValueKind::Audience);

define_non_empty_string_type!(PolicyId, DomainValueKind::PolicyId);

define_non_empty_string_type!(CredentialProfileId, DomainValueKind::CredentialProfileId);

define_non_empty_string_type!(ProofProfileId, DomainValueKind::ProofProfileId);

define_non_empty_string_type!(VerificationMethodId, DomainValueKind::VerificationMethodId);
