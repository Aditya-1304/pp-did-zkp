use std::fmt;

use serde::{Deserialize, Serialize};

use crate::errors::DomainModelError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RequestStatus {
    Issued,
    Consumed,
    Expired,
}

impl RequestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "ISSUED",
            Self::Consumed => "CONSUMED",
            Self::Expired => "EXPIRED",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Issued, Self::Consumed) | (Self::Issued, Self::Expired)
        )
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainModelError> {
        if self.can_transition_to(next) {
            return Ok(next);
        }

        Err(DomainModelError::InvalidRequestStatusTransition {
            from: self,
            to: next,
        })
    }
}

impl fmt::Display for RequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
