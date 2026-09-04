use std::{collections::BTreeMap, sync::Arc};

use protocol::encode_base64url_no_pad;

use rand_core::{OsRng, RngCore};

use tokio::sync::Mutex;

use crate::{ISSUANCE_SESSION_LIFETIME_SECONDS, SubjectData};

#[derive(Clone)]
pub(crate) struct SessionStore {
    inner: Arc<Mutex<BTreeMap<String, SessionRecord>>>,
}

struct SessionRecord {
    subject: SubjectData,

    expires_at: i64,
}

pub(crate) struct CreatedSession {
    pub id: String,

    pub expires_at: i64,
}

impl SessionStore {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub(crate) async fn create(&self, subject: SubjectData, now: i64) -> CreatedSession {
        let mut bytes = [0_u8; 32];

        OsRng.fill_bytes(&mut bytes);

        let id = encode_base64url_no_pad(&bytes);

        let expires_at = now + ISSUANCE_SESSION_LIFETIME_SECONDS;

        self.inner.lock().await.insert(
            id.clone(),
            SessionRecord {
                subject,
                expires_at,
            },
        );

        CreatedSession { id, expires_at }
    }

    /// removes the session before signing so two concurrent requests can never
    /// issue twice from one authenticated session.
    pub(crate) async fn take(&self, id: &str, now: i64) -> Option<SubjectData> {
        let session = self.inner.lock().await.remove(id)?;

        if now > session.expires_at {
            return None;
        }

        Some(session.subject)
    }
}
