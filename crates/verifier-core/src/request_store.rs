use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use domain_model::{
    RequestId, RequestStatus, VerificationRequestB7StateV1, VerificationRequestStateV1,
    VerificationResultV1, VerifierRequestB7EnvelopeV1, VerifierRequestEnvelopeV1,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::VerifierCoreError;

const DATABASE_VERSION: i64 = 1;

const SCHEMA: &str = r#"
CREATE TABLE verification_requests (
    request_id TEXT PRIMARY KEY,
    canonical_request_json BLOB NOT NULL,
    request_digest TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ISSUED', 'CONSUMED', 'EXPIRED')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE INDEX verification_requests_status_idx
ON verification_requests(status);
"#;

/// Demo/application extension.
///
/// The frozen verification-request schema remains unchanged. This table stores
/// only the safe VerificationResultV1 returned by the verifier. It never stores
/// credentials, holder secrets, presentation bytes, revocation identifiers or
/// witness material.
const RESULT_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS verification_results (
    request_id TEXT PRIMARY KEY
        REFERENCES verification_requests(request_id)
        ON DELETE CASCADE,
    result_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"#;

/// B7 requests use separate tables so their signed freshness and
/// non-revocation requirement can never be interpreted as a V1 policy.
const B7_REQUEST_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS verification_requests_b7 (
    request_id TEXT PRIMARY KEY,
    canonical_request_json BLOB NOT NULL,
    request_digest TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ISSUED', 'CONSUMED', 'EXPIRED')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);

CREATE TABLE IF NOT EXISTS verification_results_b7 (
    request_id TEXT PRIMARY KEY
        REFERENCES verification_requests_b7(request_id)
        ON DELETE CASCADE,
    result_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"#;

/// Stores the verifier's durable high-water mark for each authenticated issuer definition.
const REVOCATION_STATE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS revocation_state_high_water (
    issuer_definition_digest TEXT PRIMARY KEY,
    sequence_number INTEGER NOT NULL CHECK(sequence_number >= 0),
    state_digest TEXT NOT NULL,
    updated_at INTEGER NOT NULL CHECK(updated_at >= 0)
);
"#;

#[derive(Clone)]
pub(crate) struct RequestStore {
    path: PathBuf,
}

pub(crate) struct StoredRequest {
    pub envelope: VerifierRequestEnvelopeV1,
    pub status: RequestStatus,
}

pub(crate) struct StoredRequestB7 {
    pub envelope: VerifierRequestB7EnvelopeV1,
    pub status: RequestStatus,
}

impl RequestStore {
    pub(crate) fn create_new(path: &Path) -> Result<Self, VerifierCoreError> {
        if path.exists() {
            return Err(VerifierCoreError::StateAlreadyExists);
        }

        let connection = Connection::open(path)?;

        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

        configure(&connection)?;

        connection.execute_batch(SCHEMA)?;
        connection.execute_batch(RESULT_SCHEMA)?;
        connection.execute_batch(B7_REQUEST_SCHEMA)?;
        connection.execute_batch(REVOCATION_STATE_SCHEMA)?;

        connection.pragma_update(None, "user_version", DATABASE_VERSION)?;

        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub(crate) fn open_existing(path: &Path) -> Result<Self, VerifierCoreError> {
        if !path.is_file() {
            return Err(VerifierCoreError::StateMissing);
        }

        let connection = Connection::open(path)?;
        configure(&connection)?;

        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;

        if version != DATABASE_VERSION {
            return Err(VerifierCoreError::StateMalformed);
        }

        // Backwards-compatible demo extension for verifier databases created
        // before browser-side result retrieval was added.
        connection.execute_batch(RESULT_SCHEMA)?;
        connection.execute_batch(B7_REQUEST_SCHEMA)?;
        connection.execute_batch(REVOCATION_STATE_SCHEMA)?;

        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub(crate) fn insert(
        &self,
        envelope: &VerifierRequestEnvelopeV1,
    ) -> Result<(), VerifierCoreError> {
        let canonical = protocol::canonicalize_request_v1(&envelope.request)?;
        let digest = protocol::request_digest(&envelope.request)?;

        if envelope.request_digest != digest.to_base64url() {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        let envelope_json =
            serde_json::to_string(envelope).map_err(|_| VerifierCoreError::StateMalformed)?;

        let connection = self.connection()?;

        connection.execute(
            r#"
            INSERT INTO verification_requests (
                request_id,
                canonical_request_json,
                request_digest,
                envelope_json,
                status,
                created_at,
                expires_at,
                consumed_at
            )
            VALUES (
                ?1,
                ?2,
                ?3,
                ?4,
                'ISSUED',
                ?5,
                ?6,
                NULL
            )
            "#,
            params![
                envelope.request.request_id.as_str(),
                canonical,
                envelope.request_digest,
                envelope_json,
                envelope.request.created_at,
                envelope.request.expires_at,
            ],
        )?;

        Ok(())
    }

    pub(crate) fn insert_b7(
        &self,
        envelope: &VerifierRequestB7EnvelopeV1,
    ) -> Result<(), VerifierCoreError> {
        let canonical = protocol::canonicalize_request_b7_v1(&envelope.request)?;
        let digest = protocol::request_digest_b7_v1(&envelope.request)?;

        if envelope.request_digest != digest.to_base64url() {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        let envelope_json =
            serde_json::to_string(envelope).map_err(|_| VerifierCoreError::StateMalformed)?;
        let connection = self.connection()?;
        connection.execute(
            r#"
            INSERT INTO verification_requests_b7 (
                request_id, canonical_request_json, request_digest, envelope_json,
                status, created_at, expires_at, consumed_at
            ) VALUES (?1, ?2, ?3, ?4, 'ISSUED', ?5, ?6, NULL)
            "#,
            params![
                envelope.request.base_request.request_id.as_str(),
                canonical,
                envelope.request_digest,
                envelope_json,
                envelope.request.base_request.created_at,
                envelope.request.base_request.expires_at,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn load(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<StoredRequest, VerifierCoreError> {
        let connection = self.connection()?;

        let row = connection
            .query_row(
                r#"
                SELECT
                    canonical_request_json,
                    request_digest,
                    envelope_json,
                    status,
                    created_at,
                    expires_at
                FROM verification_requests
                WHERE request_id = ?1
                "#,
                params![request_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or(VerifierCoreError::RequestNotFound)?;

        let (stored_canonical, stored_digest, envelope_json, status, created_at, expires_at) = row;

        let mut status = parse_status(&status)?;

        if status == RequestStatus::Issued && now > expires_at {
            connection.execute(
                r#"
                UPDATE verification_requests
                SET status = 'EXPIRED'
                WHERE request_id = ?1
                  AND status = 'ISSUED'
                "#,
                params![request_id.as_str()],
            )?;

            status = RequestStatus::Expired;
        }

        let envelope = serde_json::from_str::<VerifierRequestEnvelopeV1>(&envelope_json)
            .map_err(|_| VerifierCoreError::RequestStoreCorrupt)?;

        if envelope.request.request_id != *request_id
            || envelope.request.created_at != created_at
            || envelope.request.expires_at != expires_at
        {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        let canonical = protocol::canonicalize_request_v1(&envelope.request)?;
        let digest = protocol::request_digest(&envelope.request)?.to_base64url();

        if canonical != stored_canonical
            || digest != stored_digest
            || envelope.request_digest != stored_digest
        {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        Ok(StoredRequest { envelope, status })
    }

    pub(crate) fn state(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<VerificationRequestStateV1, VerifierCoreError> {
        let stored = self.load(request_id, now)?;

        Ok(VerificationRequestStateV1 {
            envelope: stored.envelope,
            status: stored.status,
        })
    }

    pub(crate) fn load_b7(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<StoredRequestB7, VerifierCoreError> {
        let connection = self.connection()?;
        let row = connection
            .query_row(
                r#"
                SELECT canonical_request_json, request_digest, envelope_json,
                       status, created_at, expires_at
                FROM verification_requests_b7
                WHERE request_id = ?1
                "#,
                params![request_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or(VerifierCoreError::RequestNotFound)?;

        let (stored_canonical, stored_digest, envelope_json, status, created_at, expires_at) = row;
        let mut status = parse_status(&status)?;
        if status == RequestStatus::Issued && now > expires_at {
            connection.execute(
                "UPDATE verification_requests_b7 SET status = 'EXPIRED' WHERE request_id = ?1 AND status = 'ISSUED'",
                params![request_id.as_str()],
            )?;
            status = RequestStatus::Expired;
        }

        let envelope = serde_json::from_str::<VerifierRequestB7EnvelopeV1>(&envelope_json)
            .map_err(|_| VerifierCoreError::RequestStoreCorrupt)?;
        let request = &envelope.request;
        if request.base_request.request_id != *request_id
            || request.base_request.created_at != created_at
            || request.base_request.expires_at != expires_at
        {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        let canonical = protocol::canonicalize_request_b7_v1(request)?;
        let digest = protocol::request_digest_b7_v1(request)?.to_base64url();
        if canonical != stored_canonical
            || digest != stored_digest
            || envelope.request_digest != stored_digest
        {
            return Err(VerifierCoreError::RequestStoreCorrupt);
        }

        Ok(StoredRequestB7 { envelope, status })
    }

    pub(crate) fn state_b7(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<VerificationRequestB7StateV1, VerifierCoreError> {
        let stored = self.load_b7(request_id, now)?;
        Ok(VerificationRequestB7StateV1 {
            envelope: stored.envelope,
            status: stored.status,
        })
    }

    /// Atomically performs:
    ///
    /// 1. ISSUED -> CONSUMED
    /// 2. persistence of the corresponding safe VerificationResultV1
    ///
    /// Either both operations commit or neither operation commits.
    pub(crate) fn consume_with_result(
        &self,
        request_id: &RequestId,
        now: i64,
        result: &VerificationResultV1,
    ) -> Result<bool, VerifierCoreError> {
        let result_json =
            serde_json::to_string(result).map_err(|_| VerifierCoreError::StateMalformed)?;

        let mut connection = self.connection()?;

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let changed = transaction.execute(
            r#"
            UPDATE verification_requests
            SET
                status = 'CONSUMED',
                consumed_at = ?1
            WHERE request_id = ?2
              AND status = 'ISSUED'
              AND expires_at >= ?1
            "#,
            params![now, request_id.as_str()],
        )?;

        if changed != 1 {
            transaction.rollback()?;
            return Ok(false);
        }

        transaction.execute(
            r#"
            INSERT INTO verification_results (
                request_id,
                result_json,
                created_at
            )
            VALUES (?1, ?2, ?3)
            "#,
            params![request_id.as_str(), result_json, now],
        )?;

        transaction.commit()?;

        Ok(true)
    }

    pub(crate) fn consume_b7_with_result(
        &self,
        request_id: &RequestId,
        now: i64,
        result: &VerificationResultV1,
    ) -> Result<bool, VerifierCoreError> {
        let result_json =
            serde_json::to_string(result).map_err(|_| VerifierCoreError::StateMalformed)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = transaction.execute(
            r#"
            UPDATE verification_requests_b7
            SET status = 'CONSUMED', consumed_at = ?1
            WHERE request_id = ?2 AND status = 'ISSUED' AND expires_at >= ?1
            "#,
            params![now, request_id.as_str()],
        )?;
        if changed != 1 {
            transaction.rollback()?;
            return Ok(false);
        }
        transaction.execute(
            r#"
            INSERT INTO verification_results_b7 (request_id, result_json, created_at)
            VALUES (?1, ?2, ?3)
            "#,
            params![request_id.as_str(), result_json, now],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub(crate) fn result(
        &self,
        request_id: &RequestId,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        let connection = self.connection()?;

        let result_json = connection
            .query_row(
                r#"
                SELECT result_json
                FROM verification_results
                WHERE request_id = ?1
                "#,
                params![request_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or(VerifierCoreError::VerificationResultNotAvailable)?;

        serde_json::from_str::<VerificationResultV1>(&result_json)
            .map_err(|_| VerifierCoreError::RequestStoreCorrupt)
    }

    pub(crate) fn result_b7(
        &self,
        request_id: &RequestId,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        let connection = self.connection()?;
        let result_json = connection
            .query_row(
                "SELECT result_json FROM verification_results_b7 WHERE request_id = ?1",
                params![request_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or(VerifierCoreError::VerificationResultNotAvailable)?;
        serde_json::from_str::<VerificationResultV1>(&result_json)
            .map_err(|_| VerifierCoreError::RequestStoreCorrupt)
    }

    /// Atomically records an authenticated revocation state unless it moves
    /// the issuer definition's accepted sequence or update time backwards.
    pub(crate) fn accept_revocation_state_snapshot(
        &self,
        issuer_definition_digest: &str,
        sequence_number: i64,
        state_digest: &str,
        updated_at: i64,
    ) -> Result<(), VerifierCoreError> {
        if issuer_definition_digest.is_empty()
            || state_digest.is_empty()
            || sequence_number < 0
            || updated_at < 0
        {
            return Err(VerifierCoreError::RevocationStateInvalid);
        }

        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous = transaction
            .query_row(
                r#"
                SELECT sequence_number, state_digest, updated_at
                FROM revocation_state_high_water
                WHERE issuer_definition_digest = ?1
                "#,
                params![issuer_definition_digest],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;

        if let Some((previous_sequence, previous_digest, previous_updated_at)) = previous {
            if sequence_number < previous_sequence || updated_at < previous_updated_at {
                return Err(VerifierCoreError::RevocationStateRollback);
            }

            if sequence_number == previous_sequence
                && (state_digest != previous_digest || updated_at != previous_updated_at)
            {
                return Err(VerifierCoreError::RevocationStateConflict);
            }

            if sequence_number == previous_sequence {
                transaction.commit()?;
                return Ok(());
            }
        }

        transaction.execute(
            r#"
            INSERT INTO revocation_state_high_water (
                issuer_definition_digest,
                sequence_number,
                state_digest,
                updated_at
            )
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(issuer_definition_digest) DO UPDATE SET
                sequence_number = excluded.sequence_number,
                state_digest = excluded.state_digest,
                updated_at = excluded.updated_at
            "#,
            params![
                issuer_definition_digest,
                sequence_number,
                state_digest,
                updated_at
            ],
        )?;
        transaction.commit()?;

        Ok(())
    }

    fn connection(&self) -> Result<Connection, VerifierCoreError> {
        let connection = Connection::open(&self.path)?;
        configure(&connection)?;

        Ok(connection)
    }
}

fn configure(connection: &Connection) -> Result<(), VerifierCoreError> {
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.pragma_update(None, "foreign_keys", "ON")?;

    Ok(())
}

fn parse_status(status: &str) -> Result<RequestStatus, VerifierCoreError> {
    match status {
        "ISSUED" => Ok(RequestStatus::Issued),
        "CONSUMED" => Ok(RequestStatus::Consumed),
        "EXPIRED" => Ok(RequestStatus::Expired),
        _ => Err(VerifierCoreError::RequestStoreCorrupt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_revocation_high_water_rejects_rollback_and_sequence_conflict() {
        let directory = std::env::temp_dir().join(format!(
            "ppdidzkp-verifier-revocation-store-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("temporary verifier directory should be created");
        let database_path = directory.join("verification-requests.db");

        // Model a verifier database created before the high-water schema existed.
        let connection =
            Connection::open(&database_path).expect("legacy request database should be created");
        configure(&connection).expect("legacy request database should be configured");
        connection
            .execute_batch(SCHEMA)
            .expect("legacy request schema should be created");
        connection
            .pragma_update(None, "user_version", DATABASE_VERSION)
            .expect("legacy database version should be recorded");
        drop(connection);

        let store = RequestStore::open_existing(&database_path)
            .expect("opening a legacy database should add the high-water schema");
        store
            .accept_revocation_state_snapshot("definition-a", 8, "digest-eight", 100)
            .expect("the first authenticated state should be accepted");
        drop(store);

        let store = RequestStore::open_existing(&database_path)
            .expect("request store should reopen with its revocation high-water state");

        assert!(matches!(
            store.accept_revocation_state_snapshot("definition-a", 7, "digest-seven", 101),
            Err(VerifierCoreError::RevocationStateRollback)
        ));
        assert!(matches!(
            store.accept_revocation_state_snapshot("definition-a", 8, "different-digest", 101),
            Err(VerifierCoreError::RevocationStateConflict)
        ));
        store
            .accept_revocation_state_snapshot("definition-a", 9, "digest-nine", 102)
            .expect("a strictly newer state should advance the high-water record");

        drop(store);
        fs::remove_dir_all(directory).expect("temporary verifier directory should be removed");
    }
}
