
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use domain_model::{
    RequestId, RequestStatus, VerificationRequestStateV1, VerificationResultV1,
    VerifierRequestEnvelopeV1,
};

use rusqlite::{
    Connection, OptionalExtension, TransactionBehavior, params,
};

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

/*
 * Demo/application extension.
 *
 * This is intentionally separate from the frozen canonical
 * verification-request schema.
 *
 * It stores only VerificationResultV1. It never stores:
 * - credentials
 * - holder link secrets
 * - presentation bytes
 * - revocation identifiers
 * - witnesses
 *
 * CREATE TABLE IF NOT EXISTS keeps this backwards-compatible
 * with verifier databases created before the demo frontend
 * result page existed.
 */
const RESULT_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS verification_results (
    request_id TEXT PRIMARY KEY
        REFERENCES verification_requests(request_id)
        ON DELETE CASCADE,

    result_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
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

impl RequestStore {
    pub(crate) fn create_new(
        path: &Path,
    ) -> Result<Self, VerifierCoreError> {
        if path.exists() {
            return Err(
                VerifierCoreError::StateAlreadyExists,
            );
        }

        let connection =
            Connection::open(path)?;

        #[cfg(unix)]
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(0o600),
        )?;

        configure(&connection)?;

        connection.execute_batch(
            SCHEMA,
        )?;

        connection.execute_batch(
            RESULT_SCHEMA,
        )?;

        connection.pragma_update(
            None,
            "user_version",
            DATABASE_VERSION,
        )?;

        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub(crate) fn open_existing(
        path: &Path,
    ) -> Result<Self, VerifierCoreError> {
        if !path.is_file() {
            return Err(
                VerifierCoreError::StateMissing,
            );
        }

        let connection =
            Connection::open(path)?;

        configure(&connection)?;

        let version: i64 =
            connection.query_row(
                "PRAGMA user_version",
                [],
                |row| row.get(0),
            )?;

        if version != DATABASE_VERSION {
            return Err(
                VerifierCoreError::StateMalformed,
            );
        }

        /*
         * Backwards-compatible demo extension.
         *
         * Existing Milestone verifier DBs remain valid.
         * We only create the result table if it does not
         * already exist.
         */
        connection.execute_batch(
            RESULT_SCHEMA,
        )?;

        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub(crate) fn insert(
        &self,
        envelope: &VerifierRequestEnvelopeV1,
    ) -> Result<(), VerifierCoreError> {
        let canonical =
            protocol::canonicalize_request_v1(
                &envelope.request,
            )?;

        let digest =
            protocol::request_digest(
                &envelope.request,
            )?;

        if envelope.request_digest
            != digest.to_base64url()
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        let envelope_json =
            serde_json::to_string(
                envelope,
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMalformed
                },
            )?;

        let connection =
            self.connection()?;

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
                envelope
                    .request
                    .request_id
                    .as_str(),
                canonical,
                envelope.request_digest,
                envelope
                    .request
                    .created_at,
                envelope
                    .request
                    .expires_at,
            ],
        )?;

        Ok(())
    }

    pub(crate) fn load(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<
        StoredRequest,
        VerifierCoreError,
    > {
        let connection =
            self.connection()?;

        let row =
            connection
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
                    params![
                        request_id.as_str()
                    ],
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
                .ok_or(
                    VerifierCoreError::RequestNotFound,
                )?;

        let (
            stored_canonical,
            stored_digest,
            envelope_json,
            status,
            created_at,
            expires_at,
        ) = row;

        let mut status =
            parse_status(&status)?;

        if status
            == RequestStatus::Issued
            && now > expires_at
        {
            connection.execute(
                r#"
                UPDATE verification_requests
                SET status = 'EXPIRED'
                WHERE request_id = ?1
                  AND status = 'ISSUED'
                "#,
                params![
                    request_id.as_str()
                ],
            )?;

            status =
                RequestStatus::Expired;
        }

        let envelope =
            serde_json::from_str::<
                VerifierRequestEnvelopeV1,
            >(&envelope_json)
            .map_err(
                |_| {
                    VerifierCoreError::RequestStoreCorrupt
                },
            )?;

        if envelope
            .request
            .request_id
            != *request_id
            || envelope
                .request
                .created_at
                != created_at
            || envelope
                .request
                .expires_at
                != expires_at
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        let canonical =
            protocol::canonicalize_request_v1(
                &envelope.request,
            )?;

        let digest =
            protocol::request_digest(
                &envelope.request,
            )?
            .to_base64url();

        if canonical
            != stored_canonical
            || digest
                != stored_digest
            || envelope
                .request_digest
                != stored_digest
        {
            return Err(
                VerifierCoreError::RequestStoreCorrupt,
            );
        }

        Ok(StoredRequest {
            envelope,
            status,
        })
    }

    pub(crate) fn state(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<
        VerificationRequestStateV1,
        VerifierCoreError,
    > {
        let stored =
            self.load(
                request_id,
                now,
            )?;

        Ok(
            VerificationRequestStateV1 {
                envelope:
                    stored.envelope,

                status:
                    stored.status,
            },
        )
    }

    /*
     * Atomically:
     *
     * 1. ISSUED -> CONSUMED
     * 2. persists the safe VerificationResultV1
     *
     * If either operation fails, neither is committed.
     *
     * This is important because the demo browser must never
     * observe CONSUMED while the corresponding result was lost.
     */
    pub(crate) fn consume_with_result(
        &self,
        request_id: &RequestId,
        now: i64,
        result: &VerificationResultV1,
    ) -> Result<bool, VerifierCoreError> {
        let result_json =
            serde_json::to_string(
                result,
            )
            .map_err(
                |_| {
                    VerifierCoreError::StateMalformed
                },
            )?;

        let mut connection =
            self.connection()?;

        let transaction =
            connection
                .transaction_with_behavior(
                    TransactionBehavior::Immediate,
                )?;

        let changed =
            transaction.execute(
                r#"
                UPDATE verification_requests
                SET
                    status = 'CONSUMED',
                    consumed_at = ?1
                WHERE request_id = ?2
                  AND status = 'ISSUED'
                  AND expires_at >= ?1
                "#,
                params![
                    now,
                    request_id.as_str(),
                ],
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
            params![
                request_id.as_str(),
                result_json,
                now,
            ],
        )?;

        transaction.commit()?;

        Ok(true)
    }

    pub(crate) fn result(
        &self,
        request_id: &RequestId,
    ) -> Result<
        VerificationResultV1,
        VerifierCoreError,
    > {
        let connection =
            self.connection()?;

        let result_json =
            connection
                .query_row(
                    r#"
                    SELECT result_json
                    FROM verification_results
                    WHERE request_id = ?1
                    "#,
                    params![
                        request_id.as_str()
                    ],
                    |row| {
                        row.get::<_, String>(0)
                    },
                )
                .optional()?
                .ok_or(
                    VerifierCoreError::
                        VerificationResultNotAvailable,
                )?;

        serde_json::from_str::<
            VerificationResultV1,
        >(&result_json)
        .map_err(
            |_| {
                VerifierCoreError::
                    RequestStoreCorrupt
            },
        )
    }

    fn connection(
        &self,
    ) -> Result<
        Connection,
        VerifierCoreError,
    > {
        let connection =
            Connection::open(
                &self.path,
            )?;

        configure(&connection)?;

        Ok(connection)
    }
}

fn configure(
    connection: &Connection,
) -> Result<(), VerifierCoreError> {
    connection.busy_timeout(
        Duration::from_secs(5),
    )?;

    connection.pragma_update(
        None,
        "journal_mode",
        "WAL",
    )?;

    connection.pragma_update(
        None,
        "synchronous",
        "FULL",
    )?;

    connection.pragma_update(
        None,
        "foreign_keys",
        "ON",
    )?;

    Ok(())
}

fn parse_status(
    status: &str,
) -> Result<
    RequestStatus,
    VerifierCoreError,
> {
    match status {
        "ISSUED" => {
            Ok(RequestStatus::Issued)
        }

        "CONSUMED" => {
            Ok(RequestStatus::Consumed)
        }

        "EXPIRED" => {
            Ok(RequestStatus::Expired)
        }

        _ => Err(
            VerifierCoreError::
                RequestStoreCorrupt,
        ),
    }
}