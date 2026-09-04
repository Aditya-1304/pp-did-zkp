use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusqlite::{Connection, OpenFlags, params};

use uuid::Uuid;

use zeroize::Zeroizing;

use crate::{
    DATABASE_SCHEMA_VERSION, KDF_ALGORITHM, KDF_ITERATIONS, KDF_MEMORY_KIB, KDF_OUTPUT_BYTES,
    KDF_PARALLELISM, KDF_SALT_BYTES, RECORD_VERSION, RecordType, VaultKey, VaultMetadata,
    WalletError, decrypt_record, derive_vault_key, encrypt_record, generate_salt,
    validate_kdf_metadata,
};

const KEY_CHECK_PLAINTEXT: &[u8] = b"PPDIDZKP-WALLET-KEY-CHECK-V1";

const SCHEMA: &str = r#"
CREATE TABLE vault_meta (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    vault_version TEXT NOT NULL,
    vault_id TEXT NOT NULL UNIQUE,

    kdf_algorithm TEXT NOT NULL,
    kdf_salt BLOB NOT NULL CHECK(length(kdf_salt) = 16),
    kdf_memory_kib INTEGER NOT NULL,
    kdf_iterations INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    kdf_output_bytes INTEGER NOT NULL,

    created_at INTEGER NOT NULL
);

CREATE TABLE encrypted_records (
    record_id TEXT PRIMARY KEY,
    record_type TEXT NOT NULL,
    record_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX encrypted_records_type_idx
ON encrypted_records(record_type);

CREATE TABLE cached_public_objects (
    object_digest TEXT PRIMARY KEY,
    object_type TEXT NOT NULL,
    json TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER
);
"#;

pub(crate) struct DecryptedRecord {
    pub record_id: String,

    pub record_type: RecordType,

    pub plaintext: Zeroizing<Vec<u8>>,
}

struct StoredEncryptedRecord {
    record_id: String,

    record_type: String,

    record_version: i64,

    nonce: Vec<u8>,

    ciphertext: Vec<u8>,
}

pub(crate) struct WalletVault {
    connection: Connection,

    metadata: VaultMetadata,

    key: Option<VaultKey>,
}

impl WalletVault {
    pub(crate) fn create(path: &Path, password: &str) -> Result<Self, WalletError> {
        if path.exists() {
            return Err(WalletError::VaultAlreadyExists);
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let result = Self::create_inner(path, password);

        if result.is_err() {
            Self::remove_files(path);
        }

        result
    }

    fn create_inner(path: &Path, password: &str) -> Result<Self, WalletError> {
        if password.is_empty() {
            return Err(WalletError::EmptyPassword);
        }

        let connection = Connection::open(path)?;

        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

        configure_connection(&connection)?;

        connection.execute_batch(SCHEMA)?;

        connection.pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)?;

        let salt = generate_salt();

        let metadata = VaultMetadata {
            kdf_salt: salt,

            kdf_memory_kib: KDF_MEMORY_KIB,

            kdf_iterations: KDF_ITERATIONS,

            kdf_parallelism: KDF_PARALLELISM,
        };

        let created_at = unix_seconds()?;

        connection.execute(
            r#"
            INSERT INTO vault_meta (
                id,
                vault_version,
                vault_id,
                kdf_algorithm,
                kdf_salt,
                kdf_memory_kib,
                kdf_iterations,
                kdf_parallelism,
                kdf_output_bytes,
                created_at
            )
            VALUES (
                1,
                ?1,
                ?2,
                ?3,
                ?4,
                ?5,
                ?6,
                ?7,
                ?8,
                ?9
            )
            "#,
            params![
                crate::VAULT_VERSION,
                Uuid::new_v4().to_string(),
                KDF_ALGORITHM,
                metadata.kdf_salt.as_slice(),
                i64::from(metadata.kdf_memory_kib),
                i64::from(metadata.kdf_iterations),
                i64::from(metadata.kdf_parallelism),
                i64::from(KDF_OUTPUT_BYTES),
                created_at,
            ],
        )?;

        let key = derive_vault_key(password, &metadata.kdf_salt, &metadata)?;

        let vault = Self {
            connection,
            metadata,
            key: Some(key),
        };

        vault.insert_singleton_record(RecordType::KeyCheck, KEY_CHECK_PLAINTEXT)?;

        Ok(vault)
    }

    pub(crate) fn open(path: &Path) -> Result<Self, WalletError> {
        if !path.is_file() {
            return Err(WalletError::VaultMissing);
        }

        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;

        configure_connection(&connection)?;

        let schema_version: i64 =
            connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;

        if schema_version != DATABASE_SCHEMA_VERSION {
            return Err(WalletError::InvalidVaultSchema);
        }

        let metadata = load_metadata(&connection)?;

        validate_kdf_metadata(&metadata)?;

        Ok(Self {
            connection,
            metadata,
            key: None,
        })
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    pub(crate) fn unlock(&mut self, password: &str) -> Result<(), WalletError> {
        if self.key.is_some() {
            return Err(WalletError::WalletAlreadyUnlocked);
        }

        let candidate = derive_vault_key(password, &self.metadata.kdf_salt, &self.metadata)?;

        let check = match self.read_singleton_with_key(RecordType::KeyCheck, &candidate) {
            Ok(value) => value,

            Err(WalletError::RecordAuthenticationFailed) => {
                return Err(WalletError::VaultAuthenticationFailed);
            }

            Err(error) => return Err(error),
        };

        if check.as_slice() != KEY_CHECK_PLAINTEXT {
            return Err(WalletError::VaultAuthenticationFailed);
        }

        self.key = Some(candidate);

        Ok(())
    }

    pub(crate) fn lock(&mut self) {
        // dropping VaultKey zeroizes the derived 32-byte key.
        self.key = None;
    }

    pub(crate) fn insert_record(
        &self,
        record_type: RecordType,
        plaintext: &[u8],
    ) -> Result<String, WalletError> {
        let key = self.key.as_ref().ok_or(WalletError::WalletLocked)?;

        let record_id = Uuid::new_v4().to_string();

        let encrypted = encrypt_record(key, record_type, &record_id, RECORD_VERSION, plaintext)?;

        let now = unix_seconds()?;

        self.connection.execute(
            r#"
            INSERT INTO encrypted_records (
                record_id,
                record_type,
                record_version,
                nonce,
                ciphertext,
                created_at,
                updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            "#,
            params![
                record_id,
                record_type.as_str(),
                RECORD_VERSION,
                encrypted.nonce.as_slice(),
                encrypted.ciphertext,
                now,
            ],
        )?;

        Ok(record_id)
    }

    pub(crate) fn insert_singleton_record(
        &self,
        record_type: RecordType,
        plaintext: &[u8],
    ) -> Result<String, WalletError> {
        let count: i64 = self.connection.query_row(
            r#"
                    SELECT COUNT(*)
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
            params![record_type.as_str(),],
            |row| row.get(0),
        )?;

        if count != 0 {
            return Err(WalletError::DuplicateSingletonRecord {
                record_type: record_type.as_str(),
            });
        }

        self.insert_record(record_type, plaintext)
    }

    pub(crate) fn read_singleton_record(
        &self,
        record_type: RecordType,
    ) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        let key = self.key.as_ref().ok_or(WalletError::WalletLocked)?;

        self.read_singleton_with_key(record_type, key)
    }

    fn read_singleton_with_key(
        &self,
        record_type: RecordType,
        key: &VaultKey,
    ) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        let count: i64 = self.connection.query_row(
            r#"
                    SELECT COUNT(*)
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
            params![record_type.as_str(),],
            |row| row.get(0),
        )?;

        if count == 0 {
            return Err(WalletError::MissingSingletonRecord {
                record_type: record_type.as_str(),
            });
        }

        if count != 1 {
            return Err(WalletError::DuplicateSingletonRecord {
                record_type: record_type.as_str(),
            });
        }

        let stored = self.connection.query_row(
            r#"
                    SELECT
                        record_id,
                        record_type,
                        record_version,
                        nonce,
                        ciphertext
                    FROM encrypted_records
                    WHERE record_type = ?1
                    "#,
            params![record_type.as_str(),],
            |row| {
                Ok(StoredEncryptedRecord {
                    record_id: row.get(0)?,

                    record_type: row.get(1)?,

                    record_version: row.get(2)?,

                    nonce: row.get(3)?,

                    ciphertext: row.get(4)?,
                })
            },
        )?;

        decrypt_stored_record(key, stored).map(|record| record.plaintext)
    }

    /// returns every non-singleton encrypted record.
    ///
    /// querying all non-singletons instead of only known credential types means
    /// a tampered unknown record type cannot silently disappear from validation.
    pub(crate) fn application_records(&self) -> Result<Vec<DecryptedRecord>, WalletError> {
        let key = self.key.as_ref().ok_or(WalletError::WalletLocked)?;

        let mut statement = self.connection.prepare(
            r#"
                SELECT
                    record_id,
                    record_type,
                    record_version,
                    nonce,
                    ciphertext
                FROM encrypted_records
                WHERE record_type NOT IN (?1, ?2)
                ORDER BY created_at, record_id
                "#,
        )?;

        let rows = statement.query_map(
            params![
                RecordType::KeyCheck.as_str(),
                RecordType::HolderLinkSecret.as_str(),
            ],
            |row| {
                Ok(StoredEncryptedRecord {
                    record_id: row.get(0)?,

                    record_type: row.get(1)?,

                    record_version: row.get(2)?,

                    nonce: row.get(3)?,

                    ciphertext: row.get(4)?,
                })
            },
        )?;

        let stored = rows.collect::<Result<Vec<_>, _>>()?;

        drop(statement);

        stored
            .into_iter()
            .map(|record| decrypt_stored_record(key, record))
            .collect()
    }

    pub(crate) fn remove_files(path: &Path) {
        for candidate in [
            path.to_path_buf(),
            path_with_suffix(path, "-wal"),
            path_with_suffix(path, "-shm"),
        ] {
            match fs::remove_file(candidate) {
                Ok(()) => {}

                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}

                Err(_) => {}
            }
        }
    }
}

fn decrypt_stored_record(
    key: &VaultKey,
    stored: StoredEncryptedRecord,
) -> Result<DecryptedRecord, WalletError> {
    let record_type = RecordType::from_db(&stored.record_type)?;

    if stored.record_version != RECORD_VERSION {
        return Err(WalletError::UnsupportedRecordVersion {
            found: stored.record_version,
        });
    }

    let nonce: [u8; crate::record_crypto::RECORD_NONCE_BYTES] = stored
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::RecordStructureInvalid)?;

    let plaintext = decrypt_record(
        key,
        record_type,
        &stored.record_id,
        stored.record_version,
        &nonce,
        &stored.ciphertext,
    )?;

    Ok(DecryptedRecord {
        record_id: stored.record_id,

        record_type,

        plaintext,
    })
}

fn load_metadata(connection: &Connection) -> Result<VaultMetadata, WalletError> {
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM vault_meta", [], |row| row.get(0))?;

    if count != 1 {
        return Err(WalletError::InvalidVaultSchema);
    }

    let (
        vault_version,
        vault_id,
        kdf_algorithm,
        salt,
        memory_kib,
        iterations,
        parallelism,
        output_bytes,
    ): (String, String, String, Vec<u8>, i64, i64, i64, i64) = connection.query_row(
        r#"
            SELECT
                vault_version,
                vault_id,
                kdf_algorithm,
                kdf_salt,
                kdf_memory_kib,
                kdf_iterations,
                kdf_parallelism,
                kdf_output_bytes
            FROM vault_meta
            WHERE id = 1
            "#,
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ))
        },
    )?;

    if vault_version != crate::VAULT_VERSION {
        return Err(WalletError::UnsupportedVaultVersion {
            found: vault_version,
        });
    }

    if Uuid::parse_str(&vault_id).is_err() {
        return Err(WalletError::InvalidVaultSchema);
    }

    if kdf_algorithm != KDF_ALGORITHM || output_bytes != i64::from(KDF_OUTPUT_BYTES) {
        return Err(WalletError::UnsupportedKdfProfile);
    }

    let kdf_salt: [u8; KDF_SALT_BYTES] = salt
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::InvalidVaultSchema)?;

    let metadata = VaultMetadata {
        kdf_salt,

        kdf_memory_kib: u32::try_from(memory_kib)
            .map_err(|_| WalletError::UnsupportedKdfProfile)?,

        kdf_iterations: u32::try_from(iterations)
            .map_err(|_| WalletError::UnsupportedKdfProfile)?,

        kdf_parallelism: u32::try_from(parallelism)
            .map_err(|_| WalletError::UnsupportedKdfProfile)?,
    };

    validate_kdf_metadata(&metadata)?;

    Ok(metadata)
}

fn configure_connection(connection: &Connection) -> Result<(), WalletError> {
    connection.busy_timeout(Duration::from_secs(5))?;

    connection.pragma_update(None, "foreign_keys", "ON")?;

    connection.pragma_update(None, "journal_mode", "WAL")?;

    connection.pragma_update(None, "synchronous", "FULL")?;

    connection.pragma_update(None, "temp_store", "MEMORY")?;

    connection.pragma_update(None, "trusted_schema", "OFF")?;

    Ok(())
}

fn unix_seconds() -> Result<i64, WalletError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WalletError::InvalidVaultSchema)?
        .as_secs();

    i64::try_from(seconds).map_err(|_| WalletError::InvalidVaultSchema)
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value: OsString = path.as_os_str().to_os_string();

    value.push(suffix);

    PathBuf::from(value)
}
