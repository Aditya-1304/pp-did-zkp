use std::{
    fs,
    path::{Path, PathBuf},
};

use credential_profiles::{
    education::EducationCredentialData, employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    BbsCredential, HolderLinkSecret, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

use domain_model::{Did, IssuerDefinitionDigest};

use rusqlite::{Connection, params};

use uuid::Uuid;

use wallet_core::{WalletCore, WalletError};

const PASSWORD: &str = "correct horse battery staple";

const DEGREE_MARKER: &str = "PRIVATE-DEGREE-MARKER-51C3A7F4";

const FIELD_MARKER: &str = "PRIVATE-FIELD-MARKER-A2D7E930";

struct TestVault {
    directory: PathBuf,

    database: PathBuf,
}

impl TestVault {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir().join(format!("ppdidzkp-{label}-{}", Uuid::new_v4(),));

        fs::create_dir_all(&directory).unwrap();

        let database = directory.join("wallet.db");

        Self {
            directory,
            database,
        }
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn vault_rejects_wrong_password_persists_identity_and_credentials_and_leaks_no_plaintext() {
    let test = TestVault::new("restart");

    let wallet = WalletCore::create(&test.database, PASSWORD).unwrap();

    assert!(wallet.is_unlocked(),);

    let holder_secret = wallet.holder_link_secret().unwrap();

    let secret_before = holder_secret.export_for_encrypted_storage();

    let (education, employment) = issue_pair(&holder_secret);

    wallet
        .store_education_credential(
            Did::new("did:web:university.example").unwrap(),
            digest(0x11),
            education,
        )
        .unwrap();

    wallet
        .store_employment_credential(
            Did::new("did:web:employer.example").unwrap(),
            digest(0x22),
            employment,
        )
        .unwrap();

    let summaries = wallet.list_credential_summaries().unwrap();

    assert_eq!(summaries.len(), 2,);

    drop(wallet);

    let disk_bytes = read_sqlite_artifacts(&test.database);

    assert!(
        !contains_subslice(&disk_bytes, DEGREE_MARKER.as_bytes(),),
        "degree plaintext found in sqlite artifacts"
    );

    assert!(
        !contains_subslice(&disk_bytes, FIELD_MARKER.as_bytes(),),
        "field plaintext found in sqlite artifacts"
    );

    assert!(
        !contains_subslice(&disk_bytes, b"did:web:university.example",),
        "encrypted credential metadata leaked into sqlite plaintext"
    );

    assert!(
        !contains_subslice(&disk_bytes, &*secret_before,),
        "holder link secret appeared in sqlite artifacts"
    );

    let mut reopened = WalletCore::open(&test.database).unwrap();

    assert!(!reopened.is_unlocked(),);

    assert!(matches!(
        reopened.unlock("wrong password",),
        Err(WalletError::VaultAuthenticationFailed,)
    ));

    assert!(!reopened.is_unlocked(),);

    reopened.unlock(PASSWORD).unwrap();

    let secret_after = reopened
        .holder_link_secret()
        .unwrap()
        .export_for_encrypted_storage();

    assert_eq!(&*secret_before, &*secret_after,);

    let credentials = reopened.load_credentials().unwrap();

    assert_eq!(credentials.len(), 2,);
}

#[test]
fn tampered_credential_ciphertext_is_rejected_after_unlock() {
    let test = TestVault::new("tamper");

    let wallet = WalletCore::create(&test.database, PASSWORD).unwrap();

    let holder_secret = wallet.holder_link_secret().unwrap();

    let (education, _employment) = issue_pair(&holder_secret);

    let record_id = wallet
        .store_education_credential(
            Did::new("did:web:university.example").unwrap(),
            digest(0x11),
            education,
        )
        .unwrap();

    drop(wallet);

    let connection = Connection::open(&test.database).unwrap();

    let mut ciphertext: Vec<u8> = connection
        .query_row(
            r#"
                SELECT ciphertext
                FROM encrypted_records
                WHERE record_id = ?1
                "#,
            params![record_id,],
            |row| row.get(0),
        )
        .unwrap();

    assert!(!ciphertext.is_empty(),);

    ciphertext[0] ^= 0x80;

    connection
        .execute(
            r#"
            UPDATE encrypted_records
            SET ciphertext = ?1
            WHERE record_id = ?2
            "#,
            params![ciphertext, record_id,],
        )
        .unwrap();

    drop(connection);

    let mut reopened = WalletCore::open(&test.database).unwrap();

    reopened.unlock(PASSWORD).unwrap();

    assert!(matches!(
        reopened.list_credential_summaries(),
        Err(WalletError::RecordAuthenticationFailed,)
    ));
}

#[test]
fn locked_vault_does_not_release_holder_or_credential_data() {
    let test = TestVault::new("locked");

    let wallet = WalletCore::create(&test.database, PASSWORD).unwrap();

    drop(wallet);

    let locked = WalletCore::open(&test.database).unwrap();

    assert!(matches!(
        locked.holder_link_secret(),
        Err(WalletError::WalletLocked,)
    ));

    assert!(matches!(
        locked.list_credential_summaries(),
        Err(WalletError::WalletLocked,)
    ));
}

fn issue_pair(holder_secret: &HolderLinkSecret) -> (BbsCredential, BbsCredential) {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let education_request =
        prepare_education_blind_request(&education_public, holder_secret).unwrap();

    let (education_request, education_continuation) = education_request.into_parts();

    let education_response = blind_issue_education(
        &mut education_issuer,
        &education_request,
        "edu-wallet-00001",
        &EducationCredentialData {
            isced_level: 6,

            degree_name: DEGREE_MARKER.to_owned(),

            field_of_study: FIELD_MARKER.to_owned(),

            graduation_day: 20_300,

            valid_from_day: 20_454,

            valid_until_day: 20_818,
        },
    )
    .unwrap();

    let education = finalize_blind_credential(&education_response, education_continuation).unwrap();

    let employment_request =
        prepare_employment_blind_request(&employment_public, holder_secret).unwrap();

    let (employment_request, employment_continuation) = employment_request.into_parts();

    let employment_response = blind_issue_employment(
        &mut employment_issuer,
        &employment_request,
        "emp-wallet-00001",
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: 20_500,

            valid_from_day: 20_454,

            valid_until_day: 20_818,
        },
    )
    .unwrap();

    let employment =
        finalize_blind_credential(&employment_response, employment_continuation).unwrap();

    (education, employment)
}

fn digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[byte; 32])).unwrap()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }

    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn read_sqlite_artifacts(database: &Path) -> Vec<u8> {
    let mut output = Vec::new();

    for path in [
        database.to_path_buf(),
        path_with_suffix(database, "-wal"),
        path_with_suffix(database, "-shm"),
    ] {
        if let Ok(bytes) = fs::read(path) {
            output.extend_from_slice(&bytes);
        }
    }

    output
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();

    value.push(suffix);

    PathBuf::from(value)
}
