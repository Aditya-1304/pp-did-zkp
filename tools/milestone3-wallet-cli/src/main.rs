use std::{
    error::Error,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::Parser;

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, HolderLinkSecret, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

use did_resolver::DidDocument;

use domain_model::IssuerDefinitionEnvelopeV1;

use issuer_definition::authenticate_issuer_definition;

use issuer_service::{
    BLIND_ISSUANCE_VERSION, BlindIssueRequestV1, BlindIssueResponseV1, ISSUANCE_SESSION_VERSION,
    IssuanceSessionResponseV1,
};

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:8101")]
    university_url: String,

    #[arg(long, default_value = "http://127.0.0.1:8102")]
    employer_url: String,

    #[arg(long, default_value = "uni-001")]
    university_subject: String,

    #[arg(long, default_value = "university-demo-001")]
    university_auth: String,

    #[arg(long, default_value = "emp-A17")]
    employer_subject: String,

    #[arg(long, default_value = "employer-demo-A17")]
    employer_auth: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    let client = reqwest::Client::new();

    // one wallet secret is deliberately reused for both compatible credentials.
    let holder_secret = HolderLinkSecret::generate();

    let education = obtain_education(
        &client,
        &cli.university_url,
        &cli.university_subject,
        &cli.university_auth,
        &holder_secret,
    )
    .await?;

    let employment = obtain_employment(
        &client,
        &cli.employer_url,
        &cli.employer_subject,
        &cli.employer_auth,
        &holder_secret,
    )
    .await?;

    println!("milestone 3 issuance succeeded");

    println!(
        "education credential bytes: {}",
        education.to_json_vec()?.len()
    );

    println!(
        "employment credential bytes: {}",
        employment.to_json_vec()?.len()
    );

    println!("same hidden holder secret used for both credentials: yes");

    Ok(())
}

async fn obtain_education(
    client: &reqwest::Client,
    base: &str,
    subject: &str,
    auth: &str,
    holder_secret: &HolderLinkSecret,
) -> Result<BbsCredential, Box<dyn Error>> {
    let (definition, public) = authenticate_definition(client, base).await?;

    let session = create_session(client, base, subject, auth).await?;

    let prepared = prepare_education_blind_request(&public, holder_secret)?;

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue(client, base, &session.issuance_session_id, blind_request).await?;

    if response.issuer_definition_digest != definition.definition_digest {
        return Err("issuer definition digest changed during issuance".into());
    }

    Ok(finalize_blind_credential(
        &response.blind_credential_bundle,
        continuation,
    )?)
}

async fn obtain_employment(
    client: &reqwest::Client,
    base: &str,
    subject: &str,
    auth: &str,
    holder_secret: &HolderLinkSecret,
) -> Result<BbsCredential, Box<dyn Error>> {
    let (definition, public) = authenticate_definition(client, base).await?;

    let session = create_session(client, base, subject, auth).await?;

    let prepared = prepare_employment_blind_request(&public, holder_secret)?;

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue(client, base, &session.issuance_session_id, blind_request).await?;

    if response.issuer_definition_digest != definition.definition_digest {
        return Err("issuer definition digest changed during issuance".into());
    }

    Ok(finalize_blind_credential(
        &response.blind_credential_bundle,
        continuation,
    )?)
}

async fn authenticate_definition(
    client: &reqwest::Client,
    base: &str,
) -> Result<(IssuerDefinitionEnvelopeV1, BbsIssuerPublic), Box<dyn Error>> {
    let did_document = client
        .get(format!("{base}/.well-known/did.json"))
        .send()
        .await?
        .error_for_status()?
        .json::<DidDocument>()
        .await?;

    let definition = client
        .get(format!("{base}/v1/credential-definition"))
        .send()
        .await?
        .error_for_status()?
        .json::<IssuerDefinitionEnvelopeV1>()
        .await?;

    authenticate_issuer_definition(&definition, &did_document, unix_seconds()?)?;

    let public = BbsIssuerPublic::from_json_value(&definition.definition.issuer_public)?;

    Ok((definition, public))
}

async fn create_session(
    client: &reqwest::Client,
    base: &str,
    subject: &str,
    auth: &str,
) -> Result<IssuanceSessionResponseV1, Box<dyn Error>> {
    Ok(client
        .post(format!("{base}/v1/issuance/sessions"))
        .json(&serde_json::json!({
            "version":
                ISSUANCE_SESSION_VERSION,

            "local_subject_ref":
                subject,

            "demo_auth_code":
                auth
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<IssuanceSessionResponseV1>()
        .await?)
}

async fn blind_issue(
    client: &reqwest::Client,
    base: &str,
    session: &str,
    blind_request: serde_json::Value,
) -> Result<BlindIssueResponseV1, Box<dyn Error>> {
    let request = BlindIssueRequestV1 {
        version: BLIND_ISSUANCE_VERSION.to_owned(),

        issuance_session_id: session.to_owned(),

        blind_request,
    };

    Ok(client
        .post(format!("{base}/v1/credentials/blind-issue"))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json::<BlindIssueResponseV1>()
        .await?)
}

fn unix_seconds() -> Result<i64, Box<dyn Error>> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}
