use std::time::Duration;

use did_resolver::DidDocument;

use domain_model::{
    IssuerDefinitionEnvelopeV1, PresentationEnvelopeV1, VerificationRequestStateV1,
    VerificationResultV1, VerifierRequestEnvelopeV1,
};

use issuer_service::{
    BLIND_ISSUANCE_VERSION, BlindIssueRequestV1, BlindIssueResponseV1, ISSUANCE_SESSION_VERSION,
    IssuanceSessionResponseV1,
};

use reqwest::{Client, Response};

use serde::{Deserialize, de::DeserializeOwned};

use url::Url;

use crate::error::CommandError;

const MAX_JSON_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

pub(crate) struct IssuerMaterial {
    pub did_document: DidDocument,
    pub definition: IssuerDefinitionEnvelopeV1,
}

#[derive(Deserialize)]
struct RemoteErrorBody {
    code: String,
    message: String,
}

pub(crate) fn build_client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub(crate) async fn issuer_material(
    client: &Client,
    base_url: &str,
) -> Result<IssuerMaterial, CommandError> {
    let did_document = get_json(client, endpoint(base_url, &[".well-known", "did.json"])?).await?;

    let definition = get_json(
        client,
        endpoint(base_url, &["v1", "credential-definition"])?,
    )
    .await?;

    Ok(IssuerMaterial {
        did_document,
        definition,
    })
}

pub(crate) async fn service_did_document(
    client: &Client,
    base_url: &str,
) -> Result<DidDocument, CommandError> {
    get_json(client, endpoint(base_url, &[".well-known", "did.json"])?).await
}

pub(crate) async fn create_issuance_session(
    client: &Client,
    base_url: &str,
    local_subject_ref: &str,
    demo_auth_code: &str,
) -> Result<IssuanceSessionResponseV1, CommandError> {
    let response = client
        .post(endpoint(base_url, &["v1", "issuance", "sessions"])?)
        .json(&serde_json::json!({
            "version": ISSUANCE_SESSION_VERSION,
            "local_subject_ref": local_subject_ref,
            "demo_auth_code": demo_auth_code,
        }))
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    let response = decode_json::<IssuanceSessionResponseV1>(response).await?;

    if response.version != ISSUANCE_SESSION_VERSION {
        return Err(CommandError::new(
            "REMOTE_PROTOCOL_VERSION_INVALID",
            "The issuer returned an unsupported issuance-session version.",
        ));
    }

    Ok(response)
}

pub(crate) async fn blind_issue(
    client: &Client,
    base_url: &str,
    issuance_session_id: String,
    blind_request: serde_json::Value,
) -> Result<BlindIssueResponseV1, CommandError> {
    let body = BlindIssueRequestV1 {
        version: BLIND_ISSUANCE_VERSION.to_owned(),
        issuance_session_id,
        blind_request,
    };

    let response = client
        .post(endpoint(base_url, &["v1", "credentials", "blind-issue"])?)
        .json(&body)
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    let response = decode_json::<BlindIssueResponseV1>(response).await?;

    if response.version != BLIND_ISSUANCE_VERSION {
        return Err(CommandError::new(
            "REMOTE_PROTOCOL_VERSION_INVALID",
            "The issuer returned an unsupported blind-issuance version.",
        ));
    }

    Ok(response)
}

pub(crate) async fn create_verification_request(
    client: &Client,
    base_url: &str,
    minimum_annual_income_inr: i64,
) -> Result<VerifierRequestEnvelopeV1, CommandError> {
    let response = client
        .post(endpoint(base_url, &["v1", "verification-requests"])?)
        .json(&serde_json::json!({
            "minimum_annual_income_inr":
                minimum_annual_income_inr,
        }))
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    decode_json(response).await
}

pub(crate) async fn get_verification_request(
    client: &Client,
    base_url: &str,
    request_id: &str,
) -> Result<VerificationRequestStateV1, CommandError> {
    let response = client
        .get(endpoint(
            base_url,
            &["v1", "verification-requests", request_id],
        )?)
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    decode_json(response).await
}

pub(crate) async fn submit_presentation(
    client: &Client,
    base_url: &str,
    presentation: &PresentationEnvelopeV1,
) -> Result<VerificationResultV1, CommandError> {
    let response = client
        .post(endpoint(base_url, &["v1", "presentations"])?)
        .json(presentation)
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    decode_json(response).await
}

async fn get_json<T: DeserializeOwned>(client: &Client, url: Url) -> Result<T, CommandError> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| CommandError::network())?;

    decode_json(response).await
}

async fn decode_json<T: DeserializeOwned>(response: Response) -> Result<T, CommandError> {
    let status = response.status();

    let bytes = read_response_limited(response).await?;

    if !status.is_success() {
        if let Ok(body) = serde_json::from_slice::<RemoteErrorBody>(&bytes) {
            return Err(CommandError::remote(body.code, body.message));
        }

        return Err(CommandError::new(
            "REMOTE_SERVICE_ERROR",
            format!("Remote service returned HTTP {}.", status.as_u16(),),
        ));
    }

    serde_json::from_slice::<T>(&bytes).map_err(|_| {
        CommandError::new(
            "REMOTE_RESPONSE_INVALID",
            "The remote service returned malformed JSON.",
        )
    })
}

async fn read_response_limited(mut response: Response) -> Result<Vec<u8>, CommandError> {
    if let Some(length) = response.content_length()
        && length > u64::try_from(MAX_JSON_RESPONSE_BYTES).unwrap_or(u64::MAX)
    {
        return Err(CommandError::new(
            "REMOTE_RESPONSE_TOO_LARGE",
            "The remote service response exceeded the supported limit.",
        ));
    }

    let mut bytes = Vec::new();

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| CommandError::network())?
    {
        if bytes.len() + chunk.len() > MAX_JSON_RESPONSE_BYTES {
            return Err(CommandError::new(
                "REMOTE_RESPONSE_TOO_LARGE",
                "The remote service response exceeded the supported limit.",
            ));
        }

        bytes.extend_from_slice(&chunk);
    }

    Ok(bytes)
}

fn endpoint(base_url: &str, segments: &[&str]) -> Result<Url, CommandError> {
    let mut url = Url::parse(base_url)
        .map_err(|_| CommandError::new("INVALID_SERVICE_URL", "Service URL is invalid."))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(CommandError::new(
            "INVALID_SERVICE_URL",
            "Only HTTP and HTTPS service URLs are supported.",
        ));
    }

    url.set_query(None);
    url.set_fragment(None);

    {
        let mut path = url.path_segments_mut().map_err(|_| {
            CommandError::new(
                "INVALID_SERVICE_URL",
                "Service URL cannot be used as a base URL.",
            )
        })?;

        path.clear();

        for segment in segments {
            path.push(segment);
        }
    }

    Ok(url)
}
