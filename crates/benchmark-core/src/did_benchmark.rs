use std::{sync::Arc, time::Instant};

use axum::{Json, Router, extract::State, routing::get};

use did_resolver::{
    DidDocument, DidWebResolver, DidWebResolverConfig, PublicKeyJwk, VerificationMethod,
    VerificationRelationshipEntry,
};

use domain_model::{Did, VerificationMethodId};

use tokio::{net::TcpListener, task::JoinHandle};

use crate::{BenchmarkConfig, BenchmarkError, DidResolutionSample, RawOutput, rss::duration_us};

struct LocalDidServer {
    did: Did,

    task: JoinHandle<()>,
}

impl Drop for LocalDidServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn benchmark_did_resolution(
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<DidResolutionSample>,
) -> Result<(), BenchmarkError> {
    let server = start_local_did_server().await?;

    for run in 0..config.repeats {
        benchmark_target(
            "local",
            &server.did,
            DidWebResolverConfig::local_test(),
            run,
            config,
            output,
            samples,
        )
        .await?;
    }

    if let Some(value) = &config.external_did_web {
        let did = Did::new(value.clone())
            .map_err(|_| BenchmarkError::Fixture("external did:web identifier is invalid"))?;

        for run in 0..config.repeats {
            benchmark_target(
                "external",
                &did,
                DidWebResolverConfig::default(),
                run,
                config,
                output,
                samples,
            )
            .await?;
        }
    }

    Ok(())
}

async fn benchmark_target(
    target: &str,
    did: &Did,
    resolver_config: DidWebResolverConfig,
    run: usize,
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<DidResolutionSample>,
) -> Result<(), BenchmarkError> {
    for _ in 0..config.warmups {
        let resolver = DidWebResolver::new(resolver_config.clone());

        resolver.resolve(did).await?;
    }

    for iteration in 0..config.samples {
        let resolver = DidWebResolver::new(resolver_config.clone());

        let started = Instant::now();

        resolver.resolve(did).await?;

        let sample = DidResolutionSample {
            target: target.to_owned(),

            cache_state: "cold".to_owned(),

            run,

            iteration,

            latency_us: duration_us(started.elapsed()),

            success: true,
        };

        output.did(&sample)?;

        samples.push(sample);
    }

    let resolver = DidWebResolver::new(resolver_config);

    // Prime the resolver cache before measuring
    // the warm path.
    resolver.resolve(did).await?;

    for _ in 0..config.warmups {
        resolver.resolve(did).await?;
    }

    for iteration in 0..config.samples {
        let started = Instant::now();

        resolver.resolve(did).await?;

        let sample = DidResolutionSample {
            target: target.to_owned(),

            cache_state: "warm".to_owned(),

            run,

            iteration,

            latency_us: duration_us(started.elapsed()),

            success: true,
        };

        output.did(&sample)?;

        samples.push(sample);
    }

    Ok(())
}

async fn start_local_did_server() -> Result<LocalDidServer, BenchmarkError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;

    let address = listener.local_addr()?;

    let did = Did::new(format!("did:web:127.0.0.1%3A{}", address.port(),))
        .map_err(|_| BenchmarkError::Fixture("failed to construct local benchmark DID"))?;

    let method =
        VerificationMethodId::new(format!("{}#benchmark-key", did.as_str(),)).map_err(|_| {
            BenchmarkError::Fixture("failed to construct local benchmark verification method")
        })?;

    let document = DidDocument {
        id: did.clone(),

        verification_method: vec![VerificationMethod {
            id: method.clone(),

            method_type: "JsonWebKey2020".to_owned(),

            controller: did.clone(),

            public_key_jwk: PublicKeyJwk {
                kty: "OKP".to_owned(),

                crv: "Ed25519".to_owned(),

                x: protocol::encode_base64url_no_pad(&[0x42; 32]),
            },
        }],

        authentication: vec![VerificationRelationshipEntry::Reference(
            method.as_str().to_owned(),
        )],

        assertion_method: vec![],
    };

    document.validate()?;

    let app = Router::new()
        .route("/.well-known/did.json", get(local_did_document))
        .with_state(Arc::new(document));

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(LocalDidServer { did, task })
}

async fn local_did_document(State(document): State<Arc<DidDocument>>) -> Json<DidDocument> {
    Json((*document).clone())
}
