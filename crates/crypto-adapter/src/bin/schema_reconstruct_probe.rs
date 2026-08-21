//! tiny process boundary used by the milestone-1 reconstruction test
//!
//! this program intentionally accepts only already serialized test inputs. it
//! reconstructs the exact same adapter objects a holder or verifier process
//! would build and prints a deterministic description of the resulting schema.
//!
//! this is not a production service and performs no trust or did evaluation.

#![forbid(unsafe_code)]

use std::{env, error::Error, fs, io};

use crypto_adapter::{BbsIssuerPublic, compile_presentation_schema};

use domain_model::VerificationRequestV1;

use protocol::encode_base64url_no_pad;

fn main() -> Result<(), Box<dyn Error>> {
    let args = env::args_os().collect::<Vec<_>>();

    if args.len() != 4 {
        return Err(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: schema_reconstruct_probe <request.json> <education-public.json> <employment-public.json>",
            )
            .into(),
        );
    }

    let request_bytes = fs::read(&args[1])?;
    let education_bytes = fs::read(&args[2])?;
    let employment_bytes = fs::read(&args[3])?;

    let request = serde_json::from_slice::<VerificationRequestV1>(&request_bytes)?;

    let education = BbsIssuerPublic::from_json_slice(&education_bytes)?;

    let employment = BbsIssuerPublic::from_json_slice(&employment_bytes)?;

    let compiled = compile_presentation_schema(&education, &employment, &request)?;

    let fingerprint = compiled.reconstruction_fingerprint()?;

    println!("schema_id={}", compiled.id());

    println!("statement_count={}", compiled.statement_count());

    println!("fingerprint={}", encode_base64url_no_pad(&fingerprint));

    for id in compiled.statement_ids() {
        println!("statement={id}");
    }

    Ok(())
}
