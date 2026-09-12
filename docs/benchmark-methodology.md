# PP-DID-ZKP Milestone 8 Benchmark Methodology

## Scope

This benchmark evaluates the production PP-DID-ZKP implementation against the frozen B0-B6 comparison scenarios.

B7 is not executed in the mandatory core because revocation remains `NOT_CHECKED`. Revocation benchmarking belongs to the optional revocation milestone.

## Benchmark scenarios

### B0 - Full disclosure

Transfers the complete education and employment credential payloads.

The verifier directly validates both BBS signatures and evaluates:

- same holder-link-secret equality
- ISCED policy
- annual income policy
- education validity
- employment validity

No zero-knowledge presentation is created.

For the common `prove_us` column, B0 measures holder-side full-credential payload construction and serialization.

### B1 - Education proof only

Contains:

- education credential signature proof
- ISCED range proof
- education `valid_from_day` range proof
- education `valid_until_day` range proof

No employment credential and no cross-credential equality proof are included.

### B2 - Employment proof only

Contains:

- employment credential signature proof
- annual income range proof
- employment `valid_from_day` range proof
- employment `valid_until_day` range proof

No education credential and no cross-credential equality proof are included.

### B3 - Two independent private proofs

Creates B1 and B2 as two independent presentation objects.

Reported proving, verification, and transport costs are the combined cost of both presentations.

There is no cross-credential equality proof.

### B4 - Compound without equality

Contains both credential signature proofs and all six range relations in one presentation.

The hidden holder-link equality statement is intentionally absent.

The B4 to B5 difference therefore isolates the incremental cost of the cross-credential equality relation.

### B5 - Final compound

Uses the exact production relation and production `crypto-adapter` path.

Contains:

- two credential signature proofs
- one hidden holder-link equality proof
- six commitment/range pairs

This is the final mandatory project presentation.

### B6 - Final compound with degree disclosure

Uses the B5 semantic relation and additionally discloses `education.degree_name`.

The B5 to B6 difference measures the selective-disclosure delta.

## B7

B7 is optional.

The mandatory core reports:

`NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED`

while:

`CORE_REVOCATION_STATUS = NOT_CHECKED`

No non-revocation result is fabricated.

## Measurement configuration

Final measurements use:

- release build
- at least 5 warmup operations
- normally 100 measured operations per scenario
- at least 3 complete benchmark repetitions

A run using fewer than 100 measured samples must supply a written `reduced_sample_reason`, which is stored in `environment.json`.

## Scenario timing

`prove_us` measures holder-side artifact construction.

For B1-B6 this is zero-knowledge presentation generation.

For B0 this is full credential payload serialization.

`verify_us` measures verifier-side processing of the already-produced artifact.

`end_to_end_us` is:

`prove_us + verify_us`

for the in-process comparative scenario.

DID network resolution and wallet unlock/KDF are intentionally measured separately so cryptographic computation is not conflated with network conditions or password-hardening configuration.

## Size metrics

`wire_bytes` measures the bytes transferred by the benchmark artifact.

For B0 this is the JSON full-disclosure payload size.

For B1, B2, B4, B5 and B6 this is the UTF-8 size of the strict unpadded base64url transport string.

For B3 it is the sum of its two transport strings.

`serialized_payload_bytes` measures the underlying serialized payload before base64url expansion.

For private proofs this is the Serde BARE presentation size.

This field is therefore directly comparable with the archived Iteration-4 Serde BARE result.

## Memory measurement

On Linux, resident process memory is sampled from:

`/proc/self/status -> VmRSS`

during proving and verification.

The default sampling interval is 1000 microseconds.

Both absolute peak RSS and the increase relative to the RSS immediately before an operation are recorded.

RSS sampling is operating-system/process-level measurement. It is not a cryptographic heap-allocation profiler.

## Issuance metrics

Both credential profiles measure:

- blind request creation
- issuer blind signing
- credential finalization

Issuer state is restored to the same initial state before every measured issuance operation so registry growth does not distort comparisons across samples.

## DID resolution metrics

A deterministic loopback `did:web` server is always benchmarked.

Cold measurements instantiate a fresh resolver for every resolution.

Warm measurements use a pre-populated resolver cache.

An optional real public `did:web` identifier may also be supplied through the benchmark CLI. Those network measurements are recorded separately from deterministic loopback measurements.

## Wallet unlock metric

The wallet database is created before measurement.

Each measured sample:

1. opens the vault in the locked state outside the timed region
2. starts the timer
3. performs `WalletCore::unlock`
4. stops the timer

The measured operation therefore captures the Argon2id KDF and authenticated key-check path rather than SQLite file-open latency.

## Raw evidence

The runner produces:

`environment.json`

`scenario_samples.csv`

`issuance_samples.csv`

`did_resolution_samples.csv`

`wallet_unlock_samples.csv`

`summary.json`

Raw CSV data is the primary benchmark evidence.

`summary.json` is derived from the raw samples.

Graphs and paper tables must be produced later from the saved raw data rather than being coupled to benchmark execution.

## Distribution statistics

For measured distributions the summary reports:

- sample count
- median
- p95 using nearest rank
- minimum
- maximum
- population standard deviation
# Milestone 9 — Optional Privacy-Preserving Revocation Benchmark

The mandatory core continues to report:

`revocation_status = NOT_CHECKED`

Milestone 9 introduces a separate B7 comparison relation.

## B5

The frozen production compound relation:

- education signature proof
- employment signature proof
- hidden holder-link equality
- hidden ISCED range
- hidden income range
- four hidden validity ranges

No non-revocation statement is included.

## B7

B5 plus:

- hidden education revocation-membership proof
- hidden employment revocation-membership proof

The proof is compiled against authenticated dynamic accumulator state for both credential definitions.

The B7 schema identifier is bound to:

- the complete VerificationRequestV1 digest
- the education RevocationStateV1 digest
- the employment RevocationStateV1 digest

A B7 proof generated against an older accumulator therefore does not verify under a newer selected revocation state.

## Revocation state

Revocation state is dynamic and does not modify the frozen issuer credential definition.

Each state contains:

- version
- issuer-definition digest
- sequence number
- update timestamp
- accumulator
- issuer DID assertion verification method

The issuer signs the RFC 8785 canonical state digest using its DID assertionMethod key.

## Witness update

The pinned anonymous-credential backend invalidates existing membership witnesses whenever the relevant accumulator changes after revocation.

For an active credential, the issuer can regenerate a witness under the new accumulator.

For a revoked credential, witness regeneration fails.

Witness-update time is benchmarked independently from proof creation and proof verification.

The project does not claim that this benchmark helper defines a standardized interoperable holder-to-issuer witness-refresh transport. It measures the cryptographic primitive exposed by the pinned backend.

## Mandatory M9 measurements

For every measured sample record:

- B5 proof generation time
- B7 proof generation time
- B5 verification time
- B7 verification time
- B5 serialized proof size
- B7 serialized proof size
- active-credential witness-update time

Derived summary values include:

- B7 minus B5 median generation overhead
- B7 minus B5 median verification overhead
- B7 minus B5 median serialized-size overhead

## Security acceptance

Before interpreting benchmark numbers the implementation must establish:

1. an active credential proves non-revocation against current authenticated state;
2. an active credential can receive a refreshed witness after an unrelated credential is revoked;
3. a revoked credential cannot obtain a fresh witness;
4. a revoked/stale credential cannot create a current B7 proof;
5. a proof made under an older revocation state cannot verify under a newer state;
6. modified signed revocation state fails authentication;
7. a DID key not authorized for assertionMethod cannot authenticate revocation state;
8. previously observed sequence numbers cannot be rolled backwards.

## Benchmark configuration

Final measurements use the same methodology as Milestone 8:

- release build;
- minimum five warmups;
- normally 100 measured operations;
- minimum three complete repetitions;
- raw machine-readable samples written before summaries;
- no pre-invented performance threshold.

The benchmark measures overhead. It does not declare a target result before measurement.


## Environment capture

Every run records:

- CPU model
- physical core count where discoverable
- logical core count
- RAM
- OS/kernel
- Rust version
- verbose Rust toolchain information
- Cargo version
- project Git SHA
- whether the Git worktree was dirty
- pinned anonymous credential backend revision
- Cargo.lock SHA-256
- build profile
- benchmark parameters
- wallet KDF parameters
- presentation serialization
- core revocation status

## Interpretation rule

Milestone 8 defines no latency, memory, or proof-size pass threshold.

Measured results are research evidence.

The archived Iteration-4 measurements are historical reference data rather than success criteria for the production implementation.
