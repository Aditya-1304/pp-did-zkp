# Iteration 4 Cryptographic Validation

## Backend

- Rust: 1.95.0
- credx: 0.2.1
- credx revision:
  `691297a7f9ffcc1f51a5d30741086402d64544c9`
- BBS backend: `BbsScheme`
- Range proof backend: `bulletproofs-bls 4.0.0`

## Validated Construction

The PoC successfully created and verified one compound presentation proving:

- valid university BBS credential;
- valid employer BBS credential;
- equality of the hidden holder link secret across both credentials;
- ISCED level in `[6, 8]`;
- annual income greater than or equal to a verifier-defined threshold;
- education credential validity at verification day;
- employment credential validity at verification day;
- request/context binding;
- 32-byte verifier nonce binding.

## Negative Tests Passed

- wrong nonce;
- changed income threshold;
- changed verification day;
- changed audience;
- wrong issuer definition;
- tampered presentation challenge;
- different cross-credential link secrets;
- ISCED below accepted range;
- income below threshold;
- expired education credential;
- not-yet-valid employment credential.

## Randomization

Two fresh presentations from the same credentials produced different
serialized bytes while both remained valid.

## Serialization Decisions

### Presentation

Validated:

`Presentation<BbsScheme> -> serde_bare -> Presentation<BbsScheme>`

### Issuer Public State

Validated:

`IssuerPublic<BbsScheme> -> JSON -> IssuerPublic<BbsScheme>`

### Issuer Secret State

Validated:

`Issuer<BbsScheme> -> JSON -> Issuer<BbsScheme>`

Do not use `serde_bare` for issuer persistent state.

## credx Integration Finding 1

Do not call:

`BlindCredentialRequest::verify()`

Use:

`Issuer::blind_sign_credential()`

The actual blind-signing flow performs the required blind-context
verification.

## credx Integration Finding 2

Malformed range-proof bytes may panic during dependency deserialization.

Production input decoding must therefore be isolated inside a bounded,
panic-safe crypto-adapter boundary.

## Performance

30 measured runs after 3 warmups:

- proof generation median: ~1019.844 ms
- proof generation p95: ~1044.759 ms
- verification median: ~99.599 ms
- verification p95: ~102.130 ms
- serialized presentation: 7,982 bytes

## Result

ALL ITERATION-4 POC CHECKS PASSED.