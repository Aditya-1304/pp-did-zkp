# PP-DID-ZKP Protocol Constants v1

**Status:** Normative implementation register for the v1.2 Pre-Implementation Freeze  
**Last updated:** 2026-08-19  
**Companion specification:** `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`

This file is the compact implementation source of truth for v1 protocol constants. It does not replace the Technical Specification's semantics or the archived Iteration-4 evidence. A change to a cryptographic constant requires an explicit protocol-version decision, updated golden vectors, and revalidation of the compound presentation.

## 1. Versions and pinned backend

```text
REQUEST_VERSION                    = PPDIDZKP-REQUEST-V1
ISSUER_DEFINITION_VERSION          = IssuerCredentialDefinitionV1
EDUCATION_PROFILE                  = EducationCredentialV1
EMPLOYMENT_PROFILE                 = EmploymentIncomeCredentialV1
PROOF_PROFILE                      = credx-bbs-v1
CREDX_VERSION                      = 0.2.1
CREDX_GIT_REVISION                 = 691297a7f9ffcc1f51a5d30741086402d64544c9
```

## 2. Canonicalization, digest, and request binding

```text
CANONICAL_JSON                     = RFC 8785 JCS UTF-8
JCS_INTEGER_MIN                    = -9007199254740991
JCS_INTEGER_MAX                    =  9007199254740991

REQUEST_DIGEST_DOMAIN              = "PPDIDZKP-REQUEST-V1\0"
ISSUER_DEFINITION_DIGEST_DOMAIN    = "PPDIDZKP-ISSUER-DEFINITION-V1\0"
REVOCATION_STATE_DIGEST_DOMAIN     = "PPDIDZKP-REVOCATION-STATE-V1\0"

REQUEST_DIGEST_BYTES               = 32
REQUEST_NONCE_BYTES                = 32
REQUEST_DEFAULT_LIFETIME_SECONDS   = 300
REQUEST_SCHEMA_ID_PREFIX           = "ppdidzkp:req:v1:"
```

Exact derivations:

```text
request_digest =
    SHA256(REQUEST_DIGEST_DOMAIN || JCS(VerificationRequestV1))

PresentationSchema.id =
    REQUEST_SCHEMA_ID_PREFIX
    || BASE64URL_NO_PAD(request_digest)
```

`BASE64URL_NO_PAD` is RFC 4648 base64url using `-` and `_`, with no `=` padding. Integer-valued members of JCS-hashed/signed objects must be within the inclusive JCS range above. Internal backend arithmetic may remain signed `i64` after validation.

## 3. Credential profile claim indexes

```text
EducationCredentialV1 claim count = 8
0 = revocation_id
1 = holder_link_secret
2 = isced_level
3 = degree_name
4 = field_of_study
5 = graduation_day
6 = valid_from_day
7 = valid_until_day

EmploymentIncomeCredentialV1 claim count = 6
0 = revocation_id
1 = holder_link_secret
2 = annual_income_inr
3 = employment_start_day
4 = valid_from_day
5 = valid_until_day
```

The cross-credential equality relation always binds claim index `1` in both credentials.

## 4. Fixed statement identifiers

```text
sig.education
sig.employment
eq.holder_link_secret

commit.education.isced_level
range.education.isced_level
commit.employment.annual_income_inr
range.employment.annual_income_inr
commit.education.valid_from_day
range.education.valid_from_day
commit.education.valid_until_day
range.education.valid_until_day
commit.employment.valid_from_day
range.employment.valid_from_day
commit.employment.valid_until_day
range.employment.valid_until_day
```

## 5. Range logical names and generator domains

The only v1 range logical names are:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

The logical name never includes `commit.` or `range.`. For logical name `X`:

```text
commit_id = "commit." || X
range_id  = "range."  || X

message_domain = "PPDIDZKP-V1:commit:" || X || ":message"
blinder_domain = "PPDIDZKP-V1:commit:" || X || ":blinder"
```

The twelve exact ASCII generator-domain strings are:

```text
PPDIDZKP-V1:commit:education.isced_level:message
PPDIDZKP-V1:commit:education.isced_level:blinder
PPDIDZKP-V1:commit:employment.annual_income_inr:message
PPDIDZKP-V1:commit:employment.annual_income_inr:blinder
PPDIDZKP-V1:commit:education.valid_from_day:message
PPDIDZKP-V1:commit:education.valid_from_day:blinder
PPDIDZKP-V1:commit:education.valid_until_day:message
PPDIDZKP-V1:commit:education.valid_until_day:blinder
PPDIDZKP-V1:commit:employment.valid_from_day:message
PPDIDZKP-V1:commit:employment.valid_from_day:blinder
PPDIDZKP-V1:commit:employment.valid_until_day:message
PPDIDZKP-V1:commit:employment.valid_until_day:blinder
```

## 6. Main compound policy constants

```text
MINIMUM_ISCED_LEVEL                = 6
MAXIMUM_ISCED_LEVEL                = 8
DEFAULT_MINIMUM_ANNUAL_INCOME_INR  = 800000
DATE_REPRESENTATION                = signed UTC epoch day
```

The income threshold remains request-configurable. The validated core relation, statement set, and four credential-validity inequalities are unchanged.

## 7. Canonical v1 HTTP routes

Issuer services:

```text
GET  /health
GET  /.well-known/did.json
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

Verifier service:

```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

No shorter aliases or separate mandatory `/v1/results/{request_id}` route exist in v1.

## 8. DID and trust constants

```text
FINAL_DEMO_DID_METHOD              = did:web
TEST_DID_METHOD                    = did:key
ISSUER_DEFINITION_KEY_RELATIONSHIP = assertionMethod
VERIFIER_REQUEST_KEY_RELATIONSHIP  = authentication
SERVICE_SIGNATURE_ALGORITHM        = Ed25519
ED25519_PUBLIC_JWK_KTY             = OKP
ED25519_PUBLIC_JWK_CRV             = Ed25519
```

DID resolution authenticates control of a key; contextual trust is a separate local decision keyed by the accepted issuer-definition digest.

## 9. Secret-state lifecycle and storage constants

```text
SERVICE_MASTER_SECRET_BYTES        = 32
SERVICE_SECRET_STATE_AEAD           = XChaCha20-Poly1305
XCHACHA20_POLY1305_KEY_BYTES        = 32
XCHACHA20_POLY1305_NONCE_BYTES      = 24
ISSUER_SECRET_INNER_ENCODING        = versioned Serde JSON
ISSUER_SECRET_INNER_ENCODING_BANNED = Serde BARE
```

Every service has an independent master secret. Every encrypted object uses a fresh nonce and authenticates storage version, service role, service ID, object type, and key ID as additional data. Issuer/verifier Ed25519 keys and issuer backend state are created only by explicit non-overwriting bootstrap. Ordinary startup is load-only and fails closed; it never silently regenerates a key, master secret, issuer, or identity.

## 10. Presentation wire and untrusted decode constants

```text
PRESENTATION_WIRE_ENCODING             = Serde BARE
PRESENTATION_BASE64URL                 = strict RFC 4648 URL-safe, no padding
MAX_PRESENTATION_BASE64URL_CHARS        = 87382
MAX_PRESENTATION_DECODED_BYTES          = 65536
SOLE_UNTRUSTED_PRESENTATION_DECODER     = crypto_adapter::decode_presentation_bounded()
```

The sole decoder checks version, encoded size/alphabet, decoded/binary size, panic-contained backend deserialization, exact expected statement/proof and disclosure shape, duplicates, unknown/missing entries, and collection bounds.

Stable error mapping:

```text
encoded/decoded limit exceeded  -> PRESENTATION_TOO_LARGE
base64url/Serde/backend failure -> PRESENTATION_DESERIALIZATION_FAILED
unwinding dependency panic      -> PRESENTATION_DESERIALIZATION_FAILED
structural/schema mismatch      -> PRESENTATION_STRUCTURE_INVALID
cryptographic verification fail -> PRESENTATION_CRYPTO_INVALID
```

## 11. Mandatory-core revocation boundary

```text
CORE_REVOCATION_STATUS = NOT_CHECKED
```

The mandatory core never claims a credential is non-revoked. `VALID` or equivalent non-revocation wording is permitted only after a real non-revocation proof has been verified against authenticated current revocation state.

## 12. Ownership invariants

- `credential-profiles` is a standalone backend-independent crate that owns exact profile/index semantics.
- `protocol` owns the constants and derivation rules in this register.
- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`.
- holder and verifier use the same `protocol` functions for schema-ID, statement-ID, generator-domain, canonicalization, and digest construction.
- only `crypto_adapter::decode_presentation_bounded()` decodes untrusted presentation input.

