# Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP

**Complete Project Understanding, Architecture, Design Decisions, Literature Map, Evaluation Plan, and Panel Preparation Handbook — v1.1 Post-Iteration-4**

> AI-ingestion Markdown edition updated from the 71-page pre-Iteration-4 handbook after the completed validation run. The original technical depth and Mermaid diagrams are preserved; stale pre-validation instructions are replaced by the validated findings and Production Milestone 1 handoff.

> **Validation status:** Iteration 4 PASSED on 2026-08-19. The exact relation, `credx` revision, dependency lockfile, runtime environment, serialization decisions, negative cases, and PoC benchmark are archived. Production Milestone 1 is the current phase.

---

Internal learning and technical reference document

Post-validation revision: 19 August 2026

Document status: Post-Iteration-4 implementation handbook aligned to the v1.2 Pre-Implementation Freeze. When older wording conflicts with this revision, `PP_DID_ZKP_Technical_Specification_v1.2_Post_Iteration4.md`, `PP_DID_ZKP_PROTOCOL_CONSTANTS_V1.md`, and archived `docs/validation/iteration4/FINDINGS.md` take precedence. The exact protocol relation, claim indexes, statement IDs, DID/trust separation, benchmark evidence, and mandatory-core revocation boundary were not changed by the freeze.

Primary purpose: This document is written for the project team to study. It explains not only what will be built, but why every important choice was made, how the pieces connect, which claims are safe to make, which claims would be technically wrong, and how to answer a panel that challenges the design.

How to read it: Use the Reading Map on the next page. If time is short, first understand Parts I and II, then the end-to-end walkthrough, the literature decisions, and the panel questions. For implementation, return to the exact blueprint and build-plan parts.


# Reading Map

This handbook is intentionally detailed. Read it in layers rather than trying to memorize every field at once.

Part I - Understand the Project Before the Cryptography: the problem, demo story, privacy goal, and project boundaries.

Part II - Architecture Journey: what changed across the design iterations and why earlier ideas were removed or corrected.

Part III - Cryptography in Easy Technical Language: signatures, BBS, blind issuance, equality, commitments, range proofs, canonicalization, transcript binding, and nonces.

Part IV - Frozen Technical Blueprint: the exact credential profiles, DID/trust bridge, request model, compound proof relation, wallet, services, and structured result.

Part V - End-to-End Flow: every step from issuer bootstrap and blind issuance to proof generation, verification, and replay rejection.

Part VI - Security and Privacy: attacks, trust assumptions, linkability, revocation boundary, and honest claims.

Part VII - Literature: what each of the nine formal papers and the wider research set taught us, and what we actually borrowed from each.

Part VIII - Comparisons: full disclosure, Merkle disclosure, SD-JWT, W3C BBS, general-purpose SNARKs, AnonCreds v2, and Dock.

Part IX - Evaluation and Build Plan: completed Iteration-4 validation record, future comparison benchmarks, negative tests, implementation milestones, and deployment.

Part X - Panel and Judge Preparation: short, deep, and judge-safe answers to the questions most likely to be asked.

Part XI - Quick Reference: exact profiles, statement IDs, proof relation, glossary, standards notes, and references.

The most important habit while reading is to keep four questions separate: Who signed? Is that issuer trusted? What hidden policy is proved? Is this proof fresh and bound to this exact request?


# Part I - Understand the Project Before the Cryptography


## 1. The project in one sentence

We are building a framework in which a holder keeps credentials from independent trusted issuers in a local encrypted wallet and produces one session-bound zero-knowledge presentation proving that those credentials are authentic, are bound to the same hidden wallet secret, satisfy hidden education and income conditions, and are currently valid, without sending the complete credentials or the hidden values to the verifier.

That sentence contains almost the entire project. The rest of the handbook explains each word precisely.


## 2. The 30-second explanation for a panel

Suppose a company wants to check two facts about an applicant: the applicant has at least a Bachelor’s-equivalent qualification and the applicant’s annual income is at least INR 800,000. The normal approach is to upload a degree certificate and a salary or employment document. Those documents reveal much more information than the company needs.

In our framework, a university issues an education credential and an employer issues an employment/income credential. Both credentials are stored only in the holder’s encrypted wallet. The holder creates one zero-knowledge presentation that proves the two credentials were signed by accepted issuers, both credentials are bound to the same hidden holder secret, the education level is at least the required level, the income is above the threshold, and both credentials are within their validity period. The verifier receives the proof and the minimum protocol metadata, not the raw credentials or the exact hidden values.

DIDs are used to authenticate issuer and verifier key control, while a separate local trust policy decides whether an issuer is actually trusted for a credential type. The proof is tied to a signed verifier request, a complete request digest, and a fresh random nonce so that it cannot simply be replayed or moved to another verifier.


## 3. The two-minute explanation

The framework has four logical planes. The first is the identity and trust plane. Issuers and the verifier have DIDs. Resolving a DID gives cryptographic control information, but that alone does not mean the organization is trusted. Therefore, each issuer publishes a signed project-specific IssuerCredentialDefinitionV1, and the verifier keeps a contextual trust registry of accepted credential-definition digests.

The second is the credential plane. We define exactly two profiles: EducationCredentialV1 and EmploymentIncomeCredentialV1. A wallet creates one random hidden scalar called holder_link_secret. The university and employer independently authenticate the holder during issuance, but they blind-sign the same hidden secret, so neither needs to learn it. The credentials are stored locally and encrypted.

The third is the presentation plane. A verifier signs VerificationRequestV1, which contains the verifier identity, audience, policy, exact thresholds, accepted issuer-definition digests, a verification date, expiry, and a 32-byte random nonce. The wallet verifies this request and shows consent. It then constructs one composite AnonCreds v2 BBS presentation containing two credential-signature proofs, an equality proof over the hidden link secret, a hidden ISCED range proof, a hidden income range proof, and hidden validity range proofs. The complete request is canonicalized with RFC 8785 JCS and hashed; that digest becomes part of the presentation schema identity while the independent nonce supplies transaction freshness.

The fourth is the decision plane. The verifier reconstructs the proof schema from trusted local data, resolves issuer DIDs, authenticates issuer definitions, applies the trust registry, verifies the cryptographic presentation, and atomically consumes the request. It returns a structured result where cryptographic validity, issuer trust, holder binding, predicates, time validity, replay state, and revocation status are separate fields.

Our novelty is not a new ZKP equation. It is the bounded system architecture and evaluation of all these security bindings together above a cryptographic toolkit.


## 4. The everyday problem we are solving

Digital verification often asks for a document when the verifier really needs a decision. This distinction is the central motivation.

A verifier might need only one of these facts:

- the person holds at least a Bachelor’s-equivalent qualification

- income is at least a specified threshold

- a credential is current

two credentials are associated with the same credential holder under the issuance assumptions.

A complete degree certificate or salary record contains many more facts. Sending the whole record creates over-disclosure. The privacy problem remains even if TLS is used. TLS protects bytes while they travel over the network; after decryption the verifier still sees the plaintext document.

The problem becomes more serious when two credentials must be combined. A naive system might match them using a name, Aadhaar number, PAN, email address, employee number, or another stable identifier. That identifier itself becomes a correlation handle. Our design deliberately does not add a public common identity number. Instead, both credentials contain the same hidden wallet-generated scalar, and the proof shows equality without revealing it.


## 5. Why ordinary redaction is not enough

If a user blackens out the salary in a PDF, the verifier cannot cryptographically know whether the hidden value satisfies the threshold. If a UI simply does not display a field, the server might still receive it. If a hash of a low-entropy value is sent, an attacker may guess candidate values and hash them.

What the verifier needs is a cryptographic statement of the form:


```text
I know an issuer-authenticated hidden value I such that I >= T.
```

The proof must also show that the value belongs to the signed credential, not merely that the holder knows some number above the threshold. This connection between credential authenticity and hidden predicates is one of the most important ideas in the project.


## 6. The main demonstration scenario

The final demonstration is intentionally narrow because a narrow system can be implemented, attacked, measured, and defended academically.

Credential A - Education is issued by a simulated university. The main hidden policy value is isced_level. The final education condition is:


```text
6 <= isced_level <= 8.
```

ISCED level 6 corresponds to Bachelor’s or equivalent, 7 to Master’s or equivalent, and 8 to Doctoral or equivalent. The exact degree name can remain hidden. In a separate selective-disclosure demonstration, the verifier may explicitly ask to reveal degree_name = "B.Tech" so the panel can see the difference between revealing a claim and proving a predicate about a hidden claim.

Credential B - Employment/Income is issued by a simulated employer. The main condition is:


```text
annual_income_inr >= T.
```

A default demonstration threshold is INR 800,000 per year, but the threshold is part of the signed request and therefore can be changed for a new verification session.

For both credentials, the verifier additionally proves hidden validity dates against a public verification_day, and proves that both credentials contain the same hidden holder_link_secret.

System context: two issuers, local holder wallet, DID sources, and verifier.


## 7. What the verifier finally learns

In the main privacy-preserving mode, the verifier can learn:

- which accepted university issuer definition was used

- which accepted employer issuer definition was used

- the credential profile types

- that the education-level condition passed

- that the income-threshold condition passed

- that the two credentials have the same hidden holder binding

- that both credentials are valid on the requested verification day

the request, policy, nonce context, and final structured decision.

The verifier does not receive:

- the raw education credential

- the raw employment credential

- the exact income

- the hidden link secret

- the exact ISCED level by default

- the field of study by default

- graduation date

- employment start date

- revocation identifiers

- a holder DID for the privacy proof

student number or employee number, because they are not even included in the core credential profiles.

This is stronger data minimization than simply encrypting the documents in transit.


## 8. What the project deliberately does not solve

The project is not a universal identity system. The core does not attempt real Aadhaar, PAN, passport, arbitrary PDF, OCR, biometric, or physical-person verification. It does not build a production mobile secure element, social recovery scheme, global trust network, blockchain, issuer-hiding system, network-anonymity layer, browser-fingerprint defense, or post-quantum credential suite.

These exclusions are important. They let the research focus on a well-defined question: can we correctly integrate multi-issuer credential authenticity, hidden predicates, hidden cross-credential binding, DID-authenticated issuer information, contextual trust, local custody, and session/replay protection in one bounded prototype?

A panel should hear these exclusions as evidence of a controlled threat model, not as missing features hidden by the team.


# Part II - The Architecture Journey and Why the Final Design Changed


## 9. Why the original 43-page working specification was not the final architecture

The original working specification was intentionally exploratory. It compared multiple architecture families, including a general-purpose SNARK over signed credentials and privacy-native anonymous credentials. It also considered arbitrary set membership for degree categories, broader document support, and several choices that had not yet been validated against a maintained implementation.

That was the correct state for an early research document. It was not a design freeze. The later iterations narrowed the claims after reading more papers, standards, and source code.

The most important lesson is that the final architecture was not chosen because one technology sounded fashionable. Each iteration removed an assumption that was difficult to defend or implement.

How the design moved from the old working specification through the successful Iteration-4 validation gate.


## 10. Iteration 1 - choosing the credential/proof family

The original design leaned toward a Family B architecture: ordinary signed structured credentials whose signatures and predicates would be verified inside a general-purpose zero-knowledge circuit. This is very flexible, but it would require us to implement or integrate expensive signature, hashing, parsing, range, and equality logic inside a circuit.

After comparing the available literature and maintained implementations, the design changed to Family A/composite anonymous credentials, using the AnonCreds v2 Rust toolkit with its BBS backend.

Why this changed:

The project does not need arbitrary computation. Its core relations are credential-signature knowledge, hidden equality, and numeric ranges.

AnonCreds v2 already exposes building blocks for BBS credential signatures, blind signing, equality, commitments, ranges, and composed presentations.

Building a custom SNARK circuit for an ordinary signature would add circuit-audit risk and implementation time without directly improving the research question.

The system-level research gap remains because the toolkit does not itself define our DID-authenticated issuer-definition layer, contextual trust model, exact credential profiles, request compiler, replay lifecycle, wallet, consent flow, and evaluation methodology.

Dock’s composite-proof system remains a comparison/reference architecture. The fallback contingency is closed for the frozen core because the selected AnonCreds v2 backend passed Iteration 4; changing backends now requires a new explicit architecture decision and revalidation.


## 11. Iteration 2 - removing arbitrary hidden degree set membership

At one point the education requirement was described as “degree belongs to an accepted category set.” That sounds natural, but the current AnonCreds v2 set-membership primitive is a separate membership-credential construction. It is not simply “take any hidden BBS string claim and let the verifier provide an arbitrary set.”

Keeping that requirement would force extra registries, keys, credential types, and proof logic into the core project. It would also make the panel explanation harder without improving the main research contribution.

The final decision is therefore to use the UNESCO ISCED education level as a numerical semantic layer:

- level 6 - Bachelor’s or equivalent

- level 7 - Master’s or equivalent

level 8 - Doctoral or equivalent.

The main proof checks 6 <= isced_level <= 8. The exact degree name remains a signed claim and can be disclosed only when a policy explicitly needs it.

This is a good example of research engineering: a requirement was changed because implementation semantics were studied deeply enough to discover that the earlier abstraction was inaccurate.


## 12. Iteration 2 - correcting the meaning of “same person”

An equality proof over a secret does not magically identify a biological human.

The wallet generates a secret scalar s. During university issuance, the university authenticates its subject using the simulated issuance process and blindly incorporates s into the education credential. During employer issuance, the employer independently authenticates its subject and blindly incorporates the same s into the employment credential.

Later the wallet proves:


```text
s_U = s_E.
```

What this proves is that both authentic credentials were bound to the same hidden wallet secret. Under the additional issuance assumption that both issuers issued their credential to the authenticated holder using that wallet’s secret, this gives us same-subject binding for our supported holder-equals-subject profiles.

It does not prove:

- that the wallet cannot be deliberately shared

- that the secret is physically tied to a human body

- that two issuers performed perfect real-world identity proofing

that biometrics were checked.

The project therefore uses the phrases cross-credential hidden holder binding and same-subject binding under the trusted-issuance assumption.


## 13. Iteration 2 - separating DID identity from issuer trust

An early simplification was “resolve the issuer DID and get the BBS key.” This is not enough.

The AnonCreds v2 IssuerPublic object is toolkit-specific and contains more than a normal W3C BBS Multikey. A verifier also needs a governance answer: even if this DID controls this key, do I trust this organization to issue this specific credential profile?

The final architecture introduces IssuerCredentialDefinitionV1 as the bridge.

Trust chain from DID control to an accepted credential definition.

The trust chain is deliberately explicit:

DID -> DID Document -> authorized DID key -> signed issuer credential definition -> definition digest -> local contextual trust entry -> credential signature proof -> policy decision.

This prevents the dangerous implication DID resolved = trusted issuer.


## 14. Iteration 2 and 3 - request authenticity and semantic binding

A proof should not only be fresh. It must have the same meaning for the wallet and verifier.

The verifier therefore constructs a complete VerificationRequestV1. The request includes the verifier DID, audience, policy ID/version, exact thresholds, accepted issuer-definition digests, verification date, request lifetime, proof profile, and a fresh 32-byte nonce.

The unsigned request is canonicalized using RFC 8785 JCS and domain-separated before SHA-256 hashing. The resulting request_digest identifies the presentation schema. Independently, the random nonce is passed into the proof transcript as transaction freshness.

The verifier signs the request digest using an Ed25519 verification method authorized for DID authentication. The wallet verifies this signature before showing consent or doing expensive proof work.

This separation gives two distinct security properties:

- semantic integrity: changing any policy field changes the request digest and therefore the proof context

freshness: every transaction has a new unpredictable nonce, even when the policy is identical.


## 15. Iteration 3 - deterministic proof-schema construction

The holder and verifier must independently reconstruct the same presentation schema. If statement identifiers or commitment generators are created randomly, the two parties could build semantically similar but cryptographically different transcripts.

The final protocol therefore fixes statement IDs and derives commitment generators using fixed domain-separated labels. These values are protocol constants. This is not cosmetic naming. In a Fiat-Shamir style transcript, statement descriptions and generators contribute to what is being proved.


## 16. The Iteration-4 design correction - static issuer definition vs dynamic revocation state

Source inspection exposed a subtle but important issue. In the current AnonCreds v2 implementation, IssuerPublic contains not only the credential verification material and schema, but also revocation-related public state. Issuing credentials can evolve the issuer’s revocation registry. At the same time, the signature statement contributes the issuer public object to the presentation transcript.

Therefore the project must not casually treat every later CredentialBundle.issuer snapshot as a new identity for the same credential definition.

The architecture now separates:

a frozen bootstrap public snapshot used by IssuerCredentialDefinitionV1 and normal core signature statements; and

dynamic RevocationStateV1 that may evolve separately if the revocation stretch goal is implemented.

One-time issuer bootstrap and the static/dynamic separation.

Iteration 4 confirmed that the final relation works with the frozen initial issuer-public definitions and that `IssuerPublic<BbsScheme>` survives JSON round-trip. It also confirmed issuer restart behavior using a JSON round-trip of `Issuer<BbsScheme>`. The static-definition/dynamic-revocation separation therefore remains frozen.


## 17. What Iteration 4 is and is not

Iteration 4 was the executable validation gate before production implementation, and it has passed.

It tested the exact final relation with two issuers, the same blind link secret, two signature statements, one equality statement, the education and income ranges, validity ranges, the exact nonce/request context, stable public serialization, issuer persistence, negative cases, and proof size/timing.

On the validated Arch Linux machine, every required check passed. After three warmups and 30 measured release-mode runs, proof generation was 1019.844 ms median / 1044.759 ms p95, verification was 99.599 ms median / 102.130 ms p95, and the serialized presentation was 7,982 bytes.

Validation also established three implementation constraints: use `Issuer::blind_sign_credential()` rather than directly calling `BlindCredentialRequest::verify()`; persist issuer secret state through a versioned JSON plaintext representation protected by encryption at rest rather than Serde BARE; and isolate hostile presentation decoding behind size limits and panic containment because malformed range-proof deserialization may panic in the dependency.


# Part III - Cryptographic Ideas in Easy but Technical Language


## 18. Credential authenticity: what a signature contributes

A digital credential is useful only if a verifier can establish who endorsed the claims and whether the claims were changed after issuance. A signature scheme conceptually has:


```text
(sk, pk) <- KeyGen(),
```


```text
sigma <- Sign(sk, m),
```


```text
Verify(pk, m, sigma) in {0,1}.
```

The issuer protects sk, while verifiers obtain pk through the authenticated credential-definition/trust process. A valid signature proves integrity and cryptographic authorship under that key. It does not prove that the issuer told the truth in the real world. A dishonest but trusted issuer can sign a false salary; cryptography cannot detect that external lie.


## 19. Why BBS-style anonymous credentials fit this project

A conventional signature is normally verified by presenting the signed message and signature. That defeats our goal when the signed message contains private claims.

BBS-style credentials support proof of knowledge of a signature over multiple messages. The holder can prove possession of a valid signature while keeping selected signed messages hidden. The proof is randomized, so the original signature does not have to be shown directly in every presentation.

For this project, BBS gives a natural foundation for:

- authentic hidden claims

- selective disclosure when needed

- blind signing of the holder secret

- equality relationships across hidden claims

composition with commitment/range statements.

We use the BBS backend supplied by the selected AnonCreds v2 implementation. We do not implement the pairing mathematics ourselves.


## 20. Blind issuance: why the holder secret can remain secret from issuers

The holder needs the same secret in credentials from independent issuers, but revealing that secret to every issuer would create unnecessary exposure.

Blind signing solves this. At a high level, the holder creates a blinded commitment to holder_link_secret. The issuer signs the credential with its own authoritative claims and the blinded claim. The holder later finalizes the credential.

The exact cryptographic protocol is implemented by the library. The important system property is that the issuer can bind its credential to a secret chosen by the wallet without learning that secret in plaintext.

Blind issuance of the same hidden wallet secret by two independent issuers.


## 21. Equality proofs: preventing mix-and-match

Imagine Alice has a valid university credential and Bob has a high-income employment credential. If the verifier checks two independent proofs with no relationship between them, someone could try to combine Alice’s degree proof with Bob’s income proof.

The final compound presentation includes an EqualityStatement over claim index 1 of both supported credential profiles:


```text
holder_link_secret_education
=
holder_link_secret_employment.
```

Because the equality is inside the same composite presentation as both credential-signature proofs, the verifier receives a stronger semantic statement than “I saw two individually valid private proofs.”


## 22. Commitments and why range proofs need them

A commitment can be understood as a mathematical sealed envelope. It binds the prover to a value while hiding the value. A typical conceptual form is:


```text
C = vG + rH,
```

where v is the message and r is fresh blinding randomness.

In our composite proof, commitment statements connect hidden signed numeric claims to range statements. The range proof must be about the same value that belongs to the authentic credential. A free-standing proof that some number is above INR 800,000 would be meaningless.


## 23. Range proofs

A range proof establishes an inequality over a hidden value. Our final policy uses six range relations:

- 6 <= isced_level <= 8

- annual_income_inr >= T

- education.valid_from_day <= D

- education.valid_until_day >= D

- employment.valid_from_day <= D

employment.valid_until_day >= D.

Here D is the public verification day from the signed request and T is the public income threshold.

The verifier learns the truth of these conditions, not the hidden numeric inputs.


## 24. Why validity dates are represented as epoch days

Human-readable dates contain formatting and timezone ambiguity. Inside a numeric proof, we need one deterministic integer representation.

A credential date is encoded as:


```text
epoch_day=<=ftfloor( (unix_seconds)/(86400) right)
```

using UTC semantics. The verifier request also includes a verification_day. This avoids calculating fuzzy concepts such as “today” inside the proof and makes boundary tests precise.

Request creation and request expiry still use Unix seconds because request lifetime is measured at a finer granularity than credential validity.


## 25. Fiat-Shamir transcript and context binding

Non-interactive zero-knowledge proofs need a challenge that cannot be chosen after seeing the proof in a way that breaks soundness. Many proof systems use a Fiat-Shamir transcript, where public statement data and proof commitments are hashed to derive the challenge.

For our system, this makes it important that the exact schema, statement identifiers, issuer information, ranges, and nonce are reconstructed consistently. It is also why random application-level statement IDs would be a mistake.

The project uses the library’s transcript implementation. We do not invent a new Fiat-Shamir transform.


## 26. Request canonicalization: why JSON needs a canonical form

Two JSON objects can be semantically identical but have properties in different orders or different insignificant whitespace. A digital signature or hash operates on bytes, not on a human interpretation.

RFC 8785 JCS gives a deterministic canonical JSON representation. The project computes:


```text
request_digest = SHA256(
"PPDIDZKP-REQUEST-V1
0" || JCS(request)
).
```

The domain separator prevents the same digest construction from being confused with another protocol object.


## 27. The nonce: freshness, not policy meaning

The nonce is 32 random bytes generated with a cryptographically secure random source. It answers a simple question: is this a fresh verification transaction?

The nonce is not a substitute for the request digest. Two requests with the same nonce but different policies must still be different statements. Likewise, two identical policies in different sessions should have different nonces.


## 28. Ed25519 request and definition signatures

The project uses Ed25519 for two ordinary application-layer signatures:

- issuers sign IssuerCredentialDefinitionV1 using a DID key authorized for assertionMethod

the verifier signs VerificationRequestV1 using a DID key authorized for authentication.

These Ed25519 signatures are not the anonymous credential signatures. They authenticate system metadata and request origin. The anonymous credential engine uses its BBS backend for privacy-preserving credential proofs.


## 29. Zero knowledge does not mean invisible

A ZKP hides the witness defined by the protocol. It does not automatically hide:

- issuer identities

- the policy itself

- the fact that a user satisfied a sensitive condition

- IP address

- cookies

- browser fingerprint

- account login

- timing

rare combinations of issuer and credential type.

Therefore the correct privacy claim is credential-layer minimization and cryptographic unlinkability properties under stated metadata assumptions, not perfect anonymity.


# Part IV - Exact Frozen Technical Blueprint

The following chapters are the exact protocol-oriented reference derived from the frozen technical specification. Earlier parts explained the ideas. This part gives the values, object boundaries, algorithms, storage decisions, and test requirements that implementation should follow.


## 30. Core Cryptographic Backend


### Backend

The primary backend is:

- repository: AnonCreds v2 Rust implementation

- crate/package: credx

- signature scheme: BBS backend

- pinned Git revision: 691297a7f9ffcc1f51a5d30741086402d64544c9

- Rust toolchain for reproducible PoC/benchmarking: 1.95.0

- range backend: bulletproofs-bls 4.0.0

- exact validated Cargo.lock SHA-256: 22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9

- exact validated PoC src/main.rs SHA-256: c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0

The archived manifest, source, lockfile, environment output, and hashes are frozen evidence. Production and CI reproduction use the pinned revision and committed lockfile with `--locked`.

All direct credx access is isolated in crypto-adapter.


### Why this backend

The selected backend directly provides the primitives needed by the project:

- BBS credential signatures

- blind signing of selected claims

- proof of knowledge of signed credentials

- equality relationships across hidden signed claims

- commitments linked to hidden signed numeric claims

- Bulletproof-style range statements

- optional revocation statements

- one composed presentation transcript

nonce-bound proof creation and verification.

This avoids the substantially larger research task of encoding an ordinary legacy signature verifier inside a custom SNARK circuit.


### Backend isolation

Application modules SHALL NOT import credx directly.

The crypto-adapter exports domain-level methods such as:


```text
trait PrivacyCredentialEngine {
fn bootstrap_issuer(...);
fn create_blind_issuance_request(...);
fn blind_issue(...);
fn finalize_credential(...);
fn create_presentation(...);
fn verify_presentation(...);
}
```

The exact Rust trait may be adjusted for ownership and async boundaries, but the dependency direction is fixed.


## 31. Holder Binding


### Definition

The wallet creates one high-entropy random scalar:

holder_link_secret  Fr ∈

It is stored only in the encrypted wallet and is submitted to issuers through the backend blind-signing protocol.

Each credential profile marks holder_link_secret as the only blindable claim.


### Cross-credential proof

For two credentials:

- education claim index 1 = holder_link_secret

employment claim index 1 = holder_link_secret.

The presentation contains one equality relation between those claim indexes.


### Exact security claim

The proof establishes:

The two valid signed credentials contain the same hidden holder-controlled secret, and the presenter knows the witness necessary to produce the presentation.

The project may describe this as same-subject binding under the trusted-issuance assumption, but must not claim unconditional proof that two documents belong to the same physical human.


### Secret lifecycle

- generated once when a wallet identity profile is initialized

- reused across compatible credentials that need cross-credential binding

- never disclosed to issuers or verifiers

- encrypted at rest

- never returned to JavaScript UI code

- loss requires re-issuance of credentials for a new wallet secret

deliberate sharing is outside the core adversary model.


## 32. Credential Profiles

All indexes are protocol constants and SHALL NOT change without incrementing the credential-profile version.


### EducationCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Normal presentation behavior: hidden

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Normal presentation behavior: blind + hidden

2 - Claim: isced_level; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

3 - Claim: degree_name; Backend type: HashedClaim; Normal presentation behavior: hidden; optionally disclosed

4 - Claim: field_of_study; Backend type: HashedClaim; Normal presentation behavior: hidden; optionally disclosed

5 - Claim: graduation_day; Backend type: NumberClaim; Normal presentation behavior: hidden

6 - Claim: valid_from_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

7 - Claim: valid_until_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

Semantics

isced_level uses integer ISCED education levels. The main policy accepts values 6 through 8, representing Bachelor’s-equivalent through doctoral-equivalent levels.

degree_name and field_of_study are human-readable values retained as claims for optional selective-disclosure demonstrations but are not revealed in the default policy.


### EmploymentIncomeCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Normal presentation behavior: hidden

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Normal presentation behavior: blind + hidden

2 - Claim: annual_income_inr; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

3 - Claim: employment_start_day; Backend type: NumberClaim; Normal presentation behavior: hidden

4 - Claim: valid_from_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

5 - Claim: valid_until_day; Backend type: NumberClaim; Normal presentation behavior: hidden range proof

Income semantics

annual_income_inr means gross annual income denominated in whole Indian rupees per year. No floating-point values are allowed.


### Date encoding

Externally, validity follows VCDM-style UTC date/time semantics. For the ZK representation, dates are normalized to a UTC epoch day:

epoch_day = floor(unix_seconds_utc / 86400)

The project-level numeric type is signed 64-bit integer. The crypto backend converts validated values into its NumberClaim representation.

The implementation supports 64-bit Rust targets only.


### Integer representation in canonical JSON protocol objects

The backend may use signed 64-bit integers internally after validation. Every integer-valued member of an application object hashed or signed with RFC 8785 JCS must be within the inclusive range `[-9007199254740991, 9007199254740991]`. This covers timestamps, epoch days, numeric profile/policy versions, thresholds, issuer-definition validity values, and revocation-state sequence/time values.

Reject the entire object before hashing or signing when an integer is outside this range. Integer fields do not accept fractions, `NaN`, infinity, or negative zero. A future version that needs a larger exact value must specify a canonical decimal string.


## 33. Issuer Bootstrap and Credential Definition


### One-time bootstrap

CredentialSchema::new and Issuer::new generate random identifiers and cryptographic state. Therefore they SHALL only be called in explicit issuer bootstrap, never on each server restart.

Bootstrap flow:

- build the fixed credential schema

- call Issuer<BbsScheme>::new once

- serialize issuer secret state to the validated versioned JSON plaintext representation, encrypt and integrity-protect it at rest, and persist the encrypted record

- preserve the initial IssuerPublic<BbsScheme> snapshot returned at bootstrap

- create and sign IssuerCredentialDefinitionV1

- publish the definition

add its digest to verifier trust configuration.

Normal service restart loads existing state and SHALL NOT regenerate the issuer.

Serde BARE SHALL NOT be used for issuer persistent state. JSON is only the validated inner serialization; it still contains issuer secret key material and must never be written to disk unencrypted. The encrypted outer record carries an explicit storage version so migrations are deliberate.


### Service identity key and master-secret lifecycle

Bootstrap and ordinary startup are separate modes. Each issuer bootstrap creates its BBS state, one Ed25519 `assertionMethod` key for definition signatures, and one independent random 32-byte service master secret. Verifier bootstrap creates one Ed25519 `authentication` key for request signatures and a different random 32-byte service master secret.

Ed25519 private keys and issuer backend state are stored as versioned XChaCha20-Poly1305 envelopes under that service's master secret. Each encryption uses a fresh 24-byte nonce and authenticates the storage version, service role, service ID, object type, and key ID as additional data. The master secret is supplied separately through a permission-restricted secret file or environment/secret-manager injection; it is not stored beside the ciphertext as ordinary application data.

Ordinary startup only loads. It authenticates and decrypts every required envelope, validates the service identity and public-key/DID match, validates issuer state against the frozen definition where applicable, and starts HTTP only after all checks pass. Missing, malformed, unauthentic, mismatched, or unreadable secrets make startup fail closed. No normal startup path may call `Issuer::new`, generate an Ed25519 key or master secret, overwrite state, or silently regenerate an identity. Bootstrap also refuses to overwrite an initialized service; rotation, recovery, and migration are explicit administrative operations.


### Why the initial public snapshot is frozen

The current backend IssuerPublic contains both static cryptographic parameters and a revocation accumulator. Issuance mutates the issuer’s revocation registry. The signature-statement transcript nevertheless includes the complete IssuerPublic structure.

Therefore the project adapter uses the immutable public snapshot created at credential-definition bootstrap for all normal signature statements. It does not replace that definition with the per-credential CredentialBundle.issuer snapshot.

Dynamic revocation state is handled separately.

This is a backend-specific adapter invariant and must be covered by integration tests.


## 34. IssuerCredentialDefinitionV1

The purpose of the object is to bridge DID-authenticated institutional identity to the exact AnonCreds public material accepted by the verifier.

Conceptual structure:


```json
{
"version": "IssuerCredentialDefinitionV1",
"issuer_did": "did:web:university.example",
"credential_profile": "EducationCredentialV1",
"credential_profile_version": 1,
"proof_suite": "credx-bbs-v1",
"credx_revision": "691297a7f9ffcc1f51a5d30741086402d64544c9",
"issuer_public": { "...": "frozen serialized IssuerPublic<BbsScheme>" },
"valid_from": 0,
"valid_until": 0,
"verification_method": "did:web:university.example#credential-definition-key"
}
```

The definition body is canonicalized with RFC 8785 JCS.

definition_digest = SHA256("PPDIDZKP-ISSUER-DEFINITION-V1\0" || JCS(definition_body))

An Ed25519 signature is produced over the digest using a verification method authorized in the issuer DID document under assertionMethod.

The signature envelope contains:

- algorithm identifier

- verification-method DID URL

- base64url signature

base64url definition digest.

The verifier SHALL:

- resolve the DID

- confirm DID document id equals the expected DID

- find the requested verification method

- require it to be authorized under assertionMethod

- parse the Ed25519 public JWK

- canonicalize the definition body

- recompute the digest

- compare the supplied digest

- verify the Ed25519 signature

- compare the trusted definition digest in local policy

- deserialize the frozen IssuerPublic<BbsScheme>

construct the cryptographic presentation schema from that trusted value.

Holder-supplied arbitrary issuer public parameters SHALL never become authoritative.


## 35. DID Documents and Resolver


### Main DID method

The final network demo uses did:web for institutional issuer/verifier identities. did:key is supported for fixtures/unit tests.


### Key representation

For the project’s ordinary Ed25519 DID authentication keys, DID documents use an Ed25519 publicKeyJwk with:

- kty = OKP

- crv = Ed25519

x = base64url(public_key_bytes).

This avoids requiring the project to implement a separate Multibase/Multicodec stack merely for ordinary request/definition signatures.


### Verification relationships

- issuer credential-definition signing key: assertionMethod

- verifier request-signing key: authentication

encryption key agreement: not needed in core.

A key SHALL only be accepted for the relationship under which the DID document authorizes it.


### Resolver security requirements

DidWebResolver SHALL:

- accept only syntactically valid did:web identifiers

- use HTTPS outside explicit test mode

- enforce a response-size limit

- enforce connection/read timeout

- validate returned DID document id

- reject malformed verification methods

- avoid unbounded redirect following

- reject cross-origin redirects unless explicitly allowed by the method rules

- implement bounded caching

- prevent arbitrary internal-network fetches when processing untrusted DID values

return distinct errors for resolution failure, malformed DID document, missing verification method, and wrong verification relationship.

DID resolution proves key-control information, not trust.


## 36. Trust Registry

The verifier maintains local contextual trust configuration.

Conceptual entry:


```text
TrustedIssuerDefinition {
issuer_did,
credential_profile,
credential_profile_version,
issuer_definition_digest,
verification_method_id,
trust_status,
trust_valid_from,
trust_valid_until
}
```

trust_status  { ACTIVE, SUSPENDED, REVOKED } ∈

Trust is evaluated per credential profile. A university trusted for education credentials is not automatically trusted for income credentials.

For the prototype, trust changes are administrator-managed configuration changes. No Web-of-Trust or reputation graph is implemented.


## 37. Issuance Protocol


### Issuance principle

Issuer-controlled claims SHALL be loaded from the issuer’s synthetic authoritative dataset. The holder may not self-submit their degree or income value as an authoritative claim.


### Simulated authentication

Because real identity proofing is out of scope, each issuer provides a controlled demo authentication/session mechanism. Each issuer maintains a separate local subject reference; the university and employer do not rely on a shared government identifier.

The demo SHALL make clear that this authentication substitutes for real institutional login/identity proofing.


### Flow

- wallet obtains issuer definition

- wallet verifies issuer definition authentication

- user completes simulated issuer authentication

- issuer creates a short-lived issuance session linked to an internal subject record

- wallet creates a blind credential request containing only holder_link_secret as a blind claim

- wallet sends issuance-session identifier and blind request

- issuer checks the issuance session and passes the request to `Issuer::blind_sign_credential()`, which performs the required blind-context verification as part of the supported blind-signing path

- issuer loads authoritative claims for the session

- issuer generates a random hidden revocation identifier

- issuer blind-signs the credential

- wallet unblinds it

- wallet validates the resulting credential structure

wallet stores only the credential plus the trusted issuer-definition digest and local metadata in the encrypted vault.

The current CredentialBundle.issuer snapshot is not used as the verifier’s trusted definition identity.

The application must not call `BlindCredentialRequest::verify()` directly. In any older explanation, “issuer verifies the blind request” means the validation performed inside `Issuer::blind_sign_credential()` after session and authoritative-claim checks.


## 38. VerificationRequestV1

Conceptual request:


```json
{
"version": "PPDIDZKP-REQUEST-V1",
"request_id": "...",
"verifier": {
"did": "did:web:verifier.example",
"audience": "https://verifier.example"
},
"created_at": 0,
"expires_at": 0,
"verification_day": 0,
"nonce": "<32 random bytes, base64url>",
"proof_profile": "credx-bbs-v1",
"policy": {
"policy_id": "employment-eligibility-v1",
"policy_version": 1,
"education": {
"credential_profile": "EducationCredentialV1",
"accepted_definition_digests": ["..."],
"minimum_isced_level": 6,
"maximum_isced_level": 8
},
"employment": {
"credential_profile": "EmploymentIncomeCredentialV1",
"accepted_definition_digests": ["..."],
"minimum_annual_income_inr": 800000
},
"require_same_holder_binding": true,
"require_current_validity": true
}
}
```


### Nonce

The verifier generates 32 cryptographically random bytes for every request and sends them as unpadded base64url.

The decoded 32 bytes are passed directly to Presentation::create and Presentation::verify.


### Request digest

request_digest = SHA256("PPDIDZKP-REQUEST-V1\0" || JCS(VerificationRequestV1))

PresentationSchema.id = "ppdidzkp:req:v1:" || BASE64URL_NO_PAD(request_digest)

Thus the proof transcript is committed to the complete semantic request in addition to the independent nonce and statement contents.

This exact schema identifier is a protocol invariant. `request_digest` is exactly 32 SHA-256 bytes, and `BASE64URL_NO_PAD` uses the RFC 4648 URL-safe alphabet without `=` padding. A bare digest, different/shortened prefix, padded base64url, or standard Base64 is not equivalent. Holder and verifier call the same `protocol` crate function; changing the prefix or encoding requires a protocol-version decision and revalidation.


### Request validity

Default request lifetime: five minutes.

The verifier records the request server-side before sending it to a wallet.

Request clock skew may be tolerated for transport timestamps, but verification_day is a verifier-defined UTC date and is not holder-controlled.


## 39. VerifierRequestEnvelopeV1

The verifier signs the request digest using an Ed25519 DID verification method authorized under authentication.

Conceptual structure:


```json
{
"request": { "...": "VerificationRequestV1" },
"request_digest": "...",
"signature": {
"algorithm": "Ed25519",
"verification_method": "did:web:verifier.example#request-auth-key",
"value": "..."
}
}
```

Wallet processing:

- recompute request digest

- resolve verifier DID

- require the verification method under authentication

- verify Ed25519 signature

- validate request time window

- validate supported proof/profile versions

- show the user the exact requested statements and disclosed values

require explicit consent before proof creation.


## 40. Deterministic Presentation Schema

Holder and verifier reconstruct the presentation schema independently. Therefore no cryptographically relevant statement identifier or generator may be randomly generated during request processing.


### Fixed statement IDs

Core IDs:


```text
sig.education
sig.employment
```


```text
eq.holder_link_secret
```


```text
commit.education.isced_level
range.education.isced_level
```


```text
commit.employment.annual_income_inr
range.employment.annual_income_inr
```


```text
commit.education.valid_from_day
range.education.valid_from_day
```


```text
commit.education.valid_until_day
range.education.valid_until_day
```


```text
commit.employment.valid_from_day
range.employment.valid_from_day
```


```text
commit.employment.valid_until_day
range.employment.valid_until_day
```


### Commitment generator logical names

The range compiler accepts exactly six v1 logical names:

```text
education.isced_level
employment.annual_income_inr
education.valid_from_day
education.valid_until_day
employment.valid_from_day
employment.valid_until_day
```

The logical name `X` never contains the `commit.` or `range.` statement-ID prefix. For each exact `X`:

```text
message_generator = create_domain_proof_generator(
    UTF8("PPDIDZKP-V1:commit:" || X || ":message")
)

blinder_generator = create_domain_proof_generator(
    UTF8("PPDIDZKP-V1:commit:" || X || ":blinder")
)
```

The twelve exact generator-domain strings are:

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

Statement IDs are separately derived as `commit.<logical-name>` and `range.<logical-name>`. A domain containing `commit.commit.` or `commit.range.` is invalid. Any change to these strings is a protocol-version change and requires revalidation.


## 41. Compound ZK Relation

Let:

- CU = education credential

- CE = employment credential

- pkU, pkE = trusted BBS issuer public definitions

- sU, sE = hidden link secrets

- L = hidden ISCED level

- I = hidden annual income

- D = public verification day

T = public minimum-income threshold.

The main presentation proves:


```text
ValidBBS(pkU, CU)
AND ValidBBS(pkE, CE)
AND sU = sE
AND 6 <= L <= 8
AND I >= T
AND validFrom(CU) <= D
AND D <= validUntil(CU)
AND validFrom(CE) <= D
AND D <= validUntil(CE)
```

The presentation transcript is additionally bound to the verifier request digest and 256-bit random nonce.

The core implementation maps this to:

- 2 SignatureStatements

- 1 EqualityStatement

- 6 CommitmentStatements

6 RangeStatements.

No arbitrary set-membership proof is required in the core.


## 42. Privacy Disclosure Policy


### Main demonstration

The verifier learns:

- accepted university issuer identity

- accepted employer issuer identity

- credential profile types

- education-level predicate result

- income-threshold predicate result

- same-hidden-holder-binding result

- credential-validity result

- request context and policy

final structured decision.

The verifier does not learn:

- the link secret

- exact income

- exact ISCED level unless separately requested

- exact degree name in predicate mode

- field of study

- graduation date

- employment start date

- revocation IDs

- raw credentials

- student number or employee number because they are not part of the core profiles

holder DID because none is required for the privacy proof.


### Selective-disclosure demonstration

A second mode may explicitly request disclosure of degree_name to demonstrate the difference between:

hidden predicate proof; and

deliberate selective disclosure.

All disclosure requests SHALL appear in the consent UI before proof generation.


## 43. Unlinkability Claim

The project claims credential-layer cryptographic unlinkability properties, not global anonymity.

Repeated BBS presentations randomize proof material and do not expose a stable credential signature or hidden holder identifier. However, correlation can still arise from:

- issuer DID combinations

- credential-profile combinations

- disclosed attributes

- rare policy choices

- timing

- application account state

- IP/network metadata

browser/device fingerprinting.

Issuer hiding is not implemented.

Issuer key policy SHALL avoid one signing key per holder. A credential definition is shared by an issuer/profile/version cohort.


## 44. Wallet Architecture


### Application

The holder application uses Tauri 2 with a React/TypeScript/Vite frontend and Rust backend commands.

All cryptographic operations and secret-bearing storage operations occur in Rust.

The JavaScript layer may receive only display-safe metadata needed for UI rendering. It SHALL NOT receive:

- plaintext link secret

- vault master key

- issuer private state

raw decrypted credential payloads unless an explicit user-facing credential-details view is implemented and the risk is accepted.


### Local storage

SQLite is the local storage container. rusqlite with bundled SQLite is preferred to minimize host dependency variance.

The database is not considered the confidentiality boundary. Sensitive records are encrypted before insertion.

Suggested tables:


```text
vault_meta(
vault_version,
kdf_salt,
kdf_memory_kib,
kdf_iterations,
kdf_parallelism,
created_at
)
```


```text
encrypted_records(
record_id,
record_type,
record_version,
nonce,
ciphertext,
created_at,
updated_at
)
```


```text
cached_public_objects(
object_digest,
object_type,
json,
fetched_at,
expires_at
)
```

Issuer/profile metadata that is not required for database indexing SHOULD remain inside the encrypted record to reduce local metadata leakage.


### Password KDF

Use Argon2id with the RFC 9106 second recommended configuration as the initial fixed profile:

- memory: 64 MiB

- iterations: 3

- lanes: 4

- random salt: 16 bytes

output: 32 bytes.

The actual unlock latency is benchmarked on the project machine. If changed, the parameters are stored in vault_meta and the change is documented as a KDF profile version.


### Record encryption

Use XChaCha20-Poly1305:

- 256-bit key

- unique random 24-byte nonce per encryption

- authenticated associated data containing record_type, record_id, and record_version

authentication failure causes record rejection with no partial parsing.

Sensitive key buffers SHALL be wrapped in zeroizing memory containers where practical.


### Lock behavior

- locked on process start

- explicit lock command

- locked when the app closes

- default idle auto-lock: 10 minutes

decrypted credentials and master key removed from application state on lock.


## 45. Issuer Services

Each issuer is a separate Rust HTTP service using Axum. These are the canonical v1 issuer routes; older aliases are not implemented.


```text
GET  /health
GET  /.well-known/did.json              # when service itself hosts its did:web document
GET  /v1/credential-definition
POST /v1/issuance/sessions
POST /v1/credentials/blind-issue
```

POST /v1/issuance/sessions performs simulated subject authentication and returns a short-lived one-time session token.

POST /v1/credentials/blind-issue accepts only:

- issuance session

- blind request

protocol version.

The issuer, not the wallet, selects authoritative education/employment claims from its synthetic dataset.

Issuer secret state SHALL be serialized as versioned JSON plaintext and then protected with authenticated encryption at rest. It must never be persisted as plaintext or as Serde BARE. Production HSM/key-management design is outside project scope.

The BBS state and Ed25519 definition-signing key follow the explicit bootstrap/load lifecycle described above. The service fails closed before binding HTTP when the master secret or authenticated state cannot be loaded.


## 46. Verifier Service

The verifier is a Rust Axum service. These are the canonical v1 verifier routes; older aliases and a separate `/v1/results/{request_id}` route are not part of the mandatory v1 API.


```text
GET  /health
GET  /.well-known/did.json
POST /v1/verification-requests
GET  /v1/verification-requests/{request_id}
POST /v1/presentations
```

The verifier's Ed25519 request-signing key follows the explicit bootstrap/load lifecycle described above. The service fails closed before binding HTTP when its master secret or authenticated key state cannot be loaded.


### Request persistence

SQLite table:


```text
verification_requests(
request_id PRIMARY KEY,
canonical_request_json,
request_digest,
status,
created_at,
expires_at,
consumed_at
)
```

status  { ISSUED, CONSUMED, EXPIRED } ∈


### Atomic replay protection

After all cryptographic, identity, trust, time, and policy checks pass:


```text
UPDATE verification_requests
SET status = 'CONSUMED', consumed_at = ?
WHERE request_id = ? AND status = 'ISSUED';
```

The presentation is accepted only when exactly one row is updated.

This handles simultaneous duplicate submissions: both may complete expensive cryptographic verification, but only one may consume the request.

Failed presentations do not consume a request.


## 47. Verification Pipeline

The verifier SHALL execute checks in this order or an equivalent order that preserves the same security properties:

- parse request/presentation envelope

- locate stored request by request_id

- require request status ISSUED

- require request not expired

- compare stored canonical request/digest with submitted context

- independently resolve required issuer DIDs

- authenticate each IssuerCredentialDefinitionV1

- check contextual trust registry

- rebuild the deterministic presentation schema from trusted definitions and stored request

- decode the 32-byte stored nonce

- call `crypto_adapter::decode_presentation_bounded()` as the sole untrusted BARE decode path

- verify the composite presentation

- evaluate disclosure constraints and expected statement set

- determine revocation result (NOT_CHECKED in core unless stretch enabled)

- atomically consume the request

return structured result.

The verifier SHALL never use public parameters supplied solely by the holder to decide which credential definition is trusted.


## 48. Structured Verification Result

Conceptual result:


```json
{
"request": {
"authenticated": true,
"fresh": true,
"not_expired": true,
"not_previously_consumed": true
},
"cryptographic_proof_valid": true,
"issuers": [
{
"role": "education",
"did_resolved": true,
"credential_definition_authenticated": true,
"trusted_for_profile": true
},
{
"role": "employment",
"did_resolved": true,
"credential_definition_authenticated": true,
"trusted_for_profile": true
}
],
"holder_binding": {
"same_hidden_binding": true
},
"predicates": {
"minimum_education_level": true,
"minimum_income": true,
"education_currently_valid": true,
"employment_currently_valid": true
},
"revocation_status": "NOT_CHECKED",
"policy_satisfied": true,
"overall": true,
```


```text
"reason_codes": []
}
```

A cryptographically valid proof from an untrusted issuer SHALL produce:

cryptographic_proof_valid = true, trusted_for_profile = false, overall = false.

The result model intentionally prevents the application from confusing mathematical proof validity with trust or status.


## 49. Revocation


### Core

Credential issuance includes the backend-required hidden revocation claim and witness, but the mandatory core does not claim active revocation checking.

Core output:

revocation_status = NOT_CHECKED

The system SHALL NOT label the credential non-revoked unless a real non-revocation proof has been verified against authenticated current revocation state.


### Dynamic RevocationStateV1

Revocation state is separate from the static trusted credential-definition identity.

Conceptual object:


```text
RevocationStateV1 {
issuer_definition_digest,
sequence_number,
updated_at,
accumulator,
signature_verification_method,
signature
}
```

The issuer signs the state. Verifiers/holders authenticate it through the issuer DID.


### Stretch goal

If core functionality is complete, implement one privacy-preserving non-revocation flow using the backend revocation statement. Benchmark its proof-generation, verification, proof-size, and witness-update costs separately.


## 50. Serialization and Wire Formats

Structured summary

VerificationRequestV1: JSON

VerifierRequestEnvelopeV1: JSON

IssuerCredentialDefinitionV1: JSON

DID document: JSON / JSON-LD as method requires

Objects hashed/signed at application layer: RFC 8785 JCS UTF-8

ZK presentation: serde_bare bytes, transported as base64url or binary body

IssuerPublic<BbsScheme> inside definition: validated Serde JSON representation

issuer secret state: validated versioned Serde JSON plaintext representation inside authenticated encrypted storage; never Serde BARE

wallet encrypted payloads: versioned serialized payload encrypted with XChaCha20-Poly1305

All external structures include an explicit version field.

Untrusted presentation decoding is a security boundary. `crypto_adapter::decode_presentation_bounded()` is the only function allowed to convert externally supplied bytes into `Presentation<BbsScheme>`; HTTP handlers and `verifier-core` never call Serde BARE or a backend decoder directly.

The function checks the protocol/proof-profile version, rejects non-canonical base64url and more than `87_382` encoded characters before allocation-heavy work, then rejects more than `65_536` decoded or binary bytes. Serde BARE deserialization and immediate validation against the exact compiled statement/proof and disclosure shape run inside one unwind-containment boundary. Duplicates and unknown/missing entries are rejected before cryptographic verification.

Size failures map to `PRESENTATION_TOO_LARGE`; strict base64url, Serde, backend decoder, or unwinding-panic failures map to `PRESENTATION_DESERIALIZATION_FAILED`; structural mismatch maps to `PRESENTATION_STRUCTURE_INVALID`. Raw dependency errors and panic payloads never cross the API boundary. Panic containment complements, but does not replace, byte limits, structural validation, resource limits, or worker-process isolation. An aborting panic cannot be caught in-process, so production either uses an unwind-capable boundary or isolates decoding in a worker process.


## 51. Domain Separation

Application-level cryptographic hashes SHALL use fixed domain-separation prefixes.

Mandatory prefixes:


```text
PPDIDZKP-REQUEST-V1\0
PPDIDZKP-ISSUER-DEFINITION-V1\0
PPDIDZKP-REVOCATION-STATE-V1\0
PPDIDZKP-V1:commit:<logical-name>:message
PPDIDZKP-V1:commit:<logical-name>:blinder
```

Prefixes are ASCII and are protocol constants.

`<logical-name>` is exactly one of the six names in Section 40 and never includes `commit.` or `range.`.


## 52. Recommended Rust Technology Stack


### Core/reproducibility

- Rust 1.95.0 for pinned crypto PoC and benchmark reproduction

- AnonCreds v2 credx pinned Git revision

- serde / serde_json

- serde_bare

- sha2

- base64

serde_json_canonicalizer 0.3.2.


### Wallet security

- argon2 0.5.3

- chacha20poly1305 0.11.x using XChaCha20-Poly1305

- zeroize

rusqlite 0.40.x with bundled.


### Service identity/request signatures

- ed25519-dalek 2.2.x

JWK parsing implemented as a narrow project type for OKP/Ed25519 rather than a general JOSE stack unless needed.


### HTTP services

- Axum 0.8.x

- Tokio 1.x

- Tower/Tower HTTP where needed

Reqwest 0.12.x for DID/definition retrieval with strict resolver limits.


### Holder UI

- Tauri 2

- React

- TypeScript

Vite.

Exact non-crypto patch versions are frozen by Cargo.lock and frontend lockfile at the implementation milestone. Security-sensitive dependency changes after benchmarking require re-running the relevant tests.


## 53. Rust Workspace Boundaries

`credential-profiles` is a standalone backend-independent crate. It owns credential profile identifiers, versions, claim counts, exact claim indexes, and semantic validation rules; these semantics do not live inside `domain-model` or `crypto-adapter`.


```text
workspace/
├── crates/
│   ├── domain-model/
│   ├── credential-profiles/
│   ├── protocol/
│   ├── crypto-adapter/
│   ├── did-resolver/
│   ├── issuer-definition/
│   ├── trust-policy/
│   ├── wallet-core/
│   ├── verifier-core/
│   └── benchmark-core/
│
├── apps/
│   ├── university-issuer/
│   ├── employer-issuer/
│   ├── verifier-service/
│   └── holder-wallet/
│       ├── src-tauri/
│       └── frontend/
│
├── fixtures/
│   ├── did-documents/
│   ├── issuer-data/
│   └── policies/
│
├── tests/
│   ├── integration/
│   └── adversarial/
│
└── benches/
```

Dependency rules:

- `domain-model` remains backend-independent.
- `credential-profiles` may depend on shared domain identifiers/types but never on `credx`.
- `protocol` owns canonicalization, JCS integer checks, digests, domain separation, schema-ID construction, route/wire constants, and presentation limits.
- `crypto-adapter` depends on `domain-model`, `credential-profiles`, `protocol`, and the pinned backend.
- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`.
- application crates depend on project crates, never directly on backend libraries.


## 54. API Error Model

All service errors use a stable machine-readable code plus safe human message.

Example categories:


```text
INVALID_REQUEST
REQUEST_EXPIRED
REQUEST_ALREADY_CONSUMED
VERIFIER_DID_RESOLUTION_FAILED
VERIFIER_SIGNATURE_INVALID
ISSUER_DID_RESOLUTION_FAILED
ISSUER_DEFINITION_INVALID
ISSUER_NOT_TRUSTED
UNSUPPORTED_CREDENTIAL_PROFILE
UNSUPPORTED_PROOF_PROFILE
PRESENTATION_DESERIALIZATION_FAILED
PRESENTATION_CRYPTO_INVALID
POLICY_NOT_SATISFIED
CREDENTIAL_TIME_INVALID
REVOCATION_NOT_CHECKED
WALLET_LOCKED
VAULT_AUTHENTICATION_FAILED
```

Do not return raw cryptographic internals or secret material in production responses.


## 55. Logging and Audit

Logs SHALL NOT contain:

- holder link secret

- decrypted credential payloads

- exact hidden income

- blind-request witnesses/blinders

- wallet password or derived key

raw issuer private keys.

Verifier audit records may store:

- request ID

- policy ID/version

- issuer DIDs/definition digests

- high-level result flags

- reason codes

- latency metrics

timestamp.

The audit log should not store the full presentation unless explicitly required for a controlled experiment.


## 56. Functional Test Matrix

Mandatory automated tests include:

- valid two-issuer compound presentation succeeds

- different hidden link secrets fail

- ISCED 6 with accepted range succeeds

- ISCED 5 fails

- income above threshold succeeds

- income below threshold fails

- education expired fails

- employment not yet valid fails

- wrong presentation nonce fails

- changed audience fails

- changed income threshold fails

- changed verification day fails

- changed request/policy version fails

- wrong education issuer public definition fails

- wrong employer issuer public definition fails

- untrusted but cryptographically valid issuer yields overall failure

- malformed issuer definition fails

- issuer-definition signature under wrong DID key fails

- DID key not authorized for assertion method fails

- verifier request signed with unauthorized DID key fails

- replay after successful consume fails

- two concurrent successful submissions result in exactly one acceptance

- bit-flipped presentation rejects without uncaught panic or process termination

- truncated presentation rejects without uncaught panic or process termination

- malformed/random range-proof bytes reject without uncaught panic or process termination

- oversized presentation rejects before dependency deserialization

- unsupported profile version fails

- wallet wrong password fails without decrypting records

- modified vault ciphertext fails AEAD authentication

- encrypted, versioned JSON issuer secret-state save/load retains ability to issue under frozen definition

- IssuerPublic JSON round-trip preserves proof verification

two fresh presentation sessions yield different serialized proof bytes.

Every hostile presentation-decoding test must also verify that the same process remains healthy and successfully verifies a subsequent valid presentation.


# Part V - End-to-End Flow: What Actually Happens on Demo Day


## 57. Four architectural planes in one picture


```mermaid
flowchart LR
    U[University Issuer]:::actor
    E[Employer Issuer]:::actor
    W[Holder Wallet<br/>Tauri + React + Rust]:::wallet
    V[Verifier Service]:::control
    DID[DID Documents / Resolver]:::identity
    TR[Contextual Trust Registry]:::trust
    DB[(Verifier Request DB)]:::data

    U -->|blind BBS issuance| W
    E -->|blind BBS issuance| W
    V -->|signed VerificationRequestV1| W
    W -->|one compound ZK presentation| V
    U -->|publish DID + signed credential definition| DID
    E -->|publish DID + signed credential definition| DID
    V -->|publish verifier DID| DID
    DID -->|authenticated verification methods| W
    DID -->|authenticated issuer definitions| V
    TR -->|accepted issuer/profile definitions| V
    DB -->|request state: ISSUED / CONSUMED / EXPIRED| V

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef wallet fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef identity fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef data fill:#fff7e8,stroke:#c89c50,color:#62450f,stroke-width:1px;
```

The system is easier to understand if each responsibility is kept in its own plane.

The four planes: identity/trust, credentials, presentation, and final decision.

A panel may ask why these are separate. The answer is that each plane answers a different security question. A correct zero-knowledge proof cannot replace issuer governance. A trusted issuer cannot replace proof freshness. An encrypted wallet cannot prove a salary threshold. Keeping these concerns separate makes both code and academic claims clearer.


## 58. First-time system bootstrap


```mermaid
sequenceDiagram
    participant A as Issuer Administrator
    participant I as Issuer Core
    participant S as Persistent Issuer State
    participant D as DID / Definition Hosting

    A->>I: Bootstrap credential profile once
    I->>I: Create CredentialSchema + Issuer<BbsScheme>
    I->>S: Persist versioned JSON state under authenticated encryption
    I->>I: Freeze bootstrap IssuerPublic
    I->>D: Publish DID document
    I->>D: Publish signed IssuerCredentialDefinitionV1
    Note over I,S: Normal restarts load state. They do not regenerate issuer keys or schema IDs.
```

Before any holder receives credentials, each issuer performs a one-time bootstrap.

For the university:

Define EducationCredentialV1 in the exact frozen claim order.

Create the AnonCreds issuer once.

Serialize the issuer secret state as versioned JSON and persist it only after authenticated encryption.

Preserve the initial public snapshot used for the credential definition.

Build IssuerCredentialDefinitionV1 around that snapshot.

Canonicalize and hash the definition body.

Sign the digest with the university DID assertionMethod key.

Publish the DID document and signed definition.

Add the expected definition digest to verifier trust configuration.

The employer follows the same pattern for EmploymentIncomeCredentialV1.

Normal service restarts load existing issuer state. Calling Issuer::new on every startup would create new key material and break the stable credential-definition model.


## 59. Wallet creation

The wallet is initialized locally. It creates:

- the vault database

- a random KDF salt

- a password-derived encryption key using Argon2id

one random holder_link_secret for the wallet identity profile.

The link secret is encrypted at rest and is never displayed in normal UI. Losing it means existing credentials bound to it cannot be used for the compound holder-binding relation. Production-grade secret recovery is outside the core project.


## 60. University credential issuance


```mermaid
sequenceDiagram
    participant W as Holder Wallet
    participant U as University Issuer
    participant D as DID / Definition Hosting

    W->>D: Resolve university DID + credential definition
    D-->>W: DID document + signed IssuerCredentialDefinitionV1
    W->>W: Authenticate assertionMethod + definition digest
    W->>U: Start simulated authenticated issuance session
    U-->>W: Short-lived issuance_session_id
    W->>W: Load/generate holder_link_secret
    W->>W: Create BlindCredentialRequest(link_secret)
    W->>U: issuance_session_id + blind request
    U->>U: Load authoritative education claims
    U->>U: Add hidden revocation_id; call Issuer::blind_sign_credential
    U-->>W: BlindCredentialBundle
    W->>W: Unblind, validate, encrypt, and store credential
```

The holder starts a simulated university issuance session. The university authenticates the subject using the fixture/session logic. This authentication step matters because the later equality proof is meaningful only if issuers bind the wallet secret to the intended subject.

The wallet sends a blind issuance request for holder_link_secret. The university supplies authoritative education claims from its own data source; the holder must not be able to choose isced_level or graduation data arbitrarily. The issuer blind-signs the combined credential. The wallet finalizes it and stores it encrypted.

The validated issuer path is `Issuer::blind_sign_credential()`. The application does not separately invoke `BlindCredentialRequest::verify()`.

A safe UI may display a summary such as “Education credential received from Example University” while keeping raw cryptographic objects in Rust-side storage.


## 61. Employer credential issuance

The employer flow is independent. The employer has a different issuer key and a different local subject reference. The wallet nevertheless uses the same hidden holder_link_secret in the blind issuance request.

The employer supplies authoritative annual_income_inr, employment dates, and validity dates. The holder finalizes and stores the second credential.

At this point the wallet has two valid credentials. There is no public field saying they are the same person. The cross-credential relationship becomes visible only as a zero-knowledge equality result when a verifier explicitly requests it.


## 62. Verifier creates an eligibility request


```mermaid
sequenceDiagram
    participant RP as Relying Party
    participant V as Verifier
    participant W as Wallet
    participant VD as Verifier DID Hosting

    RP->>V: Request employment-eligibility-v1
    V->>V: Generate request_id + 32-byte nonce
    V->>V: Set audience, verification day, expiry, policy, thresholds
    V->>V: RFC 8785 JCS + SHA-256 request_digest
    V->>V: Persist request as ISSUED
    V->>V: Sign digest with DID authentication key
    V-->>W: VerifierRequestEnvelopeV1
    W->>VD: Resolve verifier DID
    VD-->>W: DID document
    W->>W: Verify authentication relationship + signature
    W->>W: Display exact disclosures and hidden predicates
    W->>W: User consent
```

For the main demonstration, the verifier policy asks for:

- an accepted EducationCredentialV1 definition

- 6 <= isced_level <= 8

- an accepted EmploymentIncomeCredentialV1 definition

- annual_income_inr >= 800000

- same hidden holder binding

both credentials valid on verification_day.

It also supplies a verifier DID, audience, request ID, created time, expiry, proof-profile version, and 32 random nonce bytes.

The verifier calculates and signs the request digest. It stores the request in state ISSUED before sending the envelope to the wallet.

Creation, signing, authentication, and consent for a verifier request.


## 63. Wallet authenticates the request and asks for consent

Before choosing credentials or creating a proof, the wallet:

- parses the request defensively

- resolves the verifier DID

- checks that the referenced verification method is authorized for authentication

- recomputes the canonical request digest

- verifies the Ed25519 request signature

- checks request lifetime and supported proof profile

- compiles the request into the supported fixed proof template

- identifies the credentials it can use

shows the user what will be proved and what will be disclosed.

A good consent screen does not say “nothing is shared.” It says, for example:

Will prove privately: education level is Bachelor’s-equivalent or higher; annual income is at least INR 800,000; both credentials are currently valid; both credentials share the same hidden holder binding.

Will reveal: issuer identities, credential profile types, verifier/policy context, and any explicitly requested disclosed attribute. In the main mode no exact degree or income value is disclosed.


## 64. Wallet constructs one compound presentation


```mermaid
flowchart TB
    CU[Education Credential]:::cred
    CE[Employment / Income Credential]:::cred
    SU[Signature PoK - Education]:::proof
    SE[Signature PoK - Employment]:::proof
    EQ[Equality Proof<br/>holder_link_secret U = E]:::proof
    EDU[Range Proof<br/>6 <= ISCED <= 8]:::proof
    INC[Range Proof<br/>income >= threshold]:::proof
    VU1[Range Proof<br/>edu valid_from <= D]:::proof
    VU2[Range Proof<br/>edu valid_until >= D]:::proof
    VE1[Range Proof<br/>employment valid_from <= D]:::proof
    VE2[Range Proof<br/>employment valid_until >= D]:::proof
    CTX[Request digest + 256-bit nonce]:::ctx
    P[One Compound Presentation]:::out

    CU --> SU --> P
    CE --> SE --> P
    CU --> EQ --> P
    CE --> EQ
    CU --> EDU --> P
    CE --> INC --> P
    CU --> VU1 --> P
    CU --> VU2 --> P
    CE --> VE1 --> P
    CE --> VE2 --> P
    CTX --> P

    classDef cred fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef ctx fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef out fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
```

The request compiler independently constructs the deterministic presentation schema. The crypto adapter then uses the two credentials and the hidden witness values.

Structure of the final compound proof.

The proof relation is:


```text
ValidBBS(pk_U,C_U)
AND ValidBBS(pk_E,C_E)
AND s_U=s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom(C_U) <= D <= validUntil(C_U)
AND validFrom(C_E) <= D <= validUntil(C_E).
```

The proof transcript is additionally bound to the request digest through the presentation schema ID and to the independent nonce.


## 65. What travels over the network

The wallet does not send two complete credentials. It sends the serialized compound presentation plus the minimum public/disclosed data required by the presentation format and protocol envelope.

The validated Iteration-4 compound presentation is exactly 7,982 bytes in Serde BARE form across all 30 measured runs. This is the PoC baseline for the frozen relation. Final end-to-end wire size, framing overhead, and comparison-baseline sizes still require Production Milestone 8 measurements.


## 66. Verifier verification pipeline


```mermaid
sequenceDiagram
    participant W as Wallet
    participant V as Verifier Core
    participant DB as Request DB
    participant D as DID Resolver
    participant T as Trust Registry
    participant C as Crypto Adapter

    W->>V: request_id + presentation
    V->>DB: Load server-stored request
    DB-->>V: ISSUED request
    V->>V: Check request expiry + canonical digest
    V->>D: Resolve issuer DIDs
    D-->>V: DID documents
    V->>V: Authenticate IssuerCredentialDefinitionV1 objects
    V->>T: Check definitions trusted for profiles
    T-->>V: Trust decisions
    V->>C: Trusted definitions + stored request + presentation
    C->>C: Rebuild deterministic PresentationSchema
    C->>C: Presentation::verify(request nonce)
    C-->>V: Cryptographic result
    V->>DB: Atomic ISSUED -> CONSUMED
    DB-->>V: affected_rows = 1
    V-->>W: Structured verification result
```

The verifier should not blindly call a single cryptographic verify function and return true.

Verifier pipeline from cheap defensive checks to atomic request consumption.

The pipeline first handles cheap parsing and state checks, then identity/trust, then expensive cryptography, then the atomic state transition. This order reduces unnecessary crypto work and prevents an invalid proof from consuming the request.


## 67. Replay prevention


```mermaid
stateDiagram-v2
    [*] --> ISSUED: signed request created
    ISSUED --> CONSUMED: valid proof + atomic consume
    ISSUED --> EXPIRED: expires_at reached
    CONSUMED --> [*]
    EXPIRED --> [*]
    note right of ISSUED
      Invalid proof attempts do not consume the request.
      Concurrent valid submissions can both perform crypto,
      but only one atomic state transition can succeed.
    end note
```

The request lifecycle is deliberately stateful.

Request state machine used to reject replay and expired requests.

The successful path ends with an atomic database operation equivalent to:


```text
UPDATE verification_requests
SET status = 'CONSUMED'
WHERE request_id = ? AND status = 'ISSUED';
```

Acceptance requires exactly one updated row. If two identical submissions arrive concurrently, both might spend CPU verifying, but only one can win the atomic consume transition. The other is rejected as replay.


## 68. Structured decision shown to the relying application

The verifier result is designed to demonstrate an important academic point: cryptographic proof validity is not the same thing as application acceptance.

A valid BBS proof from an untrusted university must still fail overall. An expired request must fail even if the credential proof itself is mathematically valid. Revocation must remain NOT_CHECKED unless a non-revocation proof was actually performed.

The final UI can display separate rows for:

- request authenticated

- request fresh

- proof cryptographically valid

- university definition authenticated and trusted

- employer definition authenticated and trusted

- same hidden holder binding passed

- education predicate passed

- income predicate passed

- education validity passed

- employment validity passed

- revocation status: NOT_CHECKED

overall result.


## 69. Optional selective-disclosure mode

After the core predicate mode works, the verifier may use a second demonstration request that explicitly reveals degree_name.

This lets the panel see three different privacy operations:

- hidden predicate: ISCED is in the accepted range without revealing exact level

- selective disclosure: degree name is deliberately disclosed

hidden equality: the two credentials share a secret without revealing the secret.

These are different capabilities and should not be described as one generic “ZKP hides everything” feature.


# Part VI - Security, Privacy, and Honest Limits


## 70. Threat model in plain language

The system mainly protects against a malicious holder trying to forge or combine claims, an attacker replaying or modifying protocol messages, a verifier receiving more private data than required, and trust-confusion errors such as treating any DID as trusted.

The system assumes issuer private keys and verifier request-signing keys are protected, supported issuers perform the simulated subject-authentication step correctly, TLS protects network transport, and the holder device is not completely controlled by malware while the wallet is unlocked.


## 71. Attack: change a signed credential value

If an attacker changes income from 600,000 to 1,200,000 after issuance, the credential signature relationship no longer matches. A correct presentation cannot be constructed or verified for the modified claim under the issuer’s authentic public definition.


## 72. Attack: mix one person’s education with another person’s income

Individually valid credentials are not enough. The equality statement requires the same hidden link secret in both signed credentials. If the secrets differ, the compound relation fails.

This is why our baseline comparison includes two independent private proofs. That baseline can preserve claim privacy but does not provide the same single compound cross-credential guarantee.


## 73. Attack: replay an old valid proof

A proof can remain mathematically valid for the original statement. Therefore replay protection is protocol state, not a magical side effect of zero knowledge.

The defense combines:

- a random per-request nonce

- request expiry

- verifier/audience binding in the canonical request

stateful one-time consumption.


## 74. Attack: forward a proof to another verifier

The verifier DID and audience are part of VerificationRequestV1. Changing them changes the request digest. The verifier also loads its own stored request rather than accepting a holder-supplied replacement as authoritative.


## 75. Attack: silently change the income threshold

The threshold is part of the canonical signed request. A proof generated for INR 800,000 cannot be presented as proof of INR 1,500,000 merely by editing UI text. The verifier reconstructs the schema from its stored request and the request digest changes when the threshold changes.


## 76. Attack: use a valid credential from an untrusted issuer

The cryptographic signature proof might be valid. Overall verification still fails because the definition digest is not accepted by the verifier’s contextual trust registry for that profile.

This is one of the strongest panel talking points because it demonstrates why DID resolution and trust are not the same operation.


## 77. Attack: substitute issuer public parameters

The verifier does not trust arbitrary public parameters sent by the holder. The expected issuer definition is authenticated through the issuer DID key and matched against a locally trusted definition digest. The proof is checked using that trusted definition material.


## 78. Attack: steal the encrypted wallet file

The vault uses a password-derived key and authenticated encryption. Copying the SQLite file should not reveal plaintext credentials or the holder secret. Modifying ciphertext should cause authentication failure.

This does not protect against malware after the wallet is unlocked. That is a separate endpoint-security problem.


## 79. Linkability: the five layers to discuss

A good privacy answer separates five layers:

Proof layer: is the cryptographic presentation randomized or does it expose a stable signature/secret?

Disclosed claims: did the holder reveal a unique degree, identifier, or other stable value?

Issuer/profile metadata: is the combination of university and employer rare enough to identify someone?

Protocol/application metadata: verifier account, request purpose, timestamps, cookies, sessions.

Network/device metadata: IP address, browser fingerprint, device identifiers, timing.

Our guarantee is strongest at layers 1 and 2. Layers 3-5 are documented residual metadata and out-of-scope anonymity channels.


## 80. Why “fully anonymous” is the wrong claim

The verifier intentionally learns the issuer identities and policy results. The relying application may already know the user through another account. Network traffic can reveal IP addresses. Therefore perfect anonymity would be false.

The safe claim is:

Repeated cryptographic presentations generated from the same credentials do not expose the original stable credential signature or hidden holder secret, while system-level unlinkability still depends on disclosed attributes, issuer/profile combinations, application metadata, and network metadata.


## 81. Why “same person” needs a qualifier

The proof does not inspect fingerprints, face, DNA, or a government master identifier. It proves equality of an issuer-signed hidden wallet secret.

The panel-safe wording is:

The framework provides cross-credential hidden holder binding. Under the trusted-issuance assumption that both issuers authenticated the subject and issued to that subject’s wallet session, the equality proof provides same-subject binding for the supported profiles.


## 82. Revocation: what the core can and cannot say

The current credential profile retains a hidden revocation_id because the selected library’s issuance model expects revocation-related state and because we want a future extension path. However, the mandatory core does not claim an online or zero-knowledge non-revocation proof.

The verifier result therefore says:

revocation_status = NOT_CHECKED

Expiry/current-validity is still proved. If ALLOSAUR or another privacy-preserving revocation mechanism is later implemented and tested, revocation can become a measured stretch feature.


## 83. Legal and ethical boundary

Data minimization supports privacy-by-design, but ZKP does not automatically make a policy lawful or fair. A verifier can ask for a privacy-preserving proof of an unnecessary or discriminatory condition. The wallet should therefore make requested predicates visible to the user.

The prototype uses synthetic credentials and should not collect real Aadhaar, PAN, passport, or salary data. A technical demonstration must not be presented as legal compliance certification or official integration with government systems.


# Part VII - Literature: What We Learned and What We Took From Each Work

The literature did not give us one complete system to copy. Different papers solve different layers: social motivation, selective disclosure, anonymous credentials, range proofs, replay resistance, revocation, SSI governance, multi-credential composition, and deployment constraints. The project architecture is the result of deciding which ideas belong in the bounded core and which ones should remain comparisons or future work.


## 84. Paper 1 - Cao et al. (2026), educational zero-knowledge range proof

Title: A Method for Secure Verification and Classification of Educational Credentials Based on Zero-Knowledge Range Proof.

What it studies. The paper focuses on proving that a hidden educational value lies in a required numerical range. Its EduRangeProof construction, inspired by Cuproof, is useful because it demonstrates that educational attributes can be transformed from exact-value disclosure into a range-verification problem.

What we learned. Range proofs can give a verifier an eligibility decision without revealing the raw educational value. The paper also gives a useful benchmark mindset: proof generation, verification, and proof size should be measured, not merely described.

What we use. We keep the range-predicate idea but not the paper’s full construction. In our final system, isced_level is a hidden numeric claim and the composite proof checks 6 <= isced_level <= 8.

What we do differently. Our education predicate is not a free-standing educational range proof. It is tied to an authentic BBS credential, combined with a second independent credential, cross-credential hidden equality, request binding, DID-authenticated issuer definitions, trust policy, and replay protection.

Why ours is not “better in every way.” EduRangeProof is specialized and may be faster for its narrow relation. Our research asks a broader systems question. We must measure the cost of that extra composition instead of claiming superiority before benchmarks.

Panel answer. “We use the paper to justify and understand hidden educational range verification, but we extend the problem into an authenticated, multi-issuer, multi-credential session-bound framework.”


## 85. Paper 2 - Wiraatmaja and Kasahara (2025), NPAuth

Title: Scalable Anonymous Authentication Scheme Based on Zero-Knowledge Set-Membership Proof.

What it studies. NPAuth focuses on anonymous set membership and authentication, including replay-resistance ideas and a reproducible evaluation structure.

What we learned. A privacy proof needs freshness and replay handling at the protocol level. Anonymous membership is also different from proving a predicate over credential content.

What we use. We take the security mindset around one-time/fresh authentication and negative testing. We also use NPAuth as a comparison showing that set-membership authentication is not the same research problem as structured multi-credential verification.

What we deliberately do not use. The final education predicate is not built using NPAuth-style membership. Current AnonCreds membership primitives would add a separate membership credential/registry path that is unnecessary for our core.

Panel answer. “NPAuth helped us with replay-resistant anonymous authentication thinking, but our proof must authenticate issuer-signed credential content, compare hidden numeric claims, and bind two independent credentials.”


## 86. Paper 3 - Slamanig (2025), theory versus practice

Title: Privacy-Preserving Authentication: Theory vs. Practice.

What it studies. This work surveys anonymous credentials, selective disclosure, unlinkability, pseudonyms, holder binding, revocation, recovery, hardware, standardization, and deployment difficulties.

What we learned. A mathematically private credential protocol is only one layer of a usable system. Recovery, revocation, wallet compromise, issuer hiding, hardware binding, and metadata can change the real privacy story. The paper is a major reason our threat model distinguishes cryptographic holder binding from human/biometric binding.

What we use. We use its vocabulary and deployment warnings to avoid overclaiming. Blind issuance of a holder secret, linkability analysis, revocation as a separate problem, and explicit out-of-scope recovery/hardware are all shaped by this line of work.

What we do differently. The paper is primarily analytical. We implement one bounded architecture and test it end to end on student-accessible hardware.

Panel answer. “This paper prevented us from treating zero knowledge as automatically equal to anonymity or practical identity security. We use it to define honest system boundaries.”


## 87. Paper 4 - Ramic et al. (2024), selective disclosure review

Title: Selective Disclosure in Digital Credentials: A Review.

What it studies. The review organizes hash-based disclosure, selective-disclosure signatures, zero-knowledge proofs, and hybrid methods, and highlights requirements such as credential binding, subject/holder binding, unlinkability, and multi-credential support.

What we learned. No single phrase such as “selective disclosure” is enough to describe a complete system. A scheme can hide claims but fail cross-credential binding, replay resistance, or issuer-trust requirements.

What we use. The paper helps define our requirement checklist and comparison dimensions.

What we do differently. Instead of surveying mechanisms, we choose a specific composite BBS path and integrate it into a DID/trust/wallet/verifier architecture.


## 88. Paper 5 - Flamini et al. (2024), cryptographic mechanism comparison

Title: On Cryptographic Mechanisms for the Selective Disclosure of Verifiable Credentials.

What it studies. The paper compares commitment lists, Merkle trees, CL signatures, BBS/BBS+ signatures, and Pointcheval-Sanders signatures using Rust implementations.

What we learned. Different disclosure mechanisms have very different privacy and performance characteristics. BBS-based approaches are attractive when randomized presentations and hidden-message proof capabilities are required.

What we use. This work is one of the strongest reasons for treating BBS-based anonymous credentials as a serious implementation family rather than defaulting to Merkle disclosure or a generic circuit.

What we do differently. The paper compares primitives. Our project defines the higher-level credential profiles, two-issuer holder binding, request compiler, DID trust, local wallet, replay lifecycle, and structured decision semantics.

Panel answer. “Flamini et al. helped us select the cryptographic family. Our contribution starts where the primitive comparison ends: how to make a complete bounded verification framework around it.”


## 89. Paper 6 - Roio et al. (2024), SD-BLS

Title: SD-BLS: Privacy Preserving Selective Disclosure of Verifiable Credentials with Unlinkable Threshold Revocation.

What it studies. SD-BLS combines BLS-based selective disclosure, proof of possession, replay protection, publicly verifiable secret sharing, and threshold-oriented revocation.

What we learned. Revocation can destroy privacy if every verification contacts an issuer or exposes a stable identifier. Privacy-aware revocation is a research problem of its own.

What we use. The paper influences our revocation threat model, our refusal to claim that a simple public status check is privacy-neutral, and our decision to leave private revocation as a stretch feature after the core proof works.

What we do differently. Our core focuses on hidden numeric predicates and multi-credential equality rather than threshold revocation. We keep expiry mandatory and report revocation honestly as NOT_CHECKED until implemented.


## 90. Paper 7 - Satybaldy et al. (2024), SSI challenge taxonomy

Title: A Taxonomy of Challenges for Self-Sovereign Identity Systems.

What it studies. The work categorizes technical, operational, governance, legal, interoperability, usability, recovery, and revocation challenges in SSI ecosystems.

What we learned. A DID is not a complete trust system. Key recovery, issuer governance, interoperability, and usability cannot be waved away by saying “decentralized.”

What we use. The paper supports our explicit separation of DID resolution from contextual issuer trust and our bounded scope around recovery/governance.

What we do differently. We turn selected concerns into testable implementation requirements rather than another taxonomy.


## 91. Paper 8 - Mirza et al. (2024), Media Talks Privacy

Title: Media Talks Privacy: Unraveling a Decade of Privacy Discourse around the World.

What it studies. This is not a cryptographic identity paper. It studies global privacy discourse using large-scale media analysis.

Why it is still useful. It provides social motivation: concerns around data breaches, tracking, surveillance, online abuse, and corporate handling of personal information are not niche cryptographic concerns.

What we use. Motivation only. We do not cite it as evidence that BBS or DIDs are technically correct.

Panel answer. “This paper establishes the broader privacy problem; our technical design comes from the cryptographic and identity literature.”


## 92. Paper 9 - Dieye et al. (2023), SSI using ZKP and blockchain

Title: A Self-Sovereign Identity Based on Zero-Knowledge Proof and Blockchain.

What it studies. It proposes an SSI architecture that combines blockchain with zero-knowledge protocols and demonstrates privacy-preserving identity relationships.

What we learned. The issuer-holder-verifier model and registry thinking are useful, but blockchain is an architectural choice, not a requirement for zero-knowledge verification.

What we use. We keep the actor separation and the idea that cryptographic identity material must be discoverable and governed.

What we do differently. Our critical verification path is off-chain. DIDs, authenticated issuer definitions, local trust policy, and local composite proof verification solve the research problem without placing proofs or holder activity on a blockchain.

Panel answer. “The paper showed one SSI architecture. We specifically evaluate whether the privacy proof can be built without blockchain overhead and permanent public metadata.”


## 93. Extended paper set that influenced the final decisions

Beyond the nine papers used in the formal review table, the architecture study included additional work because several important questions were not answered by the original nine.


### zk-creds

zk-creds demonstrates general zero-knowledge credentials and issuer-agnostic proof ideas. It influenced our early Family-B thinking and our benchmark mindset. Its reference Rust repository being archived also reinforced the need to evaluate maintenance status rather than choosing a paper implementation only because its cryptography is elegant.


### BLS-MT-ZKP

BLS-MT-ZKP is directly relevant to multi-credential and multi-issuer composition using BLS/Merkle/range-proof ideas. It showed that multi-credential privacy composition is a real research direction. We do not copy its complete architecture because our final system uses AnonCreds v2 BBS credentials, DID-authenticated credential definitions, and a different session/trust model.


### Anonymous Credentials from ECDSA

This work studies how to obtain anonymous-credential privacy properties from widely deployed ECDSA-signed data. It is important evidence for the alternative “legacy credential inside ZK” family. We decided not to make that compatibility problem the core because it dramatically increases circuit/signature complexity for a three-person final-year project.


### Crescent: Stronger Privacy for Existing Credentials

Crescent is another important reference for adding stronger privacy to existing credential ecosystems. It supports the argument that legacy-signature compatibility is feasible but non-trivial. Our project intentionally chooses privacy-native issuance in the bounded prototype.


### FIDO-AC

FIDO-AC shows anonymous-credential ideas combined with practical authentication and device/platform concerns. It informed our understanding that holder/device binding and deployment security are separate from merely proving hidden claims. We do not claim its hardware-binding properties.


### Multi-Holder Anonymous Credentials from BBS Signatures

This work highlights more advanced holder-sharing/threshold scenarios. It helps us explain why deliberate wallet-secret sharing and multi-device recovery are outside our core rather than pretending one scalar solves every non-transferability problem.


### How to Bind Anonymous Credentials to Humans

This line of work directly supports the distinction between a credential bound to a cryptographic secret and a credential bound to a physical human. It is the reason our report must never say the equality statement proves biological identity.


### Issuer-hiding multi-authority anonymous credentials

Issuer-hiding work shows that even the identity or combination of credential issuers can be privacy-sensitive. Our prototype does not implement issuer hiding; therefore issuer identities are documented as visible metadata that can reduce the anonymity set.


### Anon Aadhaar, Self, and zkPassport

These systems are valuable implementation exemplars for proving facts about issuer-authenticated structured identity data. They also show how large the engineering surface becomes when supporting real passports, Aadhaar, certificate chains, many signature algorithms, browser/mobile integration, and document parsing. Their scale supports our decision to avoid “upload any signed PDF” as a student-project claim.


### Dock crypto composite proof system

Dock provides low-level Rust cryptographic components for BBS/BBS+, equality/range composition, accumulators, and related primitives. It remains a useful comparison/reference, but it is not an active fallback after the successful AnonCreds v2 validation. Adopting it would reopen the architecture and increase integration responsibility.


## 94. How the papers connect instead of competing

A useful way to explain the literature is as a stack:

Structured summary

Motivation - Main sources: Media Talks Privacy; What they contribute: Why data minimization matters socially

SSI architecture/governance - Main sources: Dieye et al.; Satybaldy et al.; What they contribute: Actors, trust, deployment challenges

Selective-disclosure taxonomy - Main sources: Ramic et al.; Flamini et al.; What they contribute: Mechanism comparison and requirements

Hidden numeric predicates - Main sources: EduRangeProof; Bulletproof literature; What they contribute: Range-proof model and performance questions

Anonymous authentication/replay - Main sources: NPAuth; What they contribute: Freshness, membership, replay thinking

Practical anonymous credentials - Main sources: Slamanig; FIDO-AC; What they contribute: Holder binding, deployment, recovery, metadata

Revocation privacy - Main sources: SD-BLS; anonymous-credential literature; What they contribute: Why status is a separate privacy problem

Multi-credential/privacy composition - Main sources: BLS-MT-ZKP; AnonCreds v2; Dock; What they contribute: Equality and composed proof direction

Legacy-credential alternatives - Main sources: zk-creds; ECDSA credentials; Crescent; zkPassport; What they contribute: Evidence for the Family-B path we did not choose

The project contribution is the bounded integration and evaluation across these layers, not a claim that every layer is novel.


# Part VIII - What We Compared and Why the Final Approach Was Selected


## 95. Comparison against full-document verification

Full-document verification is easy to integrate because the verifier sees everything. It has the worst disclosure profile in our study. It is therefore Baseline B0, not a cryptographic competitor we expect to beat on CPU time.

Our framework intentionally accepts extra proving computation to reduce disclosure. A fair comparison must report both computation and information exposure.


## 96. Comparison against Merkle selective disclosure

Merkle disclosure can authenticate selected leaves against a signed root. It is useful when the selected value may be revealed. However, a normal Merkle proof does not prove income >= T while hiding income. It also does not automatically create cross-credential hidden equality.

Merkle methods remain useful as a conceptual comparison and were important in BLS-MT-ZKP and the selective-disclosure literature, but they are not the final core primitive.


## 97. Comparison against SD-JWT

SD-JWT is practical for selectively revealing salted claims and has a mature standards story. If a verifier needs the exact degree name, SD-JWT-style disclosure can be a strong solution.

But if the credential contains an exact income or date of birth and the verifier needs only a threshold result, ordinary disclosure still reveals the value. The issuer could pre-issue Boolean claims such as incomeOver800k, but then the issuer must anticipate every useful policy threshold.

Our project focuses on hidden predicates and cross-credential relations, so it uses a privacy-credential/composite proof backend rather than making SD-JWT the core.


## 98. Comparison against W3C Data Integrity BBS

The W3C BBS Data Integrity work is an important standards direction for selective disclosure and unlinkable derived proofs. Our project follows the same privacy motivation but does not claim byte-level conformance with that cryptosuite.

The AnonCreds v2 BBS public/credential representation is toolkit-specific. The project’s DID-to-crypto adapter therefore authenticates IssuerCredentialDefinitionV1 rather than pretending an AnonCreds IssuerPublic is a W3C BBS Multikey.

This distinction makes the standards claim honest: VCDM-aligned semantics and DID-based identities with project-specific AnonCreds v2 cryptography.


## 99. Comparison against a general-purpose SNARK

A general SNARK could express almost any relation we want, including legacy signature verification, arbitrary set membership, custom parsers, and complex business rules.

That flexibility costs engineering effort. The team would need to understand circuit constraints, signature gadgets, hash gadgets, setup/parameter lifecycle, circuit under-constraint bugs, and performance optimization. It would also enlarge the trusted code base.

Our final core relation is sufficiently structured that a composite anonymous-credential toolkit already exposes the required primitives. Therefore the general SNARK path remains an important alternative and literature comparison, not the chosen implementation.


## 100. Comparison against AnonCreds v2 itself

This is the panel question that matters most.

AnonCreds v2 is the cryptographic toolkit we use. Our project is not merely “run an AnonCreds demo.”

The project-specific layer defines:

- exactly two minimized credential profiles

- the ISCED/income/validity semantics

- the blind common holder-secret issuance rule

- DID-authenticated IssuerCredentialDefinitionV1

- explicit verifier trust by definition digest

- the static-bootstrap-public/dynamic-revocation adapter rule

- the signed VerificationRequestV1 envelope

- RFC 8785 request canonicalization and domain-separated digest

- deterministic statement IDs and generators

- exact mapping from a high-level policy to the compound proof

- local encrypted wallet and consent boundary

- replay state and atomic consume semantics

- structured verifier result

- security mutation suite

comparative benchmark methodology.

The upstream AnonCreds v2 project itself describes higher-level opinionated VCDM data models, APIs, and ecosystem interactions as further work above the toolkit. That is precisely the layer in which our bounded project contribution sits.


## 101. Comparison against Dock composite proofs

Dock can express similar low-level cryptographic relations and remains technically relevant. We did not choose to make the application depend directly on a large low-level crypto surface because AnonCreds v2 provides a credential-oriented abstraction closer to our use case.

The architecture isolates credx inside crypto-adapter, so a backend change does not require every application module to learn a new cryptographic API.


## 102. Comparison matrix

Structured summary

Full credential transfer - Hidden exact values: No; Hidden numeric predicate: Evaluated after disclosure; Cross-credential hidden equality: Usually public matching; DID/trust layer included: Application-specific; Replay/session layer included: Application-specific; Role in our work: Baseline B0

Merkle selective disclosure - Hidden exact values: Undisclosed leaves hidden; Hidden numeric predicate: Needs extra ZK; Cross-credential hidden equality: Needs extra construction; DID/trust layer included: No; Replay/session layer included: No; Role in our work: Mechanism comparison

SD-JWT - Hidden exact values: Undisclosed claims hidden; Hidden numeric predicate: Not general by itself; Cross-credential hidden equality: Not general by itself; DID/trust layer included: Can be integrated; Replay/session layer included: Key binding/protocol dependent; Role in our work: Standards comparison

W3C BBS DI - Hidden exact values: Strong selective disclosure; Hidden numeric predicate: Extra relation/composition needed; Cross-credential hidden equality: Extra relation/composition needed; DID/trust layer included: Uses VC/DID ecosystem; Replay/session layer included: Transport-specific; Role in our work: Standards/privacy reference

General-purpose SNARK - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Must be built; Replay/session layer included: Must be built; Role in our work: Alternative Family B

AnonCreds v2 toolkit - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Higher-level system not our exact design; Replay/session layer included: Application layer needed; Role in our work: Selected crypto engine

Dock composite crypto - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: Application layer needed; Replay/session layer included: Application layer needed; Role in our work: Comparison/reference; not active frozen backend

Our framework - Hidden exact values: Yes; Hidden numeric predicate: Yes; Cross-credential hidden equality: Yes; DID/trust layer included: DID + signed definition + contextual trust; Replay/session

layer included: signed request + digest + nonce + atomic consume; Role in our work: Integrated research system


## 103. Why we do not claim “better” without a dimension

A specialized range-proof paper may be faster than our compound proof. A full-disclosure flow may be simpler. SD-JWT may interoperate more easily for reveal-only use cases. A mature production wallet may have better recovery and mobile security.

Therefore the correct academic comparison is multidimensional:

- privacy/disclosure

- semantic guarantee

- proving time

- verification time

- proof size

- memory

- trust integration

- replay behavior

- implementation complexity

standards alignment.

We aim to show where our design gives a stronger combination of privacy and compound semantics, and what that combination costs.


# Part IX - Evaluation, Completed Iteration-4 Validation, and Implementation Plan


## 104. Evaluation Methodology


### Environment capture

Every benchmark run records:

- CPU model

- logical/physical core count

- RAM

- operating system/kernel

- Rust version

- Cargo version

- Git commit of project

- pinned credx revision

- Cargo.lock SHA-256

- build profile

benchmark configuration.


### Warm-up and samples

For final measurements:

- release build

- at least 5 warm-up operations

- normally 100 measured operations per scenario unless runtime makes that impractical

- report median, p95, minimum, maximum, and standard deviation where useful

repeat the entire benchmark run at least three times.


### Metrics

Mandatory:

- blind-request creation time

- blind-signing time

- credential finalization time

- presentation generation time

- presentation verification time

- serialized presentation size

- end-to-end verification latency

- peak resident memory during proving

- peak resident memory during verification

- DID resolution cold and warm latency

- wallet unlock/KDF latency

attributes disclosed per scenario.

Optional:

- revocation witness update time

non-revocation proof overhead.


## 105. Evaluation Baselines


### Baseline A - Full credential transfer

Transfer the complete education and employment credential payloads to the verifier. Verify signatures and evaluate the same semantic policy outside zero knowledge.

Measure:

- transferred bytes

- verification time

- end-to-end time

number and type of exposed attributes.


### Baseline B - Independent private proofs

Create separate privacy-preserving presentations for the education and employment requirements without one cross-credential equality relation.

Measure:

- combined proof size

- combined proof time

- combined verification time

missing semantic guarantee: no single compound proof that both source credentials share the same hidden holder binding.


### Proposed - Compound presentation

One presentation containing both credential signature proofs, hidden equality, hidden predicates, hidden time validity, and request binding.

This baseline structure lets the final paper quantify both privacy and integration overhead.


## 106. Privacy Evaluation

Privacy evaluation is not limited to timing.

For each scenario create a disclosure matrix of:

- issuer identity

- profile type

- exact degree

- field of study

- exact income

- employment date

- link secret

- revocation identifier

- raw credential

- holder DID

stable credential signature.

Compare full disclosure with the proposed proof.

Generate repeated presentations from the same credentials under fresh requests and confirm serialized proof bytes differ as a regression test. This empirical test is not itself a proof of formal unlinkability; the cryptographic property must be supported by the underlying scheme/literature.


## 107. Security Evaluation

Run request-mutation tests for every security-relevant public field. Starting from one valid proof, independently modify:

- nonce

- verifier DID

- audience

- policy ID

- policy version

- proof-profile version

- income threshold

- ISCED bounds

- verification day

- accepted education definition digest

- accepted employment definition digest

expiry.

All mutations must result in rejection.

Additionally test malformed, truncated, random range-proof, and oversized payloads plus concurrent replay. Hostile decoding must be process-safe: rejection is insufficient if the verifier panics, exits, or cannot verify a later valid proof.


## 108. Iteration-4 Validation Result - PASSED

The archived `ppdidzkp_iteration4_poc` completed on 2026-08-19 with `ALL ITERATION-4 POC CHECKS PASSED`.

Validated environment:

- Arch Linux, kernel 7.1.8-arch1-3, x86_64
- 13th Gen Intel Core i7-13620H, 10 physical cores / 16 logical CPUs
- rustc 1.95.0, commit 59807616e1fa2540724bfbac14d7976d7e4a3860
- Cargo 1.95.0, commit f2d3ce0bd
- LLVM 22.1.2
- credx 0.2.1 at 691297a7f9ffcc1f51a5d30741086402d64544c9
- BbsScheme with bulletproofs-bls 4.0.0

Three warmups and 30 measured release runs produced:

| Metric | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serde BARE presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

The run passed the happy path, request/nonce/policy/issuer mutation cases, cross-credential equality failure, range and temporal failures, randomized fresh-proof check, public JSON round-trip, presentation BARE round-trip, and restored-issuer JSON restart issuance. These measurements are machine-specific PoC baselines, not universal or production-readiness claims.


## 109. Project Contribution / Novelty Statement

The project SHALL NOT claim a novel cryptographic primitive.

The concrete contribution is the design and evaluation of a bounded verification framework that defines and integrates:

- DID-authenticated issuer credential definitions

- contextual verifier trust separated from DID resolution

- two privacy-minimal credential profiles

- blind holder-binding across independently issued credentials

- one compound multi-credential proof

- hidden education, income, and validity predicates

- deterministic mapping from a high-level verification request into cryptographic statements

- full request/audience/policy/session binding

- replay state with atomic consume semantics

- encrypted local holder storage and consent

- structured verifier output separating crypto, trust, status, and policy

- adversarial mutation testing

reproducible performance/privacy evaluation.

This boundary is especially defensible because the selected AnonCreds v2 implementation itself leaves higher-level W3C mapping and presentation-request format work as open project tasks. The final-year project builds a specific bounded system layer rather than presenting the toolkit itself as the finished application.


## 110. Claims the Final Report May Make

Safe wording:

“The framework uses zero-knowledge presentations to prove hidden predicates over issuer-signed credentials.”

“The framework proves equality of a hidden holder-binding secret across independently issued credentials.”

“Under the trusted-issuance assumption, the equality relation provides same-subject binding for the supported holder-equals-subject profiles.”

“The proof is bound to a verifier-generated nonce and a digest of the complete verification request.”

“DID resolution authenticates key control; a separate trust policy determines whether an issuer is accepted.”

“The credential semantics are aligned with W3C VC Data Model 2.0 concepts while the privacy credential cryptography uses an AnonCreds v2 profile.”

Unsafe wording:

“ZKP proves the two credentials belong to the same biological person.”

“DID resolution proves the issuer is trustworthy.”

“The system is fully anonymous.”

“The system is fully W3C BBS compliant.”

“The credential can never be shared.”

“Revocation is checked” when the core outputs NOT_CHECKED.

“The project invents BBS/ZKP selective disclosure.”


## 111. Definition of Done

The project is considered technically complete when all of the following are true:

Iteration-4 PoC has passed on the project machine and its exact evidence is archived.

Both issuers bootstrap once and persist state.

DID documents and signed issuer definitions resolve and authenticate.

Wallet creates and safely stores one link secret.

Wallet receives both credentials through blind issuance.

Wallet stores credentials encrypted at rest.

Verifier creates and signs VerificationRequestV1.

Wallet validates verifier DID/request signature and displays consent.

Wallet produces the complete compound proof locally.

Verifier independently reconstructs the presentation schema from trusted data.

Valid proof succeeds.

Mandatory negative tests pass.

Replay and concurrent replay are rejected.

Structured result cleanly separates cryptographic validity, trust, time, revocation status, policy, and overall decision.

Full-disclosure and independent-proof baselines run.

Final benchmark dataset is reproducible.

Threat-model and privacy claims match measured/implemented behavior.

Documentation contains no claim of full revocation or W3C BBS conformance unless actually implemented and tested.


## 112. Frozen Decision Register

Structured summary

Credential crypto: AnonCreds v2 BBS

Backend revision: 691297a7...544c9

Crypto integration: isolated crypto-adapter

Credential profiles: EducationCredentialV1 + EmploymentIncomeCredentialV1

Hidden holder binding: one wallet-generated blind ScalarClaim

Cross-credential relation: EqualityStatement at claim index 1

Education predicate: 6 <= isced_level <= 8

Income predicate: annual_income_inr >= threshold

Validity: hidden epoch-day range proofs

Arbitrary degree set membership: removed from core

Request canonicalization: RFC 8785 JCS

Request digest: SHA-256 with domain separation

Presentation schema ID: derived from request digest

Presentation nonce: 32 random bytes

Statement IDs: fixed deterministic protocol constants

Commitment generators: deterministic domain-separated hash-to-group generators

Issuer identity: DID

Main DID method: did:web

Test DID method: did:key

Issuer-definition DID purpose: assertionMethod

Verifier-request DID purpose: authentication

DID -> credx bridge: IssuerCredentialDefinitionV1

Trusted issuer representation: contextual local trust registry by definition digest

Backend public snapshot: frozen initial IssuerPublic from bootstrap

Dynamic revocation state: separate RevocationStateV1

Core revocation result: NOT_CHECKED

Revocation proof: stretch goal

Holder proof location: local wallet only

Holder app: Tauri 2 + React/TypeScript

Wallet DB: SQLite

Wallet KDF: Argon2id, 64 MiB / t=3 / p=4 / 16-byte salt / 32-byte output

Wallet AEAD: XChaCha20-Poly1305

Services: Rust + Axum

Request/definition signature: Ed25519

ZK wire representation: Serde BARE

Blockchain: none in critical path

Full OpenID4VP: future extension

W3C VC positioning: VCDM 2.0-aligned semantics, not full Data Integrity conformance

Human/biometric binding: out of scope

Issuer hiding: out of scope

Network anonymity: out of scope

Supported CPU target: 64-bit


## 113. Primary Source Basis Used for the Freeze

The architecture was checked against the project’s literature collection and current primary specifications/implementations, including:

- W3C Verifiable Credentials Data Model 2.0

- W3C DID Core 1.0 and current DID 1.1 work

- did:web and did:key method specifications

- OpenID for Verifiable Presentations 1.0

- RFC 8785 JSON Canonicalization Scheme

- RFC 9106 Argon2 recommendations

- W3C Data Integrity BBS Cryptosuites current draft

- current IRTF BBS signature draft

- pinned AnonCreds v2 source code, tests, CI, and open design issues

the 21 research papers collected for the final-year project, particularly work on selective disclosure, BBS-based credentials, multi-credential subject binding, legacy-signature proofs, revocation, SSI trust, and credential/human binding.


## 114. Evaluation ladder

The benchmark is designed as a ladder rather than a single final number.

Benchmark scenarios from full disclosure to the final compound presentation.

This lets us isolate the cost added by privacy and by each semantic guarantee. For example, comparing B4 and B5 isolates the cost of cross-credential equality, while comparing B3 and B5 compares two independent private proofs with one compound proof.


## 115. How to interpret the validated millisecond baseline

Iteration 4 now provides a real machine-specific baseline: about 1.02 seconds median to generate the compound proof and 99.6 milliseconds median to verify it on the recorded i7-13620H Arch Linux machine. These values describe the frozen PoC relation and must not be generalized to all devices, deployments, or future dependency revisions.

The production evaluation will still report full environment details, distribution statistics, end-to-end overhead, memory, DID resolution, wallet KDF time, and comparison baselines. A different result in production is valid research evidence if the build profile, code revision, dependency snapshot, relation, and environment are recorded and the difference is explained.


## 116. The exact negative-test story

A final-year project becomes much more defensible when the team can show not only “success” but controlled failures.

The mandatory negative suite includes:

- income below threshold

- ISCED level below 6

- different link secrets in the two credentials

- not-yet-valid or expired education credential

- not-yet-valid or expired employment credential

- wrong nonce

- changed verifier DID/audience

- changed income threshold

- changed education bound

- changed accepted issuer definition

- expired request

- second use of the same consumed request

- concurrent duplicate submissions

- cryptographically valid credential from untrusted issuer

- wrong DID key relationship

- issuer-definition signature mismatch

- issuer-definition digest mismatch

- tampered blind issuance

- modified proof bytes

- truncated/random presentation bytes

- wrong wallet password

- modified encrypted wallet record

repeated fresh presentations should both verify but have different serialized proof bytes.

The panel should be able to select several of these cases live or see deterministic captured results.


## 117. Component Architecture


```mermaid
flowchart TB
    subgraph University[University Issuer]
        UAPI[Axum API]:::control
        UCORE[Issuer Core]:::control
        USTATE[(Encrypted Persistent Issuer State)]:::data
        UDEF[IssuerCredentialDefinitionV1]:::identity
        UAPI --> UCORE
        USTATE <--> UCORE
        UCORE --> UDEF
    end

    subgraph Employer[Employer Issuer]
        EAPI[Axum API]:::control
        ECORE[Issuer Core]:::control
        ESTATE[(Encrypted Persistent Issuer State)]:::data
        EDEF[IssuerCredentialDefinitionV1]:::identity
        EAPI --> ECORE
        ESTATE <--> ECORE
        ECORE --> EDEF
    end

    subgraph Wallet[Holder Desktop Wallet]
        UI[React / TypeScript UI]:::actor
        TAURI[Tauri Commands]:::control
        WC[wallet-core]:::control
        CRYPTO[crypto-adapter]:::proof
        VAULT[(SQLite + encrypted payloads)]:::data
        WRES[did-resolver]:::identity
        UI --> TAURI --> WC
        WC --> CRYPTO
        WC --> VAULT
        WC --> WRES
    end

    subgraph Verifier[Verifier Service]
        VAPI[Axum API]:::control
        VC[verifier-core]:::control
        DB[(Request DB)]:::data
        TRUST[trust-policy]:::trust
        VRES[did-resolver]:::identity
        VCRYPTO[crypto-adapter]:::proof
        VAPI --> VC
        VC --> DB
        VC --> TRUST
        VC --> VRES
        VC --> VCRYPTO
    end

    UAPI -->|blind issuance| WC
    EAPI -->|blind issuance| WC
    VAPI -->|signed request| WC
    WC -->|compound presentation| VAPI

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef data fill:#fff7e8,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef identity fill:#eef7fb,stroke:#69a8b8,color:#174b59,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
```


```text
flowchart TB
subgraph IssuerA[University Issuer Process]
UAPI[Axum API]
UDATA[Synthetic Subject Dataset]
UCORE[Issuer Core]
USTATE[(Persistent Issuer State)]
UDEF[IssuerCredentialDefinitionV1]
UAPI --> UCORE
UDATA --> UCORE
USTATE <--> UCORE
UCORE --> UDEF
end
```


```text
subgraph IssuerB[Employer Issuer Process]
EAPI[Axum API]
EDATA[Synthetic Subject Dataset]
ECORE[Issuer Core]
ESTATE[(Persistent Issuer State)]
EDEF[IssuerCredentialDefinitionV1]
EAPI --> ECORE
EDATA --> ECORE
ESTATE <--> ECORE
ECORE --> EDEF
end
```


```text
subgraph WalletApp[Holder Desktop Wallet]
UI[React/TypeScript UI]
TCMD[Tauri Commands]
WC[Wallet Core]
CRYPTO[Crypto Adapter]
VAULT[Encrypted Vault]
DRESW[DID Resolver]
UI --> TCMD --> WC
WC --> CRYPTO
```


```text
WC --> VAULT
WC --> DRESW
end
```


```text
subgraph VerifierProc[Verifier Process]
VAPI[Axum API]
VC[Verifier Core]
COMP[Policy -> Statement Compiler]
DRESV[DID Resolver]
TRUST[Trust Policy]
VDB[(SQLite Request State)]
VCRYPTO[Crypto Adapter]
VAPI --> VC
VC --> COMP
VC --> DRESV
VC --> TRUST
VC --> VDB
VC --> VCRYPTO
end
```


```text
UAPI --> WalletApp
EAPI --> WalletApp
VerifierProc --> WalletApp
WalletApp --> VerifierProc
```


## 118. Rust Workspace


```text
pp-did-zkp/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
│
├── crates/
│   ├── domain-model/
│   │   ├── verification_request.rs
│   │   ├── issuer_definition.rs
│   │   ├── verification_result.rs
│   │   └── errors.rs
│   │
│   ├── credential-profiles/
│   │   ├── education.rs
│   │   ├── employment_income.rs
│   │   ├── indexes.rs
│   │   └── validation.rs
│   │
│   ├── protocol/
│   │   ├── canonicalization.rs
│   │   ├── request_digest.rs
│   │   ├── domain_separation.rs
│   │   └── wire.rs
│   │
│   ├── crypto-adapter/
│   │   ├── issuer.rs
│   │   ├── blind_issuance.rs
│   │   ├── statement_compiler.rs
│   │   ├── presentation.rs
│   │   ├── serialization.rs
│   │   └── backend_invariants.rs
│   │
│   ├── did-resolver/
│   │   ├── model.rs
│   │   ├── did_web.rs
│   │   ├── did_key.rs
│   │   └── key_validation.rs
│   │
│   ├── issuer-definition/
│   │   ├── definition.rs
│   │   ├── signing.rs
│   │   └── verification.rs
│   │
│   ├── trust-policy/
│   │   ├── registry.rs
│   │   └── evaluator.rs
│   │
│   ├── wallet-core/
│   │   ├── vault.rs
│   │   ├── kdf.rs
│   │   ├── record_crypto.rs
│   │   ├── credential_store.rs
│   │   ├── consent.rs
│   │   └── wallet_identity.rs
│   │
│   ├── verifier-core/
│   │   ├── requests.rs
│   │   ├── verifier_signature.rs
│   │   ├── verification_pipeline.rs
│   │   ├── replay.rs
│   │   └── result.rs
│   │
│   └── benchmark-core/
│       ├── metrics.rs
│       ├── baselines.rs
│       └── environment.rs
│
```


```text
├── apps/
│   ├── university-issuer/
│   ├── employer-issuer/
│   ├── verifier-service/
│   └── holder-wallet/
│       ├── src-tauri/
│       └── frontend/
│
├── fixtures/
│   ├── university-subjects.json
│   ├── employer-subjects.json
│   ├── policies/
│   ├── did-documents/
│   └── invalid-cases/
│
├── tests/
│   ├── integration/
│   ├── adversarial/
│   └── replay/
│
├── benches/
│   ├── crypto/
│   ├── end-to-end/
│   └── baselines/
│
└── docs/
├── technical-spec.md
├── threat-model.md
├── benchmark-methodology.md
└── adr/
```


## 119. Dependency Rules


```mermaid
flowchart LR
    DM[domain-model]:::base
    P[protocol]:::base
    CA[crypto-adapter]:::proof
    CP[credential-profiles]:::base
    DR[did-resolver]:::identity
    ID[issuer-definition]:::identity
    TP[trust-policy]:::trust
    WC[wallet-core]:::control
    VC[verifier-core]:::control
    APPS[apps]:::actor

    P --> DM
    CA --> DM
    CA --> CP
    CA --> P
    CP --> DM
    DR --> DM
    ID --> DM
    ID --> P
    ID --> DR
    TP --> DM
    WC --> DM
    WC --> P
    WC --> CA
    WC --> CP
    WC --> DR
    WC --> ID
    VC --> DM
    VC --> CP
    VC --> P
    VC --> CA
    VC --> DR
    VC --> ID
    VC --> TP
    APPS --> WC
    APPS --> VC

    classDef actor fill:#eaf3ff,stroke:#6f9ed6,color:#17365d,stroke-width:1px;
    classDef control fill:#eef8ee,stroke:#6f9f73,color:#244f2c,stroke-width:1px;
    classDef proof fill:#f1edfb,stroke:#8d79b8,color:#3e2c68,stroke-width:1px;
    classDef identity fill:#eef7fb,stroke:#69a8b8,color:#174b59,stroke-width:1px;
    classDef trust fill:#fff4df,stroke:#c89c50,color:#62450f,stroke-width:1px;
    classDef base fill:#f5f5f5,stroke:#999999,color:#333333,stroke-width:1px;
```

The dependency graph is intentionally one-directional.


```text
flowchart LR
DM[domain-model]
CP[credential-profiles]
P[protocol]
CA[crypto-adapter]
DR[did-resolver]
ID[issuer-definition]
TP[trust-policy]
WC[wallet-core]
VC[verifier-core]
APPS[apps]
```


```text
P --> DM
CP --> DM
CA --> DM
CA --> CP
CA --> P
DR --> DM
ID --> DM
ID --> P
ID --> DR
TP --> DM
WC --> DM
WC --> CP
WC --> P
WC --> CA
WC --> DR
WC --> ID
VC --> DM
VC --> CP
VC --> P
VC --> CA
VC --> DR
VC --> ID
VC --> TP
APPS --> WC
APPS --> VC
```

Rules:

- only `crypto-adapter` imports `credx`, `blsful`, or `bulletproofs-bls`

- `domain-model` remains backend-independent and domain objects never depend on Tauri/Axum

- `credential-profiles` owns profile identifiers, versions, claim counts/indexes, and backend-independent validation; it does not depend on the crypto backend

- `protocol` owns application canonicalization, JCS integer validation, digest/domain constants, schema-ID construction, route/wire constants, and presentation limits

- HTTP request DTOs are converted to domain types at service edges

- SQLite types never leak into domain interfaces

- DID resolver does not make trust decisions

- trust policy never verifies BBS proofs

UI never receives secret-bearing backend types.


## 120. Iteration-4 Evidence Freeze and Production Handoff

Iteration 4 is complete. The frozen evidence set contains the exact PoC source, manifest, `rust-toolchain.toml`, release output, reproducibility hashes, and validated `Cargo.lock`. Do not edit that evidence copy while extracting behavior into production crates.

The validated dependency and representation rules are:

- credx 0.2.1 at revision 691297a7f9ffcc1f51a5d30741086402d64544c9
- Cargo.lock SHA-256 22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9
- presentations use Serde BARE
- issuer public and secret state use the validated Serde JSON representation
- secret-state JSON is versioned and encrypted at rest
- issuer/verifier Ed25519 keys and independent 32-byte service master secrets use explicit non-overwriting bootstrap and fail-closed load lifecycles
- blind issuance uses `Issuer::blind_sign_credential()` without a direct `BlindCredentialRequest::verify()` call
- `crypto_adapter::decode_presentation_bounded()` is the sole untrusted presentation decode path and is size-bounded, panic-contained, structurally validated, and stably mapped to project errors

Production work begins with Milestone 1. The PoC remains a reproducible reference and regression oracle, not the production module.


## 121. Wallet Vault Build Plan


### Step 1 - vault creation

- user selects password

- generate 16-byte KDF salt

- derive 32-byte key using Argon2id 64 MiB/t=3/p=4

- generate encrypted key-check record

initialize SQLite schema.


### Step 2 - encrypted record layer

Every encrypted record:


```text
record_id: random UUID
record_type: enum
record_version: integer
nonce: 24 random bytes
ciphertext: XChaCha20-Poly1305 output
AAD: record_type || record_id || record_version
```


### Step 3 - stored objects

Encrypted:

- holder link secret

- education credential

- employment credential

private wallet settings if sensitive.

Public/cacheable:

- DID docs

- issuer definitions

policy templates.


### Step 4 - UI boundary

Tauri commands:


```text
create_vault
unlock_vault
lock_vault
list_credential_summaries
start_issuance
complete_issuance
inspect_verification_request
approve_and_create_presentation
```

Do not expose a generic read_vault_record command to frontend code.


## 122. Verifier Database Build Plan

Tables:


```text
CREATE TABLE verification_requests (
request_id TEXT PRIMARY KEY,
canonical_request_json BLOB NOT NULL,
request_digest BLOB NOT NULL,
status TEXT NOT NULL,
created_at INTEGER NOT NULL,
expires_at INTEGER NOT NULL,
consumed_at INTEGER
);
```


```text
CREATE TABLE trusted_issuer_definitions (
issuer_did TEXT NOT NULL,
credential_profile TEXT NOT NULL,
profile_version INTEGER NOT NULL,
definition_digest TEXT NOT NULL,
verification_method_id TEXT NOT NULL,
trust_status TEXT NOT NULL,
trust_valid_from INTEGER NOT NULL,
trust_valid_until INTEGER,
PRIMARY KEY (credential_profile, definition_digest)
);
```


```text
CREATE TABLE verification_audit (
audit_id TEXT PRIMARY KEY,
request_id TEXT NOT NULL,
completed_at INTEGER NOT NULL,
overall INTEGER NOT NULL,
reason_codes_json TEXT NOT NULL,
latency_us INTEGER NOT NULL
);
```

SQLite transactions are required for the atomic consume operation.


## 123. Issuer Data Fixtures

Keep issuer source data separate so the holder never chooses authoritative claims.

Example university fixture:


```json
{
"local_subject_ref": "uni-001",
"degree_name": "B.Tech",
"field_of_study": "Computer Engineering",
"isced_level": 6,
"graduation_day": 20300,
"valid_from_day": 20454,
"valid_until_day": 20818
}
```

Employer fixture:


```json
{
"local_subject_ref": "emp-A17",
"annual_income_inr": 1200000,
"employment_start_day": 20500,
"valid_from_day": 20454,
"valid_until_day": 20818
}
```

The two local subject references deliberately differ.

Do not add a hidden common Aadhaar/PAN-like identifier merely to simplify the demo.


## 124. Main Demo Story

The demo should be understandable in a few minutes.

Open holder wallet.

Show no credentials initially.

Obtain university credential through blind issuance.

Obtain employer credential through blind issuance.

Show only safe credential summaries in wallet.

Verifier creates request: Bachelor’s-equivalent or above, income at least INR 800,000/year, both current, same hidden holder.

Wallet resolves and authenticates verifier request.

Consent screen explicitly says what will and will not be revealed.

Holder approves.

Local proof-generation timing is shown.

Verifier receives one presentation, not two credentials.

Verifier shows structured result.

Show hidden-value panel confirming verifier does not receive exact income/link secret/raw credential.

Replay the same accepted proof and show rejection.

Change the requested threshold and show old proof fails.

Optional: disclose degree_name to demonstrate selective disclosure separately from predicate proof.


## 125. Required Negative-Demo Cases

Keep a deterministic demo mode for at least these failures:

- low income

- ISCED level 5

- mismatched link secrets

- expired education credential

- untrusted university definition

- replayed proof

changed audience or threshold.

The UI should display high-level reason codes rather than raw cryptographic exceptions.


## 126. Testing Pyramid


### Unit tests

- JCS/digest deterministic vectors

- epoch-day conversion

- fixed claim indexes

- generator-domain strings

- DID JWK parsing

- trust-policy matching

- vault AEAD failure cases

request state transitions.


### Crypto adapter tests

- archived Iteration-4 matrix remains green

- issuer public JSON round-trip

- encrypted, versioned JSON issuer-state round-trip

- independent presentation-schema reconstruction

- serialization tampering

- malformed, truncated, random range-proof, and oversized input rejects without uncaught panic or process termination

- a valid presentation verifies after every hostile decoding attempt.


### Integration tests

- university issuance -> wallet

- employer issuance -> wallet

- wallet -> verifier proof

- DID resolver + definition authentication

- trust rejection

replay.


### Adversarial tests

- every request-field mutation

- malformed DID document

- wrong DID relationship

- fake definition signed by wrong key

- altered vault ciphertext

- concurrent duplicate submissions

- length-limit bypass attempts and malformed-proof panic containment.


## 127. Benchmark Architecture

Benchmarks are separate from interactive UI.


```text
flowchart LR
FIX[Deterministic fixtures]
BM[Benchmark Runner]
CR[Crypto Adapter]
E2E[In-process E2E Harness]
```


```text
OUT[CSV/JSON Results]
```


```text
FIX --> BM
BM --> CR
BM --> E2E
CR --> OUT
E2E --> OUT
```

The benchmark runner writes machine-readable results first. Plots/tables are generated later from stored raw data so benchmark execution is never coupled to presentation/report formatting.


## 128. Benchmark Scenarios


### B0 - full disclosure

Transfer full credential payloads and validate signatures/policy directly.


### B1 - education proof only

One signature proof + ISCED + education validity.


### B2 - employment proof only

One signature proof + income + employment validity.


### B3 - two independent proofs

B1 + B2 separately.


### B4 - compound without equality

Two credentials and all ranges in one presentation, no link equality.


### B5 - final compound

Two credentials + equality + all ranges.


### B6 - final compound + optional disclosed degree

Measure selective-disclosure delta.


### B7 - stretch revocation

Final compound + non-revocation proof if implemented.

This progression isolates the cost of each feature.


## 129. Metrics File Format

Each run row should include:


```text
run_id
scenario
iteration
rust_version
project_git_sha
credx_revision
cpu_model
prove_us
verify_us
wire_bytes
peak_rss_kib
issuer_resolution_us
wallet_decrypt_us
end_to_end_us
success
```

Store as CSV plus a JSON environment manifest.


## 130. Privacy Disclosure Matrix

Create a report table like:

Structured summary

University issuer - Full disclosure: visible; Final compound proof: visible

Employer issuer - Full disclosure: visible; Final compound proof: visible

Exact degree - Full disclosure: visible; Final compound proof: hidden by default

Education threshold result - Full disclosure: derivable; Final compound proof: visible result

Field of study - Full disclosure: visible; Final compound proof: hidden

Exact income - Full disclosure: visible; Final compound proof: hidden

Income threshold result - Full disclosure: derivable; Final compound proof: visible result

Link secret - Full disclosure: potentially exposed if naïvely transferred; Final compound proof: hidden

Employment start - Full disclosure: visible; Final compound proof: hidden

Validity dates - Full disclosure: visible; Final compound proof: hidden values; validity proven

Revocation ID - Full disclosure: visible in raw credential; Final compound proof: hidden

Raw credentials - Full disclosure: transferred; Final compound proof: not transferred


## 131. Security Review Checklist Before Final Demo

No holder secret in logs. ☐

No exact income in verifier logs. ☐

No raw credentials sent in proof flow. ☐

Issuer::new absent from normal server startup path. ☐

Frozen public definition is not replaced after issuance. ☐

Verifier uses trusted definition, not holder-supplied parameters. ☐

All presentation statement IDs deterministic. ☐

All range generators deterministic. ☐

32-byte nonce generated with CSPRNG. ☐

Request digest recomputed from stored request. ☐

Audience included in request digest. ☐

Verification day included in request digest. ☐

Trust status checked separately from crypto result. ☐

Request consume is atomic. ☐

revocation_status says NOT_CHECKED unless implemented. ☐

Wallet is locked before screenshots/recording unrelated to demo. ☐

DID resolver rejects unexpected relationship/key usage. ☐

Dependency lockfiles committed. ☐


## 132. Implementation Milestones


### Milestone 0 - Iteration-4 crypto validation

Status: COMPLETE - PASSED on 2026-08-19.

Archived deliverable: exact PoC source, output, environment capture, hashes, and lockfile.

Acceptance:

- all PoC checks pass

- proof size/timings recorded

no fundamental backend blocker.


### Milestone 1 - Domain + protocol foundation

Build:

- workspace

- domain model

- credential profile constants

- request model

- JCS/digest

- statement compiler extracted from PoC

test vectors.

Acceptance:

deterministic schema reconstruction test passes across two independently created objects/processes.


### Milestone 2 - Issuer definition + DID identity

Build:

- Ed25519 key handling

- DID JWK model

- did:web resolver

- signed issuer definitions

- definition digest

trust registry.

Acceptance:

- valid definition accepted

wrong DID/key/relationship/digest rejected.


### Milestone 3 - University and employer issuance services

Build:

- one-time bootstrap

- state persistence

- synthetic subject DB

- issuance sessions

blind issuance endpoints.

Acceptance:

- wallet-side CLI test obtains both valid credentials

holder cannot select authoritative income/degree values.


### Milestone 4 - Encrypted wallet core

Build:

- SQLite

- Argon2id vault

- XChaCha record encryption

- link-secret management

credential store.

Acceptance:

- wrong password fails

- tampered record fails

- restart persistence works

no plaintext credentials in SQLite inspection.


### Milestone 5 - Verifier core

Build:

- request creation

- request signing

- SQLite state

- verification pipeline

- atomic consume

structured result.

Acceptance:

- headless end-to-end valid flow passes

replay and mutated-request tests pass.


### Milestone 6 - Tauri holder UI

Build:

- vault create/unlock

- credential summaries

- issuance screens

- verifier request inspection

- consent

proof generation status/result.

Acceptance:

- frontend has no direct access to raw secret key material

complete human demo works without command-line intervention except starting services.


### Milestone 7 - Adversarial suite

Build all mandatory negative cases and concurrency replay test.

Acceptance:

- entire security test matrix green

reason codes correct.


### Milestone 8 - Benchmark + baselines

Build automated scenarios B0-B6 and optional B7.

Acceptance:

- machine-readable raw results

- reproducible environment manifest

no benchmark target invented before measurement.


### Milestone 9 - Revocation stretch

Only start when all core gates are green.

Acceptance if implemented:

- active credential non-revocation succeeds

- revoked credential fails

- authenticated dynamic revocation state

overhead benchmarked separately.


### Milestone 10 - Final documentation/paper/demo

Update:

- technical spec implementation-status appendix

- architecture diagrams

- evaluation tables

- threat model

- literature comparison

- project contribution

demo script.


## 133. Suggested Build Order Inside Each Milestone

Use vertical slices rather than building entire UIs before security logic.

Recommended pattern:


```text
domain type
-> pure unit test
-> adapter/service implementation
-> integration test
-> negative test
-> UI exposure last
```

For cryptographic behavior, always establish a failing negative test before calling a feature complete.


## 134. Architecture Decision Records

Create docs/adr/ and record any future change that touches:

- credential claim ordering

- cryptographic backend revision

- domain-separation strings

- request digest fields

- statement IDs

- trust semantics

- DID method

- revocation behavior

- wallet KDF parameters

proof serialization.

Suggested ADR format:


```text
Status
Context
Decision
Alternatives considered
Security impact
Compatibility impact
Required migration/tests
```

Do not change a frozen protocol value only because a library API becomes inconvenient.


## 135. Deployment Topology for Final Demo


```text
flowchart LR
subgraph Laptop[Demo Machine]
W[Holder Wallet]
U[University Issuer :8101]
E[Employer Issuer :8102]
V[Verifier :8200]
end
```


```text
HTTPS[HTTPS DID/Definition Hosting]
```


```text
W <-->|HTTP/HTTPS demo APIs| U
W <-->|HTTP/HTTPS demo APIs| E
W <-->|HTTP/HTTPS verification| V
```


```text
U -. publish .-> HTTPS
E -. publish .-> HTTPS
V -. publish .-> HTTPS
```


```text
W -->|resolve verifier DID| HTTPS
V -->|resolve issuer DIDs| HTTPS
```

For local development, fixture resolution may replace external HTTPS. The final standards-oriented demo should resolve at least one real did:web over HTTPS if practical.


## 136. Demo Resilience Plan

Because final presentations should not depend entirely on network availability:

- cache authenticated DID docs/definitions with displayed cache age

- keep a deterministic offline fixture mode clearly marked as demo/test mode

- record benchmark results before presentation day

- preserve a successful proof trace without secret data

- retain negative-test output

never silently fall back from a failed live DID trust check to fixture trust in production/demo-normal mode.


## 137. Panel-Question Architecture Answers


### “Why not blockchain?”

The verification problem is solved by signed credentials, DIDs, explicit trust, and local ZK presentations. Putting proof generation or verification on-chain would add public metadata, cost, and complexity without being required for the research objective.


### “Is DID enough to trust a university?”

No. DID resolution authenticates key control. The verifier’s contextual trust registry separately decides which credential-definition digest is accepted for an education profile.


### “How do you know both credentials are for the same person?”

Each supported issuer authenticates the holder during issuance and blindly signs the same wallet-generated hidden link secret. The compound presentation proves equality of that hidden secret across the two authentic

credentials. The system calls this same-subject binding under the trusted-issuance assumption; it does not claim biometric human binding.


### “Why use AnonCreds if it already solves ZKP?”

AnonCreds provides cryptographic building blocks. The project defines the DID-authenticated credential-definition layer, contextual trust model, concrete profiles, request-to-statement compiler, verifier/session binding, replay lifecycle, encrypted wallet, structured decision semantics, threat model, adversarial suite, and comparative evaluation. The upstream project still tracks higher-level W3C mapping and presentation-request format as open work.


### “What is actually new?”

The contribution is the bounded system architecture and its evaluated combination of multi-issuer trust, hidden holder binding, compound predicates, deterministic session binding, and privacy-preserving end-to-end verification, not a new signature equation.


## 138. Freeze Rules

The architecture is frozen after the successful Iteration-4 result unless one of these occurs:

- a regression shows that the exact archived compound PoC no longer works under the pinned dependency snapshot

- a security test demonstrates that the request context is not cryptographically bound as specified

- the backend serialization cannot safely round-trip the required public/credential objects

a new requirement is imposed by the academic supervisor that changes the research problem.

Normal implementation inconvenience is not a reason to redesign the architecture.


## 139. Immediate Next Actions

Begin Production Milestone 1 by creating the final Cargo workspace and the initial `domain-model`, `credential-profiles`, and `crypto-adapter` crates.

Keep the Iteration-4 PoC, output, hashes, and validated lockfile unchanged as evidence; reproduce them with `--locked`.

Encode the frozen claim indexes, statement IDs, and generator-domain strings as named constants.

Extract the validated statement construction, presentation Serde BARE transport, JSON issuer-state persistence, and blind-signing path into the adapter instead of rewriting them from memory.

Build the bounded panic-safe presentation-decoding boundary before any verifier HTTP endpoint accepts presentation bytes.

Use focused RED/GREEN slices for new production behavior. Iteration 4 is no longer a pending gate.


# Part X - Panel and Judge Preparation


## 140. The single most important answer: “What exactly is new?”

Do not answer “we invented ZKP selective disclosure.” That is false.

A strong answer is:

We are not proposing a new cryptographic primitive. Our contribution is the architecture and experimental evaluation of a bounded DID-integrated verification framework above an anonymous-credential toolkit. We define DID-authenticated issuer credential definitions, contextual issuer trust, privacy-minimal education and employment profiles, blind cross-credential holder binding, one compound proof of two authentic credentials plus hidden ranges and equality, exact signed-request/session binding, replay state, an encrypted local wallet, structured verification semantics, and adversarial/comparative evaluation.

Then add:

Existing papers or toolkits cover many of these elements individually. Our research question is whether they can be integrated correctly and measured together in a realistic student-accessible implementation.


## 141. “Isn’t this already built by AnonCreds?”

Answer in two layers.

First: yes, AnonCreds v2 gives us the cryptographic primitives. We should say that clearly because hiding a dependency weakens credibility.

Second: no, the toolkit is not our complete application architecture. Point to the project-specific DID-authenticated credential definition, trust registry, exact profiles, request compiler, verifier-authenticated request, request digest, replay lifecycle, wallet encryption/consent, structured result, benchmark baselines, and security tests.

The strongest evidence is that the AnonCreds v2 project itself describes higher-level standardized VCDM models, APIs, and interactions as ongoing work above the toolkit.


## 142. “Why do you need DID? Can’t you just store a public key?”

For a tiny local demo, a pinned public key could verify a signature. DID gives a standards-aligned identifier and key-discovery/control layer that can represent verification methods and key purposes. It also lets the same architecture move from fixed fixtures to network-resolved issuer/verifier identities.

But DID is deliberately not treated as trust. The local trust registry answers whether that DID-controlled credential definition is acceptable for the requested profile.


## 143. “If DID doesn’t give trust, what does?”

Our verifier has contextual trust configuration. For example:

Example University definition digest X is trusted for EducationCredentialV1 version 1 during this validity interval.

The DID signature authenticates who published the definition. The trust registry says the relying party accepts it. This is similar to the general separation between cryptographic identity and application authorization.


## 144. “How can two independent issuers use the same secret if they don’t know it?”

The wallet creates the secret. Each issuer uses the blind-signing protocol to incorporate the secret without learning its plaintext. Both issuance sessions receive commitments to the same wallet secret. Later the holder proves equality of the two signed hidden claims.


## 145. “Does that prove they are the same human?”

No. It proves the same hidden wallet secret is bound into both authentic credentials. Under our trusted-issuance assumption, each issuer authenticated the subject and issued to that subject’s wallet session, so this provides same-subject binding for our supported profiles. Preventing deliberate wallet sharing needs hardware/biometric or stronger identity-proofing assumptions and is out of scope.


## 146. “Why not use Aadhaar or PAN as the common hidden identifier?”

A stable government identifier would create unnecessary sensitivity and dependence on real identity data. It can also become a correlation handle if mishandled. Our goal is to test the cryptographic relationship with synthetic credentials, so a wallet-generated random secret is cleaner and avoids collecting real government identifiers.


## 147. “Why ISCED? Why not just prove B.Tech/M.Tech is in a set?”

We originally considered arbitrary hidden set membership. Source/API study showed that the available set-membership construction is a separate credential/registry mechanism rather than a simple arbitrary-set predicate over our hidden BBS claim. For the core, ISCED gives a recognized numerical education level and

maps directly to supported hidden range proofs. Exact degree name remains available for optional selective disclosure.


## 148. “Why range 6 to 8 instead of only >= 6?”

ISCED tertiary attainment levels relevant to this main policy are bounded. Explicitly constraining the accepted encoded domain also avoids accidentally accepting an unsupported or malformed numeric level above the defined range. The exact profile validators should enforce the allowed value domain as well.


## 149. “Why is the verifier allowed to see issuer identities?”

The verifier needs to apply contextual trust, so the bounded core reveals issuer definitions. Issuer-hiding anonymous credentials are a separate research direction. We document issuer identity and issuer combinations as residual linkability metadata rather than pretending they are hidden.


## 150. “Why no blockchain?”

Nothing in our core proof requires a blockchain. Credential authenticity comes from signatures, key control from DID resolution, institutional acceptance from a trust policy, and freshness from signed requests/nonces/state. Putting proof verification or holder activity on-chain would add public metadata, latency, cost, and deployment complexity without answering the main research question.


## 151. “Then why call it decentralized identity?”

The architecture does not depend on one centralized identity provider that stores all holder credentials and answers every verification request. Issuers independently issue credentials; the holder stores them locally; identifiers and verification methods use DID architecture; the verifier applies its own trust context. “Decentralized” does not mean “no servers exist” or “everything is blockchain.”


## 152. “Why do you sign the verifier request?”

The wallet should know who is asking before it approves a sensitive predicate. A network attacker should not be able to change the verifier identity, audience, threshold, or policy while preserving a valid request. The DID-authenticated Ed25519 signature protects request origin and integrity before proof generation.


## 153. “Why both a request digest and nonce?”

They solve different problems. The digest binds meaning: verifier, audience, policy, thresholds, accepted definitions, dates, version, and other request fields. The nonce binds freshness: this is a unique transaction. Keeping them separate is easier to reason about and matches the backend’s ability to include both schema data and nonce in the transcript.


## 154. “Why canonical JSON?”

Signatures and hashes operate on bytes. JSON permits different property ordering and whitespace. RFC 8785 JCS produces a deterministic representation so wallet and verifier hash the same semantic request consistently.


## 155. “What if the user changes the threshold in their wallet before proving?”

The verifier stores the authoritative request. The wallet can only generate a proof for the schema compiled from the signed request. At verification, the server independently reconstructs the schema from its stored request. A threshold mutation changes the digest and/or range statement, so the old proof does not satisfy the reconstructed statement.


## 156. “How does replay protection work exactly?”

The request starts as ISSUED. It has an expiry and fresh nonce. After all checks and cryptographic verification pass, the verifier atomically updates ISSUED -> CONSUMED. A second submission cannot

perform that transition. The state operation occurs after proof verification so an attacker cannot consume a valid request just by sending garbage.


## 157. “Is your credential a fully W3C BBS Verifiable Credential?”

No. The application follows W3C VC role/data-model concepts and uses W3C DID identifiers, but the privacy credential representation comes from the AnonCreds v2 BBS toolkit through a project-specific adapter. We do not claim byte-level W3C BBS Data Integrity conformance.


## 158. “Why not full OpenID4VP?”

OpenID4VP is valuable for interoperable presentation transport. Our research focus is the compound proof, trust, wallet, and session-security architecture. We align the request with nonce/audience security principles and leave a full OpenID4VP transport adapter as future work so protocol breadth does not displace proof correctness.


## 159. “How is the wallet protected?”

The wallet stores encrypted records locally in SQLite. A password-derived key uses Argon2id with the chosen memory-hard parameters, and records use XChaCha20-Poly1305 authenticated encryption with unique nonces. This protects a copied storage file, but not a fully compromised device while the wallet is unlocked.


## 160. “Why not store everything in the browser?”

The final holder app uses Tauri so secret-bearing cryptographic and storage operations remain in Rust. The JavaScript/React layer receives only the UI-safe information it needs. This reduces accidental exposure of secrets to frontend code and gives better control over native crypto dependencies and memory than a pure web prototype.


## 161. “What happens if the wallet secret is lost?”

The existing credentials remain cryptographically bound to that secret, so the holder cannot recreate the same compound binding without recovery. Production identity wallets require sophisticated backup/recovery. We document it as out of scope rather than adding an insecure backup just for the demo.


## 162. “Can the issuer track every presentation?”

In the core proof flow, the wallet does not contact the issuer to generate the proof. That avoids a direct online issuer-observes-every-use channel. However, issuer identity remains visible to the verifier, and our core revocation status is not checked. A future private revocation design must preserve this privacy property carefully.


## 163. “What exactly will your benchmark prove?”

It will not prove universal scalability. It will measure our implementation on declared hardware. The benchmark isolates full disclosure, single-credential proofs, independent proofs, compound proof without equality, final compound proof, optional selective disclosure, and possibly revocation. We measure proving time, verification time, wire size, peak memory, resolution overhead, end-to-end time, and disclosure.


## 164. “What result would make the project fail?”

A slower-than-expected proof is not automatically a failure if we can measure and explain it. A more serious failure would be inability to construct the exact compound relation correctly, inability for wallet/verifier to independently reconstruct compatible schemas, unsafe serialization, broken replay/context binding, or a negative test that incorrectly verifies.


## 165. “Why are there so many negative tests?”

Because security claims are easiest to challenge at boundaries. A demo that only shows one success path proves little. Mutating every public policy field, using wrong issuers, wrong secrets, expired credentials, and

replayed requests demonstrates that the implementation enforces the formal relation and surrounding protocol assumptions.


## 166. Judge-safe one-paragraph novelty statement

This project does not introduce a new signature or zero-knowledge proof scheme. It designs and evaluates a bounded DID-integrated verification framework that turns privacy-credential primitives into an end-to-end multi-issuer verification protocol. The framework authenticates project-specific AnonCreds issuer definitions through DIDs, applies contextual trust separately, blind-binds two independently issued credentials to one hidden wallet secret, proves education, income, and validity predicates in one compound presentation, binds that presentation to a signed verifier request and fresh nonce, prevents replay with atomic request state, stores credentials locally under authenticated encryption, and evaluates both security failures and performance against full-disclosure and simpler private-proof baselines.


## 167. Statements the team should never say

Never say:

“Our ZKP proves the two documents belong to the same biological person.”

“A DID proves the university is trusted.”

“Zero knowledge means the verifier learns nothing.”

“The system is fully anonymous.”

“We invented selective disclosure.”

“We invented BBS.”

“AnonCreds is our own ZKP algorithm.”

“The project is fully W3C BBS compliant.”

“Revocation is checked” if the output is NOT_CHECKED.

“Blockchain makes the credential true.”

“Any signed PDF can be safely supported.”

“The wallet cannot ever be shared.”

“The proof cannot be linked in any way.”

Replace absolute claims with the exact property and its assumptions.


# Part XI - Quick Reference Appendices


## 168. Final architecture at a glance

Module/dependency view. Only the crypto adapter imports the selected AnonCreds backend.

Core crypto: AnonCreds v2 credx 0.2.1, BBS backend, validated revision 691297a7f9ffcc1f51a5d30741086402d64544c9, bulletproofs-bls 4.0.0, and archived Cargo.lock.

Identity: did:web main demonstration, did:key deterministic tests.

Issuer bridge: signed IssuerCredentialDefinitionV1, authenticated by DID assertionMethod, trusted by local definition digest.

Verifier request: signed VerificationRequestV1, DID authentication key, RFC 8785 JCS + SHA-256 digest, independent 32-byte nonce.

Holder binding: one wallet-generated blind ScalarClaim, equality proof across both credentials.

Predicates: ISCED 6..8; income >= request threshold; four validity inequalities.

Wallet: Tauri 2 + React/TypeScript UI, Rust core, SQLite, Argon2id, XChaCha20-Poly1305.

Verifier: Rust/Axum, request state in SQLite, atomic consume, structured decision.

Revocation: hidden ID retained, mandatory core result NOT_CHECKED, privacy-preserving non-revocation stretch.

Blockchain: none in critical path.


## 169. Exact core credential profiles


### EducationCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Main-mode visibility: hidden; Purpose: future status/revocation path

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Main-mode visibility: blind + hidden; Purpose: cross-credential holder binding

2 - Claim: isced_level; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: education eligibility

3 - Claim: degree_name; Backend type: HashedClaim; Main-mode visibility: hidden by default; Purpose: optional selective disclosure

4 - Claim: field_of_study; Backend type: HashedClaim; Main-mode visibility: hidden; Purpose: credential semantics

5 - Claim: graduation_day; Backend type: NumberClaim; Main-mode visibility: hidden; Purpose: credential semantics

6 - Claim: valid_from_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof

7 - Claim: valid_until_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof


### EmploymentIncomeCredentialV1

Structured summary

0 - Claim: revocation_id; Backend type: RevocationClaim; Main-mode visibility: hidden; Purpose: future status/revocation path

1 - Claim: holder_link_secret; Backend type: ScalarClaim; Main-mode visibility: blind + hidden; Purpose: cross-credential holder binding

2 - Claim: annual_income_inr; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: threshold proof

3 - Claim: employment_start_day; Backend type: NumberClaim; Main-mode visibility: hidden; Purpose: credential semantics

4 - Claim: valid_from_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof

5 - Claim: valid_until_day; Backend type: NumberClaim; Main-mode visibility: hidden predicate; Purpose: current-validity proof


## 170. Fixed statement identifiers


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


## 171. Main proof relation to memorize


```text
ValidBBS(pk_U,C_U)
AND ValidBBS(pk_E,C_E)
AND s_U=s_E
AND 6 <= L <= 8
AND I >= T
AND validFrom_U <= D <= validUntil_U
AND validFrom_E <= D <= validUntil_E.
```

Plus the presentation transcript is bound to the complete request digest and an independent random nonce.


## 172. Glossary

Structured summary

DID: Identifier that resolves to cryptographic control metadata; not itself proof of institutional trust

DID document: Document containing verification methods and relationships such as assertionMethod or authentication

Credential: Issuer-signed structured claims held by the wallet

Holder: Wallet/user possessing credentials and generating presentations

Subject: Entity the credential claims describe

Verifier: Party requesting and checking a presentation

Relying party: Application using the verifier’s structured result

BBS: Privacy-oriented multi-message signature family used through the selected backend

Blind signing: Issuer signs a credential containing a holder-chosen hidden claim without learning its plaintext

Link secret: Wallet-generated random scalar hidden in both credentials

Equality proof: Proof that hidden signed values in two credentials are equal

Commitment: Hiding, binding mathematical representation of a value used in linked predicates

Range proof: Proof that a hidden numeric claim lies above/below bounds

Selective disclosure: Deliberately revealing a chosen signed claim while other claims remain hidden

Request digest: Domain-separated SHA-256 of canonical VerificationRequestV1

Nonce: Fresh 32-byte random transaction challenge

Contextual trust: Local policy saying which authenticated issuer definition is accepted for which credential profile

Revocation: Early invalidation/status of an issued credential; not checked in mandatory core

Unlinkability: Difficulty of correlating presentations through cryptographic output; does not imply network anonymity


## 173. Old working specification vs final design crosswalk

Structured summary

General-purpose SNARK as likely core - Final decision: AnonCreds v2 BBS composite proof; Why changed: exact relation supported with smaller implementation surface

Arbitrary hidden degree-category membership - Final decision: ISCED numeric range 6..8; Why changed: membership backend semantics require separate membership credential/registry

“same person” proof - Final decision: hidden holder equality under trusted issuance; Why changed: equality of a cryptographic secret is not biometric identity

DID directly gives BBS key/trust - Final decision: signed IssuerCredentialDefinitionV1 + separate trust registry; Why changed: toolkit public material is project/backend-specific and trust is contextual

Request binding described abstractly - Final decision: JCS request digest + signed envelope + independent 32-byte nonce; Why changed: explicit semantic integrity and freshness

Random statement construction acceptable - Final decision: fixed IDs + deterministic generators; Why changed: wallet/verifier must reconstruct identical transcript

Credential issuer public state treated as ordinary static key - Final decision: frozen bootstrap snapshot + separate dynamic revocation state; Why changed: current backend public object includes revocation-related state

Full revocation could be core - Final decision: expiry core; revocation NOT_CHECKED; private revocation stretch; Why changed: protect core scope and avoid false status/privacy claims

“W3C DID/VC standards throughout” - Final decision: DID Core + VCDM-aligned semantics + project-specific AnonCreds crypto adapter; Why changed: avoid false BBS/Data Integrity conformance claim

Potential arbitrary signed PDF support - Final decision: explicit structured synthetic credentials only; Why changed: parsing/OCR/legacy signatures are separate research problems


## 174. Standards and implementation status notes as of the handbook date

W3C DID Core v1.0 is the stable Recommendation baseline. DID v1.1 has newer work, but the project does not need to chase every draft change to demonstrate the architecture.

W3C Verifiable Credentials Data Model v2.0 is the role/data-model baseline used for semantic alignment.

W3C Data Integrity BBS Cryptosuites v1.0 remains a Candidate Recommendation Draft, so the project must not describe itself as certified against a final BBS Data Integrity Recommendation.

OpenID for Verifiable Presentations 1.0 is a Final Specification. The core project borrows nonce/intended-verifier security ideas but does not implement the complete transport.

RFC 8785 JCS supplies deterministic JSON canonicalization for request/definition hashing.

RFC 9106 Argon2 motivates the chosen Argon2id memory-hard wallet KDF parameters.

The selected AnonCreds v2 repository presents itself as a toolkit ready for verifiable-credential use cases while higher-level opinionated VCDM/API/interoperability work remains a continuing goal.


## 175. Reference list - formal nine-paper literature survey

K. Cao et al., “A Method for Secure Verification and Classification of Educational Credentials Based on Zero-Knowledge Range Proof,” CSEDU 2026.

C. Wiraatmaja and S. Kasahara, “Scalable Anonymous Authentication Scheme Based on Zero-Knowledge Set-Membership Proof,” Distributed Ledger Technologies: Research and Practice, 2025.

D. Slamanig, “Privacy-Preserving Authentication: Theory vs. Practice,” IFIP AICT, Springer, 2025.

S. Becirovic Ramic et al., “Selective Disclosure in Digital Credentials: A Review,” ICT Express, 2024.

A. Flamini et al., “On Cryptographic Mechanisms for the Selective Disclosure of Verifiable Credentials,” Journal of Information Security and Applications, 2024.

D. Roio et al., “SD-BLS: Privacy Preserving Selective Disclosure of Verifiable Credentials with Unlinkable Threshold Revocation,” IEEE Blockchain 2024.

A. Satybaldy, M. S. Ferdous, and M. Nowostawski, “A Taxonomy of Challenges for Self-Sovereign Identity Systems,” IEEE Access, 2024.

S. Mirza, C. Villa, and C. Popper, “Media Talks Privacy: Unraveling a Decade of Privacy Discourse around the World,” Proceedings on Privacy Enhancing Technologies, 2024.

M. Dieye et al., “A Self-Sovereign Identity Based on Zero-Knowledge Proof and Blockchain,” IEEE Access, 2023.


## 176. Additional research and engineering references

zk-creds and its reference implementation.

BLS-MT-ZKP.

Anonymous Credentials from ECDSA.

Crescent: Stronger Privacy for Existing Credentials.

FIDO-AC.

Multi-Holder Anonymous Credentials from BBS Signatures.

Research on binding anonymous credentials to humans.

Issuer-hiding / multi-authority anonymous credentials.

Anon Aadhaar.

Self identity protocol.

zkPassport circuits.

AnonCreds v2 Rust implementation.

Dock crypto composite-proof system.

Bulletproofs and related range-proof literature.

BBS signature standardization work.


## 177. Standards and official technical references

W3C, Decentralized Identifiers (DIDs) v1.0.

W3C, Verifiable Credentials Data Model v2.0.

W3C, Data Integrity BBS Cryptosuites v1.0 (current Candidate Recommendation Draft at handbook time).

OpenID Foundation, OpenID for Verifiable Presentations 1.0.

RFC 8785, JSON Canonicalization Scheme (JCS).

RFC 9106, Argon2 Memory-Hard Function.

UNESCO Institute for Statistics, International Standard Classification of Education (ISCED 2011).


## 178. Final mental model

If only one diagram is remembered, remember this chain:


```text
Real-world issuer authentication at issuance
|
v
Blind wallet link secret + issuer-authoritative claims
|
v
BBS-signed education / employment credentials
|
v
Encrypted local holder wallet
```


```text
|
v
Verifier DID-authenticated signed policy request
|
v
One compound proof:
two authentic credentials
+ same hidden holder secret
+ hidden ISCED range
+ hidden income range
+ hidden validity ranges
+ request digest
+ fresh nonce
|
v
Verifier independently resolves DID definitions + trust
|
v
Cryptographic verification
|
v
Atomic replay-state consume
|
v
Structured decision
```

The project is not “a ZKP website.” It is a carefully bound verification protocol whose central research value comes from connecting privacy-preserving credential cryptography to identity, trust, policy, wallet custody, replay state, and measurable system behavior without collapsing those concerns into one vague word such as “verified.”


---

# AI Implementation Contract

This section is intentionally machine-oriented. Give it to a coding agent together with the Technical Specification and Architecture Plan.

## Non-negotiable architecture rules

1. Do not replace the validated AnonCreds v2 BBS backend with a SNARK, zkVM, SD-JWT, plain BBS Data Integrity, or blockchain unless a new explicit architecture decision reopens the frozen backend with evidence.
2. Application crates must not import `credx` directly. Only `crypto-adapter` owns the backend dependency.
3. `holder_link_secret` is wallet-generated, random, blindable, hidden, and reused only within one wallet identity profile so equality can be proved across independently issued credentials.
4. Do not describe equality of link secrets as biometric or legal identity. It proves same hidden holder binding under the trusted-issuance assumption.
5. The verifier must load its own stored request by `request_id`. Never trust a holder-supplied copy of the policy as authoritative.
6. `request_digest` is SHA-256 over RFC 8785 JCS of the unsigned `VerificationRequestV1`, with the fixed project domain separator. The 32-byte nonce is independent and is passed separately to the presentation API.
7. Statement IDs and commitment-generator domain strings are deterministic protocol constants. Never generate them randomly in the production request compiler.
8. DID resolution and issuer trust are separate. A resolvable DID is not automatically trusted.
9. `IssuerCredentialDefinitionV1` is authenticated by the issuer DID `assertionMethod`; verifier requests use a verifier DID `authentication` key.
10. The issuer schema, issuer key material, and bootstrap IDs are created once and persisted. Issuer secret state uses versioned Serde JSON plaintext protected by authenticated encryption at rest; never use Serde BARE. Normal process restarts load state rather than regenerate it.
11. Revocation is not claimed in the core. The structured result must report `NOT_CHECKED` unless an actual non-revocation proof is implemented and verified.
12. Raw credentials, exact income, exact ISCED level, holder link secret, and revocation identifiers must never be sent to the verifier in the main privacy-preserving mode or logged in plaintext.
13. Replay acceptance requires an atomic `ISSUED -> CONSUMED` transition. Invalid proofs do not consume requests.
14. Use synthetic data only. No real Aadhaar, PAN, passport, salary, or student records are required.
15. Do not claim full W3C BBS, full OpenID4VP, universal identity support, perfect anonymity, or production readiness.
16. Do not call `BlindCredentialRequest::verify()` directly. Use the validated `Issuer::blind_sign_credential()` flow, which performs blind-context verification.
17. Enforce version and byte limits before presentation deserialization. Contain dependency panics inside `crypto-adapter` and prove malformed/truncated/random/oversized input is process-safe.
18. Preserve the exact archived Iteration-4 PoC, dependency revision, and `Cargo.lock`; dependency changes require a new validation run.

## Implementation order

Iteration-4 PASSED and evidence frozen -> scaffold Production Milestone 1 workspace -> implement domain/profile constants -> build crypto-adapter with bounded panic-safe decoding -> issuer bootstrap + encrypted versioned JSON state -> two validated blind-issuance flows -> encrypted wallet core -> signed verification requests -> deterministic policy compiler -> compound presentation -> verifier trust/replay pipeline -> integration/process-safety tests -> minimal UI -> production comparison benchmarks -> stretch features only after core is stable.

---

# Appendix A - Iteration-4 Validated Findings

## A.1 Result and exact construction

Iteration 4 ended with `ALL ITERATION-4 POC CHECKS PASSED`. One compound presentation proved two valid issuer credentials, equality of their hidden holder link secrets, ISCED in `[6, 8]`, annual income at or above the verifier threshold, education and employment validity on the verification day, full request/context binding, and the 32-byte verifier nonce.

The negative matrix rejected wrong nonce, changed threshold, changed verification day, changed audience, wrong education issuer definition, tampered presentation challenge, different link secrets, ISCED below 6, income below threshold, expired education, and not-yet-valid employment inputs. Two fresh presentations from the same credentials serialized differently and both verified.

## A.2 Validated environment and benchmark

| Item | Validated value |
|---|---|
| Run time | 2026-08-19T11:07:41+05:30 |
| Host | Arch Linux 7.1.8-arch1-3, x86_64 |
| CPU | Intel Core i7-13620H, 10 cores / 16 logical CPUs |
| Rust / Cargo / LLVM | 1.95.0 / 1.95.0 / 22.1.2 |
| credx | 0.2.1 at 691297a7f9ffcc1f51a5d30741086402d64544c9 |
| Range backend | bulletproofs-bls 4.0.0 |

| Metric, 3 warmups + 30 measured release runs | Median | p95 | Minimum | Maximum |
|---|---:|---:|---:|---:|
| Proof generation | 1019.844 ms | 1044.759 ms | 1001.798 ms | 1047.017 ms |
| Proof verification | 99.599 ms | 102.130 ms | 98.005 ms | 102.178 ms |
| Serde BARE presentation | 7,982 bytes | 7,982 bytes | 7,982 bytes | 7,982 bytes |

## A.3 Serialization and integration findings

- `Presentation<BbsScheme> -> serde_bare -> Presentation<BbsScheme>` passed.
- `IssuerPublic<BbsScheme> -> JSON -> IssuerPublic<BbsScheme>` passed.
- `Issuer<BbsScheme> -> JSON -> Issuer<BbsScheme>` passed, and the restored issuer issued a credential verifiable under the frozen definition.
- Serde BARE is rejected for issuer persistent state; versioned JSON plaintext must be encrypted and integrity-protected at rest.
- `Issuer::blind_sign_credential()` is the supported validated blind-issuance path. Direct `BlindCredentialRequest::verify()` calls are forbidden.
- Malformed range-proof bytes may panic during dependency deserialization. Untrusted presentation decoding must be bounded, panic-contained, and tested for process-safe rejection.

## A.4 Evidence freeze

The validated `Cargo.lock` SHA-256 is `22ec5f0dd652604208341d7922f8c5130be5ffa80b3b2adce13739fd3a4617a9`; the validated PoC `src/main.rs` SHA-256 is `c021cba7273cb41abe2689a869e12a32d6f31862d6d8a2d4d7179ff2509122a0`. Archive the exact evidence and do not silently update it. Production dependency changes require a new recorded validation run.
